//! La liste EPSS de FIRST (epss_scores-current.csv.gz, téléchargée) : le lecteur en flux de src/protection/epss.rs,
//! sur les octets bruts (pas du gzip : refusé) puis derrière un vrai gzip (blocs stockés, CRC juste), où le CSV
//! inventé par le fuzzer est lu. En-têtes et dates piégés, scores hors de [0, 1], NaN, lignes trop longues, CVE hors
//! forme. La lecture derrière le gzip (un membre stocké, ou 1 à 3 membres dont un compressé) doit rendre exactement
//! celle du CSV en clair : les morceaux de la décompression et les bords de membres ne changent rien au résultat.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

use std::collections::HashSet;

#[allow(dead_code)]
#[path = "../../src/archives/mod.rs"]
mod archives;

#[allow(dead_code)]
#[path = "../../src/protection/epss.rs"]
mod epss;

/// Un gzip valide autour de `contenu`, en blocs stockés (sans compression) : le fuzzer écrit le CSV, pas le deflate.
fn gzip_stocke(contenu: &[u8]) -> Vec<u8> {
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let mut morceaux = contenu.chunks(0xffff).peekable();
    if morceaux.peek().is_none() {
        gz.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(m) = morceaux.next() {
        gz.push(u8::from(morceaux.peek().is_none()));
        let n = u16::try_from(m.len()).unwrap_or(u16::MAX);
        gz.extend_from_slice(&n.to_le_bytes());
        gz.extend_from_slice(&(!n).to_le_bytes());
        gz.extend_from_slice(m);
    }
    gz.extend_from_slice(&archives::crc32::crc32(contenu).to_le_bytes());
    let taille = u32::try_from(contenu.len()).unwrap_or(u32::MAX);
    gz.extend_from_slice(&taille.to_le_bytes());
    gz
}

/// Un membre gzip compressé par miniz_oxide, comme celui de FIRST (huffman, renvois en arrière).
fn gzip_compresse(contenu: &[u8]) -> Vec<u8> {
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    gz.extend(miniz_oxide::deflate::compress_to_vec(contenu, 1));
    gz.extend_from_slice(&archives::crc32::crc32(contenu).to_le_bytes());
    let taille = u32::try_from(contenu.len()).unwrap_or(u32::MAX);
    gz.extend_from_slice(&taille.to_le_bytes());
    gz
}

/// Le CSV coupé en 1 à 3 membres bout à bout, l'un compressé, les autres stockés ; les coupes et le membre compressé
/// viennent du premier et du dernier octet. Les bords de membres tombent ainsi n'importe où (au milieu d'une ligne,
/// d'un en-tête, de la ligne des colonnes).
fn en_membres(octets: &[u8]) -> Vec<u8> {
    let (premier, dernier) = (
        usize::from(octets.first().copied().unwrap_or(0)),
        usize::from(octets.last().copied().unwrap_or(0)),
    );
    let n = octets.len();
    let c1 = premier.saturating_mul(7) % n.saturating_add(1);
    let c2 = c1.saturating_add(dernier.saturating_mul(13) % n.saturating_sub(c1).saturating_add(1));
    let parts: Vec<&[u8]> = match premier % 3 {
        0 => vec![octets],
        1 => vec![&octets[..c1], &octets[c1..]],
        _ => vec![&octets[..c1], &octets[c1..c2], &octets[c2..]],
    };
    let compresse = (premier / 3) % parts.len();
    parts
        .iter()
        .enumerate()
        .flat_map(|(i, p)| if i == compresse { gzip_compresse(p) } else { gzip_stocke(p) })
        .collect()
}

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    // Les CVE demandées : quelques-unes inventées, et celles en tête des lignes du fuzzer (bornées).
    let mut demandees: HashSet<String> = ["CVE-2026-90001", "CVE-2026-90002"].iter().map(|c| c.to_string()).collect();
    for ligne in octets.split(|o| *o == b'\n').take(16) {
        let premier = ligne.split(|o| *o == b',').next().unwrap_or_default();
        if let Some(cve) = std::str::from_utf8(premier).ok().and_then(epss::cve_stricte) {
            demandees.insert(cve);
        }
    }
    // Les octets bruts lus comme le gzip téléchargé : jamais de panique.
    let _ = epss::lire(octets, &demandees);
    let en_clair = epss::lire_csv(octets, &demandees);
    let derriere_gzip = epss::lire(&gzip_stocke(octets), &demandees);
    assert_eq!(en_clair, derriere_gzip, "le gzip change la lecture");
    // Plusieurs membres, l'un compressé : les bords de membres ne changent rien non plus.
    assert_eq!(en_clair, epss::lire(&en_membres(octets), &demandees), "les membres changent la lecture");
    if let Ok(liste) = en_clair {
        // Seules les CVE demandées gardent un score, dans [0, 1], jamais NaN.
        assert!(liste.scores.iter().all(|(c, s)| demandees.contains(c) && (0.0..=1.0).contains(s)));
        assert!(liste.scores.len() as u64 <= liste.lignes);
        let total = liste.lignes.saturating_add(liste.refusees).saturating_add(liste.doublons);
        assert!(total <= epss::LIGNES_MAX);
    }
});
