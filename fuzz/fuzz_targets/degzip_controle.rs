//! Les fichiers gzip téléchargés (endoflife.date, formula.json de Homebrew, archive des avis de
//! Mozilla) : en-têtes aux champs facultatifs démesurés, flux deflate abîmés, CRC et taille faux, membres bout à bout,
//! bombes de décompression. La lecture des fichiers de cet ordinateur (`degzip`) passe aussi, et la lecture en flux
//! (`degzip_en_flux`, celle de l'EPSS) doit rendre exactement ce que rend la lecture entière.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/, cales) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[path = "../../src/archives/crc32.rs"]
mod crc32;

#[allow(dead_code)]
#[path = "../../src/archives/deflate.rs"]
mod deflate;

#[allow(dead_code)]
#[path = "../../src/archives/gzip.rs"]
mod gzip;

/// Petite, pour que le fuzzer atteigne souvent la limite (une bombe s'y arrête).
const LIMITE: usize = 1 << 16;

/// La lecture en flux (`degzip_en_flux`, celle de l'EPSS), ses morceaux recollés : elle doit rendre exactement ce
/// que rend la lecture entière, refus compris.
fn en_flux(gz: &[u8], limite: usize) -> Option<Vec<u8>> {
    let mut tout = Vec::new();
    let total = gzip::degzip_en_flux(gz, limite, &mut |m| {
        tout.extend_from_slice(m);
        true
    })?;
    assert_eq!(total, tout.len(), "le total dit n'est pas celui des morceaux");
    Some(tout)
}

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let brut = gzip::degzip_controle(octets, LIMITE);
    assert_eq!(en_flux(octets, LIMITE), brut, "le flux et la lecture entière divergent");
    let _ = gzip::degzip(octets, LIMITE);
    // Derrière un en-tête valide : le fuzzer n'a pas à deviner les trois premiers octets.
    let mut gz = vec![0x1f, 0x8b, 8];
    gz.extend_from_slice(octets);
    let entier = gzip::degzip_controle(&gz, LIMITE);
    if let Some(contenu) = &entier {
        assert!(contenu.len() <= LIMITE);
    }
    assert_eq!(en_flux(&gz, LIMITE), entier, "le flux et la lecture entière divergent");
    let _ = gzip::degzip_controle(&gz, 0);
});
