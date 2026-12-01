//! La liste des fiches de npm dans OSV (`npm/modified_id.csv`, téléchargée par `protection::osv`) : une ligne par
//! fiche, « date de modification,identifiant », de la plus récente à la plus ancienne. Elle dit quelles fiches `MAL-`
//! sont nouvelles, demandées ensuite une à une par leur identifiant (jamais l'archive entière de npm, 223 Mo).
//! Module pur, sans `crate::` (le banc de fuzzing l'inclut avec la fiche, fuzz/fuzz_targets/osv_fiche.rs).

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![forbid(unsafe_code)]

/// Au-delà, ce n'est pas la liste : 8,8 Mo le 1er déc. 2026.
pub(crate) const CSV_MAX: usize = 64 << 20;
/// 233 372 lignes le 1er déc. 2026.
pub(crate) const LIGNES_MAX: usize = 2_000_000;
/// Une ligne : une date RFC 3339 (35 caractères au plus) et un identifiant (64 au plus).
const LIGNE_MAX: usize = 128;

/// Les lignes lues de la liste : (date, identifiant) dans l'ordre du fichier, et le nombre de lignes écartées (hors
/// forme). `None` : trop grande, trop de lignes, ou pas du texte.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Lignes<'a> {
    pub lues: Vec<(i64, &'a str)>,
    pub ecartees: usize,
}

pub(crate) fn lire(octets: &[u8]) -> Option<Lignes<'_>> {
    if octets.len() > CSV_MAX {
        return None;
    }
    let texte = std::str::from_utf8(octets).ok()?;
    let mut lues = Vec::new();
    let mut ecartees = 0usize;
    for (n, ligne) in texte.lines().enumerate() {
        if n >= LIGNES_MAX {
            return None;
        }
        let ligne = ligne.trim_end_matches('\r');
        if ligne.is_empty() {
            continue;
        }
        let lue = (ligne.len() <= LIGNE_MAX)
            .then(|| ligne.split_once(','))
            .flatten()
            .and_then(|(d, id)| Some((super::fiche::date(d)?, id)))
            .filter(|(_, id)| super::fiche::identifiant_sur(id));
        match lue {
            Some(l) => lues.push(l),
            None => ecartees = ecartees.saturating_add(1),
        }
    }
    Some(Lignes { lues, ecartees })
}

/// L'identifiant d'une fiche de paquet malveillant de npm, de forme stricte (« MAL-2026-19050 ») : seul ce qui passe
/// ici entre dans une adresse demandée (`http::CHEMINS` n'y laisse passer que des chiffres et des tirets).
pub(crate) fn mal_sure(id: &str) -> bool {
    let Some(reste) = id.strip_prefix("MAL-") else {
        return false;
    };
    let Some((annee, numero)) = reste.split_once('-') else {
        return false;
    };
    annee.len() == 4
        && (1..=9).contains(&numero.len())
        && annee.bytes().all(|o| o.is_ascii_digit())
        && numero.bytes().all(|o| o.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lignes_lues_et_ecartees() {
        let csv = b"2026-12-01T16:32:19.611546647Z,MAL-2026-19050\n2026-11-30T10:00:00Z,GHSA-aaaa-bbbb-cccc\r\n\
            hier,MAL-2026-1\n2026-11-30T10:00:00Z,../x\nsans virgule\n\n";
        let l = lire(csv).unwrap();
        assert_eq!(
            l.lues,
            [
                (1_796_142_739, "MAL-2026-19050"),
                (1_796_032_800, "GHSA-aaaa-bbbb-cccc")
            ]
        );
        assert_eq!(l.ecartees, 3);
        assert_eq!(lire(b"\xff\xfe"), None);
        let trop = "2026-11-30T10:00:00Z,MAL-2026-1\n".repeat(LIGNES_MAX + 1);
        assert_eq!(lire(trop.as_bytes()), None);
    }

    #[test]
    fn identifiants_mal() {
        assert!(mal_sure("MAL-2026-19050") && mal_sure("MAL-2025-1"));
        for faux in [
            "MAL-2026-",
            "MAL-26-1",
            "MAL-2026-1234567890",
            "MAL-2026-1a",
            "MAL-2026-1/x",
            "GHSA-aaaa-bbbb-cccc",
            "mal-2026-1",
            "MAL-2026-1.json",
        ] {
            assert!(!mal_sure(faux), "{faux}");
        }
    }
}
