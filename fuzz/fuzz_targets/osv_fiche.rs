//! Une fiche d'OSV (JSON écrit par des tiers, servi sous TLS par Google) et la liste `modified_id.csv` de npm : les
//! lecteurs purs de src/protection/osv/fiche.rs et npm.rs. JSON hostile (profondeur, types faux, chaînes démesurées,
//! dates absurdes, identifiants qui sont des chemins), plages absurdes : jamais de panique, et ce qui est gardé a la
//! forme permise.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/protection/osv/fiche.rs"]
mod fiche;

#[allow(dead_code)]
#[path = "../../src/protection/osv/npm.rs"]
mod npm;

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    if let Some(f) = fiche::lire(octets) {
        // Un identifiant gardé a la forme permise : ni barre oblique, ni blanc, ni contrôle.
        assert!(fiche::identifiant_sur(&f.id), "{:?}", f.id);
        assert!(!f.id.contains(['/', '\\']), "{:?}", f.id);
        assert!(f.cves.iter().all(|c| fiche::cve_sure(c)), "{:?}", f.cves);
        let _ = f.malveillante();
    }
    if let Some(lignes) = npm::lire(octets) {
        for (_, id) in lignes.lues.iter().take(10_000) {
            assert!(fiche::identifiant_sur(id), "{id:?}");
            // Seul ce qui passe ici entre dans une adresse demandée : des lettres « MAL », des chiffres et des tirets.
            if npm::mal_sure(id) {
                assert!(id.bytes().all(|o| o.is_ascii_digit() || matches!(o, b'M' | b'A' | b'L' | b'-')), "{id:?}");
                assert!(!id.contains(".."), "{id:?}");
            }
        }
    }
});
