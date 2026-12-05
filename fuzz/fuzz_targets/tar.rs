//! Les archives tar téléchargées (archive des avis de sécurité de Mozilla, par codeload) et les bases de pacman :
//! noms longs (pax, GNU), tailles en octal, archives coupées.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/, cales) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

use vanguard_lecteurs::archives::{Bornes, tar};

const BORNES: Bornes = Bornes {
    entrees: 20_000,
    fichier: 1 << 20,
    total: 64 << 20,
};

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let _ = tar::fichiers(octets, &BORNES, |_| true);
    let _ = tar::fichiers(octets, &BORNES, |nom| nom.ends_with(".yml"));
});
