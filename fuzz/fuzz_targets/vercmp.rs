//! La comparaison des versions de pacman (src/machine/linux/suivi_arch.rs, `vercmp`), que le suivi d'Arch, l'AUR, le
//! cache de pacman et les failles des logiciels reprennent : sur deux textes quelconques, jamais de panique, et une
//! comparaison cohérente (réflexive, antisymétrique).
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/machine/linux/suivi_arch.rs"]
mod suivi_arch;

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let texte = String::from_utf8_lossy(octets);
    // Les deux versions séparées par le premier saut de ligne.
    let (a, b) = texte.split_once('\n').unwrap_or((&texte, ""));
    let ab = suivi_arch::vercmp(a, b);
    assert_eq!(ab, suivi_arch::vercmp(b, a).reverse(), "{a:?} {b:?}");
    assert_eq!(suivi_arch::vercmp(a, a), std::cmp::Ordering::Equal);
    let _ = suivi_arch::version_valide(a);
});
