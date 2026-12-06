//! Les textes de Vanguard : les macros de texte (`tr!`, `trf!`, `trp!`, `tre!`, `trpr!`, `trw!`, `trwln!`), la langue
//! de l'interface (`langue`) et les niveaux de risque des services (`risk`). Le lot 3 de van-socle, le socle commun à
//! la famille Van- : ces fichiers ne savent rien de Vanguard, et ici ils ne le peuvent plus (Cargo refuse un cycle
//! entre crates), sauf `trp!`, qui imprime par l'écran de l'appelant : `crate::ui::imprimer`, écrit sans `$`, se lit
//! dans la crate qui l'appelle (dette tenue par src/couches.rs, `MONTANT_DE_TRP`). Ce que la langue demande au
//! programme (la langue des réglages, celle de Windows, la lecture des réglages en cours) lui est prêté au démarrage
//! (`langue::poser_choix`). Vanguard reprend les macros dans src/main.rs, la langue et les niveaux sous leur ancien
//! nom (src/langue.rs, src/risk.rs) : ses appels n'ont pas changé.
//!
//! raccourci : un `pub` de bibliothèque échappe au contrôle du code mort de rustc (un appelant disparu de Vanguard ne
//! se voit plus) ; à remplacer par une vérification des noms quand le socle aura son dépôt (lot 8 de van-socle).

// Ne juge pas le corps d'une macro exportée que la crate n'appelle pas elle-même (trp!…) : src/couches.rs refuse le
// mot `unsafe` dans toute `macro_rules!` (`Forme`).
#![forbid(unsafe_code)]
// Deux règles de clippy pour les bibliothèques publiées, qui ne visaient pas ce code tant qu'il était dans Vanguard :
// un `#[must_use]` et une section « # Errors » sur chaque fonction `pub`. Son seul appelant est Vanguard, dans ce
// dépôt.
#![allow(
    clippy::must_use_candidate,
    clippy::missing_errors_doc,
    reason = "crate interne, jamais publiée : ni API à documenter pour d'autres, ni appelant hors du dépôt"
)]

pub mod langue;
pub mod risk;

/// Pour les essais de Vanguard (src/journal.rs) : un vrai emplacement de cette crate, celui que porterait une panique
/// des textes. Sans `#[track_caller]`, `Location::caller()` rend la ligne d'ici, dans texte/src : l'essai prouve que
/// rustc la nomme « texte/src/… » et que le journal la garde (lot van-texte, comme pour van-base).
#[cfg(feature = "essais")]
pub fn emplacement_d_ici() -> &'static std::panic::Location<'static> {
    std::panic::Location::caller()
}
