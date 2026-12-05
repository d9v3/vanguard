//! Les lecteurs purs de Vanguard : des formats lus sur des données hostiles (archives gzip, tar et zip, exécutables
//! PE, bases SQLite), le masquage des mots d'attaque (`masque`) et la ligne de progression lue par la fenêtre
//! (`progression`). La première crate sortie du programme (phase 1, découpe en crates) : ces modules n'importaient
//! déjà rien de Vanguard, et ici ils ne le peuvent plus (Cargo refuse un cycle entre crates). Vanguard les reprend
//! sous leur ancien nom (`use vanguard_lecteurs::archives;`… dans src/main.rs), ses appelants n'ont pas changé ; le
//! banc de fuzzing (fuzz/) dépend de la crate au lieu d'inclure ces fichiers par leur chemin.
//!
//! raccourci : un `pub` de bibliothèque échappe au contrôle du code mort de rustc (un appelant disparu de Vanguard ne
//! se voit plus) ; seul ce qui sert à Vanguard ou au banc est `pub`, le reste garde `pub(crate)`. À remplacer par
//! une vérification des noms quand d'autres lecteurs rejoindront la crate (lot suivant de la découpe).

// Ni débordement ni `as` : chaque module est lu par le banc de fuzzing, sur des données hostiles ([workspace.lints]
// de ../Cargo.toml). Ni `unsafe` : refusé sans recours (garde : chaque_module_fuzze_refuse_unsafe).
#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![forbid(unsafe_code)]
// Deux règles de clippy pour les bibliothèques publiées, qui ne visaient pas ce code tant qu'il était `pub(crate)` dans
// Vanguard : un `#[must_use]` et une section « # Errors » sur chaque fonction `pub`. Ses seuls appelants sont
// Vanguard et le banc de fuzzing, dans ce dépôt.
#![allow(
    clippy::must_use_candidate,
    clippy::missing_errors_doc,
    reason = "crate interne, jamais publiée : ni API à documenter pour d'autres, ni appelant hors du dépôt"
)]

pub mod archives;
pub mod masque;
pub mod pe;
pub mod progression;
pub mod sqlite;

/// Pour les essais de Vanguard (src/journal.rs) : un vrai emplacement de cette crate, celui que porterait une panique
/// d'un lecteur. Sans `#[track_caller]`, `Location::caller()` rend la ligne d'ici, dans lecteurs/src : l'essai prouve
/// que rustc la nomme « lecteurs/src/… » et que le journal la garde (passe 3 du lot lecteurs, P2-lieu-relais-02).
#[cfg(feature = "essais")]
pub fn emplacement_d_ici() -> &'static std::panic::Location<'static> {
    std::panic::Location::caller()
}
