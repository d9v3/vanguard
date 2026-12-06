//! La base de Vanguard : ce dont tout le programme se sert sans rien savoir de lui (où mène une adresse IP, les deux
//! formes d'un chemin de Windows, les empreintes en hexadécimal, le JSON à commentaires, les conversions entre entiers
//! et flottants, la fiche du système Linux, la règle de la fenêtre unique). Le premier lot du socle commun à la
//! famille Van- : ces fichiers n'importaient déjà rien de Vanguard, et ici ils ne le peuvent plus (Cargo refuse un
//! cycle entre crates). Vanguard les reprend sous leur ancien nom (`pub(crate) use van_base::…` dans
//! src/socle/mod.rs) : ses appels `crate::socle::…` n'ont pas changé. La fenêtre (fenetre/) compile une_fenetre.rs et
//! le banc de fuzzing adresses.rs par leur chemin, comme avant.
//!
//! raccourci : un `pub` de bibliothèque échappe au contrôle du code mort de rustc (un appelant disparu de Vanguard ne
//! se voit plus) ; seul ce qui sert à Vanguard est `pub`, le reste garde `pub(crate)` ou reste privé. À remplacer par
//! une vérification des noms quand le socle aura son dépôt (lot 8 de van-socle).

#![forbid(unsafe_code)]
// Deux règles de clippy pour les bibliothèques publiées, qui ne visaient pas ce code tant qu'il était `pub(crate)` dans
// Vanguard : un `#[must_use]` et une section « # Errors » sur chaque fonction `pub`. Son seul appelant est Vanguard,
// dans ce dépôt.
#![allow(
    clippy::must_use_candidate,
    clippy::missing_errors_doc,
    reason = "crate interne, jamais publiée : ni API à documenter pour d'autres, ni appelant hors du dépôt"
)]

pub mod adresses;
pub mod chemins;
pub mod hachage;
pub mod jsonc;
pub mod nombres;
pub mod systeme;
// Une seule fenêtre : la règle partagée avec vanguard-fenetre (noms du canal, jugement du dossier, octets échangés).
pub mod une_fenetre;

/// Pour les essais de Vanguard (src/journal.rs) : un vrai emplacement de cette crate, celui que porterait une panique
/// de la base. Sans `#[track_caller]`, `Location::caller()` rend la ligne d'ici, dans base/src : l'essai prouve que
/// rustc la nomme « base/src/… » et que le journal la garde (lot van-base, B1-demenagement-couverture-04).
#[cfg(feature = "essais")]
pub fn emplacement_d_ici() -> &'static std::panic::Location<'static> {
    std::panic::Location::caller()
}
