//! `langue::forcer` vaut même après un premier texte. Un essai à part, dans son propre processus : forcer la langue
//! y change celle de tout le processus, ce que les essais de la crate, qui tournent ensemble en français, ne
//! supporteraient pas.
//!
//! raccourci : un seul sens est essayé, celui opposé à la langue de l'environnement (le français sous LANG=en_US) ;
//! à essayer dans les deux sens quand un essai pourra lancer un sous-processus à la langue fixée.

#[cfg(unix)]
#[test]
fn forcer_vaut_apres_un_premier_texte() {
    use van_texte::langue::{anglais, forcer};
    // Un premier texte fige la langue d'après l'environnement.
    let avant = anglais();
    forcer(!avant);
    assert_eq!(anglais(), !avant, "forcer est resté muet après un premier texte");
    // Le dernier appel l'emporte.
    forcer(avant);
    assert_eq!(anglais(), avant);
}
