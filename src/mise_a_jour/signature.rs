//! La vérification des signatures Ed25519 des versions publiées (manifeste `derniere.txt` et historique), seule :
//! les domaines signés et la vérification stricte, déplacés tels quels de `github.rs`. Ce fichier n'importe rien de
//! Vanguard ni de sa base, ni d'aucune autre crate : seuls la bibliothèque standard et ed25519-dalek, par une liste
//! d'admis (aucun autre chemin, aucune macro, aucun module, aucune inclusion). Le calcul qui dit « cette signature
//! est bien celle de cette clé » ne passe donc jamais par le socle commun de la famille Van-, qu'un autre programme
//! pourra un jour changer (DC-H3, garde dans `src/couches.rs`, `SANS_SOCLE`). Les clés, l'état scellé de la
//! révocation et le jugement du manifeste restent dans `github.rs` ; leurs essais aussi.
//!
//! Limite (DC-H3) : seul le calcul Ed25519 est isolé ici ; les clés acceptées, la révocation et le plancher des
//! versions passent par le sceau et le socle, dans `github.rs`. Contre un socle changé, la protection prévue est le
//! SHA épinglé de DC-H3 (a), pas ce fichier.

// Sous Linux seulement, comme `github.rs` d'où ces fonctions viennent.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

/// Ce qui précède le manifeste dans le message signé : une signature faite pour autre chose ne vaut pas ici.
pub(super) const DOMAINE: &[u8] = b"vanguard-versions 1\n";

/// Le domaine de l'historique : une signature de manifeste ne vaut pas pour lui, ni l'inverse.
pub(super) const DOMAINE_HISTORIQUE: &[u8] = b"vanguard-historique 1\n";

/// La signature est-elle celle de `cle` sur ce manifeste ? (vérification stricte : une signature trafiquée pour
/// passer chez certaines bibliothèques est refusée).
pub(super) fn signature_valide(cle: &[u8; 32], manifeste: &[u8], signature: &[u8]) -> bool {
    signature_valide_pour(DOMAINE, cle, manifeste, signature)
}

/// `signature_valide`, sous le domaine donné.
pub(super) fn signature_valide_pour(domaine: &[u8], cle: &[u8; 32], manifeste: &[u8], signature: &[u8]) -> bool {
    let (Ok(cle), Ok(signature)) = (
        ed25519_dalek::VerifyingKey::from_bytes(cle),
        <[u8; 64]>::try_from(signature),
    ) else {
        return false;
    };
    let mut message = domaine.to_vec();
    message.extend_from_slice(manifeste);
    cle.verify_strict(&message, &ed25519_dalek::Signature::from_bytes(&signature))
        .is_ok()
}
