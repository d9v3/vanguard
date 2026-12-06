//! Cale : ce que les modules inclus demandent à `crate::socle`. `adresses` est le vrai module (il décide quelles
//! adresses de la liste d'Échap sont gardées) ; le cache, sorti du socle, a sa cale à lui (`cache.rs`).

#![allow(dead_code)]

#[path = "../../base/src/adresses.rs"]
pub mod adresses;

/// Le fuzzing ne lit aucun fichier d'état : « absent ».
pub(crate) fn lire_ordinaire(_chemin: &std::path::Path, _max: u64) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
}

pub fn dossier_local() -> std::path::PathBuf {
    crate::reseau::dossier_local()
}
