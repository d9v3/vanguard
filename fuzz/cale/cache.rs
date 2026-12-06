//! Cale : ce que les modules inclus demandent à `crate::cache` (src/cache.rs, sorti du socle au lot 2 de van-socle).
//! Le cache ne sert qu'à télécharger, ce que le fuzzing ne fait jamais : il reprend la cale d'`abuse_ch`, qui répond
//! « pas de réponse ».

#![allow(dead_code)]

pub(crate) use crate::protection::abuse_ch::liste;
pub(crate) const LISTE_MAX: u64 = 1 << 30;

/// Pourquoi une copie gardée est refusée : le fuzzing n'en garde aucune.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refus {}

impl Refus {
    pub(crate) fn texte(self) -> String {
        match self {}
    }
}

/// Aucune copie gardée : « absente ».
pub(crate) fn gardee(_lieu: (&str, &str), _max: u64) -> Result<Option<(Vec<u8>, std::time::Duration)>, Refus> {
    Ok(None)
}
