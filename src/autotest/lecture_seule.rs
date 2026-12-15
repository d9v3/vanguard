//! La lecture seule de l'autodiagnostic : un interrupteur du processus qui fait refuser les écritures d'état, et la
//! preuve par empreintes que rien n'a changé dans le dossier de Vanguard pendant l'essai.
//!
//! Pourquoi un interrupteur et pas un paramètre passé aux règles : trois règles écrivent leur « déjà vu » à chaque
//! bilan (administrateurs, appareils Bluetooth, logiciels installés). Relancées par l'autotest sans lui, elles
//! accepteraient comme connu un nouvel administrateur ou un logiciel arrivé, et le bilan suivant se tairait. Trois
//! points d'entrée (`socle::ecrire_atomique`, `socle::ecriture_sure`, `modele::journal::noter`) au lieu des règles
//! une à une ; les empreintes attrapent ce qui passerait à côté.
//!
//! L'interrupteur n'est jamais relevé une fois une règle lancée : une règle hors délai reste vivante dans son fil (rien
//! ne peut l'arrêter) et écrirait son « déjà vu » après coup. Seule exception, avant tout fil : l'aperçu d'une
//! correction le pose avant de lire la ligne de commande, et le relève si elle n'est pas un aperçu
//! (`relever_avant_tout`). Les fichiers de l'autotest lui-même s'écrivent par un chemin exempté nommé
//! (`ecrire_resultat`), dans le seul fil qui l'ouvre, et pour une liste fermée de fichiers.

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;

/// Posé pour tout le processus (programme seulement : voir `POSE_ICI`).
#[cfg(not(test))]
static POSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    /// Sous `cargo test`, les tests tournent en fils parallèles du même processus : un interrupteur commun ferait
    /// échouer les écritures des autres tests. Il vaut donc pour le fil, et passe aux fils des règles (`Heritage`).
    static POSE_ICI: Cell<bool> = const { Cell::new(false) };
}

/// Posé avec l'interrupteur par l'aperçu d'une correction (`poser_pour_un_apercu`) : un verrou tenu ailleurs n'est pas
/// attendu (`socle::Verrou::prendre` : un seul essai). L'autotest, lui, attend : ses règles relisent l'état scellé qu'un
/// autre Vanguard est peut-être en train d'écrire.
#[cfg(not(test))]
static SANS_ATTENTE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    /// `SANS_ATTENTE`, par fil sous `cargo test` (comme `POSE_ICI`).
    static SANS_ATTENTE_ICI: Cell<bool> = const { Cell::new(false) };
}

thread_local! {
    /// Le fil qui écrit le résultat de l'autotest, le temps de l'écrire.
    /// Le fil qui écrit le résultat de l'autotest, ou le carnet des aperçus, le temps de l'écrire : la liste fermée
    /// des fichiers qu'il peut écrire.
    static EXEMPTE: Cell<Option<&'static [&'static str]>> = const { Cell::new(None) };
}

/// Ce que l'autotest écrit lui-même, une fois l'essai fini : son résultat, la date du dernier essai, l'événement du
/// journal (sa tête scellée), et le registre des sceaux qui scelle ces fichiers, avec son témoin. Rien d'autre, même
/// exempté.
const EXEMPTES: &[&str] = &[
    "examens/AUT-VAN-001.json",
    super::DERNIER,
    crate::modele::journal::TETE,
    "sceaux.json",
    crate::sceau::TEMOIN,
];

/// Pose l'interrupteur : à partir de là, aucune écriture d'état ne passe, jusqu'à la fin du processus.
pub(crate) fn poser() {
    #[cfg(test)]
    POSE_ICI.set(true);
    #[cfg(not(test))]
    POSE.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// L'interrupteur est-il posé ?
pub(crate) fn active() -> bool {
    #[cfg(test)]
    {
        POSE_ICI.get()
    }
    #[cfg(not(test))]
    {
        POSE.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Pose l'interrupteur pour l'aperçu d'une correction, avant même la lecture de la ligne de commande (ses textes
/// traduits lisent déjà les réglages, donc leurs sceaux et leur verrou) : rien n'est écrit, et un verrou tenu ailleurs
/// n'est pas attendu.
pub(crate) fn poser_pour_un_apercu() {
    poser();
    #[cfg(test)]
    SANS_ATTENTE_ICI.set(true);
    #[cfg(not(test))]
    SANS_ATTENTE.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Un verrou tenu ailleurs doit-il être laissé tout de suite (l'aperçu d'une correction) ?
pub(crate) fn sans_attente() -> bool {
    #[cfg(test)]
    let sans = SANS_ATTENTE_ICI.get();
    #[cfg(not(test))]
    let sans = SANS_ATTENTE.load(std::sync::atomic::Ordering::SeqCst);
    sans && active()
}

/// Relève l'interrupteur posé par `poser_pour_un_apercu` quand la ligne de commande, lue sous lui, n'est pas un
/// aperçu : le seul relevé du programme, permis parce qu'aucun fil n'existe encore et qu'aucune règle n'a tourné
/// (main, juste après la lecture de la ligne).
#[cfg_attr(test, allow(dead_code))] // appelé par main seulement
pub(crate) fn relever_avant_tout() {
    #[cfg(test)]
    relever_pour_le_test();
    #[cfg(not(test))]
    {
        SANS_ATTENTE.store(false, std::sync::atomic::Ordering::SeqCst);
        POSE.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Retire l'interrupteur du fil (tests seulement).
#[cfg(test)]
pub(crate) fn relever_pour_le_test() {
    POSE_ICI.set(false);
    SANS_ATTENTE_ICI.set(false);
}

/// L'état de l'interrupteur, à reprendre dans un fil lancé pour une règle. Sans effet hors des tests, où
/// l'interrupteur vaut pour tout le processus.
#[derive(Clone, Copy)]
pub(crate) struct Heritage(#[cfg_attr(not(test), allow(dead_code))] bool); // lu sous cfg(test) seulement, voulu (voir plus haut)

pub(crate) fn heritage() -> Heritage {
    Heritage(active())
}

impl Heritage {
    #[cfg_attr(not(test), allow(clippy::unused_self))] // l'héritage ne sert que par fil, sous les tests
    pub(crate) fn poser_ici(self) {
        #[cfg(test)]
        if self.0 {
            POSE_ICI.set(true);
        }
    }
}

/// L'aperçu d'une correction (`machine::carnet`) note seulement son entrée dans le carnet des aperçus, scellée : le
/// carnet, puis le registre des sceaux et son témoin. Rien d'autre, même exempté.
const EXEMPTES_CARNET: &[&str] = &[crate::sceau::APERCUS, "sceaux.json", crate::sceau::TEMOIN];

/// L'aperçu d'une mise à jour (`mise_a_jour::apercu`) retient ce que GitHub lui a montré de signé, comme le
/// terminal : la plus haute version vue et la révocation de la clé principale, puis le registre des sceaux et son
/// témoin. Rien d'autre, même exempté.
const EXEMPTES_VUES: &[&str] = &[
    crate::sceau::VERSIONS,
    crate::sceau::REVOCATION,
    "sceaux.json",
    crate::sceau::TEMOIN,
];

/// Un fichier de `liste` (sous n'importe quel dossier).
fn exempte(chemin: &Path, liste: &[&str]) -> bool {
    let texte = chemin.to_string_lossy().replace('\\', "/");
    liste.iter().any(|e| texte == *e || texte.ends_with(&format!("/{e}")))
}

/// L'écriture de ce fichier est-elle refusée ? Oui sous l'interrupteur, sauf dans le fil qui écrit le résultat de
/// l'autotest, pour l'un de ses fichiers.
pub(crate) fn refuse_fichier(chemin: &Path) -> bool {
    active() && !EXEMPTE.get().is_some_and(|liste| exempte(chemin, liste))
}

/// Écrire dans un dossier d'état est-il refusé (journal des événements, sceaux) ? Le détail par fichier suit dans
/// `refuse_fichier`.
pub(crate) fn refuse_dossier() -> bool {
    active() && EXEMPTE.get().is_none()
}

/// Ce que l'interrupteur dit au socle (`socle::poser_lecture_seule`, posé par main avant tout le reste) : le socle ne
/// connaît pas l'autotest (src/couches.rs) ; ses points d'entrée (`ecrire_atomique`, `ecriture_sure`, l'attente d'un
/// verrou) le consultent par là.
pub(crate) fn pour_le_socle() -> crate::socle::LectureSeule {
    crate::socle::LectureSeule {
        refuse_fichier,
        refuse_dossier,
        sans_attente,
        refus,
    }
}

/// L'erreur rendue à une écriture refusée : ses appelants l'ignorent ou la notent, comme un disque en lecture seule.
pub(crate) fn refus() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "lecture seule (autotest) / read only (self-test)",
    )
}

/// Écrit le résultat de l'autotest : seul ce fil, le temps de `ecrire`, passe l'interrupteur, et seulement pour les
/// fichiers de `EXEMPTES`. Une règle hors délai qui écrirait en même temps reste refusée.
pub(crate) fn ecrire_resultat<T>(ecrire: impl FnOnce() -> T) -> T {
    ecrire_exempte(EXEMPTES, ecrire)
}

/// Écrit l'entrée d'un aperçu dans son carnet (`machine::carnet`) : seul ce fil, le temps de `ecrire`, passe
/// l'interrupteur, et seulement pour les fichiers de `EXEMPTES_CARNET`. Une règle hors délai reste refusée.
pub(crate) fn ecrire_carnet<T>(ecrire: impl FnOnce() -> T) -> T {
    ecrire_exempte(EXEMPTES_CARNET, ecrire)
}

/// Retient ce qu'un aperçu de mise à jour a vu de signé (`mise_a_jour::github::retenir_pendant_un_apercu`) : seul ce
/// fil, le temps de `ecrire`, passe l'interrupteur, et seulement pour les fichiers de `EXEMPTES_VUES`.
pub(crate) fn ecrire_vues<T>(ecrire: impl FnOnce() -> T) -> T {
    ecrire_exempte(EXEMPTES_VUES, ecrire)
}

/// Ce que la note de fin de session de la porte de lecture des assistants (`porte_mcp`) écrit : la tête du journal et
/// ses sceaux. Les lignes ajoutées au segment du mois et le verrou du journal ne passent pas par `refuse_fichier`.
const EXEMPTES_PORTE: &[&str] = &[crate::modele::journal::TETE, "sceaux.json", crate::sceau::TEMOIN];

/// Écrit la note de fin de session de la porte sous l'interrupteur, posé pour toute la session : ce fil, le temps de
/// `ecrire`, passe l'interrupteur pour le journal seulement (`EXEMPTES_PORTE`, `note_de_la_porte_permise`).
pub(crate) fn ecrire_note_de_la_porte<T>(ecrire: impl FnOnce() -> T) -> T {
    ecrire_exempte(EXEMPTES_PORTE, ecrire)
}

/// Ce fil écrit-il la note de la porte (`ecrire_note_de_la_porte`) ? Le journal laisse alors passer un événement qui
/// n'est pas un essai.
pub(crate) fn note_de_la_porte_permise() -> bool {
    EXEMPTE.get().is_some_and(|liste| std::ptr::eq(liste, EXEMPTES_PORTE))
}

fn ecrire_exempte<T>(liste: &'static [&'static str], ecrire: impl FnOnce() -> T) -> T {
    struct Fin(Option<&'static [&'static str]>);
    impl Drop for Fin {
        fn drop(&mut self) {
            EXEMPTE.set(self.0);
        }
    }
    let _fin = Fin(EXEMPTE.replace(Some(liste)));
    ecrire()
}

/// Au-delà, un fichier n'est haché que sur son début (avec sa taille) : un fichier énorme ne fait pas durer l'essai.
const OCTETS_PAR_FICHIER: u64 = 64 << 20;
/// Au-delà, l'empreinte s'arrête et le dit (`bornee`).
const FICHIERS_MAX: usize = 50_000;
const OCTETS_MAX: u64 = 1 << 30;

/// Ce qui ne compte pas dans la comparaison (liste fermée) : les listes téléchargées (elles se renouvellent seules),
/// les fichiers de l'autotest, et le journal des erreurs (ouvert en ajout hors de `ecrire_atomique` ; `journal::noter`
/// se tait sous l'interrupteur, mais une erreur notée par un autre fil juste avant qu'il soit posé le change encore,
/// ce n'est pas un défaut). Les verrous et les temporaires d'une écriture en cours ne sont pas de l'état.
const HORS_COMPARAISON: &[&str] = &[
    "autotest",
    "examens/AUT-VAN-001.json",
    "journal-erreurs.txt",
    "empreintes",
    "malwarebazaar",
    "echap",
    "kev",
    "epss",
    "cna",
    "feodo",
    "threatfox",
    "urlhaus",
    "loldrivers",
    "tldr",
];

fn hors_comparaison(relatif: &Path) -> bool {
    HORS_COMPARAISON.iter().any(|h| relatif.starts_with(h))
        || relatif.extension().is_some_and(|e| e == "lock")
        || relatif.to_string_lossy().ends_with(".verrou")
        || relatif.to_string_lossy().contains(".tmp-")
}

/// Garder les chemins natifs jusqu'au rendu. Sous Unix, `a\b` et `a/b` sont deux chemins distincts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Empreinte {
    pub fichiers: BTreeMap<std::path::PathBuf, String>,
    /// Noms ou sous-dossiers dont la présence n'a pas pu être vérifiée. Le chemin vide couvre tout.
    pub(super) manques: std::collections::BTreeSet<std::path::PathBuf>,
    /// Au moins une lecture a échoué ou a atteint une borne. Une égalité ne prouve alors rien.
    pub bornee: bool,
    /// La racine est réellement absente. Un accès refusé donne `bornee`.
    pub absent: bool,
}

impl Empreinte {
    fn manque(&mut self, chemin: &Path) {
        self.bornee = true;
        self.manques.insert(chemin.to_path_buf());
    }

    fn absence_certaine(&self, chemin: &Path) -> bool {
        !self.fichiers.contains_key(chemin) && !chemin.ancestors().any(|p| self.manques.contains(p))
    }
}

/// Un lien ou une jonction ne se parcourt pas. Un fichier spécial compte seulement par son genre.
pub(crate) fn empreinte_dossier(dossier: &Path) -> Empreinte {
    use crate::machine::vidage::est_lien;
    let mut e = Empreinte::default();
    match std::fs::symlink_metadata(dossier) {
        Ok(m) if m.is_dir() && !est_lien(&m) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            e.absent = true;
            return e;
        }
        _ => {
            e.manque(Path::new(""));
            return e;
        }
    }
    let mut restants = OCTETS_MAX;
    let mut entrees_restantes = FICHIERS_MAX;
    let mut a_voir = vec![dossier.to_path_buf()];
    while let Some(d) = a_voir.pop() {
        let ici = d.strip_prefix(dossier).unwrap_or(Path::new(""));
        let Ok(entrees) = std::fs::read_dir(&d) else {
            e.manque(ici);
            continue;
        };
        for entree in entrees {
            if entrees_restantes == 0 {
                e.manque(Path::new(""));
                return e;
            }
            entrees_restantes = entrees_restantes.saturating_sub(1);
            let Ok(entree) = entree else {
                e.manque(ici);
                continue;
            };
            let chemin = entree.path();
            let Ok(relatif) = chemin.strip_prefix(dossier) else {
                e.manque(ici);
                continue;
            };
            if hors_comparaison(relatif) {
                continue;
            }
            let Ok(m) = std::fs::symlink_metadata(&chemin) else {
                e.manque(relatif);
                continue;
            };
            let valeur = if est_lien(&m) {
                std::fs::read_link(&chemin).and_then(|c| {
                    c.to_str()
                        .map(|t| format!("lien:{t}"))
                        .ok_or_else(|| std::io::ErrorKind::InvalidData.into())
                })
            } else if m.is_dir() {
                a_voir.push(chemin);
                continue;
            } else if m.is_file() {
                let lus = m.len().min(OCTETS_PAR_FICHIER);
                if lus > restants {
                    e.manque(Path::new(""));
                    return e;
                }
                e.bornee |= lus != m.len();
                restants = restants.saturating_sub(lus);
                hacher(&chemin, m.len(), lus)
            } else {
                Ok("special".into())
            };
            match valeur {
                Ok(v) => {
                    e.fichiers.insert(relatif.to_path_buf(), v);
                }
                Err(_) => e.manque(relatif),
            }
        }
    }
    e
}

/// Un préfixe borné ne vaut jamais une lecture complète, même à taille constante.
fn hacher(chemin: &Path, taille: u64, limite: u64) -> std::io::Result<String> {
    use std::io::Read;
    let (mut f, m) = crate::socle::ouvrir_ordinaire(chemin, taille)?;
    if m.len() != taille {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut h = blake3::Hasher::new_derive_key("vanguard autotest empreinte 1");
    h.update(&taille.to_le_bytes());
    if limite == taille {
        crate::socle::parcourir_ordinaire(&mut f, taille, |morceau| {
            h.update(morceau);
            Ok(())
        })?;
    } else {
        let mut debut = f.take(limite);
        h.update_reader(&mut debut)?;
        if debut.limit() != 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(h.finalize().to_hex().to_string())
}

/// Ce qui a changé d'une empreinte à l'autre.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Changement {
    Ajoute,
    Change,
    Retire,
}

impl Changement {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Changement::Ajoute => "ajoute",
            Changement::Change => "change",
            Changement::Retire => "retire",
        }
    }
}

/// Les fichiers ajoutés, changés ou retirés entre `avant` et `apres`, dans l'ordre des chemins.
pub(crate) fn ecarts(avant: &Empreinte, apres: &Empreinte) -> Vec<(String, Changement)> {
    // Ne traduire les séparateurs qu'après la comparaison. Un chemin omis par une lecture
    // incomplète ne prouve pas qu'un fichier a été créé ou effacé.
    let rendu = |p: &Path| p.iter().map(|c| c.to_string_lossy()).collect::<Vec<_>>().join("/");
    let mut tous = Vec::new();
    for (nom, e) in &apres.fichiers {
        match avant.fichiers.get(nom) {
            None if avant.absence_certaine(nom) => tous.push((rendu(nom), Changement::Ajoute)),
            Some(a) if a != e => tous.push((rendu(nom), Changement::Change)),
            _ => {}
        }
    }
    for nom in avant.fichiers.keys() {
        if apres.absence_certaine(nom) {
            tous.push((rendu(nom), Changement::Retire));
        }
    }
    tous.sort();
    tous
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    fn jetable(nom: &str) -> std::path::PathBuf {
        let d = crate::socle::dossier_local().join(format!("essai-lecture-seule-{nom}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Sous l'interrupteur, `ecrire_atomique`, les sceaux et le journal des événements refusent ; un événement
    /// d'essai passe par le chemin exempté et n'apparaît ni dans les alertes ni dans `dernier`.
    #[test]
    fn ecritures_refusees_sous_l_interrupteur() {
        use crate::modele::evenement::{Evenement, Genre, Source};
        let d = jetable("refus");
        poser();
        assert!(crate::socle::ecrire_atomique(&d.join("administrateurs.json"), b"[]").is_err());
        assert!(!d.join("administrateurs.json").exists());
        assert!(crate::sceau::ecrire_dans(&d, crate::sceau::LOGICIELS, b"{}").is_err());
        assert!(!d.join(crate::sceau::LOGICIELS).exists());
        assert!(!crate::socle::ecriture_sure(&d));
        let alerte = Evenement::nouveau(
            Source::Outil,
            Genre::Examen {
                outil: "AUT-VAN-001".into(),
                verdict: "sain".into(),
                problemes: 0,
                non_verifies: 0,
            },
        );
        assert_eq!(crate::modele::journal::noter(alerte.clone()), None);
        // Le chemin exempté : seulement les fichiers de l'autotest, et un événement d'essai.
        let mut essai = alerte.clone();
        essai.essai = true;
        ecrire_resultat(|| {
            assert!(crate::socle::ecrire_atomique(&d.join("administrateurs.json"), b"[]").is_err());
            crate::sceau::ecrire_dans(&d, "examens/AUT-VAN-001.json", b"{}").unwrap();
            assert!(crate::modele::journal::noter_dans(&d, essai.clone(), chrono::Utc::now()).is_ok());
            assert!(crate::modele::journal::noter_dans(&d, alerte.clone(), chrono::Utc::now()).is_err());
        });
        assert!(!d.join("administrateurs.json").exists());
        let lus = crate::modele::journal::lire_dans(&d);
        // Le premier passage de version se note avec lui (une décision, pas une alerte) ; un seul examen, d'essai.
        let examens: Vec<_> = lus
            .evenements
            .iter()
            .filter(|e| matches!(e.quoi, Genre::Examen { .. }))
            .collect();
        assert_eq!(examens.len(), 1, "{lus:?}");
        assert!(examens[0].essai);
        assert_eq!(crate::modele::journal::alertes(&lus.evenements).count(), 0);
        // Hors du chemin exempté, de nouveau refusé.
        assert!(crate::sceau::ecrire_dans(&d, "examens/AUT-VAN-001.json", b"{}").is_err());
        relever_pour_le_test();
        assert!(crate::socle::ecrire_atomique(&d.join("administrateurs.json"), b"[]").is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Une règle hors délai qui écrit après coup, pendant puis après l'écriture du résultat : rien n'est écrit.
    #[test]
    fn regle_hors_delai_n_ecrit_jamais() {
        let d = jetable("delai");
        poser();
        let heritage = heritage();
        let (va, attends) = std::sync::mpsc::sync_channel::<()>(0);
        let (fini, resultat) = std::sync::mpsc::sync_channel(0);
        let cible = d.join("bluetooth.json");
        let fil = {
            let cible = cible.clone();
            std::thread::spawn(move || {
                heritage.poser_ici();
                for _ in 0..2 {
                    attends.recv().unwrap();
                    fini.send(crate::socle::ecrire_atomique(&cible, b"[\"appris\"]").is_err())
                        .unwrap();
                }
            })
        };
        // Le résultat de l'autotest s'écrit (exempté dans ce fil) pendant que la règle écrit.
        ecrire_resultat(|| {
            va.send(()).unwrap();
            assert!(resultat.recv().unwrap(), "écriture pendant l'exemption");
        });
        va.send(()).unwrap();
        assert!(resultat.recv().unwrap(), "écriture après l'exemption");
        fil.join().unwrap();
        assert!(!cible.exists());
        relever_pour_le_test();
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L'empreinte voit un fichier ajouté, changé, retiré ; elle ignore la liste fermée ; un lien n'est pas suivi.
    #[test]
    fn empreinte_voit_ajout_changement_retrait() {
        let d = jetable("empreinte");
        std::fs::write(d.join("historique.json"), b"[1]").unwrap();
        std::fs::write(d.join("appris.json"), b"{}").unwrap();
        std::fs::create_dir_all(d.join("kev")).unwrap();
        let avant = empreinte_dossier(&d);
        assert_eq!(avant.fichiers.len(), 2, "{avant:?}");
        std::fs::write(d.join("historique.json"), b"[2]").unwrap();
        std::fs::remove_file(d.join("appris.json")).unwrap();
        std::fs::write(d.join("nouveau.json"), b"x").unwrap();
        // Hors comparaison : listes téléchargées, journal des erreurs, fichiers de l'autotest, verrous.
        std::fs::write(d.join("kev/liste.json"), b"x").unwrap();
        std::fs::write(d.join("journal-erreurs.txt"), b"x").unwrap();
        std::fs::create_dir_all(d.join("autotest")).unwrap();
        std::fs::write(d.join("autotest/mesures.json"), b"{}").unwrap();
        std::fs::write(d.join("sceaux.verrou"), b"").unwrap();
        let apres = empreinte_dossier(&d);
        assert_eq!(
            ecarts(&avant, &apres),
            vec![
                ("appris.json".to_string(), Changement::Retire),
                ("historique.json".to_string(), Changement::Change),
                ("nouveau.json".to_string(), Changement::Ajoute),
            ]
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/dev/zero", d.join("lien")).unwrap();
            let e = empreinte_dossier(&d);
            assert_eq!(
                e.fichiers.get(Path::new("lien")).map(String::as_str),
                Some("lien:/dev/zero")
            );
            let racine = empreinte_dossier(&d.join("lien"));
            assert!(racine.bornee && !racine.absent);
        }
        assert!(!apres.bornee && !apres.absent);
        assert!(empreinte_dossier(&d.join("absent")).absent);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Garde structurelle : aucune écriture directe dans src/machine (hors des tests), sauf les exceptions nommées,
    /// toutes hors du bilan. Une règle qui écrirait à côté de l'interrupteur se voit ici, pas seulement aux empreintes.
    #[test]
    fn aucune_ecriture_directe_dans_les_regles() {
        type Emplacements = &'static [(&'static str, usize)];
        // Par fonction et par appel. Les deux replis rename/copy de Windows comptent chacun
        // deux appels sur une ligne. Les déclarations de fonctions ne sont pas des appels.
        const EXCEPTIONS: &[(&str, Emplacements, &str)] = &[
            (
                "machine/vidage.rs",
                &[("mettre_de_cote", 1), ("vider", 2)],
                "actes du processus élevé de Windows (vider un dossier de Windows, mettre un cache de côté) : des fichiers retirés ou renommés, un dossier retiré, pas un fichier de Vanguard à écrire",
            ),
            (
                "machine/linux/corpus.rs",
                &[("persistance", 1)],
                "module de tests (cfg(test)) : pose l'arborescence fabriquée d'un cas du corpus dans un dossier jetable",
            ),
            (
                "machine/linux/http_unix.rs",
                &[("faux_demon", 1)],
                "module d'essais (cfg(test)) : retire la prise Unix d'un faux démon laissée par un ancien processus",
            ),
            (
                "machine/windows/mod.rs",
                &[("ecrire_script", 2), ("resultats_du_script", 1)],
                "script de correction en administrateur, hors bilan",
            ),
            (
                "machine/windows/reseau_ecriture.rs",
                &[("ecrire_hosts", 4), ("ecrire_temporaire", 1), ("remplacer", 2)],
                "processus élevé : le hosts (temporaire neuf du dossier etc, puis ReplaceFileW ; créé sans écraser s'il manquait ; la copie d'avant remise si l'échange échoue à mi-chemin), hors bilan",
            ),
            (
                "machine/windows/ssh_ecriture.rs",
                &[("ecrire_temporaire", 2), ("effacer_temporaire", 1), ("remplacer", 2)],
                "processus élevé : sshd_config (nouvelle version créée sans écraser dans le dossier de sshd réservé aux administrateurs, éprouvée par sshd -t, puis ReplaceFileW qui garde l'ancienne en copie ; le temporaire retiré s'il échoue ; l'ancienne remise si l'échange échoue à mi-chemin), hors bilan",
            ),
            (
                "machine/windows/eleve.rs",
                &[("appliquer", 1), ("ouvrir_le_canal", 1)],
                "processus élevé d'une correction, hors bilan",
            ),
            (
                "machine/windows/quarantaine.rs",
                &[("deposer", 2), ("retirer", 1)],
                "processus élevé : copie d'une racine ou d'un fichier du Démarrage commun retiré, créée sans écraser (create_new) dans un dossier réservé aux administrateurs, retirée si l'écriture échoue ou une fois remise à sa place, hors bilan",
            ),
            (
                "machine/windows/demarrage_ecriture.rs",
                &[("deposer", 2), ("remettre_copie", 1), ("retirer_copie", 1)],
                "Démarrage commun (processus élevé) ou de la personne (Vanguard non élevé, son compte) : remise d'un fichier depuis sa copie de quarantaine vérifiée, créé sans écraser (create_new) dans un dossier relu (ni lien ni jonction) ; copie déposée sans écraser (create_new, jamais à travers un lien) dans la quarantaine vérifiée, retirée si l'écriture échoue ; la plus ancienne copie retirée après une question non annulable (« non » par défaut), hors bilan",
            ),
            (
                "machine/windows/une_fenetre.rs",
                &[("ouvrir", 1)],
                "tube nommé de la fenêtre déjà ouverte, ouvert en lecture et écriture pour un octet « montre-toi » : rien n'est écrit sur le disque",
            ),
            (
                "machine/assistant.rs",
                &[("question_au_terminal", 1)],
                "terminal de la personne (/dev/tty) ouvert pour demander l'accord d'un geste : rien n'est écrit sur le disque",
            ),
            (
                "machine/defense_eleve.rs",
                &[
                    ("changer", 1),
                    ("creer", 3),
                    ("deplacer", 1),
                    ("ecrire", 4),
                    ("note_retirer", 1),
                    ("retirer", 1),
                ],
                "enfant élevé de Défense (Linux) : fichier créé sans écraser ni suivre de lien (create_new, O_NOFOLLOW), avec son propriétaire et ses droits, écrit jusqu'au disque, dans un dossier de root fermé aux autres comptes ; remplacé par un voisin renommé seulement si le fichier n'a pas changé depuis la question ; un lien dur pour déplacer (rien n'est remplacé) ; la note d'avant retirée une fois le geste défait ; jamais sous les essais, hors bilan",
            ),
            (
                "machine/linux/garde/poser.rs",
                &[
                    ("copier_soi", 1),
                    ("dossier_root", 1),
                    ("ecrire_reglages", 1),
                    ("ecrire_root", 1),
                    ("ecrire_root_pour", 5),
                    ("mettre_a_jour", 1),
                    ("poser", 1),
                    ("retirer", 2),
                ],
                "assistant root du garde (Linux) : son programme, son unité et ses réglages, chacun dans un temporaire créé sans écraser ni suivre de lien, ses droits (et le groupe du compte pour l'état tenu) posés sur le fichier ouvert, écrit jusqu'au disque puis renommé, dans un dossier de root fermé en écriture aux autres comptes ; le dossier d'état créé à la pose, ses droits posés explicitement (0755, quel que soit le masque) ; le temporaire retiré si l'écriture échoue ; les fichiers du garde retirés à son retrait ; jamais sous les essais, hors bilan",
            ),
            (
                "machine/linux/isolement.rs",
                &[
                    ("desactiver_unite", 1),
                    ("isoler", 1),
                    ("jusqu_au_redemarrage", 2),
                    ("persister", 2),
                    ("retirer_fichiers", 1),
                ],
                "isolement du réseau (root, Linux) : retrait de ses propres fichiers dans des dossiers de root (état durable d'une persistance à moitié faite, état de /run remplacé par l'état durable, lien d'activation laissé par systemctl, unité et programme à la levée) ; les écritures passent par l'assistant root du garde (garde/poser.rs), jamais sous les essais, hors bilan",
            ),
            (
                "machine/linux/garde/tenir.rs",
                &[("effacer_restes", 1), ("noter", 3), ("tenir", 2)],
                "programme root de l'état tenu par root (Linux, lancé par pkexec) : son verrou (0600, sans suivre de lien), ses journaux ouverts en ajout sans suivre de lien (0600 ; celui des baisses à part, jamais tourné par les autres ordres) et la rotation de l'autre par renommage, les restes temporaires d'une écriture interrompue retirés sous le verrou, dans /var/lib/vanguard/etat, dossier de root fermé aux autres comptes ; l'état lui-même passe par l'écriture du garde (garde/poser.rs) ; jamais sous les essais, hors bilan",
            ),
            (
                "machine/linux/garde/sortie.rs",
                &[("ajouter", 2)],
                "garde des lancements (root) : son journal d'événements, ouvert en ajout sans suivre de lien dans /run/vanguard/garde, et sa rotation par renommage, hors bilan",
            ),
            (
                "machine/linux/veilleur.rs",
                &[
                    ("allumer", 2),
                    ("couper_rancon", 1),
                    ("marquer", 1),
                    ("oublier_le_choix", 2),
                    ("retirer_dossier_cree", 1),
                    ("retirer_sans_question", 1),
                ],
                "veilleur : son état et le « chiffrement voulu » de l'anti-rançongiciel, hors bilan",
            ),
            (
                "machine/defense_eleve/programme.rs",
                &[("creer_dossier_reel", 1)],
                "enfant élevé de Défense (Linux) : les droits d'un dossier de root qu'il vient de créer, posés explicitement (le masque de création les aurait réduits), puis revérifiés ; jamais sous les essais, hors bilan",
            ),
            (
                "machine/linux/garde/listes.rs",
                &[("ecrire_croissance", 1), ("ecrire_union", 1)],
                "listes du garde (root) : les droits 0600 de son union d'empreintes et de sa croissance, posés après leur écriture atomique (socle::ecrire_atomique) ; hors bilan",
            ),
            (
                "machine/linux/garde/politique.rs",
                &[("poser_dans", 1)],
                "actions polkit du garde (root) : leur fichier posé par l'écriture du garde (garde/poser.rs), à sa pose et à sa remise ; hors bilan",
            ),
            (
                "machine/linux/maj.rs",
                &[("drop", 1)],
                "mise à jour (Linux) : sa copie privée de la base des paquets retirée à la fin, sans suivre le lien vers la vraie base ; hors bilan",
            ),
        ];
        let racine = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut a_voir = vec![racine.join("machine")];
        let mut trouves = std::collections::BTreeMap::new();
        while let Some(d) = a_voir.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    a_voir.push(p);
                    continue;
                }
                let texte = std::fs::read_to_string(&p).unwrap();
                let n = ecritures_directes(&texte);
                if !n.is_empty() {
                    let nom = p.strip_prefix(&racine).unwrap().to_string_lossy().replace('\\', "/");
                    trouves.insert(nom, n);
                }
            }
        }
        let permis: BTreeMap<_, BTreeMap<_, _>> = EXCEPTIONS
            .iter()
            .map(|(nom, lieux, _)| {
                (
                    (*nom).to_string(),
                    lieux.iter().map(|(f, n)| ((*f).to_string(), *n)).collect(),
                )
            })
            .collect();
        assert_eq!(
            trouves, permis,
            "écriture directe déplacée, ajoutée ou retirée dans une règle"
        );
    }

    /// Les opérations par fonction. Les jetons de Rust gardent les appels après une coupure de ligne,
    /// dans une fermeture ou dans une macro, et écartent les commentaires et les chaînes.
    fn ecritures_directes(texte: &str) -> BTreeMap<String, usize> {
        use proc_macro2::{Delimiter, TokenStream, TokenTree};

        fn parcourir(flux: TokenStream, fonction: &str, vues: &mut BTreeMap<String, usize>) {
            use TokenTree::{Group, Ident, Punct};
            let jetons: Vec<_> = flux.into_iter().collect();
            let mut suivante = None;
            for (i, jeton) in jetons.iter().enumerate() {
                let avant = &jetons[..i];
                match jeton {
                    Ident(nom) if matches!(avant, [.., Ident(m)] if m == "fn") => suivante = Some(nom.to_string()),
                    Punct(p) if p.as_char() == ';' => suivante = None,
                    Group(g) if g.delimiter() == Delimiter::Brace => {
                        let nom = suivante.take();
                        parcourir(g.stream(), nom.as_deref().unwrap_or(fonction), vues);
                    }
                    Group(g) => {
                        let ecrit = match avant {
                            [.., Ident(m), Ident(_)] if m == "fn" => false,
                            [.., Ident(n)]
                                if matches!(
                                    n.to_string().as_str(),
                                    "remove_dir_all" | "set_permissions" | "ecrire_root" | "ecrire_root_pour"
                                ) =>
                            {
                                true
                            }
                            [.., Ident(classe), Punct(a), Punct(b), Ident(n)]
                                if a.as_char() == ':' && b.as_char() == ':' =>
                            {
                                matches!(
                                    (classe.to_string().as_str(), n.to_string().as_str()),
                                    ("fs", "write" | "rename" | "remove_file" | "copy") | ("File", "create")
                                )
                            }
                            [.., Punct(p), Ident(n)] if p.as_char() == '.' && (n == "write" || n == "append") => {
                                let mut args = g.stream().into_iter();
                                matches!(args.next(), Some(Ident(v)) if v == "true")
                                    && args.next().is_none_or(|t| matches!(t, Punct(p) if p.as_char() == ','))
                                    && args.next().is_none()
                            }
                            _ => false,
                        };
                        if g.delimiter() == Delimiter::Parenthesis && ecrit {
                            *vues.entry(fonction.to_string()).or_default() += 1;
                        }
                        parcourir(g.stream(), fonction, vues);
                    }
                    _ => {}
                }
            }
        }
        let mut vues = BTreeMap::new();
        parcourir(hors_essais(texte).parse().unwrap(), "hors fonction", &mut vues);
        vues
    }

    #[test]
    fn les_ecritures_apres_les_essais_sont_comptees() {
        let cas = "fn a() {}\n#[cfg(test)]\npub(crate) mod essais {\n    fn b() { fs::write(p, v); }\n}\nfn c() { fs::write(p, v); }\n";
        let ici = BTreeMap::from([("c".to_string(), 1)]);
        assert_eq!(ecritures_directes(cas), ici);
        assert_eq!(ecritures_directes(&cas.replace("pub(crate) ", "")), ici);
        assert_ne!(ecritures_directes(&cas.replace("fn c()", "fn autre()")), ici);
        assert_eq!(ecritures_directes("fn c() { appel!(fs::write \n(p, v)); }"), ici);
        assert_eq!(ecritures_directes("fn c() { options.write(true,); }"), ici);
        assert_eq!(ecritures_directes("fn c() { fichiers::remove_dir_all(p); }"), ici);
        assert_eq!(ecritures_directes("fn c() { fichiers::set_permissions(p, d); }"), ici);
        assert_eq!(
            ecritures_directes("fn c() { fs::write(p, v); File::create(p); }")["c"],
            2
        );
        assert!(ecritures_directes("fn c() { let _ = \"fs::write(\"; /* File::create(p) */ }").is_empty());
    }

    /// Garde le code placé après chaque module d'essais, même public ou déclaré dans un autre fichier.
    /// Une accolade seule dans une chaîne multiligne ne termine pas un module de Rust.
    fn hors_essais(texte: &str) -> String {
        let mut code = String::new();
        let mut lignes = texte.lines().peekable();
        while let Some(ligne) = lignes.next() {
            if ligne.trim() == "#[cfg(test)]"
                && let Some(debut) = lignes.peek()
                && ["mod ", "pub(crate) mod ", "pub mod "]
                    .iter()
                    .any(|p| debut.trim_start().starts_with(p))
            {
                let declaration = lignes.next().unwrap();
                let retrait = declaration.len() - declaration.trim_start().len();
                let mut module = declaration.to_string();
                if !declaration.trim_end().ends_with(';') && !declaration.trim_end().ends_with('}') {
                    loop {
                        let l = lignes.next().expect("module d'essais inachevé");
                        module.push('\n');
                        module.push_str(l);
                        if l.get(retrait..).is_some_and(|s| s.trim_end() == "}")
                            && module.parse::<proc_macro2::TokenStream>().is_ok()
                        {
                            break;
                        }
                    }
                }
                continue;
            }
            code.push_str(ligne);
            code.push('\n');
        }
        code
    }

    /// Le code après un module d'essais compte ; le module lui-même, non.
    #[test]
    fn essais_retires_le_reste_lu() {
        let texte = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() {\n    }\n}\nfn c() {}\n#[cfg(test)]\nmod autres;\nfn d() {}\n#[cfg(test)]\nmod e {\n    fn f() {}\n}\n";
        let code = hors_essais(texte);
        for x in ["fn a()", "fn c()", "fn d()"] {
            assert!(code.contains(x), "{x} : {code:?}");
        }
        for x in ["fn b()", "mod autres", "fn f()"] {
            assert!(!code.contains(x), "{x} : {code:?}");
        }
        let public = texte.replace("mod ", "pub(crate) mod ");
        assert_eq!(hors_essais(&public), code);
    }

    /// Garde structurelle des baisses : une ligne de choix exact (qui peut baisser une protection de Defender ou un
    /// réglage du pare-feu), une exclusion, un programme permis ou une note « c'est moi » ne s'écrit que depuis les
    /// Options de défense, où la personne l'a choisie elle-même (et le pare-feu Public recoupé à la sortie du mode
    /// Wi-Fi public, à sa question) ; ni le bilan, ni une correction, ni « Tout remettre » (qui n'a que
    /// `ligne_rallumer`) n'en fabriquent. Hors des tests, les seuls fichiers qui nomment ces fonctions ou ces verbes
    /// sont leur définition et l'écran des Options ; les constructeurs des Options (`ligne_choix`, `ligne_exclure`…)
    /// ne servent que dans ses fichiers, et leurs entrées seulement à la ligne de commande (`--choisir`,
    /// `--exclure`, `--permettre`, `--noter`, `--remettre`). Un acte nommé pour être rangé ou lu (motif `(..)`, `if let`, bras
    /// `Acte::X(a, b) =>`) ne fabrique rien et ne compte pas.
    #[test]
    fn les_baisses_ne_viennent_que_des_options() {
        const PERMIS: &[&str] = &[
            "machine/windows/gestes.rs",
            "options_defense.rs",
            "options_defense/ecran.rs",
        ];
        const OPTIONS: &[&str] = &["options_defense.rs", "options_defense/ecran.rs"];
        // Le pare-feu (D5) : l'écran des Options a son module ; la sortie du mode Wi-Fi public recoupe le pare-feu
        // Public, à la question explicite, par la seule ligne de baisse d'un profil.
        const PARE_FEU: &[&str] = &[
            "machine/windows/gestes.rs",
            "options_defense.rs",
            "options_defense/ecran.rs",
            "options_defense/ecran/pare_feu.rs",
        ];
        const PARE_FEU_ET_WIFI: &[&str] = &[
            "machine/windows/gestes.rs",
            "options_defense.rs",
            "options_defense/ecran.rs",
            "options_defense/ecran/pare_feu.rs",
            "reseau/wifi_public/mod.rs",
        ];
        // La sortie du mode Wi-Fi public (D0) : la remise du profil Public et de la catégorie du réseau.
        const WIFI: &[&str] = &["machine/windows/gestes.rs", "reseau/wifi_public/windows.rs"];
        // Les remises de la persistance (D6d) : la ligne de commande des Options, et le processus élevé qui les
        // fait, où la ligne ne sert qu'à nommer la note d'« avant ».
        const PERSISTANCE: &[&str] = &[
            "machine/windows/gestes.rs",
            "options_defense.rs",
            "machine/windows/taches_ecriture.rs",
            "machine/windows/demarrage_ecriture.rs",
            "machine/windows/wmi_ecriture.rs",
        ];
        // La coupure d'un pare-feu Linux (D7c) : les Options, la grammaire des gestes, l'enfant (qui la compare à
        // sa note, sans rien envoyer) et ses essais (`defense_eleve/tests/`, déclarés dans `mod tests`).
        const COUPER_LINUX: &[&str] = &[
            "options_defense/linux.rs",
            "machine/gestes_unix.rs",
            "machine/defense_eleve.rs",
            "machine/defense_eleve/pare_feu.rs",
            "machine/defense_eleve/tests/d7c.rs",
        ];
        // Un fichier qui n'est tout entier qu'un module d'essais (déclaré sous `#[cfg(test)]` par son parent, ce que
        // l'essai vérifie) : ses lignes ne partent jamais dans le programme.
        const ESSAIS_SEULS: &[(&str, &str, &str)] = &[(
            "modele/corpus.rs",
            "modele/mod.rs",
            "#[cfg(test)]\npub(crate) mod corpus;\n",
        )];
        // Chaque mot, et les seuls fichiers où il peut paraître.
        const MOTS: &[(&str, &[&str])] = &[
            ("ligne_baisse_defender(", PERMIS),
            ("ligne_baisse_asr(", PERMIS),
            ("DEFENDER_CHOIX", PERMIS),
            ("DEFENDER_ASR_CHOIX", PERMIS),
            ("defender-choix ", PERMIS),
            ("defender-asr-choix ", PERMIS),
            ("Acte::DefenderChoix(", PERMIS),
            ("Acte::DefenderAsrChoix(", PERMIS),
            ("ligne_ajout_exclusion(", PERMIS),
            ("ligne_autoriser_dossiers(", PERMIS),
            ("DEFENDER_EXCLUSION_AJOUTER", PERMIS),
            ("DEFENDER_DOSSIERS_AUTORISER", PERMIS),
            ("CHOIX_NOTER", PERMIS),
            ("defender-exclusion-ajouter ", PERMIS),
            ("defender-dossiers-autoriser ", PERMIS),
            ("choix-noter ", PERMIS),
            ("Acte::DefenderExclusionAjouter(", PERMIS),
            ("Acte::DefenderDossiersAutoriser(", PERMIS),
            ("Acte::ChoixNoter(", PERMIS),
            ("ligne_baisse_pare_feu(", PARE_FEU_ET_WIFI),
            ("ligne_regle_etat(", PARE_FEU),
            ("PARE_FEU_PROFIL", PERMIS),
            ("PARE_FEU_REGLE_ETAT", PERMIS),
            ("pare-feu-profil ", PERMIS),
            ("pare-feu-regle-etat ", PERMIS),
            ("Acte::PareFeuProfil(", PERMIS),
            ("Acte::PareFeuRegleEtat(", PERMIS),
            ("ligne_choix(", &["options_defense.rs"]),
            ("ligne_exclure(", &["options_defense.rs"]),
            ("ligne_exclusion(", OPTIONS),
            ("ligne_permettre(", OPTIONS),
            ("options_defense::choisir(", &["main.rs"]),
            ("options_defense::exclure(", &["main.rs"]),
            ("options_defense::permettre(", &["main.rs"]),
            ("options_defense::noter(", &["main.rs"]),
            // Défense D6b : la remise d'un réglage du registre ou d'un chemin de service noté, une baisse.
            ("ligne_reglage_remettre(", PERMIS),
            ("REGLAGE_REMETTRE", PERMIS),
            ("reglage-remettre ", PERMIS),
            ("Acte::ReglageRemettre(", PERMIS),
            ("ligne_service_chemin_remettre(", PERMIS),
            ("SERVICE_CHEMIN_REMETTRE", PERMIS),
            ("service-chemin-remettre ", PERMIS),
            ("Acte::ServiceCheminRemettre(", PERMIS),
            // Défense D6c : la remise des droits d'avant d'un fichier SSH ou de la copie d'avant de sshd_config.
            ("ligne_ssh_droits_remettre(", PERMIS),
            ("ligne_sshd_reglage_remettre(", PERMIS),
            ("SSH_CLES_ADMIN_REMETTRE", PERMIS),
            ("SSH_CLE_REMETTRE", PERMIS),
            ("SSHD_REGLAGE_REMETTRE", PERMIS),
            ("ssh-cles-admin-remettre", PERMIS),
            ("ssh-cle-remettre ", PERMIS),
            ("sshd-reglage-remettre ", PERMIS),
            ("Acte::SshDroitsRemettre(", PERMIS),
            ("Acte::SshdReglageRemettre(", PERMIS),
            ("ligne_remettre(", &["options_defense.rs"]),
            ("options_defense::remettre(", &["main.rs"]),
            // Défense D8 (W1) : le profil Public moins bloqué et un réseau remis en Privé, que le processus élevé juge
            // comme des baisses (`Acte::baisse_par_type`) ; seule la sortie du mode Wi-Fi public les fabrique.
            ("ligne_pare_feu_public(", WIFI),
            ("ligne_reseau_categorie(", WIFI),
            ("PARE_FEU_PUBLIC", WIFI),
            ("RESEAU_CATEGORIE", WIFI),
            ("pare-feu-public ", WIFI),
            ("reseau-categorie ", WIFI),
            ("Acte::PareFeuPublic(", WIFI),
            ("Acte::ReseauCategorie(", WIFI),
            // Défense D8 (W2) : la remise d'un lancement jugé suspect (D6d), une baisse elle aussi : « --remettre
            // demarrage: » des Options, et le processus élevé qui la fait (le nom de sa note vient de la ligne).
            ("RUN_REMETTRE", PERSISTANCE),
            ("TACHE_REACTIVER", PERSISTANCE),
            ("DEMARRAGE_REMETTRE", PERSISTANCE),
            ("WMI_ABONNEMENT_REMETTRE", PERSISTANCE),
            ("run-remettre ", PERSISTANCE),
            ("tache-reactiver ", PERSISTANCE),
            ("demarrage-remettre ", PERSISTANCE),
            ("wmi-abonnement-remettre ", PERSISTANCE),
            ("ligne_demarrage_remettre(", PERSISTANCE),
            ("Acte::TacheReactiver(", PERSISTANCE),
            ("Acte::DemarrageRemettre(", PERSISTANCE),
            ("Acte::WmiAbonnementRemettre(", PERSISTANCE),
            // Défense D8 (L1) : la coupure d'un pare-feu Linux (D7c), une baisse que seules les Options fabriquent ;
            // la grammaire la lit, l'enfant la juge et la remet, ses essais la forgent.
            ("ligne_couper(", &["options_defense/linux.rs"]),
            ("Defense::CouperPareFeu(", COUPER_LINUX),
        ];
        let racine = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for (fichier, parent, declaration) in ESSAIS_SEULS {
            let texte = std::fs::read_to_string(racine.join(parent)).unwrap();
            assert!(
                texte.contains(declaration),
                "{fichier} n'est plus déclaré sous #[cfg(test)] dans {parent} : il n'est plus exempté"
            );
        }
        // Tout le programme : src/, et les crates base/src/, lecteurs/src/ et texte/src/ (aucun de leurs fichiers n'est permis).
        let mut a_voir: Vec<_> = crate::essais::sources_du_programme()
            .into_iter()
            .map(|(dossier, prefixe)| (dossier.clone(), dossier, prefixe))
            .collect();
        let mut trouves = std::collections::BTreeMap::new();
        let mut lus = 0;
        let mut vus = std::collections::BTreeSet::new();
        while let Some((d, depart, prefixe)) = a_voir.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    a_voir.push((p, depart.clone(), prefixe));
                    continue;
                }
                if p.extension().is_none_or(|x| x != "rs") {
                    continue;
                }
                lus += 1;
                let relatif = p.strip_prefix(&depart).unwrap().to_string_lossy().replace('\\', "/");
                let nom = format!("{prefixe}{relatif}");
                if ESSAIS_SEULS.iter().any(|(f, ..)| *f == nom) {
                    continue;
                }
                let code = hors_essais(&std::fs::read_to_string(&p).unwrap());
                for l in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
                    for (mot, permis) in MOTS {
                        if l.contains(mot) && !motif(l, mot) {
                            vus.insert(*mot);
                            if !permis.contains(&nom.as_str()) {
                                *trouves.entry(format!("{nom} : {mot}")).or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(lus > 100, "la lecture des sources ne trouve plus rien ({lus})");
        // Un mot qui ne paraît plus nulle part ne garde plus rien : renommé, il faut le suivre ici.
        for (mot, _) in MOTS {
            assert!(
                vus.contains(mot),
                "« {mot} » ne paraît plus dans les sources : la garde ne le voit plus"
            );
        }
        assert!(
            trouves.is_empty(),
            "lignes de baisse fabriquées hors des Options de défense : {trouves:?}"
        );
    }

    /// Un acte déjà là se nomme pour être rangé ou lu (pas de baisse, rien d'écrit) : seul ce qui le fabrique compte.
    /// Motif : `Acte::X(..)`, `Acte::X(_)`, `if let … Acte::X(…) =` (à gauche du `=`), ou un bras `Acte::X(a, b) =>` (la flèche après
    /// lui, pas avant : `y => Acte::X(a).ligne()` le fabrique).
    fn motif(ligne: &str, mot: &str) -> bool {
        // Un geste de défense Linux (`Defense::X(..)`) se lit comme un acte de Windows.
        if !mot.starts_with("Acte::") && !mot.starts_with("Defense::") {
            return false;
        }
        ligne.match_indices(mot).all(|(i, _)| {
            let (avant, apres) = (&ligne[..i], &ligne[i + mot.len()..]);
            apres.starts_with("..)")
                || apres.starts_with("_)")
                // Le motif d'un `if let`, avant son `=` : après lui, l'acte serait fabriqué.
                || (ligne.trim_start().starts_with("if let ") && !avant.contains('=') && apres.contains(" = "))
                || (apres.contains("=>") && !avant.contains("=>"))
        })
    }

    #[test]
    fn un_motif_d_acte_ne_fabrique_rien() {
        let m = "Acte::ChoixNoter(";
        assert!(motif("        | Acte::ChoixNoter(..)", m));
        assert!(motif("    if let Acte::ChoixNoter(_) = acte {", m));
        assert!(motif("        Acte::ChoixNoter(id) => {", m));
        assert!(motif("    if let Element::Acte(gestes::Acte::ChoixNoter(x)) = e {", m));
        assert!(!motif("        x => Acte::ChoixNoter(id).ligne(),", m));
        assert!(!motif("    let l = Acte::ChoixNoter(id).ligne();", m));
        assert!(!motif("    Acte::ChoixNoter(id).ligne()", m));
        // Dans un `if let`, seulement à gauche du `=` : à droite, il est fabriqué.
        assert!(!motif("    if let Some(l) = Some(Acte::ChoixNoter(id).ligne()) {", m));
        assert!(!motif("    if let Some(l) = Acte::ChoixNoter(id).ligne().get(..) {", m));
        let d = "Defense::CouperPareFeu(";
        assert!(motif(
            "            Defense::CouperPareFeu(_) => \"couper-pare-feu\",",
            d
        ));
        assert!(motif(
            "    Demande::Geste(GesteUnix::Defense(gestes_unix::Defense::CouperPareFeu(_), _))",
            d
        ));
        assert!(!motif(
            "    GesteUnix::Defense(Defense::CouperPareFeu(p), p.note()).ligne()",
            d
        ));
        // Un mot qui n'est pas un acte n'est jamais un motif.
        assert!(!motif("    ligne_noter(id) => 1", "ligne_noter("));
    }

    /// Un fichier énorme est haché sur son début seulement, et vite.
    #[test]
    fn empreinte_bornee_pour_un_gros_fichier() {
        let d = jetable("gros");
        std::fs::File::create(d.join("gros.bin"))
            .unwrap()
            .set_len(4 << 30)
            .unwrap();
        let debut = std::time::Instant::now();
        let e = empreinte_dossier(&d);
        assert_eq!(e.fichiers.len(), 1);
        assert!(e.bornee);
        assert!(debut.elapsed() < std::time::Duration::from_secs(20));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn une_fin_non_lue_ne_prouve_pas_l_egalite() {
        use std::io::{Seek, SeekFrom, Write};
        let d = jetable("fin");
        let mut f = std::fs::File::create(d.join("fin.bin")).unwrap();
        f.set_len(65 << 20).unwrap();
        let avant = empreinte_dossier(&d);
        f.seek(SeekFrom::End(-1)).unwrap();
        f.write_all(b"x").unwrap();
        let apres = empreinte_dossier(&d);
        assert!(avant.bornee && apres.bornee);
        assert_eq!(ecarts(&avant, &apres), []);
        // Une fin de fichier inconnue ne masque pas une écriture certaine à côté.
        std::fs::write(d.join("ajout"), b"x").unwrap();
        let ajout = empreinte_dossier(&d);
        assert_eq!(ecarts(&apres, &ajout), [("ajout".to_string(), Changement::Ajoute)]);
        assert_eq!(ecarts(&ajout, &apres), [("ajout".to_string(), Changement::Retire)]);
        drop(f);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn une_racine_inaccessible_ou_absente_n_est_pas_un_dossier_vide() {
        let d = jetable("racine");
        let p = d.join("dossier");
        assert!(empreinte_dossier(&p).absent);
        std::fs::write(&p, b"obstacle").unwrap();
        let e = empreinte_dossier(&p);
        assert!(!e.absent && e.bornee);
        #[cfg(unix)]
        {
            let e = empreinte_dossier(&p.join("dessous"));
            assert!(!e.absent && e.bornee);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn deux_refus_de_lecture_ne_valent_pas_deux_lectures_identiques() {
        use std::os::unix::fs::PermissionsExt;
        let d = jetable("illisible");
        let p = d.join("fichier");
        std::fs::write(&p, b"prive").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let refus = std::fs::File::open(&p).is_err();
        let a = empreinte_dossier(&d);
        let b = empreinte_dossier(&d);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        if !refus {
            let _ = std::fs::remove_dir_all(&d);
            return crate::essais::saute("le compte peut lire même sans droit de lecture");
        }
        assert!(a.bornee && b.bornee);
        assert_eq!(ecarts(&a, &b), []);
        let lu = empreinte_dossier(&d);
        assert!(!lu.bornee && lu.fichiers.len() == 1);
        assert!(ecarts(&a, &lu).is_empty() && ecarts(&lu, &a).is_empty());
        std::fs::write(d.join("autre"), b"autre").unwrap();
        assert_eq!(
            ecarts(&a, &empreinte_dossier(&d)),
            [("autre".to_string(), Changement::Ajoute)]
        );
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o000)).unwrap();
        let racine = empreinte_dossier(&d);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(racine.bornee && !racine.absent);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn les_chemins_unix_distincts_ne_s_ecrasent_pas() {
        let d = jetable("chemins");
        std::fs::create_dir(d.join("a")).unwrap();
        std::fs::write(d.join("a/b"), b"1").unwrap();
        std::fs::write(d.join(r"a\b"), b"2").unwrap();
        let a = empreinte_dossier(&d);
        assert_eq!(a.fichiers.len(), 2);
        std::fs::write(d.join(r"a\b"), b"3").unwrap();
        assert_eq!(ecarts(&a, &empreinte_dossier(&d)).len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }
}
