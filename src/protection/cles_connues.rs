//! Les clés VANGUARD que cet ordinateur connaît. Le témoin `vanguard.cle` dit qu'un volume est fait comme une clé,
//! pas que c'est la sienne : n'importe quelle clé reçue ou image disque ouverte le porte si quelqu'un l'y a posé, et
//! Vanguard lancé depuis sa copie locale (surveillance, entretien, raccourci) y écrirait la base des appareils, le
//! rapport et le diagnostic, et en lirait un carnet qui décide de « Nouvel appareil ». D'où une identité : au
//! déploiement, outils/deployer.sh tire une fois un jeton (`vanguard.jeton`, 32 caractères hexadécimaux) à la racine
//! de la clé et le recopie sur la partition des journaux ; cet ordinateur garde les jetons qu'il reconnaît dans
//! `cles-connues.json` (dossier de Vanguard). Une clé y entre quand Vanguard est lancé depuis elle (la personne l'a
//! branchée et lancée) ou quand son manifeste est écrit (déploiement, chez le propriétaire). Un volume au témoin
//! sans jeton connu n'est jamais lu ni écrit.
//!
//! Par jeton, l'ordinateur note aussi l'état du carnet des appareils tel que Vanguard l'y a écrit en dernier :
//! l'empreinte BLAKE3 du fichier et la présence de l'enveloppe de chiffrement. Un carnet qui a changé sans passer par
//! Vanguard (clé perdue puis revenue, copie remplacée) ou dont l'enveloppe a disparu n'est ni lu ni réécrit, et le
//! bilan le dit ; `vanguard manifeste --accepter` prend l'état actuel quand c'est voulu (copie restaurée). L'empreinte
//! n'est comparée que là où la clé est modifiable : c'est là que Vanguard l'écrit. Sur un ordinateur où la clé est en
//! lecture seule (celui d'un ami), chaque scan fait chez soi aurait sinon l'air d'une modification.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::machine::{Constat, alerte};
use crate::risk::Niveau;
use crate::ui::*;

/// Le jeton d'identité, à la racine de la clé et de sa partition des journaux.
pub const JETON: &str = "vanguard.jeton";
const FICHIER: &str = crate::sceau::CLES_CONNUES;
const FORMAT: &str = "vanguard-cles-connues";
const CAT: &str = "Clé USB";

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
struct CleConnue {
    /// « AAAA-MM-JJ HH:MM » de la reconnaissance.
    depuis: String,
    /// Empreinte BLAKE3 du carnet tel que Vanguard l'a écrit en dernier sur cette clé ; absente : pas de carnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    carnet: Option<String>,
    /// Le carnet y était protégé par une phrase (enveloppe présente).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    protege: bool,
}

#[derive(Serialize, Deserialize)]
struct Fichier {
    format: String,
    cles: BTreeMap<String, CleConnue>,
}

/// Pourquoi le carnet d'une clé connue n'est ni lu ni réécrit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refus {
    /// L'enveloppe de chiffrement a disparu : le carnet en clair qui la remplace n'est pas celui de Vanguard.
    ProtectionRetiree,
    /// Le carnet n'est plus celui que Vanguard a écrit en dernier ici.
    CarnetModifie,
    /// Impossible de vérifier le carnet ou la présence de son enveloppe.
    CarnetIllisible,
    /// La référence locale ne se lit pas ou n'est pas digne de confiance.
    RegistreIllisible,
}

// Le texte déjà montré par l'interface (`texte`), pour qu'une erreur standard dise la même chose.
impl std::fmt::Display for Refus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.texte())
    }
}

impl std::error::Error for Refus {}

impl Refus {
    pub(crate) fn texte(self) -> String {
        match self {
            Refus::ProtectionRetiree => tr!(
                "la protection du carnet de la clé a été retirée hors de Vanguard (enveloppe absente)",
                "the key record's protection was removed outside Vanguard (envelope missing)"
            ),
            Refus::CarnetIllisible => tr!(
                "le carnet de la clé ou son enveloppe ne peut pas être vérifié",
                "the key record or its envelope could not be checked"
            ),
            Refus::RegistreIllisible => tr!(
                "la liste des clés connues ne peut pas être vérifiée",
                "the list of known keys could not be checked"
            ),
            Refus::CarnetModifie => tr!(
                "le carnet de la clé a été modifié hors de Vanguard",
                "the key's record was changed outside Vanguard"
            ),
        }
        .to_string()
    }
}

/// Le jeton d'un volume, en minuscules ; rien s'il manque ou s'il n'a pas la forme attendue : il devient une clé du
/// fichier des clés connues, et un fichier posé par n'importe qui ne doit pas y mettre n'importe quoi.
pub(crate) fn jeton_de(racine: &Path) -> Option<String> {
    // Lu sur un volume qui n'est peut-être pas une clé : seulement un fichier ordinaire, et 64 octets au plus (un
    // fichier spécial bloquerait le menu à chaque affichage, un fichier démesuré remplirait la mémoire).
    // Ouvert sans suivre de lien et sans attendre, jugé sur ce qui est ouvert (`socle::lire_ordinaire`).
    let octets = crate::socle::lire_ordinaire(&racine.join(JETON), 64).ok()?;
    jeton_valide(std::str::from_utf8(&octets).ok()?)
}

fn jeton_valide(texte: &str) -> Option<String> {
    let t = texte.trim();
    (t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit())).then(|| t.to_ascii_lowercase())
}

fn chemin(base: &Path) -> PathBuf {
    base.join(FICHIER)
}

/// Lire, changer, réécrire le fichier des clés connues : sans verrou, deux notes en même temps (deux fils, ou les
/// tests en parallèle) en perdaient une, et la clé perdue n'était plus reconnue. Les lectures le prennent aussi : sous
/// Windows, remplacer un fichier qu'un autre fil est en train de lire échoue.
static VERROU: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn verrou() -> std::sync::MutexGuard<'static, ()> {
    VERROU.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Une simple consultation ne déplace plus le fichier. La mise de côté se fait avant son remplacement, avec
/// les octets exacts de la lecture que le sceau devra retrouver sous verrou.
fn lire_verrouille(base: &Path) -> Result<BTreeMap<String, CleConnue>, Refus> {
    let _garde = verrou();
    cles_lues(base, &crate::sceau::lire_dans(base, FICHIER))
}

fn cles_lues(base: &Path, lecture: &crate::sceau::Lecture) -> Result<BTreeMap<String, CleConnue>, Refus> {
    use crate::sceau::Lecture;
    let octets = match lecture {
        Lecture::Intact(o) => o,
        Lecture::Adopte(o) if crate::sceau::repris_dans(base, FICHIER) => o,
        Lecture::Absent => return Ok(BTreeMap::new()),
        _ => return Err(Refus::RegistreIllisible),
    };
    let texte = std::str::from_utf8(octets).map_err(|_| Refus::RegistreIllisible)?;
    let f =
        serde_json::from_str::<Fichier>(texte.trim_start_matches('\u{feff}')).map_err(|_| Refus::RegistreIllisible)?;
    if f.format != FORMAT {
        return Err(Refus::RegistreIllisible);
    }
    Ok(f.cles)
}

/// Ne jamais écraser une autre sauvegarde, même dans la même seconde. En cas d'échec l'original reste en place.
fn sauvegarder(copie: &Path, octets: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.write(true).create_new(true).open(copie)?;
    f.write_all(octets)?;
    f.sync_all()?;
    drop(f);
    if crate::socle::lire_ordinaire(copie, u64::try_from(octets.len()).map_err(std::io::Error::other)?)? != octets {
        return Err(std::io::Error::other(tr!(
            "copie de secours différente",
            "backup differs"
        )));
    }
    Ok(())
}

fn ecrire_dans(base: &Path, cles: BTreeMap<String, CleConnue>, avant: &crate::sceau::Lecture) -> std::io::Result<()> {
    let f = Fichier {
        format: FORMAT.into(),
        cles,
    };
    let texte = serde_json::to_vec_pretty(&f).map_err(std::io::Error::other)?;
    crate::sceau::ecrire_si_inchange(base, FICHIER, &texte, Some(avant))
}

/// Les jetons que cet ordinateur reconnaît.
pub(crate) fn jetons() -> BTreeSet<String> {
    // Sans liste fiable, aucun volume n'est reconnu.
    lire_verrouille(&crate::socle::dossier_local())
        .unwrap_or_default()
        .into_keys()
        .collect()
}

/// Parmi `volumes` (ceux qui portent le témoin), la clé connue : deux clés connues branchées, la première dans l'ordre
/// des chemins (« /run/media/alice/VANGUARD » avant « …/VANGUARD1 »), la même à chaque lancement, l'autre n'est pas
/// regardée ; deux volumes à son jeton, aucun : une copie de la clé (identifiant de volume compris) ne doit rien lire
/// ni recevoir selon l'ordre des chemins (campagne d'attaque n° 4, C-B2). Seul le jeton de la première est cherché en
/// double : celui d'une seconde clé connue, qu'elle ne remplace pas, ne change rien à ce qui est choisi.
pub(crate) fn seule_connue(volumes: Vec<PathBuf>, jetons: &BTreeSet<String>) -> Option<PathBuf> {
    premiere_connue(volumes, jetons).and_then(|(cle, en_double)| (!en_double).then_some(cle))
}

/// Parmi `volumes`, une clé connue a-t-elle une copie à son jeton (la règle de `seule_connue`) ? Le dire autrement
/// qu'un volume inconnu : redéployer n'y changerait rien, c'est l'une des deux à débrancher.
pub(crate) fn en_double(volumes: Vec<PathBuf>, jetons: &BTreeSet<String>) -> bool {
    premiere_connue(volumes, jetons).is_some_and(|(_, en_double)| en_double)
}

/// La première clé connue dans l'ordre des chemins, et si un autre volume porte son jeton.
fn premiere_connue(volumes: Vec<PathBuf>, jetons: &BTreeSet<String>) -> Option<(PathBuf, bool)> {
    premiere_parmi_lus(volumes.into_iter().map(|d| (jeton_de(&d), d)).collect(), jetons)
}

/// `seule_connue` sur des jetons déjà lus (`jeton_de`) : le journal sous Windows les lit dans des fils bornés dans le
/// temps, un lecteur réseau qui cesse de répondre ne doit pas figer le programme ici.
#[cfg(any(windows, test))]
pub(crate) fn seule_parmi_lus(lus: Vec<(Option<String>, PathBuf)>, jetons: &BTreeSet<String>) -> Option<PathBuf> {
    premiere_parmi_lus(lus, jetons).and_then(|(cle, en_double)| (!en_double).then_some(cle))
}

fn premiere_parmi_lus(mut lus: Vec<(Option<String>, PathBuf)>, jetons: &BTreeSet<String>) -> Option<(PathBuf, bool)> {
    lus.sort_by(|a, b| a.1.cmp(&b.1));
    let mut cles = lus
        .into_iter()
        .filter_map(|(j, d)| j.filter(|j| jetons.contains(j)).map(|j| (d, j)));
    let (cle, jeton) = cles.next()?;
    let en_double = cles.any(|(_, j)| j == jeton);
    Some((cle, en_double))
}

/// Au-delà, ce n'est pas un carnet des appareils.
const CARNET_MAX: u64 = 256 << 20;

/// Une enveloppe inaccessible ou remplacée par un lien n'autorise pas à prendre le carnet en clair.
fn protection(donnees: &Path) -> Result<bool, Refus> {
    match std::fs::symlink_metadata(donnees.join(crate::chiffrement::ENVELOPPE)) {
        Ok(m) if m.is_file() => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(Refus::CarnetIllisible),
    }
}

/// Seule une absence à l'ouverture vaut « pas de carnet ». Un fichier illisible, tronqué ou trop gros est refusé.
fn empreinte_du_carnet(donnees: &Path, protege: bool) -> Result<Option<String>, Refus> {
    let fichier = if protege {
        crate::chiffrement::CARNET_CHIFFRE
    } else {
        "appareils.json"
    };
    let (mut f, meta) = match crate::socle::ouvrir_ordinaire(&donnees.join(fichier), CARNET_MAX) {
        Ok(lu) => lu,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Refus::CarnetIllisible),
    };
    let mut h = blake3::Hasher::new();
    crate::socle::parcourir_ordinaire(&mut f, meta.len(), |bloc| {
        h.update(bloc);
        Ok(())
    })
    .map_err(|_| Refus::CarnetIllisible)?;
    Ok(Some(h.finalize().to_hex().to_string()))
}

fn noter_dans(base: &Path, racine: &Path) -> bool {
    inscrire(base, racine, true, sauvegarder)
}

/// Le lancement seul ne remplace jamais une référence existante. Une autre instance qui écrit entre la lecture
/// et la pose fait refuser cette inscription par le sceau, sans perdre celle de l'autre.
fn inscrire(
    base: &Path,
    racine: &Path,
    remplacer: bool,
    sauver: impl FnOnce(&Path, &[u8]) -> std::io::Result<()>,
) -> bool {
    use crate::sceau::Lecture;
    let _garde = verrou();
    let Some(jeton) = jeton_de(racine) else {
        return false;
    };
    let avant = crate::sceau::lire_dans(base, FICHIER);
    let lues = cles_lues(base, &avant);
    if !remplacer && lues.as_ref().is_ok_and(|cles| cles.contains_key(&jeton)) {
        return true;
    }
    let donnees = racine.join("donnees");
    let Ok(protege) = protection(&donnees) else {
        return false;
    };
    let Ok(carnet) = empreinte_du_carnet(&donnees, protege) else {
        return false;
    };
    if !crate::socle::ecriture_sure(base) {
        return false;
    }
    let mut cles = if let Ok(cles) = lues {
        cles
    } else {
        match &avant {
            Lecture::Illisible(_) => return false,
            Lecture::Intact(o) | Lecture::Adopte(o) | Lecture::Falsifie(Some(o)) => {
                let date = chrono::Local::now().format("%Y%m%d-%H%M%S-%f");
                let copie = chemin(base).with_extension(format!("illisible-{date}.json"));
                if sauver(&copie, o).is_err() {
                    return false;
                }
            }
            Lecture::Absent | Lecture::Inconnu | Lecture::Falsifie(None) => {}
        }
        BTreeMap::new()
    };
    // Raccourci : le verrou du registre ne couvre pas le support amovible. Recontrôler son identité et son
    // mode juste avant la pose. Un changement ultérieur du carnet sera détecté à la prochaine comparaison.
    if jeton_de(racine).as_ref() != Some(&jeton) || protection(&donnees) != Ok(protege) {
        return false;
    }
    let entree = cles.entry(jeton).or_insert_with(|| CleConnue {
        depuis: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
        ..CleConnue::default()
    });
    entree.carnet = carnet;
    entree.protege = protege;
    ecrire_dans(base, cles, &avant).is_ok()
}

/// La clé que Vanguard vient d'écrire ou que la personne vient de brancher et de lancer : son état est la référence.
pub(crate) fn noter(racine: &Path) -> bool {
    noter_dans(&crate::socle::dossier_local(), racine)
}

/// Une clé déjà connue garde sa référence ; une nouvelle entre avec son état du moment (la confiance d'aujourd'hui :
/// la personne l'a branchée et lancée, ou la déploie).
fn reconnaitre_dans(base: &Path, racine: &Path) -> bool {
    inscrire(base, racine, false, sauvegarder)
}

/// Au lancement : la clé d'où tourne le programme entre dans les clés connues. Avant toute lecture du carnet et
/// avant le premier mot du journal des erreurs, qui cherche la partition des journaux au jeton de cette clé.
pub fn reconnaitre_la_cle_du_programme() {
    if cfg!(test) {
        return;
    }
    if let Some(cle) = crate::reseau::cle_du_programme() {
        reconnaitre_dans(&crate::socle::dossier_local(), &cle);
    }
}

/// Le carnet de la clé `racine` peut-il être lu et réécrit ? `modifiable` : la clé s'écrit ici, l'empreinte compte.
fn verdict_dans(base: &Path, racine: &Path, modifiable: bool) -> Result<(), Refus> {
    // Sans jeton (clé d'avant le jeton, lancée depuis elle) ou pas encore notée : rien à comparer.
    let Some(jeton) = jeton_de(racine) else {
        return Ok(());
    };
    let Some(connue) = lire_verrouille(base)?.remove(&jeton) else {
        return Ok(());
    };
    let donnees = racine.join("donnees");
    let protege = protection(&donnees)?;
    if connue.protege && !protege {
        return Err(Refus::ProtectionRetiree);
    }
    if modifiable && connue.carnet != empreinte_du_carnet(&donnees, protege)? {
        return Err(Refus::CarnetModifie);
    }
    Ok(())
}

pub(crate) fn verdict(racine: &Path, modifiable: bool) -> Result<(), Refus> {
    verdict_dans(&crate::socle::dossier_local(), racine, modifiable)
}

/// « vanguard manifeste --accepter » : l'état actuel du carnet de la clé branchée devient la référence.
pub(crate) fn accepter() {
    let Some(cle) = crate::reseau::cle_usb() else {
        trp!("  Clé VANGUARD non branchée.", "  VANGUARD key not plugged in.");
        return;
    };
    if jeton_de(&cle).is_none() {
        trp!(
            "  Cette clé n'a pas de jeton (vanguard.jeton) : rien à accepter. Remettez-la à jour chez vous (outils/deployer.sh).",
            "  This key has no token (vanguard.jeton): nothing to accept. Update it at home (outils/deployer.sh)."
        );
        return;
    }
    if noter(&cle) {
        trp!(
            "  {VERT}✔{RESET} Carnet de la clé accepté tel qu'il est : il est de nouveau lu et réécrit.",
            "  {VERT}✔{RESET} Key record accepted as it is: it is read and written again."
        );
    } else {
        trp!(
            "  ✖ Carnet non accepté. Vérifiez la clé et le registre local, puis réessayez.",
            "  ✖ Record not accepted. Check the key and the local registry, then retry."
        );
    }
}

/// Au bilan : la clé reconnue dont le carnet est refusé (niveau élevé), ou un volume au témoin sans jeton connu,
/// ignoré (information au premier usage : une clé à soi pas encore redéployée a le même air ; moyen dès que cet
/// ordinateur a déployé des clés, voir `constat_inconnue`).
pub fn constats() -> Vec<Constat> {
    // Pendant les tests, jamais la vraie clé branchée sur l'ordinateur de développement.
    if cfg!(test) {
        return Vec::new();
    }
    match crate::reseau::cle_usb() {
        Some(cle) => match verdict(&cle, crate::reseau::modifiable(&cle)) {
            Ok(()) => Vec::new(),
            Err(refus) => vec![constat_refus(refus)],
        },
        None if crate::reseau::cle_en_double() => vec![constat_en_double()],
        None if crate::reseau::volume_inconnu() => {
            let base = crate::socle::dossier_local();
            if let Err(refus) = lire_verrouille(&base) {
                return vec![constat_refus(refus)];
            }
            vec![constat_inconnue(crate::protection::manifeste::a_des_references(&base))]
        }
        None => Vec::new(),
    }
}

fn constat_refus(refus: Refus) -> Constat {
    let pourquoi = refus.texte();
    // Une lecture manquée ne prouve pas une modification et ne se résout pas en acceptant l'inconnu.
    let objet = match refus {
        Refus::ProtectionRetiree => "protection-retiree",
        Refus::CarnetModifie => "carnet-modifie",
        Refus::CarnetIllisible | Refus::RegistreIllisible => {
            return Constat {
                verifie: false,
                ..alerte(
                    CAT,
                    Niveau::Moyen,
                    trf!(
                        "Clé VANGUARD, {pourquoi}. Carnet inutilisé. Vérifiez les fichiers et leurs droits avant de réessayer.",
                        "VANGUARD key, {pourquoi}. Record unused. Check the files and permissions before trying again."
                    ),
                )
            };
        }
    };
    alerte(
        CAT,
        Niveau::Eleve,
        trf!(
            "Clé VANGUARD : {pourquoi}. Son carnet n'est ni lu ni réécrit, et le rapport reste sur cet ordinateur : un carnet préparé ferait passer un intrus pour un habitué du réseau.",
            "VANGUARD key: {pourquoi}. Its record is neither read nor rewritten, and the report stays on this computer: a prepared record would make an intruder look like a regular of the network."
        ),
    )
    .avec_objet(crate::modele::Objet::de("refus", objet))
    .manuel(
        tr!(
            "Si c'est voulu (copie restaurée, protection retirée ailleurs) : vanguard manifeste --accepter ; sinon, regardez ce qui a touché la clé avant de vous en resservir",
            "If intended (restored copy, protection removed elsewhere): vanguard manifeste --accepter; otherwise, find out what touched the key before using it again"
        ),
        &[],
    )
}

/// Deux volumes portent le même jeton. Rien ne prouve qu'ils ont le même identifiant de volume.
/// Aucun carnet n'est lu ou modifié. Ce constat non vérifié ne retire aucun point à la note.
fn constat_en_double() -> Constat {
    Constat {
        verifie: false,
        ..alerte(
            CAT,
            Niveau::Moyen,
            tr!(
                "Deux volumes branchés portent le même jeton VANGUARD. Impossible de les distinguer. Aucun carnet n'est lu ou modifié.",
                "Two connected volumes have the same VANGUARD token. They cannot be told apart. Neither record is read or changed."
            ),
        )
        .manuel(
            tr!(
                "Débranchez celle qui n'est pas votre clé ; ne lancez rien depuis elle",
                "Unplug the one that is not your key; do not run anything from it"
            ),
            &[],
        )
    }
}

/// Un volume au témoin sans jeton connu. Là où des clés ont déjà été déployées (`deja_deployees` : une référence
/// de manifeste existe), changer le jeton (un simple fichier texte) et le numéro de série d'une clé qui a voyagé
/// suffisait à la faire passer pour un volume étranger, en simple information : rien n'a été comparé, c'est un
/// avertissement moyen. Sans aucune clé déployée ici, c'est le premier usage : information.
/// Raccourci : non vérifié, donc sans point retiré (`audit::score`) : une clé étrangère n'est pas un problème prouvé
/// de cet ordinateur. À revoir si une clé inconnue devait un jour se lancer d'ici (lot « Clés »).
fn constat_inconnue(deja_deployees: bool) -> Constat {
    if deja_deployees {
        return Constat {
            verifie: false,
            ..alerte(
                CAT,
                Niveau::Moyen,
                tr!(
                    "Un volume branché porte le témoin d'une clé VANGUARD sans jeton connu de cet ordinateur : autre clé que celles déployées ici, ou clé dont le jeton et l'identifiant de volume ont été changés. Rien n'a été comparé ni lu : ne lancez rien depuis elle avant de l'avoir redéployée.",
                    "A plugged-in volume carries a VANGUARD key marker without a token known to this computer: a key other than those deployed here, or a key whose token and volume identifier were changed. Nothing was compared or read: do not run anything from it before redeploying it."
                ),
            )
            .manuel(
                tr!(
                    "Redéployez-la avec outils/deployer.sh",
                    "Redeploy it with outils/deployer.sh"
                ),
                &[],
            )
        };
    }
    alerte(
        CAT,
        Niveau::Info,
        tr!(
            "Un volume branché porte le témoin d'une clé VANGUARD sans être connu de cet ordinateur : il est ignoré, rien n'y est lu ni écrit.",
            "A plugged-in volume carries a VANGUARD key marker without being known to this computer: it is ignored, nothing is read from or written to it."
        ),
    )
    .manuel(
        tr!(
            "Si c'est votre clé : lancez Vanguard depuis elle une fois, ou remettez-la à jour chez vous (outils/deployer.sh)",
            "If it is your key: run Vanguard from it once, or update it at home (outils/deployer.sh)"
        ),
        &[],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const JETON_A: &str = "0123456789abcdef0123456789abcdef";
    const JETON_B: &str = "fedcba9876543210fedcba9876543210";

    /// Un volume au témoin sans jeton connu : information au premier usage, moyen dès qu'une clé a été déployée ici
    /// (jeton et numéro de série changés ne ramènent plus une clé altérée à une information).
    #[test]
    fn volume_inconnu_la_ou_des_cles_sont_deployees() {
        let c = constat_inconnue(false);
        assert_eq!(c.probleme, Some(Niveau::Info));
        let c = constat_inconnue(true);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), false));
        assert!(
            c.message.contains("jeton") || c.message.contains("token"),
            "{}",
            c.message
        );
    }

    /// Une copie de la clé : moyen, pas vérifié, et pas le conseil de redéployer.
    #[test]
    fn cle_en_double() {
        let c = constat_en_double();
        assert!(!c.message.contains("identifiant de volume") && !c.message.contains("volume identifier"));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), false));
        let action = |c: &Constat| c.correctif.as_ref().map_or_default(|k| k.action.clone());
        let a = action(&c);
        assert!(a.contains("Débranchez") || a.contains("Unplug"), "{a}");
        // Le constat d'une clé inconnue, lui, conseille de redéployer : redéployer une copie ne la rendrait pas sûre.
        assert!(!a.contains("deployer.sh") && action(&constat_inconnue(true)).contains("deployer.sh"));
    }

    fn jetable(nom: &str) -> PathBuf {
        let d = crate::essais::temporaire().join(format!("vanguard-cles-connues-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn fausse_cle(nom: &str, jeton: Option<&str>) -> PathBuf {
        let cle = jetable(nom);
        std::fs::create_dir_all(cle.join("donnees")).unwrap();
        std::fs::write(cle.join(crate::reseau::TEMOIN_CLE), "").unwrap();
        if let Some(j) = jeton {
            std::fs::write(cle.join(JETON), format!("{j}\n")).unwrap();
        }
        cle
    }

    /// Huit clés notées en même temps dans le même fichier : les huit y sont (une note perdue, et la clé n'était
    /// plus reconnue ; un fichier temporaire partagé, et la note échouait).
    #[test]
    fn notes_simultanees_toutes_gardees() {
        let base = jetable("simultanees");
        let cles: Vec<PathBuf> = (0..8)
            .map(|i| fausse_cle(&format!("simultanee-{i}"), Some(&format!("{i:032x}"))))
            .collect();
        std::thread::scope(|s| {
            for c in &cles {
                let base = &base;
                s.spawn(move || assert!(noter_dans(base, c)));
            }
        });
        assert_eq!(lire_verrouille(&base).unwrap().len(), 8);
        for c in cles.iter().chain([&base]) {
            let _ = std::fs::remove_dir_all(c);
        }
    }

    #[test]
    fn jeton_bien_forme_seulement() {
        assert_eq!(
            jeton_valide(" 0123456789ABCDEF0123456789abcdef\n").as_deref(),
            Some(JETON_A)
        );
        assert!(jeton_valide("").is_none());
        assert!(jeton_valide("0123456789abcdef0123456789abcde").is_none());
        assert!(jeton_valide("0123456789abcdef0123456789abcdeg").is_none());
        assert!(jeton_valide("../../x").is_none());
    }

    /// Sur un volume quelconque, le jeton n'est lu que dans un petit fichier ordinaire : un dossier, un fichier
    /// démesuré ou (sous Unix) une file nommée ne bloquent ni ne remplissent rien.
    #[test]
    fn jeton_lu_seulement_dans_un_petit_fichier() {
        let racine = crate::socle::dossier_local().join("essai-jeton-borne");
        let _ = std::fs::remove_dir_all(&racine);
        std::fs::create_dir_all(&racine).unwrap();
        std::fs::write(racine.join(JETON), format!("{JETON_A}\n")).unwrap();
        assert_eq!(jeton_de(&racine).as_deref(), Some(JETON_A));
        std::fs::write(racine.join(JETON), format!("{JETON_A}{}", " ".repeat(10_000))).unwrap();
        assert!(jeton_de(&racine).is_none(), "au-delà de 64 octets, rien n'est pris");
        std::fs::remove_file(racine.join(JETON)).unwrap();
        std::fs::create_dir(racine.join(JETON)).unwrap();
        assert!(jeton_de(&racine).is_none());
        std::fs::remove_dir(racine.join(JETON)).unwrap();
        #[cfg(unix)]
        {
            crate::essais::tube_nomme(&racine.join(JETON)).unwrap();
            assert!(jeton_de(&racine).is_none(), "une file nommée ne bloque pas");
        }
        let _ = std::fs::remove_dir_all(&racine);
    }

    /// Un programme du compte inscrit d'avance le jeton d'une clé piégée dans cles-connues.json : le fichier n'est
    /// plus scellé, aucune clé n'y est connue (le jeton forgé non plus), et il est mis de côté.
    #[test]
    fn jeton_inscrit_d_avance_jamais_connu() {
        let base = jetable("forge");
        let a = fausse_cle("forge-a", Some(JETON_A));
        assert!(reconnaitre_dans(&base, &a));
        let mut texte = std::fs::read_to_string(chemin(&base)).unwrap();
        texte = texte.replacen(
            "\"cles\": {",
            &format!("\"cles\": {{\n    \"{JETON_B}\": {{\"depuis\": \"2026-01-01 10:00\"}},"),
            1,
        );
        std::fs::write(chemin(&base), texte).unwrap();
        assert_eq!(lire_verrouille(&base), Err(Refus::RegistreIllisible));
        // Le même jeton inscrit, puis sceaux.json effacé (son témoin resté) : accepté tel quel, jamais cru.
        assert!(reconnaitre_dans(&base, &a));
        let texte = std::fs::read_to_string(chemin(&base)).unwrap().replacen(
            "\"cles\": {",
            &format!("\"cles\": {{\n    \"{JETON_B}\": {{\"depuis\": \"2026-01-01 10:00\"}},"),
            1,
        );
        std::fs::write(chemin(&base), texte).unwrap();
        std::fs::remove_file(base.join("sceaux.json")).unwrap();
        assert_eq!(lire_verrouille(&base), Err(Refus::RegistreIllisible));
        for d in [base, a] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn reconnaissance_et_fichier() {
        let base = jetable("base");
        let sans = fausse_cle("sans-jeton", None);
        let a = fausse_cle("a", Some(JETON_A));
        let b = fausse_cle("b", Some(JETON_B));
        assert!(!reconnaitre_dans(&base, &sans));
        assert!(reconnaitre_dans(&base, &a));
        assert!(reconnaitre_dans(&base, &b));
        let cles = lire_verrouille(&base).unwrap();
        assert_eq!(cles.len(), 2);
        assert!(cles[JETON_A].carnet.is_none() && !cles[JETON_A].protege);
        let jetons: BTreeSet<String> = cles.keys().cloned().collect();
        // Deux clés connues : la première dans l'ordre des chemins ; sans jeton, aucune.
        assert_eq!(
            seule_connue(vec![b.clone(), sans.clone(), a.clone()], &jetons),
            Some(a.clone())
        );
        assert_eq!(seule_connue(vec![sans.clone()], &jetons), None);
        // Une copie de la première, jeton compris : aucune des deux, quel que soit l'ordre.
        let copie = fausse_cle("copie", Some(JETON_A));
        assert_eq!(seule_connue(vec![copie.clone(), a.clone(), b.clone()], &jetons), None);
        assert!(en_double(vec![copie.clone(), a.clone(), b.clone()], &jetons));
        assert!(!en_double(vec![a.clone(), b.clone(), sans.clone()], &jetons));
        let _ = std::fs::remove_dir_all(copie);
        // Jetons déjà lus (journal sous Windows) : la même règle, sans relire les volumes.
        let lu = |d: &PathBuf, j: Option<&str>| (j.map(str::to_owned), d.clone());
        let lus = vec![lu(&b, Some(JETON_B)), lu(&sans, None), lu(&a, Some(JETON_A))];
        assert_eq!(seule_parmi_lus(lus, &jetons), Some(a.clone()));
        let copie = PathBuf::from("/nulle-part/copie");
        let lus = vec![lu(&copie, Some(JETON_A)), lu(&a, Some(JETON_A))];
        assert_eq!(
            seule_parmi_lus(lus, &jetons),
            None,
            "la copie n'est pas lue sur le disque"
        );
        // Un fichier qui n'est pas le nôtre est mis de côté, pas écrasé.
        std::fs::write(chemin(&base), "{\"format\":\"autre\"}").unwrap();
        assert_eq!(lire_verrouille(&base), Err(Refus::RegistreIllisible));
        let original = std::fs::read(chemin(&base)).unwrap();
        let mut tente = false;
        assert!(!inscrire(&base, &a, true, |_, octets| {
            tente = true;
            assert_eq!(octets, original);
            Err(std::io::ErrorKind::PermissionDenied.into())
        }));
        assert!(tente);
        assert_eq!(std::fs::read(chemin(&base)).unwrap(), original);
        // Une autre clé prend le même chemin pendant la sauvegarde.
        assert!(!inscrire(&base, &a, true, |_, octets| {
            sauvegarder(&base.join("copie-interrompue.json"), octets)?;
            std::fs::write(a.join(JETON), JETON_B)
        }));
        assert_eq!(jeton_de(&a).as_deref(), Some(JETON_B));
        assert_eq!(std::fs::read(chemin(&base)).unwrap(), original);
        std::fs::write(a.join(JETON), JETON_A).unwrap();
        assert!(noter_dans(&base, &a));
        assert!(std::fs::read_dir(&base).unwrap().flatten().any(|e| {
            e.file_name().to_string_lossy().starts_with("cles-connues.illisible-")
                && std::fs::read(e.path()).unwrap() == original
        }));
        for d in [base, sans, a, b] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn carnet_modifie_hors_de_vanguard() {
        let base = jetable("verdict");
        let cle = fausse_cle("modifiee", Some(JETON_A));
        let carnet = cle.join("donnees").join("appareils.json");
        // Pas encore notée, ou sans jeton : rien à comparer.
        assert_eq!(verdict_dans(&base, &cle, true), Ok(()));
        std::fs::write(&carnet, "{\"reseaux\":{}}").unwrap();
        assert!(noter_dans(&base, &cle));
        assert_eq!(verdict_dans(&base, &cle, true), Ok(()));
        std::fs::write(&carnet, "{\"reseaux\":{\"x\":{\"appareils\":{}}}}").unwrap();
        assert_eq!(verdict_dans(&base, &cle, true), Err(Refus::CarnetModifie));
        // En lecture seule (ordinateur d'un ami), l'empreinte ne compte pas : chez soi, chaque scan la change.
        assert_eq!(verdict_dans(&base, &cle, false), Ok(()));
        // Carnet disparu : changé aussi.
        std::fs::write(&carnet, "{\"reseaux\":{}}").unwrap();
        assert!(noter_dans(&base, &cle));
        std::fs::remove_file(&carnet).unwrap();
        assert_eq!(verdict_dans(&base, &cle, true), Err(Refus::CarnetModifie));
        // Accepté tel quel : de nouveau bon.
        assert!(noter_dans(&base, &cle));
        assert_eq!(verdict_dans(&base, &cle, true), Ok(()));
        let sans = fausse_cle("sans", None);
        assert!(!noter_dans(&base, &sans));
        assert_eq!(verdict_dans(&base, &sans, true), Ok(()));
        for d in [base, cle, sans] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn carnet_illisible_jamais_accepte() {
        let base = jetable("lecture");
        let cle = fausse_cle("lecture-cle", Some(JETON_A));
        let carnet = cle.join("donnees/appareils.json");
        std::fs::write(&carnet, b"contenu initial").unwrap();
        assert!(noter_dans(&base, &cle));
        let avant = std::fs::read(chemin(&base)).unwrap();
        std::fs::remove_file(&carnet).unwrap();
        std::fs::create_dir(&carnet).unwrap();
        assert!(!noter_dans(&base, &cle), "carnet illisible accepté");
        assert_eq!(std::fs::read(chemin(&base)).unwrap(), avant);
        assert_eq!(verdict_dans(&base, &cle, true), Err(Refus::CarnetIllisible));
        std::fs::remove_dir(&carnet).unwrap();
        assert!(noter_dans(&base, &cle), "absence réelle");
        std::fs::create_dir(&carnet).unwrap();
        assert_eq!(verdict_dans(&base, &cle, true), Err(Refus::CarnetIllisible));
        for d in [base, cle] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn signal_de_protection_invalide() {
        let base = jetable("signal");
        let cle = fausse_cle("signal-cle", Some(JETON_A));
        let donnees = cle.join("donnees");
        std::fs::create_dir(donnees.join(crate::chiffrement::ENVELOPPE)).unwrap();
        assert!(!noter_dans(&base, &cle), "fausse enveloppe acceptée");
        assert!(!chemin(&base).exists());
        std::fs::remove_dir(donnees.join(crate::chiffrement::ENVELOPPE)).unwrap();
        std::fs::write(donnees.join(crate::chiffrement::ENVELOPPE), b"enveloppe fictive").unwrap();
        std::fs::create_dir(donnees.join(crate::chiffrement::CARNET_CHIFFRE)).unwrap();
        assert!(!noter_dans(&base, &cle), "chiffré illisible accepté");
        assert!(!chemin(&base).exists());
        let chiffre = donnees.join(crate::chiffrement::CARNET_CHIFFRE);
        std::fs::remove_dir(&chiffre).unwrap();
        std::fs::write(&chiffre, b"chiffre fictif").unwrap();
        assert!(noter_dans(&base, &cle));
        std::fs::write(&chiffre, b"chiffre change").unwrap();
        assert_eq!(verdict_dans(&base, &cle, true), Err(Refus::CarnetModifie));
        std::fs::remove_file(donnees.join(crate::chiffrement::ENVELOPPE)).unwrap();
        assert_eq!(verdict_dans(&base, &cle, false), Err(Refus::ProtectionRetiree));
        for d in [base, cle] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn inscription_concurrente_preservee() {
        let base = jetable("concurrente");
        let a = fausse_cle("premiere", Some(JETON_A));
        let b = fausse_cle("seconde", Some(JETON_B));
        assert!(noter_dans(&base, &a));
        let avant = crate::sceau::lire_dans(&base, FICHIER);
        let lues = cles_lues(&base, &avant).unwrap();
        assert!(noter_dans(&base, &b));
        assert!(ecrire_dans(&base, lues, &avant).is_err());
        assert!(lire_verrouille(&base).unwrap().contains_key(JETON_B));
        for d in [base, a, b] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn sauvegarde_sans_ecrasement() {
        let base = jetable("copie");
        let copie = base.join("secours.json");
        sauvegarder(&copie, b"original").unwrap();
        assert!(sauvegarder(&copie, b"autre").is_err());
        assert_eq!(std::fs::read(&copie).unwrap(), b"original");
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn registre_illisible_preserve() {
        let base = jetable("registre");
        let cle = fausse_cle("registre-cle", Some(JETON_A));
        std::fs::create_dir(chemin(&base)).unwrap();
        assert!(!noter_dans(&base, &cle));
        assert_eq!(verdict_dans(&base, &cle, true), Err(Refus::RegistreIllisible));
        assert!(chemin(&base).is_dir());
        for d in [base, cle] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn doute_sans_acceptation_proposee() {
        for refus in [Refus::CarnetIllisible, Refus::RegistreIllisible] {
            let c = constat_refus(refus);
            assert!(!c.verifie && c.correctif.is_none());
            assert!(c.message.contains(&refus.texte()));
        }
    }

    #[test]
    fn enveloppe_retiree() {
        let base = jetable("enveloppe");
        let cle = fausse_cle("protegee", Some(JETON_A));
        let donnees = cle.join("donnees");
        std::fs::write(donnees.join("appareils.json"), "{\"reseaux\":{}}").unwrap();
        crate::chiffrement::proteger_dans(
            &donnees,
            &base.join("cle-donnees"),
            &base.join("local"),
            &crate::chiffrement::Phrase::from("phrase"),
            (64, 1, 1),
        )
        .unwrap();
        assert!(noter_dans(&base, &cle));
        assert!(lire_verrouille(&base).unwrap()[JETON_A].protege);
        assert_eq!(verdict_dans(&base, &cle, true), Ok(()));
        // Clé revenue sans enveloppe, avec un carnet en clair : refusée même en lecture seule.
        std::fs::remove_file(donnees.join(crate::chiffrement::ENVELOPPE)).unwrap();
        std::fs::write(donnees.join("appareils.json"), "{\"reseaux\":{}}").unwrap();
        assert_eq!(verdict_dans(&base, &cle, true), Err(Refus::ProtectionRetiree));
        assert_eq!(verdict_dans(&base, &cle, false), Err(Refus::ProtectionRetiree));
        // Protection ajoutée après la note : ce n'est pas un retrait.
        assert!(noter_dans(&base, &cle));
        crate::chiffrement::proteger_dans(
            &donnees,
            &base.join("cle-donnees"),
            &base.join("local"),
            &crate::chiffrement::Phrase::from("phrase"),
            (64, 1, 1),
        )
        .unwrap();
        assert_eq!(verdict_dans(&base, &cle, false), Ok(()));
        for d in [base, cle] {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}
