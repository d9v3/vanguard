//! Les exports d'OSV (osv.dev, la base ouverte des failles et des paquets malveillants des bibliothèques), pour la
//! chaîne de développement : téléchargés par `socle::cache` (le seul endroit qui télécharge) avec leur garde de
//! vraisemblance, gardés scellés, lus fiche par fiche (`archives::zip::fiches_avant`, `fiche`).
//!
//! CE QUI part : des fichiers entiers, toujours les mêmes, sur le serveur de fichiers d'OSV chez Google
//! (`storage.googleapis.com/osv-vulnerabilities/`, seul chemin permis de cet hôte, `http::CHEMINS`) : les archives
//! entières de crates.io (4 Mo), PyPI (38 Mo) et VS Code (22 Ko), la liste des fiches de npm (`modified_id.csv`,
//! 8,8 Mo), puis les fiches `MAL-` de npm nouvelles une à une, par leur identifiant tiré de cette liste. Jamais
//! l'archive entière de npm (223 Mo), jamais l'API d'OSV (elle recevrait nos noms de paquets et nos versions) : rien
//! de cet ordinateur ne sort, ni nom, ni version, ni projet. Les fiches GHSA de npm ne sont pas demandées : plus de
//! 8 000 demandes au premier passage, pour des failles que `npm audit` dit déjà ; les `MAL-`, elles, ne sont dites
//! par aucun outil installé.
//!
//! QUAND : au bilan seulement (`rafraichir`, appelé par ses règles, comme le catalogue KEV), une fois par bilan, que
//! des projets soient trouvés ou non, au plus une fois par jour par fichier (`FRAICHE`) ; après un échec ou une
//! liste refusée, à un bilan suivant (pas avant un quart d'heure, `socle::cache`). Sans Internet demandé, rien ne
//! part. Le moment d'une demande ne dit donc rien de ce que fait la personne.
//!
//! LA GARDE (`socle::cache::Garde`) : la date de la fiche la plus récente (`modified`) ne recule pas, le nombre de
//! fiches ne passe pas sous le plancher de l'écosystème, ne perd pas plus d'un cinquième ni ne gagne plus d'un quart
//! d'un coup, et plus d'une fiche sur vingt illisible fait refuser l'export. Ce qu'elle n'arrête pas : un export
//! forgé sous TLS, de taille et de date vraisemblables, peut faire crier à tort (une fiche `MAL-` inventée sur un
//! paquet sain) ou taire une `MAL-` nouvelle tant que la copie gardée sert.
//!
//! DISQUE : environ 51 Mo de copies (crates.io 4 Mo, PyPI 38 Mo, VS Code 22 Ko, liste de npm 8,8 Mo) et l'index des
//! fiches `MAL-` de npm (quelques Mo), dans le dossier `osv` de Vanguard ; environ 51 Mo téléchargés par jour.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

pub(crate) mod fiche;
pub(crate) mod npm;
pub(crate) mod projets;
pub(crate) mod semver;
pub(crate) mod verrous;

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use self::verrous::{Ecosysteme, Paquet};
use crate::archives::{Bornes, zip};
use crate::socle::cache::{Echec, Garde, Mesure};
use crate::ui::{tr, trf};

/// Le seau d'OSV : chaque adresse demandée en part (`http::CHEMINS` n'en permet pas d'autre).
const BASE: &str = "https://storage.googleapis.com/osv-vulnerabilities";
/// Un jour : OSV refait ses exports en continu ; le bilan ne retélécharge pas 51 Mo à chaque passe.
const FRAICHE: Duration = Duration::from_hours(24);
/// Au-delà, la copie gardée ne sert plus de base à la garde (`Garde::base_max`) : un export faux accepté une fois ne
/// bloque les vrais que ce temps au plus.
const BASE_MAX: Duration = Duration::from_hours(30 * 24);
/// Le dossier des copies, sous le dossier de Vanguard (`socle::cache::DOSSIERS_DES_COPIES`).
const DOSSIER: &str = "osv";

/// Les bornes d'un export : 300 000 fiches, 1 Mio par fiche, 512 Mio décompressés en tout.
pub(crate) const BORNES: Bornes = Bornes {
    entrees: 300_000,
    fichier: fiche::FICHE_MAX,
    total: 512 << 20,
};
/// Une fiche de plus de cent fois ses octets compressés est sautée (bombe) : 22 au plus dans l'export de crates.io.
pub(crate) const RAPPORT: usize = 100;
/// Le temps de lire un export entier (mesure ou jugement), regardé à chaque fiche.
const LECTURE_MAX: Duration = Duration::from_mins(2);

/// Un export entier d'OSV : une archive zip, une fiche JSON par entrée.
pub(crate) struct Export {
    /// Le nom de l'écosystème dans OSV (« crates.io », « PyPI », « VSCode ») : dans l'adresse et dans les fiches.
    pub ecosysteme: &'static str,
    pub lieu: (&'static str, &'static str),
    pub garde: Garde,
}

/// crates.io : 3 248 fiches le 1er déc. 2026 (RUSTSEC 1 574, GHSA 1 648, MAL 26). Le plancher, quatre cinquièmes
/// d'aujourd'hui, est le seuil même du rétrécissement.
pub(crate) const CRATES: Export = Export {
    ecosysteme: "crates.io",
    lieu: (DOSSIER, "crates.io-all.zip"),
    garde: Garde {
        plancher: 2_600,
        base_max: BASE_MAX,
        mesurer: mesurer_export,
    },
};

/// PyPI : 38 Mo, non téléchargé pour l'écrire (seuls crates.io, VS Code et la liste de npm l'ont été) ; plus de
/// 20 000 fiches d'après sa taille. Le plancher est bas exprès : le canari de la veille de nuit en dit le vrai compte.
pub(crate) const PYPI: Export = Export {
    ecosysteme: "PyPI",
    lieu: (DOSSIER, "PyPI-all.zip"),
    garde: Garde {
        plancher: 8_000,
        base_max: BASE_MAX,
        mesurer: mesurer_export,
    },
};

/// VS Code : 21 fiches `MAL-` le 1er déc. 2026 (extensions de VS Code et d'Open VSX).
pub(crate) const VSCODE: Export = Export {
    ecosysteme: "VSCode",
    lieu: (DOSSIER, "VSCode-all.zip"),
    garde: Garde {
        plancher: 16,
        base_max: BASE_MAX,
        mesurer: mesurer_export,
    },
};

pub(crate) const EXPORTS: [&Export; 3] = [&CRATES, &PYPI, &VSCODE];

/// La liste des fiches de npm : 233 372 lignes le 1er déc. 2026.
pub(crate) const LISTE_NPM: (&str, &str) = (DOSSIER, "npm-modified_id.csv");
pub(crate) const GARDE_NPM: Garde = Garde {
    plancher: 186_000,
    base_max: BASE_MAX,
    mesurer: mesurer_liste_npm,
};
/// L'index des fiches `MAL-` de npm lues une à une : tiré d'elles, scellé comme les copies.
pub(crate) const INDEX_NPM: (&str, &str) = (DOSSIER, "npm-mal.json");
/// Au premier passage, les fiches `MAL-` modifiées dans les trente derniers jours : un paquet malveillant est retiré
/// de npm en quelques jours, ceux d'avant ne s'installent plus. Ce qui est plus ancien est dit, jamais tu.
const FENETRE_NPM: Duration = Duration::from_hours(30 * 24);
/// Fiches demandées au plus par bilan : le reste attend le bilan suivant, et c'est dit.
pub(crate) const FICHES_PAR_BILAN: usize = 1_000;
/// Demandes en même temps.
const FILS_NPM: usize = 8;
/// Le temps de demander les fiches d'un bilan : au-delà, le reste attend le bilan suivant.
const DEMANDES_NPM_MAX: Duration = Duration::from_mins(3);
/// L'index ne garde pas plus de fiches : au-delà, les plus anciennes partent (`depuis` avance, et c'est dit).
const INDEX_MAX: usize = 400_000;

/// Ce que la lecture d'un export a vu : fiches lues, et entrées écartées (hors bornes, nom qui n'est pas un fichier à
/// plat, fiche illisible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Parcours {
    pub lues: usize,
    pub ecartees: usize,
}

/// Les fiches d'un export, une à une, données à `rappel` ; `Err` : l'archive est refusée (forme, nombre, délai).
pub(crate) fn parcourir(
    octets: &[u8],
    echeance: Instant,
    rappel: &mut dyn FnMut(fiche::Fiche),
) -> Result<Parcours, zip::Defaut> {
    let mut lues = 0usize;
    let mut illisibles = 0usize;
    let p = zip::fiches_avant(
        octets,
        &BORNES,
        RAPPORT,
        echeance,
        &mut |_, contenu| match fiche::lire(contenu) {
            Some(f) => {
                lues = lues.saturating_add(1);
                rappel(f);
            }
            None => illisibles = illisibles.saturating_add(1),
        },
    )?;
    Ok(Parcours {
        lues,
        ecartees: p.hors_bornes.saturating_add(p.ecartees).saturating_add(illisibles),
    })
}

/// Plus d'une entrée sur vingt écartée : un changement de format, ou un export retouché, n'est pas cru.
fn forme_tenue(gardees: usize, ecartees: usize) -> bool {
    let (g, e) = (
        u128::try_from(gardees).unwrap_or(u128::MAX),
        u128::try_from(ecartees).unwrap_or(u128::MAX),
    );
    e.saturating_mul(20) <= g.saturating_add(e)
}

/// La mesure d'un export pour sa garde : la date de sa fiche la plus récente et son nombre de fiches. `None` si
/// l'archive est refusée ou si plus d'une entrée sur vingt est écartée.
pub(crate) fn mesurer_export(octets: &[u8]) -> Option<Mesure> {
    let mut date = 0i64;
    let p = parcourir(octets, Instant::now().checked_add(LECTURE_MAX)?, &mut |f| {
        date = date.max(f.modifiee);
    })
    .ok()?;
    (p.lues > 0 && forme_tenue(p.lues, p.ecartees)).then_some(Mesure {
        date,
        entrees: u64::try_from(p.lues).unwrap_or(u64::MAX),
    })
}

/// La mesure de la liste de npm : la date de sa ligne la plus récente et son nombre de lignes.
pub(crate) fn mesurer_liste_npm(octets: &[u8]) -> Option<Mesure> {
    let l = npm::lire(octets)?;
    let date = l.lues.iter().map(|(d, _)| *d).max()?;
    forme_tenue(l.lues.len(), l.ecartees).then_some(Mesure {
        date,
        entrees: u64::try_from(l.lues.len()).unwrap_or(u64::MAX),
    })
}

/// Une réponse 200 qui est l'export (une page de portail Wi-Fi ne remplace jamais la copie d'avant).
fn export_lisible(octets: &[u8]) -> bool {
    mesurer_export(octets).is_some()
}

fn liste_npm_lisible(octets: &[u8]) -> bool {
    mesurer_liste_npm(octets).is_some()
}

/// La demande d'un fichier du seau, sous `base` (la vraie, ou le serveur local des essais).
fn demande(adresse: &str, taille_max: u64) -> crate::http::Demande<'_> {
    crate::http::Demande {
        taille_max,
        ..crate::http::Demande::get(adresse, Duration::from_mins(2))
    }
}

/// La taille permise d'un export : PyPI, le plus gros, fait 38 Mo le 1er déc. 2026.
pub(crate) const EXPORT_MAX: u64 = 128 << 20;

/// Les demandes du programme, à leur vraie adresse, pour les canaris de la veille de nuit (`canaris.rs`) : la même
/// taille et le même délai que le bilan.
#[cfg(test)]
pub(crate) fn adresse_vraie_export(e: &Export) -> String {
    adresse_export(BASE, e)
}

#[cfg(test)]
pub(crate) fn adresse_vraie_liste_npm() -> String {
    adresse_liste_npm(BASE)
}

pub(crate) fn demande_export(adresse: &str) -> crate::http::Demande<'_> {
    demande(adresse, EXPORT_MAX)
}

pub(crate) fn demande_liste_npm(adresse: &str) -> crate::http::Demande<'_> {
    demande(adresse, u64::try_from(npm::CSV_MAX).unwrap_or(u64::MAX))
}

fn adresse_export(base: &str, e: &Export) -> String {
    format!("{base}/{}/all.zip", e.ecosysteme)
}

fn adresse_liste_npm(base: &str) -> String {
    format!("{base}/npm/modified_id.csv")
}

/// L'adresse d'une fiche `MAL-` de npm : `None` si l'identifiant n'a pas la forme stricte (`npm::mal_sure`).
fn adresse_fiche_npm(base: &str, id: &str) -> Option<String> {
    npm::mal_sure(id).then(|| format!("{base}/npm/{id}.json"))
}

/// Une fiche `MAL-` de npm, réduite à ce que le jugement lit, dans l'index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FicheNpm {
    pub id: String,
    pub modifiee: i64,
    pub retiree: bool,
    pub touches: Vec<fiche::Touche>,
}

/// L'index des fiches `MAL-` de npm : celles modifiées entre `depuis` et `jusqu_a` y sont toutes ; d'autres, plus
/// récentes, peuvent y être déjà (demandées pendant un bilan qui n'a pas tout lu).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IndexNpm {
    pub depuis: i64,
    pub jusqu_a: i64,
    /// Fiches reçues mais illisibles, ou qui ne sont pas celles demandées : comptées à chaque réception.
    pub illisibles: u64,
    pub fiches: Vec<FicheNpm>,
}

impl IndexNpm {
    fn neuf(maintenant: i64) -> Self {
        let depuis = maintenant.saturating_sub_unsigned(FENETRE_NPM.as_secs());
        IndexNpm {
            depuis,
            jusqu_a: depuis,
            illisibles: 0,
            fiches: Vec::new(),
        }
    }

    /// Ajoute `f`, ou remplace la fiche de même identifiant.
    fn poser(&mut self, f: FicheNpm) {
        match self.fiches.iter_mut().find(|g| g.id == f.id) {
            Some(g) => *g = f,
            None => self.fiches.push(f),
        }
    }

    /// Au-delà d'`INDEX_MAX`, les plus anciennes partent, et `depuis` le dit.
    fn borner(&mut self) {
        if self.fiches.len() <= INDEX_MAX {
            return;
        }
        self.fiches.sort_by_key(|f| std::cmp::Reverse(f.modifiee));
        self.fiches.truncate(INDEX_MAX);
        if let Some(plus_vieille) = self.fiches.last() {
            self.depuis = self.depuis.max(plus_vieille.modifiee);
        }
    }
}

/// L'index gardé au lieu `lieu` : `None` s'il n'y en a pas, ou s'il ne peut pas être cru (il est alors refait depuis
/// la fenêtre).
fn index_npm_au(lieu: (&str, &str)) -> Option<IndexNpm> {
    let (octets, _) = crate::socle::cache::gardee(lieu, crate::socle::cache::LISTE_MAX).ok()??;
    let i: IndexNpm = serde_json::from_slice(&octets).ok()?;
    (i.fiches.len() <= INDEX_MAX && i.depuis <= i.jusqu_a).then_some(i)
}

/// La fiche `MAL-` reçue pour `id`, réduite à ses paquets de npm ; `None` : elle n'est pas lisible, ou n'est pas celle
/// demandée.
fn fiche_npm(id: &str, octets: &[u8]) -> Option<FicheNpm> {
    let f = fiche::lire(octets).filter(|f| f.id == id && f.malveillante())?;
    Some(FicheNpm {
        id: f.id,
        modifiee: f.modifiee,
        retiree: f.retiree,
        touches: f.touches.into_iter().filter(|t| t.ecosysteme == "npm").collect(),
    })
}

/// Ce qu'a donné la lecture des fiches `MAL-` de npm pendant un bilan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EtatNpm {
    /// Fiches `MAL-` de la liste pas encore lues (plafond du bilan, délai, panne) : attendent le bilan suivant.
    pub restantes: usize,
    /// La première raison d'une demande qui n'a rien donné.
    pub echec: Option<Echec>,
    /// L'index n'a pas pu être gardé : refait au bilan suivant.
    pub non_garde: bool,
}

/// Lit les fiches `MAL-` nouvelles de la liste de npm (`liste`, la copie gardée), une à une sous `base`, et met
/// l'index de `lieu` à jour. `maintenant` : l'heure, en secondes (la fenêtre d'un premier passage).
fn lire_fiches_npm(base: &str, liste: &[u8], lieu: (&str, &str), maintenant: i64) -> EtatNpm {
    let mut etat = EtatNpm {
        restantes: 0,
        echec: None,
        non_garde: false,
    };
    let Some(lignes) = npm::lire(liste) else {
        etat.echec = Some(Echec::Illisible);
        return etat;
    };
    let mut index = index_npm_au(lieu).unwrap_or_else(|| IndexNpm::neuf(maintenant));
    // Les `MAL-` modifiées après `jusqu_a` (dans la fenêtre), la plus récente ligne d'un même identifiant seulement,
    // des plus anciennes aux plus récentes, pour que `jusqu_a` avance sans trou ; celles déjà lues à cette date ne
    // sont pas redemandées, mais comptent comme lues.
    let deja: std::collections::HashMap<&str, i64> = index.fiches.iter().map(|f| (f.id.as_str(), f.modifiee)).collect();
    let mut plus_recente: std::collections::HashMap<&str, i64> = std::collections::HashMap::new();
    for &(date, id) in &lignes.lues {
        if date > index.jusqu_a && date >= index.depuis && npm::mal_sure(id) {
            let d = plus_recente.entry(id).or_insert(date);
            *d = (*d).max(date);
        }
    }
    let mut candidates: Vec<(i64, &str, bool)> = plus_recente
        .into_iter()
        .map(|(id, date)| (date, id, deja.get(id).is_some_and(|&lue| lue >= date)))
        .collect();
    candidates.sort_unstable();
    let a_lire: Vec<(i64, &str)> = candidates
        .iter()
        .filter(|c| !c.2)
        .take(FICHES_PAR_BILAN)
        .map(|&(date, id, _)| (date, id))
        .collect();
    let mut recues = demander_fiches_npm(base, &a_lire).into_iter();
    let mut sans_trou = true;
    let mut change = false;
    for &(date, id, lue) in &candidates {
        if !lue {
            match recues.next() {
                Some(Ok(octets)) => {
                    change = true;
                    match fiche_npm(id, &octets) {
                        Some(f) => index.poser(f),
                        None => index.illisibles = index.illisibles.saturating_add(1),
                    }
                }
                // Pas lue (panne, plafond du bilan, délai) : attend le bilan suivant, et l'index n'avance plus
                // au-delà d'elle.
                Some(Err(e)) => {
                    etat.echec.get_or_insert(e);
                    sans_trou = false;
                    etat.restantes = etat.restantes.saturating_add(1);
                }
                None => {
                    sans_trou = false;
                    etat.restantes = etat.restantes.saturating_add(1);
                }
            }
        }
        if sans_trou && date > index.jusqu_a {
            index.jusqu_a = date;
            change = true;
        }
    }
    // Tout lu : l'index va jusqu'à la dernière ligne de la liste (aucune `MAL-` nouvelle après elle).
    if sans_trou
        && let Some(derniere) = lignes.lues.iter().map(|(d, _)| *d).max()
        && derniere > index.jusqu_a
    {
        index.jusqu_a = derniere;
        change = true;
    }
    if change || index_npm_au(lieu).is_none() {
        index.borner();
        let garde = serde_json::to_vec(&index)
            .map_err(std::io::Error::other)
            .and_then(|o| crate::socle::cache::garder_derivee(lieu, &o));
        etat.non_garde = garde.is_err();
    }
    etat
}

/// Une fiche demandée : son corps, ou pourquoi elle manque.
type Recue = Result<Vec<u8>, Echec>;

/// Les fiches de `a_lire` demandées sous `base`, `FILS_NPM` à la fois, dans l'ordre de `a_lire` ; au-delà du délai
/// (`DEMANDES_NPM_MAX`) ou après une demande hors ligne, les suivantes ne partent pas (et manquent au résultat, qui
/// est alors plus court). L'adresse ne porte que l'identifiant de la fiche, tiré de la liste publique.
fn demander_fiches_npm(base: &str, a_lire: &[(i64, &str)]) -> Vec<Recue> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let Some(echeance) = Instant::now().checked_add(DEMANDES_NPM_MAX) else {
        return Vec::new();
    };
    let suivante = AtomicUsize::new(0);
    let arret = AtomicBool::new(false);
    let places: Vec<std::sync::Mutex<Option<Recue>>> = a_lire.iter().map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|portee| {
        for _ in 0..FILS_NPM.min(a_lire.len()) {
            // Un fil refusé par le système : le travail se fait ici, le même (borné par l'échéance).
            let _ = crate::socle::fil::dans_ou_ici(portee, "osv-npm", || {
                loop {
                    if arret.load(Ordering::SeqCst) || Instant::now() >= echeance {
                        return;
                    }
                    let n = suivante.fetch_add(1, Ordering::SeqCst);
                    let (Some(&(_, id)), Some(place)) = (a_lire.get(n), places.get(n)) else {
                        return;
                    };
                    let recue = match adresse_fiche_npm(base, id) {
                        Some(adresse) => {
                            let d = crate::http::Demande {
                                taille_max: u64::try_from(fiche::FICHE_MAX).unwrap_or(u64::MAX),
                                ..crate::http::Demande::get(&adresse, Duration::from_secs(20))
                            };
                            crate::socle::cache::fiche(d)
                        }
                        None => Err(Echec::Illisible),
                    };
                    if matches!(recue, Err(Echec::HorsLigne)) {
                        arret.store(true, Ordering::SeqCst);
                    }
                    *place.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(recue);
                }
            });
        }
    });
    // Jusqu'à la première place vide (échéance, arrêt) : les places se prennent dans l'ordre, une place prise est
    // toujours remplie avant la fin de la portée.
    places
        .into_iter()
        .map_while(|p| p.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner))
        .collect()
}

/// Ce qu'a donné le rafraîchissement d'un bilan : pour chaque export (dans l'ordre d'`EXPORTS`), pourquoi sa copie
/// n'a pas été rafraîchie quand elle devait l'être (`None` : fraîche, ou remplacée) ; de même pour la liste de npm,
/// puis la lecture de ses fiches `MAL-` (`None` : pas faite, la liste manquant).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Rafraichi {
    pub exports: [Option<Echec>; 3],
    pub liste_npm: Option<Echec>,
    pub npm: Option<EtatNpm>,
}

/// Le rafraîchissement du bilan en cours, fait une seule fois par bilan (les règles qui lisent OSV le partagent).
static DU_BILAN: crate::machine::ParBilan<Arc<Rafraichi>> = crate::machine::ParBilan::new();

/// Rafraîchit les copies au bilan (les règles d'OSV l'appellent, une fois par bilan pour toutes) : chaque fichier
/// redemandé quand sa copie a `FRAICHE` ou plus, jamais hors ligne (`socle::cache`), rien pendant les essais (qui
/// passent par `rafraichir_sous`, vers un serveur local).
pub(crate) fn rafraichir() -> Arc<Rafraichi> {
    DU_BILAN.lire(|| {
        if cfg!(test) || essai_du_programme() {
            return Arc::new(Rafraichi {
                exports: [None; 3],
                liste_npm: None,
                npm: None,
            });
        }
        Arc::new(rafraichir_sous(BASE, EXPORTS.map(|e| e.lieu), LISTE_NPM, INDEX_NPM))
    })
}

/// Variante d'essai, absente du programme publié (compilé sans `debug_assertions`) : les essais du programme entier
/// (`tests/programme.rs`, qui posent `VANGUARD_ESSAI_MAISON_DU_COMPTE`) partent chacun d'une maison neuve ; ils ne
/// téléchargent rien d'OSV (environ 51 Mo et jusqu'à 1 000 fiches par lancement, sur Internet, des minutes chacun) :
/// les règles disent alors le manque de leurs copies, comme sans Internet.
#[cfg(debug_assertions)]
fn essai_du_programme() -> bool {
    std::env::var_os("VANGUARD_ESSAI_MAISON_DU_COMPTE").is_some()
}

#[cfg(not(debug_assertions))]
const fn essai_du_programme() -> bool {
    false
}

/// `rafraichir`, sous `base`, les copies gardées aux lieux donnés (ceux d'`EXPORTS`, de la liste et de l'index de npm).
fn rafraichir_sous(base: &str, lieux: [(&str, &str); 3], liste_npm: (&str, &str), index: (&str, &str)) -> Rafraichi {
    let (exports, (manque_npm, copie_npm)) = std::thread::scope(|portee| {
        let fils: Vec<_> = EXPORTS
            .iter()
            .zip(lieux)
            .map(|(e, lieu)| {
                crate::socle::fil::dans_ou_ici(portee, "osv", move || {
                    let adresse = adresse_export(base, e);
                    crate::socle::cache::liste_gardee(demande_export(&adresse), lieu, FRAICHE, export_lisible, &e.garde)
                        .manque
                })
            })
            .collect();
        let adresse = adresse_liste_npm(base);
        let l = crate::socle::cache::liste_gardee(
            demande_liste_npm(&adresse),
            liste_npm,
            FRAICHE,
            liste_npm_lisible,
            &GARDE_NPM,
        );
        let mut exports = [None; 3];
        for (place, fil) in exports.iter_mut().zip(fils) {
            *place = fil.join().unwrap_or(Some(Echec::SansReponse));
        }
        (exports, (l.manque, l.copie))
    });
    // Hors ligne, aucune fiche n'est demandée ; sans liste, aucune n'est connue.
    let npm = copie_npm
        .filter(|_| !matches!(manque_npm, Some(Echec::HorsLigne)))
        .map(|(octets, _)| lire_fiches_npm(base, &octets, index, crate::socle::cache::maintenant_signe()));
    Rafraichi {
        exports,
        liste_npm: manque_npm,
        npm,
    }
}

/// Au-delà, une copie ne dit plus l'état du jour : le jugement la lit encore, mais le dit (une réserve).
pub(crate) const AGE_MAX: Duration = Duration::from_hours(48);

/// Une fiche, réduite à ce que le jugement d'un paquet lit : son identifiant, son résumé, et le paquet touché.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Avis {
    pub id: String,
    pub resume: String,
    /// Ses alias CVE (pour le catalogue KEV et l'EPSS) ; vide pour une fiche `MAL-`.
    pub cves: Vec<String>,
    pub touche: fiche::Touche,
}

/// Ce qu'OSV dit d'un écosystème, lu dans sa copie gardée : les fiches `MAL-` par nom de paquet (`nom_normalise`),
/// et, pour crates.io, les failles (RUSTSEC, GHSA).
#[derive(Debug, Default)]
pub(crate) struct Base {
    pub mal: std::collections::HashMap<String, Vec<Avis>>,
    pub failles: std::collections::HashMap<String, Vec<Avis>>,
    /// L'âge de la copie (pour npm : celui de la liste des fiches).
    pub age: Duration,
    /// Entrées de l'export écartées (illisibles, hors bornes) : leurs paquets n'ont pas pu être jugés.
    pub ecartees: usize,
    /// npm : les fiches `MAL-` modifiées avant cette date n'ont jamais été lues (l'index part de la fenêtre du
    /// premier passage) ; et celles qui attendent un bilan suivant.
    pub depuis: Option<i64>,
    pub restantes: usize,
}

/// La base d'un écosystème, ou pourquoi il n'y en a pas (la phrase, dans la langue de l'interface).
#[derive(Debug)]
pub(crate) enum Source {
    Lue(Base),
    Manque(String),
}

impl Base {
    /// Une fiche de `eco` : une `MAL-` va aux paquets malveillants ; une autre, pour crates.io seulement, aux
    /// failles. Une fiche retirée ne juge plus rien.
    fn poser(&mut self, eco: Ecosysteme, f: Posee<'_>) {
        let malveillante = f.id.starts_with("MAL-");
        if f.retiree || (!malveillante && eco != Ecosysteme::Crates) {
            return;
        }
        let table = if malveillante { &mut self.mal } else { &mut self.failles };
        for t in f.touches.into_iter().filter(|t| t.ecosysteme == eco.nom_osv()) {
            table
                .entry(verrous::nom_normalise(eco, &t.nom))
                .or_default()
                .push(Avis {
                    id: f.id.to_string(),
                    resume: f.resume.to_string(),
                    cves: if malveillante { Vec::new() } else { f.cves.to_vec() },
                    touche: t,
                });
        }
    }
}

/// Ce que `Base::poser` lit d'une fiche.
struct Posee<'a> {
    id: &'a str,
    resume: &'a str,
    retiree: bool,
    cves: &'a [String],
    touches: Vec<fiche::Touche>,
}

/// La phrase d'une copie qui manque ou ne peut pas être crue.
fn phrase_de_refus(r: crate::socle::cache::Refus) -> String {
    trf!("copie gardée refusée, {}", "kept copy refused, {}", r.raison())
}

/// La base d'un écosystème, lue dans les copies gardées (jamais téléchargée ici : `rafraichir` l'a fait au bilan).
/// `npm` : ce que la lecture des fiches de npm a donné à ce bilan (`Rafraichi::npm`).
pub(crate) fn source(eco: Ecosysteme, npm: Option<EtatNpm>) -> Source {
    source_sous(eco, EXPORTS.map(|e| e.lieu), LISTE_NPM, INDEX_NPM, npm)
}

/// `source`, les copies prises aux lieux donnés (ceux de `rafraichir_sous`).
fn source_sous(
    eco: Ecosysteme,
    exports: [(&str, &str); 3],
    liste: (&str, &str),
    index: (&str, &str),
    npm: Option<EtatNpm>,
) -> Source {
    let [crates, pypi, vscode] = exports;
    match eco {
        Ecosysteme::Crates => source_export(crates, eco),
        Ecosysteme::PyPI => source_export(pypi, eco),
        Ecosysteme::VSCode => source_export(vscode, eco),
        Ecosysteme::Npm => source_npm(liste, index, npm),
    }
}

/// La copie de l'export de `lieu`, pour `eco`.
fn source_export(lieu: (&str, &str), eco: Ecosysteme) -> Source {
    let (octets, age) = match crate::socle::cache::gardee(lieu, 128 << 20) {
        Ok(Some(c)) => c,
        Ok(None) => return Source::Manque(tr!("pas encore de copie", "no copy yet").to_string()),
        Err(r) => return Source::Manque(phrase_de_refus(r)),
    };
    let mut base = Base { age, ..Base::default() };
    let Some(echeance) = Instant::now().checked_add(LECTURE_MAX) else {
        return Source::Manque(tr!("copie illisible", "unreadable copy").to_string());
    };
    match parcourir(&octets, echeance, &mut |f| {
        base.poser(
            eco,
            Posee {
                id: &f.id,
                resume: &f.resume,
                retiree: f.retiree,
                cves: &f.cves,
                touches: f.touches,
            },
        );
    }) {
        Ok(p) => {
            base.ecartees = p.ecartees;
            Source::Lue(base)
        }
        Err(_) => Source::Manque(tr!("copie illisible", "unreadable copy").to_string()),
    }
}

/// L'index des fiches `MAL-` de npm, daté par la copie de la liste.
fn source_npm(liste: (&str, &str), index: (&str, &str), etat: Option<EtatNpm>) -> Source {
    let age = match crate::socle::cache::gardee(liste, u64::try_from(npm::CSV_MAX).unwrap_or(u64::MAX)) {
        Ok(Some((_, age))) => age,
        Ok(None) => return Source::Manque(tr!("pas encore de copie", "no copy yet").to_string()),
        Err(r) => return Source::Manque(phrase_de_refus(r)),
    };
    let Some(i) = index_npm_au(index) else {
        return Source::Manque(tr!("pas encore d'index des fiches", "no index of the records yet").to_string());
    };
    let mut base = Base {
        age,
        depuis: Some(i.depuis),
        restantes: etat.map_or(0, |e| e.restantes),
        ecartees: usize::try_from(i.illisibles).unwrap_or(usize::MAX),
        ..Base::default()
    };
    for f in i.fiches {
        base.poser(
            Ecosysteme::Npm,
            Posee {
                id: &f.id,
                resume: "",
                retiree: f.retiree,
                cves: &[],
                touches: f.touches,
            },
        );
    }
    Source::Lue(base)
}

/// Ce qu'une fiche dit d'un paquet qui porte son nom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Sa version est touchée (ou toutes le sont).
    Touche,
    /// Sa version est hors de toutes les plages de la fiche, chacune lue en entier (SemVer : crates.io, npm, VSCode).
    Epargne,
    /// Le nom est celui d'un paquet touché, mais la version n'a pas pu être comparée (non fixée, ou plage que
    /// Vanguard ne sait pas comparer) : à vérifier, jamais sain.
    AVerifier,
}

/// Une plage qui touche toutes les versions : « introduced 0 » sans correction ni limite.
fn toutes_les_versions(p: &fiche::Plage) -> bool {
    matches!(p.evenements.as_slice(), [fiche::Evenement::Introduite(v)] if v == "0")
}

/// Le verdict d'une fiche pour `paquet` (de même nom) : `versions` d'abord, puis les plages.
pub(crate) fn verdict(paquet: &Paquet, t: &fiche::Touche) -> Verdict {
    if t.plages
        .iter()
        .any(|p| p.genre != fiche::Genre::Git && toutes_les_versions(p))
    {
        return Verdict::Touche;
    }
    let Some(version) = paquet.version.as_deref() else {
        return Verdict::AVerifier;
    };
    if t.versions.iter().any(|v| v == version) {
        return Verdict::Touche;
    }
    // Les plages : comparées en SemVer seulement pour crates.io, npm et VS Code (dont la place de marché exige une
    // version SemVer) ; PyPI suit PEP 440, que Vanguard ne compare pas ; une plage Git ne se compare pas à une
    // version. Épargné seulement si chaque plage a été lue en entier.
    if !matches!(
        paquet.ecosysteme,
        Ecosysteme::Crates | Ecosysteme::Npm | Ecosysteme::VSCode
    ) {
        return Verdict::AVerifier;
    }
    let (mut lues, mut illisibles) = (0usize, 0usize);
    for p in t.plages.iter().filter(|p| p.genre != fiche::Genre::Git) {
        let bornes: Vec<semver::Borne<'_>> = p
            .evenements
            .iter()
            .map(|e| match e {
                fiche::Evenement::Introduite(v) => semver::Borne::Introduite(v),
                fiche::Evenement::Corrigee(v) => semver::Borne::Corrigee(v),
                fiche::Evenement::DerniereTouchee(v) => semver::Borne::DerniereTouchee(v),
                fiche::Evenement::Limite(v) => semver::Borne::Limite(v),
            })
            .collect();
        match semver::dans(version, &bornes) {
            Some(true) => return Verdict::Touche,
            Some(false) => lues = lues.saturating_add(1),
            None => illisibles = illisibles.saturating_add(1),
        }
    }
    if lues > 0 && illisibles == 0 && t.plages.iter().all(|p| p.genre != fiche::Genre::Git) {
        Verdict::Epargne
    } else {
        Verdict::AVerifier
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
pub(crate) mod tests;
