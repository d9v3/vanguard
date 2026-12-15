//! Les exports d'OSV (osv.dev, la base ouverte des failles et des paquets malveillants des bibliothèques), pour la
//! chaîne de développement : téléchargés par `crate::cache` (le seul endroit qui télécharge) avec leur garde de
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
//! des projets soient trouvés ou non. Les archives et la liste : au plus une fois par jour par fichier (`FRAICHE`) ;
//! après un échec ou une liste refusée, à un bilan suivant (pas avant un quart d'heure, `crate::cache`). Les fiches
//! `MAL-` de npm : à chaque bilan tant qu'il en reste à lire, 1 000 au plus par bilan (une part aux plus récentes) ;
//! une fiche en échec par sa faute (404, illisible, trop grosse) redemandée aux bilans suivants, nommée en réserve au
//! troisième échec puis relue au plus une fois par jour ; une panne du transport ne compte pas, la fiche reste à lire.
//! Sans Internet demandé, rien ne part. Le moment
//! d'une demande ne dit donc rien de ce que fait la personne.
//!
//! LA GARDE (`crate::cache::Garde`) : la date de la fiche la plus récente (`modified`) ne recule pas, le nombre de
//! fiches ne passe pas sous le plancher de l'écosystème, ne perd pas plus d'un cinquième ni ne gagne plus d'un quart
//! d'un coup (VS Code, 21 fiches : et plus de 50 fiches de plus), et plus d'une fiche sur vingt illisible fait refuser
//! l'export. Ce qu'elle n'arrête pas : un export forgé sous TLS, de taille et de date vraisemblables (ou une liste de
//! npm sans certaines lignes), peut faire crier à tort (une fiche `MAL-` inventée sur un paquet sain) ou taire
//! n'importe quelle fiche `MAL-`, ancienne ou nouvelle, tant que cette copie sert : la garde ne compare que le
//! nombre et la date, jamais les identifiants.
//!
//! DISQUE : environ 51 Mo de copies (crates.io 4 Mo, PyPI 38 Mo, VS Code 22 Ko, liste de npm 8,8 Mo) et l'index des
//! fiches `MAL-` de npm (quelques Mo, 64 Mio au plus), dans le dossier `osv` de Vanguard ; environ 51 Mo téléchargés
//! par jour. MÉMOIRE : ce que le jugement retient d'un export est borné (`RETENUS_MAX`).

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
use crate::cache::{Echec, Garde, Mesure};
use crate::ui::{tr, trf};

/// Le seau d'OSV : chaque adresse demandée en part (`http::CHEMINS` n'en permet pas d'autre).
const BASE: &str = "https://storage.googleapis.com/osv-vulnerabilities";
/// Un jour : OSV refait ses exports en continu ; le bilan ne retélécharge pas 51 Mo à chaque passe.
const FRAICHE: Duration = Duration::from_hours(24);
/// Au-delà, la copie gardée ne sert plus de base à la garde (`Garde::base_max`) : un export faux accepté une fois ne
/// bloque les vrais que ce temps au plus.
const BASE_MAX: Duration = Duration::from_hours(30 * 24);
/// Le dossier des copies, sous le dossier de Vanguard (`crate::cache::DOSSIERS_DES_COPIES`).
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
pub(crate) const LECTURE_MAX: Duration = Duration::from_mins(2);

/// Un export entier d'OSV : une archive zip, une fiche JSON par entrée.
pub(crate) struct Export {
    /// Le nom de l'écosystème dans OSV (« crates.io », « PyPI », « VSCode ») : dans l'adresse et dans les fiches.
    pub ecosysteme: &'static str,
    pub lieu: (&'static str, &'static str),
    pub garde: Garde,
}

/// crates.io : 3 248 fiches le 1er déc. 2026 (RUSTSEC 1 574, GHSA 1 648, MAL 26). Le plancher, quatre cinquièmes
/// d'aujourd'hui, est le seuil même du rétrécissement : il borne ce qu'une première copie peut cacher ; une première
/// copie forgée sous le vrai compte divisé par 1,25 fait refuser les vrais exports pendant `BASE_MAX` au plus (dit).
pub(crate) const CRATES: Export = Export {
    ecosysteme: "crates.io",
    lieu: (DOSSIER, "crates.io-all.zip"),
    garde: Garde {
        plancher: 2_600,
        gonflement_min: 0,
        base_max: BASE_MAX,
        mesurer: mesurer_export,
    },
};

/// PyPI : 27 141 fiches le 1er déc. 2026 (MAL 12 143, PYSEC 8 025, GHSA 6 961), 79 Mio décompressés (15 % de
/// `BORNES.total`), 22 fois au plus ses octets compressés. Le plancher, quatre cinquièmes d'aujourd'hui comme pour
/// crates.io, borne seulement ce qu'une première copie peut cacher (un cinquième au plus) : une première copie forgée
/// entre le plancher et le vrai compte divisé par 1,25 fait refuser les vrais exports comme gonflés pendant `BASE_MAX`
/// au plus, et c'est dit en réserve. Le canari de la veille de nuit redit chaque nuit le compte, le total décompressé
/// et les entrées écartées.
pub(crate) const PYPI: Export = Export {
    ecosysteme: "PyPI",
    lieu: (DOSSIER, "PyPI-all.zip"),
    garde: Garde {
        plancher: 21_700,
        gonflement_min: 0,
        base_max: BASE_MAX,
        mesurer: mesurer_export,
    },
};

/// VS Code : 21 fiches `MAL-` le 1er déc. 2026 (extensions de VS Code et d'Open VSX). Si petit qu'une vague de six
/// extensions malveillantes ferait plus d'un quart d'un coup : un gonflement n'y est refusé qu'au-delà de 50 fiches
/// de plus (une copie forgée gonflée d'autant ne bloque les vraies, rétrécies face à elle, que `BASE_MAX` au plus).
pub(crate) const VSCODE: Export = Export {
    ecosysteme: "VSCode",
    lieu: (DOSSIER, "VSCode-all.zip"),
    garde: Garde {
        plancher: 16,
        gonflement_min: 50,
        base_max: BASE_MAX,
        mesurer: mesurer_export,
    },
};

pub(crate) const EXPORTS: [&Export; 3] = [&CRATES, &PYPI, &VSCODE];

/// La liste des fiches de npm : 233 372 lignes le 1er déc. 2026.
pub(crate) const LISTE_NPM: (&str, &str) = (DOSSIER, "npm-modified_id.csv");
pub(crate) const GARDE_NPM: Garde = Garde {
    plancher: 186_000,
    gonflement_min: 0,
    base_max: BASE_MAX,
    mesurer: mesurer_liste_npm,
};
/// L'index des fiches `MAL-` de npm lues une à une : tiré d'elles, scellé comme les copies.
pub(crate) const INDEX_NPM: (&str, &str) = (DOSSIER, "npm-mal.json");
/// Au premier passage, les fiches `MAL-` modifiées dans les trente derniers jours : plus anciennes, elles ne sont
/// jamais lues (dit en note du résultat, et dans les documents : un projet installé avant n'est pas couvert par elles).
const FENETRE_NPM: Duration = Duration::from_hours(30 * 24);
/// Fiches demandées au plus par bilan : le reste attend le bilan suivant, et c'est dit.
pub(crate) const FICHES_PAR_BILAN: usize = 1_000;
/// Demandes en même temps.
const FILS_NPM: usize = 8;
/// Le temps de demander les fiches d'un bilan : au-delà, le reste attend le bilan suivant.
const DEMANDES_NPM_MAX: Duration = Duration::from_mins(3);
/// L'index ne garde pas plus de fiches : au-delà, les plus anciennes partent (`depuis` avance, et c'est dit).
const INDEX_MAX: usize = 400_000;
/// Une part de chaque bilan pour les fiches les plus récentes de la liste : un arriéré (premier passage, liste
/// remodifiée d'un coup, fiches qui échouent en tête) ne fait pas attendre sans fin une `MAL-` du jour.
const RECENTES_PAR_BILAN: usize = FICHES_PAR_BILAN / 4;
/// Une fiche qui échoue par sa faute à autant de bilans (404 ou 410, réponse 200 illisible ou trop grosse) n'est plus
/// attendue : nommée en réserve, elle est relue au plus une fois par `RELECTURE_NPM` (`RELUES_NPM` par bilan au
/// moins, le reste du plafond d'un bilan au plus) jusqu'à ce qu'elle soit relue saine (elle sort alors de la liste des
/// échecs) ou que la liste ne la nomme plus. Une panne du transport (pas de réponse, 5xx, 429, autre code) ne compte
/// jamais : la fiche reste « pas encore lue ». Un échec « fautif » ne compte que si une fiche du même bilan a été
/// posée saine (un témoin) : un mandataire qui rend sa page à toutes les fiches n'en met aucune en échec.
const ESSAIS_NPM: u8 = 3;
const RELECTURE_NPM: Duration = Duration::from_hours(24);
const RELUES_NPM: usize = 32;
/// Fiches en échec gardées au plus : au-delà, une nouvelle reste « pas encore lue » (comptée, jamais tue), et la
/// réserve dit la liste pleine.
const EN_ECHEC_MAX: usize = 1_000;
/// Au-delà de cette avance sur l'horloge, un index daté dans le futur est traité comme les autres refus (mis de côté,
/// refait, dit) : une horloge qui retarde d'une heure ou deux (double démarrage) le rattrape, pas une date réglée des
/// jours trop loin.
const AVANCE_INDEX_MAX: u64 = 48 * 3_600;
/// La pause avant de relire un index lu « changé hors de Vanguard » au jugement : un autre bilan a pu l'écrire entre
/// sa copie et son sceau.
const PAUSE_RELECTURE_INDEX: Duration = Duration::from_secs(1);
/// Un index refait parce que celui gardé a été refusé : dit en réserve pendant ce temps (les fiches lues avant sa
/// fenêtre ne sont plus jugées), puis la note « signalés depuis le » le dit seule.
const REFAIT_DIT: Duration = BASE_MAX;
/// Une fiche réduite de l'index (JSON) : au-delà, ses paquets sont gardés « toutes versions » (prudent : un nom
/// touché crie, jamais il ne se tait), pour que 1 000 fiches forgées d'un Mio ne fassent pas un index de 1 Gio.
const FICHE_NPM_MAX: usize = 64 << 10;
/// Une fiche réduite plus grosse n'est pas normale (une vraie en fait environ 220 octets) : l'index plein, elles sont
/// repliées « toutes versions » ; celles qui restent plus grosses partent les premières (en échec « chassée de l'index
/// plein », nommées), avant toute fiche ancienne, pour que 1 000 fiches forgées ne chassent pas des centaines de
/// milliers de vraies.
const FICHE_NPM_GROSSE: usize = 8 << 10;
/// Versions et événements gardés au plus par paquet d'une fiche réduite (même repli au-delà).
const VERSIONS_NPM_MAX: usize = 1_000;
const EVENEMENTS_NPM_MAX: usize = 64;
/// L'index écrit ou relu au plus. Une fiche réduite fait environ 220 octets en JSON (un paquet, « introduced 0 » ;
/// mesuré par l'essai `index_borne_en_octets`, plus avec des versions) : 400 000 fiches feraient 88 Mo et plus.
/// Avant d'écrire, l'index est donc aussi borné en octets (les plus anciennes partent, `depuis` avance et le dit) ;
/// relu au-delà, il n'est pas cru (refait, et dit).
const INDEX_OCTETS_MAX: u64 = 64 << 20;
/// Ce que le jugement retient d'un écosystème (noms, versions, plages, résumés, en octets à peu près) : les vrais
/// exports en retiennent quelques dizaines de Mo ; un export forgé (512 Mio de fiches aux longues listes de versions)
/// en demanderait plusieurs Gio et ferait tomber le bilan entier. Au-delà, la copie est dite démesurée, jamais lue
/// en partie comme si elle était entière.
pub(crate) const RETENUS_MAX: usize = 128 << 20;

/// Ce que la lecture d'un export a vu : fiches lues, entrées écartées (hors bornes, nom qui n'est pas un fichier à
/// plat, fiche illisible), et octets décompressés des fiches données (le canari de nuit les compare à
/// `BORNES.total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Parcours {
    pub lues: usize,
    pub ecartees: usize,
    pub decompresses: usize,
}

/// Les fiches d'un export, une à une, données à `rappel` ; `Err` : l'archive est refusée (forme, nombre, délai).
pub(crate) fn parcourir(
    octets: &[u8],
    echeance: Instant,
    rappel: &mut dyn FnMut(fiche::Fiche),
) -> Result<Parcours, zip::Defaut> {
    let mut lues = 0usize;
    let mut illisibles = 0usize;
    let mut decompresses = 0usize;
    let p = zip::fiches_avant(octets, &BORNES, RAPPORT, echeance, &mut |_, contenu, _| {
        decompresses = decompresses.saturating_add(contenu.len());
        match fiche::lire(contenu) {
            Some(f) => {
                lues = lues.saturating_add(1);
                rappel(f);
            }
            None => illisibles = illisibles.saturating_add(1),
        }
    })?;
    Ok(Parcours {
        lues,
        ecartees: p.hors_bornes.saturating_add(p.ecartees).saturating_add(illisibles),
        decompresses,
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

/// Toutes les adresses que le programme demande, à leur vraie base (une fiche `MAL-` pour exemple) : l'essai des
/// envois (`http::envois`) vérifie que chacune passe `http::permise`, sans rien joindre.
#[cfg(test)]
pub(crate) fn adresses_vraies() -> Vec<String> {
    let mut v: Vec<String> = EXPORTS.iter().map(|e| adresse_export(BASE, e)).collect();
    v.push(adresse_liste_npm(BASE));
    v.extend(adresse_fiche_npm(BASE, "MAL-2026-19050"));
    v
}

/// Les `n` fiches `MAL-` de npm les plus récentes d'une liste (de la plus récente à la plus ancienne, sans doublon), à
/// leur vraie adresse : le canari des fiches de npm, qui passe à la suivante quand la plus récente est retirée.
#[cfg(test)]
pub(crate) fn adresses_vraies_fiches_npm_recentes(liste: &[u8], n: usize) -> Vec<(String, String)> {
    let Some(l) = npm::lire(liste) else {
        return Vec::new();
    };
    let mut mal: Vec<(i64, &str)> = l.lues.iter().copied().filter(|(_, id)| npm::mal_sure(id)).collect();
    mal.sort_by_key(|(d, _)| std::cmp::Reverse(*d));
    let mut vues = std::collections::HashSet::new();
    mal.into_iter()
        .filter(|(_, id)| vues.insert(*id))
        .filter_map(|(_, id)| Some((id.to_string(), adresse_fiche_npm(BASE, id)?)))
        .take(n)
        .collect()
}

/// Une fiche `MAL-` de npm reçue, lisible et retirée : elle ne juge rien, sa forme « paquet de npm » ne se vérifie
/// pas sur elle.
#[cfg(test)]
pub(crate) fn fiche_npm_retiree(id: &str, octets: &[u8]) -> bool {
    fiche_npm(id, 0, octets).is_some_and(|f| f.retiree)
}

/// Une fiche `MAL-` de npm reçue que le bilan garderait (`fiche_npm`) et qui juge un paquet : le verdict du canari.
/// Non retirée sans aucun paquet de npm (`affected` renommé, écosystème écrit autrement), elle serait gardée sans
/// rien juger : refusée ici, pour que le changement de forme se voie dans la nuit.
#[cfg(test)]
pub(crate) fn fiche_npm_lisible(id: &str, octets: &[u8]) -> bool {
    fiche_npm(id, 0, octets).is_some_and(|f| f.retiree || !f.touches.is_empty())
}

/// Une fiche `MAL-` de npm : une fiche d'OSV au plus, en vingt secondes.
pub(crate) fn demande_fiche_npm(adresse: &str) -> crate::http::Demande<'_> {
    crate::http::Demande {
        taille_max: u64::try_from(fiche::FICHE_MAX).unwrap_or(u64::MAX),
        ..crate::http::Demande::get(adresse, Duration::from_secs(20))
    }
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
    /// La date de sa ligne dans la liste quand elle a été lue (et non le `modified` de la fiche, qui peut la
    /// précéder) : une ligne plus récente la fait relire, une ligne égale non.
    pub ligne: i64,
    pub retiree: bool,
    pub touches: Vec<fiche::Touche>,
}

/// Pourquoi une fiche `MAL-` de npm n'a pas été lue, par sa faute (gardé dans l'index : sans texte, dit dans la langue
/// du bilan). Une panne du transport n'en est jamais une (`RaisonNpm::de`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RaisonNpm {
    /// Reçue, mais pas une fiche lisible, ou pas celle demandée (une page de blocage d'un mandataire en 200).
    Illisible,
    /// 404 ou 410 : la fiche n'est pas (ou plus) à son adresse.
    Reponse(u16),
    /// Une réponse plus grosse qu'une fiche (`fiche::FICHE_MAX`).
    TropGrosse,
    /// Lue saine, mais chassée de l'index plein : encore plus grosse que `FICHE_NPM_GROSSE` une fois repliée.
    IndexPlein,
}

impl RaisonNpm {
    /// La faute de la fiche, ou `None` pour une panne du transport (pas de réponse, 5xx, 429, un autre code, travail
    /// sans Internet) : celle-là laisse la fiche « pas encore lue », sans compter un essai.
    fn de(e: Echec) -> Option<RaisonNpm> {
        match e {
            Echec::Reponse(code @ (404 | 410)) => Some(RaisonNpm::Reponse(code)),
            Echec::Illisible => Some(RaisonNpm::Illisible),
            Echec::TropGrosse => Some(RaisonNpm::TropGrosse),
            _ => None,
        }
    }

    fn phrase(self) -> String {
        match self {
            RaisonNpm::Illisible => tr!("illisible", "unreadable").to_string(),
            RaisonNpm::Reponse(code) => trf!("réponse {code}", "answer {code}"),
            RaisonNpm::TropGrosse => tr!("trop grosse", "too large").to_string(),
            RaisonNpm::IndexPlein => tr!("chassée de l'index plein", "evicted from the full index").to_string(),
        }
    }
}

/// Une fiche `MAL-` de npm qui a échoué par sa faute : redemandée à chaque bilan jusqu'à `ESSAIS_NPM` échecs, puis
/// nommée en réserve et relue au plus une fois par `RELECTURE_NPM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EchecNpm {
    pub id: String,
    /// La date de la ligne de la liste qui l'a fait demander : une ligne plus récente la fait redemander.
    pub ligne: i64,
    pub essais: u8,
    pub raison: RaisonNpm,
    /// Le dernier essai, en secondes : la relecture d'un échec durable attend `RELECTURE_NPM` après lui.
    #[serde(default)]
    pub dernier: i64,
}

impl EchecNpm {
    fn durable(&self) -> bool {
        self.essais >= ESSAIS_NPM
    }
}

/// Pourquoi l'index gardé a été refusé, puis refait depuis la fenêtre (gardé sans texte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RaisonRefait {
    /// Le sceau des copies le refuse (changé, effacé sous son sceau, sans sceau, daté dans le futur).
    Copie(crate::cache::Refus),
    /// Pas un index lisible (abîmé, ou d'une forme que cette version ne lit pas).
    Illisible,
    /// Hors de ses bornes (`INDEX_MAX`, `EN_ECHEC_MAX`).
    Demesure,
    /// Plein (`INDEX_MAX`, `INDEX_OCTETS_MAX`) : les plus anciennes fiches sont parties, `depuis` a avancé.
    Plein,
}

impl RaisonRefait {
    fn phrase(self) -> String {
        match self {
            RaisonRefait::Copie(r) => r.raison().to_string(),
            RaisonRefait::Illisible => tr!("illisible", "unreadable").to_string(),
            RaisonRefait::Demesure => tr!("démesuré", "oversized").to_string(),
            RaisonRefait::Plein => tr!("index plein", "index full").to_string(),
        }
    }
}

/// Ce que la mise de côté de l'index refusé a fait (`Tenue::mettre_de_cote`) : la réserve ne nomme `.refuse` que
/// s'il a été posé à ce refus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum MiseDeCote {
    Posee,
    /// Rien à mettre de côté (l'index effacé sous son sceau).
    Rien,
    /// Le disque l'a refusé : l'index refusé a été refait par-dessus.
    Echec,
}

/// Un index refait : quand, et pourquoi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Refait {
    pub le: i64,
    pub raison: RaisonRefait,
    /// `None` : pas un refus (l'index plein), ou noté par une version d'avant.
    #[serde(default)]
    pub de_cote: Option<MiseDeCote>,
}

/// L'index des fiches `MAL-` de npm : chaque ligne `MAL-` de la liste depuis `depuis` y est lue (`fiches`, pour sa
/// ligne la plus récente) ou en échec (`en_echec`) ; les autres sont « pas encore lues » (`a_lire`). Les champs
/// ajoutés plus tard portent `#[serde(default)]` : un index d'une version d'avant reste lu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IndexNpm {
    pub depuis: i64,
    /// Une indication seulement (jamais lue pour choisir les fiches) : la liste est lue sans trou jusqu'à cette date.
    pub jusqu_a: i64,
    pub en_echec: Vec<EchecNpm>,
    pub fiches: Vec<FicheNpm>,
    /// Refait parce que l'index gardé a été refusé : dit en réserve pendant `REFAIT_DIT`.
    #[serde(default)]
    pub refait: Option<Refait>,
}

impl IndexNpm {
    fn neuf(maintenant: i64) -> Self {
        let depuis = maintenant.saturating_sub_unsigned(FENETRE_NPM.as_secs());
        IndexNpm {
            depuis,
            jusqu_a: depuis,
            en_echec: Vec::new(),
            fiches: Vec::new(),
            refait: None,
        }
    }

    /// Ajoute `f`, ou remplace la fiche de même identifiant ; elle n'est plus en échec.
    fn poser(&mut self, f: FicheNpm) {
        self.en_echec.retain(|e| e.id != f.id);
        match self.fiches.iter_mut().find(|g| g.id == f.id) {
            Some(g) => *g = f,
            None => self.fiches.push(f),
        }
    }

    /// Un échec de plus pour `id`, demandée pour sa ligne `ligne`, à `maintenant` : `true` s'il est désormais durable
    /// (nommé, il n'est plus attendu). Une ligne plus récente remet le compte à zéro. La liste pleine : `false`, la
    /// fiche reste « pas encore lue ».
    fn noter_echec(&mut self, id: &str, ligne: i64, raison: RaisonNpm, maintenant: i64) -> bool {
        if let Some(e) = self.en_echec.iter_mut().find(|e| e.id == id) {
            if e.ligne < ligne {
                e.ligne = ligne;
                e.essais = 0;
            }
            e.essais = e.essais.saturating_add(1);
            e.raison = raison;
            e.dernier = maintenant;
            return e.durable();
        }
        if self.en_echec.len() >= EN_ECHEC_MAX {
            return false;
        }
        let e = EchecNpm {
            id: id.to_string(),
            ligne,
            essais: 1,
            raison,
            dernier: maintenant,
        };
        let durable = e.durable();
        self.en_echec.push(e);
        durable
    }

    /// Garde les `n` fiches les plus récentes ; `depuis` passe après la plus vieille ligne retirée (les lignes plus
    /// anciennes ne sont plus lues), les échecs d'avant `depuis` partent avec elles, et l'index le note (`refait`,
    /// « index plein », dit en réserve pendant `REFAIT_DIT` : une perte, jamais une simple date).
    fn garder_les_plus_recentes(&mut self, n: usize, maintenant: i64) {
        if self.fiches.len() <= n {
            return;
        }
        self.fiches.sort_by_key(|f| std::cmp::Reverse(f.ligne));
        self.tronquer_triees(n, maintenant);
    }

    /// Fiches déjà rangées de la plus récente à la plus ancienne.
    fn tronquer_triees(&mut self, n: usize, maintenant: i64) {
        let retiree = self.fiches.get(n).map(|f| f.ligne);
        self.fiches.truncate(n);
        if let Some(r) = retiree {
            self.depuis = self.depuis.max(r.saturating_add(1));
            // Un refus encore dit (sa raison, son `.refuse`) n'est pas remplacé : « index plein » se lit déjà dans
            // `depuis`, que la réserve montre.
            let refus_dit = self.refait.is_some_and(|r| {
                r.raison != RaisonRefait::Plein
                    && maintenant.saturating_sub(r.le) < i64::try_from(REFAIT_DIT.as_secs()).unwrap_or(i64::MAX)
            });
            if !refus_dit {
                self.refait = Some(Refait {
                    le: maintenant,
                    raison: RaisonRefait::Plein,
                    de_cote: None,
                });
            }
        }
        let depuis = self.depuis;
        self.en_echec.retain(|e| e.ligne >= depuis);
        self.jusqu_a = self.jusqu_a.max(self.depuis);
    }

    /// Au-delà d'`INDEX_MAX`, les plus anciennes partent, et c'est dit.
    fn borner(&mut self, maintenant: i64) {
        self.garder_les_plus_recentes(INDEX_MAX, maintenant);
    }

    /// Borne aussi en octets (`INDEX_OCTETS_MAX`, le JSON écrit) : les fiches anormalement grosses
    /// (`FICHE_NPM_GROSSE`) sont d'abord repliées « toutes versions » (prudent : un nom touché crie) ; celles qui le
    /// restent partent ensuite, en échec « chassée de l'index plein » (nommées, relues) ; puis, s'il le faut, les plus
    /// anciennes, jusqu'à ce qu'il tienne.
    fn borner_en_octets(&mut self, maintenant: i64, plafond: u64) {
        let taille = |f: &FicheNpm| serde_json::to_vec(f).map_or(usize::MAX, |o| o.len().saturating_add(1));
        let budget = usize::try_from(plafond).unwrap_or(usize::MAX);
        let mut total = serde_json::to_vec(self).map_or(usize::MAX, |o| o.len());
        if total <= budget {
            return;
        }
        let mut grosses: Vec<(usize, usize)> = self
            .fiches
            .iter()
            .enumerate()
            .map(|(i, f)| (taille(f), i))
            .filter(|(t, _)| *t > FICHE_NPM_GROSSE)
            .collect();
        // Repliées d'abord ; le total suit l'écart de chacune : l'index plein (64 Mio) n'est pas sérialisé de nouveau,
        // ni chaque fiche mesurée deux fois.
        for (t, i) in &mut grosses {
            if let Some(f) = self.fiches.get_mut(*i) {
                f.touches.iter_mut().for_each(toutes_versions);
                let repliee = taille(f);
                total = total.saturating_sub(*t).saturating_add(repliee);
                *t = repliee;
            }
        }
        if total <= budget {
            return;
        }
        grosses.retain(|(t, _)| *t > FICHE_NPM_GROSSE);
        grosses.sort_unstable_by_key(|(t, _)| std::cmp::Reverse(*t));
        let mut parties = std::collections::HashSet::new();
        for (t, i) in grosses {
            if total <= budget {
                break;
            }
            total = total.saturating_sub(t);
            parties.insert(i);
        }
        if !parties.is_empty() {
            let mut k = 0usize;
            let mut en_trop = Vec::new();
            self.fiches.retain(|f| {
                let garde = !parties.contains(&k);
                k = k.saturating_add(1);
                if !garde {
                    en_trop.push((f.id.clone(), f.ligne));
                }
                garde
            });
            for (id, ligne) in en_trop {
                self.noter_durable(&id, ligne, RaisonNpm::IndexPlein, maintenant);
            }
            total = serde_json::to_vec(self).map_or(usize::MAX, |o| o.len());
            if total <= budget {
                return;
            }
        }
        // La coupe change aussi les dates, les échecs et la mention « index plein ».
        // Recompter seulement cet en-tête après chaque coupe, sans réencoder 64 Mio.
        let entete = |index: &mut Self| {
            let fiches = std::mem::take(&mut index.fiches);
            let octets = serde_json::to_vec(index).map_or(usize::MAX, |o| o.len());
            index.fiches = fiches;
            octets
        };
        self.fiches.sort_by_key(|f| std::cmp::Reverse(f.ligne));
        let mut hors_fiches = entete(self);
        while total > budget && !self.fiches.is_empty() {
            let mut n = self.fiches.len();
            for f in self.fiches.iter().rev() {
                n = n.saturating_sub(1);
                total = total.saturating_sub(taille(f));
                if total <= budget {
                    break;
                }
            }
            self.tronquer_triees(n, maintenant);
            let contenu = total.saturating_sub(hors_fiches);
            hors_fiches = entete(self);
            total = contenu.saturating_add(hors_fiches);
        }
    }

    /// Un échec durable d'emblée pour `id` (une fiche que l'index ne peut pas garder) : nommé en réserve et relu
    /// comme les autres. La liste pleine : rien, la fiche reste « pas encore lue » (dit).
    fn noter_durable(&mut self, id: &str, ligne: i64, raison: RaisonNpm, maintenant: i64) {
        for _ in 0..ESSAIS_NPM {
            if self.noter_echec(id, ligne, raison, maintenant) {
                break;
            }
        }
    }

    /// Les fiches `MAL-` de `lignes` (la liste) encore à lire, des plus anciennes aux plus récentes : toutes celles
    /// modifiées depuis `depuis` (la ligne la plus récente d'un même identifiant), sauf celles déjà lues (ou en échec
    /// durable) pour une ligne aussi récente. Aucun seuil de date : une ligne écrite en retard, ou tue par une liste
    /// puis rendue par la suivante, est lue dès qu'elle est là. Le bilan les demande ; le jugement les compte comme
    /// « pas encore lues », d'après les copies seules (hors ligne aussi).
    fn a_lire<'a>(&self, lignes: &[(i64, &'a str)]) -> Vec<(i64, &'a str)> {
        use std::collections::HashMap;
        let mut vues: HashMap<&str, i64> = self.fiches.iter().map(|f| (f.id.as_str(), f.ligne)).collect();
        vues.extend(
            self.en_echec
                .iter()
                .filter(|e| e.durable())
                .map(|e| (e.id.as_str(), e.ligne)),
        );
        let mut plus_recente: HashMap<&'a str, i64> = HashMap::new();
        for &(date, id) in lignes {
            if date >= self.depuis && npm::mal_sure(id) {
                let d = plus_recente.entry(id).or_insert(date);
                *d = (*d).max(date);
            }
        }
        let mut v: Vec<(i64, &'a str)> = plus_recente
            .into_iter()
            .filter(|(id, date)| vues.get(id).is_none_or(|vue| vue < date))
            .map(|(id, date)| (date, id))
            .collect();
        v.sort_unstable();
        v
    }

    /// Les échecs durables à relire à `maintenant` : leur dernier essai date d'au moins `RELECTURE_NPM`, sauf ceux
    /// déjà candidats (`deja`), les plus anciens d'abord, `n` au plus. Leur relecture ne fait jamais de trou.
    fn a_relire(&self, maintenant: i64, deja: &std::collections::HashSet<&str>, n: usize) -> Vec<(i64, String)> {
        let avant = maintenant.saturating_sub_unsigned(RELECTURE_NPM.as_secs());
        let mut v: Vec<&EchecNpm> = self
            .en_echec
            .iter()
            .filter(|e| e.durable() && e.dernier <= avant && !deja.contains(e.id.as_str()))
            .collect();
        v.sort_by_key(|e| e.dernier);
        v.into_iter().take(n).map(|e| (e.ligne, e.id.clone())).collect()
    }
}

/// L'index gardé : absent, refusé (il sera refait, et dit), ou lu.
#[derive(Debug, PartialEq, Eq)]
enum IndexLu {
    Absent,
    Refuse(RaisonRefait),
    Lu(IndexNpm),
}

/// L'index gardé au lieu `lieu`. Refusé, jamais « absent » : changé ou illisible, il est mis de côté et refait depuis
/// la fenêtre ; effacé sous son sceau, il est refait ; la perte est dite. Daté dans le futur de moins
/// d'`AVANCE_INDEX_MAX`, il est gardé tel quel.
fn index_npm_au(lieu: (&str, &str)) -> IndexLu {
    index_npm_de(crate::cache::gardee(lieu, INDEX_OCTETS_MAX))
}

/// L'index d'après la lecture de sa copie.
fn index_npm_de(lue: Result<Option<(Vec<u8>, Duration)>, crate::cache::Refus>) -> IndexLu {
    let octets = match lue {
        Ok(None) => return IndexLu::Absent,
        Ok(Some((octets, _))) => octets,
        Err(r) => return IndexLu::Refuse(RaisonRefait::Copie(r)),
    };
    let Ok(i) = serde_json::from_slice::<IndexNpm>(&octets) else {
        return IndexLu::Refuse(RaisonRefait::Illisible);
    };
    if i.fiches.len() <= INDEX_MAX && i.en_echec.len() <= EN_ECHEC_MAX {
        IndexLu::Lu(i)
    } else {
        IndexLu::Refuse(RaisonRefait::Demesure)
    }
}

/// Écrit l'index, scellé, sous le verrou tenu depuis sa lecture, borné d'abord en octets (`INDEX_OCTETS_MAX`) ; `Err`
/// seulement si le disque refuse.
fn garder_index(tenue: &crate::cache::Tenue<'_>, index: &mut IndexNpm, maintenant: i64) -> std::io::Result<()> {
    index.borner_en_octets(maintenant, INDEX_OCTETS_MAX);
    let octets = serde_json::to_vec(index).map_err(std::io::Error::other)?;
    if u64::try_from(octets.len()).unwrap_or(u64::MAX) > INDEX_OCTETS_MAX {
        return Err(std::io::Error::other("index démesuré"));
    }
    tenue.garder(&octets)
}

/// Un paquet touché, gardé « toutes versions » : sa fiche ne se garde pas en entier, le nom seul la juge (prudent).
fn toutes_versions(t: &mut fiche::Touche) {
    t.versions = Vec::new();
    t.plages = vec![fiche::Plage {
        genre: fiche::Genre::Ecosysteme,
        evenements: vec![fiche::Evenement::Introduite("0".into())],
    }];
}

/// La fiche `MAL-` reçue pour `id` (demandée pour sa ligne `ligne`), réduite à ses paquets de npm et bornée
/// (`VERSIONS_NPM_MAX`, `EVENEMENTS_NPM_MAX`, `FICHE_NPM_MAX`) ; `None` : elle n'est pas lisible, ou n'est pas celle
/// demandée.
fn fiche_npm(id: &str, ligne: i64, octets: &[u8]) -> Option<FicheNpm> {
    let f = fiche::lire(octets).filter(|f| f.id == id && f.malveillante())?;
    let mut r = FicheNpm {
        id: f.id,
        ligne,
        retiree: f.retiree,
        touches: f.touches.into_iter().filter(|t| t.ecosysteme == "npm").collect(),
    };
    for t in &mut r.touches {
        let evenements: usize = t.plages.iter().map(|p| p.evenements.len()).sum();
        if t.versions.len() > VERSIONS_NPM_MAX || evenements > EVENEMENTS_NPM_MAX {
            toutes_versions(t);
        }
    }
    if serde_json::to_vec(&r).map_or(true, |o| o.len() > FICHE_NPM_MAX) {
        r.touches.iter_mut().for_each(toutes_versions);
    }
    Some(r)
}

/// Ce qu'a donné la lecture des fiches `MAL-` de npm pendant un bilan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EtatNpm {
    /// Fiches `MAL-` de la liste pas encore lues (plafond du bilan, délai, panne) : attendent un bilan suivant.
    pub restantes: usize,
    /// La première raison d'une demande qui n'a rien donné.
    pub echec: Option<Echec>,
    /// L'index n'a pas pu être gardé (disque plein, démesuré, ou tenu par un autre bilan) : l'index d'avant sert.
    pub non_garde: bool,
    /// Des fiches ont échoué « par leur faute » sans qu'aucune fiche de ce bilan ne soit posée saine, pas même le
    /// témoin : un mandataire qui rend sa page à tout ? Leurs échecs ne sont pas comptés (elles restent à lire), dit.
    pub sans_temoin: bool,
}

/// Ce qu'a donné une fiche demandée.
enum Issue {
    /// Pas demandée (plafond, délai) : toujours à lire.
    PasDemandee,
    /// Reçue et lisible.
    Lue(FicheNpm),
    /// Un échec qui serait la faute de la fiche (404 ou 410, illisible, trop grosse) : compté seulement avec un
    /// témoin sain du même bilan.
    Fautive(RaisonNpm),
    /// Une panne du transport : ne compte jamais.
    Panne,
}

/// Ce que dit la réponse `recue` pour `id` (demandée pour sa ligne `date`) ; la première panne notée dans `etat`.
fn issue(etat: &mut EtatNpm, (date, id): (i64, &str), recue: Option<Recue>) -> Issue {
    match recue {
        None => Issue::PasDemandee,
        Some(Ok(octets)) => fiche_npm(id, date, &octets).map_or_else(
            || {
                etat.echec.get_or_insert(Echec::Illisible);
                Issue::Fautive(RaisonNpm::Illisible)
            },
            Issue::Lue,
        ),
        Some(Err(e)) => {
            etat.echec.get_or_insert(e);
            RaisonNpm::de(e).map_or(Issue::Panne, Issue::Fautive)
        }
    }
}

/// Une fiche demandée pour `id` (sa ligne `date`) : posée dans l'index, ou son échec noté quand c'est la faute de la
/// fiche et qu'un témoin de ce bilan a été lu sain. `true` : lue, ou en échec durable (elle n'est plus attendue) ;
/// `false` : toujours à lire (pas demandée, panne du transport, travail sans Internet, sans témoin, échec pas encore
/// durable).
fn recevoir(index: &mut IndexNpm, (date, id): (i64, &str), issue: Issue, temoin: bool, maintenant: i64) -> bool {
    match issue {
        Issue::Lue(f) => {
            index.poser(f);
            true
        }
        Issue::Fautive(r) if temoin => index.noter_echec(id, date, r, maintenant),
        Issue::Fautive(_) | Issue::Panne | Issue::PasDemandee => false,
    }
}

/// Les positions des candidates demandées à ce bilan : toutes si elles tiennent, sinon les plus anciennes et une part
/// (`RECENTES_PAR_BILAN`) des plus récentes.
fn choisies(candidates: usize) -> Vec<usize> {
    if candidates <= FICHES_PAR_BILAN {
        return (0..candidates).collect();
    }
    let anciennes = FICHES_PAR_BILAN.saturating_sub(RECENTES_PAR_BILAN);
    (0..anciennes)
        .chain(candidates.saturating_sub(RECENTES_PAR_BILAN)..candidates)
        .collect()
}

/// Lit les fiches `MAL-` nouvelles de la liste de npm (`liste`, la copie gardée), une à une sous `base`, relit
/// quelques échecs durables, et met l'index de `lieu` à jour. `maintenant` : l'heure, en secondes.
///
/// Une fiche n'est « lue » que reçue et posée, ou en échec durable par sa faute ; toute autre reste candidate aux
/// bilans suivants (`IndexNpm::a_lire`), comptée « pas encore lue ». `jusqu_a` s'arrête au premier trou (indication).
fn lire_fiches_npm(base: &str, liste: &[u8], lieu: (&str, &str), maintenant: i64) -> EtatNpm {
    let mut etat = EtatNpm {
        restantes: 0,
        echec: None,
        non_garde: false,
        sans_temoin: false,
    };
    let Some(lignes) = npm::lire(liste) else {
        etat.echec = Some(Echec::Illisible);
        return etat;
    };
    // L'index lu et réécrit sous son verrou : jamais lu entre sa copie et son sceau (refusé à tort, puis écrasé), ni
    // réécrit par un autre bilan entre les deux. Tenu ailleurs au-delà de l'attente : rien n'est lu ni écrit, dit.
    let Ok(tenue) = crate::cache::tenir(lieu) else {
        etat.non_garde = true;
        return etat;
    };
    let (mut index, neuf) = match index_npm_de(tenue.gardee(INDEX_OCTETS_MAX)) {
        IndexLu::Lu(i) => (i, false),
        IndexLu::Absent => (IndexNpm::neuf(maintenant), true),
        // Daté dans le futur de peu (une horloge qui retarde) : rien n'est réécrit ; l'index resservira quand
        // l'horloge l'aura rattrapé, et `source_npm` le dit. Au-delà d'`AVANCE_INDEX_MAX`, refusé comme les autres.
        IndexLu::Refuse(RaisonRefait::Copie(crate::cache::Refus::DateFuture(avance))) if avance <= AVANCE_INDEX_MAX => {
            return etat;
        }
        // Refusé autrement : mis de côté (`.refuse`, gardé pour examen ; il ne se remet pas tel quel), refait depuis
        // la fenêtre, et la perte est gardée dans l'index pour être dite (`source_npm`), avec ce que la mise de côté
        // a fait.
        IndexLu::Refuse(raison) => {
            let de_cote = match tenue.mettre_de_cote() {
                Ok(true) => MiseDeCote::Posee,
                Ok(false) => MiseDeCote::Rien,
                Err(_) => MiseDeCote::Echec,
            };
            let mut i = IndexNpm::neuf(maintenant);
            i.refait = Some(Refait {
                le: maintenant,
                raison,
                de_cote: Some(de_cote),
            });
            (i, true)
        }
    };
    let candidates = index.a_lire(&lignes.lues);
    let positions = choisies(candidates.len());
    let deja: std::collections::HashSet<&str> = candidates.iter().map(|(_, id)| *id).collect();
    // Le reste du plafond va aux relectures quand les candidates ne le remplissent pas.
    let relire = index.a_relire(
        maintenant,
        &deja,
        RELUES_NPM.max(FICHES_PAR_BILAN.saturating_sub(positions.len())),
    );
    let a_demander: Vec<(i64, &str)> = positions
        .iter()
        .filter_map(|&p| candidates.get(p).copied())
        .chain(relire.iter().map(|(l, id)| (*l, id.as_str())))
        .collect();
    let mut recues = demander_fiches_npm(base, &a_demander).into_iter();
    let mut par_candidate: Vec<Option<Recue>> = std::iter::repeat_with(|| None).take(candidates.len()).collect();
    for &p in &positions {
        if let Some(place) = par_candidate.get_mut(p) {
            *place = recues.next();
        }
    }
    let issues: Vec<Issue> = candidates
        .iter()
        .zip(par_candidate)
        .map(|(&c, r)| issue(&mut etat, c, r))
        .collect();
    let des_relectures: Vec<Issue> = relire
        .iter()
        .zip(recues)
        .map(|((l, id), r)| issue(&mut etat, (*l, id), Some(r)))
        .collect();
    // Le témoin : une fiche de ce bilan posée saine. Sans elle, avant de compter un échec « fautif », la fiche déjà
    // lue la plus récente est redemandée : un mandataire qui rend sa page à toutes les fiches ne les met pas en échec.
    let fautives = issues
        .iter()
        .chain(&des_relectures)
        .any(|i| matches!(i, Issue::Fautive(_)));
    let mut temoin = issues.iter().chain(&des_relectures).any(|i| matches!(i, Issue::Lue(_)));
    let mut change = false;
    if fautives && !temoin {
        let connue = index
            .fiches
            .iter()
            .filter(|f| !f.retiree)
            .max_by_key(|f| f.ligne)
            .map(|f| (f.ligne, f.id.clone()));
        if let Some((ligne, id)) = connue
            && let Some(Ok(octets)) = demander_fiches_npm(base, &[(ligne, id.as_str())]).into_iter().next()
            && let Some(f) = fiche_npm(&id, ligne, &octets)
        {
            index.poser(f);
            temoin = true;
            change = true;
        }
        etat.sans_temoin = !temoin;
    }
    // Changé : une fiche reçue, ou un échec de la fiche noté (jamais une panne du transport seule).
    let change_de = |i: &Issue| match i {
        Issue::Lue(_) => true,
        Issue::Fautive(_) => temoin,
        Issue::Panne | Issue::PasDemandee => false,
    };
    let mut premier_trou: Option<i64> = None;
    for (&candidate, i) in candidates.iter().zip(issues) {
        change |= change_de(&i);
        if !recevoir(&mut index, candidate, i, temoin, maintenant) {
            premier_trou.get_or_insert(candidate.0);
            etat.restantes = etat.restantes.saturating_add(1);
        }
    }
    // Les échecs durables relus : sortis quand ils sont relus sains, jamais un trou s'ils échouent encore. Une
    // relecture qui n'a rien donné (panne, sans témoin) passe quand même son tour : les mêmes ne repassent pas en tête
    // à chaque bilan.
    for ((ligne, id), i) in relire.iter().zip(des_relectures) {
        change |= change_de(&i);
        let compte = matches!(i, Issue::Lue(_)) || (temoin && matches!(i, Issue::Fautive(_)));
        recevoir(&mut index, (*ligne, id), i, temoin, maintenant);
        if !compte && let Some(e) = index.en_echec.iter_mut().find(|e| e.id == *id) {
            e.dernier = maintenant;
            change = true;
        }
    }
    let jusqu_a = match premier_trou {
        None => lignes.lues.iter().map(|(d, _)| *d).max().unwrap_or(index.jusqu_a),
        Some(trou) => trou.saturating_sub(1),
    };
    if jusqu_a > index.jusqu_a {
        index.jusqu_a = jusqu_a;
        change = true;
    }
    // Une fiche en échec que la liste ne nomme plus (retirée d'OSV) n'est plus une réserve ; si elle reparaît, elle
    // redevient candidate (`a_lire` n'a pas de seuil de date).
    let nommees: std::collections::HashSet<&str> = lignes.lues.iter().map(|(_, id)| *id).collect();
    let avant = index.en_echec.len();
    index.en_echec.retain(|e| nommees.contains(e.id.as_str()));
    change |= index.en_echec.len() != avant;
    if change || neuf {
        index.borner(maintenant);
        etat.non_garde = garder_index(&tenue, &mut index, maintenant).is_err();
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
                        Some(adresse) => crate::cache::fiche(demande_fiche_npm(&adresse)),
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

impl Rafraichi {
    /// Rien de tenté (pendant les essais).
    pub(crate) const RIEN: Rafraichi = Rafraichi {
        exports: [None; 3],
        liste_npm: None,
        npm: None,
    };
}

/// Le rafraîchissement du bilan en cours, fait une seule fois par bilan (les règles qui lisent OSV le partagent).
static DU_BILAN: crate::machine::ParBilan<Arc<Rafraichi>> = crate::machine::ParBilan::new();

/// Rafraîchit les copies au bilan (les règles d'OSV l'appellent, une fois par bilan pour toutes) : chaque fichier
/// redemandé quand sa copie a `FRAICHE` ou plus, jamais hors ligne (`crate::cache`), rien pendant les essais (qui
/// passent par `rafraichir_sous`, vers un serveur local).
pub(crate) fn rafraichir() -> Arc<Rafraichi> {
    DU_BILAN.lire(|| {
        if cfg!(test) || essai_du_programme() {
            return Arc::new(Rafraichi::RIEN);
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
                    crate::cache::liste_gardee(demande_export(&adresse), lieu, FRAICHE, export_lisible, &e.garde).manque
                })
            })
            .collect();
        let adresse = adresse_liste_npm(base);
        let l = crate::cache::liste_gardee(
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
        .map(|(octets, _)| lire_fiches_npm(base, &octets, index, crate::cache::maintenant_signe()));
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
    /// La fiche nomme une faille (`fiche::Fiche::faille_nommee`).
    pub faille_nommee: bool,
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
    /// premier passage) ; et celles qui attendent un bilan suivant, comptées d'après les copies seules.
    pub depuis: Option<i64>,
    pub restantes: usize,
    /// npm : les fiches en échec durable, nommées (« MAL-2026-1 (réponse 404) »).
    pub illisibles: Vec<String>,
    /// npm : la liste des fiches en échec est pleine (`EN_ECHEC_MAX`) : un nouvel échec reste « pas encore lu ».
    pub echecs_pleins: bool,
    /// Ce que le rafraîchissement de ce bilan n'a pas pu faire (export refusé par sa garde, en panne, travail sans
    /// Internet, index non gardé) : la copie d'avant sert, et c'est dit.
    pub refus: Vec<String>,
    /// Ce que le jugement retient, en octets à peu près (`RETENUS_MAX`).
    pub retenus: usize,
    /// `RETENUS_MAX` dépassé : la copie n'est pas lue.
    pub demesuree: bool,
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
        if self.demesuree {
            return;
        }
        let table = if malveillante { &mut self.mal } else { &mut self.failles };
        // Les CVE d'une faille sont recopiées dans l'avis de chaque paquet touché : comptées à chaque fois.
        let cves = if malveillante {
            0
        } else {
            f.cves
                .iter()
                .fold(0usize, |n, c| n.saturating_add(c.len()).saturating_add(24))
        };
        for t in f.touches.into_iter().filter(|t| t.ecosysteme == eco.nom_osv()) {
            // Chaque chaîne coûte son texte et sa place (24 octets) ; un avis, ses champs.
            let cout = t
                .versions
                .iter()
                .map(String::len)
                .chain(t.plages.iter().flat_map(|p| {
                    p.evenements.iter().map(|e| match e {
                        fiche::Evenement::Introduite(v)
                        | fiche::Evenement::Corrigee(v)
                        | fiche::Evenement::DerniereTouchee(v)
                        | fiche::Evenement::Limite(v) => v.len(),
                    })
                }))
                .fold(
                    f.id.len()
                        .saturating_add(f.resume.len())
                        .saturating_add(t.nom.len())
                        .saturating_add(cves)
                        .saturating_add(128),
                    |n, l| n.saturating_add(l).saturating_add(24),
                );
            let Some(n) = self.retenus.checked_add(cout).filter(|&n| n <= RETENUS_MAX) else {
                self.demesuree = true;
                return;
            };
            self.retenus = n;
            table
                .entry(verrous::nom_normalise(eco, &t.nom))
                .or_default()
                .push(Avis {
                    id: f.id.to_string(),
                    resume: f.resume.to_string(),
                    cves: if malveillante { Vec::new() } else { f.cves.to_vec() },
                    faille_nommee: f.faille_nommee,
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
    faille_nommee: bool,
    touches: Vec<fiche::Touche>,
}

/// La phrase d'une copie qui manque ou ne peut pas être crue.
fn phrase_de_refus(r: crate::cache::Refus) -> String {
    trf!("copie gardée refusée, {}", "kept copy refused, {}", r.raison())
}

/// La phrase d'un rafraîchissement qui n'a pas remplacé la copie à ce bilan : la copie d'avant sert.
fn phrase_rafraichi(e: Echec) -> String {
    let pourquoi = match e {
        Echec::HorsLigne => tr!("travail sans Internet", "working offline").to_string(),
        Echec::Reponse(code) => trf!("réponse {code}", "answer {code}"),
        Echec::SansReponse => tr!("pas de réponse, pas d'Internet ?", "no answer, no Internet?").to_string(),
        Echec::TropGrosse => tr!("réponse trop grosse", "answer too large").to_string(),
        Echec::Ecriture => tr!(
            "réponse non gardée sur le disque (plein ?)",
            "answer not kept on disk (full?)"
        )
        .to_string(),
        Echec::Illisible => tr!(
            "la réponse n'est pas le fichier (portail, mandataire)",
            "the answer is not the file (portal, proxy)"
        )
        .to_string(),
        Echec::Invraisemblable(i) => trf!("refusée par sa garde : {}", "refused by its guard: {}", i.raison()),
        Echec::CopieRefusee(r, d) => crate::cache::texte_copie_refusee(r, d),
        Echec::Manquante | Echec::Refusee => tr!("refusée", "refused").to_string(),
    };
    trf!("copie non rafraîchie ({pourquoi})", "copy not refreshed ({pourquoi})")
}

/// La copie démesurée (`RETENUS_MAX`).
fn phrase_demesuree() -> String {
    trf!(
        "copie démesurée : plus de {} Mio retenus, non lue",
        "oversized copy: over {} MiB retained, not read",
        RETENUS_MAX >> 20
    )
}

/// La base d'un écosystème, lue dans les copies gardées (jamais téléchargée ici : `rafraichir` l'a fait au bilan).
/// `r` : ce que le rafraîchissement de ce bilan a donné (un refus, une panne, l'index non gardé : dits).
pub(crate) fn source(eco: Ecosysteme, r: &Rafraichi) -> Source {
    source_sous(eco, EXPORTS.map(|e| e.lieu), LISTE_NPM, INDEX_NPM, r)
}

/// `source`, les copies prises aux lieux donnés (ceux de `rafraichir_sous`).
fn source_sous(
    eco: Ecosysteme,
    exports: [(&str, &str); 3],
    liste: (&str, &str),
    index: (&str, &str),
    r: &Rafraichi,
) -> Source {
    let [crates, pypi, vscode] = exports;
    let [e_crates, e_pypi, e_vscode] = r.exports;
    match eco {
        Ecosysteme::Crates => source_export(crates, eco, e_crates),
        Ecosysteme::PyPI => source_export(pypi, eco, e_pypi),
        Ecosysteme::VSCode => source_export(vscode, eco, e_vscode),
        Ecosysteme::Npm => source_npm(liste, index, r),
    }
}

/// La lecture d'un export de `eco` par le jugement, pour le canari de nuit : ce qu'elle a vu, et les octets retenus
/// (face à `RETENUS_MAX` ; au-delà, `demesuree` et la copie ne serait pas lue). `None` : l'archive est refusée.
#[cfg(test)]
pub(crate) fn lecture_jugee(eco: Ecosysteme, octets: &[u8], echeance: Instant) -> Option<(Parcours, usize, bool)> {
    let mut base = Base::default();
    let p = poser_l_export(&mut base, eco, octets, echeance).ok()?;
    Some((p, base.retenus, base.demesuree))
}

/// Les fiches d'un export posées dans `base`, comme le jugement les lit.
fn poser_l_export(base: &mut Base, eco: Ecosysteme, octets: &[u8], echeance: Instant) -> Result<Parcours, zip::Defaut> {
    parcourir(octets, echeance, &mut |f| {
        base.poser(
            eco,
            Posee {
                id: &f.id,
                resume: &f.resume,
                retiree: f.retiree,
                cves: &f.cves,
                faille_nommee: f.faille_nommee,
                touches: f.touches,
            },
        );
    })
}

/// La copie de l'export de `lieu`, pour `eco` ; `echec` : pourquoi ce bilan ne l'a pas rafraîchie.
fn source_export(lieu: (&str, &str), eco: Ecosysteme, echec: Option<Echec>) -> Source {
    let (octets, age) = match crate::cache::gardee(lieu, EXPORT_MAX) {
        Ok(Some(c)) => c,
        Ok(None) => return Source::Manque(tr!("pas encore de copie", "no copy yet").to_string()),
        Err(r) => return Source::Manque(phrase_de_refus(r)),
    };
    let mut base = Base {
        age,
        refus: echec.map(phrase_rafraichi).into_iter().collect(),
        ..Base::default()
    };
    let Some(echeance) = Instant::now().checked_add(LECTURE_MAX) else {
        return Source::Manque(tr!("copie illisible", "unreadable copy").to_string());
    };
    match poser_l_export(&mut base, eco, &octets, echeance) {
        Ok(_) if base.demesuree => Source::Manque(phrase_demesuree()),
        Ok(p) => {
            base.ecartees = p.ecartees;
            Source::Lue(base)
        }
        Err(_) => Source::Manque(tr!("copie illisible", "unreadable copy").to_string()),
    }
}

/// L'index des fiches `MAL-` de npm, daté par la copie de la liste ; les fiches pas encore lues comptées d'après les
/// copies (la liste gardée face à l'index), jamais d'après ce bilan seul : hors ligne aussi, elles sont dites.
fn source_npm(liste: (&str, &str), index: (&str, &str), r: &Rafraichi) -> Source {
    let (octets, age) = match crate::cache::gardee(liste, u64::try_from(npm::CSV_MAX).unwrap_or(u64::MAX)) {
        Ok(Some(c)) => c,
        Ok(None) => return Source::Manque(tr!("pas encore de copie", "no copy yet").to_string()),
        Err(r) => return Source::Manque(phrase_de_refus(r)),
    };
    let Some(lignes) = npm::lire(&octets) else {
        return Source::Manque(tr!("copie illisible", "unreadable copy").to_string());
    };
    let mut lu = index_npm_au(index);
    // Lu « changé hors de Vanguard » : un autre bilan a pu l'écrire entre sa copie et son sceau ; relu une fois.
    if matches!(
        lu,
        IndexLu::Refuse(RaisonRefait::Copie(crate::cache::Refus::HorsVanguard))
    ) {
        std::thread::sleep(PAUSE_RELECTURE_INDEX);
        lu = index_npm_au(index);
    }
    let i = match lu {
        IndexLu::Lu(i) => i,
        IndexLu::Absent => {
            return Source::Manque(tr!("pas encore d'index des fiches", "no index of the records yet").to_string());
        }
        // Daté dans le futur de peu : gardé tel quel, jamais refait par-dessus (l'horloge le rattrapera) ; la sortie
        // est dite.
        IndexLu::Refuse(raison @ RaisonRefait::Copie(crate::cache::Refus::DateFuture(avance)))
            if avance <= AVANCE_INDEX_MAX =>
        {
            return Source::Manque(trf!(
                "index des fiches refusé ({}) : gardé tel quel, relu quand l'horloge l'aura rattrapé ; effacer \
                 {}/{} dans le dossier de Vanguard le fait refaire depuis 30 jours",
                "index of the records refused ({}): kept as is, read again once the clock catches up; deleting \
                 {}/{} in Vanguard's folder has it rebuilt from 30 days back",
                raison.phrase(),
                index.0,
                index.1
            ));
        }
        // Hors ligne, ou avant que le bilan ne le refasse, ou écrit par un autre bilan à cet instant : dit, jamais
        // « pas encore d'index », sans promettre ce que le prochain bilan trouvera.
        IndexLu::Refuse(raison) => {
            return Source::Manque(trf!(
                "index des fiches refusé à ce bilan ({}) ; s'il l'est encore au prochain bilan en ligne, il sera mis \
                 de côté et refait",
                "index of the records refused at this check ({}); if it still is at the next online check, it will \
                 be set aside and rebuilt",
                raison.phrase()
            ));
        }
    };
    let mut base = Base {
        age,
        depuis: Some(i.depuis),
        ecartees: lignes.ecartees,
        restantes: i.a_lire(&lignes.lues).len(),
        echecs_pleins: i.en_echec.len() >= EN_ECHEC_MAX,
        illisibles: i
            .en_echec
            .iter()
            .filter(|e| e.durable())
            .map(|e| format!("{} ({})", e.id, e.raison.phrase()))
            .collect(),
        refus: r.liste_npm.map(phrase_rafraichi).into_iter().collect(),
        ..Base::default()
    };
    if r.npm.is_some_and(|n| n.non_garde) {
        base.refus.push(
            tr!(
                "index des fiches non gardé (disque plein, démesuré, ou tenu par un autre bilan) : l'index d'avant sert",
                "index of the records not kept (disk full, oversized, or held by another check): the previous index \
                 is used"
            )
            .to_string(),
        );
    }
    if r.npm.is_some_and(|n| n.sans_temoin) {
        base.refus.push(
            tr!(
                "des fiches illisibles ou introuvables à ce bilan, aucune lue saine pour témoin (mandataire ?) : \
                 leurs échecs ne sont pas comptés",
                "some records unreadable or missing at this check, none read sound as a witness (proxy?): their \
                 failures are not counted"
            )
            .to_string(),
        );
    }
    let maintenant = crate::cache::maintenant_signe();
    if let Some(r) = i
        .refait
        .filter(|r| maintenant.saturating_sub(r.le) < i64::try_from(REFAIT_DIT.as_secs()).unwrap_or(i64::MAX))
    {
        let date = |s: i64| chrono::DateTime::from_timestamp(s, 0).map(|d| d.format("%Y-%m-%d").to_string());
        base.refus.push(if r.raison == RaisonRefait::Plein {
            trf!(
                "index des fiches plein le {} : les fiches lues avant le {} ne sont plus jugées",
                "index of the records full on {}: records read before {} are no longer judged",
                date(r.le).unwrap_or_default(),
                date(i.depuis).unwrap_or_default()
            )
        } else {
            let de_cote = match r.de_cote {
                Some(MiseDeCote::Posee) => trf!(
                    " (l'ancien mis de côté pour examen : {}.refuse)",
                    " (the old one set aside for review: {}.refuse)",
                    index.1
                ),
                Some(MiseDeCote::Rien) => tr!(" (rien à mettre de côté)", " (nothing to set aside)").to_string(),
                Some(MiseDeCote::Echec) => tr!(
                    " (l'ancien n'a pas pu être mis de côté)",
                    " (the old one could not be set aside)"
                )
                .to_string(),
                None => String::new(),
            };
            trf!(
                "index des fiches refusé ({}) et refait le {}{de_cote} : les fiches lues avant le {} ne sont plus \
                 jugées",
                "index of the records refused ({}) and rebuilt on {}{de_cote}: records read before {} are no longer \
                 judged",
                r.raison.phrase(),
                date(r.le).unwrap_or_default(),
                date(i.depuis).unwrap_or_default()
            )
        });
    }
    // Une fiche non retirée sans aucun paquet de npm ne juge rien : la forme d'OSV a changé ? Comptée, jamais tue.
    let sans_paquet = i.fiches.iter().filter(|f| !f.retiree && f.touches.is_empty()).count();
    if sans_paquet == 1 {
        base.refus.push(
            tr!(
                "1 fiche MAL- sans paquet de npm (forme d'OSV changée ?)",
                "1 MAL- record without an npm package (OSV format changed?)"
            )
            .to_string(),
        );
    } else if sans_paquet > 1 {
        base.refus.push(trf!(
            "{sans_paquet} fiches MAL- sans paquet de npm (forme d'OSV changée ?)",
            "{sans_paquet} MAL- records without an npm package (OSV format changed?)"
        ));
    }
    for f in i.fiches {
        base.poser(
            Ecosysteme::Npm,
            Posee {
                id: &f.id,
                resume: "",
                retiree: f.retiree,
                cves: &[],
                faille_nommee: false,
                touches: f.touches,
            },
        );
    }
    if base.demesuree {
        return Source::Manque(phrase_demesuree());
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

/// Une version écrite, comparée à celles d'une fiche : sans casse ni « v » de tête ; pour PyPI (PEP 440), sans les
/// zéros de fin de sa partie numérique (« 1.0 » est « 1.0.0 »). Comparer plus large ne fait que trouver plus de
/// versions touchées, jamais moins.
fn version_normalisee(eco: Ecosysteme, v: &str) -> String {
    let v = v.trim();
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v).to_ascii_lowercase();
    if eco != Ecosysteme::PyPI {
        return v;
    }
    // PEP 440, des deux côtés (la fiche d'OSV reprend le texte publié, le projet la forme normalisée de pip) :
    // l'époque nulle (« 0! ») et les zéros de tête de chaque nombre (« 8.3.041 ») ne changent pas la version.
    let v = match v.split_once('!') {
        Some((epoque, suite)) if epoque.bytes().all(|b| b == b'0') => suite.to_string(),
        _ => v,
    };
    let fin = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (nombres, reste) = v.split_at(fin);
    let mut parties: Vec<&str> = nombres
        .split('.')
        .map(|n| match n.trim_start_matches('0') {
            "" if !n.is_empty() => "0",
            t => t,
        })
        .collect();
    while parties.len() > 1 && parties.last() == Some(&"0") {
        parties.pop();
    }
    format!("{}{reste}", parties.join("."))
}

/// Une version de PyPI nommée par une fiche, que la normalisation sait lire : un chiffre en tête (après un « v »), et
/// une époque, s'il y en a une, faite de chiffres. Une autre écriture empêche d'épargner : elle ne se compare pas.
fn version_pypi_lisible(v: &str) -> bool {
    let v = v.trim();
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let (epoque, suite) = v.split_once('!').unwrap_or(("0", v));
    !epoque.is_empty() && epoque.bytes().all(|b| b.is_ascii_digit()) && suite.starts_with(|c: char| c.is_ascii_digit())
}

/// Une plage fermée, lue dans l'ordre de ses événements : chaque « introduced » suivi de sa fin (« fixed » ou
/// « last_affected ») avant le suivant, et le dernier aussi. La liste des versions d'OSV la dit alors en entier, d'après
/// la liste du jour (une version publiée plus tard à l'intérieur n'y est qu'une fois la fiche régénérée par OSV).
fn fermee(p: &fiche::Plage) -> bool {
    let mut ouverte = false;
    let mut debuts = 0usize;
    for e in &p.evenements {
        match e {
            fiche::Evenement::Introduite(_) => {
                if ouverte {
                    return false;
                }
                ouverte = true;
                debuts = debuts.saturating_add(1);
            }
            fiche::Evenement::Corrigee(_) | fiche::Evenement::DerniereTouchee(_) => ouverte = false,
            fiche::Evenement::Limite(_) => {}
        }
    }
    debuts > 0 && !ouverte
}

/// Une version de PyPI écrite sous sa seule forme canonique simple : des nombres séparés de points, sans zéro de tête
/// (« 8.3.41 », pas « 8.3.041 », « 0!8.3.41 » ni « 1.0-rc1 », que PEP 440 tient pour d'autres écritures). Seule
/// celle-là peut être dite hors de la liste des versions d'OSV par une comparaison de texte.
fn version_pypi_simple(v: &str) -> bool {
    !v.is_empty()
        && v.split('.')
            .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0')))
}

/// Le verdict d'une fiche pour `paquet` (de même nom) : « toutes versions » seulement pour une plage « introduced 0 »
/// sans fin ; sinon `versions` d'abord, puis les plages. Une version saine épinglée d'un paquet légitime compromis un
/// jour est épargnée quand la fiche dit ses versions touchées en entier.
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
    let eco = paquet.ecosysteme;
    let ecrite = version_normalisee(eco, version);
    if t.versions.iter().any(|v| version_normalisee(eco, v) == ecrite) {
        return Verdict::Touche;
    }
    // Une liste « versions » sans aucune plage est exhaustive (schéma d'OSV) : hors d'elle, épargnée, d'après la liste
    // d'OSV du jour, si la version est écrite d'une seule façon (SemVer lisible ; PyPI : sa forme simple).
    if t.plages.is_empty() {
        let lisible = if eco == Ecosysteme::PyPI {
            version_pypi_simple(version.trim()) && t.versions.iter().all(|v| version_pypi_lisible(v))
        } else {
            semver::lire(version).is_some()
        };
        return if t.versions.is_empty() || !lisible {
            Verdict::AVerifier
        } else {
            Verdict::Epargne
        };
    }
    let sans_git = t.plages.iter().all(|p| p.genre != fiche::Genre::Git);
    // PyPI suit PEP 440, que Vanguard ne compare pas : épargné seulement par la liste des versions d'OSV du jour, quand
    // chaque plage est fermée (une plage ouverte toucherait aussi une version publiée après la fiche) et que la version
    // est écrite sous sa forme simple (une autre écriture de la même version ne se compare pas par le texte).
    if eco == Ecosysteme::PyPI {
        return if sans_git
            && !t.versions.is_empty()
            && t.versions.iter().all(|v| version_pypi_lisible(v))
            && t.plages.iter().all(fermee)
            && version_pypi_simple(version.trim())
        {
            Verdict::Epargne
        } else {
            Verdict::AVerifier
        };
    }
    // Les plages : comparées en SemVer pour crates.io, npm et VS Code (dont la place de marché exige une version
    // SemVer) ; une plage Git ne se compare pas à une version. Épargné seulement si chaque plage a été lue en entier.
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
    if lues > 0 && illisibles == 0 && sans_git {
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
