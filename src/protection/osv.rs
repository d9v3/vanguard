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
//! des projets soient trouvés ou non. Les archives et la liste : au plus une fois par jour par fichier (`FRAICHE`) ;
//! après un échec ou une liste refusée, à un bilan suivant (pas avant un quart d'heure, `socle::cache`). Les fiches
//! `MAL-` de npm : à chaque bilan tant qu'il en reste à lire, 1 000 au plus par bilan, une fiche en échec redemandée
//! au bilan suivant (trois fois au plus, puis nommée en réserve). Sans Internet demandé, rien ne part. Le moment
//! d'une demande ne dit donc rien de ce que fait la personne.
//!
//! LA GARDE (`socle::cache::Garde`) : la date de la fiche la plus récente (`modified`) ne recule pas, le nombre de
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
pub(crate) const LECTURE_MAX: Duration = Duration::from_mins(2);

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
        gonflement_min: 0,
        base_max: BASE_MAX,
        mesurer: mesurer_export,
    },
};

/// PyPI : 27 141 fiches le 1er déc. 2026 (MAL 12 143, PYSEC 8 025, GHSA 6 961), 79 Mio décompressés (15 % de
/// `BORNES.total`), 22 fois au plus ses octets compressés. Le plancher, quatre cinquièmes d'aujourd'hui comme pour
/// crates.io : une première copie forgée au plancher ne bloque pas le vrai export (un quart de plus au plus). Le
/// canari de la veille de nuit redit chaque nuit le compte, le total décompressé et les entrées écartées.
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
/// Les lignes de la liste redemandées en deçà de `jusqu_a` : une fiche écrite en retard, avec une date plus ancienne
/// que la dernière ligne lue, n'est pas sautée ; celles déjà lues à cette date ne sont pas redemandées.
const MARGE_NPM: Duration = Duration::from_hours(24);
/// Une fiche qui échoue à autant de bilans (404, réponse trop grosse, illisible, panne qui dure) n'arrête plus
/// l'index : elle est nommée en réserve jusqu'à ce qu'elle soit relue saine ou que la liste ne la nomme plus.
const ESSAIS_NPM: u8 = 3;
/// Fiches en échec gardées au plus : au-delà, une nouvelle reste « pas encore lue » (l'index ne la dépasse pas).
const EN_ECHEC_MAX: usize = 1_000;
/// Une fiche réduite de l'index (JSON) : au-delà, ses paquets sont gardés « toutes versions » (prudent : un nom
/// touché crie, jamais il ne se tait), pour que 1 000 fiches forgées d'un Mio ne fassent pas un index de 1 Gio.
const FICHE_NPM_MAX: usize = 64 << 10;
/// Versions et événements gardés au plus par paquet d'une fiche réduite (même repli au-delà).
const VERSIONS_NPM_MAX: usize = 1_000;
const EVENEMENTS_NPM_MAX: usize = 64;
/// L'index écrit ou relu au plus : 400 000 fiches réelles font quelques dizaines de Mo ; au-delà, il n'est pas écrit
/// (réserve, l'index d'avant reste) ou pas cru (refait depuis la fenêtre).
const INDEX_OCTETS_MAX: u64 = 64 << 20;
/// Ce que le jugement retient d'un écosystème (noms, versions, plages, résumés, en octets à peu près) : les vrais
/// exports en retiennent quelques dizaines de Mo ; un export forgé (512 Mio de fiches aux longues listes de versions)
/// en demanderait plusieurs Gio et ferait tomber le bilan entier. Au-delà, la copie est dite démesurée, jamais lue
/// en partie comme si elle était entière.
const RETENUS_MAX: usize = 128 << 20;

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

/// La fiche `MAL-` de npm la plus récente d'une liste (la dernière à sa date la plus grande), à sa vraie adresse :
/// le canari des fiches de npm.
#[cfg(test)]
pub(crate) fn adresse_vraie_fiche_npm_recente(liste: &[u8]) -> Option<(String, String)> {
    let l = npm::lire(liste)?;
    let (_, id) = l
        .lues
        .iter()
        .filter(|(_, id)| npm::mal_sure(id))
        .max_by_key(|(d, _)| *d)?;
    Some(((*id).to_string(), adresse_fiche_npm(BASE, id)?))
}

/// Une fiche `MAL-` de npm reçue que le bilan garderait (`fiche_npm`) : le verdict du canari.
#[cfg(test)]
pub(crate) fn fiche_npm_lisible(id: &str, octets: &[u8]) -> bool {
    fiche_npm(id, 0, octets).is_some()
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

/// Pourquoi une fiche `MAL-` de npm n'a pas été lue (gardé dans l'index : sans texte, dit dans la langue du bilan).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RaisonNpm {
    /// Reçue, mais pas une fiche lisible, ou pas celle demandée (une page de blocage d'un mandataire en 200).
    Illisible,
    Reponse(u16),
    /// Pas de réponse, ou une réponse plus grosse qu'une fiche (`fiche::FICHE_MAX`).
    SansReponse,
}

impl RaisonNpm {
    fn de(e: Echec) -> RaisonNpm {
        match e {
            Echec::Reponse(code) => RaisonNpm::Reponse(code),
            Echec::Illisible => RaisonNpm::Illisible,
            _ => RaisonNpm::SansReponse,
        }
    }

    fn phrase(self) -> String {
        match self {
            RaisonNpm::Illisible => tr!("illisible", "unreadable").to_string(),
            RaisonNpm::Reponse(code) => trf!("réponse {code}", "answer {code}"),
            RaisonNpm::SansReponse => tr!("sans réponse ou trop grosse", "no answer or too large").to_string(),
        }
    }
}

/// Une fiche `MAL-` de npm qui a échoué : redemandée à chaque bilan (l'index ne la dépasse pas) jusqu'à
/// `ESSAIS_NPM` échecs, puis nommée en réserve sans plus arrêter l'index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EchecNpm {
    pub id: String,
    /// La date de la ligne de la liste qui l'a fait demander : une ligne plus récente la fait redemander.
    pub ligne: i64,
    pub essais: u8,
    pub raison: RaisonNpm,
}

impl EchecNpm {
    fn durable(&self) -> bool {
        self.essais >= ESSAIS_NPM
    }
}

/// L'index des fiches `MAL-` de npm : celles de la liste modifiées entre `depuis` et `jusqu_a` y sont toutes, lues
/// (`fiches`) ou en échec durable (`en_echec`, nommées en réserve) ; d'autres, plus récentes, peuvent y être déjà
/// (demandées pendant un bilan qui n'a pas tout lu).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IndexNpm {
    pub depuis: i64,
    pub jusqu_a: i64,
    pub en_echec: Vec<EchecNpm>,
    pub fiches: Vec<FicheNpm>,
}

impl IndexNpm {
    fn neuf(maintenant: i64) -> Self {
        let depuis = maintenant.saturating_sub_unsigned(FENETRE_NPM.as_secs());
        IndexNpm {
            depuis,
            jusqu_a: depuis,
            en_echec: Vec::new(),
            fiches: Vec::new(),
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

    /// Un échec de plus pour `id`, demandée pour sa ligne `ligne` : `true` s'il est désormais durable (nommé, il
    /// n'arrête plus l'index). Une ligne plus récente remet le compte à zéro. La liste pleine : `false`, la fiche
    /// reste « pas encore lue ».
    fn noter_echec(&mut self, id: &str, ligne: i64, raison: RaisonNpm) -> bool {
        if let Some(e) = self.en_echec.iter_mut().find(|e| e.id == id) {
            if e.ligne < ligne {
                e.ligne = ligne;
                e.essais = 0;
            }
            e.essais = e.essais.saturating_add(1);
            e.raison = raison;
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
        };
        let durable = e.durable();
        self.en_echec.push(e);
        durable
    }

    /// Au-delà d'`INDEX_MAX`, les plus anciennes partent, et `depuis` le dit.
    fn borner(&mut self) {
        if self.fiches.len() <= INDEX_MAX {
            return;
        }
        self.fiches.sort_by_key(|f| std::cmp::Reverse(f.ligne));
        self.fiches.truncate(INDEX_MAX);
        if let Some(plus_vieille) = self.fiches.last() {
            self.depuis = self.depuis.max(plus_vieille.ligne);
        }
    }

    /// Les fiches `MAL-` de `lignes` (la liste) encore à lire, des plus anciennes aux plus récentes : modifiées depuis
    /// la fenêtre et après `jusqu_a` moins `MARGE_NPM`, la ligne la plus récente d'un même identifiant seulement, sauf
    /// celles déjà lues (ou en échec durable) pour une ligne aussi récente. Le bilan les demande ; le jugement les
    /// compte comme « pas encore lues », d'après les copies seules (hors ligne aussi).
    fn a_lire<'a>(&self, lignes: &[(i64, &'a str)]) -> Vec<(i64, &'a str)> {
        use std::collections::HashMap;
        let seuil = self.jusqu_a.saturating_sub_unsigned(MARGE_NPM.as_secs());
        let mut vues: HashMap<&str, i64> = self.fiches.iter().map(|f| (f.id.as_str(), f.ligne)).collect();
        vues.extend(
            self.en_echec
                .iter()
                .filter(|e| e.durable())
                .map(|e| (e.id.as_str(), e.ligne)),
        );
        let mut plus_recente: HashMap<&'a str, i64> = HashMap::new();
        for &(date, id) in lignes {
            if date > seuil && date >= self.depuis && npm::mal_sure(id) {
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
}

/// L'index gardé au lieu `lieu` : `None` s'il n'y en a pas, ou s'il ne peut pas être cru (il est alors refait depuis
/// la fenêtre).
fn index_npm_au(lieu: (&str, &str)) -> Option<IndexNpm> {
    let (octets, _) = crate::socle::cache::gardee(lieu, INDEX_OCTETS_MAX).ok()??;
    let i: IndexNpm = serde_json::from_slice(&octets).ok()?;
    (i.fiches.len() <= INDEX_MAX && i.en_echec.len() <= EN_ECHEC_MAX && i.depuis <= i.jusqu_a).then_some(i)
}

/// Écrit l'index, scellé ; refusé au-delà d'`INDEX_OCTETS_MAX` (l'index d'avant reste, et c'est dit).
fn garder_index(lieu: (&str, &str), index: &IndexNpm) -> std::io::Result<()> {
    let octets = serde_json::to_vec(index).map_err(std::io::Error::other)?;
    if u64::try_from(octets.len()).unwrap_or(u64::MAX) > INDEX_OCTETS_MAX {
        return Err(std::io::Error::other("index démesuré"));
    }
    crate::socle::cache::garder_derivee(lieu, &octets)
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
    /// Fiches `MAL-` de la liste pas encore lues (plafond du bilan, délai, panne) : attendent le bilan suivant.
    pub restantes: usize,
    /// La première raison d'une demande qui n'a rien donné.
    pub echec: Option<Echec>,
    /// L'index n'a pas pu être gardé : refait au bilan suivant.
    pub non_garde: bool,
}

/// Lit les fiches `MAL-` nouvelles de la liste de npm (`liste`, la copie gardée), une à une sous `base`, et met
/// l'index de `lieu` à jour. `maintenant` : l'heure, en secondes (la fenêtre d'un premier passage).
///
/// L'index n'avance jamais au-delà d'une fiche pas lue : au premier trou (panne, plafond du bilan, délai, échec pas
/// encore durable) de date T, `jusqu_a` s'arrête à T moins une seconde ; les fiches de la même seconde déjà lues ne
/// sont pas redemandées (`IndexNpm::a_lire`). Sans trou, il va jusqu'à la dernière ligne de la liste.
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
    let gardee = index_npm_au(lieu);
    let neuf = gardee.is_none();
    let mut index = gardee.unwrap_or_else(|| IndexNpm::neuf(maintenant));
    let candidates = index.a_lire(&lignes.lues);
    let a_demander: Vec<(i64, &str)> = candidates.iter().take(FICHES_PAR_BILAN).copied().collect();
    let mut recues = demander_fiches_npm(base, &a_demander).into_iter();
    let mut premier_trou: Option<i64> = None;
    let mut change = false;
    for &(date, id) in &candidates {
        // Un échec durable ne fait pas de trou ; une fiche pas encore lue, si.
        let lue = match recues.next() {
            Some(Ok(octets)) => {
                change = true;
                if let Some(f) = fiche_npm(id, date, &octets) {
                    index.poser(f);
                    true
                } else {
                    etat.echec.get_or_insert(Echec::Illisible);
                    index.noter_echec(id, date, RaisonNpm::Illisible)
                }
            }
            // Hors ligne, ou pas demandée (plafond, délai) : pas un échec de la fiche.
            Some(Err(Echec::HorsLigne)) => {
                etat.echec.get_or_insert(Echec::HorsLigne);
                false
            }
            None => false,
            Some(Err(e)) => {
                change = true;
                etat.echec.get_or_insert(e);
                index.noter_echec(id, date, RaisonNpm::de(e))
            }
        };
        if !lue {
            premier_trou.get_or_insert(date);
            etat.restantes = etat.restantes.saturating_add(1);
        }
    }
    let jusqu_a = match premier_trou {
        // Tout lu : jusqu'à la dernière ligne de la liste (aucune `MAL-` nouvelle après elle).
        None => lignes.lues.iter().map(|(d, _)| *d).max().unwrap_or(index.jusqu_a),
        Some(trou) => trou.saturating_sub(1),
    };
    if jusqu_a > index.jusqu_a {
        index.jusqu_a = jusqu_a;
        change = true;
    }
    // Une fiche en échec que la liste ne nomme plus (retirée d'OSV) n'est plus une réserve.
    let nommees: std::collections::HashSet<&str> = lignes.lues.iter().map(|(_, id)| *id).collect();
    let avant = index.en_echec.len();
    index.en_echec.retain(|e| nommees.contains(e.id.as_str()));
    change |= index.en_echec.len() != avant;
    if change || neuf {
        index.borner();
        etat.non_garde = garder_index(lieu, &index).is_err();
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
                        Some(adresse) => crate::socle::cache::fiche(demande_fiche_npm(&adresse)),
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
/// redemandé quand sa copie a `FRAICHE` ou plus, jamais hors ligne (`socle::cache`), rien pendant les essais (qui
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
    /// premier passage) ; et celles qui attendent un bilan suivant, comptées d'après les copies seules.
    pub depuis: Option<i64>,
    pub restantes: usize,
    /// npm : les fiches en échec durable, nommées (« MAL-2026-1 (réponse 404) »).
    pub illisibles: Vec<String>,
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

/// La phrase d'un rafraîchissement qui n'a pas remplacé la copie à ce bilan : la copie d'avant sert.
fn phrase_rafraichi(e: Echec) -> String {
    let pourquoi = match e {
        Echec::HorsLigne => tr!("travail sans Internet", "working offline").to_string(),
        Echec::Reponse(code) => trf!("réponse {code}", "answer {code}"),
        Echec::SansReponse => tr!("pas de réponse, pas d'Internet ?", "no answer, no Internet?").to_string(),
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
        Echec::CopieRefusee(r, d) => crate::socle::cache::texte_copie_refusee(r, d),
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

/// La copie de l'export de `lieu`, pour `eco` ; `echec` : pourquoi ce bilan ne l'a pas rafraîchie.
fn source_export(lieu: (&str, &str), eco: Ecosysteme, echec: Option<Echec>) -> Source {
    let (octets, age) = match crate::socle::cache::gardee(lieu, 128 << 20) {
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
    let (octets, age) = match crate::socle::cache::gardee(liste, u64::try_from(npm::CSV_MAX).unwrap_or(u64::MAX)) {
        Ok(Some(c)) => c,
        Ok(None) => return Source::Manque(tr!("pas encore de copie", "no copy yet").to_string()),
        Err(r) => return Source::Manque(phrase_de_refus(r)),
    };
    let Some(lignes) = npm::lire(&octets) else {
        return Source::Manque(tr!("copie illisible", "unreadable copy").to_string());
    };
    let Some(i) = index_npm_au(index) else {
        return Source::Manque(tr!("pas encore d'index des fiches", "no index of the records yet").to_string());
    };
    let mut base = Base {
        age,
        depuis: Some(i.depuis),
        restantes: i.a_lire(&lignes.lues).len(),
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
                "index des fiches non gardé (disque plein, ou démesuré) : l'index d'avant sert",
                "index of the records not kept (disk full, or oversized): the previous index is used"
            )
            .to_string(),
        );
    }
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
    let fin = v.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(v.len());
    let (nombres, reste) = v.split_at(fin);
    let mut parties: Vec<&str> = nombres.split('.').collect();
    while parties.len() > 1 && parties.last() == Some(&"0") {
        parties.pop();
    }
    format!("{}{reste}", parties.join("."))
}

/// Une plage fermée : chaque « introduced » a sa fin (« fixed » ou « last_affected ») ; la liste des versions d'OSV
/// la dit alors en entier, sans version publiée plus tard à l'intérieur.
fn fermee(p: &fiche::Plage) -> bool {
    let debuts = p
        .evenements
        .iter()
        .filter(|e| matches!(e, fiche::Evenement::Introduite(_)))
        .count();
    let fins = p
        .evenements
        .iter()
        .filter(|e| matches!(e, fiche::Evenement::Corrigee(_) | fiche::Evenement::DerniereTouchee(_)))
        .count();
    debuts > 0 && fins >= debuts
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
    // Une liste « versions » sans aucune plage est exhaustive (schéma d'OSV) : hors d'elle, épargnée.
    if t.plages.is_empty() {
        return if t.versions.is_empty() {
            Verdict::AVerifier
        } else {
            Verdict::Epargne
        };
    }
    let sans_git = t.plages.iter().all(|p| p.genre != fiche::Genre::Git);
    // PyPI suit PEP 440, que Vanguard ne compare pas : épargné seulement par la liste des versions, quand chaque plage
    // est fermée (une plage ouverte toucherait aussi une version publiée après la fiche).
    if eco == Ecosysteme::PyPI {
        return if sans_git && !t.versions.is_empty() && t.plages.iter().all(fermee) {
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
