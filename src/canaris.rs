//! Canaris de format de la veille de nuit (`outils/veille/`) : chaque source réelle du programme est téléchargée à son
//! adresse fixe, par la même demande que le programme (même taille maximale, même délai, gzip, redirections), puis
//! relue par le même lecteur. Une réponse 200 que le lecteur refuse dit que le format a changé, avant qu'un utilisateur
//! ne voie « non vérifié » chez lui.
//!
//! Essais `#[ignore]` qui ne tournent que si `VANGUARD_CANARIS` donne un dossier : jamais dans `cargo test` ni dans
//! `outils/verifier.sh` (les tests ne vont pas sur Internet). abuse.ch (MalwareBazaar, URLhaus, ThreatFox) demande la
//! clé de l'auteur : sautée, la veille ne la lit jamais. Ce qui est reçu est une donnée venue d'Internet : écrit tel
//! quel dans le dossier, jamais interprété ici au-delà des lecteurs du programme.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::Digest;

use crate::http::{self, Demande};
use crate::protection::perimes::produits::FICHES;
use crate::protection::perimes::sources::{self, SOURCES};

/// LOLDrivers (`machine/windows/pilotes.rs`, compilé sous Windows seulement) : sa demande recopiée ici, l'égalité
/// vérifiée par un essai de pilotes.rs (tests Windows sous Wine).
pub(crate) const LOLDRIVERS: &str = "https://www.loldrivers.io/api/drivers.csv";
pub(crate) const LOLDRIVERS_MAX: u64 = 32 << 20;

/// Comme `liste_valide` de pilotes.rs : au moins une empreinte SHA-256 (64 chiffres hexadécimaux d'un seul tenant).
pub(crate) fn loldrivers_lisible(octets: &[u8]) -> bool {
    String::from_utf8_lossy(octets)
        .split(|c: char| !c.is_ascii_hexdigit())
        .any(|m| m.len() == 64)
}

/// Les noms que les essais existants sur de vraies copies attendent (`VANGUARD_ESSAI_PERIMES`), par identifiant.
const NOMS_D_ESSAI: &[(&str, &str)] = &[
    ("mozilla", "firefox_versions.json"),
    ("edge", "products"),
    ("office", "OfficeReleases"),
    ("chrome-win-stable", "chrome-win-stable.json"),
    ("mfsa", "foundation-security-advisories.tar.gz"),
    ("slack-windows", "slack-windows.json"),
    ("kev", "kev.json"),
    ("echap", "ioc.yaml"),
];

/// Une source surveillée : sa demande et son lecteur, qui rend le contenu lu (décompressé s'il le faut) ou `None` si le
/// programme refuserait la réponse.
struct Canari {
    id: &'static str,
    demande: fn() -> Demande<'static>,
    lecteur: fn(&[u8]) -> Option<Vec<u8>>,
}

fn tel_quel(ok: bool, brut: &[u8]) -> Option<Vec<u8>> {
    ok.then(|| brut.to_vec())
}

/// Les sources hors de la table des versions : catalogue de la CISA, liste d'Échap, LOLDrivers, Feodo Tracker, liste
/// EPSS de FIRST, liste des CNA du programme CVE.
const AUTRES: &[Canari] = &[
    Canari {
        id: "kev",
        demande: crate::protection::kev::demande,
        // La garde aussi (sans copie d'avant : la mesure et son plancher) : si le vrai catalogue la manquait, le
        // programme le refuserait chez tout le monde ; l'état « format » alerte l'auteur d'abord.
        lecteur: |b| {
            tel_quel(
                crate::protection::kev::analyser(b).is_some()
                    && crate::socle::cache::juger(
                        &crate::protection::kev::GARDE,
                        None,
                        b,
                        crate::socle::cache::maintenant_signe(),
                    )
                    .is_ok(),
                b,
            )
        },
    },
    Canari {
        id: "echap",
        demande: crate::protection::espions::echap_demande,
        lecteur: |b| tel_quel(crate::protection::espions::echap_comptes(b).is_some(), b),
    },
    Canari {
        id: "loldrivers",
        demande: || Demande {
            taille_max: LOLDRIVERS_MAX,
            ..Demande::get(LOLDRIVERS, std::time::Duration::from_secs(120))
        },
        lecteur: |b| tel_quel(loldrivers_lisible(b), b),
    },
    Canari {
        id: "feodo",
        demande: crate::protection::sortantes::demande_feodo,
        lecteur: |b| tel_quel(crate::protection::sortantes::feodo_lisible(b), b),
    },
    Canari {
        id: "epss",
        demande: crate::protection::classement_epss::demande,
        // La même garde que le programme (sans copie d'avant : la mesure et son plancher) ; le verdict face à la
        // copie d'hier vient de `canaris_epss`, que le rapport exige « acceptee ».
        lecteur: |b| {
            tel_quel(
                crate::socle::cache::juger(
                    &crate::protection::classement_epss::GARDE,
                    None,
                    b,
                    crate::socle::cache::maintenant_signe(),
                )
                .is_ok(),
                b,
            )
        },
    },
    Canari {
        id: "cna",
        demande: crate::protection::liste_cna::demande,
        // Le lecteur et la garde du programme (sans copie d'avant : la mesure et son plancher) ; le verdict face à la
        // copie d'hier vient de `canaris_cna`, que le rapport exige « acceptee ».
        lecteur: |b| {
            tel_quel(
                crate::protection::cna::lire(b).is_some()
                    && crate::socle::cache::juger(
                        &crate::protection::liste_cna::GARDE,
                        None,
                        b,
                        crate::socle::cache::maintenant_signe(),
                    )
                    .is_ok(),
                b,
            )
        },
    },
];

/// Le suivi de sécurité d'Arch (`machine::linux::maj`, compilé sous Linux seulement) : la demande du programme, son
/// lecteur et sa garde (sans copie d'avant : la mesure et son plancher), par les mêmes fonctions. Si le vrai suivi les
/// manquait, ou si une seule de ses entrées était écartée, le programme dirait « non vérifié » chez tout le monde sous
/// Arch ; l'état « format » alerte l'auteur d'abord.
#[cfg(target_os = "linux")]
const ARCH: Canari = Canari {
    id: "arch",
    demande: crate::machine::linux::demande_suivi_arch,
    lecteur: |b| tel_quel(crate::machine::linux::suivi_arch_accepte(b), b),
};

/// Un fichier d'OSV que le programme télécharge au bilan (`protection::osv`) : les trois exports (crates.io, PyPI,
/// VS Code) et la liste des fiches de npm. Sa garde est celle du programme ; la copie acceptée est gardée sous
/// `copie` pour la nuit suivante, qui la redonne par la variable `avant`.
struct CanariOsv {
    id: &'static str,
    adresse: fn() -> String,
    demande: fn(&str) -> Demande<'_>,
    garde: &'static crate::socle::cache::Garde,
    copie: &'static str,
    avant: &'static str,
    /// L'écosystème d'un export zip (sa lecture par le jugement est comptée : octets décompressés et retenus,
    /// fiches, entrées écartées, durée) ; `None` : la liste de npm.
    export: Option<crate::protection::osv::verrous::Ecosysteme>,
}

/// Les canaris d'OSV, dans l'ordre du rapport.
const OSV: [CanariOsv; 4] = {
    use crate::protection::osv;
    [
        CanariOsv {
            id: "osv-crates",
            adresse: || osv::adresse_vraie_export(&osv::CRATES),
            demande: osv::demande_export,
            garde: &osv::CRATES.garde,
            copie: "osv-crates.zip",
            avant: "VANGUARD_CANARIS_AVANT_OSV_CRATES",
            export: Some(osv::verrous::Ecosysteme::Crates),
        },
        CanariOsv {
            id: "osv-pypi",
            adresse: || osv::adresse_vraie_export(&osv::PYPI),
            demande: osv::demande_export,
            garde: &osv::PYPI.garde,
            copie: "osv-pypi.zip",
            avant: "VANGUARD_CANARIS_AVANT_OSV_PYPI",
            export: Some(osv::verrous::Ecosysteme::PyPI),
        },
        CanariOsv {
            id: "osv-vscode",
            adresse: || osv::adresse_vraie_export(&osv::VSCODE),
            demande: osv::demande_export,
            garde: &osv::VSCODE.garde,
            copie: "osv-vscode.zip",
            avant: "VANGUARD_CANARIS_AVANT_OSV_VSCODE",
            export: Some(osv::verrous::Ecosysteme::VSCode),
        },
        CanariOsv {
            id: "osv-npm",
            adresse: osv::adresse_vraie_liste_npm,
            demande: osv::demande_liste_npm,
            garde: &osv::GARDE_NPM,
            copie: "osv-npm.csv",
            avant: "VANGUARD_CANARIS_AVANT_OSV_NPM",
            export: None,
        },
    ]
};

fn sha256(octets: &[u8]) -> String {
    sha2::Sha256::digest(octets)
        .iter()
        .fold(String::with_capacity(64), |mut s, o| {
            let _ = write!(s, "{o:02x}");
            s
        })
}

/// Le dossier des canaris, ou `None` (essai lancé sans la veille : rien à faire).
fn dossier() -> Option<PathBuf> {
    std::env::var_os("VANGUARD_CANARIS").map(PathBuf::from)
}

/// La copie acceptée d'une nuit d'avant, donnée par la veille (`outils/veille/nuit.sh` la garde hors de la purge des
/// sept jours) : la base face à laquelle la garde du programme juge la copie du jour.
#[derive(Debug, PartialEq)]
enum Avant {
    /// Aucune donnée : la première nuit, point de départ.
    Aucune,
    Lue(Vec<u8>),
    /// Donnée, mais illisible ou sans mesure : jugée sans base, la copie du jour passerait pour une première nuit
    /// verte ; elle est dite « base-illisible », jamais « acceptee ».
    Illisible,
}

impl Avant {
    /// La copie nommée par la variable `variable`, mesurée par `mesurable` (la garde de sa source).
    fn de(variable: &str, mesurable: &dyn Fn(&[u8]) -> bool) -> Avant {
        Avant::du_chemin(std::env::var_os(variable).map(PathBuf::from).as_deref(), mesurable)
    }

    fn du_chemin(chemin: Option<&Path>, mesurable: &dyn Fn(&[u8]) -> bool) -> Avant {
        match chemin.map(std::fs::read) {
            None => Avant::Aucune,
            Some(Ok(o)) if mesurable(&o) => Avant::Lue(o),
            Some(_) => Avant::Illisible,
        }
    }

    fn octets(&self) -> Option<&[u8]> {
        match self {
            Avant::Lue(o) => Some(o),
            Avant::Aucune | Avant::Illisible => None,
        }
    }

    /// Le champ `premiere` des comptes : seulement sans copie donnée.
    fn premiere(&self) -> bool {
        matches!(self, Avant::Aucune)
    }

    /// Le verdict de la garde, jugé sans base quand la copie donnée ne se lit pas : jamais « acceptee » alors.
    fn verdict(&self, verdict: &'static str) -> &'static str {
        if matches!(self, Avant::Illisible) && verdict == "acceptee" {
            "base-illisible"
        } else {
            verdict
        }
    }
}

/// Une demande envoyée, jugée : `ok`, `format` (200 que le lecteur refuse : le signal), `http-<code>` ou
/// `sans-reponse` (injoignable, délai dépassé, ou réponse plus grosse que la taille permise).
fn juger(id: &str, demande: Demande, lecteur: &dyn Fn(&[u8]) -> Option<Vec<u8>>, dossier: &Path) -> serde_json::Value {
    let Some(reponse) = http::envoyer(demande) else {
        return serde_json::json!({"id": id, "etat": "sans-reponse", "octets": 0});
    };
    let brut = dossier.join("brut");
    std::fs::write(brut.join(id), &reponse.corps).unwrap();
    let etat = if reponse.code != 200 {
        format!("http-{}", reponse.code)
    } else if let Some(contenu) = lecteur(&reponse.corps) {
        // Les essais existants lisent la réponse telle que reçue (l'archive MFSA reste en gzip), sauf formula.json,
        // qu'ils attendent décompressé.
        if id == "formules" {
            std::fs::write(dossier.join("formula.json"), contenu).unwrap();
        } else if let Some((_, nom)) = NOMS_D_ESSAI.iter().find(|(i, _)| *i == id) {
            std::fs::write(dossier.join(nom), &reponse.corps).unwrap();
        }
        "ok".to_string()
    } else {
        "format".to_string()
    };
    serde_json::json!({
        "id": id,
        "etat": etat,
        "octets": reponse.corps.len(),
        "sha256": sha256(&reponse.corps),
    })
}

/// Chaque source, téléchargée en parallèle comme le programme le fait ; `canaris.json` en sortie, une ligne par
/// source, et les copies sous les noms des essais existants.
#[test]
#[ignore = "réseau : seulement par la veille de nuit (VANGUARD_CANARIS)"]
fn canaris_telecharger() {
    let Some(dossier) = dossier() else {
        return crate::essais::saute("VANGUARD_CANARIS non donné");
    };
    // Sans Internet demandé (Paramètres, VANGUARD_HORS_LIGNE) : rien ne part, comme dans le programme.
    if crate::parametres::hors_ligne() {
        return crate::essais::saute("hors ligne : les canaris ne téléchargent rien");
    }
    std::fs::create_dir_all(dossier.join("brut")).unwrap();
    let mut lignes: Vec<serde_json::Value> = std::thread::scope(|portee| {
        let dossier = &dossier;
        let mut fils = Vec::new();
        for s in SOURCES {
            fils.push(portee.spawn(move || {
                juger(
                    s.id,
                    sources::demande(s, s.adresse),
                    &|b| sources::contenu(s, b),
                    dossier,
                )
            }));
        }
        for c in AUTRES {
            fils.push(portee.spawn(move || juger(c.id, (c.demande)(), &c.lecteur, dossier)));
        }
        #[cfg(target_os = "linux")]
        fils.push(portee.spawn(move || juger(ARCH.id, (ARCH.demande)(), &ARCH.lecteur, dossier)));
        // OSV : la garde du programme, sans copie d'avant (la mesure, dont la lecture du zip, et son plancher) ; le
        // verdict face à la copie d'hier vient de `canaris_osv`, que le rapport exige « acceptee ».
        for c in &OSV {
            fils.push(portee.spawn(move || {
                let adresse = (c.adresse)();
                let lecteur = |b: &[u8]| {
                    tel_quel(
                        crate::socle::cache::juger(c.garde, None, b, crate::socle::cache::maintenant_signe()).is_ok(),
                        b,
                    )
                };
                juger(c.id, (c.demande)(&adresse), &lecteur, dossier)
            }));
        }
        fils.into_iter().map(|f| f.join().unwrap()).collect()
    });
    lignes.push(canari_fiche_npm(&dossier));
    lignes.push(serde_json::json!({
        "id": "abuse-ch",
        "etat": "sautee",
        "raison": "clé abuse.ch : jamais lue par la veille",
    }));
    // Les comptes d'Échap, par le lecteur du programme : une liste qui maigrit d'un jour à l'autre se voit.
    if let Some([entrees, serveurs, ips, sites]) = std::fs::read(dossier.join("ioc.yaml"))
        .ok()
        .and_then(|o| crate::protection::espions::echap_comptes(&o))
    {
        let comptes = serde_json::json!({"entrees": entrees, "serveurs": serveurs, "ips": ips, "sites": sites});
        std::fs::write(dossier.join("echap.json"), comptes.to_string()).unwrap();
    }
    std::fs::write(
        dossier.join("canaris.json"),
        serde_json::to_string_pretty(&lignes).unwrap(),
    )
    .unwrap();
}

/// Les fiches `MAL-` de npm, demandées une à une par le bilan : la plus récente de la liste du jour (`brut/osv-npm`),
/// demandée à sa vraie adresse et passée au lecteur du programme (`osv::fiche_npm`). Une fiche qui changerait de
/// chemin ou de forme se voit dans la nuit, avant que les bilans ne la mettent en échec chez tout le monde. Une fiche
/// retirée ne porte pas forcément de paquet : la suivante est demandée (`FICHES_NPM_CANARI` au plus) ; toutes
/// retirées, la nuit dit « non vérifié », jamais « ok ».
fn canari_fiche_npm(dossier: &Path) -> serde_json::Value {
    const ID: &str = "osv-npm-fiche";
    const FICHES_NPM_CANARI: usize = 3;
    let Ok(liste) = std::fs::read(dossier.join("brut").join("osv-npm")) else {
        return serde_json::json!({"id": ID, "etat": "sans-reponse", "octets": 0, "raison": "liste de npm non reçue"});
    };
    let fiches = crate::protection::osv::adresses_vraies_fiches_npm_recentes(&liste, FICHES_NPM_CANARI);
    if fiches.is_empty() {
        return serde_json::json!({"id": ID, "etat": "format", "octets": 0, "raison": "aucune fiche MAL- dans la liste"});
    }
    let mut retirees = 0usize;
    for (id, adresse) in &fiches {
        let lecteur = |b: &[u8]| tel_quel(crate::protection::osv::fiche_npm_lisible(id, b), b);
        let mut v = juger(
            ID,
            crate::protection::osv::demande_fiche_npm(adresse),
            &lecteur,
            dossier,
        );
        let recue = std::fs::read(dossier.join("brut").join(ID)).unwrap_or_default();
        if v["etat"] == "ok" && crate::protection::osv::fiche_npm_retiree(id, &recue) {
            retirees = retirees.saturating_add(1);
            continue;
        }
        if retirees > 0 {
            v["retirees_sautees"] = retirees.into();
        }
        return v;
    }
    serde_json::json!({
        "id": ID,
        "etat": "non-verifie",
        "octets": 0,
        "raison": format!("les {retirees} fiches MAL- les plus récentes sont retirées : forme « paquet de npm » non vérifiée"),
    })
}

/// Le logiciel suivi dont la fiche reconnaît cette ligne du catalogue (nom interne fixe), sinon `None` : une faille
/// exploitée hors de la table des logiciels suivis sous Windows (écart de couverture).
fn couvert_par(e: &crate::protection::kev::Exploitee) -> Option<String> {
    FICHES
        .iter()
        .find(|f| (f.kev)(&e.editeur, &e.produit))
        .map(|f| format!("{:?}", f.produit))
}

/// Une valeur sur une ligne de TSV : ni tabulation ni retour à la ligne (le texte est déjà passé par
/// `ui::affichable` dans `kev::analyser`).
fn cellule(texte: &str) -> String {
    texte.replace(['\t', '\n', '\r'], " ")
}

/// Ce que la garde du programme (`kev::GARDE`) dit du catalogue du jour, pour `kev-comptes.json`.
#[derive(Debug, PartialEq)]
struct GardeDuKev {
    /// `dateReleased`, relue en UTC (jamais le texte reçu tel quel) ; `None` si la mesure n'est pas lue.
    date: Option<String>,
    /// Le `count` du catalogue égale le nombre de CVE distinctes lues.
    count_egal: bool,
    /// Au moins `kev::GARDE.plancher` entrées.
    plancher_tenu: bool,
    /// « acceptee », ou la raison du refus que le programme opposerait à cette réponse, la copie d'hier (quand elle
    /// est là) servant de copie gardée : « mesure-illisible », « sous-plancher », « date-future », « recul »,
    /// « retrecie » ou « gonflee » (`Invraisemblance::code`).
    verdict: &'static str,
}

/// La mesure du catalogue par la même fonction que le programme (`kev::mesurer`, `cache::juger`) : une CISA qui
/// changerait de format, de `count` ou de date sans prévenir se voit dans le rapport de la nuit avant chez quiconque.
/// `maintenant` : l'heure du jugement (les essais la fixent).
fn garde_du_kev(brut: &[u8], hier: Option<&[u8]>, maintenant: i64) -> GardeDuKev {
    use crate::protection::kev;
    let mesure = kev::mesurer(brut);
    let lues = kev::analyser(brut).map_or(0, |l| {
        l.into_iter()
            .map(|e| e.cve)
            .collect::<std::collections::HashSet<_>>()
            .len()
    });
    let count = serde_json::from_slice::<serde_json::Value>(brut)
        .ok()
        .and_then(|v| v.get("count")?.as_u64());
    let verdict = match crate::socle::cache::juger(&kev::GARDE, hier.and_then(kev::mesurer), brut, maintenant) {
        Ok(_) => "acceptee",
        Err(i) => i.code(),
    };
    GardeDuKev {
        date: mesure
            .and_then(|m| chrono::DateTime::from_timestamp(m.date, 0))
            .map(|d| d.to_rfc3339()),
        count_egal: count.is_some_and(|c| u64::try_from(lues).is_ok_and(|l| l == c)),
        plancher_tenu: mesure.is_some_and(|m| m.entrees >= kev::GARDE.plancher),
        verdict,
    }
}

/// Ce que la garde du programme (`maj::GARDE_SUIVI`) et son lecteur disent du suivi d'Arch du jour, pour
/// `arch-comptes.json`.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq)]
struct GardeDuSuivi {
    /// Groupes lus et entrées écartées par le lecteur.
    groupes: usize,
    ignores: usize,
    /// La date que la garde mesure, relue en UTC ; `None` si elle ne se mesure pas.
    date: Option<String>,
    /// « acceptee » ; « illisible » (le lecteur ne le lit pas) ; la raison du refus que le programme opposerait, la
    /// copie d'hier (quand elle est là) servant de copie gardée ; « ignores » (accepté, mais des entrées écartées : le
    /// programme dirait « pas vérifié » pour elles).
    verdict: &'static str,
}

/// Le suivi d'Arch jugé par les mêmes fonctions que le programme : un suivi qui changerait de forme, rétrécirait ou
/// reculerait se voit dans le rapport de la nuit avant chez quiconque. `maintenant` : l'heure du jugement.
#[cfg(target_os = "linux")]
fn garde_du_suivi(brut: &[u8], hier: Option<&[u8]>, maintenant: i64) -> GardeDuSuivi {
    let Some(g) = crate::machine::linux::suivi_arch_garde(brut, hier, maintenant) else {
        return GardeDuSuivi {
            groupes: 0,
            ignores: 0,
            date: None,
            verdict: "illisible",
        };
    };
    let verdict = match g.jugement {
        Ok(()) if g.ignores > 0 => "ignores",
        Ok(()) => "acceptee",
        Err(i) => i.code(),
    };
    GardeDuSuivi {
        groupes: g.groupes,
        ignores: g.ignores,
        date: g
            .date
            .and_then(|d| chrono::DateTime::from_timestamp(d, 0))
            .map(|d| d.to_rfc3339()),
        verdict,
    }
}

/// Le suivi d'Arch du jour (`brut/arch`) face au dernier accepté d'une nuit d'avant (`VANGUARD_CANARIS_AVANT_ARCH`,
/// son `arch.json`) : `arch-comptes.json`,
/// que le rapport relit comme `kev-comptes.json` (un verdict autre qu'« acceptee » n'est jamais vert).
#[cfg(target_os = "linux")]
#[test]
#[ignore = "copies réelles : seulement par la veille de nuit (VANGUARD_CANARIS)"]
fn canaris_arch() {
    let Some(dossier) = dossier() else {
        return crate::essais::saute("VANGUARD_CANARIS non donné");
    };
    let Ok(brut) = std::fs::read(dossier.join("brut/arch")) else {
        return crate::essais::saute("pas de brut/arch dans VANGUARD_CANARIS");
    };
    let hier = Avant::de(
        "VANGUARD_CANARIS_AVANT_ARCH",
        &crate::machine::linux::suivi_arch_mesurable,
    );
    let mut g = garde_du_suivi(&brut, hier.octets(), crate::socle::cache::maintenant_signe());
    g.verdict = hier.verdict(g.verdict);
    // Acceptée, la copie devient celle face à laquelle la nuit suivante juge la sienne (comme kev.json).
    if g.verdict == "acceptee" {
        std::fs::write(dossier.join("arch.json"), &brut).unwrap();
    }
    std::fs::write(
        dossier.join("arch-comptes.json"),
        serde_json::json!({
            "groupes": g.groupes,
            "ignores": g.ignores,
            "premiere": hier.premiere(),
            "date": g.date,
            "garde": g.verdict,
        })
        .to_string(),
    )
    .unwrap();
}

/// Ce que la garde du programme (`classement_epss::GARDE`) et son lecteur disent de la liste EPSS du jour, pour
/// `epss-comptes.json`.
#[derive(Debug, PartialEq)]
struct GardeDuEpss {
    /// Les lignes lues, et celles que le lecteur écarte.
    lignes: u64,
    refusees: u64,
    /// `score_date`, relue en UTC ; `None` si la liste ne se lit pas.
    date: Option<String>,
    /// « acceptee » ; « illisible » (le lecteur ne la lit pas) ; la raison du refus que le programme opposerait, la
    /// copie d'hier (quand elle est là) servant de copie gardée ; acceptée mais dite sous réserve chez tout le monde :
    /// « ecartees » (des lignes écartées), « figee » (scores pas recalculés depuis `SOURCE_FIGEE`).
    verdict: &'static str,
}

/// La liste EPSS jugée par les mêmes fonctions que le programme (`epss::lire`, `classement_epss::GARDE`,
/// `cache::juger`) : une liste qui changerait de forme, maigrirait, reculerait ou se figerait se voit dans le rapport
/// de la nuit avant chez quiconque. `maintenant` : l'heure du jugement.
fn garde_du_epss(brut: &[u8], hier: Option<&[u8]>, maintenant: i64) -> GardeDuEpss {
    use crate::protection::{classement_epss, epss};
    let Ok(lu) = epss::lire(brut, &std::collections::HashSet::new()) else {
        return GardeDuEpss {
            lignes: 0,
            refusees: 0,
            date: None,
            verdict: "illisible",
        };
    };
    let figee =
        u64::try_from(maintenant.saturating_sub(lu.date)).is_ok_and(|s| s > classement_epss::SOURCE_FIGEE.as_secs());
    let verdict = match crate::socle::cache::juger(
        &classement_epss::GARDE,
        hier.and_then(classement_epss::mesurer),
        brut,
        maintenant,
    ) {
        Ok(_) if lu.refusees > 0 => "ecartees",
        Ok(_) if figee => "figee",
        Ok(_) => "acceptee",
        Err(i) => i.code(),
    };
    GardeDuEpss {
        lignes: lu.lignes,
        refusees: lu.refusees,
        date: chrono::DateTime::from_timestamp(lu.date, 0).map(|d| d.to_rfc3339()),
        verdict,
    }
}

/// La liste EPSS du jour (`brut/epss`) face à la dernière acceptée d'une nuit d'avant (`VANGUARD_CANARIS_AVANT_EPSS`,
/// son `epss.csv.gz`) : `epss-comptes.json`, que le rapport relit comme `kev-comptes.json` (un verdict absent ou autre
/// qu'« acceptee » n'est jamais vert).
#[test]
#[ignore = "copies réelles : seulement par la veille de nuit (VANGUARD_CANARIS)"]
fn canaris_epss() {
    let Some(dossier) = dossier() else {
        return crate::essais::saute("VANGUARD_CANARIS non donné");
    };
    let Ok(brut) = std::fs::read(dossier.join("brut/epss")) else {
        return crate::essais::saute("pas de brut/epss dans VANGUARD_CANARIS");
    };
    let hier = Avant::de("VANGUARD_CANARIS_AVANT_EPSS", &|o| {
        crate::protection::classement_epss::mesurer(o).is_some()
    });
    let mut g = garde_du_epss(&brut, hier.octets(), crate::socle::cache::maintenant_signe());
    g.verdict = hier.verdict(g.verdict);
    // Acceptée, la copie devient celle face à laquelle la nuit suivante juge la sienne (comme kev.json).
    if g.verdict == "acceptee" {
        std::fs::write(dossier.join("epss.csv.gz"), &brut).unwrap();
    }
    std::fs::write(
        dossier.join("epss-comptes.json"),
        serde_json::json!({
            "lignes": g.lignes,
            "refusees": g.refusees,
            "premiere": hier.premiere(),
            "date": g.date,
            "garde": g.verdict,
        })
        .to_string(),
    )
    .unwrap();
}

/// Ce que la garde du programme (`liste_cna::GARDE`) et son lecteur (`cna::lire`) disent de la liste des CNA du jour,
/// pour `cna-comptes.json`.
#[derive(Debug, PartialEq)]
struct GardeDuCna {
    /// Les entrées gardées, celles que le lecteur écarte, et les adresses refusées (courriel ou page hors forme : leur
    /// entrée reste, sans elles).
    entrees: u64,
    ecartees: u64,
    adresses_refusees: u64,
    /// « acceptee » ; « illisible » (le lecteur ne la lit pas) ; la raison du refus que le programme opposerait, la
    /// copie d'hier (quand elle est là) servant de copie gardée ; « ecartees » : acceptée, mais des entrées écartées
    /// (un éditeur peut manquer à tous les brouillons).
    verdict: &'static str,
}

/// La liste des CNA jugée par les mêmes fonctions que le programme (`cna::lire`, `liste_cna::GARDE`, `cache::juger`) :
/// une liste qui changerait de forme ou maigrirait se voit dans le rapport de la nuit avant chez quiconque.
/// `maintenant` : l'heure du jugement.
fn garde_du_cna(brut: &[u8], hier: Option<&[u8]>, maintenant: i64) -> GardeDuCna {
    use crate::protection::{cna, liste_cna};
    let Some(lu) = cna::lire(brut) else {
        return GardeDuCna {
            entrees: 0,
            ecartees: 0,
            adresses_refusees: 0,
            verdict: "illisible",
        };
    };
    let verdict =
        match crate::socle::cache::juger(&liste_cna::GARDE, hier.and_then(liste_cna::mesurer), brut, maintenant) {
            Ok(_) if lu.ecartees > 0 => "ecartees",
            Ok(_) => "acceptee",
            Err(i) => i.code(),
        };
    GardeDuCna {
        entrees: u64::try_from(lu.cnas.len()).unwrap_or(u64::MAX),
        ecartees: lu.ecartees,
        adresses_refusees: lu.adresses_refusees,
        verdict,
    }
}

/// La liste des CNA du jour (`brut/cna`) face à la dernière acceptée d'une nuit d'avant (`VANGUARD_CANARIS_AVANT_CNA`,
/// son `CNAsList.json`) : `cna-comptes.json`, que le rapport relit comme `epss-comptes.json` (un verdict absent ou
/// autre qu'« acceptee » n'est jamais vert).
#[test]
#[ignore = "copies réelles : seulement par la veille de nuit (VANGUARD_CANARIS)"]
fn canaris_cna() {
    let Some(dossier) = dossier() else {
        return crate::essais::saute("VANGUARD_CANARIS non donné");
    };
    let Ok(brut) = std::fs::read(dossier.join("brut/cna")) else {
        return crate::essais::saute("pas de brut/cna dans VANGUARD_CANARIS");
    };
    let hier = Avant::de("VANGUARD_CANARIS_AVANT_CNA", &|o| {
        crate::protection::liste_cna::mesurer(o).is_some()
    });
    let mut g = garde_du_cna(&brut, hier.octets(), crate::socle::cache::maintenant_signe());
    g.verdict = hier.verdict(g.verdict);
    // Acceptée, la copie devient celle face à laquelle la nuit suivante juge la sienne (comme epss.csv.gz).
    if g.verdict == "acceptee" {
        std::fs::write(dossier.join("CNAsList.json"), &brut).unwrap();
    }
    std::fs::write(
        dossier.join("cna-comptes.json"),
        serde_json::json!({
            "entrees": g.entrees,
            "ecartees": g.ecartees,
            "adresses_refusees": g.adresses_refusees,
            "premiere": hier.premiere(),
            "garde": g.verdict,
        })
        .to_string(),
    )
    .unwrap();
}

/// Ce que la garde du programme dit d'un fichier d'OSV du jour, pour `<id>-comptes.json`.
#[derive(Debug, PartialEq)]
struct GardeDeLOsv {
    /// Les fiches lues (export) ou les lignes (liste de npm), comptées par la mesure du programme.
    entrees: u64,
    /// La fiche ou la ligne la plus récente.
    date: Option<String>,
    /// « acceptee » ; « illisible » (la mesure du programme ne le lit pas : zip refusé, plus d'une entrée sur vingt
    /// écartée) ; sinon la raison du refus que le programme opposerait, la copie d'hier servant de copie gardée.
    verdict: &'static str,
}

/// Un fichier d'OSV jugé par les mêmes fonctions que le programme (la mesure de sa garde, `cache::juger`) : un export
/// qui changerait de forme, maigrirait, reculerait ou grossirait d'un coup se voit dans le rapport de la nuit avant
/// chez quiconque. `maintenant` : l'heure du jugement.
fn garde_de_l_osv(
    garde: &crate::socle::cache::Garde,
    brut: &[u8],
    hier: Option<&[u8]>,
    maintenant: i64,
) -> GardeDeLOsv {
    let Some(mesure) = (garde.mesurer)(brut) else {
        return GardeDeLOsv {
            entrees: 0,
            date: None,
            verdict: "illisible",
        };
    };
    let verdict = match crate::socle::cache::juger(garde, hier.and_then(garde.mesurer), brut, maintenant) {
        Ok(_) => "acceptee",
        Err(i) => i.code(),
    };
    GardeDeLOsv {
        entrees: mesure.entrees,
        date: chrono::DateTime::from_timestamp(mesure.date, 0).map(|d| d.to_rfc3339()),
        verdict,
    }
}

/// Une lecture entière d'un export, comme le bilan la fait (les fiches posées dans la base du jugement, à son
/// échéance) : octets décompressés face à leur borne, ce que le jugement retient face à `RETENUS_MAX` (au-delà, la
/// copie est « démesurée » et pas lue), fiches face à la borne des entrées, entrées écartées, durée face à
/// l'échéance, et si le binaire est optimisé (celui du programme l'est ; celui des essais, non : plus lent). Le
/// rapport alerte dès 70 % d'une borne ou une entrée écartée, et la veille passe au binaire optimisé quand la durée
/// approche l'échéance (jamais une échéance relâchée).
fn lecture_de_l_export(eco: crate::protection::osv::verrous::Ecosysteme, brut: &[u8]) -> serde_json::Value {
    use crate::protection::osv;
    let debut = std::time::Instant::now();
    let lue = debut
        .checked_add(osv::LECTURE_MAX)
        .and_then(|echeance| osv::lecture_jugee(eco, brut, echeance));
    serde_json::json!({
        "lisible": lue.is_some(),
        // Relecture de FM-4 (gardes-06) : la taille compressée a sa borne aussi (EXPORT_MAX, `osv::source`).
        "compresses": brut.len(),
        "compresses_max": osv::EXPORT_MAX,
        "decompresses": lue.as_ref().map(|(p, _, _)| p.decompresses),
        "borne": osv::BORNES.total,
        "retenus": lue.as_ref().map(|(_, r, _)| *r),
        "retenus_max": osv::RETENUS_MAX,
        "demesuree": lue.as_ref().map(|(_, _, d)| *d),
        "lues": lue.as_ref().map(|(p, _, _)| p.lues),
        "entrees_max": osv::BORNES.entrees,
        "ecartees": lue.as_ref().map(|(p, _, _)| p.ecartees),
        "duree_ms": u64::try_from(debut.elapsed().as_millis()).unwrap_or(u64::MAX),
        "echeance_ms": u64::try_from(osv::LECTURE_MAX.as_millis()).unwrap_or(u64::MAX),
        "optimise": !cfg!(debug_assertions),
    })
}

/// Chaque fichier d'OSV du jour (`brut/<id>`) face au dernier accepté d'une nuit d'avant (sa variable
/// `VANGUARD_CANARIS_AVANT_OSV_…`) : `<id>-comptes.json`, que le rapport relit comme `cna-comptes.json` (un verdict
/// absent ou autre qu'« acceptee » n'est jamais vert). Un fichier non reçu n'a pas de comptes : son canari n'est déjà
/// pas « ok ».
#[test]
#[ignore = "copies réelles : seulement par la veille de nuit (VANGUARD_CANARIS)"]
fn canaris_osv() {
    let Some(dossier) = dossier() else {
        return crate::essais::saute("VANGUARD_CANARIS non donné");
    };
    let mut lus = 0usize;
    for c in &OSV {
        let Ok(brut) = std::fs::read(dossier.join("brut").join(c.id)) else {
            continue;
        };
        lus += 1;
        let hier = Avant::de(c.avant, &|o| (c.garde.mesurer)(o).is_some());
        let mut g = garde_de_l_osv(c.garde, &brut, hier.octets(), crate::socle::cache::maintenant_signe());
        g.verdict = hier.verdict(g.verdict);
        let lecture = c.export.map(|eco| lecture_de_l_export(eco, &brut));
        // Acceptée, la copie devient celle face à laquelle la nuit suivante juge la sienne (comme CNAsList.json).
        if g.verdict == "acceptee" {
            std::fs::write(dossier.join(c.copie), &brut).unwrap();
        }
        std::fs::write(
            dossier.join(format!("{}-comptes.json", c.id)),
            serde_json::json!({
                "entrees": g.entrees,
                "premiere": hier.premiere(),
                "date": g.date,
                "garde": g.verdict,
                "lecture": lecture,
            })
            .to_string(),
        )
        .unwrap();
    }
    if lus == 0 {
        crate::essais::saute("aucun brut/osv-… dans VANGUARD_CANARIS");
    }
}

/// Les failles ajoutées au catalogue depuis la copie d'hier (`VANGUARD_CANARIS_AVANT`) : `kev-nouvelles.json` ne
/// porte que des champs sûrs (identifiant, logiciel suivi, rançongiciel), le seul fichier qui peut aller à l'IA ;
/// le texte de la CISA (éditeur, produit, nom) ne va que dans `kev-nouvelles-humain.tsv`, pour le rapport de l'auteur.
#[test]
#[ignore = "copies réelles : seulement par la veille de nuit (VANGUARD_CANARIS)"]
fn canaris_kev() {
    let Some(dossier) = dossier() else {
        return crate::essais::saute("VANGUARD_CANARIS non donné");
    };
    // kev.json n'est écrit que pour une réponse que le canari accepte : refusée (format, garde), la réponse brute dit
    // quand même pourquoi dans kev-comptes.json, que le rapport lit.
    let Some(brut) = ["kev.json", "brut/kev"]
        .iter()
        .find_map(|f| std::fs::read(dossier.join(f)).ok())
    else {
        return crate::essais::saute("ni kev.json ni brut/kev dans VANGUARD_CANARIS");
    };
    let aujourd_hui = crate::protection::kev::analyser(&brut).unwrap_or_default();
    let avant = Avant::de("VANGUARD_CANARIS_AVANT", &|o| {
        crate::protection::kev::mesurer(o).is_some()
    });
    let hier: std::collections::HashSet<String> = avant
        .octets()
        .and_then(crate::protection::kev::analyser)
        .map_or_default(|l| l.into_iter().map(|e| e.cve).collect());
    let mut garde = garde_du_kev(&brut, avant.octets(), crate::socle::cache::maintenant_signe());
    garde.verdict = avant.verdict(garde.verdict);
    // Sans copie d'hier (première nuit), rien n'est « nouveau » : la copie du jour sert de point de départ.
    let nouvelles: Vec<_> = if hier.is_empty() {
        Vec::new()
    } else {
        aujourd_hui.iter().filter(|e| !hier.contains(&e.cve)).collect()
    };
    let surs: Vec<serde_json::Value> = nouvelles
        .iter()
        .map(|e| serde_json::json!({"cve": e.cve, "couvert_par": couvert_par(e), "rancongiciel": e.rancongiciel}))
        .collect();
    let humain = nouvelles.iter().fold(String::new(), |mut t, e| {
        let _ = writeln!(
            t,
            "{}\t{}\t{}\t{}",
            e.cve,
            cellule(&e.editeur),
            cellule(&e.produit),
            cellule(&e.nom)
        );
        t
    });
    std::fs::write(
        dossier.join("kev-nouvelles.json"),
        serde_json::to_string_pretty(&surs).unwrap(),
    )
    .unwrap();
    std::fs::write(dossier.join("kev-nouvelles-humain.tsv"), humain).unwrap();
    let couvertes = aujourd_hui.iter().filter(|e| couvert_par(e).is_some()).count();
    std::fs::write(
        dossier.join("kev-comptes.json"),
        serde_json::json!({
            "total": aujourd_hui.len(),
            "suivies": couvertes,
            "premiere": avant.premiere(),
            "date": garde.date,
            "count_egal": garde.count_egal,
            "plancher_tenu": garde.plancher_tenu,
            "garde": garde.verdict,
        })
        .to_string(),
    )
    .unwrap();
}

/// Sans `VANGUARD_CANARIS`, les canaris ne font rien et ne vont jamais sur Internet ; les lecteurs qu'ils recopient
/// refusent une page qui n'est pas la leur.
#[test]
fn canaris_sans_dossier_et_lecteurs() {
    assert!(loldrivers_lisible(format!("x,{}\n", "0f".repeat(32)).as_bytes()));
    assert!(!loldrivers_lisible(b"<html>maintenance</html>"));
    for c in AUTRES {
        assert!((c.lecteur)(b"<html>portail Wi-Fi</html>").is_none(), "{}", c.id);
    }
    assert_eq!(cellule("a\tb\nc"), "a b c");
    assert_eq!(sha256(b"").len(), 64);
}

/// La liste des canaris attendus du rapport (`CANARIS_ATTENDUS` de rapport.py, où une source absente n'est jamais
/// verte) égale la table d'ici : une source ajoutée au programme sans l'être au rapport, ou l'inverse, se voit.
#[test]
fn canaris_attendus_du_rapport() {
    let rapport = include_str!("../outils/veille/rapport.py");
    let debut = rapport.find("CANARIS_ATTENDUS = (").expect("liste du rapport");
    let liste = &rapport[debut..];
    let liste = &liste[..liste.find(')').expect("fin de la liste")];
    let attendus: std::collections::BTreeSet<&str> = liste.split('"').skip(1).step_by(2).collect();
    let mut ici: std::collections::BTreeSet<&str> = SOURCES.iter().map(|s| s.id).collect();
    ici.extend(AUTRES.iter().map(|c| c.id));
    ici.extend(["arch", "abuse-ch"]);
    ici.extend(OSV.iter().map(|c| c.id));
    ici.insert("osv-npm-fiche");
    assert!(ici.contains("epss") && ici.contains("cna") && ici.contains("osv-npm"));
    #[cfg(target_os = "linux")]
    assert_eq!(ARCH.id, "arch");
    assert_eq!(attendus, ici);
}

/// La garde du KEV vue par la veille (valeurs inventées, rien ne part) : la date relue, le `count`, le plancher, et
/// le verdict que le programme rendrait face à la copie d'hier ; le canari refuse ce que le programme refuserait.
#[test]
fn garde_du_kev_dans_les_comptes() {
    // Le 1er avril 2026 : après les dates des catalogues inventés.
    const HORLOGE: i64 = 1_775_001_600;
    let catalogue = |n: usize, count: Option<usize>, date: &str| {
        let failles: Vec<_> = (0..n)
            .map(|i| serde_json::json!({"cveID": format!("CVE-2099-{i:05}")}))
            .collect();
        let mut v = serde_json::json!({"vulnerabilities": failles, "dateReleased": date});
        if let Some(c) = count {
            v["count"] = c.into();
        }
        serde_json::to_vec(&v).unwrap()
    };
    let kev = AUTRES.iter().find(|c| c.id == "kev").unwrap();
    let bon = catalogue(1_200, Some(1_200), "2026-03-04T05:06:07.5Z");
    assert!((kev.lecteur)(&bon).is_some());
    assert_eq!(
        garde_du_kev(&bon, None, HORLOGE),
        GardeDuKev {
            date: Some("2026-03-04T05:06:07+00:00".into()),
            count_egal: true,
            plancher_tenu: true,
            verdict: "acceptee",
        }
    );
    let hier = catalogue(1_200, Some(1_200), "2026-03-05T00:00:00Z");
    assert_eq!(garde_du_kev(&bon, Some(&hier), HORLOGE).verdict, "recul");
    let gros = catalogue(2_000, Some(2_000), "2026-03-01T00:00:00Z");
    assert_eq!(garde_du_kev(&bon, Some(&gros), HORLOGE).verdict, "retrecie");
    // Plus d'un quart d'entrées en plus d'un coup : refusée, elle aurait bloqué les vraies listes comme rétrécies.
    let maigre = catalogue(950, Some(950), "2026-03-01T00:00:00Z");
    assert_eq!(garde_du_kev(&bon, Some(&maigre), HORLOGE).verdict, "gonflee");
    let faux = catalogue(1_200, Some(1_201), "2026-03-04T05:06:07Z");
    let g = garde_du_kev(&faux, None, HORLOGE);
    assert_eq!(
        (g.date, g.count_egal, g.plancher_tenu, g.verdict),
        (None, false, false, "mesure-illisible")
    );
    assert!((kev.lecteur)(&faux).is_none());
    assert!((kev.lecteur)(&catalogue(1_200, None, "2026-03-04T05:06:07Z")).is_none());
    let court = catalogue(999, Some(999), "2026-03-04T05:06:07Z");
    let g = garde_du_kev(&court, None, HORLOGE);
    assert_eq!(
        (g.count_egal, g.plancher_tenu, g.verdict),
        (true, false, "sous-plancher")
    );
    assert!((kev.lecteur)(&court).is_none());
    // Datée au-delà de l'heure de la veille : refusée, comme le programme la refuserait.
    let futur = catalogue(1_200, Some(1_200), "2099-03-04T05:06:07Z");
    assert_eq!(garde_du_kev(&futur, None, HORLOGE).verdict, "date-future");
    assert!((kev.lecteur)(&futur).is_none());
    // Des doublons qui gonflent une liste amputée jusqu'à son `count` : illisible.
    let mut doublons: serde_json::Value = serde_json::from_slice(&bon).unwrap();
    doublons["vulnerabilities"][1] = doublons["vulnerabilities"][0].clone();
    let doublons = serde_json::to_vec(&doublons).unwrap();
    let g = garde_du_kev(&doublons, None, HORLOGE);
    assert_eq!((g.count_egal, g.verdict), (false, "mesure-illisible"));
}

/// La garde de la liste EPSS vue par la veille (valeurs inventées, rien ne part) : le verdict que le programme rendrait
/// face à la copie d'hier ; des lignes écartées ou des scores figés jamais verts ; le canari refuse ce que le programme
/// refuserait.
#[test]
fn garde_du_epss_dans_les_comptes() {
    use crate::protection::classement_epss::liste_inventee;
    // Le 1er avril 2026, et une liste du 31 mars.
    const HORLOGE: i64 = 1_775_001_600;
    let epss = AUTRES.iter().find(|c| c.id == "epss").unwrap();
    let bon = liste_inventee("2026-03-31T12:00:00Z", 200_000, "");
    assert_eq!(
        garde_du_epss(&bon, None, HORLOGE),
        GardeDuEpss {
            lignes: 200_000,
            refusees: 0,
            date: Some("2026-03-31T12:00:00+00:00".into()),
            verdict: "acceptee",
        }
    );
    // Le lecteur du canari juge à l'heure de la veille : la liste inventée, datée d'avant, passe.
    assert!((epss.lecteur)(&bon).is_some());
    let hier = liste_inventee("2026-03-31T13:00:00Z", 200_000, "");
    assert_eq!(garde_du_epss(&bon, Some(&hier), HORLOGE).verdict, "recul");
    let gros = liste_inventee("2026-03-30T12:00:00Z", 260_000, "");
    assert_eq!(garde_du_epss(&bon, Some(&gros), HORLOGE).verdict, "retrecie");
    let maigre = liste_inventee("2026-03-30T12:00:00Z", 150_000, "");
    assert_eq!(garde_du_epss(&bon, Some(&maigre), HORLOGE).verdict, "gonflee");
    let court = liste_inventee("2026-03-31T12:00:00Z", 1_000, "");
    assert_eq!(garde_du_epss(&court, None, HORLOGE).verdict, "sous-plancher");
    assert!((epss.lecteur)(&court).is_none());
    let futur = liste_inventee("2099-03-31T12:00:00Z", 200_000, "");
    assert_eq!(garde_du_epss(&futur, None, HORLOGE).verdict, "date-future");
    assert!((epss.lecteur)(&futur).is_none());
    let figee = liste_inventee("2026-03-20T12:00:00Z", 200_000, "");
    assert_eq!(garde_du_epss(&figee, None, HORLOGE).verdict, "figee");
    let ecartee = liste_inventee("2026-03-31T12:00:00Z", 200_000, "CVE-99-1,0.5,0.5\n");
    let g = garde_du_epss(&ecartee, None, HORLOGE);
    assert_eq!((g.refusees, g.verdict), (1, "ecartees"));
    let g = garde_du_epss(b"<html>portail</html>", None, HORLOGE);
    assert_eq!((g.lignes, g.date, g.verdict), (0, None, "illisible"));
}

/// La garde de la liste des CNA vue par la veille (valeurs inventées, rien ne part) : le verdict que le programme
/// rendrait face à la copie d'hier ; des entrées écartées jamais vertes ; le canari refuse ce que le programme
/// refuserait.
#[test]
fn garde_du_cna_dans_les_comptes() {
    use crate::protection::cna::liste_inventee;
    const HORLOGE: i64 = 1_775_001_600;
    let cna = AUTRES.iter().find(|c| c.id == "cna").unwrap();
    let bon = liste_inventee(500, &[]);
    assert_eq!(
        garde_du_cna(&bon, None, HORLOGE),
        GardeDuCna {
            entrees: 500,
            ecartees: 0,
            adresses_refusees: 0,
            verdict: "acceptee",
        }
    );
    assert!((cna.lecteur)(&bon).is_some());
    assert_eq!(garde_du_cna(&bon, Some(&bon), HORLOGE).verdict, "acceptee");
    let gros = liste_inventee(700, &[]);
    assert_eq!(garde_du_cna(&bon, Some(&gros), HORLOGE).verdict, "retrecie");
    let maigre = liste_inventee(399, &[]);
    assert_eq!(garde_du_cna(&bon, Some(&maigre), HORLOGE).verdict, "gonflee");
    let court = liste_inventee(449, &[]);
    assert_eq!(garde_du_cna(&court, None, HORLOGE).verdict, "sous-plancher");
    assert!((cna.lecteur)(&court).is_none());
    // Une entrée écartée sur 501 : acceptée par le programme, jamais verte ; plus d'une sur vingt : mesure illisible.
    let g = garde_du_cna(&liste_inventee(500, &["{}".to_string()]), None, HORLOGE);
    assert_eq!((g.entrees, g.ecartees, g.verdict), (500, 1, "ecartees"));
    let fautes = vec!["{}".to_string(); 30];
    assert_eq!(
        garde_du_cna(&liste_inventee(500, &fautes), None, HORLOGE).verdict,
        "mesure-illisible"
    );
    assert!((cna.lecteur)(&liste_inventee(500, &fautes)).is_none());
    let g = garde_du_cna(b"<html>portail</html>", None, HORLOGE);
    assert_eq!((g.entrees, g.verdict), (0, "illisible"));
}

/// La garde des exports d'OSV vue par la veille (exports inventés, rien ne part) : le verdict que le programme
/// rendrait face à la copie d'hier, par sa mesure (la lecture du zip) ; le canari refuse ce que le programme refuserait.
#[test]
fn garde_de_l_osv_dans_les_comptes() {
    use crate::protection::osv::tests::export_invente;
    // Le 1er avril 2026 : après les dates des exports inventés.
    const HORLOGE: i64 = 1_775_001_600;
    const DATE: i64 = 1_774_000_000;
    let vscode = OSV.iter().find(|c| c.id == "osv-vscode").unwrap();
    assert_eq!(vscode.garde.plancher, crate::protection::osv::VSCODE.garde.plancher);
    let bon = export_invente("VSCode", 20, DATE, 0);
    let g = garde_de_l_osv(vscode.garde, &bon, None, HORLOGE);
    assert_eq!((g.entrees, g.verdict), (20, "acceptee"));
    assert_eq!(g.date.as_deref(), Some("2026-03-20T09:46:40+00:00"));
    assert_eq!(
        garde_de_l_osv(vscode.garde, &bon, Some(&bon), HORLOGE).verdict,
        "acceptee"
    );
    // Maigri d'un coup face à hier, ou sous le plancher : refusé, comme chez tout le monde.
    let gros = export_invente("VSCode", 40, DATE, 0);
    assert_eq!(
        garde_de_l_osv(vscode.garde, &bon, Some(&gros), HORLOGE).verdict,
        "retrecie"
    );
    let maigre = export_invente("VSCode", 10, DATE, 0);
    assert_eq!(
        garde_de_l_osv(vscode.garde, &maigre, None, HORLOGE).verdict,
        "sous-plancher"
    );
    // Plus d'une entrée sur vingt écartée, une page de portail : la mesure du programme ne le lit pas.
    let g = garde_de_l_osv(vscode.garde, &export_invente("VSCode", 20, DATE, 5), None, HORLOGE);
    assert_eq!((g.entrees, g.date, g.verdict), (0, None, "illisible"));
    let g = garde_de_l_osv(vscode.garde, b"<html>portail</html>", None, HORLOGE);
    assert_eq!((g.entrees, g.verdict), (0, "illisible"));
    // La liste de npm : sa garde à elle (plancher de 186 000 lignes).
    let npm = OSV.iter().find(|c| c.id == "osv-npm").unwrap();
    assert_eq!(npm.garde.plancher, crate::protection::osv::GARDE_NPM.plancher);
    let ligne = "2026-03-20T09:46:40Z,MAL-2026-1\n";
    assert_eq!(
        garde_de_l_osv(npm.garde, ligne.as_bytes(), None, HORLOGE).verdict,
        "sous-plancher"
    );
    // Les adresses demandées sont celles du programme, sous le seau d'OSV.
    let adresses: Vec<String> = OSV.iter().map(|c| (c.adresse)()).collect();
    assert_eq!(
        adresses,
        [
            "https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip",
            "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip",
            "https://storage.googleapis.com/osv-vulnerabilities/VSCode/all.zip",
            "https://storage.googleapis.com/osv-vulnerabilities/npm/modified_id.csv",
        ]
    );
}

/// Relecture de FM-3 : une copie d'une nuit d'avant donnée mais illisible (effacée, abîmée, sans mesure) ne fait
/// jamais juger la nuit comme une première : ni « premiere », ni « acceptee ». Sans copie donnée, c'est la première
/// nuit ; lue, elle sert de base.
#[test]
fn copie_d_avant_illisible_jamais_premiere() {
    use crate::protection::classement_epss::{liste_inventee, mesurer};
    let d = crate::essais::Jetable::nouveau("canari-avant");
    let mesurable = |o: &[u8]| mesurer(o).is_some();
    let bonne = d.join("epss.csv.gz");
    std::fs::write(&bonne, liste_inventee("2026-03-30T12:00:00Z", 200_000, "")).unwrap();
    let abimee = d.join("abimee.csv.gz");
    std::fs::write(&abimee, b"pas une liste").unwrap();
    let absente = d.join("absente.csv.gz");
    assert_eq!(Avant::du_chemin(None, &mesurable), Avant::Aucune);
    let lue = Avant::du_chemin(Some(&bonne), &mesurable);
    assert!(lue.octets().is_some() && !lue.premiere());
    assert_eq!(lue.verdict("acceptee"), "acceptee");
    for chemin in [&abimee, &absente] {
        let avant = Avant::du_chemin(Some(chemin), &mesurable);
        assert_eq!(avant, Avant::Illisible, "{}", chemin.display());
        assert!(!avant.premiere() && avant.octets().is_none());
        assert_eq!(avant.verdict("acceptee"), "base-illisible");
        // Un refus ou une réserve gardent leur nom : jamais verts de toute façon.
        assert_eq!(avant.verdict("figee"), "figee");
    }
    let aucune = Avant::du_chemin(None, &mesurable);
    assert!(aucune.premiere());
    assert_eq!(aucune.verdict("acceptee"), "acceptee");
}

/// La garde du suivi d'Arch vue par la veille (valeurs inventées, rien ne part) : le verdict que le programme rendrait
/// face à la copie d'hier, et une entrée écartée jamais verte, ni pour le canari ni pour les comptes.
#[cfg(target_os = "linux")]
#[test]
fn garde_du_suivi_dans_les_comptes() {
    // Le 1er avril 2026.
    const HORLOGE: i64 = 1_775_001_600;
    let suivi = |n: usize, annee: u16, en_plus: &str| {
        let groupes: Vec<String> = (0..n)
            .map(|i| {
                format!(
                    "{{\"name\":\"AVG-{i}\",\"packages\":[\"essai-{i}\"],\"status\":\"Fixed\",\"severity\":\"High\",\
                     \"type\":\"unknown\",\"affected\":\"1.0-1\",\"fixed\":\"1.0-2\",\"ticket\":null,\
                     \"issues\":[\"CVE-{annee}-{}\"],\"advisories\":[]}}",
                    10_000_usize.saturating_add(i)
                )
            })
            .collect();
        format!("[{}{en_plus}]", groupes.join(",")).into_bytes()
    };
    let bon = suivi(1_200, 2026, "");
    assert!((ARCH.lecteur)(&bon).is_some());
    assert_eq!(
        garde_du_suivi(&bon, None, HORLOGE),
        GardeDuSuivi {
            groupes: 1_200,
            ignores: 0,
            date: Some("2026-01-01T00:00:00+00:00".into()),
            verdict: "acceptee",
        }
    );
    // Une entrée écartée : le programme dirait « pas vérifié » chez tout le monde.
    let ecarte = suivi(1_200, 2026, ",{\"packages\":[\"Mauvais\"]}");
    assert_eq!(garde_du_suivi(&ecarte, None, HORLOGE).verdict, "ignores");
    assert!((ARCH.lecteur)(&ecarte).is_none());
    // Rejoué d'une année d'avant, rétréci, sous le plancher, pas un suivi.
    let hier = suivi(1_200, 2026, "");
    assert_eq!(
        garde_du_suivi(&suivi(1_200, 2025, ""), Some(&hier), HORLOGE).verdict,
        "recul"
    );
    let gros = suivi(4_000, 2026, "");
    assert_eq!(garde_du_suivi(&bon, Some(&gros), HORLOGE).verdict, "retrecie");
    let maigre = suivi(900, 2026, "");
    assert_eq!(garde_du_suivi(&bon, Some(&maigre), HORLOGE).verdict, "gonflee");
    assert_eq!(
        garde_du_suivi(&suivi(999, 2026, ""), None, HORLOGE).verdict,
        "sous-plancher"
    );
    assert_eq!(
        garde_du_suivi(b"<html>portail</html>", None, HORLOGE).verdict,
        "illisible"
    );
}

// Dans un module d'essai : la relance du programme (`.output()`) n'est pas un appel du vrai programme
// (`commande::tests_sh_chaine::appels_directs_suivis`).
#[cfg(test)]
mod hors_ligne {
    /// Sans Internet demandé (le vrai réglage, `VANGUARD_HORS_LIGNE`), le canari qui télécharge ne part pas, même avec
    /// son dossier : relancé dans un processus à part (la variable ne se pose pas sans risque dans celui-ci), il saute
    /// et n'écrit rien.
    #[test]
    fn canaris_hors_ligne_ne_telechargent_pas() {
        let dossier = crate::essais::temporaire().join(crate::essais::nom_unique("canaris-hors-ligne"));
        std::fs::create_dir_all(&dossier).unwrap();
        let s = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "canaris::canaris_telecharger", "--nocapture"])
            .env("VANGUARD_CANARIS", &dossier)
            .env("VANGUARD_HORS_LIGNE", "1")
            // Le saut de l'enfant est voulu : il ne compte pas parmi ceux de la suite.
            .env_remove("VANGUARD_TESTS_SAUTES")
            .output()
            .unwrap();
        let sortie = format!(
            "{}{}",
            String::from_utf8_lossy(&s.stdout),
            String::from_utf8_lossy(&s.stderr)
        );
        assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}");
        assert!(
            sortie.contains("hors ligne : les canaris ne téléchargent rien"),
            "{sortie}"
        );
        assert_eq!(
            std::fs::read_dir(&dossier).unwrap().count(),
            0,
            "le canari a écrit hors ligne"
        );
        let _ = std::fs::remove_dir_all(&dossier);
    }
}

/// Le canari des fiches `MAL-` de npm et la lecture des exports, sans réseau (valeurs inventées) : la fiche la plus
/// récente de la liste est celle demandée, à l'adresse du programme ; le lecteur du programme refuse une autre fiche
/// ou une page ; sans liste reçue ni `MAL-`, le canari n'est jamais « ok ». La lecture d'un export compte ses octets
/// décompressés et ses entrées écartées.
#[test]
fn canari_fiche_npm_et_lecture_d_export() {
    use crate::protection::osv::{self, tests::fiche_inventee};
    let liste = b"2026-11-30T10:00:00Z,MAL-2026-7\n2026-11-30T12:00:00Z,MAL-2026-9\n\
                  2026-11-30T13:00:00Z,GHSA-aaaa-bbbb-cccc\n2026-11-29T10:00:00Z,MAL-2026-8\n";
    let fiches = osv::adresses_vraies_fiches_npm_recentes(liste, 3);
    let ids: Vec<&str> = fiches.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(ids, ["MAL-2026-9", "MAL-2026-7", "MAL-2026-8"]);
    assert_eq!(
        fiches[0].1,
        "https://storage.googleapis.com/osv-vulnerabilities/npm/MAL-2026-9.json"
    );
    assert_eq!(
        osv::adresses_vraies_fiches_npm_recentes(b"2026-11-30T13:00:00Z,GHSA-aaaa-bbbb-cccc\n", 3),
        Vec::new()
    );
    let bonne = fiche_inventee("MAL-2026-9", "npm", "paquet-invente", 1_774_000_000);
    assert!(osv::fiche_npm_lisible("MAL-2026-9", bonne.as_bytes()));
    // Ronde 3 (npm-5) : une fiche retirée est lisible mais ne vérifie pas la forme « paquet de npm » : passée.
    let retiree = bonne.replacen('{', "{\"withdrawn\":\"2026-11-30T00:00:00Z\",", 1);
    assert!(osv::fiche_npm_retiree("MAL-2026-9", retiree.as_bytes()));
    assert!(!osv::fiche_npm_retiree("MAL-2026-9", bonne.as_bytes()));
    assert!(!osv::fiche_npm_lisible("MAL-2026-8", bonne.as_bytes()));
    assert!(!osv::fiche_npm_lisible("MAL-2026-9", b"<html>portail</html>"));
    // Lisible mais sans paquet de npm (`affected` renommé, écosystème écrit autrement) : elle ne jugerait rien.
    let sans_npm = fiche_inventee("MAL-2026-9", "Npm", "paquet-invente", 1_774_000_000);
    assert!(!osv::fiche_npm_lisible("MAL-2026-9", sans_npm.as_bytes()));
    let renomme = bonne.replace("\"affected\"", "\"affects\"");
    assert!(!osv::fiche_npm_lisible("MAL-2026-9", renomme.as_bytes()));
    let d = crate::essais::Jetable::nouveau("canari-fiche-npm");
    assert_eq!(canari_fiche_npm(&d)["etat"], "sans-reponse");
    std::fs::create_dir_all(d.join("brut")).unwrap();
    std::fs::write(d.join("brut/osv-npm"), b"2026-11-30T13:00:00Z,GHSA-aaaa-bbbb-cccc\n").unwrap();
    assert_eq!(canari_fiche_npm(&d)["etat"], "format");
    // La lecture d'un export : 20 fiches et 2 entrées qui n'en sont pas.
    let export = osv::tests::export_invente("VSCode", 20, 1_774_000_000, 2);
    let l = lecture_de_l_export(osv::verrous::Ecosysteme::VSCode, &export);
    assert_eq!(l["lisible"], true);
    assert_eq!(l["ecartees"], 2);
    // Ce que le jugement retient et le nombre de fiches, face à leurs bornes : le rapport alerte à 70 % de chacune.
    assert_eq!(l["lues"], 20);
    assert_eq!(l["entrees_max"], 300_000);
    assert_eq!(l["retenus_max"], 128 << 20);
    // La taille compressée : celle du fichier gardé, face à la borne du téléchargement (et de la relecture).
    assert_eq!(l["compresses"], export.len());
    assert_eq!(l["compresses_max"], 128u64 << 20);
    assert_eq!(l["demesuree"], false);
    assert!(l["retenus"].as_u64().unwrap() > 0);
    // Écosystème qui ne correspond pas aux fiches : rien n'est retenu (le jugement ne pose que les siennes).
    let autre = lecture_de_l_export(osv::verrous::Ecosysteme::Crates, &export);
    assert_eq!(autre["retenus"], 0);
    assert!(l["decompresses"].as_u64().unwrap() > 20 * 100);
    assert_eq!(l["borne"], 512 << 20);
    assert_eq!(l["echeance_ms"], 120_000);
    assert!(l["duree_ms"].as_u64().unwrap() < 120_000);
    let l = lecture_de_l_export(osv::verrous::Ecosysteme::VSCode, b"<html>portail</html>");
    assert_eq!(
        (l["lisible"].clone(), l["decompresses"].clone()),
        (serde_json::json!(false), serde_json::Value::Null)
    );
}
