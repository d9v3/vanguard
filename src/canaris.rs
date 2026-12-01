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

/// Les sources hors de la table des versions : catalogue de la CISA, liste d'Échap, LOLDrivers, Feodo Tracker.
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
];

/// Le suivi de sécurité d'Arch (`machine::linux::maj`, compilé sous Linux seulement) : la demande du programme, son
/// lecteur et sa garde (sans copie d'avant : la mesure et son plancher), par les mêmes fonctions. Si le vrai suivi les
/// manquait, le programme dirait « non vérifié » chez tout le monde sous Arch ; l'état « format » alerte l'auteur
/// d'abord.
#[cfg(target_os = "linux")]
const ARCH: Canari = Canari {
    id: "arch",
    demande: crate::machine::linux::demande_suivi_arch,
    lecteur: |b| tel_quel(crate::machine::linux::suivi_arch_accepte(b), b),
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
        fils.into_iter().map(|f| f.join().unwrap()).collect()
    });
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
    /// est là) servant de copie gardée : « mesure-illisible », « sous-plancher », « date-future », « recul » ou
    /// « retrecie ».
    verdict: &'static str,
}

/// La mesure du catalogue par la même fonction que le programme (`kev::mesurer`, `cache::juger`) : une CISA qui
/// changerait de format, de `count` ou de date sans prévenir se voit dans le rapport de la nuit avant chez quiconque.
/// `maintenant` : l'heure du jugement (les essais la fixent).
fn garde_du_kev(brut: &[u8], hier: Option<&[u8]>, maintenant: i64) -> GardeDuKev {
    use crate::protection::kev;
    use crate::socle::cache::Invraisemblance;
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
        Err(Invraisemblance::MesureIllisible) => "mesure-illisible",
        Err(Invraisemblance::SousPlancher) => "sous-plancher",
        Err(Invraisemblance::DateFuture) => "date-future",
        Err(Invraisemblance::Recul) => "recul",
        Err(Invraisemblance::Retrecie) => "retrecie",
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
    let brut_d_hier = std::env::var_os("VANGUARD_CANARIS_AVANT").and_then(|f| std::fs::read(f).ok());
    let hier: std::collections::HashSet<String> = brut_d_hier
        .as_deref()
        .and_then(crate::protection::kev::analyser)
        .map_or_default(|l| l.into_iter().map(|e| e.cve).collect());
    let garde = garde_du_kev(&brut, brut_d_hier.as_deref(), crate::socle::cache::maintenant_signe());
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
            "premiere": hier.is_empty(),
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
