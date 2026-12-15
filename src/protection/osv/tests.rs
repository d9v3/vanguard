//! Les essais du téléchargement gardé des exports d'OSV : exports, liste et fiches de npm fabriqués ici (valeurs
//! inventées), servis par un serveur local qui note chaque chemin demandé ; jamais Internet.

use super::*;
use crate::cache::Invraisemblance;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::sync::Mutex;

/// Une date d'OSV (RFC 3339) pour `secondes` depuis 1970.
pub(crate) fn rfc(secondes: i64) -> String {
    chrono::DateTime::from_timestamp(secondes, 0)
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Une fiche inventée de l'écosystème `eco`, modifiée à `date` : paquet malveillant dans toutes ses versions.
pub(crate) fn fiche_inventee(id: &str, eco: &str, nom: &str, date: i64) -> String {
    format!(
        r#"{{"schema_version":"1.7.3","id":"{id}","modified":"{}","summary":"Paquet invente",
        "affected":[{{"package":{{"ecosystem":"{eco}","name":"{nom}"}},
        "ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}}]}}]}}]}}"#,
        rfc(date)
    )
}

/// Un export inventé de `n` fiches (la plus récente modifiée à `date`) et `illisibles` entrées qui ne sont pas des
/// fiches.
pub(crate) fn export_invente(eco: &str, n: usize, date: i64, illisibles: usize) -> Vec<u8> {
    export_invente_avec(eco, n, date, illisibles, &[])
}

/// `export_invente`, avec les fiches `en_plus` (nom d'entrée, contenu).
fn export_invente_avec(eco: &str, n: usize, date: i64, illisibles: usize, en_plus: &[(&str, String)]) -> Vec<u8> {
    let mut contenus: Vec<(String, Vec<u8>)> = (0..n)
        .map(|i| {
            let id = format!("MAL-2026-{i}");
            let f = fiche_inventee(
                &id,
                eco,
                &format!("paquet-invente-{i}"),
                date - i64::try_from(i).unwrap(),
            );
            (format!("{id}.json"), f.into_bytes())
        })
        .collect();
    contenus.extend((0..illisibles).map(|i| (format!("X-{i}.json"), b"{}".to_vec())));
    contenus.extend(en_plus.iter().map(|(n, c)| ((*n).to_string(), c.clone().into_bytes())));
    let entrees: Vec<(&str, u16, &[u8])> = contenus.iter().map(|(n, c)| (n.as_str(), 8, c.as_slice())).collect();
    crate::archives::zip::essais::archive_controlee(&entrees)
}

/// La liste de npm : `vieilles` lignes de GHSA d'il y a un an, puis `lignes`.
fn liste_inventee(vieilles: usize, lignes: &[(i64, &str)]) -> Vec<u8> {
    let mut l = String::new();
    for &(date, id) in lignes {
        let _ = writeln!(l, "{},{id}", rfc(date));
    }
    let un_an = crate::cache::maintenant_signe() - 365 * 86_400;
    for i in 0..vieilles {
        let _ = writeln!(
            l,
            "{},GHSA-aaaa-bbbb-{:04}",
            rfc(un_an - i64::try_from(i).unwrap()),
            i % 10_000
        );
    }
    l.into_bytes()
}

/// Ce que répond le serveur local à un chemin : (code, corps).
type Repondre = dyn Fn(&str) -> (u16, Vec<u8>) + Send + Sync;

/// Un serveur local qui répond par `repondre` et note chaque chemin demandé ; la base d'OSV qu'il sert. Chaque
/// connexion a son fil, comme chez un vrai serveur : servies une à une, les 8 demandes simultanées de npm
/// attendaient chacune les autres. Chaque prise attend sa demande `essais::LECTURE_SERVEUR` (voir là pourquoi pas
/// 2 s). Le chemin est noté avant la réponse : l'ordre des demandes faites l'une après l'autre ne change pas.
fn serveur(repondre: std::sync::Arc<Repondre>) -> (String, std::sync::Arc<Mutex<Vec<String>>>) {
    let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/osv-vulnerabilities", ecoute.local_addr().unwrap());
    let chemins = std::sync::Arc::new(Mutex::new(Vec::new()));
    let notes = std::sync::Arc::clone(&chemins);
    std::thread::spawn(move || {
        for prise in ecoute.incoming() {
            let Ok(mut prise) = prise else { continue };
            let (repondre, notes) = (std::sync::Arc::clone(&repondre), std::sync::Arc::clone(&notes));
            std::thread::spawn(move || {
                let _ = prise.set_read_timeout(Some(crate::essais::LECTURE_SERVEUR));
                let mut recu = Vec::new();
                let mut morceau = [0u8; 4096];
                while !recu.windows(4).any(|f| f == b"\r\n\r\n") && recu.len() < 65_536 {
                    match prise.read(&mut morceau) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => recu.extend_from_slice(&morceau[..n]),
                    }
                }
                let ligne = String::from_utf8_lossy(&recu)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .to_string();
                let chemin = ligne.split(' ').nth(1).unwrap_or_default().to_string();
                notes.lock().unwrap().push(chemin.clone());
                let (code, corps) = repondre(&chemin);
                // Code 0 : la prise fermée sans réponse (une panne du transport).
                if code == 0 {
                    return;
                }
                let mut r = format!(
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    corps.len()
                )
                .into_bytes();
                r.extend_from_slice(&corps);
                let _ = prise.write_all(&r);
            });
        }
    });
    (base, chemins)
}

/// L'index écrit sous son verrou, comme le bilan.
fn garder_index_au(lieu: Lieu, i: &mut IndexNpm) {
    let tenue = crate::cache::tenir(lieu).unwrap();
    garder_index(&tenue, i, crate::cache::maintenant_signe()).unwrap();
}

/// L'index gardé, s'il est lu (ni absent, ni refusé).
fn index_lu(lieu: Lieu) -> Option<IndexNpm> {
    match index_npm_au(lieu) {
        IndexLu::Lu(i) => Some(i),
        IndexLu::Absent | IndexLu::Refuse(_) => None,
    }
}

fn propre(dossier: &str) {
    let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(dossier));
}

/// Un lieu de copie : (dossier, fichier).
type Lieu = (&'static str, &'static str);

/// Les lieux d'un essai, dans le dossier `dossier` : les trois exports, la liste et l'index de npm.
fn lieux(dossier: &'static str) -> ([Lieu; 3], Lieu, Lieu) {
    (
        [
            (dossier, "crates.io-all.zip"),
            (dossier, "PyPI-all.zip"),
            (dossier, "VSCode-all.zip"),
        ],
        (dossier, "npm-modified_id.csv"),
        (dossier, "npm-mal.json"),
    )
}

/// La mesure d'un export : date de sa fiche la plus récente, nombre de fiches ; une entrée écartée sur vingt au plus.
#[test]
fn mesure_des_exports() {
    let d = 1_796_032_800;
    assert_eq!(
        mesurer_export(&export_invente("crates.io", 30, d, 0)),
        Some(Mesure { date: d, entrees: 30 })
    );
    assert_eq!(
        mesurer_export(&export_invente("VSCode", 38, d, 2)).map(|m| m.entrees),
        Some(38)
    );
    assert_eq!(mesurer_export(&export_invente("VSCode", 37, d, 2)), None);
    assert_eq!(mesurer_export(&export_invente("VSCode", 0, d, 0)), None);
    assert!(!export_lisible(b"<html>portail</html>"));
    assert!(export_lisible(&export_invente("PyPI", 1, d, 0)));
    // Un export dont une fiche dépasse le mio : écartée, comptée.
    let grosse = vec![b' '; fiche::FICHE_MAX + 1];
    let zip = crate::archives::zip::essais::archive_controlee(&[("MAL-2026-1.json", 0, &grosse)]);
    let p = parcourir(&zip, Instant::now() + LECTURE_MAX, &mut |_| ()).unwrap();
    assert_eq!((p.lues, p.ecartees), (0, 1));
    // L'échéance de lecture passée : refusé, jamais « aucune fiche ».
    let passee = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
    assert!(parcourir(&export_invente("PyPI", 3, d, 0), passee, &mut |_| ()).is_err());
}

/// La garde de chaque export et de la liste de npm : plancher, recul, rétrécissement, gonflement.
#[test]
fn garde_des_exports() {
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 86_400;
    let juger = |g: &Garde, base, octets: &[u8]| crate::cache::juger(g, base, octets, maintenant);
    let crates = export_invente("crates.io", 2_600, d, 0);
    assert_eq!(
        juger(&CRATES.garde, None, &crates),
        Ok(Mesure {
            date: d,
            entrees: 2_600
        })
    );
    assert_eq!(
        juger(&CRATES.garde, None, &export_invente("crates.io", 2_599, d, 0)),
        Err(Invraisemblance::SousPlancher)
    );
    let base = |date, entrees| Some(Mesure { date, entrees });
    assert_eq!(
        juger(&CRATES.garde, base(d + 1, 2_600), &crates),
        Err(Invraisemblance::Recul)
    );
    assert_eq!(
        juger(&CRATES.garde, base(d, 3_300), &crates),
        Err(Invraisemblance::Retrecie)
    );
    assert_eq!(
        juger(&CRATES.garde, base(d, 2_000), &crates),
        Err(Invraisemblance::Gonflee)
    );
    assert!(juger(&CRATES.garde, base(d, 2_600), &crates).is_ok());
    assert_eq!(
        juger(&VSCODE.garde, None, &export_invente("VSCode", 15, d, 0)),
        Err(Invraisemblance::SousPlancher)
    );
    assert!(juger(&VSCODE.garde, None, &export_invente("VSCode", 16, d, 0)).is_ok());
    assert_eq!(PYPI.garde.plancher, 21_700);
    // VS Code, 21 fiches : six de plus d'un coup passent (plus d'un quart, mais pas 50 de plus) ; 72 sont refusées.
    let vscode = |n| export_invente("VSCode", n, d, 0);
    assert!(juger(&VSCODE.garde, base(d, 21), &vscode(27)).is_ok());
    assert!(juger(&VSCODE.garde, base(d, 21), &vscode(71)).is_ok());
    assert_eq!(
        juger(&VSCODE.garde, base(d, 21), &vscode(72)),
        Err(Invraisemblance::Gonflee)
    );
    assert_eq!(
        juger(&VSCODE.garde, base(d, 21), &vscode(5_000)),
        Err(Invraisemblance::Gonflee)
    );
    // Rétrécie : toujours au rapport seul (16 sur 21 passe, 15 non).
    assert!(juger(&VSCODE.garde, base(d, 20), &vscode(16)).is_ok());
    assert_eq!(
        juger(&VSCODE.garde, base(d, 21), &vscode(16)),
        Err(Invraisemblance::Retrecie)
    );
    // La liste de npm : 186 000 lignes au moins.
    let liste = liste_inventee(186_000, &[]);
    assert_eq!(juger(&GARDE_NPM, None, &liste).map(|m| m.entrees), Ok(186_000));
    assert_eq!(
        juger(&GARDE_NPM, None, &liste_inventee(185_999, &[])),
        Err(Invraisemblance::SousPlancher)
    );
    assert!(!liste_npm_lisible(b"<html>portail</html>"));
}

/// Les adresses : les exports, la liste, une fiche par son identifiant strict ; rien d'autre.
#[test]
fn adresses_des_fichiers() {
    assert_eq!(
        adresse_export(BASE, &CRATES),
        "https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip"
    );
    assert_eq!(adresse_export(BASE, &VSCODE), format!("{BASE}/VSCode/all.zip"));
    assert_eq!(adresse_liste_npm(BASE), format!("{BASE}/npm/modified_id.csv"));
    assert_eq!(
        adresse_fiche_npm(BASE, "MAL-2026-19050").as_deref(),
        Some("https://storage.googleapis.com/osv-vulnerabilities/npm/MAL-2026-19050.json")
    );
    for id in [
        "GHSA-aaaa-bbbb-cccc",
        "MAL-2026-1/../x",
        "MAL-2026-1?nom=paquet-invente",
        "MAL-2026-",
    ] {
        assert_eq!(adresse_fiche_npm(BASE, id), None, "{id}");
    }
}

/// Le rafraîchissement d'un bilan vers le serveur local : les trois exports et la liste gardés, puis les fiches `MAL-`
/// nouvelles de npm (des trente derniers jours) une à une ; ni GHSA, ni vieille `MAL-`, ni autre chemin. Une fiche en
/// panne arrête l'index avant elle et attend le bilan suivant, qui ne redemande qu'elle ; un export rétréci est
/// refusé et la copie d'avant sert.
#[test]
fn rafraichi_puis_garde() {
    let dossier = "essai-osv-rafraichi";
    propre(dossier);
    let (exports, liste, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let h = move |heures: i64| maintenant - heures * 3_600;
    let panne = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let retrecir = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gonfler = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fichiers = {
        let crates = export_invente("crates.io", 3_300, h(30), 0);
        let crates_retreci = export_invente("crates.io", 2_620, h(1), 0);
        let crates_gonfle = export_invente("crates.io", 4_200, h(1), 0);
        let pypi = export_invente("PyPI", 21_800, h(20), 0);
        let vscode = export_invente("VSCode", 21, h(25), 0);
        let liste = liste_inventee(
            186_000,
            &[
                (h(1), "MAL-2026-104"),
                (h(2), "MAL-2026-103"),
                (h(3), "GHSA-cccc-dddd-eeee"),
                (h(4), "MAL-2026-102"),
                (h(5), "MAL-2026-101"),
                (h(6), "MAL-2026-101"),
                (h(40 * 24), "MAL-2026-100"),
            ],
        );
        let (panne, retrecir, gonfler) = (
            std::sync::Arc::clone(&panne),
            std::sync::Arc::clone(&retrecir),
            std::sync::Arc::clone(&gonfler),
        );
        move |chemin: &str| -> (u16, Vec<u8>) {
            let fiche = |id: &str, date| (200, fiche_inventee(id, "npm", "paquet-invente", date).into_bytes());
            match chemin.strip_prefix("/osv-vulnerabilities/").unwrap_or_default() {
                "crates.io/all.zip" if gonfler.load(std::sync::atomic::Ordering::SeqCst) => {
                    (200, crates_gonfle.clone())
                }
                "crates.io/all.zip" if retrecir.load(std::sync::atomic::Ordering::SeqCst) => {
                    (200, crates_retreci.clone())
                }
                "crates.io/all.zip" => (200, crates.clone()),
                "PyPI/all.zip" => (200, pypi.clone()),
                "VSCode/all.zip" => (200, vscode.clone()),
                "npm/modified_id.csv" => (200, liste.clone()),
                "npm/MAL-2026-101.json" => fiche("MAL-2026-101", h(5)),
                // Une autre fiche que celle demandée : illisible, comptée, jamais redemandée.
                "npm/MAL-2026-102.json" => fiche("MAL-2026-999", h(4)),
                "npm/MAL-2026-103.json" if panne.load(std::sync::atomic::Ordering::SeqCst) => (503, Vec::new()),
                "npm/MAL-2026-103.json" => fiche("MAL-2026-103", h(2)),
                "npm/MAL-2026-104.json" => fiche("MAL-2026-104", h(1)),
                _ => (404, Vec::new()),
            }
        }
    };
    let (base, chemins) = serveur(std::sync::Arc::new(fichiers));
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!(r.exports, [None; 3]);
    assert_eq!(r.liste_npm, None);
    let npm = r.npm.unwrap();
    // MAL-2026-102 reçue mais pas celle demandée (premier échec), MAL-2026-103 en panne : deux pas encore lues.
    assert_eq!(
        (npm.restantes, npm.echec, npm.non_garde),
        (2, Some(Echec::Illisible), false)
    );
    let mut vus = std::mem::take(&mut *chemins.lock().unwrap());
    vus.sort();
    assert_eq!(
        vus,
        [
            "/osv-vulnerabilities/PyPI/all.zip",
            "/osv-vulnerabilities/VSCode/all.zip",
            "/osv-vulnerabilities/crates.io/all.zip",
            "/osv-vulnerabilities/npm/MAL-2026-101.json",
            "/osv-vulnerabilities/npm/MAL-2026-102.json",
            "/osv-vulnerabilities/npm/MAL-2026-103.json",
            "/osv-vulnerabilities/npm/MAL-2026-104.json",
            "/osv-vulnerabilities/npm/modified_id.csv",
        ]
    );
    let i = index_lu(index).unwrap();
    let ids: Vec<&str> = i.fiches.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["MAL-2026-101", "MAL-2026-104"]);
    assert_eq!(i.jusqu_a, h(4) - 1, "l'index s'arrête avant la première fiche pas lue");
    // La panne (503) ne compte pas un essai : seule 102, fautive, est en échec.
    assert_eq!(
        i.en_echec.iter().map(|e| (e.id.as_str(), e.essais)).collect::<Vec<_>>(),
        [("MAL-2026-102", 1)]
    );
    assert!(
        (h(30 * 24)..h(30 * 24) + 120).contains(&i.depuis),
        "la fenêtre d'un premier passage"
    );
    assert_eq!(i.fiches[0].touches[0].nom, "paquet-invente");
    for (e, lieu) in EXPORTS.iter().zip(exports) {
        let (copie, _) = crate::cache::gardee(lieu, crate::cache::LISTE_MAX).unwrap().unwrap();
        assert!(mesurer_export(&copie).is_some(), "{}", e.ecosysteme);
    }
    // Le bilan suivant : copies fraîches, rien de redemandé, sauf les deux fiches pas lues ; la panne passée, 103
    // est lue ; 102, illisible une deuxième fois, arrête encore l'index.
    panne.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!(r.npm.map(|n| (n.restantes, n.echec)), Some((1, Some(Echec::Illisible))));
    let mut vus = std::mem::take(&mut *chemins.lock().unwrap());
    vus.sort();
    assert_eq!(
        vus,
        [
            "/osv-vulnerabilities/npm/MAL-2026-102.json",
            "/osv-vulnerabilities/npm/MAL-2026-103.json"
        ]
    );
    let i = index_lu(index).unwrap();
    assert_eq!((i.fiches.len(), i.jusqu_a), (3, h(4) - 1));
    // Le troisième échec : 102 devient durable, nommée, et n'arrête plus l'index, qui va jusqu'à la dernière ligne.
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!(r.npm.map(|n| n.restantes), Some(0));
    // Plus le témoin (relecture de FM-4, npm-1) : 102 seule demandée et fautive, la plus récente déjà lue redemandée.
    assert_eq!(
        *chemins.lock().unwrap(),
        [
            "/osv-vulnerabilities/npm/MAL-2026-102.json",
            "/osv-vulnerabilities/npm/MAL-2026-104.json"
        ]
    );
    let i = index_lu(index).unwrap();
    assert_eq!(i.jusqu_a, h(1));
    assert!(i.en_echec.iter().all(EchecNpm::durable) && i.en_echec.len() == 1);
    let Source::Lue(b) = source_sous(Ecosysteme::Npm, exports, liste, index, &Rafraichi::RIEN) else {
        panic!("index lu")
    };
    assert_eq!((b.restantes, b.illisibles.len()), (0, 1));
    assert!(b.illisibles[0].starts_with("MAL-2026-102 ("), "{:?}", b.illisibles);
    // Le bilan d'après : plus rien n'est redemandé.
    chemins.lock().unwrap().clear();
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!(r.npm.map(|n| n.restantes), Some(0));
    assert!(chemins.lock().unwrap().is_empty());
    // Un jour plus tard, crates.io rétréci de plus d'un cinquième (au-dessus du plancher) : refusé, la copie d'avant sert.
    retrecir.store(true, std::sync::atomic::Ordering::SeqCst);
    crate::cache::vieillir_pour_essai(exports[0], Duration::from_hours(25));
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!(
        r.exports,
        [Some(Echec::Invraisemblable(Invraisemblance::Retrecie)), None, None]
    );
    assert_eq!(*chemins.lock().unwrap(), ["/osv-vulnerabilities/crates.io/all.zip"]);
    let (copie, _) = crate::cache::gardee(exports[0], crate::cache::LISTE_MAX)
        .unwrap()
        .unwrap();
    assert_eq!(mesurer_export(&copie).map(|m| m.entrees), Some(3_300));
    // Le bilan d'après, aussitôt : rien ne repart avant le plancher de `crate::cache` (15 minutes), le refus est redit.
    chemins.lock().unwrap().clear();
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!(r.exports[0], Some(Echec::Invraisemblable(Invraisemblance::Retrecie)));
    assert!(chemins.lock().unwrap().is_empty(), "redemandé avant le plancher");
    // Le plancher passé, gonflé de plus d'un quart d'un coup : refusé aussi, la copie d'avant sert encore.
    gonfler.store(true, std::sync::atomic::Ordering::SeqCst);
    crate::cache::oublier_redemande_pour_essai(exports[0]);
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!(r.exports[0], Some(Echec::Invraisemblable(Invraisemblance::Gonflee)));
    assert_eq!(*chemins.lock().unwrap(), ["/osv-vulnerabilities/crates.io/all.zip"]);
    let (copie, _) = crate::cache::gardee(exports[0], crate::cache::LISTE_MAX)
        .unwrap()
        .unwrap();
    assert_eq!(mesurer_export(&copie).map(|m| m.entrees), Some(3_300));
    propre(dossier);
}

/// Sans liste de npm (panne, liste refusée), aucune fiche n'est demandée ; et ce manque est dit.
#[test]
fn sans_liste_aucune_fiche() {
    let dossier = "essai-osv-sans-liste";
    propre(dossier);
    let (exports, liste, index) = lieux(dossier);
    let (base, chemins) = serveur(std::sync::Arc::new(|chemin: &str| {
        if chemin.ends_with("modified_id.csv") {
            (
                200,
                liste_inventee(10, &[(crate::cache::maintenant_signe(), "MAL-2026-1")]),
            )
        } else {
            (500, Vec::new())
        }
    }));
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!(r.exports, [Some(Echec::Reponse(500)); 3]);
    assert_eq!(r.liste_npm, Some(Echec::Invraisemblable(Invraisemblance::SousPlancher)));
    assert_eq!(r.npm, None);
    assert!(chemins.lock().unwrap().iter().all(|c| !c.contains("MAL-")));
    assert!(index_lu(index).is_none());
    propre(dossier);
}

/// Au plus `FICHES_PAR_BILAN` fiches par bilan, le reste au suivant (dit) ; l'index borne ce qu'il garde.
#[test]
fn fiches_par_bilan_bornees() {
    let dossier = "essai-osv-borne";
    propre(dossier);
    let (_, _, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let ids: Vec<String> = (0..FICHES_PAR_BILAN + 5).map(|i| format!("MAL-2026-{i}")).collect();
    let lignes: Vec<(i64, &str)> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| (maintenant - 10_000 + i64::try_from(i).unwrap(), id.as_str()))
        .collect();
    let liste = liste_inventee(0, &lignes);
    let (base, chemins) = serveur(std::sync::Arc::new(move |chemin: &str| {
        let id = chemin
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .trim_end_matches(".json")
            .to_string();
        let n: i64 = id.rsplit('-').next().unwrap_or_default().parse().unwrap_or(0);
        (
            200,
            fiche_inventee(&id, "npm", "paquet-invente", maintenant - 10_000 + n).into_bytes(),
        )
    }));
    let e = lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!((e.restantes, e.echec), (5, None));
    assert_eq!(chemins.lock().unwrap().len(), FICHES_PAR_BILAN);
    let i = index_lu(index).unwrap();
    assert_eq!(i.fiches.len(), FICHES_PAR_BILAN);
    chemins.lock().unwrap().clear();
    let e = lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!((e.restantes, e.echec), (0, None));
    assert_eq!(chemins.lock().unwrap().len(), 5);
    assert_eq!(index_lu(index).unwrap().fiches.len(), FICHES_PAR_BILAN + 5);
    // La borne de l'index : les plus anciennes partent, et `depuis` le dit.
    let mut grand = IndexNpm::neuf(maintenant);
    grand.fiches = (0..INDEX_MAX + 2)
        .map(|n| FicheNpm {
            id: format!("MAL-2026-{n}"),
            ligne: i64::try_from(n).unwrap(),
            retiree: false,
            touches: Vec::new(),
        })
        .collect();
    grand.depuis = 0;
    grand.borner(maintenant);
    assert_eq!((grand.fiches.len(), grand.depuis), (INDEX_MAX, 2));
    propre(dossier);
}

/// Un index changé hors de Vanguard n'est pas cru, ni pris pour « pas encore d'index » : hors ligne, la réserve dit le
/// refus ; au bilan, il est refait depuis la fenêtre, et la réserve dit la perte, aux bilans suivants aussi.
#[test]
fn index_change_pas_cru() {
    let dossier = "essai-osv-index";
    propre(dossier);
    let (exports, liste_lieu, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let mut i = IndexNpm::neuf(maintenant - 90 * 86_400);
    i.fiches.push(FicheNpm {
        id: "MAL-2026-1".into(),
        ligne: maintenant - 80 * 86_400,
        retiree: false,
        touches: Vec::new(),
    });
    // Un index d'une version d'avant (sans les champs ajoutés depuis) reste lu.
    let mut ancien = serde_json::to_value(&i).unwrap();
    ancien.as_object_mut().unwrap().remove("refait");
    crate::cache::garder_derivee(index, &serde_json::to_vec(&ancien).unwrap()).unwrap();
    assert_eq!(index_lu(index), Some(i));
    std::fs::write(crate::socle::dossier_local().join(index.0).join(index.1), b"{}").unwrap();
    assert!(matches!(index_npm_au(index), IndexLu::Refuse(RaisonRefait::Copie(_))));
    let liste = liste_inventee(0, &[(maintenant - 3_600, "MAL-2026-2")]);
    crate::cache::garder_derivee(liste_lieu, &liste).unwrap();
    let reserve = |r: &Rafraichi| match source_sous(Ecosysteme::Npm, exports, liste_lieu, index, r) {
        Source::Manque(m) => m,
        Source::Lue(b) => b.refus.join(" ; "),
    };
    let hors_ligne = reserve(&Rafraichi::RIEN);
    assert!(
        hors_ligne.contains("index des fiches refusé à ce bilan")
            && hors_ligne.contains("s'il l'est encore au prochain bilan en ligne"),
        "hors ligne : {hors_ligne}"
    );
    let (base, _) = serveur_de_fiches(maintenant - 3_600, |_| None);
    lire_fiches_npm(&base, &liste, index, maintenant);
    let refait = index_lu(index).unwrap();
    assert_eq!(refait.refait.map(|r| r.le), Some(maintenant));
    let r = reserve(&Rafraichi::RIEN);
    assert!(r.contains("index des fiches refusé") && r.contains("refait le"), "{r}");
    // Ronde 3 (npm-2) : l'index refusé est mis de côté, pas écrasé : gardé pour examen ; il ne se remet pas tel quel.
    let de_cote = crate::socle::dossier_local().join(index.0).join("npm-mal.json.refuse");
    assert_eq!(std::fs::read(&de_cote).unwrap(), b"{}");
    assert!(r.contains("mis de côté pour examen : npm-mal.json.refuse"), "{r}");
    // Passe finale (npm-1, textes-03) : effacé sous son sceau, rien n'est mis de côté ; la réserve ne nomme pas le
    // `.refuse` d'un refus plus ancien, encore là.
    std::fs::remove_file(crate::socle::dossier_local().join(index.0).join(index.1)).unwrap();
    lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!(
        index_lu(index).unwrap().refait.and_then(|r| r.de_cote),
        Some(MiseDeCote::Rien)
    );
    assert!(de_cote.exists());
    let r = reserve(&Rafraichi::RIEN);
    assert!(r.contains("rien à mettre de côté") && !r.contains(".refuse"), "{r}");
    propre(dossier);
}

/// Relecture de FM-4 (npm-2) : un index daté dans le futur (une horloge qui retarde au bilan suivant) n'est ni refait ni
/// réécrit ; il resservira quand l'horloge l'aura rattrapé, et c'est dit.
#[test]
fn index_date_dans_le_futur_garde() {
    let dossier = "essai-osv-futur";
    propre(dossier);
    let (exports, liste_lieu, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let mut i = IndexNpm::neuf(maintenant - 90 * 86_400);
    i.fiches.push(FicheNpm {
        id: "MAL-2026-1".into(),
        ligne: maintenant - 80 * 86_400,
        retiree: false,
        touches: Vec::new(),
    });
    garder_index_au(index, &mut i);
    crate::cache::dater_dans_le_futur_pour_essai(index, Duration::from_hours(1));
    let fichier = crate::socle::dossier_local().join(index.0).join(index.1);
    let avant = std::fs::read(&fichier).unwrap();
    let liste = liste_inventee(0, &[(maintenant - 3_600, "MAL-2026-2")]);
    crate::cache::garder_derivee(liste_lieu, &liste).unwrap();
    let (base, _) = serveur_de_fiches(maintenant - 3_600, |_| None);
    lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!(std::fs::read(&fichier).unwrap(), avant, "l'index d'avant, intact");
    assert!(matches!(
        index_npm_au(index),
        IndexLu::Refuse(RaisonRefait::Copie(crate::cache::Refus::DateFuture(_)))
    ));
    match source_sous(Ecosysteme::Npm, exports, liste_lieu, index, &Rafraichi::RIEN) {
        // Passe finale (textes-04) : la sortie est dite.
        Source::Manque(m) => assert!(
            m.contains("gardé tel quel") && m.contains(&format!("effacer {dossier}/npm-mal.json")),
            "{m}"
        ),
        Source::Lue(_) => panic!("un index daté dans le futur n'est jamais lu"),
    }
    // Passe finale (npm-3) : daté 72 h dans le futur (une horloge qui avançait de jours), il est refusé comme les
    // autres : mis de côté, refait, dit.
    crate::cache::dater_dans_le_futur_pour_essai(index, Duration::from_hours(72));
    lire_fiches_npm(&base, &liste, index, maintenant);
    let refait = index_lu(index).expect("refait");
    assert!(
        matches!(
            refait.refait,
            Some(Refait {
                raison: RaisonRefait::Copie(crate::cache::Refus::DateFuture(_)),
                de_cote: Some(MiseDeCote::Posee),
                ..
            })
        ),
        "{:?}",
        refait.refait
    );
    assert_eq!(
        std::fs::read(crate::socle::dossier_local().join(index.0).join("npm-mal.json.refuse")).unwrap(),
        avant
    );
    propre(dossier);
}

/// Relecture de FM-4 (npm-1) : un mandataire qui rend sa page (200 en HTML) à toutes les fiches, témoin compris, ne met
/// aucune fiche en échec : elles restent à lire, et c'est dit ; le réseau revenu, toutes sont lues.
#[test]
fn mandataire_sans_temoin_aucun_echec() {
    let dossier = "essai-osv-mandataire";
    propre(dossier);
    let (exports, liste_lieu, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    // Une fiche déjà lue saine : le témoin qu'un bilan sans fiche saine redemande.
    let (sain, _) = serveur_de_fiches(d - 60, |_| None);
    lire_fiches_npm(&sain, &liste_inventee(0, &[(d - 60, "MAL-2026-1")]), index, maintenant);
    assert_eq!(index_lu(index).unwrap().fiches.len(), 1);
    let ids = [
        (d - 60, "MAL-2026-1"),
        (d, "MAL-2026-2"),
        (d, "MAL-2026-3"),
        (d, "MAL-2026-4"),
    ];
    let liste = liste_inventee(0, &ids);
    crate::cache::garder_derivee(liste_lieu, &liste).unwrap();
    let (page, chemins) = serveur(std::sync::Arc::new(|_: &str| (200, b"<html>bloque</html>".to_vec())));
    for bilan in 0..=ESSAIS_NPM {
        let e = lire_fiches_npm(&page, &liste, index, maintenant);
        assert!(e.sans_temoin && e.restantes == 3, "bilan {bilan} : {e:?}");
        assert_eq!(index_lu(index).unwrap().en_echec, Vec::new(), "bilan {bilan}");
        let r = Rafraichi {
            npm: Some(e),
            ..Rafraichi::RIEN
        };
        match source_sous(Ecosysteme::Npm, exports, liste_lieu, index, &r) {
            Source::Lue(b) => assert!(b.refus.join(" ; ").contains("mandataire ?"), "{:?}", b.refus),
            Source::Manque(m) => panic!("{m}"),
        }
    }
    assert!(
        chemins.lock().unwrap().iter().any(|c| c.ends_with("/MAL-2026-1.json")),
        "le témoin redemandé"
    );
    let (sain, _) = serveur_de_fiches(d, |_| None);
    let e = lire_fiches_npm(&sain, &liste, index, maintenant);
    assert_eq!((e.restantes, e.sans_temoin), (0, false));
    assert_eq!(index_lu(index).unwrap().fiches.len(), 4);
    propre(dossier);
}

/// Relecture de FM-4 (npm-3) : l'index plein laisse partir d'abord les fiches anormalement grosses (en échec « trop
/// grosse », nommées), jamais les vraies ; `depuis` n'avance pas pour elles.
#[test]
fn index_plein_coupe_les_grosses_d_abord() {
    let maintenant = crate::cache::maintenant_signe();
    let reelle = fiche_npm(
        "MAL-2025-123456",
        maintenant,
        fiche_inventee("MAL-2025-123456", "npm", "paquet-au-nom-ordinaire", maintenant).as_bytes(),
    )
    .unwrap();
    // Assez loin de la borne pour que les échecs « trop grosse » notés tiennent aussi.
    let normales = 140_000usize;
    let mut i = IndexNpm::neuf(maintenant);
    i.depuis = 0;
    i.fiches = (0..normales)
        .map(|k| FicheNpm {
            id: format!("MAL-2026-{k}"),
            ligne: i64::try_from(k).unwrap(),
            ..reelle.clone()
        })
        .collect();
    let mut longue = reelle.touches[0].clone();
    longue.nom = "x".repeat(250);
    let forgee = FicheNpm {
        touches: vec![longue; 200],
        ..reelle.clone()
    };
    assert!(serde_json::to_vec(&forgee).unwrap().len() > FICHE_NPM_GROSSE);
    i.fiches.extend((0..1_000).map(|k| FicheNpm {
        id: format!("MAL-2026-F{k}"),
        ligne: maintenant,
        ..forgee.clone()
    }));
    // Passe finale (npm-4) : une vraie fiche riche en versions (sous VERSIONS_NPM_MAX) est repliée « toutes
    // versions », jamais chassée.
    let mut versions = reelle.touches[0].clone();
    versions.versions = (0..900).map(|k| format!("1.0.{k}")).collect();
    let riche = FicheNpm {
        id: "MAL-2026-R".into(),
        touches: vec![versions],
        ..reelle.clone()
    };
    assert!(serde_json::to_vec(&riche).unwrap().len() > FICHE_NPM_GROSSE);
    i.fiches.push(riche);
    assert!(serde_json::to_vec(&i).unwrap().len() > usize::try_from(INDEX_OCTETS_MAX).unwrap());
    i.borner_en_octets(maintenant, INDEX_OCTETS_MAX);
    assert!(serde_json::to_vec(&i).unwrap().len() <= usize::try_from(INDEX_OCTETS_MAX).unwrap());
    let restees = i.fiches.iter().filter(|f| !f.id.contains('F')).count();
    assert_eq!(
        (restees, i.depuis, i.refait),
        (normales + 1, 0, None),
        "les vraies restent"
    );
    let riche = i
        .fiches
        .iter()
        .find(|f| f.id == "MAL-2026-R")
        .expect("repliée, pas chassée");
    assert!(riche.touches[0].versions.is_empty(), "toutes versions");
    assert_ne!(i.en_echec.len(), 0);
    assert!(
        i.en_echec
            .iter()
            .all(|e| e.durable() && e.raison == RaisonNpm::IndexPlein && e.id.contains('F'))
    );
}

/// Passe finale de FM-4 (npm-6) : l'index plein ne remplace pas la mention d'un refus encore dite ; passé sa fenêtre,
/// si.
#[test]
fn index_plein_garde_le_refus_dit() {
    let maintenant = crate::cache::maintenant_signe();
    let plein = |refus_le: i64| {
        let mut i = IndexNpm::neuf(maintenant);
        i.depuis = 0;
        i.fiches = (0..3)
            .map(|k| FicheNpm {
                id: format!("MAL-2026-{k}"),
                ligne: k,
                retiree: false,
                touches: Vec::new(),
            })
            .collect();
        i.refait = Some(Refait {
            le: refus_le,
            raison: RaisonRefait::Copie(crate::cache::Refus::HorsVanguard),
            de_cote: Some(MiseDeCote::Posee),
        });
        i.garder_les_plus_recentes(2, maintenant);
        assert_eq!(i.depuis, 1);
        i.refait.map(|r| r.raison)
    };
    assert_eq!(
        plein(maintenant - 86_400),
        Some(RaisonRefait::Copie(crate::cache::Refus::HorsVanguard))
    );
    let vieux = maintenant - i64::try_from(REFAIT_DIT.as_secs()).unwrap() - 1;
    assert_eq!(plein(vieux), Some(RaisonRefait::Plein));
}

/// Pendant les essais, le rafraîchissement du programme ne fait rien.
#[test]
fn rien_pendant_les_essais() {
    let r = rafraichir();
    assert_eq!((r.exports, r.liste_npm, r.npm), ([None; 3], None, None));
    assert_eq!(index_lu(INDEX_NPM), None);
}

/// Posée dans le processus relancé par `hors_ligne_rien_ne_part`.
/// Une recherche de projets inventée : un paquet malveillant par écosystème, et des paquets « de chez nous » dont le
/// nom et la version ne doivent jamais partir.
fn recherche_inventee() -> projets::Recherche {
    use verrous::{Lu, Paquet};
    let p = |ecosysteme, nom: &str, version: &str| Paquet {
        ecosysteme,
        nom: nom.into(),
        version: Some(version.into()),
    };
    projets::Recherche {
        dossiers: vec!["/maison/inventee/Projects".into()],
        fichiers: vec![
            (
                "/maison/inventee/Projects/a/Cargo.lock".into(),
                Lu {
                    paquets: vec![
                        p(Ecosysteme::Crates, "paquet-invente-7", "0.1.0"),
                        p(Ecosysteme::Crates, "projet-de-chez-nous", "4.5.6"),
                    ],
                    ecartes: 0,
                    ..Lu::default()
                },
            ),
            (
                "/maison/inventee/Projects/b/package-lock.json".into(),
                Lu {
                    paquets: vec![
                        p(Ecosysteme::Npm, "paquet-invente", "1.0.0"),
                        p(Ecosysteme::Npm, "outil-de-chez-nous", "7.8.9"),
                    ],
                    ecartes: 0,
                    ..Lu::default()
                },
            ),
            (
                "/maison/inventee/Projects/c/requirements.txt".into(),
                Lu {
                    paquets: vec![p(Ecosysteme::PyPI, "Paquet_Invente.3", "2.0")],
                    ecartes: 0,
                    ..Lu::default()
                },
            ),
        ],
        ..projets::Recherche::default()
    }
}

/// Une liste utilisable peut contenir des lignes illisibles. Elles ne désignent
/// aucune fiche à demander, mais limitent quand même le jugement hors ligne.
#[test]
fn lignes_npm_ecartees_au_bilan() {
    let dossier = "essai-osv-lignes-npm";
    propre(dossier);
    let (_, liste, index) = lieux(dossier);
    std::fs::create_dir_all(crate::socle::dossier_local().join(dossier)).unwrap();
    let maintenant = crate::cache::maintenant_signe();
    garder_index_au(index, &mut IndexNpm::neuf(maintenant));
    let mut recherche = recherche_inventee();
    recherche.fichiers.retain(|(p, _)| p.ends_with("package-lock.json"));
    assert_eq!(recherche.fichiers.len(), 1);
    let mut lignes = liste_inventee(40, &[]);
    for n in 0..=2 {
        assert_eq!(mesurer_liste_npm(&lignes).unwrap().entrees, 40);
        crate::cache::garder_derivee(liste, &lignes).unwrap();
        let source = || source_npm(liste, index, &Rafraichi::RIEN);
        let Source::Lue(b) = source() else {
            panic!("liste lisible")
        };
        assert_eq!((b.restantes, b.ecartees), (0, n));
        let juger = || {
            crate::machine::chaine_dev::juger(&recherche, &mut |eco| {
                assert_eq!(eco, Ecosysteme::Npm);
                source()
            })
        };
        for (c, un, plusieurs) in [
            (juger(), "1 ligne illisible", "2 lignes illisibles"),
            (
                crate::langue::en_anglais(juger),
                "1 unreadable line",
                "2 unreadable lines",
            ),
        ] {
            assert_eq!(c.len(), 1);
            assert_eq!(c[0].verifie, n == 0, "{}", c[0].message);
            if n > 0 {
                assert!(
                    c[0].message.contains(if n == 1 { un } else { plusieurs }),
                    "{}",
                    c[0].message
                );
            }
        }
        lignes.extend_from_slice(b"\nligne-invalide\n");
    }
    propre(dossier);
}

/// De bout en bout : les copies rafraîchies au bilan (serveur local), puis le jugement sur elles seules. Chaque
/// paquet malveillant est critique, nommé avec son fichier ; le jugement n'ouvre aucune connexion ; aucune adresse
/// demandée ne porte un nom ni une version de chez nous.
#[test]
fn juge_sur_les_copies() {
    let dossier = "essai-osv-juge";
    propre(dossier);
    let (exports, liste, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let fichiers = {
        // Deux fiches de failles, au vrai format de RustSec : l'une touche la version de chez nous (et sa CVE est
        // au catalogue KEV inventé), l'autre est un avis informatif.
        let faille = |id: &str, nom: &str, evenements: &str, informatif: &str| {
            let alias = if informatif == "null" { r#""CVE-2026-0099""# } else { "" };
            format!(
                r#"{{"id":"{id}","modified":"{}","summary":"Faille inventee","aliases":[{alias}],
                "affected":[{{"package":{{"ecosystem":"crates.io","name":"{nom}"}},
                "ranges":[{{"type":"SEMVER","events":[{evenements}]}}],
                "database_specific":{{"categories":[],"cvss":null,"informational":{informatif}}}}}],
                "database_specific":{{"license":"CC0-1.0"}}}}"#,
                rfc(maintenant - 7_200)
            )
        };
        let crates = export_invente_avec(
            "crates.io",
            3_300,
            maintenant - 3_600,
            0,
            &[
                (
                    "RUSTSEC-2026-0099.json",
                    faille(
                        "RUSTSEC-2026-0099",
                        "projet-de-chez-nous",
                        r#"{"introduced":"4.0.0"},{"fixed":"4.5.7"}"#,
                        "null",
                    ),
                ),
                (
                    "RUSTSEC-2026-0100.json",
                    faille(
                        "RUSTSEC-2026-0100",
                        "paquet-invente-7",
                        r#"{"introduced":"0.0.0-0"}"#,
                        r#""unmaintained""#,
                    ),
                ),
            ],
        );
        let pypi = export_invente("PyPI", 21_800, maintenant - 3_600, 0);
        let vscode = export_invente("VSCode", 21, maintenant - 3_600, 0);
        let liste = liste_inventee(186_000, &[(maintenant - 60, "MAL-2026-104")]);
        move |chemin: &str| -> (u16, Vec<u8>) {
            match chemin.strip_prefix("/osv-vulnerabilities/").unwrap_or_default() {
                "crates.io/all.zip" => (200, crates.clone()),
                "PyPI/all.zip" => (200, pypi.clone()),
                "VSCode/all.zip" => (200, vscode.clone()),
                "npm/modified_id.csv" => (200, liste.clone()),
                "npm/MAL-2026-104.json" => (
                    200,
                    fiche_inventee("MAL-2026-104", "npm", "paquet-invente", maintenant - 60).into_bytes(),
                ),
                _ => (404, Vec::new()),
            }
        }
    };
    let (base, chemins) = serveur(std::sync::Arc::new(fichiers));
    let r = rafraichir_sous(&base, exports, liste, index);
    assert_eq!((r.exports, r.liste_npm), ([None; 3], None));
    let demandes = std::mem::take(&mut *chemins.lock().unwrap());
    for d in &demandes {
        for de_chez_nous in ["chez-nous", "4.5.6", "7.8.9", "paquet-invente-7", "Paquet_Invente"] {
            assert!(!d.contains(de_chez_nous), "{d}");
        }
    }
    let recherche = recherche_inventee();
    for anglais in [false, true] {
        let juger =
            || crate::machine::chaine_dev::juger(&recherche, &mut |eco| source_sous(eco, exports, liste, index, &r));
        let c = if anglais {
            crate::langue::en_anglais(juger)
        } else {
            juger()
        };
        let critiques: Vec<&str> = c
            .iter()
            .filter(|c| c.probleme == Some(crate::risk::Niveau::Critique))
            .map(|c| c.message.as_str())
            .collect();
        assert_eq!(critiques.len(), 3, "{critiques:?}");
        let debut = if anglais {
            "Known malicious package"
        } else {
            "Paquet malveillant connu"
        };
        for (nom, fichier) in [
            ("\"paquet-invente-7\"", "/a/Cargo.lock"),
            ("\"paquet-invente\"", "/b/package-lock.json"),
            ("\"Paquet_Invente.3\"", "/c/requirements.txt"),
        ] {
            let nom = if anglais {
                nom.to_string()
            } else {
                format!("« {} »", nom.trim_matches('"'))
            };
            assert!(
                critiques
                    .iter()
                    .any(|m| m.starts_with(debut) && m.contains(&nom) && m.contains(fichier)),
                "{nom} : {critiques:?}"
            );
        }
    }
    // Les failles de crates.io, lues dans la même copie par le vrai lecteur, jugées par leur version.
    for anglais in [false, true] {
        let juger = || {
            crate::machine::chaine_dev::juger_failles(
                &recherche,
                || source_sous(Ecosysteme::Crates, exports, liste, index, &r),
                &mut |cves| {
                    assert_eq!(cves.iter().collect::<Vec<_>>(), ["CVE-2026-0099"]);
                    (
                        Ok((cves.clone(), Vec::new())),
                        Ok(crate::protection::classement_epss::Classement::default()),
                    )
                },
            )
        };
        let c = if anglais {
            crate::langue::en_anglais(juger)
        } else {
            juger()
        };
        assert_eq!(c.len(), 2, "{:?}", c.iter().map(|c| &c.message).collect::<Vec<_>>());
        assert_eq!(c[0].probleme, Some(crate::risk::Niveau::Critique));
        assert!(
            c[0].message.contains("RUSTSEC-2026-0099") && c[0].message.contains("/a/Cargo.lock"),
            "{}",
            c[0].message
        );
        assert!(c[0].message.contains("CVE-2026-0099"));
        // « Plus maintenue » seul : une information, pas une faille (lot « une note qui dit vrai »).
        assert_eq!(c[1].probleme, Some(crate::risk::Niveau::Info));
        let informatif = if anglais {
            "no longer maintained"
        } else {
            "plus maintenue"
        };
        assert!(c[1].message.contains(informatif) && c[1].message.contains("RUSTSEC-2026-0100"));
    }
    assert!(chemins.lock().unwrap().is_empty(), "le jugement n'a rien demandé");
    propre(dossier);
}

const RELANCE: &str = "VANGUARD_ESSAI_OSV_HORS_LIGNE";

/// Hors ligne par le vrai réglage (`parametres::hors_ligne`), rien ne part, ni export, ni liste, ni fiche : dans un
/// processus relancé, les mandataires mènent à un écouteur local qui compte les connexions (et les ferme : rien
/// n'atteint OSV). Témoin, jamais aux vraies adresses : en ligne, le rafraîchissement vers une base locale fermée
/// (127.0.0.1, un port libéré) passe par le mandataire, quatre fois (trois exports et la liste) ; le mandataire est
/// donc suivi même pour la boucle locale, et une demande hors ligne aux vraies adresses y arriverait, comptée, au lieu
/// de partir sur Internet. Que ces vraies adresses passent `http::permise` est vérifié sans rien joindre
/// (`http::envois`, `adresses_vraies`).
#[test]
fn hors_ligne_rien_ne_part() {
    if std::env::var_os(RELANCE).is_none() {
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mandataire = format!("http://{}", ecoute.local_addr().unwrap());
        let compte = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = std::sync::Arc::clone(&compte);
        std::thread::spawn(move || {
            for prise in ecoute.incoming() {
                if prise.is_ok() {
                    c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        });
        let mut commande = std::process::Command::new(std::env::current_exe().unwrap());
        commande
            .args([
                "--exact",
                "protection::osv::tests::hors_ligne_rien_ne_part",
                "--nocapture",
            ])
            .env(RELANCE, "1")
            .env_remove("VANGUARD_HORS_LIGNE")
            .env_remove("no_proxy")
            .env_remove("NO_PROXY");
        for variable in [
            "https_proxy",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
            "http_proxy",
            "HTTP_PROXY",
        ] {
            commande.env(variable, &mandataire);
        }
        let s = commande.output().unwrap();
        let sortie = String::from_utf8_lossy(&s.stdout);
        assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}");
        assert!(sortie.contains("hors-ligne-verifie"), "{sortie}");
        assert_eq!(
            compte.load(std::sync::atomic::Ordering::SeqCst),
            4,
            "seul le témoin en ligne (base locale) devait joindre le mandataire"
        );
        return;
    }
    assert!(!crate::parametres::hors_ligne());
    let (exports, liste, index) = lieux("essai-osv-hors-ligne");
    // Une base locale qui ne répond pas : un port pris puis rendu.
    let morte = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/osv-vulnerabilities", l.local_addr().unwrap())
    };
    let r = rafraichir_sous(&morte, exports, liste, index);
    assert!(r.exports.iter().all(Option::is_some) && r.liste_npm.is_some(), "{r:?}");
    assert_eq!(r.npm, None);
    crate::parametres::forcer_hors_ligne();
    for lieu in exports.into_iter().chain([liste]) {
        crate::cache::oublier_redemande_pour_essai(lieu);
    }
    let r = rafraichir_sous(BASE, exports, liste, index);
    assert_eq!(r.exports, [Some(Echec::HorsLigne); 3]);
    assert_eq!((r.liste_npm, r.npm), (Some(Echec::HorsLigne), None));
    // Une liste déjà là : ses fiches ne partent pas non plus.
    let e = lire_fiches_npm(
        BASE,
        &liste_inventee(0, &[(crate::cache::maintenant_signe(), "MAL-2026-1")]),
        index,
        crate::cache::maintenant_signe(),
    );
    assert_eq!((e.restantes, e.echec), (1, Some(Echec::HorsLigne)));
    // Le jugement non plus : il ne lit que les copies (ici absentes : réserve, jamais sain).
    let c = crate::machine::chaine_dev::juger(&recherche_inventee(), &mut |eco| {
        source_sous(eco, exports, liste, index, &Rafraichi::RIEN)
    });
    assert!(
        !c.is_empty() && c.iter().all(|c| !c.verifie),
        "copies absentes : réserve"
    );
    println!("hors-ligne-verifie");
}

/// Le verdict d'une fiche : SemVer pour crates.io et npm (épargné seulement si chaque plage a été lue en entier) ;
/// PyPI, une plage Git ou une borne illisible : à vérifier, jamais épargné.
#[test]
fn verdict_par_semver() {
    use fiche::{Evenement as E, Genre, Plage, Touche};
    let touche = |genre, evenements: Vec<E>| Touche {
        ecosysteme: String::new(),
        nom: String::new(),
        plages: vec![Plage { genre, evenements }],
        versions: vec!["9.9.9".into()],
        informatif: None,
    };
    let plage = || vec![E::Introduite("1.0.0".into()), E::Corrigee("1.4.2".into())];
    let p = |eco, v: Option<&str>| verrous::Paquet {
        ecosysteme: eco,
        nom: String::new(),
        version: v.map(Into::into),
    };
    for eco in [Ecosysteme::Crates, Ecosysteme::Npm] {
        let t = touche(Genre::Semver, plage());
        for (v, attendu) in [
            ("1.0.0", Verdict::Touche),
            ("1.4.1", Verdict::Touche),
            ("1.4.2-rc.1", Verdict::Touche),
            ("9.9.9", Verdict::Touche),
            ("0.9.9", Verdict::Epargne),
            ("1.4.2", Verdict::Epargne),
            ("1.0.0-alpha", Verdict::Epargne),
            ("pas-une-version", Verdict::AVerifier),
        ] {
            assert_eq!(verdict(&p(eco, Some(v)), &t), attendu, "{v}");
        }
        assert_eq!(verdict(&p(eco, None), &t), Verdict::AVerifier);
        let illisible = touche(Genre::Ecosysteme, vec![E::Introduite("1.x".into())]);
        assert_eq!(verdict(&p(eco, Some("0.1.0")), &illisible), Verdict::AVerifier);
        let git = touche(Genre::Git, vec![E::Introduite("abc123".into())]);
        assert_eq!(verdict(&p(eco, Some("0.1.0")), &git), Verdict::AVerifier);
        let mut deux = touche(Genre::Semver, plage());
        deux.plages.push(Plage {
            genre: Genre::Git,
            evenements: vec![E::Introduite("abc123".into())],
        });
        assert_eq!(verdict(&p(eco, Some("0.1.0")), &deux), Verdict::AVerifier);
    }
    // PyPI : PEP 440 non comparée. Chaque plage fermée et la liste des versions donnée : la liste juge (une version
    // saine épinglée d'un paquet un jour compromis est épargnée) ; une plage ouverte : à vérifier.
    let t = touche(Genre::Ecosysteme, plage());
    assert_eq!(verdict(&p(Ecosysteme::PyPI, Some("0.9.9")), &t), Verdict::Epargne);
    assert_eq!(verdict(&p(Ecosysteme::PyPI, Some("9.9.9")), &t), Verdict::Touche);
    assert_eq!(verdict(&p(Ecosysteme::PyPI, Some("9.9.9.0")), &t), Verdict::Touche);
    let ouverte = touche(Genre::Ecosysteme, vec![E::Introduite("1.0.0".into())]);
    assert_eq!(
        verdict(&p(Ecosysteme::PyPI, Some("0.9.9")), &ouverte),
        Verdict::AVerifier
    );
    // Relecture de FM-4 (gardes-01) : une autre écriture PEP 440 d'une version nommée (zéro de tête, époque,
    // séparateur de préversion) n'est jamais épargnée, avec ou sans plage.
    let nommees = Touche {
        versions: vec!["8.3.41".into(), "1.0rc1".into()],
        ..touche(Genre::Ecosysteme, plage())
    };
    let liste_seule = Touche {
        plages: Vec::new(),
        ..nommees.clone()
    };
    for v in ["8.3.041", "0!8.3.41", "1.0-rc1", "1.0.0rc1", "8.3.41.post0"] {
        for t in [&nommees, &liste_seule] {
            assert_ne!(verdict(&p(Ecosysteme::PyPI, Some(v)), t), Verdict::Epargne, "{v}");
        }
    }
    assert_eq!(
        verdict(&p(Ecosysteme::PyPI, Some("8.3.40")), &nommees),
        Verdict::Epargne
    );
    // Ronde 3 (gardes-02) : la fiche, elle aussi, peut écrire autrement (zéro de tête, époque nulle) : normalisée des
    // deux côtés, la version écrite simplement par le projet est touchée ; une entrée illisible empêche d'épargner.
    for (osv, ecrite) in [
        ("8.3.041", "8.3.41"),
        ("0!8.3.41", "8.3.41"),
        ("2021.01.05", "2021.1.5"),
    ] {
        let nommee = Touche {
            versions: vec![osv.into()],
            ..touche(Genre::Ecosysteme, plage())
        };
        let seule = Touche {
            plages: Vec::new(),
            ..nommee.clone()
        };
        for t in [&nommee, &seule] {
            assert_eq!(verdict(&p(Ecosysteme::PyPI, Some(ecrite)), t), Verdict::Touche, "{osv}");
        }
    }
    for etrange in ["x!1.0", "abc"] {
        let t = Touche {
            versions: vec!["8.3.41".into(), etrange.into()],
            ..liste_seule.clone()
        };
        assert_eq!(
            verdict(&p(Ecosysteme::PyPI, Some("8.3.40")), &t),
            Verdict::AVerifier,
            "{etrange}"
        );
        let t = Touche {
            versions: vec!["8.3.41".into(), etrange.into()],
            ..nommees.clone()
        };
        assert_eq!(
            verdict(&p(Ecosysteme::PyPI, Some("8.3.40")), &t),
            Verdict::AVerifier,
            "{etrange}"
        );
    }
    for eco in [Ecosysteme::Crates, Ecosysteme::Npm, Ecosysteme::VSCode] {
        assert_ne!(
            verdict(&p(eco, Some("01.0.0")), &liste_seule),
            Verdict::Epargne,
            "{eco:?}"
        );
    }
    // `fermee` lit l'ordre : un « introduced » sans fin derrière laisse la plage ouverte, même avec deux fins avant.
    let desordre = Plage {
        genre: Genre::Ecosysteme,
        evenements: vec![
            E::Introduite("1.0".into()),
            E::Corrigee("1.1".into()),
            E::Corrigee("1.2".into()),
            E::Introduite("2.0".into()),
        ],
    };
    assert!(!fermee(&desordre));
    assert!(fermee(&Plage {
        genre: Genre::Ecosysteme,
        evenements: plage(),
    }));
    let mut sans_liste = touche(Genre::Ecosysteme, plage());
    sans_liste.versions.clear();
    assert_eq!(
        verdict(&p(Ecosysteme::PyPI, Some("0.9.9")), &sans_liste),
        Verdict::AVerifier
    );
    // Une fiche à liste seule (sans plage) : exhaustive, pour chaque écosystème ; « toutes versions » seulement pour
    // « introduced 0 » sans fin.
    for eco in [
        Ecosysteme::Crates,
        Ecosysteme::Npm,
        Ecosysteme::PyPI,
        Ecosysteme::VSCode,
    ] {
        let mut liste = touche(Genre::Semver, Vec::new());
        liste.plages.clear();
        assert_eq!(verdict(&p(eco, Some("1.0.0")), &liste), Verdict::Epargne, "{eco:?}");
        assert_eq!(verdict(&p(eco, Some("v9.9.9")), &liste), Verdict::Touche, "{eco:?}");
        assert_eq!(verdict(&p(eco, None), &liste), Verdict::AVerifier, "{eco:?}");
        liste.versions.clear();
        assert_eq!(verdict(&p(eco, Some("1.0.0")), &liste), Verdict::AVerifier, "{eco:?}");
        let toutes = touche(Genre::Ecosysteme, vec![E::Introduite("0".into())]);
        assert_eq!(verdict(&p(eco, Some("1.0.0")), &toutes), Verdict::Touche, "{eco:?}");
        let bornee = touche(
            Genre::Ecosysteme,
            vec![E::Introduite("0".into()), E::Corrigee("0.0.1".into())],
        );
        assert_ne!(verdict(&p(eco, Some("1.0.0")), &bornee), Verdict::Touche, "{eco:?}");
    }
}

/// Un serveur de fiches `MAL-` de npm : chaque fiche demandée est rendue lisible (modifiée à `date`), sauf ce que
/// `refuser` répond pour son identifiant.
fn serveur_de_fiches(
    date: i64,
    refuser: impl Fn(&str) -> Option<u16> + Send + Sync + 'static,
) -> (String, std::sync::Arc<Mutex<Vec<String>>>) {
    serveur(std::sync::Arc::new(move |chemin: &str| {
        let id = chemin
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .trim_end_matches(".json")
            .to_string();
        match refuser(&id) {
            Some(code) => (code, Vec::new()),
            None => (200, fiche_inventee(&id, "npm", "paquet-invente", date).into_bytes()),
        }
    }))
}

/// Relecture de FM-4, ronde 3 (npm-1) : une fiche sans réponse est une panne du transport, même quand le témoin du
/// bilan est lu sain : elle reste à lire, jamais en échec, au-delà d'`ESSAIS_NPM` bilans.
#[test]
fn sans_reponse_jamais_en_echec_meme_avec_temoin() {
    let dossier = "essai-osv-sans-reponse";
    propre(dossier);
    let (_, _, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    let (base, _) = serveur_de_fiches(d, |id| (id == "MAL-2026-2").then_some(0));
    let liste = liste_inventee(0, &[(d, "MAL-2026-1"), (d, "MAL-2026-2")]);
    for bilan in 0..=ESSAIS_NPM {
        let e = lire_fiches_npm(&base, &liste, index, maintenant);
        assert_eq!(e.restantes, 1, "bilan {bilan}");
        let i = index_lu(index).unwrap();
        assert_eq!((i.fiches.len(), i.en_echec.len()), (1, 0), "bilan {bilan}");
    }
    propre(dossier);
}

/// Relecture de FM-4, cas 1 : 1 005 fiches de la même seconde, au-delà du plafond d'un bilan. Le filigrane strict
/// perdait les cinq dernières pour toujours ; elles sont lues au bilan suivant, sans redemander les 1 000 autres.
#[test]
fn meme_seconde_au_dela_du_plafond() {
    let dossier = "essai-osv-meme-seconde";
    propre(dossier);
    let (_, _, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    let ids: Vec<String> = (0..FICHES_PAR_BILAN + 5).map(|i| format!("MAL-2026-{i}")).collect();
    let lignes: Vec<(i64, &str)> = ids.iter().map(|id| (d, id.as_str())).collect();
    let liste = liste_inventee(0, &lignes);
    let (base, chemins) = serveur_de_fiches(d, |_| None);
    let e = lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!((e.restantes, chemins.lock().unwrap().len()), (5, FICHES_PAR_BILAN));
    assert_eq!(index_lu(index).unwrap().jusqu_a, d - 1);
    chemins.lock().unwrap().clear();
    let e = lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!((e.restantes, chemins.lock().unwrap().len()), (0, 5));
    let i = index_lu(index).unwrap();
    assert_eq!((i.fiches.len(), i.jusqu_a), (FICHES_PAR_BILAN + 5, d));
    chemins.lock().unwrap().clear();
    let e = lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!((e.restantes, chemins.lock().unwrap().len()), (0, 0));
    propre(dossier);
}

/// Cas 2 : trois fiches de la même seconde, celle du milieu en panne (500) après une voisine lue : elle est
/// redemandée au bilan suivant, et elle seule.
#[test]
fn panne_au_milieu_d_une_seconde() {
    let dossier = "essai-osv-panne-seconde";
    propre(dossier);
    let (_, _, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    let liste = liste_inventee(0, &[(d, "MAL-2026-1"), (d, "MAL-2026-2"), (d, "MAL-2026-3")]);
    let panne = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let p = std::sync::Arc::clone(&panne);
    let (base, chemins) = serveur_de_fiches(d, move |id| {
        (id == "MAL-2026-2" && p.load(std::sync::atomic::Ordering::SeqCst)).then_some(500)
    });
    let e = lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!((e.restantes, e.echec), (1, Some(Echec::Reponse(500))));
    panne.store(false, std::sync::atomic::Ordering::SeqCst);
    chemins.lock().unwrap().clear();
    let e = lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!((e.restantes, e.echec), (0, None));
    assert_eq!(*chemins.lock().unwrap(), ["/osv-vulnerabilities/npm/MAL-2026-2.json"]);
    let i = index_lu(index).unwrap();
    assert_eq!((i.fiches.len(), i.jusqu_a, i.en_echec.len()), (3, d, 0));
    propre(dossier);
}

/// Cas 3 : une `MAL-` écrite en retard, datée avant la dernière ligne lue la veille (une GHSA), est lue quand même
/// (la marge de `MARGE_NPM`), sans redemander celles déjà lues.
#[test]
fn ecriture_tardive_lue() {
    let dossier = "essai-osv-tardive";
    propre(dossier);
    let (_, _, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    let (base, chemins) = serveur_de_fiches(d - 50, |_| None);
    let veille = liste_inventee(0, &[(d, "GHSA-aaaa-bbbb-cccc"), (d - 50, "MAL-2026-1")]);
    lire_fiches_npm(&base, &veille, index, maintenant);
    assert_eq!(index_lu(index).unwrap().jusqu_a, d);
    chemins.lock().unwrap().clear();
    let jour = liste_inventee(
        0,
        &[
            (d, "GHSA-aaaa-bbbb-cccc"),
            (d - 10, "MAL-2026-9"),
            (d - 50, "MAL-2026-1"),
        ],
    );
    let e = lire_fiches_npm(&base, &jour, index, maintenant);
    assert_eq!(e.restantes, 0);
    assert_eq!(*chemins.lock().unwrap(), ["/osv-vulnerabilities/npm/MAL-2026-9.json"]);
    let ids: Vec<String> = index_lu(index).unwrap().fiches.into_iter().map(|f| f.id).collect();
    assert_eq!(ids, ["MAL-2026-1", "MAL-2026-9"]);
    propre(dossier);
}

/// Une fiche en échec durable (404) : redemandée trois bilans, puis nommée sans plus arrêter l'index ; relue saine
/// quand sa ligne change ; sortie de la liste quand OSV ne la nomme plus. Hors ligne, les fiches pas encore lues
/// restent dites (comptées d'après les copies, jamais d'après le bilan).
#[test]
fn echec_durable_nomme_puis_sorti() {
    let dossier = "essai-osv-durable";
    propre(dossier);
    let (exports, liste_lieu, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    let absente = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let a = std::sync::Arc::clone(&absente);
    let (base, chemins) = serveur_de_fiches(d, move |id| {
        (id == "MAL-2026-7" && a.load(std::sync::atomic::Ordering::SeqCst)).then_some(404)
    });
    let liste = liste_inventee(0, &[(d, "MAL-2026-7"), (d - 5, "MAL-2026-6")]);
    for essai in 1..=ESSAIS_NPM {
        let e = lire_fiches_npm(&base, &liste, index, maintenant);
        let attendu = usize::from(essai < ESSAIS_NPM);
        assert_eq!(
            (e.restantes, e.echec),
            (attendu, Some(Echec::Reponse(404))),
            "essai {essai}"
        );
    }
    let i = index_lu(index).unwrap();
    assert_eq!(i.jusqu_a, d, "l'échec durable n'arrête plus l'index");
    assert_eq!(i.en_echec[0].raison, RaisonNpm::Reponse(404));
    chemins.lock().unwrap().clear();
    assert_eq!(lire_fiches_npm(&base, &liste, index, maintenant).restantes, 0);
    assert!(chemins.lock().unwrap().is_empty(), "plus redemandée");
    // Nommée en réserve par le jugement, d'après les copies seules.
    crate::cache::garder_derivee(liste_lieu, &liste).unwrap();
    let Source::Lue(b) = source_sous(Ecosysteme::Npm, exports, liste_lieu, index, &Rafraichi::RIEN) else {
        panic!("index lu")
    };
    assert_eq!(b.illisibles, ["MAL-2026-7 (réponse 404)"]);
    // Modifiée chez OSV (ligne plus récente) et de nouveau là : relue, elle sort de la liste.
    absente.store(false, std::sync::atomic::Ordering::SeqCst);
    let liste = liste_inventee(0, &[(d + 60, "MAL-2026-7"), (d - 5, "MAL-2026-6")]);
    assert_eq!(lire_fiches_npm(&base, &liste, index, maintenant).restantes, 0);
    let i = index_lu(index).unwrap();
    assert_eq!((i.fiches.len(), i.en_echec.len()), (2, 0));
    // Une autre en échec durable, puis plus nommée par la liste : elle sort aussi.
    let mut i = i;
    assert!(!i.noter_echec("MAL-2026-8", d, RaisonNpm::TropGrosse, maintenant));
    i.noter_echec("MAL-2026-8", d, RaisonNpm::TropGrosse, maintenant);
    assert!(i.noter_echec("MAL-2026-8", d, RaisonNpm::TropGrosse, maintenant));
    garder_index_au(index, &mut i);
    lire_fiches_npm(&base, &liste, index, maintenant);
    assert_eq!(index_lu(index).unwrap().en_echec, Vec::new());
    // Hors ligne (rien de ce bilan), une ligne nouvelle de la liste gardée reste « pas encore lue ».
    let liste = liste_inventee(0, &[(d + 120, "MAL-2026-10"), (d + 60, "MAL-2026-7")]);
    crate::cache::garder_derivee(liste_lieu, &liste).unwrap();
    let Source::Lue(b) = source_sous(Ecosysteme::Npm, exports, liste_lieu, index, &Rafraichi::RIEN) else {
        panic!("index lu")
    };
    assert_eq!(b.restantes, 1);
    propre(dossier);
}

/// Une fiche réduite démesurée (versions sans fin, 256 paquets) est gardée « toutes versions » : bornée, et son nom
/// crie toujours.
#[test]
fn fiche_npm_bornee() {
    let versions: Vec<String> = (0..=VERSIONS_NPM_MAX).map(|i| format!("\"1.0.{i}\"")).collect();
    let fiche = format!(
        r#"{{"id":"MAL-2026-5","modified":"{}","affected":[{{"package":{{"ecosystem":"npm","name":"paquet-invente"}},
        "versions":[{}]}}]}}"#,
        rfc(1_796_032_800),
        versions.join(",")
    );
    let f = fiche_npm("MAL-2026-5", 1, fiche.as_bytes()).unwrap();
    assert_eq!(f.touches[0].versions, Vec::<String>::new());
    assert!(toutes_les_versions(&f.touches[0].plages[0]));
    let p = verrous::Paquet {
        ecosysteme: Ecosysteme::Npm,
        nom: "paquet-invente".into(),
        version: Some("9.9.9".into()),
    };
    assert_eq!(verdict(&p, &f.touches[0]), Verdict::Touche);
    let touches: Vec<String> = (0..256)
        .map(|i| {
            format!(
                r#"{{"package":{{"ecosystem":"npm","name":"paquet-invente-{i}-{}"}},"versions":[{}]}}"#,
                "x".repeat(100),
                versions[..200].join(",")
            )
        })
        .collect();
    let grosse = format!(
        r#"{{"id":"MAL-2026-6","modified":"{}","affected":[{}]}}"#,
        rfc(1_796_032_800),
        touches.join(",")
    );
    let f = fiche_npm("MAL-2026-6", 1, grosse.as_bytes()).unwrap();
    assert!(serde_json::to_vec(&f).unwrap().len() <= FICHE_NPM_MAX);
    assert!(f.touches.iter().all(|t| t.versions.is_empty()));
}

/// Ce que le jugement retient d'un export est borné : au-delà de `RETENUS_MAX`, la copie est dite démesurée,
/// jamais lue en partie comme si elle était entière.
#[test]
fn base_bornee_en_memoire() {
    let touche = fiche::Touche {
        ecosysteme: "npm".into(),
        nom: "paquet-invente".into(),
        plages: Vec::new(),
        versions: vec!["1.0.0".into()],
        informatif: None,
    };
    let posee = |t: &fiche::Touche| Posee {
        id: "MAL-2026-1",
        resume: "",
        retiree: false,
        cves: &[],
        faille_nommee: false,
        touches: vec![t.clone()],
    };
    let mut b = Base::default();
    b.poser(Ecosysteme::Npm, posee(&touche));
    assert!(!b.demesuree && b.retenus > 0 && b.mal.len() == 1);
    b.retenus = RETENUS_MAX - 10;
    b.poser(Ecosysteme::Npm, posee(&touche));
    assert!(b.demesuree);
    assert_eq!(b.mal["paquet-invente"].len(), 1, "rien de plus n'est retenu");
    // Les CVE recopiées dans chaque paquet touché comptent (relecture de FM-4, lecteurs-06) : 64 alias de 64 octets
    // sur 256 paquets coûtent plus de 1 Mio de plus qu'une faille sans alias.
    let cves: Vec<String> = (0..64).map(|i| format!("CVE-2026-{i:059}")).collect();
    let touches: Vec<fiche::Touche> = (0..256)
        .map(|i| fiche::Touche {
            ecosysteme: "crates.io".into(),
            nom: format!("paquet-invente-{i}"),
            ..touche.clone()
        })
        .collect();
    let faille = |cves: &[String]| {
        let mut b = Base::default();
        b.poser(
            Ecosysteme::Crates,
            Posee {
                id: "GHSA-aaaa-bbbb-cccc",
                resume: "",
                retiree: false,
                cves,
                faille_nommee: true,
                touches: touches.clone(),
            },
        );
        b.retenus
    };
    assert!(
        faille(&cves) - faille(&[]) >= 256 * 64 * 64,
        "{}",
        faille(&cves) - faille(&[])
    );
}

/// Un export refusé par sa garde, ou en panne, à ce bilan : la copie d'avant sert, et la réserve le dit, dès le
/// premier bilan (pas seulement quand la copie a vieilli).
#[test]
fn refus_du_bilan_dit() {
    let dossier = "essai-osv-refus-dit";
    propre(dossier);
    let (exports, liste, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    std::fs::create_dir_all(crate::socle::dossier_local().join(dossier)).unwrap();
    crate::cache::garder_derivee(exports[0], &export_invente("crates.io", 30, maintenant - 3_600, 0)).unwrap();
    let r = Rafraichi {
        exports: [Some(Echec::Invraisemblable(Invraisemblance::Retrecie)), None, None],
        ..Rafraichi::RIEN
    };
    let recherche = recherche_inventee();
    let c = crate::machine::chaine_dev::juger(&recherche, &mut |eco| source_sous(eco, exports, liste, index, &r));
    let reserve = c.iter().find(|c| !c.verifie).expect("une réserve");
    assert!(
        reserve
            .message
            .contains("crates.io : copie non rafraîchie (refusée par sa garde"),
        "{}",
        reserve.message
    );
    // Sans refus, la même copie (fraîche) ne dit rien de tel.
    let c = crate::machine::chaine_dev::juger_failles(
        &recherche,
        || source_sous(Ecosysteme::Crates, exports, liste, index, &Rafraichi::RIEN),
        &mut |_| {
            (
                Ok((HashSet::new(), Vec::new())),
                Ok(crate::protection::classement_epss::Classement::default()),
            )
        },
    );
    assert!(c.iter().all(|c| !c.message.contains("non rafraîchie")));
    let c = crate::machine::chaine_dev::juger_failles(
        &recherche,
        || source_sous(Ecosysteme::Crates, exports, liste, index, &r),
        &mut |_| {
            (
                Ok((HashSet::new(), Vec::new())),
                Ok(crate::protection::classement_epss::Classement::default()),
            )
        },
    );
    assert!(c.iter().any(|c| !c.verifie && c.message.contains("non rafraîchie")));
    propre(dossier);
}

/// Relecture de FM-4 (npm-1) : une panne du transport (pas de réponse, 5xx, 429) ne compte jamais un essai. Trois
/// bilans sans réseau, puis trois vers un serveur en panne, laissent les fiches « pas encore lues », jamais en échec
/// durable ; le serveur revenu, toutes sont lues et la liste des échecs est vide.
#[test]
fn panne_du_transport_jamais_durable() {
    let dossier = "essai-osv-transport";
    propre(dossier);
    let (_, _, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    let ids = ["MAL-2026-1", "MAL-2026-2", "MAL-2026-3"];
    let liste = liste_inventee(0, &ids.map(|id| (d, id)));
    // Un port fermé : la connexion est refusée tout de suite (pas de réponse).
    let ferme = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let muet = format!("http://{ferme}/osv-vulnerabilities");
    for bilan in 0..=ESSAIS_NPM {
        let e = lire_fiches_npm(&muet, &liste, index, maintenant);
        assert_eq!((e.restantes, e.echec), (3, Some(Echec::SansReponse)), "bilan {bilan}");
        assert_eq!(index_lu(index).unwrap().en_echec, Vec::new(), "bilan {bilan}");
    }
    let (en_panne, _) = serveur_de_fiches(d, |id| match id {
        "MAL-2026-1" => Some(503),
        "MAL-2026-2" => Some(429),
        _ => Some(500),
    });
    for bilan in 0..=ESSAIS_NPM {
        let e = lire_fiches_npm(&en_panne, &liste, index, maintenant);
        assert_eq!(e.restantes, 3, "bilan {bilan}");
        assert_eq!(index_lu(index).unwrap().en_echec, Vec::new(), "bilan {bilan}");
    }
    let (sain, chemins) = serveur_de_fiches(d, |_| None);
    let e = lire_fiches_npm(&sain, &liste, index, maintenant);
    assert_eq!((e.restantes, e.echec), (0, None));
    assert_eq!(chemins.lock().unwrap().len(), 3, "toutes relues");
    let i = index_lu(index).unwrap();
    assert_eq!((i.fiches.len(), i.en_echec.len()), (3, 0));
    propre(dossier);
}

/// Un échec durable (404) est relu au plus une fois par jour, sans faire de trou : encore absent, il reste nommé ;
/// revenu, il est lu et sort de la liste des échecs (la promesse d'`ESSAIS_NPM`).
#[test]
fn echec_durable_relu_une_fois_par_jour() {
    let dossier = "essai-osv-relu";
    propre(dossier);
    let (_, _, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    let absente = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let a = std::sync::Arc::clone(&absente);
    let (base, chemins) = serveur_de_fiches(d, move |id| {
        (id == "MAL-2026-7" && a.load(std::sync::atomic::Ordering::SeqCst)).then_some(404)
    });
    let liste = liste_inventee(0, &[(d, "MAL-2026-7"), (d - 5, "MAL-2026-6")]);
    for _ in 0..ESSAIS_NPM {
        lire_fiches_npm(&base, &liste, index, maintenant);
    }
    assert!(index_lu(index).unwrap().en_echec[0].durable());
    // Le même jour : pas relue.
    chemins.lock().unwrap().clear();
    lire_fiches_npm(&base, &liste, index, maintenant + 3_600);
    assert!(chemins.lock().unwrap().is_empty(), "pas avant un jour");
    // Un jour après, toujours absente : relue, encore nommée, sans trou.
    let demain = maintenant + 86_400;
    let e = lire_fiches_npm(&base, &liste, index, demain);
    // Plus le témoin (relecture de FM-4, npm-1) : sans fiche saine dans ce bilan, la plus récente déjà lue est
    // redemandée avant de compter l'échec.
    assert_eq!(
        *chemins.lock().unwrap(),
        [
            "/osv-vulnerabilities/npm/MAL-2026-7.json",
            "/osv-vulnerabilities/npm/MAL-2026-6.json"
        ]
    );
    assert_eq!(e.restantes, 0, "une relecture ne fait pas de trou");
    let i = index_lu(index).unwrap();
    assert_eq!((i.en_echec.len(), i.en_echec[0].dernier), (1, demain));
    // Revenue : relue le lendemain, lue, sortie de la liste des échecs.
    absente.store(false, std::sync::atomic::Ordering::SeqCst);
    chemins.lock().unwrap().clear();
    let e = lire_fiches_npm(&base, &liste, index, demain + 86_400);
    assert_eq!((e.restantes, chemins.lock().unwrap().len()), (0, 1));
    let i = index_lu(index).unwrap();
    assert_eq!((i.fiches.len(), i.en_echec.len()), (2, 0));
    propre(dossier);
}

/// Relecture de FM-4 (npm-2, npm-4) : sans seuil de date, une `MAL-` tue par une liste puis rendue par la suivante
/// avec une date ancienne est demandée ; un échec durable sorti quand la liste ne le nommait plus est redemandé quand
/// elle le renomme. Le coût de la comparaison de toutes les lignes est mesuré (233 000 lignes, la vraie liste).
#[test]
fn ligne_ancienne_rendue_lue() {
    let dossier = "essai-osv-rendue";
    propre(dossier);
    let (exports, liste_lieu, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let d = maintenant - 3_600;
    let ancienne = maintenant - 10 * 86_400;
    let absente = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let drapeau = std::sync::Arc::clone(&absente);
    let (base, chemins) = serveur_de_fiches(d, move |id| {
        (id == "MAL-2026-8" && drapeau.load(std::sync::atomic::Ordering::SeqCst)).then_some(404)
    });
    // La liste forgée tait MAL-2026-9 ; tout le reste est lu, l'index va jusqu'à sa dernière ligne.
    let sans = liste_inventee(0, &[(d, "MAL-2026-1"), (ancienne, "MAL-2026-8")]);
    for _ in 0..ESSAIS_NPM {
        lire_fiches_npm(&base, &sans, index, maintenant);
    }
    let i = index_lu(index).unwrap();
    assert_eq!((i.jusqu_a, i.en_echec.len()), (d, 1));
    // La vraie liste : MAL-2026-9 rendue à sa date ancienne ; MAL-2026-8, durable, n'y est plus nommée.
    chemins.lock().unwrap().clear();
    let vraie = liste_inventee(0, &[(d, "MAL-2026-1"), (ancienne, "MAL-2026-9")]);
    let e = lire_fiches_npm(&base, &vraie, index, maintenant);
    assert_eq!(e.restantes, 0);
    assert_eq!(*chemins.lock().unwrap(), ["/osv-vulnerabilities/npm/MAL-2026-9.json"]);
    assert_eq!(index_lu(index).unwrap().en_echec, Vec::new(), "plus nommée, sortie");
    // MAL-2026-8 renommée à sa date d'origine : de nouveau candidate, redemandée (et lue, revenue).
    absente.store(false, std::sync::atomic::Ordering::SeqCst);
    chemins.lock().unwrap().clear();
    let renommee = liste_inventee(
        0,
        &[(d, "MAL-2026-1"), (ancienne, "MAL-2026-9"), (ancienne, "MAL-2026-8")],
    );
    lire_fiches_npm(&base, &renommee, index, maintenant);
    assert_eq!(*chemins.lock().unwrap(), ["/osv-vulnerabilities/npm/MAL-2026-8.json"]);
    assert_eq!(index_lu(index).unwrap().fiches.len(), 3);
    // Une fiche non retirée sans paquet de npm ne juge rien : comptée en réserve.
    let mut i = index_lu(index).unwrap();
    i.fiches[0].touches.clear();
    garder_index_au(index, &mut i);
    crate::cache::garder_derivee(liste_lieu, &renommee).unwrap();
    let Source::Lue(b) = source_sous(Ecosysteme::Npm, exports, liste_lieu, index, &Rafraichi::RIEN) else {
        panic!("index lu")
    };
    assert!(
        b.refus.iter().any(|r| r.contains("1 fiche MAL- sans paquet de npm")),
        "{:?}",
        b.refus
    );
    propre(dossier);
    // Le coût : 233 000 lignes `MAL-` face à un index de 230 000 fiches.
    let ids: Vec<String> = (0..233_000).map(|n| format!("MAL-2026-{n}")).collect();
    let lignes: Vec<(i64, &str)> = ids.iter().map(|id| (d, id.as_str())).collect();
    let mut grand = IndexNpm::neuf(maintenant);
    grand.fiches = ids[..230_000]
        .iter()
        .map(|id| FicheNpm {
            id: id.clone(),
            ligne: d,
            retiree: false,
            touches: Vec::new(),
        })
        .collect();
    let debut = Instant::now();
    assert_eq!(grand.a_lire(&lignes).len(), 3_000);
    let duree = debut.elapsed();
    eprintln!("a_lire, 233 000 lignes : {duree:?} (binaire d'essai, non optimisé)");
    assert!(duree < Duration::from_secs(10), "{duree:?}");
}

/// Si les deux fiches les plus récentes tiennent tout juste sans la mention « plein »,
/// l'écriture exige une coupe de plus. Avec la place exacte, elle les garde toutes deux.
#[test]
fn index_plein_compte_la_mention() {
    let maintenant = 1_800_000_000;
    let mut i = IndexNpm::neuf(maintenant);
    i.fiches = (1..=3)
        .map(|n| FicheNpm {
            id: format!("MAL-2026-{n}"),
            ligne: maintenant - n,
            retiree: true,
            touches: Vec::new(),
        })
        .collect();
    let taille = |i: &IndexNpm| u64::try_from(serde_json::to_vec(i).unwrap().len()).unwrap();
    let mut deux = i.clone();
    deux.fiches.pop();
    let sans_mention = taille(&deux);
    deux = i.clone();
    deux.garder_les_plus_recentes(2, maintenant);
    let juste = taille(&deux);
    assert!(sans_mention < juste && juste < taille(&i));
    let mut exact = i.clone();
    exact.borner_en_octets(maintenant, juste);
    assert_eq!(exact, deux);

    i.borner_en_octets(maintenant, sans_mention);
    assert!(taille(&i) <= sans_mention, "index encore trop grand après la coupe");
    assert_eq!(i.fiches, &deux.fiches[..1]);
    assert_eq!(i.depuis, maintenant - 1);
    assert_eq!(i.refait.map(|r| r.raison), Some(RaisonRefait::Plein));
}

/// Relecture de FM-4 (npm-5) : l'index borné reste lu au bilan suivant (même avec un trou ancien qui tient `jusqu_a`
/// bas), et un index au-delà d'`INDEX_OCTETS_MAX` est écrit après avoir laissé partir les plus anciennes, `depuis`
/// avancé (jamais un refus d'écrire qui le figerait). La taille d'une fiche réduite est mesurée ici.
#[test]
fn index_borne_en_octets() {
    let dossier = "essai-osv-octets";
    propre(dossier);
    let (_, _, index) = lieux(dossier);
    let maintenant = crate::cache::maintenant_signe();
    let reelle = fiche_npm(
        "MAL-2025-123456",
        maintenant,
        fiche_inventee("MAL-2025-123456", "npm", "paquet-au-nom-ordinaire", maintenant).as_bytes(),
    )
    .unwrap();
    let taille = serde_json::to_vec(&reelle).unwrap().len();
    eprintln!("une fiche réduite (un paquet, introduced 0) : {taille} octets");
    assert!((150..400).contains(&taille), "{taille}");
    // Plein, avec un trou ancien : `jusqu_a` reste sous les fiches lues, `depuis` avance au-delà.
    let mut i = IndexNpm::neuf(maintenant);
    i.depuis = 0;
    i.jusqu_a = 10;
    i.fiches = (0..INDEX_MAX + 2)
        .map(|n| FicheNpm {
            id: format!("MAL-2026-{n}"),
            ligne: 100 + i64::try_from(n).unwrap(),
            retiree: false,
            touches: Vec::new(),
        })
        .collect();
    i.borner(maintenant);
    assert!(i.depuis <= i.jusqu_a, "{} > {}", i.depuis, i.jusqu_a);
    garder_index_au(index, &mut i);
    assert_eq!(
        index_lu(index).map(|i| i.fiches.len()),
        Some(INDEX_MAX),
        "relu, pas refait"
    );
    // Au-delà du plafond en octets : écrit après la coupe, les plus récentes gardées.
    let grosse = FicheNpm {
        touches: vec![reelle.touches[0].clone(); 4],
        ..reelle
    };
    let par_fiche = serde_json::to_vec(&grosse).unwrap().len();
    let n = usize::try_from(INDEX_OCTETS_MAX).unwrap() / par_fiche + 1_000;
    assert!(n < INDEX_MAX);
    let mut i = IndexNpm::neuf(maintenant);
    i.depuis = 0;
    i.fiches = (0..n)
        .map(|k| FicheNpm {
            id: format!("MAL-2026-{k}"),
            ligne: i64::try_from(k).unwrap(),
            ..grosse.clone()
        })
        .collect();
    garder_index_au(index, &mut i);
    let relu = index_lu(index).unwrap();
    assert!(relu.fiches.len() < n && relu.depuis > 0);
    assert!(relu.fiches.iter().all(|f| f.ligne >= relu.depuis - 1));
    assert!(
        relu.fiches.iter().any(|f| f.ligne == i64::try_from(n - 1).unwrap()),
        "la plus récente gardée"
    );
    // Ronde 3 (npm-3, textes-02) : `depuis` avancé par la borne est une perte, notée et dite comme un index refait.
    assert_eq!(relu.refait.map(|r| r.raison), Some(RaisonRefait::Plein));
    propre(dossier);
}

/// Au-delà d'un bilan, une part des demandes va aux fiches les plus récentes (npm-6).
#[test]
fn part_des_plus_recentes() {
    assert_eq!(choisies(3), [0, 1, 2]);
    let c = choisies(FICHES_PAR_BILAN * 3);
    assert_eq!(c.len(), FICHES_PAR_BILAN);
    assert!(c.contains(&0) && c.contains(&(FICHES_PAR_BILAN * 3 - 1)));
    assert_eq!(
        c.iter().filter(|&&p| p >= FICHES_PAR_BILAN * 2).count(),
        RECENTES_PAR_BILAN
    );
}
