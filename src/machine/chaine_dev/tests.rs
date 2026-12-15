//! Les essais du jugement de la chaîne de développement : recherches et fiches inventées, jamais les vrais projets
//! ni les vraies copies.

use super::*;
use crate::protection::osv::fiche::{Evenement, Genre, Plage, Touche as ToucheOsv};
use crate::protection::osv::verrous::Lu;
use crate::protection::osv::{AGE_MAX, Base};
use std::path::PathBuf;
use std::time::Duration;

fn paquet(eco: Ecosysteme, nom: &str, version: Option<&str>) -> Paquet {
    Paquet {
        ecosysteme: eco,
        nom: nom.into(),
        version: version.map(Into::into),
    }
}

/// Une recherche qui a lu `fichiers`, sans réserve.
fn recherche(fichiers: Vec<(&str, Vec<Paquet>)>) -> Recherche {
    Recherche {
        dossiers: vec![PathBuf::from("/maison/inventee/Projects")],
        fichiers: fichiers
            .into_iter()
            .map(|(f, paquets)| {
                (
                    PathBuf::from(f),
                    Lu {
                        paquets,
                        ..Lu::default()
                    },
                )
            })
            .collect(),
        ..Recherche::default()
    }
}

#[test]
fn derniere_source_nommee_apres_coupure() {
    let mut r = recherche(vec![]);
    r.coupee = Some(Coupure::Paquets(projets::PAQUETS_TOTAL_MAX));
    r.partiel = Some(("exemple/requirements.txt".into(), 17));
    let reserves = || reserves_de_la_recherche(&r, |_| true);
    for textes in [reserves(), crate::langue::en_anglais(reserves)] {
        assert!(
            textes
                .iter()
                .any(|t| t.contains("requirements.txt") && t.contains("17"))
        );
    }
    assert_eq!(reserves_de_la_recherche(&r, |_| false).len(), 1);
}

/// Une fiche `MAL-` sur `nom`, toutes versions si `versions` est vide, sinon celles-là seulement.
fn base_mal(eco: Ecosysteme, id: &str, nom: &str, versions: &[&str]) -> Base {
    let plages = if versions.is_empty() {
        vec![Plage {
            genre: Genre::Ecosysteme,
            evenements: vec![Evenement::Introduite("0".into())],
        }]
    } else {
        Vec::new()
    };
    let mut b = Base::default();
    b.mal.insert(
        crate::protection::osv::verrous::nom_normalise(eco, nom),
        vec![Avis {
            id: id.into(),
            resume: "Paquet invente".into(),
            cves: Vec::new(),
            faille_nommee: false,
            touche: ToucheOsv {
                ecosysteme: eco.nom_osv().into(),
                nom: nom.into(),
                plages,
                versions: versions.iter().map(|v| (*v).to_string()).collect(),
                informatif: None,
            },
        }],
    );
    b
}

fn critiques(c: &[Constat]) -> usize {
    c.iter().filter(|c| c.probleme == Some(Niveau::Critique)).count()
}

/// MAL- par le nom : critique, nommé avec son fichier ; en français et en anglais ; la source n'est demandée que pour
/// les écosystèmes trouvés.
#[test]
fn mal_critique_nomme_avec_son_fichier() {
    let r = recherche(vec![(
        "/maison/inventee/Projects/x/Cargo.lock",
        vec![
            paquet(Ecosysteme::Crates, "Paquet_Piege", Some("0.1.0")),
            paquet(Ecosysteme::Crates, "sain-invente", Some("1.0.0")),
        ],
    )]);
    let mut demandes = Vec::new();
    let mut source = |eco| {
        demandes.push(eco);
        Source::Lue(base_mal(eco, "MAL-2026-1", "paquet-piege", &[]))
    };
    let c = juger(&r, &mut source);
    assert_eq!(demandes, vec![Ecosysteme::Crates]);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].probleme, Some(Niveau::Critique));
    assert!(c[0].verifie);
    for attendu in [
        "Paquet malveillant connu",
        "Paquet_Piege",
        "0.1.0",
        "MAL-2026-1",
        "/x/Cargo.lock",
    ] {
        assert!(c[0].message.contains(attendu), "{attendu} : {}", c[0].message);
    }
    let c = crate::langue::en_anglais(|| {
        juger(&r, &mut |eco| {
            Source::Lue(base_mal(eco, "MAL-2026-1", "paquet-piege", &[]))
        })
    });
    assert!(c[0].message.starts_with("Known malicious package"), "{}", c[0].message);
    assert_eq!(critiques(&c), 1);
}

/// La version dans `versions` (« 1.0.0 » est « 1.0 » chez PyPI) : critique ; une fiche à liste seule, sans plage, est
/// exhaustive (schéma d'OSV) : une version saine épinglée hors d'elle est épargnée, pas une alerte permanente ; une
/// version non fixée : à vérifier.
#[test]
fn versions_listees_ou_a_verifier() {
    let source = |eco| Source::Lue(base_mal(eco, "MAL-2026-2", "piege-py", &["1.0"]));
    for v in ["1.0", "1.0.0", "v1.0"] {
        let c = juger(
            &recherche(vec![(
                "/p/requirements.txt",
                vec![paquet(Ecosysteme::PyPI, "Piege.Py", Some(v))],
            )]),
            &mut { source },
        );
        assert_eq!(critiques(&c), 1, "{v}");
    }
    let c = juger(
        &recherche(vec![(
            "/p/requirements.txt",
            vec![paquet(Ecosysteme::PyPI, "piege_py", Some("2.0"))],
        )]),
        &mut { source },
    );
    assert_eq!(c.len(), 1);
    assert_eq!((c[0].probleme, c[0].verifie), (None, true), "{}", c[0].message);
    let c = juger(
        &recherche(vec![(
            "/p/requirements.txt",
            vec![paquet(Ecosysteme::PyPI, "piege_py", None)],
        )]),
        &mut { source },
    );
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].probleme, Some(Niveau::Eleve), "{}", c[0].message);
    assert!(c[0].message.contains("à vérifier"));
}

/// Une copie absente ou refusée : réserve, jamais « aucun paquet malveillant » ; une copie vieille ou une recherche
/// incomplète aussi.
#[test]
fn reserve_jamais_sain_nu() {
    let r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a", Some("1.0.0"))],
    )]);
    let c = juger(&r, &mut |_| Source::Manque("pas encore de copie".into()));
    assert_eq!(c.len(), 1);
    assert!(!c[0].verifie);
    assert!(
        c[0].message.contains("1 paquets non jugés (pas encore de copie)"),
        "{}",
        c[0].message
    );
    assert!(!c[0].message.contains("Aucun paquet"));

    let vieille = |_| {
        Source::Lue(Base {
            age: AGE_MAX + Duration::from_hours(24),
            ..Base::default()
        })
    };
    let c = juger(&r, &mut { vieille });
    assert!(!c[0].verifie);
    assert!(c[0].message.contains("vieille de 3 jours"), "{}", c[0].message);

    let mut incomplete = recherche(vec![]);
    incomplete
        .non_lus
        .push((PathBuf::from("/p/Cargo.lock"), NonLu::TropGros(16 << 20)));
    incomplete.coupee = Some(Coupure::Fichiers);
    let c = juger(&incomplete, &mut |_| unreachable!("aucun paquet, aucune source"));
    assert_eq!(c.len(), 1);
    assert!(!c[0].verifie);
    assert!(c[0].message.contains("/p/Cargo.lock"));

    // La même recherche, sans réserve : saine, avec ses dossiers dits.
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    assert!(c[0].verifie && c[0].probleme.is_none());
    assert!(
        c[0].message.contains("Aucun paquet malveillant connu parmi 1 paquets"),
        "{}",
        c[0].message
    );
    assert!(c[0].message.contains("/maison/inventee/Projects"));
    let c = juger(&recherche(vec![]), &mut |_| unreachable!());
    assert!(c[0].verifie && c[0].message.contains("Aucun fichier de verrouillage"));
}

/// Une réserve n'efface pas un paquet touché, et un paquet touché n'efface pas la réserve.
#[test]
fn touche_et_reserve_ensemble() {
    let r = recherche(vec![(
        "/p/x",
        vec![
            paquet(Ecosysteme::Crates, "piege", Some("1.0.0")),
            paquet(Ecosysteme::PyPI, "autre", None),
        ],
    )]);
    let c = juger(&r, &mut |eco| match eco {
        Ecosysteme::Crates => Source::Lue(base_mal(eco, "MAL-2026-3", "piege", &[])),
        _ => Source::Manque("copie illisible".into()),
    });
    assert_eq!(critiques(&c), 1);
    assert_eq!(c.iter().filter(|c| !c.verifie).count(), 1);
}

/// Au-delà d'`ALERTES_MAX`, les suivants sont comptés, jamais tus.
#[test]
fn alertes_bornees_et_comptees() {
    let paquets: Vec<Paquet> = (0..ALERTES_MAX + 3)
        .map(|i| paquet(Ecosysteme::Npm, &format!("piege-{i}"), Some("1.0.0")))
        .collect();
    let r = recherche(vec![("/p/package-lock.json", paquets)]);
    let c = juger(&r, &mut |_| {
        let mut b = Base::default();
        for i in 0..ALERTES_MAX + 3 {
            let nom = format!("piege-{i}");
            b.mal.extend(base_mal(Ecosysteme::Npm, "MAL-2026-4", &nom, &[]).mal);
        }
        Source::Lue(b)
    });
    assert_eq!(c.len(), ALERTES_MAX + 1);
    assert!(c[ALERTES_MAX].message.contains("Et 3 autres"));
}

/// Les copies d'OSV ne se rafraîchissent qu'au bilan : la seule source qui appelle `osv::rafraichir` est la règle
/// elle-même, et le jugement ne le fait pas.
#[test]
fn rafraichi_au_bilan_seulement() {
    let mut appels = Vec::new();
    let mut pile = vec![PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))];
    while let Some(d) = pile.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                pile.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let t = std::fs::read_to_string(&p).unwrap();
                if t.contains(concat!("osv::rafraichir", "(")) {
                    appels.push(p.strip_prefix(env!("CARGO_MANIFEST_DIR")).unwrap().to_path_buf());
                }
            }
        }
    }
    assert_eq!(appels, vec![PathBuf::from("src/machine/chaine_dev.rs")]);
    let code = include_str!("../chaine_dev.rs");
    let juger = &code[code.find("pub(crate) fn juger(").unwrap()..];
    assert!(!juger.contains(concat!("rafraichir", "(")));
    assert!(!juger.contains("http"));
}

/// Une fiche de faille de crates.io sur `nom` : touchée de `introduite` à `corrigee` (exclue), avec ses CVE.
fn faille(id: &str, nom: &str, introduite: &str, corrigee: &str, cves: &[&str]) -> Avis {
    Avis {
        id: id.into(),
        resume: String::new(),
        cves: cves.iter().map(|c| (*c).to_string()).collect(),
        faille_nommee: !cves.is_empty(),
        touche: ToucheOsv {
            ecosysteme: "crates.io".into(),
            nom: nom.into(),
            plages: vec![Plage {
                genre: Genre::Semver,
                evenements: vec![
                    Evenement::Introduite(introduite.into()),
                    Evenement::Corrigee(corrigee.into()),
                ],
            }],
            versions: Vec::new(),
            informatif: None,
        },
    }
}

fn base_failles(avis: Vec<Avis>) -> Base {
    let mut b = Base::default();
    for a in avis {
        b.failles
            .entry(crate::protection::osv::verrous::nom_normalise(
                Ecosysteme::Crates,
                &a.touche.nom,
            ))
            .or_default()
            .push(a);
    }
    b
}

/// Le catalogue KEV et l'EPSS inventés, et les CVE demandées notées.
fn sources_inventees<'a>(
    kev: &'a [&'a str],
    scores: &'a [(&'a str, f64)],
    demandees: &'a mut Vec<String>,
) -> impl FnMut(&HashSet<String>) -> Sources + 'a {
    move |cves| {
        demandees.extend(cves.iter().cloned());
        demandees.sort_unstable();
        (
            Ok((kev.iter().map(|c| (*c).to_string()).collect(), Vec::new())),
            Ok(Classement::pour_essai(scores, &[])),
        )
    }
}

/// Une version dans la plage : au moins moyenne, nommée avec la fiche et le fichier ; corrigée : épargnée. Seuls les
/// `Cargo.lock` comptent (ni le registre de Cargo, ni npm), et sans `Cargo.lock` la source n'est pas demandée.
#[test]
fn faille_moyenne_par_semver() {
    let fiches = || vec![faille("RUSTSEC-2026-0001", "lib-inventee", "0.3.0", "1.2.0", &[])];
    let r = |v: &str| {
        let mut r = recherche(vec![
            (
                "/maison/inventee/Projects/x/Cargo.lock",
                vec![paquet(Ecosysteme::Crates, "lib-inventee", Some(v))],
            ),
            (
                "/maison/inventee/.cargo/registry",
                vec![paquet(Ecosysteme::Crates, "lib-inventee", Some("0.4.0"))],
            ),
        ]);
        r.fichiers.push((
            PathBuf::from("/maison/inventee/Projects/y/package-lock.json"),
            Lu {
                paquets: vec![paquet(Ecosysteme::Npm, "lib-inventee", Some("1.0.0"))],
                ecartes: 0,
                ..Lu::default()
            },
        ));
        r
    };
    let mut demandees = Vec::new();
    let c = juger_failles(
        &r("1.1.9"),
        || Source::Lue(base_failles(fiches())),
        &mut sources_inventees(&[], &[], &mut demandees),
    );
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].probleme, Some(Niveau::Moyen));
    for attendu in [
        "faille connue",
        "lib-inventee",
        "1.1.9",
        "RUSTSEC-2026-0001",
        "/x/Cargo.lock",
        "cargo update -p",
    ] {
        assert!(c[0].message.contains(attendu), "{attendu} : {}", c[0].message);
    }
    assert!(!c[0].message.contains("registry"), "{}", c[0].message);
    // Une clé stable (bibliothèque et version), pas le texte : la surveillance horaire et l'historique la suivent.
    assert_eq!(c[0].objet.texte(), Some("paquet:lib-inventee@1.1.9"));
    assert!(demandees.is_empty(), "sans CVE, rien n'est demandé");
    let c = juger_failles(&r("1.2.0"), || Source::Lue(base_failles(fiches())), &mut |_| {
        panic!("aucune CVE")
    });
    assert_eq!(c.len(), 1);
    assert!(c[0].probleme.is_none() && c[0].verifie, "{}", c[0].message);
    assert!(
        c[0].message.contains("Aucune faille connue (RustSec, GHSA) parmi 1 "),
        "{}",
        c[0].message
    );
    let sans_lock = recherche(vec![(
        "/maison/inventee/.cargo/registry",
        vec![paquet(Ecosysteme::Crates, "lib-inventee", Some("0.4.0"))],
    )]);
    let c = juger_failles(&sans_lock, || panic!("source demandée sans Cargo.lock"), &mut |_| {
        panic!("aucune CVE")
    });
    assert!(
        c[0].message
            .starts_with("Aucun Cargo.lock dans : /maison/inventee/Projects"),
        "{}",
        c[0].message
    );
    // « Sans objet » (absence prouvée), jamais un « sain » : sinon la note des projets serait A sans aucun projet.
    assert!(
        matches!(c[0].etat(), crate::modele::Etat::SansObjet(_)),
        "{}",
        c[0].message
    );
}

/// Le catalogue KEV rend critique et passe en tête ; l'EPSS élevé nomme et range (moyen, jamais plus bas) ; en
/// français et en anglais ; seules les CVE des bibliothèques touchées sont demandées.
#[test]
fn kev_critique_epss_nomme_et_range() {
    let fiches = || {
        base_failles(vec![
            faille("RUSTSEC-2026-0010", "a-inventee", "0", "2.0.0", &["CVE-2026-1001"]),
            faille("GHSA-aaaa-bbbb-cccc", "b-inventee", "0", "2.0.0", &["CVE-2026-1002"]),
            faille("RUSTSEC-2026-0012", "c-inventee", "0", "2.0.0", &["CVE-2026-1003"]),
            faille("RUSTSEC-2026-0013", "d-inventee", "0", "2.0.0", &["CVE-2026-1004"]),
        ])
    };
    let r = recherche(vec![(
        "/p/Cargo.lock",
        ["a-inventee", "b-inventee", "c-inventee", "d-inventee"]
            .iter()
            .map(|n| {
                paquet(
                    Ecosysteme::Crates,
                    n,
                    Some(if *n == "d-inventee" { "2.0.0" } else { "1.0.0" }),
                )
            })
            .collect(),
    )]);
    let kev = ["CVE-2026-1002"];
    let scores = [("CVE-2026-1001", 0.01), ("CVE-2026-1003", 0.9), ("CVE-2026-1002", 0.02)];
    let mut demandees = Vec::new();
    let c = juger_failles(
        &r,
        || Source::Lue(fiches()),
        &mut sources_inventees(&kev, &scores, &mut demandees),
    );
    assert_eq!(demandees, ["CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"]);
    assert_eq!(c.len(), 3, "d-inventee 2.0.0 est corrigée");
    assert_eq!(c[0].probleme, Some(Niveau::Critique));
    assert!(
        c[0].message
            .starts_with("Activement exploitée (catalogue KEV de la CISA) : CVE-2026-1002.")
    );
    assert!(c[0].message.contains("b-inventee"));
    assert_eq!(c[1].probleme, Some(Niveau::Moyen));
    assert!(
        c[1].message.contains("EPSS") && c[1].message.contains("CVE-2026-1003 (90 %)"),
        "{}",
        c[1].message
    );
    assert!(c[1].message.contains("c-inventee"));
    assert_eq!(c[2].probleme, Some(Niveau::Moyen));
    assert!(
        c[2].message.starts_with("Bibliothèque Rust avec une faille connue"),
        "{}",
        c[2].message
    );
    let mut demandees = Vec::new();
    let c = crate::langue::en_anglais(|| {
        juger_failles(
            &r,
            || Source::Lue(fiches()),
            &mut sources_inventees(&kev, &scores, &mut demandees),
        )
    });
    assert!(
        c[0].message
            .starts_with("Actively exploited (CISA KEV catalog): CVE-2026-1002.")
    );
    assert!(c[1].message.contains("CVE-2026-1003 (90%)"), "{}", c[1].message);
    assert!(
        c[2].message.starts_with("Rust library with a known flaw"),
        "{}",
        c[2].message
    );
}

/// Copie qui manque, plage illisible, catalogue ou classement qui manquent : dit en réserve, jamais « aucune
/// faille » ; ce qui est trouvé reste trouvé.
#[test]
fn reserves_des_failles() {
    let r = recherche(vec![(
        "/p/Cargo.lock",
        vec![
            paquet(Ecosysteme::Crates, "a-inventee", Some("1.0.0")),
            paquet(Ecosysteme::Crates, "b-inventee", Some("1.0.0")),
        ],
    )]);
    let c = juger_failles(&r, || Source::Manque("copie absente".into()), &mut |_| panic!());
    assert_eq!(c.len(), 1);
    assert!(!c[0].verifie);
    // Aucune bibliothèque jugée : réserve TOTALE, la note des projets manque (`Audit::note_projets`).
    assert!(!super::reserve_partielle(&c[0]));
    assert_eq!(c[0].objet.texte(), Some("reserve:totale"));
    assert!(
        c[0].message.contains("2 bibliothèques non jugées (copie absente)"),
        "{}",
        c[0].message
    );
    let fiches = || {
        base_failles(vec![
            faille("RUSTSEC-2026-0020", "a-inventee", "0", "2.0.0", &["CVE-2026-2001"]),
            faille("RUSTSEC-2026-0021", "b-inventee", "pas-une-version", "2.0.0", &[]),
        ])
    };
    let c = juger_failles(&r, || Source::Lue(fiches()), &mut |_| {
        (Err("catalogue refusé".into()), Err("liste absente".into()))
    });
    assert_eq!(c.len(), 2);
    assert_eq!(c[0].probleme, Some(Niveau::Moyen));
    assert!(c[0].message.contains("a-inventee"));
    let reserve = &c[1].message;
    assert!(!c[1].verifie);
    // Des bibliothèques jugées : réserve PARTIELLE, la note se calcule sur elles. Le catalogue KEV non lu : les
    // critiques n'ont pas été jugées (la surveillance horaire garde celles d'avant).
    assert!(super::reserve_partielle(&c[1]));
    assert_eq!(c[1].objet.texte(), Some("reserve:partielle-critiques"));
    assert!(super::critiques_pas_jugees(&Constat {
        regle: "COM-CHN-002",
        ..c[1].clone()
    }));
    // Le catalogue lu, seul l'EPSS manque : les critiques ont été jugées.
    let epss_seul = juger_failles(&r, || Source::Lue(fiches()), &mut |_| {
        (Ok((HashSet::new(), Vec::new())), Err("liste absente".into()))
    });
    assert_eq!(epss_seul[1].objet.texte(), Some("reserve:partielle"));
    assert!(super::reserve_partielle(&epss_seul[1]));
    assert!(!super::critiques_pas_jugees(&Constat {
        regle: "COM-CHN-002",
        ..epss_seul[1].clone()
    }));
    assert!(reserve.contains("(1 bibliothèques Rust jugées"), "{reserve}");
    for attendu in [
        "1 versions non comparées à leurs fiches : b-inventee 1.0.0",
        "catalogue KEV) pas vérifiées : catalogue refusé",
        "classement EPSS non disponible : liste absente",
    ] {
        assert!(reserve.contains(attendu), "{attendu} : {reserve}");
    }
    // Note NOTE-1, passe 4 (risque-06) : « jugées » = lues moins les versions non comparées ; la seule bibliothèque à
    // fiche dont la version ne se compare pas : rien de jugé, réserve TOTALE, pas de note.
    let seule = recherche(vec![(
        "/p/Cargo.lock",
        vec![paquet(Ecosysteme::Crates, "b-inventee", Some("1.0.0"))],
    )]);
    let c = juger_failles(&seule, || Source::Lue(fiches()), &mut |_| panic!());
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].objet.texte(), Some("reserve:totale"), "{}", c[0].message);
    assert!(
        c[0].message.contains("(0 bibliothèques Rust jugées"),
        "{}",
        c[0].message
    );
    let mut vieille = fiches();
    vieille.age = AGE_MAX + Duration::from_hours(48);
    vieille.ecartees = 3;
    let c = crate::langue::en_anglais(|| {
        juger_failles(&r, || Source::Lue(vieille), &mut |_| {
            (
                Ok((HashSet::new(), Vec::new())),
                Ok(Classement::pour_essai(&[], &["EPSS copy refused"])),
            )
        })
    });
    // Fiches écartées, copie vieille, EPSS refusé : le catalogue KEV a été lu, les critiques jugées.
    assert_eq!(c.last().unwrap().objet.texte(), Some("reserve:partielle"));
    let reserve = &c.last().unwrap().message;
    for attendu in [
        "crates.io copy",
        "days old",
        "3 unreadable records",
        "EPSS copy refused",
        "not checked",
    ] {
        assert!(reserve.contains(attendu), "{attendu} : {reserve}");
    }
}

/// Campagne FM, run 1, point 6 : COM-CHN-002 dit les réserves du catalogue KEV (copie vieille, liste refusée ou
/// figée) comme celles de l'EPSS : le constat devient « impossible » ; une bibliothèque trouvée au catalogue reste
/// critique.
#[test]
fn reserves_du_catalogue_kev() {
    let r = recherche(vec![(
        "/p/Cargo.lock",
        vec![paquet(Ecosysteme::Crates, "a-inventee", Some("1.0.0"))],
    )]);
    let fiches = || {
        base_failles(vec![faille(
            "RUSTSEC-2026-0020",
            "a-inventee",
            "0",
            "2.0.0",
            &["CVE-2026-2001"],
        )])
    };
    let reserve = "copie du catalogue vieille de 3 jours (pas rafraîchie) : les derniers ajouts peuvent manquer";
    let juger_avec = |au_kev: &[&str]| {
        let au_kev: HashSet<String> = au_kev.iter().map(|c| (*c).to_string()).collect();
        juger_failles(&r, || Source::Lue(fiches()), &mut |_| {
            (
                Ok((au_kev.clone(), vec![reserve.to_string()])),
                Ok(Classement::default()),
            )
        })
    };
    let c = juger_avec(&[]);
    assert_eq!(c.len(), 2);
    assert_eq!(c[0].probleme, Some(Niveau::Moyen));
    assert!(!c[1].verifie);
    assert!(
        c[1].message.contains(&format!("catalogue KEV : {reserve}")),
        "{}",
        c[1].message
    );
    let c = juger_avec(&["CVE-2026-2001"]);
    assert_eq!(c[0].probleme, Some(Niveau::Critique));
    assert!(!c[1].verifie && c[1].message.contains("catalogue KEV : copie"));
    let en = crate::langue::en_anglais(|| juger_avec(&[]));
    assert!(en[1].message.contains("KEV catalog: copie"), "{}", en[1].message);
}

/// Un avis informatif de RustSec (plus maintenue, code non sûr) n'est pas dit « faille ». Lot « une note qui dit
/// vrai » : « plus maintenue » seul est une information (aucune faille connue) ; « code non sûr », une note, ou un
/// « plus maintenue » à côté d'une vraie faille restent moyens, et une CVE du catalogue KEV, critique.
#[test]
fn informatif_dit_autrement() {
    use crate::protection::osv::fiche::Informatif;
    let mut a = faille("RUSTSEC-2026-0030", "vieille-inventee", "0", "9.0.0", &[]);
    a.touche.informatif = Some(Informatif::NonMaintenu);
    let r = recherche(vec![(
        "/p/Cargo.lock",
        vec![paquet(Ecosysteme::Crates, "vieille-inventee", Some("1.0.0"))],
    )]);
    let c = juger_failles(&r, || Source::Lue(base_failles(vec![a.clone()])), &mut |_| panic!());
    assert_eq!(c[0].probleme, Some(Niveau::Info));
    for genre in [Informatif::NonSur, Informatif::Note] {
        let mut autre = a.clone();
        autre.touche.informatif = Some(genre);
        let c = juger_failles(&r, || Source::Lue(base_failles(vec![autre])), &mut |_| panic!());
        assert_eq!(c[0].probleme, Some(Niveau::Moyen), "{genre:?}");
    }
    let vraie = faille("RUSTSEC-2026-0031", "vieille-inventee", "0", "9.0.0", &[]);
    let c = juger_failles(
        &r,
        || Source::Lue(base_failles(vec![a.clone(), vraie])),
        &mut |_| panic!(),
    );
    assert_eq!(c[0].probleme, Some(Niveau::Moyen), "une vraie faille garde sa gravité");
    let mut au_kev = a.clone();
    au_kev.cves = vec!["CVE-2026-4005".into()];
    let mut demandees = Vec::new();
    let c = juger_failles(
        &r,
        || Source::Lue(base_failles(vec![au_kev])),
        &mut sources_inventees(&["CVE-2026-4005"], &[], &mut demandees),
    );
    assert_eq!(c[0].probleme, Some(Niveau::Critique));
    let c = juger_failles(&r, || Source::Lue(base_failles(vec![a])), &mut |_| panic!());
    assert!(
        c[0].message.contains("signalée par RustSec (plus maintenue)"),
        "{}",
        c[0].message
    );
    assert!(!c[0].message.contains("faille"), "{}", c[0].message);
}

/// Note NOTE-1, passe 2 : un avis « plus maintenue » qui porte une CVE n'est pas une simple information : moyen,
/// même quand le catalogue KEV ne se lit pas (hors ligne), et critique s'il y est.
#[test]
fn plus_maintenue_avec_une_cve_reste_moyen() {
    use crate::protection::osv::fiche::Informatif;
    let mut a = faille(
        "RUSTSEC-2026-0032",
        "vieille-inventee",
        "0",
        "9.0.0",
        &["CVE-2026-4006"],
    );
    a.touche.informatif = Some(Informatif::NonMaintenu);
    let r = recherche(vec![(
        "/p/Cargo.lock",
        vec![paquet(Ecosysteme::Crates, "vieille-inventee", Some("1.0.0"))],
    )]);
    let c = juger_failles(&r, || Source::Lue(base_failles(vec![a.clone()])), &mut |_| {
        (Err("hors ligne".into()), Ok(Classement::default()))
    });
    assert_eq!(c[0].probleme, Some(Niveau::Moyen), "{}", c[0].message);
    assert!(c[0].verifie, "{}", c[0].message);
    let mut demandees = Vec::new();
    let c = juger_failles(
        &r,
        || Source::Lue(base_failles(vec![a])),
        &mut sources_inventees(&["CVE-2026-4006"], &[], &mut demandees),
    );
    assert_eq!(c[0].probleme, Some(Niveau::Critique), "{}", c[0].message);
    // Passe 3 : un avis « plus maintenue » qui nomme une faille sans CVE (un GHSA, une CVE en `related`, une gravité
    // déclarée : `faille_nommee`) reste moyen ; sans rien de tout cela, une information.
    let mut ghsa = faille("RUSTSEC-2026-0033", "vieille-inventee", "0", "9.0.0", &[]);
    ghsa.touche.informatif = Some(Informatif::NonMaintenu);
    let c = juger_failles(&r, || Source::Lue(base_failles(vec![ghsa.clone()])), &mut |_| panic!());
    assert_eq!(c[0].probleme, Some(Niveau::Info), "{}", c[0].message);
    ghsa.faille_nommee = true;
    let c = juger_failles(&r, || Source::Lue(base_failles(vec![ghsa])), &mut |_| panic!());
    assert_eq!(c[0].probleme, Some(Niveau::Moyen), "{}", c[0].message);
}

/// Note NOTE-1, passe 2 : les failles passent avant les « plus maintenue » (Info) dans les alertes nommées : une vraie
/// faille au nom rangé dernier n'est jamais poussée dans « Et N autres » par des avis informatifs ; ce reste-là le dit
/// sans parler de faille.
#[test]
fn failles_avant_les_informations() {
    use crate::protection::osv::fiche::Informatif;
    let noms: Vec<String> = (0..ALERTES_MAX + 4).map(|i| format!("lib-{i:03}")).collect();
    let mut fiches: Vec<Avis> = noms
        .iter()
        .map(|n| {
            let mut a = faille("RUSTSEC-2026-0041", n, "0", "2.0.0", &[]);
            a.touche.informatif = Some(Informatif::NonMaintenu);
            a
        })
        .collect();
    fiches.push(faille("RUSTSEC-2026-0042", "zz-vraie-inventee", "0", "2.0.0", &[]));
    let r = recherche(vec![(
        "/p/Cargo.lock",
        noms.iter()
            .map(String::as_str)
            .chain(["zz-vraie-inventee"])
            .map(|n| paquet(Ecosysteme::Crates, n, Some("1.0.0")))
            .collect(),
    )]);
    let c = juger_failles(&r, || Source::Lue(base_failles(fiches)), &mut |_| panic!("aucune CVE"));
    assert_eq!(c.len(), ALERTES_MAX + 1);
    assert_eq!(c[0].probleme, Some(Niveau::Moyen), "{}", c[0].message);
    assert!(c[0].message.contains("zz-vraie-inventee"), "{}", c[0].message);
    let reste = &c[ALERTES_MAX];
    assert_eq!(reste.probleme, Some(Niveau::Info), "{}", reste.message);
    assert!(
        reste.message.contains("plus maintenue") && !reste.message.contains("avec une faille connue"),
        "{}",
        reste.message
    );
}

/// Au-delà de `ALERTES_MAX`, les suivantes sont comptées dans une alerte, au niveau de la pire.
#[test]
fn alertes_failles_bornees() {
    let noms: Vec<String> = (0..ALERTES_MAX + 4).map(|i| format!("lib-{i:03}")).collect();
    let mut fiches: Vec<Avis> = noms
        .iter()
        .map(|n| faille("RUSTSEC-2026-0040", n, "0", "2.0.0", &[]))
        .collect();
    fiches.last_mut().unwrap().cves = vec!["CVE-2026-4004".into()];
    let r = recherche(vec![(
        "/p/Cargo.lock",
        noms.iter()
            .map(|n| paquet(Ecosysteme::Crates, n, Some("1.0.0")))
            .collect(),
    )]);
    let kev = ["CVE-2026-4004"];
    let mut demandees = Vec::new();
    let c = juger_failles(
        &r,
        || Source::Lue(base_failles(fiches)),
        &mut sources_inventees(&kev, &[], &mut demandees),
    );
    assert_eq!(c.len(), ALERTES_MAX + 1);
    assert_eq!(
        c[0].probleme,
        Some(Niveau::Critique),
        "la critique passe en tête, jamais comptée"
    );
    assert!(c[0].message.contains(noms.last().unwrap()));
    assert!(c[ALERTES_MAX].message.contains("Et 4 autres bibliothèques Rust"));
    assert_eq!(c[ALERTES_MAX].probleme, Some(Niveau::Moyen));
}

fn messages(c: &[Constat]) -> Vec<&str> {
    c.iter().map(|c| c.message.as_str()).collect()
}

/// Une recherche d'extensions qui a lu `extensions` (identifiant, version), chacune dans son manifeste.
fn extensions(liste: &[(&str, &str)]) -> Recherche {
    Recherche {
        dossiers: vec![PathBuf::from("/maison/inventee/.vscode/extensions")],
        fichiers: liste
            .iter()
            .map(|(id, v)| {
                (
                    PathBuf::from(format!("/maison/inventee/.vscode/extensions/{id}-{v}/package.json")),
                    Lu {
                        paquets: vec![paquet(Ecosysteme::VSCode, id, Some(v))],
                        ecartes: 0,
                        ..Lu::default()
                    },
                )
            })
            .collect(),
        ..Recherche::default()
    }
}

/// Une extension malveillante connue (MAL- de VS Code, casse ignorée) : critique, nommée avec son dossier, en
/// français et en anglais ; une version hors de la plage (SemVer) épargnée ; une forme non comparable à vérifier.
#[test]
fn extension_malveillante_critique_nommee() {
    let r = extensions(&[("Editeur-Invente.Piege", "1.0.0"), ("editeur-invente.saine", "2.0.0")]);
    let mut demandes = Vec::new();
    let c = juger_selon(&r, Sujet::Editeurs, &mut |eco| {
        demandes.push(eco);
        Source::Lue(base_mal(eco, "MAL-2026-3", "editeur-invente.piege", &[]))
    });
    assert_eq!(demandes, vec![Ecosysteme::VSCode]);
    assert_eq!((c.len(), critiques(&c)), (1, 1), "{:?}", messages(&c));
    for attendu in [
        "Extension malveillante connue",
        "Editeur-Invente.Piege",
        "1.0.0",
        "MAL-2026-3",
        "/.vscode/extensions/Editeur-Invente.Piege-1.0.0/package.json",
        "Désinstallez-la",
    ] {
        assert!(c[0].message.contains(attendu), "{attendu} : {}", c[0].message);
    }
    let c = crate::langue::en_anglais(|| {
        juger_selon(&r, Sujet::Editeurs, &mut |eco| {
            Source::Lue(base_mal(eco, "MAL-2026-3", "editeur-invente.piege", &[]))
        })
    });
    assert!(
        c[0].message.starts_with("Known malicious extension"),
        "{}",
        c[0].message
    );
    // Plage SemVer : 1.0.0 touchée jusqu'à 1.0.1 (exclue) ; 1.2.0 épargnée ; une version non SemVer à vérifier.
    let plage = |eco| {
        let mut b = base_mal(eco, "MAL-2026-4", "e.x", &[]);
        for a in b.mal.values_mut().flatten() {
            a.touche.plages[0].evenements.push(Evenement::Corrigee("1.0.1".into()));
        }
        Source::Lue(b)
    };
    let c = juger_selon(&extensions(&[("e.x", "1.2.0")]), Sujet::Editeurs, &mut { plage });
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].probleme, None, "{}", c[0].message);
    assert!(
        c[0].message.starts_with("Aucune extension malveillante connue parmi 1"),
        "{}",
        c[0].message
    );
    let c = juger_selon(&extensions(&[("e.x", "1.0.0")]), Sujet::Editeurs, &mut { plage });
    assert_eq!(critiques(&c), 1);
    let c = juger_selon(&extensions(&[("e.x", "1.0.0-x.@")]), Sujet::Editeurs, &mut { plage });
    assert_eq!(c[0].probleme, Some(Niveau::Eleve), "{}", c[0].message);
    assert!(c[0].message.contains("à vérifier avant de rouvrir"), "{}", c[0].message);
}

/// Copie absente ou refusée, extension liée ou illisible : réserve, jamais « aucune extension malveillante » ; aucun
/// éditeur : dit, avec la liste des éditeurs cherchés.
#[test]
fn extensions_reserve_jamais_sain_nu() {
    let r = extensions(&[("e.x", "1.0.0")]);
    for raison in ["pas encore de copie", "copie gardée refusée, rétrécie"] {
        let c = juger_selon(&r, Sujet::Editeurs, &mut |_| Source::Manque(raison.into()));
        assert_eq!(c.len(), 1);
        assert!(!c[0].verifie);
        assert!(c[0].message.contains("1 extensions non jugées"), "{}", c[0].message);
        assert!(c[0].message.contains(raison), "{}", c[0].message);
        assert!(!c[0].message.contains("Aucune extension"), "{}", c[0].message);
    }
    let mut r = extensions(&[]);
    r.non_lus.push((PathBuf::from("/maison/inventee/.cursor"), NonLu::Lien));
    let c = juger_selon(&r, Sujet::Editeurs, &mut |_| unreachable!("aucune extension lue"));
    assert!(!c[0].verifie);
    assert!(
        c[0].message.contains(".cursor (lien symbolique, non suivi)"),
        "{}",
        c[0].message
    );
    let c = crate::langue::en_anglais(|| juger_selon(&r, Sujet::Editeurs, &mut |_| unreachable!()));
    assert!(c[0].message.contains("not checked"), "{}", c[0].message);
    let c = juger_selon(&Recherche::default(), Sujet::Editeurs, &mut |_| unreachable!());
    assert!(c[0].verifie);
    assert!(
        c[0].message
            .contains("VS Code, VS Code Insiders, VS Code Server, VSCodium, Cursor"),
        "{}",
        c[0].message
    );
}

/// De bout en bout dans un dossier personnel jetable : le manifeste lu, l'extension liée vers /etc nommée sans être
/// suivie, la MAL- critique.
#[cfg(unix)]
#[test]
fn extensions_de_bout_en_bout() {
    let j = crate::essais::Jetable::nouveau("chaine-dev-extensions");
    let ext = j.join(".vscode-oss/extensions/editeur-invente.piege-0.0.1");
    std::fs::create_dir_all(&ext).unwrap();
    crate::socle::ecrire_atomique(
        &ext.join("package.json"),
        r#"{"publisher":"editeur-invente","name":"piege","version":"0.0.1","main":"./x.js"}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink("/etc", j.join(".vscode-oss/extensions/e.etc-1.0.0")).unwrap();
    let r = projets::extensions_des_editeurs(&j);
    let c = juger_selon(&r, Sujet::Editeurs, &mut |eco| {
        Source::Lue(base_mal(eco, "MAL-2026-5", "Editeur-Invente.Piege", &[]))
    });
    assert_eq!(critiques(&c), 1, "{:?}", messages(&c));
    assert!(c[0].message.contains("editeur-invente.piege"), "{}", c[0].message);
    assert!(
        c.iter()
            .any(|c| !c.verifie && c.message.contains("e.etc-1.0.0 (lien symbolique")),
        "{:?}",
        messages(&c)
    );
}

/// Relecture de FM-4 : un dossier de projets qui n'a pas pu être lu (racine en lien, droits, chemin relatif, dossier
/// du registre de Cargo) cache peut-être un `Cargo.lock` : COM-CHN-002 le dit, jamais « aucun Cargo.lock ». Un
/// `package-lock.json` non lu, lui, ne la concerne pas.
#[test]
fn failles_dossier_non_lu_jamais_sain() {
    for (chemin, pourquoi) in [
        ("/maison/inventee/Projects", NonLu::Lien),
        (
            "/maison/inventee/src/prive",
            NonLu::Systeme("Permission non accordée".into()),
        ),
        ("relatif", NonLu::Relatif),
    ] {
        let mut r = recherche(Vec::new());
        r.non_lus.push((PathBuf::from(chemin), pourquoi));
        let c = juger_failles(&r, || unreachable!("aucun Cargo.lock lu"), &mut |_| unreachable!());
        assert_eq!(c.len(), 1);
        assert!(!c[0].verifie, "{}", c[0].message);
        assert!(c[0].message.contains(chemin), "{}", c[0].message);
    }
    let mut r = recherche(Vec::new());
    r.non_lus
        .push((PathBuf::from("/p/package-lock.json"), NonLu::Illisible));
    r.non_lus.push((
        PathBuf::from("/p/requirements.txt"),
        NonLu::Renvoi("../dehors.txt".into()),
    ));
    let c = juger_failles(&r, || unreachable!(), &mut |_| unreachable!());
    assert!(c[0].verifie, "{}", c[0].message);
    // COM-CHN-001, elle, dit tout : le renvoi non suivi est nommé.
    let c = juger(&r, &mut |_| unreachable!());
    assert!(!c[0].verifie);
    assert!(
        c[0].message.contains("renvoi « ../dehors.txt » non suivi"),
        "{}",
        c[0].message
    );
}

/// Les liens vers des dossiers sont nommés (les premiers) et comptés ; les autres phrases de la recherche (paquets
/// d'un autre registre, archive discordante, recherche coupée aux paquets, registres privés) aussi.
#[test]
fn reserves_de_la_recherche_nommees() {
    let mut r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    r.liens = 7;
    r.liens_nommes = (0..5).map(|i| PathBuf::from(format!("/p/lien-{i}"))).collect();
    r.fichiers[0].1.hors_registre = 2;
    r.fichiers[0].1.distants = 3;
    r.fichiers[0].1.discordants = 1;
    r.coupee = Some(Coupure::Paquets(500_000));
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    let m = &c[0].message;
    assert!(!c[0].verifie);
    for attendu in [
        "7 liens symboliques non suivis ;",
        "liens non suivis : /p/lien-0, /p/lien-1",
        "et 2 autres",
        "3 paquets d'une source distante (dépôt Git, adresse, registre privé) non jugés",
        "(note : 2 paquets locaux hors registre (chemin, lien) non jugés",
        "npm : 1 paquets dont l'archive ne porte pas le nom",
        "recherche arrêtée après 500000 paquets",
    ] {
        assert!(m.contains(attendu), "{attendu} : {m}");
    }
    let mut r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    r.autres_registres = 2;
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    assert!(c[0].verifie);
    assert!(
        c[0].message.contains("2 index de registres privés de Cargo non jugés"),
        "{}",
        c[0].message
    );
}

/// Ce que dit la base : fiches npm en échec durable nommées, refus du rafraîchissement de ce bilan.
#[test]
fn reserves_de_la_base() {
    let r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    let c = juger(&r, &mut |_| {
        Source::Lue(Base {
            illisibles: vec!["MAL-2026-7 (réponse 404)".into()],
            refus: vec!["copie non rafraîchie (travail sans Internet)".into()],
            ..Base::default()
        })
    });
    let m = &c[0].message;
    assert!(!c[0].verifie);
    assert!(
        m.contains("npm : 1 fiches illisibles ou introuvables : MAL-2026-7 (réponse 404)"),
        "{m}"
    );
    assert!(m.contains("npm : copie non rafraîchie (travail sans Internet)"), "{m}");
}

/// Aucun dossier d'extensions : Vanguard dit où il a cherché, et ce qu'il n'a pas cherché ; jamais « aucun éditeur ».
#[test]
fn editeurs_pas_cherches_dits() {
    let c = juger_selon(&Recherche::default(), Sujet::Editeurs, &mut |_| unreachable!());
    assert!(c[0].verifie);
    assert!(c[0].message.contains("Flatpak"), "{}", c[0].message);
    assert!(!c[0].message.contains("Aucun éditeur"), "{}", c[0].message);
    // Avec un dossier d'extensions lu (relecture de FM-4, textes-04) : sain ou en réserve, Flatpak reste dit.
    let r = extensions(&[("editeur.ext", "1.0.0")]);
    let c = juger_selon(&r, Sujet::Editeurs, &mut |_| Source::Lue(Base::default()));
    assert!(c[0].verifie && c[0].message.contains("Flatpak"), "{}", c[0].message);
    let mut r = r;
    r.non_lus
        .push((PathBuf::from("/m/.vscode/extensions/c.d"), NonLu::Lien));
    let c = juger_selon(&r, Sujet::Editeurs, &mut |_| Source::Lue(Base::default()));
    assert!(!c[0].verifie && c[0].message.contains("Flatpak"), "{}", c[0].message);
}

/// Un résumé de fiche piégé (U+202E, qui retourne le sens d'écriture) n'arrive jamais tel quel dans le message : il
/// y est remplacé par U+FFFD, pour une fiche `MAL-` comme pour une faille.
#[test]
fn resume_piege_neutralise() {
    let piege = "Paquet \u{202e}etinevni";
    let r = recherche(vec![(
        "/maison/inventee/Projects/x/Cargo.lock",
        vec![paquet(Ecosysteme::Crates, "paquet-piege", Some("0.1.0"))],
    )]);
    let c = juger(&r, &mut |eco| {
        let mut b = base_mal(eco, "MAL-2026-1", "paquet-piege", &[]);
        for avis in b.mal.values_mut().flatten() {
            avis.resume = piege.into();
        }
        Source::Lue(b)
    });
    assert_eq!(critiques(&c), 1);
    let mut a = faille("RUSTSEC-2026-0001", "paquet-piege", "0.0.1", "1.0.0", &[]);
    a.resume = piege.into();
    let f = juger_failles(&r, || Source::Lue(base_failles(vec![a.clone()])), &mut |_| {
        panic!("aucune CVE")
    });
    assert_eq!(f[0].probleme, Some(Niveau::Moyen));
    for m in [&c[0].message, &f[0].message] {
        assert!(!m.contains('\u{202e}') && m.contains('\u{fffd}'), "{m}");
    }
}

/// Relecture de FM-4 (lecteurs-09) : les réserves courtes passent avant les listes de chemins, et un chemin démesuré
/// est raccourci par le milieu : la coupe de la phrase ne fait jamais perdre « verrou retouché ».
#[test]
fn reserves_courtes_d_abord() {
    let mut r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    r.fichiers[0].1.discordants = 1;
    let long = format!("/p/{}/Cargo.lock", "d".repeat(2_000));
    r.non_lus = (0..5)
        .map(|i| (PathBuf::from(format!("{long}{i}")), NonLu::Systeme("refusé".into())))
        .collect();
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    let m = &c[0].message;
    assert!(m.contains("verrou retouché"), "{m}");
    assert!(m.contains('…') && !m.contains(&"d".repeat(200)), "{m}");
}

/// Relecture de FM-4 (textes-07 c) : avec des alertes et sans réserve, les notes (index privés, date « depuis » de npm)
/// ne se perdent pas : la première alerte les porte.
#[test]
fn notes_dites_avec_les_alertes() {
    let mut r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    r.autres_registres = 2;
    let c = juger(&r, &mut |eco| {
        Source::Lue(base_mal(eco, "MAL-2026-1", "a-inventee", &[]))
    });
    assert_eq!(critiques(&c), 1);
    assert!(c.iter().all(|c| c.verifie), "aucune réserve");
    assert!(
        c[0].message.contains("2 index de registres privés de Cargo non jugés"),
        "{}",
        c[0].message
    );
}

/// Relecture de FM-4 (lecteurs-04) : COM-CHN-002 dit aussi ses notes, sain ou non : jamais « Aucune faille connue
/// parmi 0 bibliothèques » sans dire ce qui n'a pas été jugé.
#[test]
fn failles_disent_leurs_notes() {
    let mut r = recherche(vec![("/p/Cargo.lock", vec![])]);
    r.fichiers[0].1.hors_registre = 3;
    let c = juger_failles(&r, || unreachable!(), &mut |_| unreachable!());
    assert!(c[0].verifie, "{}", c[0].message);
    assert!(
        c[0].message.contains("3 paquets locaux hors registre"),
        "{}",
        c[0].message
    );
    r.fichiers[0].1.distants = 2;
    let c = juger_failles(&r, || unreachable!(), &mut |_| unreachable!());
    assert!(!c[0].verifie, "{}", c[0].message);
    let m = &c[0].message;
    assert!(m.contains("non vérifié : 2 paquets d'une source distante"), "{m}");
    assert!(m.contains("(note : 3 paquets locaux hors registre"), "{m}");
}

/// Passe finale de FM-4 (lecteurs-04) : cinq non lus et cinq liens aux chemins longs ne poussent pas la réserve de
/// la copie de crates.io hors de la phrase de COM-CHN-002.
#[test]
fn failles_reserves_de_la_base_avant_les_chemins() {
    let mut r = recherche(vec![(
        "/p/Cargo.lock",
        vec![paquet(Ecosysteme::Crates, "a-inventee", Some("1.0.0"))],
    )]);
    let long = format!("/p/{}", "d".repeat(400));
    r.non_lus = (0..5)
        .map(|i| {
            (
                PathBuf::from(format!("{long}/{i}/Cargo.lock")),
                NonLu::TropGros(16 << 20),
            )
        })
        .collect();
    r.liens = 5;
    r.liens_nommes = (0..5).map(|i| PathBuf::from(format!("{long}/lien-{i}"))).collect();
    let vieille = || {
        Source::Lue(Base {
            age: AGE_MAX + Duration::from_hours(24),
            ..Base::default()
        })
    };
    let c = juger_failles(&r, vieille, &mut |_| unreachable!("aucune CVE"));
    let m = &c[0].message;
    assert!(!c[0].verifie, "{m}");
    assert!(m.contains("copie de crates.io vieille de 3 jours"), "{m}");
}

/// Relecture de FM-4 (lecteurs-05) : un renvoi démesuré et cinq liens internes aux chemins longs ne poussent ni le
/// compte des liens, ni « verrou retouché » hors de la phrase : les réserves passent avant les notes.
#[test]
fn reserves_avant_les_notes() {
    let mut r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    r.fichiers[0].1.discordants = 1;
    // Toutes les notes à la fois, comme un vrai dépôt peut les avoir.
    r.fichiers[0].1.hors_registre = 1;
    r.fichiers[0].1.miroirs = 1;
    r.fichiers[0].1.autre_index = true;
    r.autres_registres = 2;
    let long = format!("/p/{}", "d".repeat(400));
    r.liens_internes = 5;
    r.liens_internes_nommes = (0..5).map(|i| PathBuf::from(format!("{long}/interne-{i}"))).collect();
    r.liens = 1;
    r.liens_nommes = vec![PathBuf::from("/p/externe")];
    r.non_lus
        .push((PathBuf::from("/p/requirements.txt"), NonLu::Renvoi("r".repeat(2_000))));
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    let m = &c[0].message;
    assert!(!c[0].verifie);
    for attendu in [
        "1 liens symboliques non suivis",
        "verrou retouché",
        "liens non suivis : /p/externe",
    ] {
        assert!(m.contains(attendu), "{attendu} : {m}");
    }
    assert!(!m.contains(&"r".repeat(200)), "{m}");
}

/// Relecture de FM-4 (lecteurs-06) : un lien vers un dossier déjà parcouru laisse le constat sain, avec sa note ; un
/// lien qui sort, seul, le rend « non vérifié ».
#[test]
fn liens_internes_et_externes() {
    let mut r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    r.liens_internes = 1;
    r.liens_internes_nommes = vec![PathBuf::from("/p/interne")];
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    assert!(c[0].verifie, "{}", c[0].message);
    assert!(
        c[0].message
            .contains("1 liens vers un dossier déjà parcouru, cible jugée : /p/interne"),
        "{}",
        c[0].message
    );
    r.liens_internes = 0;
    r.liens_internes_nommes.clear();
    r.liens = 1;
    r.liens_nommes = vec![PathBuf::from("/p/externe")];
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    assert!(!c[0].verifie, "{}", c[0].message);
    assert!(
        c[0].message.contains("liens non suivis : /p/externe"),
        "{}",
        c[0].message
    );
}

/// Relecture de FM-4 (lecteurs-03, textes-03) : une MAL- tirée d'un miroir inventé (adresse sans la forme d'une
/// archive) est jugée par son nom : une alerte ; la même entrée tirée d'un dépôt Git n'est pas jugée : « non
/// vérifié », jamais un sain.
#[test]
fn miroir_juge_depot_git_non_verifie() {
    let lire = |resolved: &str| {
        let verrou = format!(
            r#"{{"lockfileVersion":3,"packages":{{"node_modules/mal-invente":{{"version":"1.0.0","resolved":"{resolved}"}}}}}}"#
        );
        let mut r = recherche(vec![("/p/package-lock.json", vec![])]);
        r.fichiers[0].1 = crate::protection::osv::verrous::package_lock(verrou.as_bytes()).unwrap();
        juger(&r, &mut |eco| {
            Source::Lue(base_mal(eco, "MAL-2026-9", "mal-invente", &[]))
        })
    };
    let c = lire("https://miroir.example.invalid/x.tgz");
    assert_eq!(critiques(&c), 1);
    let c = lire("git+https://example.invalid/mal-invente.git");
    assert_eq!(critiques(&c), 0);
    assert!(!c[0].verifie, "{}", c[0].message);
    assert!(
        c[0].message.contains("1 paquets d'une source distante"),
        "{}",
        c[0].message
    );
}

/// Relecture de FM-4 (npm-6) : les fiches de npm pas encore lues sont dites redemandées, sans date promise (une fiche
/// qui répond toujours 403 resterait « au prochain bilan » sans fin) ; au-delà du plafond, le plafond est dit.
#[test]
fn fiches_restantes_sans_date_promise() {
    let r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a", Some("1.0.0"))],
    )]);
    for (restantes, attendu) in [
        (
            5,
            "5 fiches nouvelles pas encore lues (redemandées aux bilans suivants)",
        ),
        (
            2_000,
            "2000 fiches nouvelles pas encore lues (aux bilans suivants, 1000 au plus par bilan)",
        ),
    ] {
        let c = juger(&r, &mut |_| {
            Source::Lue(Base {
                restantes,
                ..Base::default()
            })
        });
        assert!(!c[0].verifie);
        assert!(c[0].message.contains(attendu), "{}", c[0].message);
        assert!(!c[0].message.contains("prochain bilan"), "{}", c[0].message);
    }
}

/// Relecture de FM-4 (passe 5) : un dossier que la personne a nommé (`VANGUARD_DOSSIERS_DE_PROJETS`) et qui n'existe
/// pas, ou n'est pas un dossier, est une réserve qui nomme la variable et le dossier, même si un autre existe ; les
/// dossiers par défaut absents restent sains, mais la phrase dit où Vanguard a cherché.
#[test]
fn dossiers_nommes_absents_en_reserve() {
    let j = crate::essais::Jetable::nouveau("chaine-dev-nommes-absents");
    std::fs::create_dir_all(j.join("projets")).unwrap();
    crate::socle::ecrire_atomique(&j.join("un-fichier"), "").unwrap();
    let cherches = [j.join("projets"), j.join("faute-de-frappe"), j.join("un-fichier")];
    let mut r = projets::chercher(&cherches, &[], None);
    r.nommes = true;
    let c = juger(&r, &mut |_| unreachable!("aucun paquet"));
    assert_eq!(c.len(), 1);
    assert!(!c[0].verifie && c[0].coherent(), "{}", c[0].message);
    for attendu in [
        "VANGUARD_DOSSIERS_DE_PROJETS nomme des dossiers absents ou qui n'en sont pas",
        "faute-de-frappe",
        "un-fichier",
    ] {
        assert!(c[0].message.contains(attendu), "{attendu} : {}", c[0].message);
    }
    // Les failles, jugées sur les mêmes dossiers, ne sont pas vérifiées non plus.
    let c = juger_failles(&r, || unreachable!("aucun Cargo.lock"), &mut |_| unreachable!());
    assert!(
        !c[0].verifie && c[0].message.contains("faute-de-frappe"),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger(&r, &mut |_| unreachable!()));
    assert!(
        en[0]
            .message
            .contains("VANGUARD_DOSSIERS_DE_PROJETS names folders that are missing or are not folders"),
        "{}",
        en[0].message
    );

    // Les dossiers par défaut (non nommés) : un absent n'est rien à juger ; aucun n'existe : sain, et nommés (le
    // dossier jetable est long : son chemin est coupé au milieu, la fin reste).
    let defaut = projets::chercher(&[j.join("Projects"), j.join("src")], &[], None);
    assert!(!defaut.nommes);
    let c = juger(&defaut, &mut |_| unreachable!());
    assert!(c[0].verifie && c[0].probleme.is_none(), "{}", c[0].message);
    assert!(
        c[0].message
            .contains("aucun des dossiers de projets cherchés n'existe : ")
            && c[0]
                .message
                .contains(&format!("{}Projects, ", std::path::MAIN_SEPARATOR))
            && c[0].message.ends_with(&format!("{}src.", std::path::MAIN_SEPARATOR)),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger(&defaut, &mut |_| unreachable!()));
    assert!(
        en[0].message.contains("none of the searched project folders exists: "),
        "{}",
        en[0].message
    );
}

/// Relecture de FM-4 (passe 5) : `CARGO_HOME` posé mais introuvable est une réserve de COM-CHN-001 (son registre
/// n'est pas lu), pas des failles (jugées sur les `Cargo.lock` seulement).
#[test]
fn cargo_home_manquant_en_reserve() {
    let mut r = recherche(vec![]);
    r.cargo_home_manquant = Some(PathBuf::from("/maison/inventee/cargo-absent"));
    let c = juger(&r, &mut |_| unreachable!());
    assert!(!c[0].verifie && c[0].coherent(), "{}", c[0].message);
    assert!(
        c[0].message
            .contains("CARGO_HOME (/maison/inventee/cargo-absent) relatif, absent ou pas un dossier"),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger(&r, &mut |_| unreachable!()));
    assert!(
        en[0].message.contains(
            "CARGO_HOME (/maison/inventee/cargo-absent) relative, missing or not a folder: its \
                                registry is not read"
        ),
        "{}",
        en[0].message
    );
    let c = juger_failles(&r, || unreachable!(), &mut |_| unreachable!());
    assert!(c[0].verifie, "{}", c[0].message);
}

/// Relecture de FM-4 (passe 5) : un projet dont le verrou est d'un format non lu (yarn, pnpm, Poetry…) n'est jamais dit
/// sain : une réserve qui compte les fichiers et nomme les formats vus. Les failles (les `Cargo.lock`) n'en disent
/// rien.
#[test]
fn verrous_d_un_format_non_lu_en_reserve() {
    let j = crate::essais::Jetable::nouveau("chaine-dev-yarn");
    std::fs::create_dir_all(j.join("projet")).unwrap();
    crate::socle::ecrire_atomique(
        &j.join("projet/yarn.lock"),
        "paquet-invente@^1.0.0:\n  version \"1.0.0\"\n",
    )
    .unwrap();
    let r = projets::chercher(&[j.to_path_buf()], &[], None);
    let c = juger(&r, &mut |_| unreachable!("aucun paquet lu"));
    assert_eq!(c.len(), 1);
    assert!(!c[0].verifie && c[0].coherent(), "{}", c[0].message);
    assert!(
        c[0].message
            .contains("fichiers de verrouillage d'un format non lu : 1 (yarn.lock) ; leurs paquets ne sont pas jugés"),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger(&r, &mut |_| unreachable!()));
    assert!(
        en[0]
            .message
            .contains("lock files in a format that is not read: 1 (yarn.lock); their packages are not judged"),
        "{}",
        en[0].message
    );
    let c = juger_failles(&r, || unreachable!(), &mut |_| unreachable!());
    assert!(c[0].verifie, "{}", c[0].message);
}

/// Relecture de FM-4 (passe 5) : sans la copie de crates.io, la phrase ne dit pas « 2 bibliothèques Rust jugées » :
/// aucune ne l'a été, la réserve compte celles qui ne l'ont pas été.
#[test]
fn sans_copie_aucune_bibliotheque_jugee() {
    let r = recherche(vec![(
        "/p/Cargo.lock",
        vec![
            paquet(Ecosysteme::Crates, "a-inventee", Some("1.0.0")),
            paquet(Ecosysteme::Crates, "b-inventee", Some("1.0.0")),
        ],
    )]);
    let manque = || Source::Manque("copie absente".into());
    let c = juger_failles(&r, manque, &mut |_| unreachable!("rien à classer"));
    assert!(!c[0].verifie, "{}", c[0].message);
    assert!(
        c[0].message.contains("(0 bibliothèques Rust jugées dans 1 Cargo.lock")
            && c[0]
                .message
                .contains("crates.io : 2 bibliothèques non jugées (copie absente)"),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger_failles(&r, manque, &mut |_| unreachable!()));
    assert!(
        en[0].message.contains("(0 Rust libraries judged in 1 Cargo.lock files")
            && en[0].message.contains("crates.io: 2 libraries not judged"),
        "{}",
        en[0].message
    );
}

/// Relecture de FM-4 (passes 5 et 6) : un verrou qui n'est pas un simple fichier à l'ouverture (lien, dossier,
/// fichier spécial) est dit tel quel, pas « lien » seul.
#[test]
fn special_dit_lien_ou_fichier_special() {
    assert_eq!(
        non_lu(&NonLu::Special),
        "pas un simple fichier (lien, dossier ou fichier spécial), non lu"
    );
    assert_eq!(
        crate::langue::en_anglais(|| non_lu(&NonLu::Special)),
        "not a plain file (link, folder or special file), not read"
    );
}

/// Relecture de FM-4 (passe 6, lecteurs-07a ; passe 7, lecteurs-05) : un `package-lock.json` refusé pour trop
/// d'ouvrants n'est pas dit « forme non reconnue », ni « objets ou tableaux » : le compte prend ceux des textes.
#[test]
fn trop_d_objets_dit_a_part() {
    assert_eq!(
        crate::langue::en_francais(|| non_lu(&NonLu::TropDObjets)),
        "plus de 1 700 000 « { » ou « [ », textes compris, non lu"
    );
    assert_eq!(
        crate::langue::en_anglais(|| non_lu(&NonLu::TropDObjets)),
        "over 1,700,000 \"{\" or \"[\", strings included, not read"
    );
}

/// Relecture de FM-4 (passe 6, lecteurs-07b) : une ligne d'options de pip écartée est dite comme telle (un renvoi ou
/// une source peut s'y cacher), pas comme un paquet d'une forme refusée.
#[test]
fn options_ecartees_dites_a_part() {
    let mut r = recherche(vec![("/p/requirements.txt", vec![])]);
    r.fichiers[0].1.options_ecartees = 2;
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    assert!(!c[0].verifie && c[0].coherent(), "{}", c[0].message);
    assert!(
        c[0].message.contains(
            "pip : lignes d'options ou à variable (${…}) non lues comme pip (un renvoi, une source ou un paquet \
                 peut s'y cacher) : 2"
        ) && !c[0].message.contains("forme refusée"),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger(&r, &mut |_| Source::Lue(Base::default())));
    assert!(
        en[0].message.contains(
            "pip: option lines or lines with a variable (${…}) not read as pip reads them (a reference, a source \
                 or a package may hide there): 2"
        ),
        "{}",
        en[0].message
    );
}

/// Relecture de FM-4 (passe 7, pip-01) : un requirements.txt au codage non déclaré est une réserve (pas
/// « vérifié »), jamais un fichier illisible : un commentaire accentué n'empêche pas de juger le projet.
#[test]
fn codage_non_declare_en_reserve() {
    let mut r = recherche(vec![("/p/requirements.txt", vec![])]);
    r.fichiers[0].1.codage_non_declare = true;
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    assert!(!c[0].verifie && c[0].coherent(), "{}", c[0].message);
    assert!(
        c[0].message.contains(
            "pip : 1 fichier(s) au codage non déclaré : un pip ancien les lit selon la langue du poste (ajouter \
             « # -*- coding: utf-8 -*- » en tête)"
        ),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger(&r, &mut |_| Source::Lue(Base::default())));
    assert!(
        en[0].message.contains(
            "pip: 1 file(s) with an undeclared encoding: an older pip reads them according to the computer's \
             language (add \"# -*- coding: utf-8 -*-\" at the top)"
        ),
        "{}",
        en[0].message
    );
}

/// Relecture de FM-4 (passe 6, recherche-01) : une variable faite seulement de séparateurs ne nomme aucun dossier :
/// une réserve, jamais « aucun fichier de verrouillage » vérifié.
#[test]
fn variable_sans_dossier_en_reserve() {
    let sep = if cfg!(windows) { ";" } else { ":" };
    let variable = format!("{sep}{sep}");
    let (d, relatifs) =
        projets::dossiers(Path::new("/maison/inventee"), Some(std::ffi::OsStr::new(&variable))).unwrap();
    assert!(d.is_empty() && relatifs.is_empty());
    let mut r = projets::chercher(&d, &relatifs, None);
    r.nommes = true;
    let c = juger(&r, &mut |_| unreachable!("aucun paquet"));
    assert!(!c[0].verifie && c[0].coherent(), "{}", c[0].message);
    assert!(
        c[0].message
            .contains("VANGUARD_DOSSIERS_DE_PROJETS posée sans dossier : aucun dossier de projets n'est cherché")
            && c[0].message.contains("(aucun des dossiers nommés n'est cherché)"),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger(&r, &mut |_| unreachable!()));
    assert!(
        en[0]
            .message
            .contains("VANGUARD_DOSSIERS_DE_PROJETS set without a folder: no project folder is searched"),
        "{}",
        en[0].message
    );
    let c = juger_failles(&r, || unreachable!("aucun Cargo.lock"), &mut |_| unreachable!());
    assert!(!c[0].verifie, "{}", c[0].message);
}

/// Relecture de FM-4 (passe 7, recherche-textes-04) : une variable faite de séparateurs est dite « posée sans
/// dossier » même quand le registre de Cargo a un élément non lu (son `cache` est un lien) ; seul un chemin relatif
/// de la variable la fait taire, dit à sa place.
#[cfg(unix)]
#[test]
fn variable_sans_dossier_meme_registre_non_lu() {
    let j = crate::essais::Jetable::nouveau("chaine-dev-sans-dossier-registre");
    let registre = j.join("registry");
    std::fs::create_dir_all(j.join("ailleurs")).unwrap();
    std::fs::create_dir_all(&registre).unwrap();
    std::os::unix::fs::symlink(j.join("ailleurs"), registre.join("cache")).unwrap();
    let mut r = projets::chercher(&[], &[], Some(&registre));
    r.nommes = true;
    assert!(
        r.non_lus.iter().any(|(_, n)| matches!(n, NonLu::Lien)),
        "{:?}",
        r.non_lus
    );
    let attendu = "VANGUARD_DOSSIERS_DE_PROJETS posée sans dossier : aucun dossier de projets n'est cherché";
    let c = juger(&r, &mut |_| unreachable!("aucun paquet"));
    assert!(!c[0].verifie && c[0].message.contains(attendu), "{}", c[0].message);
    let mut r = projets::chercher(&[], &[PathBuf::from("relatif-invente")], Some(&registre));
    r.nommes = true;
    let c = juger(&r, &mut |_| unreachable!("aucun paquet"));
    assert!(
        !c[0].verifie && !c[0].message.contains(attendu) && c[0].message.contains("pas un chemin complet"),
        "{}",
        c[0].message
    );
}

/// Relecture de FM-4 (passe 7, recherche-textes-03) : l'en-tête des dossiers est borné (`EN_TETE_MAX`) : cinq dossiers
/// et cinq dossiers par défaut absents de 120 caractères ne font plus couper les réserves courtes par `PHRASE_MAX`.
#[test]
fn en_tete_borne_garde_les_reserves_courtes() {
    let long = |i: usize| PathBuf::from(format!("/maison/inventee/{}{i}", "d".repeat(102)));
    assert_eq!(chemin(&long(0)).chars().count(), 120);
    let mut r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    r.dossiers = (0..5).map(long).collect();
    r.absents = (5..10).map(long).collect();
    r.fichiers[0].1.discordants = 1;
    r.fichiers[0].1.options_ecartees = 1;
    r.trop_profonds = 2;
    r.liens = 3;
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    let m = &c[0].message;
    assert!(!c[0].verifie);
    assert!(
        m.contains("(verrou retouché ?)")
            && m.contains("2 dossiers à plus de")
            && m.contains("3 liens symboliques non suivis"),
        "{m}"
    );
}

/// Relecture de FM-4 (passe 6, recherche-03) : la liste des dossiers nommés absents, longue, vient après les réserves
/// courtes, et n'est pas répétée en tête : `PHRASE_MAX` ne coupe plus « verrou retouché ».
#[test]
fn absents_nommes_apres_les_reserves_courtes() {
    let long = |i: usize| PathBuf::from(format!("/maison/inventee/{}{i}", "d".repeat(400)));
    let mut r = recherche(vec![(
        "/p/package-lock.json",
        vec![paquet(Ecosysteme::Npm, "a-inventee", Some("1.0.0"))],
    )]);
    r.dossiers = (0..5).map(long).collect();
    r.absents = (5..10).map(long).collect();
    r.nommes = true;
    r.fichiers[0].1.discordants = 1;
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    let m = &c[0].message;
    assert!(!c[0].verifie);
    assert!(
        m.contains("VANGUARD_DOSSIERS_DE_PROJETS nomme des dossiers absents ou qui n'en sont pas : 5")
            && m.contains("(verrou retouché ?)"),
        "{m}"
    );
    // Aucun n'existe : la liste n'est dite qu'une fois, dans la réserve.
    r.dossiers.clear();
    let c = juger(&r, &mut |_| Source::Lue(Base::default()));
    let m = &c[0].message;
    assert_eq!(m.matches(&chemin(&long(5))).count(), 1, "{m}");
    assert!(m.contains("(verrou retouché ?)"), "{m}");
}

/// Relecture de FM-4 (passe 6, recherche-04) : les dossiers par défaut absents sont nommés même quand d'autres
/// existent ; sains, sans réserve.
#[test]
fn dossiers_par_defaut_absents_nommes() {
    let mut r = recherche(vec![]);
    r.absents = vec![
        PathBuf::from("/maison/inventee/src"),
        PathBuf::from("/maison/inventee/dev"),
    ];
    let c = juger(&r, &mut |_| unreachable!());
    assert!(c[0].verifie && c[0].probleme.is_none(), "{}", c[0].message);
    assert!(
        c[0].message
            .ends_with("dans : /maison/inventee/Projects ; absents : /maison/inventee/src, /maison/inventee/dev."),
        "{}",
        c[0].message
    );
    let en = crate::langue::en_anglais(|| juger(&r, &mut |_| unreachable!()));
    assert!(
        en[0]
            .message
            .ends_with("in: /maison/inventee/Projects; missing: /maison/inventee/src, /maison/inventee/dev."),
        "{}",
        en[0].message
    );
}

/// Deux bibliothèques d'un `Cargo.lock` : « a-inventee » à `version_a` (critique si sa version est touchée : sa CVE est
/// au catalogue KEV) et « b-inventee » 1.0.0 (moyenne), jugées par `juger_failles` avec un catalogue KEV LU sous la
/// réserve « copie pas rafraîchie ». Les constats portent le nom de la règle, comme au bilan. La surveillance horaire
/// (`reseau::surveillance`) les passe d'heure en heure.
pub(crate) fn failles_sous_reserve_kev(version_a: &str) -> Vec<Constat> {
    let r = recherche(vec![(
        "/p/Cargo.lock",
        vec![
            paquet(Ecosysteme::Crates, "a-inventee", Some(version_a)),
            paquet(Ecosysteme::Crates, "b-inventee", Some("1.0.0")),
        ],
    )]);
    let fiches = base_failles(vec![
        faille("RUSTSEC-2026-0030", "a-inventee", "0", "2.0.0", &["CVE-2026-3001"]),
        faille("RUSTSEC-2026-0031", "b-inventee", "0", "2.0.0", &["CVE-2026-3002"]),
    ]);
    juger_failles(&r, || Source::Lue(fiches), &mut |_| {
        (
            Ok((
                HashSet::from(["CVE-2026-3001".to_string()]),
                vec![
                    "copie du catalogue vieille de 3 jours (pas rafraîchie) : les derniers ajouts peuvent manquer"
                        .into(),
                ],
            )),
            Ok(Classement::default()),
        )
    })
    .into_iter()
    .map(|c| Constat {
        regle: "COM-CHN-002",
        ..c
    })
    .collect()
}

/// Note NOTE-1, finition de la passe 4 : un catalogue KEV LU sous réserve (copie pas rafraîchie) a jugé les
/// critiques : la bibliothèque au catalogue reste critique, la réserve est `partielle` (pas `partielle-critiques`),
/// et rien ne dit « critiques pas jugées », critique présente ou corrigée.
#[test]
fn kev_sous_reserve_critiques_jugees() {
    let c = failles_sous_reserve_kev("1.0.0");
    assert_eq!(c[0].probleme, Some(Niveau::Critique), "{}", c[0].message);
    let reserve = c.last().unwrap();
    assert_eq!(reserve.objet.texte(), Some("reserve:partielle"), "{}", reserve.message);
    assert!(reserve.message.contains("catalogue KEV : copie"), "{}", reserve.message);
    assert!(!c.iter().any(critiques_pas_jugees));
    // Corrigée : la moyenne seule, le catalogue toujours lu sous réserve.
    let c = failles_sous_reserve_kev("2.0.0");
    assert_eq!(critiques(&c), 0);
    assert_eq!(c.last().unwrap().objet.texte(), Some("reserve:partielle"));
    assert!(!c.iter().any(critiques_pas_jugees));
}

/// Note NOTE-1, finition de la passe 4 : aucune bibliothèque lue, seulement des réserves de la recherche (un lien,
/// une recherche coupée) : `reserve:recherche`. Pas de note des projets (comme une réserve totale), mais pas de
/// « critiques pas jugées » : la surveillance horaire ne garde pas pour toujours une critique corrigée.
#[test]
fn recherche_seule_sans_bibliotheque() {
    let mut r = recherche(Vec::new());
    r.liens = 1;
    r.coupee = Some(Coupure::Duree);
    let c = juger_failles(&r, || unreachable!("aucun Cargo.lock lu"), &mut |_| unreachable!());
    assert_eq!(c.len(), 1);
    let c = Constat {
        regle: "COM-CHN-002",
        ..c[0].clone()
    };
    assert!(!c.verifie, "{}", c.message);
    assert_eq!(c.objet.texte(), Some("reserve:recherche"), "{}", c.message);
    assert!(!reserve_partielle(&c));
    assert!(!critiques_pas_jugees(&c));
    let a = crate::machine::Audit {
        systeme: "Linux",
        rendus_normal: crate::machine::RendusNormal::default(),
        score: 100,
        constats: vec![c],
    };
    assert_eq!(a.note_projets(), None);
}

/// Note NOTE-1, finition de la passe 4 (Q3) : une bibliothèque touchée par une fiche et non comparée à une autre a été
/// jugée (son alerte le dit) : elle reste parmi les « jugées », la réserve est partielle.
#[test]
fn touchee_et_non_comparee_reste_jugee() {
    let r = recherche(vec![(
        "/p/Cargo.lock",
        vec![paquet(Ecosysteme::Crates, "c-inventee", Some("1.0.0"))],
    )]);
    let fiches = base_failles(vec![
        faille("RUSTSEC-2026-0040", "c-inventee", "0", "2.0.0", &["CVE-2026-4001"]),
        faille("RUSTSEC-2026-0041", "c-inventee", "pas-une-version", "2.0.0", &[]),
    ]);
    let c = juger_failles(&r, || Source::Lue(fiches), &mut |_| {
        (Ok((HashSet::new(), Vec::new())), Ok(Classement::default()))
    });
    assert_eq!(c.len(), 2);
    assert_eq!(c[0].probleme, Some(Niveau::Moyen), "{}", c[0].message);
    let reserve = &c[1];
    assert_eq!(reserve.objet.texte(), Some("reserve:partielle"), "{}", reserve.message);
    assert!(
        reserve.message.contains("(1 bibliothèques Rust jugées"),
        "{}",
        reserve.message
    );
    assert!(
        reserve
            .message
            .contains("1 versions non comparées à leurs fiches : c-inventee 1.0.0"),
        "{}",
        reserve.message
    );
}
