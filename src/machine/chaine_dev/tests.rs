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
            .map(|(f, paquets)| (PathBuf::from(f), Lu { paquets, ecartes: 0 }))
            .collect(),
        ..Recherche::default()
    }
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
            touche: ToucheOsv {
                ecosysteme: eco.nom_osv().into(),
                nom: nom.into(),
                plages,
                versions: versions.iter().map(|v| (*v).to_string()).collect(),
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

/// La version dans `versions` : critique ; hors de la liste et sans plage comparable, ou non fixée : à vérifier.
#[test]
fn versions_listees_ou_a_verifier() {
    let source = |eco| Source::Lue(base_mal(eco, "MAL-2026-2", "piege-py", &["1.0"]));
    let c = juger(
        &recherche(vec![(
            "/p/requirements.txt",
            vec![paquet(Ecosysteme::PyPI, "Piege.Py", Some("1.0"))],
        )]),
        &mut { source },
    );
    assert_eq!(critiques(&c), 1);
    for version in [Some("2.0"), None] {
        let c = juger(
            &recherche(vec![(
                "/p/requirements.txt",
                vec![paquet(Ecosysteme::PyPI, "piege_py", version)],
            )]),
            &mut { source },
        );
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].probleme, Some(Niveau::Eleve), "{}", c[0].message);
        assert!(c[0].message.contains("à vérifier"));
    }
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
