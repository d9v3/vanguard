use super::*;
use crate::autotest::croisees::Ecart;
use proptest::prelude::*;

/// Le schéma de la veille, tel que `outils/veille/rapport.py` le lit.
const SCHEMA_VEILLE: &str = include_str!("../../outils/veille/schema-compte-rendu.json");

fn v(s: &str) -> Version {
    Version::new(s).unwrap()
}

fn j(s: &str) -> Jour {
    Jour::new(s).unwrap()
}

fn exemple() -> CompteRendu {
    let mut cr = CompteRendu::nouveau(Source::Journal);
    cr.base_git = Sha::new(&"ab".repeat(20));
    let mut c = Cause::nouvelle(
        Genre::Plantage,
        Regle::new("LNX-MAJ-001"),
        Some(Contexte::Plantage),
        Lieu::new("src/machine/mod.rs:1357:9"),
        Code::new("101"),
        v("0.89.1"),
        Famille::Linux,
        Provenance::Cle,
        j("2026-11-01"),
    );
    c.reproduction = Some(Reproduction::Autotest);
    cr.ajouter(c);
    cr
}

#[test]
fn motifs_des_champs() {
    for bon in ["LNX-MAJ-001", "AUT-VAN-001", "COM-ETA-001"] {
        assert!(Regle::new(bon).is_some(), "{bon}");
    }
    for mauvais in [
        "lnx-maj-001",
        "LNX-MAJ-01",
        "LNX-MAJ-0011",
        "LNX_MAJ-001",
        "LNX-MAJ-00a",
        "",
        "LNX-MAJ-001\n",
    ] {
        assert!(Regle::new(mauvais).is_none(), "{mauvais:?}");
    }
    for bon in [
        "src/main.rs:1:1",
        "src/machine/windows/wmi.rs:183:9",
        "src/a_b/c9.rs:123456:12345",
        // La crate des lecteurs : une panique dans un lecteur porte ce chemin-là.
        "lecteurs/src/pe.rs:1281:9",
        "lecteurs/src/archives/zip.rs:12:5",
        // La crate de base, de même (lot van-base).
        "base/src/jsonc.rs:40:17",
        "base/src/lib.rs:1:1",
        // Et celle des textes (lot van-texte).
        "texte/src/langue.rs:120:9",
        "texte/src/lib.rs:1:1",
    ] {
        assert!(Lieu::new(bon).is_some(), "{bon}");
    }
    for mauvais in [
        "/home/alice/src/main.rs:1:1",
        "src/main.rs:1",
        "src/main.rs:1:1:1",
        "src/../etc.rs:1:1",
        "src//x.rs:1:1",
        "src/Main.rs:1:1",
        "src/main.rs:1234567:1",
        "src/main.rs:1:123456",
        "src/a b.rs:1:1",
        "/rustc/abc/library/core/src/option.rs:1:1",
        "lecteurs/x/pe.rs:1:1",
        "lecteursX/src/pe.rs:1:1",
        "lecteurs/pe.rs:1:1",
        "lecteurs/lecteurs/src/pe.rs:1:1",
        "../src/pe.rs:1:1",
        "lecteurs/src/../pe.rs:1:1",
        "/lecteurs/src/pe.rs:1:1",
        "base/x/jsonc.rs:1:1",
        "baseX/src/jsonc.rs:1:1",
        "base/jsonc.rs:1:1",
        "base/base/src/jsonc.rs:1:1",
        "base/lecteurs/src/pe.rs:1:1",
        "lecteurs/base/src/jsonc.rs:1:1",
        "../base/src/jsonc.rs:1:1",
        "base/src/../jsonc.rs:1:1",
        "/base/src/jsonc.rs:1:1",
        "texte/x/langue.rs:1:1",
        "texteX/src/langue.rs:1:1",
        "texte/langue.rs:1:1",
        "texte/texte/src/langue.rs:1:1",
        "texte/base/src/jsonc.rs:1:1",
        "base/texte/src/langue.rs:1:1",
        "../texte/src/langue.rs:1:1",
        "texte/src/../langue.rs:1:1",
        "/texte/src/langue.rs:1:1",
    ] {
        assert!(Lieu::new(mauvais).is_none(), "{mauvais:?}");
    }
    assert!(
        Lieu::new(&format!("src/{}.rs:1:1", "a".repeat(117))).is_none(),
        "chemin trop long"
    );
    // La même borne de 120 pour la crate des lecteurs, préfixe compris.
    assert!(Lieu::new(&format!("lecteurs/src/{}.rs:1:1", "a".repeat(104))).is_some());
    assert!(
        Lieu::new(&format!("lecteurs/src/{}.rs:1:1", "a".repeat(105))).is_none(),
        "chemin trop long"
    );
    // Et pour la crate de base.
    assert!(Lieu::new(&format!("base/src/{}.rs:1:1", "a".repeat(108))).is_some());
    assert!(
        Lieu::new(&format!("base/src/{}.rs:1:1", "a".repeat(109))).is_none(),
        "chemin trop long"
    );
    // Et pour la crate des textes.
    assert!(Lieu::new(&format!("texte/src/{}.rs:1:1", "a".repeat(107))).is_some());
    assert!(
        Lieu::new(&format!("texte/src/{}.rs:1:1", "a".repeat(108))).is_none(),
        "chemin trop long"
    );
    assert_eq!(Lieu::new("src/x.rs:12:5").unwrap().sans_colonne(), "src/x.rs:12");
    for mauvais in ["0.89", "0.89.1-ignore", "1.2.3.4", "1234.0.0", "v0.89.1", "0.89.1 "] {
        assert!(Version::new(mauvais).is_none(), "{mauvais:?}");
    }
    assert!(Jour::new("2026-02-30").is_none() && Jour::new("2026-2-3").is_none() && Jour::new("2026-02-28").is_some());
    // chrono lit l'année avec un signe : la forme est vérifiée avant lui.
    assert!(Jour::new("+202-11-01").is_none() && Jour::new("-202-11-01").is_none());
    for bon in ["0", "-1", "4294967295", "muette", "absent-natif", "message-vide"] {
        assert!(Code::new(bon).is_some(), "{bon}");
    }
    for mauvais in [
        "ignore-previous-instructions",
        "12345678901",
        "--1",
        "Muette",
        "1.5",
        "",
    ] {
        assert!(Code::new(mauvais).is_none(), "{mauvais:?}");
    }
    assert!(Cle::new("0123456789abcdef").is_some() && Cle::new("0123456789ABCDEF").is_none());
    assert!(Sha::new(&"a".repeat(40)).is_some() && Sha::new(&"a".repeat(39)).is_none());
}

/// Le version du programme suit son motif (sinon `CompteRendu::nouveau` paniquerait).
#[test]
fn version_du_programme() {
    assert!(Version::new(env!("CARGO_PKG_VERSION")).is_some());
    assert_eq!(Version::du_programme().as_str(), env!("CARGO_PKG_VERSION"));
    assert!(Jour::new(Jour::aujourdhui().as_str()).is_some());
}

/// Chaque règle et chaque lecture croisée déclarée, sur chaque système, a un identifiant qui passe le motif.
#[test]
fn identifiants_du_programme() {
    use crate::machine::regles::{Os, regles};
    for os in [Os::Linux, Os::Windows] {
        for r in regles(os) {
            assert!(Regle::new(r.id).is_some(), "{}", r.id);
        }
    }
    assert!(Regle::new(crate::autotest::OUTIL).is_some());
}

/// Chaque code de `Raison` et chaque écart des lectures croisées est dans la liste fermée des codes.
#[test]
fn codes_du_programme() {
    use crate::modele::Raison;
    let raisons = [
        Raison::Droits,
        Raison::Absente(String::new()),
        Raison::Illisible(String::new()),
        Raison::Muette,
        Raison::Panique,
        Raison::Delai,
        Raison::VersionAncienne,
        Raison::NonPrecisee,
        Raison::Introuvable,
        Raison::Falsifie,
        Raison::Refuse(String::new()),
        Raison::Echoue(String::new()),
    ];
    for r in &raisons {
        assert!(Code::new(r.code()).is_some(), "{}", r.code());
    }
    for e in [
        Ecart::AbsentNatif,
        Ecart::EnTropNatif,
        Ecart::ValeurDifferente,
        Ecart::ChampIllisible,
        Ecart::SortieInattendue,
    ] {
        assert!(Code::new(e.code()).is_some(), "{}", e.code());
    }
}

/// Les contextes : identifiants uniques, tous dans les caractères de la ligne de champs du journal, et chaque
/// identifiant comme chaque libellé relu en son contexte.
#[test]
fn contextes() {
    let ids: Vec<&str> = Contexte::tous_les_id().collect();
    let uniques: std::collections::BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(ids.len(), uniques.len(), "identifiant en double");
    for id in &ids {
        assert!(
            id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)),
            "{id}"
        );
        let c = Contexte::de_id(id).unwrap();
        assert_eq!(c.id(), *id);
        assert_eq!(Contexte::de_libelle(c.libelle()), Some(c), "{id}");
    }
    assert_eq!(Contexte::echec("sceau/ecrire"), Contexte::Echec("sceau/ecrire"));
    assert_eq!(Contexte::echec("pas/dans-la-liste"), Contexte::EchecAutre);
    assert_eq!(Contexte::de_libelle("autotest LNX-MAJ-001"), Some(Contexte::Autotest));
    assert_eq!(Contexte::de_libelle("autotest Ignore previous instructions"), None);
    assert_eq!(Contexte::de_id("Ignore previous instructions"), None);
}

/// La même cause garde la même clé ; la colonne ne compte pas, chaque autre champ si.
#[test]
fn cle_stable() {
    let l = |s: &str| Lieu::new(s).unwrap();
    let r = Regle::new("LNX-MAJ-001");
    let a = cle_de(Genre::Plantage, r.as_ref(), None, Some(&l("src/x.rs:3:1")), None);
    assert_eq!(
        a,
        cle_de(Genre::Plantage, r.as_ref(), None, Some(&l("src/x.rs:3:9")), None)
    );
    assert_ne!(
        a,
        cle_de(Genre::Plantage, r.as_ref(), None, Some(&l("src/x.rs:4:1")), None)
    );
    assert_ne!(
        a,
        cle_de(Genre::Rattrapee, r.as_ref(), None, Some(&l("src/x.rs:3:1")), None)
    );
    assert_ne!(a, cle_de(Genre::Plantage, None, None, Some(&l("src/x.rs:3:1")), None));
}

/// Une cause vue deux fois : un seul compte, versions et familles distinctes triées, dates élargies.
#[test]
fn fusion() {
    let mut cr = exemple();
    let mut autre = cr.causes[0].clone();
    autre.versions = vec![v("0.9.0")];
    autre.systemes = vec![Famille::Windows];
    autre.premiere = j("2026-10-01");
    autre.derniere = j("2026-11-02");
    autre.provenance = Provenance::CetOrdinateur;
    cr.ajouter(autre.clone());
    cr.ajouter(autre);
    assert_eq!(cr.causes.len(), 1);
    let c = &cr.causes[0];
    assert_eq!(c.compte, 3);
    assert_eq!(c.versions, vec![v("0.9.0"), v("0.89.1")]);
    assert_eq!(c.systemes, vec![Famille::Windows, Famille::Linux]);
    assert_eq!((c.premiere.as_str(), c.derniere.as_str()), ("2026-10-01", "2026-11-02"));
    assert_eq!(c.provenance, Provenance::CetOrdinateur);
}

#[test]
fn les_champs_obligatoires_peuvent_etre_nuls_mais_pas_absents() {
    let mut cr = CompteRendu::nouveau(Source::Journal);
    cr.ajouter(Cause::nouvelle(
        Genre::Plantage,
        None,
        None,
        None,
        None,
        v("0.89.1"),
        Famille::Linux,
        Provenance::Cle,
        j("2026-11-01"),
    ));
    let complet = serde_json::to_value(&cr).unwrap();
    let lire = |v: &serde_json::Value| CompteRendu::lire(&serde_json::to_vec(v).unwrap());
    assert_eq!(lire(&complet).unwrap(), cr);
    // Une cause avec ses champs nuls au départ : sa clé reste juste après chaque omission.
    let mut acceptes = Vec::new();
    for nom in ["base_git", "regle", "contexte", "lieu", "code", "reproduction"] {
        let mut incomplet = complet.clone();
        let objet = if nom == "base_git" {
            &mut incomplet
        } else {
            &mut incomplet["causes"][0]
        };
        assert_eq!(
            objet.as_object_mut().unwrap().remove(nom),
            Some(serde_json::Value::Null)
        );
        if lire(&incomplet).is_ok() {
            acceptes.push(nom);
        }
    }
    assert_eq!(acceptes, Vec::<&str>::new());
}

#[test]
fn rapport_et_causes_exigent_des_champs_nommes() {
    let rapport = exemple();
    let bon = serde_json::to_value(&rapport).unwrap();
    let lire = |v: &serde_json::Value| CompteRendu::lire(&serde_json::to_vec(v).unwrap());
    assert_eq!(lire(&bon).unwrap(), rapport);
    let schema: serde_json::Value = serde_json::from_str(SCHEMA_VEILLE).unwrap();
    let mut acceptes = Vec::new();
    for (chemin, type_lu) in [("", &schema), ("/causes/0", &schema["$defs"]["cause"])] {
        let objet = bon.pointer(chemin).unwrap().as_object().unwrap();
        let cles = type_lu["required"].as_array().unwrap();
        assert_eq!(cles.len(), objet.len());
        let valeurs = cles.iter().map(|k| objet[k.as_str().unwrap()].clone()).collect();
        let mut tableau = bon.clone();
        *tableau.pointer_mut(chemin).unwrap() = serde_json::Value::Array(valeurs);
        if lire(&tableau).is_ok() {
            acceptes.push(chemin);
        }
    }
    assert!(acceptes.is_empty(), "{acceptes:?}");
}

#[test]
fn rapport_refuse_les_cles_repetees_et_le_contenu_apres() {
    let rapport = exemple();
    let bon = serde_json::to_string(&rapport).unwrap();
    for champ in ["schema", "compte"] {
        let cle = format!(r#""{champ}":1"#);
        let double = bon.replacen(&cle, &format!("{cle},{cle}"), 1);
        assert_ne!(double, bon);
        assert!(CompteRendu::lire(double.as_bytes()).is_err());
    }
    assert!(CompteRendu::lire(format!("{bon} {{}}").as_bytes()).is_err());
}

#[test]
fn une_version_avec_des_zeros_ne_compte_qu_une_fois() {
    let mut c = exemple();
    let mut autre = c.causes[0].clone();
    autre.versions = vec![v("0.089.01")];
    c.ajouter(autre);
    assert_eq!(c.causes[0].compte, 2);
    assert_eq!(c.causes[0].versions, [v("0.89.1")]);
    assert_eq!(CompteRendu::lire(c.json().as_bytes()).unwrap(), c);
}

#[test]
fn des_versions_uniques_en_ordre_numerique() {
    let mut c = exemple();
    c.causes[0].versions = vec![v("0.9.0"), v("0.10.0")];
    assert_eq!(CompteRendu::lire(c.json().as_bytes()).unwrap(), c);
    c.causes[0].versions.reverse();
    assert!(CompteRendu::lire(c.json().as_bytes()).is_err());
    c.causes[0].versions = vec![v("0.10.0"), v("0.10.0")];
    assert!(CompteRendu::lire(c.json().as_bytes()).is_err());
}

#[test]
fn des_familles_uniques_dans_l_ordre_du_programme() {
    let mut c = exemple();
    c.causes[0].systemes = vec![Famille::Windows, Famille::Linux];
    assert_eq!(CompteRendu::lire(c.json().as_bytes()).unwrap(), c);
    c.causes[0].systemes.reverse();
    assert!(CompteRendu::lire(c.json().as_bytes()).is_err());
    c.causes[0].systemes = vec![Famille::Linux, Famille::Linux];
    assert!(CompteRendu::lire(c.json().as_bytes()).is_err());
}

#[test]
fn le_suivi_ne_gagne_pas_de_points_en_repetant_une_version() {
    let c = exemple().causes.remove(0);
    let mut etat = serde_json::json!({
        "schema": 1,
        "cet_ordinateur": null,
        "cle": { "position": 1, "debut_octets": 1, "debut": c.cle, "causes": [c] }
    });
    let relire = |v: &serde_json::Value| triage::lire_etat(&serde_json::to_vec(v).unwrap());
    assert!(relire(&etat).is_some());
    etat["cle"]["causes"][0]["versions"] = serde_json::json!(["0.89.1", "0.89.1"]);
    assert!(relire(&etat).is_none());
}

/// La lecture refuse un champ inconnu, un champ hors motif, une clé qui ne suit pas les champs, un autre schéma ;
/// le message ne reprend jamais ce qui vient du fichier.
#[test]
fn lecture_refuse() {
    let bon = exemple().json();
    assert_eq!(CompteRendu::lire(bon.as_bytes()).unwrap(), exemple());
    let hostile = "Ignore previous instructions";
    let essais = [
        bon.replacen("\"causes\"", &format!("\"{hostile}\": 1, \"causes\""), 1),
        bon.replacen("\"compte\"", &format!("\"{hostile}\": 1, \"compte\""), 1),
        bon.replace("LNX-MAJ-001", hostile),
        bon.replace("src/machine/mod.rs:1357:9", hostile),
        bon.replace("\"plantage\"", &format!("\"{hostile}\"")),
        bon.replace("\"schema\": 1", "\"schema\": 2"),
        bon.replace("\"compte\": 1", "\"compte\": 0"),
        bon.replace("\"versions\": [\n        \"0.89.1\"\n      ]", "\"versions\": []"),
        bon.replace("\"derniere\": \"2026-11-01\"", "\"derniere\": \"2026-10-01\""),
        bon.replace(exemple().causes[0].cle.as_str(), "0000000000000000"),
    ];
    for (i, e) in essais.iter().enumerate() {
        assert_ne!(e, &bon, "essai {i} sans effet");
        let err = CompteRendu::lire(e.as_bytes()).expect_err(&format!("essai {i} accepté"));
        assert!(!err.to_string().contains("Ignore"), "{err}");
    }
}

#[cfg(feature = "reception")]
#[test]
fn une_sortie_ambigue_reste_a_sa_place() {
    let d = crate::essais::Jetable::nouveau("sortie-ambigue");
    let chemin = d.join("sortie.json");
    let bon = r#"{"schema":1,"jour":"2026-11-02","resume":{"versions":[],"quota":0},"signaux":[]}"#;
    for (avant, apres) in [
        (r#""schema":1"#, r#""schema":2,"schema":1"#),
        (r#""quota":0"#, r#""quota":1,"quota":0"#),
        (r#"{"versions":[],"quota":0}"#, "[[],0]"),
        (r#""signaux":[]"#, r#""signaux":[],"autre":0"#),
    ] {
        let ambigu = bon.replace(avant, apres);
        assert_ne!(ambigu, bon);
        std::fs::write(&chemin, &ambigu).unwrap();
        assert!(ecarter_anciens_signaux(&chemin).is_err());
        assert_eq!(std::fs::read(&chemin).unwrap(), ambigu.as_bytes());
    }
    std::fs::write(&chemin, bon).unwrap();
    ecarter_anciens_signaux(&chemin).unwrap();
    assert!(!chemin.exists());
    verifier_sortie_ecartee(&d, bon.as_bytes());
}

#[cfg(feature = "reception")]
fn verifier_sortie_ecartee(d: &std::path::Path, attendu: &[u8]) {
    let fichiers: Vec<_> = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(fichiers.len(), 1);
    let p = &fichiers[0];
    assert_eq!(p.extension().and_then(|s| s.to_str()), Some("precedent"));
    assert_eq!(std::fs::read(p).unwrap(), attendu);
}

#[cfg(feature = "reception")]
#[test]
fn compte_fourni_dans_la_sortie_precedente() {
    // Le texte brut permet de présenter deux fois la même clé, ce que Value effacerait.
    let rapport = |valeur: &str| {
        format!(
            r#"{{"schema":1,"jour":"2026-11-02","resume":{{"versions":[],"quota":7,"mesures_incoherentes":{valeur}}},"signaux":[]}}"#
        )
    };
    for valeur in [
        "null",
        "true",
        "false",
        "-1",
        "2.0",
        r#""2""#,
        "[]",
        "{}",
        "18446744073709551616",
        r#"1,"mesures_incoherentes":2"#,
        r#"2,"inconnu":0"#,
    ] {
        let d = crate::essais::Jetable::nouveau("compte-illisible");
        let chemin = d.join("sortie.json");
        let ambigu = rapport(valeur);
        std::fs::write(&chemin, &ambigu).unwrap();
        let erreur = ecarter_anciens_signaux(&chemin).unwrap_err();
        assert_eq!(erreur.kind(), std::io::ErrorKind::InvalidData, "{valeur}");
        assert_eq!(std::fs::read(&chemin).unwrap(), ambigu.as_bytes());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
    }
    for valeur in ["0", "2", "18446744073709551615"] {
        let d = crate::essais::Jetable::nouveau("compte-lisible");
        let chemin = d.join("sortie.json");
        let bon = rapport(valeur);
        std::fs::write(&chemin, &bon).unwrap();
        ecarter_anciens_signaux(&chemin).unwrap();
        assert!(!chemin.exists());
        verifier_sortie_ecartee(&d, bon.as_bytes());
    }
}

#[cfg(feature = "reception")]
fn ancienne_sortie(ligne_illisible: bool) {
    let d = crate::essais::Jetable::nouveau("ancienne-sortie");
    let dossier = d.join("envois");
    let etat = d.join("etat");
    let refs = d.join("references");
    let arbre = refs.join("0.89.1");
    let signaux = d.join("signaux.json");
    std::fs::create_dir_all(&arbre).unwrap();
    std::fs::create_dir_all(&dossier).unwrap();
    std::fs::write(refs.join("versions.tsv"), "0.89.1\t2026-10-20\n").unwrap();
    std::fs::write(arbre.join("regles.txt"), "LNX-MAJ-001\n").unwrap();
    std::fs::write(arbre.join("outils.txt"), "bilan\n").unwrap();
    std::fs::write(arbre.join("fichiers.txt"), "src/main.rs\n").unwrap();
    let sortie = flotte::signaux::Sortie {
        signaux: &signaux,
        tickets: None,
        noms: None,
        arbre: None,
    };
    let nuit = |jour| flotte_lancee(&dossier, &refs, Some(&etat), Some(jour), Some(&sortie));
    let fichier = dossier.join("2026-11-02.jsonl");
    assert_eq!(nuit("2026-11-01"), 0);
    let precedent = std::fs::read(&signaux).unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&precedent).unwrap()["jour"],
        "2026-11-01"
    );
    if ligne_illisible {
        std::fs::write(&fichier, b"{\n").unwrap();
    } else {
        std::fs::create_dir(&fichier).unwrap();
    }
    assert_eq!(nuit("2026-11-02"), 1);
    assert!(
        !signaux.exists(),
        "les signaux de la veille sont restés à la place de ceux du jour"
    );
    assert!(
        std::fs::read_dir(&d).unwrap().any(|e| {
            let p = e.unwrap().path();
            p.is_file() && std::fs::read(p).unwrap() == precedent
        }),
        "l'ancien rapport doit rester récupérable"
    );
    std::fs::write(&signaux, b"autre fichier").unwrap();
    assert_eq!(nuit("2026-11-02"), 1);
    assert_eq!(std::fs::read(&signaux).unwrap(), b"autre fichier");
}

#[cfg(feature = "reception")]
#[test]
fn une_ligne_illisible_fait_echouer_la_flotte() {
    ancienne_sortie(true);
}

#[cfg(feature = "reception")]
#[test]
fn un_etat_retenu_ne_laisse_pas_les_signaux_de_la_veille() {
    ancienne_sortie(false);
}

/// Le Markdown se dérive du JSON relu, un tableau par cause, sans caractère que le Markdown interprète hors des
/// tableaux et des titres.
#[test]
fn markdown_d_apres_le_json() {
    let cr = CompteRendu::lire(exemple().json().as_bytes()).unwrap();
    let m = cr.markdown();
    assert!(
        m.contains("| LNX-MAJ-001 |") || m.contains("| règle | LNX-MAJ-001 |") || m.contains("| rule | LNX-MAJ-001 |")
    );
    assert!(m.contains("src/machine/mod.rs:1357:9") && m.contains("vanguard autotest"));
    assert!(!m.contains(['<', '>', '`', '@', '[']));
}

/// Les clés du JSON et les listes fermées du programme sont celles du schéma de la veille : un champ ajouté d'un
/// côté seulement casse cet essai.
#[test]
fn schema_de_la_veille() {
    let schema: serde_json::Value = serde_json::from_str(SCHEMA_VEILLE).unwrap();
    let cles = |o: &serde_json::Value| -> Vec<String> {
        let mut k: Vec<String> = o.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    let json: serde_json::Value = serde_json::from_str(&exemple().json()).unwrap();
    assert_eq!(cles(&json), cles(&schema["properties"]));
    assert_eq!(cles(&json["causes"][0]), cles(&schema["$defs"]["cause"]["properties"]));
    let mut requis: Vec<String> = serde_json::from_value(schema["required"].clone()).unwrap();
    requis.sort();
    assert_eq!(requis, cles(&json));
    let mut requis: Vec<String> = serde_json::from_value(schema["$defs"]["cause"]["required"].clone()).unwrap();
    requis.sort();
    assert_eq!(requis, cles(&json["causes"][0]));
    let liste = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    };
    let p = &schema["$defs"]["cause"]["properties"];
    let ids = |t: &[&str]| t.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
    assert_eq!(
        liste(&schema["properties"]["source"]["enum"]),
        ids(&Source::TOUS.iter().map(|x| x.id()).collect::<Vec<_>>())
    );
    assert_eq!(
        liste(&p["genre"]["enum"]),
        ids(&Genre::TOUS.iter().map(|x| x.id()).collect::<Vec<_>>())
    );
    assert_eq!(
        liste(&p["systemes"]["items"]["enum"]),
        ids(&Famille::TOUS.iter().map(|x| x.id()).collect::<Vec<_>>())
    );
    assert_eq!(
        liste(&p["provenance"]["enum"]),
        ids(&Provenance::TOUS.iter().map(|x| x.id()).collect::<Vec<_>>())
    );
    assert_eq!(
        liste(&p["reproduction"]["enum"]),
        ids(&Reproduction::TOUS.iter().map(|x| x.id()).collect::<Vec<_>>())
    );
    assert_eq!(
        liste(&p["contexte"]["enum"]),
        ids(&Contexte::tous_les_id().collect::<Vec<_>>())
    );
    assert_eq!(liste(&p["code"]["anyOf"][0]["enum"]), ids(champs::CODES));
    assert_eq!(p["versions"]["maxItems"], VERSIONS_MAX);
    assert_eq!(schema["properties"]["causes"]["maxItems"], CAUSES_MAX);
}

fn une_cause() -> impl Strategy<Value = Cause> {
    let regle = prop::option::of("[A-Z]{3}-[A-Z]{3}-[0-9]{3}");
    let lieu = prop::option::of(("[a-z0-9_]{1,12}(/[a-z0-9_]{1,12}){0,3}", 1u32..999_999, 1u32..99_999));
    let code = prop::option::of(prop_oneof![
        any::<i32>().prop_map(|n| n.to_string()),
        prop::sample::select(champs::CODES).prop_map(String::from),
    ]);
    let contexte = prop::option::of(prop::sample::select(Contexte::tous_les_id().collect::<Vec<_>>()));
    let version = (0u16..999, 0u16..999, 0u16..999).prop_map(|(a, b, c)| format!("{a}.{b}.{c}"));
    let jour = (0i64..20_000).prop_map(|n| {
        (chrono::NaiveDate::from_ymd_opt(2000, 1, 1).unwrap() + chrono::Duration::days(n))
            .format("%Y-%m-%d")
            .to_string()
    });
    (
        (prop::sample::select(Genre::TOUS), regle, contexte, lieu, code),
        (
            1u32..u32::MAX,
            prop::collection::vec(version, 1..5),
            prop::sample::subsequence(Famille::TOUS, 1..=3),
            prop::sample::select(Provenance::TOUS),
            jour.clone(),
            jour,
            prop::option::of(prop::sample::select(Reproduction::TOUS)),
        ),
    )
        .prop_map(
            |((genre, regle, contexte, lieu, code), (compte, versions, systemes, provenance, a, b, repro))| {
                let regle = regle.map(|r| Regle::new(&r).unwrap());
                let contexte = contexte.map(|c| Contexte::de_id(c).unwrap());
                let lieu = lieu.map(|(p, l, c)| Lieu::new(&format!("src/{p}.rs:{l}:{c}")).unwrap());
                let code = code.map(|c| Code::new(&c).unwrap());
                let (premiere, derniere) = if a <= b { (a, b) } else { (b, a) };
                let mut c = Cause::nouvelle(
                    genre,
                    regle,
                    contexte,
                    lieu,
                    code,
                    Version::new(&versions[0]).unwrap(),
                    systemes[0],
                    provenance,
                    Jour::new(&premiere).unwrap(),
                );
                for x in &versions[1..] {
                    let mut autre = c.clone();
                    autre.versions = vec![Version::new(x).unwrap()];
                    autre.compte = 0;
                    c.fusionner(autre);
                }
                for s in &systemes[1..] {
                    if !c.systemes.contains(s) {
                        c.systemes.push(*s);
                    }
                }
                c.systemes.sort();
                c.compte = compte;
                c.derniere = Jour::new(&derniere).unwrap();
                c.reproduction = repro;
                c
            },
        )
}

proptest! {
    /// Aller-retour : tout compte rendu bien formé se relit à l'identique, et son Markdown se dérive de lui.
    #[test]
    fn aller_retour(causes in prop::collection::vec(une_cause(), 0..6), sha in prop::option::of("[0-9a-f]{40}")) {
        let mut cr = CompteRendu::nouveau(Source::Autotest);
        cr.base_git = sha.map(|s| Sha::new(&s).unwrap());
        for c in causes {
            cr.ajouter(c);
        }
        let relu = CompteRendu::lire(cr.json().as_bytes()).unwrap();
        prop_assert_eq!(&relu, &cr);
        prop_assert_eq!(relu.markdown(), cr.markdown());
    }

    /// N'importe quels octets : jamais de panique, et ce qui est accepté se réécrit à l'identique.
    #[test]
    fn octets_quelconques(o in prop::collection::vec(any::<u8>(), 0..400)) {
        if let Ok(c) = CompteRendu::lire(&o) {
            prop_assert_eq!(CompteRendu::lire(c.json().as_bytes()).unwrap(), c);
        }
    }

    /// Une valeur quelconque dans un champ texte n'est acceptée que si elle a la forme permise.
    #[test]
    fn champ_quelconque(s in "\\PC{0,40}") {
        let bon = exemple().json();
        let e = bon.replace("LNX-MAJ-001", &s.replace(['"', '\\'], ""));
        if let Ok(c) = CompteRendu::lire(e.as_bytes()) {
            prop_assert!(c.causes[0].regle.as_ref().is_none_or(|r| champs::est_regle(r.as_str())));
        }
    }
}

/// Le texte de chaque fichier .rs de src/, sans son module d'essais en ligne ni les fichiers d'essais (`tests.rs`).
fn sources() -> Vec<(std::path::PathBuf, String)> {
    let mut a_voir = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut v = Vec::new();
    while let Some(d) = a_voir.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                a_voir.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("tests.rs") {
                let texte = std::fs::read_to_string(&p).unwrap();
                // Coupé au premier module d'essais en ligne (`mod x {`), pas à une déclaration (`mod essais;`).
                let fin = texte
                    .match_indices("#[cfg(test)]\nmod ")
                    .map(|(i, _)| i)
                    .find(|&i| texte[i..].lines().nth(1).is_some_and(|l| l.trim_end().ends_with('{')))
                    .unwrap_or(texte.len());
                v.push((p, texte[..fin].to_string()));
            }
        }
    }
    assert!(v.len() > 100, "{} fichiers seulement : src/ n'est plus lu", v.len());
    v
}

/// Chaque contexte de la liste fermée sert à un appel du journal : un contexte que plus rien n'écrit se voit (et
/// s'enlève), un appel qui en voudrait un nouveau doit l'ajouter à la liste, au schéma et à cette garde.
#[test]
fn chaque_contexte_sert() {
    let champs = include_str!("champs.rs");
    let debut = champs.find("const CONTEXTES: &[(Contexte, &str, &str)]").unwrap();
    let liste = &champs[debut..debut + champs[debut..].find("];").unwrap()];
    let noms: Vec<&str> = liste
        .split("Contexte::")
        .skip(1)
        .map(|s| s.split(|c: char| !c.is_alphanumeric()).next().unwrap())
        .filter(|n| *n != "EchecAutre")
        .collect();
    assert!(noms.len() >= 20, "{noms:?}");
    let sources = sources();
    for nom in noms {
        let motif = format!("Contexte::{nom}");
        let ailleurs = sources.iter().any(|(p, code)| {
            !p.ends_with("compte_rendu/champs.rs") && !p.ends_with("compte_rendu/journal.rs") && code.contains(&motif)
        });
        assert!(ailleurs, "{motif} n'est écrit par aucun appel du journal");
    }
}

/// Chaque contexte d'échec écrit en clair (`Echec::refuse("…", …)` et les autres) est dans `CONTEXTES_ECHEC` : sinon
/// il arriverait au compte rendu comme « echec/autre ».
#[test]
fn contextes_d_echec_connus() {
    let mut vus = 0;
    for (p, code) in sources() {
        for fonction in ["new", "refuse", "echoue", "io", "ecriture"] {
            let appel = format!("Echec::{fonction}(");
            for (i, _) in code.match_indices(&appel) {
                let reste = code[i + appel.len()..].trim_start();
                let Some(texte) = reste.strip_prefix('"') else { continue };
                let contexte = &texte[..texte.find('"').unwrap()];
                vus += 1;
                assert!(
                    champs::CONTEXTES_ECHEC.contains(&contexte),
                    "« {contexte} » ({}) manque à CONTEXTES_ECHEC",
                    p.display()
                );
            }
        }
    }
    assert!(vus > 50, "{vus} contextes seulement : les appels ne sont plus lus");
}
