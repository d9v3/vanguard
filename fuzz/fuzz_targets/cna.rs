//! La liste des CNA du programme CVE (CNAsList.json, téléchargée) : le lecteur pur de src/protection/cna.rs, sur des
//! octets quelconques. Jamais de panique ; ce qui est gardé est dans ses bornes et de forme stricte (nom sur une ligne
//! sans piège, courriel et adresse https relus tels quels par leur propre contrôle) ; la correspondance avec un
//! éditeur ne rend jamais plus de `CANDIDATS_MAX` entrées, toutes égales en mots entiers. Module pur, inclus sans cale.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/protection/cna.rs"]
mod cna;

/// Un texte gardé de la liste : une ligne, sans blanc au bord ni double, chaque caractère sûr ou « � ».
fn ligne_sure(s: &str) {
    assert!(!s.starts_with(' ') && !s.ends_with(' ') && !s.contains("  "), "{s:?}");
    assert!(
        s.chars().all(|c| c == ' ' || c == '\u{fffd}' || cna::caractere_sur(c)),
        "{s:?}"
    );
    assert!(!s.chars().any(char::is_control), "{s:?}");
}

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let Some(liste) = cna::lire(octets) else {
        return;
    };
    let total = (liste.cnas.len() as u64).saturating_add(liste.ecartees);
    assert!(total <= cna::ENTREES_MAX as u64);
    for c in &liste.cnas {
        assert!(!c.nom.is_empty() && !c.court.is_empty());
        ligne_sure(&c.nom);
        ligne_sure(&c.court);
        ligne_sure(c.portee.trim_end_matches('…').trim_end());
        assert!(c.portee.chars().count() <= cna::PORTEE_MONTREE);
        if let Some(e) = &c.courriel {
            assert_eq!(cna::courriel_strict(e).as_deref(), Some(e.as_str()));
            assert!(
                e.is_ascii() && e.matches('@').count() == 1 && !e.contains(char::is_whitespace),
                "{e:?}"
            );
        }
        if let Some(a) = &c.adresse {
            assert_eq!(cna::adresse_stricte(a).as_deref(), Some(a.as_str()));
            assert!(
                a.starts_with("https://") && a.is_ascii() && !a.contains(['@', ' ', '\\', '"']),
                "{a:?}"
            );
        }
        // Le nom d'une entrée la retrouve toujours (elle-même au moins), sauf s'il ne garde aucun mot comparable.
        match cna::candidats(&liste.cnas, &c.nom) {
            cna::Candidats::Trouves(v) => {
                assert!(!v.is_empty() && v.len() <= cna::CANDIDATS_MAX);
                let cherche = cna::mots(&c.nom);
                assert!(
                    v.iter()
                        .all(|x| cna::mots(&x.nom) == cherche || cna::mots(&x.court) == cherche)
                );
            }
            cna::Candidats::TropNombreux(n) => assert!(n > cna::CANDIDATS_MAX),
            cna::Candidats::Aucun => assert!(cna::mots(&c.nom).is_empty()),
        }
    }
});
