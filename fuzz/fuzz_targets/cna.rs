//! La liste des CNA du programme CVE (CNAsList.json, téléchargée) : le lecteur pur de src/protection/cna.rs, sur des
//! octets quelconques (jusqu'à 200 000 : au-delà de `ENTREE_TAILLE_MAX` et de `ENTREES_MAX` entrées, outils/fuzz.sh,
//! avec une graine de plus de 4 000 entrées). Jamais de panique ; ce qui est gardé est dans ses bornes (longueurs de
//! sortie comprises) et de forme stricte (nom sur une ligne sans piège, jugé par une table écrite ici ; courriel et
//! adresse https relus tels quels par leur propre contrôle) ; la correspondance avec un éditeur ne rend jamais plus de
//! `CANDIDATS_MAX` entrées, toutes égales en mots entiers. Module pur, inclus sans cale.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/protection/cna.rs"]
mod cna;

/// Ce qu'un brouillon ne doit jamais recevoir de la liste, écrit ici sans rien emprunter au module jugé (ni
/// `caractere_sur`, ni `invisible`) : contrôles, direction (bidi), largeur nulle, séparateurs de ligne, BOM, trait
/// d'union conditionnel, remplissages hangûl et braille vide (lettres invisibles), étiquettes, non-caractères.
fn piege(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'
                | '\u{1160}'
                | '\u{17b4}'
                | '\u{17b5}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
        || u32::from(c) & 0xFFFE == 0xFFFE
}

/// Ce qui ferait d'une ligne de la fiche autre chose que du texte en Markdown, si elle sortait de son bloc de code :
/// jamais un saut de ligne, jamais une ligne qui commence par une clôture.
fn markdown_sur(ligne: &str) {
    assert!(!ligne.contains(['\n', '\r']), "{ligne:?}");
    assert!(!ligne.chars().any(piege), "{ligne:?}");
}

/// Un texte gardé de la liste : une ligne, sans blanc au bord ni double, sans piège.
fn ligne_sure(s: &str) {
    assert!(!s.starts_with(' ') && !s.ends_with(' ') && !s.contains("  "), "{s:?}");
    markdown_sur(s);
}

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let Some(liste) = cna::lire(octets) else {
        return;
    };
    let total = (liste.cnas.len() as u64).saturating_add(liste.ecartees);
    assert!(total <= cna::ENTREES_MAX as u64);
    for c in &liste.cnas {
        assert!(!c.nom.is_empty() && !c.court.is_empty());
        // Chaque caractère d'entrée en donne un au plus, « � » (3 octets) au pire.
        assert!(c.nom.len() <= 3 * cna::NOM_MAX && c.court.len() <= 3 * cna::COURT_MAX);
        ligne_sure(&c.nom);
        ligne_sure(&c.court);
        if let Some(e) = &c.courriel {
            assert_eq!(cna::courriel_strict(e).as_deref(), Some(e.as_str()));
            assert!(
                e.len() <= cna::COURRIEL_MAX
                    && e.is_ascii()
                    && e.matches('@').count() == 1
                    && !e.contains(char::is_whitespace),
                "{e:?}"
            );
        }
        if let Some(a) = &c.adresse {
            assert_eq!(cna::adresse_stricte(a).as_deref(), Some(a.as_str()));
            assert!(
                a.len() <= cna::URL_MAX
                    && a.starts_with("https://")
                    && a.is_ascii()
                    && !a.contains(['@', ' ', '\\', '"']),
                "{a:?}"
            );
        }
        let fiche = cna::fiche(c, ["Courriel :", "Adresse :"]);
        assert!(fiche.lines().count() <= 3, "{fiche:?}");
        fiche.lines().for_each(markdown_sur);
        let premiere = fiche.lines().next().unwrap_or_default();
        assert!(
            premiere.chars().count() <= cna::NOM_MONTRE + cna::COURT_MONTRE + 3,
            "{premiere:?}"
        );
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
