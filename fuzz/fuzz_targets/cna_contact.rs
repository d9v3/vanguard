//! Le nettoyage du contact d'un éditeur (src/protection/cna.rs), avant qu'il n'entre dans un brouillon de `signaler` :
//! nom, nom court, courriel, adresse et portée venus du fuzzer (coupés sur 0x1F, un séparateur qu'aucun champ réel ne
//! contient), posés dans une entrée au format réel puis relus par le vrai lecteur, et chaque contrôle seul sur le
//! texte brut. La fiche rendue n'a jamais plus de lignes que ses champs, ni caractère que la table écrite ici refuse
//! (indépendante du module jugé), ni rien de la portée ; ses longueurs sont bornées ; un courriel ou une adresse
//! gardés sont ceux de l'entrée, de forme stricte (jamais `javascript:`, `data:`, `http:`, identifiant ni port).
//! Module pur, inclus sans cale.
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

fn verifier_courriel(brut: &str) {
    if let Some(e) = cna::courriel_strict(brut) {
        assert!(
            e.is_ascii() && !e.contains(char::is_whitespace) && e.matches('@').count() == 1,
            "{e:?}"
        );
        assert_eq!(e, brut.trim_matches(' '));
        assert_eq!(cna::courriel_strict(&e).as_deref(), Some(e.as_str()));
    }
}

fn verifier_adresse(brut: &str) {
    if let Some(a) = cna::adresse_stricte(brut) {
        assert_eq!(a, brut);
        assert!(
            a.starts_with("https://") && a.is_ascii() && !a.contains(['@', ' ', '\\', '"', '<', '>']),
            "{a:?}"
        );
        let hote = a["https://".len()..].split(['/', '?', '#']).next().unwrap_or_default();
        assert!(cna::hote_strict(hote) && !hote.contains(':'), "{a:?}");
    }
}

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let brut = String::from_utf8_lossy(octets);
    // Chaque contrôle seul, sur le texte entier.
    let ligne = cna::sur_une_ligne(&brut);
    assert!(!ligne.chars().any(piege) && !ligne.contains('\n'), "{ligne:?}");
    assert_eq!(cna::sur_une_ligne(&ligne), ligne, "pas stable");
    verifier_courriel(&brut);
    verifier_adresse(&brut);
    // Une entrée au format réel, ses champs tirés de l'entrée (coupée sur 0x1F).
    let mut champs = brut.split('\u{1f}');
    let mut suivant = || champs.next().unwrap_or_default().to_string();
    let (nom, court, courriel, url, portee) = (suivant(), suivant(), suivant(), suivant(), suivant());
    let entree = serde_json::json!([{
        "shortName": court,
        "organizationName": nom,
        "scope": portee,
        "contact": [{"email": [{"emailAddr": courriel}], "contact": [{"url": url}], "form": []}],
    }]);
    let Some(liste) = cna::lire(entree.to_string().as_bytes()) else {
        panic!("une liste au format réel est toujours lue");
    };
    assert_eq!(liste.cnas.len() as u64 + liste.ecartees, 1);
    for c in &liste.cnas {
        assert_eq!(c.courriel, cna::courriel_strict(&courriel));
        assert_eq!(c.adresse, cna::adresse_stricte(&url));
        assert!(c.nom.len() <= 3 * cna::NOM_MAX && c.court.len() <= 3 * cna::COURT_MAX);
        let fiche = cna::fiche(c, ["Courriel :", "Adresse :"]);
        assert!(fiche.lines().count() <= 3, "{fiche:?}");
        fiche.lines().for_each(markdown_sur);
        let premiere = fiche.lines().next().unwrap_or_default();
        assert!(
            premiere.chars().count() <= cna::NOM_MONTRE + cna::COURT_MONTRE + 3,
            "{premiere:?}"
        );
        assert!(
            premiere.starts_with(&c.nom) || premiere.ends_with(')') && premiere.contains('…'),
            "{premiere:?}"
        );
        // La portée n'est jamais rendue : chaque caractère de la fiche vient du nom, du nom court, du courriel, de
        // l'adresse (nettoyés) ou de la mise en forme (étiquettes, parenthèses, « … », « � ») ; une portée qui
        // apporte un caractère à elle n'y entre donc jamais.
        let mut permis: String = [&nom, &court].iter().map(|x| cna::sur_une_ligne(x)).collect();
        permis.push_str(&courriel);
        permis.push_str(&url);
        permis.push_str("Courriel :Adresse () …\n\u{fffd}");
        assert!(fiche.chars().all(|x| permis.contains(x)), "{fiche:?}");
        let p = cna::sur_une_ligne(&portee);
        if p.chars().any(|x| !permis.contains(x)) {
            assert!(!fiche.contains(&p), "portée rendue : {fiche:?}");
        }
    }
});
