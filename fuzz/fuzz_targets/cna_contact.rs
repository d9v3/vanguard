//! Le nettoyage du contact d'un éditeur (src/protection/cna.rs), avant qu'il n'entre dans un brouillon de `signaler` :
//! nom, courriel, adresse et portée venus du fuzzer, posés dans une entrée au format réel puis relus par le vrai
//! lecteur, et chaque contrôle seul sur le texte brut. La fiche rendue n'a jamais plus de lignes que ses champs, ni
//! caractère de contrôle ou de direction ; un courriel ou une adresse gardés sont ceux de l'entrée, de forme stricte
//! (jamais `javascript:`, `data:`, `http:`, identifiant ni port). Module pur, inclus sans cale.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/protection/cna.rs"]
mod cna;

/// Les caractères qu'un brouillon ne doit jamais recevoir de la liste : contrôles, direction (bidi), invisibles.
fn piege(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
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
    let portee = cna::portee_courte(&brut);
    assert!(!portee.chars().any(piege) && portee.chars().count() <= cna::PORTEE_MONTREE);
    verifier_courriel(&brut);
    verifier_adresse(&brut);
    // Une entrée au format réel, ses champs tirés de l'entrée (coupée au caractère « | »).
    let mut champs = brut.split('|');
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
        let fiche = cna::fiche(c, ["Courriel :", "Adresse :", "Portée :"]);
        assert!(fiche.lines().count() <= 4, "{fiche:?}");
        assert!(!fiche.chars().any(|x| x != '\n' && piege(x)), "{fiche:?}");
        let premiere = fiche.lines().next().unwrap_or_default();
        assert_eq!(premiere, format!("{} ({})", c.nom, c.court));
    }
});
