//! Mots de passe fuités : vérifie si un mot de passe figure dans les fuites de données connues (Have I Been Pwned).
//! Le mot de passe ne quitte jamais l'ordinateur : seuls les 5 premiers caractères de son empreinte SHA-1 partent,
//! le service renvoie toutes les empreintes qui commencent pareil (des centaines), et la comparaison se fait ici.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use crate::ui::*;

const SERVICE: &str = "https://api.pwnedpasswords.com/range/";

/// Empreinte SHA-1 en hexadécimal majuscule, coupée en (5 premiers caractères envoyés, reste gardé ici).
fn empreinte(mot_de_passe: &str) -> (String, String) {
    let hex = crate::socle::hachage::sha1_hexa(mot_de_passe.as_bytes()).to_uppercase();
    let (debut, fin) = hex.split_at(5);
    (debut.to_string(), fin.to_string())
}

/// Nombre de fuites où l'empreinte apparaît, d'après la réponse du service (« SUFFIXE:NOMBRE » par ligne ;
/// les lignes de remplissage, ajoutées pour masquer la taille de la réponse, valent 0).
fn occurrences(reponse: &str, fin: &str) -> Option<u64> {
    // Avec Add-Padding, le service garantit au moins 800 lignes. Une réponse écourtée ne prouve pas l'absence.
    let mut suffixes = std::collections::HashSet::new();
    let mut resultat = None;
    let mut donnees = false;
    for ligne in reponse.lines() {
        let (suffixe, compte) = ligne.split_once(':')?;
        if suffixe.len() != 35
            || !suffixe.bytes().all(|c| c.is_ascii_hexdigit())
            || !compte.bytes().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        let nombre = compte.parse::<u64>().ok()?;
        donnees |= nombre > 0;
        // Borner aussi la mémoire si le service répète ou prolonge sa réponse.
        if suffixes.len() < 800 {
            suffixes.insert(suffixe.to_ascii_uppercase());
        }
        if suffixe.eq_ignore_ascii_case(fin) && resultat.replace(nombre).is_some() {
            return None;
        }
    }
    let n = resultat.unwrap_or(0);
    (n > 0 || (donnees && suffixes.len() >= 800)).then_some(n)
}

/// Interroge le service (le début de l'empreinte seulement). `None` : pas de réponse.
fn interroger(debut: &str) -> Option<String> {
    let adresse = format!("{SERVICE}{debut}");
    let mut demande = crate::http::Demande::get(&adresse, std::time::Duration::from_secs(15));
    // Des réponses de taille égale : sur le réseau, la longueur ne trahit pas quelle empreinte a été demandée.
    demande.entetes.push(("Add-Padding", "true".into()));
    let r = crate::http::envoyer(demande).filter(|r| r.code == 200)?;
    String::from_utf8(r.corps).ok()
}

/// « 52 372 427 » en français, « 52,372,427 » en anglais.
pub(crate) fn milliers(n: u64) -> String {
    let separateur = if crate::langue::anglais() { ',' } else { ' ' };
    let chiffres = n.to_string();
    let mut sortie = String::new();
    for (i, c) in chiffres.chars().enumerate() {
        if i > 0 && chiffres.len().saturating_sub(i).is_multiple_of(3) {
            sortie.push(separateur);
        }
        sortie.push(c);
    }
    sortie
}

/// Conseil sur la forme du mot de passe, sans le juger « solide » : ce test ne le sait pas.
fn conseil_forme(mot_de_passe: &str) -> Option<&'static str> {
    (mot_de_passe.chars().count() < 12).then(|| {
        tr!(
            "Il fait moins de 12 caractères : une phrase de passe de 4 ou 5 mots est plus solide et plus facile à retenir.",
            "It is shorter than 12 characters: a passphrase of 4 or 5 words is stronger and easier to remember."
        )
    })
}

pub fn verifier() {
    titre(tr!("Mots de passe fuités", "Leaked passwords"));
    trp!(
        "  Tapez un mot de passe : il ne s'affiche pas et ne quitte jamais cet ordinateur. Seuls 5 caractères de\n  son empreinte sont envoyés à Have I Been Pwned, la comparaison se fait ici. Entrée seule pour terminer.\n",
        "  Type a password: it is not shown and never leaves this computer. Only 5 characters of its hash\n  are sent to Have I Been Pwned, and the comparison happens here. Enter alone to finish.\n"
    );
    loop {
        let Ok(mot_de_passe) = rpassword::prompt_password(tr!("  Mot de passe : ", "  Password: ")) else {
            trp!(
                "  ✖ Lecture impossible. Aucun envoi pour cette saisie.",
                "  ✖ Could not read input. Nothing sent for this entry."
            );
            break;
        };
        if mot_de_passe.is_empty() {
            break;
        }
        let (debut, fin) = empreinte(&mot_de_passe);
        let Some(nombre) = interroger(&debut).and_then(|r| occurrences(&r, &fin)) else {
            trp!(
                "  ✖ Non vérifié. Service indisponible ou réponse invalide.",
                "  ✖ Not verified. Service unavailable or invalid response."
            );
            break;
        };
        match nombre {
            0 => {
                trp!(
                    "  {VERT}✔{RESET} Aucune correspondance chez Have I Been Pwned.\n    Ce résultat ne garantit pas la solidité du mot de passe.",
                    "  {VERT}✔{RESET} No match at Have I Been Pwned.\n    This result does not guarantee password strength."
                );
                if let Some(c) = conseil_forme(&mot_de_passe) {
                    println!("    {GRIS}{}{RESET}", crate::ui::commande_affichable(c));
                }
            }
            n => trp!(
                "  {}✖ Trouvé {} fois dans des fuites{RESET} : les pirates l'essaient en premier. Changez-le partout\n    où vous l'utilisez, et prenez un mot de passe différent pour chaque site (un gestionnaire\n    comme Bitwarden s'en charge).",
                "  {}✖ Found {} times in leaks{RESET}: attackers try it first. Change it everywhere you use it,\n    and use a different password for each site (a manager like Bitwarden does it for you).",
                couleur(crate::risk::Niveau::Critique),
                milliers(n)
            ),
        }
        println!();
    }
}

/// Adresse courriel encodée pour une URL (lettres, chiffres, @ . - _ gardés tels quels).
fn encoder(adresse: &str) -> String {
    adresse
        .bytes()
        .map(|o| match o {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'@' | b'.' | b'-' | b'_' => char::from(o).to_string(),
            _ => format!("%{o:02X}"),
        })
        .collect()
}

/// Aucun élément mal formé ne doit disparaître de la réponse. Une absence a son propre statut HTTP.
fn noms(liste: &[serde_json::Value], hibp: bool) -> Option<Vec<String>> {
    if liste.is_empty() {
        return None;
    }
    liste
        .iter()
        .map(|element| {
            let nom = if hibp { element.get("Name")? } else { element };
            nom.as_str().filter(|n| !n.trim().is_empty()).map(affichable)
        })
        .collect()
}

fn lire_xposedornot(texte: &str) -> Option<Vec<String>> {
    let v: serde_json::Value = serde_json::from_str(texte).ok()?;
    if v.get("Error").is_some() || v.get("status").is_some_and(|s| s != "success") {
        return None;
    }
    let [liste] = v.get("breaches")?.as_array()?.as_slice() else {
        return None;
    };
    noms(liste.as_array()?, false)
}

fn lire_hibp(texte: &str) -> Option<Vec<String>> {
    let v: serde_json::Value = serde_json::from_str(texte).ok()?;
    noms(v.as_array()?, true)
}

/// Seules les réponses d'absence prévues par le service permettent d'annoncer une liste vide.
fn reponse_courriel(hibp: bool, code: u16, corps: &str) -> Option<Vec<String>> {
    match (hibp, code) {
        (true, 200) => lire_hibp(corps),
        (false, 200) => lire_xposedornot(corps),
        (true, 404) if corps.is_empty() => Some(Vec::new()),
        (false, 404) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Absence {
                #[serde(rename = "Error")]
                erreur: String,
                #[serde(rename = "email")]
                _adresse: (),
            }
            let absence: Absence = serde_json::from_str(corps).ok()?;
            (corps.trim_start().starts_with('{') && absence.erreur == "Not found").then(Vec::new)
        }
        _ => None,
    }
}

/// Clé de l'API de Have I Been Pwned, si elle est fournie (VANGUARD_HIBP_CLE).
fn cle_hibp() -> Option<String> {
    crate::passage::variable("VANGUARD_HIBP_CLE").filter(|c| !c.is_empty())
}

/// Garder le service annoncé avant l'accord, même si la configuration change pendant la saisie.
fn fuites_courriel(adresse: &str, cle: Option<String>) -> Option<Vec<String>> {
    let hibp = cle.is_some();
    let adresse_du_service = if hibp {
        format!(
            "https://haveibeenpwned.com/api/v3/breachedaccount/{}?truncateResponse=true",
            encoder(adresse)
        )
    } else {
        format!("https://api.xposedornot.com/v1/check-email/{}", encoder(adresse))
    };
    let mut demande = crate::http::Demande::get(&adresse_du_service, std::time::Duration::from_secs(20));
    if let Some(cle) = cle {
        demande.entetes.push(("hibp-api-key", cle));
    }
    let r = crate::http::envoyer(demande)?;
    reponse_courriel(hibp, r.code, std::str::from_utf8(&r.corps).ok()?)
}

/// « vanguard fuite-courriel » : dans quelles fuites de données une adresse apparaît-elle ?
pub fn verifier_courriel() {
    titre(tr!("Fuites d'adresse courriel", "Email address leaks"));
    let cle = cle_hibp();
    let service = if cle.is_some() {
        "Have I Been Pwned"
    } else {
        "XposedOrNot"
    };
    trp!(
        "  {GRIS}Contrairement aux mots de passe, l'adresse elle-même est envoyée au service ({service}) pour la recherche.{RESET}\n",
        "  {GRIS}Unlike passwords, the address itself is sent to the service ({service}) for the search.{RESET}\n"
    );
    let adresse = demander(tr!(
        "  Adresse courriel (Entrée pour annuler) : ",
        "  Email address (Enter to cancel): "
    ));
    if adresse.is_empty() {
        return;
    }
    if !adresse.contains('@') || adresse.contains(char::is_whitespace) {
        trp!(
            "  ✖ Ce n'est pas une adresse courriel.",
            "  ✖ That is not an email address."
        );
        return;
    }
    if !demander(&trf!(
        "  Envoyer « {adresse} » à {service} pour la recherche ? [o/N] : ",
        "  Send “{adresse}” to {service} for the search? [y/N]: "
    ))
    .oui()
    {
        trp!("  Annulé : rien n'a été envoyé.", "  Cancelled: nothing was sent.");
        return;
    }
    match fuites_courriel(&adresse, cle) {
        None => trp!(
            "  ✖ Non vérifié. Service indisponible, clé refusée ou réponse invalide.",
            "  ✖ Not verified. Service unavailable, key rejected or invalid response."
        ),
        Some(liste) if liste.is_empty() => trp!(
            "\n  {VERT}✔{RESET} {service} ne signale aucune fuite pour cette adresse.",
            "\n  {VERT}✔{RESET} {service} reports no leaks for this address."
        ),
        Some(liste) => {
            trp!(
                "\n  {}✖ Trouvée dans {} fuite(s){RESET} : {}",
                "\n  {}✖ Found in {} leak(s){RESET}: {}",
                couleur(crate::risk::Niveau::Eleve),
                liste.len(),
                resume(&liste, 12, ", ")
            );
            trp!(
                "\n  {} Changez le mot de passe de ces sites (et partout où vous utilisiez le même), activez la\n     double authentification, et méfiez-vous des courriels qui citent ces sites : ils servent\n     à l'hameçonnage.",
                "\n  {} Change the password of these sites (and anywhere you used the same one), turn on two-factor\n     authentication, and beware of emails mentioning these sites: they are used for phishing.",
                ampoule()
            );
        }
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empreinte_et_reponse() {
        // SHA-1 de « password » : 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
        let (debut, fin) = empreinte("password");
        assert_eq!(debut, "5BAA6");
        assert_eq!(fin, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let reponse = "0018A45C4D1DEF81644B54AB7F969B88D65:10\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n";
        assert_eq!(occurrences(reponse, &fin), Some(52_256_179));
        assert_eq!(occurrences(reponse, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), None);
        assert_eq!(milliers(52_256_179), "52 256 179");
        assert_eq!(milliers(999), "999");
        assert!(conseil_forme("court").is_some());
        assert_eq!(encoder("jean+test@exemple.ca"), "jean%2Btest@exemple.ca");
        assert_eq!(
            reponse_courriel(false, 404, r#"{"Error":"Not found","email":null}"#),
            Some(vec![])
        );
        assert_eq!(
            lire_xposedornot(r#"{"breaches":[["Adobe","LinkedIn"]]}"#),
            Some(vec!["Adobe".to_string(), "LinkedIn".to_string()])
        );
        assert_eq!(lire_hibp(r#"[{"Name":"Adobe"}]"#), Some(vec!["Adobe".to_string()]));
        // Les noms viennent du service : piégés, ils arrivent inoffensifs.
        assert_eq!(
            lire_hibp(r#"[{"Name":"Ad\u001b]52;c;eA==\u0007obe\u202e"}]"#),
            Some(vec!["Ad�]52;c;eA==�obe�".to_string()])
        );
        assert_eq!(
            lire_xposedornot(r#"{"breaches":[["Linked\u001b[2K\rIn"]]}"#),
            Some(vec!["Linked�[2K�In".to_string()])
        );
        assert_eq!(lire_xposedornot("pas du json"), None);
        assert!(conseil_forme("cheval agrafe batterie correct").is_none());
    }

    #[test]
    fn reponse_illisible_sans_feu_vert() {
        let fin = "A".repeat(35);
        for reponse in [
            "état : indisponible",
            "",
            "AA:73",
            &format!("{fin}:hors service"),
            &format!("{fin}:0\ninvalide"),
            &format!("{fin}:18446744073709551616"),
            &format!("{fin}:0\n{fin}:2"),
            &format!("{fin}:0"),
        ] {
            assert_eq!(occurrences(reponse, &fin), None);
        }
    }

    #[test]
    fn hibp_refuse_les_listes_mixtes() {
        for corps in ["[null]", r#"[{"Name":"A"},{"Name":8}]"#, r#"[{"Name":" "}]"#, "[]"] {
            assert_eq!(lire_hibp(corps), None);
        }
    }

    #[test]
    fn xposed_refuse_les_listes_mixtes() {
        for corps in [
            r#"{"breaches":[[false]]}"#,
            r#"{"breaches":[["A",null]]}"#,
            r#"{"breaches":[["A"],["B"]]}"#,
            r#"{"breaches":[["A"]],"Error":"Not found"}"#,
            r#"{"breaches":[[]]}"#,
        ] {
            assert_eq!(lire_xposedornot(corps), None);
        }
    }

    #[test]
    fn reponse_avec_remplissage() {
        use std::fmt::Write;
        let fin = "A".repeat(35);
        let mut lignes = String::new();
        for i in 0..799 {
            write!(lignes, "{i:035X}:1\r\n").unwrap();
        }
        assert_eq!(occurrences(&format!("{}:2\n", "0".repeat(35)).repeat(800), &fin), None);
        assert_eq!(occurrences(&lignes, &fin), None);
        let complete = format!("{lignes}{fin}:0\r\n");
        assert_eq!(occurrences(&complete, &fin), Some(0));
        assert_eq!(occurrences(&complete, &"B".repeat(35)), Some(0));
        assert_eq!(occurrences(&complete, &"0".repeat(35)), Some(1));
        for ligne in [
            format!("{fin}:2"),
            "erreur:0".into(),
            format!("{}:x", "B".repeat(35)),
            format!("{}:1", "G".repeat(35)),
            format!("{}:+1", "B".repeat(35)),
            format!("{}:18446744073709551616", "B".repeat(35)),
        ] {
            assert_eq!(occurrences(&format!("{complete}{ligne}"), &fin), None);
        }
        assert_eq!(occurrences(&complete.replace(":1", ":0"), &fin), None);
    }

    #[test]
    fn absence_selon_le_service() {
        let absent = r#"{"Error":"Not found","email":null}"#;
        let positif = r#"{"breaches":[["A"]],"status":"success"}"#;
        for code in [200, 401, 403, 429, 503] {
            assert_eq!(reponse_courriel(false, code, absent), None);
            assert_eq!(reponse_courriel(true, code, ""), None);
        }
        for corps in [
            positif,
            "erreur",
            r#"{"Error":"Not found","email":null,"breaches":[["A"]]}"#,
            r#"{"Error":"Not found","Error":"Not found","email":null}"#,
            r#"["Not found",null]"#,
        ] {
            assert_eq!(reponse_courriel(false, 404, corps), None);
        }
        assert_eq!(reponse_courriel(true, 404, "<html>"), None);
        assert_eq!(reponse_courriel(false, 200, &positif.replace("success", "error")), None);
        assert_eq!(reponse_courriel(false, 404, r#"{"Error":"Not found","email":1}"#), None);
        assert_eq!(reponse_courriel(true, 404, ""), Some(vec![]));
        assert_eq!(reponse_courriel(false, 200, positif), Some(vec!["A".into()]));
        assert_eq!(reponse_courriel(true, 200, r#"[{"Name":"A"}]"#), Some(vec!["A".into()]));
    }
}
