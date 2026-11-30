//! Le catalogue des failles exploitées de la CISA (Known Exploited Vulnerabilities) : les CVE dont une attaque réelle
//! est connue. Une faille connue d'un logiciel installé qui y figure passe avant les autres. Téléchargé en entier (la
//! liste des logiciels de l'ordinateur ne sort jamais), gardé un jour ; hors ligne, la copie d'avant sert jusqu'à un
//! mois. Le catalogue suit les faits : une faille exploitée d'hier peut ne pas y être encore (PHP2Shell, 21 oct. 2026).
//! Il n'est protégé que par TLS : une réponse qui recule dans le temps, maigrit d'un coup ou passe sous le plancher
//! est refusée par la garde du cache (`GARDE`), et la copie d'avant sert, ce que le résultat dit.

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::time::Duration;

use chrono::NaiveDate;

use crate::modele::raison::Echec;
use crate::socle::cache::{Garde, Invraisemblance, Mesure};
use crate::{tr, trf};

mod resultat;
#[cfg(test)]
pub(crate) use resultat::corpus;

const ADRESSE: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const FRAICHE: Duration = Duration::from_hours(24);
const TROP_VIEILLE: Duration = Duration::from_hours(30 * 24);
/// La copie gardée : sous-dossier et nom, dans le dossier de Vanguard.
const LIEU: (&str, &str) = ("kev", "kev.json");
/// Au-dessous, ce n'est pas le catalogue : il en compte 1 808 le 27 nov. 2026, et n'en retire presque jamais.
const PLANCHER: u64 = 1_000;

/// La garde de vraisemblance du catalogue (`socle::cache::Garde`) : la même pour le programme et pour les canaris de
/// la veille de nuit (`canaris`), qui voient ainsi un changement de format avant les utilisateurs.
pub(crate) const GARDE: Garde = Garde {
    plancher: PLANCHER,
    mesurer,
};

/// Une faille du catalogue.
pub(crate) struct Exploitee {
    /// En majuscules.
    pub cve: String,
    /// Le jour où la CISA l'a ajoutée, pas celui de la première attaque.
    pub ajoutee: Option<NaiveDate>,
    pub editeur: String,
    pub produit: String,
    pub nom: String,
    /// Des rançongiciels s'en servent.
    pub rancongiciel: bool,
}

/// Les CVE exploitées et le jour de leur ajout au catalogue. `Err` : pourquoi le catalogue ne sert pas ; rien n'est
/// alors dit « pas exploité ».
#[cfg(target_os = "linux")]
pub(crate) fn exploitees() -> Result<std::collections::HashMap<String, Option<NaiveDate>>, String> {
    Ok(catalogue()?.into_iter().map(|e| (e.cve, e.ajoutee)).collect())
}

/// Le catalogue entier ; `Err` : pourquoi il ne sert pas. Linux seulement (`exploitees`) : l'écran passe par
/// `catalogue_et_age`, pour dire un refus de la garde.
#[cfg(target_os = "linux")]
pub(crate) fn catalogue() -> Result<Vec<Exploitee>, String> {
    catalogue_selon(None)
}

/// `catalogue`, ou, quand `coupure` dit pourquoi rien ne doit partir (réglage, travail sans Internet, tests), la
/// copie gardée seule, sans rien demander.
pub(crate) fn catalogue_selon(coupure: Option<&str>) -> Result<Vec<Exploitee>, String> {
    catalogue_et_age(coupure).map(|lu| lu.failles).map_err(String::from)
}

/// Le contexte des échecs de lecture du catalogue (`modele::raison::Echec`).
const LECTURE: &str = "dernieres-failles/catalogue";

/// Le catalogue lu : ses failles, l'âge de la copie et, quand la CISA a envoyé une liste que la garde refuse
/// (`GARDE`), pourquoi : c'est alors la copie d'avant qui sert, et le résultat le dit (`note_de_refus`).
pub(crate) struct Lu {
    pub failles: Vec<Exploitee>,
    pub age: Duration,
    pub refus: Option<Invraisemblance>,
}

/// La note d'une liste reçue refusée, la copie d'avant (vieille de `age`) servant à sa place.
pub(crate) fn note_de_refus(refus: Invraisemblance, age: Duration) -> String {
    trf!(
        "catalogue de la CISA reçu mais refusé : {} ; la copie d'avant, vieille de {} h, sert encore et peut manquer les derniers ajouts",
        "CISA catalog received but refused: {}; the previous copy, {} h old, is still used and may miss the latest additions",
        refus.raison(),
        age.as_secs() / 3600
    )
}

/// `catalogue_selon`, avec l'âge de la copie lue : `--json` dit qu'une copie de plus d'un jour (hors ligne, la CISA
/// injoignable) peut manquer les derniers ajouts, au lieu de la croire complète, et pourquoi une liste reçue a été
/// refusée. L'échec se montre par sa phrase seule (`Raison::Echoue`), comme avant le canal d'erreur commun.
fn catalogue_et_age(coupure: Option<&str>) -> Result<Lu, Echec> {
    use crate::protection::abuse_ch::Echec as Liste;
    let ((octets, age), refus) = match coupure {
        None => {
            let liste = crate::socle::cache::liste_gardee(demande(), LIEU, FRAICHE, |o| analyser(o).is_some(), &GARDE);
            // `resultat` rend la copie d'avant sans son manque : le refus de la garde se garde ici, pour être dit.
            let refus = match liste.manque {
                Some(Liste::Invraisemblable(i)) => Some(i),
                _ => None,
            };
            let copie = liste.resultat(false).map_err(|e| {
                Echec::echoue(
                    LECTURE,
                    match e {
                        Liste::Reponse(code) => trf!("la CISA a répondu {code}", "CISA answered {code}"),
                        Liste::SansReponse => tr!("pas d'Internet ?", "no Internet?").to_string(),
                        autre => autre.raison(),
                    },
                )
            })?;
            (copie, refus)
        }
        // L'âge vient du sceau de la copie, pas de la date du fichier (`socle::cache::gardee`).
        Some(pourquoi) => match crate::socle::cache::gardee(LIEU, crate::socle::cache::LISTE_MAX) {
            Ok(Some(copie)) => (copie, None),
            Ok(None) => return Err(Echec::echoue(LECTURE, pourquoi)),
            Err(refus) => {
                return Err(Echec::echoue(
                    LECTURE,
                    trf!("{pourquoi} ; {}", "{pourquoi}; {}", refus.texte()),
                ));
            }
        },
    };
    if age > TROP_VIEILLE {
        let vieille = tr!(
            "copie de plus d'un mois, rafraîchissement impossible",
            "copy more than a month old, could not refresh it"
        );
        return Err(Echec::echoue(
            LECTURE,
            match refus {
                Some(i) => trf!("{vieille} ({})", "{vieille} ({})", i.texte()),
                None => vieille.to_string(),
            },
        ));
    }
    analyser(&octets)
        .map(|failles| Lu { failles, age, refus })
        .ok_or_else(|| {
            Echec::echoue(
                LECTURE,
                tr!(
                    "catalogue illisible (page d'un portail Wi-Fi ?)",
                    "catalog unreadable (a Wi-Fi portal page?)"
                ),
            )
        })
}

/// Le contexte des échecs de lecture des CVE d'ici (`modele::raison::Echec`).
const PAQUETS: &str = "dernieres-failles/paquets";

/// Les CVE des paquets de cet ordinateur : sous Arch, le suivi de sécurité les donne (arch-audit). `Err` : pourquoi
/// on ne les connaît pas, et rien n'est alors dit « ne touche pas cet ordinateur ». Sans Internet demandé, arch-audit
/// n'est pas lancé : il télécharge le suivi de sécurité d'Arch.
fn cves_ici() -> Result<std::collections::HashSet<String>, Echec> {
    if crate::parametres::hors_ligne() {
        return Err(Echec::echoue(PAQUETS, crate::parametres::raison_hors_ligne()));
    }
    cves_du_systeme()
}

#[cfg(target_os = "linux")]
fn cves_du_systeme() -> Result<std::collections::HashSet<String>, Echec> {
    crate::machine::linux::cves_installees().ok_or_else(|| {
        Echec::echoue(
            PAQUETS,
            tr!(
                "suivi de sécurité des paquets pas lu (seulement sous Arch, avec arch-audit)",
                "package security tracker not read (only on Arch, with arch-audit)"
            ),
        )
    })
}

#[cfg(not(target_os = "linux"))]
fn cves_du_systeme() -> Result<std::collections::HashSet<String>, Echec> {
    Err(Echec::echoue(
        PAQUETS,
        tr!(
            "pas de suivi de sécurité des paquets sous Windows : le bilan (Failles connues) juge les logiciels",
            "no package security tracker on Windows: the check-up (Known flaws) judges the software"
        ),
    ))
}

/// Le premier jour de la période : `jours` avant `aujourd_hui`.
fn depuis(aujourd_hui: NaiveDate, jours: u32) -> NaiveDate {
    aujourd_hui
        .checked_sub_signed(chrono::Duration::days(i64::from(jours)))
        .unwrap_or(NaiveDate::MIN)
}

/// `vanguard dernieres-failles --json` : les mêmes failles que l'écran, jugées en résultat et versées au rapport. Rien
/// n'est demandé ni changé ; sans Internet ni copie gardée, le résultat dit pourquoi il ne conclut pas.
pub fn json(jours: u32) {
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let aujourd_hui = chrono::Local::now().date_naive();
    let r = resultat::resultat(catalogue_et_age(None), jours, aujourd_hui, cves_ici, debut);
    crate::modele::resultat::verser(&r);
    println!("{}", crate::modele::resultat::json(&r));
}

/// La demande du catalogue : la même pour le programme et pour les canaris de la veille de nuit (`canaris`).
pub(crate) fn demande() -> crate::http::Demande<'static> {
    crate::http::Demande {
        taille_max: 64 << 20,
        ..crate::http::Demande::get(ADRESSE, Duration::from_secs(60))
    }
}

/// Les entrées du catalogue : celles qui ont une CVE (`cve_de`) sont lues, les autres ignorées.
fn entrees(v: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    v.get("vulnerabilities")?.as_array()
}

/// La CVE d'une entrée, seule condition pour qu'elle soit lue (`analyser`) et comptée (`mesurer`).
fn cve_de(e: &serde_json::Value) -> Option<String> {
    Some(e["cveID"].as_str()?.trim().to_uppercase())
}

/// La mesure du catalogue pour sa garde (`GARDE`) : `dateReleased` (horodatage ISO 8601) en secondes, et le nombre
/// d'entrées lues, qui doit égaler son `count`. `None` si l'un manque ou ne tient pas : un changement de format, ou
/// une liste retouchée sans soin, n'est pas crue.
pub(crate) fn mesurer(octets: &[u8]) -> Option<Mesure> {
    let v: serde_json::Value = serde_json::from_slice(octets).ok()?;
    let date = chrono::DateTime::parse_from_rfc3339(v.get("dateReleased")?.as_str()?.trim())
        .ok()?
        .timestamp();
    let lues = u64::try_from(entrees(&v)?.iter().filter(|e| cve_de(e).is_some()).count()).ok()?;
    (v.get("count")?.as_u64()? == lues).then_some(Mesure { date, entrees: lues })
}

/// `{"vulnerabilities": [{"cveID": "CVE-…", "dateAdded": "2026-10-20", …}, …]}`. `None` pour tout autre texte :
/// jamais un catalogue vide, donc « rien d'exploité », à sa place.
pub(crate) fn analyser(octets: &[u8]) -> Option<Vec<Exploitee>> {
    let v: serde_json::Value = serde_json::from_slice(octets).ok()?;
    let texte =
        |e: &serde_json::Value, champ: &str| crate::ui::affichable(e[champ].as_str().unwrap_or_default().trim());
    let liste: Vec<Exploitee> = entrees(&v)?
        .iter()
        .filter_map(|e| {
            Some(Exploitee {
                cve: cve_de(e)?,
                ajoutee: e["dateAdded"]
                    .as_str()
                    .and_then(|d| NaiveDate::parse_from_str(d.get(..10)?, "%Y-%m-%d").ok()),
                editeur: texte(e, "vendorProject"),
                produit: texte(e, "product"),
                nom: texte(e, "vulnerabilityName"),
                rancongiciel: e["knownRansomwareCampaignUse"] == "Known",
            })
        })
        .collect();
    (!liste.is_empty()).then_some(liste)
}

/// Les failles ajoutées au catalogue depuis `depuis`, les plus récentes d'abord ; celles de `ici` (les CVE des
/// logiciels de cet ordinateur, quand on les connaît) en tête.
fn recentes<'a>(
    catalogue: &'a [Exploitee],
    depuis: NaiveDate,
    ici: &std::collections::HashSet<String>,
) -> Vec<&'a Exploitee> {
    let mut v: Vec<&Exploitee> = catalogue
        .iter()
        .filter(|e| e.ajoutee.is_some_and(|d| d >= depuis))
        .collect();
    v.sort_by(|a, b| {
        ici.contains(&b.cve)
            .cmp(&ici.contains(&a.cve))
            .then(b.ajoutee.cmp(&a.ajoutee))
            .then(a.cve.cmp(&b.cve))
    });
    v
}

/// `vanguard dernieres-failles [--jours N]` : les failles exploitées ajoutées au catalogue ces derniers jours.
pub fn ecran(jours: u32) {
    use crate::ui::*;
    let lu = match catalogue_et_age(None) {
        Ok(lu) => lu,
        Err(raison) => {
            trp!(
                "  ✖ Catalogue des failles exploitées (CISA) pas lu : {raison}.",
                "  ✖ Exploited flaws catalog (CISA) not read: {raison}."
            );
            return;
        }
    };
    let depuis = depuis(chrono::Local::now().date_naive(), jours);
    let ici = cves_ici().ok();
    let vide = std::collections::HashSet::new();
    let liste = recentes(&lu.failles, depuis, ici.as_ref().unwrap_or(&vide));
    println!();
    trp!(
        "  {GRAS}Failles exploitées ajoutées au catalogue de la CISA ces {jours} derniers jours : {}{RESET}",
        "  {GRAS}Exploited flaws added to CISA's catalog in the last {jours} days: {}{RESET}",
        liste.len()
    );
    // Jamais un compte muet : la liste reçue refusée (rejouée, amputée ?) se dit avant la liste.
    if let Some(refus) = lu.refus {
        afficher_aligne(
            "  ",
            &format!("⚠ {}.", note_de_refus(refus, lu.age)),
            2,
            couleur(crate::risk::Niveau::Moyen),
        );
    }
    println!();
    for e in &liste {
        let date = e.ajoutee.map_or_else(String::new, |d| d.to_string());
        let touche = ici.as_ref().is_some_and(|i| i.contains(&e.cve));
        let marque = if touche {
            format!("{}✖{RESET} ", couleur(crate::risk::Niveau::Critique))
        } else {
            "  ".to_string()
        };
        println!("  {marque}{date}  {}  {} {}", e.cve, e.editeur, e.produit);
        let mut detail = e.nom.clone();
        if e.rancongiciel {
            detail.push_str(tr!(" — utilisée par des rançongiciels", " — used by ransomware"));
        }
        if touche {
            detail.push_str(tr!(
                " — touche un paquet de cet ordinateur",
                " — affects a package on this computer"
            ));
        }
        afficher_aligne("      ", &detail, 6, GRIS);
    }
    println!();
    let touche_ici = liste.iter().any(|e| ici.as_ref().is_some_and(|i| i.contains(&e.cve)));
    let fin = if touche_ici {
        tr!(
            "✖ : touche un paquet de cet ordinateur (suivi de sécurité de la distribution). Le bilan (Failles connues) dit quoi mettre à jour.",
            "✖: affects a package on this computer (the distribution's security tracker). The check-up (Known flaws) says what to update."
        )
    } else {
        tr!(
            "Ce qui touche vos logiciels : le bilan (Failles connues). Le catalogue ne liste que des failles dont une attaque réelle est connue.",
            "What affects your software: the check-up (Known flaws). The catalog only lists flaws with a known real attack."
        )
    };
    afficher_aligne("  ", fin, 2, GRIS);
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
    fn catalogue_lu() {
        let json = br#"{"title":"CISA Catalog","vulnerabilities":[{"cveID":"CVE-2021-44228","product":"Log4j","dateAdded":"2021-12-10","knownRansomwareCampaignUse":"Known"},{"cveID":"cve-2024-3400"}]}"#;
        let c = analyser(json).unwrap();
        assert_eq!(c.len(), 2);
        assert!(c[0].cve == "CVE-2021-44228" && c[0].rancongiciel && c[0].ajoutee.is_some());
        assert!(c[1].cve == "CVE-2024-3400" && !c[1].rancongiciel && c[1].ajoutee.is_none());
        // Portail Wi-Fi, catalogue vide ou d'une autre forme : pas lu, jamais « rien d'exploité ».
        for t in [
            &b"<html>Salon</html>"[..],
            br#"{"vulnerabilities":[]}"#,
            br#"{"title":"x"}"#,
        ] {
            assert!(analyser(t).is_none());
        }
    }

    /// Une copie réduite du vrai catalogue (CC0, voir assets/essais/LICENCES-ESSAIS.txt) se lit entière, éditeur et
    /// produit compris : le rapprochement des logiciels pas à jour s'en servira.
    #[test]
    fn copie_reduite_du_vrai_catalogue() {
        let c = analyser(include_bytes!("../../assets/essais/kev-extrait.json")).unwrap();
        assert_eq!(c.len(), 16);
        assert!(
            c.iter()
                .all(|e| e.cve.starts_with("CVE-") && e.ajoutee.is_some() && !e.produit.is_empty())
        );
        for (editeur, produit) in [
            ("Google", "Chromium V8"),
            ("Google", "Chrome for Android UI"),
            ("Mozilla", "Firefox"),
            ("Microsoft", "WordPad"),
            ("Adobe", "Reader and Acrobat"),
            ("Oracle", "Java SE and JRockit"),
            ("7-Zip", "7-Zip"),
        ] {
            assert!(
                c.iter().any(|e| e.editeur == editeur && e.produit == produit),
                "{editeur} {produit}"
            );
        }
    }

    /// Les bornes de `--jours` (1 et 3650) et au-delà : le premier jour se calcule sans déborder ni paniquer.
    /// Un catalogue inventé de `n` entrées, avec son `count` et sa `dateReleased` quand on les donne.
    fn catalogue_invente(n: u64, count: Option<u64>, date: Option<&str>) -> Vec<u8> {
        let failles: Vec<serde_json::Value> = (0..n)
            .map(|i| serde_json::json!({"cveID": format!("CVE-2099-{:05}", i), "dateAdded": "2099-01-02"}))
            .collect();
        let mut v = serde_json::json!({"title": "Catalogue d'essai", "vulnerabilities": failles});
        if let Some(c) = count {
            v["count"] = c.into();
        }
        if let Some(d) = date {
            v["dateReleased"] = d.into();
        }
        serde_json::to_vec(&v).unwrap()
    }

    const DATE: &str = "2099-03-04T05:06:07.1234Z";

    /// La mesure : `dateReleased` en secondes et le nombre d'entrées lues, qui doit égaler `count` ; la garde refuse
    /// un `count` faux ou absent, une date absente ou illisible, et moins de 1 000 entrées.
    #[test]
    fn mesure_et_garde_du_catalogue() {
        let juge = |o: &[u8]| crate::socle::cache::juger(&GARDE, None, o);
        let m = juge(&catalogue_invente(1_000, Some(1_000), Some(DATE))).unwrap();
        assert_eq!(m.entrees, 1_000);
        assert_eq!(m.date, chrono::DateTime::parse_from_rfc3339(DATE).unwrap().timestamp());
        for (octets, attendu) in [
            (
                catalogue_invente(1_000, Some(1_001), Some(DATE)),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, Some(999), Some(DATE)),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, None, Some(DATE)),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, Some(1_000), None),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, Some(1_000), Some("hier")),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(999, Some(999), Some(DATE)),
                Invraisemblance::SousPlancher,
            ),
        ] {
            assert_eq!(juge(&octets), Err(attendu));
        }
        // Un `count` écrit en texte n'est pas un nombre.
        let mut v: serde_json::Value = serde_json::from_slice(&catalogue_invente(1_000, None, Some(DATE))).unwrap();
        v["count"] = "1000".into();
        assert_eq!(
            juge(&serde_json::to_vec(&v).unwrap()),
            Err(Invraisemblance::MesureIllisible)
        );
        // La copie réduite du vrai catalogue se mesure (son `count` tient), mais reste sous le plancher.
        let extrait = include_bytes!("../../assets/essais/kev-extrait.json");
        assert_eq!(mesurer(extrait).map(|m| m.entrees), Some(16));
        assert_eq!(juge(extrait), Err(Invraisemblance::SousPlancher));
    }

    /// De bout en bout, avec la vraie garde et un serveur local : un catalogue rejoué (plus vieux d'un jour) est
    /// refusé et la copie d'avant sert ; un catalogue au `count` faux aussi.
    #[test]
    fn catalogue_rejoue_refuse() {
        use std::io::{Read, Write};
        let lieu = ("essai-kev-garde", "kev.json");
        let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
        let recu = |corps: Vec<u8>| {
            let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let adresse = format!("http://{}/kev.json", ecoute.local_addr().unwrap());
            let fil = std::thread::spawn(move || {
                let (mut prise, _) = ecoute.accept().unwrap();
                prise.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let _ = prise.read(&mut [0u8; 4096]);
                let tete = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    corps.len()
                );
                let _ = prise.write_all(&[tete.as_bytes(), &corps].concat());
            });
            let l = crate::socle::cache::liste_gardee(
                crate::http::Demande::get(&adresse, Duration::from_secs(5)),
                lieu,
                Duration::ZERO,
                |o| analyser(o).is_some(),
                &GARDE,
            );
            fil.join().unwrap();
            l
        };
        let bonne = catalogue_invente(1_500, Some(1_500), Some(DATE));
        assert_eq!(recu(bonne.clone()).manque, None);
        for (corps, refus) in [
            (
                catalogue_invente(1_500, Some(1_500), Some("2099-03-03T05:06:07.1234Z")),
                Invraisemblance::Recul,
            ),
            (
                catalogue_invente(1_500, Some(1_400), Some(DATE)),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, Some(1_000), Some(DATE)),
                Invraisemblance::Retrecie,
            ),
        ] {
            let l = recu(corps);
            assert_eq!(l.manque, Some(crate::socle::cache::Echec::Invraisemblable(refus)));
            assert_eq!(l.copie.map(|c| c.0), Some(bonne.clone()));
        }
        let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
    }

    #[test]
    fn depuis_aux_bornes() {
        let d = |t: &str| NaiveDate::parse_from_str(t, "%Y-%m-%d").unwrap();
        assert_eq!(depuis(d("2026-11-16"), 1), d("2026-11-15"));
        assert_eq!(depuis(d("2026-11-16"), 3650), d("2016-11-18"));
        assert_eq!(depuis(NaiveDate::MIN, 3650), NaiveDate::MIN);
        assert!(depuis(d("2026-11-16"), u32::MAX) < d("1000-01-01"));
    }

    #[test]
    fn recentes_d_abord_et_celles_d_ici_en_tete() {
        let e = |cve: &str, d: &str| Exploitee {
            cve: cve.into(),
            ajoutee: NaiveDate::parse_from_str(d, "%Y-%m-%d").ok(),
            editeur: String::new(),
            produit: String::new(),
            nom: String::new(),
            rancongiciel: false,
        };
        let cat = [
            e("CVE-1", "2026-10-01"),
            e("CVE-2", "2026-10-20"),
            e("CVE-3", "2026-10-16"),
            e("CVE-4", "sans date"),
        ];
        let depuis = NaiveDate::parse_from_str("2026-10-15", "%Y-%m-%d").unwrap();
        let ordre = |ici: &[&str]| -> Vec<String> {
            let ici: std::collections::HashSet<String> = ici.iter().map(|s| (*s).to_string()).collect();
            recentes(&cat, depuis, &ici).iter().map(|e| e.cve.clone()).collect()
        };
        // Trop vieille ou sans date : hors de la liste ; la plus récente d'abord.
        assert_eq!(ordre(&[]), ["CVE-2", "CVE-3"]);
        // Celle qui touche cet ordinateur passe en tête.
        assert_eq!(ordre(&["CVE-3"]), ["CVE-3", "CVE-2"]);
    }
}
