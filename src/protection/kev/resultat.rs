//! Le résultat des dernières failles exploitées (`modele::resultat`), pour `vanguard dernieres-failles --json` : les
//! failles que la CISA a ajoutées à son catalogue ces derniers jours, sans l'écran, versées au rapport
//! (`examens/PRO-KEV-001.json`) et au journal.
//!
//! Deux lectures font la couverture : le catalogue, et les CVE des paquets de cet ordinateur. Sans catalogue, rien
//! n'est conclu (couverture nulle). Une copie de plus d'un jour peut manquer les derniers ajouts ; sans les CVE d'ici,
//! une faille listée n'est jamais dite « ne touche pas cet ordinateur » : non vérifié, jamais compté sain ; de même
//! quand ces CVE viennent avec une réserve (copie du suivi pas à jour, entrées écartées, paquets illisibles, variantes,
//! ou suivi peu tenu) : une faille trouvée reste critique, une faille absente n'est pas dite saine. Une liste reçue que
//! la garde a refusée (rejouée, amputée ?), ou que la CISA n'a pas republiée depuis deux semaines, se dit de même :
//! jamais un « sain » muet, et jamais « aucune faille ajoutée » sans une liste crue et fraîche (`reserves`).
//!
//! L'EPSS de FIRST (`classement_epss`) nomme, en plus, les failles des paquets d'ici absentes du catalogue mais
//! probables (au moins `epss::SEUIL`), en moyen ; il ne baisse rien. Sans classement, la réserve « classement EPSS
//! non disponible » est dite : jamais un « sain » muet.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

#[cfg(test)]
use crate::cache::Invraisemblance;
use std::collections::HashSet;
use std::fmt::Write;
#[cfg(test)]
use std::time::Duration;

use chrono::NaiveDate;

use super::{CvesIci, Exploitee, Lu, ajouts, depuis, reserves};
use crate::machine::{Constat, alerte, impossible_par, ok};
use crate::modele::raison::Echec;
use crate::modele::resultat::{Couverture, Resultat, nom_sans_piege};
use crate::modele::{Objet, Raison};
use crate::protection::classement_epss::{Classement, non_disponible, pour_cent};
use crate::risk::Niveau;
use crate::{tr, trf};

/// L'identifiant de l'outil (`modele::registre::OUTILS`).
pub(crate) const ID: &str = "PRO-KEV-001";

const CAT: &str = "Failles connues";

/// Au-delà, les failles se résument en une ligne : la CISA en ajoute parfois des dizaines d'un coup (`--jours 365`).
const FAILLES_MONTREES: usize = 30;

type Debut = (chrono::DateTime<chrono::Utc>, std::time::Instant);

/// Le résultat d'après le catalogue lu (avec l'âge de sa copie) ; les CVE d'ici ne sont lues (`ici`) que s'il y a un
/// catalogue à rapprocher, et classées par l'EPSS (`epss`) que s'il y en a.
pub(super) fn resultat(
    catalogue: Result<Lu, Echec>,
    jours: u32,
    aujourd_hui: NaiveDate,
    ici: impl FnOnce() -> Result<CvesIci, Echec>,
    epss: impl FnOnce(&HashSet<String>) -> Result<Classement, Echec>,
    debut: Debut,
) -> Resultat {
    let (constats, couverture) = juger(catalogue, jours, aujourd_hui, ici, epss);
    Resultat::nouveau(ID, debut, &constats, couverture)
}

/// Les failles des paquets d'ici que l'EPSS dit probables (au moins `epss::SEUIL`) et que le catalogue de la CISA
/// (`catalogue`, entier) ne liste pas, la plus probable d'abord : la phrase, la même pour l'écran et le résultat.
pub(super) fn texte_epss(classement: &Classement, ici: &HashSet<String>, catalogue: &[Exploitee]) -> Option<String> {
    let au_kev: HashSet<&str> = catalogue.iter().map(|e| e.cve.as_str()).collect();
    let elevees: Vec<String> = classement
        .elevees(ici.iter().map(String::as_str), &|c| au_kev.contains(c))
        .into_iter()
        .map(|(cve, score)| format!("{cve} ({})", pour_cent(score)))
        .collect();
    // `ui::resume`, sans l'interface (un résultat n'en dépend pas) : les dix premières, puis le compte du reste.
    let reste = elevees.len().saturating_sub(10);
    let mut liste = elevees
        .iter()
        .take(10)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if reste > 0 {
        liste += &trf!(" (et {reste} autre(s))", " (and {reste} more)");
    }
    (!elevees.is_empty()).then(|| {
        trf!(
            "Probabilité d'exploitation élevée selon l'EPSS de FIRST, hors catalogue de la CISA, pour des failles des paquets de cet ordinateur : {}. Le bilan (Failles connues) dit quoi mettre à jour.",
            "High exploitation probability according to FIRST's EPSS, outside CISA's catalog, for flaws of this computer's packages: {}. The check-up (Known flaws) says what to update.",
            liste
        )
    })
}

/// Le jugement seul, sans l'heure : ce que le corpus de détection exerce (`corpus`).
fn juger(
    catalogue: Result<Lu, Echec>,
    jours: u32,
    aujourd_hui: NaiveDate,
    ici: impl FnOnce() -> Result<CvesIci, Echec>,
    epss: impl FnOnce(&HashSet<String>) -> Result<Classement, Echec>,
) -> (Vec<Constat>, Couverture) {
    let lu = match catalogue {
        Ok(c) => c,
        Err(e) => {
            let raison = e.to_string();
            let c = impossible_par(
                CAT,
                Raison::Illisible(raison.clone()),
                trf!(
                    "Catalogue des failles exploitées (CISA) pas lu : {}. Rien n'est conclu : non vérifié.",
                    "Exploited flaws catalog (CISA) not read: {}. Nothing concluded: not verified.",
                    raison
                ),
            );
            return (
                vec![c],
                Couverture {
                    verifies: 0,
                    non_verifies: vec![trf!(
                        "catalogue de la CISA pas lu : {}",
                        "CISA catalog not read: {}",
                        raison
                    )],
                },
            );
        }
    };
    let mut verifies = 1u32;
    // La copie pas rafraîchie, la liste reçue refusée, la liste figée chez la CISA : les mêmes phrases qu'à l'écran.
    let reserves = reserves(&lu);
    let mut non_verifies = reserves.clone();
    let catalogue = lu.failles;
    let (ici, reserve_ici) = match ici() {
        Ok(lu) => {
            verifies = verifies.saturating_add(1);
            let reserve = (!lu.reserves.is_empty()).then(|| lu.reserves.join(" ; "));
            if let Some(r) = &reserve {
                non_verifies.push(trf!(
                    "failles rapprochées des paquets de cet ordinateur sous réserve : {}",
                    "flaws matched against this computer's packages with a caveat: {}",
                    r
                ));
            }
            (Some(lu.cves), reserve)
        }
        Err(raison) => {
            non_verifies.push(trf!(
                "failles pas rapprochées des paquets de cet ordinateur : {}",
                "flaws not matched against this computer's packages: {}",
                raison
            ));
            (None, None)
        }
    };
    let etat = match (&ici, &reserve_ici) {
        (None, _) => Ici::Inconnu,
        (Some(_), Some(r)) => Ici::SousReserve(r),
        (Some(_), None) => Ici::Connu,
    };
    let vide = HashSet::new();
    let choix = ajouts(
        &catalogue,
        depuis(aujourd_hui, jours),
        aujourd_hui,
        ici.as_ref().unwrap_or(&vide),
    );
    let liste = choix.liste;
    if let Some(raison) = &choix.reserve {
        non_verifies.push(raison.clone());
    }
    let touche = |e: &Exploitee| ici.as_ref().is_some_and(|i| i.contains(&e.cve));
    let mut constats: Vec<Constat> = liste
        .iter()
        .take(FAILLES_MONTREES)
        .map(|e| constat(e, touche(e), etat, aujourd_hui))
        .collect();
    let reste: Vec<&Exploitee> = liste.iter().skip(FAILLES_MONTREES).copied().collect();
    if !reste.is_empty() {
        let touchent = reste.iter().filter(|e| touche(e)).count();
        // Le reste peut inclure des correspondances locales sans date.
        let texte = trf!(
            "… et {} autre(s) faille(s). Liste entière dans « vanguard dernieres-failles ».",
            "… and {} other flaw(s). Full list in “vanguard latest-flaws”.",
            reste.len()
        );
        constats.push(match etat {
            _ if touchent > 0 => alerte(CAT, Niveau::Critique, texte),
            Ici::Connu => ok(CAT, texte),
            Ici::SousReserve(r) => impossible_par(CAT, Raison::Illisible(r.to_string()), texte),
            Ici::Inconnu => impossible_par(CAT, Raison::Illisible(cves_inconnues()), texte),
        });
    }
    // L'EPSS, seulement s'il y a des CVE d'ici à classer : ses failles probables après les failles exploitées d'ici
    // (critiques, en tête) ; sans classement, la réserve, jamais un « sain » muet.
    if let Some(cves) = ici.as_ref().filter(|c| !c.is_empty()) {
        match epss(cves) {
            Ok(classement) => {
                // Une liste qui ne note pas la plupart des CVE d'ici n'est pas comptée lue : sa note devient une
                // réserve. Quelques CVE sans score (trop récentes, rejetées) ne font pas douter de la liste.
                if classement.suspect {
                    non_verifies.extend(classement.sans_score.iter().cloned());
                } else {
                    verifies = verifies.saturating_add(1);
                }
                non_verifies.extend(classement.reserves.iter().cloned());
                if let Some(texte) = texte_epss(&classement, cves, &catalogue) {
                    let rang = constats
                        .iter()
                        .take_while(|c| c.probleme == Some(Niveau::Critique))
                        .count();
                    constats.insert(rang, alerte(CAT, Niveau::Moyen, texte));
                }
            }
            Err(raison) => non_verifies.push(non_disponible(&raison.to_string())),
        }
    }
    if liste.is_empty() {
        // Une date d'ajout inconnue ne permet même pas de conclure
        // qu'il n'y a pas d'ajout dans la copie lue.
        constats.push(match (choix.reserve, reserves.first()) {
            (Some(raison), _) => impossible_par(
                CAT,
                Raison::Illisible(raison.clone()),
                trf!("{raison}. Période non vérifiée.", "{raison}. Period not verified."),
            ),
            (None, None) => ok(
                CAT,
                trf!(
                    "Aucune faille ajoutée au catalogue de la CISA ces {} derniers jours.",
                    "No flaw added to CISA's catalog in the last {} days.",
                    jours
                ),
            ),
            (None, Some(raison)) => impossible_par(
                CAT,
                Raison::Illisible(raison.clone()),
                trf!(
                    "Aucune faille ajoutée ces {} derniers jours dans la copie lue, mais elle peut manquer les derniers ajouts : {}. Non vérifié.",
                    "No flaw added in the last {} days in the copy read, but it may miss the latest additions: {}. Not verified.",
                    jours,
                    raison
                ),
            ),
        });
    }
    (constats, Couverture { verifies, non_verifies })
}

/// PRO-KEV-001 au corpus de détection : `catalogue|CVE|AAAA-MM-JJ|éditeur|produit|nom` (une faille du catalogue de la
/// CISA, inventée), `ici|CVE` (une CVE des paquets de cet ordinateur) et `epss|CVE|score` (inventé : un EPSS forgé à 0
/// ne baisse pas une faille du catalogue), jugés au 10 novembre 2026, sur 7 jours.
#[cfg(test)]
pub(crate) fn corpus(e: &crate::modele::corpus::Entree) -> Vec<Constat> {
    let catalogue = e
        .de("catalogue")
        .iter()
        .filter_map(|c| match c.as_slice() {
            [cve, date, editeur, produit, nom] => Some(Exploitee {
                cve: (*cve).to_string(),
                ajoutee: NaiveDate::parse_from_str(date, "%Y-%m-%d").ok(),
                editeur: (*editeur).to_string(),
                produit: (*produit).to_string(),
                nom: (*nom).to_string(),
                rancongiciel: false,
            }),
            _ => None,
        })
        .collect();
    let ici: HashSet<String> = e
        .de("ici")
        .iter()
        .filter_map(|c| c.first().map(|v| (*v).to_string()))
        .collect();
    let jour = NaiveDate::from_ymd_opt(2026, 11, 10).unwrap_or_default();
    let lu = Lu {
        failles: catalogue,
        age: Duration::from_hours(1),
        age_source: Some(Duration::from_hours(1)),
        refus: None,
    };
    let scores: Vec<(String, f64)> = e
        .de("epss")
        .iter()
        .filter_map(|c| match c.as_slice() {
            [cve, score] => Some(((*cve).to_string(), score.parse().ok()?)),
            _ => None,
        })
        .collect();
    let scores: Vec<(&str, f64)> = scores.iter().map(|(c, s)| (c.as_str(), *s)).collect();
    juger(
        Ok(lu),
        7,
        jour,
        || {
            Ok(CvesIci {
                cves: ici,
                reserves: Vec::new(),
            })
        },
        |_| Ok(Classement::pour_essai(&scores, &[])),
    )
    .0
}

/// Ce que l'on sait des CVE des paquets de cet ordinateur, pour juger une faille absente d'elles.
#[derive(Clone, Copy)]
enum Ici<'a> {
    /// Toutes connues : absente, la faille ne touche aucun paquet suivi.
    Connu,
    /// Connues sous cette réserve : une faille trouvée reste vraie, une absente ne prouve rien.
    SousReserve(&'a str),
    /// Pas lues.
    Inconnu,
}

fn cves_inconnues() -> String {
    tr!(
        "CVE des paquets de cet ordinateur inconnues",
        "CVEs of this computer's packages unknown"
    )
    .to_string()
}

/// Le constat d'une faille listée : un problème critique si elle touche un paquet d'ici (exploitée pour de vrai) ;
/// sinon sain seulement si les CVE d'ici sont toutes connues, sans réserve.
fn constat(e: &Exploitee, touche: bool, ici: Ici<'_>, aujourd_hui: NaiveDate) -> Constat {
    let date = e.date_affichee(aujourd_hui);
    let mut texte = format!(
        "{date} · {} · {} {} : {}",
        e.cve,
        nom_sans_piege(&e.editeur, 60),
        nom_sans_piege(&e.produit, 60),
        nom_sans_piege(&e.nom, 160)
    );
    if e.rancongiciel {
        texte.push_str(tr!(" — utilisée par des rançongiciels", " — used by ransomware"));
    }
    let c = if touche {
        texte.push_str(tr!(
            " — touche un paquet de cet ordinateur : le bilan (Failles connues) dit quoi mettre à jour.",
            " — affects a package on this computer: the check-up (Known flaws) says what to update."
        ));
        alerte(CAT, Niveau::Critique, texte)
    } else {
        match ici {
            Ici::Connu => {
                texte.push_str(tr!(
                    " — ne touche aucun paquet suivi de cet ordinateur.",
                    " — affects no tracked package on this computer."
                ));
                ok(CAT, texte)
            }
            Ici::SousReserve(r) => {
                let _ = write!(
                    texte,
                    "{}",
                    trf!(
                        " — absente du suivi pour cet ordinateur, mais pas vérifiée : {}.",
                        " — absent from the tracker for this computer, but not checked: {}.",
                        r
                    )
                );
                impossible_par(CAT, Raison::Illisible(r.to_string()), texte)
            }
            Ici::Inconnu => {
                texte.push_str(tr!(
                    " — pas pu dire si elle touche cet ordinateur.",
                    " — could not tell whether it affects this computer."
                ));
                impossible_par(CAT, Raison::Illisible(cves_inconnues()), texte)
            }
        }
    };
    c.avec_objet(Objet::de("cve", &e.cve))
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    /// `super::resultat` sans aucun score EPSS (un classement lu, vide).
    fn resultat(
        catalogue: Result<Lu, Echec>,
        jours: u32,
        aujourd_hui: NaiveDate,
        ici: impl FnOnce() -> Result<CvesIci, Echec>,
        debut: Debut,
    ) -> Resultat {
        super::resultat(catalogue, jours, aujourd_hui, ici, |_| Ok(Classement::default()), debut)
    }

    fn debut() -> Debut {
        (chrono::Utc::now(), std::time::Instant::now())
    }

    fn jour(d: &str) -> NaiveDate {
        NaiveDate::parse_from_str(d, "%Y-%m-%d").unwrap()
    }

    /// Une faille inventée.
    fn faille(cve: &str, d: &str) -> Exploitee {
        Exploitee {
            cve: cve.into(),
            ajoutee: Some(jour(d)),
            editeur: "Exemple".into(),
            produit: "Lecteur".into(),
            nom: "Exemple Lecteur Remote Code Execution".into(),
            rancongiciel: false,
        }
    }

    fn ici(cves: &[&str]) -> CvesIci {
        CvesIci {
            cves: cves.iter().map(|c| (*c).to_string()).collect(),
            reserves: Vec::new(),
        }
    }

    const UNE_HEURE: Duration = Duration::from_hours(1);

    /// Un catalogue lu, sans refus de la garde.
    fn lu(failles: Vec<Exploitee>, age: Duration) -> Lu {
        Lu {
            failles,
            age,
            age_source: Some(UNE_HEURE),
            refus: None,
        }
    }

    #[test]
    fn ajout_sans_date_ici_reste_critique() {
        let juge = || {
            let mut e = faille("CVE-2026-0123", "2026-11-09");
            e.ajoutee = None;
            super::resultat(
                Ok(lu(vec![e], UNE_HEURE)),
                7,
                jour("2026-11-10"),
                || Ok(ici(&["CVE-2026-0123"])),
                |_| Ok(Classement::pour_essai(&[("CVE-2026-0123", 0.87)], &[])),
                debut(),
            )
        };
        for (r, mot) in [
            (juge(), "date d'ajout"),
            (crate::langue::en_anglais(juge), "date added"),
        ] {
            assert_eq!(r.pire(), Some(Niveau::Critique));
            assert_eq!(r.constats.len(), 1);
            let c = &r.constats[0];
            assert_eq!(c.objet.as_deref(), Some("cve:CVE-2026-0123"));
            assert!(c.message.contains(mot), "{}", c.message);
            assert!(r.couverture.non_verifies.iter().any(|t| t.contains(mot)));
            let json = crate::modele::resultat::json(&r);
            assert!(json.contains(mot) && json.contains("CVE-2026-0123"));
            assert!(!json.contains("Aucune faille") && !json.contains("No flaw added"));
        }
    }

    #[test]
    fn ajout_futur_ou_absent_hors_machine() {
        for d in [None, Some(jour("2026-11-11"))] {
            let mut e = faille("CVE-2026-0123", "2026-11-09");
            e.ajoutee = d;
            let r = resultat(
                Ok(lu(vec![e], UNE_HEURE)),
                7,
                jour("2026-11-10"),
                || Ok(ici(&[])),
                debut(),
            );
            assert_eq!(r.verdict(), "non-verifie");
            assert_eq!(r.constats[0].etat, "non-verifie");
            assert!(r.constats[0].message.contains("date d'ajout"));
            assert_eq!(r.couverture.non_verifies.len(), 1);
            let json = crate::modele::resultat::json(&r);
            assert!(!json.contains("Aucune faille") && !json.contains("2026-11-11 ·"));
        }
    }

    #[test]
    fn trente_et_une_locales_dont_une_sans_date() {
        let mut cat: Vec<_> = (0..31)
            .map(|i| faille(&format!("CVE-2026-{i:04}"), "2026-11-10"))
            .collect();
        cat[0].ajoutee = None;
        let locales = CvesIci {
            cves: cat.iter().map(|e| e.cve.clone()).collect(),
            reserves: Vec::new(),
        };
        let r = resultat(Ok(lu(cat, UNE_HEURE)), 7, jour("2026-11-10"), || Ok(locales), debut());
        assert_eq!(r.constats.len(), FAILLES_MONTREES + 1);
        let reste = r.constats.last().unwrap();
        assert_eq!(reste.niveau, Some(Niveau::Critique));
        assert!(reste.message.contains(" 1 ") && !reste.message.contains("ajoutée(s) ces"));
        assert_eq!(r.couverture.non_verifies.len(), 1);
    }

    /// Sans catalogue (pas d'Internet, sans copie) : couverture nulle, la raison dite, les CVE d'ici jamais lues.
    #[test]
    fn sans_catalogue_couverture_nulle() {
        let r = resultat(
            Err(Echec::echoue("essai", "pas d'Internet ?")),
            7,
            jour("2026-11-10"),
            || panic!("rien à rapprocher"),
            debut(),
        );
        assert_eq!((r.couverture.verifies, r.verdict()), (0, "non-verifie"));
        assert!(r.couverture.non_verifies[0].contains("Internet"));
        assert_eq!(r.constats.len(), 1);
    }

    /// Une faille qui touche un paquet d'ici : critique, objet « cve:… », en tête ; les autres saines.
    #[test]
    fn faille_d_ici_trouvee() {
        let cat = vec![
            faille("CVE-2026-0001", "2026-11-08"),
            faille("CVE-2026-0002", "2026-11-09"),
        ];
        let r = resultat(
            Ok(lu(cat, UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || Ok(ici(&["CVE-2026-0001"])),
            debut(),
        );
        // Trois sources lues : le catalogue, les CVE d'ici, le classement EPSS.
        assert_eq!((r.couverture.verifies, r.verdict()), (3, "probleme"));
        assert_eq!(r.pire(), Some(Niveau::Critique));
        assert_eq!(r.constats[0].objet.as_deref(), Some("cve:CVE-2026-0001"));
        assert_eq!(r.constats[1].etat, "sain");
    }

    /// Rien d'ajouté dans la période, tout lu : sain ; une faille trop vieille n'est pas listée.
    #[test]
    fn rien_de_recent_sain() {
        let r = resultat(
            Ok(lu(vec![faille("CVE-2025-0001", "2025-01-01")], UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || Ok(ici(&[])),
            debut(),
        );
        assert_eq!(r.verdict(), "sain");
        assert_eq!(r.constats.len(), 1);
    }

    /// Les CVE d'ici inconnues (Windows, pas Arch, hors ligne) ou une copie de plus d'un jour : partiel, jamais
    /// sain, même sans aucune faille d'ici.
    #[test]
    fn partiel_jamais_sain() {
        let cat = || vec![faille("CVE-2026-0002", "2026-11-09")];
        let r = resultat(
            Ok(lu(cat(), UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || Err(Echec::echoue("essai", "hors ligne")),
            debut(),
        );
        assert_eq!((r.couverture.verifies, r.verdict()), (1, "non-verifie"));
        assert_eq!(r.constats[0].etat, "non-verifie");
        let r = resultat(
            Ok(lu(cat(), Duration::from_hours(50))),
            7,
            jour("2026-11-10"),
            || Ok(ici(&[])),
            debut(),
        );
        assert_eq!(r.verdict(), "non-verifie");
        assert!(r.couverture.non_verifies[0].contains("2 jours"));
    }

    /// Relecture de FM-1 : jamais « aucune faille ajoutée » (sain) sans liste crue et fraîche. Une copie vieille de
    /// 24 h tout juste, une liste refusée, une liste que la CISA n'a pas republiée depuis 15 jours ou à la date
    /// illisible : non vérifié, la raison dite, dans le constat, la couverture et `--json`.
    #[test]
    fn jamais_aucune_faille_sans_liste_fraiche() {
        let vide = |lu: Lu| resultat(Ok(lu), 7, jour("2026-11-10"), || Ok(ici(&[])), debut());
        let cas = [
            (lu(vec![], super::super::FRAICHE), "pas rafraîchie"),
            (
                Lu {
                    refus: Some(Invraisemblance::Retrecie),
                    ..lu(vec![], UNE_HEURE)
                },
                "refusé",
            ),
            (
                Lu {
                    // L'âge de la liste à la prise de la copie (d'une heure) : 15 jours.
                    age_source: Some(Duration::from_hours(15 * 24 + 1)),
                    ..lu(vec![], UNE_HEURE)
                },
                "pas mis à jour par la CISA depuis 15 jours quand la copie a été prise",
            ),
            (
                Lu {
                    age_source: None,
                    ..lu(vec![], UNE_HEURE)
                },
                "dans le futur",
            ),
        ];
        for (lu, mot) in cas {
            let r = vide(lu);
            assert_eq!(r.verdict(), "non-verifie", "{mot}");
            assert_eq!(r.constats.len(), 1);
            assert_eq!(r.constats[0].etat, "non-verifie", "{mot}");
            assert!(r.constats[0].message.contains(mot), "{}", r.constats[0].message);
            assert!(r.couverture.non_verifies.iter().any(|n| n.contains(mot)), "{mot}");
            let json = crate::modele::resultat::json(&r);
            assert!(json.contains(mot), "{json}");
        }
        // Treize jours sans republication : rien à redire.
        let r = vide(Lu {
            age_source: Some(Duration::from_hours(13 * 24)),
            ..lu(vec![], UNE_HEURE)
        });
        assert_eq!(r.verdict(), "sain");
    }

    /// Une liste reçue refusée par la garde (rejouée) : la copie d'avant sert, même fraîche le verdict n'est jamais
    /// « sain » et la note dit pourquoi, en français comme en anglais (sans un mot de français).
    #[test]
    fn refus_de_la_garde_dit() {
        let refusee = |age| {
            resultat(
                Ok(Lu {
                    refus: Some(Invraisemblance::Recul),
                    ..lu(vec![faille("CVE-2025-0001", "2025-01-01")], age)
                }),
                7,
                jour("2026-11-10"),
                || Ok(ici(&[])),
                debut(),
            )
        };
        let r = refusee(UNE_HEURE * 30);
        assert_eq!(r.verdict(), "non-verifie");
        let note = &r.couverture.non_verifies[0];
        assert!(
            note.contains("refusé") && note.contains("plus ancienne") && note.contains("30 h"),
            "{note}"
        );
        let r = crate::langue::en_anglais(|| refusee(UNE_HEURE));
        assert_eq!(r.verdict(), "non-verifie");
        let note = &r.couverture.non_verifies[0];
        assert!(note.contains("refused") && note.contains("older than"), "{note}");
        let francais = ["copie", "ancienne", "liste ", "sert encore", " de la "];
        assert!(note.is_ascii() && !francais.iter().any(|m| note.contains(m)), "{note}");
        // Sans refus et fraîche : sain, comme avant.
        assert_eq!(
            resultat(
                Ok(lu(vec![], UNE_HEURE)),
                7,
                jour("2026-11-10"),
                || Ok(ici(&[])),
                debut()
            )
            .verdict(),
            "sain"
        );
    }

    /// Plafonné : 30 failles montrées, le reste résumé ; un nom piégé venu du catalogue sort inoffensif.
    #[test]
    fn liste_plafonnee() {
        let mut cat: Vec<Exploitee> = (0..45)
            .map(|i| faille(&format!("CVE-2026-{i:04}"), "2026-11-09"))
            .collect();
        cat[3].nom = "x\u{1b}[2Ky\u{202e}".into();
        let r = resultat(Ok(lu(cat, UNE_HEURE)), 7, jour("2026-11-10"), || Ok(ici(&[])), debut());
        assert_eq!(r.constats.len(), FAILLES_MONTREES + 1);
        assert!(r.constats.last().unwrap().message.contains(" 15 "));
        assert!(
            r.constats
                .iter()
                .all(|c| !c.message.contains('\u{1b}') && !c.message.contains('\u{202e}'))
        );
        assert_eq!(r.verdict(), "sain");
    }

    /// Relecture de FM-2 : les CVE d'ici rendues avec une réserve (copie du suivi vieille, entrée écartée, fiche de
    /// pacman illisible, variante) ne disent jamais « ne touche aucun paquet » : la faille trouvée reste critique,
    /// une faille absente est non vérifiée avec la réserve en raison, comme la ligne du reste ; la couverture le dit.
    #[test]
    fn cves_d_ici_sous_reserve() {
        let cat = || -> Vec<Exploitee> {
            (1..=32)
                .map(|i| faille(&format!("CVE-2026-{:04}", 100 + i), "2026-11-09"))
                .collect()
        };
        let reserve = |reserves: &[&str]| {
            let mut i = ici(&["CVE-2026-0101"]);
            i.reserves = reserves.iter().map(|r| (*r).to_string()).collect();
            i
        };
        let r = resultat(
            Ok(lu(cat(), UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || {
                Ok(reserve(&[
                    "copie vieille de 3 jours",
                    "1 paquet(s) variante(s) d'un paquet suivi, non jugé(s)",
                ]))
            },
            debut(),
        );
        assert_eq!(r.constats[0].objet.as_deref(), Some("cve:CVE-2026-0101"));
        assert_eq!(
            (r.constats[0].etat.as_str(), r.constats[0].niveau),
            ("probleme", Some(Niveau::Critique))
        );
        let absente = &r.constats[1];
        assert_eq!(absente.etat, "non-verifie", "{}", absente.message);
        assert!(
            absente.message.ends_with(
                " — absente du suivi pour cet ordinateur, mais pas vérifiée : copie vieille de 3 jours ; 1 paquet(s) \
                 variante(s) d'un paquet suivi, non jugé(s)."
            ),
            "{}",
            absente.message
        );
        assert!(r.constats.iter().all(|c| !c.message.contains("ne touche aucun paquet")));
        let reste = r.constats.last().unwrap();
        assert!(reste.message.starts_with("… et 2 autre(s)"), "{}", reste.message);
        assert_eq!(reste.etat, "non-verifie");
        assert!(
            r.couverture.non_verifies.iter().any(|n| n
                == "failles rapprochées des paquets de cet ordinateur sous réserve : copie vieille de 3 jours ; 1 \
                    paquet(s) variante(s) d'un paquet suivi, non jugé(s)"),
            "{:?}",
            r.couverture.non_verifies
        );
        assert_eq!(r.verdict(), "probleme");
        // Sans réserve, la même absente est saine (« ne touche aucun paquet suivi »).
        let r = resultat(
            Ok(lu(cat(), UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || Ok(reserve(&[])),
            debut(),
        );
        assert_eq!(r.constats[1].etat, "sain");
        assert!(
            r.constats[1]
                .message
                .ends_with(" — ne touche aucun paquet suivi de cet ordinateur.")
        );
        let en = crate::langue::en_anglais(|| {
            resultat(
                Ok(lu(cat(), UNE_HEURE)),
                7,
                jour("2026-11-10"),
                || Ok(reserve(&["old copy"])),
                debut(),
            )
        });
        assert!(
            en.constats[1]
                .message
                .ends_with(" — absent from the tracker for this computer, but not checked: old copy."),
            "{}",
            en.constats[1].message
        );
    }

    /// R5 : une faille d'ici au catalogue reste critique même avec un EPSS forgé à 0 ; une faille d'ici hors
    /// catalogue mais probable (au moins le seuil) est nommée en moyen, après les critiques ; sous le seuil, rien.
    #[test]
    fn epss_monte_jamais_ne_baisse() {
        let cat = || vec![faille("CVE-2026-0001", "2026-11-09")];
        let ici_ = || Ok(ici(&["CVE-2026-0001", "CVE-2026-0777", "CVE-2026-0888"]));
        let scores = [
            ("CVE-2026-0001", 0.0),
            ("CVE-2026-0777", 0.42),
            ("CVE-2026-0888", 0.099),
        ];
        let r = super::resultat(
            Ok(lu(cat(), UNE_HEURE)),
            7,
            jour("2026-11-10"),
            ici_,
            |_| Ok(Classement::pour_essai(&scores, &[])),
            debut(),
        );
        assert_eq!(r.constats[0].objet.as_deref(), Some("cve:CVE-2026-0001"));
        assert_eq!(r.constats[0].niveau, Some(Niveau::Critique));
        let epss = &r.constats[1];
        assert_eq!((epss.etat.as_str(), epss.niveau), ("probleme", Some(Niveau::Moyen)));
        assert!(epss.message.contains("CVE-2026-0777 (42 %)"), "{}", epss.message);
        assert!(!epss.message.contains("CVE-2026-0888") && !epss.message.contains("CVE-2026-0001"));
        assert_eq!(r.pire(), Some(Niveau::Critique));
        // Sans faille du catalogue ici, la probable seule fait un problème moyen, jamais « sain ».
        let r = super::resultat(
            Ok(lu(cat(), UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || Ok(ici(&["CVE-2026-0777"])),
            |_| Ok(Classement::pour_essai(&scores, &[])),
            debut(),
        );
        assert_eq!((r.verdict(), r.pire()), ("probleme", Some(Niveau::Moyen)));
        let en = crate::langue::en_anglais(|| {
            super::resultat(
                Ok(lu(cat(), UNE_HEURE)),
                7,
                jour("2026-11-10"),
                || Ok(ici(&["CVE-2026-0777"])),
                |_| Ok(Classement::pour_essai(&scores, &["old EPSS copy"])),
                debut(),
            )
        });
        let m = &en.constats[0].message;
        assert!(
            m.starts_with("High exploitation probability according to FIRST's EPSS"),
            "{m}"
        );
        assert!(m.contains("CVE-2026-0777 (42%)"), "{m}");
        crate::protection::classement_epss::anglais_pur(m);
        assert!(en.couverture.non_verifies.iter().any(|n| n == "old EPSS copy"));
    }

    /// R5 : sans classement (absent, refusé, panne), rien ne baisse, rien n'est dit faible, la réserve est dite
    /// (verdict « non-verifie » au mieux) ; sans CVE d'ici, l'EPSS n'est pas demandé du tout.
    #[test]
    fn epss_absent_rien_ne_baisse() {
        let cat = || vec![faille("CVE-2026-0001", "2026-11-09")];
        let r = super::resultat(
            Ok(lu(cat(), UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || Ok(ici(&["CVE-2026-0001"])),
            |_| Err(Echec::echoue("essai", "pas d'Internet ?")),
            debut(),
        );
        assert_eq!((r.verdict(), r.pire()), ("probleme", Some(Niveau::Critique)));
        assert!(
            r.couverture
                .non_verifies
                .iter()
                .any(|n| n == "classement EPSS non disponible : pas d'Internet ?"),
            "{:?}",
            r.couverture.non_verifies
        );
        let r = super::resultat(
            Ok(lu(cat(), UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || Ok(ici(&["CVE-2026-0999"])),
            |_| Err(Echec::echoue("essai", "FIRST a répondu 503")),
            debut(),
        );
        assert_eq!(r.verdict(), "non-verifie");
        // Relecture de FM-3 : chaque constat garde exactement le niveau et l'état du même bilan avec un classement
        // lu mais vide (sans aucun score) ; la panne ne baisse rien, ne monte rien, n'efface rien.
        let niveaux = |r: &crate::modele::resultat::Resultat| {
            r.constats
                .iter()
                .map(|c| (c.regle.clone(), c.niveau, c.etat.clone()))
                .collect::<Vec<_>>()
        };
        for cves in [["CVE-2026-0999"], ["CVE-2026-0001"]] {
            let bilan = |classe: &dyn Fn() -> Result<Classement, Echec>| {
                super::resultat(
                    Ok(lu(cat(), UNE_HEURE)),
                    7,
                    jour("2026-11-10"),
                    || Ok(ici(&cves)),
                    |_| classe(),
                    debut(),
                )
            };
            let panne = bilan(&|| Err(Echec::echoue("essai", "FIRST a répondu 503")));
            let vide = bilan(&|| Ok(Classement::default()));
            assert_ne!(panne.constats.len(), 0);
            assert_eq!(niveaux(&panne), niveaux(&vide), "{cves:?}");
        }
        let en = crate::langue::en_anglais(|| {
            super::resultat(
                Ok(lu(cat(), UNE_HEURE)),
                7,
                jour("2026-11-10"),
                || Ok(ici(&["CVE-2026-0999"])),
                |_| Err(Echec::echoue("essai", "no Internet?")),
                debut(),
            )
        });
        let note = en.couverture.non_verifies.iter().find(|n| n.contains("EPSS")).unwrap();
        assert_eq!(note, "EPSS ranking not available: no Internet?");
        crate::protection::classement_epss::anglais_pur(note);
        let r = super::resultat(
            Ok(lu(cat(), UNE_HEURE)),
            7,
            jour("2026-11-10"),
            || Ok(ici(&[])),
            |_| panic!("rien à classer"),
            debut(),
        );
        assert_eq!(r.verdict(), "sain");
    }

    /// Une liste qui ne note aucune des CVE d'ici n'est pas comptée lue : la réserve « sans score » est dite et le
    /// verdict n'est jamais « sain » ; une seule CVE sans score sur trois ne fait pas douter de la liste.
    #[test]
    fn epss_sans_score_pas_compte_lu() {
        let cat = || vec![faille("CVE-2026-0001", "2026-10-01")];
        let cinq = [
            "CVE-2099-0001",
            "CVE-2099-0002",
            "CVE-2099-0003",
            "CVE-2099-0004",
            "CVE-2099-0005",
        ];
        let date = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let liste = || crate::protection::classement_epss::liste_inventee(&date, 100, "");
        let juge = |ici_: &[&str]| {
            let ici_: Vec<&str> = ici_.to_vec();
            super::resultat(
                Ok(lu(cat(), UNE_HEURE)),
                7,
                jour("2026-11-10"),
                || Ok(ici(&ici_)),
                |cves| Ok(Classement::de_liste_pour_essai(liste(), cves).unwrap()),
                debut(),
            )
        };
        let r = juge(&cinq);
        assert_ne!(r.verdict(), "sain");
        assert_eq!((r.couverture.verifies, r.verdict()), (2, "non-verifie"));
        assert_eq!(
            r.couverture.non_verifies,
            ["5 faille(s) sur 5 sans score EPSS (trop récentes ou absentes de la liste) : pas classée(s)"]
        );
        let r = juge(&["CVE-2099-1000001", "CVE-2099-1000002", "CVE-2099-0001"]);
        assert_eq!((r.couverture.verifies, r.verdict()), (3, "sain"));
    }
}
