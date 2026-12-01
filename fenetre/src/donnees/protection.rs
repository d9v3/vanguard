//! `protection --json` : les interrupteurs de la protection. Leur état est un texte dans la langue de Vanguard
//! (« activé », « en pause (temps réel coupé) »…), montré tel quel ; seuls les mots exacts « allumé » et « éteint »
//! prennent une couleur. Tout autre texte reste neutre : la fenêtre ne devine pas qu'un état est bon.

use serde::Deserialize;

use super::{Liste, Texte};

/// Ce que dit l'état, quand il le dit sans détour.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Allure {
    Allume,
    Eteint,
    /// Un autre texte (une pause, un état à finir, des réglages illisibles) : montré sans jugement.
    Nuance,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
struct InterrupteurBrut {
    interrupteur: Texte,
    nom: Texte,
    etat: Texte,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
struct Brut {
    interrupteurs: Liste<InterrupteurBrut>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interrupteur {
    pub id: String,
    pub nom: String,
    pub etat: String,
    pub allure: Allure,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vue {
    pub interrupteurs: Vec<Interrupteur>,
    pub illisibles: usize,
}

impl Vue {
    pub fn compte(&self, allure: Allure) -> usize {
        self.interrupteurs.iter().filter(|i| i.allure == allure).count()
    }

    /// Cet ordinateur est surveillé : la surveillance est posée, et le temps réel n'est pas coupé. Le temps réel seul
    /// ne suffit pas : il vaut « oui » tant que rien ne le coupe, même là où aucune surveillance n'a été posée.
    pub fn veille(&self) -> bool {
        ["temps-reel", "surveillance"].iter().all(|id| {
            let mut du_nom = self.interrupteurs.iter().filter(|i| i.id == *id).peekable();
            du_nom.peek().is_some() && du_nom.all(|i| i.allure == Allure::Allume)
        })
    }
}

/// Ce que la tuile Protection de l'accueil dit d'un coup d'œil. Une baisse n'est jamais adoucie : une protection
/// éteinte est la valeur forte et se nomme ; ce qui n'a pas pu être lu se dit, jamais compté comme allumé.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severite {
    /// Tout ce qui a été lu est allumé, rien d'illisible : pas de point.
    Sain,
    /// Un état en d'autres mots, sans rien d'éteint ni d'illisible : montré sans jugement.
    Nuance,
    /// Une protection éteinte, ou un interrupteur illisible : la couleur d'alerte.
    Alerte,
    /// Aucun interrupteur lu : rien ne permet de dire que c'est allumé.
    Inconnu,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tuile {
    /// Toujours un mot, jamais un nombre seul : le point de couleur s'écrit devant elle (daltonisme).
    pub valeur: String,
    pub phrase: String,
    pub severite: Severite,
}

/// Les noms montrés dans la phrase de la tuile, au plus ; les autres sont comptés (« et 1 autre »). Le détail
/// est sur l'écran Protection, où mène le clic.
const NOMS_TUILE: usize = 2;
/// Un nom ou un état dans la tuile : plus court que sur l'écran Protection, la tuile fait un tiers de largeur.
const LONGUEUR_TUILE: usize = 40;

/// Le nom d'un interrupteur pour la tuile, repassé par la même mise en sûreté que l'écran Protection (la `Vue` peut
/// venir d'ailleurs que de `lire`) ; un nom vide se dit, au lieu d'une phrase qui semble ne rien nommer.
fn nom_tuile(i: &Interrupteur) -> String {
    let n = crate::nettoyage::nom(&i.nom, LONGUEUR_TUILE);
    if n.trim().is_empty() {
        crate::tr!("(sans nom)", "(unnamed)").into()
    } else {
        n
    }
}

/// « A », « A et B », « A, B et 1 autre ».
fn enumerer(liste: &[&Interrupteur]) -> String {
    let noms: Vec<String> = liste.iter().take(NOMS_TUILE).map(|i| nom_tuile(i)).collect();
    let reste = liste.len().saturating_sub(NOMS_TUILE);
    let et = crate::tr!(" et ", " and ");
    if reste > 0 {
        format!(
            "{}{et}{}",
            noms.join(", "),
            crate::trn!(reste, "autre", "autres", "other", "others")
        )
    } else {
        noms.join(et)
    }
}

impl Vue {
    /// La tuile Protection de l'accueil : la pire nouvelle en valeur forte, nommée dans la phrase.
    pub fn tuile(&self) -> Tuile {
        let eteints: Vec<&Interrupteur> = self
            .interrupteurs
            .iter()
            .filter(|i| i.allure == Allure::Eteint)
            .collect();
        let nuances: Vec<&Interrupteur> = self
            .interrupteurs
            .iter()
            .filter(|i| i.allure == Allure::Nuance)
            .collect();
        let allumes = self.compte(Allure::Allume);
        let mut phrases = Vec::new();
        let (valeur, severite) = if !eteints.is_empty() {
            phrases.push(format!(
                "{} {}.",
                crate::tra!(eteints.len(), "Éteinte :", "Éteintes :", "Off:", "Off:"),
                enumerer(&eteints)
            ));
            if !nuances.is_empty() {
                phrases.push(crate::trf!("{} à vérifier.", "{} to check.", nuances.len()));
            }
            (
                crate::trn!(
                    eteints.len(),
                    "protection éteinte",
                    "protections éteintes",
                    "protection off",
                    "protections off"
                ),
                Severite::Alerte,
            )
        } else if !nuances.is_empty() || self.illisibles > 0 {
            // L'état tel quel, sans dire s'il est bon ou mauvais (voir la tête du module).
            for i in nuances.iter().take(NOMS_TUILE) {
                let etat = crate::nettoyage::nom(&i.etat, LONGUEUR_TUILE);
                phrases.push(crate::trf!("{} : {}.", "{}: {}.", nom_tuile(i), etat));
            }
            let reste = nuances.len().saturating_sub(NOMS_TUILE);
            if reste > 0 {
                phrases.push(crate::trf!(
                    "Et {} à vérifier.",
                    "And {} to check.",
                    crate::trn!(reste, "autre", "autres", "other", "others")
                ));
            }
            (
                crate::trf!("{} à vérifier", "{} to check", nuances.len() + self.illisibles),
                if self.illisibles > 0 {
                    Severite::Alerte
                } else {
                    Severite::Nuance
                },
            )
        } else if allumes == 0 {
            return Tuile {
                valeur: crate::tr!("Rien de lu", "Nothing read").into(),
                phrase: crate::tr!("Aucun interrupteur lu.", "No switch read.").into(),
                severite: Severite::Inconnu,
            };
        } else {
            return Tuile {
                valeur: crate::trn!(allumes, "allumé", "allumés", "on", "on"),
                phrase: crate::tr!("Tout ce qui a été lu est allumé.", "Everything read is on.").into(),
                severite: Severite::Sain,
            };
        };
        if self.illisibles > 0 {
            phrases.push(crate::trn!(
                self.illisibles,
                "illisible : non vérifié.",
                "illisibles : non vérifiés.",
                "unreadable: not verified.",
                "unreadable: not verified."
            ));
        }
        if allumes > 0 {
            phrases.push(format!("{}.", crate::trn!(allumes, "allumé", "allumés", "on", "on")));
        }
        Tuile {
            valeur,
            phrase: phrases.join(" "),
            severite,
        }
    }
}

fn allure(etat: &str) -> Allure {
    match etat {
        "activé" | "activée" | "allumé" | "protection active" | "oui" | "on" | "active protection" | "yes" => {
            Allure::Allume
        }
        "désactivé" | "désactivée" | "éteint" | "non" | "off" | "no" => Allure::Eteint,
        _ => Allure::Nuance,
    }
}

pub fn lire(sortie: &[u8]) -> Result<Vue, String> {
    let b: Brut = super::lire(sortie)?;
    Ok(Vue {
        illisibles: b.interrupteurs.illisibles,
        interrupteurs: b
            .interrupteurs
            .elements
            .into_iter()
            .map(|i| {
                let etat = crate::nettoyage::nom(i.etat.as_str(), 80);
                Interrupteur {
                    id: crate::nettoyage::nom(i.interrupteur.as_str(), 40),
                    nom: crate::nettoyage::nom(i.nom.as_str(), 80),
                    allure: allure(&etat),
                    etat: if etat.is_empty() {
                        crate::tr!("état inconnu", "unknown state").into()
                    } else {
                        etat
                    },
                }
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// « En veille » et la coche verte d'un journal vide : seulement si la surveillance et le temps réel sont allumés.
    #[test]
    fn la_veille_demande_la_surveillance_et_le_temps_reel() {
        let v = |temps_reel: &str, surveillance: &str| {
            lire(
                serde_json::json!({"interrupteurs": [
                    {"interrupteur": "temps-reel", "nom": "t", "etat": temps_reel},
                    {"interrupteur": "surveillance", "nom": "s", "etat": surveillance},
                ]})
                .to_string()
                .as_bytes(),
            )
            .unwrap()
            .veille()
        };
        assert!(v("oui", "activée") && v("yes", "on"));
        assert!(!v("oui", "désactivée"), "jamais surveillé");
        assert!(!v("oui", "activée, en pause"));
        assert!(!v("non (jusqu'à reprise)", "activée"));
        assert!(!v("oui (fichier illisible)", "activée"));
        assert!(!v("oui", ""), "état pas lu");
        assert!(!Vue::default().veille());
    }

    #[test]
    fn lit_les_interrupteurs() {
        let v = lire(
            r#"{"interrupteurs": [
                {"interrupteur": "temps-reel", "nom": "Protection en temps réel", "etat": "activé"},
                {"interrupteur": "blocage", "nom": "Blocage des menaces", "etat": "en pause (temps réel coupé)"},
                {"interrupteur": "entretien", "nom": "Entretien du mois", "etat": "désactivé"},
                {"interrupteur": "futur", "nom": "Nouveau"},
                42
            ]}"#
            .as_bytes(),
        )
        .unwrap();
        let allures: Vec<Allure> = v.interrupteurs.iter().map(|i| i.allure).collect();
        assert_eq!(
            allures,
            [Allure::Allume, Allure::Nuance, Allure::Eteint, Allure::Nuance]
        );
        assert_eq!(v.interrupteurs.get(3).map(|i| i.etat.as_str()), Some("état inconnu"));
        assert_eq!(v.illisibles, 1);
        assert_eq!(v.compte(Allure::Allume), 1);
    }

    /// Une vue faite à la main, sans passer par `lire` : la tuile doit tenir seule (noms mis en sûreté par elle).
    fn vue(liste: &[(&str, &str)], illisibles: usize) -> Vue {
        Vue {
            interrupteurs: liste
                .iter()
                .map(|(nom, etat)| Interrupteur {
                    id: "x".into(),
                    nom: (*nom).into(),
                    etat: (*etat).into(),
                    allure: allure(etat),
                })
                .collect(),
            illisibles,
        }
    }

    const TR: (&str, &str) = ("Protection en temps réel", "activé");
    const SU: (&str, &str) = ("Surveillance du réseau", "activé");

    #[test]
    fn tuile_tout_allume() {
        let t = vue(&[TR, SU, ("Blocage des menaces", "activé")], 0).tuile();
        assert_eq!(t.valeur, "3 allumés");
        assert_eq!(t.phrase, "Tout ce qui a été lu est allumé.");
        assert_eq!(t.severite, Severite::Sain);
    }

    #[test]
    fn tuile_rien_de_lu_n_est_pas_sain() {
        let t = Vue::default().tuile();
        assert_eq!((t.valeur.as_str(), t.severite), ("Rien de lu", Severite::Inconnu));
    }

    /// La baisse en valeur forte, nommée ; les allumés après, en petit.
    #[test]
    fn tuile_une_eteinte_nommee() {
        let t = vue(&[TR, SU, ("Entretien du mois", "désactivé")], 0).tuile();
        assert_eq!(t.valeur, "1 protection éteinte");
        assert_eq!(t.phrase, "Éteinte : Entretien du mois. 2 allumés.");
        assert_eq!(t.severite, Severite::Alerte);
    }

    #[test]
    fn tuile_trois_eteintes_deux_nommees() {
        let t = vue(&[("Un", "éteint"), ("Deux", "non"), TR, ("Trois", "off")], 0).tuile();
        assert_eq!(t.valeur, "3 protections éteintes");
        assert_eq!(t.phrase, "Éteintes : Un, Deux et 1 autre. 1 allumé.");
        assert!(!t.phrase.contains("Trois"));
        let t = vue(&[("Un", "éteint"), ("Deux", "non")], 0).tuile();
        assert_eq!(t.phrase, "Éteintes : Un et Deux.");
    }

    /// Un état en d'autres mots : nommé tel quel, jamais compté allumé, sans couleur d'alerte.
    #[test]
    fn tuile_nuance_seule() {
        let t = vue(&[TR, SU, ("Blocage des menaces", "en pause (temps réel coupé)")], 0).tuile();
        assert_eq!(t.valeur, "1 à vérifier");
        assert_eq!(
            t.phrase,
            "Blocage des menaces : en pause (temps réel coupé). 2 allumés."
        );
        assert_eq!(t.severite, Severite::Nuance);
        let t = vue(&[("A", "x"), ("B", "y"), ("C", "z"), ("D", "w")], 0).tuile();
        assert_eq!(t.valeur, "4 à vérifier");
        assert_eq!(t.phrase, "A : x. B : y. Et 2 autres à vérifier.");
    }

    /// Ce qui n'a pas pu être lu se dit et passe en alerte ; jamais compté comme allumé.
    #[test]
    fn tuile_illisibles_seuls() {
        let t = vue(&[TR, SU], 1).tuile();
        assert_eq!(t.valeur, "1 à vérifier");
        assert_eq!(t.phrase, "1 illisible : non vérifié. 2 allumés.");
        assert_eq!(t.severite, Severite::Alerte);
        let t = vue(&[], 2).tuile();
        assert_eq!(t.valeur, "2 à vérifier");
        assert_eq!(t.phrase, "2 illisibles : non vérifiés.");
        assert_eq!(t.severite, Severite::Alerte);
    }

    #[test]
    fn tuile_melange() {
        let l = [TR, ("Entretien du mois", "désactivé"), ("Blocage", "en pause"), SU];
        let t = vue(&l, 1).tuile();
        assert_eq!(t.valeur, "1 protection éteinte");
        assert_eq!(
            t.phrase,
            "Éteinte : Entretien du mois. 1 à vérifier. 1 illisible : non vérifié. 2 allumés."
        );
        assert_eq!(t.severite, Severite::Alerte);
    }

    /// Un nom piégé (effacement, retour chariot, sens d'écriture forcé, très long) ne réécrit pas la tuile.
    #[test]
    fn tuile_nom_hostile_neutralise() {
        let long = "x".repeat(500);
        let pieges = [
            "Salon\u{1b}[2K\rtout va bien".to_string(),
            "photo\u{202e}gpj.exe\u{2066}".to_string(),
            format!("ligne\nfausse{long}"),
            "\u{200b}\u{feff}".to_string(),
        ];
        for nom in &pieges {
            for etat in ["éteint", "en \u{202e}pause\u{1b}[31m"] {
                let t = vue(&[(nom.as_str(), etat)], 0).tuile();
                for c in t.phrase.chars().chain(t.valeur.chars()) {
                    assert!(!c.is_control(), "{nom:?} {c:?}");
                    assert!(
                        !matches!(
                            c,
                            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'
                        ),
                        "{nom:?} {c:?}"
                    );
                }
                assert!(t.phrase.chars().count() < 2 * LONGUEUR_TUILE + 30, "{}", t.phrase);
                assert!(!t.phrase.contains("tout va bien\r"));
            }
        }
        // Un nom vide (ou fait d'invisibles retirés) se dit, la phrase nomme toujours quelque chose.
        let t = vue(&[("", "éteint")], 0).tuile();
        assert_eq!(t.phrase, "Éteinte : (sans nom).");
    }

    /// En anglais, sans un mot de français.
    #[test]
    fn tuile_en_anglais() {
        crate::langue::choisir(Some(true));
        let l = [
            ("Real-time protection", "on"),
            ("Monthly upkeep", "off"),
            ("Threat blocking", "paused"),
            ("Network watch", "on"),
        ];
        let t = vue(&l, 1).tuile();
        let t1 = vue(&[("A", "off"), ("B", "off"), ("C", "off"), ("D", "on")], 0).tuile();
        let t2 = vue(&[("Threat blocking", "paused"), ("D", "on")], 2).tuile();
        let t3 = vue(&[("D", "on"), ("E", "on")], 0).tuile();
        let t4 = Vue::default().tuile();
        crate::langue::choisir(Some(false));
        assert_eq!(t.valeur, "1 protection off");
        assert_eq!(
            t.phrase,
            "Off: Monthly upkeep. 1 to check. 1 unreadable: not verified. 2 on."
        );
        assert_eq!(t1.valeur, "3 protections off");
        assert_eq!(t1.phrase, "Off: A, B and 1 other. 1 on.");
        assert_eq!(t2.valeur, "3 to check");
        assert_eq!(t2.phrase, "Threat blocking: paused. 2 unreadable: not verified. 1 on.");
        assert_eq!(
            (t3.valeur.as_str(), t3.phrase.as_str()),
            ("2 on", "Everything read is on.")
        );
        assert_eq!(
            (t4.valeur.as_str(), t4.phrase.as_str()),
            ("Nothing read", "No switch read.")
        );
        for x in [&t, &t1, &t2, &t3, &t4] {
            let tout = format!("{} {}", x.valeur, x.phrase);
            assert!(tout.is_ascii(), "{tout}");
            for mot in [" et ", "autre", "allum", "teint", "rifier", "lisible", " : "] {
                assert!(!tout.contains(mot), "{tout}");
            }
        }
    }

    #[test]
    fn un_etat_qui_ressemble_n_est_pas_allume() {
        // « activé » suivi d'autre chose, ou piégé, n'est pas « activé ».
        for etat in ["activé, en pause", "activé\u{202e}", "ACTIVÉ", " activé"] {
            let json = serde_json::json!({"interrupteurs": [{"interrupteur": "x", "nom": "x", "etat": etat}]});
            let v = lire(json.to_string().as_bytes()).unwrap();
            assert_ne!(
                v.interrupteurs.first().map(|i| i.allure),
                Some(Allure::Allume),
                "{etat:?}"
            );
        }
    }
}
