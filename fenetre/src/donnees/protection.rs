//! `protection --json` : les interrupteurs de la protection. Leur état est un texte dans la langue de Vanguard
//! (« activé », « en pause (temps réel coupé) »…), montré tel quel ; sa couleur vient du champ « allure », un mot
//! fixe que le programme calcule d'après le vrai état, jamais d'après le texte. Sans lui (un programme plus ancien,
//! un JSON changé), la lecture de secours des mots ne dit allumé que pour des mots exacts : la fenêtre ne devine
//! jamais qu'un état est bon, et une baisse s'y lit pareil en français et en anglais.

use serde::Deserialize;

use super::{Liste, Texte};

/// Ce que dit l'état.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Allure {
    Allume,
    Eteint,
    /// Voulue, mais elle ne protège pas comme prévu (en pause, à l'arrêt, relâchée, illisible…) : une baisse.
    Degrade,
    /// Un autre texte, montré sans jugement.
    Nuance,
    /// Pas une protection, et son état de repos est normal (le raccourci) : hors de tout compte.
    Facultatif,
}

impl Allure {
    /// Le mot du champ « allure » ; absent ou inconnu : `None`, et la lecture de secours des mots décide.
    fn du_mot(mot: &str) -> Option<Allure> {
        match mot {
            "allume" => Some(Allure::Allume),
            "eteint" => Some(Allure::Eteint),
            "degrade" => Some(Allure::Degrade),
            "nuance" => Some(Allure::Nuance),
            "option" => Some(Allure::Facultatif),
            _ => None,
        }
    }

    /// Une baisse : éteinte ou dégradée.
    fn baisse(self) -> bool {
        matches!(self, Allure::Eteint | Allure::Degrade)
    }
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
struct InterrupteurBrut {
    interrupteur: Texte,
    nom: Texte,
    etat: Texte,
    allure: Texte,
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
/// éteinte ou dégradée est la valeur forte et se nomme ; ce qui n'a pas pu être lu se dit, jamais compté allumé.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severite {
    /// Tout ce qui a été lu est allumé, rien d'illisible : pas de point.
    Sain,
    /// Un état en d'autres mots, sans baisse ni illisible : montré sans jugement.
    Nuance,
    /// Une protection éteinte ou dégradée, ou un interrupteur illisible : la couleur d'alerte.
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

impl Tuile {
    /// Une lecture qui date : son heure à la fin de la phrase, pour qu'un état ancien ne passe pas pour celui de
    /// maintenant.
    #[must_use]
    pub fn lue_a(mut self, heure: &str) -> Tuile {
        let lu = crate::trf!("Lu à {}.", "Read at {}.", crate::nettoyage::nom(heure, 16));
        self.phrase = if self.phrase.is_empty() {
            lu
        } else {
            format!("{} {lu}", self.phrase)
        };
        self
    }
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

/// L'ordre où une baisse se nomme : ce qui protège le plus d'abord (le temps réel, la surveillance, le blocage, le
/// veilleur), le reste dans l'ordre lu.
fn poids(i: &Interrupteur) -> usize {
    ["temps-reel", "surveillance", "blocage", "veilleur"]
        .iter()
        .position(|id| i.id == *id)
        .unwrap_or(4)
}

impl Vue {
    /// Les interrupteurs de cette allure, du plus important au moins important (`poids`).
    fn de_l_allure(&self, allure: Allure) -> Vec<&Interrupteur> {
        let mut l: Vec<&Interrupteur> = self.interrupteurs.iter().filter(|i| i.allure == allure).collect();
        l.sort_by_key(|i| poids(i));
        l
    }

    /// La tuile Protection de l'accueil : la pire nouvelle en valeur forte (éteinte, puis dégradée, puis illisible,
    /// puis un état en d'autres mots), nommée dans la phrase. Ce qui n'est pas une protection (`Facultatif`) n'entre
    /// dans aucun compte.
    pub fn tuile(&self) -> Tuile {
        let eteints = self.de_l_allure(Allure::Eteint);
        let degrades = self.de_l_allure(Allure::Degrade);
        let nuances = self.de_l_allure(Allure::Nuance);
        let allumes = self.compte(Allure::Allume);
        let lus = allumes
            .saturating_add(eteints.len())
            .saturating_add(degrades.len())
            .saturating_add(nuances.len());
        // Ce qui est à vérifier : les dégradés, puis les nuances. « à vérifier » ne compte jamais rien d'autre.
        let a_verifier: Vec<&Interrupteur> = degrades.iter().chain(&nuances).copied().collect();
        let (valeur, severite) = if !eteints.is_empty() {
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
        } else if !degrades.is_empty() {
            (
                crate::trn!(
                    degrades.len(),
                    "protection dégradée",
                    "protections dégradées",
                    "protection degraded",
                    "protections degraded"
                ),
                Severite::Alerte,
            )
        } else if self.illisibles > 0 && lus == 0 {
            (crate::tr!("Rien de lu", "Nothing read").into(), Severite::Alerte)
        } else if self.illisibles > 0 {
            (
                crate::trn!(self.illisibles, "illisible", "illisibles", "unreadable", "unreadable"),
                Severite::Alerte,
            )
        } else if !nuances.is_empty() {
            (
                crate::trf!("{} à vérifier", "{} to check", nuances.len()),
                Severite::Nuance,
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
        let mut phrases = Vec::new();
        if !eteints.is_empty() {
            phrases.push(format!(
                "{} {}.",
                crate::tra!(eteints.len(), "Éteinte :", "Éteintes :", "Off:", "Off:"),
                enumerer(&eteints)
            ));
        }
        // L'état tel quel, sans le juger (voir la tête du module) : un seul à côté des éteintes, deux sinon.
        let nommes = if eteints.is_empty() { NOMS_TUILE } else { 1 };
        for i in a_verifier.iter().take(nommes) {
            let etat = crate::nettoyage::nom(&i.etat, LONGUEUR_TUILE);
            phrases.push(crate::trf!("{} : {}.", "{}: {}.", nom_tuile(i), etat));
        }
        let reste = a_verifier.len().saturating_sub(nommes);
        if reste > 0 {
            phrases.push(crate::trf!(
                "Et {} à vérifier.",
                "And {} to check.",
                crate::trn!(reste, "autre", "autres", "other", "others")
            ));
        }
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

/// Les marques d'une baisse dans un état écrit par le programme, en français et en anglais (la lecture de secours).
const MOTS_DE_BAISSE: [&str; 18] = [
    "illisible",
    "unreadable",
    "en pause",
    "paused",
    "auto indisponible",
    "auto unavailable",
    "à l'arrêt",
    "stopped",
    "relâché",
    "relaxed",
    "entrées ouvertes",
    "incoming open",
    "hors de Vanguard",
    "outside Vanguard",
    "défait",
    "undone",
    "à finir",
    "to finish",
];

/// La lecture de secours, sans le champ « allure » : allumé seulement pour des mots exacts ; une coupure (« non
/// (jusqu'à …) », « coupé ») est éteinte et une baisse dite en mots est dégradée, en français comme en anglais ;
/// tout autre texte reste une nuance, jamais allumé.
fn allure_des_mots(id: &str, etat: &str) -> Allure {
    match etat {
        _ if id == "raccourci" => Allure::Facultatif,
        "café, hôtel : allumer, éteindre" | "café, hotel: turn on, off" => Allure::Facultatif,
        // « un clic, avec votre accord » : le réglage par défaut du blocage, qui protège (le programme : allumé).
        "activé"
        | "activée"
        | "allumé"
        | "protection active"
        | "oui"
        | "on"
        | "active protection"
        | "yes"
        | "un clic, avec votre accord"
        | "one click, with your consent" => Allure::Allume,
        "désactivé" | "désactivée" | "éteint" | "éteinte" | "coupé" | "coupée" | "non" | "off" | "no" => {
            Allure::Eteint
        }
        _ if etat.starts_with("non (") || etat.starts_with("no (") => Allure::Eteint,
        _ if MOTS_DE_BAISSE.iter().any(|m| etat.contains(m)) => Allure::Degrade,
        _ => Allure::Nuance,
    }
}

/// L'allure d'un interrupteur : le champ « allure » fait foi, sauf s'il dit moins grave qu'une baisse écrite en
/// toutes lettres dans l'état (un filet : le pire des deux). Absent ou inconnu : la lecture de secours.
fn allure(id: &str, champ: &str, etat: &str) -> Allure {
    let des_mots = allure_des_mots(id, etat);
    match Allure::du_mot(champ) {
        Some(a) if des_mots.baisse() && !a.baisse() => des_mots,
        Some(a) => a,
        None => des_mots,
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
                let id = crate::nettoyage::nom(i.interrupteur.as_str(), 40);
                Interrupteur {
                    allure: allure(&id, i.allure.as_str(), &etat),
                    id,
                    nom: crate::nettoyage::nom(i.nom.as_str(), 80),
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
            [Allure::Allume, Allure::Degrade, Allure::Eteint, Allure::Nuance]
        );
        assert_eq!(v.interrupteurs.get(3).map(|i| i.etat.as_str()), Some("état inconnu"));
        assert_eq!(v.illisibles, 1);
        assert_eq!(v.compte(Allure::Allume), 1);
    }

    /// Le champ « allure » fait foi sur les mots ; un mot inconnu, mal écrit ou piégé n'en est pas un (lecture de
    /// secours) ; un champ plus doux qu'une baisse écrite en toutes lettres ne l'adoucit pas.
    #[test]
    fn le_champ_allure_fait_foi() {
        let a = |etat: &str, champ: &str| {
            let j = serde_json::json!({"interrupteurs": [{"interrupteur": "x", "nom": "x", "etat": etat,
                "allure": champ}]});
            lire(j.to_string().as_bytes()).unwrap().interrupteurs[0].allure
        };
        assert_eq!(a("un état nouveau", "eteint"), Allure::Eteint);
        assert_eq!(a("un état nouveau", "degrade"), Allure::Degrade);
        assert_eq!(a("un état nouveau", "allume"), Allure::Allume);
        assert_eq!(a("activé", "option"), Allure::Facultatif);
        assert_eq!(a("activé", "nuance"), Allure::Nuance);
        for piege in ["Allume", " allume", "allume\u{200b}", "allumé", "", "on"] {
            assert_eq!(a("un état nouveau", piege), Allure::Nuance, "{piege:?}");
            assert_eq!(a("non (jusqu'à reprise)", piege), Allure::Eteint, "{piege:?}");
        }
        assert_eq!(a("désactivé", "allume"), Allure::Eteint);
        assert_eq!(a("en pause", "allume"), Allure::Degrade);
        assert_eq!(a("en pause", "option"), Allure::Degrade);
        assert_eq!(a("un clic (auto indisponible)", "allume"), Allure::Degrade);
        assert_eq!(a("one click (auto unavailable)", "allume"), Allure::Degrade);
    }

    /// La lecture de secours (un programme sans le champ) : une coupure est éteinte, une baisse dite en mots est
    /// dégradée, dans les deux langues ; jamais allumé par défaut.
    #[test]
    fn la_lecture_de_secours_ne_dit_jamais_allume_par_defaut() {
        for (etat, attendue) in [
            ("non (jusqu'à reprise)", Allure::Eteint),
            ("no (until turned back on)", Allure::Eteint),
            ("non (jusqu'à 17:30)", Allure::Eteint),
            ("no (until 17:30)", Allure::Eteint),
            ("coupé", Allure::Eteint),
            ("coupée", Allure::Eteint),
            ("off", Allure::Eteint),
            ("oui (fichier illisible)", Allure::Degrade),
            ("yes (file unreadable)", Allure::Degrade),
            ("réglages illisibles", Allure::Degrade),
            ("settings unreadable", Allure::Degrade),
            ("allumé, à l'arrêt", Allure::Degrade),
            ("on, stopped", Allure::Degrade),
            ("un clic à confirmer", Allure::Nuance),
            ("quelque chose", Allure::Nuance),
            ("", Allure::Nuance),
        ] {
            assert_eq!(allure_des_mots("x", etat), attendue, "{etat:?}");
        }
        assert_eq!(allure_des_mots("raccourci", "désactivé"), Allure::Facultatif);
    }

    /// Les états que le programme sait écrire, relevés par lui-même (essai `la_fenetre_connait_chaque_etat` de
    /// src/menu/outils.rs) : pour chacun, la même allure en français et en anglais, avec le champ comme sans lui ;
    /// avec le champ, celle du programme ; sans lui, jamais plus douce que celle du programme.
    #[test]
    fn chaque_etat_du_programme_a_la_meme_allure_dans_les_deux_langues() {
        let fichier: serde_json::Value =
            serde_json::from_str(include_str!("../../essais/etats-protection.json")).unwrap();
        let etats = fichier["etats"].as_array().unwrap();
        assert!(etats.len() >= 20, "{} états seulement", etats.len());
        let lue = |id: &str, etat: &str, champ: Option<&str>| {
            let mut i = serde_json::json!({"interrupteur": id, "nom": "n", "etat": etat});
            if let Some(c) = champ {
                i["allure"] = c.into();
            }
            let j = serde_json::json!({ "interrupteurs": [i] });
            lire(j.to_string().as_bytes()).unwrap().interrupteurs[0].allure
        };
        for e in etats {
            let (id, fr, en, mot) = (
                e["interrupteur"].as_str().unwrap(),
                e["fr"].as_str().unwrap(),
                e["en"].as_str().unwrap(),
                e["allure"].as_str().unwrap(),
            );
            let du_programme = Allure::du_mot(mot).unwrap_or_else(|| panic!("{mot:?} inconnu"));
            assert_eq!(lue(id, fr, Some(mot)), du_programme, "{id} {fr:?}");
            assert_eq!(lue(id, en, Some(mot)), du_programme, "{id} {en:?}");
            let (secours_fr, secours_en) = (lue(id, fr, None), lue(id, en, None));
            assert_eq!(
                secours_fr, secours_en,
                "{id} {fr:?} / {en:?} : la langue change l'allure"
            );
            if du_programme.baisse() {
                assert!(secours_fr.baisse(), "{id} {fr:?} : une baisse adoucie ({secours_fr:?})");
            }
            if secours_fr == Allure::Allume {
                assert_eq!(du_programme, Allure::Allume, "{id} {fr:?} : allumé sans l'être");
            }
        }
    }

    /// Une vue faite à la main, sans passer par `lire` : la tuile doit tenir seule (noms mis en sûreté par elle).
    fn vue(liste: &[(&str, &str)], illisibles: usize) -> Vue {
        vue_ids(
            &liste.iter().map(|(n, e)| ("x", *n, *e)).collect::<Vec<_>>(),
            illisibles,
        )
    }

    fn vue_ids(liste: &[(&str, &str, &str)], illisibles: usize) -> Vue {
        Vue {
            interrupteurs: liste
                .iter()
                .map(|(id, nom, etat)| Interrupteur {
                    id: (*id).into(),
                    nom: (*nom).into(),
                    etat: (*etat).into(),
                    allure: allure_des_mots(id, etat),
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
        // Seulement ce qui n'est pas une protection : rien de lu non plus.
        let t = vue_ids(&[("raccourci", "Raccourci", "activé")], 0).tuile();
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

    /// Les baisses se nomment par ordre d'importance, pas dans l'ordre lu ; à côté des éteintes, la première chose à
    /// vérifier se nomme aussi, avec son état tel quel, et le reste se compte.
    #[test]
    fn tuile_eteintes_par_importance_et_premiere_a_verifier_nommee() {
        let l = [
            ("entretien", "Entretien du mois", "désactivé"),
            ("wifi-public", "Wi-Fi public", "un état nouveau"),
            ("blocage", "Blocage des menaces", "en pause (temps réel coupé)"),
            ("veilleur", "Veilleur", "coupé"),
            ("temps-reel", "Protection en temps réel", "non (jusqu'à reprise)"),
            ("surveillance", "Surveillance", "activée"),
        ];
        let t = vue_ids(&l, 0).tuile();
        assert_eq!(t.valeur, "3 protections éteintes");
        assert_eq!(
            t.phrase,
            "Éteintes : Protection en temps réel, Veilleur et 1 autre. Blocage des menaces : en pause (temps réel \
             coupé). Et 1 autre à vérifier. 1 allumé."
        );
        assert_eq!(t.severite, Severite::Alerte);
        // Sans dégradée : la première nuance, nommée.
        let t = vue_ids(&[l[0], l[1]], 0).tuile();
        assert_eq!(t.phrase, "Éteinte : Entretien du mois. Wi-Fi public : un état nouveau.");
    }

    /// Une protection dégradée : la valeur forte la dit, en couleur d'alerte, son état tel quel dans la phrase.
    #[test]
    fn tuile_degradee() {
        let t = vue(&[TR, SU, ("Blocage des menaces", "en pause (temps réel coupé)")], 0).tuile();
        assert_eq!(t.valeur, "1 protection dégradée");
        assert_eq!(
            t.phrase,
            "Blocage des menaces : en pause (temps réel coupé). 2 allumés."
        );
        assert_eq!(t.severite, Severite::Alerte);
        let t = vue(&[("A", "en pause"), ("B", "x"), ("C", "à l'arrêt")], 1).tuile();
        assert_eq!(t.valeur, "2 protections dégradées");
        assert_eq!(
            t.phrase,
            "A : en pause. C : à l'arrêt. Et 1 autre à vérifier. 1 illisible : non vérifié."
        );
    }

    /// Un état en d'autres mots : nommé tel quel, jamais compté allumé, sans couleur d'alerte.
    #[test]
    fn tuile_nuance_seule() {
        let t = vue(&[TR, ("Blocage des menaces", "un état nouveau")], 0).tuile();
        assert_eq!(t.valeur, "1 à vérifier");
        assert_eq!(t.phrase, "Blocage des menaces : un état nouveau. 1 allumé.");
        assert_eq!(t.severite, Severite::Nuance);
        let t = vue(&[("A", "x"), ("B", "y"), ("C", "z"), ("D", "w")], 0).tuile();
        assert_eq!(t.valeur, "4 à vérifier");
        assert_eq!(t.phrase, "A : x. B : y. Et 2 autres à vérifier.");
    }

    /// Ce qui n'a pas pu être lu se dit et passe en alerte ; jamais compté comme allumé ni « à vérifier ».
    #[test]
    fn tuile_illisibles_seuls() {
        let t = vue(&[TR, SU], 1).tuile();
        assert_eq!(t.valeur, "1 illisible");
        assert_eq!(t.phrase, "1 illisible : non vérifié. 2 allumés.");
        assert_eq!(t.severite, Severite::Alerte);
        let t = vue(&[], 2).tuile();
        assert_eq!(t.valeur, "Rien de lu");
        assert_eq!(t.phrase, "2 illisibles : non vérifiés.");
        assert_eq!(t.severite, Severite::Alerte);
        // Une nuance et un illisible : l'illisible est la pire nouvelle ; la nuance se nomme, sans être comptée.
        let t = vue(&[TR, ("B", "x")], 1).tuile();
        assert_eq!(t.valeur, "1 illisible");
        assert_eq!(t.phrase, "B : x. 1 illisible : non vérifié. 1 allumé.");
        assert_eq!(t.severite, Severite::Alerte);
    }

    #[test]
    fn tuile_melange() {
        let l = [TR, ("Entretien du mois", "désactivé"), ("Blocage", "en pause"), SU];
        let t = vue(&l, 1).tuile();
        assert_eq!(t.valeur, "1 protection éteinte");
        assert_eq!(
            t.phrase,
            "Éteinte : Entretien du mois. Blocage : en pause. 1 illisible : non vérifié. 2 allumés."
        );
        assert_eq!(t.severite, Severite::Alerte);
    }

    /// Ce qui n'est pas une protection (le raccourci, le Wi-Fi public au repos) n'entre dans aucun compte : une
    /// machine laissée comme Vanguard l'installe est saine.
    #[test]
    fn tuile_le_facultatif_n_est_pas_compte() {
        let t = vue_ids(
            &[
                ("temps-reel", "Protection en temps réel", "oui"),
                ("raccourci", "Raccourci", "désactivé"),
                ("wifi-public", "Wi-Fi public", "café, hôtel : allumer, éteindre"),
            ],
            0,
        )
        .tuile();
        assert_eq!((t.valeur.as_str(), t.severite), ("1 allumé", Severite::Sain));
    }

    /// Une lecture qui date dit son heure.
    #[test]
    fn tuile_lue_a() {
        let t = vue(&[TR], 0).tuile().lue_a("09:15");
        assert_eq!(t.phrase, "Tout ce qui a été lu est allumé. Lu à 09:15.");
        let t = vue(&[TR], 0).tuile().lue_a("09:\u{1b}[2K15");
        assert_eq!(t.phrase, "Tout ce qui a été lu est allumé. Lu à 09:15.");
    }

    /// La sortie exacte de `vanguard protection --json`, dans les deux langues, jusqu'à la tuile.
    fn machine(anglais: bool, remplace: Option<(&str, &str, &str, &str)>, avec_allure: bool) -> Tuile {
        let mut l = vec![
            ("temps-reel", "Protection en temps réel", "oui", "yes", "allume"),
            ("surveillance", "Surveillance", "activée", "on", "allume"),
            ("entretien", "Entretien du mois", "activé", "on", "allume"),
            (
                "blocage",
                "Blocage des menaces",
                "un clic, avec votre accord",
                "one click, with your consent",
                "allume",
            ),
            ("veilleur", "Veilleur", "allumé", "on", "allume"),
            ("sites-dangereux", "Sites dangereux", "activé", "on", "allume"),
            (
                "wifi-public",
                "Wi-Fi public",
                "café, hôtel : allumer, éteindre",
                "café, hotel: turn on, off",
                "option",
            ),
            ("raccourci", "Raccourci", "désactivé", "off", "option"),
        ];
        if let Some((id, fr, en, allure)) = remplace {
            for x in &mut l {
                if x.0 == id {
                    (x.2, x.3, x.4) = (fr, en, allure);
                }
            }
        }
        let interrupteurs: Vec<serde_json::Value> = l
            .iter()
            .map(|(id, nom, fr, en, allure)| {
                let etat = if anglais { en } else { fr };
                let mut i = serde_json::json!({"interrupteur": id, "nom": nom, "etat": etat});
                if avec_allure {
                    i["allure"] = (*allure).into();
                }
                i
            })
            .collect();
        let j = serde_json::json!({ "interrupteurs": interrupteurs });
        crate::langue::choisir(Some(anglais));
        let t = lire(j.to_string().as_bytes()).unwrap().tuile();
        crate::langue::choisir(Some(false));
        t
    }

    #[test]
    fn bout_a_bout_une_machine_par_defaut_est_saine() {
        let t = machine(false, None, true);
        assert_eq!(
            (t.valeur.as_str(), t.phrase.as_str(), t.severite),
            ("6 allumés", "Tout ce qui a été lu est allumé.", Severite::Sain)
        );
        let t = machine(true, None, true);
        assert_eq!(
            (t.valeur.as_str(), t.phrase.as_str(), t.severite),
            ("6 on", "Everything read is on.", Severite::Sain)
        );
    }

    /// Le temps réel coupé (avec ou sans heure de reprise) et le veilleur coupé : « 1 protection éteinte », en
    /// alerte, en français et en anglais, avec le champ « allure » comme sans lui (un programme plus ancien).
    #[test]
    fn bout_a_bout_une_coupure_est_une_protection_eteinte() {
        let cas = [
            (
                (
                    "temps-reel",
                    "non (jusqu'à reprise)",
                    "no (until turned back on)",
                    "eteint",
                ),
                "Protection en temps réel",
            ),
            (
                ("temps-reel", "non (jusqu'à 17:30)", "no (until 17:30)", "eteint"),
                "Protection en temps réel",
            ),
            (("veilleur", "coupé", "off", "eteint"), "Veilleur"),
        ];
        for (remplace, nom) in cas {
            for avec_allure in [true, false] {
                let t = machine(false, Some(remplace), avec_allure);
                assert_eq!(
                    (t.valeur.as_str(), t.phrase.clone(), t.severite),
                    (
                        "1 protection éteinte",
                        format!("Éteinte : {nom}. 5 allumés."),
                        Severite::Alerte
                    ),
                    "{remplace:?} {avec_allure}"
                );
                let t = machine(true, Some(remplace), avec_allure);
                assert_eq!(
                    (t.valeur.as_str(), t.phrase.clone(), t.severite),
                    ("1 protection off", format!("Off: {nom}. 5 on."), Severite::Alerte),
                    "{remplace:?} {avec_allure}"
                );
            }
        }
    }

    /// Un nom piégé (effacement, retour chariot, sens d'écriture forcé, très long) ne réécrit pas la tuile : la
    /// tuile exacte, mot pour mot.
    #[test]
    fn tuile_nom_hostile_neutralise() {
        let t = vue(&[("Salon\u{1b}[2K\rtout va bien", "éteint")], 0).tuile();
        assert_eq!(
            (t.valeur.as_str(), t.phrase.as_str()),
            ("1 protection éteinte", "Éteinte : Salon\u{fffd}tout va bien.")
        );
        let t = vue(&[("photo\u{202e}gpj.exe\u{2066}", "en \u{202e}pause\u{1b}[31m")], 0).tuile();
        assert_eq!(
            (t.valeur.as_str(), t.phrase.as_str()),
            ("1 à vérifier", "photo\u{fffd}gpj.exe\u{fffd} : en \u{fffd}pause.")
        );
        // Deux noms de 500 caractères : chacun coupé à 40, « … » compris.
        let (a, b) = ("a".repeat(500), format!("ligne\nfausse{}", "b".repeat(500)));
        let t = vue(&[(a.as_str(), "off"), (b.as_str(), "off")], 0).tuile();
        assert_eq!(t.valeur, "2 protections éteintes");
        assert_eq!(
            t.phrase,
            format!(
                "Éteintes : {}… et ligne\u{fffd}fausse{}….",
                "a".repeat(39),
                "b".repeat(27)
            )
        );
        // Un nom vide, fait d'invisibles retirés ou de blancs, se dit : la phrase nomme toujours quelque chose.
        for nom in ["", "   ", "\u{2003}\u{2003}"] {
            let t = vue(&[(nom, "éteint")], 0).tuile();
            assert_eq!(t.phrase, "Éteinte : (sans nom).", "{nom:?}");
        }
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
        let t5 = vue(&[("D", "on"), ("F", "x")], 3).tuile().lue_a("09:15");
        let t6 = vue(&[("F", "x"), ("G", "y"), ("H", "z")], 0).tuile();
        let t7 = vue(&[], 1).tuile();
        crate::langue::choisir(Some(false));
        assert_eq!(t.valeur, "1 protection off");
        assert_eq!(
            t.phrase,
            "Off: Monthly upkeep. Threat blocking: paused. 1 unreadable: not verified. 2 on."
        );
        assert_eq!(t1.valeur, "3 protections off");
        assert_eq!(t1.phrase, "Off: A, B and 1 other. 1 on.");
        assert_eq!(t2.valeur, "1 protection degraded");
        assert_eq!(t2.phrase, "Threat blocking: paused. 2 unreadable: not verified. 1 on.");
        assert_eq!(
            (t3.valeur.as_str(), t3.phrase.as_str()),
            ("2 on", "Everything read is on.")
        );
        assert_eq!(
            (t4.valeur.as_str(), t4.phrase.as_str()),
            ("Nothing read", "No switch read.")
        );
        assert_eq!(
            (t5.valeur.as_str(), t5.phrase.as_str()),
            ("3 unreadable", "F: x. 3 unreadable: not verified. 1 on. Read at 09:15.")
        );
        assert_eq!(
            (t6.valeur.as_str(), t6.phrase.as_str()),
            ("3 to check", "F: x. G: y. And 1 other to check.")
        );
        assert_eq!(t7.valeur, "Nothing read");
        for x in [&t, &t1, &t2, &t3, &t4, &t5, &t6, &t7] {
            let tout = format!("{} {}", x.valeur, x.phrase);
            assert!(tout.is_ascii(), "{tout}");
            for mot in [
                " et ", "autre", "allum", "teint", "rifier", "lisible", " : ", "Lu à", "grad",
            ] {
                if mot != "grad" || !tout.contains("degraded") {
                    assert!(!tout.contains(mot), "{tout}");
                }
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
