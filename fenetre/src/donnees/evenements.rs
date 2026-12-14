//! `evenements --json` : le journal de Vanguard. Son état vient d'abord : un journal falsifié ou incomplet se lit
//! quand même (on ne cache pas une alerte), mais il est dit non vérifié, jamais intact. Les événements d'essai
//! (autotest) ne sont ni des alertes ni de l'historique.

use serde::Deserialize;

use super::bilan::Gravite;
use super::{Liste, Texte};

/// L'état de la chaîne du journal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Etat {
    Vide,
    Intact,
    /// Accepté tel quel au premier usage des sceaux : rien ne prouve qu'il n'a pas changé avant.
    Adopte,
    Incomplet,
    Falsifie,
    /// Un mot écrit par une version plus récente : non vérifié.
    Inconnu,
}

impl Etat {
    fn lire(mot: &str) -> Etat {
        match mot {
            "vide" => Etat::Vide,
            "intact" => Etat::Intact,
            "adopte" => Etat::Adopte,
            "incomplet" => Etat::Incomplet,
            "falsifie" => Etat::Falsifie,
            _ => Etat::Inconnu,
        }
    }

    /// La phrase de l'état, comme `vanguard evenements` la dit.
    pub fn phrase(self) -> &'static str {
        match self {
            Etat::Vide => crate::tr!("journal vide : rien de noté encore", "empty log: nothing recorded yet"),
            Etat::Intact => crate::tr!(
                "journal intact : chaîne et tête scellée d'accord",
                "log intact: chain and sealed head agree"
            ),
            Etat::Adopte => crate::tr!(
                "journal accepté tel quel au premier usage des sceaux : rien ne prouve qu'il n'a pas changé avant",
                "log accepted as it was when the seals were first used: nothing proves it did not change before"
            ),
            Etat::Incomplet => crate::tr!("journal incomplet, non vérifié", "incomplete log, not verified"),
            Etat::Falsifie => crate::tr!(
                "journal changé hors de Vanguard, non vérifié",
                "log changed outside Vanguard, not verified"
            ),
            Etat::Inconnu => crate::tr!(
                "état du journal inconnu de cette fenêtre : non vérifié",
                "log state unknown to this window: not verified"
            ),
        }
    }

    /// Faut-il le dire en rouge ou en orange ?
    pub fn gravite(self) -> Option<Gravite> {
        match self {
            Etat::Vide | Etat::Intact => None,
            Etat::Adopte | Etat::Incomplet | Etat::Inconnu => Some(Gravite::Moyenne),
            Etat::Falsifie => Some(Gravite::Elevee),
        }
    }
}

/// `quoi` d'un événement : tous les champs des sortes connues, facultatifs.
#[derive(Deserialize, Default, Debug)]
#[serde(default)]
struct QuoiBrut {
    // Les mots de protocole sont comparés tels quels. Nettoyer une chaîne pourrait la rendre valide.
    sorte: String,
    famille: Texte,
    titre: Texte,
    texte: Texte,
    quoi: Texte,
    reussi: Option<bool>,
    automatique: Option<bool>,
    objet: Texte,
    de: Texte,
    vers: Texte,
    outil: Texte,
    verdict: String,
    problemes: Option<u64>,
    non_verifies: Option<u64>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
struct EvenementBrut {
    id: Texte,
    quand: Texte,
    source: Texte,
    gravite: Option<String>,
    cause: Texte,
    essai: Option<bool>,
    quoi: QuoiBrut,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
struct Brut {
    etat: Option<String>,
    raison: Texte,
    illisibles: Option<u64>,
    evenements: Option<Liste<EvenementBrut>>,
}

/// Un événement prêt à montrer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evenement {
    pub id: String,
    pub quand: String,
    pub source: String,
    pub sorte: String,
    pub alerte: bool,
    pub titre: String,
    pub detail: String,
    pub gravite: Option<Gravite>,
    pub lie: bool,
}

impl Evenement {
    /// Ce qui reste affichable, et si la lecture n'est que partielle.
    fn lire(b: EvenementBrut) -> (Evenement, bool) {
        let q = b.quoi;
        let mut partiel = false;
        let nom = |t: &Texte, n: usize| crate::nettoyage::nom(t.as_str(), n);
        let (titre, detail) = match q.sorte.as_str() {
            "alerte" => (nom(&q.titre, 120), q.texte.0.clone()),
            "action" => (
                nom(&q.quoi, 160),
                match (q.reussi, q.automatique) {
                    (Some(true), Some(true)) => crate::tr!("réussi, automatique", "succeeded, automatic").into(),
                    (Some(true), _) => crate::tr!("réussi", "succeeded").into(),
                    (Some(false), _) => crate::tr!("échoué", "failed").into(),
                    (None, _) => String::new(),
                },
            ),
            "annulation" => (crate::tr!("Geste défait", "Action undone").into(), nom(&q.objet, 80)),
            "normale" => (
                crate::tr!("Déclarée normale", "Marked as normal").into(),
                nom(&q.titre, 120),
            ),
            "normale-oubliee" => (
                crate::tr!("Alerte normale oubliée", "Normal alert forgotten").into(),
                String::new(),
            ),
            "version" => (
                crate::tr!("Nouvelle version de Vanguard", "New Vanguard version").into(),
                if q.de.is_empty() {
                    nom(&q.vers, 40)
                } else {
                    format!("{} → {}", nom(&q.de, 40), nom(&q.vers, 40))
                },
            ),
            "rupture" => (
                crate::tr!("Rupture du journal", "Log break").into(),
                crate::tr!(
                    "la fin du journal n'était pas celle attendue",
                    "the end of the log was not the expected one"
                )
                .into(),
            ),
            "examen" => {
                let verdict = match q.verdict.as_str() {
                    v @ ("sain" | "probleme" | "non-verifie") => v,
                    _ => "?",
                };
                partiel = verdict == "?" || q.problemes.is_none() || q.non_verifies.is_none();
                let problemes = q.problemes.map_or_else(
                    || crate::tr!("? problèmes", "? problems").to_string(),
                    |n| crate::trn!(n, "problème", "problèmes", "problem", "problems"),
                );
                let non_verifies = q.non_verifies.map_or_else(|| "?".to_string(), |n| n.to_string());
                (
                    crate::trf!("Examen : {}", "Check: {}", nom(&q.outil, 40)),
                    crate::trf!(
                        "{} · {}, {} pas pu vérifier",
                        "{} · {}, {} could not check",
                        verdict,
                        problemes,
                        non_verifies
                    ),
                )
            }
            "preuve" => (crate::tr!("Preuve relevée", "Evidence recorded").into(), String::new()),
            "session-porte" => (
                crate::tr!("Session de la porte MCP", "MCP gateway session").into(),
                String::new(),
            ),
            _ => {
                partiel = true;
                (
                    crate::tr!("Événement d'une version plus récente", "Event from a newer version").into(),
                    crate::nettoyage::nom(&q.sorte, 40),
                )
            }
        };
        let gravite = match b.gravite.as_deref().unwrap_or_default() {
            "" => None,
            "Info" => Some(Gravite::Info),
            "Eleve" => Some(Gravite::Elevee),
            "Critique" => Some(Gravite::Critique),
            _ => Some(Gravite::Moyenne),
        };
        let evenement = Evenement {
            id: nom(&b.id, 80),
            quand: nom(&b.quand, 32),
            source: nom(&b.source, 20),
            alerte: q.sorte.as_str() == "alerte",
            sorte: crate::nettoyage::nom(&q.sorte, 20),
            titre: if titre.is_empty() { nom(&q.famille, 60) } else { titre },
            detail,
            gravite,
            lie: !b.cause.is_empty(),
        };
        (evenement, partiel)
    }
}

/// Le journal relu.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vue {
    pub etat: Etat,
    pub raison: String,
    /// Lignes illisibles du journal (dites par Vanguard) et événements illisibles ici.
    pub illisibles: u64,
    /// Du plus récent au plus ancien, sans les essais.
    pub evenements: Vec<Evenement>,
}

impl Vue {
    /// Ce que dit un journal sans alerte, et s'il mérite une coche verte : seulement si la veille est allumée et si
    /// le journal est vérifié en entier. Sans surveillance, « aucune alerte » ne dit rien de l'ordinateur.
    pub fn sans_alerte(&self, veille: bool) -> (bool, &'static str) {
        if self.illisibles > 0 || self.etat.gravite().is_some() {
            (
                false,
                crate::tr!(
                    "Aucune alerte dans ce qui a été lu, mais le journal n'est pas vérifié en entier.",
                    "No alert in what was read, but the log is not fully verified."
                ),
            )
        } else if veille {
            (true, crate::tr!("Aucune alerte notée.", "No alert recorded."))
        } else {
            (
                false,
                crate::tr!(
                    "Aucune alerte notée, mais la veille est éteinte (ou n'a pas pu être lue) : cette absence ne prouve rien.",
                    "No alert recorded, but the watch is off (or could not be read): this absence proves nothing."
                ),
            )
        }
    }
}

pub fn lire(sortie: &[u8]) -> Result<Vue, String> {
    let b: Brut = super::lire(sortie)?;
    // Ce champ est obligatoire dans le journal. D'autres lecteurs acceptent une liste nulle.
    let liste = b.evenements.unwrap_or_else(super::VersListe::pas_une_liste);
    let mut illisibles = b
        .illisibles
        .unwrap_or(0)
        .saturating_add(u64::try_from(liste.illisibles).unwrap_or(u64::MAX));
    let mut evenements = Vec::new();
    for e in liste.elements.into_iter().rev().filter(|e| e.essai != Some(true)) {
        if e.quoi.sorte.is_empty() {
            illisibles = illisibles.saturating_add(1);
            continue;
        }
        let (evenement, partiel) = Evenement::lire(e);
        illisibles = illisibles.saturating_add(u64::from(partiel));
        evenements.push(evenement);
    }
    Ok(Vue {
        etat: Etat::lire(b.etat.as_deref().unwrap_or_default()),
        raison: crate::nettoyage::nom(b.raison.as_str(), 200),
        illisibles,
        evenements,
    })
}

impl Vue {
    pub fn alertes(&self) -> impl Iterator<Item = &Evenement> {
        self.evenements.iter().filter(|e| e.alerte)
    }

    /// Les alertes de `self` absentes de `avant` (par identifiant), à dire dans la console.
    pub fn nouvelles_alertes<'a>(&'a self, avant: &Vue) -> Vec<&'a Evenement> {
        self.alertes()
            .filter(|e| !e.id.is_empty() && !avant.evenements.iter().any(|a| a.id == e.id))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOURNAL: &str = r#"{
        "etat": "intact", "raison": null, "illisibles": 0,
        "evenements": [
            {"v": 1, "id": "a1", "quand": "2026-11-09T13:00:00Z", "source": "vanguard",
             "quoi": {"sorte": "version", "vers": "0.90.0"}, "precedent": ""},
            {"v": 1, "id": "a2", "quand": "2026-11-09T13:10:00Z", "source": "surveillance", "gravite": "Eleve",
             "cle": "botnet|x", "quoi": {"sorte": "alerte", "famille": "botnet", "titre": "Connexion suspecte",
             "texte": "Un programme parle à 203.0.113.7."}, "precedent": "x"},
            {"v": 1, "id": "a3", "quand": "2026-11-09T13:11:00Z", "source": "blocage", "cause": "a2",
             "quoi": {"sorte": "action", "quoi": "Bloquer 203.0.113.7", "reussi": true, "automatique": true}},
            {"v": 1, "id": "a4", "quand": "2026-11-09T13:12:00Z", "source": "surveillance", "essai": true,
             "quoi": {"sorte": "alerte", "famille": "essai", "titre": "Essai", "texte": "autotest"}},
            {"v": 1, "id": "a5", "quand": "2026-11-09T13:20:00Z", "source": "outil",
             "quoi": {"sorte": "examen", "outil": "PRO-LEN-001", "verdict": "probleme", "problemes": 2,
             "non_verifies": 1}},
            {"v": 2, "id": "a6", "quand": "2026-11-09T13:30:00Z", "source": "futur", "quoi": {"sorte": "hologramme"}},
            "abîmé"
        ]
    }"#;

    /// « Aucune alerte » n'est une bonne nouvelle que si quelque chose surveillait, et si tout a été lu.
    #[test]
    fn sans_alerte_coche_seulement_si_vrai() {
        let vue = |etat: &str, illisibles: u32| {
            lire(
                format!(r#"{{"etat": "{etat}", "raison": null, "illisibles": {illisibles}, "evenements": []}}"#)
                    .as_bytes(),
            )
            .expect("journal lu")
        };
        for sain in ["intact", "vide"] {
            assert!(vue(sain, 0).sans_alerte(true).0, "{sain}");
            assert!(!vue(sain, 0).sans_alerte(false).0, "{sain} sans veille");
            assert!(!vue(sain, 1).sans_alerte(true).0, "{sain}, une ligne illisible");
        }
        for douteux in ["adopte", "incomplet", "falsifie", "demain"] {
            assert!(!vue(douteux, 0).sans_alerte(true).0, "{douteux}");
        }
    }

    #[test]
    fn une_liste_absente_ou_nulle_ne_donne_pas_de_coche() {
        for s in [
            r#"{"etat":"intact","illisibles":0}"#,
            r#"{"etat":"intact","illisibles":0,"evenements":null}"#,
            r#"{"etat":"intact","illisibles":0,"evenements":[{}]}"#,
            r#"{"etat":"intact","illisibles":0,"evenements":[{"quoi":{}}]}"#,
        ] {
            let v = lire(s.as_bytes()).unwrap();
            assert!(!v.sans_alerte(true).0, "{s}");
            assert_eq!(v.illisibles, 1);
            assert_eq!(v.evenements, []);
        }
    }

    #[test]
    fn une_sorte_future_ne_cache_pas_les_alertes_lisibles() {
        let v = lire(
            br#"{"etat":"intact","illisibles":2,"evenements":[
            {},{"quoi":{"sorte":"alerte","titre":"Alerte"}},{"quoi":{"sorte":"demain"}}
        ]}"#,
        )
        .unwrap();
        assert_eq!(v.illisibles, 4);
        assert_eq!(v.evenements.len(), 2);
        assert_eq!(v.evenements[0].sorte, "demain");
        assert_eq!(v.alertes().next().unwrap().titre, "Alerte");
        let v = lire(br#"{"etat":"intact","illisibles":0,"evenements":[{"quoi":{"sorte":"demain"}}]}"#).unwrap();
        assert!(!v.sans_alerte(true).0);
        let v = lire(br#"{"etat":"intact","illisibles":0,"evenements":[{"quoi":{"sorte":"session-porte"}}]}"#).unwrap();
        assert!(v.sans_alerte(true).0);
    }

    #[test]
    fn les_mots_du_journal_sont_lus_avant_le_nettoyage() {
        let v = lire(br#"{"etat":"in\u001b[2Ktact","illisibles":0,"evenements":[]}"#).unwrap();
        assert_eq!(v.etat, Etat::Inconnu);
        assert!(!v.sans_alerte(true).0);
        let v = lire(
            br#"{"etat":"intact","illisibles":0,"evenements":[
            {"quoi":{"sorte":"examen","verdict":"sa\u001b[2Kin","problemes":0,"non_verifies":0}}
        ]}"#,
        )
        .unwrap();
        assert_eq!(v.illisibles, 1);
        assert!(!v.evenements[0].detail.contains("sain"));
        assert!(!v.sans_alerte(true).0);
        let v = lire(
            br#"{"etat":"intact","illisibles":0,"evenements":[{"quoi":{"sorte":"ve\u001b[2Krsion","vers":"1"}}]}"#,
        )
        .unwrap();
        assert_eq!(v.illisibles, 1);
        assert!(!v.sans_alerte(true).0);
    }

    #[test]
    fn un_compte_manquant_n_est_pas_un_zero() {
        for anglais in [false, true] {
            crate::langue::choisir(Some(anglais));
            for (champs, manques, inconnus) in [
                ("", 1, 2),
                (r#","problemes":0"#, 1, 1),
                (r#","non_verifies":0"#, 1, 1),
                (r#","problemes":0,"non_verifies":0"#, 0, 0),
            ] {
                let json = format!(
                    r#"{{"etat":"intact","illisibles":0,"evenements":[{{"quoi":{{"sorte":"examen","outil":"outil","verdict":"probleme"{champs}}}}}]}}"#
                );
                let v = lire(json.as_bytes()).unwrap();
                let detail = &v.evenements[0].detail;
                assert_eq!(detail.matches('?').count(), inconnus, "{detail}");
                assert_eq!(detail.matches('0').count(), 2 - inconnus, "{detail}");
                assert_eq!(v.illisibles, manques);
                assert_eq!(v.sans_alerte(true).0, manques == 0);
            }
        }
        crate::langue::choisir(Some(false));
    }

    #[test]
    fn lit_le_journal() {
        let v = lire(JOURNAL.as_bytes()).unwrap();
        assert_eq!(v.etat, Etat::Intact);
        assert_eq!(v.illisibles, 2); // une ligne abîmée et une sorte inconnue
        let ids: Vec<&str> = v.evenements.iter().map(|e| e.id.as_str()).collect();
        // Du plus récent au plus ancien, sans l'essai.
        assert_eq!(ids, ["a6", "a5", "a3", "a2", "a1"]);
        let alertes: Vec<&str> = v.alertes().map(|e| e.titre.as_str()).collect();
        assert_eq!(alertes, ["Connexion suspecte"]);
        let a3 = v.evenements.get(2).unwrap();
        assert!(a3.lie);
        assert_eq!(a3.detail, "réussi, automatique");
        assert_eq!(v.evenements.first().map(|e| e.sorte.as_str()), Some("hologramme"));
        assert_eq!(v.evenements.get(3).and_then(|e| e.gravite), Some(Gravite::Elevee));
    }

    #[test]
    fn un_journal_falsifie_garde_ses_alertes() {
        let v = lire(
            JOURNAL
                .replace(
                    r#""etat": "intact", "raison": null"#,
                    r#""etat": "falsifie", "raison": "tête""#,
                )
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(v.etat, Etat::Falsifie);
        assert_eq!(v.etat.gravite(), Some(Gravite::Elevee));
        assert_eq!(v.raison, "tête");
        assert_eq!(v.alertes().count(), 1);
        // Un état inconnu n'est jamais intact.
        let v = lire(
            JOURNAL
                .replace(r#""etat": "intact""#, r#""etat": "scelle-v9""#)
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(v.etat, Etat::Inconnu);
        assert!(v.etat.gravite().is_some());
    }

    #[test]
    fn trouve_les_nouvelles_alertes() {
        let avant = lire(br#"{"etat": "vide", "evenements": []}"#).unwrap();
        let apres = lire(JOURNAL.as_bytes()).unwrap();
        assert_eq!(apres.nouvelles_alertes(&avant).len(), 1);
        assert_eq!(apres.nouvelles_alertes(&apres), Vec::<&Evenement>::new());
    }
}
