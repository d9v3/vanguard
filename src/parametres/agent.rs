//! Paramètres › Agent Vanguard (sans IA) › ses missions et son journal : un interrupteur par mission (scellé, dans
//! `agent/agent.json`, par `agent::couper_dans`), et le journal en lecture seule, le plus récent d'abord. Tout ce qui
//! se montre vient de `agent::sortie`, la vue que `vanguard agent --json` donne aussi : des noms de la liste fermée,
//! des identifiants de règle, des nombres et des dates, mis en phrases ici.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use crate::agent::etat::{self as fichiers, Interrupteurs};
use crate::agent::sortie::{self, EtatMission, Fichier, GenreVu, MissionVue, Pourquoi, Sorte, Vue};
use crate::agent::{Decision, Levier, MissionId};
use crate::ui::*;
use std::path::Path;

/// Le journal montré au plus, le plus récent d'abord.
const JOURNAL_MAX: usize = 40;

/// Le nom d'une mission, tel qu'à l'écran.
pub(crate) fn nom(id: MissionId) -> &'static str {
    match id {
        MissionId::Reglage => tr!("Délais et seconds essais", "Time limits and second attempts"),
        MissionId::Cache => tr!("Cache du passage horaire", "Hourly pass cache"),
        MissionId::Releve => tr!("Relevé local", "Local record"),
        MissionId::Corrections => tr!("Avis sur les corrections", "Notes on fixes"),
    }
}

/// Ce que fait la mission, et ce que la couper change.
fn role(id: MissionId) -> &'static str {
    match id {
        MissionId::Reglage => tr!(
            "Monte le délai d'une règle qui le frôle, et donne un second essai à celle qui conclut d'ordinaire au bilan suivant. Coupée : plus rien ne monte ; ce qui l'est déjà reste, et s'annule dans l'écran d'avant.",
            "Raises the time limit of a rule that comes close to it, and gives a second attempt to one that usually concludes at the next check. Off: nothing goes up any more; what already did stays, and can be undone on the previous screen."
        ),
        MissionId::Cache => tr!(
            "Règle combien de temps le passage horaire reprend le résultat de quelques vérifications lentes. Coupée : le passage horaire ne reprend plus rien et vérifie tout à neuf.",
            "Sets how long the hourly pass reuses the result of a few slow checks. Off: the hourly pass reuses nothing and checks everything afresh."
        ),
        MissionId::Releve => tr!(
            "Passe la main au relevé local, celui que le partage avec l'auteur peut envoyer. Coupée ici : plus rien n'est noté, mais ce qui l'est déjà reste sur cet ordinateur, et partira encore si le partage est à « oui », le jour où le relais de l'auteur sera en service. « Non » dans Paramètres › Partage avec l'auteur, au contraire, arrête le relevé et l'efface.",
            "Hands over to the local record, the one sharing with the author can send. Off here: nothing more is noted, but what already is stays on this computer, and will still be sent if sharing is “yes”, once the author's relay is in service. “No” in Settings › Sharing with the author, on the other hand, stops the record and erases it."
        ),
        MissionId::Corrections => tr!(
            "Montre une correction qui échoue souvent, ou un problème qui revient après elle. Coupée : plus aucun avis ; les corrections elles-mêmes ne changent pas.",
            "Shows a fix that often fails, or a problem that comes back after it. Off: no more notes; the fixes themselves do not change."
        ),
    }
}

/// L'état d'une mission, en quelques mots.
fn etat(m: &MissionVue) -> &'static str {
    match (m.etat, m.pourquoi) {
        (EtatMission::EnMarche, _) => tr!("en marche", "on"),
        (_, Some(Pourquoi::CoupeeIci)) => tr!("coupée ici, plus aucun tour", "off here, no more turns"),
        (_, Some(Pourquoi::AgentCoupe)) => tr!("coupée avec l'agent, aucun tour", "off with the agent, no turn"),
        (_, Some(Pourquoi::AgentDouteux)) => tr!(
            "coupée (le réglage de l'agent a changé hors de Vanguard)",
            "off (the agent's setting changed outside Vanguard)"
        ),
        (_, Some(Pourquoi::InterrupteursDouteux)) => tr!(
            "coupée (les interrupteurs ont changé hors de Vanguard)",
            "off (the switches changed outside Vanguard)"
        ),
        (_, Some(Pourquoi::EtatDouteux)) => tr!(
            "arrêtée (son état a changé hors de Vanguard)",
            "stopped (its state changed outside Vanguard)"
        ),
        (_, Some(Pourquoi::JournalDouteux)) => tr!(
            "arrêtée (le journal a changé hors de Vanguard)",
            "stopped (the journal changed outside Vanguard)"
        ),
        (_, None) => tr!("coupée", "off"),
    }
}

/// La ligne d'une mission : son état, son dernier tour, ce qu'elle a décidé.
fn ligne(m: &MissionVue) -> String {
    let mut t = trf!("{} : {}", "{}: {}", nom(m.nom), etat(m));
    if let Some(d) = m.dernier_tour.and_then(sortie::Jour::date) {
        t.push_str(&trf!(
            " ; dernier tour le {}",
            "; last turn on {}",
            d.format("%Y-%m-%d")
        ));
    }
    if let Some(n) = m.decisions_total.filter(|n| *n > 0) {
        t.push_str(&trf!(" ; {} décision(s)", "; {} decision(s)", n));
    }
    t
}

/// Ce que dit une ligne du journal, en phrase.
fn phrase(sorte: Sorte, d: &Decision) -> String {
    let texte = match d {
        Decision::Ajuster(a) => match a.levier {
            Levier::Delai {
                regle,
                avant_s,
                apres_s,
            } => trf!(
                "{} : délai monté de {} à {} min",
                "{}: time limit raised from {} to {} min",
                regle.texte(),
                avant_s / 60,
                apres_s / 60
            ),
            Levier::Cache {
                regle,
                avant_min,
                apres_min,
            } => trf!(
                "{} : reprise raccourcie de {} à {} min",
                "{}: reuse shortened from {} to {} min",
                regle.texte(),
                avant_min,
                apres_min
            ),
            Levier::CacheRallonge {
                regle,
                avant_min,
                apres_min,
            } => trf!(
                "{} : reprise rallongée de {} à {} min",
                "{}: reuse lengthened from {} to {} min",
                regle.texte(),
                avant_min,
                apres_min
            ),
            Levier::CacheCoupee { regle } => trf!(
                "{} : plus reprise du tout, trop d'écarts",
                "{}: no longer reused at all, too many differences",
                regle.texte()
            ),
            Levier::SecondEssai { regle, .. } => trf!(
                "{} : second essai en fin de bilan",
                "{}: second attempt at the end of the check",
                regle.texte()
            ),
        },
        Decision::Proposer(crate::agent::Proposition::RevoirRegle { regle }) => {
            trf!("{} : à revoir", "{}: to be reviewed", regle.texte())
        }
        Decision::Proposer(crate::agent::Proposition::CorrectionFragile { regle, echecs, .. }) => trf!(
            "{} : correction fragile, {} échec(s) de suite",
            "{}: fragile fix, {} failure(s) in a row",
            regle.texte(),
            echecs
        ),
        Decision::Proposer(crate::agent::Proposition::NeTientPas { regle }) => trf!(
            "{} : le problème revient après la correction",
            "{}: the problem comes back after the fix",
            regle.texte()
        ),
        Decision::Signaler(crate::agent::Signal::Nouveaute { regle }) => {
            trf!("{} : nouveauté", "{}: something new", regle.texte())
        }
    };
    match sorte {
        Sorte::Appliquee => texte,
        Sorte::Montree => trf!("{} (avis)", "{} (note)", texte),
        Sorte::Refusee => trf!("{} (refusé par l'agent)", "{} (refused by the agent)", texte),
    }
}

/// Une date du journal (secondes depuis 1970), à l'heure de l'ordinateur.
fn quand(secondes: i64) -> String {
    chrono::DateTime::from_timestamp(secondes, 0).map_or_else(
        || "????-??-?? ??:??".to_string(),
        |d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string(),
    )
}

/// L'écran des missions, lu sans rien écrire.
pub(crate) fn afficher_missions(vue: &Vue) {
    afficher_lignes(vue, None);
}

fn afficher_lignes(vue: &Vue, menu: Option<&Ecran>) {
    titre(tr!("Missions de l'agent", "Agent missions"));
    afficher_aligne(
        "  ",
        tr!(
            "Chaque mission se coupe ici seule. Coupée, elle ne prend plus aucun tour. Les règles du bilan et ce qu'elles jugent ne changent jamais : couper une mission ne retire aucune vérification.",
            "Each mission can be turned off here on its own. Off, it takes no more turns. The check's rules and how they judge never change: turning a mission off removes no check."
        ),
        2,
        GRIS,
    );
    println!();
    for (i, m) in vue.missions.iter().enumerate() {
        let mut texte = ligne(m);
        if let Some(ecran) = menu {
            texte.push_str(ecran.action(m.nom));
        }
        afficher_aligne(&format!("  {TOUCHE}{}{RESET} ", i.saturating_add(1)), &texte, 4, "");
        afficher_aligne("    ", role(m.nom), 4, GRIS);
    }
    if matches!(vue.interrupteurs, Fichier::Douteux) {
        println!();
        afficher_aligne(
            "  ",
            tr!(
                "Les interrupteurs ont changé hors de Vanguard : toutes les missions restent coupées jusqu'à ce que vous en remettiez une en marche ici.",
                "The switches changed outside Vanguard: every mission stays off until you turn one back on here."
            ),
            2,
            ACCENT,
        );
    }
}

/// Le journal, le plus récent d'abord, lu sans rien écrire.
pub(crate) fn afficher_journal() {
    let (fichier, entrees) = sortie::journal_dans(&crate::socle::dossier_local());
    titre(tr!("Journal de l'agent", "Agent journal"));
    afficher_aligne(
        "  ",
        tr!(
            "Ce que l'agent a fait, le plus récent d'abord. Le journal est scellé : changé hors de Vanguard, il n'est plus cru.",
            "What the agent did, most recent first. The journal is sealed: changed outside Vanguard, it is no longer trusted."
        ),
        2,
        GRIS,
    );
    println!();
    match fichier {
        Fichier::Absent => trp!("  Rien au journal pour l'instant.", "  Nothing in the journal yet."),
        Fichier::Douteux | Fichier::Rompu => afficher_aligne(
            "  ",
            tr!(
                "Le journal a changé hors de Vanguard : rien n'en est montré, et l'agent ne prend plus de tour. « Tout remettre » dans l'écran d'avant repart d'un journal neuf.",
                "The journal changed outside Vanguard: nothing of it is shown, and the agent takes no more turns. “Put everything back” on the previous screen starts a new journal."
            ),
            2,
            ACCENT,
        ),
        Fichier::Intact => {
            for e in entrees.iter().take(JOURNAL_MAX) {
                let texte = match sortie::de_fait(&e.fait) {
                    Some((mission, sorte, d)) => format!("{} › {}", nom(mission), phrase(sorte, &d)),
                    None => tr!("Tout remis comme à l'origine", "Everything put back to the original").to_string(),
                };
                afficher_aligne(&format!("  {GRIS}{}{RESET} ", quand(e.quand)), &texte, 4, "");
            }
            if entrees.is_empty() {
                trp!("  Rien au journal pour l'instant.", "  Nothing in the journal yet.");
            } else if entrees.len() > JOURNAL_MAX {
                trp!(
                    "  … et {} ligne(s) plus ancienne(s).",
                    "  … and {} older line(s).",
                    entrees.len().saturating_sub(JOURNAL_MAX)
                );
            }
        }
    }
}

/// `vanguard agent` sans --json : les missions et le journal, sans rien écrire.
pub(crate) fn afficher_tout() {
    afficher_missions(&sortie::vue_dans(&crate::socle::dossier_local()));
    afficher_journal();
}

/// Les numéros et le sens des gestes restent ceux de l'écran, y compris quand l'arrêt de
/// l'agent ou un journal douteux masque la position d'un interrupteur individuel.
struct Ecran {
    vue: Vue,
    coupees: std::collections::BTreeSet<MissionId>,
}

impl Ecran {
    fn lire(dossier: &Path) -> Self {
        let vue = sortie::vue_dans(dossier);
        let lu = fichiers::lire_sans_ecrire_dans::<Interrupteurs>(dossier, fichiers::AGENT).utilisable();
        let coupees = vue
            .missions
            .iter()
            .filter(|m| match (m.etat, m.pourquoi) {
                (EtatMission::EnMarche, _) => false,
                (_, Some(Pourquoi::CoupeeIci | Pourquoi::InterrupteursDouteux)) => true,
                _ => lu
                    .as_ref()
                    .map_or(m.genre != GenreVu::Detection, |i| i.coupees.contains(&m.nom)),
            })
            .map(|m| m.nom)
            .collect();
        Self { vue, coupees }
    }

    fn action(&self, id: MissionId) -> &'static str {
        if self.coupees.contains(&id) {
            tr!(" — activer l'interrupteur", " — enable the switch")
        } else {
            tr!(" — couper l'interrupteur", " — disable the switch")
        }
    }

    fn mission(&self, numero: usize) -> Option<MissionId> {
        self.vue.missions.get(numero.checked_sub(1)?).map(|m| m.nom)
    }

    fn appliquer(&self, dossier: &Path, id: MissionId) -> (bool, std::io::Result<bool>) {
        let couper = !self.coupees.contains(&id);
        let fait = crate::agent::geste_dans(dossier).and_then(|g| {
            // On ne garde aucun verrou pendant la saisie. Le même verrou couvre ensuite
            // la comparaison et l'écriture de la cible choisie, sans inverser la valeur relue.
            let maintenant = sortie::vue_dans(dossier);
            let etat_de = |vue: &Vue| vue.missions.iter().find(|m| m.nom == id).map(|m| (m.etat, m.pourquoi));
            let affiche = etat_de(&self.vue);
            if affiche.is_none()
                || affiche != etat_de(&maintenant)
                || self.vue.agent != maintenant.agent
                || self.vue.interrupteurs != maintenant.interrupteurs
                || crate::agent::mission_coupee_dans(dossier, id) == couper
            {
                return Err(std::io::Error::other(tr!(
                    "L'état a changé depuis l'affichage. Vérifiez la mission et choisissez de nouveau.",
                    "The state has changed since this screen was shown. Check the mission and choose again."
                )));
            }
            crate::agent::couper_dans(dossier, id, couper, &g)
        });
        (couper, fait)
    }
}

/// Coupe (`coupee`) ou remet en marche la mission `id`, et le dit.
fn dire_coupee(id: MissionId, coupee: bool) {
    let dossier = crate::socle::dossier_local();
    let fait = crate::agent::geste_dans(&dossier).and_then(|g| crate::agent::couper_dans(&dossier, id, coupee, &g));
    dire_resultat(id, coupee, fait);
}

fn dire_resultat(id: MissionId, coupee: bool, fait: std::io::Result<bool>) {
    match fait {
        Err(e) => afficher_aligne(&format!("  {ACCENT}✘{RESET} "), &e.to_string(), 4, ""),
        Ok(false) if coupee => trp!(
            "  Rien n'a changé : « {} » était déjà coupée.",
            "  Nothing changed: “{}” was already off.",
            nom(id)
        ),
        Ok(false) => trp!(
            "  L'interrupteur de « {} » était déjà activé.",
            "  The switch for “{}” was already enabled.",
            nom(id)
        ),
        Ok(true) if coupee => {
            trp!(
                "  {VERT}✔{RESET} « {} » : coupée. Elle ne prend plus aucun tour.",
                "  {VERT}✔{RESET} “{}”: off. It takes no more turns.",
                nom(id)
            );
            afficher_aligne("    ", role(id), 4, GRIS);
        }
        Ok(true) => afficher_aligne(
            &format!("  {VERT}✔{RESET} "),
            &trf!(
                "Interrupteur de « {} » activé. Son état dépend aussi de l'agent.",
                "Switch enabled for “{}”. Its status also depends on the agent.",
                nom(id)
            ),
            4,
            "",
        ),
    }
}

/// Le journal, puis une pause avant de revenir : le menu d'où il vient efface l'écran.
pub(crate) fn journal_et_revenir() {
    afficher_journal();
    crate::selection::attendre_retour(tr!("\n  Entrée pour revenir : ", "\n  Enter to go back: "));
}

/// L'écran des missions de Paramètres : un numéro coupe ou remet en marche cette mission, et l'écran se redessine
/// sous ce qui a été fait.
pub(crate) fn menu() {
    loop {
        let dossier = crate::socle::dossier_local();
        let ecran = Ecran::lire(&dossier);
        afficher_lignes(&ecran.vue, Some(&ecran));
        let reponse = demander(tr!(
            "\n  Numéro pour appliquer le choix indiqué, « j » pour le journal, Entrée pour revenir : ",
            "\n  Number to apply the action shown, “j” for the journal, Enter to go back: "
        ));
        let reponse = reponse.trim();
        if reponse.is_empty() {
            return;
        }
        if reponse.eq_ignore_ascii_case("j") {
            journal_et_revenir();
            continue;
        }
        match reponse.parse::<usize>().ok().and_then(|i| ecran.mission(i)) {
            Some(id) => {
                let (couper, fait) = ecran.appliquer(&dossier, id);
                dire_resultat(id, couper, fait);
            }
            None => trp!("  Rien n'a changé.", "  Nothing changed."),
        }
    }
}

/// Une mission par son mot de la ligne de commande.
fn mission_du_mot(mot: &str) -> Option<MissionId> {
    match mot {
        "reglage" | "réglage" | "delais" | "délais" | "tuning" | "limits" => Some(MissionId::Reglage),
        "cache" => Some(MissionId::Cache),
        "releve" | "relevé" | "record" => Some(MissionId::Releve),
        "corrections" | "fixes" => Some(MissionId::Corrections),
        _ => None,
    }
}

/// `vanguard parametres auto-reglage mission <reglage|cache|releve|corrections> <oui|non>` ; rend faux si les mots
/// ne se lisent pas.
pub(crate) fn commande_mission(mission: &str, etat: &str) -> bool {
    let Some(id) = mission_du_mot(mission) else {
        return false;
    };
    match etat {
        "oui" | "o" | "yes" | "y" | "on" => dire_coupee(id, false),
        "non" | "n" | "no" | "off" => dire_coupee(id, true),
        _ => return false,
    }
    true
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    fn fixer(dossier: &Path, id: MissionId, couper: bool) {
        let g = crate::agent::geste_dans(dossier).unwrap();
        assert!(crate::agent::couper_dans(dossier, id, couper, &g).unwrap());
    }

    #[test]
    fn un_numero_suit_la_mission_affichee() {
        let d = crate::essais::Jetable::nouveau("missions-ordre");
        let mut ecran = Ecran::lire(&d);
        ecran.vue.missions.swap(0, 1);
        assert_eq!(ecran.mission(0), None);
        assert_eq!(ecran.mission(usize::MAX), None);
        assert_eq!(ecran.mission(1), Some(ecran.vue.missions[0].nom));
        ecran.vue.missions.pop();
        assert_eq!(ecran.mission(MissionId::TOUTES.len()), None);
    }

    #[test]
    fn une_autre_fenetre_ne_fait_pas_inverser_le_geste() {
        let id = MissionId::Releve;
        for deja_coupee in [false, true] {
            let d = crate::essais::Jetable::nouveau("missions-deux-fenetres");
            if deja_coupee {
                fixer(&d, id, true);
            }
            let ecran = Ecran::lire(&d);
            assert_eq!(ecran.mission(3), Some(id));
            fixer(&d, id, !deja_coupee);
            let chemin = d.join(crate::agent::etat::AGENT);
            let avant = std::fs::read(&chemin).unwrap();
            let (couper, fait) = ecran.appliquer(&d, id);
            assert_eq!(std::fs::read(&chemin).unwrap(), avant);
            assert!(fait.is_err());
            assert_eq!(couper, !deja_coupee);
            assert_eq!(crate::agent::mission_coupee_dans(&d, id), !deja_coupee);
        }
    }

    #[test]
    fn un_agent_arrete_ne_masque_pas_un_changement_d_interrupteur() {
        let d = crate::essais::Jetable::nouveau("missions-agent-coupe");
        crate::sceau::ecrire_dans(&d, crate::autotest::reglage::REGLAGE, br#"{"v":1,"coupe":true}"#).unwrap();
        let id = MissionId::Cache;
        fixer(&d, MissionId::Releve, true);
        let ecran = Ecran::lire(&d);
        assert_eq!(ecran.vue.missions[1].pourquoi, Some(Pourquoi::AgentCoupe));
        fixer(&d, id, true);
        assert_eq!(Ecran::lire(&d).vue, ecran.vue);
        let (_, fait) = ecran.appliquer(&d, id);
        assert!(fait.is_err());
        assert!(crate::agent::mission_coupee_dans(&d, id));
    }

    #[test]
    fn le_menu_refuse_un_agent_qui_a_change_d_etat() {
        let d = crate::essais::Jetable::nouveau("missions-etat");
        let ecran = Ecran::lire(&d);
        crate::sceau::ecrire_dans(&d, crate::autotest::reglage::REGLAGE, br#"{"v":1,"coupe":true}"#).unwrap();
        let (_, fait) = ecran.appliquer(&d, MissionId::Cache);
        assert!(fait.is_err());
        assert!(!d.join(crate::agent::etat::AGENT).exists());
    }

    #[test]
    fn le_choix_frais_ne_change_que_la_mission_voulue() {
        let d = crate::essais::Jetable::nouveau("missions-choix");
        let id = MissionId::Cache;
        for couper in [true, false] {
            let ecran = Ecran::lire(&d);
            assert!(ecran.action(id).contains(if couper { "couper" } else { "activer" }));
            let (cible, fait) = ecran.appliquer(&d, ecran.mission(2).unwrap());
            assert!(fait.unwrap());
            assert_eq!(cible, couper);
            for autre in MissionId::TOUTES {
                assert_eq!(crate::agent::mission_coupee_dans(&d, autre), autre == id && couper);
            }
        }
    }

    #[test]
    fn seul_un_choix_frais_peut_reparer_des_interrupteurs_douteux() {
        let d = crate::essais::Jetable::nouveau("missions-doute");
        let ecran = Ecran::lire(&d);
        let id = MissionId::Cache;
        crate::sceau::ecrire_dans(&d, fichiers::AGENT, br#"{"inconnu":true}"#).unwrap();
        let avant = std::fs::read(d.join(fichiers::AGENT)).unwrap();
        assert!(ecran.appliquer(&d, id).1.is_err());
        assert_eq!(std::fs::read(d.join(fichiers::AGENT)).unwrap(), avant);
        let frais = Ecran::lire(&d);
        assert_eq!(frais.vue.interrupteurs, Fichier::Douteux);
        assert!(frais.action(id).contains("activer"));
        let (couper, fait) = frais.appliquer(&d, id);
        assert!(!couper && fait.unwrap());
        assert!(!crate::agent::mission_coupee_dans(&d, id));
        assert!(crate::agent::mission_coupee_dans(&d, MissionId::Releve));
    }

    /// Chaque mission a son mot, et chaque mot sa mission.
    #[test]
    fn chaque_mission_a_son_mot() {
        let mots = ["reglage", "cache", "releve", "corrections"];
        assert_eq!(MissionId::TOUTES.len(), mots.len());
        for (id, mot) in MissionId::TOUTES.into_iter().zip(mots) {
            assert_eq!(mission_du_mot(mot), Some(id));
        }
        assert_eq!(mission_du_mot("detection"), None);
    }

    /// Le texte du relevé coupé ici dit ce qui le sépare de « Non » au partage.
    #[test]
    fn le_releve_coupe_ici_n_est_pas_ne_pas_partager() {
        let t = role(MissionId::Releve);
        assert!(t.contains("Partage avec l'auteur") || t.contains("Sharing with the author"));
        assert!(t.contains("efface") || t.contains("erases"));
    }
}
