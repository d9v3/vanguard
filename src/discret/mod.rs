//! Le mode discret : Vanguard ne gêne pas un jeu ni une application lourde, sans jamais couper une défense en temps
//! réel.
//!
//! - Toujours : le travail lourd (passe horaire, entretien du mois, listes du garde, analyses de fichiers) tourne en
//!   priorité basse (`priorite`).
//! - Sous une charge (GameMode, fenêtre plein écran, processeur saturé 2 minutes : `sondes`), la passe horaire,
//!   l'entretien et les listes du garde attendent la fin de la charge (`avant`), 6 heures au plus : au-delà, ils
//!   tournent quand même. Chaque report et chaque reprise vont au journal sur le moment. Les bulles d'information
//!   attendent aussi (`garder_bulle`) ; une alerte, jamais.
//! - Jamais reportés : le veilleur, le garde, le pare-feu (leurs propres services, que rien ici ne touche), et l'arrêt
//!   du malware connu, que la passe fait avant d'attendre puis chaque heure de l'attente (`avant_ou`).
//!
//! La frontière : un programme du compte peut faire croire à une charge. La limite des 6 heures se compte par l'horloge
//! monotone du processus (qu'aucun fichier ne remet à zéro) et, d'un lancement à l'autre, par l'heure et le compteur
//! du démarrage notés au premier report (le plus grand des deux âges ; une heure reculée, un état changé hors de
//! Vanguard, un compteur illisible : la tâche tourne tout de suite). L'état des reports est scellé dans le dossier du
//! compte (`sceau::DISCRET`), jamais écrit en administrateur. Une sonde qui ne répond pas vaut « pas de charge ».

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

mod priorite;
mod sondes;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::autotest::cache::Moment;
use crate::modele::evenement::{Evenement, Source};
use crate::risk::Niveau;
use crate::{tr, trf};
pub(crate) use priorite::{basse, basse_pour_ce_fil};
use sondes::{Observation, Sondes};

/// Le verrou des changements de l'état des reports : tenu de la relecture jusqu'à l'écriture.
pub(crate) const VERROU: &str = "discret.lock";

/// La limite d'un report, en secondes : 6 heures. Au-delà, la tâche tourne, charge ou non.
const LIMITE_S: u64 = 21_600;
/// La même, pour l'horloge monotone.
const LIMITE: Duration = Duration::from_secs(LIMITE_S);
/// Le temps entre deux regards, sous une charge.
const PAS_ATTENTE: Duration = Duration::from_secs(30);
/// Le temps entre deux regards, quand le processeur est saturé depuis moins de 2 minutes.
const PAS_OBSERVATION: Duration = Duration::from_secs(10);
/// Pendant un report, ce qui ne s'arrête jamais (l'arrêt du malware connu) se refait à ce rythme.
const RAPPEL: Duration = Duration::from_secs(3_600);
/// Les bulles gardées pour la fin de la charge : au plus tant, les plus anciennes laissées sinon.
const BULLES_MAX: usize = 20;
/// Le texte d'une bulle gardée, en caractères.
const CORPS_MAX: usize = 2_000;
/// Au-delà, ce n'est pas l'état de Vanguard : il ne se lit pas.
const TAILLE_MAX: usize = 64 << 10;
/// La forme de l'état ; une autre ne se lit pas.
const FORME: u16 = 1;

/// Le réglage Paramètres › Performance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Par défaut : reports sous une charge, 6 heures au plus.
    Automatique,
    /// Une baisse de protection : reporte comme si une charge était toujours là, donc une passe toutes les 6 heures
    /// au plus. Seulement par le choix de la personne (`parametres`).
    ToujoursDiscret,
    /// Rien n'est reporté ; la priorité basse reste.
    Normal,
}

impl Mode {
    /// Sa clé dans parametres.json : stable, jamais traduite.
    pub(crate) fn cle(self) -> &'static str {
        match self {
            Mode::Automatique => "automatique",
            Mode::ToujoursDiscret => "toujours-discret",
            Mode::Normal => "normal",
        }
    }

    /// Ce que dit le fichier : rien, ou toute valeur inconnue, vaut Automatique, jamais Toujours discret.
    pub(crate) fn lu(cle: Option<&str>) -> Mode {
        match cle {
            Some("toujours-discret") => Mode::ToujoursDiscret,
            Some("normal") => Mode::Normal,
            _ => Mode::Automatique,
        }
    }

    /// Un mot tapé, dans les deux langues ; `None` : inconnu.
    pub(crate) fn depuis_mot(mot: &str) -> Option<Mode> {
        match mot.trim().to_lowercase().as_str() {
            "automatique" | "auto" | "automatic" | "defaut" | "défaut" | "default" => Some(Mode::Automatique),
            "toujours-discret" | "toujours_discret" | "toujoursdiscret" | "discret" | "always-quiet"
            | "always_quiet" | "quiet" => Some(Mode::ToujoursDiscret),
            "normal" | "normale" => Some(Mode::Normal),
            _ => None,
        }
    }

    /// Le mot à taper, dans la langue de l'interface.
    pub(crate) fn mot(self) -> &'static str {
        match self {
            Mode::Automatique => tr!("automatique", "automatic"),
            Mode::ToujoursDiscret => tr!("toujours-discret", "always-quiet"),
            Mode::Normal => "normal",
        }
    }

    pub(crate) fn nom(self) -> &'static str {
        match self {
            Mode::Automatique => tr!("Automatique", "Automatic"),
            Mode::ToujoursDiscret => tr!("Toujours discret", "Always quiet"),
            Mode::Normal => tr!("Normal", "Normal"),
        }
    }
}

/// Le mode réglé ; un fichier illisible ou douteux vaut Automatique (`parametres::performance`).
pub(crate) fn mode() -> Mode {
    Mode::lu(crate::parametres::performance().as_deref())
}

/// Pourquoi une tâche attend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Raison {
    /// GameMode (Linux seulement : Windows n'en a pas).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    GameMode,
    PleinEcran,
    Charge,
    /// Le mode « Toujours discret ».
    Toujours,
}

impl Raison {
    fn texte(self) -> &'static str {
        match self {
            Raison::GameMode => tr!("GameMode est actif", "GameMode is active"),
            Raison::PleinEcran => tr!("une fenêtre est en plein écran", "a window is full screen"),
            Raison::Charge => tr!(
                "le processeur est saturé depuis plus de 2 minutes",
                "the processor has been saturated for over 2 minutes"
            ),
            Raison::Toujours => tr!(
                "le mode « Toujours discret » est choisi",
                "“Always quiet” mode is chosen"
            ),
        }
    }
}

/// Une tâche lourde qui peut attendre la fin d'une charge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tache {
    /// La passe horaire de la surveillance.
    Passe,
    /// L'entretien du mois.
    Entretien,
    /// Les listes du garde des lancements (Linux), chaque jour.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Listes,
}

impl Tache {
    /// Sa clé dans l'état et au journal : stable, jamais traduite.
    fn cle(self) -> &'static str {
        match self {
            Tache::Passe => "passe",
            Tache::Entretien => "entretien",
            Tache::Listes => "listes",
        }
    }

    fn nom(self) -> &'static str {
        match self {
            Tache::Passe => tr!("La passe horaire", "The hourly pass"),
            Tache::Entretien => tr!("L'entretien du mois", "The monthly check-up"),
            Tache::Listes => tr!("La mise à jour des listes du garde", "The guard list update"),
        }
    }
}

/// L'état scellé des reports : quand chaque tâche a commencé d'attendre, et les bulles gardées.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Fichier {
    v: u16,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reports: BTreeMap<String, Debut>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bulles: Vec<Bulle>,
}

/// Le premier report d'une tâche : l'heure et le compteur du démarrage (`Moment`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Debut {
    mur: i64,
    demarrage: String,
    ms: u64,
}

impl From<&Moment> for Debut {
    fn from(m: &Moment) -> Debut {
        Debut {
            mur: m.mur,
            demarrage: m.demarrage.clone(),
            ms: m.ms,
        }
    }
}

/// Une bulle d'information gardée pour la fin de la charge.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Bulle {
    titre: String,
    corps: String,
    /// L'heure où elle a été gardée (secondes depuis 1970).
    mur: i64,
}

/// L'état lu.
#[derive(Debug, PartialEq, Eq)]
enum Etat {
    /// Jamais écrit.
    Vide,
    Cru(Fichier),
    /// Changé hors de Vanguard, adopté, illisible ou d'une autre forme : rien de ce qu'il dit ne fait attendre.
    Douteux(String),
}

fn lire_dans(dossier: &Path) -> Etat {
    use crate::sceau::Juge;
    match crate::sceau::juge_dans(dossier, crate::sceau::DISCRET) {
        Juge::Absent => Etat::Vide,
        Juge::Cru(o) if o.len() <= TAILLE_MAX => match serde_json::from_slice::<Fichier>(&o) {
            Ok(f) if f.v == FORME => Etat::Cru(f),
            Ok(_) => Etat::Douteux(tr!("d'une autre forme", "of another form").to_string()),
            Err(e) => Etat::Douteux(e.to_string()),
        },
        Juge::Cru(_) => Etat::Douteux(trf!("plus de {} Kio", "over {} KiB", TAILLE_MAX >> 10)),
        Juge::Douteux(d, _) => Etat::Douteux(d.texte().to_string()),
        Juge::Illisible(e) => Etat::Douteux(e),
    }
}

/// Relit l'état sous son verrou, le change par `change`, l'écrit scellé. Un état douteux repart de rien. Rend ce que
/// `change` rend. En administrateur dans le dossier d'un autre compte, rien n'est créé ni écrit.
fn modifier_dans<T>(dossier: &Path, change: impl FnOnce(&mut Fichier) -> T) -> std::io::Result<T> {
    if !crate::socle::ecriture_sure(dossier) {
        return Err(crate::sceau::dossier_d_un_autre());
    }
    std::fs::create_dir_all(dossier)?;
    let _tenu = crate::socle::Verrou::prendre(dossier, VERROU, false, crate::socle::ATTENTE_ECRITURE)
        .map_err(|e| e.erreur(VERROU))?;
    let mut f = match lire_dans(dossier) {
        Etat::Cru(f) => f,
        Etat::Vide | Etat::Douteux(_) => Fichier::default(),
    };
    f.v = FORME;
    let rendu = change(&mut f);
    let octets = serde_json::to_vec(&f).map_err(std::io::Error::other)?;
    crate::sceau::ecrire_dans(dossier, crate::sceau::DISCRET, &octets)?;
    Ok(rendu)
}

/// L'âge d'un report (secondes) : le plus grand de l'âge selon l'heure et selon le compteur du démarrage (le même
/// démarrage seulement). `None` : daté dans l'avenir, ou compteur revenu en arrière dans le même démarrage.
fn age(d: &Debut, m: &Moment) -> Option<u64> {
    let mur = u64::try_from(m.mur.checked_sub(d.mur)?).ok()?;
    if d.demarrage != m.demarrage {
        return Some(mur);
    }
    let compteur = m.ms.checked_sub(d.ms)?.checked_div(1000)?;
    Some(mur.max(compteur))
}

/// Ce que fait une tâche sous une charge.
#[derive(Debug, PartialEq, Eq)]
enum Decision {
    /// Attendre ; `nouveau` : aucun report noté pour elle, à noter maintenant.
    Reporter { nouveau: bool },
    /// La limite est passée, ou ne se compte pas : tourner quand même.
    Limite,
}

/// La règle des 6 heures, sans effet de bord. `ecoule_ici` : le temps monotone de ce processus. Tourne tout de suite
/// sur tout ce qui ne se compte pas : l'heure ou le compteur illisible, un report daté dans l'avenir, un état douteux.
fn decider(etat: &Etat, tache: Tache, maintenant: Option<&Moment>, ecoule_ici: Duration) -> Decision {
    if ecoule_ici >= LIMITE {
        return Decision::Limite;
    }
    let Some(m) = maintenant else {
        return Decision::Limite;
    };
    let debut = match etat {
        Etat::Vide => None,
        Etat::Cru(f) => f.reports.get(tache.cle()),
        Etat::Douteux(_) => return Decision::Limite,
    };
    match debut.map(|d| age(d, m)) {
        None => Decision::Reporter { nouveau: true },
        Some(Some(a)) if a < LIMITE_S => Decision::Reporter { nouveau: false },
        Some(_) => Decision::Limite,
    }
}

/// Comment l'attente a fini.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    /// Pas de charge : rien n'a attendu.
    Tourne,
    /// La charge a fini.
    FinCharge,
    /// 6 heures passées (ou rien pour les compter) : la tâche tourne quand même.
    Limite,
}

/// Attend que la tâche puisse tourner. `pendant` : ce qui ne s'arrête jamais (l'arrêt du malware connu), refait au
/// premier report puis chaque heure de l'attente.
fn attendre_dans(
    dossier: &Path,
    tache: Tache,
    mode: Mode,
    sondes: &mut dyn Sondes,
    pendant: &mut dyn FnMut(),
) -> Issue {
    let mut reporte: Option<Raison> = None;
    let mut dernier_rappel = Duration::ZERO;
    loop {
        let raison = match mode {
            Mode::Normal => None,
            Mode::ToujoursDiscret => Some(Raison::Toujours),
            Mode::Automatique => match sondes.observer() {
                Observation::Libre => None,
                Observation::AConfirmer if sondes.ecoule() < LIMITE => {
                    sondes.dormir(PAS_OBSERVATION);
                    continue;
                }
                Observation::AConfirmer => Some(Raison::Charge),
                Observation::Charge(r) => Some(r),
            },
        };
        let Some(raison) = raison else {
            let issue = if reporte.is_some() {
                Issue::FinCharge
            } else {
                Issue::Tourne
            };
            reprendre(dossier, tache, issue, reporte.is_some());
            return issue;
        };
        let moment = sondes.moment();
        match decider(&lire_dans(dossier), tache, moment.as_ref(), sondes.ecoule()) {
            Decision::Limite => {
                reprendre(dossier, tache, Issue::Limite, true);
                return Issue::Limite;
            }
            Decision::Reporter { nouveau } => {
                if nouveau
                    && let Some(m) = &moment
                    && let Err(e) = modifier_dans(dossier, |f| {
                        f.reports.insert(tache.cle().to_string(), Debut::from(m));
                    })
                {
                    // Sans report noté, rien ne compterait ses 6 heures d'un lancement à l'autre : la tâche tourne.
                    crate::modele::Echec::echoue("discret/report", e.to_string()).journaliser();
                    return Issue::Tourne;
                }
                if reporte.is_none() {
                    noter_report(tache, raison);
                    pendant();
                    dernier_rappel = sondes.ecoule();
                    reporte = Some(raison);
                } else if sondes.ecoule().saturating_sub(dernier_rappel) >= RAPPEL {
                    pendant();
                    dernier_rappel = sondes.ecoule();
                }
                sondes.dormir(PAS_ATTENTE);
            }
        }
    }
}

/// Le report de la tâche retiré de l'état ; au journal si elle attendait (ici ou dans un lancement d'avant).
fn reprendre(dossier: &Path, tache: Tache, issue: Issue, attendait: bool) {
    let note = matches!(lire_dans(dossier), Etat::Cru(ref f) if f.reports.contains_key(tache.cle()));
    if note
        && let Err(e) = modifier_dans(dossier, |f| {
            f.reports.remove(tache.cle());
        })
    {
        crate::modele::Echec::echoue("discret/reprise", e.to_string()).journaliser();
    }
    if attendait || note {
        noter_reprise(tache, issue);
    }
}

fn noter_report(tache: Tache, raison: Raison) {
    let quoi = trf!(
        "{} attend la fin de la charge ({}) : 6 heures au plus, puis elle tourne quand même, en priorité basse. Le veilleur, le garde, le pare-feu et l'arrêt du malware connu ne s'arrêtent pas.",
        "{} waits for the load to end ({}): 6 hours at most, then it runs anyway, at low priority. The watcher, the guard, the firewall and stopping known malware do not stop.",
        tache.nom(),
        raison.texte()
    );
    crate::modele::journal::noter(
        Evenement::action(Source::Vanguard, &quoi, true, &[])
            .cle(Some(&format!("discret|report|{}", tache.cle())))
            .gravite(Niveau::Info),
    );
}

fn noter_reprise(tache: Tache, issue: Issue) {
    let quoi = match issue {
        Issue::Limite => trf!(
            "{} tourne : 6 heures d'attente, ou rien pour les compter ; elle tourne quand même, en priorité basse.",
            "{} runs: 6 hours of waiting, or nothing to count them; it runs anyway, at low priority.",
            tache.nom()
        ),
        Issue::Tourne | Issue::FinCharge => trf!(
            "{} tourne : la charge a fini.",
            "{} runs: the load has ended.",
            tache.nom()
        ),
    };
    crate::modele::journal::noter(
        Evenement::action(Source::Vanguard, &quoi, true, &[])
            .cle(Some(&format!("discret|reprise|{}", tache.cle())))
            .gravite(Niveau::Info),
    );
}

/// Avant une tâche lourde lancée par le planificateur : tout le processus en priorité basse, puis, sous une charge,
/// l'attente de sa fin (6 heures au plus). Lancée à la main dans un terminal, la tâche n'attend pas : la personne est
/// là. Les bulles gardées sont montrées ensuite (toutes à la fin d'une charge, celles de plus de 6 heures sinon).
pub(crate) fn avant(tache: Tache) -> Issue {
    avant_ou(tache, &mut || {})
}

/// `avant`, et `pendant` (ce qui ne s'arrête jamais) refait au premier report, puis chaque heure de l'attente.
pub(crate) fn avant_ou(tache: Tache, pendant: &mut dyn FnMut()) -> Issue {
    let _ = basse();
    if crate::protection::blocage::gardes::console_reelle() {
        return Issue::Tourne;
    }
    let dossier = crate::socle::dossier_local();
    let issue = attendre_dans(&dossier, tache, mode(), &mut sondes::Reelles::nouvelles(), pendant);
    let maintenant = chrono::Utc::now().timestamp();
    for (titre, corps) in bulles_a_rendre(&dossier, issue, maintenant) {
        crate::reseau::surveillance::notifier(&titre, &corps);
    }
    issue
}

/// Une bulle d'information (ni alerte haute ou critique, ni geste à faire maintenant) : sous une charge qui se voit
/// d'un coup (GameMode, plein écran) ou en « Toujours discret », gardée pour la fin de la charge et notée au journal
/// tout de suite. `false` : à montrer maintenant.
pub(crate) fn garder_bulle(titre: &str, corps: &str) -> bool {
    let raison = match mode() {
        Mode::Normal => None,
        Mode::ToujoursDiscret => Some(Raison::Toujours),
        Mode::Automatique => sondes::instantanee(),
    };
    let Some(raison) = raison else {
        return false;
    };
    let garde = garder_bulle_dans(
        &crate::socle::dossier_local(),
        titre,
        corps,
        chrono::Utc::now().timestamp(),
    );
    if let Err(e) = &garde {
        crate::modele::Echec::echoue("discret/bulle", e.to_string()).journaliser();
    }
    let quoi = if garde.is_ok() {
        trf!(
            "Notification gardée pour la fin de la charge ({}) : {titre}. {corps}",
            "Notification kept for the end of the load ({}): {titre}. {corps}",
            raison.texte()
        )
    } else {
        trf!("Notification : {titre}. {corps}", "Notification: {titre}. {corps}")
    };
    crate::modele::journal::noter(
        Evenement::action(Source::Vanguard, &quoi, true, &[])
            .cle(Some("discret|bulle"))
            .gravite(Niveau::Info),
    );
    garde.is_ok()
}

fn garder_bulle_dans(dossier: &Path, titre: &str, corps: &str, mur: i64) -> std::io::Result<()> {
    modifier_dans(dossier, |f| {
        if f.bulles.len() >= BULLES_MAX {
            f.bulles.remove(0);
        }
        f.bulles.push(Bulle {
            titre: titre.chars().take(CORPS_MAX).collect(),
            corps: corps.chars().take(CORPS_MAX).collect(),
            mur,
        });
    })
}

/// Les bulles à montrer maintenant, retirées de l'état avant d'être montrées (au plus une fois) : toutes quand rien
/// ne retient plus ; à la limite, celles gardées depuis 6 heures (ou datées dans l'avenir : l'heure a reculé).
fn bulles_a_rendre(dossier: &Path, issue: Issue, maintenant: i64) -> Vec<(String, String)> {
    let Etat::Cru(f) = lire_dans(dossier) else {
        return Vec::new();
    };
    if f.bulles.is_empty() {
        return Vec::new();
    }
    let a_rendre = |b: &Bulle| {
        issue != Issue::Limite
            || maintenant
                .checked_sub(b.mur)
                .and_then(|a| u64::try_from(a).ok())
                .is_none_or(|a| a >= LIMITE_S)
    };
    modifier_dans(dossier, |f| {
        let (rendues, gardees): (Vec<Bulle>, Vec<Bulle>) =
            std::mem::take(&mut f.bulles).into_iter().partition(a_rendre);
        f.bulles = gardees;
        rendues.into_iter().map(|b| (b.titre, b.corps)).collect()
    })
    .unwrap_or_default()
}

/// Le constat du bilan : toujours un (le nombre de vérifications ne change pas avec le réglage). « Toujours discret »
/// est une information, comme la protection en temps réel coupée.
pub(crate) fn constat() -> crate::machine::Constat {
    constat_de(mode())
}

fn constat_de(m: Mode) -> crate::machine::Constat {
    const CAT: &str = "Surveillance";
    match m {
        Mode::ToujoursDiscret => crate::machine::alerte(
            CAT,
            Niveau::Info,
            tr!(
                "Mode « Toujours discret » choisi : la passe horaire, l'entretien et les listes du garde ne tournent qu'une fois toutes les 6 heures au plus. Le veilleur, le garde, le pare-feu et l'arrêt du malware connu ne changent pas. « vanguard parametres performance automatique » le remet.",
                "“Always quiet” mode chosen: the hourly pass, the check-up and the guard lists run only once every 6 hours at most. The watcher, the guard, the firewall and stopping known malware do not change. “vanguard settings performance automatic” turns it back."
            ),
        ),
        Mode::Automatique | Mode::Normal => crate::machine::ok(
            CAT,
            trf!(
                "Mode discret : {} (6 heures d'attente au plus sous une charge).",
                "Quiet mode: {} (6 hours of waiting at most under load).",
                m.nom()
            ),
        ),
    }
}

/// Ce que l'écran des Paramètres dit du mode : les trois modes, ce qui n'attend jamais, ce qui se détecte ici, et ce
/// que la priorité basse fait vraiment.
#[cfg(target_os = "linux")]
pub(crate) fn explication() -> &'static str {
    tr!(
        "Automatique : sous une charge, la passe horaire, l'entretien et les listes du garde attendent sa fin, 6 heures au plus, et les bulles d'information aussi. Normal : rien n'attend. Toujours discret : tout attend 6 heures, une baisse de protection, demandée. Jamais en attente : le veilleur, le garde, le pare-feu, l'arrêt du malware connu et les alertes. Charge reconnue : GameMode, une fenêtre plein écran sous Hyprland, le processeur saturé 2 minutes ; le plein écran de GNOME et de Plasma ne se voit pas (pas de moyen simple et sûr). Le travail lourd tourne toujours en priorité basse pour le processeur ; pour le disque, seulement sous les ordonnanceurs bfq et mq-deadline (kyber et none l'ignorent).",
        "Automatic: under load, the hourly pass, the check-up and the guard lists wait for it to end, 6 hours at most, and information bubbles too. Normal: nothing waits. Always quiet: everything waits 6 hours, a protection decrease, asked first. Never waiting: the watcher, the guard, the firewall, stopping known malware and alerts. Load recognized: GameMode, a full-screen window under Hyprland, the processor saturated for 2 minutes; GNOME and Plasma full screen is not seen (no simple and safe way). Heavy work always runs at low processor priority; for the disk, only under the bfq and mq-deadline schedulers (kyber and none ignore it)."
    )
}

/// Ce que l'écran des Paramètres dit du mode, sous Windows.
#[cfg(not(target_os = "linux"))]
pub(crate) fn explication() -> &'static str {
    tr!(
        "Automatique : sous une charge, la passe horaire et l'entretien attendent sa fin, 6 heures au plus, et les bulles d'information aussi. Normal : rien n'attend. Toujours discret : tout attend 6 heures, une baisse de protection, demandée. Jamais en attente : le blocage, le pare-feu, l'arrêt du malware connu et les alertes. Charge reconnue : ce que Windows dit (jeu plein écran, présentation, « occupé ») ; la charge du processeur ne se lit pas ici. Le travail lourd tourne toujours en priorité basse (mode arrière-plan de Windows).",
        "Automatic: under load, the hourly pass and the check-up wait for it to end, 6 hours at most, and information bubbles too. Normal: nothing waits. Always quiet: everything waits 6 hours, a protection decrease, asked first. Never waiting: blocking, the firewall, stopping known malware and alerts. Load recognized: what Windows says (full-screen game, presentation, “busy”); processor load is not read here. Heavy work always runs at low priority (Windows background mode)."
    )
}

/// Le changement de mode, au journal : daté, à côté des reports qu'il entraîne.
pub(crate) fn noter_changement(avant: Mode, apres: Mode) {
    let quoi = trf!(
        "Paramètres › Performance : {} → {}",
        "Settings › Performance: {} → {}",
        avant.nom(),
        apres.nom()
    );
    let gravite = if apres == Mode::ToujoursDiscret {
        Niveau::Moyen
    } else {
        Niveau::Info
    };
    crate::modele::journal::noter(
        Evenement::action(Source::Utilisateur, &quoi, true, &[])
            .cle(Some(&format!("discret|mode|{}", apres.cle())))
            .gravite(gravite),
    );
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn jetable(nom: &str) -> PathBuf {
        let d = crate::essais::temporaire().join(format!("vanguard-discret-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    const MUR: i64 = 1_800_000_000;
    const BOOT: &str = "1f0e2d3c-0000-4000-8000-00000000abcd";

    /// Des sondes au temps simulé : `charge(t)` dit l'observation à l'instant `t` ; dormir avance le temps.
    struct Simulees {
        t: Duration,
        charge: Box<dyn FnMut(Duration) -> Observation>,
        /// L'heure et le compteur au début ; `None` : le compteur ne se lit pas.
        debut: Option<(i64, u64)>,
        /// Appelé à chaque sommeil (un programme qui efface l'état, par exemple).
        en_dormant: Box<dyn FnMut()>,
    }

    impl Simulees {
        fn new(charge: impl FnMut(Duration) -> Observation + 'static) -> Simulees {
            Simulees {
                t: Duration::ZERO,
                charge: Box::new(charge),
                debut: Some((MUR, 3_600_000)),
                en_dormant: Box::new(|| {}),
            }
        }
    }

    impl Sondes for Simulees {
        fn observer(&mut self) -> Observation {
            (self.charge)(self.t)
        }
        fn moment(&self) -> Option<Moment> {
            let (mur, ms) = self.debut?;
            let s = i64::try_from(self.t.as_secs()).unwrap();
            Some(Moment {
                mur: mur + s,
                demarrage: BOOT.into(),
                ms: ms + u64::try_from(self.t.as_millis()).unwrap(),
            })
        }
        fn ecoule(&self) -> Duration {
            self.t
        }
        fn dormir(&mut self, d: Duration) {
            self.t += d;
            // Une attente sans fin échoue au lieu de bloquer l'essai : rien n'attend plus de 6 heures, deux jours
            // simulés sont déjà une faute.
            assert!(
                self.t < Duration::from_secs(48 * 3600),
                "attente sans fin : {:?} simulées",
                self.t
            );
            (self.en_dormant)();
        }
    }

    fn toujours(o: Observation) -> impl FnMut(Duration) -> Observation {
        move |_| o
    }

    fn attendre(d: &Path, mode: Mode, s: &mut Simulees) -> (Issue, u32) {
        let mut rappels = 0;
        let issue = attendre_dans(d, Tache::Passe, mode, s, &mut || rappels += 1);
        (issue, rappels)
    }

    fn reports(d: &Path) -> BTreeMap<String, Debut> {
        match lire_dans(d) {
            Etat::Cru(f) => f.reports,
            Etat::Vide => BTreeMap::new(),
            Etat::Douteux(e) => panic!("douteux : {e}"),
        }
    }

    const H6: Duration = Duration::from_secs(21_600);

    /// Une charge qui ne finit jamais : la tâche tourne au bout de 6 heures, pas avant, pas beaucoup après.
    #[test]
    fn une_charge_sans_fin_ne_retient_pas_plus_de_6_heures() {
        let d = jetable("sans-fin");
        let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
        let (issue, rappels) = attendre(&d, Mode::Automatique, &mut s);
        assert_eq!(issue, Issue::Limite);
        assert!(s.t >= H6 && s.t <= H6 + PAS_ATTENTE, "{:?}", s.t);
        // Au premier report, puis chaque heure : l'arrêt du malware connu ne s'arrête pas.
        assert_eq!(rappels, 6);
        assert!(reports(&d).is_empty(), "le report est retiré à la reprise");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un programme qui efface l'état à chaque instant (pour remettre le compte à zéro) ne prolonge rien : l'horloge
    /// monotone du processus tient la limite.
    #[test]
    fn l_etat_efface_sans_cesse_ne_prolonge_pas_l_attente() {
        let d = jetable("efface");
        let chemin = d.clone();
        let mut s = Simulees::new(toujours(Observation::Charge(Raison::PleinEcran)));
        s.en_dormant = Box::new(move || {
            let _ = std::fs::remove_file(chemin.join(crate::sceau::DISCRET));
        });
        let (issue, _) = attendre(&d, Mode::Automatique, &mut s);
        assert_eq!(issue, Issue::Limite);
        assert!(s.t <= H6 + PAS_ATTENTE, "{:?}", s.t);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un lancement d'avant a déjà attendu 5 heures (noté) : celui-ci n'attend que l'heure qui reste.
    #[test]
    fn un_report_d_un_lancement_d_avant_compte() {
        let d = jetable("avant");
        modifier_dans(&d, |f| {
            f.reports.insert(
                "passe".into(),
                Debut {
                    mur: MUR - 5 * 3600,
                    demarrage: BOOT.into(),
                    ms: 3_600_000,
                },
            );
        })
        .unwrap();
        let mut s = Simulees::new(toujours(Observation::Charge(Raison::Charge)));
        // Le compteur du démarrage a avancé de 5 h depuis le report, comme l'heure.
        s.debut = Some((MUR, 3_600_000 + 18_000_000));
        let (issue, _) = attendre(&d, Mode::Automatique, &mut s);
        assert_eq!(issue, Issue::Limite);
        let reste = Duration::from_secs(3600);
        assert!(s.t >= reste && s.t <= reste + PAS_ATTENTE, "{:?}", s.t);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// L'heure remise en arrière (le report daté dans l'avenir), ou le compteur du démarrage plus vieux que l'heure ne
    /// le dit : la tâche tourne tout de suite.
    #[test]
    fn une_heure_qui_ment_fait_tourner_tout_de_suite() {
        let m = Moment {
            mur: MUR,
            demarrage: BOOT.into(),
            ms: 30_000_000,
        };
        let etat = |mur, ms| {
            let mut f = Fichier {
                v: FORME,
                ..Fichier::default()
            };
            f.reports.insert(
                "passe".into(),
                Debut {
                    mur,
                    demarrage: BOOT.into(),
                    ms,
                },
            );
            Etat::Cru(f)
        };
        let ici = Duration::ZERO;
        // Daté dans l'avenir.
        assert_eq!(
            decider(&etat(MUR + 60, 29_000_000), Tache::Passe, Some(&m), ici),
            Decision::Limite
        );
        // L'heure dit 1 h, le compteur 7 h : le plus grand compte.
        assert_eq!(
            decider(&etat(MUR - 3600, 30_000_000 - 25_200_000), Tache::Passe, Some(&m), ici),
            Decision::Limite
        );
        // Compteur revenu en arrière dans le même démarrage.
        assert_eq!(
            decider(&etat(MUR - 60, 31_000_000), Tache::Passe, Some(&m), ici),
            Decision::Limite
        );
        // Tout s'accorde, 1 h : attendre encore.
        assert_eq!(
            decider(&etat(MUR - 3600, 30_000_000 - 3_600_000), Tache::Passe, Some(&m), ici),
            Decision::Reporter { nouveau: false }
        );
        // Un autre démarrage : l'heure seule.
        let autre = Moment {
            demarrage: "autre".into(),
            ..m.clone()
        };
        assert_eq!(
            decider(&etat(MUR - 3600, 99_000_000), Tache::Passe, Some(&autre), ici),
            Decision::Reporter { nouveau: false }
        );
        assert_eq!(
            decider(&etat(MUR - 21_600, 0), Tache::Passe, Some(&autre), ici),
            Decision::Limite
        );
        // Rien pour compter, un état douteux : tout de suite.
        assert_eq!(decider(&Etat::Vide, Tache::Passe, None, ici), Decision::Limite);
        assert_eq!(
            decider(&Etat::Douteux("x".into()), Tache::Passe, Some(&m), ici),
            Decision::Limite
        );
        assert_eq!(decider(&Etat::Vide, Tache::Passe, Some(&m), H6), Decision::Limite);
        assert_eq!(
            decider(&Etat::Vide, Tache::Passe, Some(&m), ici),
            Decision::Reporter { nouveau: true }
        );
    }

    /// Un état changé hors de Vanguard (un report forgé « tout neuf ») ne fait pas attendre.
    #[test]
    fn un_etat_forge_ne_fait_pas_attendre() {
        let d = jetable("forge");
        modifier_dans(&d, |_| {}).unwrap();
        std::fs::write(
            d.join(crate::sceau::DISCRET),
            format!(r#"{{"v":1,"reports":{{"passe":{{"mur":{MUR},"demarrage":"{BOOT}","ms":3600000}}}}}}"#),
        )
        .unwrap();
        let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
        assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
        assert_eq!(s.t, Duration::ZERO);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Le compteur du démarrage illisible : rien pour compter les 6 heures, la tâche tourne.
    #[test]
    fn sans_horloge_rien_n_attend() {
        let d = jetable("sans-horloge");
        let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
        s.debut = None;
        assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
        assert_eq!(s.t, Duration::ZERO);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// La charge finit au bout d'une heure : la tâche tourne aussitôt, le report retiré.
    #[test]
    fn la_fin_de_la_charge_fait_tourner() {
        let d = jetable("fin");
        let fin = Duration::from_secs(3600);
        let mut s = Simulees::new(move |t| {
            if t < fin {
                Observation::Charge(Raison::PleinEcran)
            } else {
                Observation::Libre
            }
        });
        let (issue, rappels) = attendre(&d, Mode::Automatique, &mut s);
        assert_eq!(issue, Issue::FinCharge);
        assert!(s.t >= fin && s.t <= fin + PAS_ATTENTE);
        assert_eq!(rappels, 1);
        assert!(reports(&d).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Le processeur saturé moins de 2 minutes ne reporte rien ; plus longtemps, oui.
    #[test]
    fn la_charge_du_processeur_doit_durer_2_minutes() {
        let d = jetable("processeur");
        let mut p = sondes::Prolongee::default();
        let mut s = Simulees::new(move |t| p.observer(t < Duration::from_secs(90), t));
        assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Tourne);
        assert_eq!(s.t, Duration::from_secs(90));
        let mut p = sondes::Prolongee::default();
        let mut s = Simulees::new(move |t| p.observer(t < Duration::from_secs(600), t));
        assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::FinCharge);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Normal : rien n'attend, même sous une charge. Toujours discret : 6 heures, même sans charge.
    #[test]
    fn les_modes_normal_et_toujours_discret() {
        let d = jetable("modes");
        let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
        assert_eq!(attendre(&d, Mode::Normal, &mut s), (Issue::Tourne, 0));
        assert_eq!(s.t, Duration::ZERO);
        let mut s = Simulees::new(toujours(Observation::Libre));
        assert_eq!(attendre(&d, Mode::ToujoursDiscret, &mut s).0, Issue::Limite);
        assert!(s.t >= H6 && s.t <= H6 + PAS_ATTENTE);
        let mut s = Simulees::new(toujours(Observation::Libre));
        assert_eq!(attendre(&d, Mode::Automatique, &mut s), (Issue::Tourne, 0));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Un réglage absent, inconnu ou mal écrit vaut Automatique, jamais Toujours discret.
    #[test]
    fn un_reglage_inconnu_vaut_automatique() {
        for v in [
            None,
            Some(""),
            Some("Toujours-Discret"),
            Some("toujours discret"),
            Some("oui"),
            Some("x"),
        ] {
            assert_eq!(Mode::lu(v), Mode::Automatique, "{v:?}");
        }
        assert_eq!(Mode::lu(Some("toujours-discret")), Mode::ToujoursDiscret);
        assert_eq!(Mode::lu(Some("normal")), Mode::Normal);
        for m in [Mode::Automatique, Mode::ToujoursDiscret, Mode::Normal] {
            assert_eq!(Mode::lu(Some(m.cle())), m);
            assert_eq!(Mode::depuis_mot(m.mot()), Some(m));
        }
        assert_eq!(Mode::depuis_mot("n'importe"), None);
    }

    /// Les bulles gardées : toutes rendues à la fin d'une charge ; à la limite, seulement celles de plus de 6 heures ;
    /// au plus 20, les plus anciennes laissées.
    #[test]
    fn les_bulles_gardees_sont_rendues_une_fois() {
        let d = jetable("bulles");
        garder_bulle_dans(&d, "Vieille", "texte", MUR - 21_600).unwrap();
        garder_bulle_dans(&d, "Récente", "texte", MUR - 60).unwrap();
        assert_eq!(
            bulles_a_rendre(&d, Issue::Limite, MUR),
            vec![("Vieille".to_string(), "texte".to_string())]
        );
        assert_eq!(
            bulles_a_rendre(&d, Issue::FinCharge, MUR),
            vec![("Récente".to_string(), "texte".to_string())]
        );
        assert_eq!(bulles_a_rendre(&d, Issue::Tourne, MUR).len(), 0);
        for i in 0..25 {
            garder_bulle_dans(&d, &format!("n{i}"), &"x".repeat(5_000), MUR).unwrap();
        }
        let rendues = bulles_a_rendre(&d, Issue::Tourne, MUR);
        assert_eq!(rendues.len(), BULLES_MAX);
        assert_eq!(rendues[0].0, "n5");
        assert_eq!(rendues[0].1.chars().count(), CORPS_MAX);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Le bilan : toujours un constat, une information en « Toujours discret », jamais un problème qui compte.
    #[test]
    fn le_constat_dit_toujours_discret() {
        let c = constat_de(Mode::ToujoursDiscret);
        assert_eq!(c.probleme, Some(Niveau::Info));
        assert!(constat_de(Mode::Automatique).probleme.is_none());
        assert!(constat_de(Mode::Normal).probleme.is_none());
    }

    /// La garde du temps réel : la protection des fichiers, le veilleur, le garde root, le pare-feu et l'arrêt du
    /// malware connu ne passent jamais par le mode discret (rien n'y attend une charge). Seule la mise à jour des
    /// listes, côté compte (`garde/compte.rs`), attend ; le garde garde les siennes. Et la passe horaire qui attend
    /// arrête toujours le malware connu pendant qu'elle attend.
    #[test]
    fn le_temps_reel_ne_passe_jamais_par_le_mode_discret() {
        fn lire_tout(chemin: &Path, sortie: &mut Vec<(PathBuf, String)>) {
            if chemin.is_dir() {
                let mut entrees: Vec<_> = std::fs::read_dir(chemin).unwrap().map(|e| e.unwrap().path()).collect();
                entrees.sort();
                for e in entrees {
                    lire_tout(&e, sortie);
                }
            } else if chemin.extension().is_some_and(|x| x == "rs") {
                sortie.push((chemin.to_path_buf(), std::fs::read_to_string(chemin).unwrap()));
            }
        }
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut fichiers = Vec::new();
        for p in [
            "protection/temps_reel.rs",
            "protection/blocage",
            "machine/linux/veilleur.rs",
            "machine/linux/veilleur_fichiers.rs",
            "machine/linux/garde",
        ] {
            assert!(src.join(p).exists(), "{p} introuvable");
            lire_tout(&src.join(p), &mut fichiers);
        }
        assert!(fichiers.len() > 15);
        for (chemin, texte) in &fichiers {
            if chemin.ends_with("garde/compte.rs") {
                // Côté compte : un seul appel, celui de la mise à jour des listes.
                assert_eq!(texte.matches("discret::").count(), 2, "{}", chemin.display());
                assert!(texte.contains("crate::discret::avant(crate::discret::Tache::Listes)"));
                continue;
            }
            assert!(
                !texte.contains("discret::"),
                "{} passe par le mode discret",
                chemin.display()
            );
        }
        // Comparé sans les blancs : rustfmt coupe l'appel sur plusieurs lignes.
        let surveillance: String = std::fs::read_to_string(src.join("reseau/surveillance.rs"))
            .unwrap()
            .split_whitespace()
            .collect();
        assert!(surveillance.contains(
            "crate::discret::avant_ou(crate::discret::Tache::Passe,&mutcrate::protection::blocage::en_surveillance"
        ));
    }
}
