//! Le mode discret : Vanguard ne gêne pas un jeu ni une application lourde, sans jamais couper ni ralentir une
//! défense.
//!
//! - Sous une charge (GameMode, fenêtre plein écran, processeur saturé 2 minutes : `sondes`), la passe horaire,
//!   l'entretien et les listes du garde attendent la fin de la charge (`avant`), 6 heures au plus par tranche de 24
//!   heures : au-delà, ils tournent quand même, et les lancements suivants ne reportent plus tant qu'aucune vraie fin
//!   de charge n'a été vue. Chaque report et chaque reprise vont au journal sur le moment. Seule la bulle de
//!   l'entretien qui n'a rien à faire faire attend aussi (`montrer_info`), dans son processus, 6 heures au plus ; une
//!   alerte, jamais.
//! - Le travail lourd planifié s'abaisse (`abaisser`) au moment de s'y mettre, après une charge vue en Automatique
//!   (toujours en « Toujours discret ») ; l'analyse lancée à la main, dans un fil à elle qui se termine avec elle
//!   (`en_priorite_basse`). En « Normal », rien ne s'abaisse, comme avant le mode discret.
//! - Jamais reportés ni abaissés : le veilleur, le garde, le pare-feu (leurs propres services, que rien ici ne touche),
//!   et les contrôles légers de la passe horaire (fichiers critiques, téléchargements, botnets, sites dangereux,
//!   extensions, arrêt du malware connu), faits avant d'attendre puis chaque heure de l'attente (`avant_ou`).
//!
//! La frontière : un programme du compte peut faire croire à une charge. Dans un processus, la limite des 6 heures est
//! ferme : le temps de ce processus, veille comprise (`ecoule_reel`), jamais moins que l'horloge monotone, qu'aucun
//! fichier ne remet à zéro. D'un lancement à l'autre, l'état scellé
//! (`sceau::DISCRET`, dans le dossier du compte, jamais écrit en administrateur) n'est qu'une barrière, plus le
//! budget : il porte le début du report (l'heure et le compteur du démarrage, le plus grand des deux âges), le temps
//! déjà attendu sur 24 heures et la marque d'une limite atteinte. Changé hors de Vanguard, il est refait comme si les
//! 6 heures du jour étaient prises, et c'est noté au journal et notifié. Une heure reculée, un compteur illisible : la
//! tâche tourne tout de suite. Une sonde qui ne répond pas vaut « pas de charge ».

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

mod priorite;
mod sondes;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::autotest::cache::Moment;
use crate::modele::evenement::{Evenement, Source};
use crate::risk::Niveau;
use crate::{tr, trf};
pub(crate) use priorite::basse;
pub(crate) use sondes::ecoule_reel;
use sondes::{Observation, Sondes};

/// Le verrou des changements de l'état des reports : tenu de la relecture jusqu'à l'écriture.
pub(crate) const VERROU: &str = "discret.lock";

/// La limite d'un report, en secondes : 6 heures, par tâche et par tranche de 24 heures. Au-delà, la tâche tourne,
/// charge ou non.
const LIMITE_S: u64 = 21_600;
/// La même, pour le temps de ce processus, veille comprise (`ecoule_reel`).
const LIMITE: Duration = Duration::from_secs(LIMITE_S);
/// La tranche glissante du budget, et l'écart entre deux rappels de « Toujours discret », en secondes.
const JOUR_S: i64 = 86_400;
/// Les attentes passées gardées par tâche ; au-delà, les plus vieilles se fondent en une (comptée trop large : le
/// sens sûr).
const TRANCHES_MAX: usize = 32;
/// Tant de limites de suite en Automatique (la limite, puis deux lancements qui tournent sans attendre) : une
/// notification, redite au plus une fois par 24 heures tant que ça dure, et le bilan le dit.
const DE_SUITE_ALERTE: u32 = 3;
/// Le temps entre deux regards, sous une charge.
const PAS_ATTENTE: Duration = Duration::from_secs(30);
/// Le temps entre deux regards, quand le processeur est saturé depuis moins de 2 minutes.
const PAS_OBSERVATION: Duration = Duration::from_secs(10);
/// Pendant un report, ce qui ne s'arrête jamais (les contrôles légers) se refait à ce rythme.
const RAPPEL: Duration = Duration::from_secs(3_600);
/// Au-delà, ce n'est pas l'état de Vanguard : il ne se lit pas (le plus gros fait quelques Kio).
const TAILLE_MAX: usize = 64 << 10;
/// La forme de l'état ; une autre ne se lit pas.
const FORME: u16 = 1;

/// Une attente de ce processus a vu une charge en Automatique (report accordé, ou limite atteinte sous elle : ce que
/// rend `attendre_dans`, posé ici par `avant_ou`) : le travail lourd qui suit passe alors en priorité basse. Sans charge vue, il tourne à la priorité de l'unité (Nice=10),
/// comme avant le mode discret : un processus abaissé ne remonte plus, et rien ne justifie de ralentir une passe
/// quand personne n'est gêné.
static CHARGE_VUE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Le réglage Paramètres › Performance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Par défaut : reports sous une charge, 6 heures au plus par jour ; le travail lourd en priorité basse seulement
    /// après une charge vue.
    Automatique,
    /// Une baisse de protection : reporte comme si une charge était toujours là, donc une passe toutes les 6 heures
    /// au plus. Seulement par le choix de la personne (`parametres`), redit chaque jour et à chaque bilan.
    ToujoursDiscret,
    /// Comme avant le mode discret : rien n'attend, rien ne s'abaisse.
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

    /// Un mot tapé, dans les deux langues ; `None` : inconnu. La baisse ne se nomme que par son nom entier : « discret »
    /// ou « quiet », qui nomment aussi le réglage, n'en sont pas.
    pub(crate) fn depuis_mot(mot: &str) -> Option<Mode> {
        match mot.trim().to_lowercase().as_str() {
            "automatique" | "auto" | "automatic" | "defaut" | "défaut" | "default" => Some(Mode::Automatique),
            "toujours-discret" | "toujours_discret" | "toujoursdiscret" | "always-quiet" | "always_quiet"
            | "alwaysquiet" => Some(Mode::ToujoursDiscret),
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

/// Le mode réglé, relu à chaque appel ; un fichier illisible ou douteux vaut Automatique (`parametres::performance`).
/// Avec un état tenu par root (`etat_root`), « Toujours discret » ne vaut que si root le tient aussi : le plus
/// protecteur des deux.
pub(crate) fn mode() -> Mode {
    crate::etat_root::mode_effectif(
        Mode::lu(crate::parametres::performance().as_deref()),
        &crate::etat_root::tenue(),
    )
}

/// Le mode écrit par le compte seul, sans l'état de root : ce que la personne a réglé de ce compte.
pub(crate) fn mode_du_compte() -> Mode {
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
    const TOUTES: [Tache; 3] = [Tache::Passe, Tache::Entretien, Tache::Listes];

    /// Sa clé dans l'état et au journal : stable, jamais traduite.
    pub(crate) fn cle(self) -> &'static str {
        match self {
            Tache::Passe => "passe",
            Tache::Entretien => "entretien",
            Tache::Listes => "listes",
        }
    }

    /// La tâche d'une clé (`cle`) ; `None` : inconnue.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn depuis_cle(cle: &str) -> Option<Tache> {
        Tache::TOUTES.into_iter().find(|t| t.cle() == cle)
    }

    fn nom(self) -> &'static str {
        match self {
            Tache::Passe => tr!("La passe horaire", "The hourly pass"),
            Tache::Entretien => tr!("L'entretien du mois", "The monthly check-up"),
            Tache::Listes => tr!("La mise à jour des listes du garde", "The guard list update"),
        }
    }
}

/// L'état scellé des reports, par tâche : le report en cours, le temps déjà attendu sur 24 heures, la marque d'une
/// limite atteinte, les limites de suite ; et le dernier rappel de « Toujours discret ».
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Fichier {
    v: u16,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    reports: BTreeMap<String, Debut>,
    /// Les attentes finies des dernières 24 heures.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    attentes: BTreeMap<String, Vec<Tranche>>,
    /// Les tâches dont une attente a fini à la limite, sans vraie fin de charge vue depuis : elles ne reportent plus
    /// (en Automatique).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    limites: BTreeSet<String>,
    /// Les limites atteintes de suite, en Automatique.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    de_suite: BTreeMap<String, u32>,
    /// Le dernier rappel de « Toujours discret » (secondes depuis 1970).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rappel: Option<i64>,
    /// La dernière notification des limites de suite, par tâche (secondes depuis 1970) : redite au plus une fois par
    /// 24 heures tant que la charge dure.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    redit: BTreeMap<String, i64>,
}

impl Fichier {
    /// L'état refait après un état douteux : comme si chaque tâche avait déjà attendu ses 6 heures du jour, et à la
    /// limite. Rien n'attend avant 24 heures, puis une vraie fin de charge.
    fn refait(mur: i64) -> Fichier {
        let mut f = Fichier {
            v: FORME,
            ..Fichier::default()
        };
        let pris = Tranche {
            mur: mur.saturating_sub(i64::try_from(LIMITE_S).unwrap_or(i64::MAX)),
            s: LIMITE_S,
        };
        for t in Tache::TOUTES {
            f.limites.insert(t.cle().to_string());
            f.attentes.insert(t.cle().to_string(), vec![pris.clone()]);
        }
        f
    }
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

/// Une attente finie : son début (secondes depuis 1970) et sa durée (secondes).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Tranche {
    mur: i64,
    s: u64,
}

impl Tranche {
    fn fin(&self) -> i64 {
        self.mur.saturating_add(i64::try_from(self.s).unwrap_or(i64::MAX))
    }

    /// Finie dans les 24 dernières heures, ou dans l'avenir (l'heure a reculé : comptée, le sens sûr).
    fn recente(&self, mur: i64) -> bool {
        self.fin() >= mur.saturating_sub(JOUR_S)
    }
}

/// Le temps déjà attendu par `tache` sur les 24 dernières heures (secondes).
fn deja_attendu(f: &Fichier, tache: Tache, mur: i64) -> u64 {
    f.attentes.get(tache.cle()).map_or(0, |v| {
        v.iter()
            .filter(|t| t.recente(mur))
            .fold(0, |somme: u64, t| somme.saturating_add(t.s))
    })
}

/// Une attente finie, ajoutée au budget de `tache` ; les plus vieilles hors des 24 heures retirées. Au-delà de
/// `TRANCHES_MAX`, les deux plus vieilles se fondent en une qui couvre les deux et l'écart entre elles.
fn ajouter_tranche(f: &mut Fichier, tache: Tache, t: Tranche, mur: i64) {
    let v = f.attentes.entry(tache.cle().to_string()).or_default();
    v.retain(|x| x.recente(mur));
    v.push(t);
    v.sort_by_key(|x| x.mur);
    while v.len() > TRANCHES_MAX {
        let a = v.remove(0);
        if let Some(b) = v.first_mut() {
            let fin = a.fin().max(b.fin());
            b.mur = a.mur.min(b.mur);
            b.s = u64::try_from(fin.saturating_sub(b.mur)).unwrap_or(0);
        }
    }
}

/// L'état lu.
#[derive(Debug, PartialEq, Eq)]
enum Etat {
    /// Jamais écrit.
    Vide,
    Cru(Fichier),
    /// Changé hors de Vanguard, adopté, illisible ou d'une autre forme : rien de ce qu'il dit ne fait attendre, et le
    /// prochain changement le refait (`modifier_dans`), noté et notifié.
    Douteux(String),
}

fn lire_dans(dossier: &Path) -> Etat {
    lire_juge(crate::sceau::juge_dans(dossier, crate::sceau::DISCRET))
}

fn lire_juge(j: crate::sceau::Juge) -> Etat {
    use crate::sceau::Juge;
    match j {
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

/// Relit l'état sous son verrou, le change par `change`, l'écrit scellé. Rend ce que `change` rend. Un état douteux
/// n'est jamais blanchi en silence : il est refait (`Fichier::refait` : rien n'attend pendant 24 heures), puis noté au
/// journal et notifié. `mur` : l'heure de ce changement. En administrateur dans le dossier d'un autre compte, rien
/// n'est créé ni écrit.
fn modifier_dans<T>(dossier: &Path, mur: i64, change: impl FnOnce(&mut Fichier) -> T) -> std::io::Result<T> {
    if !crate::socle::ecriture_sure(dossier) {
        return Err(crate::sceau::dossier_d_un_autre());
    }
    std::fs::create_dir_all(dossier)?;
    let (rendu, douteux) = {
        let _tenu = crate::socle::Verrou::prendre(dossier, VERROU, false, crate::socle::ATTENTE_ECRITURE)
            .map_err(|e| e.erreur(VERROU))?;
        let (mut f, douteux) = match lire_dans(dossier) {
            Etat::Cru(f) => (f, None),
            Etat::Vide => (Fichier::default(), None),
            Etat::Douteux(r) => (Fichier::refait(mur), Some(r)),
        };
        f.v = FORME;
        let rendu = change(&mut f);
        let octets = serde_json::to_vec(&f).map_err(std::io::Error::other)?;
        crate::sceau::ecrire_dans(dossier, crate::sceau::DISCRET, &octets)?;
        (rendu, douteux)
    };
    if let Some(r) = douteux {
        signaler_douteux(&r);
    }
    Ok(rendu)
}

fn maintenant_mur() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Un état des reports changé hors de Vanguard : au journal (un niveau au-dessus d'une information) et notifié.
fn signaler_douteux(raison: &str) {
    let titre = tr!(
        "Vanguard : état du mode discret changé hors de Vanguard",
        "Vanguard: quiet mode state changed outside Vanguard"
    );
    let corps = trf!(
        "L'état des reports ne peut pas être cru ({raison}) : il est refait, et pendant 24 heures, rien n'attend plus la fin d'une charge. Si vous n'avez pas remis Vanguard à zéro, un programme a peut-être voulu retenir la surveillance.",
        "The postponement state cannot be trusted ({raison}): it is rebuilt, and for 24 hours nothing waits for a load to end any more. If you did not reset Vanguard, a program may have tried to hold back monitoring."
    );
    crate::modele::journal::noter(
        Evenement::action(Source::Vanguard, &format!("{titre}. {corps}"), true, &[])
            .cle(Some("discret|douteux"))
            .gravite(Niveau::Moyen),
    );
    avertir(titre, &corps);
}

/// Une notification visible (jamais gardée) ; sous les essais, seulement comptée.
fn avertir(titre: &str, corps: &str) {
    #[cfg(test)]
    {
        tests::AVERTIS.with(|a| a.borrow_mut().push((titre.to_string(), corps.to_string())));
    }
    #[cfg(not(test))]
    crate::reseau::surveillance::notifier(titre, corps);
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

/// La règle des 6 heures, sans effet de bord. `ecoule_ici` : le temps de ce processus, veille comprise
/// (`ecoule_reel`), jamais moins que l'horloge monotone ; la limite ferme.
/// Tourne tout de suite sur tout ce qui ne se compte pas (l'heure ou le compteur illisible, un report daté dans
/// l'avenir, un état douteux) et, en Automatique, après une limite sans vraie fin de charge vue depuis, ou quand les
/// attentes des dernières 24 heures font déjà 6 heures. « Toujours discret », la baisse choisie, ne compte que le
/// report en cours.
fn decider(etat: &Etat, tache: Tache, mode: Mode, maintenant: Option<&Moment>, ecoule_ici: Duration) -> Decision {
    if ecoule_ici >= LIMITE {
        return Decision::Limite;
    }
    let Some(m) = maintenant else {
        return Decision::Limite;
    };
    let f = match etat {
        Etat::Vide => None,
        Etat::Cru(f) => Some(f),
        Etat::Douteux(_) => return Decision::Limite,
    };
    let automatique = mode == Mode::Automatique;
    if automatique && f.is_some_and(|f| f.limites.contains(tache.cle())) {
        return Decision::Limite;
    }
    let deja = if automatique {
        f.map_or(0, |f| deja_attendu(f, tache, m.mur))
    } else {
        0
    };
    match f.and_then(|f| f.reports.get(tache.cle())).map(|d| age(d, m)) {
        None if deja < LIMITE_S => Decision::Reporter { nouveau: true },
        Some(Some(a)) if a.saturating_add(deja) < LIMITE_S => Decision::Reporter { nouveau: false },
        _ => Decision::Limite,
    }
}

/// Le premier report noté, la décision reprise sous le verrou sur l'état relu (campagne 4c) : un autre Vanguard a pu
/// noter le sien entre la lecture et le verrou. Un report déjà noté n'est jamais écrasé (son âge repartirait de zéro,
/// et l'attente avec) ; la décision rendue est celle de l'état relu.
fn noter_report_dans(
    dossier: &Path,
    tache: Tache,
    mode: Mode,
    mo: &Moment,
    ecoule_ici: Duration,
) -> std::io::Result<Decision> {
    modifier_dans(dossier, mo.mur, |f| {
        let d = decider(&Etat::Cru(f.clone()), tache, mode, Some(mo), ecoule_ici);
        if d != Decision::Limite {
            f.reports
                .entry(tache.cle().to_string())
                .or_insert_with(|| Debut::from(mo));
        }
        d
    })
}

/// Le budget tenu par root (`etat_root`, dans le programme root seulement), refait après un état douteux : comme
/// `Fichier::refait`, chaque tâche a déjà attendu ses 6 heures du jour ; sans les marques de limite, que root ne
/// tient pas (elles restent au compte : elles ne font que raccourcir les attentes).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn racine_refait(mur: i64) -> Fichier {
    let mut f = Fichier::refait(mur);
    f.limites.clear();
    f
}

/// Root compte un report dans son budget, sur ses propres horloges (`m`) : la règle des 6 heures (`decider`), en
/// « Toujours discret » seulement si root le tient (`toujours`). Vrai : la tâche peut attendre (le report est noté,
/// ou l'était déjà, jamais écrasé). Faux : la limite ; un report resté ouvert au-delà (un compte arrêté sans dire la
/// fin) est fini là, compté entier dans les 24 heures, le sens sûr.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn racine_commencer(b: &mut Fichier, tache: Tache, toujours: bool, m: &Moment) -> bool {
    let mode = if toujours {
        Mode::ToujoursDiscret
    } else {
        Mode::Automatique
    };
    b.v = FORME;
    b.limites.clear();
    match decider(&Etat::Cru(b.clone()), tache, mode, Some(m), Duration::ZERO) {
        Decision::Reporter { .. } => {
            b.reports
                .entry(tache.cle().to_string())
                .or_insert_with(|| Debut::from(m));
            true
        }
        Decision::Limite => {
            racine_finir(b, tache, Some(m), m.mur);
            false
        }
    }
}

/// Le report de `tache` tient-il encore dans le budget de root, lu par le compte ? Noté, et sous la limite.
pub(crate) fn racine_tient(b: &Fichier, tache: Tache, mode: Mode, m: Option<&Moment>) -> bool {
    let mut sans_marques = b.clone();
    sans_marques.limites.clear();
    decider(&Etat::Cru(sans_marques), tache, mode, m, Duration::ZERO) == (Decision::Reporter { nouveau: false })
}

/// La fin d'un report chez root : retiré, compté dans les 24 heures (un âge qui ne se compte pas : 6 heures).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn racine_finir(b: &mut Fichier, tache: Tache, m: Option<&Moment>, mur: i64) {
    b.v = FORME;
    finir(b, tache, Issue::FinCharge, false, Mode::Normal, m, mur);
}

/// Comment l'attente a fini.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Issue {
    /// Pas de charge : rien n'a attendu.
    Tourne,
    /// La charge a fini (ou le mode a changé pendant l'attente).
    FinCharge,
    /// 6 heures passées (ou rien pour les compter) : la tâche tourne quand même.
    Limite,
    /// Root, qui tient le budget, n'a pas répondu (refus, panne, état qui ne se vérifie pas) : la tâche tourne sans
    /// attendre, sans marque ni limite de suite (ce n'est pas une limite de 6 heures).
    RootSansReponse,
}

/// Ce que dit root du budget des attentes (`etat_root`), au premier report puis à chaque tour.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AvisRoot {
    /// Root ne tient pas le budget : le compte seul, comme avant.
    Sans,
    /// Root a compté ce report (ou le tient encore sous la limite).
    Compte,
    /// La limite chez root : la tâche tourne, comme une limite du compte.
    Limite,
    /// Pas de réponse qui compte (refus, panne, état non vérifié) : pourquoi.
    SansReponse(String),
}

/// Attend que la tâche puisse tourner. `mode` est relu à chaque tour : un retour à Automatique ou à Normal vaut tout
/// de suite. `pendant` : ce qui ne s'arrête jamais (les contrôles légers), refait au premier report puis chaque heure
/// de l'attente. Rend l'issue, et si une charge a été vue en Automatique (le travail lourd qui suit s'abaisse alors).
fn attendre_dans(
    dossier: &Path,
    tache: Tache,
    mode: &mut dyn FnMut() -> Mode,
    sondes: &mut dyn Sondes,
    pendant: &mut dyn FnMut(),
) -> (Issue, bool) {
    let mut reporte: Option<Raison> = None;
    let mut charge_vue = false;
    let mut dernier_rappel = Duration::ZERO;
    // Root a compté ce report (`Sondes::racine_commencer`) : sa fin lui est dite, quelle que soit l'issue.
    let mut compte_par_root = false;
    loop {
        let m = mode();
        let mut libre_vu = false;
        let raison = match m {
            Mode::Normal => None,
            Mode::ToujoursDiscret => Some(Raison::Toujours),
            Mode::Automatique => match sondes.observer() {
                Observation::Libre => {
                    libre_vu = true;
                    None
                }
                Observation::AConfirmer if sondes.ecoule() < LIMITE => {
                    sondes.dormir(PAS_OBSERVATION);
                    continue;
                }
                Observation::AConfirmer => Some(Raison::Charge),
                Observation::Charge(r) => Some(r),
            },
        };
        let moment = sondes.moment();
        if raison.is_some() && m == Mode::Automatique {
            charge_vue = true;
        }
        let Some(raison) = raison else {
            let issue = if reporte.is_some() {
                Issue::FinCharge
            } else {
                Issue::Tourne
            };
            reprendre(dossier, tache, issue, reporte.is_some(), libre_vu, m, moment.as_ref());
            if compte_par_root {
                sondes.racine_finir(tache);
            }
            return (issue, charge_vue);
        };
        let etat = lire_dans(dossier);
        let mut decision = decider(&etat, tache, m, moment.as_ref(), sondes.ecoule());
        if decision == (Decision::Reporter { nouveau: true })
            && let Some(mo) = &moment
        {
            match noter_report_dans(dossier, tache, m, mo, sondes.ecoule()) {
                Ok(d) => decision = d,
                Err(e) => {
                    // Sans report noté, rien ne compterait ses 6 heures d'un lancement à l'autre : la tâche tourne.
                    crate::modele::Echec::echoue("discret/report", e.to_string()).journaliser();
                    if compte_par_root {
                        sondes.racine_finir(tache);
                    }
                    return (Issue::Tourne, charge_vue);
                }
            }
        }
        // Le budget tenu par root (`etat_root`), s'il y en a un : la tâche n'attend que si root l'a compté, au premier
        // report, puis tant que son état relu le montre sous la limite. Sa limite : celle du compte. Un refus, ou pas
        // de réponse : elle tourne aussi, mais sans marque ni limite de suite (rien n'a attendu 6 heures ; un
        // programme du compte qui ferait échouer root ne fabrique pas de fausse alerte).
        if decision != Decision::Limite {
            let root = if compte_par_root {
                sondes.racine_tient(tache, m, moment.as_ref())
            } else {
                sondes.racine_commencer(tache, m)
            };
            match root {
                AvisRoot::Sans => {}
                AvisRoot::Compte => compte_par_root = true,
                AvisRoot::Limite => decision = Decision::Limite,
                AvisRoot::SansReponse(_) => {
                    let issue = Issue::RootSansReponse;
                    reprendre(dossier, tache, issue, reporte.is_some(), false, m, moment.as_ref());
                    if compte_par_root {
                        sondes.racine_finir(tache);
                    }
                    return (issue, charge_vue);
                }
            }
        }
        match decision {
            Decision::Limite => {
                reprendre(
                    dossier,
                    tache,
                    Issue::Limite,
                    reporte.is_some(),
                    false,
                    m,
                    moment.as_ref(),
                );
                if compte_par_root {
                    sondes.racine_finir(tache);
                }
                return (Issue::Limite, charge_vue);
            }
            Decision::Reporter { .. } => {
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

/// La fin d'une attente dans l'état, sans effet de bord : le report retiré et compté dans les 24 heures ; à la limite,
/// la marque posée (et, en Automatique, une limite de suite de plus) ; une vraie fin de charge vue (`libre_vu`) ôte la
/// marque et remet les limites de suite à zéro. Rend : un report était-il noté, et les limites de suite.
fn finir(
    f: &mut Fichier,
    tache: Tache,
    issue: Issue,
    libre_vu: bool,
    mode: Mode,
    moment: Option<&Moment>,
    mur: i64,
) -> (bool, u32) {
    let cle = tache.cle();
    let note = match f.reports.remove(cle) {
        Some(d) => {
            // Un âge qui ne se compte pas : la tranche pleine, le sens sûr.
            let s = moment.and_then(|m| age(&d, m)).unwrap_or(LIMITE_S);
            ajouter_tranche(f, tache, Tranche { mur: d.mur.min(mur), s }, mur);
            true
        }
        None => false,
    };
    if issue == Issue::Limite {
        f.limites.insert(cle.to_string());
        if mode == Mode::Automatique {
            let n = f.de_suite.entry(cle.to_string()).or_insert(0);
            *n = n.saturating_add(1);
        }
    } else if libre_vu {
        f.limites.remove(cle);
        f.de_suite.remove(cle);
        f.redit.remove(cle);
    }
    (note, f.de_suite.get(cle).copied().unwrap_or(0))
}

/// La fin de l'attente : l'état mis à jour (`finir`), seulement s'il change ; au journal si la tâche attendait (ici ou
/// dans un lancement d'avant) ; à la 3e limite de suite en Automatique, une notification, redite au plus une fois par
/// 24 heures tant que ça dure (`redire`).
fn reprendre(
    dossier: &Path,
    tache: Tache,
    issue: Issue,
    attendait: bool,
    libre_vu: bool,
    mode: Mode,
    moment: Option<&Moment>,
) {
    let mur = moment.map_or_else(maintenant_mur, |m| m.mur);
    let a_ecrire = match lire_dans(dossier) {
        Etat::Cru(f) => {
            let mut apres = f.clone();
            finir(&mut apres, tache, issue, libre_vu, mode, moment, mur);
            apres != f
        }
        Etat::Vide => issue == Issue::Limite,
        Etat::Douteux(_) => true,
    };
    let (note, de_suite, redit) = if a_ecrire {
        modifier_dans(dossier, mur, |f| {
            let (note, de_suite) = finir(f, tache, issue, libre_vu, mode, moment, mur);
            let redit = issue == Issue::Limite && mode == Mode::Automatique && redire(f, tache, de_suite, mur);
            (note, de_suite, redit)
        })
        .unwrap_or_else(|e| {
            crate::modele::Echec::echoue("discret/reprise", e.to_string()).journaliser();
            (false, 0, false)
        })
    } else {
        (false, 0, false)
    };
    if attendait || note {
        noter_reprise(tache, issue);
    }
    if redit {
        signaler_de_suite(tache, de_suite);
    }
}

/// Les limites de suite se disent à la 3e (la limite, puis deux lancements qui tournent sans attendre), puis au plus
/// une fois par 24 heures et par tâche tant que la charge dure (comme le rappel de « Toujours discret », `rappel_du`) :
/// une charge sans fin ne se tait pas, et la passe horaire ne notifie pas toutes les 3 heures. Le moment est noté.
fn redire(f: &mut Fichier, tache: Tache, de_suite: u32, mur: i64) -> bool {
    if de_suite < DE_SUITE_ALERTE || !rappel_du(f.redit.get(tache.cle()).copied(), mur) {
        return false;
    }
    f.redit.insert(tache.cle().to_string(), mur);
    true
}

/// « La limite de 6 heures a été atteinte ; les N lancements suivants ont tourné sans attendre, la charge dure
/// encore » : ce que disent la notification et le bilan (`de_suite` compte la limite et les lancements qui ont suivi).
fn texte_de_suite(tache: Tache, de_suite: u32) -> String {
    trf!(
        "{} : la limite de 6 heures a été atteinte ; les {} lancements suivants ont tourné sans attendre, la charge dure encore (une vraie, ou un programme la fait croire). Rien ne reporte plus jusqu'à une vraie fin de charge.",
        "{}: the 6-hour limit has been reached; the next {} launches ran without waiting, the load still lasts (a real one, or a program fakes it). Nothing postpones any more until a real end of load.",
        tache.nom(),
        de_suite.saturating_sub(1)
    )
}

/// Ce qui a attendu, pour cette tâche : seule la passe fait les contrôles légers pendant son attente.
fn ce_qui_a_attendu(tache: Tache) -> &'static str {
    match tache {
        Tache::Passe => tr!(
            "Les contrôles légers ont tourné chaque heure ; l'audit de la machine et les alertes du scan du réseau (appareil inconnu, port ouvert, routeur usurpé, empoisonneur de noms) ont attendu 6 heures une fois, puis tournent à chaque passe. Si rien de lourd ne tourne, lancez une analyse.",
            "The light checks ran every hour; the machine audit and the network scan alerts (unknown device, open port, impersonated router, name poisoner) waited 6 hours once, then run on every pass. If nothing heavy is running, start a scan."
        ),
        Tache::Entretien => tr!(
            "L'examen du mois a attendu 6 heures une fois, puis a tourné sans attendre. Si rien de lourd ne tourne, lancez un bilan.",
            "The monthly review waited 6 hours once, then ran without waiting. If nothing heavy is running, start a check."
        ),
        Tache::Listes => tr!(
            "La mise à jour des listes du garde a attendu 6 heures une fois, puis a tourné sans attendre ; pendant l'attente, le garde gardait ses listes d'avant.",
            "The guard list update waited 6 hours once, then ran without waiting; during the wait, the guard kept its earlier lists."
        ),
    }
}

/// Les limites de suite (`redire`) : au journal et notifié.
fn signaler_de_suite(tache: Tache, de_suite: u32) {
    let titre = tr!(
        "Vanguard : une charge retient la surveillance",
        "Vanguard: a load is holding back monitoring"
    );
    let corps = format!("{} {}", texte_de_suite(tache, de_suite), ce_qui_a_attendu(tache));
    crate::modele::journal::noter(
        Evenement::action(Source::Vanguard, &format!("{titre}. {corps}"), true, &[])
            .cle(Some(&format!("discret|de-suite|{}", tache.cle())))
            .gravite(Niveau::Moyen),
    );
    avertir(titre, &corps);
}

fn noter_report(tache: Tache, raison: Raison) {
    let quoi = trf!(
        "{} attend la fin de la charge ({}) : 6 heures au plus par jour, puis elle tourne quand même. Le veilleur, le garde, le pare-feu et les contrôles légers (fichiers critiques, téléchargements, botnets, sites dangereux, extensions, arrêt du malware connu) ne s'arrêtent pas.",
        "{} waits for the load to end ({}): 6 hours a day at most, then it runs anyway. The watcher, the guard, the firewall and the light checks (critical files, downloads, botnets, dangerous sites, extensions, stopping known malware) do not stop.",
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
            "{} tourne : 6 heures d'attente sur la journée, ou rien pour les compter ; elle tourne quand même, et ne reporte plus avant une vraie fin de charge.",
            "{} runs: 6 hours of waiting over the day, or nothing to count them; it runs anyway, and does not postpone again before a real end of load.",
            tache.nom()
        ),
        Issue::RootSansReponse => trf!(
            "{} tourne : root, qui tient le budget des attentes, n'a pas répondu (ou son état ne se vérifie pas) ; elle tourne sans attendre.",
            "{} runs: root, which holds the waiting budget, did not answer (or its state cannot be checked); it runs without waiting.",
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

/// Avant une tâche lourde lancée par le planificateur (l'entretien, les listes du garde) : sous une charge, l'attente
/// de sa fin (6 heures au plus par jour), puis tout le processus en priorité basse si une charge a été vue
/// (`abaisser`).
pub(crate) fn avant(tache: Tache) -> Issue {
    let issue = avant_ou(tache, &mut || {});
    abaisser();
    issue
}

/// L'attente seule, à la priorité de l'appelant, et `pendant` (ce qui ne s'arrête jamais) refait au premier report,
/// puis chaque heure de l'attente. Lancée à la main dans un terminal, la tâche n'attend pas : la personne est là. En
/// « Toujours discret », la baisse est redite par une notification au premier lancement, puis une fois par jour.
pub(crate) fn avant_ou(tache: Tache, pendant: &mut dyn FnMut()) -> Issue {
    if crate::protection::blocage::gardes::console_reelle() {
        return Issue::Tourne;
    }
    let dossier = crate::socle::dossier_local();
    rappel_dans(&dossier, mode(), maintenant_mur(), &mut avertir);
    let (issue, charge_vue) = attendre_dans(&dossier, tache, &mut mode, &mut sondes::Reelles::nouvelles(), pendant);
    if charge_vue {
        CHARGE_VUE.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    issue
}

/// Au moment du travail lourd planifié : tout le processus en priorité basse (chaque fil, et ceux qu'ils créeront),
/// toujours en « Toujours discret », jamais en « Normal », et en Automatique seulement si l'attente qui précède a vu une
/// charge (`CHARGE_VUE`). Le processus ne remonte plus : rien de ce qui protège ne doit venir après
/// (`surveillance::passe` fait ses contrôles légers avant).
pub(crate) fn abaisser() {
    if doit_abaisser(mode(), || CHARGE_VUE.load(std::sync::atomic::Ordering::Relaxed)) {
        let _ = basse();
    }
}

/// Faut-il passer en priorité basse ? `charge` n'est demandée qu'en Automatique (une sonde peut prendre du temps).
fn doit_abaisser(mode: Mode, charge: impl FnOnce() -> bool) -> bool {
    match mode {
        Mode::Normal => false,
        Mode::ToujoursDiscret => true,
        Mode::Automatique => charge(),
    }
}

/// Une analyse lancée à la main (menu, Dépanner, `--json`) : `f` dans un fil à elle, qui se termine avec elle, en
/// priorité basse en « Toujours discret », et en Automatique seulement sous une charge (vue par une attente de ce
/// processus, ou présente au lancement : GameMode, plein écran, processeur saturé) ; jamais en « Normal ». Le fil
/// appelant, et ceux qu'il créera ensuite, gardent leur priorité. Le fil refusé : `f` tourne dans l'appelant, à sa
/// priorité. Une panique de `f` revient à l'appelant, rattrapée comme avant si l'appelant était sous une garde
/// (`journal::rattraper`).
pub(crate) fn en_priorite_basse(f: impl FnOnce() + Send) {
    let bas = doit_abaisser(mode(), || {
        CHARGE_VUE.load(std::sync::atomic::Ordering::Relaxed) || sondes::charge_presente()
    });
    en_priorite_basse_si(bas, f);
}

/// `en_priorite_basse`, la décision prise : `bas`, le fil de `f` passe en priorité basse.
fn en_priorite_basse_si(bas: bool, f: impl FnOnce() + Send) {
    let sous_garde = crate::journal::sous_garde();
    let place = std::sync::Mutex::new(Some(f));
    let prendre = || place.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
    let fait = std::thread::scope(|s| {
        let fil = crate::socle::fil::dans(s, "discret-analyse", || -> std::thread::Result<()> {
            let _bas = bas.then(priorite::FilBas::prendre);
            let Some(f) = prendre() else {
                return Ok(());
            };
            if sous_garde {
                crate::journal::rattraper(std::panic::AssertUnwindSafe(f))
            } else {
                f();
                Ok(())
            }
        });
        match fil {
            Ok(h) => {
                if let Err(p) = h.join().and_then(|r| r) {
                    std::panic::resume_unwind(p);
                }
                true
            }
            Err(_) => false,
        }
    });
    if !fait && let Some(f) = prendre() {
        f();
    }
}

/// Faut-il redire « Toujours discret », le dernier rappel datant de `dernier` ? Au premier lancement, puis une fois par
/// jour (et si l'heure a reculé depuis).
fn rappel_du(dernier: Option<i64>, maintenant: i64) -> bool {
    dernier.is_none_or(|d| maintenant < d || maintenant.saturating_sub(d) >= JOUR_S)
}

/// En « Toujours discret », la baisse redite par `avertir` si c'est le moment, et le moment noté ; dans un autre mode,
/// le dernier rappel oublié, pour que le prochain « Toujours discret » se redise tout de suite.
fn rappel_dans(dossier: &Path, m: Mode, maintenant: i64, avertir: &mut dyn FnMut(&str, &str)) {
    let dernier = match lire_dans(dossier) {
        Etat::Cru(f) => f.rappel,
        Etat::Vide | Etat::Douteux(_) => None,
    };
    if m != Mode::ToujoursDiscret {
        if dernier.is_some() {
            let _ = modifier_dans(dossier, maintenant, |f| f.rappel = None);
        }
        return;
    }
    if !rappel_du(dernier, maintenant) {
        return;
    }
    avertir(
        tr!(
            "Vanguard : mode « Toujours discret » choisi",
            "Vanguard: “Always quiet” mode chosen"
        ),
        tr!(
            "Une baisse de protection : la passe horaire, l'entretien et les listes du garde ne tournent qu'une fois toutes les 6 heures au plus. Le veilleur, le garde, le pare-feu et les contrôles légers de la passe ne changent pas ; l'audit de la machine et les alertes du scan du réseau (appareil inconnu, port ouvert, routeur usurpé, empoisonneur de noms) attendent avec la passe. La remettre : vanguard parametres performance automatique.",
            "A protection decrease: the hourly pass, the monthly check-up and the guard lists run only once every 6 hours at most. The watcher, the guard, the firewall and the pass's light checks do not change; the machine audit and the network scan alerts (unknown device, open port, impersonated router, name poisoner) wait with the pass. Turn it back: vanguard settings performance automatic."
        ),
    );
    // Non noté (disque plein, dossier refusé) : le lancement suivant le redit, plutôt que de se taire.
    let _ = modifier_dans(dossier, maintenant, |f| f.rappel = Some(maintenant));
}

/// Une bulle d'information (l'entretien du mois quand il n'a rien à faire faire) : montrée tout de suite à une vraie
/// console, en « Normal » ou sans charge. Sous une charge, notée au journal tout de suite, puis montrée par ce
/// processus à la fin de la charge, 6 heures au plus (le temps de ce processus, veille comprise).
pub(crate) fn montrer_info(titre: &str, corps: &str, montrer: &mut dyn FnMut(&str, &str)) {
    if crate::protection::blocage::gardes::console_reelle() {
        montrer(titre, corps);
        return;
    }
    montrer_info_avec(titre, corps, &mut mode, &mut sondes::Reelles::nouvelles(), montrer);
}

fn montrer_info_avec(
    titre: &str,
    corps: &str,
    mode: &mut dyn FnMut() -> Mode,
    sondes: &mut dyn Sondes,
    montrer: &mut dyn FnMut(&str, &str),
) {
    let mut gardee = false;
    while sondes.ecoule() < LIMITE && mode() != Mode::Normal {
        let raison = match sondes.observer() {
            Observation::Libre => break,
            Observation::AConfirmer => {
                sondes.dormir(PAS_OBSERVATION);
                continue;
            }
            Observation::Charge(r) => r,
        };
        if !gardee {
            gardee = true;
            noter_bulle(titre, corps, raison);
        }
        sondes.dormir(PAS_ATTENTE);
    }
    montrer(titre, corps);
}

fn noter_bulle(titre: &str, corps: &str, raison: Raison) {
    let quoi = trf!(
        "Notification gardée pour la fin de la charge ({}), 6 heures au plus : {titre}. {corps}",
        "Notification kept for the end of the load ({}), 6 hours at most: {titre}. {corps}",
        raison.texte()
    );
    crate::modele::journal::noter(
        Evenement::action(Source::Vanguard, &quoi, true, &[])
            .cle(Some("discret|bulle"))
            .gravite(Niveau::Info),
    );
}

/// Le constat du bilan : toujours un (le nombre de vérifications ne change pas avec le réglage). Le réglage et l'état
/// lus sont ceux du compte qui a lancé Vanguard, même sous sudo ou pkexec. « Toujours discret », une limite atteinte
/// 3 fois de suite, ou un réglage qui ne se lit pas : une information, comme la protection en temps réel coupée.
pub(crate) fn constat() -> crate::machine::Constat {
    let (dossier, appelant) = crate::protection::temps_reel::dossier_local_appelant();
    #[cfg(unix)]
    let droits = {
        let appelant_connu = ["SUDO_UID", "PKEXEC_UID"]
            .iter()
            .filter_map(|v| std::env::var(v).ok())
            .any(|u| u.trim().parse::<u32>().is_ok_and(|u| u != 0));
        match (crate::socle::euid() == 0, appelant_connu) {
            (false, _) => Droits::Compte,
            (true, true) => Droits::Appelant,
            (true, false) => Droits::SansAppelant,
        }
    };
    // Élevé (ou le jeton illisible), le profil lu peut être celui d'un autre compte (identifiants d'un administrateur
    // tapés à l'invite UAC) : rien ici ne dit lequel a lancé Vanguard.
    #[cfg(windows)]
    let droits = if crate::machine::windows::processus::eleve_ou_inconnu() {
        Droits::SansAppelant
    } else {
        Droits::Compte
    };
    #[cfg(not(any(unix, windows)))]
    let droits = Droits::Compte;
    let reglage = match compte_introuvable(droits, appelant, dossier.is_dir()) {
        Some(raison) => Err(raison),
        None => crate::parametres::performance_du_compte(&dossier)
            .map(|p| Mode::lu(p.as_deref()))
            .map_err(|e| {
                let texte = e.to_string();
                (crate::modele::Raison::Illisible(texte.clone()), texte)
            }),
    };
    let etat = lire_juge(crate::sceau::juge_sans_ecrire_dans(&dossier, crate::sceau::DISCRET));
    constat_de(reglage, &etat, &crate::etat_root::tenue())
}

/// Sous quels droits le bilan lit le réglage du compte.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Droits {
    /// Ceux du compte lui-même.
    Compte,
    /// En administrateur, lancé par un compte connu (sudo, pkexec : SUDO_UID, PKEXEC_UID).
    Appelant,
    /// En administrateur sans compte appelant connu (root par su ou doas ; Windows élevé, ou le jeton illisible).
    SansAppelant,
}

/// La raison de dire « non vérifié » au lieu du défaut lu dans un dossier vide ou dans celui de root, typée et dite :
/// - `Droits::SansAppelant` : le réglage lu serait celui de root ou de l'administrateur, pas celui de la personne.
///   `AutreCompte`, attendue : l'état du lancement, pas un défaut du code (le journal des erreurs ne la note pas) ;
/// - `Droits::Appelant` (sudo, pkexec) : le dossier du compte qui a lancé Vanguard introuvable (compte inconnu, ou
///   dossier absent : peut-être ailleurs, par un XDG_DATA_HOME qui ne se lit pas d'ici). `Illisible`, notée : le
///   compte est connu, son dossier devrait se trouver.
///
/// Limite dite : sous sudo, le dossier de l'appelant est pris à son chemin par défaut (~/.local/share/vanguard,
/// `temps_reel::dossier_appelant`). Si un vieux dossier y reste alors que ses vraies données sont sous un
/// XDG_DATA_HOME à lui, c'est le vieux qui est lu, sans que rien d'ici ne puisse le savoir.
fn compte_introuvable(droits: Droits, appelant: bool, existe: bool) -> Option<(crate::modele::Raison, String)> {
    if droits == Droits::SansAppelant {
        return Some((
            crate::modele::Raison::AutreCompte,
            tr!(
                "Vanguard tourne en administrateur sans compte appelant connu : réglage du compte de la personne pas lu d'ici",
                "Vanguard runs as administrator with no known calling account: the person's account setting is not read from here"
            )
            .to_string(),
        ));
    }
    (droits == Droits::Appelant && !(appelant && existe)).then(|| {
        let texte = tr!(
            "dossier de données du compte introuvable d'ici",
            "the account's data folder cannot be found from here"
        )
        .to_string();
        (crate::modele::Raison::Illisible(texte.clone()), texte)
    })
}

fn constat_de(
    reglage: Result<Mode, (crate::modele::Raison, String)>,
    etat: &Etat,
    tenue: &crate::etat_root::Tenue,
) -> crate::machine::Constat {
    constat_a(reglage, etat, tenue, crate::etat_root::horloge())
}

/// `constat_de` à cet instant (`reglage` : le mode écrit par le compte, avant ce que root tient).
fn constat_a(
    reglage: Result<Mode, (crate::modele::Raison, String)>,
    etat: &Etat,
    tenue: &crate::etat_root::Tenue,
    maintenant: i64,
) -> crate::machine::Constat {
    // « Toujours discret » que root tient encore sans le compte : prêt à resservir sans mot de passe.
    let en_reserve = reglage
        .as_ref()
        .ok()
        .and_then(|&m| crate::etat_root::discret_en_reserve(tenue, m, maintenant));
    let mut c = constat_du_mode(
        reglage.map(|m| crate::etat_root::mode_effectif_a(m, tenue, maintenant)),
        etat,
        tenue,
    );
    // Qui tient le réglage, dit à chaque bilan : root, ou le compte (une barrière, pas un coffre).
    c.message = format!("{} {}", c.message, crate::etat_root::qui_tient(tenue));
    // Jamais « ok » alors qu'une baisse est en réserve.
    if let Some(phrase) = en_reserve {
        c.message = format!("{} {phrase}", c.message);
        c.probleme.get_or_insert(Niveau::Info);
    }
    c
}

fn constat_du_mode(
    reglage: Result<Mode, (crate::modele::Raison, String)>,
    etat: &Etat,
    tenue: &crate::etat_root::Tenue,
) -> crate::machine::Constat {
    use crate::modele::Raison;
    const CAT: &str = "Surveillance";
    // La tâche la plus de suite à la limite (la première dans l'ordre des tâches, à égalité).
    let de_suite = match etat {
        Etat::Cru(f) => Tache::TOUTES
            .iter()
            .filter_map(|&t| f.de_suite.get(t.cle()).map(|&n| (t, n)))
            .fold(None, |plus: Option<(Tache, u32)>, (t, n)| match plus {
                Some((_, m)) if m >= n => plus,
                _ => Some((t, n)),
            }),
        Etat::Vide | Etat::Douteux(_) => None,
    };
    match reglage {
        Err((code, raison)) => crate::machine::impossible_par(
            CAT,
            code,
            trf!(
                "Le réglage Performance du compte ne se lit pas d'ici ({raison}) : le mode discret n'est pas vérifié.",
                "The account's Performance setting cannot be read from here ({raison}): quiet mode is not checked."
            ),
        ),
        // L'état tenu par root ne se vérifie pas : aucune baisse ne vaut, et rien n'est compté vérifié.
        Ok(m) if let crate::etat_root::Tenue::NonVerifie(raison) = tenue => crate::machine::impossible_par(
            CAT,
            Raison::Illisible(raison.clone()),
            trf!(
                "Mode discret : {} ; l'état tenu par root ne se vérifie pas ({raison}) : non vérifié.",
                "Quiet mode: {}; the state held by root cannot be checked ({raison}): not checked.",
                m.nom()
            ),
        ),
        // L'état des attentes changé hors de Vanguard, ou qui ne se lit pas : ni les limites ni les attentes ne se
        // savent, jamais « ok » ni compté vérifié, en « Toujours discret » aussi (la baisse reste dite par le
        // rappel). (Il est refait comme si les 6 heures étaient prises : rien n'attend plus.)
        Ok(m) if let Etat::Douteux(raison) = etat => crate::machine::impossible_par(
            CAT,
            Raison::Illisible(raison.clone()),
            trf!(
                "Mode discret : {} ; l'état de ses attentes ne se lit pas ({raison}) : non vérifié.",
                "Quiet mode: {}; the state of its waits cannot be read ({raison}): not checked.",
                m.nom()
            ),
        ),
        Ok(Mode::ToujoursDiscret) => crate::machine::alerte(
            CAT,
            Niveau::Info,
            tr!(
                "Mode « Toujours discret » choisi : la passe horaire, l'entretien et les listes du garde ne tournent qu'une fois toutes les 6 heures au plus. Le veilleur, le garde, le pare-feu et les contrôles légers de la passe ne changent pas ; l'audit de la machine et les alertes du scan du réseau (appareil inconnu, port ouvert, routeur usurpé, empoisonneur de noms) attendent avec la passe. « vanguard parametres performance automatique » le remet.",
                "“Always quiet” mode chosen: the hourly pass, the monthly check-up and the guard lists run only once every 6 hours at most. The watcher, the guard, the firewall and the pass's light checks do not change; the machine audit and the network scan alerts (unknown device, open port, impersonated router, name poisoner) wait with the pass. “vanguard settings performance automatic” turns it back."
            ),
        ),
        Ok(Mode::Automatique)
            if let Some((tache, n)) = de_suite
                && n >= DE_SUITE_ALERTE =>
        {
            crate::machine::alerte(
                CAT,
                Niveau::Info,
                trf!("Mode discret : {}", "Quiet mode: {}", texte_de_suite(tache, n)),
            )
        }
        Ok(m) => crate::machine::ok(
            CAT,
            trf!(
                "Mode discret : {} (6 heures d'attente au plus par jour sous une charge).",
                "Quiet mode: {} (6 hours of waiting a day at most under load).",
                m.nom()
            ),
        ),
    }
}

/// La ligne de l'entretien du mois en « Toujours discret » : la baisse redite, et la notification montrée tout de
/// suite (`entretien`).
pub(crate) fn pour_entretien() -> Option<String> {
    (mode() == Mode::ToujoursDiscret).then(|| {
        tr!(
            "Mode « Toujours discret » choisi : la passe horaire ne tourne qu'une fois toutes les 6 heures au plus. vanguard parametres performance automatique le remet.",
            "“Always quiet” mode chosen: the hourly pass runs only once every 6 hours at most. vanguard settings performance automatic turns it back."
        )
        .to_string()
    })
}

/// Ce que l'écran des Paramètres dit du mode : les trois modes, ce qui n'attend jamais, ce qui se détecte ici, et ce
/// que la priorité basse fait vraiment.
#[cfg(target_os = "linux")]
pub(crate) fn explication() -> &'static str {
    tr!(
        "Automatique : sous une charge, la passe horaire, l'entretien et les listes du garde attendent sa fin, 6 heures au plus par jour ; après une limite, plus rien n'attend avant une vraie fin de charge. Normal : comme avant le mode discret, rien n'attend ni ne passe en priorité basse. Toujours discret : tout attend 6 heures, une baisse de protection, demandée et redite chaque jour. Jamais en attente : le veilleur, le garde, le pare-feu et les contrôles légers de la passe (fichiers critiques, téléchargements, botnets, sites dangereux, extensions, arrêt du malware connu). Le reste de la passe attend avec elle, 6 heures au plus : l'audit de la machine (persistance, comptes, sudo, clés SSH…) et le scan du réseau, donc ses alertes (appareil inconnu, port ouvert, routeur usurpé, empoisonneur de noms) ; seule la bulle de l'entretien qui n'a rien à faire faire attend la fin d'une charge, 6 heures au plus. Charge reconnue : GameMode, une fenêtre plein écran sous Hyprland, le processeur saturé 2 minutes ; le plein écran de GNOME et de Plasma ne se voit pas (pas de moyen simple et sûr). Après une charge vue (en Toujours discret, toujours), le travail lourd tourne en priorité basse pour le processeur, et pour le disque seulement sous les ordonnanceurs bfq et mq-deadline (kyber et none l'ignorent). Sans charge, il garde sa priorité d'avant.",
        "Automatic: under load, the hourly pass, the monthly check-up and the guard lists wait for it to end, 6 hours a day at most; after a limit, nothing waits again before a real end of load. Normal: as before quiet mode, nothing waits or goes to low priority. Always quiet: everything waits 6 hours, a protection decrease, asked first and said again every day. Never waiting: the watcher, the guard, the firewall and the pass's light checks (critical files, downloads, botnets, dangerous sites, extensions, stopping known malware). The rest of the pass waits with it, 6 hours at most: the machine audit (persistence, accounts, sudo, SSH keys…) and the network scan, so its alerts (unknown device, open port, impersonated router, name poisoner); only the monthly check-up bubble with nothing to act on waits for a load to end, 6 hours at most. Load recognized: GameMode, a full-screen window under Hyprland, the processor saturated for 2 minutes; GNOME and Plasma full screen is not seen (no simple and safe way). After a load was seen (in Always quiet, always), heavy work runs at low processor priority, and for the disk only under the bfq and mq-deadline schedulers (kyber and none ignore it). Without a load, it keeps its earlier priority."
    )
}

/// Ce que l'écran des Paramètres dit du mode, sous Windows.
#[cfg(not(target_os = "linux"))]
pub(crate) fn explication() -> &'static str {
    tr!(
        "Automatique : sous une charge, la passe horaire et l'entretien attendent sa fin, 6 heures au plus par jour ; après une limite, plus rien n'attend avant une vraie fin de charge. Normal : comme avant le mode discret, rien n'attend ni ne passe en priorité basse. Toujours discret : tout attend 6 heures, une baisse de protection, demandée et redite chaque jour. Jamais en attente : le blocage, le pare-feu et les contrôles légers de la passe (fichiers critiques, téléchargements, botnets, sites dangereux, extensions, arrêt du malware connu). Le reste de la passe attend avec elle, 6 heures au plus : l'audit de la machine (persistance, comptes, antivirus…) et le scan du réseau, donc ses alertes (appareil inconnu, port ouvert, routeur usurpé, empoisonneur de noms) ; seule la bulle de l'entretien qui n'a rien à faire faire attend la fin d'une charge, 6 heures au plus. Charge reconnue : ce que Windows dit (jeu plein écran, présentation, « occupé ») ; la charge du processeur ne se lit pas ici. Après une charge vue (en Toujours discret, toujours), le travail lourd tourne en priorité basse (mode arrière-plan de Windows) ; sans charge, il garde sa priorité d'avant.",
        "Automatic: under load, the hourly pass and the monthly check-up wait for it to end, 6 hours a day at most; after a limit, nothing waits again before a real end of load. Normal: as before quiet mode, nothing waits or goes to low priority. Always quiet: everything waits 6 hours, a protection decrease, asked first and said again every day. Never waiting: blocking, the firewall and the pass's light checks (critical files, downloads, botnets, dangerous sites, extensions, stopping known malware). The rest of the pass waits with it, 6 hours at most: the machine audit (persistence, accounts, antivirus…) and the network scan, so its alerts (unknown device, open port, impersonated router, name poisoner); only the monthly check-up bubble with nothing to act on waits for a load to end, 6 hours at most. Load recognized: what Windows says (full-screen game, presentation, “busy”); processor load is not read here. After a load was seen (in Always quiet, always), heavy work runs at low priority (Windows background mode); without a load, it keeps its earlier priority."
    )
}

/// Le changement de mode, au journal : daté, à côté des reports qu'il entraîne. `false` : la note n'a pas pu
/// s'écrire (une baisse ne se fait pas sans elle, `parametres::regler_performance`).
pub(crate) fn noter_changement(avant: Mode, apres: Mode) -> bool {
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
    let ev = Evenement::action(Source::Utilisateur, &quoi, true, &[])
        .cle(Some(&format!("discret|mode|{}", apres.cle())))
        .gravite(gravite);
    // La baisse n'a lieu que vraiment notée : remise à plus tard (journal tenu par un autre Vanguard), sa note se
    // perdait si ce processus s'arrêtait avant de l'écrire.
    if apres == Mode::ToujoursDiscret {
        crate::modele::journal::noter_ecrit(ev).is_some()
    } else {
        crate::modele::journal::noter(ev).is_some()
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests;
