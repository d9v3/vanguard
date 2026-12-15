//! Suspendre un programme menaçant au lieu de l'arrêter : il ne fait plus rien, mais il est toujours là (ses fichiers
//! ouverts, sa mémoire, ses connexions), le temps de regarder ou de demander conseil ; la suspension se lève par
//! `vanguard blocage reprendre`. Toujours demandée par la personne (menu des gestes, `vanguard blocage suspendre`),
//! jamais automatique, et derrière les mêmes garde-fous que l'arrêt (rejugés par `ordres::juger`).
//!
//! Sans course entre la lecture du programme et le geste :
//! - Linux : le départ du processus lu, son programme relu, puis SIGSTOP par un pidfd ouvert AVANT de relire le
//!   départ (`socle::processus::geler_si`, comme l'arrêt du veilleur) ; gelé, son programme est relu une dernière
//!   fois (un `exec` juste avant le gel garde le départ) et, s'il a changé, il est repris aussitôt.
//! - Windows : la poignée qui lit le chemin et l'heure de création est celle qui suspend (NtSuspendProcess), puis des
//!   passes fil par fil rattrapent les fils nés pendant (`machine::windows::processus::suspendre_si`).
//!
//! Seul le processus visé est gelé : les programmes qu'il a déjà lancés (ses enfants) continuent, et c'est dit avant
//! de suspendre. Sous Linux, tout programme du même compte (un enfant du malware, par exemple) peut le reprendre
//! (SIGCONT), un administrateur aussi ; sous Windows, tout programme qui a le droit de reprendre ses fils.
//!
//! Ce qui est suspendu est noté dans une liste scellée (`sceau::SUSPENDUS`). Au bilan, chacun est relu : toujours
//! suspendu, il est rappelé (un programme gelé et oublié tient ses fichiers) ; repris par un tiers, il est resuspendu
//! si ce compte en a les droits et que son départ est connu, sinon c'est dit ; illisible d'ici (un processus élevé ou
//! d'un autre compte), il est gardé et dit tel quel, jamais oublié en silence ; fini, il est oublié ; devenu un autre
//! programme, c'est dit, puis il est oublié. Une liste changée hors de Vanguard est annoncée.
//!
//! Windows compte les suspensions de chaque fil : Vanguard n'en pose qu'une par processus (NtSuspendProcess, une
//! seule fois, puis les fils qui tournent encore, un par un) ; une resuspension ne touche qu'aux fils qui tournent ;
//! la reprise (NtResumeProcess) retire donc exactement la sienne (`comptes`, essai `compte_des_fils`).

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::collections::HashSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::ordres::{self, Ordre};
use crate::modele::Echec;
use crate::ui::*;

const OU: &str = "blocage/suspension";
/// Nombre maximal de suivis. Au-delà, le geste reste possible et le manque de suivi est dit.
const SUSPENDUS_MAX: usize = 64;

/// Un programme suspendu par Vanguard.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Suspendu {
    pub(crate) pid: u32,
    /// Son départ (Linux : 22e champ de stat ; Windows : heure de création) : un numéro repris par un autre processus
    /// n'est jamais resuspendu ni repris à sa place. `None` : illisible au moment de suspendre ; il n'est alors jamais
    /// resuspendu par le bilan.
    pub(crate) depart: Option<u64>,
    pub(crate) chemin: String,
    /// Ce que la menace disait (« Programme malveillant en marche : x »), pour le rappel.
    pub(crate) quoi: String,
    /// AAAA-MM-JJ HH:MM, heure locale.
    pub(crate) le: String,
}

#[derive(Serialize, Deserialize, Default, Debug, PartialEq)]
struct Liste {
    #[serde(default)]
    suspendus: Vec<Suspendu>,
    /// Reprises interrompues ou suspensions engagées avec une ancienne version. Ni reprise de groupe
    /// ni nouvelle suspension automatique en cas d'interruption.
    /// raccourci : une version plus ancienne ignore ces entrées et peut les perdre à sa prochaine
    /// écriture, à revoir si plusieurs versions doivent partager le suivi.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    en_attente: Vec<Suspendu>,
}

/// Une liste qui ne compte pas : pourquoi, et ce qu'elle dit (sans foi : une liste changée hors de Vanguard ne fait
/// jamais rien suspendre ni reprendre d'elle-même ; elle sert à nommer ses numéros).
struct Refus {
    alteree: bool,
    dit: Vec<Suspendu>,
}

impl Refus {
    fn raison(&self) -> &'static str {
        if self.alteree { falsifiee() } else { illisible() }
    }
}

/// La liste ; changée hors de Vanguard (ou acceptée sans sceau, ce fichier étant né avec eux) ou illisible : le refus.
fn charger() -> Result<Liste, Refus> {
    use crate::sceau::Lecture;
    let dit = |o: &[u8]| {
        serde_json::from_slice::<Liste>(o).map_or_default(|l| l.suspendus.into_iter().chain(l.en_attente).collect())
    };
    match crate::sceau::lire(crate::sceau::SUSPENDUS) {
        Lecture::Absent | Lecture::Inconnu => Ok(Liste::default()),
        Lecture::Intact(o) => serde_json::from_slice(&o).map_err(|_| Refus {
            alteree: false,
            dit: Vec::new(),
        }),
        Lecture::Adopte(o) | Lecture::Falsifie(Some(o)) => Err(Refus {
            alteree: true,
            dit: dit(&o),
        }),
        Lecture::Falsifie(None) => Err(Refus {
            alteree: true,
            dit: Vec::new(),
        }),
        Lecture::Illisible(_) => Err(Refus {
            alteree: false,
            dit: Vec::new(),
        }),
    }
}

fn falsifiee() -> &'static str {
    tr!(
        "la liste des programmes suspendus a été changée hors de Vanguard",
        "the list of suspended programs was changed outside Vanguard"
    )
}

fn illisible() -> &'static str {
    tr!(
        "la liste des programmes suspendus ne se lit plus",
        "the list of suspended programs can no longer be read"
    )
}

/// Le verrou des sceaux ne couvre qu'une écriture. Tenir celui de la liste depuis la lecture
/// jusqu'au résultat empêche un bilan concurrent de rétablir une ancienne suspension.
fn tenir(attente: Duration) -> Result<crate::socle::Verrou, Echec> {
    let dossier = crate::socle::dossier_local();
    if !crate::socle::ecriture_sure(&dossier) {
        return Err(Echec::ecriture(OU, &crate::sceau::dossier_d_un_autre()));
    }
    crate::socle::Verrou::prendre(&dossier, crate::sceau::VERROU_SUSPENDUS, false, attente).map_err(|e| {
        Echec::refuse(
            OU,
            trf!(
                "liste des suspensions indisponible : {e}",
                "suspension list unavailable: {e}"
            ),
        )
    })
}

fn enregistrer(l: &Liste) -> std::io::Result<()> {
    crate::sceau::ecrire(
        crate::sceau::SUSPENDUS,
        serde_json::to_string_pretty(l).map_err(std::io::Error::other)?,
    )
}

// Windows : `suspendre_si` relit le chemin par la poignée qui suspend, un refus y dit les deux cas.
#[cfg(target_os = "linux")]
fn reaffecte(pid: u32) -> Echec {
    Echec::refuse(
        OU,
        trf!(
            "le PID {pid} désigne maintenant un autre programme (ou plus aucun) : rien n'est suspendu",
            "PID {pid} now points to another program (or none): nothing is suspended"
        ),
    )
}

fn refuse_par_le_systeme(pid: u32) -> Echec {
    Echec::refuse(
        OU,
        trf!(
            "le système refuse de suspendre le processus {pid} (droits, ou déjà fini) : rien n'est suspendu",
            "the system refuses to suspend process {pid} (rights, or already ended): nothing is suspended"
        ),
    )
}

/// Le départ du processus `pid` (voir `Suspendu::depart`).
pub(crate) fn depart_de(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        crate::socle::processus::debut(pid)
    }
    #[cfg(windows)]
    {
        crate::machine::windows::processus::creation(pid)
    }
}

/// Les comptes de suspension des fils d'un processus (Windows), en fonctions pures : ce que chaque appel de Vanguard
/// y fait. L'essai `compte_des_fils` rejoue avec elles ce qu'un tiers peut faire entre la suspension et la reprise.
#[cfg(any(windows, test))]
pub(crate) mod comptes {
    /// Une passe fil par fil (`suspendre`) : un fil qui tournait (`avant` = 0) reste suspendu ; les autres, comptés
    /// en passant (suspendus puis repris aussitôt), gardent leur compte. Ainsi une resuspension n'ajoute rien à un fil
    /// déjà suspendu, et la reprise de Vanguard (une seule) suffit toujours.
    #[must_use]
    pub(crate) fn reste_suspendu(avant: u32, suspendre: bool) -> bool {
        suspendre && avant == 0
    }

    /// NtSuspendProcess : une suspension de plus à chaque fil.
    #[cfg(test)]
    pub(crate) fn tout_suspendre(fils: &mut [u32]) {
        for f in fils {
            *f = f.saturating_add(1);
        }
    }

    /// NtResumeProcess : une suspension de moins à chaque fil suspendu.
    #[cfg(test)]
    pub(crate) fn tout_reprendre(fils: &mut [u32]) {
        for f in fils {
            *f = f.saturating_sub(1);
        }
    }

    /// Une passe : chaque fil compté, et suspendu s'il tournait (`suspendre`).
    #[cfg(test)]
    pub(crate) fn passe(fils: &mut [u32], suspendre: bool) {
        for f in fils {
            if reste_suspendu(*f, suspendre) {
                *f = f.saturating_add(1);
            }
        }
    }
}

/// Ce qu'on lit d'un processus noté.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lu {
    /// Gelé : aucun de ses fils ne tourne.
    Gele,
    /// Windows : des fils suspendus, d'autres repris par un tiers.
    EnPartie,
    /// Il tourne.
    Tourne,
    /// Plus rien à ce numéro.
    Fini,
    /// Un autre processus sur ce numéro, ou ce processus fait tourner un autre programme.
    Autre,
    /// Là, mais son programme ou son état ne se relit pas d'ici (droits : un processus élevé, d'un autre compte) :
    /// peut-être toujours suspendu.
    Illisible,
}

/// Le processus `pid` fait-il toujours tourner `chemin` (depuis `depart`, s'il est connu), et est-il gelé ?
pub(crate) fn lire(pid: u32, chemin: &str, depart_connu: Option<u64>) -> Lu {
    #[cfg(target_os = "linux")]
    {
        use crate::socle::processus;
        let stat = match crate::socle::lire_texte(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            // Parti avant l'ouverture (ENOENT) ou pendant la lecture (ESRCH). Toute autre erreur ne prouve pas sa fin.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => {
                return Lu::Fini;
            }
            Err(_) => return Lu::Illisible,
        };
        let etat = match processus::etat_du_stat(&stat) {
            Some('Z' | 'X') => return Lu::Fini,
            Some('T' | 't') => Lu::Gele,
            Some(_) => Lu::Tourne,
            None => return Lu::Illisible,
        };
        let Some(d) = processus::debut_du_stat(&stat) else {
            return Lu::Illisible;
        };
        if depart_connu.is_some_and(|attendu| attendu != d) {
            return Lu::Autre;
        }
        // /proc/<pid>/exe ne se lit que pour un processus de ce compte (ou en root) : là mais illisible. Avec son
        // départ connu et le même, c'est bien le processus suspendu (un `exec` garde le départ) : stat, lisible de
        // tous, dit s'il tourne ; alors la suspension de Vanguard n'y est plus, rien à reprendre.
        match super::gestes::chemin_du_processus(pid) {
            None if depart_connu.is_some() && etat == Lu::Tourne => return Lu::Tourne,
            None => return Lu::Illisible,
            Some(a) if !super::gestes::meme_chemin(&a, chemin) => return Lu::Autre,
            Some(_) => {}
        }
        // Relu, pas celui de plus haut : une lecture ratée ici ne prouve ni la fin ni la reprise.
        match crate::socle::lire_texte(format!("/proc/{pid}/stat")).map(|s| processus::etat_du_stat(&s)) {
            Ok(Some('Z' | 'X')) => Lu::Fini,
            Ok(Some('T' | 't')) => Lu::Gele,
            Ok(Some(_)) => Lu::Tourne,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => Lu::Fini,
            Ok(None) | Err(_) => Lu::Illisible,
        }
    }
    #[cfg(windows)]
    {
        crate::machine::windows::processus::etat_si(pid, chemin, depart_connu)
    }
}

/// Windows, sans le droit de suspendre (un processus élevé, d'un autre compte, de SYSTEM) : ce que disent la poignée
/// limitée (son chemin, son heure de création) ou, refusée elle aussi, le nom que donne la liste des processus
/// (lisible sans droits, comme le Gestionnaire des tâches). Un autre programme ou une autre heure de création :
/// `Autre`, le processus suspendu n'est plus là (un numéro repris après un redémarrage) ; le même, ou rien de
/// lisible : `Illisible`. Pur.
#[cfg(any(windows, test))]
pub(crate) fn sans_droit_de_suspendre(
    attendu: &str,
    creation: Option<u64>,
    chemin_lu: Option<&str>,
    creation_lue: Option<u64>,
    nom_liste: Option<&str>,
) -> Lu {
    if chemin_lu.is_some_and(|c| !c.eq_ignore_ascii_case(attendu)) {
        return Lu::Autre;
    }
    if creation.zip(creation_lue).is_some_and(|(a, c)| a != c) {
        return Lu::Autre;
    }
    if chemin_lu.is_none() {
        let fichier = attendu.rsplit(['\\', '/']).next().unwrap_or(attendu);
        let court = fichier
            .len()
            .checked_sub(4)
            .filter(|i| fichier.get(*i..).is_some_and(|e| e.eq_ignore_ascii_case(".exe")))
            .and_then(|i| fichier.get(..i))
            .unwrap_or(fichier);
        if nom_liste.is_some_and(|n| !n.eq_ignore_ascii_case(&crate::ui::affichable(court))) {
            return Lu::Autre;
        }
    }
    Lu::Illisible
}

/// Suspend `pid` s'il fait toujours tourner `chemin` (depuis `depart_attendu`, s'il est donné), avec les droits de ce
/// processus, sans autre garde (celles de `ordres::juger` sont passées avant) : le départ du processus suspendu, ou
/// pourquoi rien ne l'est. `premiere` : la suspension de Vanguard ; sinon une resuspension (Windows : seuls les fils
/// qui tournent sont suspendus, voir `comptes`).
pub(crate) fn suspendre_ici(
    pid: u32,
    chemin: &str,
    depart_attendu: Option<u64>,
    premiere: bool,
) -> Result<Option<u64>, Echec> {
    #[cfg(target_os = "linux")]
    {
        use crate::socle::processus;
        let _ = premiere;
        let d = processus::debut(pid).ok_or_else(|| reaffecte(pid))?;
        if depart_attendu.is_some_and(|attendu| attendu != d) {
            return Err(reaffecte(pid));
        }
        if !super::gestes::chemin_du_processus(pid).is_some_and(|a| super::gestes::meme_chemin(&a, chemin)) {
            return Err(reaffecte(pid));
        }
        // Le pidfd est ouvert, puis le départ relu : le même, c'est ce processus qui est gelé.
        if !processus::geler_si(pid, d) {
            return Err(refuse_par_le_systeme(pid));
        }
        // Le gel se fait quand le noyau sert le processus : un instant après le signal (2 s au plus).
        for _ in 0..200u8 {
            if processus::est_gele(pid) != Some(false) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Gelé, il ne peut plus changer de programme : relu une dernière fois (un exec juste avant le gel garde le
        // départ). Un autre programme est repris aussitôt, rien ne reste gelé à tort.
        if !super::gestes::chemin_du_processus(pid).is_some_and(|a| super::gestes::meme_chemin(&a, chemin)) {
            processus::reprendre_si(pid, d);
            return Err(reaffecte(pid));
        }
        if processus::est_gele(pid) != Some(true) {
            return Err(refuse_par_le_systeme(pid));
        }
        Ok(Some(d))
    }
    #[cfg(windows)]
    {
        use crate::machine::windows::processus;
        let fait = if premiere {
            processus::suspendre_si(pid, chemin, depart_attendu)
        } else {
            processus::resuspendre_si(pid, chemin, depart_attendu)
        };
        fait.map(Some).ok_or_else(|| refuse_par_le_systeme(pid))
    }
}

/// Reprend `pid` s'il fait toujours tourner `chemin` (et depuis `depart`, s'il est connu), avec les droits de ce
/// processus.
pub(crate) fn reprendre_ici(pid: u32, chemin: &str, depart_connu: Option<u64>) -> Result<(), Echec> {
    let refus = || {
        Echec::refuse(
            OU,
            trf!(
                "le processus {pid} n'est plus ce programme, est fini, ou le système refuse : rien n'est repris",
                "process {pid} no longer runs this program, has ended, or the system refuses: nothing is resumed"
            ),
        )
    };
    #[cfg(target_os = "linux")]
    {
        use crate::socle::processus;
        let d = depart_connu.or_else(|| processus::debut(pid)).ok_or_else(refus)?;
        let meme = super::gestes::chemin_du_processus(pid).is_some_and(|a| super::gestes::meme_chemin(&a, chemin));
        if !meme || !processus::reprendre_si(pid, d) {
            return Err(refus());
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        if crate::machine::windows::processus::reprendre_si(pid, chemin, depart_connu) {
            Ok(())
        } else {
            Err(refus())
        }
    }
}

/// Le rôle d'un programme du système à nommer avant de le suspendre (« montré et confirmé ») ; `None` : un programme
/// du compte. Windows : les programmes du système ne se suspendent pas du tout (gardes de l'arrêt).
pub(crate) fn role(pid: u32, chemin: &str) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = std::fs::metadata(format!("/proc/{pid}")).ok().map(|m| m.uid());
        let nom = crate::socle::processus::nom_court(pid).unwrap_or_default();
        super::gardes::role_a_confirmer(&nom, chemin, uid)
    }
    #[cfg(windows)]
    {
        let _ = (pid, chemin);
        None
    }
}

/// Ce compte peut-il suspendre ce processus lui-même ? Sinon l'ordre passe par l'assistant élevé (Linux) ou le
/// processus élevé (Windows), qui le rejuge.
pub(super) fn sans_droits_de_plus(pid: u32) -> bool {
    #[cfg(windows)]
    {
        crate::machine::windows::processus::peut_suspendre(pid)
    }
    #[cfg(unix)]
    {
        super::gestes::arret_sans_droits(pid)
    }
}

/// Un ordre confié à l'assistant élevé (Linux) ou au processus élevé (Windows), qui le rejuge lui-même.
fn par_l_assistant(o: &Ordre) -> Result<(), Echec> {
    par_l_assistant_tous(std::slice::from_ref(o))
        .pop()
        .unwrap_or_else(|| Err(refus_de_l_assistant(&[])))
}

/// Des ordres confiés ensemble à l'assistant élevé ou au processus élevé : une seule demande de droits pour tous,
/// l'issue de chacun.
fn par_l_assistant_tous(ordres: &[Ordre]) -> Vec<Result<(), Echec>> {
    let groupes: Vec<Vec<String>> = ordres.iter().map(|o| vec![o.ligne()]).collect();
    let (faits, notes) = crate::machine::appliquer_chacune_sans_noter(&groupes);
    (0..ordres.len())
        .map(|i| {
            if faits.get(i).copied().unwrap_or(false) {
                Ok(())
            } else {
                Err(refus_de_l_assistant(notes.get(i).map_or(&[][..], Vec::as_slice)))
            }
        })
        .collect()
}

fn refus_de_l_assistant(notes: &[String]) -> Echec {
    let raison = notes.join(" ; ");
    Echec::refuse(
        OU,
        if raison.is_empty() {
            tr!("refusé ou droits non accordés", "refused or rights not granted").to_string()
        } else {
            raison
        },
    )
}

/// Résultat du gel une fois le suivi tenté. Une écriture refusée et une suspension
/// non confirmée ne disent pas la même chose sur l'état du processus.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Gel {
    Suivi,
    SuiviAvecReserve(String),
    // Le journal ne reprend que la réserve fixe, jamais le détail de l’erreur du suivi.
    SansSuivi {
        message: String,
        reserve: Option<&'static str>,
    },
    NonConfirme(String),
    Fini(String),
}

const ATTENTE_SUIVI: Duration = Duration::from_secs(2);

/// L'écran et le journal signalent le geste avant l'attente du suivi. L'événement
/// provisoire ne porte pas d'ordre. Seule l'issue finale enregistre sa réussite.
fn noter_gel(ev: crate::modele::evenement::Evenement) {
    let debut = std::time::Instant::now();
    let limite = debut.checked_add(Duration::from_millis(150)).unwrap_or(debut);
    crate::socle::Verrou::borner_attente(limite, || {
        crate::modele::journal::noter(ev);
    });
}

/// Suspend le programme d'une menace : garde-fous rejugés (avec les processus que Vanguard protège, `intouchables`,
/// comme au menu), geste sans course, puis noté (liste scellée et journal). `cle` : la clé de la menace, au journal ;
/// `source` : qui l'a voulu (la personne, ou la protection active quand une suite le fait toute seule), au journal
/// aussi : une suspension faite sans personne n'y est jamais dite demandée par la personne.
pub(super) fn suspendre(
    pid: u32,
    chemin: &str,
    quoi: &str,
    cle: Option<&str>,
    intouchables: &HashSet<u32>,
    source: crate::modele::evenement::Source,
    interactif: bool,
) -> Result<Gel, Echec> {
    suspendre_dans(pid, chemin, quoi, cle, intouchables, source, |message| {
        if interactif {
            afficher_aligne("  ", message, 2, "");
        }
    })
}

fn suspendre_dans(
    pid: u32,
    chemin: &str,
    quoi: &str,
    cle: Option<&str>,
    intouchables: &HashSet<u32>,
    source: crate::modele::evenement::Source,
    montrer: impl FnOnce(&str),
) -> Result<Gel, Echec> {
    // Lu avant l'ordre, et porté par lui : le processus que l'ordre vise, et pas un autre venu après sur ce numéro
    // (l'assistant élevé n'agit que sur ce départ-là).
    let avant = depart_de(pid);
    let o = Ordre::SuspendreProcessus {
        pid,
        chemin: chemin.to_string(),
        depart: avant,
    };
    let juge = ordres::Juge::lire(None).avec(intouchables);
    if let Some(raison) = ordres::juger(&o, &juge) {
        return Err(Echec::refuse(OU, raison));
    }
    let s = Suspendu {
        pid,
        depart: avant,
        chemin: chemin.to_string(),
        quoi: quoi.to_string(),
        le: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
    };
    let resultat = geler_et_suivre(s, ATTENTE_SUIVI, source, cle, |lu| {
        // Repris en partie par un tiers (Windows) : seulement ses fils qui tournent, jamais un NtSuspendProcess empilé sur
        // les fils qui portent déjà une suspension (`comptes`). L'assistant élevé en décide de même de son côté.
        // raccourci : sous Windows, deux premières demandes simultanées peuvent encore
        // cumuler le gel. À revoir avec la synchronisation entre instances sur ce système.
        let premiere = lu != Lu::EnPartie;
        let depart = if lu != Lu::Illisible && sans_droits_de_plus(pid) {
            suspendre_ici(pid, chemin, avant, premiere)
        } else {
            par_l_assistant(&o).and_then(|()| depart_apres_l_assistant(pid, chemin, avant))
        }?;
        let message = trf!(
            "Processus {pid} gelé, suivi en cours.",
            "Process {pid} suspended, tracking in progress."
        );
        noter_gel(
            crate::modele::evenement::Evenement::alerte(
                source,
                "blocage",
                tr!("Vérification de la suspension", "Checking suspension"),
                &message,
            )
            .gravite(crate::risk::Niveau::Info)
            .cle(cle),
        );
        montrer(&message);
        Ok(depart)
    });
    noter_gel(evenement_du_gel(source, &o, &resultat, cle));
    resultat
}

/// Agir avant toute attente. Le départ rendu par le geste et l'échéance neuve
/// appartiennent au suivi, même si l'assistant a attendu la réponse de la personne.
/// raccourci : une coupure entre le gel et la note peut laisser le seul journal.
/// À revoir si le système permet une trace durable sans retarder le geste.
fn suspendre_avec(
    mut s: Suspendu,
    attente: Duration,
    maintenant: impl FnOnce() -> std::time::Instant,
    agir: impl FnOnce() -> Result<Option<u64>, Echec>,
    suivre: impl FnOnce(&Suspendu) -> Gel,
) -> Result<Gel, Echec> {
    s.depart = agir()?;
    let debut = maintenant();
    let fin = debut.checked_add(attente).unwrap_or(debut);
    Ok(crate::socle::Verrou::borner_attente(fin, || suivre(&s)))
}

/// Relire la liste sous son verrou, après le geste. Un refus du suivi
/// ne transforme pas un gel vérifié en échec.
fn geler_et_suivre(
    s: Suspendu,
    attente: Duration,
    source: crate::modele::evenement::Source,
    cle: Option<&str>,
    agir: impl FnOnce(Lu) -> Result<Option<u64>, Echec>,
) -> Result<Gel, Echec> {
    let pid = s.pid;
    let lu = lire(pid, &s.chemin, s.depart);
    if lu == Lu::Gele {
        return Err(deja_gele(pid));
    }
    let mut retente = None;
    let resultat = suspendre_avec(
        s,
        attente,
        std::time::Instant::now,
        || agir(lu),
        |s| {
            let verrou = tenir(attente);
            let demande = match &verrou {
                Ok(_) => pour_suspension(),
                Err(e) => Err(e.clone()),
            };
            terminer_suivi(s, demande, enregistrer, |s| confirmer_gel(s, &mut retente))
        },
    );
    if let Some(e) = evenement_de_la_tentative(source, pid, cle, retente, &resultat) {
        noter_gel(e);
    }
    resultat
}

/// La seconde tentative décrit un instant, sans attribuer la reprise à qui que ce soit.
/// Seule la note finale porte l'ordre et son statut de réussite.
fn evenement_de_la_tentative(
    source: crate::modele::evenement::Source,
    pid: u32,
    cle: Option<&str>,
    retente: Option<bool>,
    resultat: &Result<Gel, Echec>,
) -> Option<crate::modele::evenement::Evenement> {
    use crate::modele::evenement::Evenement;
    let tentative = if retente? {
        trf!(
            "La seconde tentative de suspension du processus {pid} a réussi.",
            "The second attempt to suspend process {pid} succeeded."
        )
    } else {
        trf!(
            "Processus {pid} détecté en activité. La seconde tentative a échoué.",
            "Activity detected for process {pid}. The second attempt failed."
        )
    };
    let issue = match resultat.as_ref().ok()? {
        Gel::NonConfirme(m) | Gel::Fini(m) => m.as_str(),
        Gel::Suivi | Gel::SuiviAvecReserve(_) | Gel::SansSuivi { .. } => tr!(
            "Suspension confirmée à la dernière lecture.",
            "Suspension confirmed at the last check."
        ),
    };
    Some(
        Evenement::alerte(
            source,
            "blocage",
            tr!("Nouvelle tentative de suspension", "Another suspension attempt"),
            &format!("{tentative} {issue}"),
        )
        .gravite(crate::risk::Niveau::Info)
        .cle(cle),
    )
}

#[derive(Debug, PartialEq, Eq)]
enum Relecture {
    Complete,
    CheminIllisible,
}

/// Une reprise peut survenir pendant l'attente ou l'écriture. Une seule
/// nouvelle tentative, sans élévation, suivie d'une nouvelle lecture.
fn confirmer_gel(s: &Suspendu, retente: &mut Option<bool>) -> Result<Relecture, Gel> {
    let pid = s.pid;
    let mut lu = lire(pid, &s.chemin, s.depart);
    if matches!(lu, Lu::Tourne | Lu::EnPartie) && retente.is_none() && s.depart.is_some() && sans_droits_de_plus(pid) {
        *retente = Some(suspendre_ici(pid, &s.chemin, s.depart, false).is_ok());
        lu = lire(pid, &s.chemin, s.depart);
    }
    confirmer_lecture(s, lu)
}

/// Après le geste de l'assistant, Linux peut permettre la lecture de l'état
/// sans celle du chemin. Vérifier le départ de part et d'autre de cette lecture.
/// Cela ne donne pas le droit de resuspendre un programme au chemin inconnu.
fn confirmer_lecture(s: &Suspendu, lu: Lu) -> Result<Relecture, Gel> {
    let pid = s.pid;
    match lu {
        Lu::Gele if s.depart.is_some() => Ok(Relecture::Complete),
        #[cfg(target_os = "linux")]
        Lu::Illisible
            if s.depart.is_some()
                && depart_de(pid) == s.depart
                && crate::socle::processus::est_gele(pid) == Some(true)
                && depart_de(pid) == s.depart =>
        {
            Ok(Relecture::CheminIllisible)
        }
        Lu::Fini => Err(Gel::Fini(trf!(
            "Le processus {pid} est terminé d’après la dernière lecture.",
            "Process {pid} has ended according to the last check."
        ))),
        _ => Err(Gel::NonConfirme(trf!(
            "Suspension du processus {pid} non confirmée à la dernière lecture. Vérifiez son état.",
            "Suspension of process {pid} not confirmed at the last check. Check its status."
        ))),
    }
}

fn terminer_suivi(
    s: &Suspendu,
    demande: Result<Liste, Echec>,
    ecrire: impl FnOnce(&Liste) -> std::io::Result<()>,
    mut confirmer: impl FnMut(&Suspendu) -> Result<Relecture, Gel>,
) -> Gel {
    if let Err(etat) = confirmer(s) {
        return etat;
    }
    let suivi = demande.and_then(|mut l| {
        reserver(&mut l, s.pid)?;
        l.suspendus.push(s.clone());
        ecrire(&l).map_err(|e| Echec::ecriture(OU, &e))
    });
    let relecture = match confirmer(s) {
        Ok(r) => r,
        Err(etat) => return etat,
    };
    let pid = s.pid;
    let reserve = (relecture == Relecture::CheminIllisible).then_some(tr!(
        "Chemin du programme non relu d'ici.",
        "Program path could not be read again from here."
    ));
    match (suivi, reserve) {
        (Ok(()), Some(reserve)) => Gel::SuiviAvecReserve(trf!(
            "Processus {pid} suspendu, suivi enregistré. {reserve} Pour le reprendre, utilisez « vanguard blocage reprendre {pid} ».",
            "Process {pid} suspended, tracking saved. {reserve} To resume it, use “vanguard blocking resume {pid}”."
        )),
        (Ok(()), None) => Gel::Suivi,
        (Err(e), reserve) => {
            let mut message = trf!(
                "processus {pid} suspendu, suivi non enregistré ({e}). Vérifiez son identité avant « vanguard blocage reprendre {pid} ». Sans suivi, cette commande peut rester sans effet.",
                "process {pid} suspended, tracking not saved ({e}). Check its identity before “vanguard blocking resume {pid}”. Without tracking, this command may have no effect."
            );
            if let Some(mention) = reserve {
                message.push(' ');
                message.push_str(mention);
            }
            Gel::SansSuivi { message, reserve }
        }
    }
}

/// Une liste pleine interdit l'ajout, sans empêcher le geste ni oublier le plus ancien.
fn reserver(l: &mut Liste, pid: u32) -> Result<(), Echec> {
    if pleine(l, pid) {
        return Err(Echec::refuse(OU, tr!("liste pleine", "list full")));
    }
    l.suspendus.retain(|x| x.pid != pid);
    l.en_attente.retain(|x| x.pid != pid);
    Ok(())
}

fn evenement_du_gel(
    source: crate::modele::evenement::Source,
    o: &Ordre,
    resultat: &Result<Gel, Echec>,
    cle: Option<&str>,
) -> crate::modele::evenement::Evenement {
    if let Ok(Gel::NonConfirme(message) | Gel::Fini(message)) = resultat {
        crate::modele::evenement::Evenement::action(source, message, false, &[o.ligne()]).cle(cle)
    } else if let Ok(Gel::SuiviAvecReserve(message)) = resultat {
        crate::modele::evenement::Evenement::action(source, message, true, &[o.ligne()]).cle(cle)
    } else if let Ok(Gel::SansSuivi { reserve, .. }) = resultat {
        let mut texte = trf!(
            "Gel effectué, suivi non enregistré. {}",
            "Suspended, tracking not saved. {}",
            o.texte()
        );
        if let Some(mention) = reserve {
            texte.push(' ');
            texte.push_str(mention);
        }
        crate::modele::evenement::Evenement::action(source, &texte, true, &[o.ligne()]).cle(cle)
    } else {
        evenement(source, o, resultat.is_ok(), cle)
    }
}

/// La liste n'a plus de place pour `pid` : `SUSPENDUS_MAX` programmes, et pas lui (un même numéro remplace l'ancien).
fn pleine(l: &Liste, pid: u32) -> bool {
    l.suspendus.len().saturating_add(l.en_attente.len()) >= SUSPENDUS_MAX
        && l.suspendus.iter().chain(&l.en_attente).all(|s| s.pid != pid)
}

/// Le refus d'un programme déjà gelé (par Vanguard ou un autre) : une seconde suspension Windows ajouterait une
/// suspension à chaque fil, que la reprise de Vanguard ne retirerait pas.
pub(crate) fn deja_gele(pid: u32) -> Echec {
    Echec::refuse(
        OU,
        trf!(
            "le processus {pid} est déjà suspendu (par Vanguard ou un autre programme) : rien n'est ajouté",
            "process {pid} is already suspended (by Vanguard or another program): nothing is added"
        ),
    )
}

/// Le départ à retenir d'un processus suspendu par l'assistant, qui ne le rend pas : celui lu avant l'ordre, s'il n'a
/// pas changé ; changé, celui d'après seulement s'il est bien gelé (sinon rien n'est retenu, et c'est dit).
fn depart_apres_l_assistant(pid: u32, chemin: &str, avant: Option<u64>) -> Result<Option<u64>, Echec> {
    let apres = depart_de(pid);
    if apres == avant {
        return Ok(avant);
    }
    match apres {
        Some(d) if lire(pid, chemin, Some(d)) == Lu::Gele => Ok(Some(d)),
        _ => Err(Echec::refuse(
            OU,
            trf!(
                "le processus {pid} a changé pendant la suspension (fini, ou un autre sur ce numéro) : rien n'est retenu",
                "process {pid} changed during the suspension (ended, or another one on this number): nothing is saved"
            ),
        )),
    }
}

/// Le geste au journal des événements, avec sa ligne d'ordre : ce qui a été suspendu ou repris, et quand.
fn noter_au_journal(o: &Ordre, reussi: bool, cle: Option<&str>) {
    crate::modele::journal::noter(evenement(crate::modele::evenement::Source::Utilisateur, o, reussi, cle));
}

/// L'action au journal d'un ordre de suspension ou de reprise, sous la source de qui l'a voulu.
fn evenement(
    source: crate::modele::evenement::Source,
    o: &Ordre,
    reussi: bool,
    cle: Option<&str>,
) -> crate::modele::evenement::Evenement {
    crate::modele::evenement::Evenement::action(source, &o.texte(), reussi, &[o.ligne()]).cle(cle)
}

/// Après une suite : le processus qu'elle a suspendu, puis que Bloquer a arrêté, n'est plus là ; son entrée est
/// oubliée tout de suite (le bilan le ferait en silence) pour que « reprendre » ne soit plus conseillé d'un processus
/// mort. Une liste qui ne compte pas n'est pas touchée. Vrai si l'entrée est oubliée.
pub(crate) fn oublier_s_il_est_fini(pid: u32) -> bool {
    let Ok(_verrou) = tenir(crate::socle::ATTENTE_ECRITURE) else {
        return false;
    };
    let Ok(mut l) = charger() else {
        return false;
    };
    retirer_fini(&mut l, pid, |s| lire(s.pid, &s.chemin, s.depart)) && enregistrer(&l).is_ok()
}

/// Retire l'entrée de `pid` si elle se relit finie (`lu`) ; jamais une autre, ni un processus encore là (même un
/// autre sur ce numéro, `Lu::Autre` : le bilan le dira). Vrai si retirée.
fn retirer_fini(l: &mut Liste, pid: u32, lu: impl Fn(&Suspendu) -> Lu) -> bool {
    let avant = l.suspendus.len();
    l.suspendus.retain(|s| s.pid != pid || lu(s) != Lu::Fini);
    l.suspendus.len() != avant
}

/// Les numéros qu'une liste nomme, pour les dire (« 4242, 4243 »), au plus dix.
fn numeros(l: &[Suspendu]) -> String {
    let mut n: Vec<String> = l.iter().take(10).map(|s| s.pid.to_string()).collect();
    if l.len() > 10 {
        n.push("…".into());
    }
    n.join(", ")
}

/// Une liste altérée ne commande aucun geste. Une liste illisible interdit d'écrire
/// le suivi, sans empêcher la suspension ni autoriser une reprise.
fn pour_suspension() -> Result<Liste, Echec> {
    match charger() {
        Ok(l) => Ok(l),
        Err(r) if r.alteree => {
            dire_liste_remplacee(&r);
            Ok(Liste::default())
        }
        Err(r) => Err(Echec::refuse(OU, r.raison())),
    }
}

fn dire_liste_remplacee(r: &Refus) {
    let nommes = if r.dit.is_empty() {
        String::new()
    } else {
        trf!(
            " Elle nommait les PID {} : des numéros écrits hors de Vanguard, à ne pas croire.",
            " It named PIDs {}: numbers written outside Vanguard, not to be trusted.",
            numeros(&r.dit)
        )
    };
    afficher_aligne(
        &format!("  {}⚠{RESET} ", couleur(crate::risk::Niveau::Eleve)),
        &trf!(
            "{} : elle ne compte plus, le suivi repart de zéro.{nommes}",
            "{}: it no longer counts, tracking starts over.{nommes}",
            capitale(r.raison())
        ),
        4,
        "",
    );
}

/// La première lettre en capitale (« la liste… » → « La liste… »).
fn capitale(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_default(|p| p.to_uppercase().chain(c).collect())
}

/// La liste se lit-elle (pas changée hors de Vanguard) ? Sinon, pourquoi.
#[cfg(test)]
fn lisible() -> Result<(), &'static str> {
    charger().map(|_| ()).map_err(|r| r.raison())
}

#[cfg(test)]
fn suspendus() -> Vec<Suspendu> {
    charger().map_or_default(|l| l.suspendus)
}

/// Ce qu'une reprise a fait.
#[derive(Debug, PartialEq)]
pub(crate) enum Reprise {
    /// Repris, et relu : il tourne.
    Faite,
    /// Repris par l'assistant élevé ; son état ne se relit pas d'ici.
    NonRelu,
    /// La suspension de Vanguard est levée, mais un autre programme le tient encore suspendu (Windows : une
    /// suspension à lui ; Linux : un traceur).
    TenuAilleurs,
    /// Plus rien à ce numéro : rien à reprendre.
    DejaFini,
    /// Il tournait déjà (un autre programme l'avait repris).
    DejaRepris,
    /// Même départ sous un autre nom : ne pas perdre la possibilité de réexaminer la suspension.
    #[cfg(target_os = "linux")]
    Change,
    /// Ce numéro est maintenant un autre processus, ou un autre programme : rien n'est touché.
    Autre,
}

fn autre_a_la_reprise(s: &Suspendu) -> Reprise {
    #[cfg(target_os = "linux")]
    if change_de_programme(s).is_some() {
        return Reprise::Change;
    }
    #[cfg(windows)]
    let _ = s;
    Reprise::Autre
}

fn a_conserver(r: &Result<Reprise, Echec>) -> bool {
    #[cfg(target_os = "linux")]
    if matches!(r, Ok(Reprise::Change)) {
        return true;
    }
    r.is_err()
}

/// L'ordre de reprise d'un suspendu : son numéro, son programme et son départ (l'assistant élevé n'agit que sur ce
/// processus-là).
fn ordre_de_reprise(s: &Suspendu) -> Ordre {
    Ordre::ReprendreProcessus {
        pid: s.pid,
        chemin: s.chemin.clone(),
        depart: s.depart,
    }
}

/// Reprend des programmes suspendus : chacun relu, puis repris par ses droits, ou par l'assistant élevé s'il ne se
/// relit pas d'ici ou que ce compte n'a pas les droits (l'assistant le rejuge : le même processus, le même programme,
/// et suspendu). Ceux qui passent par l'assistant y vont tous ensemble : une seule demande de droits. Rien n'est dit
/// repris qui ne l'ait été ; l'issue de chacun, dans l'ordre reçu.
fn reprendre_ceux(liste: &[Suspendu]) -> Vec<Result<Reprise, Echec>> {
    let mut issues: Vec<Option<Result<Reprise, Echec>>> = Vec::with_capacity(liste.len());
    let mut par_l_assistant = Vec::new();
    for (i, s) in liste.iter().enumerate() {
        let lu = lire(s.pid, &s.chemin, s.depart);
        issues.push(match lu {
            Lu::Fini => Some(Ok(Reprise::DejaFini)),
            Lu::Autre => Some(Ok(autre_a_la_reprise(s))),
            Lu::Tourne => Some(Ok(Reprise::DejaRepris)),
            Lu::Gele | Lu::EnPartie if sans_droits_de_plus(s.pid) => {
                let r = reprendre_ici(s.pid, &s.chemin, s.depart);
                noter_au_journal(&ordre_de_reprise(s), r.is_ok(), None);
                Some(r.map(|()| relire_apres_reprise(s)))
            }
            Lu::Gele | Lu::EnPartie | Lu::Illisible => {
                par_l_assistant.push(i);
                None
            }
        });
    }
    if !par_l_assistant.is_empty() {
        let ordres: Vec<Ordre> = par_l_assistant
            .iter()
            .filter_map(|i| liste.get(*i).map(ordre_de_reprise))
            .collect();
        for ((i, o), r) in par_l_assistant.iter().zip(&ordres).zip(par_l_assistant_tous(&ordres)) {
            noter_au_journal(o, r.is_ok(), None);
            if let (Some(case), Some(s)) = (issues.get_mut(*i), liste.get(*i)) {
                *case = Some(r.map(|()| relire_apres_reprise(s)));
            }
        }
    }
    issues
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Err(refus_de_l_assistant(&[]))))
        .collect()
}

/// Relu après la reprise : un SIGCONT se sert quand le noyau sert le processus, un instant après (2 s au plus).
fn relire_apres_reprise(s: &Suspendu) -> Reprise {
    let mut apres = lire(s.pid, &s.chemin, s.depart);
    for _ in 0..200u8 {
        if apres != Lu::Gele {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
        apres = lire(s.pid, &s.chemin, s.depart);
    }
    match apres {
        Lu::Tourne | Lu::EnPartie => Reprise::Faite,
        Lu::Gele => Reprise::TenuAilleurs,
        Lu::Illisible => Reprise::NonRelu,
        Lu::Fini => Reprise::DejaFini,
        Lu::Autre => autre_a_la_reprise(s),
    }
}

/// Ce que `reprendre` a fait : la liste ne comptait pas (pourquoi, et les numéros qu'elle nommait), puis chaque
/// programme visé et son issue.
#[derive(Default)]
pub(crate) struct Reprises {
    pub(crate) avertissement: Option<String>,
    pub(crate) liste_refusee: Option<(&'static str, String)>,
    pub(crate) faits: Vec<(Suspendu, Result<Reprise, Echec>)>,
}

/// Reprend un programme suspendu par Vanguard (`pid`), ou tous (`None`) : chacun relu et repris (`reprendre_ceux`),
/// puis oublié, sauf s'il n'a pas pu l'être.
///
/// Liste changée hors de Vanguard : elle ne vaut rien, mais reprendre ne relâche aucune défense. Un `pid` donné à la
/// main est relu ici, et repris seulement s'il se relit d'ici et qu'il est gelé (`reprendre_hors_liste`) ; sans
/// `pid`, rien n'est repris sur la foi de la liste, ses numéros sont dits, et le suivi repart de zéro.
pub(crate) fn reprendre(pid: Option<u32>) -> Reprises {
    reprendre_dans(pid, crate::socle::ATTENTE_ECRITURE)
}

fn reprendre_dans(pid: Option<u32>, attente: Duration) -> Reprises {
    let _verrou = match tenir(attente) {
        Ok(v) => v,
        Err(e) => return sans_reprise(&e),
    };
    let l = match charger() {
        Ok(l) => l,
        Err(r) if !r.alteree => return sans_reprise(&Echec::refuse(OU, r.raison())),
        Err(r) => {
            let nommes = numeros(&r.dit);
            let faits = if let Some(p) = pid {
                reprendre_hors_liste(p).into_iter().collect()
            } else {
                if let Err(e) = enregistrer(&Liste::default()) {
                    return sans_reprise(&Echec::ecriture(OU, &e));
                }
                Vec::new()
            };
            return Reprises {
                liste_refusee: Some((r.raison(), nommes)),
                faits,
                avertissement: None,
            };
        }
    };
    reprendre_avec(l, pid, enregistrer, reprendre_ceux)
}

fn sans_reprise(e: &Echec) -> Reprises {
    Reprises {
        avertissement: Some(trf!("Aucune reprise tentée : {e}", "No resume attempted: {e}")),
        ..Reprises::default()
    }
}

/// L'intention est scellée avant le premier geste. Si la dernière écriture échoue, le bilan ne
/// resuspend pas le processus et une reprise globale ne répète pas un geste incertain.
fn reprendre_avec(
    mut l: Liste,
    pid: Option<u32>,
    mut ecrire: impl FnMut(&Liste) -> std::io::Result<()>,
    agir: impl FnOnce(&[Suspendu]) -> Vec<Result<Reprise, Echec>>,
) -> Reprises {
    let mut bilan = Reprises::default();
    let (mut vises, gardes): (Vec<_>, Vec<_>) = l.suspendus.into_iter().partition(|s| pid.is_none_or(|p| p == s.pid));
    l.suspendus = gardes;
    let confirmes = vises.len();
    if let Some(p) = pid {
        vises.extend(l.en_attente.iter().filter(|s| s.pid == p).cloned());
    } else if !l.en_attente.is_empty() {
        let noms = numeros(&l.en_attente);
        bilan.avertissement = Some(trf!(
            "Suivi interrompu pour les PID {noms}. Vérifiez chacun avant « vanguard blocage reprendre <PID> ».",
            "Tracking interrupted for PIDs {noms}. Check each before “vanguard blocking resume <PID>”."
        ));
    }
    if vises.is_empty() {
        return bilan;
    }
    l.en_attente.extend(vises.iter().take(confirmes).cloned());
    if let Err(e) = ecrire(&l) {
        return sans_reprise(&Echec::ecriture(OU, &e));
    }
    let mut issues = agir(&vises).into_iter();
    for (i, s) in vises.into_iter().enumerate() {
        let r = issues.next().unwrap_or_else(|| Err(refus_de_l_assistant(&[])));
        if !a_conserver(&r) {
            l.en_attente.retain(|x| x.pid != s.pid);
        } else if i < confirmes {
            l.en_attente.retain(|x| x.pid != s.pid);
            l.suspendus.push(s.clone());
        }
        bilan.faits.push((s, r));
    }
    if let Err(e) = ecrire(&l) {
        let cause = Echec::ecriture(OU, &e);
        bilan.avertissement = Some(trf!(
            "Résultats de reprise non enregistrés ({cause}). Vérifiez les PID avant toute nouvelle tentative.",
            "Resume results not saved ({cause}). Check the PIDs before trying again."
        ));
    }
    bilan
}

/// La reprise d'un `pid` donné à la main quand la liste ne compte pas : rien de la liste n'est cru. Son programme et
/// son départ sont lus maintenant, sur le processus vivant ; il n'est repris (ici ou par l'assistant élevé) que s'il
/// se relit d'ici et qu'il est gelé. Illisible d'ici, rien n'est repris, et c'est dit. `None` : rien à ce numéro.
fn reprendre_hors_liste(pid: u32) -> Option<(Suspendu, Result<Reprise, Echec>)> {
    let d = depart_de(pid);
    let chemin = super::gestes::chemin_du_processus(pid);
    let s = Suspendu {
        pid,
        depart: d,
        chemin: chemin.clone().unwrap_or_default(),
        quoi: tr!("Processus nommé à la main", "Process named by hand").to_string(),
        le: String::new(),
    };
    let illisible = || {
        Err(Echec::refuse(
            OU,
            trf!(
                "le processus {pid} ne se relit pas d'ici : rien n'est repris sans la liste de Vanguard",
                "process {pid} cannot be read from here: nothing is resumed without Vanguard's list"
            ),
        ))
    };
    if chemin.is_none() {
        // Son programme ne se lit pas d'ici : rien ne part vers l'assistant élevé, aucun chemin n'est pris à la liste.
        return match lire(pid, "", d) {
            Lu::Fini => None,
            Lu::Tourne => Some((s, Ok(Reprise::DejaRepris))),
            _ => Some((s, illisible())),
        };
    }
    let r = match lire(pid, &s.chemin, d) {
        Lu::Fini => return None,
        Lu::Gele | Lu::EnPartie => reprendre_ceux(std::slice::from_ref(&s))
            .pop()
            .unwrap_or_else(|| Err(refus_de_l_assistant(&[]))),
        Lu::Tourne => Ok(Reprise::DejaRepris),
        Lu::Autre => Ok(Reprise::Autre),
        Lu::Illisible => illisible(),
    };
    Some((s, r))
}

/// Ce que le bilan constate d'un programme suspendu.
#[derive(Debug, PartialEq)]
pub(crate) enum Constat {
    /// Une écriture de fin a manqué. Seule une reprise explicitement ciblée peut suivre.
    EnAttente,
    /// Toujours suspendu.
    Suspendu,
    /// Un tiers l'avait repris : resuspendu.
    Resuspendu,
    /// Un tiers l'a repris, et il ne se resuspend pas d'ici (droits, ou départ inconnu) : il tourne.
    Repris,
    /// Il ne se relit pas d'ici (droits) : peut-être toujours suspendu ; gardé.
    Illisible,
    /// Le même processus, toujours gelé, mais son programme n'est plus celui de la liste : gardé.
    #[cfg(target_os = "linux")]
    Change,
    /// Ce numéro est un autre processus, ou un autre programme : dit une fois, puis oublié.
    Autre,
}

impl Constat {
    /// Reste-t-il dans la liste ?
    pub(crate) fn garde(&self) -> bool {
        *self != Constat::Autre
    }
}

/// Que faire d'un suspendu, d'après ce qu'on lit : fini, il est oublié (`None`) ; repris par un tiers, il se
/// resuspend si possible ; illisible, il est gardé et dit. Pur.
pub(crate) fn constat(lu: Lu, resuspendu: impl FnOnce() -> bool) -> Option<Constat> {
    match lu {
        Lu::Fini => None,
        Lu::Autre => Some(Constat::Autre),
        Lu::Illisible => Some(Constat::Illisible),
        Lu::Gele => Some(Constat::Suspendu),
        Lu::Tourne | Lu::EnPartie => Some(if resuspendu() {
            Constat::Resuspendu
        } else {
            Constat::Repris
        }),
    }
}

/// Le même processus (son départ connu, et le même), sous un autre programme : son fichier a été renommé pendant qu'il
/// est gelé (une mise à jour), ou il a été repris et a lancé autre chose (`exec` garde le départ). Toujours gelé ou en
/// marche, il reste dans la liste : oublié, plus rien ne le dirait. `None` : un autre processus sur ce numéro.
#[cfg(target_os = "linux")]
fn change_de_programme(s: &Suspendu) -> Option<Constat> {
    use crate::socle::processus;
    let attendu = s.depart?;
    let stat = match crate::socle::lire_texte(format!("/proc/{}/stat", s.pid)) {
        Ok(stat) => stat,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => return None,
        Err(_) => return Some(Constat::Illisible),
    };
    let (Some(depart), Some(etat)) = (processus::debut_du_stat(&stat), processus::etat_du_stat(&stat)) else {
        return Some(Constat::Illisible);
    };
    if depart != attendu {
        return None;
    }
    match etat {
        'Z' | 'X' => None,
        'T' | 't' => Some(Constat::Change),
        _ => Some(Constat::Repris),
    }
}

/// Ce qu'est devenu un suspendu : relu, resuspendu s'il a été repris. `None` : rien à en dire, et oublié.
fn relire(s: &Suspendu) -> Option<Constat> {
    let lu = lire(s.pid, &s.chemin, s.depart);
    #[cfg(target_os = "linux")]
    if lu == Lu::Autre
        && let Some(c) = change_de_programme(s)
    {
        return Some(c);
    }
    constat(lu, || {
        s.depart.is_some() && sans_droits_de_plus(s.pid) && suspendre_ici(s.pid, &s.chemin, s.depart, false).is_ok()
    })
}

/// Au bilan : chaque suspendu relu, resuspendu s'il a été repris (par ce compte, et seulement le même processus :
/// son départ connu), oublié s'il est fini ; ce qui est constaté. `Err` : la liste ne compte pas (pourquoi, et les
/// numéros qu'elle nommait).
fn verifier(_verrou: &crate::socle::Verrou) -> Result<Vec<(Suspendu, Constat)>, Refus> {
    let mut l = charger()?;
    let avant = l.suspendus.len().saturating_add(l.en_attente.len());
    let constats = actualiser(&mut l, relire, |s| {
        lire(s.pid, &s.chemin, s.depart) == Lu::Fini || s.depart.zip(depart_de(s.pid)).is_some_and(|(a, b)| a != b)
    });
    if avant != l.suspendus.len().saturating_add(l.en_attente.len())
        && let Err(e) = enregistrer(&l)
    {
        let cause = Echec::ecriture(OU, &e);
        trp!(
            "  ⚠ Liste des suspensions non mise à jour : {cause}.",
            "  ⚠ Suspension list not updated: {cause}."
        );
    }
    Ok(constats)
}

fn actualiser(
    l: &mut Liste,
    relire: impl Fn(&Suspendu) -> Option<Constat>,
    fini: impl Fn(&Suspendu) -> bool,
) -> Vec<(Suspendu, Constat)> {
    let mut restent = Vec::new();
    let mut constats = Vec::new();
    for s in l.suspendus.drain(..) {
        if let Some(c) = relire(&s) {
            if c.garde() {
                restent.push(s.clone());
            }
            constats.push((s, c));
        }
    }
    l.suspendus = restent;
    // Aucune action sur une intention, même si le programme tourne. Un départ différent
    // ou un processus terminé permet seulement de libérer la place.
    l.en_attente.retain(|s| {
        if fini(s) {
            return false;
        }
        constats.push((s.clone(), Constat::EnAttente));
        true
    });
    constats
}

/// Au bilan : rappelle ce qui reste suspendu, ce qu'un tiers a repris, ce qui ne se relit pas ; et une liste changée
/// hors de Vanguard.
pub(crate) fn rappeler() {
    let verrou = match tenir(crate::socle::ATTENTE_ECRITURE) {
        Ok(v) => v,
        Err(e) => {
            trp!(
                "  ⚠ Suspensions non vérifiées : {e}.",
                "  ⚠ Suspensions not checked: {e}."
            );
            return;
        }
    };
    let bilan = verifier(&verrou);
    drop(verrou);
    let constats = match bilan {
        Ok(c) => c,
        Err(r) if !r.alteree => {
            trp!(
                "  ⚠ Liste des suspensions illisible. Vérifiez les droits du dossier de données avant de réessayer.",
                "  ⚠ Cannot read the suspension list. Check data folder permissions before trying again."
            );
            return;
        }
        Err(r) => {
            let (raison, nommes) = (r.raison(), numeros(&r.dit));
            crate::ui::section(tr!("PROGRAMMES SUSPENDUS", "SUSPENDED PROGRAMS"));
            let nommes = if nommes.is_empty() {
                String::new()
            } else {
                trf!(
                    " Elle nomme les PID {nommes} : des numéros écrits hors de Vanguard, à ne pas croire.",
                    " It names PIDs {nommes}: numbers written outside Vanguard, not to be trusted."
                )
            };
            afficher_aligne(
                &format!("  {}✖{RESET} ", couleur(crate::risk::Niveau::Eleve)),
                &trf!(
                    "{} : ce qu'elle dit ne compte plus, et rien n'est resuspendu.{nommes} « vanguard blocage reprendre » la remet à neuf ; « vanguard blocage reprendre <PID> » ne reprend qu'un processus relu ici et gelé, jamais sur la foi de cette liste.",
                    "{}: what it says no longer counts, and nothing is suspended again.{nommes} “vanguard blocking resume” resets it; “vanguard blocking resume <PID>” only resumes a process read again here and frozen, never on this list's word.",
                    capitale(raison)
                ),
                4,
                "",
            );
            return;
        }
    };
    if constats.is_empty() {
        return;
    }
    crate::ui::section(tr!("PROGRAMMES SUSPENDUS", "SUSPENDED PROGRAMS"));
    for (s, c) in &constats {
        let eleve = couleur(crate::risk::Niveau::Eleve);
        let (signe, etat) = match c {
            Constat::EnAttente => (
                format!("{eleve}⚠{RESET}"),
                tr!(
                    "suivi interrompu, état non confirmé : vérifiez le programme avant « vanguard blocage reprendre <PID> »",
                    "tracking interrupted, state not confirmed: check the program before “vanguard blocking resume <PID>”"
                ),
            ),
            Constat::Suspendu => (format!("{GRIS}‖{RESET}"), tr!("toujours suspendu", "still suspended")),
            Constat::Resuspendu => (
                format!("{eleve}‖{RESET}"),
                tr!(
                    "un autre programme l'avait repris : suspendu de nouveau",
                    "another program had resumed it: suspended again"
                ),
            ),
            Constat::Repris => (
                format!("{eleve}⚠{RESET}"),
                tr!(
                    "un autre programme l'a repris, et il ne se resuspend pas d'ici (droits, ou départ inconnu) : il tourne ; « vanguard blocage suspendre <PID> » le suspend de nouveau",
                    "another program resumed it, and it cannot be suspended again from here (rights, or unknown start): it is running; “vanguard blocking suspend <PID>” suspends it again"
                ),
            ),
            Constat::Illisible => (
                format!("{eleve}?{RESET}"),
                tr!(
                    "ne se relit pas d'ici (droits) : peut-être toujours suspendu ; « vanguard blocage reprendre <PID> » le reprend par l'assistant élevé",
                    "cannot be read from here (rights): perhaps still suspended; “vanguard blocking resume <PID>” resumes it through the elevated helper"
                ),
            ),
            #[cfg(target_os = "linux")]
            Constat::Change => (
                format!("{eleve}‖{RESET}"),
                tr!(
                    "toujours gelé, mais son fichier a été renommé ou il a changé de programme : Vanguard ne le reprend pas sous ce nom ; arrêtez-le s'il n'est pas à vous",
                    "still frozen, but its file was renamed or it changed programs: Vanguard does not resume it under this name; stop it if it is not yours"
                ),
            ),
            Constat::Autre => (
                format!("{GRIS}·{RESET}"),
                tr!(
                    "fini, son numéro pris par un autre processus, ou devenu un autre programme : oublié",
                    "ended, its number taken by another process, or turned into another program: forgotten"
                ),
            ),
        };
        afficher_aligne(
            &format!("  {signe} "),
            &format!(
                "{} (PID {}, {}) : {etat}.",
                affichable(&s.quoi),
                s.pid,
                trf!("depuis le {}", "since {}", s.le)
            ),
            4,
            "",
        );
    }
    if let Some((s, _)) = constats
        .iter()
        .find(|(_, c)| matches!(c, Constat::Suspendu | Constat::Resuspendu | Constat::Illisible))
    {
        afficher_aligne(
            "    ",
            &trf!(
                "Pour le reprendre : vanguard blocage reprendre {} ; pour l'arrêter, choisissez « Bloquer » à sa menace.",
                "To resume it: vanguard blocking resume {}; to stop it, choose “Block” on its threat.",
                s.pid
            ),
            4,
            GRIS,
        );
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

    /// Un programme suspendu au nom hors UTF-8 reste suspendu : jamais « fini » (il sortirait de la liste, et plus
    /// rien ne le reprendrait).
    #[cfg(target_os = "linux")]
    #[test]
    fn un_nom_hors_utf8_n_est_pas_fini() {
        let p = crate::essais::AuNomHorsUtf8::lancer();
        let chemin = std::fs::read_link(format!("/proc/{}/exe", p.pid())).unwrap();
        let chemin = chemin.to_str().unwrap();
        let depart = depart_de(p.pid());
        assert!(depart.is_some());
        assert!(matches!(lire(p.pid(), chemin, depart), Lu::Tourne));
        assert!(matches!(lire(p.pid(), chemin, depart.map(|d| d + 1)), Lu::Autre));
        // Renommé pendant qu'il est suspendu, ou devenu un autre programme : le même processus reste dans la liste.
        let s = |depart| Suspendu {
            pid: p.pid(),
            chemin: "/nulle/part".into(),
            quoi: "essai".into(),
            le: "2026-11-24".into(),
            depart,
        };
        assert!(matches!(lire(p.pid(), "/nulle/part", depart), Lu::Autre));
        assert_eq!(change_de_programme(&s(depart)), Some(Constat::Repris));
        assert_eq!(
            change_de_programme(&s(depart.map(|d| d + 1))),
            None,
            "un autre processus"
        );
        assert_eq!(change_de_programme(&s(None)), None);
        // Relu au bilan, il est dit et gardé ; un autre processus sous ce numéro est oublié.
        assert_eq!(relire(&s(depart)), Some(Constat::Repris));
        assert_eq!(relire(&s(depart.map(|d| d + 1))), Some(Constat::Autre));
        assert!(crate::socle::processus::geler(p.pid()));
        let limite = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while crate::socle::processus::est_gele(p.pid()) != Some(true) && std::time::Instant::now() < limite {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(matches!(lire(p.pid(), chemin, depart), Lu::Gele));
        assert_eq!(change_de_programme(&s(depart)), Some(Constat::Change));
        assert_eq!(relire(&s(depart)), Some(Constat::Change));
        assert!(Constat::Change.garde() && Constat::Repris.garde());
        let reprise = reprendre_ceux(&[s(depart)]);
        assert!(matches!(reprise.as_slice(), [Ok(Reprise::Change)]));
        assert!(a_conserver(&reprise[0]));
    }

    /// Fini : oublié ; autre programme : dit, puis oublié ; suspendu : rappelé ; illisible d'ici : gardé et dit, jamais
    /// oublié en silence ; repris par un tiers : resuspendu si possible, sinon dit.
    #[test]
    fn constats_du_bilan() {
        assert_eq!(constat(Lu::Fini, || panic!("rien à resuspendre")), None);
        let autre = constat(Lu::Autre, || panic!("pas le même"));
        assert_eq!(autre, Some(Constat::Autre));
        assert!(!autre.unwrap().garde());
        let illisible = constat(Lu::Illisible, || panic!("illisible : rien à resuspendre d'ici"));
        assert_eq!(illisible, Some(Constat::Illisible));
        assert!(illisible.unwrap().garde());
        assert_eq!(constat(Lu::Gele, || panic!("déjà suspendu")), Some(Constat::Suspendu));
        assert_eq!(constat(Lu::Tourne, || true), Some(Constat::Resuspendu));
        assert_eq!(constat(Lu::EnPartie, || true), Some(Constat::Resuspendu));
        assert_eq!(constat(Lu::Tourne, || false), Some(Constat::Repris));
        assert!(Constat::Repris.garde() && Constat::Suspendu.garde());
    }

    /// Les comptes de suspension des fils (Windows) : la suspension de Vanguard, un tiers qui reprend un fil, un fil né
    /// pendant, la resuspension du bilan, puis la reprise de Vanguard ; chaque fil revient à son compte d'avant (le
    /// fil 2, suspendu par son propre programme, le reste).
    #[test]
    fn compte_des_fils() {
        let avant = [0u32, 0, 1];
        let mut fils = avant.to_vec();
        comptes::tout_suspendre(&mut fils);
        comptes::passe(&mut fils, true);
        assert_eq!(fils, [1, 1, 2]);
        // Un tiers reprend le fil 0 ; un fil naît, qui tourne.
        fils[0] -= 1;
        fils.push(0);
        // Le bilan : des passes seulement, jamais NtSuspendProcess.
        comptes::passe(&mut fils, true);
        comptes::passe(&mut fils, true);
        assert_eq!(fils, [1, 1, 2, 1]);
        comptes::tout_reprendre(&mut fils);
        assert_eq!(fils, [0, 0, 1, 0]);
        // Une seconde suspension refusée (`deja_gele`) : sinon il en resterait une après la reprise.
        let mut deux = avant.to_vec();
        comptes::tout_suspendre(&mut deux);
        comptes::tout_suspendre(&mut deux);
        comptes::tout_reprendre(&mut deux);
        assert_ne!(deux, avant);
        assert!(comptes::reste_suspendu(0, true));
        assert!(!comptes::reste_suspendu(1, true) && !comptes::reste_suspendu(0, false));
    }

    fn fictif(pid: u32) -> Suspendu {
        Suspendu {
            pid,
            depart: Some(7),
            chemin: "/essai".into(),
            quoi: "essai".into(),
            le: "2026-01-01".into(),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn gel_illisible_meme_depart() {
        let enfant = crate::essais::AuNomHorsUtf8::lancer();
        let pid = enfant.pid();
        let chemin = super::super::gestes::chemin_du_processus(pid).unwrap();
        let depart = depart_de(pid).unwrap();
        let mut s = Suspendu {
            chemin,
            depart: Some(depart),
            ..fictif(pid)
        };
        // Seule la lecture du chemin est simulée. Le départ et l'état du fils sont réels.
        assert!(matches!(confirmer_lecture(&s, Lu::Illisible), Err(Gel::NonConfirme(_))));
        suspendre_ici(pid, &s.chemin, s.depart, true).unwrap();
        assert_eq!(crate::socle::processus::est_gele(pid), Some(true));
        let mut disque = None;
        let r = terminer_suivi(
            &s,
            Ok(Liste::default()),
            |l| {
                disque = Some(serde_json::to_vec(l).unwrap());
                Ok(())
            },
            |s| confirmer_lecture(s, Lu::Illisible),
        );
        assert!(disque.is_some(), "{r:?}");
        let l: Liste = serde_json::from_slice(&disque.unwrap()).unwrap();
        assert_eq!(l.suspendus.as_slice(), std::slice::from_ref(&s));
        assert_eq!(l.en_attente, Vec::<Suspendu>::new());
        assert!(
            matches!(&r,Gel::SuiviAvecReserve(m) if m.contains(tr!("non relu","could not be read")) && m.contains(tr!("suivi enregistré","tracking saved"))),
            "{r:?}"
        );
        assert!(matches!(confirmer_lecture(&s, Lu::Autre), Err(Gel::NonConfirme(_))));
        for faux in [None, Some(depart.saturating_add(1))] {
            s.depart = faux;
            assert!(matches!(confirmer_lecture(&s, Lu::Illisible), Err(Gel::NonConfirme(_))));
        }
        assert!(crate::socle::processus::reprendre_si(pid, depart));
    }

    #[cfg(target_os = "linux")]
    fn gel_trace_provisoire() {
        use crate::modele::evenement::{Genre, Source};
        let enfant = crate::essais::AuNomHorsUtf8::lancer();
        let pid = enfant.pid();
        let chemin = super::super::gestes::chemin_du_processus(pid).unwrap();
        let cle = format!("programme:provisoire-{pid}");
        let r = suspendre_dans(
            pid,
            &chemin,
            "essai",
            Some(&cle),
            &HashSet::new(),
            Source::Blocage,
            |m| {
                let lu = crate::modele::journal::lire();
                let ev = lu
                    .evenements
                    .iter()
                    .find(|e| e.cle.as_ref() == Some(&cle) && e.resume().contains(m))
                    .unwrap();
                assert!(!matches!(ev.quoi, Genre::Action { .. }), "{}", ev.resume());
            },
        );
        assert_eq!(r.unwrap(), Gel::Suivi);
        assert!(matches!(
            reprendre(Some(pid)).faits.as_slice(),
            [(_, Ok(Reprise::Faite))]
        ));
    }

    #[test]
    fn gel_journal_des_tentatives() {
        crate::langue::en_francais(verifier_journal_des_tentatives);
        crate::langue::en_anglais(verifier_journal_des_tentatives);
    }

    fn verifier_journal_des_tentatives() {
        use crate::modele::evenement::{Genre, Source};
        let s = fictif(42);
        let o = Ordre::SuspendreProcessus {
            pid: s.pid,
            chemin: s.chemin.clone(),
            depart: s.depart,
        };
        let cle = Some("cle-essai");
        let source = Source::Blocage;
        let journal = |tentative, r: &Result<Gel, Echec>| evenement_de_la_tentative(source, s.pid, cle, tentative, r);
        assert!(journal(None, &Ok(Gel::Suivi)).is_none());
        for (lu, confirme, fin) in [
            (Lu::Gele, true, tr!("Suspension confirmée", "Suspension confirmed")),
            (Lu::Tourne, false, tr!("non confirmée", "not confirmed")),
            (Lu::Fini, false, tr!("est terminé", "has ended")),
        ] {
            let mut lectures = [Lu::Gele, lu].into_iter();
            let resultat = Ok(terminer_suivi(
                &s,
                Ok(Liste::default()),
                |_| Ok(()),
                |s| confirmer_lecture(s, lectures.next().unwrap()),
            ));
            assert_eq!(lectures.len(), 0);
            let tentative = journal(Some(true), &resultat).unwrap();
            let issue = evenement_du_gel(source, &o, &resultat, cle);
            for e in [&tentative, &issue] {
                assert_eq!(e.cle.as_deref(), cle);
                assert_eq!(e.source, source);
                assert!(e.resume().contains("42"), "{}", e.resume());
            }
            let texte = tentative.resume();
            let essai = texte
                .find(tr!(
                    "La seconde tentative de suspension du processus 42 a réussi.",
                    "The second attempt to suspend process 42 succeeded."
                ))
                .unwrap();
            let lecture = tr!("dernière lecture", "last check");
            assert!(essai < texte.find(lecture).unwrap(), "{texte}");
            assert!(essai < texte.find(fin).unwrap(), "{texte}");
            assert!(matches!(tentative.quoi, Genre::Alerte { .. }));
            assert_eq!(tentative.gravite, Some(crate::risk::Niveau::Info));
            if confirme {
                assert_eq!(issue.resume(), o.texte());
            } else {
                assert!(issue.resume().contains(fin), "{}", issue.resume());
                assert!(issue.resume().contains(lecture), "{}", issue.resume());
            }
            assert!(
                matches!(issue.quoi, Genre::Action{reussi,commandes,..} if reussi==confirme && commandes==[o.ligne()])
            );
        }
        let refus = journal(Some(false), &Ok(Gel::NonConfirme("incertain".into()))).unwrap();
        assert!(refus.resume().contains(tr!("tentative a échoué", "attempt failed")));
        assert!(refus.resume().contains("incertain"));
        assert!(matches!(refus.quoi, Genre::Alerte { .. }));

        verifier_journal_du_suivi(&s, &o, cle);
    }

    fn verifier_journal_du_suivi(s: &Suspendu, o: &Ordre, cle: Option<&str>) {
        use crate::modele::evenement::{Genre, Source};
        let source = Source::Blocage;
        let journal = |tentative, r: &Result<Gel, Echec>| evenement_de_la_tentative(source, s.pid, cle, tentative, r);
        // Le résultat de la tentative ne décide ni de la dernière observation
        // ni de l'enregistrement du suivi. Simuler aussi une erreur d'écriture.
        let mut premiere = true;
        let relu = Ok(terminer_suivi(
            s,
            Ok(Liste::default()),
            |_| Err(std::io::ErrorKind::PermissionDenied.into()),
            |_| {
                Ok(if std::mem::take(&mut premiere) {
                    Relecture::CheminIllisible
                } else {
                    Relecture::Complete
                })
            },
        ));
        let texte = evenement_du_gel(source, o, &relu, cle).resume();
        assert!(
            texte.contains(tr!("suivi non enregistré", "tracking not saved")),
            "{texte}"
        );
        assert!(!texte.contains(tr!("non relu", "could not be read")), "{texte}");
        for enregistre in [true, false] {
            let mut premiere = true;
            let resultat = Ok(terminer_suivi(
                s,
                Ok(Liste::default()),
                |_| {
                    if enregistre {
                        Ok(())
                    } else {
                        Err(std::io::ErrorKind::PermissionDenied.into())
                    }
                },
                |_| {
                    Ok(if std::mem::take(&mut premiere) {
                        Relecture::Complete
                    } else {
                        Relecture::CheminIllisible
                    })
                },
            ));
            assert_eq!(matches!(&resultat, Ok(Gel::SuiviAvecReserve(_))), enregistre);
            assert_ne!(matches!(&resultat, Ok(Gel::SansSuivi { .. })), enregistre);
            let issue = evenement_du_gel(source, o, &resultat, cle);
            let texte = issue.resume();
            let suivi = tr!("suivi enregistré", "tracking saved");
            let sans = tr!("suivi non enregistré", "tracking not saved");
            assert_eq!(texte.contains(suivi), enregistre, "{texte}");
            assert_ne!(texte.contains(sans), enregistre, "{texte}");
            assert_eq!(
                texte.matches(tr!("non relu", "could not be read")).count(),
                1,
                "{texte}"
            );
            assert!(
                !texte.contains(tr!("Vérifiez son identité", "Check its identity")),
                "{texte}"
            );
            assert_eq!(issue.cle.as_deref(), cle);
            assert_eq!(issue.source, source);
            assert!(matches!(issue.quoi, Genre::Action{reussi: true,commandes,..} if commandes==[o.ligne()]));
            for reussie in [false, true] {
                let tentative = journal(Some(reussie), &resultat).unwrap();
                let detail = tentative.resume();
                assert!(
                    detail.contains(tr!(
                        "Suspension confirmée à la dernière lecture.",
                        "Suspension confirmed at the last check."
                    )),
                    "{detail}"
                );
                assert_eq!(detail.contains(tr!("a réussi", "succeeded")), reussie, "{detail}");
                assert_ne!(detail.contains(tr!("a échoué", "failed")), reussie, "{detail}");
                assert!(!detail.contains(suivi) && !detail.contains(sans), "{detail}");
                assert_eq!(tentative.cle.as_deref(), cle);
                assert_eq!(tentative.source, source);
                assert!(matches!(tentative.quoi, Genre::Alerte { .. }));
            }
        }
    }

    #[test]
    fn lecture_lente_ne_repousse_pas_le_gel() {
        use crate::socle::Verrou;
        use std::cell::Cell;
        use std::time::Instant;
        // Avancer l'horloge pendant le geste, sans dormir. Une limite déjà expirée
        // serait aussi une limite présente, mais ne laisserait plus de temps au suivi.
        let debut = Instant::now();
        let horloge = Cell::new(debut);
        let apres = debut.checked_add(Duration::from_secs(30)).unwrap();
        let attente = Duration::from_millis(80);
        let r = crate::socle::fil::refuser_les_fils(|| {
            suspendre_avec(
                fictif(42),
                attente,
                || horloge.get(),
                || {
                    horloge.set(apres);
                    Ok(Some(8))
                },
                |s| {
                    assert_eq!(horloge.get(), apres);
                    assert_eq!(s.depart, Some(8));
                    assert_eq!(Verrou::echeance_pour_essai(), apres.checked_add(attente));
                    Gel::Suivi
                },
            )
        });
        assert_eq!(r.unwrap(), Gel::Suivi);
        assert_eq!(Verrou::echeance_pour_essai(), None);
    }

    #[test]
    fn suivi_refuse_bloque_la_reprise_pas_le_gel() {
        let l = || Liste {
            suspendus: vec![fictif(42)],
            ..Liste::default()
        };
        let refus = |_: &Liste| Err(std::io::ErrorKind::PermissionDenied.into());
        let r = reprendre_avec(l(), Some(42), refus, |_| panic!("reprise avant la note"));
        assert!(r.avertissement.is_some() && r.faits.is_empty());
        let mut gele = false;
        let mut ecritures = 0;
        let r = suspendre_avec(
            fictif(43),
            ATTENTE_SUIVI,
            std::time::Instant::now,
            || {
                gele = true;
                Ok(Some(7))
            },
            |s| {
                terminer_suivi(
                    s,
                    Ok(l()),
                    |liste| {
                        ecritures += 1;
                        refus(liste)
                    },
                    |_| Ok(Relecture::Complete),
                )
            },
        );
        assert_eq!(ecritures, 1);
        assert!(gele, "un refus de la première écriture ne doit pas empêcher le gel");
        assert!(r.is_ok(), "geste fait, mais annoncé échoué : {r:?}");
        let Gel::SansSuivi { message, .. } = r.unwrap() else {
            panic!("première écriture refusée")
        };
        assert!(
            message.contains(tr!("suspendu", "suspended"))
                && message.contains(tr!("vanguard blocage reprendre 43", "vanguard blocking resume 43")),
            "{message}"
        );

        let r = suspendre_avec(
            fictif(43),
            ATTENTE_SUIVI,
            std::time::Instant::now,
            || Err(refuse_par_le_systeme(43)),
            |_| panic!("aucun suivi si le geste est refusé"),
        );
        assert_eq!(r.unwrap_err().to_string(), refuse_par_le_systeme(43).to_string());
    }

    #[test]
    fn suivi_suspension_apres_reprise() {
        let l = Liste {
            suspendus: vec![fictif(42), fictif(43)],
            ..Liste::default()
        };
        let mut disque = None;
        let r = reprendre_avec(
            l,
            Some(42),
            |etat| {
                if disque.is_some() {
                    return Err(std::io::ErrorKind::PermissionDenied.into());
                }
                disque = Some(serde_json::to_vec(etat).unwrap());
                Ok(())
            },
            |vises| {
                assert_eq!(vises, [fictif(42)]);
                vec![Ok(Reprise::Faite)]
            },
        );
        assert!(r.avertissement.is_some());
        assert!(matches!(r.faits.as_slice(), [(_, Ok(Reprise::Faite))]));
        let mut l: Liste = serde_json::from_slice(&disque.unwrap()).unwrap();
        let c = actualiser(
            &mut l,
            |s| {
                assert_eq!(s.pid, 43, "ne jamais resuspendre le programme repris");
                Some(Constat::Suspendu)
            },
            |_| false,
        );
        assert_eq!(c, [(fictif(43), Constat::Suspendu), (fictif(42), Constat::EnAttente)]);
        let r = reprendre_avec(
            l,
            None,
            |_| Ok(()),
            |vises| {
                assert_eq!(vises, [fictif(43)], "aucune reprise en double");
                vec![Ok(Reprise::Faite)]
            },
        );
        assert!(r.avertissement.is_some());
    }

    #[test]
    fn suivi_suspension_reprise_ciblee_en_attente() {
        use std::cell::Cell;
        let ancienne = Liste {
            suspendus: vec![fictif(43)],
            en_attente: vec![fictif(42), fictif(44)],
        };
        let lu = serde_json::from_slice(&serde_json::to_vec(&ancienne).unwrap()).unwrap();
        let mut notes = Vec::new();
        let agi = Cell::new(false);
        let bilan = reprendre_avec(
            lu,
            Some(42),
            |etat| {
                notes.push((agi.get(), serde_json::to_vec(etat).unwrap()));
                Ok(())
            },
            |vises| {
                assert_eq!(vises, [fictif(42)]);
                agi.set(true);
                vec![Ok(Reprise::Faite)]
            },
        );
        assert!(bilan.avertissement.is_none());
        assert!(matches!(bilan.faits.as_slice(),[(s,Ok(Reprise::Faite))] if *s==fictif(42)));
        let reste = Liste {
            suspendus: vec![fictif(43)],
            en_attente: vec![fictif(44)],
        };
        assert_eq!(
            notes,
            [
                (false, serde_json::to_vec(&ancienne).unwrap()),
                (true, serde_json::to_vec(&reste).unwrap()),
            ]
        );
    }

    #[test]
    fn suivi_suspension_apres_gel() {
        let mut disque = None;
        let r = terminer_suivi(
            &fictif(42),
            Ok(Liste::default()),
            |etat| {
                assert!(disque.is_none(), "une seule écriture après le geste");
                disque = Some(serde_json::to_vec(etat).unwrap());
                Ok(())
            },
            |_| Ok(Relecture::Complete),
        );
        assert_eq!(r, Gel::Suivi);
        let l: Liste = serde_json::from_slice(&disque.unwrap()).unwrap();
        assert_eq!(l.suspendus, [fictif(42)]);
        assert_eq!(l.en_attente, Vec::<Suspendu>::new());
        let mut fin = None;
        let r = reprendre_avec(
            l,
            Some(42),
            |etat| {
                fin = Some(serde_json::to_vec(etat).unwrap());
                Ok(())
            },
            |vises| {
                assert_eq!(vises, [fictif(42)]);
                vec![Ok(Reprise::Faite)]
            },
        );
        assert!(r.avertissement.is_none() && r.faits.len() == 1);
        assert_eq!(
            serde_json::from_slice::<Liste>(&fin.unwrap()).unwrap(),
            Liste::default()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn suivi_suspension_renommee() {
        assert!(a_conserver(&Ok(Reprise::Change)));
        assert!(!a_conserver(&Ok(Reprise::Autre)));
        let l = Liste {
            suspendus: vec![fictif(42)],
            ..Liste::default()
        };
        let mut dernier = Vec::new();
        let r = reprendre_avec(
            l,
            None,
            |etat| {
                dernier = etat.suspendus.clone();
                Ok(())
            },
            |_| vec![Ok(Reprise::Change)],
        );
        assert!(r.avertissement.is_none());
        assert_eq!(dernier, [fictif(42)]);
    }

    // Les tests d'un même processus partagent le dossier des sceaux. Une écriture
    // concurrente peut occuper le verrou avant même que la mesure ne commence.
    #[cfg(target_os = "linux")]
    fn verrou_de_preparation<E: std::fmt::Debug>(
        nom: &str,
        prendre: impl FnOnce(Duration) -> Result<crate::socle::Verrou, E>,
    ) -> crate::socle::Verrou {
        prendre(crate::socle::ATTENTE_ECRITURE).unwrap_or_else(|e| panic!("préparation de {nom} : {e:?}"))
    }

    #[cfg(target_os = "linux")]
    fn verrou_avant_mesure(nom: &str) -> crate::socle::Verrou {
        let dossier = crate::socle::dossier_local();
        verrou_de_preparation(nom, |attente| {
            crate::socle::Verrou::prendre(&dossier, nom, false, attente)
        })
    }

    #[cfg(target_os = "linux")]
    fn preparation_d_un_verrou(nom: &str) {
        use crate::socle::{ATTENTE_ECRITURE, SansVerrou, Verrou};
        let d = crate::essais::Jetable::nouveau("verrous-suivi");

        let prendre = |attente| Verrou::prendre(&d, nom, false, attente);
        let occupe = prendre(ATTENTE_ECRITURE).unwrap();
        std::thread::scope(|portee| {
            // Le détenteur ne libère qu'après un vrai refus. Pas de course
            // entre un délai arbitraire et le démarrage de l'autre fil.
            let (liberer, signal) = std::sync::mpsc::channel();
            let autre = crate::socle::fil::dans(portee, "detenteur", move || {
                signal.recv_timeout(ATTENTE_ECRITURE).unwrap();
                drop(occupe);
            })
            .unwrap();
            let _verrou = verrou_de_preparation(nom, |attente| {
                let refus = prendre(Duration::ZERO);
                liberer.send(()).unwrap();
                assert!(matches!(refus, Err(SansVerrou::Occupe)), "{nom}");
                assert_eq!(attente, ATTENTE_ECRITURE);
                prendre(attente)
            });
            autre.join().unwrap();
            assert_eq!(prendre(Duration::ZERO).err(), Some(SansVerrou::Occupe), "{nom}");
        });
        assert!(prendre(Duration::ZERO).is_ok(), "{nom}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preparation_du_verrou_des_sceaux() {
        preparation_d_un_verrou("sceaux.verrou");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn preparation_du_verrou_des_suspensions() {
        preparation_d_un_verrou(crate::sceau::VERROU_SUSPENDUS);
    }

    /// Le début du gel doit précéder la libération du verrou. Le geste porte sur
    /// notre seul enfant. Le même appel doit ensuite le retrouver dans le suivi.
    #[cfg(target_os = "linux")]
    fn gel_avant_liberation(nom: &str) {
        let enfant = crate::essais::AuNomHorsUtf8::lancer();
        let pid = enfant.pid();
        let chemin = super::super::gestes::chemin_du_processus(pid).unwrap();
        let depart = depart_de(pid).unwrap();
        assert_eq!(lire(pid, &chemin, Some(depart)), Lu::Tourne);
        let s = Suspendu {
            chemin: chemin.clone(),
            depart: Some(depart),
            ..fictif(pid)
        };
        let verrou = verrou_avant_mesure(nom);
        let r = std::thread::scope(|portee| {
            let (gel, signal) = std::sync::mpsc::channel();
            let liberation = crate::socle::fil::dans(portee, "liberer-suivi", move || {
                signal.recv_timeout(Duration::from_secs(5)).unwrap();
                // L'essai sans attente après le geste serait insuffisant.
                std::thread::sleep(Duration::from_millis(80));
                drop(verrou);
            })
            .unwrap();
            let debut = std::time::Instant::now();
            let r = geler_et_suivre(
                s.clone(),
                Duration::from_secs(2),
                crate::modele::evenement::Source::Blocage,
                None,
                |lu| {
                    let delai = debut.elapsed();
                    assert_eq!(lu, Lu::Tourne);
                    let r = suspendre_ici(pid, &chemin, Some(depart), true);
                    let gele = lire(pid, &chemin, Some(depart));
                    gel.send(()).unwrap();
                    assert!(delai < Duration::from_secs(1), "{nom} a retardé le gel de {delai:?}");
                    assert_eq!(gele, Lu::Gele);
                    r
                },
            );
            liberation.join().unwrap();
            r
        });
        assert_eq!(r.unwrap(), Gel::Suivi);
        assert!(suspendus().contains(&s), "suivi perdu après libération de {nom}");
        let bilan = reprendre(Some(pid));
        assert!(bilan.avertissement.is_none());
        assert!(matches!(bilan.faits.as_slice(), [(_, Ok(Reprise::Faite))]));
        assert_eq!(suspendus(), Vec::<Suspendu>::new());
    }

    #[cfg(target_os = "linux")]
    fn gel_pendant_le_suivi(fini: bool) {
        use crate::socle::processus;
        let enfant = crate::essais::AuNomHorsUtf8::lancer();
        let pid = enfant.pid();
        let chemin = super::super::gestes::chemin_du_processus(pid).unwrap();
        let depart = depart_de(pid).unwrap();
        let s = Suspendu {
            chemin: chemin.clone(),
            depart: Some(depart),
            ..fictif(pid)
        };
        let verrou = verrou_de_preparation(crate::sceau::VERROU_SUSPENDUS, tenir);
        let (r, garde) = std::thread::scope(|portee| {
            let (gel, signal) = std::sync::mpsc::channel();
            let suite = crate::socle::fil::dans(portee, "suite-du-gel", move || {
                signal.recv_timeout(Duration::from_secs(5)).unwrap();
                std::thread::sleep(Duration::from_millis(80));
                let garder = if fini {
                    drop(enfant);
                    None
                } else {
                    // L'enfant est le nôtre. Son identité a été lue avant le gel.
                    assert!(processus::reprendre_si(pid, depart));
                    for _ in 0..100 {
                        if processus::est_gele(pid) == Some(false) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    assert_eq!(processus::est_gele(pid), Some(false));
                    Some(enfant)
                };
                drop(verrou);
                garder
            })
            .unwrap();
            let r = geler_et_suivre(
                s.clone(),
                Duration::from_secs(2),
                crate::modele::evenement::Source::Blocage,
                None,
                |lu| {
                    assert_eq!(lu, Lu::Tourne);
                    let r = suspendre_ici(pid, &chemin, Some(depart), true);
                    assert_eq!(lire(pid, &chemin, Some(depart)), Lu::Gele);
                    gel.send(()).unwrap();
                    r
                },
            );
            (r.unwrap(), suite.join().unwrap())
        });
        if fini {
            assert_eq!(lire(pid, &chemin, Some(depart)), Lu::Fini);
            assert!(!matches!(r, Gel::Suivi | Gel::SansSuivi { .. }), "{r:?}");
            assert!(!suspendus().contains(&s));
        } else {
            assert!(garde.is_some());
            assert_eq!(lire(pid, &chemin, Some(depart)), Lu::Gele, "{r:?}");
            assert!(crate::modele::journal::lire().evenements.iter().any(|e| {
                let message = e.resume();
                message.contains(&trf!(
                    "La seconde tentative de suspension du processus {pid} a réussi.",
                    "The second attempt to suspend process {pid} succeeded."
                )) && message.contains(tr!(
                    "Suspension confirmée à la dernière lecture.",
                    "Suspension confirmed at the last check."
                ))
            }));
            assert_eq!(r, Gel::Suivi);
            assert!(suspendus().contains(&s));
            assert!(matches!(
                reprendre(Some(pid)).faits.as_slice(),
                [(_, Ok(Reprise::Faite))]
            ));
            assert_eq!(suspendus(), Vec::<Suspendu>::new());
        }
    }

    #[cfg(target_os = "linux")]
    fn gel_en_cours_avec_verrou_tenu(nom: &str) {
        use crate::modele::evenement::Source;
        let enfant = crate::essais::AuNomHorsUtf8::lancer();
        let pid = enfant.pid();
        let chemin = super::super::gestes::chemin_du_processus(pid).unwrap();
        let verrou = verrou_avant_mesure(nom);
        let debut = std::time::Instant::now();
        let cle_essai = format!("programme:gel-en-cours-{pid}");
        let cle = Some(cle_essai.as_str());
        let mut affiche = false;
        let r = suspendre_dans(
            pid,
            &chemin,
            "essai",
            cle,
            &HashSet::new(),
            Source::Blocage,
            |message| {
                assert!(
                    debut.elapsed() < Duration::from_secs(1),
                    "le suivi retarde la première trace"
                );
                assert!(message.contains(tr!("suivi en cours", "tracking in progress")));
                assert!(
                    crate::modele::journal::lire()
                        .evenements
                        .iter()
                        .any(|e| e.cle.as_deref() == cle && e.resume().contains(message))
                );
                affiche = true;
            },
        )
        .unwrap();
        assert!(affiche);
        let delai = debut.elapsed();
        assert!(delai < Duration::from_secs(4), "{delai:?}");
        assert!(matches!(r, Gel::SansSuivi { .. }), "{r:?}");
        let journal = crate::modele::journal::lire();
        assert!(
            journal
                .evenements
                .iter()
                .any(|e| e.cle.as_deref() == cle && e.resume().contains(tr!("suivi en cours", "tracking in progress")))
        );
        assert_eq!(crate::socle::processus::est_gele(pid), Some(true));
        drop(verrou);
    }

    /// Le verrou reste pris jusqu'après Prévenir. Un refus préparé fait passer par
    /// l'étape Bloquer sans exécuter le geste. Le seul processus gelé est notre enfant.
    #[cfg(target_os = "linux")]
    fn suite_avec_verrou_tenu() {
        use super::super::{
            enchainer::{Issue, derouler},
            gestes::{Contexte, chemin_du_processus},
            menaces::{Geste, Menace},
            parametres::Categorie,
            suites::Etape,
        };
        use crate::protection::cle::soi::essais::Lance;
        use crate::protection::sources::tests::{lancer_jetable, programme_jetable, tenir_quand_lance};
        // Un programme dans /usr/bin serait sauté à juste titre par la suite automatique.
        let programme = programme_jetable(&crate::essais::temporaire(), "suite-blocage", &[]).unwrap();
        let enfant = Lance(lancer_jetable(&programme));
        let pid = enfant.0.id();
        let _tenu = tenir_quand_lance(pid, &programme).unwrap();
        let chemin = chemin_du_processus(pid).unwrap();
        // Sous unshare -rn, notre enfant appartient au compte 0 de cet espace.
        // La suite automatique doit alors le laisser tourner et donner la raison.
        let compte_systeme = crate::socle::euid() < 1000;
        let service = tr!(
            "un service du système (compte système)",
            "a system service (system account)"
        );
        assert_eq!(role(pid, &chemin).as_deref(), compte_systeme.then_some(service));
        assert!(sans_droits_de_plus(pid));
        let m = Menace {
            categorie: Categorie::Programmes,
            certaine: true,
            type_alerte: None,
            quoi: "essai".into(),
            cle: format!("programme:gel-suite-{pid}"),
            geste: Geste::Programme {
                pid: Some(pid),
                nom: "essai".into(),
                chemin: Some(chemin.into()),
                fichier: None,
                detection: "essai".into(),
            },
        };
        let ctx = Contexte {
            os: crate::machine::regles::Os::actuel(),
            intouchables: HashSet::new(),
            sessions: None,
            pare_feu: Err(Echec::refuse("essai", "inutilisé")),
            admin: false,
            interactif: false,
            mon_programme: None,
            examine: None,
        };
        let _verrou = verrou_de_preparation(crate::sceau::VERROU_SUSPENDUS, tenir);
        let debut = std::time::Instant::now();
        let mut suite_vue = false;
        let d = derouler(
            &m,
            &[Etape::Suspendre, Etape::Bloquer, Etape::Prevenir],
            &ctx,
            true,
            Err(Echec::refuse("essai", "refus préparé")),
            &mut |d| {
                let delai = debut.elapsed();
                assert!(delai < Duration::from_secs(4), "{delai:?}");
                assert!(matches!(&d.bloque,Some(Err(r)) if r.contains("refus préparé")));
                suite_vue = true;
                Issue::Fait("essai".into())
            },
        );
        assert!(suite_vue, "{:?}", d.issues);
        if compte_systeme {
            assert!(
                matches!(&d.issues[0].1, Issue::Saute(r) if r.contains(service)),
                "{:?}",
                d.issues
            );
            assert!(!d.a_reprendre);
            assert_eq!(crate::socle::processus::est_gele(pid), Some(false));
        } else {
            assert!(matches!(&d.issues[0].1, Issue::FaitAvecReserve(_)), "{:?}", d.issues);
            assert!(d.a_reprendre);
            assert_eq!(crate::socle::processus::est_gele(pid), Some(true));
        }
    }

    /// Exerce le vrai gel sur notre seul enfant, nettoyé même si une assertion échoue.
    #[cfg(target_os = "linux")]
    fn gel_sans_suivi() {
        let enfant = crate::essais::AuNomHorsUtf8::lancer();
        let pid = enfant.pid();
        let chemin = super::super::gestes::chemin_du_processus(pid).unwrap();
        assert!(sans_droits_de_plus(pid));
        let geler = |proteges: &HashSet<u32>| {
            suspendre_dans(
                pid,
                &chemin,
                "essai",
                None,
                proteges,
                crate::modele::evenement::Source::Utilisateur,
                |_| {},
            )
        };
        assert!(geler(&HashSet::from([pid])).is_err());
        assert_eq!(crate::socle::processus::est_gele(pid), Some(false));
        let Gel::SansSuivi { message, .. } = geler(&HashSet::new()).unwrap() else {
            panic!("suivi annoncé à tort")
        };
        assert_eq!(crate::socle::processus::est_gele(pid), Some(true), "{message}");
        assert!(
            message.contains(tr!("suspendu", "suspended"))
                && message.contains(&trf!(
                    "vanguard blocage reprendre {pid}",
                    "vanguard blocking resume {pid}"
                )),
            "{message}"
        );
        let r = reprendre_dans(Some(pid), Duration::ZERO);
        assert!(r.avertissement.is_some() && r.faits.is_empty(), "reprise sans suivi");
        assert_eq!(crate::socle::processus::est_gele(pid), Some(true));
    }

    /// La liste se relit telle qu'écrite (dossier jetable des essais) ; un même numéro remplace l'ancien. Changée hors
    /// de Vanguard : elle ne compte plus, c'est dit (avec ses numéros), reprendre tout ne reprend rien sur sa foi et la
    /// remet à neuf, et retenir repart d'une liste neuve. Un seul essai : la liste est un fichier partagé.
    #[test]
    fn liste_relue() {
        let s = |pid, quoi: &str| Suspendu {
            pid,
            depart: Some(7),
            chemin: "/tmp/x".into(),
            quoi: quoi.into(),
            le: "2026-11-07 10:00".into(),
        };
        let verrou = tenir(crate::socle::ATTENTE_ECRITURE).unwrap();
        assert_eq!(
            crate::socle::Verrou::prendre(
                &crate::socle::dossier_local(),
                crate::sceau::VERROU_SUSPENDUS,
                false,
                std::time::Duration::ZERO,
            )
            .err(),
            Some(crate::socle::SansVerrou::Occupe),
            "deux écritures de la liste en même temps"
        );
        #[cfg(target_os = "linux")]
        gel_sans_suivi();
        drop(verrou);
        #[cfg(target_os = "linux")]
        {
            let fichier = crate::socle::dossier_local().join(crate::sceau::SUSPENDUS);
            std::fs::create_dir(&fichier).unwrap();
            assert_eq!(lisible(), Err(illisible()));
            gel_sans_suivi();
            std::fs::remove_dir(&fichier).unwrap();
        }
        let retenir = |s| {
            suspendre_avec(
                s,
                ATTENTE_SUIVI,
                std::time::Instant::now,
                || Ok(Some(7)),
                |s| terminer_suivi(s, pour_suspension(), enregistrer, |_| Ok(Relecture::Complete)),
            )
        };
        retenir(s(4242, "a")).unwrap();
        retenir(s(4243, "b")).unwrap();
        retenir(s(4242, "c")).unwrap();
        let l = suspendus();
        assert!(l.contains(&s(4243, "b")) && l.contains(&s(4242, "c")));
        assert!(!l.contains(&s(4242, "a")));
        assert!(lisible().is_ok());

        let fichier = crate::socle::dossier_local().join(crate::sceau::SUSPENDUS);
        let changee = Liste {
            suspendus: vec![s(4244, "d")],
            ..Liste::default()
        };
        std::fs::write(&fichier, serde_json::to_string(&changee).unwrap()).unwrap();
        assert!(lisible().is_err());
        let r = reprendre(None);
        let (raison, nommes) = r.liste_refusee.expect("la liste changée est dite");
        assert_eq!(raison, falsifiee());
        assert_eq!(nommes, "4244");
        assert!(r.faits.is_empty(), "rien n'est repris sur la foi d'une liste changée");
        assert!(lisible().is_ok() && suspendus().is_empty(), "remise à neuf");

        // Un PID donné à la main, la liste changée : relu en direct, jamais le chemin de la liste ; ce processus-ci
        // tourne, rien n'est repris ni confié à l'assistant élevé.
        let moi = std::process::id();
        let forgee = Liste {
            suspendus: vec![s(moi, "f")],
            ..Liste::default()
        };
        std::fs::write(&fichier, serde_json::to_string(&forgee).unwrap()).unwrap();
        let r = reprendre(Some(moi));
        assert!(r.liste_refusee.is_some());
        assert_eq!(r.faits.len(), 1);
        let (lu, fait) = r.faits.first().unwrap();
        assert_ne!(lu.chemin, "/tmp/x", "le chemin de la liste changée n'est pas cru");
        assert!(matches!(fait, Ok(Reprise::DejaRepris)), "{:?}", fait.as_ref().err());

        std::fs::write(&fichier, serde_json::to_string(&changee).unwrap()).unwrap();
        assert!(
            verifier(&tenir(crate::socle::ATTENTE_ECRITURE).unwrap()).is_err(),
            "le bilan dit la liste changée"
        );
        retenir(s(4245, "e")).unwrap();
        assert_eq!(suspendus(), vec![s(4245, "e")]);
        retenir(s(4245, "e")).unwrap();
        enregistrer(&Liste::default()).unwrap();
        #[cfg(target_os = "linux")]
        {
            gel_avant_liberation(crate::sceau::VERROU_SUSPENDUS);
            gel_avant_liberation("sceaux.verrou");
            suite_avec_verrou_tenu();
            gel_trace_provisoire();
            gel_pendant_le_suivi(false);
            gel_pendant_le_suivi(true);
            gel_en_cours_avec_verrou_tenu(crate::sceau::VERROU_SUSPENDUS);
            gel_en_cours_avec_verrou_tenu("sceaux.verrou");
        }
    }

    /// Une 65e suspension reste possible sans écraser une autre entrée. Un même numéro
    /// remplace toujours l'ancien, y compris une demande en attente.
    #[test]
    fn liste_pleine() {
        let s = |pid| Suspendu {
            pid,
            depart: None,
            chemin: "/tmp/x".into(),
            quoi: String::new(),
            le: String::new(),
        };
        let mut l = Liste::default();
        for pid in 1..=63u32 {
            l.suspendus.push(s(pid));
        }
        assert!(!pleine(&l, 1000));
        l.suspendus.push(s(64));
        assert!(pleine(&l, 1000));
        assert!(!pleine(&l, 64));
        l.en_attente.push(l.suspendus.pop().unwrap());
        assert!(pleine(&l, 1000));
        assert!(!pleine(&l, 64));
        let mut gele = false;
        let r = suspendre_avec(
            fictif(1000),
            ATTENTE_SUIVI,
            std::time::Instant::now,
            || {
                gele = true;
                Ok(Some(7))
            },
            |s| terminer_suivi(s, Ok(l), |_| panic!("liste pleine"), |_| Ok(Relecture::Complete)),
        );
        assert!(gele, "une liste pleine ne doit pas interdire le gel");
        assert!(
            matches!(r, Ok(Gel::SansSuivi{message: ref m,..}) if m.contains(tr!("liste pleine","list full")) && m.contains("1000")),
            "{r:?}"
        );
    }

    /// Après Suspendre puis Bloquer : seule l'entrée du processus arrêté (relu fini) est oubliée ; un processus
    /// encore là, ou un autre sur ce numéro, reste, comme les autres entrées.
    #[test]
    fn oubli_du_processus_arrete() {
        let s = |pid| Suspendu {
            pid,
            depart: Some(7),
            chemin: "/home/alice/.local/bin/x".into(),
            quoi: String::new(),
            le: String::new(),
        };
        let mut l = Liste {
            suspendus: vec![s(10), s(11)],
            ..Liste::default()
        };
        assert!(!retirer_fini(&mut l, 10, |_| Lu::Gele));
        assert!(!retirer_fini(&mut l, 10, |_| Lu::Autre));
        assert_eq!(l.suspendus.len(), 2);
        assert!(retirer_fini(&mut l, 10, |_| Lu::Fini));
        assert_eq!(l.suspendus, vec![s(11)]);
        assert!(!retirer_fini(&mut l, 99, |_| Lu::Fini));
        assert_eq!(l.suspendus, vec![s(11)]);
    }

    /// Une suspension faite par une suite toute seule est notée sous la protection active, jamais « demandée par la
    /// personne » ; celle d'un menu, sous la personne.
    #[test]
    fn suspension_notee_avec_sa_source() {
        use crate::modele::evenement::{Genre, Source};
        let o = Ordre::SuspendreProcessus {
            pid: 4242,
            chemin: "/home/alice/.local/bin/x".into(),
            depart: None,
        };
        let e = evenement(Source::Blocage, &o, true, Some("fichier:/home/alice/.local/bin/x"));
        assert!(matches!(e.source, Source::Blocage));
        let e = evenement(Source::Utilisateur, &o, true, None);
        assert!(matches!(e.source, Source::Utilisateur));
        let gel = Ok(Gel::SansSuivi {
            message: "detail-fictif-hors-journal".into(),
            reserve: None,
        });
        let e = evenement_du_gel(Source::Blocage, &o, &gel, Some("cle-essai"));
        assert!(matches!(e.source, Source::Blocage));
        assert_eq!(e.cle.as_deref(), Some("cle-essai"));
        assert!(e.resume().contains(tr!("suivi non enregistré", "tracking not saved")));
        assert!(!e.resume().contains("detail-fictif-hors-journal"));
        assert!(!e.resume().contains(tr!("non relu", "could not be read")));
        assert!(matches!(e.quoi, Genre::Action{reussi:true,commandes,..} if commandes == [o.ligne()]));
        let e = evenement_du_gel(Source::Utilisateur, &o, &Err(refuse_par_le_systeme(4242)), None);
        assert!(matches!(e.quoi, Genre::Action { reussi: false, .. }));
        for etat in [Gel::NonConfirme("incertain".into()), Gel::Fini("terminé".into())] {
            let e = evenement_du_gel(Source::Blocage, &o, &Ok(etat), Some("cle-essai"));
            assert!(matches!(e.quoi,Genre::Action{reussi:false,commandes,..} if commandes==[o.ligne()]));
            assert_eq!(e.cle.as_deref(), Some("cle-essai"));
        }
        let e = evenement_du_gel(Source::Utilisateur, &o, &Ok(Gel::Suivi), None);
        assert_eq!(e.resume(), o.texte());
    }

    /// Windows, sans le droit de suspendre : un autre programme, une autre heure de création ou un autre nom dans la
    /// liste des processus disent que le processus suspendu n'est plus là ; le même, ou rien de lisible : illisible.
    #[test]
    fn sans_droit_relu_au_mieux() {
        let a = r"C:\Program Files\Outil\outil.EXE";
        assert_eq!(
            sans_droit_de_suspendre(a, Some(5), Some(r"c:\program files\outil\outil.exe"), Some(5), None),
            Lu::Illisible
        );
        assert_eq!(
            sans_droit_de_suspendre(a, Some(5), Some(r"C:\Windows\System32\svchost.exe"), Some(5), None),
            Lu::Autre
        );
        assert_eq!(sans_droit_de_suspendre(a, Some(5), Some(a), Some(6), None), Lu::Autre);
        assert_eq!(sans_droit_de_suspendre(a, None, Some(a), Some(6), None), Lu::Illisible);
        assert_eq!(
            sans_droit_de_suspendre(a, Some(5), None, None, Some("svchost")),
            Lu::Autre
        );
        assert_eq!(
            sans_droit_de_suspendre(a, Some(5), None, None, Some("OUTIL")),
            Lu::Illisible
        );
        assert_eq!(
            sans_droit_de_suspendre(a, Some(5), None, Some(6), Some("outil")),
            Lu::Autre
        );
        assert_eq!(sans_droit_de_suspendre(a, Some(5), None, None, None), Lu::Illisible);
        assert_eq!(
            sans_droit_de_suspendre("/usr/bin/sleep", None, None, None, Some("sleep")),
            Lu::Illisible
        );
        assert_eq!(sans_droit_de_suspendre("", None, None, None, Some("outil")), Lu::Autre);
    }

    /// Un enfant jetable (`sleep`) suspendu sans course : un autre programme attendu ne le touche pas ; le bon le
    /// gèle ; la reprise par un programme faux ne fait rien, la bonne le reprend. `lire` suit chaque état.
    #[cfg(target_os = "linux")]
    #[test]
    fn suspension_d_un_enfant() {
        use crate::socle::processus::est_gele;
        let Ok(mut enfant) = std::process::Command::new("sleep").arg("30").spawn() else {
            return crate::essais::saute("sleep ne se lance pas");
        };
        let pid = enfant.id();
        let moi = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let mut programme = None;
        for _ in 0..500 {
            match super::super::gestes::chemin_du_processus(pid) {
                Some(p) if p != moi => {
                    programme = Some(p);
                    break;
                }
                _ => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        let Some(programme) = programme else {
            let _ = enfant.kill();
            return crate::essais::saute("l'enfant ne passe pas à sleep");
        };
        let autre = suspendre_ici(pid, "/autre/programme", None, true);
        let libre = est_gele(pid);
        let lu_libre = lire(pid, &programme, None);
        let mauvais_depart = suspendre_ici(pid, &programme, Some(1), true);
        let bon = suspendre_ici(pid, &programme, None, true);
        let d = bon.as_ref().ok().copied().flatten();
        let gele = est_gele(pid);
        let lu_gele = lire(pid, &programme, d);
        let lu_autre = lire(pid, "/autre/programme", d);
        let lu_autre_depart = lire(pid, &programme, d.map(|d| d.wrapping_add(1)));
        let reprise_fausse = reprendre_ici(pid, "/autre/programme", None);
        let toujours = est_gele(pid);
        let reprise = reprendre_ici(pid, &programme, d);
        let mut repris = est_gele(pid);
        for _ in 0..200 {
            if repris != Some(true) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            repris = est_gele(pid);
        }
        let _ = enfant.kill();
        let _ = enfant.wait();
        assert!(autre.is_err());
        assert_eq!(libre, Some(false));
        assert_eq!(lu_libre, Lu::Tourne);
        assert!(mauvais_depart.is_err());
        assert!(bon.as_ref().is_ok_and(Option::is_some), "{bon:?}");
        assert_eq!(gele, Some(true));
        assert_eq!(lu_gele, Lu::Gele);
        assert_eq!(lu_autre, Lu::Autre);
        assert_eq!(lu_autre_depart, Lu::Autre);
        assert!(reprise_fausse.is_err());
        assert_eq!(toujours, Some(true));
        assert!(reprise.is_ok(), "{reprise:?}");
        assert_eq!(repris, Some(false));
        assert!(
            suspendre_ici(pid, &programme, None, true).is_err(),
            "fini : rien à suspendre"
        );
        assert_eq!(lire(pid, &programme, d), Lu::Fini);
    }
}
