//! La réponse à un rançongiciel quasi certain (Linux) : geler toute la lignée AVANT tout, pour arrêter le chiffrement
//! en quelques millisecondes et figer les traces (P3), puis laisser le blocage relever la preuve, arrêter et mettre en
//! quarantaine, sous ses garde-fous. Rien n'est effacé par le gel ; « Reprendre » l'annule. Si un garde-fou refuse
//! l'arrêt, le programme RESTE gelé et on le dit : jamais laissé gelé en silence.
//!
//! Dite comme une suite de gestes (`blocage::suites`), c'est la suite par défaut du rançongiciel : suspendre (ici,
//! toute la lignée ; ses envois s'arrêtent avec elle), couper ses connexions (l'arrêt les ferme), relever la preuve
//! (le blocage la relève avant l'arrêt), arrêter et mettre en quarantaine, puis prévenir (l'alerte du veilleur). Le
//! veilleur la fait toujours ainsi, tout seul : une suite réglée dans blocage.json ne sert que lorsqu'on répond à son
//! alerte, et son geste Suspendre ne gèle alors que le processus désigné, pas sa lignée.

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::modele::Echec;
use crate::protection::blocage;
use crate::socle::processus;
use crate::{tr, trf};

/// Le programme à geler et arrêter.
#[derive(Debug, Clone)]
pub(crate) struct Cible {
    /// La racine de la lignée (le processus à arrêter en premier).
    pub racine: u32,
    pub nom: String,
    pub chemin: Option<PathBuf>,
    /// Ce qui serait mis en quarantaine (le blocage n'y met jamais un interpréteur : seulement son script).
    pub fichier: Option<PathBuf>,
    /// Ce qui l'a désigné, gardé avec le fichier en quarantaine.
    pub detection: String,
    /// La clé stable « `rancongiciel:<chemin>` », qui relie l'alerte, la preuve et le geste.
    pub cle: String,
    /// Le départ de la racine (`processus::debut`), quand celui qui l'a désignée l'a lu avec ce qu'il a jugé (le
    /// veilleur, au lancement) : la racine n'est alors gelée que par un pidfd si elle est encore ce processus-là, et
    /// n'est arrêtée que si son départ n'a pas changé. Un numéro repris entre le jugement et l'arrêt ne fait jamais
    /// geler ni arrêter un autre programme. `None` : la racine se juge maintenant (le rançongiciel, attribué à
    /// l'instant).
    pub debut: Option<u64>,
    /// L'inode lancé (périphérique, numéro), tenu par qui l'a jugé, avec `debut` : le programme à arrêter se
    /// reconnaît à lui, plus à son chemin. Le chemin est relu juste avant l'arrêt et le fichier n'est mis en
    /// quarantaine que s'il y désigne encore cet inode (`chemin` et `fichier` ne servent alors plus) : un programme
    /// qui renomme son fichier n'échappe pas à l'arrêt, et un fichier mis à sa place n'est jamais isolé.
    pub inode: Option<(u64, u64)>,
}

/// Ce qu'a donné la réponse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Issue {
    /// Gelé, arrêté et mis en quarantaine : la phrase de ce qui a été fait.
    Arrete(String),
    /// Gelé, mais pas arrêté (un garde-fou a refusé) : la raison, et les pid restés gelés.
    Gele { raison: String, geles: Vec<u32> },
    /// Rien n'a pu être gelé (la racine est intouchable) : la raison. Alerte seulement.
    Refuse(String),
}

/// Un membre de la lignée, tel que l'appelant le relit (pid, nom, chemin).
pub(crate) type Membre = (u32, String, Option<PathBuf>);

/// Essais d'arrêt au plus quand le fichier lancé change encore de nom entre la relecture de son chemin et l'arrêt
/// (un processus hors de la lignée gelée le renomme) ; au-delà, il est arrêté par son pidfd, sans quarantaine.
const ESSAIS_RENOMME: usize = 3;

/// Nombre de passes de gel au plus : un `fork` entre la liste et le signal échappe au gel, donc on répète liste + gel
/// jusqu'à deux passes sans nouveau membre, sans dépasser cinq.
const PASSES_MAX: usize = 5;

/// Gèle la lignée puis arrête et met en quarantaine le programme. `lignee()` relit la lignée à geler (appelée à chaque
/// passe : elle rattrape un `fork` arrivé entre-temps). La racine est gelée en premier pour couper le chiffrement tout
/// de suite.
pub(crate) fn geler_et_arreter(cible: &Cible, lignee: impl Fn() -> Vec<Membre>) -> Issue {
    repondre(cible, lignee, None).0
}

/// Ce qu'a donné l'isolement de l'ordinateur pendant la réponse à un rançongiciel (défense R5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Isolement {
    /// Pas demandé : pas d'accord, ou la protection active n'agit pas seule (jamais sans elle), ou rien n'a été gelé.
    NonDemande,
    /// Isolé : la précision de l'élevé (les sessions et serveurs gardés).
    Fait(String),
    /// Demandé, pas fait : pourquoi (session à distance pas reconnue, droits refusés, service sans élévation).
    PasFait(String),
    /// Demandé, sans réponse au bout du délai : la fenêtre de mot de passe attend peut-être encore.
    EnAttente,
}

impl Isolement {
    /// La phrase à ajouter à l'alerte, s'il y a quelque chose à dire.
    pub(crate) fn phrase(&self) -> Option<String> {
        match self {
            Isolement::NonDemande => None,
            Isolement::Fait(p) if p.is_empty() => Some(
                tr!(
                    "L'ordinateur est isolé du réseau, sans les serveurs de Vanguard : Vanguard ne se met plus à jour jusqu'à la levée ; « vanguard blocage annuler » le lève.",
                    "The computer is isolated from the network, without Vanguard's servers: Vanguard no longer updates itself until it is lifted; “vanguard blocking undo” lifts it."
                )
                .to_string(),
            ),
            Isolement::Fait(p) => Some(trf!(
                "L'ordinateur est isolé du réseau ({p}), sans les serveurs de Vanguard : Vanguard ne se met plus à jour jusqu'à la levée ; « vanguard blocage annuler » le lève.",
                "The computer is isolated from the network ({p}), without Vanguard's servers: Vanguard no longer updates itself until it is lifted; “vanguard blocking undo” lifts it."
            )),
            Isolement::PasFait(raison) => Some(trf!(
                "L'ordinateur n'est pas isolé du réseau : {raison}.",
                "The computer is not isolated from the network: {raison}."
            )),
            Isolement::EnAttente => Some(
                tr!(
                    "L'isolement du réseau est demandé, sans réponse pour l'instant (la fenêtre de mot de passe attend peut-être).",
                    "Network isolation was requested, with no answer yet (the password window may be waiting)."
                )
                .to_string(),
            ),
        }
    }
}

/// Le temps laissé à l'élévation de l'isolement (la fenêtre de mot de passe) après l'arrêt : au-delà, l'alerte part
/// sans attendre, et dit que l'isolement est demandé.
const ATTENTE_ISOLEMENT: std::time::Duration = std::time::Duration::from_secs(90);

/// Pur : l'isolement est-il demandé ? Seulement avec la protection active qui agit seule (`arret_automatique_
/// programmes_permis`) ET l'accord noté, jamais douteux (P1). Jamais sans protection active.
pub(crate) fn isolement_demande(protection_auto: bool, accord: &crate::voulues::Souvenir) -> bool {
    protection_auto && matches!(accord, crate::voulues::Souvenir::Voulue(_))
}

/// L'isolement est-il demandé maintenant (protection active qui agit seule et accord noté) ?
#[cfg(target_os = "linux")]
fn isolement_voulu() -> bool {
    isolement_demande(
        blocage::arret_automatique_programmes_permis(),
        &crate::voulues::souvenir(crate::voulues::Defense::IsolementRancon),
    )
}

/// Comme `geler_et_arreter`, pour un rançongiciel quasi certain dont la lignée est déjà gelée (`geler_lignee`) : après
/// le gel et avant l'arrêt, l'ordinateur est isolé du réseau si la protection active agit seule et que la personne
/// l'a accepté (défense R5, P1). L'isolement court pendant l'arrêt (sa fenêtre de mot de passe ne le retarde pas) ; son
/// issue est attendue au plus `ATTENTE_ISOLEMENT`.
#[cfg(target_os = "linux")]
pub(crate) fn isoler_et_arreter(cible: &Cible, gel: Gel) -> (Issue, Isolement) {
    if !isolement_voulu() {
        return (arreter_gel(cible, gel, None).0, Isolement::NonDemande);
    }
    let cle = cible.cle.clone();
    let isoler = move || crate::protection::isolement::isoler_sans_question(Some(&cle));
    let (issue, rx) = arreter_gel(cible, gel, Some(Box::new(isoler)));
    let isolement = rx.map_or(Isolement::NonDemande, |rx| issue_isolement(&rx, ATTENTE_ISOLEMENT));
    (issue, isolement)
}

/// L'isolement à lancer après le gel : `Ok` la précision, `Err` la raison.
type Isoler = Box<dyn FnOnce() -> Result<String, Echec> + Send + 'static>;

/// Lance `isoler` dans son propre fil : l'arrêt n'attend pas la fenêtre de mot de passe.
fn lancer_isolement(isoler: Isoler) -> std::sync::mpsc::Receiver<Result<String, Echec>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let lance = std::thread::Builder::new().name("isolement".into()).spawn(move || {
        let _ = tx.send(isoler());
    });
    if let Err(e) = lance {
        // Le fil n'a pas pu naître : l'émetteur est parti avec la fermeture, la réception dit « pas fait ».
        Echec::echoue("blocage/pare-feu", e.to_string()).journaliser();
    }
    rx
}

/// L'issue de l'isolement, attendue au plus `attente`.
fn issue_isolement(rx: &std::sync::mpsc::Receiver<Result<String, Echec>>, attente: std::time::Duration) -> Isolement {
    match rx.recv_timeout(attente) {
        Ok(Ok(p)) => Isolement::Fait(p),
        Ok(Err(raison)) => Isolement::PasFait(raison.to_string()),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Isolement::EnAttente,
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Isolement::PasFait(
            tr!(
                "l'isolement n'a pas pu être lancé",
                "the isolation could not be started"
            )
            .to_string(),
        ),
    }
}

/// La réponse : gel, puis (si `isoler`) l'isolement lancé, puis l'arrêt. Rien n'est isolé si rien n'a été gelé.
fn repondre(cible: &Cible, lignee: impl Fn() -> Vec<Membre>, isoler: Option<Isoler>) -> (Issue, Isolement) {
    let (issue, rx) = geler_puis_arreter(cible, lignee, isoler);
    let isolement = rx.map_or(Isolement::NonDemande, |rx| issue_isolement(&rx, ATTENTE_ISOLEMENT));
    (issue, isolement)
}

type AttenteIsolement = std::sync::mpsc::Receiver<Result<String, Echec>>;

/// Le gel, l'isolement lancé (si `isoler`), puis l'arrêt : l'issue, et de quoi attendre l'isolement s'il a été lancé.
fn geler_puis_arreter(
    cible: &Cible,
    lignee: impl Fn() -> Vec<Membre>,
    isoler: Option<Isoler>,
) -> (Issue, Option<AttenteIsolement>) {
    match geler_lignee(cible, lignee) {
        Ok(gel) => arreter_gel(cible, gel, isoler),
        Err(raison) => (Issue::Refuse(raison.into()), None),
    }
}

/// Une lignée gelée par `geler_lignee`, pas encore arrêtée : `arreter_gel` la poursuit, `Gel::reprendre` la défait.
pub(crate) struct Gel {
    /// Les intouchables lus au gel (Vanguard, ce qu'il a lancé, ce qui le fait tourner).
    intouchables: HashSet<u32>,
    /// Chaque membre gelé, avec son départ lu une fois gelé.
    geles: HashMap<u32, Option<u64>>,
    /// Ceux qui étaient déjà gelés avant ce gel (Ctrl-Z, un autre programme) : `reprendre` ne les relance pas.
    #[cfg_attr(
        not(target_os = "linux"),
        expect(dead_code, reason = "lu par `reprendre`, du veilleur (Linux)")
    )]
    deja: HashSet<u32>,
}

impl Gel {
    /// Défait ce gel (un choix « normal » vu après lui) : `reprendre_geles`. Rend les membres qui n'ont pas pu être
    /// repris.
    #[cfg(target_os = "linux")]
    pub(crate) fn reprendre(self) -> Vec<u32> {
        reprendre_geles(self.geles, &self.deja)
    }

    /// Les numéros gelés (ceux qui l'étaient déjà compris) : chacun doit être encore là quand la lignée est jugée
    /// (`veilleur::lignee_normale`), un membre gelé qui disparaît pendant le gel a été tué par un tiers.
    pub(crate) fn pids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.geles.keys().copied().collect();
        v.sort_unstable();
        v
    }
}

/// SIGCONT à chaque membre de `geles` qu'un gel a gelé, s'il est encore le même processus (son départ, par un
/// pidfd) ; jamais à ce qui était gelé avant lui (`deja` : Ctrl-Z, un autre programme). Sans regarder s'il paraît
/// gelé : un SIGSTOP reçu pendant un appel qui ne s'interrompt pas (état « D ») attend encore, et sans SIGCONT il le
/// figerait pour de bon au retour de l'appel ; un SIGCONT à un processus qui tourne ne change rien. Rend les membres
/// qui n'ont pas pu être repris (départ non lu au gel, ou signal refusé alors qu'il est encore là) ; un membre parti
/// depuis n'y est pas.
#[cfg(target_os = "linux")]
fn reprendre_geles(geles: HashMap<u32, Option<u64>>, deja: &HashSet<u32>) -> Vec<u32> {
    let mut non_repris: Vec<u32> = geles
        .into_iter()
        .filter(|(pid, _)| !deja.contains(pid))
        .filter(|&(pid, debut)| match debut {
            Some(debut) => !processus::reprendre_si(pid, debut) && processus::debut(pid) == Some(debut),
            None => processus::debut(pid).is_some(),
        })
        .map(|(pid, _)| pid)
        .collect();
    non_repris.sort_unstable();
    non_repris
}

/// L'arrêt refusé (`raison`) après un gel : la lignée reprise (`reprendre_geles`). Tout repris : `Issue::Refuse`.
/// Sinon `Issue::Gele` avec les membres restés gelés, pour qu'ils soient dits et que « vanguard veilleur
/// rancongiciel off » les reprenne : jamais gelé en silence.
#[cfg(target_os = "linux")]
fn refuser_et_reprendre(raison: String, geles: HashMap<u32, Option<u64>>, deja: &HashSet<u32>) -> Issue {
    let non_repris = reprendre_geles(geles, deja);
    if non_repris.is_empty() {
        return Issue::Refuse(raison);
    }
    let pids = non_repris.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    Issue::Gele {
        raison: trf!(
            "{raison} ; mais pas reprise en entier : {pids} restent peut-être gelés",
            "{raison}; but not fully resumed: {pids} may still be frozen"
        ),
        geles: non_repris,
    }
}

/// Un refus de suspension de la racine arrête la réponse avant toute action sur la lignée.
fn geler_racine_puis_lignee(
    cible: &Cible,
    geler: impl FnOnce(u32) -> bool,
    geler_si: impl FnOnce(u32, u64) -> bool,
    lignee: impl FnOnce() -> Gel,
) -> Result<Gel, Echec> {
    let accepte = match cible.debut {
        Some(debut) => geler_si(cible.racine, debut),
        None => geler(cible.racine),
    };
    if !accepte {
        return Err(Echec::echoue(
            "blocage/preparer",
            tr!(
                "le système n'a pas confirmé la suspension du programme",
                "the system did not confirm that the program was suspended"
            ),
        ));
    }
    Ok(lignee())
}

fn hors_session(pid: u32, racine: u32, sessions: Option<&blocage::gardes::Sessions>) -> bool {
    blocage::gardes::lignee_de_session_sous(pid, racine, sessions).is_none()
}

/// Gèle la lignée de `cible` (la racine d'abord, puis `lignee()` relue à chaque passe), sans rien arrêter : la clé du
/// choix « normal » se calcule ensuite, lignée figée (`veilleur::repondre_quasi_certain`). `Err` : rien n'est gelé,
/// pourquoi.
pub(crate) fn geler_lignee(cible: &Cible, lignee: impl Fn() -> Vec<Membre>) -> Result<Gel, Echec> {
    // Les mêmes intouchables que le blocage (Vanguard, ce qu'il a lancé, ce qui le fait tourner) : un ensemble vide
    // laissait geler puis tuer le terminal ou la session d'où Vanguard tourne, s'ils tombaient dans la lignée.
    let Some((_, intouchables)) = crate::machine::chasse::en_marche() else {
        return Err(Echec::refuse(
            "blocage/preparer",
            tr!(
                "la liste des programmes en marche ne se lit pas : rien n'est gelé à l'aveugle",
                "the list of running programs cannot be read: nothing is frozen blindly"
            ),
        ));
    };
    let chemin_racine = cible.chemin.as_ref().map(|c| c.to_string_lossy().into_owned());
    // La racine doit pouvoir être gelée : sinon rien (alerte seulement).
    if let Some(raison) = blocage::processus_gelable(cible.racine, &cible.nom, chemin_racine.as_deref(), &intouchables)
    {
        return Err(Echec::refuse("blocage/preparer", raison));
    }

    let mut deja: HashSet<u32> = HashSet::new();
    if processus::est_gele(cible.racine) == Some(true) {
        deja.insert(cible.racine);
    }
    geler_racine_puis_lignee(cible, processus::geler, processus::geler_si, || {
        completer_gel(cible, lignee, intouchables, deja)
    })
}

fn completer_gel(
    cible: &Cible,
    lignee: impl Fn() -> Vec<Membre>,
    intouchables: HashSet<u32>,
    mut deja: HashSet<u32>,
) -> Gel {
    // Chaque membre gelé avec son départ, lu une fois gelé : regelé ou tué plus tard par un pidfd seulement s'il est
    // encore ce processus-là (un numéro libéré puis repris, même gelé par Ctrl-Z, n'est jamais touché).
    let mut geles: HashMap<u32, Option<u64>> = HashMap::new();
    geles.insert(cible.racine, processus::debut(cible.racine));

    // Un membre pris dans la lignée (le même groupe de processus) sans descendre de la racine, sous un hôte de session
    // à distance (SSH, xrdp), n'est ni gelé ni tué : ce serait figer ou couper cette session (défense D6a, relecture).
    // Lu jusqu'à la racine seulement : ce qu'elle a lancé est à elle, et elle passe elle-même par le blocage.
    let sessions = blocage::gardes::sessions_a_distance();

    // Passes : liste + gel, jusqu'à deux passes de suite sans nouveau membre (au plus cinq).
    let mut sans_nouveau = 0usize;
    for _ in 0..PASSES_MAX {
        let mut nouveau = false;
        for (pid, nom, chemin) in lignee() {
            if geles.contains_key(&pid) {
                continue;
            }
            let c = chemin.as_ref().map(|c| c.to_string_lossy().into_owned());
            // Un zombie (fini, pas encore récolté) n'exécute plus rien : pas gelé. Gelé, il passerait pour un membre
            // disparu pendant le gel, et la lignée ne serait jamais normale (`veilleur::lignee_normale`).
            if blocage::processus_gelable(pid, &nom, c.as_deref(), &intouchables).is_none()
                && hors_session(pid, cible.racine, sessions.as_ref())
                && !processus::est_zombie(pid)
            {
                if processus::est_gele(pid) == Some(true) {
                    deja.insert(pid);
                }
                if !processus::geler(pid) {
                    continue;
                }
                geles.insert(pid, processus::debut(pid));
                nouveau = true;
            }
        }
        sans_nouveau = if nouveau { 0 } else { sans_nouveau.saturating_add(1) };
        if sans_nouveau >= 2 {
            break;
        }
    }

    Gel {
        intouchables,
        geles,
        deja,
    }
}

/// La suite d'un gel (`geler_lignee`) : regel de ce qu'un tiers a repris, l'isolement lancé (si `isoler`), puis l'arrêt
/// et la quarantaine de la racine ; l'issue, et de quoi attendre l'isolement s'il a été lancé.
fn arreter_gel(cible: &Cible, gel: Gel, isoler: Option<Isoler>) -> (Issue, Option<AttenteIsolement>) {
    apres_les_gardes(
        verifier_gel(cible, gel),
        || isoler.map(lancer_isolement),
        |gel| arreter_lignee(cible, gel),
    )
}

/// Le veilleur a pu relire le choix « normal » entre le gel et l'arrêt. Recontrôler la racine avant l'isolement.
fn verifier_gel(cible: &Cible, gel: Gel) -> Result<Gel, Issue> {
    // Un tiers a pu envoyer SIGCONT : regeler ce qui n'est plus « T », s'il est encore ce processus-là.
    for (&pid, &debut) in &gel.geles {
        if processus::est_gele(pid) == Some(false)
            && let Some(debut) = debut
        {
            processus::geler_si(pid, debut);
        }
    }

    // Gelée, la racine ne peut plus finir d'elle-même ; son départ relu juste avant l'arrêt dit qu'elle est encore
    // celle qui a été jugée (un tiers a pu la tuer pendant les passes, et son numéro être repris).
    #[cfg(target_os = "linux")]
    if let Some(debut) = cible.debut
        && processus::debut(cible.racine) != Some(debut)
    {
        // La racine n'est plus celle qui a été jugée : sous son numéro tourne un autre processus, jamais signalé.
        let mut reste = gel.geles;
        reste.remove(&cible.racine);
        let raison = tr!(
            "le processus jugé n'est plus là (son numéro repris par un autre) : rien n'est arrêté, sa lignée est reprise",
            "the judged process is gone (its number reused by another): nothing is stopped, its lineage is resumed"
        );
        return Err(refuser_et_reprendre(raison.to_string(), reste, &gel.deja));
    }

    Ok(gel)
}

fn apres_les_gardes(
    controle: Result<Gel, Issue>,
    isoler: impl FnOnce() -> Option<AttenteIsolement>,
    arreter: impl FnOnce(Gel) -> Issue,
) -> (Issue, Option<AttenteIsolement>) {
    let gel = match controle {
        Ok(gel) => gel,
        Err(issue) => return (issue, None),
    };
    // Défense R5 : la lignée gelée et encore celle qui a été jugée, l'ordinateur est isolé du réseau AVANT l'arrêt
    // (il coupe l'exfiltration et la propagation pendant l'arrêt), dans son propre fil : sa fenêtre de mot de passe
    // ne retarde pas l'arrêt. Seulement si l'appelant l'a demandé (protection active + accord, `isolement_demande`).
    let isolement = isoler();
    (arreter(gel), isolement)
}

fn arreter_lignee(cible: &Cible, gel: Gel) -> Issue {
    let Gel {
        intouchables,
        geles,
        deja,
    } = gel;

    // Arrêt + quarantaine de la racine, sous les garde-fous du blocage (preuve relevée avant).
    let fait = match (cible.debut, cible.inode) {
        (Some(debut), Some(inode)) => arreter_tenu(cible, &intouchables, debut, inode),
        _ => blocage::arreter_programme_automatique(
            &intouchables,
            cible.racine,
            &cible.nom,
            cible.chemin.clone(),
            cible.fichier.clone(),
            &cible.detection,
            &cible.cle,
        )
        .map_err(|e| Fin::Garde(String::from(e))),
    };
    match fait {
        Ok(quoi) => {
            // La racine arrêtée, tuer le reste de la lignée gelée (le chiffrement était déjà figé).
            // Seulement ce qui est encore gelé, et encore le processus gelé (son départ) : un numéro libéré
            // entre-temps a pu être repris par un autre programme, qui n'a pas à être tué (comme « Reprendre » ne
            // dégèle que ce qui l'est encore). Les sessions relues, comme avant tout arrêt : une ouverte depuis le gel
            // compte.
            let sessions = blocage::gardes::sessions_a_distance();
            for (&pid, &debut) in &geles {
                if pid != cible.racine
                    && processus::est_gele(pid) == Some(true)
                    && hors_session(pid, cible.racine, sessions.as_ref())
                    && let Some(debut) = debut
                {
                    processus::tuer_si(pid, debut);
                }
            }
            Issue::Arrete(quoi)
        }
        Err(Fin::Garde(raison)) => {
            // Ce qui était gelé avant ce gel n'est pas à lui : ni rendu, ni repris par « off ».
            let mut v: Vec<u32> = geles.into_keys().filter(|p| !deja.contains(p)).collect();
            v.sort_unstable();
            Issue::Gele { raison, geles: v }
        }
        Err(Fin::Autre(raison)) => refuser_et_reprendre(raison, geles, &deja),
    }
}

/// Pourquoi l'arrêt n'a pas eu lieu.
enum Fin {
    /// Un garde-fou du blocage l'a refusé (programme intouchable, session à distance, droits) : la raison.
    Garde(String),
    /// Le processus ne tourne plus le programme jugé : la raison ; rien n'est arrêté et sa lignée est reprise.
    Autre(String),
}

/// Le chemin actuel du programme lancé par `pid`, si `pid` est encore le processus parti à `debut` et tourne encore
/// l'inode `inode` (« (deleted) » retiré, comme le blocage le relit) ; `None` sinon.
fn chemin_tenu(pid: u32, debut: u64, inode: (u64, u64)) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    if processus::debut(pid) != Some(debut) {
        return None;
    }
    let m = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
    if (m.dev(), m.ino()) != inode {
        return None;
    }
    Some(sans_supprime(&processus::programme(pid)?))
}

/// Le lien de `/proc/<pid>/exe` sans son « (deleted) », en octets : converti avec pertes, un chemin qui n'est pas en
/// UTF-8 désignait un autre fichier, que `fichier_tenu` ne retrouvait pas, et le programme échappait à la
/// quarantaine (relecture 0.94, R-1).
fn sans_supprime(lien: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt as _;
    let octets = lien.as_os_str().as_bytes();
    PathBuf::from(std::ffi::OsStr::from_bytes(
        octets.strip_suffix(b" (deleted)").unwrap_or(octets),
    ))
}

/// `chemin` désigne-t-il encore l'inode `inode`, en fichier ordinaire ? Sinon (effacé, ou un autre fichier mis à sa
/// place), ce qui est là n'est pas ce qui a été jugé : jamais mis en quarantaine.
pub(crate) fn fichier_tenu(chemin: &Path, inode: (u64, u64)) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(chemin).is_ok_and(|m| m.is_file() && (m.dev(), m.ino()) == inode)
}

/// Arrête la racine reconnue par son départ et son inode lancé (le veilleur) : le chemin relu juste avant l'arrêt est
/// celui que le blocage attend. Un programme qui renomme son fichier (lui-même avant le gel, ou un autre processus
/// depuis) est arrêté quand même : un refus parce que le chemin a encore changé se rejoue, puis, au-delà de
/// `ESSAIS_RENOMME`, l'arrêt passe par le pidfd, après les mêmes garde-fous (intouchable, système, session).
fn arreter_tenu(cible: &Cible, intouchables: &HashSet<u32>, debut: u64, inode: (u64, u64)) -> Result<String, Fin> {
    let parti = || {
        Fin::Autre(
            tr!(
                "le processus ne tourne plus le programme jugé (parti, ou numéro repris) : rien n'est arrêté, sa lignée est reprise",
                "the process no longer runs the judged program (exited, or number reused): nothing is stopped, its lineage is resumed"
            )
            .to_string(),
        )
    };
    for _ in 0..ESSAIS_RENOMME {
        let chemin = chemin_tenu(cible.racine, debut, inode).ok_or_else(parti)?;
        let fichier = fichier_tenu(&chemin, inode).then(|| chemin.clone());
        match blocage::arreter_programme_automatique(
            intouchables,
            cible.racine,
            &cible.nom,
            Some(chemin.clone()),
            fichier,
            &cible.detection,
            &cible.cle,
        ) {
            Ok(quoi) => return Ok(quoi),
            // Toujours ce processus et cet inode, sous un autre nom : le refus ne venait que du chemin, on relit.
            Err(_) if chemin_tenu(cible.racine, debut, inode).is_some_and(|c| c != chemin) => {}
            Err(e) => return Err(Fin::Garde(String::from(e))),
        }
    }
    let chemin = chemin_tenu(cible.racine, debut, inode).ok_or_else(parti)?;
    let texte = chemin.to_string_lossy();
    let sessions = blocage::gardes::sessions_a_distance();
    if let Some(raison) = blocage::gardes::processus_intouchable(
        cible.racine,
        &cible.nom,
        Some(&texte),
        intouchables,
        crate::machine::regles::Os::Linux,
    )
    .or_else(|| blocage::gardes::lignee_de_session(cible.racine, sessions.as_ref()))
    {
        return Err(Fin::Garde(raison.to_string()));
    }
    if processus::tuer_si(cible.racine, debut) {
        Ok(tr!(
            "arrêté par son pidfd ; son fichier change de nom sans cesse : pas mis en quarantaine",
            "stopped through its pidfd; its file keeps changing name: not quarantined"
        )
        .to_string())
    } else {
        Err(parti())
    }
}

/// Reprend (dégèle) une lignée : « Reprendre » après un gel. Seulement ce qui est encore gelé : un PID noté il y a
/// longtemps a pu être repris par un autre processus, qui n'a pas à recevoir de SIGCONT.
pub(crate) fn reprendre(pids: &[u32]) {
    for &pid in pids {
        if processus::est_gele(pid) == Some(true) {
            processus::reprendre(pid);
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
    use crate::protection::blocage::suites::{Etape, Type, defaut, plancher_tenu};

    /// ES-1 passe 4 (gel-1) : un membre listé avec son chemin puis devenu zombie avant le gel (la course : le chemin est
    /// lu à la liste) n'est pas gelé ; gelé, il passerait pour un membre disparu pendant le gel, et la lignée d'un outil
    /// déclaré normal ne serait jamais normale.
    #[cfg(target_os = "linux")]
    #[test]
    fn zombie_jamais_gele() {
        use crate::socle::processus;
        let (Some(sh), Some(sleep)) = (
            ["/usr/bin/sh", "/bin/sh"]
                .into_iter()
                .find(|c| std::path::Path::new(c).is_file()),
            ["/usr/bin/sleep", "/bin/sleep"]
                .into_iter()
                .find(|c| std::path::Path::new(c).is_file()),
        ) else {
            return crate::essais::saute("sh ou sleep absent");
        };
        let ligne = format!("{sleep} 0 & exec {sleep} 30");
        let mut racine = std::process::Command::new(sh).args(["-c", &ligne]).spawn().unwrap();
        let r = racine.id();
        let mut zombie = None;
        for _ in 0..300 {
            zombie = crate::protection::rancongiciel::veille::lignee_de(r)
                .into_iter()
                .map(|(p, _, _)| p)
                .find(|&p| p != r && processus::est_zombie(p));
            if zombie.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let Some(z) = zombie else {
            let _ = racine.kill();
            let _ = racine.wait();
            return crate::essais::saute("aucun zombie vu sous « sh -c » ici");
        };
        let cible = super::Cible {
            racine: r,
            nom: "sleep".into(),
            chemin: Some(sleep.into()),
            fichier: None,
            detection: "essai".into(),
            cle: "veilleur|rancongiciel|essai-zombie".into(),
            debut: None,
            inode: None,
        };
        let gel = super::geler_lignee(&cible, || {
            vec![
                (r, "sleep".to_string(), Some(sleep.into())),
                (z, "sleep".to_string(), Some(sleep.into())),
            ]
        });
        let _ = racine.kill();
        let _ = racine.wait();
        let pids = gel.map_or_default(|g| g.pids());
        assert!(pids.contains(&r), "la racine n'est pas gelée : {pids:?}");
        assert!(!pids.contains(&z), "un zombie gelé : {pids:?}");
    }

    /// ES-1 passe 4 (gel-4) : quand l'arrêt est refusé après le gel (la racine n'est plus celle jugée, ou ne tourne
    /// plus le programme jugé), la lignée est reprise comme par `Gel::reprendre` : jamais un processus gelé AVANT ce
    /// gel (Ctrl-Z) ; et quand un garde-fou la laisse gelée, la liste rendue (que « off » reprendra) ne le contient pas.
    #[cfg(target_os = "linux")]
    #[test]
    fn refus_ne_reprend_pas_le_deja_gele() {
        use crate::socle::processus;
        use std::collections::{HashMap, HashSet};
        use std::os::unix::fs::MetadataExt;
        let Some(sleep) = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .map(std::path::Path::new)
            .find(|c| c.is_file())
        else {
            return crate::essais::saute("sleep absent");
        };
        let inode = std::fs::metadata(sleep).map(|m| (m.dev(), m.ino())).unwrap();
        for cas in 0..3 {
            let mut enfants: Vec<std::process::Child> = (0..3)
                .map(|_| std::process::Command::new(sleep).arg("30").spawn().unwrap())
                .collect();
            let pids: Vec<u32> = enfants.iter().map(std::process::Child::id).collect();
            let (racine, membre, deja) = (pids[0], pids[1], pids[2]);
            for &p in &pids {
                processus::geler(p);
            }
            for _ in 0..200 {
                if pids.iter().all(|&p| processus::est_gele(p) == Some(true)) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            let debut = processus::debut(racine).unwrap();
            let gel = super::Gel {
                intouchables: if cas == 2 {
                    HashSet::from([racine])
                } else {
                    HashSet::new()
                },
                geles: pids
                    .iter()
                    .map(|&p| (p, processus::debut(p)))
                    .collect::<HashMap<_, _>>(),
                deja: HashSet::from([deja]),
            };
            let cible = super::Cible {
                racine,
                nom: "sleep".into(),
                chemin: Some(sleep.to_path_buf()),
                fichier: Some(sleep.to_path_buf()),
                detection: "essai".into(),
                cle: "veilleur|rancongiciel|essai-refus".into(),
                // 0 : un autre départ (numéro repris) ; 1 : un autre inode (plus le programme jugé) ; 2 : intouchable.
                debut: Some(if cas == 0 { debut.wrapping_add(1) } else { debut }),
                inode: Some(if cas == 1 { (0, 0) } else { inode }),
            };
            let (issue, _) = super::arreter_gel(&cible, gel, None);
            let mut etats = Vec::new();
            for _ in 0..200 {
                etats = pids.iter().map(|&p| processus::est_gele(p)).collect();
                if cas == 2 || etats[1] == Some(false) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            for e in &mut enfants {
                let _ = e.kill();
                let _ = e.wait();
            }
            match cas {
                0 | 1 => {
                    assert!(matches!(issue, super::Issue::Refuse(_)), "cas {cas} : {issue:?}");
                    assert_eq!(etats[1], Some(false), "cas {cas} : le membre gelé n'est pas repris");
                    assert_eq!(
                        etats[2],
                        Some(true),
                        "cas {cas} : SIGCONT à un processus gelé avant le gel"
                    );
                }
                _ => match issue {
                    super::Issue::Gele { geles, .. } => {
                        assert!(!geles.contains(&deja), "le déjà gelé rendu à « off » : {geles:?}");
                        assert!(geles.contains(&racine) && geles.contains(&membre), "{geles:?}");
                    }
                    autre => panic!("intouchable : {autre:?}"),
                },
            }
        }
    }

    /// ES-1 passe 3 (gel-2) : la reprise envoie SIGCONT à chaque membre que ce gel a gelé, jamais à ce qui l'était
    /// avant lui, et rend ceux qui n'ont pas pu être repris (ici, un départ non lu au gel) ; un numéro dont le départ a
    /// changé (parti, repris par un autre) n'est ni signalé ni compté.
    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_rend_les_non_repris() {
        use crate::socle::processus;
        use std::collections::{HashMap, HashSet};
        let Some(sleep) = ["/usr/bin/sleep", "/bin/sleep"]
            .into_iter()
            .map(std::path::Path::new)
            .find(|c| c.is_file())
        else {
            return crate::essais::saute("sleep absent");
        };
        let mut enfants: Vec<std::process::Child> = (0..4)
            .map(|_| std::process::Command::new(sleep).arg("30").spawn().unwrap())
            .collect();
        let pids: Vec<u32> = enfants.iter().map(std::process::Child::id).collect();
        let (repris, sans_debut, deja, autre) = (pids[0], pids[1], pids[2], pids[3]);
        for &p in &pids {
            processus::geler(p);
        }
        for _ in 0..200 {
            if pids.iter().all(|&p| processus::est_gele(p) == Some(true)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let debut = |p| processus::debut(p);
        let gel = super::Gel {
            intouchables: HashSet::new(),
            geles: HashMap::from([
                (repris, debut(repris)),
                (sans_debut, None),
                (deja, debut(deja)),
                (autre, debut(autre).map(|d| d.wrapping_add(1))),
            ]),
            deja: HashSet::from([deja]),
        };
        let non_repris = gel.reprendre();
        let mut etats = Vec::new();
        for _ in 0..200 {
            etats = pids.iter().map(|&p| processus::est_gele(p)).collect();
            if etats[0] == Some(false) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        for e in &mut enfants {
            let _ = e.kill();
            let _ = e.wait();
        }
        assert_eq!(non_repris, vec![sans_debut], "les non repris ne sont pas rendus");
        assert_eq!(
            etats,
            vec![Some(false), Some(true), Some(true), Some(true)],
            "repris, sans départ, déjà gelé, autre départ"
        );
    }

    /// Relecture 0.94, R-1 : le chemin du programme tenu garde ses octets, « (deleted) » retiré ; un nom qui n'est pas
    /// en UTF-8 se retrouve tel quel.
    #[test]
    fn chemin_tenu_garde_ses_octets() {
        use std::os::unix::ffi::OsStrExt as _;
        use std::path::Path;
        let brut = |o: &[u8]| Path::new(std::ffi::OsStr::from_bytes(o)).to_path_buf();
        assert_eq!(
            super::sans_supprime(&brut(b"/tmp/x/chiffre-\xff")),
            brut(b"/tmp/x/chiffre-\xff")
        );
        assert_eq!(
            super::sans_supprime(&brut(b"/tmp/x/chiffre-\xff (deleted)")),
            brut(b"/tmp/x/chiffre-\xff")
        );
        assert_eq!(
            super::sans_supprime(Path::new("/usr/bin/a (deleted)")),
            Path::new("/usr/bin/a")
        );
    }

    /// Aucun signal ni arrêt réel. Les opérations simulées enregistrent leur ordre et peuvent refuser.
    #[test]
    fn refus_et_ordre_de_la_reponse() {
        use super::{Cible, Gel, Issue, apres_les_gardes, geler_racine_puis_lignee};
        use std::cell::RefCell;

        for debut in [None, Some(77)] {
            let cible = Cible {
                racine: 101,
                nom: "essai".into(),
                chemin: None,
                fichier: None,
                detection: String::new(),
                cle: String::new(),
                debut,
                inode: None,
            };
            let premier = if debut.is_some() { "gel vérifié" } else { "gel" };
            for (accepte, meme_programme) in [(false, true), (true, false), (true, true)] {
                let trace = RefCell::new(Vec::new());
                let noter = |geste| trace.borrow_mut().push(geste);
                let controle = geler_racine_puis_lignee(
                    &cible,
                    |pid| {
                        assert_eq!(pid, 101);
                        noter("gel");
                        accepte
                    },
                    |pid, depuis| {
                        assert_eq!((pid, depuis), (101, 77));
                        noter("gel vérifié");
                        accepte
                    },
                    || {
                        noter("lignée");
                        Gel {
                            intouchables: std::collections::HashSet::new(),
                            geles: std::collections::HashMap::from([(101, debut)]),
                            deja: std::collections::HashSet::new(),
                        }
                    },
                )
                .map_err(|e| Issue::Refuse(e.into()))
                .and_then(|gel| {
                    if meme_programme {
                        Ok(gel)
                    } else {
                        Err(Issue::Refuse("programme changé".into()))
                    }
                });
                let (issue, isolement) = apres_les_gardes(
                    controle,
                    || {
                        noter("isolement demandé");
                        Some(std::sync::mpsc::channel().1)
                    },
                    |gel| {
                        noter("arrêt");
                        assert_eq!(gel.geles.get(&101), Some(&debut));
                        Issue::Gele {
                            raison: "arrêt refusé".into(),
                            geles: vec![101],
                        }
                    },
                );
                let trace = trace.into_inner();
                if accepte && meme_programme {
                    assert_eq!(trace, [premier, "lignée", "isolement demandé", "arrêt"]);
                    assert!(isolement.is_some());
                    assert!(matches!(issue, Issue::Gele { geles, .. } if geles == [101]));
                } else {
                    if accepte {
                        assert_eq!(trace, [premier, "lignée"]);
                    } else {
                        assert_eq!(trace, [premier]);
                    }
                    assert!(isolement.is_none());
                    assert!(matches!(issue, Issue::Refuse(_)));
                }
            }
        }
    }

    /// Le plan par défaut garde ses étapes et respecte le plancher. L'ordre effectif est vérifié séparément.
    #[test]
    fn la_reponse_est_la_suite_par_defaut() {
        use Etape::*;
        let reponse = [Suspendre, CouperConnexions, Preuve, Bloquer, Prevenir];
        assert_eq!(defaut(Type::Rancongiciel), reponse);
        assert!(plancher_tenu(Type::Rancongiciel, &reponse));
    }

    /// P1 : l'isolement n'est demandé qu'avec la protection active qui agit seule ET l'accord noté, jamais douteux.
    #[test]
    fn isolement_seulement_protection_active_et_accord() {
        use super::isolement_demande;
        use crate::voulues::{Doute, Souvenir};
        let voulue = Souvenir::Voulue("2026-11-07".into());
        assert!(isolement_demande(true, &voulue));
        assert!(!isolement_demande(false, &voulue), "jamais sans protection active");
        for autre in [
            Souvenir::Jamais,
            Souvenir::Arretee("2026-11-07".into()),
            Souvenir::Douteux(Doute::HorsVanguard),
            Souvenir::Douteux(Doute::Illisible),
        ] {
            assert!(!isolement_demande(true, &autre), "{autre:?}");
            assert!(!isolement_demande(false, &autre), "{autre:?}");
        }
    }

    /// L'issue de l'isolement lancé dans son fil : faite, refusée, sans réponse au bout du délai, ou fil perdu.
    #[test]
    fn issue_de_l_isolement() {
        use super::{Isolement, issue_isolement, lancer_isolement};
        use std::time::Duration;
        let rx = lancer_isolement(Box::new(|| Ok("2 adresses gardées".into())));
        assert_eq!(
            issue_isolement(&rx, Duration::from_secs(10)),
            Isolement::Fait("2 adresses gardées".into())
        );
        let rx = lancer_isolement(Box::new(|| {
            Err(crate::modele::Echec::refuse("blocage/pare-feu", "refusé"))
        }));
        assert!(matches!(
            issue_isolement(&rx, Duration::from_secs(10)),
            Isolement::PasFait(r) if r.contains("refusé")
        ));
        let (tx, rx) = std::sync::mpsc::channel::<Result<String, crate::modele::Echec>>();
        assert_eq!(issue_isolement(&rx, Duration::from_millis(10)), Isolement::EnAttente);
        drop(tx);
        assert!(matches!(
            issue_isolement(&rx, Duration::from_millis(10)),
            Isolement::PasFait(_)
        ));
    }

    /// Ce que l'alerte dit : rien sans demande ; sinon, isolé (avec la levée), pas isolé (avec la raison), ou en
    /// attente.
    #[test]
    fn phrase_de_l_isolement() {
        use super::Isolement;
        assert_eq!(Isolement::NonDemande.phrase(), None);
        let fait = Isolement::Fait("ssh 192.0.2.7".into()).phrase().unwrap();
        assert!(
            fait.contains("192.0.2.7") && (fait.contains("annuler") || fait.contains("undo")),
            "{fait}"
        );
        // R5 (choix de l'auteur) : l'alerte dit que Vanguard ne se met plus à jour jusqu'à la levée.
        for f in [fait.clone(), Isolement::Fait(String::new()).phrase().unwrap()] {
            assert!(
                f.contains("sans les serveurs de Vanguard") && f.contains("ne se met plus à jour"),
                "{f}"
            );
        }
        let pas = Isolement::PasFait("droits refusés".into()).phrase().unwrap();
        assert!(pas.contains("droits refusés"), "{pas}");
        assert!(Isolement::EnAttente.phrase().is_some());
    }
}
