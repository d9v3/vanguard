//! L'état tenu par root (0.104) : « Toujours discret », la coupure de la protection en temps réel et le budget des
//! attentes du mode discret, tenus par root dans /var/lib/vanguard/etat quand le garde est posé.
//!
//! Le pourquoi : ces réglages et ce budget, gardés dans le dossier du compte et scellés sans clé, tombent devant tout
//! programme qui tourne sous ce compte (une barrière, pas un coffre) ; effacer discret.json rendait 6 heures neuves,
//! et réécrire parametres.json ou temps-reel.json donnait une baisse sans accord.
//!
//! Le compte ne fait plus que demander, et lire ce que root tient :
//! - une baisse passe par pkexec sous son action polkit propre (`ACTION_DISCRET` pour « Toujours discret »,
//!   `ACTION_TEMPS_REEL` pour `temps-reel non` ; `auth_admin` partout, sans « keep ») : la fenêtre dit laquelle et sa
//!   durée au plus ; le mot de passe d'administrateur est l'accord fort, la vraie console reste exigée en plus (elle
//!   ne lie pas root : un programme du compte peut appeler pkexec lui-même, mais pas sans le mot de passe) ;
//! - chaque baisse a son échéance chez root (`TOUJOURS_DISCRET_MAX`, `COUPURE_REPRISE_MAX`) : une remontée qu'un
//!   programme du compte empêcherait n'en ferait pas une baisse sans fin ;
//! - une remontée et le compte du budget passent par l'autre action (`ACTION_REMONTER`), qui ne demande rien : elle ne
//!   sait que remonter la protection ou consommer le budget ;
//! - la valeur qui vaut est la plus protectrice des deux (`mode_effectif`, `coupure_effective`) ; un état root qui ne
//!   se vérifie pas n'accorde rien et le dit (« non vérifié »).
//!
//! Sans garde posé (ou posé par une version sans l'action polkit, ou pour un autre compte), et sous Windows (aucun
//! service SYSTEM de Vanguard) : le comportement d'avant, dit au bilan et à l'écran Performance (`qui_tient`).
//!
//! Le programme root lui-même est `machine::linux::garde::tenir`.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use serde::{Deserialize, Serialize};

use crate::discret::{AvisRoot, Fichier as Budget, Mode, Tache};
use crate::protection::temps_reel::{Coupure, Duree, Etat};
use crate::{tr, trf};

/// Le premier argument du programme root pour « Toujours discret » (action `ACTION_DISCRET`). Une action, et un
/// argument, par baisse : la fenêtre du mot de passe dit laquelle est accordée, et root refuse l'autre sous elle.
pub(crate) const ARGV_DISCRET: &str = "etat-root-discret";
/// Le premier argument du programme root pour la coupure du temps réel (action `ACTION_TEMPS_REEL`).
pub(crate) const ARGV_TEMPS_REEL: &str = "etat-root-temps-reel";
/// Le premier argument du programme root pour une remontée ou le budget (action `ACTION_REMONTER`).
pub(crate) const ARGV_REMONTER: &str = "etat-root-remonter";
/// Les premiers arguments que le programme root reconnaît (`main`).
pub(crate) const ARGVS: [&str; 3] = [ARGV_DISCRET, ARGV_TEMPS_REEL, ARGV_REMONTER];
/// Les trois actions polkit, posées avec le garde (`garde::politique`).
pub(crate) const ACTION_DISCRET: &str = "io.github.d9v3.vanguard.etat.discret";
pub(crate) const ACTION_TEMPS_REEL: &str = "io.github.d9v3.vanguard.etat.temps-reel";
pub(crate) const ACTION_REMONTER: &str = "io.github.d9v3.vanguard.etat.remonter";
/// Le dossier des actions de polkit, et le fichier qui y déclare celles de Vanguard.
pub(crate) const DOSSIER_POLITIQUES: &str = "/usr/share/polkit-1/actions";
pub(crate) const POLITIQUE: &str = "/usr/share/polkit-1/actions/io.github.d9v3.vanguard.policy";
/// Le dossier de l'état tenu par root (root:root 0755, créé à la pose) : `<uid>.json` (0640, root et le groupe
/// principal du compte, qui le lit ; 0600 si ce groupe ne se lit pas, et le compte lit alors « non vérifié »),
/// `<uid>.lock`, `<uid>.baisses` (les baisses, notées avant leur effet) et `<uid>.journal` (le reste), à root seul.
pub(crate) const DOSSIER: &str = "/var/lib/vanguard/etat";
/// La taille de l'état relu, au plus.
pub(crate) const TAILLE_MAX: u64 = 64 << 10;
/// La forme de l'état : une autre ne se lit pas (« non vérifié »).
pub(crate) const FORME: u16 = 1;
/// « Toujours discret » tenu par root, au plus : passé ce délai depuis l'accord (le lancement de pkexec, invite du mot de
/// passe comprise : voir `AGE_ACCORD_MAX`), root le retire seul (au prochain ordre) et le compte ne le lit plus. Le pourquoi : une remontée peut être empêchée par un programme du compte (pkexec tué,
/// note qui échoue) ; une baisse sans fin resservirait alors sans mot de passe.
pub(crate) const TOUJOURS_DISCRET_MAX: i64 = 7 * 24 * 3600;
/// Une coupure du temps réel « jusqu'à reprise » tenue par root, au plus (le même pourquoi).
pub(crate) const COUPURE_REPRISE_MAX: i64 = 24 * 3600;
/// Le temps laissé à l'invite du mot de passe d'une baisse (secondes) : au-delà, le client arrête pkexec.
pub(crate) const DELAI_BAISSE: u64 = 300;
/// L'âge le plus grand du programme root qui écrit une baisse, depuis le lancement de pkexec (invite comprise) : le
/// délai du client, et 30 secondes de marge. Plus vieux (pkexec arrêté ou gelé pendant l'invite, repris bien plus
/// tard), root refuse : un mot de passe tapé ne se garde pas en réserve pour une baisse écrite des heures après, une
/// remontée de la personne passée entre-temps. La baisse est datée de ce lancement, pas de son écriture : un gel après
/// le contrôle ne fait que retarder son effet, jamais son échéance.
pub(crate) const AGE_ACCORD_MAX: std::time::Duration = std::time::Duration::from_secs(DELAI_BAISSE.saturating_add(30));

/// Les codes de sortie du programme root.
pub(crate) mod code {
    /// Fait (ou rien à faire).
    pub(crate) const FAIT: i32 = 0;
    /// Pas fait : rien n'a changé.
    pub(crate) const ECHEC: i32 = 1;
    /// Refusé (appelant, compte ou ordre) : rien n'a changé.
    pub(crate) const REFUS: i32 = 2;
    /// Le budget est épuisé : la tâche tourne.
    pub(crate) const LIMITE: i32 = 3;
}

impl Tenu {
    /// « Toujours discret » tient-il à cet instant ? Pas avant son accord (une horloge retardée bien avant : non),
    /// pas au-delà de `TOUJOURS_DISCRET_MAX`.
    pub(crate) fn discret_tient(&self, maintenant: i64) -> bool {
        self.toujours_discret.is_some_and(|d| {
            maintenant >= d.saturating_sub(crate::protection::temps_reel::RETARD_TOLERE)
                && maintenant < d.saturating_add(TOUJOURS_DISCRET_MAX)
        })
    }

    /// Retire ce qui ne tient plus (échu, ou d'avant une horloge reculée) : la remontée que root fait seul.
    pub(crate) fn retirer_echu(&mut self, maintenant: i64) {
        if !self.discret_tient(maintenant) {
            self.toujours_discret = None;
        }
        if self.coupure.is_some_and(|c| !c.tient(maintenant)) {
            self.coupure = None;
        }
    }
}

/// Ce que root tient pour un compte, dans `<uid>.json`.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tenu {
    pub v: u16,
    /// « Toujours discret » accordé (secondes depuis 1970, heure de root) ; absent : pas accordé.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toujours_discret: Option<i64>,
    /// La coupure du temps réel accordée ; absente : pas accordée.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coupure: Option<CoupureTenue>,
    /// Le budget des attentes du mode discret (la règle de `discret::decider`, sur les horloges de root).
    #[serde(default)]
    pub budget: Budget,
}

/// Une coupure accordée : son début, et son échéance (`None` : jusqu'à reprise).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CoupureTenue {
    pub depuis: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jusqu_a: Option<i64>,
}

impl CoupureTenue {
    /// Son échéance chez root : la sienne, ou `COUPURE_REPRISE_MAX` après son début (« jusqu'à reprise » compris).
    pub(crate) fn echeance(&self) -> i64 {
        let borne = self.depuis.saturating_add(COUPURE_REPRISE_MAX);
        self.jusqu_a.map_or(borne, |f| f.min(borne))
    }

    /// Tient-elle à cet instant ? Pas avant son début (une horloge retardée bien avant : non), pas après son échéance.
    pub(crate) fn tient(&self, maintenant: i64) -> bool {
        maintenant >= self.depuis.saturating_sub(crate::protection::temps_reel::RETARD_TOLERE)
            && maintenant < self.echeance()
    }
}

/// Qui tient l'état de ce compte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Tenue {
    /// Le compte seul, comme avant : une barrière, pas un coffre.
    Compte(Sans),
    /// Root, lu et vérifié.
    Root(Tenu),
    /// Root devrait le tenir, mais ce qui se lit ne se vérifie pas : rien n'est accordé.
    NonVerifie(String),
}

/// Pourquoi root ne tient pas l'état.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sans {
    /// Le garde n'est pas posé.
    GardeAbsent,
    /// Le garde est posé sans l'action polkit (une version d'avant, ou polkit absent).
    PolitiqueAbsente,
    /// Le garde sert un autre compte (ou le compte n'est pas connu).
    AutreCompte,
    /// Windows, ou un système sans garde.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    Systeme,
    /// Sous les essais : jamais l'état réel de la machine.
    #[cfg_attr(not(test), allow(dead_code))]
    Essais,
}

/// Le mode qui vaut : « Toujours discret » seulement si root le tient aussi (ou s'il n'y a pas de root pour le tenir).
pub(crate) fn mode_effectif(compte: Mode, tenue: &Tenue) -> Mode {
    mode_effectif_a(compte, tenue, horloge())
}

/// L'heure du compte (secondes depuis 1970), pour lire les échéances de root.
pub(crate) fn horloge() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(i64::MAX)
}

/// `mode_effectif` à cet instant : « Toujours discret » tenu par root mais échu (`TOUJOURS_DISCRET_MAX`) ne vaut plus.
pub(crate) fn mode_effectif_a(compte: Mode, tenue: &Tenue, maintenant: i64) -> Mode {
    match (compte, tenue) {
        (Mode::ToujoursDiscret, Tenue::Root(t)) if !t.discret_tient(maintenant) => Mode::Automatique,
        (Mode::ToujoursDiscret, Tenue::NonVerifie(_)) => Mode::Automatique,
        _ => compte,
    }
}

/// L'état du temps réel qui vaut, celui du compte combiné à ce que root tient : coupée seulement si root la tient
/// aussi, jusqu'à la plus proche des deux échéances (celle de root est bornée : `COUPURE_REPRISE_MAX`) ; sinon échue (la passe retire alors le fichier du compte). Un état
/// root qui ne se vérifie pas ne coupe rien.
pub(crate) fn coupure_effective(compte: Etat, tenue: &Tenue, maintenant: i64) -> Etat {
    match (compte, tenue) {
        (Etat::Coupee(c), Tenue::Root(t)) => match t.coupure.filter(|k| k.tient(maintenant)) {
            Some(k) => Etat::Coupee(Coupure {
                depuis: c.depuis,
                jusqu_a: plus_proche(c.jusqu_a, Some(k.echeance())),
            }),
            None => Etat::Echue(c),
        },
        (Etat::Coupee(_), Tenue::NonVerifie(raison)) => Etat::Illisible(trf!(
            "l'état tenu par root ne se vérifie pas ({}) : non vérifié",
            "the state held by root cannot be checked ({}): not checked",
            raison
        )),
        (e, _) => e,
    }
}

/// La plus proche de deux échéances (`None` : jusqu'à reprise, la plus lointaine).
fn plus_proche(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Qui tient l'état de ce compte, maintenant. Sous les essais : jamais la machine.
pub(crate) fn tenue() -> Tenue {
    #[cfg(all(target_os = "linux", not(test)))]
    {
        linux::tenue_ici()
    }
    #[cfg(test)]
    {
        Tenue::Compte(Sans::Essais)
    }
    #[cfg(all(not(target_os = "linux"), not(test)))]
    {
        Tenue::Compte(Sans::Systeme)
    }
}

/// La phrase qui dit qui tient l'état (bilan, écran Performance, réglages).
pub(crate) fn qui_tient(tenue: &Tenue) -> String {
    let barriere = tr!(
        "Ce réglage est tenu par votre compte : une barrière, pas un coffre (un programme qui tourne sous votre compte peut le changer)",
        "This setting is held by your account: a barrier, not a safe (a program running under your account can change it)"
    );
    match tenue {
        Tenue::Root(_) => tr!(
            "Ce réglage est tenu par root (le garde) : une baisse demande le mot de passe d'administrateur, et un programme de votre compte ne peut que le remonter.",
            "This setting is held by root (the guard): a decrease asks for the administrator password, and a program of your account can only raise it."
        )
        .to_string(),
        Tenue::NonVerifie(raison) => trf!(
            "Ce réglage devrait être tenu par root, mais son état ne se vérifie pas ({}) : aucune baisse ne vaut, non vérifié.",
            "This setting should be held by root, but its state cannot be checked ({}): no decrease applies, not checked.",
            raison
        ),
        Tenue::Compte(Sans::GardeAbsent) => trf!(
            "{} ; le garde (« vanguard garde on ») le ferait tenir par root.",
            "{}; the guard (“vanguard guard on”) would have root hold it.",
            barriere
        ),
        Tenue::Compte(Sans::PolitiqueAbsente) => trf!(
            "{} ; le garde posé n'a pas encore l'action polkit de Vanguard : « vanguard garde maj » la pose (polkit doit être installé).",
            "{}; the guard in place does not have Vanguard's polkit action yet: “vanguard guard update” sets it up (polkit must be installed).",
            barriere
        ),
        Tenue::Compte(Sans::AutreCompte) => trf!(
            "{} ; le garde de cet ordinateur ne sert pas ce compte.",
            "{}; this computer's guard does not serve this account.",
            barriere
        ),
        Tenue::Compte(Sans::Systeme) => trf!(
            "{} ; aucun service système de Vanguard ne le tient ici.",
            "{}; no Vanguard system service holds it here.",
            barriere
        ),
        Tenue::Compte(Sans::Essais) => format!("{barriere}."),
    }
}

/// La réponse de root à une demande.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reponse {
    /// Root ne tient pas l'état (`Tenue::Compte`) : rien n'est demandé, le compte fait comme avant.
    SansCanal,
    /// Fait par root.
    Fait,
    /// Pas fait : pourquoi, à dire.
    Refuse(String),
    /// Le budget du jour est épuisé chez root (une vraie limite, pas un refus).
    Limite,
}

/// La réponse d'une demande d'après le code de sortie de pkexec (ou du programme root).
fn reponse_du_code(code: Option<i32>, erreurs: &str) -> Reponse {
    let detail = erreurs
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    let detail: String = detail.chars().filter(|c| !c.is_control()).take(200).collect();
    match code {
        Some(code::FAIT) => Reponse::Fait,
        // pkexec : 126, la personne a refusé ou fermé la fenêtre ; 127, pas d'agent ni de mot de passe.
        Some(126) => Reponse::Refuse(
            tr!(
                "Le mot de passe d'administrateur n'a pas été donné : rien n'a changé.",
                "The administrator password was not given: nothing changed."
            )
            .to_string(),
        ),
        Some(127) => Reponse::Refuse(
            tr!(
                "pkexec n'a pas pu demander le mot de passe d'administrateur (aucun agent polkit, ni terminal) : rien n'a changé.",
                "pkexec could not ask for the administrator password (no polkit agent, no terminal): nothing changed."
            )
            .to_string(),
        ),
        Some(code::REFUS) => Reponse::Refuse(trf!(
            "Root a refusé la demande ({}) : rien n'a changé.",
            "Root refused the request ({}): nothing changed.",
            detail
        )),
        Some(code::LIMITE) => Reponse::Limite,
        _ => Reponse::Refuse(trf!(
            "La demande à root n'a pas abouti ({}) : rien n'a changé.",
            "The request to root did not succeed ({}): nothing changed.",
            detail
        )),
    }
}

/// Une baisse restée sans réponse de root au délai du client (`DELAI_BAISSE`) : root a pu l'écrire encore un moment
/// (jusqu'à `AGE_ACCORD_MAX` après le lancement de pkexec), et la remontée (`remontee`) a été redemandée après. Jamais
/// « rien n'a changé » : ce n'est pas su.
fn baisse_sans_reponse(remontee: &Reponse, noter: impl FnOnce(&str)) -> Reponse {
    let marge = AGE_ACCORD_MAX.as_secs().saturating_sub(DELAI_BAISSE);
    let issue = match remontee {
        Reponse::Fait => tr!("faite", "done"),
        // Le motif complet se prononce sur la seconde commande seulement.
        // Le reprendre ici ferait croire que la première n’a rien changé.
        Reponse::Refuse(motif) => {
            if !motif.is_empty() {
                noter(motif);
            }
            tr!("non confirmée", "not confirmed")
        }
        Reponse::Limite | Reponse::SansCanal => tr!("non confirmée", "not confirmed"),
    };
    Reponse::Refuse(trf!(
        "Pas de réponse de root à temps : une baisse pouvait encore être écrite par root dans les {} s ; Vanguard a redemandé la remontée ensuite ({}).",
        "No answer from root in time: a lowering could still be written by root within {} s; Vanguard asked for the raise again afterwards ({}).",
        marge,
        issue
    ))
}

/// Une demande au programme root, par pkexec (jamais sous les essais). `argv1` choisit l'action : une baisse
/// (`auth_admin`, avec l'agent de pkexec permis, dans le terminal s'il n'y a pas d'agent graphique), ou la remontée
/// qui ne demande rien.
fn demander(argv1: &'static str, args: &[&str]) -> Reponse {
    if matches!(tenue(), Tenue::Compte(_)) {
        return Reponse::SansCanal;
    }
    #[cfg(all(target_os = "linux", not(test)))]
    {
        linux::pkexec(argv1, args)
    }
    #[cfg(any(not(target_os = "linux"), test))]
    {
        let _ = (argv1, args);
        Reponse::Refuse(tr!("aucune action réelle sous les essais", "no real action under tests").to_string())
    }
}

/// « Toujours discret », demandé à root (le mot de passe d'administrateur).
pub(crate) fn baisser_discret() -> Reponse {
    demander(ARGV_DISCRET, &["discret"])
}

/// La coupure du temps réel, demandée à root (le mot de passe d'administrateur).
pub(crate) fn baisser_temps_reel(d: Duree) -> Reponse {
    let s = d.secondes().map(|s| s.to_string());
    demander(ARGV_TEMPS_REEL, &["temps-reel", s.as_deref().unwrap_or("reprise")])
}

/// La fin de « Toujours discret », dite à root (rien n'est demandé).
pub(crate) fn remonter_discret() -> Reponse {
    demander(ARGV_REMONTER, &["discret"])
}

/// La reprise du temps réel, dite à root (rien n'est demandé).
pub(crate) fn remonter_temps_reel() -> Reponse {
    demander(ARGV_REMONTER, &["temps-reel"])
}

/// L'accord fort d'une baisse : la vraie console (`console`, déjà demandée), puis root (`root`, le mot de passe
/// d'administrateur). Sans root pour la tenir (`SansCanal`), la console seule, comme avant. Refusée : dite par `dire`.
pub(crate) fn accord_fort(console: bool, root: impl FnOnce() -> Reponse, dire: impl FnOnce(&str)) -> bool {
    if !console {
        return false;
    }
    match root() {
        Reponse::SansCanal | Reponse::Fait => true,
        Reponse::Refuse(pourquoi) => {
            dire(&pourquoi);
            false
        }
        Reponse::Limite => {
            dire(tr!(
                "Root a répondu par une limite à une baisse : rien n'a changé.",
                "Root answered a decrease with a limit: nothing changed."
            ));
            false
        }
    }
}

/// Le mode passé à root : « toujours-discret » ne compte chez lui que s'il le tient aussi.
fn mot_du_mode(mode: Mode) -> &'static str {
    if mode == Mode::ToujoursDiscret {
        "toujours-discret"
    } else {
        "automatique"
    }
}

/// Le premier report d'une tâche, compté par root (`Sondes::racine_commencer`). Seul un refus ou une panne va au
/// journal des erreurs : la limite chez root est une issue normale.
pub(crate) fn budget_commencer(tache: Tache, mode: Mode) -> AvisRoot {
    avis(demander(ARGV_REMONTER, &["commencer", tache.cle(), mot_du_mode(mode)]))
}

/// L'avis sur le budget d'après la réponse de root.
fn avis(r: Reponse) -> AvisRoot {
    match r {
        Reponse::SansCanal => AvisRoot::Sans,
        Reponse::Fait => AvisRoot::Compte,
        Reponse::Limite => AvisRoot::Limite,
        Reponse::Refuse(pourquoi) => {
            crate::modele::Echec::echoue("discret/root", pourquoi.clone()).journaliser();
            AvisRoot::SansReponse(pourquoi)
        }
    }
}

/// Le report tient-il encore chez root, son état relu ? Mêmes réponses que `budget_commencer`.
pub(crate) fn budget_tient(tache: Tache, mode: Mode, m: Option<&crate::autotest::cache::Moment>) -> AvisRoot {
    tient_dans(&tenue(), tache, mode, m)
}

fn tient_dans(tenue: &Tenue, tache: Tache, mode: Mode, m: Option<&crate::autotest::cache::Moment>) -> AvisRoot {
    match tenue {
        Tenue::Compte(_) => AvisRoot::Sans,
        Tenue::NonVerifie(pourquoi) => AvisRoot::SansReponse(pourquoi.clone()),
        Tenue::Root(t) if crate::discret::racine_tient(&t.budget, tache, mode_effectif(mode, tenue), m) => {
            AvisRoot::Compte
        }
        Tenue::Root(_) => AvisRoot::Limite,
    }
}

/// La fin de l'attente, dite à root.
pub(crate) fn budget_finir(tache: Tache) {
    let _ = demander(ARGV_REMONTER, &["finir", tache.cle()]);
}

/// Ce que la passe horaire remet d'elle-même (sans rien demander) : une baisse que root tient encore alors que le
/// compte ne la tient plus (une remontée dont root n'a pas été averti) ne doit pas rester prête à resservir.
pub(crate) fn a_la_passe() {
    let Tenue::Root(t) = tenue() else {
        return;
    };
    let remettre = a_remettre(
        &t,
        crate::discret::mode_du_compte(),
        &crate::protection::temps_reel::etat_du_compte(),
        horloge(),
    );
    for (quoi, fait) in [
        (
            tr!("« Toujours discret »", "“Always quiet”"),
            remettre.0.then(remonter_discret),
        ),
        (
            tr!("la coupure du temps réel", "the real-time pause"),
            remettre.1.then(remonter_temps_reel),
        ),
    ] {
        if let Some(Reponse::Refuse(pourquoi)) = fait {
            crate::modele::Echec::echoue(
                "etat-root/passe",
                trf!(
                    "{} reste tenu par root alors que le compte ne le tient plus : {}",
                    "{} is still held by root while the account no longer holds it: {}",
                    quoi,
                    pourquoi
                ),
            )
            .journaliser();
        }
    }
}

/// Une baisse que root vient d'accorder n'est pas remontée par la passe avant ce délai : entre le « fait » de root et
/// l'écriture du compte, une passe qui tomberait là remonterait la baisse que la personne vient d'accorder (son mot de
/// passe donné pour rien). Le sens reste sûr : sans le compte, la baisse ne vaut pas (le plus protecteur gagne). Une
/// baisse est datée du lancement de pkexec, invite comprise (`AGE_ACCORD_MAX` au plus avant le « fait ») : le délai
/// part de là, et garde ainsi ses 5 minutes après le « fait ».
const DELAI_ACCORD: i64 = (5 * 60_i64).saturating_add(AGE_ACCORD_MAX.as_secs().cast_signed());

/// (discret, temps réel) : ce que root tient encore sans le compte, accordé depuis plus de `DELAI_ACCORD`.
fn a_remettre(t: &Tenu, mode_du_compte: Mode, temps_reel_du_compte: &Etat, maintenant: i64) -> (bool, bool) {
    let ancien = |depuis: i64| maintenant.saturating_sub(depuis) >= DELAI_ACCORD;
    (
        t.toujours_discret.is_some_and(ancien) && mode_du_compte != Mode::ToujoursDiscret,
        t.coupure.is_some_and(|c| ancien(c.depuis)) && !matches!(temps_reel_du_compte, Etat::Coupee(_)),
    )
}

/// « Toujours discret » que root tient encore sans le compte, dit au bilan (`None` : rien à dire). La règle de la passe
/// (`a_remettre`, `DELAI_ACCORD` compris : rien entre le « fait » de root et l'écriture du compte), et seulement ce
/// qui tient encore chez root (échu chez lui, rien ne resservirait). Le pourquoi : si la remontée de la passe échoue
/// (refus noté au seul journal des erreurs), la baisse reste prête à resservir sans mot de passe, et la personne doit
/// le savoir. Rien ne s'écrit ni ne se demande ici.
pub(crate) fn discret_en_reserve(tenue: &Tenue, mode_du_compte: Mode, maintenant: i64) -> Option<String> {
    let Tenue::Root(t) = tenue else {
        return None;
    };
    // Le temps réel passé là ne compte pas : chaque moitié de `a_remettre` se juge à part.
    let (seul, _) = a_remettre(t, mode_du_compte, &Etat::EnMarche, maintenant);
    let depuis = t.toujours_discret.filter(|_| seul && t.discret_tient(maintenant))?;
    let heure = |ts: i64| crate::protection::temps_reel::heure(ts, maintenant);
    Some(trf!(
        "Root tient encore « Toujours discret » depuis {} (échéance chez root : {}), mais ce compte ne le tient plus : il resservirait sans mot de passe si un programme de ce compte réécrivait son réglage Performance. « vanguard parametres performance {} » (sans sudo) le fait remonter chez root ; la passe horaire le redemande aussi.",
        "Root still holds “Always quiet” since {} (it ends at root: {}), but this account no longer holds it: it would apply again without a password if a program of this account rewrote its Performance setting. “vanguard settings performance {}” (without sudo) has root raise it; the hourly pass asks for it again too.",
        heure(depuis),
        heure(depuis.saturating_add(TOUJOURS_DISCRET_MAX)),
        mode_du_compte.mot()
    ))
}

/// La coupure du temps réel que root tient encore sans le compte, dite au bilan (`None` : rien à dire) : la même règle
/// et le même pourquoi que `discret_en_reserve`.
pub(crate) fn coupure_en_reserve(tenue: &Tenue, temps_reel_du_compte: &Etat, maintenant: i64) -> Option<String> {
    let Tenue::Root(t) = tenue else {
        return None;
    };
    // Le mode passé là ne compte pas : chaque moitié de `a_remettre` se juge à part.
    let (_, seule) = a_remettre(t, Mode::ToujoursDiscret, temps_reel_du_compte, maintenant);
    let c = t.coupure.filter(|c| seule && c.tient(maintenant))?;
    let heure = |ts: i64| crate::protection::temps_reel::heure(ts, maintenant);
    Some(trf!(
        "Root tient encore la coupure du temps réel depuis {} (échéance chez root : {}), mais ce compte ne la tient plus : elle resservirait sans mot de passe si un programme de ce compte réécrivait temps-reel.json. « vanguard parametres temps-reel oui » (sans sudo) la fait remonter chez root ; la passe horaire la redemande aussi.",
        "Root still holds the real-time pause since {} (it ends at root: {}), but this account no longer holds it: it would apply again without a password if a program of this account rewrote temps-reel.json. “vanguard settings real-time yes” (without sudo) has root raise it; the hourly pass asks for it again too.",
        heure(c.depuis),
        heure(c.echeance())
    ))
}

/// Ce qui se lit sous Linux : le canal (garde, action polkit, compte servi) et l'état de root.
#[cfg(unix)]
pub(crate) mod linux {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::path::Path;

    use super::{FORME, Sans, TAILLE_MAX, Tenu, Tenue};
    use crate::modele::{Echec, Raison};
    use crate::{tr, trf};

    /// Le compte dont l'état se lit : ce compte, ou sous sudo et pkexec, celui qui a lancé Vanguard.
    #[cfg(all(target_os = "linux", not(test)))]
    fn compte_ici() -> Option<u32> {
        let uid = crate::socle::uid();
        if crate::socle::euid() != 0 && uid != 0 {
            return Some(uid);
        }
        ["SUDO_UID", "PKEXEC_UID"]
            .iter()
            .filter_map(|v| std::env::var(v).ok())
            .find_map(|u| u.trim().parse::<u32>().ok())
            .filter(|&u| u != 0)
    }

    #[cfg(all(target_os = "linux", not(test)))]
    pub(super) fn tenue_ici() -> Tenue {
        use crate::machine::linux::garde::{PROGRAMME, REGLAGES};
        tenue_pour(
            compte_ici(),
            &Lieux {
                programme: Path::new(PROGRAMME),
                politique: Path::new(super::POLITIQUE),
                reglages: Path::new(REGLAGES),
                dossier: Path::new(super::DOSSIER),
            },
            0,
            Path::new(""),
        )
    }

    /// Où lire (les vrais chemins, ou ceux d'un dossier jetable sous les essais).
    pub(crate) struct Lieux<'a> {
        pub programme: &'a Path,
        pub politique: &'a Path,
        pub reglages: &'a Path,
        pub dossier: &'a Path,
    }

    /// Le chemin et ses dossiers, jusqu'à `borne` (exclue ; `""` : jusqu'à la racine comprise), appartiennent-ils à
    /// `proprietaire`, sans écriture pour le groupe ni les autres ? `None` : le chemin n'existe pas (une autre erreur,
    /// droits ou trop de fichiers ouverts, n'en fait pas un absent : `Some(false)`).
    pub(crate) fn a_lui_seul(chemin: &Path, proprietaire: u32, borne: &Path) -> Option<bool> {
        let m = match std::fs::symlink_metadata(chemin) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => return Some(false),
        };
        if m.file_type().is_symlink() {
            return Some(false);
        }
        let mut courant = Some(chemin);
        while let Some(c) = courant.filter(|c| *c != borne && !c.as_os_str().is_empty()) {
            let Ok(m) = std::fs::metadata(c) else {
                return Some(false);
            };
            if m.uid() != proprietaire || m.mode() & 0o022 != 0 {
                return Some(false);
            }
            courant = c.parent();
        }
        Some(true)
    }

    /// Le chemin est-il là (ou ne se lit-il pas : pas un absent) ?
    fn present(chemin: &Path) -> bool {
        std::fs::symlink_metadata(chemin).map_or_else(|e| e.kind() != std::io::ErrorKind::NotFound, |_| true)
    }

    /// Qui tient l'état du compte `uid`. `proprietaire` : root (0), ou le compte des essais ; `borne` : comme
    /// `a_lui_seul`. « Pas de canal » (l'ancienne barrière du compte) seulement quand rien du garde n'est là : un
    /// programme du compte qui cacherait le programme root ou l'action polkit à un Vanguard qu'il lance (un espace
    /// de montage à lui), alors que les réglages ou le dossier d'état du garde restent, n'en fait qu'un « non vérifié ».
    pub(crate) fn tenue_pour(uid: Option<u32>, lieux: &Lieux<'_>, proprietaire: u32, borne: &Path) -> Tenue {
        let Some(uid) = uid.filter(|&u| u != 0) else {
            return Tenue::Compte(Sans::AutreCompte);
        };
        let manque = |quoi: &str| {
            Tenue::NonVerifie(trf!(
                "le garde est posé (ses réglages ou son dossier d'état sont là), mais {} ne se voit pas",
                "the guard is set up (its settings or state folder are there), but {} cannot be seen",
                quoi
            ))
        };
        match a_lui_seul(lieux.programme, proprietaire, borne) {
            None if present(lieux.reglages) || present(lieux.dossier) || present(lieux.politique) => {
                return manque(tr!("son programme", "its program"));
            }
            None => return Tenue::Compte(Sans::GardeAbsent),
            Some(false) => {
                return Tenue::NonVerifie(
                    tr!(
                        "le programme du garde n'est pas à root seul",
                        "the guard's program is not root-only"
                    )
                    .to_string(),
                );
            }
            Some(true) => {}
        }
        match a_lui_seul(lieux.politique, proprietaire, borne) {
            // Le dossier d'état se crée avec l'action polkit, à la pose : sans elle, un garde d'avant.
            None if present(lieux.dossier) => return manque(tr!("son action polkit", "its polkit action")),
            None => return Tenue::Compte(Sans::PolitiqueAbsente),
            Some(false) => {
                return Tenue::NonVerifie(
                    tr!(
                        "l'action polkit de Vanguard n'est pas à root seul",
                        "Vanguard's polkit action is not root-only"
                    )
                    .to_string(),
                );
            }
            Some(true) => {}
        }
        let reglages = crate::socle::lire_ordinaire(lieux.reglages, crate::machine::linux::garde::REGLAGES_TAILLE_MAX)
            .ok()
            .filter(|_| a_lui_seul(lieux.reglages, proprietaire, borne) == Some(true))
            .and_then(|o| crate::machine::linux::garde::Reglages::lire(&String::from_utf8_lossy(&o)));
        let Some(reglages) = reglages else {
            return Tenue::NonVerifie(
                tr!(
                    "les réglages du garde ne se lisent pas",
                    "the guard's settings cannot be read"
                )
                .to_string(),
            );
        };
        if reglages.compte != uid {
            return Tenue::Compte(Sans::AutreCompte);
        }
        if a_lui_seul(lieux.dossier, proprietaire, borne).is_some_and(|sur| !sur) {
            return Tenue::NonVerifie(
                tr!(
                    "le dossier de l'état root n'est pas à root seul",
                    "the root state folder is not root-only"
                )
                .to_string(),
            );
        }
        match lire_tenu(&lieux.dossier.join(format!("{uid}.json")), proprietaire) {
            Ok(Some(t)) => Tenue::Root(t),
            // Rien n'a jamais été accordé : root ne tient aucune baisse.
            Ok(None) => Tenue::Root(Tenu {
                v: FORME,
                ..Tenu::default()
            }),
            Err(e) => Tenue::NonVerifie(e.to_string()),
        }
    }

    /// L'état root d'un compte : `Ok(None)`, pas de fichier ; `Err`, un fichier qui ne se vérifie pas (lien, autre
    /// propriétaire, inscriptible par d'autres, trop grand, d'une autre forme, une coupure que Vanguard ne donne pas).
    pub(crate) fn lire_tenu(chemin: &Path, proprietaire: u32) -> Result<Option<Tenu>, Echec> {
        const ICI: &str = "etat-root/lire";
        let f = match std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(chemin)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Echec::io(ICI, &e)),
        };
        let m = f.metadata().map_err(|e| Echec::io(ICI, &e))?;
        if !m.is_file() || m.uid() != proprietaire || m.mode() & 0o022 != 0 {
            return Err(Echec::refuse(
                ICI,
                tr!("l'état root n'est pas à root seul", "the root state is not root-only"),
            ));
        }
        if m.len() > TAILLE_MAX {
            return Err(Echec::refuse(
                ICI,
                tr!("l'état root est trop grand", "the root state is too large"),
            ));
        }
        let mut texte = String::new();
        f.take(TAILLE_MAX.saturating_add(1))
            .read_to_string(&mut texte)
            .map_err(|e| Echec::io(ICI, &e))?;
        let t: Tenu = serde_json::from_str(&texte).map_err(|e| Echec::new(ICI, Raison::Illisible(e.to_string())))?;
        if t.v != FORME {
            return Err(Echec::refuse(
                ICI,
                tr!("l'état root a une autre forme", "the root state has another form"),
            ));
        }
        if let Some(c) = t.coupure
            && c.jusqu_a
                .is_some_and(|f| f <= c.depuis || f.saturating_sub(c.depuis) > 4 * 3600)
        {
            return Err(Echec::refuse(
                ICI,
                tr!("une coupure inconnue chez root", "an unknown pause at root"),
            ));
        }
        Ok(Some(t))
    }

    /// pkexec, s'il est à root seul.
    #[cfg(all(target_os = "linux", not(test)))]
    fn chemin_pkexec() -> Option<&'static str> {
        ["/usr/bin/pkexec", "/bin/pkexec"]
            .into_iter()
            .find(|p| a_lui_seul(Path::new(p), 0, Path::new("")) == Some(true))
    }

    /// La demande au programme root du garde, par pkexec et l'action propre à Vanguard (`exec.path`, `exec.argv1`) :
    /// jamais par run0 ni sudo, qui ne passeraient pas par elle.
    #[cfg(all(target_os = "linux", not(test)))]
    pub(super) fn pkexec(argv1: &'static str, args: &[&str]) -> super::Reponse {
        use crate::machine::linux::garde::PROGRAMME;
        let baisse = argv1 != super::ARGV_REMONTER;
        let Some(pkexec) = chemin_pkexec() else {
            return super::Reponse::Refuse(
                tr!(
                    "pkexec est absent, ou pas à root seul : rien n'a changé.",
                    "pkexec is missing, or not root-only: nothing changed."
                )
                .to_string(),
            );
        };
        let mut c = std::process::Command::new(pkexec);
        crate::commande::environnement_propre(&mut c, std::env::vars_os());
        if !baisse {
            // Rien à demander : sans agent de secours, jamais d'invite dans le terminal.
            c.arg("--disable-internal-agent");
        }
        c.arg(PROGRAMME);
        c.arg(argv1);
        c.args(args);
        // Le temps de taper le mot de passe pour une baisse ; quelques secondes sinon.
        let secondes = if baisse { super::DELAI_BAISSE } else { 30 };
        let debut = std::time::Instant::now();
        match crate::commande::lancer(&mut c, secondes) {
            Some(r) => super::reponse_du_code(r.code, &r.erreurs),
            // Arrêtée au délai, une baisse n'est pas « rien n'a changé » : devenu root, le programme ne se tue pas
            // d'ici, et peut l'écrire jusqu'à `AGE_ACCORD_MAX` après son lancement. La remontée part après cette
            // borne, pour arriver la dernière.
            None if baisse && debut.elapsed() >= std::time::Duration::from_secs(secondes) => {
                let fin = debut.checked_add(super::AGE_ACCORD_MAX.saturating_add(std::time::Duration::from_secs(2)));
                if let Some(reste) = fin.and_then(|f| f.checked_duration_since(std::time::Instant::now())) {
                    std::thread::sleep(reste);
                }
                let remontee = match args.first() {
                    Some(&quoi) => self::pkexec(super::ARGV_REMONTER, &[quoi]),
                    None => super::Reponse::Refuse(String::new()),
                };
                super::baisse_sans_reponse(&remontee, |motif| {
                    crate::modele::Echec::echoue(
                        "etat-root/passe",
                        trf!("Remontée après délai : {motif}", "Raise after timeout: {motif}"),
                    )
                    .journaliser();
                })
            }
            None => super::reponse_du_code(None, tr!("pkexec ne s'est pas lancé", "pkexec did not start")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(toujours: bool, coupure: Option<CoupureTenue>) -> Tenue {
        Tenue::Root(Tenu {
            v: FORME,
            toujours_discret: toujours.then_some(1_800_000_000),
            coupure,
            budget: Budget::default(),
        })
    }

    /// « Toujours discret » écrit par le compte ne vaut que si root le tient aussi, et pas au-delà de son échéance
    /// (`TOUJOURS_DISCRET_MAX`) ; sans root, comme avant.
    #[test]
    fn toujours_discret_seulement_tenu_par_root() {
        let td = Mode::ToujoursDiscret;
        let t0 = 1_800_000_000;
        let a = |c, t: &Tenue| mode_effectif_a(c, t, t0 + 10);
        assert_eq!(a(td, &root(false, None)), Mode::Automatique);
        assert_eq!(a(td, &root(true, None)), td);
        assert_eq!(a(td, &Tenue::NonVerifie("x".into())), Mode::Automatique);
        assert_eq!(a(td, &Tenue::Compte(Sans::GardeAbsent)), td);
        // Le plus protecteur gagne : root qui tient encore une baisse ne fait pas baisser le compte.
        assert_eq!(a(Mode::Normal, &root(true, None)), Mode::Normal);
        assert_eq!(a(Mode::Automatique, &root(true, None)), Mode::Automatique);
        // L'échéance de root, lue par le compte : au-delà, plus rien ne vaut ; une horloge reculée non plus.
        let fin = t0 + TOUJOURS_DISCRET_MAX;
        assert_eq!(mode_effectif_a(td, &root(true, None), fin - 1), td);
        assert_eq!(mode_effectif_a(td, &root(true, None), fin), Mode::Automatique);
        assert_eq!(mode_effectif_a(td, &root(true, None), t0 - 3600), Mode::Automatique);
    }

    /// Une coupure écrite par le compte ne vaut que si root la tient aussi, jusqu'à la plus proche échéance.
    #[test]
    fn coupure_seulement_tenue_par_root() {
        let t0 = 1_800_000_000;
        let c = Coupure {
            depuis: t0,
            jusqu_a: None,
        };
        assert_eq!(
            coupure_effective(Etat::Coupee(c), &root(false, None), t0 + 10),
            Etat::Echue(c)
        );
        let k = CoupureTenue {
            depuis: t0,
            jusqu_a: Some(t0 + 3600),
        };
        assert_eq!(
            coupure_effective(Etat::Coupee(c), &root(false, Some(k)), t0 + 10),
            Etat::Coupee(Coupure {
                depuis: t0,
                jusqu_a: Some(t0 + 3600)
            })
        );
        // Échue chez root : échue pour le compte aussi, même « jusqu'à reprise » chez lui.
        assert_eq!(
            coupure_effective(Etat::Coupee(c), &root(false, Some(k)), t0 + 3600),
            Etat::Echue(c)
        );
        // Une horloge reculée bien avant la coupure de root : pas coupée.
        assert_eq!(
            coupure_effective(Etat::Coupee(c), &root(false, Some(k)), t0 - 3600),
            Etat::Echue(c)
        );
        assert!(matches!(
            coupure_effective(Etat::Coupee(c), &Tenue::NonVerifie("x".into()), t0),
            Etat::Illisible(_)
        ));
        // « Jusqu'à reprise » chez les deux : root la borne (`COUPURE_REPRISE_MAX`), le compte lit son échéance.
        let reprise = CoupureTenue {
            depuis: t0,
            jusqu_a: None,
        };
        let fin = t0 + COUPURE_REPRISE_MAX;
        assert_eq!(
            coupure_effective(Etat::Coupee(c), &root(false, Some(reprise)), t0 + 10),
            Etat::Coupee(Coupure {
                depuis: t0,
                jusqu_a: Some(fin)
            })
        );
        assert_eq!(
            coupure_effective(Etat::Coupee(c), &root(false, Some(reprise)), fin),
            Etat::Echue(c)
        );
        // Root qui tient une coupure ne coupe rien seul.
        assert_eq!(
            coupure_effective(Etat::EnMarche, &root(false, Some(k)), t0),
            Etat::EnMarche
        );
        assert_eq!(
            coupure_effective(Etat::Coupee(c), &Tenue::Compte(Sans::GardeAbsent), t0),
            Etat::Coupee(c)
        );
    }

    /// L'accord d'une baisse : la console, puis root ; root qui refuse, rien n'est accordé, et c'est dit.
    #[test]
    fn accord_fort_exige_console_et_root() {
        let mut dit = String::new();
        assert!(!accord_fort(false, || panic!("root demandé sans console"), |_| {}));
        assert!(!accord_fort(
            true,
            || Reponse::Refuse("non".into()),
            |r| dit = r.to_string()
        ));
        assert_eq!(dit, "non");
        assert!(accord_fort(true, || Reponse::Fait, |_| {}));
        assert!(accord_fort(true, || Reponse::SansCanal, |_| {}));
    }

    #[test]
    fn remontee_non_confirmee_apres_delai() {
        for c in [Some(code::REFUS), Some(code::ECHEC), Some(126), Some(127), None] {
            let message = || {
                let reponse = reponse_du_code(c, "motif");
                let mut journal = String::new();
                let Reponse::Refuse(t) = baisse_sans_reponse(&reponse, |motif| journal.push_str(motif)) else {
                    panic!("refus attendu");
                };
                assert!(!journal.is_empty());
                assert_eq!(reponse, Reponse::Refuse(journal));
                t
            };
            let fr = crate::langue::en_francais(message);
            let en = crate::langue::en_anglais(message);
            assert!(!fr.contains("rien n'a changé") && fr.contains("non confirmée"), "{fr}");
            assert!(!en.contains("nothing changed") && en.contains("not confirmed"), "{en}");
        }
    }

    /// Les codes de pkexec et du programme root : seul 0 est « fait ».
    #[test]
    fn codes_de_sortie() {
        assert_eq!(reponse_du_code(Some(0), ""), Reponse::Fait);
        for c in [None, Some(1), Some(2), Some(126), Some(127), Some(-1)] {
            assert!(matches!(reponse_du_code(c, "x\u{1b}[31m"), Reponse::Refuse(_)), "{c:?}");
        }
        // La limite chez root est une issue à part, pas un refus (ni une panne au journal des erreurs).
        assert_eq!(reponse_du_code(Some(code::LIMITE), "x"), Reponse::Limite);
        // Une baisse sans réponse au délai : jamais « rien n'a changé » ; la marge de root et l'issue de la remontée
        // redemandée sont dites.
        for (remontee, issue) in [
            (Reponse::Fait, "(faite)"),
            (Reponse::Refuse("x".into()), "(non confirmée)"),
            (Reponse::Refuse(String::new()), "(non confirmée)"),
        ] {
            let Reponse::Refuse(t) = baisse_sans_reponse(&remontee, |_| {}) else {
                panic!("{remontee:?} : pas un refus");
            };
            assert!(!t.contains("rien n'a changé"), "{t}");
            assert!(t.contains("Pas de réponse de root à temps"), "{t}");
            assert!(t.contains("dans les 30 s"), "{t}");
            assert!(t.ends_with(&format!("{issue}.")), "{t}");
        }
        let en = crate::langue::en_anglais(|| {
            baisse_sans_reponse(&Reponse::Fait, |_| panic!("succès journalisé comme refus"))
        });
        assert_eq!(
            en,
            Reponse::Refuse(
                "No answer from root in time: a lowering could still be written by root within 30 s; Vanguard asked \
                 for the raise again afterwards (done)."
                    .into()
            )
        );
        assert_eq!(avis(Reponse::Limite), AvisRoot::Limite);
        assert_eq!(avis(Reponse::Fait), AvisRoot::Compte);
        assert_eq!(avis(Reponse::SansCanal), AvisRoot::Sans);
        assert!(matches!(avis(Reponse::Refuse("x".into())), AvisRoot::SansReponse(_)));
        let Reponse::Refuse(t) = reponse_du_code(Some(code::REFUS), "\n  pourquoi\u{7}\n") else {
            panic!()
        };
        assert!(t.contains("pourquoi") && !t.contains('\u{7}'), "{t}");
    }

    /// Sous les essais, rien ne part vers root, et le budget reste celui du compte.
    #[test]
    fn rien_vers_root_sous_les_essais() {
        assert_eq!(tenue(), Tenue::Compte(Sans::Essais));
        assert_eq!(baisser_discret(), Reponse::SansCanal);
        assert_eq!(budget_commencer(Tache::Passe, Mode::Automatique), AvisRoot::Sans);
        assert_eq!(budget_tient(Tache::Passe, Mode::Automatique, None), AvisRoot::Sans);
    }

    /// Le budget relu chez root : non vérifié, la tâche tourne ; pas de report noté chez root, elle tourne aussi.
    #[test]
    fn budget_non_verifie_fait_tourner() {
        let m = crate::autotest::cache::Moment {
            mur: 1_800_000_000,
            demarrage: "d".into(),
            ms: 1_000_000,
        };
        // Non vérifié : pas de réponse qui compte (la tâche tourne, sans fausse limite) ; rien de compté : la limite.
        assert!(matches!(
            tient_dans(
                &Tenue::NonVerifie("x".into()),
                Tache::Passe,
                Mode::Automatique,
                Some(&m)
            ),
            AvisRoot::SansReponse(_)
        ));
        assert_eq!(
            tient_dans(&root(false, None), Tache::Passe, Mode::Automatique, Some(&m)),
            AvisRoot::Limite
        );
        let mut t = Tenu {
            v: FORME,
            ..Tenu::default()
        };
        assert!(crate::discret::racine_commencer(&mut t.budget, Tache::Passe, false, &m));
        assert_eq!(
            tient_dans(&Tenue::Root(t), Tache::Passe, Mode::Automatique, Some(&m)),
            AvisRoot::Compte
        );
    }

    /// Ce que la passe remet : une baisse que root tient encore sans le compte.
    #[test]
    fn passe_remet_ce_que_root_tient_seul() {
        let k = CoupureTenue {
            depuis: 1,
            jusqu_a: None,
        };
        let Tenue::Root(mut t) = root(true, Some(k)) else {
            panic!()
        };
        let tard = 1_800_000_000 + DELAI_ACCORD;
        assert_eq!(a_remettre(&t, Mode::Automatique, &Etat::EnMarche, tard), (true, true));
        let c = Coupure {
            depuis: 1,
            jusqu_a: None,
        };
        assert_eq!(
            a_remettre(&t, Mode::ToujoursDiscret, &Etat::Coupee(c), tard),
            (false, false)
        );
        assert_eq!(
            a_remettre(&Tenu::default(), Mode::Automatique, &Etat::EnMarche, tard),
            (false, false)
        );
        // Accordées à l'instant (le compte pas encore écrit) : la passe les laisse, le temps que le compte s'écrive.
        t.coupure = Some(CoupureTenue {
            depuis: tard,
            jusqu_a: None,
        });
        t.toujours_discret = Some(tard);
        assert_eq!(
            a_remettre(&t, Mode::Automatique, &Etat::EnMarche, tard + DELAI_ACCORD - 1),
            (false, false)
        );
        assert_eq!(
            a_remettre(&t, Mode::Automatique, &Etat::EnMarche, tard + DELAI_ACCORD),
            (true, true)
        );
    }

    /// Le bilan dit ce que root tient encore sans le compte : la règle de la passe (`DELAI_ACCORD` compris, pas de
    /// fausse alerte juste après l'accord), ce qui tient encore chez root, et le geste qui le remonte.
    #[test]
    fn bilan_dit_la_baisse_en_reserve() {
        let t0 = 1_800_000_000;
        let k = CoupureTenue {
            depuis: t0,
            jusqu_a: None,
        };
        let tenue = root(true, Some(k));
        let apres = t0 + DELAI_ACCORD + 1;
        // Root tient « Toujours discret », le compte est revenu en Automatique : dit, avec le geste qui le remonte.
        let p = discret_en_reserve(&tenue, Mode::Automatique, apres).unwrap_or_default();
        assert!(p.contains("Root tient encore « Toujours discret »"), "{p}");
        assert!(p.contains("sans mot de passe"), "{p}");
        assert!(p.contains("« vanguard parametres performance automatique »"), "{p}");
        assert!(p.contains("passe horaire"), "{p}");
        // En Normal, le geste garde le mode du compte (il ne le change pas).
        let p = discret_en_reserve(&tenue, Mode::Normal, apres).unwrap_or_default();
        assert!(p.contains("« vanguard parametres performance normal »"), "{p}");
        // Juste avant le délai : le compte s'écrit peut-être encore, rien n'est dit.
        assert_eq!(
            discret_en_reserve(&tenue, Mode::Automatique, t0 + DELAI_ACCORD - 1),
            None
        );
        // Le compte le tient aussi : rien de plus.
        assert_eq!(discret_en_reserve(&tenue, Mode::ToujoursDiscret, apres), None);
        // Échu chez root : il ne resservirait plus, rien n'est dit.
        assert_eq!(
            discret_en_reserve(&tenue, Mode::Automatique, t0 + TOUJOURS_DISCRET_MAX),
            None
        );
        // La coupure : le compte en marche (ou échue), dite ; le compte coupé aussi, rien.
        for compte in [
            Etat::EnMarche,
            Etat::Echue(Coupure {
                depuis: t0,
                jusqu_a: None,
            }),
        ] {
            let p = coupure_en_reserve(&tenue, &compte, apres).unwrap_or_default();
            assert!(p.contains("Root tient encore la coupure du temps réel"), "{p}");
            assert!(p.contains("« vanguard parametres temps-reel oui »"), "{p}");
        }
        let coupee = Etat::Coupee(Coupure {
            depuis: t0,
            jusqu_a: None,
        });
        assert_eq!(coupure_en_reserve(&tenue, &coupee, apres), None);
        assert_eq!(coupure_en_reserve(&tenue, &Etat::EnMarche, t0 + DELAI_ACCORD - 1), None);
        assert_eq!(
            coupure_en_reserve(&tenue, &Etat::EnMarche, t0 + COUPURE_REPRISE_MAX),
            None
        );
        // Root ne tient rien : rien.
        assert_eq!(discret_en_reserve(&root(false, None), Mode::Automatique, apres), None);
        assert_eq!(coupure_en_reserve(&root(false, None), &Etat::EnMarche, apres), None);
        // Le compte seul, ou un état root qui ne se vérifie pas : aucune phrase.
        for t in [Tenue::Compte(Sans::GardeAbsent), Tenue::NonVerifie("x".into())] {
            assert_eq!(discret_en_reserve(&t, Mode::Automatique, apres), None, "{t:?}");
            assert_eq!(coupure_en_reserve(&t, &Etat::EnMarche, apres), None, "{t:?}");
        }
        // En anglais : la phrase existe, sans français.
        let (d, c) = crate::langue::en_anglais(|| {
            (
                discret_en_reserve(&tenue, Mode::Automatique, apres).unwrap_or_default(),
                coupure_en_reserve(&tenue, &Etat::EnMarche, apres).unwrap_or_default(),
            )
        });
        assert!(d.contains("Root still holds “Always quiet”"), "{d}");
        assert!(d.contains("“vanguard settings performance automatic”"), "{d}");
        assert!(c.contains("Root still holds the real-time pause"), "{c}");
        assert!(c.contains("“vanguard settings real-time yes”"), "{c}");
        for e in [&d, &c] {
            for fr in ["tient", "compte", "mot de passe", "échéance", "parametres", "« ", " :"] {
                assert!(!e.contains(fr), "« {fr} » dans : {e}");
            }
        }
    }

    /// Les phrases qui disent qui tient l'état, dans les deux langues, sans texte vide.
    #[test]
    fn qui_tient_dit_la_barriere() {
        for t in [
            Tenue::Compte(Sans::GardeAbsent),
            Tenue::Compte(Sans::PolitiqueAbsente),
            Tenue::Compte(Sans::AutreCompte),
            Tenue::Compte(Sans::Systeme),
        ] {
            assert!(qui_tient(&t).contains("barrière"), "{t:?}");
        }
        assert!(qui_tient(&root(false, None)).contains("root"));
        assert!(qui_tient(&Tenue::NonVerifie("x".into())).contains("non vérifié"));
    }

    /// Le canal et l'état root lus dans un dossier jetable : chaque fichier qui ne se vérifie pas n'accorde rien.
    #[cfg(unix)]
    #[test]
    fn tenue_lue_et_verifiee() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let d = crate::essais::Jetable::nouveau("etat-root-tenue");
        let moi = std::fs::metadata(&*d).unwrap().uid();
        let racine = d.to_path_buf();
        let borne = racine.parent().unwrap().to_path_buf();
        std::fs::set_permissions(&racine, std::fs::Permissions::from_mode(0o755)).unwrap();
        let programme = racine.join("vanguard");
        let politique = racine.join("vanguard.policy");
        let reglages = racine.join("garde.json");
        let dossier = racine.join("etat");
        let lieux = linux::Lieux {
            programme: &programme,
            politique: &politique,
            reglages: &reglages,
            dossier: &dossier,
        };
        let lire = || linux::tenue_pour(Some(4242), &lieux, moi, &borne);
        let ecrire = |p: &std::path::Path, t: &str, mode: u32| {
            std::fs::write(p, t).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        assert_eq!(lire(), Tenue::Compte(Sans::GardeAbsent));
        // Le programme root caché (ou retiré à moitié) alors que les réglages, l'action polkit ou le dossier d'état
        // du garde restent : jamais l'ancienne barrière, « non vérifié ».
        for reste in [&reglages, &politique] {
            ecrire(reste, "x", 0o644);
            assert!(matches!(lire(), Tenue::NonVerifie(_)), "{}", reste.display());
            std::fs::remove_file(reste).unwrap();
        }
        std::fs::create_dir(&dossier).unwrap();
        assert!(matches!(lire(), Tenue::NonVerifie(_)), "dossier sans programme");
        ecrire(&programme, "x", 0o755);
        // L'action polkit cachée, le dossier d'état (créé avec elle) là : « non vérifié » aussi.
        assert!(matches!(lire(), Tenue::NonVerifie(_)), "dossier sans politique");
        std::fs::remove_dir(&dossier).unwrap();
        // Un garde d'avant l'état tenu par root : ni action, ni dossier.
        assert_eq!(lire(), Tenue::Compte(Sans::PolitiqueAbsente));
        // Un chemin qui ne se lit pas n'est pas un absent.
        if moi != 0 {
            let ferme = racine.join("ferme");
            std::fs::create_dir(&ferme).unwrap();
            std::fs::set_permissions(&ferme, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(linux::a_lui_seul(&ferme.join("x"), moi, &borne), Some(false));
            std::fs::set_permissions(&ferme, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        ecrire(&politique, "x", 0o644);
        assert!(matches!(lire(), Tenue::NonVerifie(_)), "réglages absents");
        let r = |compte: u32| {
            format!(r#"{{"version":1,"compte":{compte},"listes":"/x","refus":false,"permises":[],"vanguard":[]}}"#)
        };
        ecrire(&reglages, &r(7), 0o644);
        assert_eq!(lire(), Tenue::Compte(Sans::AutreCompte));
        assert_eq!(
            linux::tenue_pour(None, &lieux, moi, &borne),
            Tenue::Compte(Sans::AutreCompte)
        );
        ecrire(&reglages, &r(4242), 0o644);
        assert_eq!(
            lire(),
            Tenue::Root(Tenu {
                v: FORME,
                ..Tenu::default()
            })
        );
        std::fs::create_dir(&dossier).unwrap();
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o755)).unwrap();
        let etat = dossier.join("4242.json");
        ecrire(&etat, r#"{"v":1,"toujours_discret":1800000000}"#, 0o644);
        assert!(matches!(lire(), Tenue::Root(t) if t.toujours_discret == Some(1_800_000_000)));
        // Le fichier lui-même d'un autre propriétaire que celui attendu (root) : refusé, même si le chemin qui y
        // mène est sain.
        assert!(linux::lire_tenu(&etat, moi).unwrap().is_some());
        assert!(linux::lire_tenu(&etat, moi.wrapping_add(1)).is_err());
        // Inscriptible par d'autres, une autre forme, un champ inconnu, une coupure que Vanguard ne donne pas, un
        // lien : non vérifié.
        for (texte, mode) in [
            (r#"{"v":1,"toujours_discret":1}"#, 0o666),
            (r#"{"v":2}"#, 0o644),
            (r#"{"v":1,"autre":1}"#, 0o644),
            (r#"{"v":1,"coupure":{"depuis":10,"jusqu_a":5}}"#, 0o644),
            ("{", 0o644),
        ] {
            ecrire(&etat, texte, mode);
            assert!(matches!(lire(), Tenue::NonVerifie(_)), "{texte} {mode:o}");
        }
        std::fs::remove_file(&etat).unwrap();
        let ailleurs = racine.join("ailleurs.json");
        ecrire(&ailleurs, r#"{"v":1,"toujours_discret":1}"#, 0o644);
        std::os::unix::fs::symlink(&ailleurs, &etat).unwrap();
        assert!(matches!(lire(), Tenue::NonVerifie(_)), "lien");
        std::fs::remove_file(&etat).unwrap();
        // Le dossier, la politique ou le programme inscriptibles par d'autres : non vérifié.
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(lire(), Tenue::NonVerifie(_)), "dossier");
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&politique, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(lire(), Tenue::NonVerifie(_)), "politique");
        std::fs::set_permissions(&politique, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&programme, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(lire(), Tenue::NonVerifie(_)), "programme");
        // Un autre propriétaire attendu (root) : rien de ce dossier ne vaut.
        if moi != 0 {
            std::fs::set_permissions(&programme, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(matches!(
                linux::tenue_pour(Some(4242), &lieux, 0, &borne),
                Tenue::NonVerifie(_)
            ));
        }
    }
}
