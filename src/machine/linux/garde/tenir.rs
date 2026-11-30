//! Le programme root qui tient l'état du compte (`etat_root`) : `/opt/vanguard/garde/vanguard etat-root-discret|
//! etat-root-temps-reel|etat-root-remonter <ordre> …`, lancé par pkexec sous l'action polkit de son argv1
//! (`garde::politique` : une par baisse, une pour remonter), aiguillé tout au début de `main`, avant journal, passage
//! et réglages du compte. Un ordre qui n'est pas celui de son argv1 est refusé.
//!
//! Il exige euid 0, l'appelant posé par pkexec (PKEXEC_UID, l'uid réel de son parent), un compte non root égal à celui
//! que sert le garde (/etc/vanguard/garde.json), et des arguments exacts. L'argv1 de la remontée (l'action qui ne
//! demande rien) ne fait que remonter la protection ou consommer le budget : une baisse sous lui est refusée.
//! Une baisse va au journal des baisses (`<uid>.baisses`, que seules les baisses font tourner) avant son effet ; non
//! notée, rien ne change. Une remontée, elle, ne dépend de rien que l'appelant contrôle : son effet est écrit d'abord,
//! la note au journal (`<uid>.journal`) ensuite, même si elle échoue ; un ordre sans effet n'y va pas.
//!
//! Chaque baisse tenue a une échéance chez root (`etat_root::TOUJOURS_DISCRET_MAX`, `COUPURE_REPRISE_MAX`), retirée
//! seule au prochain ordre : une remontée empêchée ne laisse pas une baisse sans fin. Elle compte depuis le lancement
//! de pkexec (l'âge du processus, que `exec` garde), pas depuis l'écriture, et un programme root plus vieux que
//! `AGE_ACCORD_MAX` n'écrit aucune baisse : un pkexec arrêté pendant l'invite puis repris des heures plus tard ne
//! garde pas le mot de passe en réserve.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::ffi::OsString;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use crate::discret::Tache;
use crate::etat_root::{
    AGE_ACCORD_MAX, ARGV_DISCRET, ARGV_REMONTER, ARGV_TEMPS_REEL, CoupureTenue, DOSSIER, FORME, Tenu, code,
};
use crate::modele::Echec;
use crate::tr;

/// Le journal root, au plus, avant d'être gardé à côté (`.1`).
const JOURNAL_TAILLE_MAX: u64 = 256 << 10;
/// Le verrou de l'état attendu, au plus : au-delà, un refus net (un ordre gelé ne bloque pas les suivants sans fin).
pub(crate) const VERROU_DELAI: std::time::Duration = std::time::Duration::from_secs(10);

/// Un ordre du compte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ordre {
    BaisserDiscret,
    /// La coupure, et sa durée en secondes (`None` : jusqu'à reprise).
    BaisserTempsReel(Option<i64>),
    RemonterDiscret,
    RemonterTempsReel,
    /// Le premier report d'une tâche ; `true` : en « Toujours discret » chez le compte.
    Commencer(Tache, bool),
    Finir(Tache),
}

impl Ordre {
    /// Une baisse de protection : seulement sous l'argv1 de son action `auth_admin`.
    fn baisse(self) -> bool {
        matches!(self, Ordre::BaisserDiscret | Ordre::BaisserTempsReel(_))
    }

    /// Le seul argv1 sous lequel l'ordre se reçoit : chaque baisse le sien (la fenêtre du mot de passe a dit
    /// laquelle), la remontée et le budget celui de l'action qui ne demande rien.
    fn argv1(self) -> &'static str {
        match self {
            Ordre::BaisserDiscret => ARGV_DISCRET,
            Ordre::BaisserTempsReel(_) => ARGV_TEMPS_REEL,
            _ => ARGV_REMONTER,
        }
    }

    /// Tel qu'il va au journal.
    fn texte(self) -> String {
        match self {
            Ordre::BaisserDiscret => "baisser discret".into(),
            Ordre::BaisserTempsReel(s) => {
                format!("baisser temps-reel {}", s.map_or("reprise".into(), |s| s.to_string()))
            }
            Ordre::RemonterDiscret => "remonter discret".into(),
            Ordre::RemonterTempsReel => "remonter temps-reel".into(),
            Ordre::Commencer(t, td) => format!(
                "commencer {} {}",
                t.cle(),
                if td { "toujours-discret" } else { "automatique" }
            ),
            Ordre::Finir(t) => format!("finir {}", t.cle()),
        }
    }
}

/// Lit l'ordre, exactement : un argument de trop, une tâche, une durée ou un mode inconnus, un ordre sous un autre
/// argv1 que le sien (une baisse sous celui de la remontée ou de l'autre baisse, une remontée sous celui d'une
/// baisse) : refusé.
pub(crate) fn lire_ordre(argv1: &str, reste: &[&str]) -> Option<Ordre> {
    let o = match reste {
        ["discret"] if argv1 == ARGV_DISCRET => Ordre::BaisserDiscret,
        ["temps-reel", "3600"] => Ordre::BaisserTempsReel(Some(3600)),
        ["temps-reel", "14400"] => Ordre::BaisserTempsReel(Some(14_400)),
        ["temps-reel", "reprise"] => Ordre::BaisserTempsReel(None),
        ["discret"] => Ordre::RemonterDiscret,
        ["temps-reel"] => Ordre::RemonterTempsReel,
        ["commencer", t, m] => Ordre::Commencer(
            Tache::depuis_cle(t)?,
            match *m {
                "toujours-discret" => true,
                "automatique" => false,
                _ => return None,
            },
        ),
        ["finir", t] => Ordre::Finir(Tache::depuis_cle(t)?),
        _ => return None,
    };
    (argv1 == o.argv1()).then_some(o)
}

/// L'effet d'un ordre sur l'état tenu (`maintenant` : l'heure de root ; `accord` : celle du lancement de pkexec, la
/// date d'une baisse ; `moment` : ses horloges). Rend le code de sortie. Une baisse échue (coupure, « Toujours
/// discret ») est retirée à chaque ordre ; une baisse redonnée repart de son nouvel accord.
pub(crate) fn appliquer(
    t: &mut Tenu,
    o: Ordre,
    maintenant: i64,
    accord: i64,
    moment: Option<&crate::autotest::cache::Moment>,
) -> i32 {
    t.v = FORME;
    t.retirer_echu(maintenant);
    match o {
        Ordre::BaisserDiscret => t.toujours_discret = Some(accord),
        Ordre::BaisserTempsReel(s) => {
            t.coupure = Some(CoupureTenue {
                depuis: accord,
                jusqu_a: s.map(|s| accord.saturating_add(s)),
            });
        }
        Ordre::RemonterDiscret => t.toujours_discret = None,
        Ordre::RemonterTempsReel => t.coupure = None,
        Ordre::Commencer(tache, td) => {
            // Sans horloges lisibles, rien ne se compte : la tâche tourne.
            let Some(m) = moment else {
                return code::LIMITE;
            };
            let toujours = td && t.toujours_discret.is_some();
            if !crate::discret::racine_commencer(&mut t.budget, tache, toujours, m) {
                return code::LIMITE;
            }
        }
        Ordre::Finir(tache) => crate::discret::racine_finir(&mut t.budget, tache, moment, maintenant),
    }
    code::FAIT
}

/// Le compte appelant, posé par pkexec : PKEXEC_UID, non root, et l'uid réel du parent (le Vanguard qui demande).
fn appelant() -> Option<u32> {
    let uid: u32 = std::env::var("PKEXEC_UID").ok()?.trim().parse().ok()?;
    let parent = std::os::unix::process::parent_id();
    let status = crate::socle::lire_texte(format!("/proc/{parent}/status")).ok()?;
    (uid != 0 && super::poser::uid_reel(&status) == Some(uid)).then_some(uid)
}

/// Dit sur la sortie d'erreur, sans paniquer si l'appelant l'a fermée.
fn dire(texte: &str) {
    let _ = writeln!(std::io::stderr(), "vanguard: {texte}");
}

fn refuser(pourquoi: &str) -> i32 {
    dire(pourquoi);
    code::REFUS
}

/// Le programme root : rend le code de sortie.
pub(crate) fn servir(argv1: &str, reste: &[OsString]) -> i32 {
    if crate::socle::euid() != 0 {
        return refuser(tr!("root seulement", "root only"));
    }
    // Avant tout : plus de terminal, ni masque, ni plafonds de l'appelant.
    let abri = crate::socle::a_l_abri_de_l_appelant();
    let Some(uid) = appelant() else {
        return refuser(tr!(
            "appelant inconnu (pkexec seulement)",
            "unknown caller (pkexec only)"
        ));
    };
    let reste: Option<Vec<&str>> = reste.iter().map(|a| a.to_str()).collect();
    let Some(ordre) = reste.and_then(|r| lire_ordre(argv1, &r)) else {
        return refuser(tr!("ordre inconnu", "unknown order"));
    };
    // Une baisse ne se fait que dans un processus remis à l'abri ; une remontée se fait quoi qu'il en soit.
    if let Err(quoi) = abri
        && ordre.baisse()
    {
        return refuser(&format!(
            "{} ({quoi})",
            tr!(
                "le programme root n'a pas pu se remettre à l'abri de l'appelant",
                "the root program could not shield itself from the caller"
            )
        ));
    }
    let sert = crate::socle::lire_ordinaire(Path::new(super::REGLAGES), super::REGLAGES_TAILLE_MAX)
        .ok()
        .and_then(|o| super::Reglages::lire(&String::from_utf8_lossy(&o)))
        .is_some_and(|r| r.compte == uid);
    if !sert {
        return refuser(tr!(
            "le garde ne sert pas ce compte",
            "the guard does not serve this account"
        ));
    }
    let lieu = Lieu {
        dossier: Path::new(DOSSIER),
        proprietaire: 0,
        groupe: crate::socle::personnel::groupe_de(uid),
        delai: VERROU_DELAI,
    };
    match tenir(&lieu, uid, ordre, crate::socle::processus::age) {
        Ok(c) => c,
        Err(e) => {
            dire(&e.to_string());
            code::ECHEC
        }
    }
}

/// Où et comment root tient l'état.
pub(crate) struct Lieu<'a> {
    pub dossier: &'a Path,
    /// Root (0), ou le compte des essais.
    pub proprietaire: u32,
    /// Le groupe principal du compte servi : il lit son état (0640), sans plus. `None` (compte inconnu) : 0600, le
    /// compte ne lit rien et n'a donc aucune baisse (« non vérifié »).
    pub groupe: Option<u32>,
    /// Le verrou attendu au plus (`VERROU_DELAI`).
    pub delai: std::time::Duration,
}

/// L'ordre fait sous le verrou du compte, dans `lieu.dossier` (à `lieu.proprietaire` seul) : l'état relu (douteux :
/// refait au plus protecteur, sans baisse), une baisse notée avant son effet, l'effet écrit, puis une remontée notée.
/// `age` lit l'âge du programme root (`socle::processus::age` ; les essais le donnent) : lu sous le verrou, au même
/// instant que l'heure, il refuse une baisse plus vieille que `AGE_ACCORD_MAX` ou d'âge illisible, et la date. Une
/// remontée et le budget ne sont jamais refusés pour lui.
pub(crate) fn tenir(
    lieu: &Lieu<'_>,
    uid: u32,
    ordre: Ordre,
    age: impl FnOnce() -> Option<std::time::Duration>,
) -> Result<i32, Echec> {
    const ICI: &str = "etat-root/tenir";
    let dossier = lieu.dossier;
    if lieu.proprietaire == 0 {
        super::poser::dossier_root(dossier)?;
    } else if crate::etat_root::linux::a_lui_seul(dossier, lieu.proprietaire, dossier.parent().unwrap_or(dossier))
        != Some(true)
    {
        return Err(Echec::refuse(
            ICI,
            tr!(
                "le dossier de l'état n'est pas à lui seul",
                "the state folder is not its own"
            ),
        ));
    }
    let verrou = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dossier.join(format!("{uid}.lock")))
        .map_err(|e| Echec::ecriture(ICI, &e))?;
    prendre(&verrou, lieu.delai)?;
    // L'heure et l'âge au même instant, sous le verrou : un gel avant ce point est vu (l'âge a grandi), un gel après ne
    // change plus la date de la baisse, celle du lancement.
    let maintenant = i64::try_from(super::maintenant()).unwrap_or(i64::MAX);
    let age = age();
    let lancement = age
        .and_then(|a| i64::try_from(a.as_secs()).ok())
        .map(|a| maintenant.saturating_sub(a));
    if ordre.baisse() {
        match age {
            Some(a) if a <= AGE_ACCORD_MAX => {}
            Some(a) => {
                return Ok(refuser(&crate::trf!(
                    "baisse trop tardive : pkexec lancé il y a {} s, {} s au plus après l'accord ; rien n'a changé",
                    "lowering too late: pkexec started {} s ago, {} s at most after consent; nothing changed",
                    a.as_secs(),
                    AGE_ACCORD_MAX.as_secs()
                )));
            }
            None => {
                return Ok(refuser(tr!(
                    "l'âge du programme root ne se lit pas : sans lui, une baisse ne se date pas ; rien n'a changé",
                    "the root program's age cannot be read: without it, a lowering cannot be dated; nothing changed"
                )));
            }
        }
    }
    // Une baisse a son lancement (vérifié ci-dessus) ; le reste ne s'en sert pas.
    let accord = lancement.unwrap_or(maintenant);
    effacer_restes(dossier, uid);
    let chemin = dossier.join(format!("{uid}.json"));
    let (mut t, refait) = match crate::etat_root::linux::lire_tenu(&chemin, lieu.proprietaire) {
        Ok(Some(t)) => (t, None),
        Ok(None) => (
            Tenu {
                v: FORME,
                ..Tenu::default()
            },
            None,
        ),
        // Un état qui ne se lit pas : aucune baisse, le budget du jour pris (le plus protecteur).
        Err(e) => (
            Tenu {
                v: FORME,
                toujours_discret: None,
                coupure: None,
                budget: crate::discret::racine_refait(maintenant),
            },
            Some(e.to_string()),
        ),
    };
    let ligne = serde_json::json!({
        "t": maintenant,
        "lancement": lancement,
        "ordre": ordre.texte(),
        "parent": std::os::unix::process::parent_id(),
        "refait": refait,
    })
    .to_string();
    if ordre.baisse() {
        noter(&dossier.join(format!("{uid}.baisses")), &ligne).map_err(|e| Echec::ecriture(ICI, &e))?;
    }
    let avant = t.clone();
    let c = appliquer(
        &mut t,
        ordre,
        maintenant,
        accord,
        crate::autotest::cache::Moment::maintenant().as_ref(),
    );
    let change = t != avant || refait.is_some();
    if change {
        let texte = serde_json::to_string_pretty(&t).map_err(|e| Echec::echoue(ICI, e.to_string()))?;
        let mode = if lieu.groupe.is_some() { 0o640 } else { 0o600 };
        super::poser::ecrire_root_pour(&chemin, texte.as_bytes(), mode, lieu.groupe)?;
    }
    if !ordre.baisse()
        && change
        && let Err(e) = noter(&dossier.join(format!("{uid}.journal")), &ligne)
    {
        // L'effet est écrit : la note manquée est dite, sans rien défaire.
        dire(&format!(
            "{} ({e})",
            tr!("non noté au journal root", "not noted in the root journal")
        ));
    }
    Ok(c)
}

/// Le verrou, attendu `delai` au plus : un ordre gelé (arrêté, ralenti) ne bloque pas les suivants sans fin.
fn prendre(verrou: &std::fs::File, delai: std::time::Duration) -> Result<(), Echec> {
    const ICI: &str = "etat-root/tenir";
    let fin = std::time::Instant::now().checked_add(delai);
    loop {
        match verrou.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) if fin.is_some_and(|f| std::time::Instant::now() < f) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(Echec::refuse(
                    ICI,
                    tr!(
                        "l'état est tenu par un autre ordre qui ne finit pas : rien n'a changé",
                        "the state is held by another order that does not finish: nothing changed"
                    ),
                ));
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(Echec::ecriture(ICI, &e)),
        }
    }
}

/// Les fichiers temporaires qu'un ordre interrompu a laissés (`<uid>.tmp-<pid>`), effacés sous le verrou.
fn effacer_restes(dossier: &Path, uid: u32) {
    let prefixe = format!("{uid}.tmp-");
    let Ok(liste) = std::fs::read_dir(dossier) else {
        return;
    };
    for e in liste.flatten() {
        if e.file_name().to_str().is_some_and(|n| n.starts_with(&prefixe)) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Une ligne au journal root (0600 : root seul le lit), vraiment écrite (sync) ; au-delà de `JOURNAL_TAILLE_MAX`,
/// l'ancien est gardé à côté (`.1`).
fn noter(chemin: &Path, ligne: &str) -> std::io::Result<()> {
    if std::fs::symlink_metadata(chemin).is_ok_and(|m| m.is_file() && m.len() > JOURNAL_TAILLE_MAX) {
        let mut ancien = chemin.as_os_str().to_owned();
        ancien.push(".1");
        std::fs::rename(chemin, ancien)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(chemin)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != crate::socle::euid() {
        return Err(std::io::Error::other(tr!(
            "journal à un autre propriétaire",
            "journal owned by someone else"
        )));
    }
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    writeln!(f, "{ligne}")?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autotest::cache::Moment;

    const T0: i64 = 1_800_000_000;

    /// Un programme root lancé il y a une seconde : l'accord est frais.
    #[allow(clippy::unnecessary_wraps)]
    fn jeune() -> Option<std::time::Duration> {
        Some(std::time::Duration::from_secs(1))
    }

    fn moment(mur: i64, ms: u64) -> Moment {
        Moment {
            mur,
            demarrage: "d".into(),
            ms,
        }
    }

    /// Les ordres se lisent exactement ; une baisse n'arrive que sous l'argv1 de l'action `auth_admin`.
    #[test]
    fn ordres_lus_exactement() {
        let d = ARGV_DISCRET;
        let b = ARGV_TEMPS_REEL;
        let r = ARGV_REMONTER;
        assert_eq!(lire_ordre(d, &["discret"]), Some(Ordre::BaisserDiscret));
        assert_eq!(
            lire_ordre(b, &["temps-reel", "3600"]),
            Some(Ordre::BaisserTempsReel(Some(3600)))
        );
        assert_eq!(
            lire_ordre(b, &["temps-reel", "reprise"]),
            Some(Ordre::BaisserTempsReel(None))
        );
        // Une baisse sous l'action de l'autre baisse : refusée (la fenêtre du mot de passe disait l'autre).
        assert_eq!(lire_ordre(d, &["temps-reel", "reprise"]), None);
        assert_eq!(lire_ordre(d, &["temps-reel", "3600"]), None);
        assert_eq!(lire_ordre(b, &["discret"]), None);
        assert_eq!(lire_ordre(r, &["discret"]), Some(Ordre::RemonterDiscret));
        assert_eq!(lire_ordre(r, &["temps-reel"]), Some(Ordre::RemonterTempsReel));
        assert_eq!(
            lire_ordre(r, &["commencer", "passe", "automatique"]),
            Some(Ordre::Commencer(Tache::Passe, false))
        );
        assert_eq!(lire_ordre(r, &["finir", "listes"]), Some(Ordre::Finir(Tache::Listes)));
        // Une baisse sous l'action qui ne demande rien : refusée.
        assert_eq!(lire_ordre(r, &["temps-reel", "3600"]), None);
        assert_eq!(lire_ordre(r, &["temps-reel", "reprise"]), None);
        // Une remontée ou le budget sous l'action d'une baisse : refusés aussi (une action, un sens).
        assert_eq!(lire_ordre(b, &["temps-reel"]), None);
        assert_eq!(lire_ordre(b, &["commencer", "passe", "automatique"]), None);
        assert_eq!(lire_ordre(d, &["commencer", "passe", "automatique"]), None);
        assert_eq!(lire_ordre(d, &["finir", "listes"]), None);
        // Durée, tâche, mode inconnus, un argument de trop, un argv1 inconnu.
        for (a, reste) in [
            (b, &["temps-reel", "7200"][..]),
            (b, &["temps-reel", "3600", "x"][..]),
            (d, &["discret", "x"][..]),
            ("etat-root-baisser", &["discret"][..]),
            (r, &["commencer", "autre", "automatique"][..]),
            (r, &["commencer", "passe", "normal"][..]),
            (r, &["commencer", "passe"][..]),
            (r, &["finir"][..]),
            (r, &[][..]),
            ("garde-servir", &["discret"][..]),
        ] {
            assert_eq!(lire_ordre(a, reste), None, "{a} {reste:?}");
        }
    }

    /// Les effets : baisser, remonter ; une coupure échue retirée, « jusqu'à reprise » comprise après
    /// `COUPURE_REPRISE_MAX` ; « Toujours discret » échu après `TOUJOURS_DISCRET_MAX`, retiré au prochain ordre.
    #[test]
    fn effets_des_ordres() {
        let mut t = Tenu::default();
        assert_eq!(appliquer(&mut t, Ordre::BaisserDiscret, T0, T0, None), code::FAIT);
        assert_eq!(
            appliquer(&mut t, Ordre::BaisserDiscret, T0 + 5, T0 + 5, None),
            code::FAIT
        );
        assert_eq!(
            t.toujours_discret,
            Some(T0 + 5),
            "redonnée : repart de son nouvel accord"
        );
        assert_eq!(t.v, FORME);
        appliquer(&mut t, Ordre::BaisserTempsReel(Some(3600)), T0, T0, None);
        assert_eq!(
            t.coupure,
            Some(CoupureTenue {
                depuis: T0,
                jusqu_a: Some(T0 + 3600)
            })
        );
        appliquer(&mut t, Ordre::RemonterDiscret, T0 + 3600, T0 + 3600, None);
        assert_eq!(t.toujours_discret, None);
        assert_eq!(t.coupure, None, "échue : retirée");
        appliquer(&mut t, Ordre::BaisserTempsReel(None), T0, T0, None);
        appliquer(&mut t, Ordre::RemonterTempsReel, T0, T0, None);
        assert_eq!(t.coupure, None);
        // « Jusqu'à reprise » : tenue 24 heures au plus chez root.
        let max = crate::etat_root::COUPURE_REPRISE_MAX;
        appliquer(&mut t, Ordre::BaisserTempsReel(None), T0, T0, None);
        appliquer(&mut t, Ordre::Finir(Tache::Passe), T0 + max - 1, T0 + max - 1, None);
        assert!(t.coupure.is_some());
        appliquer(&mut t, Ordre::Finir(Tache::Passe), T0 + max, T0 + max, None);
        assert_eq!(t.coupure, None, "jusqu'à reprise : bornée");
        // « Toujours discret » : 7 jours au plus.
        let max = crate::etat_root::TOUJOURS_DISCRET_MAX;
        appliquer(&mut t, Ordre::BaisserDiscret, T0, T0, None);
        appliquer(&mut t, Ordre::Finir(Tache::Passe), T0 + max - 1, T0 + max - 1, None);
        assert_eq!(t.toujours_discret, Some(T0));
        appliquer(&mut t, Ordre::Finir(Tache::Passe), T0 + max, T0 + max, None);
        assert_eq!(t.toujours_discret, None, "échu");
        // Une baisse datée de son accord (le lancement de pkexec), pas de son écriture : l'échéance en part.
        appliquer(&mut t, Ordre::BaisserTempsReel(Some(3600)), T0, T0 - 10, None);
        assert_eq!(
            t.coupure,
            Some(CoupureTenue {
                depuis: T0 - 10,
                jusqu_a: Some(T0 + 3590)
            })
        );
        appliquer(&mut t, Ordre::BaisserDiscret, T0, T0 - 10, None);
        assert_eq!(t.toujours_discret, Some(T0 - 10));
        // Une horloge reculée bien avant l'accord : rien ne tient.
        appliquer(&mut t, Ordre::BaisserDiscret, T0, T0, None);
        appliquer(&mut t, Ordre::Finir(Tache::Passe), T0 - 3600, T0 - 3600, None);
        assert_eq!(t.toujours_discret, None);
    }

    /// Le budget tenu par root : 6 heures par jour, que le compte efface ou non ses propres fichiers ; sans horloges,
    /// la tâche tourne ; « Toujours discret » ne vaut que si root le tient.
    #[test]
    fn budget_de_root() {
        let mut t = Tenu::default();
        let debut = moment(T0, 1_000_000);
        assert_eq!(
            appliquer(&mut t, Ordre::Commencer(Tache::Passe, false), T0, T0, None),
            code::LIMITE
        );
        assert_eq!(
            appliquer(&mut t, Ordre::Commencer(Tache::Passe, false), T0, T0, Some(&debut)),
            code::FAIT
        );
        // 5 heures d'attente, puis la fin.
        let apres = moment(T0 + 5 * 3600, 1_000_000 + 5 * 3600 * 1000);
        assert_eq!(
            appliquer(&mut t, Ordre::Finir(Tache::Passe), apres.mur, apres.mur, Some(&apres)),
            code::FAIT
        );
        // Un nouveau report : il reste 1 heure ; à 6 heures, la limite.
        assert_eq!(
            appliquer(
                &mut t,
                Ordre::Commencer(Tache::Passe, false),
                apres.mur,
                apres.mur,
                Some(&apres)
            ),
            code::FAIT
        );
        let tard = moment(T0 + 6 * 3600 + 60, 1_000_000 + (6 * 3600 + 60) * 1000);
        assert!(!crate::discret::racine_tient(
            &t.budget,
            Tache::Passe,
            crate::discret::Mode::Automatique,
            Some(&tard)
        ));
        assert_eq!(
            appliquer(
                &mut t,
                Ordre::Commencer(Tache::Passe, false),
                tard.mur,
                tard.mur,
                Some(&tard)
            ),
            code::LIMITE
        );
        // « Toujours discret » demandé par le compte sans que root le tienne : la règle des 24 heures reste.
        assert_eq!(
            appliquer(
                &mut t,
                Ordre::Commencer(Tache::Passe, true),
                tard.mur,
                tard.mur,
                Some(&tard)
            ),
            code::LIMITE
        );
        // Tenu par root : seul le report en cours compte.
        t.toujours_discret = Some(T0);
        assert_eq!(
            appliquer(
                &mut t,
                Ordre::Commencer(Tache::Passe, true),
                tard.mur,
                tard.mur,
                Some(&tard)
            ),
            code::FAIT
        );
    }

    /// Dans un dossier jetable : une baisse notée à part avant son effet ; un état douteux refait au plus protecteur
    /// (aucune baisse, le budget du jour pris) ; un journal des baisses qui ne s'écrit pas, rien ne change ; une
    /// remontée écrite même si sa note échoue ; un ordre sans effet pas noté ; l'état lisible par le groupe du compte
    /// seul, les journaux par root seul ; les restes d'un ordre interrompu effacés.
    #[test]
    fn tenir_dans_un_dossier_jetable() {
        let d = crate::essais::Jetable::nouveau("etat-root-tenir");
        let m = std::fs::metadata(&*d).unwrap();
        let moi = m.uid();
        if moi == 0 {
            return crate::essais::saute("lancé en root : le dossier jetable serait à root");
        }
        // Un autre groupe que celui que le fichier aurait de lui-même (le principal), s'il y en a un : l'état lui est
        // vraiment donné.
        let groupe = crate::socle::lire_texte("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines().find_map(|l| l.strip_prefix("Groups:")).and_then(|g| {
                    g.split_whitespace()
                        .filter_map(|n| n.parse::<u32>().ok())
                        .find(|&n| n != m.gid())
                })
            })
            .unwrap_or(m.gid());
        let dossier = d.join("etat");
        std::fs::create_dir(&dossier).unwrap();
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o755)).unwrap();
        let lieu = Lieu {
            dossier: &dossier,
            proprietaire: moi,
            groupe: Some(groupe),
            delai: std::time::Duration::from_millis(200),
        };
        let mode = |n: &str| std::fs::metadata(dossier.join(n)).unwrap().mode() & 0o777;
        let lire = || {
            crate::etat_root::linux::lire_tenu(&dossier.join("4242.json"), moi)
                .unwrap()
                .unwrap()
        };
        // Une remontée sans rien à remonter : aucun effet, rien de noté ni d'écrit.
        assert_eq!(tenir(&lieu, 4242, Ordre::RemonterDiscret, jeune), Ok(code::FAIT));
        assert!(!dossier.join("4242.journal").exists() && !dossier.join("4242.json").exists());
        std::fs::write(dossier.join("4242.tmp-99999"), "reste").unwrap();
        assert_eq!(tenir(&lieu, 4242, Ordre::BaisserDiscret, jeune), Ok(code::FAIT));
        assert!(!dossier.join("4242.tmp-99999").exists(), "reste effacé");
        assert!(lire().toujours_discret.is_some());
        let baisses = std::fs::read_to_string(dossier.join("4242.baisses")).unwrap();
        assert!(baisses.contains("baisser discret"), "{baisses}");
        assert!(
            !dossier.join("4242.journal").exists(),
            "une baisse ne va qu'au journal des baisses"
        );
        assert_eq!(mode("4242.lock"), 0o600);
        assert_eq!(mode("4242.baisses"), 0o600);
        assert_eq!(mode("4242.json"), 0o640);
        assert_eq!(std::fs::metadata(dossier.join("4242.json")).unwrap().gid(), groupe);
        // Une remontée : au journal, jamais à celui des baisses (qu'elle ne fait donc pas tourner).
        assert_eq!(tenir(&lieu, 4242, Ordre::RemonterDiscret, jeune), Ok(code::FAIT));
        assert!(
            std::fs::read_to_string(dossier.join("4242.journal"))
                .unwrap()
                .contains("remonter discret")
        );
        assert_eq!(std::fs::read_to_string(dossier.join("4242.baisses")).unwrap(), baisses);
        assert_eq!(mode("4242.journal"), 0o600);
        // Douteux : refait, sans la baisse, et dit au journal.
        std::fs::write(dossier.join("4242.json"), "{").unwrap();
        assert_eq!(tenir(&lieu, 4242, Ordre::RemonterTempsReel, jeune), Ok(code::FAIT));
        assert_eq!(lire().toujours_discret, None);
        assert!(
            std::fs::read_to_string(dossier.join("4242.journal"))
                .unwrap()
                .contains("refait")
        );
        // Le journal des baisses n'est pas un fichier : la baisse ne se fait pas.
        std::fs::remove_file(dossier.join("4242.baisses")).unwrap();
        std::fs::create_dir(dossier.join("4242.baisses")).unwrap();
        let avant = std::fs::read(dossier.join("4242.json")).unwrap();
        assert!(tenir(&lieu, 4242, Ordre::BaisserDiscret, jeune).is_err());
        assert_eq!(std::fs::read(dossier.join("4242.json")).unwrap(), avant);
        // Le journal des remontées n'est pas un fichier : la remontée se fait quand même.
        std::fs::remove_dir(dossier.join("4242.baisses")).unwrap();
        assert_eq!(tenir(&lieu, 4242, Ordre::BaisserTempsReel(None), jeune), Ok(code::FAIT));
        std::fs::remove_file(dossier.join("4242.journal")).unwrap();
        std::fs::create_dir(dossier.join("4242.journal")).unwrap();
        assert_eq!(tenir(&lieu, 4242, Ordre::RemonterTempsReel, jeune), Ok(code::FAIT));
        assert_eq!(lire().coupure, None, "remontée écrite malgré la note manquée");
        // Un compte sans groupe connu : son état reste à root seul.
        let sans_groupe = Lieu { groupe: None, ..lieu };
        assert_eq!(
            tenir(&sans_groupe, 4244, Ordre::BaisserTempsReel(Some(3600)), jeune),
            Ok(code::FAIT)
        );
        assert_eq!(mode("4244.json"), 0o600);
        // Un « Toujours discret » échu : retiré au prochain ordre, quel qu'il soit.
        let vieux = super::super::maintenant().cast_signed() - crate::etat_root::TOUJOURS_DISCRET_MAX - 1;
        std::fs::write(
            dossier.join("4242.json"),
            format!(r#"{{"v":1,"toujours_discret":{vieux}}}"#),
        )
        .unwrap();
        std::fs::set_permissions(dossier.join("4242.json"), std::fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            tenir(&sans_groupe, 4242, Ordre::Finir(Tache::Passe), jeune),
            Ok(code::FAIT)
        );
        assert_eq!(lire().toujours_discret, None, "échu : retiré");
        // Le verrou tenu ailleurs (un ordre gelé) : refus net après le délai, rien n'attend sans fin.
        let autre = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dossier.join("4242.lock"))
            .unwrap();
        autre.lock().unwrap();
        let debut = std::time::Instant::now();
        assert!(tenir(&sans_groupe, 4242, Ordre::RemonterDiscret, jeune).is_err());
        assert!(debut.elapsed() < std::time::Duration::from_secs(5));
        drop(autre);
        // Un dossier que d'autres peuvent écrire : refusé.
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(tenir(&sans_groupe, 4243, Ordre::RemonterDiscret, jeune).is_err());
    }

    /// L'âge de l'accord : une baisse écrite par un programme root plus vieux que `AGE_ACCORD_MAX` (un pkexec arrêté
    /// pendant l'invite, repris bien plus tard), ou d'âge illisible, est refusée sans rien noter ni écrire ; une baisse
    /// à temps est datée du lancement de pkexec, pas de son écriture ; une remontée et le budget ne sont jamais refusés
    /// pour l'âge.
    #[test]
    fn age_de_l_accord() {
        use std::time::Duration;
        let d = crate::essais::Jetable::nouveau("etat-root-age");
        let m = std::fs::metadata(&*d).unwrap();
        let moi = m.uid();
        if moi == 0 {
            return crate::essais::saute("lancé en root : le dossier jetable serait à root");
        }
        let dossier = d.join("etat");
        std::fs::create_dir(&dossier).unwrap();
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o755)).unwrap();
        let lieu = Lieu {
            dossier: &dossier,
            proprietaire: moi,
            groupe: Some(m.gid()),
            delai: Duration::from_millis(200),
        };
        let lire = || {
            crate::etat_root::linux::lire_tenu(&dossier.join("4242.json"), moi)
                .unwrap()
                .unwrap()
        };
        let empreinte = || ["4242.json", "4242.baisses"].map(|n| std::fs::read(dossier.join(n)).unwrap());
        let horloge = || super::super::maintenant().cast_signed();
        // Un état de départ : une baisse à temps puis sa remontée, pour que les deux fichiers existent.
        assert_eq!(
            tenir(&lieu, 4242, Ordre::BaisserTempsReel(Some(3600)), jeune),
            Ok(code::FAIT)
        );
        assert_eq!(tenir(&lieu, 4242, Ordre::RemonterTempsReel, jeune), Ok(code::FAIT));
        let avant = empreinte();
        // Trop vieille d'une seconde, ou d'âge illisible : refusée, rien de noté ni d'écrit.
        let trop_vieux = || Some(AGE_ACCORD_MAX + Duration::from_secs(1));
        for ordre in [
            Ordre::BaisserTempsReel(None),
            Ordre::BaisserTempsReel(Some(3600)),
            Ordre::BaisserDiscret,
        ] {
            assert_eq!(tenir(&lieu, 4242, ordre, trop_vieux), Ok(code::REFUS), "{ordre:?}");
            assert_eq!(empreinte(), avant, "{ordre:?} trop vieille : rien d'écrit");
            assert_eq!(tenir(&lieu, 4242, ordre, || None), Ok(code::REFUS), "{ordre:?}");
            assert_eq!(empreinte(), avant, "{ordre:?} d'âge illisible : rien d'écrit");
        }
        // À temps (lancée il y a 10 s) : datée du lancement, et la ligne des baisses dit les deux heures.
        let (debut, t) = (
            horloge(),
            tenir(&lieu, 4242, Ordre::BaisserTempsReel(None), || {
                Some(Duration::from_secs(10))
            }),
        );
        let fin = horloge();
        assert_eq!(t, Ok(code::FAIT));
        let c = lire().coupure.expect("coupure tenue");
        assert!(
            (debut - 10..=fin - 10).contains(&c.depuis),
            "datée du lancement : {} pas dans {}..={}",
            c.depuis,
            debut - 10,
            fin - 10
        );
        let baisses = std::fs::read_to_string(dossier.join("4242.baisses")).unwrap();
        let ligne: serde_json::Value = serde_json::from_str(baisses.lines().last().unwrap()).unwrap();
        assert_eq!(ligne["lancement"].as_i64(), Some(c.depuis), "{ligne}");
        assert_eq!(ligne["t"].as_i64(), Some(c.depuis + 10), "{ligne}");
        // La borne elle-même passe, datée d'autant.
        assert_eq!(
            tenir(&lieu, 4242, Ordre::BaisserDiscret, || Some(AGE_ACCORD_MAX)),
            Ok(code::FAIT)
        );
        let td = lire().toujours_discret.expect("tenu");
        let age_max = i64::try_from(AGE_ACCORD_MAX.as_secs()).unwrap();
        assert!(td <= horloge() - age_max, "{td}");
        // Une remontée, très vieille ou d'âge illisible, se fait ; le budget aussi.
        assert_eq!(
            tenir(&lieu, 4242, Ordre::RemonterTempsReel, || Some(Duration::MAX)),
            Ok(code::FAIT)
        );
        assert_eq!(lire().coupure, None);
        assert_eq!(tenir(&lieu, 4242, Ordre::RemonterDiscret, || None), Ok(code::FAIT));
        assert_eq!(lire().toujours_discret, None);
        assert_eq!(tenir(&lieu, 4242, Ordre::Finir(Tache::Passe), || None), Ok(code::FAIT));
    }
}
