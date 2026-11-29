//! Le programme root qui tient l'état du compte (`etat_root`) : `/opt/vanguard/garde/vanguard etat-root-baisser|
//! etat-root-remonter <ordre> …`, lancé par pkexec sous l'action polkit de Vanguard (`garde::politique`), aiguillé tout
//! au début de `main`, avant journal, passage et réglages du compte.
//!
//! Il exige euid 0, l'appelant posé par pkexec (PKEXEC_UID, l'uid réel de son parent), un compte non root égal à celui
//! que sert le garde (/etc/vanguard/garde.json), et des arguments exacts. L'argv1 de la remontée (l'action qui ne
//! demande rien) ne fait que remonter la protection ou consommer le budget : une baisse sous lui est refusée.
//! Chaque ordre va au journal root (`<uid>.journal`) avant son effet ; non noté, rien ne change.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::ffi::OsString;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use crate::discret::Tache;
use crate::etat_root::{ARGV_BAISSER, ARGV_REMONTER, CoupureTenue, DOSSIER, FORME, Tenu, code};
use crate::modele::Echec;
use crate::tr;

/// Le journal root, au plus, avant d'être gardé à côté (`.1`).
const JOURNAL_TAILLE_MAX: u64 = 256 << 10;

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
    /// Une baisse de protection : seulement sous l'argv1 de l'action `auth_admin`.
    fn baisse(self) -> bool {
        matches!(self, Ordre::BaisserDiscret | Ordre::BaisserTempsReel(_))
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

/// Lit l'ordre, exactement : un argument de trop, une tâche, une durée ou un mode inconnus, une baisse sous l'argv1
/// de la remontée (ou une remontée sous celui de la baisse) : refusé.
pub(crate) fn lire_ordre(argv1: &str, reste: &[&str]) -> Option<Ordre> {
    let o = match reste {
        ["discret"] if argv1 == ARGV_BAISSER => Ordre::BaisserDiscret,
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
    let attendu = if o.baisse() { ARGV_BAISSER } else { ARGV_REMONTER };
    (argv1 == attendu).then_some(o)
}

/// L'effet d'un ordre sur l'état tenu (`maintenant` : l'heure de root ; `moment` : ses horloges). Rend le code de
/// sortie. Une coupure échue est retirée à chaque ordre.
pub(crate) fn appliquer(
    t: &mut Tenu,
    o: Ordre,
    maintenant: i64,
    moment: Option<&crate::autotest::cache::Moment>,
) -> i32 {
    t.v = FORME;
    if t.coupure.is_some_and(|c| !c.tient(maintenant) && c.jusqu_a.is_some()) {
        t.coupure = None;
    }
    match o {
        Ordre::BaisserDiscret => {
            t.toujours_discret.get_or_insert(maintenant);
        }
        Ordre::BaisserTempsReel(s) => {
            t.coupure = Some(CoupureTenue {
                depuis: maintenant,
                jusqu_a: s.map(|s| maintenant.saturating_add(s)),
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

fn refuser(pourquoi: &str) -> i32 {
    eprintln!("vanguard: {pourquoi}");
    code::REFUS
}

/// Le programme root : rend le code de sortie.
pub(crate) fn servir(argv1: &str, reste: &[OsString]) -> i32 {
    if crate::socle::euid() != 0 {
        return refuser(tr!("root seulement", "root only"));
    }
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
    match tenir(Path::new(DOSSIER), uid, ordre, 0) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vanguard: {e}");
            code::ECHEC
        }
    }
}

/// L'ordre fait sous le verrou du compte, dans `dossier` (à `proprietaire` seul : root, ou le compte des essais) :
/// l'état relu (douteux : refait au plus protecteur), l'ordre au journal, puis l'effet écrit.
pub(crate) fn tenir(dossier: &Path, uid: u32, ordre: Ordre, proprietaire: u32) -> Result<i32, Echec> {
    const ICI: &str = "etat-root/tenir";
    if proprietaire == 0 {
        super::poser::dossier_root(dossier)?;
    } else if crate::etat_root::linux::a_lui_seul(dossier, proprietaire, dossier.parent().unwrap_or(dossier))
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
    verrou.lock().map_err(|e| Echec::ecriture(ICI, &e))?;
    let chemin = dossier.join(format!("{uid}.json"));
    let maintenant = super::maintenant();
    let maintenant = i64::try_from(maintenant).unwrap_or(i64::MAX);
    let (mut t, refait) = match crate::etat_root::linux::lire_tenu(&chemin, proprietaire) {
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
        "ordre": ordre.texte(),
        "parent": std::os::unix::process::parent_id(),
        "refait": refait,
    });
    noter(&dossier.join(format!("{uid}.journal")), &ligne.to_string()).map_err(|e| Echec::ecriture(ICI, &e))?;
    let c = appliquer(
        &mut t,
        ordre,
        maintenant,
        crate::autotest::cache::Moment::maintenant().as_ref(),
    );
    let texte = serde_json::to_string_pretty(&t).map_err(|e| Echec::echoue(ICI, e.to_string()))?;
    super::poser::ecrire_root(&chemin, texte.as_bytes(), 0o644)?;
    Ok(c)
}

/// Une ligne au journal root, vraiment écrite (sync) ; au-delà de `JOURNAL_TAILLE_MAX`, l'ancien est gardé à côté.
fn noter(chemin: &Path, ligne: &str) -> std::io::Result<()> {
    if std::fs::symlink_metadata(chemin).is_ok_and(|m| m.is_file() && m.len() > JOURNAL_TAILLE_MAX) {
        std::fs::rename(chemin, chemin.with_extension("journal.1"))?;
    }
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(chemin)?;
    let m = f.metadata()?;
    if !m.is_file() || m.uid() != crate::socle::euid() {
        return Err(std::io::Error::other(tr!(
            "journal à un autre propriétaire",
            "journal owned by someone else"
        )));
    }
    f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    writeln!(f, "{ligne}")?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autotest::cache::Moment;

    const T0: i64 = 1_800_000_000;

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
        let b = ARGV_BAISSER;
        let r = ARGV_REMONTER;
        assert_eq!(lire_ordre(b, &["discret"]), Some(Ordre::BaisserDiscret));
        assert_eq!(
            lire_ordre(b, &["temps-reel", "3600"]),
            Some(Ordre::BaisserTempsReel(Some(3600)))
        );
        assert_eq!(
            lire_ordre(b, &["temps-reel", "reprise"]),
            Some(Ordre::BaisserTempsReel(None))
        );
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
        // Une remontée ou le budget sous l'action de la baisse : refusés aussi (une action, un sens).
        assert_eq!(lire_ordre(b, &["temps-reel"]), None);
        assert_eq!(lire_ordre(b, &["commencer", "passe", "automatique"]), None);
        // Durée, tâche, mode inconnus, un argument de trop, un argv1 inconnu.
        for (a, reste) in [
            (b, &["temps-reel", "7200"][..]),
            (b, &["temps-reel", "3600", "x"][..]),
            (b, &["discret", "x"][..]),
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

    /// Les effets : baisser, remonter ; une coupure échue retirée ; « Toujours discret » garde son premier accord.
    #[test]
    fn effets_des_ordres() {
        let mut t = Tenu::default();
        assert_eq!(appliquer(&mut t, Ordre::BaisserDiscret, T0, None), code::FAIT);
        assert_eq!(appliquer(&mut t, Ordre::BaisserDiscret, T0 + 5, None), code::FAIT);
        assert_eq!(t.toujours_discret, Some(T0));
        assert_eq!(t.v, FORME);
        appliquer(&mut t, Ordre::BaisserTempsReel(Some(3600)), T0, None);
        assert_eq!(
            t.coupure,
            Some(CoupureTenue {
                depuis: T0,
                jusqu_a: Some(T0 + 3600)
            })
        );
        appliquer(&mut t, Ordre::RemonterDiscret, T0 + 3600, None);
        assert_eq!(t.toujours_discret, None);
        assert_eq!(t.coupure, None, "échue : retirée");
        appliquer(&mut t, Ordre::BaisserTempsReel(None), T0, None);
        appliquer(&mut t, Ordre::RemonterTempsReel, T0, None);
        assert_eq!(t.coupure, None);
    }

    /// Le budget tenu par root : 6 heures par jour, que le compte efface ou non ses propres fichiers ; sans horloges,
    /// la tâche tourne ; « Toujours discret » ne vaut que si root le tient.
    #[test]
    fn budget_de_root() {
        let mut t = Tenu::default();
        let debut = moment(T0, 1_000_000);
        assert_eq!(
            appliquer(&mut t, Ordre::Commencer(Tache::Passe, false), T0, None),
            code::LIMITE
        );
        assert_eq!(
            appliquer(&mut t, Ordre::Commencer(Tache::Passe, false), T0, Some(&debut)),
            code::FAIT
        );
        // 5 heures d'attente, puis la fin.
        let apres = moment(T0 + 5 * 3600, 1_000_000 + 5 * 3600 * 1000);
        assert_eq!(
            appliquer(&mut t, Ordre::Finir(Tache::Passe), apres.mur, Some(&apres)),
            code::FAIT
        );
        // Un nouveau report : il reste 1 heure ; à 6 heures, la limite.
        assert_eq!(
            appliquer(&mut t, Ordre::Commencer(Tache::Passe, false), apres.mur, Some(&apres)),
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
            appliquer(&mut t, Ordre::Commencer(Tache::Passe, false), tard.mur, Some(&tard)),
            code::LIMITE
        );
        // « Toujours discret » demandé par le compte sans que root le tienne : la règle des 24 heures reste.
        assert_eq!(
            appliquer(&mut t, Ordre::Commencer(Tache::Passe, true), tard.mur, Some(&tard)),
            code::LIMITE
        );
        // Tenu par root : seul le report en cours compte.
        t.toujours_discret = Some(T0);
        assert_eq!(
            appliquer(&mut t, Ordre::Commencer(Tache::Passe, true), tard.mur, Some(&tard)),
            code::FAIT
        );
    }

    /// Dans un dossier jetable : l'ordre noté au journal avant son effet ; un état douteux refait au plus protecteur
    /// (aucune baisse, le budget du jour pris) ; un journal qui ne s'écrit pas, rien ne change.
    #[test]
    fn tenir_dans_un_dossier_jetable() {
        let d = crate::essais::Jetable::nouveau("etat-root-tenir");
        let moi = std::fs::metadata(&*d).unwrap().uid();
        if moi == 0 {
            return crate::essais::saute("lancé en root : le dossier jetable serait à root");
        }
        let dossier = d.join("etat");
        std::fs::create_dir(&dossier).unwrap();
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(tenir(&dossier, 4242, Ordre::BaisserDiscret, moi), Ok(code::FAIT));
        let lu = crate::etat_root::linux::lire_tenu(&dossier.join("4242.json"), moi)
            .unwrap()
            .unwrap();
        assert!(lu.toujours_discret.is_some());
        let journal = std::fs::read_to_string(dossier.join("4242.journal")).unwrap();
        assert!(journal.contains("baisser discret"), "{journal}");
        let m = std::fs::metadata(dossier.join("4242.lock")).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600);
        // Douteux : refait, sans la baisse, et dit au journal.
        std::fs::write(dossier.join("4242.json"), "{").unwrap();
        assert_eq!(tenir(&dossier, 4242, Ordre::RemonterTempsReel, moi), Ok(code::FAIT));
        let lu = crate::etat_root::linux::lire_tenu(&dossier.join("4242.json"), moi)
            .unwrap()
            .unwrap();
        assert_eq!(lu.toujours_discret, None);
        assert!(
            std::fs::read_to_string(dossier.join("4242.journal"))
                .unwrap()
                .contains("refait")
        );
        // Le journal n'est pas un fichier : rien ne change.
        std::fs::remove_file(dossier.join("4242.journal")).unwrap();
        std::fs::create_dir(dossier.join("4242.journal")).unwrap();
        let avant = std::fs::read(dossier.join("4242.json")).unwrap();
        assert!(tenir(&dossier, 4242, Ordre::BaisserDiscret, moi).is_err());
        assert_eq!(std::fs::read(dossier.join("4242.json")).unwrap(), avant);
        // Un dossier que d'autres peuvent écrire : refusé.
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(tenir(&dossier, 4243, Ordre::RemonterDiscret, moi).is_err());
    }
}
