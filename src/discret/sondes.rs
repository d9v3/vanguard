//! Ce qui dit qu'une charge lourde est là : GameMode, une fenêtre en plein écran, une charge du processeur au-dessus
//! du nombre de cœurs pendant 2 minutes. Chaque sonde se trompe dans le sens sûr : une sonde qui ne répond pas (prise
//! morte, bus absent, bureau inconnu) dit « pas de charge », jamais une attente sans fin ni un blocage. Aucune ne
//! touche au bureau : elles lisent, rien de plus (ni touche simulée, ni fenêtre).
//!
//! Un programme du compte peut faire croire à une charge (une fenêtre plein écran, un faux GameMode sur le bus, une
//! charge du processeur faite exprès) : ce n'est pas une frontière. Ce qui le borne est ailleurs (`super::decider` :
//! 6 heures au plus, comptées par l'heure et par le compteur du démarrage, chaque report au journal), et le temps réel
//! des fichiers n'en dépend jamais.

use std::time::Duration;

use super::Raison;
use crate::autotest::cache::Moment;

/// Une charge du processeur au-dessus du nombre de cœurs ne compte qu'après ce temps sans interruption.
pub(crate) const PROLONGEE: Duration = Duration::from_secs(120);

/// Ce qu'une observation dit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Observation {
    /// Rien de lourd.
    Libre,
    /// Le processeur est très chargé, mais pas encore depuis 2 minutes : à revoir dans quelques secondes.
    AConfirmer,
    /// Une charge lourde, et laquelle.
    Charge(Raison),
}

/// Les sondes et le temps : les vraies (`Reelles`), ou celles des essais, au temps simulé.
pub(crate) trait Sondes {
    /// Ce qui se voit maintenant.
    fn observer(&mut self) -> Observation;
    /// L'heure et le compteur du démarrage ; `None` : le compteur ne se lit pas.
    fn moment(&self) -> Option<Moment>;
    /// Le temps écoulé depuis la création des sondes, par l'horloge monotone de ce processus.
    fn ecoule(&self) -> Duration;
    fn dormir(&mut self, d: Duration);
}

/// Le suivi de la charge prolongée : haute sans interruption depuis `PROLONGEE`.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Prolongee {
    depuis: Option<Duration>,
}

impl Prolongee {
    /// Une observation de la charge (`haute`) à l'instant `t` (temps monotone).
    pub(crate) fn observer(&mut self, haute: bool, t: Duration) -> Observation {
        if !haute {
            self.depuis = None;
            return Observation::Libre;
        }
        let depuis = *self.depuis.get_or_insert(t);
        if t.saturating_sub(depuis) >= PROLONGEE {
            Observation::Charge(Raison::Charge)
        } else {
            Observation::AConfirmer
        }
    }
}

/// Les vraies sondes de cet ordinateur.
pub(crate) struct Reelles {
    debut: std::time::Instant,
    prolongee: Prolongee,
}

impl Reelles {
    pub(crate) fn nouvelles() -> Reelles {
        Reelles {
            debut: std::time::Instant::now(),
            prolongee: Prolongee::default(),
        }
    }
}

impl Sondes for Reelles {
    fn observer(&mut self) -> Observation {
        if let Some(r) = instantanee() {
            return Observation::Charge(r);
        }
        let t = self.ecoule();
        self.prolongee.observer(processeur_sature(), t)
    }

    fn moment(&self) -> Option<Moment> {
        Moment::maintenant()
    }

    fn ecoule(&self) -> Duration {
        self.debut.elapsed()
    }

    fn dormir(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// Le temps laissé aux sondes du bureau (GameMode, plein écran) : au-delà, pas de charge.
#[cfg(all(any(target_os = "linux", windows), not(test)))]
const DELAI_SONDES: Duration = Duration::from_secs(12);

/// Une charge qui se voit d'un coup : GameMode ou une fenêtre en plein écran. Sous les essais, jamais : un essai ne
/// dépend pas du bureau de la personne qui le lance.
pub(crate) fn instantanee() -> Option<Raison> {
    #[cfg(all(any(target_os = "linux", windows), not(test)))]
    {
        borne(DELAI_SONDES, sondes_du_bureau).flatten()
    }
    #[cfg(not(all(any(target_os = "linux", windows), not(test))))]
    {
        None
    }
}

/// `f` dans un fil à part, attendu au plus `delai` : une sonde qui ne répond pas (un bureau figé, un bus qui ne
/// répond plus) ne retient rien. Une seule à la fois : tant que la précédente n'a pas rendu la main, la suivante
/// répond `None` sans lancer de fil, pour qu'une sonde figée n'en accumule pas.
#[cfg(all(any(target_os = "linux", windows), not(test)))]
fn borne<T: Send + 'static>(delai: Duration, f: fn() -> T) -> Option<T> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static EN_COURS: AtomicBool = AtomicBool::new(false);
    if EN_COURS.swap(true, Ordering::AcqRel) {
        return None;
    }
    let (envoi, reception) = std::sync::mpsc::sync_channel(1);
    let lance = crate::socle::fil::lancer("discret-sondes", move || {
        let r = f();
        EN_COURS.store(false, Ordering::Release);
        let _ = envoi.send(r);
    });
    if lance.is_err() {
        EN_COURS.store(false, Ordering::Release);
        return None;
    }
    reception.recv_timeout(delai).ok()
}

#[cfg(all(target_os = "linux", not(test)))]
fn sondes_du_bureau() -> Option<Raison> {
    if crate::machine::linux::dbus::gamemode_actif() == Some(true) {
        return Some(Raison::GameMode);
    }
    hyprland::plein_ecran().then_some(Raison::PleinEcran)
}

/// Windows dit lui-même si une application tient l'écran : plein écran (Direct3D ou non) ou mode présentation.
#[cfg(all(windows, not(test)))]
// FFI de Windows : SHQueryUserNotificationState n'a pas d'équivalent sûr.
#[allow(unsafe_code)]
fn sondes_du_bureau() -> Option<Raison> {
    use windows::Win32::UI::Shell::{
        QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN, SHQueryUserNotificationState,
    };
    // SAFETY: SHQueryUserNotificationState ne prend rien et écrit seulement l'état dans la variable que le crate
    // windows lui passe ; une erreur rend Err.
    let etat = unsafe { SHQueryUserNotificationState() }.ok()?;
    [QUNS_BUSY, QUNS_RUNNING_D3D_FULL_SCREEN, QUNS_PRESENTATION_MODE]
        .contains(&etat)
        .then_some(Raison::PleinEcran)
}

/// Le processeur est-il saturé : la charge moyenne de la dernière minute au-dessus du nombre de cœurs utilisables ?
/// Sous Windows, rien ne le dit simplement : non (seuls le plein écran et le mode présentation comptent).
fn processeur_sature() -> bool {
    #[cfg(all(target_os = "linux", not(test)))]
    {
        let coeurs = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        crate::socle::lire_texte("/proc/loadavg")
            .ok()
            .and_then(|t| charge_d_une_minute(&t))
            .is_some_and(|c| depasse(c, coeurs))
    }
    #[cfg(not(all(target_os = "linux", not(test))))]
    {
        false
    }
}

/// « 3.52 2.10 1.05 2/1234 5678 » : la charge de la dernière minute, en centièmes (sans flottant).
#[cfg(any(target_os = "linux", test))]
fn charge_d_une_minute(texte: &str) -> Option<u64> {
    let premier = texte.split_whitespace().next()?;
    let (entier, fraction) = premier.split_once('.').unwrap_or((premier, ""));
    let fraction: String = fraction.chars().chain(std::iter::repeat('0')).take(2).collect();
    if entier.is_empty() || !entier.bytes().chain(fraction.bytes()).all(|o| o.is_ascii_digit()) {
        return None;
    }
    entier
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(fraction.parse::<u64>().ok()?)
}

/// Une charge (en centièmes) au-dessus de `coeurs` ?
#[cfg(any(target_os = "linux", test))]
fn depasse(centiemes: u64, coeurs: usize) -> bool {
    u64::try_from(coeurs)
        .ok()
        .and_then(|c| c.checked_mul(100))
        .is_some_and(|seuil| centiemes > seuil)
}

/// Hyprland, par sa prise de commandes : la fenêtre active est-elle en plein écran ? GNOME et Plasma ne le disent
/// pas simplement sans un outil de plus ou une extension du bureau : sous eux, seuls GameMode et la charge comptent
/// (Paramètres le dit).
#[cfg(any(target_os = "linux", test))]
pub(crate) mod hyprland {
    #[cfg(all(target_os = "linux", not(test)))]
    use std::path::{Path, PathBuf};

    /// Au-delà, la réponse n'est pas lue : celle de la fenêtre active tient en quelques Kio.
    #[cfg(any(all(target_os = "linux", not(test)), test))]
    const REPONSE_MAX: u64 = 256 << 10;

    /// Au plus autant de sessions Hyprland regardées.
    #[cfg(all(target_os = "linux", not(test)))]
    const SESSIONS_MAX: usize = 8;

    /// Une fenêtre en plein écran dans une session Hyprland de ce compte ? Toute erreur : non.
    #[cfg(all(target_os = "linux", not(test)))]
    pub(crate) fn plein_ecran() -> bool {
        prises()
            .iter()
            .any(|p| interroger(p).is_some_and(|r| reponse_plein_ecran(&r)))
    }

    /// Le nom d'une session tel que Hyprland le pose : un seul composant de chemin, sans rien d'étrange.
    #[cfg(any(all(target_os = "linux", not(test)), test))]
    pub(crate) fn signature_valide(s: &str) -> bool {
        !s.is_empty() && s.len() <= 128 && s.bytes().all(|o| o.is_ascii_alphanumeric() || o == b'_' || o == b'-')
    }

    /// Les prises des sessions Hyprland de ce compte : celle de HYPRLAND_INSTANCE_SIGNATURE, sinon (un service de
    /// systemd n'a pas cette variable) celles du dossier des sessions. Le dossier et la prise doivent être à ce
    /// compte : une prise posée par un autre ne dit rien.
    #[cfg(all(target_os = "linux", not(test)))]
    fn prises() -> Vec<PathBuf> {
        let uid = crate::socle::uid();
        let execution = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|d| d.is_absolute())
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
        let racine = execution.join("hypr");
        if !a_ce_compte(&racine, uid, false) {
            return Vec::new();
        }
        let signatures: Vec<String> = match std::env::var("HYPRLAND_INSTANCE_SIGNATURE") {
            Ok(s) if signature_valide(&s) => vec![s],
            _ => std::fs::read_dir(&racine).map_or_else(
                |_| Vec::new(),
                |l| {
                    l.filter_map(Result::ok)
                        .take(SESSIONS_MAX.saturating_mul(4))
                        .filter_map(|e| e.file_name().into_string().ok())
                        .filter(|s| signature_valide(s))
                        .take(SESSIONS_MAX)
                        .collect()
                },
            ),
        };
        signatures
            .into_iter()
            .map(|s| racine.join(s))
            .filter(|d| a_ce_compte(d, uid, false))
            .map(|d| d.join(".socket.sock"))
            .filter(|p| a_ce_compte(p, uid, true))
            .collect()
    }

    /// `chemin` est-il un dossier (ou une prise, `prise`) à ce compte, sans lien ?
    #[cfg(all(target_os = "linux", not(test)))]
    fn a_ce_compte(chemin: &Path, uid: u32, prise: bool) -> bool {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        std::fs::symlink_metadata(chemin).is_ok_and(|m| {
            let genre = m.file_type();
            m.uid() == uid && if prise { genre.is_socket() } else { genre.is_dir() }
        })
    }

    /// « j/activewindow » : la fenêtre active, en JSON. Une seconde au plus pour écrire comme pour lire.
    #[cfg(all(target_os = "linux", not(test)))]
    fn interroger(prise: &Path) -> Option<String> {
        use std::io::{Read as _, Write as _};
        let mut p = std::os::unix::net::UnixStream::connect(prise).ok()?;
        p.set_read_timeout(Some(std::time::Duration::from_secs(1))).ok()?;
        p.set_write_timeout(Some(std::time::Duration::from_secs(1))).ok()?;
        p.write_all(b"j/activewindow").ok()?;
        let mut octets = Vec::new();
        p.take(REPONSE_MAX.saturating_add(1)).read_to_end(&mut octets).ok()?;
        if u64::try_from(octets.len()).unwrap_or(u64::MAX) > REPONSE_MAX {
            return None;
        }
        String::from_utf8(octets).ok()
    }

    /// La réponse dit-elle une fenêtre en plein écran ? Hyprland d'aujourd'hui : « fullscreen » vaut 2 (plein écran)
    /// ou 3 (plein écran et agrandie), 1 n'est qu'agrandie ; d'avant : « fullscreen » vaut vrai ou faux. Tout le
    /// reste (pas de fenêtre active, réponse inconnue) : non.
    #[cfg(any(all(target_os = "linux", not(test)), test))]
    pub(crate) fn reponse_plein_ecran(reponse: &str) -> bool {
        if u64::try_from(reponse.len()).unwrap_or(u64::MAX) > REPONSE_MAX {
            return false;
        }
        let Ok(serde_json::Value::Object(o)) = serde_json::from_str::<serde_json::Value>(reponse) else {
            return false;
        };
        match o.get("fullscreen") {
            Some(serde_json::Value::Bool(b)) => *b,
            Some(serde_json::Value::Number(n)) => n.as_u64().is_some_and(|v| v >= 2),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_charge_prolongee_compte_apres_deux_minutes_sans_interruption() {
        let s = Duration::from_secs;
        let mut p = Prolongee::default();
        assert_eq!(p.observer(true, s(0)), Observation::AConfirmer);
        assert_eq!(p.observer(true, s(119)), Observation::AConfirmer);
        assert_eq!(p.observer(true, s(120)), Observation::Charge(Raison::Charge));
        // Une baisse remet le compte à zéro.
        assert_eq!(p.observer(false, s(130)), Observation::Libre);
        assert_eq!(p.observer(true, s(140)), Observation::AConfirmer);
        assert_eq!(p.observer(true, s(259)), Observation::AConfirmer);
        assert_eq!(p.observer(true, s(260)), Observation::Charge(Raison::Charge));
    }

    #[test]
    fn la_charge_se_lit_en_centiemes() {
        assert_eq!(charge_d_une_minute("3.52 2.10 1.05 2/1234 5678\n"), Some(352));
        assert_eq!(charge_d_une_minute("12 1 1"), Some(1200));
        assert_eq!(charge_d_une_minute("0.5 0 0"), Some(50));
        assert_eq!(charge_d_une_minute(""), None);
        assert_eq!(charge_d_une_minute("-1.0 0 0"), None);
        assert_eq!(charge_d_une_minute("abc"), None);
        assert_eq!(charge_d_une_minute("99999999999999999999.00"), None);
        assert!(depasse(801, 8));
        assert!(!depasse(800, 8));
        assert!(!depasse(0, 1));
    }

    #[test]
    fn hyprland_plein_ecran_seulement_vrai_ou_2_et_plus() {
        use hyprland::reponse_plein_ecran as r;
        assert!(r(r#"{"class":"jeu","fullscreen":2}"#));
        assert!(r(r#"{"class":"jeu","fullscreen":3}"#));
        assert!(r(r#"{"class":"jeu","fullscreen":true}"#));
        assert!(!r(r#"{"class":"terminal","fullscreen":1}"#));
        assert!(!r(r#"{"class":"terminal","fullscreen":0}"#));
        assert!(!r(r#"{"class":"terminal","fullscreen":false}"#));
        assert!(!r("{}"));
        assert!(!r("Invalid"));
        assert!(!r(""));
        assert!(!r(r#"{"fullscreen":"2"}"#));
        assert!(!r(&format!(r#"{{"fullscreen":2,"x":"{}"}}"#, "a".repeat(300 << 10))));
        assert!(hyprland::signature_valide("abc_123-def"));
        assert!(!hyprland::signature_valide("../x"));
        assert!(!hyprland::signature_valide(""));
        assert!(!hyprland::signature_valide("a/b"));
    }
}
