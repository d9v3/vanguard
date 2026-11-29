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
    /// Le temps écoulé depuis la création des sondes, veille de l'ordinateur comprise (`ecoule_reel`).
    fn ecoule(&self) -> Duration;
    fn dormir(&mut self, d: Duration);
    /// Le budget tenu par root (`etat_root`), au premier report : `None`, root ne le tient pas (le compte seul, comme
    /// avant) ; `Some(true)`, root l'a compté ; `Some(false)`, refusé (la limite) ou pas de réponse : la tâche tourne.
    fn racine_commencer(&mut self, _tache: super::Tache, _mode: super::Mode) -> Option<bool> {
        None
    }
    /// Le report tient-il encore chez root, son état relu ? Mêmes réponses.
    fn racine_tient(&mut self, _tache: super::Tache, _mode: super::Mode, _m: Option<&Moment>) -> Option<bool> {
        None
    }
    /// La fin de l'attente, dite à root (seulement s'il l'a comptée).
    fn racine_finir(&mut self, _tache: super::Tache) {}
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

/// Le temps écoulé entre deux lectures, veille de l'ordinateur comprise : le plus grand de l'horloge monotone du
/// processus (`monotone`) et du compteur du démarrage (`debut` → `maintenant`, s'ils sont du même démarrage).
/// Sous Linux, `Instant` suit CLOCK_MONOTONIC, arrêtée pendant la veille : une attente de 6 heures, un rappel des
/// contrôles légers chaque heure ou la bulle gardée compteraient sinon des heures de veille pour rien, et des
/// contrôles légers faits avant une nuit de veille sembleraient faits à l'instant. Le compteur du démarrage
/// (/proc/uptime, CLOCK_BOOTTIME), lui, compte la veille. Sous Windows, `Instant` suit QueryPerformanceCounter, qui
/// selon sa documentation compte la veille ; GetTickCount64, le compteur pris ici, la compte aussi : le plus grand des
/// deux couvre le cas où ce ne serait pas vrai sur une machine. Le plus grand, jamais le plus petit : un compteur qui
/// ne se lit pas, ou qui recule, ne raccourcit rien de ce que l'horloge monotone a déjà compté.
pub(crate) fn ecoule_reel(monotone: Duration, debut: Option<&Moment>, maintenant: Option<&Moment>) -> Duration {
    let compteur = match (debut, maintenant) {
        (Some(d), Some(m)) if d.demarrage == m.demarrage => Duration::from_millis(m.ms.saturating_sub(d.ms)),
        _ => Duration::ZERO,
    };
    monotone.max(compteur)
}

/// Les vraies sondes de cet ordinateur.
pub(crate) struct Reelles {
    debut: std::time::Instant,
    /// Le compteur du démarrage à la création : `ecoule` compte la veille.
    debut_compteur: Option<Moment>,
    prolongee: Prolongee,
}

impl Reelles {
    pub(crate) fn nouvelles() -> Reelles {
        Reelles {
            debut: std::time::Instant::now(),
            debut_compteur: Moment::maintenant(),
            prolongee: Prolongee::default(),
        }
    }
}

impl Sondes for Reelles {
    fn observer(&mut self) -> Observation {
        if let Some(r) = instantanee() {
            return Observation::Charge(r);
        }
        // La charge prolongée, sur l'horloge monotone seule : une veille au milieu n'est pas 2 minutes de processeur
        // saturé.
        let t = self.debut.elapsed();
        self.prolongee.observer(processeur_sature(), t)
    }

    fn moment(&self) -> Option<Moment> {
        Moment::maintenant()
    }

    fn ecoule(&self) -> Duration {
        ecoule_reel(
            self.debut.elapsed(),
            self.debut_compteur.as_ref(),
            Moment::maintenant().as_ref(),
        )
    }

    fn dormir(&mut self, d: Duration) {
        std::thread::sleep(d);
    }

    fn racine_commencer(&mut self, tache: super::Tache, mode: super::Mode) -> Option<bool> {
        crate::etat_root::budget_commencer(tache, mode)
    }

    fn racine_tient(&mut self, tache: super::Tache, mode: super::Mode, m: Option<&Moment>) -> Option<bool> {
        crate::etat_root::budget_tient(tache, mode, m)
    }

    fn racine_finir(&mut self, tache: super::Tache) {
        crate::etat_root::budget_finir(tache);
    }
}

/// Une charge là, maintenant : GameMode, plein écran, ou le processeur saturé (sur la dernière minute, sans attendre
/// les 2 minutes de `Prolongee` : une analyse à la main ne patiente pas pour savoir). Sous les essais, jamais.
/// Les sondes du bureau n'y ont que `DELAI_A_LA_MAIN` : la personne attend son analyse, et une sonde qui ne répond
/// pas vaut « pas de charge » (priorité normale).
pub(crate) fn charge_presente() -> bool {
    instantanee_dans(DELAI_A_LA_MAIN).is_some() || processeur_sature()
}

/// Le temps laissé aux sondes du bureau (GameMode, plein écran) dans une attente planifiée : au-delà, pas de charge.
const DELAI_SONDES: Duration = Duration::from_secs(12);
/// Le même, pour une analyse lancée à la main (`charge_presente`).
const DELAI_A_LA_MAIN: Duration = Duration::from_secs(2);

/// Une charge qui se voit d'un coup : GameMode ou une fenêtre en plein écran. Sous les essais, jamais : un essai ne
/// dépend pas du bureau de la personne qui le lance.
pub(crate) fn instantanee() -> Option<Raison> {
    instantanee_dans(DELAI_SONDES)
}

/// `instantanee`, la sonde attendue au plus `delai`.
fn instantanee_dans(delai: Duration) -> Option<Raison> {
    #[cfg(all(any(target_os = "linux", windows), not(test)))]
    {
        borne(delai, sondes_du_bureau).flatten()
    }
    #[cfg(not(all(any(target_os = "linux", windows), not(test))))]
    {
        let _ = delai;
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

    /// « j/activewindow » : la fenêtre active, en JSON, demandée seulement au vrai Hyprland (`pair_hyprland`). Deux
    /// secondes au plus en tout : une réponse au compte-gouttes est coupée, et ne garde pas le fil des sondes.
    #[cfg(all(target_os = "linux", not(test)))]
    fn interroger(prise: &Path) -> Option<String> {
        use std::io::{Read as _, Write as _};
        use std::time::{Duration, Instant};
        let echeance = Instant::now().checked_add(Duration::from_secs(2))?;
        let reste = || echeance.checked_duration_since(Instant::now()).filter(|d| !d.is_zero());
        let mut p = std::os::unix::net::UnixStream::connect(prise).ok()?;
        if !pair_hyprland(&p) {
            return None;
        }
        p.set_write_timeout(reste()).ok()?;
        p.write_all(b"j/activewindow").ok()?;
        let mut octets = Vec::new();
        let mut morceau = [0_u8; 8192];
        loop {
            p.set_read_timeout(Some(reste()?)).ok()?;
            let n = p.read(&mut morceau).ok()?;
            if n == 0 {
                break;
            }
            octets.extend_from_slice(morceau.get(..n)?);
            if u64::try_from(octets.len()).unwrap_or(u64::MAX) > REPONSE_MAX {
                return None;
            }
        }
        String::from_utf8(octets).ok()
    }

    /// La prise est-elle tenue par Hyprland installé par le système (SO_PEERCRED, puis `/proc/<pid>/exe` : nommé
    /// Hyprland, à root, que personne d'autre ne réécrit) ? Un programme du compte qui pose une fausse prise ne fait
    /// pas croire à un plein écran.
    #[cfg(target_os = "linux")]
    pub(crate) fn pair_hyprland(p: &std::os::unix::net::UnixStream) -> bool {
        crate::socle::processus_d_en_face(p).is_some_and(|pid| {
            crate::machine::linux::dbus::programme_du_systeme(
                std::path::Path::new(&format!("/proc/{pid}/exe")),
                &["Hyprland", "hyprland"],
            )
        })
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

    /// Une prise tenue par un programme du compte (ici, l'essai lui-même) ne vaut pas Hyprland ; ni une copie
    /// d'Hyprland à ce compte. Seul le programme du système, à root et que personne d'autre ne réécrit, vaut.
    #[cfg(target_os = "linux")]
    #[test]
    fn seul_le_vrai_hyprland_repond_du_plein_ecran() {
        let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(
            !hyprland::pair_hyprland(&a),
            "un programme du compte n'est pas Hyprland"
        );
        let d = crate::essais::temporaire().join(format!("vanguard-hyprland-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let copie = d.join("Hyprland");
        std::fs::write(&copie, b"faux").unwrap();
        if std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&copie).unwrap()) == 0 {
            let _ = std::fs::remove_dir_all(&d);
            return crate::essais::saute("en root (ou sous unshare -r) : la copie de l'essai est à root");
        }
        std::os::unix::fs::symlink(&copie, d.join("exe-copie")).unwrap();
        let noms = ["Hyprland", "hyprland"];
        assert!(!crate::machine::linux::dbus::programme_du_systeme(
            &d.join("exe-copie"),
            &noms
        ));
        let vrai = std::path::Path::new("/usr/bin/Hyprland");
        if vrai.is_file() {
            std::os::unix::fs::symlink(vrai, d.join("exe-vrai")).unwrap();
            assert!(crate::machine::linux::dbus::programme_du_systeme(
                &d.join("exe-vrai"),
                &noms
            ));
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
