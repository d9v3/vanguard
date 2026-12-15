//! Écrire un plugin de Vanguard en Rust.
//!
//! Un plugin est un programme que Vanguard lance (`vanguard plugins <nom>`) ; ce qu'il écrit sur sa sortie standard
//! est montré, et une ligne qui est un objet JSON `{"vanguard":1,"niveau":…,"categorie":…,"message":…}` devient un
//! constat, affiché comme ceux du bilan (jamais compté dans la note). Cette bibliothèque écrit ces lignes
//! exactement comme Vanguard les lit, dit la langue de l'interface, et lance un autre programme proprement : sans
//! shell, avec un délai et une sortie bornée.
//!
//! ```no_run
//! use vanguard_extension::{Constat, message};
//! message("Bonjour depuis un plugin en Rust.");
//! Constat::moyen("Salon", "Une prise inventée est ouverte.").envoyer();
//! Constat::ok("Salon", "Tout le reste va bien.").envoyer();
//! ```

// Les seuls appels directs au système sont la disponibilité d'un tube et l'arrêt du groupe Unix.
#![deny(unsafe_code)]

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Le niveau d'un constat : `Ok` (rien à signaler) puis du moins au plus grave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Niveau {
    Ok,
    Info,
    Moyen,
    Eleve,
    Critique,
}

impl Niveau {
    /// Le mot du protocole.
    #[must_use]
    pub fn mot(self) -> &'static str {
        match self {
            Niveau::Ok => "ok",
            Niveau::Info => "info",
            Niveau::Moyen => "moyen",
            Niveau::Eleve => "eleve",
            Niveau::Critique => "critique",
        }
    }
}

/// Un constat à envoyer à Vanguard. Vanguard le borne à l'affichage (catégorie 40 caractères, message 300, 100
/// constats par lancement) et retire les caractères qui piloteraient le terminal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Constat {
    pub niveau: Niveau,
    pub categorie: String,
    pub message: String,
}

impl Constat {
    pub fn nouveau(niveau: Niveau, categorie: impl Into<String>, message: impl Into<String>) -> Constat {
        Constat {
            niveau,
            categorie: categorie.into(),
            message: message.into(),
        }
    }

    pub fn ok(categorie: impl Into<String>, message: impl Into<String>) -> Constat {
        Constat::nouveau(Niveau::Ok, categorie, message)
    }

    pub fn info(categorie: impl Into<String>, message: impl Into<String>) -> Constat {
        Constat::nouveau(Niveau::Info, categorie, message)
    }

    pub fn moyen(categorie: impl Into<String>, message: impl Into<String>) -> Constat {
        Constat::nouveau(Niveau::Moyen, categorie, message)
    }

    pub fn eleve(categorie: impl Into<String>, message: impl Into<String>) -> Constat {
        Constat::nouveau(Niveau::Eleve, categorie, message)
    }

    pub fn critique(categorie: impl Into<String>, message: impl Into<String>) -> Constat {
        Constat::nouveau(Niveau::Critique, categorie, message)
    }

    /// La ligne du protocole, sans saut de ligne final.
    #[must_use]
    pub fn json(&self) -> String {
        format!(
            "{{\"vanguard\":1,\"niveau\":\"{}\",\"categorie\":{},\"message\":{}}}",
            self.niveau.mot(),
            chaine_json(&self.categorie),
            chaine_json(&self.message)
        )
    }

    /// Écrit la ligne sur la sortie standard, d'un seul tenant (une ligne coupée ne serait plus un constat).
    pub fn envoyer(&self) {
        let mut sortie = std::io::stdout().lock();
        let _ = writeln!(sortie, "{}", self.json());
        let _ = sortie.flush();
    }
}

/// Une chaîne JSON entre guillemets : « " » et « \ » échappés, chaque caractère de contrôle aussi (un saut de ligne
/// gardé tel quel couperait la ligne du constat en deux), et les séparateurs U+2028 et U+2029.
#[must_use]
pub fn chaine_json(texte: &str) -> String {
    let mut s = String::with_capacity(texte.len() + 2);
    s.push('"');
    for c in texte.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7f}' || c == '\u{2028}' || c == '\u{2029}' => {
                let _ = write!(s, "\\u{:04x}", c as u32);
            }
            c => s.push(c),
        }
    }
    s.push('"');
    s
}

/// Une ligne ordinaire, montrée telle quelle par Vanguard. Ses sauts de ligne en font plusieurs.
pub fn message(texte: &str) {
    let mut sortie = std::io::stdout().lock();
    let _ = writeln!(sortie, "{texte}");
    let _ = sortie.flush();
}

/// La langue de l'interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Langue {
    Francais,
    Anglais,
}

/// Comme Vanguard : `LC_ALL`, puis `LC_MESSAGES`, puis `LANG` (« fr_CA.UTF-8 » → français) ; sans langue connue, anglais.
/// Vanguard passe `LANG` à ses plugins.
#[must_use]
pub fn langue() -> Langue {
    langue_de(|v| std::env::var(v).ok())
}

fn langue_de(lire: impl Fn(&str) -> Option<String>) -> Langue {
    let code = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|v| lire(v))
        .find(|v| !v.is_empty())
        .and_then(|v| v.split(['_', '.', '@', '-']).next().map(str::to_ascii_lowercase));
    if code.as_deref() == Some("fr") {
        Langue::Francais
    } else {
        Langue::Anglais
    }
}

/// Le texte dans la langue de l'interface : `tr("Bonjour", "Hello")`.
#[must_use]
pub fn tr<'a>(fr: &'a str, en: &'a str) -> &'a str {
    if langue() == Langue::Francais { fr } else { en }
}

/// Les arguments donnés au plugin (ceux du manifeste, puis ceux tapés après `vanguard plugins <nom>`).
#[must_use]
pub fn arguments() -> Vec<String> {
    std::env::args().skip(1).collect()
}

/// Ce qu'un programme lancé par `lancer` a fait.
#[derive(Debug)]
pub struct Sortie {
    /// Code de retour ; `None` s'il a été arrêté (délai, borne) ou tué par un signal.
    pub code: Option<i32>,
    pub sortie: String,
    pub erreurs: String,
    /// Une sortie a passé la borne : il a été arrêté là.
    pub tronque: bool,
    /// Le délai est passé : il a été arrêté.
    pub delai: bool,
}

/// Octets bruts gardés par flux. Chaque octet UTF-8 invalide peut ensuite occuper trois octets dans le texte.
pub const SORTIE_MAX: usize = 1 << 20;

/// Lecture uniquement quand le tube est prêt. Nous en sommes le seul lecteur. On peut donc partager
/// une seule échéance entre les deux sorties, sans fil à abandonner si un descendant garde le tube.
struct Tube(std::io::PipeReader);

#[cfg(unix)]
impl Read for Tube {
    #[allow(unsafe_code)]
    fn read(&mut self, tampon: &mut [u8]) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd;
        #[repr(C)]
        struct PollFd {
            fd: i32,
            events: i16,
            revents: i16,
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "hurd",
            target_os = "illumos",
            target_os = "solaris",
            target_os = "haiku"
        ))]
        type Nombre = std::ffi::c_ulong;
        #[cfg(not(any(
            target_os = "linux",
            target_os = "hurd",
            target_os = "illumos",
            target_os = "solaris",
            target_os = "haiku"
        )))]
        type Nombre = std::ffi::c_uint;
        unsafe extern "C" {
            fn poll(fds: *mut PollFd, nfds: Nombre, timeout: i32) -> i32;
        }
        let mut p = PollFd {
            fd: self.0.as_raw_fd(),
            events: 1,
            revents: 0,
        }; // POLLIN
        // SAFETY: un seul pollfd vivant en écriture, le descripteur reste ouvert durant l'appel sans attente.
        match unsafe { poll(&raw mut p, 1, 0) } {
            -1 => Err(std::io::Error::last_os_error()),
            0 => Err(std::io::ErrorKind::WouldBlock.into()),
            _ => self.0.read(tampon), // lire aussi le dernier bloc avant la fin ou l'erreur.
        }
    }
}

#[cfg(windows)]
impl Read for Tube {
    #[allow(unsafe_code)]
    fn read(&mut self, tampon: &mut [u8]) -> std::io::Result<usize> {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn PeekNamedPipe(
                tube: *mut c_void,
                tampon: *mut c_void,
                taille: u32,
                lus: *mut u32,
                disponibles: *mut u32,
                restant: *mut u32,
            ) -> i32;
        }
        let mut n = 0;
        // SAFETY: la poignée du tube reste ouverte, seul le nombre disponible est écrit dans notre u32.
        let ok = unsafe {
            PeekNamedPipe(
                self.0.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &raw mut n,
                null_mut(),
            )
        };
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            return if e.kind() == std::io::ErrorKind::BrokenPipe {
                Ok(0)
            } else {
                Err(e)
            };
        }
        if n == 0 {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        let taille = tampon.len().min(n as usize);
        self.0.read(&mut tampon[..taille])
    }
}

#[derive(Default)]
struct Lecture {
    octets: Vec<u8>,
    fin: bool,
    tronque: bool,
}

impl Lecture {
    /// Un seul bloc à la fois, pour laisser sa chance à l'autre flux et revoir l'échéance.
    fn avancer(&mut self, flux: &mut impl Read) -> std::io::Result<bool> {
        if self.fin {
            return Ok(false);
        }
        let mut tampon = [0u8; 8192];
        let n = match flux.read(&mut tampon) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        self.fin = n == 0;
        let reste = SORTIE_MAX - self.octets.len();
        self.octets.extend_from_slice(&tampon[..n.min(reste)]);
        self.tronque = n > reste;
        Ok(true)
    }

    fn texte(&self) -> String {
        String::from_utf8_lossy(&self.octets).into_owned()
    }
}

/// Lance `programme` avec `arguments`, sans shell, l'entrée fermée. Le même `delai` couvre le programme et ses
/// sorties. Chaque sortie est gardée jusqu'à `SORTIE_MAX` octets bruts. Passé la borne ou le délai, le programme
/// est arrêté (sous Unix, avec son groupe de processus).
///
/// # Errors
///
/// Délai non représentable, lancement impossible, erreur de lecture ou d'attente, ou flux encore ouvert à
/// l'échéance après la fin du programme (`TimedOut`). Une sortie incomplète ne vaut jamais un code de succès.
pub fn lancer(programme: impl AsRef<OsStr>, arguments: &[&str], delai: Duration) -> std::io::Result<Sortie> {
    let limite = Instant::now()
        .checked_add(delai)
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    let (sortie, s) = std::io::pipe()?;
    let (erreurs, e) = std::io::pipe()?;
    let mut c = Command::new(programme);
    c.args(arguments).stdin(Stdio::null()).stdout(s).stderr(e);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut c, 0);
    let enfant = c.spawn()?;
    drop(c); // ferme nos deux copies des bouts d'écriture.
    suivre(enfant, Tube(sortie), Tube(erreurs), limite)
}

fn suivre(
    mut enfant: std::process::Child,
    mut sortie: impl Read,
    mut erreurs: impl Read,
    limite: Instant,
) -> std::io::Result<Sortie> {
    let (mut s, mut e) = (Lecture::default(), Lecture::default());
    let etat = (|| loop {
        let a = s.avancer(&mut sortie)?;
        let b = e.avancer(&mut erreurs)?;
        if s.tronque || e.tronque {
            break Ok(None);
        }
        // Ne récolter le parent qu'à la fin des deux flux. Son numéro ne peut pas être réutilisé
        // tant qu'il faut encore pouvoir arrêter le groupe.
        if s.fin
            && e.fin
            && let Some(statut) = enfant.try_wait()?
        {
            break Ok(Some(statut));
        }
        let reste = limite.saturating_duration_since(Instant::now());
        if reste.is_zero() {
            break Ok(None);
        }
        if !a && !b {
            std::thread::sleep(reste.min(Duration::from_millis(2)));
        }
    })();
    let tronque = s.tronque || e.tronque;
    let (code, delai) = match etat {
        Ok(Some(statut)) => (statut.code(), false),
        Ok(None) => {
            let fini = arreter(&mut enfant)?;
            if fini && !tronque && !(s.fin && e.fin) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "sorties encore ouvertes",
                ));
            }
            (None, !tronque)
        }
        Err(err) => {
            let _ = arreter(&mut enfant);
            return Err(err);
        }
    };
    Ok(Sortie {
        code,
        sortie: s.texte(),
        erreurs: e.texte(),
        tronque,
        delai,
    })
}

/// Arrête puis attend le programme. Renvoie vrai si le parent avait déjà rendu un code de sortie.
#[cfg(unix)]
#[allow(unsafe_code)]
fn arreter(enfant: &mut std::process::Child) -> std::io::Result<bool> {
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    if let Ok(groupe) = i32::try_from(enfant.id()) {
        // SAFETY: SIGKILL (9) au groupe du programme, dont le parent n'a pas encore été récolté.
        unsafe { kill(-groupe, 9) };
    }
    let _ = enfant.kill();
    Ok(enfant.wait()?.code().is_some())
}

#[cfg(windows)]
fn arreter(enfant: &mut std::process::Child) -> std::io::Result<bool> {
    let fini = enfant.try_wait();
    let _ = enfant.kill();
    enfant.wait()?;
    Ok(fini?.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_echappe_ce_qu_il_faut() {
        assert_eq!(chaine_json("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(chaine_json("l1\nl2\r\t"), r#""l1\nl2\r\t""#);
        assert_eq!(chaine_json("\u{1b}[2K\u{0}\u{7f}"), r#""\u001b[2K\u0000\u007f""#);
        assert_eq!(chaine_json("é ✔ \u{2028}"), "\"é ✔ \\u2028\"");
        let c = Constat::eleve("Réseau \"Salon\"", "Port\nouvert");
        assert_eq!(
            c.json(),
            r#"{"vanguard":1,"niveau":"eleve","categorie":"Réseau \"Salon\"","message":"Port\nouvert"}"#
        );
        assert!(!c.json().contains('\n'));
    }

    #[test]
    fn les_niveaux_du_protocole() {
        let mots: Vec<&str> = [
            Constat::ok("a", "b"),
            Constat::info("a", "b"),
            Constat::moyen("a", "b"),
            Constat::eleve("a", "b"),
            Constat::critique("a", "b"),
        ]
        .iter()
        .map(|c| c.niveau.mot())
        .collect();
        assert_eq!(mots, ["ok", "info", "moyen", "eleve", "critique"]);
    }

    #[test]
    fn langue_comme_vanguard() {
        let env = |paires: &'static [(&'static str, &'static str)]| {
            move |v: &str| paires.iter().find(|(k, _)| *k == v).map(|(_, x)| (*x).to_string())
        };
        assert_eq!(langue_de(env(&[("LANG", "fr_CA.UTF-8")])), Langue::Francais);
        assert_eq!(
            langue_de(env(&[("LC_ALL", "en_US.UTF-8"), ("LANG", "fr_FR.UTF-8")])),
            Langue::Anglais
        );
        assert_eq!(langue_de(env(&[("LC_ALL", ""), ("LANG", "fr")])), Langue::Francais);
        assert_eq!(langue_de(env(&[])), Langue::Anglais);
    }

    #[cfg(unix)]
    #[test]
    fn le_dernier_octet_en_trop_apres_la_sortie_du_parent_est_compte() {
        for cible in ["", " >&2"] {
            let script = format!("head -c {SORTIE_MAX} /dev/zero{cible}; (sleep 0.2; printf z{cible}) &");
            let resultat = lancer("sh", &["-c", &script], Duration::from_secs(5)).unwrap();
            assert!(resultat.tronque, "dernier octet perdu{cible}");
            assert!(!resultat.delai && resultat.code.is_none());
            assert_eq!(resultat.sortie.len() + resultat.erreurs.len(), SORTIE_MAX);
        }
    }

    #[cfg(unix)]
    #[test]
    fn deux_flux_retenus_apres_la_fin_ne_donnent_pas_un_faux_succes() {
        let debut = Instant::now();
        let r = lancer(
            "sh",
            &["-c", "printf debut; printf avertissement >&2; sleep 8 &"],
            Duration::from_millis(300),
        );
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(debut.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn le_descendant_du_groupe_relache_son_tube_a_l_echeance() {
        use std::os::unix::process::CommandExt;
        let (r, w) = std::io::pipe().unwrap();
        let enfant = Command::new("sh")
            .args(["-c", "printf x; sleep 8 &"])
            .stdout(w)
            .process_group(0)
            .spawn()
            .unwrap();
        let mut flux = Tube(r);
        let limite = Instant::now() + Duration::from_millis(300);
        let r = suivre(enfant, &mut flux, std::io::empty(), limite);
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        let mut l = Lecture::default();
        while !l.fin && Instant::now() < limite + Duration::from_secs(1) {
            if !l.avancer(&mut flux).unwrap() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert!(l.fin, "le descendant tient encore le tube");
    }

    #[test]
    fn une_echeance_impossible_est_refusee_avant_le_lancement() {
        let e = lancer("inexistant-pour-cet-essai", &[], Duration::MAX).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }

    fn lire_pour_essai(mut flux: impl Read) -> std::io::Result<Vec<u8>> {
        let mut l = Lecture::default();
        while !l.fin && !l.tronque {
            l.avancer(&mut flux)?;
        }
        Ok(l.octets)
    }

    #[cfg(unix)]
    #[test]
    fn erreur_de_lecture_apres_un_prefixe() {
        let dossier = std::fs::File::open(".").unwrap();
        let r = lire_pour_essai(b"debut".as_slice().chain(dossier));
        assert!(r.is_err(), "un répertoire ne se lit pas comme un fichier, reçu {r:?}");
    }

    #[test]
    fn une_lecture_interrompue_reprend() {
        struct Interrompu(bool);
        impl Read for Interrompu {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::take(&mut self.0) {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Ok(0)
            }
        }
        let lu = lire_pour_essai(Interrompu(true).chain(b"suite".as_slice())).unwrap();
        assert_eq!(lu, b"suite");
    }

    #[test]
    fn un_tube_muet_reste_ouvert_et_son_dernier_bloc_est_lu() {
        let (r, mut w) = std::io::pipe().unwrap();
        let mut tube = Tube(r);
        let mut l = Lecture::default();
        assert!(!l.avancer(&mut tube).unwrap());
        assert!(!l.fin);
        w.write_all(b"dernier").unwrap();
        drop(w);
        assert!(l.avancer(&mut tube).unwrap());
        assert_eq!(l.octets, b"dernier");
        assert!(!l.fin);
        assert!(l.avancer(&mut tube).unwrap() && l.fin && !l.tronque);
    }

    #[test]
    fn la_borne_est_en_octets_bruts_et_demande_un_octet_de_plus() {
        for n in [SORTIE_MAX, SORTIE_MAX + 1] {
            let mut flux = std::io::repeat(0xff).take(n as u64);
            let mut l = Lecture::default();
            while !l.fin && !l.tronque {
                l.avancer(&mut flux).unwrap();
            }
            assert_eq!(l.octets.len(), SORTIE_MAX);
            assert_eq!(l.tronque, n > SORTIE_MAX);
            assert_eq!(l.texte().len(), 3 * SORTIE_MAX);
        }
    }

    #[test]
    fn le_programme_fini_avec_des_sorties_fermees_reste_un_succes() {
        let s = lancer(std::env::current_exe().unwrap(), &["--list"], Duration::from_secs(5)).unwrap();
        assert_eq!(s.code, Some(0), "{s:?}");
        assert!(s.sortie.contains("json_echappe_ce_qu_il_faut"));
        assert_eq!(s.erreurs, "");
        assert!(!s.delai && !s.tronque);
    }

    #[test]
    fn deux_tubes_tenus_par_le_lecteur_respectent_la_meme_echeance() {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.arg("--list").stdout(Stdio::null()).stderr(Stdio::null());
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut c, 0);
        let (r1, w1) = std::io::pipe().unwrap();
        let (r2, w2) = std::io::pipe().unwrap();
        let enfant = c.spawn().unwrap();
        let debut = Instant::now();
        let r = suivre(enfant, Tube(r1), Tube(r2), debut + Duration::from_secs(1));
        drop((w1, w2));
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(debut.elapsed() < Duration::from_secs(3));
    }

    #[cfg(unix)]
    #[test]
    fn lancer_sans_shell_avec_delai_et_borne() {
        // Sans shell : « ; » et « $(…) » arrivent tels quels.
        let s = lancer("echo", &["a;b", "$(id)"], Duration::from_secs(5)).unwrap();
        assert_eq!((s.code, s.sortie.as_str()), (Some(0), "a;b $(id)\n"));
        let debut = Instant::now();
        let s = lancer("sleep", &["30"], Duration::from_millis(300)).unwrap();
        assert!(s.delai && s.code.is_none() && debut.elapsed() < Duration::from_secs(5));
        let s = lancer("yes", &[], Duration::from_secs(30)).unwrap();
        assert!(s.tronque && s.sortie.len() <= SORTIE_MAX);
        assert!(lancer("/nexiste/pas", &[], Duration::from_secs(1)).is_err());
    }

    /// Une vraie erreur de lecture oblige à arrêter et attendre le programme déjà lancé.
    #[cfg(target_os = "linux")]
    #[test]
    fn lecture_refusee_et_programme_arrete() {
        use std::os::unix::process::CommandExt;
        // Un délai que les autres essais n'emploient pas : ce programme-là se reconnaît dans /proc.
        let restants = || {
            std::fs::read_dir("/proc")
                .unwrap()
                .flatten()
                .filter(|e| {
                    let lu = |f: &str| std::fs::read(e.path().join(f)).unwrap_or_default();
                    lu("cmdline") == b"sleep\x0031.5\x00"
                        && String::from_utf8_lossy(&lu("stat"))
                            .rsplit(") ")
                            .next()
                            .and_then(|r| r.split(' ').nth(1).map(str::to_string))
                            == Some(std::process::id().to_string())
                })
                .count()
        };
        let enfant = Command::new("sleep").arg("31.5").process_group(0).spawn().unwrap();
        assert_eq!(restants(), 1);
        let r = suivre(
            enfant,
            std::io::empty(),
            std::fs::File::open(".").unwrap(),
            Instant::now() + Duration::from_secs(1),
        );
        assert_eq!(r.unwrap_err().kind(), std::io::ErrorKind::IsADirectory);
        assert_eq!(restants(), 0, "le programme lancé tourne encore");
    }
}
