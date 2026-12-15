//! La liste des processus sous Linux, comme `machine::windows::processus` sous Windows. Linux la lit dans
//! /proc ; une douzaine de modules faisaient chacun leur
//! parcours de /proc, avec chacun sa règle quand il ne se lisait pas : une liste vide, que rien ne distinguait d'un
//! ordinateur où rien ne tourne. Ici, une liste illisible est `None`, à dire « non vérifié ».

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]
// FFI de libc : kill, pidfd_open, pidfd_send_signal, clock_gettime (CLOCK_BOOTTIME), sysconf (_SC_CLK_TCK),
// proc_listallpids et proc_pidpath.
#![allow(unsafe_code)]

#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;

/// Les numéros des processus ; `None` : la liste ne se lit pas (pas de /proc, appel refusé), à dire non vérifiée.
#[cfg(target_os = "linux")]
pub(crate) fn pids() -> Option<Vec<u32>> {
    pids_dans(Path::new("/proc"))
}

/// Les numéros des processus de `proc` (un /proc monté ailleurs, ou fabriqué pour un test) : ses dossiers dont le
/// nom n'est fait que de chiffres. « self » et « thread-self » ne sont pas des processus de plus.
#[cfg(target_os = "linux")]
pub(crate) fn pids_dans(proc: &Path) -> Option<Vec<u32>> {
    pids_avec_reserve(proc).map(|(pids, _)| pids)
}

/// Même liste, en distinguant les entrées non lues d'un répertoire entièrement parcouru.
#[cfg(target_os = "linux")]
pub(crate) fn pids_avec_reserve(proc: &Path) -> Option<(Vec<u32>, bool)> {
    Some(pids_lus(
        std::fs::read_dir(proc).ok()?.map(|e| e.map(|e| e.file_name())),
    ))
}

#[cfg(target_os = "linux")]
fn pids_lus(entrees: impl Iterator<Item = std::io::Result<std::ffi::OsString>>) -> (Vec<u32>, bool) {
    let mut pids = Vec::new();
    let mut partiel = false;
    for entree in entrees {
        let Ok(nom) = entree else {
            partiel = true;
            continue;
        };
        let Some(nom) = nom
            .to_str()
            .filter(|n| !n.is_empty() && n.bytes().all(|o| o.is_ascii_digit()))
        else {
            continue;
        };
        match nom.parse::<u32>() {
            Ok(pid) => pids.push(pid),
            Err(_) => partiel = true,
        }
    }
    pids.sort_unstable();
    (pids, partiel)
}

/// Le nom court du processus (`/proc/<pid>/comm` : 15 octets au plus, choisi par le programme lui-même, donc à rendre
/// inoffensif avant de l'afficher). `None` : parti entre-temps, ou illisible.
#[cfg(target_os = "linux")]
pub(crate) fn nom_court(pid: u32) -> Option<String> {
    let nom = crate::socle::lire_texte(format!("/proc/{pid}/comm")).ok()?;
    Some(nom.trim_end_matches('\n').to_string())
}

/// Le programme que le processus fait tourner. Linux : `/proc/<pid>/exe`, lisible pour les processus de son compte
/// seulement (ceux des autres comptes, en root) ; un programme effacé du disque garde son chemin suivi de
/// « (deleted) ».
pub(crate) fn programme(pid: u32) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
}

/// Les arguments du processus (`/proc/<pid>/cmdline`, séparés par des octets nuls), lus avec pertes s'ils ne sont pas
/// de l'UTF-8 ; vide : processus du noyau, parti, ou illisible.
#[cfg(target_os = "linux")]
pub(crate) fn arguments(pid: u32) -> Vec<String> {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .unwrap_or_default()
        .split(|&o| o == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

/// /proc cache-t-il les processus des autres comptes (option « hidepid » du montage) ? Une liste lue alors ne montre
/// que ceux de ce compte : à dire, plutôt que de juger l'ordinateur sur une partie.
#[cfg(target_os = "linux")]
pub(crate) fn autres_comptes_caches() -> bool {
    // Montages illisibles : rien ne prouve que la liste est complète, et c'est dit.
    crate::socle::lire_texte("/proc/self/mounts").map_or(true, |m| hidepid(&m))
}

/// L'option hidepid du montage de /proc, dans le texte de /proc/self/mounts : « hidepid=2 », « hidepid=invisible »
/// cachent ; « hidepid=0 » ou « hidepid=off » non.
#[cfg(target_os = "linux")]
fn hidepid(montages: &str) -> bool {
    montages
        .lines()
        .filter_map(|l| {
            // Une espace, et elle seule : la source d'un montage FUSE peut porter une espace insécable.
            let mut c = l.split(' ');
            let (_, point, genre, options) = (c.next()?, c.next()?, c.next()?, c.next()?);
            (point == "/proc" && genre == "proc").then_some(options)
        })
        .any(|options| {
            options
                .split(',')
                .filter_map(|o| o.strip_prefix("hidepid="))
                .any(|v| !matches!(v, "0" | "off"))
        })
}

/// Gèle un processus (SIGSTOP) : il cesse d'agir sans que rien ne soit effacé, sa mémoire reste. Réversible par
/// `reprendre`. Rend `false` si l'envoi a échoué (numéro parti, pas les droits). Utilisé par le veilleur
/// anti-rançongiciel (Linux).
#[cfg(target_os = "linux")]
pub(crate) fn geler(pid: u32) -> bool {
    envoyer_signal(pid, libc::SIGSTOP)
}

/// Reprend un processus gelé (SIGCONT).
#[cfg(target_os = "linux")]
pub(crate) fn reprendre(pid: u32) -> bool {
    envoyer_signal(pid, libc::SIGCONT)
}

/// Un processus est-il gelé ? (son état, `etat`, est « T ») : sert à regeler ce qu'un SIGCONT d'un tiers aurait
/// repris. `None` : parti ou illisible.
#[cfg(target_os = "linux")]
pub(crate) fn est_gele(pid: u32) -> Option<bool> {
    etat(pid).map(|e| e == 'T' || e == 't')
}

/// `pid` est-il un zombie (son état, `etat`, est « Z » ou « X ») : fini, il n'exécute plus rien ni n'écrit, et son
/// numéro n'est pas repris avant sa récolte. Un fil principal fini sous lequel un autre fil tourne encore n'en fait
/// pas un. Illisible : non.
#[cfg(target_os = "linux")]
pub(crate) fn est_zombie(pid: u32) -> bool {
    etat(pid).is_some_and(|e| e == 'Z' || e == 'X')
}

/// L'état du processus `pid` (`etat_du_stat`) : celui de son fil principal (`/proc/<pid>/stat`), sauf quand ce fil
/// est fini (« Z » ou « X ») alors qu'un autre fil tourne encore (le fil principal a fait `exit` seul, pas
/// `exit_group`) : c'est alors l'état de cet autre fil, car le processus, lui, tourne encore et peut écrire ; pris
/// pour un zombie, il n'était ni gelé ni tué, et un choix « normal » le sautait sans relire son objet (relecture
/// ES-1 passe 4, P4-1). `None` : parti ou illisible, la liste des fils d'un fil principal fini comprise.
#[cfg(target_os = "linux")]
fn etat(pid: u32) -> Option<char> {
    let principal = etat_du_stat(&crate::socle::lire_texte(format!("/proc/{pid}/stat")).ok()?)?;
    if principal != 'Z' && principal != 'X' {
        return Some(principal);
    }
    let lui = pid.to_string();
    for fil in std::fs::read_dir(format!("/proc/{pid}/task")).ok()? {
        let fil = fil.ok()?;
        if fil.file_name().to_str() == Some(lui.as_str()) {
            continue;
        }
        match crate::socle::lire_texte(fil.path().join("stat")) {
            Ok(stat) => match etat_du_stat(&stat)? {
                'Z' | 'X' => {}
                e => return Some(e),
            },
            // Un fil fini entre la liste et sa lecture ne compte plus ; un fil encore là mais illisible : on ne sait
            // pas (sens sûr : pas un zombie).
            Err(_) if !fil.path().exists() => {}
            Err(_) => return None,
        }
    }
    Some(principal)
}

/// Le programme de `pid` lu par un de ses fils (`/proc/<pid>/task/<fil>/exe`), quand `/proc/<pid>/exe` ne se lit plus
/// parce que le fil principal est fini alors qu'un autre tourne encore (`etat`) : tous les fils d'un processus font
/// tourner le même programme. `None` : aucun fil ne le dit (zombie, parti, illisible).
#[cfg(target_os = "linux")]
pub(crate) fn programme_par_un_fil(pid: u32) -> Option<PathBuf> {
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()?
        .flatten()
        .find_map(|fil| std::fs::read_link(fil.path().join("exe")).ok())
}

/// Le champ « état » de `/proc/<pid>/stat` (3e champ), après le nom entre parenthèses — qui peut contenir des espaces
/// et des parenthèses, d'où la recherche de la DERNIÈRE « ) ».
#[cfg(target_os = "linux")]
pub(crate) fn etat_du_stat(stat: &str) -> Option<char> {
    let (_, apres) = stat.rsplit_once(')')?;
    apres.split_whitespace().next()?.chars().next()
}

/// Le départ d'un processus, 22e champ de `/proc/<pid>/stat` (en tops d'horloge depuis le démarrage), lu après la
/// DERNIÈRE « ) » comme l'état. Avec le PID, il désigne un processus sans ambiguïté : un numéro repris par un autre
/// processus a un autre départ, alors qu'un `exec` garde le sien.
#[cfg(target_os = "linux")]
pub(crate) fn debut_du_stat(stat: &str) -> Option<u64> {
    let (_, apres) = stat.rsplit_once(')')?;
    apres.split_whitespace().nth(19)?.parse().ok()
}

/// Le départ du processus `pid` ; `None` : parti ou illisible.
#[cfg(target_os = "linux")]
pub(crate) fn debut(pid: u32) -> Option<u64> {
    debut_du_stat(&crate::socle::lire_texte(format!("/proc/{pid}/stat")).ok()?)
}

/// L'âge de ce processus : depuis son départ (`/proc/self/stat`), sur l'horloge du démarrage, veille comprise
/// (CLOCK_BOOTTIME, celle du départ). Un `exec` garde le départ : sous pkexec, c'est le lancement de pkexec, son invite
/// du mot de passe comprise. `None` : illisible (pas de /proc, horloge refusée, départ dans le futur).
#[cfg(target_os = "linux")]
pub(crate) fn age() -> Option<std::time::Duration> {
    let depart = debut_du_stat(&crate::socle::lire_texte("/proc/self/stat").ok()?)?;
    age_depuis(depart, tops_par_seconde()?, horloge_du_demarrage()?)
}

/// L'âge d'un départ de `depart` tops d'horloge (`tops` par seconde), à l'instant `demarrage` de l'horloge du
/// démarrage. `None` : un départ dans le futur, ou des tops nuls.
#[cfg(target_os = "linux")]
pub(crate) fn age_depuis(depart: u64, tops: u64, demarrage: std::time::Duration) -> Option<std::time::Duration> {
    let secondes = depart.checked_div(tops)?;
    let reste = depart.checked_rem(tops)?;
    let nanos = u32::try_from(reste.checked_mul(1_000_000_000)?.checked_div(tops)?).ok()?;
    demarrage.checked_sub(std::time::Duration::new(secondes, nanos))
}

/// La naissance d'un processus en UTC, d'après son départ (`debut_du_stat`, en tops depuis le démarrage) et l'heure du
/// démarrage (`btime` de /proc/stat, lue une fois). Exacte au top près entre deux processus, à la seconde près dans
/// l'absolu (`btime` est arrondie) : assez pour voir qu'un « parent » est né après son enfant (numéro repris).
/// `None` : illisible.
#[cfg(target_os = "linux")]
pub(crate) fn naissance_utc(depart: u64) -> Option<chrono::NaiveDateTime> {
    // raccourci : btime est lu une fois par processus ; une horloge reculée après (RTC à l'heure locale corrigée par
    // NTP) laisse un Vanguard ouvert longtemps voir les processus nés trop tard. À relire à chaque instantané si la
    // fenêtre reste ouverte des jours ou si un « né après l'alerte » faux est rapporté.
    static DEMARRAGE: std::sync::OnceLock<Option<i64>> = std::sync::OnceLock::new();
    let demarrage = (*DEMARRAGE.get_or_init(|| {
        crate::socle::lire_texte("/proc/stat")
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("btime "))?
            .trim()
            .parse()
            .ok()
    }))?;
    let tops = tops_par_seconde()?;
    let ms = i64::try_from(depart.checked_mul(1000)?.checked_div(tops)?).ok()?;
    chrono::DateTime::from_timestamp(demarrage, 0)?
        .checked_add_signed(chrono::TimeDelta::milliseconds(ms))
        .map(|d| d.naive_utc())
}

/// Les tops d'horloge par seconde (`_SC_CLK_TCK`), l'unité des temps de `/proc/<pid>/stat`. `None` : le système ne la
/// donne pas (jamais deviné ici : l'âge d'un accord en dépend).
#[cfg(target_os = "linux")]
fn tops_par_seconde() -> Option<u64> {
    // SAFETY: sysconf lit une constante du système, sans toucher à la mémoire du programme.
    u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) })
        .ok()
        .filter(|&t| t > 0)
}

/// L'horloge du démarrage (CLOCK_BOOTTIME), veille comprise. `None` : refusée.
#[cfg(target_os = "linux")]
fn horloge_du_demarrage() -> Option<std::time::Duration> {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime écrit dans une structure à nous, vivante pendant l'appel ; l'horloge existe depuis
    // Linux 2.6.39, et un échec est vérifié avant de lire.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut t) } != 0 {
        return None;
    }
    Some(std::time::Duration::new(
        u64::try_from(t.tv_sec).ok()?,
        u32::try_from(t.tv_nsec).ok()?,
    ))
}

/// Les enfants vivants du processus `pid`, de tous ses fils d'exécution (`/proc/<pid>/task/*/children`). `None` :
/// illisible (parti, un fil fini pendant la lecture, ou un noyau sans CONFIG_PROC_CHILDREN), à prendre comme « peut-être
/// des enfants ». Un fil qui finit pendant la lecture rend la lecture entière à refaire (ses enfants passent à un
/// autre fil, peut-être déjà lu) : refaite quelques fois, pour qu'un processus à fils courts (un vrai Vanguard) ne
/// soit pas compté « peut-être des enfants » à chaque fois.
#[cfg(target_os = "linux")]
pub(crate) fn enfants(pid: u32) -> Option<Vec<u32>> {
    let dossier = Path::new("/proc").join(pid.to_string());
    premiere_lecture(|| enfants_dans(&dossier))
}

/// La première lecture réussie, en `ENFANTS_ESSAIS` essais au plus.
#[cfg(target_os = "linux")]
fn premiere_lecture<T>(mut lire: impl FnMut() -> Option<T>) -> Option<T> {
    (0..ENFANTS_ESSAIS).find_map(|_| lire())
}

/// Les lectures de `enfants` au plus.
#[cfg(target_os = "linux")]
const ENFANTS_ESSAIS: usize = 4;

/// `enfants`, pour le dossier `/proc/<pid>` donné (fabriqué pour un essai).
#[cfg(target_os = "linux")]
fn enfants_dans(dossier: &Path) -> Option<Vec<u32>> {
    let mut tous = Vec::new();
    for fil in std::fs::read_dir(dossier.join("task")).ok()? {
        let texte = super::lire_texte(fil.ok()?.path().join("children")).ok()?;
        for mot in texte.split_whitespace() {
            tous.push(mot.parse().ok()?);
        }
    }
    tous.sort_unstable();
    tous.dedup();
    Some(tous)
}

/// Les enfants qu'avait ce processus au début de `main`, qui le relève avant tout le reste : un `exec` garde le numéro
/// du processus et ses enfants, et ceux-là sont nés avant que ce programme-ci tourne, donc pas de lui (relecture
/// adverse du lot L2(b), 3e ronde). Relevé une seule fois, au premier appel. `None` : illisible.
#[cfg(target_os = "linux")]
pub(crate) fn enfants_d_avant() -> Option<&'static [u32]> {
    static RELEVE: std::sync::OnceLock<Option<Vec<u32>>> = std::sync::OnceLock::new();
    RELEVE.get_or_init(|| enfants(std::process::id())).as_deref()
}

/// Les quatre comptes de la ligne « Uid: » de `/proc/<pid>/status` (réel, effectif, sauvé, système de fichiers) sont-ils
/// tous `uid` ? Un programme setuid lancé depuis ce compte a un autre compte effectif : il n'est pas « du compte », et
/// ce n'est pas au veilleur, sans droits, de l'arrêter.
#[cfg(target_os = "linux")]
pub(crate) fn tout_au_compte(status: &str, uid: u32) -> bool {
    appartenance_au_compte(status, uid) == Some(true)
}

/// Un relevé absent ou incomplet n'est pas la preuve d'un autre compte.
#[cfg(target_os = "linux")]
pub(crate) fn appartenance_au_compte(status: &str, uid: u32) -> Option<bool> {
    let ligne = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let mut comptes = ligne.split_whitespace();
    let mut meme = true;
    for _ in 0..4 {
        meme &= comptes.next()?.parse::<u32>().ok()? == uid;
    }
    comptes.next().is_none().then_some(meme)
}

/// Un programme lancé, tenu par son inode : le lien `/proc/<pid>/exe` ouvert en O_PATH désigne le fichier que le noyau
/// a lancé, même effacé ou remplacé depuis sur le disque, sans rien y lire (O_PATH n'appelle pas l'ouverture du système
/// de fichiers : un montage FUSE qui ne répond pas ne fige pas le veilleur). Le haché, c'est lui, jamais le chemin relu.
#[cfg(target_os = "linux")]
#[derive(Debug)]
pub(crate) struct Tenu {
    pub(crate) pid: u32,
    /// Le départ du processus (`debut`) : ce qui sera gelé doit être ce processus-là.
    pub(crate) debut: u64,
    /// Tous ses comptes sont celui de ce processus-ci (`tout_au_compte`).
    pub(crate) du_compte: bool,
    exe: std::fs::File,
}

#[cfg(target_os = "linux")]
impl Tenu {
    /// Le lien ouvert en O_PATH : il se lit en le rouvrant par `/proc/self/fd/<n>` (voir `protection::sources`), et
    /// `metadata()` donne l'inode lancé.
    pub(crate) fn exe(&self) -> &std::fs::File {
        &self.exe
    }
}

/// Tient le programme du processus `pid` : son départ, puis son programme ouvert, puis ses comptes, puis son départ
/// relu. Le même départ avant et après : le programme ouvert est bien celui de ce processus (un numéro repris entre
/// les deux aurait un autre départ). `None` : parti, d'un autre compte que /proc ne nous ouvre pas, ou repris.
#[cfg(target_os = "linux")]
pub(crate) fn tenir(pid: u32) -> Option<Tenu> {
    use std::os::unix::fs::OpenOptionsExt;
    let avant = debut(pid)?;
    let exe = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH)
        .open(format!("/proc/{pid}/exe"))
        .ok()?;
    let status = crate::socle::lire_texte(format!("/proc/{pid}/status")).ok()?;
    if debut(pid)? != avant {
        return None;
    }
    Some(Tenu {
        pid,
        debut: avant,
        du_compte: tout_au_compte(&status, crate::socle::uid()),
        exe,
    })
}

/// Gèle le processus `pid` seulement s'il est encore celui qui a démarré à `debut` : le signal part par un pidfd
/// (pidfd_send_signal), qui ne peut pas atteindre un autre processus, ouvert AVANT de relire le départ. Si le départ
/// lu après l'ouverture est le bon, le pidfd désigne ce processus (né avant l'ouverture, il portait déjà ce numéro).
/// Sans pidfd (noyau d'avant 5.3, filtre d'appels), rien n'est gelé : jamais de signal envoyé au numéro seul ici.
#[cfg(target_os = "linux")]
pub(crate) fn geler_si(pid: u32, debut_attendu: u64) -> bool {
    signaler_si(pid, debut_attendu, libc::SIGSTOP)
}

/// Arrête (SIGKILL) le processus `pid` seulement s'il est encore celui qui a démarré à `debut`, par un pidfd comme
/// `geler_si` : un numéro repris entre le gel et l'arrêt (un programme du compte suspendu par Ctrl-Z, gelé lui aussi)
/// n'est jamais tué à sa place.
#[cfg(target_os = "linux")]
pub(crate) fn tuer_si(pid: u32, debut_attendu: u64) -> bool {
    signaler_si(pid, debut_attendu, libc::SIGKILL)
}

/// Reprend (SIGCONT) le processus `pid` seulement s'il est encore celui qui a démarré à `debut`, par un pidfd comme
/// `geler_si` : la suspension d'un programme menaçant se lève sur ce processus-là, jamais sur un numéro repris.
#[cfg(target_os = "linux")]
pub(crate) fn reprendre_si(pid: u32, debut_attendu: u64) -> bool {
    signaler_si(pid, debut_attendu, libc::SIGCONT)
}

/// `signal` au processus `pid` par un pidfd, seulement s'il a démarré à `debut_attendu` (voir `geler_si`).
#[cfg(target_os = "linux")]
fn signaler_si(pid: u32, debut_attendu: u64, signal: libc::c_int) -> bool {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let Ok(p) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: pidfd_open ne lit aucune mémoire ; un descripteur rendu (≥ 0) est à nous seuls, confié à OwnedFd.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, p, 0u32) };
    let Some(fd) = i32::try_from(fd).ok().filter(|&f| f >= 0) else {
        return false;
    };
    // SAFETY: voir ci-dessus : ce descripteur vient d'être rendu par le noyau et n'appartient à rien d'autre.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if debut(pid) != Some(debut_attendu) {
        return false;
    }
    // SAFETY: un descripteur à nous, vivant ; aucune information de signal (pointeur nul permis), drapeaux nuls.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    r == 0
}

/// Une entrée absente de /proc peut être masquée. Seul ESRCH confirme la disparition.
#[cfg(target_os = "linux")]
pub(crate) fn pid_absent(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: le signal zéro vérifie seulement l’existence du numéro, sans envoyer de signal.
    pid > 0
        && unsafe { libc::kill(pid, 0) } == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

#[cfg(target_os = "linux")]
fn envoyer_signal(pid: u32, signal: libc::c_int) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: kill n'envoie qu'un signal à un numéro de processus et ne touche aucune mémoire.
    unsafe { libc::kill(pid, signal) == 0 }
}

/// Le plafond de taille d'un fichier écrit par ce processus (RLIMIT_FSIZE, limite souple), lu dans
/// `/proc/self/limits` : `u64::MAX` sans plafond (RLIM_INFINITY). Celui qui lance un programme choisit ses limites
/// (`prlimit --fsize`) ; un plafond juste au-dessus d'un fichier fait couper une écriture au milieu. Une erreur :
/// illisible, à dire non vérifié.
#[cfg(target_os = "linux")]
pub(crate) fn plafond_de_fichier() -> std::io::Result<u64> {
    let texte = crate::socle::lire_texte("/proc/self/limits")?;
    plafond_lu(&texte).ok_or_else(|| std::io::Error::other("« Max file size » illisible / unreadable"))
}

/// La limite souple de « Max file size » dans un `/proc/<pid>/limits` : `u64::MAX` sans plafond (« unlimited »),
/// `None` si la ligne manque ou ne se lit pas.
#[cfg(target_os = "linux")]
pub(crate) fn plafond_lu(texte: &str) -> Option<u64> {
    let ligne = texte.lines().find_map(|l| l.strip_prefix("Max file size"))?;
    let souple = ligne.split_whitespace().next()?;
    if souple == "unlimited" {
        return Some(u64::MAX);
    }
    souple.parse().ok()
}

#[cfg(all(test, target_os = "linux"))]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
mod tests {
    use super::*;

    /// Un nom de processus hors UTF-8 (prctl, ou un nom coupé à 15 octets au milieu d'un caractère) ne le cache pas.
    #[cfg(target_os = "linux")]
    #[test]
    fn un_nom_hors_utf8_ne_cache_pas_le_processus() {
        let p = crate::essais::AuNomHorsUtf8::lancer();
        assert_eq!(nom_court(p.pid()).as_deref(), Some("caf\u{fffd}"));
        assert!(debut(p.pid()).is_some());
        assert_eq!(est_gele(p.pid()), Some(false));
        assert!(pids().unwrap().contains(&p.pid()));
    }

    /// Les enfants se relisent jusqu'à `ENFANTS_ESSAIS` fois : un fil parti pendant la lecture ne la fait pas
    /// manquer ; une lecture toujours ratée s'arrête au bout du compte.
    #[cfg(target_os = "linux")]
    #[test]
    fn enfants_relus_quatre_fois() {
        let mut fois = 0;
        let lu = premiere_lecture(|| {
            fois += 1;
            (fois == ENFANTS_ESSAIS).then_some(fois)
        });
        assert_eq!(lu, Some(ENFANTS_ESSAIS));
        let mut fois = 0;
        let rate: Option<()> = premiere_lecture(|| {
            fois += 1;
            None
        });
        assert_eq!((rate, fois), (None, ENFANTS_ESSAIS));
    }

    /// Les enfants de tous les fils d'exécution, sans doublon ; un fichier illisible ou un mot qui n'est pas un numéro
    /// rend `None` (« peut-être des enfants »), jamais une liste vide.
    #[cfg(target_os = "linux")]
    #[test]
    fn enfants_de_tous_les_fils() {
        let d = crate::essais::Jetable::nouveau("processus-enfants");
        let fil = |n: &str, texte: &str| {
            std::fs::create_dir_all(d.join("task").join(n)).unwrap();
            std::fs::write(d.join("task").join(n).join("children"), texte).unwrap();
        };
        fil("70", "");
        assert_eq!(enfants_dans(&d), Some(vec![]));
        fil("70", "75 71 ");
        fil("72", "71 90\n");
        assert_eq!(enfants_dans(&d), Some(vec![71, 75, 90]));
        fil("73", "x");
        assert_eq!(enfants_dans(&d), None, "un mot qui n'est pas un numéro");
        std::fs::remove_dir_all(d.join("task").join("73")).unwrap();
        std::fs::create_dir_all(d.join("task").join("74")).unwrap();
        assert_eq!(enfants_dans(&d), None, "un fil sans fichier children");
        assert_eq!(enfants_dans(&d.join("absent")), None);
    }

    #[test]
    fn le_plafond_de_taille_se_lit_dans_les_limites() {
        let tete = "Limit                     Soft Limit           Hard Limit           Units     \n\
                    Max cpu time              unlimited            unlimited            seconds   \n";
        let sans = format!("{tete}Max file size             unlimited            unlimited            bytes     \n");
        assert_eq!(plafond_lu(&sans), Some(u64::MAX));
        let avec = format!("{tete}Max file size             3008                 unlimited            bytes     \n");
        assert_eq!(plafond_lu(&avec), Some(3008));
        // Illisible : ni sans plafond, ni un nombre inventé.
        assert_eq!(plafond_lu(tete), None);
        assert_eq!(
            plafond_lu("Max file size             beaucoup  unlimited  bytes\n"),
            None
        );
        // Celui de ce processus se lit (les essais ne tournent pas sous un plafond).
        assert!(plafond_de_fichier().is_ok());
    }

    /// Le départ se lit après la DERNIÈRE « ) » : un nom de programme qui en contient une (choisi par lui) ne décale
    /// pas les champs.
    #[test]
    fn debut_dans_stat() {
        let champs = |debut: &str| format!("S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 {debut} 19 20");
        assert_eq!(debut_du_stat(&format!("42 (bash) {}", champs("8812"))), Some(8812));
        assert_eq!(debut_du_stat(&format!("42 (a) 1 2) {}", champs("77"))), Some(77));
        assert_eq!(debut_du_stat("42 (court) S 1 2"), None);
        assert_eq!(debut_du_stat(&format!("42 (x) {}", champs("-3"))), None);
        // Un nom fait pour tromper un découpage à la première « ) » ou aux espaces.
        assert_eq!(
            debut_du_stat(&format!("4242 (a) (b c) {}", champs("123456"))),
            Some(123_456)
        );
    }

    /// L'âge d'un départ : en tops (100 par seconde, fraction comprise) avant l'horloge du démarrage ; un départ dans le
    /// futur ou des tops nuls ne se lisent pas. Celui de ce processus se lit, et il est jeune.
    #[test]
    fn age_du_processus() {
        use std::time::Duration;
        assert_eq!(
            age_depuis(1_050, 100, Duration::from_secs(20)),
            Some(Duration::from_millis(9_500))
        );
        assert_eq!(age_depuis(2_000, 100, Duration::from_secs(20)), Some(Duration::ZERO));
        assert_eq!(
            age_depuis(2_001, 100, Duration::from_secs(20)),
            None,
            "départ dans le futur"
        );
        assert_eq!(age_depuis(5, 0, Duration::from_secs(20)), None);
        let a = age().expect("l'âge de ce processus");
        assert!(a < Duration::from_hours(24), "{a:?}");
    }

    /// Un programme setuid lancé depuis le compte (compte effectif autre) n'est pas « du compte ».
    #[test]
    fn comptes_du_status() {
        assert!(tout_au_compte(
            "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\n",
            1000
        ));
        assert!(!tout_au_compte("Uid:\t1000\t0\t0\t0\n", 1000));
        assert!(!tout_au_compte("Uid:\t0\t0\t0\t0\n", 1000));
        assert!(!tout_au_compte("Uid:\t1000\t1000\n", 1000));
        assert!(!tout_au_compte("Gid:\t1000\t1000\t1000\t1000\n", 1000));
    }

    /// Ce processus se tient lui-même (son programme, son départ, son compte) ; un départ faux ne gèle rien : le
    /// numéro seul ne suffit jamais à envoyer le signal.
    #[test]
    fn tenir_soi_et_ne_geler_ni_tuer_que_le_bon_depart() {
        use std::os::unix::fs::MetadataExt;
        let moi = std::process::id();
        let t = tenir(moi).expect("ce processus se tient");
        assert_eq!(t.pid, moi);
        assert!(t.du_compte);
        assert_eq!(Some(t.debut), debut(moi));
        let lance = std::fs::metadata(std::env::current_exe().unwrap()).unwrap();
        let tenu = t.exe().metadata().unwrap();
        assert_eq!((tenu.dev(), tenu.ino()), (lance.dev(), lance.ino()));
        assert!(tenir(u32::MAX).is_none());
        assert!(!geler_si(u32::MAX, 0));

        // Un enfant qui dort : un départ faux (celui d'un numéro repris) ne lui envoie rien ; le bon le gèle.
        let Ok(mut enfant) = std::process::Command::new("sleep").arg("30").spawn() else {
            return crate::essais::saute("sleep ne se lance pas");
        };
        let pid = enfant.id();
        let mut depart = None;
        for _ in 0..200 {
            if est_gele(pid) == Some(false) && nom_court(pid).as_deref() == Some("sleep") {
                depart = debut(pid);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let faux = depart.map(|d| geler_si(pid, d.wrapping_add(1)));
        std::thread::sleep(std::time::Duration::from_millis(50));
        let gele_par_le_faux = est_gele(pid);
        let bon = depart.map(|d| geler_si(pid, d));
        // Le gel se fait quand le noyau sert l'enfant : un instant après le signal.
        let mut gele_par_le_bon = est_gele(pid);
        for _ in 0..200 {
            if gele_par_le_bon != Some(false) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            gele_par_le_bon = est_gele(pid);
        }
        // L'arrêt de même : un départ faux ne tue rien (l'enfant reste là, gelé), le bon le tue.
        // La reprise de même : un départ faux ne reprend rien, le bon reprend ; puis regelé pour la suite.
        let repris_par_le_faux = depart.map(|d| reprendre_si(pid, d.wrapping_add(1)));
        std::thread::sleep(std::time::Duration::from_millis(50));
        let gele_apres_le_faux = est_gele(pid);
        let repris_par_le_bon = depart.map(|d| reprendre_si(pid, d));
        let mut repris = est_gele(pid);
        for _ in 0..200 {
            if repris != Some(true) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            repris = est_gele(pid);
        }
        let regele = depart.map(|d| geler_si(pid, d));
        for _ in 0..200 {
            if est_gele(pid) != Some(false) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let tue_par_le_faux = depart.map(|d| tuer_si(pid, d.wrapping_add(1)));
        let encore_la = est_gele(pid);
        let tue_par_le_bon = depart.map(|d| tuer_si(pid, d));
        let _ = enfant.kill();
        let fin = enfant.wait().ok();
        assert!(depart.is_some(), "l'enfant ne se lit pas");
        assert_eq!((faux, gele_par_le_faux), (Some(false), Some(false)));
        assert_eq!((bon, gele_par_le_bon), (Some(true), Some(true)));
        assert_eq!((repris_par_le_faux, gele_apres_le_faux), (Some(false), Some(true)));
        assert_eq!(
            (repris_par_le_bon, repris, regele),
            (Some(true), Some(false), Some(true))
        );
        assert_eq!((tue_par_le_faux, encore_la), (Some(false), Some(true)));
        assert_eq!(tue_par_le_bon, Some(true));
        assert_eq!(
            fin.and_then(|f| std::os::unix::process::ExitStatusExt::signal(&f)),
            Some(libc::SIGKILL)
        );
        assert!(!tuer_si(u32::MAX, 0));
        assert!(!reprendre_si(u32::MAX, 0));
    }

    #[test]
    fn etat_dans_stat() {
        assert_eq!(etat_du_stat("123 (bash) S 1 123 123 0 -1 4194304"), Some('S'));
        // Un nom avec parenthèses et espaces : on lit après la dernière « ) ».
        assert_eq!(etat_du_stat("123 (a b) c) T 1 1"), Some('T'));
        assert_eq!(etat_du_stat("sans parenthese"), None);
    }

    #[test]
    fn pids_et_erreurs_de_lecture() {
        let entrees = [Ok("45".into()), Err(std::io::Error::other("lecture")), Ok("12".into())];
        assert_eq!(pids_lus(entrees.into_iter()), (vec![12, 45], true));
        assert_eq!(
            pids_lus([Ok("self".into()), Ok("23".into())].into_iter()),
            (vec![23], false)
        );
        assert_eq!(pids_lus([Ok("99999999999999999".into())].into_iter()), (vec![], true));
        assert_eq!(appartenance_au_compte("Uid: 0 1200 x 0", 1200), None);
        assert_eq!(appartenance_au_compte("Uid: 0 1200 0 0", 1200), Some(false));
        assert_eq!(appartenance_au_compte("Uid: 1200 1200 1200 1200 1200", 1200), None);
    }

    #[test]
    fn pids_d_un_proc_fabrique() {
        let d = crate::essais::temporaire().join(format!("vanguard-proc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for n in ["1", "412", "self", "thread-self", "sys", "12a"] {
            std::fs::create_dir_all(d.join(n)).unwrap();
        }
        assert_eq!(pids_dans(&d), Some(vec![1, 412]));
        assert_eq!(pids_dans(&d.join("absent")), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Ce processus se trouve lui-même, avec son nom et son programme.
    #[test]
    fn soi_dans_la_liste() {
        let moi = std::process::id();
        assert!(pids().is_some_and(|l| l.contains(&moi)));
        assert!(nom_court(moi).is_some_and(|n| !n.is_empty() && !n.ends_with('\n')));
        assert_eq!(programme(moi), std::env::current_exe().ok());
        assert!(arguments(moi).first().is_some_and(|a| !a.is_empty()));
        assert_eq!(nom_court(u32::MAX), None);
    }

    #[test]
    fn montage_hidepid() {
        let proc = |o: &str| format!("sysfs /sys sysfs rw 0 0\nproc /proc proc rw,nosuid,{o} 0 0\n");
        assert!(hidepid(&proc("hidepid=2")) && hidepid(&proc("hidepid=invisible,gid=10")));
        assert!(!hidepid(&proc("relatime")) && !hidepid(&proc("hidepid=0")) && !hidepid(&proc("hidepid=off")));
        // Un autre /proc (celui d'un conteneur) ne compte pas.
        assert!(!hidepid("proc /srv/x/proc proc rw,hidepid=2 0 0\n"));
        assert!(!hidepid("a\u{a0}/proc\u{a0}proc\u{a0}hidepid=2 /m fuse rw 0 0\n"));
    }
}
