//! Intégrité des fichiers critiques (comptes, sudo, SSH, PAM, cron, services, démarrage automatique, hosts, et sous
//! Linux ce que root lance de lui-même : réglages et modules du noyau, règles udev, crochets de pacman, scripts de
//! NetworkManager, configuration de Limine, programmes de /usr/local) : une référence d'empreintes BLAKE3, puis la
//! liste de ce qui a été modifié, ajouté ou supprimé depuis.
//! Les fichiers illisibles sans droits root sont suivis par leur taille et leur date de modification.
//! « --temps-reel » surveille ces fichiers en direct ; « --accepter » prend l'état actuel comme référence
//! (après une mise à jour du système, qui modifie légitimement certains d'entre eux).

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::machine::Constat;
use crate::risk::Niveau;
use crate::ui::*;

mod resultat;
use resultat::Lecture;
#[cfg(test)]
pub(crate) use resultat::corpus as corpus_examen;

/// Fichiers et dossiers suivis (un dossier : les fichiers qu'il contient directement).
/// Raccourci : d'autres chemins donnent root ou ouvrent une session sans être suivis, ou seulement en moyen
/// (`sensible`) : /etc/group, /etc/passwd, /etc/shadow, /etc/gshadow et /etc/ld.so.preload (moyen),
/// /usr/lib/pam.d, /etc/security, /etc/polkit-1/rules.d, /usr/share/polkit-1/rules.d et /etc/doas.conf (pas suivis),
/// les sous-dossiers des dossiers suivis, et ce qu'un `@include` de sudoers ou un `include` de PAM vise hors d'eux. À
/// faire dans le lot « Intégrité étendue » (une référence à refaire sur chaque poste, risque de casse moyen). De même,
/// ce que root lance déjà suivi avant le lot ES-2 reste moyen (/etc/crontab, /etc/cron.d, /etc/systemd/system,
/// /etc/profile), et les dossiers des paquets qui doublent ceux de /etc ne sont pas suivis (/usr/lib/sysctl.d,
/// /usr/lib/modprobe.d, /usr/lib/udev/rules.d, /usr/lib/NetworkManager/dispatcher.d) : à trancher avec ce lot.
fn cibles() -> Vec<PathBuf> {
    let maison = crate::socle::maison();
    #[cfg(target_os = "linux")]
    let systeme: &[&str] = &[
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/hosts",
        "/etc/ld.so.preload",
        "/etc/environment",
        "/etc/profile",
        "/etc/fstab",
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d",
        "/etc/pam.d",
        "/etc/systemd/system",
        "/etc/xdg/autostart",
    ];
    #[cfg(target_os = "linux")]
    let demarrage = LANCES_PAR_ROOT.iter().map(PathBuf::from).chain(limine_conf_candidats());
    #[cfg(windows)]
    let demarrage = std::iter::empty::<PathBuf>();
    #[cfg(target_os = "linux")]
    let utilisateur: &[&str] = &[
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".zshrc",
        ".ssh/authorized_keys",
        ".config/autostart",
        ".config/systemd/user",
    ];
    // Profils PowerShell (relancés à chaque ouverture de PowerShell) et scripts des stratégies de groupe : des
    // endroits où un programme malveillant aime se faire relancer.
    #[cfg(windows)]
    let systeme: &[&str] = &[
        r"C:\Windows\System32\drivers\etc\hosts",
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        r"C:\ProgramData\ssh\administrators_authorized_keys",
        r"C:\ProgramData\ssh\sshd_config",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
        r"C:\Program Files\PowerShell\7\profile.ps1",
        r"C:\Windows\System32\GroupPolicy\Machine\Scripts\scripts.ini",
        r"C:\Windows\System32\GroupPolicy\User\Scripts\scripts.ini",
    ];
    #[cfg(windows)]
    let utilisateur: &[&str] = &[
        r".ssh\authorized_keys",
        r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        r"Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
        r"Documents\WindowsPowerShell\profile.ps1",
        r"Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
        r"Documents\PowerShell\profile.ps1",
    ];
    systeme
        .iter()
        .map(PathBuf::from)
        .chain(demarrage)
        .chain(utilisateur.iter().map(|u| maison.join(u)))
        .collect()
}

/// Ce que root lit ou lance de lui-même, au démarrage ou à un événement (lot ES-2), un dossier pour les fichiers qu'il
/// contient directement : réglages du noyau (`kernel.core_pattern = |programme` y fait lancer un programme en root),
/// modules du noyau (une ligne `install` lance une commande), règles udev (`RUN+=`), crochets de pacman (`Exec`, à
/// chaque installation), scripts de NetworkManager (lancés en root à chaque changement de réseau, sous-dossiers
/// compris : `man NetworkManager-dispatcher`), réglages de Limine qui écrivent la ligne de démarrage du noyau
/// (`/usr/lib/limine/limine-common-functions` : `load_config` lit aussi /usr/share/limine-entry-tool.d, en premier, et
/// exporte toute variable qu'on y écrit, LD_PRELOAD comprise, aux crochets lancés en root) et ses crochets
/// (/etc/boot/hooks/pre.d et post.d, que `run_boot_hooks` lance en root avant et après chaque noyau installé, depuis
/// limine-entry-tool, limine-install et limine-snapper-sync), /etc/limine-snapper-sync.conf (lu en root par
/// limine-snapper-sync 1.33, dont les clés COMMANDS_BEFORE_SAVE et COMMANDS_AFTER_SAVE, dépréciées mais encore lues,
/// font lancer des commandes avant et après chaque écriture de limine.conf), programmes de /usr/local (avant /usr/bin dans le PATH, celui de sudo compris). Leur changement
/// est élevé (`lance_du_code_en_root`). Ne sont pas suivis, dits dans MODELE-DE-MENACE.md : /etc/pacman.conf (son
/// `HookDir` peut déplacer les crochets de pacman), /etc/kernel/cmdline, /etc/mkinitcpio.conf et mkinitcpio.conf.d (lot
/// « Intégrité étendue »), /tmp/limine-snapper-sync.conf (limine-snapper-sync ne le lit que démarré sur un instantané
/// btrfs, et seulement s'il appartient à root).
#[cfg(target_os = "linux")]
const LANCES_PAR_ROOT: &[&str] = &[
    "/etc/sysctl.d",
    "/etc/modprobe.d",
    "/etc/udev/rules.d",
    "/etc/pacman.d/hooks",
    "/usr/share/libalpm/hooks",
    "/etc/NetworkManager/dispatcher.d",
    "/etc/NetworkManager/dispatcher.d/pre-up.d",
    "/etc/NetworkManager/dispatcher.d/pre-down.d",
    "/etc/NetworkManager/dispatcher.d/no-wait.d",
    "/etc/default/limine",
    "/etc/limine-entry-tool.conf",
    "/etc/limine-entry-tool.d",
    "/usr/share/limine-entry-tool.d",
    "/etc/limine-snapper-sync.conf",
    "/etc/boot/hooks/pre.d",
    "/etc/boot/hooks/post.d",
    "/usr/local/sbin",
    "/usr/local/bin",
];

/// Où la partition de démarrage (EFI) se monte d'ordinaire : /boot, /efi (systemd) et /boot/efi.
#[cfg(target_os = "linux")]
const MONTAGES_EFI: [&str; 3] = ["/boot", "/efi", "/boot/efi"];

/// Où Limine cherche sa configuration sur un volume (CONFIG.md de Limine 12, « Location of the config file ») : le
/// dossier de son programme EFI (EFI/limine ou EFI/BOOT, les deux qu'il cherche quand il ne sait pas d'où il part),
/// puis boot/limine, boot, limine et la racine du volume.
#[cfg(target_os = "linux")]
const LIMINE_SUR_LE_VOLUME: [&str; 6] = [
    "EFI/limine/limine.conf",
    "EFI/BOOT/limine.conf",
    "boot/limine/limine.conf",
    "boot/limine.conf",
    "limine/limine.conf",
    "limine.conf",
];

/// Les emplacements connus de limine.conf : chaque nom que Limine cherche, sous chaque point de montage connu de la
/// partition de démarrage. Rien n'est deviné ailleurs : une partition montée autre part n'est pas vue (dit dans
/// MODELE-DE-MENACE.md).
#[cfg(target_os = "linux")]
fn limine_conf_candidats() -> Vec<PathBuf> {
    MONTAGES_EFI
        .iter()
        .flat_map(|m| LIMINE_SUR_LE_VOLUME.iter().map(move |n| Path::new(m).join(n)))
        .collect()
}

/// Limine est installé (le dossier de ses programmes de démarrage, que son paquet pose) : sa configuration est
/// attendue à l'un des emplacements connus.
#[cfg(target_os = "linux")]
fn limine_installe() -> bool {
    Path::new("/usr/share/limine").is_dir()
}

/// Avis à part quand la configuration de Limine manque aux emplacements connus, sans dossier fermé qui
/// l'expliquerait (partition de démarrage non montée). Ce nom ne désigne aucun chemin illisible.
const LIMINE_INTROUVABLE: &str = "limine.conf";

/// Ce qui est derrière les cibles (dossiers développés d'un niveau, sans leurs sous-dossiers), dans l'ordre : fichiers
/// ordinaires, liens (pesés par leur cible écrite quand elle n'est pas un fichier ordinaire, `empreinte`) et fichiers
/// spéciaux (dits, jamais lus). Parmi les cibles qui ne sont pas des dossiers (les emplacements de limine.conf), un
/// même fichier vu sous deux noms (même périphérique, même inode : une partition vfat, qui ne tient pas compte de la casse)
/// n'est compté qu'une fois. Dans un dossier suivi, chaque nom compte : le nom y porte le sens (un service de PAM, une
/// unité, une commande du PATH), et un nom ajouté vers un contenu déjà suivi est un ajout.
fn relever(cibles: &[PathBuf]) -> Lecture {
    #[cfg(target_os = "linux")]
    let candidats = limine_conf_candidats();
    #[cfg(windows)]
    let candidats: Vec<PathBuf> = Vec::new();
    relever_selon(cibles, |c| candidats.iter().any(|k| k == c))
}

/// `relever`, le même fichier sous deux noms compté une fois seulement parmi les cibles que `dedoublonner` désigne
/// (les emplacements de limine.conf) : toute autre cible fichier garde son nom (~/.profile lien vers ~/.bashrc : les
/// deux suivis).
fn relever_selon(cibles: &[PathBuf], dedoublonner: impl Fn(&Path) -> bool) -> Lecture {
    let mut lecture = Lecture::default();
    let mut vus = std::collections::HashSet::new();
    for c in cibles {
        if c.is_dir() {
            match std::fs::read_dir(c) {
                Ok(entrees) => relever_dossier(c, entrees.map(|e| e.map(|e| e.path())), &mut lecture),
                Err(_) => lecture.1.push(sans_perte(c.as_os_str())),
            }
            continue;
        }
        match std::fs::symlink_metadata(c) {
            Ok(_) => {
                if !dedoublonner(c) || identite(c).is_none_or(|id| vus.insert(id)) {
                    relever_fichier(c, &mut lecture);
                }
            }
            // Une cible facultative absente est normale, une entrée déjà vue qui disparaît ne l'est pas.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(_) => {
                let ferme = dossier_ferme_au_dessus(c)
                    .as_deref()
                    .map_or_else(|| sans_perte(c.as_os_str()), |d| sans_perte(d.as_os_str()));
                lecture.1.push(ferme);
            }
        }
    }
    lecture.1.sort();
    lecture.1.dedup();
    lecture
}

/// Un parcours, même en cas d'erreur au milieu du dossier. Les entrées déjà pesées restent comparables.
fn relever_dossier(dossier: &Path, entrees: impl Iterator<Item = std::io::Result<PathBuf>>, lecture: &mut Lecture) {
    for entree in entrees {
        let Ok(p) = entree else {
            lecture.1.push(sans_perte(dossier.as_os_str()));
            continue;
        };
        match std::fs::symlink_metadata(&p) {
            Ok(m) if !m.is_dir() => relever_fichier(&p, lecture),
            Ok(_) => {}
            Err(_) => lecture.1.push(sans_perte(p.as_os_str())),
        }
    }
}

fn relever_fichier(p: &Path, (etat, illisibles): &mut Lecture) {
    let nom = sans_perte(p.as_os_str());
    if let Some(h) = empreinte(p) {
        etat.insert(nom, h);
    } else {
        illisibles.push(nom);
    }
}

/// Le périphérique et l'inode d'un fichier ordinaire (liens suivis), pour ne pas le compter deux fois. Sous Windows,
/// rien : chaque nom compte.
fn identite(f: &Path) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(f).ok().filter(std::fs::Metadata::is_file)?;
        Some((m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        let _ = f;
        None
    }
}

/// Empreinte d'un fichier : « `b3:<BLAKE3>` » s'il est lisible (lu en flux : mémoire constante, quelle que soit sa
/// taille), sinon « `meta:<taille>:<date>` ». Un lien vers un fichier ordinaire : l'empreinte de son contenu suivie de
/// sa cible écrite (`SEP_LIEN`) : le rediriger vers une copie identique ailleurs est un changement. Un lien vers autre
/// chose qu'un fichier ordinaire (le masque d'une règle vers /dev/null, un lien cassé, vers un dossier ou un tube) :
/// « `lien:<cible>` », sa cible écrite, jamais ouverte ; sa cible illisible : « `meta:lien:<cible>` » (non lu en
/// entier). Un fichier spécial (tube, périphérique) : « `special:<genre>` », jamais ouvert, dit non lu
/// (`partie_non_lue`).
fn empreinte(f: &Path) -> Option<String> {
    let propre = std::fs::symlink_metadata(f).ok()?;
    if !propre.file_type().is_symlink() {
        return empreinte_du_contenu(f, &propre);
    }
    let cible = std::fs::read_link(f).ok()?;
    match std::fs::metadata(f) {
        Ok(m) if m.is_file() => Some(format!(
            "{}{SEP_LIEN}{}",
            empreinte_du_contenu(f, &m)?,
            sans_perte(cible.as_os_str())
        )),
        Ok(_) => Some(format!("lien:{}", sans_perte(cible.as_os_str()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(format!("lien:{}", sans_perte(cible.as_os_str()))),
        Err(_) => Some(format!("meta:lien:{}", sans_perte(cible.as_os_str()))),
    }
}

/// Un chemin (nom suivi, cible écrite d'un lien) en texte, sans perte. En UTF-8 (presque toujours) : tel quel, comme
/// `display()` l'écrivait avant la 0.109, « \ » compris (les unités systemd échappées, « mnt-a\x2db.mount », gardent
/// la clé d'une référence déjà prise). Hors UTF-8 : « \ » doublé, chaque octet invalide écrit « \xNN », et
/// `HORS_UTF8` au bout. `display()` rendait tout octet hors UTF-8 en U+FFFD : deux noms différents donnaient la même
/// clé (un seul pesé), deux cibles la même empreinte (re-pointer ne se voyait pas). Sous Windows (UTF-16), un chemin
/// en Unicode valide reste tel quel (ses « \ » sont des séparateurs) ; une moitié de paire seule s'écrit
/// « `<dXXX>` » (« `<` » n'est jamais dans un chemin de Windows). Le vrai chemin se retrouve par `chemin_de`.
fn sans_perte(nom: &std::ffi::OsStr) -> String {
    #[cfg(unix)]
    {
        use std::fmt::Write as _;
        use std::os::unix::ffi::OsStrExt;
        let octets = nom.as_bytes();
        if let Ok(t) = std::str::from_utf8(octets) {
            return t.to_string();
        }
        let mut texte = String::new();
        for morceau in octets.utf8_chunks() {
            texte.push_str(&morceau.valid().replace('\\', "\\\\"));
            for o in morceau.invalid() {
                let _ = write!(texte, "\\x{o:02x}");
            }
        }
        texte.push(HORS_UTF8);
        texte
    }
    #[cfg(windows)]
    {
        use std::fmt::Write as _;
        use std::os::windows::ffi::OsStrExt;
        if let Some(t) = nom.to_str() {
            return t.to_string();
        }
        let mut texte = String::new();
        for c in char::decode_utf16(nom.encode_wide()) {
            match c {
                Ok(c) => texte.push(c),
                Err(e) => {
                    let _ = write!(texte, "<{:04x}>", e.unpaired_surrogate());
                }
            }
        }
        texte
    }
}

/// La marque, au bout, de la forme échappée d'un chemin hors UTF-8 (`sans_perte`) : l'octet NUL, le seul qu'aucun
/// chemin d'Unix ne peut contenir (ni un nom ni la cible écrite d'un lien). Un nom en UTF-8, gardé tel quel, ne
/// produit donc jamais une forme échappée, et deux noms hors UTF-8 ont deux formes distinctes (« \\ » et « \xNN » se
/// relisent sans ambiguïté). Au bout plutôt qu'en tête : le dossier d'un tel fichier (`Path::parent`, le préfixe
/// « /etc/sudoers.d/ ») reste celui du vrai chemin. Montrée par `affichable` comme « � », le signe d'un nom hors
/// UTF-8.
#[cfg(unix)]
const HORS_UTF8: char = '\0';

/// Le vrai chemin d'une clé de l'état (`sans_perte`), octet pour octet : ce que toute relecture du fichier ouvre
/// (explication, cause du non-lu), jamais `PathBuf::from(clé)`, qui viserait un autre fichier pour un nom hors UTF-8.
fn chemin_de(cle: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let Some(echappe) = cle.strip_suffix(HORS_UTF8) else {
            return PathBuf::from(cle);
        };
        let mut octets = Vec::with_capacity(echappe.len());
        let mut reste = echappe.as_bytes();
        while let Some((&o, suite)) = reste.split_first() {
            reste = suite;
            if o != b'\\' {
                octets.push(o);
            } else if let Some(suite) = reste.strip_prefix(b"\\") {
                octets.push(b'\\');
                reste = suite;
            } else if let Some((hexa, suite)) = reste.strip_prefix(b"x").and_then(|r| r.split_at_checked(2))
                && let Some(v) = std::str::from_utf8(hexa)
                    .ok()
                    // Deux chiffres hexadécimaux exactement : `from_str_radix` admettrait un « + » en tête.
                    .filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                octets.push(v);
                reste = suite;
            } else {
                octets.push(o);
            }
        }
        PathBuf::from(std::ffi::OsString::from_vec(octets))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        if !cle.contains('<') {
            return PathBuf::from(cle);
        }
        let mut large: Vec<u16> = Vec::with_capacity(cle.len());
        let mut reste = cle;
        while let Some(i) = reste.find('<') {
            let (avant, apres) = reste.split_at(i);
            large.extend(avant.encode_utf16());
            let demi = apres
                .get(1..6)
                .and_then(|m| m.strip_suffix('>'))
                .filter(|h| h.bytes().all(|c| c.is_ascii_hexdigit()))
                .and_then(|h| u16::from_str_radix(h, 16).ok());
            if let Some(d) = demi {
                large.push(d);
                reste = apres.get(6..).unwrap_or_default();
            } else {
                large.push(u16::from(b'<'));
                reste = apres.get(1..).unwrap_or_default();
            }
        }
        large.extend(reste.encode_utf16());
        PathBuf::from(std::ffi::OsString::from_wide(&large))
    }
}

/// Ce qui sépare, dans l'empreinte d'un lien vers un fichier ordinaire, celle de son contenu (« `b3:` » ou
/// « `meta:` », qui n'ont jamais de « ; ») de sa cible écrite.
const SEP_LIEN: &str = ";lien:";

/// L'empreinte du contenu seule, sans la cible écrite d'un lien (`SEP_LIEN`) : ce que l'explication compare aux
/// octets relus.
fn sans_la_cible(empreinte: &str) -> &str {
    empreinte.split_once(SEP_LIEN).map_or(empreinte, |(contenu, _)| contenu)
}

/// La même empreinte qu'à la référence. Une référence d'avant la 0.109 (`reference_d_avant`) ne gardait pas la cible
/// d'un lien vers un fichier ordinaire : son contenu inchangé ne donne pas de fausse alerte, sa cible écrite n'est
/// comparée qu'à partir de la référence suivante (« --accepter »). Seulement pour le contenu d'un fichier (« b3: »,
/// « meta: » de taille et date) : la forme « lien: » (et « meta:lien: ») garde sa cible écrite et n'existe que depuis
/// la 0.109 ; une référence d'avant ne l'a jamais (un tel fichier y est nouvellement suivi, `inconnu_avant_la_0_109`).
/// raccourci : sous une référence d'avant la 0.109, un fichier ordinaire remplacé par un lien vers une copie
/// identique n'est jamais montré comme un écart (seul le nombre de liens pas encore comparés est dit, non vérifié :
/// `liens_d_avant`) : « --accepter » le prend tel quel (cette référence ne disait pas ce qui était un lien) ; à retirer
/// quand plus aucune référence d'avant la 0.109 ne sert.
fn meme_empreinte(reference: &str, actuelle: &str, reference_d_avant: bool) -> bool {
    let contenu = reference.starts_with("b3:") || taille_et_date(reference);
    reference == actuelle
        || (reference_d_avant
            && contenu
            && !reference.contains(SEP_LIEN)
            && !actuelle.starts_with("lien:")
            && sans_la_cible(actuelle) == reference)
}

/// L'empreinte du contenu d'un fichier (`m` : ce que `metadata` en dit, liens suivis).
fn empreinte_du_contenu(f: &Path, m: &std::fs::Metadata) -> Option<String> {
    if !m.is_file() {
        return Some(format!("special:{}", genre_special(m)));
    }
    let mut h = blake3::Hasher::new();
    if std::fs::File::open(f).is_ok_and(|lu| h.update_reader(lu).is_ok()) {
        return Some(format!("b3:{}", h.finalize().to_hex()));
    }
    let date = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(format!("meta:{}:{date}", m.len()))
}

/// Le genre d'un fichier qui n'est ni ordinaire ni un lien, tel que l'empreinte le garde.
fn genre_special(m: &std::fs::Metadata) -> &'static str {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let t = m.file_type();
        if t.is_fifo() {
            return "tube";
        } else if t.is_char_device() || t.is_block_device() {
            return "peripherique";
        } else if t.is_socket() {
            return "socket";
        }
    }
    if m.is_dir() { "dossier" } else { "autre" }
}

/// Un fichier comparé par ce qu'il contient : son contenu (BLAKE3), ou la cible écrite d'un lien qui ne mène pas à un
/// fichier ordinaire. Le reste (taille et date, fichier spécial) n'est pas lu en entier.
fn lu_en_entier(empreinte: &str) -> bool {
    empreinte.starts_with("b3:") || empreinte.starts_with("lien:")
}

fn taille_et_date(h: &str) -> bool {
    h.starts_with("meta:") && !h.starts_with("meta:lien:")
}

/// Un lien ou un fichier spécial a une forme observable, même sans contenu à hacher.
fn lecture_perdue(avant: &str, apres: &str) -> bool {
    avant.starts_with("b3:") && apres.starts_with("meta:")
}

/// Pour « meta:lien: », la cible écrite faisait déjà partie de la référence.
fn lecture_retablie(avant: &str, apres: &str) -> bool {
    taille_et_date(avant) && apres.starts_with("b3:")
}

type Etat = BTreeMap<String, String>;

fn etat_actuel() -> Lecture {
    let (etat, erreurs) = relever(&cibles());
    #[cfg(target_os = "linux")]
    if limine_introuvable(limine_installe(), &limine_conf_candidats()) {
        let mut erreurs = erreurs;
        erreurs.push(LIMINE_INTROUVABLE.to_string());
        return (etat, erreurs);
    }
    (etat, erreurs)
}

#[cfg(all(test, target_os = "linux"))]
fn etat_de(cibles: &[PathBuf]) -> Etat {
    relever(cibles).0
}

/// La référence des empreintes, telle que Vanguard la retrouve.
enum Reference {
    Absente,
    Valable(Etat),
    /// Scellée telle quelle au premier passage d'une version qui scelle (montée depuis une version d'avant les sceaux,
    /// ou `sceaux.json` effacé) : rien ne prouve qu'elle n'a pas été réécrite juste avant. Elle sert quand même à
    /// comparer, car un écart avec elle est un vrai changement : la refuser coupait la vérification et la
    /// surveillance de chaque poste mis à jour, jusqu'à un « --accepter » que personne ne lance. Son origine est dite
    /// (COM-ETA-001, et ici), et elle n'est jamais refaite sans accord.
    Adoptee(Etat),
    /// Là, mais elle ne peut pas servir : abîmée, ou changée hors de Vanguard (`sceau`). Un programme qui réécrit la
    /// référence rend son propre changement « de référence » : elle n'est alors ni crue, ni refaite sans accord. Le
    /// booléen : changée hors de Vanguard, ce que le sceau PROUVE (`douteuse`).
    Douteuse(String, bool),
}

fn reference() -> Reference {
    reference_dans(&crate::socle::dossier_local())
}

/// La référence du dossier de données `dossier`, jugée d'après ses sceaux.
fn reference_dans(dossier: &Path) -> Reference {
    let (lu, attendue) = crate::sceau::lire_dans_attendu(dossier, crate::sceau::INTEGRITE);
    reference_lue(lu, attendue, || {
        crate::sceau::repris_dans(dossier, crate::sceau::INTEGRITE)
    })
}

/// `repris` : la référence, acceptée telle quelle, a-t-elle été reprise par une mise à jour connue
/// (`sceau::repris_dans`) ? Alors elle sert (dite adoptée) ; acceptée autrement (premier usage, sceaux refaits), elle a
/// pu être réécrite par qui a effacé les sceaux, avec le ~/.bashrc qu'il vient de changer : douteuse, elle ne sert à
/// rien juger (`sceau::juge`). `attendue` : les sceaux l'attendaient (`sceau::lire_dans_attendu`) ; alors illisible
/// (un dossier, un tube ou un lien à sa place, des droits retirés), c'est un fait prouvé comme « changée » : sinon un
/// programme qui change /etc/sudoers rendrait la référence illisible plutôt que de la réécrire, et le risque
/// sortirait de la note.
fn reference_lue(lu: crate::sceau::Lecture, attendue: bool, repris: impl FnOnce() -> bool) -> Reference {
    use crate::sceau::Lecture;
    match lu {
        Lecture::Adopte(_) if !repris() => Reference::Douteuse(crate::sceau::Doute::Adopte.texte().to_string(), false),
        Lecture::Absent => Reference::Absente,
        Lecture::Intact(o) => serde_json::from_slice(&o).map_or_else(
            |_| Reference::Douteuse(tr!("elle ne se lit plus", "it can no longer be read").into(), false),
            Reference::Valable,
        ),
        Lecture::Adopte(o) => serde_json::from_slice(&o).map_or_else(
            |_| Reference::Douteuse(tr!("elle ne se lit plus", "it can no longer be read").into(), false),
            Reference::Adoptee,
        ),
        Lecture::Falsifie(_) => Reference::Douteuse(
            tr!(
                "elle a été changée ou supprimée hors de Vanguard",
                "it was changed or deleted outside Vanguard"
            )
            .into(),
            true,
        ),
        Lecture::Illisible(e) => Reference::Douteuse(e, attendue),
        // Les sceaux ont été refaits sans elle : peut-être supprimée pour que la prochaine soit prise sur des
        // fichiers déjà changés. Jamais « pas encore de référence ».
        Lecture::Inconnu => Reference::Douteuse(
            tr!(
                "elle manque alors que les sceaux de Vanguard ont été refaits : peut-être supprimée hors de Vanguard",
                "it is missing while Vanguard's seals were remade: perhaps deleted outside Vanguard"
            )
            .into(),
            false,
        ),
    }
}

/// La clé de la référence qui garde la liste des cibles suivies quand elle a été prise, une par ligne (lot ES-2) :
/// jamais un chemin (ni « / » ni lettre de lecteur en tête), et scellée avec le reste. Un fichier ajouté sous une
/// cible absente de cette liste n'a jamais été comparé : il est « nouvellement suivi », pas ajouté par quelqu'un.
const CLE_CIBLES: &str = "#cibles";

/// La référence telle qu'elle s'enregistre : l'état, et la liste des cibles suivies (`CLE_CIBLES`).
fn avec_les_cibles(etat: &Etat, cibles: &[PathBuf]) -> Etat {
    let mut r = etat.clone();
    let liste: Vec<String> = cibles.iter().map(|c| sans_perte(c.as_os_str())).collect();
    r.insert(CLE_CIBLES.to_string(), liste.join("\n"));
    r
}

/// Ne jamais perdre une empreinte connue à cause d'un refus de lecture, même avec --accepter.
/// Les fichiers déjà suivis par leurs métadonnées peuvent le rester.
fn peut_enregistrer(reference: &Reference, (etat, illisibles): &Lecture) -> bool {
    if etat.is_empty() {
        return false;
    }
    match reference {
        Reference::Valable(avant) | Reference::Adoptee(avant) => {
            !illisibles.iter().any(|p| couvre_une_entree(avant, p))
                && !etat
                    .iter()
                    .any(|(nom, h)| avant.get(nom).is_some_and(|a| lecture_perdue(a, h)))
        }
        Reference::Absente | Reference::Douteuse(..) => true,
    }
}

fn enregistrer(etat: &Etat) -> bool {
    serde_json::to_string_pretty(&avec_les_cibles(etat, &cibles()))
        .is_ok_and(|t| crate::sceau::ecrire(crate::sceau::INTEGRITE, t).is_ok())
}

/// Les fichiers d'une référence, sans la liste de ses cibles.
fn fichiers_de_reference(reference: &Etat) -> usize {
    reference.keys().filter(|k| *k != CLE_CIBLES).count()
}

/// Un fichier ajouté sous une cible que la référence ne suivait pas (`CLE_CIBLES`) : jamais comparé. Une référence
/// sans liste, d'avant la 0.109, suivait tout sauf ce que root lance de lui-même (`lance_du_code_en_root`), arrivé à
/// la 0.109.
/// raccourci : cela dure jusqu'à « vanguard integrite --accepter », pas seulement au premier bilan après la mise à
/// jour : un ajout malveillant fait des semaines plus tard sous une telle cible reste moyen (dit nouvellement suivi, à
/// examiner), jamais élevé. Aucune date de première passe n'est gardée ; à améliorer (garder, sous le sceau, l'heure
/// du premier passage de la version et rendre élevé ce qui change après) si l'auteur veut réduire cette fenêtre.
fn nouvellement_suivi(f: &str, reference: &Etat) -> bool {
    let p = chemin_de(f);
    match reference.get(CLE_CIBLES) {
        Some(liste) => !liste
            .lines()
            .map(chemin_de)
            .any(|c| p == c || p.parent() == Some(c.as_path())),
        None => lance_du_code_en_root(f),
    }
}

/// Le constat d'une référence qui ne peut pas servir : rien n'est comparé, et c'est dit, jamais « pas encore de
/// référence » (qui ne compte pas comme un problème). Abîmée sous un sceau intact (un défaut de Vanguard), adoptée,
/// ou illisible sans sceau qui l'attende : non vérifié, sans point retiré (`audit::score`). Changée hors de Vanguard,
/// ou attendue par son sceau et illisible, le système de fichiers le montrant (`sceau::illisible_prouve` :
/// `falsifiee`) : c'est un fait prouvé, un problème ÉLEVÉ et vérifié ; sinon un programme qui change /etc/sudoers
/// (élevé, `juger`) puis la référence ferait disparaître le risque de la note.
fn douteuse(pourquoi: &str, falsifiee: bool) -> Constat {
    Constat {
        verifie: falsifiee,
        ..crate::machine::alerte(
            CAT,
            if falsifiee { Niveau::Eleve } else { Niveau::Moyen },
            trf!(
                "La référence des fichiers critiques ne peut pas servir ({}) : leur intégrité n'est pas vérifiée. Après examen, « vanguard integrite --accepter » la refait.",
                "The critical file reference cannot be used ({}): their integrity is not checked. After a look, “vanguard integrity --accept” remakes it.",
                pourquoi
            ),
        )
    }
}

/// Différences avec la référence (modifications, ajouts, suppressions, pertes de lecture). Parmi les ajouts, ceux qu'elle ne suivait pas
/// encore (`nouvellement_suivi`), avec la façon de le dire.
#[derive(Clone, Debug, Default, PartialEq)]
struct Ecarts {
    /// Contenus effectivement comparés, hors ajouts et changements de méthode.
    compares: usize,
    /// Un chemin connu illisible est un écart, sans preuve de suppression.
    pertes: Vec<String>,
    /// Un accès retrouvé ne permet pas de comparer le contenu à la taille et la date d'avant.
    retours: Vec<String>,
    modifies: Vec<String>,
    ajoutes: Vec<String>,
    supprimes: Vec<String>,
    nouveaux_suivis: Vec<String>,
    /// La référence n'avait pas de liste de cibles : prise avant la 0.109.
    reference_d_avant: bool,
}

impl Ecarts {
    fn vide(&self) -> bool {
        self.modifies.is_empty() && self.ajoutes.is_empty() && self.supprimes.is_empty() && self.pertes.is_empty()
    }

    fn total(&self) -> usize {
        self.modifies
            .len()
            .saturating_add(self.ajoutes.len())
            .saturating_add(self.supprimes.len())
            .saturating_add(self.pertes.len())
    }
}

#[cfg(test)]
fn comparer(reference: &Etat, actuel: &Etat) -> Ecarts {
    comparer_lecture(reference, actuel, &[])
}

/// Comparer les composantes décodées, même pour un nom hors UTF-8. D ne masque jamais D2.
fn dessous(f: &str, p: &str) -> bool {
    p != LIMINE_INTROUVABLE && chemin_de(f).starts_with(chemin_de(p))
}

fn couvre_une_entree(reference: &Etat, p: &str) -> bool {
    reference.keys().any(|f| f != CLE_CIBLES && dessous(f, p))
}

fn comparer_lecture(reference: &Etat, actuel: &Etat, illisibles: &[String]) -> Ecarts {
    let mut e = Ecarts {
        reference_d_avant: !reference.contains_key(CLE_CIBLES),
        ..Ecarts::default()
    };
    for (f, h) in actuel {
        if f == CLE_CIBLES {
            continue;
        }
        let Some(r) = reference.get(f) else {
            e.ajoutes.push(f.clone());
            continue;
        };
        if lecture_perdue(r, h) {
            e.pertes.push(f.clone());
            continue;
        }
        if lecture_retablie(r, h) {
            e.retours.push(f.clone());
            continue;
        }
        if h.starts_with("b3:") && r.starts_with("b3:") {
            e.compares = e.compares.saturating_add(1);
        }
        if !meme_empreinte(r, h, e.reference_d_avant) {
            e.modifies.push(f.clone());
        }
    }
    for p in illisibles {
        if couvre_une_entree(reference, p) {
            e.pertes.push(p.clone());
        }
    }
    e.pertes.sort_unstable();
    e.pertes.dedup();
    e.supprimes = reference
        .keys()
        .filter(|f| *f != CLE_CIBLES && !actuel.contains_key(*f) && !illisibles.iter().any(|p| dessous(f, p)))
        .cloned()
        .collect();
    e.nouveaux_suivis = e
        .ajoutes
        .iter()
        .filter(|f| {
            nouvellement_suivi(f, reference)
                || (e.reference_d_avant
                    && !donne_des_droits(f)
                    && actuel.get(*f).is_some_and(|h| inconnu_avant_la_0_109(h)))
        })
        .cloned()
        .collect();
    e
}

/// Une lecture impossible n'est pas un passage du contenu aux métadonnées.
fn changement_de_methode(e: &Ecarts, illisibles: &[String]) -> Option<String> {
    let transitions = e
        .pertes
        .iter()
        .filter(|p| !illisibles.contains(p))
        .count()
        .saturating_add(e.retours.len());
    (transitions > 0).then(|| {
        trf!(
            "Méthode de lecture changée pour {} fichier(s). Contenu non comparable.",
            "Reading method changed for {} file(s). Content cannot be compared.",
            transitions
        )
    })
}

fn reserves(e: &Ecarts, illisibles: &[String]) -> Vec<String> {
    let mut manques: Vec<_> = changement_de_methode(e, illisibles).into_iter().collect();
    for p in illisibles.iter().filter(|p| *p != LIMINE_INTROUVABLE) {
        manques.push(trf!(
            "Lecture incomplète, suppression non vérifiée pour {}.",
            "Incomplete read, removal not verified for {}.",
            affichable(p)
        ));
    }
    if e.compares == 0 && e.vide() && manques.is_empty() {
        manques.push(tr!("Aucun contenu à comparer.", "No file content to compare.").into());
    }
    manques
}

/// Une empreinte qu'une référence d'avant la 0.109 ne pouvait pas avoir : la 0.108 ne gardait que les fichiers
/// ordinaires (liens suivis), jamais un lien vers autre chose (« lien: », « meta:lien: » : le masque d'une unité vers
/// /dev/null, un lien cassé ou vers un dossier) ni un fichier spécial (« special: »). Absent d'une telle référence, il
/// n'a jamais été comparé : nouvellement suivi, pas « ajouté depuis la référence ». Jamais pour ce qui donne des
/// droits (`donne_des_droits`, appliqué dans `comparer`) : la 0.108 suivait déjà /etc/sudoers.d et /etc/pam.d, et y
/// poser un lien reste un ajout élevé, jamais adouci en « nouvellement suivi » (moyen).
/// raccourci : la règle ne regarde que la forme de l'empreinte, pas la date de l'ajout ; un lien ou un fichier spécial
/// posé APRÈS la mise à jour (hors de ce qui donne des droits) est aussi dit « nouvellement suivi » (moyen, à
/// examiner), jamais « ajouté », jusqu'au prochain « vanguard integrite --accepter », qui donne à la référence sa liste
/// de cibles. À améliorer si la référence apprend un jour la date de la mise à jour.
fn inconnu_avant_la_0_109(empreinte: &str) -> bool {
    ["lien:", "meta:lien:", "special:"]
        .iter()
        .any(|forme| empreinte.starts_with(forme))
}

/// Les explications, et pour un fichier nouvellement suivi qu'aucune n'explique, ce fait : dit, moyen, à examiner.
fn avec_les_nouveaux_suivis(e: &Ecarts, mut expliques: Expliques) -> Expliques {
    for f in &e.nouveaux_suivis {
        expliques
            .entry(f.clone())
            .or_insert(Explication::NouvellementSuivi(e.reference_d_avant));
    }
    expliques
}

/// Les constats du bilan : la comparaison, et ce qui n'a pas pu être lu (`partie_non_lue`), dit à part en non
/// vérifié, jamais compté parmi les fichiers « identiques à la référence ».
pub fn constats() -> Vec<Constat> {
    constats_lus(reference(), etat_actuel, expliquer, refus_ici)
}

#[cfg(test)]
fn constats_de(
    reference: Reference,
    actuel: impl FnOnce() -> Etat,
    dossiers_non_lus: &[String],
    expliquer: impl FnOnce(&Ecarts, &Etat) -> Expliques,
    refus: impl Fn(&str, bool) -> Refus,
) -> Vec<Constat> {
    constats_lus(reference, || (actuel(), dossiers_non_lus.to_vec()), expliquer, refus)
}

fn constats_lus(
    reference: Reference,
    lire: impl FnOnce() -> Lecture,
    expliquer: impl FnOnce(&Ecarts, &Etat) -> Expliques,
    refus: impl Fn(&str, bool) -> Refus,
) -> Vec<Constat> {
    let (reference, adoptee) = match reference {
        Reference::Valable(r) => (r, false),
        Reference::Adoptee(r) => (r, true),
        Reference::Douteuse(pourquoi, falsifiee) => return vec![douteuse(&pourquoi, falsifiee)],
        Reference::Absente => {
            return vec![crate::machine::impossible_par(
                CAT,
                crate::modele::Raison::Introuvable,
                tr!(
                    "Pas encore de référence pour les fichiers critiques : « vanguard integrite » la crée.",
                    "No reference yet for critical files: “vanguard integrity” creates it."
                ),
            )];
        }
    };
    let (actuel, illisibles) = lire();
    let e = comparer_lecture(&reference, &actuel, &illisibles);
    let lus = e.compares;
    let pourquoi = if e.vide() {
        Expliques::new()
    } else {
        avec_les_nouveaux_suivis(&e, expliquer(&e, &actuel))
    };
    let mut c = if e.vide() && lus == 0 {
        crate::machine::impossible_par(
            CAT,
            crate::modele::Raison::NonPrecisee,
            tr!(
                "Aucun contenu comparable à la référence.",
                "No content comparable to the reference."
            ),
        )
    } else {
        juger_explique(lus, &e, &pourquoi)
    };
    let (dossiers, limine) = separer_limine(&illisibles);
    let limine = limine
        .then(|| crate::machine::impossible_par(CAT, crate::modele::Raison::Introuvable, phrase_limine_introuvable()));
    let liens = liens_d_avant(&reference, &actuel);
    let liens = (liens > 0).then(|| {
        crate::machine::impossible_par(
            CAT,
            crate::modele::Raison::VersionAncienne,
            phrase_liens_d_avant(liens) + ".",
        )
    });
    let non_lus = partie_non_lue_selon(&actuel, &dossiers_fermes(&dossiers), refus);
    if !non_lus.est_vide() && lus > 0 && e.vide() {
        c.message = if non_lus.droits.is_empty() {
            trf!(
                "{lus} fichiers critiques lus par Vanguard identiques à la référence ; ceux qu'il n'a pas pu lire en entier ne sont pas vérifiés (dit à part).",
                "{lus} critical files read by Vanguard identical to the reference; those it could not read in full are not checked (stated separately)."
            )
        } else {
            trf!(
                "{lus} fichiers critiques lus par Vanguard identiques à la référence ; ceux qu'il ne peut pas lire sans droits d'administrateur ne sont pas vérifiés (dit à part).",
                "{lus} critical files read by Vanguard identical to the reference; those it cannot read without administrator rights are not checked (stated separately)."
            )
        };
    }
    if adoptee {
        c.message += avis_adoptee();
    }
    if let Some(methode) = changement_de_methode(&e, &illisibles) {
        c.message.push(' ');
        c.message += &methode;
    }
    if e.vide() && (adoptee || !e.retours.is_empty()) {
        c.verifie = false;
        c.precision = crate::modele::Precision::NonVerifie(crate::modele::Raison::NonPrecisee);
    }
    // Chaque partie avec sa vraie cause : « sans droits d'administrateur » seulement pour ce que les droits refusent.
    let droits = (!non_lus.droits.is_empty())
        .then(|| crate::machine::impossible_par(CAT, crate::modele::Raison::Droits, phrase_non_lue(&non_lus.droits)));
    let autres = (!non_lus.autres.is_empty()).then(|| {
        crate::machine::impossible_par(
            CAT,
            crate::modele::Raison::Illisible(resume(&non_lus.autres, 4, ", ")),
            phrase_non_lue_autre(&non_lus.autres),
        )
    });
    std::iter::once(c)
        .chain(droits)
        .chain(autres)
        .chain(liens)
        .chain(limine)
        .collect()
}

/// Sous une référence d'avant la 0.109 (sans `CLE_CIBLES`), les liens vers un fichier ordinaire que `meme_empreinte`
/// dit identiques sans avoir comparé leur cible écrite (cette référence ne la gardait pas) : leur nombre. Dit non
/// vérifié au bilan, à « vanguard integrite » et dans --json, pour que « --accepter » ne les prenne pas sans examen.
fn liens_d_avant(reference: &Etat, actuel: &Etat) -> usize {
    if reference.contains_key(CLE_CIBLES) {
        return 0;
    }
    actuel
        .iter()
        .filter(|(f, h)| reference.get(*f).is_some_and(|r| r != *h && meme_empreinte(r, h, true)))
        .count()
}

/// La phrase de `liens_d_avant`, la même partout.
fn phrase_liens_d_avant(n: usize) -> String {
    trf!(
        "{} lien(s) dont la cible écrite n'est pas encore comparée (référence d'avant la 0.109) : après examen, « vanguard integrite --accepter »",
        "{} link(s) whose written target is not compared yet (reference from before 0.109): after a look, “vanguard integrity --accept”",
        n
    )
}

/// Les dossiers non lus sans `LIMINE_INTROUVABLE`, et s'il y était.
fn separer_limine(dossiers: &[String]) -> (Vec<String>, bool) {
    let limine = dossiers.iter().any(|d| d == LIMINE_INTROUVABLE);
    (
        dossiers.iter().filter(|d| *d != LIMINE_INTROUVABLE).cloned().collect(),
        limine,
    )
}

/// Limine installé sans configuration trouvée : la cause vraie, que Vanguard soit lancé en root ou non.
fn phrase_limine_introuvable() -> &'static str {
    tr!(
        "Limine est installé, mais sa configuration (limine.conf) est introuvable aux emplacements connus (partition de démarrage non montée, ou Limine posé sans servir au démarrage) : elle n'est pas vérifiée.",
        "Limine is installed, but its configuration (limine.conf) is not found in the known places (boot partition not mounted, or Limine installed without being used to boot): it is not checked."
    )
}

/// À « vanguard integrite », ce que Vanguard n'a pas pu lire en entier (`partie_non_lue`) et Limine introuvable, dits
/// comme au bilan, en dessous de la comparaison ou de la référence enregistrée.
fn dire_le_non_lu(non_lus: &NonLus, limine: bool) {
    let signe = format!("  {}⚠{RESET} ", couleur(Niveau::Moyen));
    if !non_lus.droits.is_empty() {
        afficher_aligne(&signe, &phrase_non_lue(&non_lus.droits), 4, "");
    }
    if !non_lus.autres.is_empty() {
        afficher_aligne(&signe, &phrase_non_lue_autre(&non_lus.autres), 4, "");
    }
    if limine {
        afficher_aligne(&signe, phrase_limine_introuvable(), 4, "");
    }
}

/// Ce qui n'a pas été lu pour une autre cause que les droits (`NonLus::autres`), dit pareil au bilan et à « vanguard
/// integrite » : sans cause affirmée, sauf celle de chaque entrée (son libellé).
fn phrase_non_lue_autre(autres: &[String]) -> String {
    if cfg!(target_os = "linux") {
        trf!(
            "Fichiers critiques non lus en entier : {}. Un fichier changé ou ajouté là n'est pas vu ici, ou seulement en partie.",
            "Critical files not read in full: {}. A file changed or added there is not seen here, or only in part.",
            resume(autres, 4, ", ")
        )
    } else {
        phrase_non_lue_selon(autres, false)
    }
}

/// La partie refusée par les droits (`NonLus::droits`), dite pareil au bilan et à « vanguard integrite ».
fn phrase_non_lue(non_lus: &[String]) -> String {
    phrase_non_lue_selon(non_lus, cfg!(target_os = "linux"))
}

/// `phrase_non_lue` pour Linux, ou pour Windows : là, ni sudoers.d ni cause affirmée (un fichier réservé aux
/// administrateurs, ou tenu par un autre programme), seulement ce qui est suivi et ce qui échappe. Sous Linux,
/// sudoers.d n'est cité que s'il est dans la liste (sans sudo, il n'existe pas : rien à en dire).
fn phrase_non_lue_selon(non_lus: &[String], linux: bool) -> String {
    if linux && non_lus.iter().any(|n| n.contains("/etc/sudoers.d")) {
        trf!(
            "Fichiers critiques non vérifiés sans droits d'administrateur : {}. Un fichier ajouté ou changé là n'est pas vu ici ; ce qui donne les droits d'administrateur (sudoers.d) en fait partie.",
            "Critical files not checked without administrator rights: {}. A file added or changed there is not seen here; what grants administrator rights (sudoers.d) is part of it.",
            resume(non_lus, 4, ", ")
        )
    } else if linux {
        trf!(
            "Fichiers critiques non vérifiés sans droits d'administrateur : {}. Un fichier changé là sans changer sa taille ni sa date, ou ajouté dans un dossier non listé, n'est pas vu ici.",
            "Critical files not checked without administrator rights: {}. A file changed there without changing its size or date, or added in a folder not listed, is not seen here.",
            resume(non_lus, 4, ", ")
        )
    } else {
        trf!(
            "Fichiers critiques non lus en entier : {}. Ils ne sont suivis que par leur taille et leur date (ou pas du tout pour un dossier non listé) : un fichier changé là sans changer l'une ni l'autre n'est pas vu ici.",
            "Critical files not read in full: {}. They are tracked by their size and date only (or not at all for a folder not listed): a file changed there without changing either is not seen here.",
            resume(non_lus, 4, ", ")
        )
    }
}

/// « N fichiers identiques à la référence », à « vanguard integrite » : seulement ceux lus en entier quand une partie
/// n'a pas pu l'être (`partie_non_lue`, dite juste après).
fn identiques(compares: usize, non_lus: &NonLus) -> String {
    if non_lus.est_vide() {
        trf!(
            "{} fichiers identiques à la référence.",
            "{} files identical to the reference.",
            compares
        )
    } else {
        trf!(
            "{} fichiers lus identiques à la référence.",
            "{} files read identical to the reference.",
            compares
        )
    }
}

/// Les fichiers lus en entier (`lu_en_entier`), sans ceux suivis par leur taille et leur date (`meta:`) ni les
/// fichiers spéciaux.
#[cfg(all(test, target_os = "linux"))]
fn fichiers_lus(actuel: &Etat) -> usize {
    actuel.values().filter(|h| lu_en_entier(h)).count()
}

/// Ce que Vanguard ne peut pas comparer en entier, chaque entrée avec sa cause : ce que les droits refusent (lancé en
/// administrateur, Vanguard le lirait), et le reste.
#[derive(Clone, Debug, Default, PartialEq)]
struct NonLus {
    /// Refusé par les droits (EACCES, EPERM), Vanguard n'étant pas root : /etc/sudoers.d qui ne se liste pas,
    /// /etc/shadow suivi par sa taille et sa date, un dossier sans droit de passage.
    droits: Vec<String>,
    /// Le reste, jamais dit « sans droits d'administrateur » : un fichier spécial, la cible illisible d'un lien, une
    /// erreur du disque, et tout ce qui n'est pas lu sous root.
    autres: Vec<String>,
}

impl NonLus {
    fn est_vide(&self) -> bool {
        self.droits.is_empty() && self.autres.is_empty()
    }
}

/// Pourquoi un fichier ou un dossier suivi ne s'est pas lu en entier, tel que Vanguard le revoit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refus {
    /// Les droits le refusent (EACCES, EPERM).
    Droits,
    /// Un dossier qui se liste, mais dont une entrée ne s'examine pas faute de droit de passage (r sans x).
    NonExaminable,
    /// Un dossier qui se liste, dont une entrée ne s'examine pas pour une autre raison (une erreur du disque, ou tout
    /// cas sous root) : lu en partie, jamais « non listé ».
    EnPartie,
    /// Autre chose : une erreur du disque, un fichier qui a changé entre-temps.
    Autre,
}

/// `Refus` de `chemin` (un dossier si `dossier`), revu sans attendre : un fichier rouvert sans bloquer (un tube posé à
/// sa place ne fige rien), un dossier relisté, chacun par son vrai chemin (`chemin_de` : une clé de l'état). Sous root
/// (euid 0), rien n'est une affaire de droits.
fn refus_ici(chemin: &str, dossier: bool) -> Refus {
    let chemin = chemin_de(chemin);
    #[cfg(unix)]
    let root = crate::socle::euid() == 0;
    #[cfg(windows)]
    let root = false;
    let refuse = |e: &std::io::Error| !root && e.kind() == std::io::ErrorKind::PermissionDenied;
    if dossier {
        return match std::fs::read_dir(&chemin) {
            Err(e) if refuse(&e) => Refus::Droits,
            Err(_) => Refus::Autre,
            Ok(entrees) => {
                if entrees.flatten().any(|e| e.metadata().is_err_and(|e| refuse(&e))) {
                    Refus::NonExaminable
                } else {
                    Refus::EnPartie
                }
            }
        };
    }
    if root {
        return Refus::Autre;
    }
    let mut ouvrir = std::fs::OpenOptions::new();
    ouvrir.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        ouvrir.custom_flags(libc::O_NONBLOCK);
    }
    match ouvrir.open(&chemin) {
        Err(e) if refuse(&e) => Refus::Droits,
        _ => Refus::Autre,
    }
}

/// `partie_non_lue_selon`, les causes revues sur cet ordinateur (`refus_ici`).
fn partie_non_lue(actuel: &Etat, dossiers_non_lus: &[String]) -> NonLus {
    partie_non_lue_selon(actuel, &dossiers_fermes(dossiers_non_lus), refus_ici)
}

/// Ce que Vanguard ne peut pas comparer en entier : un dossier suivi qui ne se liste pas (/etc/sudoers.d sans droits
/// root : ses fichiers ne sont ni dans la référence ni dans l'état actuel) ou dont les entrées ne s'examinent pas, tout
/// fichier suivi seulement par sa taille et sa date (`meta:` : /etc/shadow, /etc/gshadow, /etc/sudoers sans droits
/// root ; un changement qui garde la taille et remet la date passe), un lien dont la cible ne s'examine pas (seule sa
/// cible écrite est comparée) et un fichier spécial. Chacun avec sa cause (`refus`, pour les fichiers `meta:` et les
/// dossiers ; le genre de l'empreinte pour les autres). Ceux qui donnent des droits (`donne_des_droits`) d'abord.
/// Montrés rendus inoffensifs.
fn partie_non_lue_selon(actuel: &Etat, dossiers_non_lus: &[String], refus: impl Fn(&str, bool) -> Refus) -> NonLus {
    let mut meta: Vec<(&String, &String)> = actuel.iter().filter(|(_, h)| !lu_en_entier(h)).collect();
    meta.sort_by_key(|(f, _)| !sensible(f));
    let mut non_lus = NonLus::default();
    for d in dossiers_non_lus {
        match refus(d, true) {
            Refus::Droits => non_lus.droits.push(libelle_non_lu(d)),
            Refus::NonExaminable => non_lus.droits.push(trf!(
                "{} (dossier non examinable)",
                "{} (folder not examinable)",
                affichable(d)
            )),
            Refus::EnPartie => non_lus.autres.push(trf!(
                "{} (dossier lu en partie)",
                "{} (folder read in part)",
                affichable(d)
            )),
            Refus::Autre => non_lus.autres.push(libelle_non_lu(d)),
        }
    }
    for (f, h) in meta {
        if h.starts_with("special:") {
            non_lus.autres.push(trf!(
                "{} (fichier spécial, jamais lu)",
                "{} (special file, never read)",
                affichable(f)
            ));
        } else if h.starts_with("meta:lien:") {
            non_lus.autres.push(trf!(
                "{} (cible illisible : seule la cible écrite est comparée)",
                "{} (unreadable target: only the written target is compared)",
                affichable(f)
            ));
        } else {
            let libelle = trf!(
                "{} (taille et date seulement)",
                "{} (size and date only)",
                affichable(f)
            );
            if refus(f, false) == Refus::Droits {
                non_lus.droits.push(libelle);
            } else {
                non_lus.autres.push(libelle);
            }
        }
    }
    non_lus
}

/// L'avis d'une référence acceptée sans sceau d'avant (`Reference::Adoptee`).
fn avis_adoptee() -> &'static str {
    tr!(
        " Référence acceptée telle quelle, sans sceau d'avant (voir l'état de Vanguard).",
        " Reference accepted as it was, without an earlier seal (see Vanguard's state)."
    )
}

/// `constat_explique` sans rien qui explique les changements (les essais, et COM-INT-001 au corpus sans paquet).
#[cfg(test)]
fn constat_de(reference: Reference, actuel: impl FnOnce() -> Etat) -> Constat {
    constat_explique(reference, actuel, sans_explication)
}

/// Tout ce qui n'est pas lu l'est faute de droits (`Refus::Droits`), comme sans root sur un poste ordinaire.
#[cfg(test)]
fn tout_refuse(_: &str, _: bool) -> Refus {
    Refus::Droits
}

/// Rien n'explique les changements.
#[cfg(test)]
fn sans_explication(_: &Ecarts, _: &Etat) -> Expliques {
    Expliques::new()
}

/// Le constat d'après la référence retrouvée ; l'état actuel n'est lu que s'il y a de quoi comparer, et les
/// changements ne sont expliqués (`expliquer`) que s'il y en a.
#[cfg(test)]
fn constat_explique(
    reference: Reference,
    actuel: impl FnOnce() -> Etat,
    expliquer: impl FnOnce(&Ecarts, &Etat) -> Expliques,
) -> Constat {
    constats_lus(reference, || (actuel(), Vec::new()), expliquer, tout_refuse).remove(0)
}

/// Catégorie du constat.
const CAT: &str = "Intégrité";

/// Un fichier dont le changement est ÉLEVÉ, pas moyen comme celui d'un fichier banal : il donne les droits
/// d'administrateur, ouvre une session (`donne_des_droits`), ou fait lancer du code par root (`lance_du_code_en_root`).
fn sensible(chemin: &str) -> bool {
    donne_des_droits(chemin) || lance_du_code_en_root(chemin)
}

/// Un fichier de `LANCES_PAR_ROOT` (lui-même, ou directement dans l'un de ses dossiers) ou un emplacement connu de
/// limine.conf. Sous Windows, aucun.
fn lance_du_code_en_root(chemin: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        let p = chemin_de(chemin);
        LANCES_PAR_ROOT
            .iter()
            .any(|d| p == Path::new(d) || p.parent() == Some(Path::new(d)))
            || limine_conf_candidats().contains(&p)
    }
    #[cfg(windows)]
    {
        let _ = chemin;
        false
    }
}

/// Un fichier qui donne les droits d'administrateur (sudo) ou décide qui ouvre une session (PAM). Son changement sans
/// explication est élevé (`niveau_du_changement`) ; identique à ce que son paquet a installé (une mise à jour de sudo
/// ou de PAM), il reste moyen, son paquet nommé. Sous Windows, aucun de ces fichiers.
fn donne_des_droits(chemin: &str) -> bool {
    cfg!(target_os = "linux")
        && (chemin == "/etc/sudoers" || chemin.starts_with("/etc/sudoers.d/") || chemin.starts_with("/etc/pam.d/"))
}

/// `juger_explique`, sans rien d'expliqué.
#[cfg(test)]
fn juger(total: usize, e: &Ecarts) -> Constat {
    juger_explique(total, e, &Expliques::new())
}

/// Le constat d'après les écarts avec une référence de `total` fichiers. Les chemins restent tels quels pour comparer ;
/// montrés, ils sont rendus inoffensifs : un fichier ajouté dans un dossier suivi porte le nom que son auteur a choisi.
/// Un changement expliqué (`expliques` : identique à ce que son paquet a installé, ou posé par Vanguard avec ses
/// seules valeurs sûres) est montré avec son explication et ne rend jamais le constat élevé : une mise à jour
/// n'alarme pas comme une attaque. Il reste moyen, à examiner : l'explication se fie à la base du gestionnaire de
/// paquets, que root peut réécrire, et un paquet que root installe exprès s'explique aussi (il est nommé).
fn juger_explique(total: usize, e: &Ecarts, expliques: &Expliques) -> Constat {
    if !e.pertes.is_empty() {
        let eleve = matches!(ensemble(e, expliques), Ensemble::Eleve);
        let mut noms: Vec<_> = e
            .pertes
            .iter()
            .chain(&e.modifies)
            .chain(&e.ajoutes)
            .chain(&e.supprimes)
            .collect();
        noms.sort_by_key(|f| !sensible(f));
        let exemples: Vec<_> = noms.into_iter().map(|f| affichable(f)).collect();
        return crate::machine::alerte(
            CAT,
            if eleve { Niveau::Eleve } else { Niveau::Moyen },
            trf!(
                "Lecture incomplète. {} chemin(s) critique(s) modifié(s) ou devenu(s) illisible(s), dont {}. Vérifiez les accès avec « vanguard integrite ».",
                "Incomplete read. {} critical path(s) changed or became unreadable, including {}. Check access with “vanguard integrity”.",
                e.total(),
                resume(&exemples, 3, ", ")
            ),
        );
    }
    if e.vide() {
        return Constat {
            categorie: CAT,
            probleme: None,
            message: trf!(
                "{} fichiers critiques identiques à la référence.",
                "{} critical files identical to the reference.",
                total
            ),
            correctif: None,
            verifie: true,
            regle: "",
            objet: crate::modele::Objet::NonMigre,
            precision: crate::modele::Precision::Aucune,
        };
    }
    let changes = || e.modifies.iter().chain(&e.ajoutes).chain(&e.supprimes);
    let inexplique = |f: &&String| !expliques.contains_key(f.as_str());
    let nouveau = |f: &&String| e.nouveaux_suivis.contains(f);
    let par_un_paquet = |f: &&String| ajoute_par_un_paquet(e, expliques, f);
    let montre = |f: &String| Some(montre_explique(e, f, expliques.get(f)?));
    // Les vrais changements sans explication d'abord, puis les fichiers nouvellement suivis (jamais comparés, dits
    // tels), ce qu'un paquet installé depuis a ajouté, et ce qu'une mise à jour a fait : ce qui reste à examiner n'est
    // pas noyé sous le reste.
    let exemples: Vec<String> = changes()
        .filter(inexplique)
        .map(|f| affichable(f))
        .chain(changes().filter(nouveau).filter_map(montre))
        .chain(changes().filter(par_un_paquet).filter_map(montre))
        .chain(
            changes()
                .filter(|f| !inexplique(f) && !nouveau(f) && !par_un_paquet(f))
                .filter_map(montre),
        )
        .collect();
    let dont = dont_nouvellement_suivis(e).map_or_default(|d| format!(", {d}"));
    let message = match ensemble(e, expliques) {
        Ensemble::Eleve => {
            let droits: Vec<String> = changes()
                .filter(|f| niveau_du_changement(f, expliques) == Niveau::Eleve)
                .map(|f| affichable(f))
                .collect();
            // Nommés en tête : 78 changements banals ne noient pas celui de sudo.
            return Constat {
                categorie: CAT,
                probleme: Some(Niveau::Eleve),
                message: trf!(
                    "{} fichier(s) critique(s) changé(s) depuis la référence, dont ce qui donne les droits d'administrateur, ouvre une session ou fait lancer du code par root : {}. Si ce n'est ni vous ni une mise à jour que vous avez faite, quelqu'un a pu se donner l'accès root ; à examiner (« vanguard integrite »).{}",
                    "{} critical file(s) changed since the reference, including what grants administrator rights, opens a session or makes root run code: {}. If it was neither you nor an update you ran, someone may have given themselves root access; worth a look (“vanguard integrity”).{}",
                    e.total(),
                    resume(&droits, 3, ", "),
                    dont_nouvellement_suivis(e).map_or_default(|d| trf!(
                        " {} changement(s), {d}.",
                        " {} change(s), {d}.",
                        e.total()
                    ))
                ),
                correctif: None,
                verifie: true,
                regle: "",
                objet: crate::modele::Objet::NonMigre,
                precision: crate::modele::Precision::Aucune,
            };
        }
        Ensemble::SansExplication => trf!(
            "{} fichier(s) critique(s) changé(s) depuis la référence{} : {}. Les changements sans explication sont à examiner (« vanguard integrite ») avant d'accepter.",
            "{} critical file(s) changed since the reference{}: {}. The changes with no explanation are worth a look (“vanguard integrity”) before accepting.",
            e.total(),
            dont,
            resume(&exemples, 3, ", ")
        ),
        Ensemble::NouvellementSuivis => trf!(
            "{} fichier(s) critique(s) changé(s) depuis la référence{} : {}. À examiner avant d'accepter ; après examen, « vanguard integrite --accepter » les prend dans la référence.",
            "{} critical file(s) changed since the reference{}: {}. Worth a look before accepting; after a look, “vanguard integrity --accept” takes them into the reference.",
            e.total(),
            dont,
            resume(&exemples, 3, ", ")
        ),
        Ensemble::AjoutesParUnPaquet => trf!(
            "{} fichier(s) critique(s) changé(s) depuis la référence, dont {} ajouté(s) par un paquet installé depuis : {}. À examiner si vous n'avez pas installé ce paquet ; après examen, « vanguard integrite --accepter » prend cet état comme référence.",
            "{} critical file(s) changed since the reference, including {} added by a package installed since: {}. Worth a look if you did not install that package; after a look, “vanguard integrity --accept” takes this state as the reference.",
            e.total(),
            changes().filter(par_un_paquet).count(),
            resume(&exemples, 3, ", ")
        ),
        Ensemble::ToutExplique => trf!(
            "{} fichier(s) critique(s) changé(s) depuis la référence, chacun tel que son paquet l'a installé ou avec les seuls réglages de Vanguard : {}. Une mise à jour ou une correction de Vanguard l'explique ; après examen, « vanguard integrite --accepter » prend cet état comme référence.",
            "{} critical file(s) changed since the reference, each as its package installed it or with Vanguard's settings only: {}. An update or a fix by Vanguard explains it; after a look, “vanguard integrity --accept” takes this state as the reference.",
            e.total(),
            resume(&exemples, 3, ", ")
        ),
    };
    Constat {
        categorie: CAT,
        probleme: Some(Niveau::Moyen),
        message,
        correctif: None,
        verifie: true,
        regle: "",
        objet: crate::modele::Objet::NonMigre,
        precision: crate::modele::Precision::Aucune,
    }
}

/// Les changements déjà notifiés : chaque fichier avec l'état où il a été signalé (son empreinte, ou « - » s'il
/// manquait). Retenir le seul chemin laissait un fichier déjà signalé une fois se faire rechanger (un ~/.bashrc
/// réécrit après un premier changement légitime) sans plus rien notifier. Une liste changée hors de Vanguard (un
/// programme qui y écrit d'avance le fichier qu'il vient de changer), adoptée sans sceau d'avant, abîmée ou
/// illisible ne vaut rien : tout est redit. La forme d'avant (une liste de chemins, sans état) est lue une fois sans
/// état connu : réécrite à la passe même, avec les états.
fn deja_signales(lu: crate::sceau::Lecture) -> BTreeMap<String, Option<String>> {
    let crate::sceau::Lecture::Intact(o) = lu else {
        return BTreeMap::new();
    };
    if let Ok(etats) = serde_json::from_slice::<BTreeMap<String, String>>(&o) {
        return etats.into_iter().map(|(f, h)| (f, Some(h))).collect();
    }
    serde_json::from_slice::<Vec<String>>(&o)
        .unwrap_or_default()
        .into_iter()
        .map(|f| (f, None))
        .collect()
}

/// L'état d'un fichier changé, tel que la surveillance le retient : son empreinte actuelle, ou « - » s'il manque.
fn etat_signale(actuel: &Etat, f: &str) -> String {
    actuel.get(f).cloned().unwrap_or_else(|| "-".to_string())
}

/// Les changements à notifier : ceux pas encore signalés, ou signalés dans un autre état (rechangés depuis).
fn a_notifier(
    e: &Ecarts,
    actuel: &Etat,
    illisibles: &[String],
    signales: &BTreeMap<String, Option<String>>,
) -> (Vec<String>, Etat) {
    let mut tous: Etat = e
        .modifies
        .iter()
        .chain(&e.ajoutes)
        .chain(&e.supprimes)
        .map(|f| (f.clone(), etat_signale(actuel, f)))
        .collect();
    // Une perte de lecture ne doit jamais se confondre avec une suppression ni avec
    // une modification déjà signalée sous la même empreinte.
    for f in e.pertes.iter().chain(&e.retours) {
        tous.insert(f.clone(), format!("methode:{}", etat_signale(actuel, f)));
    }
    for f in illisibles.iter().filter(|f| *f != LIMINE_INTROUVABLE) {
        tous.insert(f.clone(), "illisible".into());
    }
    let mut nouveaux: Vec<_> = tous
        .iter()
        .filter(|(f, h)| match signales.get(*f) {
            None => true,
            // L'ancien format ne signalait ni les transitions ni les erreurs de lecture.
            Some(None) => *h == "illisible" || h.starts_with("methode:"),
            Some(Some(avant)) => avant != *h,
        })
        .map(|(f, _)| f.clone())
        .collect();
    // Le résumé ne montre que trois noms, puis retient tous les états. Citer en premier
    // les pertes connues et ensuite les autres lectures incomplètes, avant les ajouts.
    nouveaux.sort_by_key(|f| {
        if e.pertes.binary_search(f).is_ok() {
            0
        } else if tous.get(f).is_some_and(|h| h == "illisible") {
            1
        } else {
            2
        }
    });
    (nouveaux, tous)
}

/// Changements pas encore signalés par la surveillance horaire (pour ne prévenir qu'une fois par changement).
pub fn changements_a_signaler() -> Option<(String, String)> {
    // Une référence douteuse ne sert pas à juger : le bilan la signale (COM-INT-001), et les sceaux qui la disent
    // changée hors de Vanguard, la surveillance (COM-ETA-001).
    let (Reference::Valable(reference) | Reference::Adoptee(reference)) = reference() else {
        return None;
    };
    signaler_dans(&crate::socle::dossier_local(), &reference, etat_actuel())
}

fn signaler_dans(dossier: &Path, reference: &Etat, (actuel, illisibles): Lecture) -> Option<(String, String)> {
    let e = comparer_lecture(reference, &actuel, &illisibles);
    let signales = deja_signales(crate::sceau::lire_dans(dossier, crate::sceau::INTEGRITE_SIGNALE));
    let (nouveaux, tous) = a_notifier(&e, &actuel, &illisibles, &signales);
    if let Ok(t) = serde_json::to_string(&tous) {
        let _ = crate::sceau::ecrire_dans(dossier, crate::sceau::INTEGRITE_SIGNALE, t.as_bytes());
    }
    a_dire_selon(nouveaux, &e, &tous)
}

#[cfg(all(test, target_os = "linux"))]
fn a_dire(nouveaux: Vec<String>, e: &Ecarts) -> Option<(String, String)> {
    a_dire_selon(nouveaux, e, &Etat::new())
}

/// Le titre et le texte de la notification horaire. Les vrais changements d'abord, ce qui donne root ou fait lancer du
/// code par root en tête (tri stable) ; puis, à part, les fichiers nouvellement suivis (`Ecarts::nouveaux_suivis`) :
/// jamais comparés, ils ne sont pas annoncés « modifiés » et ne font pas passer un vrai changement de sudoers dans
/// « et N autres ». Le titre le dit quand il y en a.
fn a_dire_selon(nouveaux: Vec<String>, e: &Ecarts, tous: &Etat) -> Option<(String, String)> {
    let lecture_a_verifier = nouveaux.iter().any(|f| {
        tous.get(f)
            .is_some_and(|h| h == "illisible" || h.starts_with("methode:"))
    });
    let (mut vrais, suivis): (Vec<String>, Vec<String>) =
        nouveaux.into_iter().partition(|f| !e.nouveaux_suivis.contains(f));
    vrais.sort_by_key(|f| !sensible(f));
    let montres = |l: &[String]| -> Vec<String> {
        l.iter()
            .map(|f| {
                let nom = affichable(f);
                match tous.get(f).map(String::as_str) {
                    Some("illisible") => trf!("{nom} (lecture incomplète)", "{nom} (incomplete read)"),
                    Some(h) if h.starts_with("methode:") && e.pertes.contains(f) => {
                        trf!("{nom} (contenu illisible)", "{nom} (content unreadable)")
                    }
                    Some(h) if h.starts_with("methode:") => {
                        trf!("{nom} (lecture rétablie)", "{nom} (read access restored)")
                    }
                    _ => nom,
                }
            })
            .collect()
    };
    let mut parties = Vec::new();
    if !vrais.is_empty() {
        parties.push(resume(&montres(&vrais), 3, ", "));
    }
    if !suivis.is_empty() {
        // Le même choix que les autres sorties (`dont_nouvellement_suivis`).
        let liste = resume(&montres(&suivis), 3, ", ");
        parties.push(if e.reference_d_avant {
            trf!(
                "{} fichier(s) nouvellement suivi(s) depuis la 0.109, jamais comparé(s) : {liste}",
                "{} file(s) newly tracked since 0.109, never compared: {liste}",
                suivis.len()
            )
        } else {
            trf!(
                "{} fichier(s) nouvellement suivi(s) par cette version, jamais comparé(s) : {liste}",
                "{} file(s) newly tracked by this version, never compared: {liste}",
                suivis.len()
            )
        });
    }
    let titre = if lecture_a_verifier {
        tr!(
            "Vanguard : lecture des fichiers critiques à vérifier",
            "Vanguard: check critical file access"
        )
    } else if suivis.is_empty() {
        tr!(
            "Vanguard : fichiers critiques modifiés",
            "Vanguard: critical files changed"
        )
    } else {
        tr!(
            "Vanguard : fichiers critiques changés ou nouvellement suivis",
            "Vanguard: critical files changed or newly tracked"
        )
    };
    (!parties.is_empty()).then(|| (titre.to_string(), parties.join(". ")))
}

/// Les changements, un par ligne, chacun dans la couleur de son niveau (`niveau_du_changement`) et avec son
/// explication s'il en a une (en gris), coupés pour tenir dans 76 colonnes.
fn afficher(e: &Ecarts, expliques: &Expliques) {
    for (niveau, libelle, f, pourquoi) in changements_montres(e, expliques) {
        let marque = couleur(niveau);
        let pourquoi = pourquoi.map_or_default(|x| format!(" {GRIS}({x}){RESET}"));
        afficher_aligne(
            &format!("  {marque}{}{RESET} ", ajuster(libelle, 12)),
            &format!("{f}{pourquoi}"),
            15,
            "",
        );
    }
}

/// Ce que `afficher` montre de chaque changement : son niveau, son mot, le fichier et son explication, rendus
/// inoffensifs. Un fichier nouvellement suivi (`Ecarts::nouveaux_suivis`) n'a jamais été comparé : il est dit « non
/// comparé », jamais « ajouté » (comme au bilan et dans --json).
fn changements_montres(e: &Ecarts, expliques: &Expliques) -> Vec<(Niveau, &'static str, String, Option<String>)> {
    let mut lignes = Vec::new();
    for (liste, libelle) in [
        (&e.pertes, tr!("illisible", "unreadable")),
        (&e.modifies, tr!("modifié", "modified")),
        (&e.ajoutes, tr!("ajouté", "added")),
        (&e.supprimes, tr!("supprimé", "removed")),
    ] {
        for f in liste {
            let libelle = if e.nouveaux_suivis.contains(f) {
                tr!("non comparé", "uncompared")
            } else {
                libelle
            };
            lignes.push((
                niveau_du_changement(f, expliques),
                libelle,
                affichable(f),
                expliques.get(f).map(|x| affichable(&texte_de(e, f, x))),
            ));
        }
    }
    lignes
}

/// Pourquoi un fichier changé l'a été, quand Vanguard le prouve : chemin → explication montrée à côté.
type Expliques = BTreeMap<String, Explication>;

/// Ce qui explique un changement. Sous Windows, rien ne s'explique (`expliquer` rend une liste vide) : seuls les
/// nouvellement suivis y sont construits.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(windows, allow(dead_code))]
enum Explication {
    /// Identique à ce que ce paquet a installé.
    Paquet(String),
    /// Un lien que ce paquet (le premier) pose lui-même, vers la même cible écrite, qui désigne directement sa cible
    /// résolue (le troisième, montré), identique à ce que son paquet (le second) a installé, sur les octets pesés.
    LienDuPaquet(String, String, String),
    /// Posé par Vanguard (ou d'après sa marche à suivre) : ce qui en est prouvé (`pose_par_vanguard`).
    Vanguard(&'static str),
    /// Pas une explication : ajouté sous une cible que la référence ne suivait pas, jamais comparé (vrai : la
    /// référence date d'avant la 0.109, sans liste de cibles).
    NouvellementSuivi(bool),
}

impl Explication {
    /// Ce qui est montré à côté du fichier : un fichier AJOUTÉ par un paquet vient d'un paquet installé depuis la
    /// référence, pas d'une mise à jour, et c'est dit tel quel.
    fn texte(&self, ajoute: bool) -> String {
        match self {
            Explication::Paquet(p) if ajoute => trf!(
                "ajouté par le paquet {p}, installé depuis la référence",
                "added by package {p}, installed since the reference"
            ),
            Explication::Paquet(p) => trf!("paquet {p}", "package {p}"),
            Explication::LienDuPaquet(p, q, c) if ajoute => trf!(
                "lien ajouté par le paquet {p}, installé depuis la référence, cible {c} identique au paquet {q}",
                "link added by package {p}, installed since the reference, target {c} identical to package {q}"
            ),
            Explication::LienDuPaquet(p, q, c) => trf!(
                "lien posé par le paquet {p}, cible {c} identique au paquet {q}",
                "link set by package {p}, target {c} identical to package {q}"
            ),
            Explication::Vanguard(texte) => (*texte).to_string(),
            Explication::NouvellementSuivi(true) => {
                tr!("nouvellement suivi depuis la 0.109", "newly tracked since 0.109").to_string()
            }
            Explication::NouvellementSuivi(false) => {
                tr!("nouvellement suivi par cette version", "newly tracked by this version").to_string()
            }
        }
    }

    /// Une vraie explication (un paquet, une correction de Vanguard), pas un fichier seulement nouvellement suivi.
    fn explique(&self) -> bool {
        !matches!(self, Explication::NouvellementSuivi(_))
    }
}

/// Le changement de `f` a une vraie explication (`Explication::explique`).
fn est_explique(expliques: &Expliques, f: &str) -> bool {
    expliques.get(f).is_some_and(Explication::explique)
}

/// Un fichier ajouté depuis la référence et expliqué par un paquet : un paquet installé depuis, pas une mise à jour.
fn ajoute_par_un_paquet(e: &Ecarts, expliques: &Expliques, f: &str) -> bool {
    e.ajoutes.iter().any(|a| a == f)
        && !e.nouveaux_suivis.iter().any(|n| n == f)
        && matches!(
            expliques.get(f),
            Some(Explication::Paquet(_) | Explication::LienDuPaquet(..))
        )
}

/// Un fichier expliqué, tel qu'un constat le nomme.
fn montre_explique(e: &Ecarts, f: &str, pourquoi: &Explication) -> String {
    format!("{} ({})", affichable(f), affichable(&texte_de(e, f, pourquoi)))
}

/// Ce qui est montré à côté d'un fichier expliqué, au bilan, à la commande et dans --json. Un fichier nouvellement
/// suivi le reste, même identique à son paquet : celui-ci a pu être installé bien avant la référence, jamais « depuis ».
fn texte_de(e: &Ecarts, f: &str, x: &Explication) -> String {
    let nouveau = e.nouveaux_suivis.iter().any(|n| n == f);
    match x {
        Explication::Paquet(p) if nouveau => trf!(
            "{}, identique au paquet {p}",
            "{}, identical to package {p}",
            Explication::NouvellementSuivi(e.reference_d_avant).texte(true)
        ),
        Explication::Vanguard(t) if nouveau => format!(
            "{}, {t}",
            Explication::NouvellementSuivi(e.reference_d_avant).texte(true)
        ),
        Explication::LienDuPaquet(p, de_la_cible, resolue) if nouveau => trf!(
            "{}, lien posé par le paquet {p}, cible {resolue} identique au paquet {de_la_cible}",
            "{}, link set by package {p}, target {resolue} identical to package {de_la_cible}",
            Explication::NouvellementSuivi(e.reference_d_avant).texte(true)
        ),
        _ => x.texte(e.ajoutes.iter().any(|a| a == f)),
    }
}

/// Le niveau d'un changement, la seule règle du bilan, de « vanguard integrite » et de `--json` : ce qui donne les
/// droits d'administrateur, ouvre une session ou fait lancer du code par root (`sensible`), sans explication, est
/// élevé ; le reste, expliqué (son paquet ou la correction de Vanguard nommés) ou banal, est moyen.
fn niveau_du_changement(f: &str, expliques: &Expliques) -> Niveau {
    if sensible(f) && !expliques.contains_key(f) {
        Niveau::Eleve
    } else {
        Niveau::Moyen
    }
}

/// La phrase qui suit la liste des changements de « vanguard integrite » : « c'est normal » seulement quand tout est
/// expliqué par une mise à jour ou une correction de Vanguard ; sinon ce qui reste à examiner avant d'accepter, ce qui
/// donne root ou lance du code en root nommé d'abord.
fn phrase_de_fin(e: &Ecarts, expliques: &Expliques) -> String {
    let changes = || e.modifies.iter().chain(&e.ajoutes).chain(&e.supprimes);
    let dont = dont_nouvellement_suivis(e)
        .map_or_default(|d| trf!("{} changement(s), {d}. ", "{} change(s), {d}. ", e.total()));
    match ensemble(e, expliques) {
        Ensemble::Eleve => {
            let sensibles: Vec<String> = changes()
                .filter(|f| niveau_du_changement(f, expliques) == Niveau::Eleve)
                .map(|f| affichable(f))
                .collect();
            dont + &trf!(
                "Les changements sans explication sont à examiner avant d'accepter, d'abord ce qui donne les droits d'administrateur ou fait lancer du code par root : {}.",
                "The changes with no explanation are worth a look before accepting, first what grants administrator rights or makes root run code: {}.",
                resume(&sensibles, 3, ", ")
            )
        }
        Ensemble::SansExplication => dont + tr!(
            "Les changements sans explication sont à examiner avant d'accepter ; après examen, « vanguard integrite --accepter » prend cet état comme nouvelle référence.",
            "The changes with no explanation are worth a look before accepting; after a look, “vanguard integrity --accept” takes this state as the new reference."
        ),
        Ensemble::NouvellementSuivis => dont + tr!(
            "Ils sont à examiner avant d'accepter ; après examen, « vanguard integrite --accepter » les prend dans la référence.",
            "They are worth a look before accepting; after a look, “vanguard integrity --accept” takes them into the reference."
        ),
        Ensemble::AjoutesParUnPaquet => tr!(
            "Un paquet installé depuis la référence a ajouté des fichiers : à examiner si vous ne l'avez pas installé ; après examen, « vanguard integrite --accepter » prend cet état comme nouvelle référence.",
            "A package installed since the reference added files: worth a look if you did not install it; after a look, “vanguard integrity --accept” takes this state as the new reference."
        )
        .to_string(),
        Ensemble::ToutExplique => tr!(
            "Après une mise à jour du système ou une correction de Vanguard, c'est normal : « vanguard integrite --accepter » prend cet état comme nouvelle référence.",
            "After a system update or a fix by Vanguard, this is normal: “vanguard integrity --accept” takes this state as the new reference."
        )
        .to_string(),
    }
}

/// Le cas d'ensemble d'une comparaison : la seule règle de la phrase qui accompagne les changements, au bilan
/// (`juger_explique`), à « vanguard integrite » (`phrase_de_fin`) et dans --json (resultat.rs). « Normal » seulement
/// quand tout est expliqué et que rien n'est nouvellement suivi (jamais comparé).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ensemble {
    /// Ce qui donne root ou fait lancer du code par root a changé sans explication (`niveau_du_changement`).
    Eleve,
    /// Au moins un changement sans explication, à côté peut-être de fichiers nouvellement suivis.
    SansExplication,
    /// Des fichiers nouvellement suivis (jamais comparés), le reste expliqué.
    NouvellementSuivis,
    /// Tout expliqué, dont des fichiers ajoutés par un paquet installé depuis la référence.
    AjoutesParUnPaquet,
    /// Tout expliqué par une mise à jour ou une correction de Vanguard, rien de nouvellement suivi.
    ToutExplique,
}

/// `Ensemble` d'après les écarts et leurs explications (`avec_les_nouveaux_suivis` compris).
fn ensemble(e: &Ecarts, expliques: &Expliques) -> Ensemble {
    let changes = || e.modifies.iter().chain(&e.ajoutes).chain(&e.supprimes).chain(&e.pertes);
    if changes().any(|f| niveau_du_changement(f, expliques) == Niveau::Eleve) {
        Ensemble::Eleve
    } else if changes().any(|f| !e.nouveaux_suivis.contains(f) && !est_explique(expliques, f)) {
        Ensemble::SansExplication
    } else if !e.nouveaux_suivis.is_empty() {
        Ensemble::NouvellementSuivis
    } else if changes().any(|f| ajoute_par_un_paquet(e, expliques, f)) {
        Ensemble::AjoutesParUnPaquet
    } else {
        Ensemble::ToutExplique
    }
}

/// « dont N nouvellement suivi(s) …, jamais comparé(s) », dit pareil dans les trois sorties ; rien sans fichier
/// nouvellement suivi.
fn dont_nouvellement_suivis(e: &Ecarts) -> Option<String> {
    let n = e.nouveaux_suivis.len();
    (n > 0).then(|| {
        if e.reference_d_avant {
            trf!(
                "dont {n} nouvellement suivi(s) depuis la 0.109, jamais comparé(s)",
                "including {n} newly tracked since 0.109, never compared"
            )
        } else {
            trf!(
                "dont {n} nouvellement suivi(s) par cette version, jamais comparé(s)",
                "including {n} newly tracked by this version, never compared"
            )
        }
    })
}

/// Les changements (modifiés et ajoutés) que Vanguard sait expliquer, sous Linux : identiques à ce que leur paquet a
/// installé (`tel_que_son_paquet`), un lien posé tel quel par son paquet dont la cible résolue l'est aussi, ou posés
/// par Vanguard avec ses seules valeurs sûres (`pose_par_vanguard`), chaque fois sur les octets relus et comparés à
/// l'empreinte de l'état. Un fichier supprimé, ou que Vanguard n'a pas lu
/// (« meta: »), ne s'explique jamais ; sous Windows, rien ne s'explique encore.
fn expliquer(e: &Ecarts, actuel: &Etat) -> Expliques {
    #[cfg(target_os = "linux")]
    {
        expliquer_selon(e, actuel, crate::machine::linux::empreintes_des_paquets)
    }
    #[cfg(windows)]
    {
        let _ = (e, actuel);
        Expliques::new()
    }
}

/// `expliquer`, avec l'empreinte que la base de leur paquet garde pour les fichiers demandés (`empreintes`).
#[cfg(target_os = "linux")]
fn expliquer_selon(
    e: &Ecarts,
    actuel: &Etat,
    empreintes: impl FnOnce(&[PathBuf]) -> Vec<Option<(String, crate::machine::linux::EmpreinteDuPaquet)>>,
) -> Expliques {
    let mut expliques = Expliques::new();
    // Chaque fichier sous sa clé et son vrai chemin (`chemin_de`) : c'est lui qui est relu, jamais la clé.
    let mut a_verifier: Vec<(&String, PathBuf, &str)> = Vec::new();
    for f in e.modifies.iter().chain(&e.ajoutes) {
        // Ce que Vanguard n'a pas lu (« meta: », taille et date) : son contenu n'est pas connu, rien ne l'explique.
        let Some(h) = actuel.get(f).filter(|h| h.starts_with("b3:")) else {
            continue;
        };
        // Vanguard ne pose jamais de lien : un lien ne s'explique que par le paquet qui l'a posé tel quel.
        if !h.contains(SEP_LIEN)
            && let Some(pourquoi) = pose_par_vanguard_ici(f, h)
        {
            expliques.insert(f.clone(), Explication::Vanguard(pourquoi));
        } else {
            a_verifier.push((f, chemin_de(f), h));
        }
    }
    let mut chemins: Vec<PathBuf> = a_verifier.iter().map(|(_, f, _)| f.clone()).collect();
    // La cible résolue de chaque lien, demandée dans le même passage : son contenu ne s'explique que par le paquet qui
    // l'a installée. Sa place dans `chemins`.
    let resolues: Vec<Option<(PathBuf, usize)>> = a_verifier
        .iter()
        .map(|(_, f, h)| {
            let resolue = std::fs::canonicalize(f).ok().filter(|_| h.contains(SEP_LIEN))?;
            let place = chemins.len();
            chemins.push(resolue.clone());
            Some((resolue, place))
        })
        .collect();
    let trouves = empreintes(&chemins);
    for (((cle, f, h), trouve), resolue) in a_verifier.iter().zip(&trouves).zip(&resolues) {
        use crate::machine::linux::EmpreinteDuPaquet;
        let Some((paquet, base)) = trouve else {
            continue;
        };
        let x = match (h.split_once(SEP_LIEN), base) {
            // Un lien : seulement si le paquet pose ce chemin en lien (`type=link`), vers la cible écrite là, ET si le
            // contenu pesé est celui que le paquet de la cible résolue a installé (`tel_que_son_paquet`, mêmes
            // octets) : un crochet dont le programme est remplacé, le lien intact, n'est jamais « normal ».
            (Some((contenu, cible)), EmpreinteDuPaquet::Lien(posee)) => {
                let de_la_cible = resolue
                    .as_ref()
                    .and_then(|(r, i)| Some((r, trouves.get(*i)?.as_ref()?)));
                match de_la_cible {
                    Some((r, (paquet_cible, base_cible)))
                        if lien_tel_que_pose(f, cible, posee)
                            && cible_directe(f, r)
                            && tel_que_son_paquet(r, contenu, base_cible) =>
                    {
                        Some(Explication::LienDuPaquet(
                            paquet.clone(),
                            paquet_cible.clone(),
                            sans_perte(r.as_os_str()),
                        ))
                    }
                    _ => None,
                }
            }
            (None, EmpreinteDuPaquet::Sha256(_) | EmpreinteDuPaquet::Md5(_)) => {
                tel_que_son_paquet(f, h, base).then(|| Explication::Paquet(paquet.clone()))
            }
            // Un lien que le paquet dit fichier (ou dpkg, qui ne garde rien d'un lien), un fichier qu'il dit lien.
            (Some(_), _) | (None, EmpreinteDuPaquet::Lien(_)) => None,
        };
        if let Some(x) = x {
            expliques.insert((*cle).clone(), x);
        }
    }
    expliques
}

/// Le lien `f` mène encore là où l'état l'a lu (`cible_lue`), et c'est la cible que son paquet y écrit (`posee`),
/// octet pour octet.
/// raccourci : sous dpkg, un lien n'a pas d'empreinte dans md5sums : il n'est jamais expliqué par son paquet (moyen
/// s'il est banal, élevé s'il fait lancer du code par root) ; à améliorer en lisant la cible que dpkg garde, s'il en
/// garde une.
#[cfg(target_os = "linux")]
fn lien_tel_que_pose(f: &Path, cible_lue: &str, posee: &[u8]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    std::fs::read_link(f).is_ok_and(|c| c.as_os_str().as_bytes() == posee && sans_perte(c.as_os_str()) == cible_lue)
}

/// La cible écrite du lien `f`, prise depuis son dossier comme le noyau la prend, désigne-t-elle DIRECTEMENT le fichier
/// vérifié (`resolue`, son chemin canonique) ? Elle doit être elle-même un fichier ordinaire, pas un autre lien : une
/// cible écrite remplacée par un lien vers un autre programme de paquet, intact, changerait ce que le crochet lance
/// sans qu'aucun contenu ne change. Seul ce dernier maillon est exigé : les dossiers au-dessus de la cible peuvent être
/// des liens du système (/bin vers usr/bin, /lib vers usr/lib) que le paquet ne pose pas comme lien de ce fichier, et
/// les refuser rendrait inexplicable tout lien écrit vers /bin.
/// raccourci : un dossier au-dessus de la cible, ou le dossier du lien lui-même pour une cible relative, re-pointé
/// par root vers un autre dossier de paquet n'est pas vu, sinon par le chemin montré (dit dans MODELE-DE-MENACE) ;
/// peser le fait qu'un dossier suivi est devenu un lien serait un autre lot.
#[cfg(target_os = "linux")]
fn cible_directe(f: &Path, resolue: &Path) -> bool {
    let Ok(ecrite) = std::fs::read_link(f) else {
        return false;
    };
    // Une cible absolue remplace le dossier (`join`) ; une relative part du dossier du lien.
    let chemin = f.parent().map_or_else(|| ecrite.clone(), |d| d.join(&ecrite));
    std::fs::symlink_metadata(&chemin).is_ok_and(|m| m.file_type().is_file())
        && std::fs::canonicalize(&chemin).is_ok_and(|c| c == resolue)
}

/// Le fichier, lu une fois, porte-t-il à la fois l'empreinte que l'état a pesée (`b3`) et celle que la base de son
/// paquet garde (`base`) ? Les deux sur les mêmes octets : un fichier remplacé entre la pesée et cette lecture ne
/// s'explique pas, et ce qui est montré « paquet X » est bien ce que l'état retient. Un fichier ordinaire seulement,
/// ouvert sans attendre (une FIFO posée à sa place figerait la lecture).
#[cfg(target_os = "linux")]
fn tel_que_son_paquet(f: &Path, b3: &str, base: &crate::machine::linux::EmpreinteDuPaquet) -> bool {
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(h) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(f)
    else {
        return false;
    };
    h.metadata().is_ok_and(|m| m.is_file()) && memes_octets(h, b3, base)
}

/// `tel_que_son_paquet` sur ce qui se lit de `lecteur` : BLAKE3 et l'empreinte de la base calculés ensemble.
#[cfg(target_os = "linux")]
fn memes_octets(mut lecteur: impl std::io::Read, b3: &str, base: &crate::machine::linux::EmpreinteDuPaquet) -> bool {
    use crate::machine::linux::EmpreinteDuPaquet;
    use sha2::Digest;
    let mut blake = blake3::Hasher::new();
    let mut sha = sha2::Sha256::new();
    let mut md5 = md5::Md5::new();
    let mut tampon = vec![0u8; 64 << 10];
    loop {
        match lecteur.read(&mut tampon) {
            Ok(0) => break,
            Ok(n) => {
                // `read` ne rend jamais plus que le tampon ; s'il le faisait, rien ne serait sûr : pas expliqué.
                let Some(lu) = tampon.get(..n) else {
                    return false;
                };
                blake.update(lu);
                match base {
                    EmpreinteDuPaquet::Sha256(_) => sha.update(lu),
                    EmpreinteDuPaquet::Md5(_) => md5.update(lu),
                    // Un lien posé par le paquet ne dit rien du contenu : jamais « identique au paquet ».
                    EmpreinteDuPaquet::Lien(_) => return false,
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    let (calculee, attendue) = match base {
        EmpreinteDuPaquet::Sha256(a) => (crate::socle::hachage::hexa(&sha.finalize()), a),
        EmpreinteDuPaquet::Md5(a) => (crate::socle::hachage::hexa(&md5.finalize()), a),
        EmpreinteDuPaquet::Lien(_) => return false,
    };
    b3 == format!("b3:{}", blake.finalize().to_hex()) && !attendue.is_empty() && calculee.eq_ignore_ascii_case(attendue)
}

/// `pose_par_vanguard` sur le fichier tel qu'il est : seulement sous un chemin que Vanguard pose (`chemin_pose`), relu
/// comme un fichier ordinaire (`relire_ordinaire`), et seulement si ce qui est relu est ce que l'état a pesé
/// (`empreinte`) : un fichier changé entre-temps ne s'explique pas.
#[cfg(target_os = "linux")]
fn pose_par_vanguard_ici(f: &str, empreinte_lue: &str) -> Option<&'static str> {
    if !chemin_pose(f) {
        return None;
    }
    pose_par_vanguard_tel_que_pese(f, empreinte_lue, &relire_ordinaire(&chemin_de(f))?)
}

/// Les 64 premiers Kio d'un fichier ordinaire, ouvert sans attendre (O_NONBLOCK : un tube posé à sa place ne bloque
/// pas la passe) et vérifié ordinaire sur le descripteur ouvert, comme `tel_que_son_paquet`.
#[cfg(target_os = "linux")]
pub(crate) fn relire_ordinaire(f: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let h = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(f)
        .ok()?;
    if !h.metadata().is_ok_and(|m| m.is_file()) {
        return None;
    }
    let mut octets = Vec::new();
    h.take(64 << 10).read_to_end(&mut octets).ok()?;
    Some(octets)
}

/// Un des chemins que `pose_par_vanguard` peut reconnaître : rien d'autre n'est relu pour lui.
#[cfg(target_os = "linux")]
fn chemin_pose(chemin: &str) -> bool {
    use crate::machine::defense_eleve::{BPF_DURABLE, fichier_module};
    use crate::machine::gestes_unix::ModuleNoyau;
    use crate::machine::linux::{IO_URING_VANGUARD, SYSCTL_VANGUARD};
    [SYSCTL_VANGUARD, IO_URING_VANGUARD, BPF_DURABLE].contains(&chemin)
        || crate::optimiser::linux::chemin_sysctl_pose(chemin)
        || ModuleNoyau::TOUS
            .into_iter()
            .any(|m| fichier_module(m) == Path::new(chemin))
}

/// `pose_par_vanguard`, pour ce contenu relu seulement s'il est celui que l'état a pesé.
#[cfg(target_os = "linux")]
fn pose_par_vanguard_tel_que_pese(f: &str, empreinte_lue: &str, octets: &[u8]) -> Option<&'static str> {
    if empreinte_lue == format!("b3:{}", blake3::hash(octets).to_hex()) {
        pose_par_vanguard(f, octets)
    } else {
        None
    }
}

/// Un fichier que Vanguard pose dans un dossier suivi, avec ce qu'il peut y écrire, et l'explication de ce qui est
/// prouvé : ses réglages du noyau à leur valeur sûre (`sysctl_durci`), BPF réservé à root, io_uring coupé (posé par la
/// personne d'après la marche à suivre de Vanguard, `io_uring_coupe`), un module du noyau bloqué (« failles du
/// moment »), la limite de mémoire des jeux. Rien d'autre : ce contenu ne peut que fermer, il ne lance rien.
#[cfg(target_os = "linux")]
fn pose_par_vanguard(chemin: &str, contenu: &[u8]) -> Option<&'static str> {
    use crate::machine::defense_eleve::{BPF_CONTENU, BPF_DURABLE, contenu_module, fichier_module};
    use crate::machine::gestes_unix::ModuleNoyau;
    use crate::machine::linux::{IO_URING_VANGUARD, SYSCTL_VANGUARD};
    let surs = tr!(
        "seulement des réglages sûrs de Vanguard",
        "only Vanguard's safe settings"
    );
    let ecrit = tr!("tel que Vanguard l'écrit", "as Vanguard writes it");
    let texte = std::str::from_utf8(contenu);
    if chemin == SYSCTL_VANGUARD {
        texte.is_ok_and(sysctl_durci).then_some(surs)
    } else if chemin == IO_URING_VANGUARD {
        texte.is_ok_and(io_uring_coupe).then_some(tr!(
            "tel que la marche à suivre de Vanguard le donne",
            "as Vanguard's steps give it"
        ))
    } else if chemin == BPF_DURABLE {
        (contenu == BPF_CONTENU).then_some(ecrit)
    } else if crate::optimiser::linux::sysctl_pose_par_vanguard(chemin, contenu) {
        Some(surs)
    } else {
        ModuleNoyau::TOUS
            .into_iter()
            .any(|m| fichier_module(m) == Path::new(chemin) && contenu == contenu_module(m).as_slice())
            .then_some(ecrit)
    }
}

/// Les lignes actives « clé = valeur » d'un fichier de réglages du noyau (la clé écrite avec des « / », la valeur
/// telle quelle), ou rien si l'une n'a pas cette forme ou mêle « . » et « / » dans sa clé (sysctl la lirait
/// autrement : une clé à « / » garde ses points), si le texte n'est pas en ASCII (Vanguard n'écrit rien d'autre) ou
/// s'il porte un caractère de contrôle (`texte_sysctl_sur` : sinon un commentaire pourrait cacher une
/// ligne que systemd-sysctl applique). Les lignes vides et les commentaires « # » sont sautés.
#[cfg(target_os = "linux")]
fn lignes_sysctl(t: &str) -> Option<Vec<(String, &str)>> {
    if t.len() > 8 << 10 || !t.is_ascii() || !crate::optimiser::linux::texte_sysctl_sur(t) {
        return None;
    }
    t.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (k, v) = l.split_once('=')?;
            let k = k.trim();
            (!(k.contains('.') && k.contains('/'))).then(|| (k.replace('.', "/"), v.trim()))
        })
        .collect()
}

/// Une valeur écrite en chiffres seuls, sans signe ni zéro de tête : comme Vanguard l'écrit (« +1 » se lit en Rust,
/// pas forcément pour le noyau ; « 0176 » vaut 126 pour lui, en octal).
#[cfg(target_os = "linux")]
fn chiffres(v: &str) -> Option<i64> {
    (!v.is_empty() && v.bytes().all(|o| o.is_ascii_digit()) && crate::optimiser::linux::sans_zero_de_tete(v))
        .then(|| v.parse().ok())
        .flatten()
}

/// Le fichier de durcissement du noyau ne contient que des réglages sûrs de Vanguard : au moins une ligne « clé =
/// valeur », chacune d'une clé du durcissement à la valeur exacte que Vanguard écrit (`valeur_ecrite` : ni plus forte,
/// ni hors des bornes du noyau), des commentaires et des lignes vides, rien d'autre.
/// raccourci : des lignes retirées de ce fichier ne se voient pas ici (le contenu d'avant n'est pas connu) ; le
/// contrôle du noyau durci signale ensuite la valeur redevenue faible. À améliorer avec la note de la correction (les
/// lignes que Vanguard a écrites) quand elle sera relue ici.
#[cfg(target_os = "linux")]
fn sysctl_durci(t: &str) -> bool {
    lignes_sysctl(t).is_some_and(|l| {
        !l.is_empty()
            && l.iter()
                .all(|(k, v)| chiffres(v).is_some_and(|n| crate::machine::linux::valeur_ecrite(k, n)))
    })
}

/// Le fichier d'io_uring tel que la marche à suivre de Vanguard le donne : la seule clé `kernel.io_uring_disabled` à 2
/// (espaces autour de « = », commentaires et fin de ligne libres), rien d'autre.
#[cfg(target_os = "linux")]
pub(crate) fn io_uring_coupe(t: &str) -> bool {
    lignes_sysctl(t)
        .is_some_and(|l| matches!(l.as_slice(), [(k, v)] if k == "kernel/io_uring_disabled" && chiffres(v) == Some(2)))
}

/// « vanguard integrite » : crée la référence au premier passage, puis compare.
pub fn verifier(accepter: bool) {
    titre(tr!("Intégrité des fichiers critiques", "Critical file integrity"));
    verifier_releve(accepter, etat_actuel(), reference(), enregistrer, dire_le_non_lu);
}

fn verifier_releve(
    accepter: bool,
    lecture: Lecture,
    reference: Reference,
    ecrire: impl FnOnce(&Etat) -> bool,
    signaler: impl FnOnce(&NonLus, bool),
) {
    let enregistrable = peut_enregistrer(&reference, &lecture);
    let (actuel, illisibles) = lecture;
    let adoptee = matches!(reference, Reference::Adoptee(_));
    let (dossiers, limine) = separer_limine(&illisibles);
    let non_lus = partie_non_lue(&actuel, &dossiers);
    if !enregistrable && (accepter || matches!(reference, Reference::Absente)) {
        trp!(
            "  ✖ Lecture incomplète ou vide. Aucune référence créée ni remplacée.",
            "  ✖ Incomplete or empty read. No reference created or replaced."
        );
        signaler(&non_lus, limine);
        return;
    }
    match reference {
        Reference::Douteuse(pourquoi, _) if !accepter => trp!(
            "  ✖ La référence ne peut pas servir. Rien n'est comparé ni remplacé.\n    {GRIS}{}{RESET}",
            "  ✖ The reference cannot be used. Nothing is compared or replaced.\n    {GRIS}{}{RESET}",
            affichable(&pourquoi)
        ),
        Reference::Valable(r) | Reference::Adoptee(r) if !accepter => {
            let e = comparer_lecture(&r, &actuel, &illisibles);
            let liens = liens_d_avant(&r, &actuel);
            let manques = reserves(&e, &illisibles);
            for manque in &manques {
                afficher_aligne("  ✖ ", manque, 4, "");
            }
            if e.vide() && e.compares > 0 {
                let complet = !adoptee && !limine && liens == 0 && non_lus.est_vide() && manques.is_empty();
                let signe = if complet {
                    format!("{VERT}✔{RESET}")
                } else {
                    "·".to_string()
                };
                println!("  {signe} {}", identiques(e.compares, &non_lus));
            } else if !e.vide() {
                let expliques = avec_les_nouveaux_suivis(&e, expliquer(&e, &actuel));
                afficher(&e, &expliques);
                println!();
                if enregistrable {
                    afficher_aligne("  ", &phrase_de_fin(&e, &expliques), 2, DISCRET);
                } else {
                    trp!(
                        "  ✖ Lecture incomplète. Vérifiez les accès avant de refaire la référence.",
                        "  ✖ Incomplete read. Check access before remaking the reference."
                    );
                }
            }
            signaler(&non_lus, limine);
            if liens > 0 {
                let signe = format!("  {}⚠{RESET} ", couleur(Niveau::Moyen));
                afficher_aligne(&signe, &(phrase_liens_d_avant(liens) + "."), 4, "");
            }
            // Jamais refaite toute seule : identique à l'état actuel, une référence réécrite par un programme serait
            // ainsi blanchie.
            if adoptee {
                trp!(
                    "  {DISCRET}Référence reprise sans sceau antérieur. Son origine reste à vérifier.{RESET}",
                    "  {DISCRET}Reference adopted without a previous seal. Its origin remains unverified.{RESET}"
                );
            }
        }
        _ => {
            if ecrire(&actuel) {
                trp!(
                    "  Référence enregistrée pour {} fichiers critiques.",
                    "  Reference saved for {} critical files.",
                    actuel.len()
                );
                signaler(&non_lus, limine);
            } else {
                trp!(
                    "  ✖ Référence impossible à enregistrer.",
                    "  ✖ Could not save the reference."
                );
            }
        }
    }
}

/// Regrouper les noms qu'un même dossier sans droit de passage empêche d'examiner, pour l'affichage seul.
/// La comparaison garde toujours le nom exact de chaque entrée manquée.
fn dossiers_fermes(illisibles: &[String]) -> Vec<String> {
    let mut fermes: Vec<_> = illisibles
        .iter()
        .map(|p| dossier_ferme_au_dessus(&chemin_de(p)).map_or_else(|| p.clone(), |d| sans_perte(d.as_os_str())))
        .collect();
    fermes.sort();
    fermes.dedup();
    fermes
}

#[cfg(all(test, target_os = "linux"))]
fn dossiers_illisibles(cibles: &[PathBuf]) -> Vec<String> {
    dossiers_fermes(&relever(cibles).1)
}

/// Limine est installé, et aucun des `candidats` n'est là ni caché par un dossier fermé (déjà dit à part).
#[cfg(target_os = "linux")]
fn limine_introuvable(installe: bool, candidats: &[PathBuf]) -> bool {
    installe
        && !candidats
            .iter()
            .any(|c| c.is_file() || dossier_ferme_au_dessus(c).is_some())
}

/// Le dossier qui empêche de savoir si `cible` existe : elle ne s'examine pas pour une autre raison que son absence
/// (un dossier parent sans droit de passage, même lisible), alors le plus proche dossier parent qui existe. Une cible
/// simplement absente (ou sous un fichier qui n'est pas un dossier), ou lisible : rien.
fn dossier_ferme_au_dessus(cible: &Path) -> Option<PathBuf> {
    match std::fs::symlink_metadata(cible) {
        Err(e)
            if !matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) => {}
        _ => return None,
    }
    cible
        .ancestors()
        .skip(1)
        .find(|a| std::fs::metadata(a).is_ok())
        .filter(|a| a.is_dir())
        .map(Path::to_path_buf)
}

/// Comment dire une entrée de `dossiers_illisibles`, au bilan et à « vanguard integrite ».
fn libelle_non_lu(d: &str) -> String {
    if std::fs::symlink_metadata(chemin_de(d)).is_ok_and(|m| !m.is_dir()) {
        return trf!("{} (entrée non lue)", "{} (unread entry)", affichable(d));
    }
    trf!("{} (dossier non listé)", "{} (folder not listed)", affichable(d))
}

/// La comparaison de `--json` dans `dossier` : la référence lue sans rien écrire (`sceau::lire_sans_ecrire`), jamais
/// posée ni refaite ; l'état actuel n'est lu que s'il y a une référence.
fn examiner_dans(
    dossier: &Path,
    lire: impl FnOnce() -> resultat::Lecture,
    debut: (chrono::DateTime<chrono::Utc>, std::time::Instant),
) -> crate::modele::resultat::Resultat {
    let (lu, attendue) = crate::sceau::lire_sans_ecrire_attendu(dossier, crate::sceau::INTEGRITE);
    let reference = reference_lue(lu, attendue, || {
        crate::sceau::repris_dans(dossier, crate::sceau::INTEGRITE)
    });
    resultat::resultat(reference, lire, expliquer, debut)
}

/// `vanguard integrite --json` : la comparaison avec la référence, jugée en résultat et versée au rapport. Rien n'est
/// demandé ; sans référence, aucune n'est créée (elle se pose depuis le menu, où c'est montré).
pub fn json() {
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let r = examiner_dans(&crate::socle::dossier_local(), etat_actuel, debut);
    crate::modele::resultat::verser(&r);
    println!("{}", crate::modele::resultat::json(&r));
}

fn annonce_suivi(suivis: usize, demandes: usize, fichiers: usize) -> String {
    if suivis == 0 {
        tr!(
            "  ✖ Surveillance impossible. Aucun dossier suivi.",
            "  ✖ Cannot start monitoring. No folders watched."
        )
        .into()
    } else if suivis < demandes {
        trf!(
            "  ✖ Suivi partiel. {suivis} sur {demandes}. Ctrl-C pour arrêter.",
            "  ✖ Partial monitoring. {suivis} of {demandes}. Ctrl-C to stop."
        )
    } else {
        trf!(
            "  {VERT}●{RESET} {suivis} dossiers surveillés, {fichiers} fichiers de référence. Ctrl-C pour arrêter.",
            "  {VERT}●{RESET} {suivis} folders watched, {fichiers} reference files. Ctrl-C to stop."
        )
    }
}

/// Une erreur ou un débordement laisse un trou que le prochain événement ne répare pas.
fn evenement_fiable(e: notify::Result<notify::Event>) -> Option<notify::Event> {
    e.ok().filter(|e| !e.need_rescan())
}

#[derive(Debug, PartialEq, Eq)]
enum EnDirect {
    Ignorer,
    NonComparable,
    Notifier(&'static str),
}

fn en_direct(reference: Option<&str>, actuel: Option<&str>, d_avant: bool, deja_vu: bool) -> EnDirect {
    match (reference, actuel) {
        (Some(r), Some(h)) if lecture_perdue(r, h) || lecture_retablie(r, h) => EnDirect::NonComparable,
        (Some(r), Some(h)) if meme_empreinte(r, h, d_avant) => EnDirect::Ignorer,
        (Some(_), Some(h)) if taille_et_date(h) => {
            EnDirect::Notifier(tr!("taille ou date modifiée", "size or date changed"))
        }
        (None, Some(_)) if !deja_vu => EnDirect::Notifier(tr!("ajouté", "added")),
        (_, Some(_)) => EnDirect::Notifier(tr!("modifié", "modified")),
        (Some(_), None) => EnDirect::Notifier(tr!("supprimé", "removed")),
        (None, None) => EnDirect::Ignorer,
    }
}

/// « vanguard integrite --temps-reel » : surveille les fichiers critiques en direct jusqu'à Ctrl-C.
pub fn temps_reel() {
    use notify::{RecursiveMode, Watcher};
    titre(tr!("Intégrité en temps réel", "Real-time integrity"));
    let reference = match reference() {
        Reference::Valable(r) | Reference::Adoptee(r) => r,
        Reference::Absente => {
            trp!(
                "  Pas encore de référence : lancez d'abord « vanguard integrite ».",
                "  No reference yet: run “vanguard integrity” first."
            );
            return;
        }
        Reference::Douteuse(pourquoi, _) => {
            trp!(
                "  ✖ La référence ne peut pas servir : « vanguard integrite »\n    le détaille. {GRIS}({}){RESET}",
                "  ✖ The reference cannot be used: “vanguard integrity” details\n    it. {GRIS}({}){RESET}",
                affichable(&pourquoi)
            );
            return;
        }
    };
    let (envoi, reception) = std::sync::mpsc::channel();
    let Ok(mut veilleur) = notify::recommended_watcher(envoi) else {
        trp!(
            "  ✖ Surveillance en direct impossible ici.",
            "  ✖ Live watching not possible here."
        );
        return;
    };
    // On surveille les dossiers qui contiennent les cibles : un fichier remplacé (nouvelle copie) reste suivi.
    let cibles = cibles();
    let mut dossiers = Vec::new();
    let mut inconnus = 0usize;
    for c in &cibles {
        let dossier = match std::fs::metadata(c) {
            Ok(m) if m.is_dir() => c.as_path(),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                inconnus = inconnus.saturating_add(1);
                continue;
            }
            _ => c.parent().unwrap_or(c),
        };
        dossiers.push(dossier.to_path_buf());
    }
    dossiers.sort();
    dossiers.dedup();
    let suivis = dossiers
        .iter()
        .filter(|d| veilleur.watch(d, RecursiveMode::NonRecursive).is_ok())
        .count();
    println!(
        "{}",
        annonce_suivi(
            suivis,
            dossiers.len().saturating_add(inconnus),
            fichiers_de_reference(&reference)
        )
    );
    if suivis == 0 {
        return;
    }
    let d_avant = !reference.contains_key(CLE_CIBLES);
    let concerne = |p: &Path| cibles.iter().any(|c| p == c || p.parent() == Some(c.as_path()));
    // Dernier état signalé par fichier : lire un fichier pour calculer son empreinte produit lui-même un
    // événement ; sans ce garde-fou, la surveillance se relançait sans fin (vu en test : 1 500 alertes en 4 s).
    let mut signale: std::collections::HashMap<String, Option<String>> = std::collections::HashMap::new();
    for evenement in reception {
        let Some(evenement) = evenement_fiable(evenement) else {
            break;
        };
        // Seules les vraies modifications comptent : création, écriture, renommage, suppression.
        if matches!(evenement.kind, notify::EventKind::Access(_) | notify::EventKind::Other) {
            continue;
        }
        for p in evenement.paths.iter().filter(|p| concerne(p)) {
            let cle = sans_perte(p.as_os_str());
            let lecture = match std::fs::symlink_metadata(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
                Ok(m) if !m.is_dir() => empreinte(p).map(Some),
                _ => None,
            };
            let Some(maintenant) = lecture else {
                trp!("  ✖ Non vérifié : {}", "  ✖ Not checked: {}", affichable(&cle));
                continue;
            };
            if signale.get(&cle) == Some(&maintenant) {
                continue;
            }
            let deja_vu = signale.insert(cle.clone(), maintenant.clone()).flatten().is_some();
            let etat = match en_direct(
                reference.get(&cle).map(String::as_str),
                maintenant.as_deref(),
                d_avant,
                deja_vu,
            ) {
                EnDirect::NonComparable => {
                    trp!(
                        "  ✖ Contenu non comparable : {}",
                        "  ✖ Content cannot be compared: {}",
                        affichable(&cle)
                    );
                    continue;
                }
                EnDirect::Ignorer => continue,
                EnDirect::Notifier(etat) => etat,
            };
            let heure = chrono::Local::now().format("%H:%M:%S");
            let montre = affichable(&cle);
            println!(
                "  {}{heure}  {}{RESET} {montre}",
                couleur(Niveau::Eleve),
                ajuster(etat, 10)
            );
            crate::reseau::surveillance::notifier(
                &trf!("Vanguard : fichier critique {etat}", "Vanguard: critical file {etat}"),
                &montre,
            );
        }
    }
    trp!(
        "  ✖ Surveillance interrompue. Des changements ont pu passer inaperçus.\n    Relancez « vanguard integrite » puis la surveillance.",
        "  ✖ Monitoring stopped. Some changes may have been missed.\n    Run “vanguard integrity” again, then restart monitoring."
    );
}

/// COM-INT-001 au corpus de détection : `reference|fichier|empreinte` (la référence scellée) et
/// `actuel|fichier|empreinte` (ce qui se lit maintenant).
#[cfg(test)]
pub(crate) fn corpus(e: &crate::modele::corpus::Entree) -> Constat {
    let etat = |genre: &str| -> Etat {
        e.de(genre)
            .iter()
            .map(|c| (c[0].to_string(), c[1].to_string()))
            .collect()
    };
    // `paquet|fichier|nom` : ce fichier est tel que ce paquet l'a installé.
    let paquets: Expliques = e
        .de("paquet")
        .iter()
        .map(|c| (c[0].to_string(), Explication::Paquet(c[1].to_string())))
        .collect();
    constat_explique(
        Reference::Valable(reference_du_corpus(e)),
        || etat("actuel"),
        |_, _| paquets,
    )
}

/// La référence d'un cas du corpus : `reference|fichier|empreinte`, et la liste de ses cibles (`cible|chemin`) si le
/// cas en donne une ; sinon, une référence d'avant la 0.109.
#[cfg(test)]
pub(crate) fn reference_du_corpus(e: &crate::modele::corpus::Entree) -> Etat {
    let mut r: Etat = e
        .de("reference")
        .iter()
        .map(|c| (c[0].to_string(), c[1].to_string()))
        .collect();
    let cibles: Vec<&str> = e.de("cible").iter().map(|c| c[0]).collect();
    if !cibles.is_empty() {
        r.insert(CLE_CIBLES.to_string(), cibles.join("\n"));
    }
    r
}

/// SUR-FIC-001 au corpus de détection : la même référence et le même état que COM-INT-001, et
/// `signale|fichier|empreinte` (ce qui a déjà été notifié, et sous quel état).
#[cfg(test)]
pub(crate) fn corpus_signaler(e: &crate::modele::corpus::Entree) -> Vec<Constat> {
    let etat = |genre: &str| -> Etat {
        e.de(genre)
            .iter()
            .map(|c| (c[0].to_string(), c[1].to_string()))
            .collect()
    };
    let (reference, actuel) = (etat("reference"), etat("actuel"));
    let signales = e
        .de("signale")
        .iter()
        .map(|c| (c[0].to_string(), Some(c[1].to_string())))
        .collect();
    let ecarts = comparer(&reference, &actuel);
    let (fichiers, tous) = a_notifier(&ecarts, &actuel, &[], &signales);
    // Le titre et le texte de la vraie notification (`a_dire_selon`).
    match a_dire_selon(fichiers, &ecarts, &tous) {
        Some((titre, texte)) => vec![crate::modele::corpus::notification(&titre, &texte)],
        None => vec![crate::machine::ok(CAT, "rien à signaler")],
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

    #[test]
    fn ecarts_avec_la_reference() {
        let reference: Etat = [
            ("/etc/hosts", "b3:aa"),
            ("/etc/passwd", "b3:bb"),
            ("/etc/shadow", "meta:10:1"),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let mut actuel = reference.clone();
        assert!(comparer(&reference, &actuel).vide());
        actuel.insert("/etc/passwd".into(), "b3:cc".into());
        actuel.insert("/etc/sudoers.d/x".into(), "b3:dd".into());
        actuel.remove("/etc/shadow");
        let e = comparer(&reference, &actuel);
        assert_eq!(e.modifies, ["/etc/passwd"]);
        assert_eq!(e.ajoutes, ["/etc/sudoers.d/x"]);
        assert_eq!(e.supprimes, ["/etc/shadow"]);
        assert_eq!(e.total(), 3);
        // Un fichier posé dans un dossier suivi (/etc/cron.d…) au nom piégé : comparé tel quel, montré inoffensif.
        actuel.insert(
            "/etc/cron.d/x\x1b]52;c;eA==\x07\x1b[2K\r\u{202e}".into(),
            "b3:ee".into(),
        );
        let e = comparer(&reference, &actuel);
        assert_eq!(e.ajoutes.len(), 2);
        let c = juger(reference.len(), &e);
        // /etc/sudoers.d/x ajouté : élevé sous Linux (`donne_des_droits`).
        let attendu = if cfg!(target_os = "linux") {
            Niveau::Eleve
        } else {
            Niveau::Moyen
        };
        assert_eq!(c.probleme, Some(attendu));
        assert!(!crate::ui::contient_un_piege(&c.message), "{}", c.message);
        assert_eq!(juger(3, &Ecarts::default()).probleme, None);
    }

    /// Lot « une note qui dit vrai » : un changement de ce qui donne les droits d'administrateur ou ouvre une session
    /// (sudoers, sudoers.d, PAM) est élevé, nommé en tête même noyé dans des changements banals ; un fichier voisin au
    /// nom proche (/etc/sudoers.bak, /etc/pam.conf) reste moyen.
    #[cfg(target_os = "linux")]
    #[test]
    fn sudoers_et_pam_changes_sont_eleves() {
        let ecarts = |modifies: &[&str], ajoutes: &[&str]| Ecarts {
            modifies: modifies.iter().map(|f| (*f).to_string()).collect(),
            ajoutes: ajoutes.iter().map(|f| (*f).to_string()).collect(),
            supprimes: Vec::new(),
            ..Ecarts::default()
        };
        let banals = [
            "/etc/hosts",
            "/etc/fstab",
            "/etc/systemd/system/a.service",
            "/etc/profile",
        ];
        for (modifies, ajoutes, attendu) in [
            (&["/etc/sudoers"][..], &[][..], "/etc/sudoers"),
            (&banals[..], &["/etc/sudoers.d/10-x"][..], "/etc/sudoers.d/10-x"),
            (&["/etc/hosts", "/etc/pam.d/greetd"][..], &[][..], "/etc/pam.d/greetd"),
        ] {
            let c = juger(10, &ecarts(modifies, ajoutes));
            assert_eq!((c.probleme, c.verifie), (Some(Niveau::Eleve), true), "{}", c.message);
            assert!(c.message.contains(attendu), "{}", c.message);
        }
        for voisins in [&["/etc/sudoers.bak"][..], &["/etc/pam.conf"][..], &banals[..]] {
            assert_eq!(
                juger(10, &ecarts(voisins, &[])).probleme,
                Some(Niveau::Moyen),
                "{voisins:?}"
            );
        }
    }

    /// Une référence réécrite à côté de Vanguard (pour rendre un changement « de référence »), abîmée ou supprimée ne
    /// passe jamais pour saine ni pour « pas encore de référence » : abîmée, non vérifié, et c'est dit ; changée hors
    /// de Vanguard, un problème élevé et vérifié, qui retire ses points (un non vérifié n'en retire aucun).
    #[test]
    fn reference_douteuse_jamais_saine() {
        let c = douteuse("elle ne se lit plus", false);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), false));
        let c = douteuse("elle a été changée ou supprimée hors de Vanguard", true);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Eleve), true));
        assert!(c.coherent());
        assert!(
            c.message.contains("--accepter") || c.message.contains("--accept"),
            "{}",
            c.message
        );
        let etat: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into_iter().collect();
        assert!(enregistrer(&etat));
        // Lot ES-2, passe 2 : la liste des cibles suivies est enregistrée avec l'état, sous le même sceau.
        let attendue = avec_les_cibles(&etat, &cibles());
        assert!(matches!(reference(), Reference::Valable(r) if r == attendue));
        // La liste est sous le sceau : en retirer une cible (pour qu'un ajout y passe pour « nouvellement suivi ») rend
        // la référence douteuse, changée hors de Vanguard.
        let mut sans_udev = attendue.clone();
        sans_udev.insert(CLE_CIBLES.to_string(), "/etc/hosts".to_string());
        std::fs::write(
            crate::socle::dossier_local().join(crate::sceau::INTEGRITE),
            serde_json::to_string_pretty(&sans_udev).unwrap(),
        )
        .unwrap();
        assert!(matches!(reference(), Reference::Douteuse(_, true)));
        std::fs::write(crate::socle::dossier_local().join(crate::sceau::INTEGRITE), "{}").unwrap();
        assert!(matches!(reference(), Reference::Douteuse(_, true)));
        let c = constats().remove(0);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Eleve), true));
        assert_eq!(changements_a_signaler(), None);
        std::fs::remove_file(crate::socle::dossier_local().join(crate::sceau::INTEGRITE)).unwrap();
        assert!(matches!(reference(), Reference::Douteuse(..)));
        crate::sceau::effacer(crate::sceau::INTEGRITE).unwrap();
        assert!(matches!(reference(), Reference::Absente));
        // Acceptée telle quelle mais abîmée : douteuse.
        let lu = crate::sceau::Lecture::Adopte(b"pas du json".to_vec());
        assert!(matches!(reference_lue(lu, false, || true), Reference::Douteuse(..)));
        // Manquante alors que les sceaux ont été refaits : douteuse, jamais « pas encore de référence ».
        assert!(matches!(
            reference_lue(crate::sceau::Lecture::Inconnu, false, || true),
            Reference::Douteuse(..)
        ));
    }

    /// Note NOTE-1, passe 2 : la référence que les sceaux attendent, rendue illisible (un dossier ou un tube à sa place)
    /// plutôt que réécrite, est un fait prouvé : élevé et vérifié, comme « changée ». Sans sceau qui l'attende, une
    /// lecture ratée reste un doute.
    #[cfg(unix)]
    #[test]
    fn reference_illisible_sous_sceau_prouvee() {
        let d = crate::essais::Jetable::nouveau("integrite-illisible");
        let fichier = d.join(crate::sceau::INTEGRITE);
        let etat: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into_iter().collect();
        crate::sceau::ecrire_dans(&d, crate::sceau::INTEGRITE, &serde_json::to_vec(&etat).unwrap()).unwrap();
        assert!(matches!(reference_dans(&d), Reference::Valable(r) if r == etat));
        // Un dossier à sa place.
        std::fs::remove_file(&fichier).unwrap();
        std::fs::create_dir(&fichier).unwrap();
        let c = constat_de(reference_dans(&d), Etat::new);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Eleve), true), "{}", c.message);
        // Un tube à sa place.
        std::fs::remove_dir(&fichier).unwrap();
        crate::essais::tube_nomme(&fichier).unwrap();
        let c = constat_de(reference_dans(&d), Etat::new);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Eleve), true), "{}", c.message);
        // Sans sceau qui l'attende : un doute, jamais un fait.
        let lu = crate::sceau::Lecture::Illisible("refusé".into());
        assert!(matches!(
            reference_lue(lu, false, || true),
            Reference::Douteuse(_, false)
        ));
    }

    /// Note NOTE-1, passe 3 (risque-06) : les cas légitimes ne font jamais un élevé vérifié. Premier lancement (rien
    /// d'écrit), référence réécrite par Vanguard lui-même, mise à jour depuis une version d'avant les sceaux ou d'une
    /// forme d'avant : au pire un doute, jamais « prouvé ».
    #[test]
    fn cas_legitimes_jamais_eleve_verifie() {
        let etat: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into_iter().collect();
        let octets = serde_json::to_vec(&etat).unwrap();
        let jamais_prouve = |r: Reference, cas: &str| {
            let c = constat_de(r, || etat.clone());
            assert!(
                !(c.verifie && c.probleme.is_some_and(|n| n >= Niveau::Eleve)),
                "{cas} : {}",
                c.message
            );
        };
        // Premier lancement.
        let d = crate::essais::Jetable::nouveau("integrite-premier");
        assert!(matches!(reference_dans(&d), Reference::Absente));
        // Réécrite par Vanguard lui-même (« --accepter » deux fois).
        crate::sceau::ecrire_dans(&d, crate::sceau::INTEGRITE, &octets).unwrap();
        crate::sceau::ecrire_dans(&d, crate::sceau::INTEGRITE, &octets).unwrap();
        jamais_prouve(reference_dans(&d), "réécrite par Vanguard");
        // Mise à jour depuis une version d'avant les sceaux : la référence était là, sans sceau.
        let d = crate::essais::Jetable::nouveau("integrite-avant-sceaux");
        std::fs::write(d.join(crate::sceau::INTEGRITE), &octets).unwrap();
        jamais_prouve(reference_dans(&d), "version d'avant les sceaux");
        // Mise à jour depuis une version qui scellait déjà (sceaux d'une forme d'avant).
        let d = crate::essais::Jetable::nouveau("integrite-forme-avant");
        crate::sceau::sceaux_d_une_version_d_avant_avec(&d, crate::sceau::INTEGRITE, &octets);
        jamais_prouve(reference_dans(&d), "sceaux d'une forme d'avant");
    }

    /// Montée depuis une version d'avant les sceaux (vu dans la VM, de la 0.85.0) : la référence, acceptée telle
    /// quelle, sert encore à comparer. La refuser coupait la vérification, la surveillance horaire et le temps réel
    /// jusqu'à un « --accepter » ; son origine reste dite, et un écart avec elle reste un écart.
    #[test]
    fn reference_adoptee_au_passage_de_version_compare_encore() {
        let etat: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            ("/etc/passwd".to_string(), "b3:bb".to_string()),
        ]
        .into_iter()
        .collect();
        let lu = crate::sceau::Lecture::Adopte(serde_json::to_vec(&etat).unwrap());
        assert!(matches!(reference_lue(lu, false, || true), Reference::Adoptee(ref r) if *r == etat));
        // S2c : acceptée telle quelle autrement (premier usage, sceaux refaits : réécrite par qui les a effacés), elle
        // ne sert pas.
        let lu = crate::sceau::Lecture::Adopte(serde_json::to_vec(&etat).unwrap());
        assert!(matches!(reference_lue(lu, false, || false), Reference::Douteuse(..)));
        let c = constat_de(Reference::Adoptee(etat.clone()), || etat.clone());
        assert_eq!((c.probleme, c.verifie), (None, false), "{}", c.message);
        assert!(
            c.message.contains("identiques") || c.message.contains("identical"),
            "{}",
            c.message
        );
        assert!(
            c.message.contains("sceau") || c.message.contains("seal"),
            "{}",
            c.message
        );
        let mut change = etat.clone();
        change.insert("/etc/passwd".into(), "b3:cc".into());
        let c = constat_de(Reference::Adoptee(etat), || change);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        assert!(c.message.contains("/etc/passwd"), "{}", c.message);
    }

    /// Un programme qui change ~/.bashrc et l'écrit d'avance dans la liste des changements déjà signalés : la liste,
    /// posée hors de Vanguard, ne tait rien.
    #[test]
    fn changements_signales_poses_a_cote_ne_taisent_rien() {
        use crate::sceau::Lecture;
        let liste = br#"{"/home/alice/.bashrc":"b3:aa"}"#.to_vec();
        let attendu: BTreeMap<String, Option<String>> =
            [("/home/alice/.bashrc".to_string(), Some("b3:aa".to_string()))].into();
        assert_eq!(deja_signales(Lecture::Intact(liste.clone())), attendu);
        assert!(deja_signales(Lecture::Falsifie(Some(liste.clone()))).is_empty());
        assert!(deja_signales(Lecture::Adopte(liste)).is_empty());
        assert!(deja_signales(Lecture::Absent).is_empty());
        assert!(deja_signales(Lecture::Inconnu).is_empty());
        // La forme d'avant : des chemins sans état.
        let ancienne = deja_signales(Lecture::Intact(br#"["/home/alice/.bashrc"]"#.to_vec()));
        assert_eq!(ancienne.get("/home/alice/.bashrc"), Some(&None));
    }

    /// Un ~/.bashrc déjà signalé une fois, puis rechangé par un autre programme : redit. Le même état : pas redit.
    #[test]
    fn un_fichier_rechange_se_renotifie() {
        let bashrc = "/home/alice/.bashrc".to_string();
        let reference: Etat = [(bashrc.clone(), "b3:00".to_string())].into();
        let premier: Etat = [(bashrc.clone(), "b3:aa".to_string())].into();
        let e = comparer(&reference, &premier);
        let (nouveaux, retenus) = a_notifier(&e, &premier, &[], &BTreeMap::new());
        assert_eq!(nouveaux, vec![bashrc.clone()]);
        let signales: BTreeMap<String, Option<String>> = retenus.into_iter().map(|(f, h)| (f, Some(h))).collect();
        assert_eq!(a_notifier(&e, &premier, &[], &signales).0, Vec::<String>::new());
        let second: Etat = [(bashrc.clone(), "b3:bb".to_string())].into();
        let e = comparer(&reference, &second);
        assert_eq!(a_notifier(&e, &second, &[], &signales).0, vec![bashrc.clone()]);
        // Supprimé ensuite : un autre état, redit aussi.
        let e = comparer(&reference, &Etat::new());
        assert_eq!(a_notifier(&e, &Etat::new(), &[], &signales).0, vec![bashrc.clone()]);
        // La forme d'avant (sans état) ne renotifie pas à la mise à jour ; la passe la réécrit avec les états.
        let ancienne: BTreeMap<String, Option<String>> = [(bashrc, None)].into();
        assert_eq!(a_notifier(&e, &Etat::new(), &[], &ancienne).0, Vec::<String>::new());
    }

    /// Note NOTE-1, passe 2 : sans droits root, /etc/sudoers.d ne se liste pas et /etc/sudoers n'a qu'une empreinte
    /// de taille et de date. Le bilan le dit à part, en non vérifié, jamais « N fichiers critiques identiques ».
    #[test]
    fn partie_non_lue_dite_a_part() {
        let etat: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            ("/etc/sudoers".to_string(), "meta:120:1700000000".to_string()),
            ("/etc/fstab".to_string(), "meta:80:1700000000".to_string()),
        ]
        .into_iter()
        .collect();
        let non_lus = ["/etc/sudoers.d".to_string()];
        let c = constats_de(
            Reference::Valable(etat.clone()),
            || etat.clone(),
            &non_lus,
            sans_explication,
            tout_refuse,
        );
        assert_eq!(c.len(), 2, "{:?}", c.iter().map(|c| &c.message).collect::<Vec<_>>());
        assert_eq!((c[0].probleme, c[0].verifie), (None, true), "{}", c[0].message);
        assert!(!c[0].message.starts_with("3 "), "{}", c[0].message);
        assert!(!c[1].verifie, "{}", c[1].message);
        assert!(c[1].message.contains("/etc/sudoers.d"), "{}", c[1].message);
        // Tout fichier suivi par sa taille et sa date seulement est nommé (shadow, gshadow, sudoers), et compté à
        // part : « 1 fichiers critiques lus », pas 3.
        assert!(c[1].message.contains("/etc/sudoers (taille"), "{}", c[1].message);
        assert!(c[1].message.contains("/etc/fstab (taille"), "{}", c[1].message);
        assert!(c[0].message.starts_with("1 fichiers critiques lus"), "{}", c[0].message);
        // La commande dit la même chose : jamais « 3 fichiers identiques » quand une partie n'est pas lue.
        let non_lus_cmd = partie_non_lue_selon(&etat, &non_lus, tout_refuse);
        assert_eq!(
            identiques(comparer(&etat, &etat).compares, &non_lus_cmd),
            "1 fichiers lus identiques à la référence."
        );
        assert!(phrase_non_lue(&non_lus_cmd.droits).contains("/etc/sudoers.d (dossier non listé)"));
        // Note NOTE-1, passe 4 (risque-08, verite-06) : sudoers.d et les droits d'administrateur sous Linux
        // seulement ; sous Windows, ce qui est suivi, sans cause affirmée.
        let linux = phrase_non_lue_selon(&non_lus_cmd.droits, true);
        assert!(
            linux.contains("(sudoers.d)") && linux.contains("droits d'administrateur"),
            "{linux}"
        );
        let fenetres = ["C:\\ProgramData\\ssh\\administrators_authorized_keys (taille et date seulement)".to_string()];
        for windows in [
            phrase_non_lue_selon(&fenetres, false),
            crate::langue::en_anglais(|| phrase_non_lue_selon(&fenetres, false)),
        ] {
            assert!(
                !windows.contains("sudoers.d") && !windows.contains("droits d'administrateur"),
                "{windows}"
            );
            assert!(!windows.contains("administrator rights"), "{windows}");
            assert!(windows.contains("administrators_authorized_keys"), "{windows}");
        }
        // Sans dossier non listé, un seul fichier « meta: » (shadow, sur un poste sans sudo) suffit à le dire.
        let ombre: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            ("/etc/shadow".to_string(), "meta:10:1".to_string()),
        ]
        .into_iter()
        .collect();
        let c = constats_de(
            Reference::Valable(ombre.clone()),
            || ombre.clone(),
            &[],
            sans_explication,
            tout_refuse,
        );
        assert_eq!(c.len(), 2, "{:?}", c.iter().map(|c| &c.message).collect::<Vec<_>>());
        assert!(c[1].message.contains("/etc/shadow (taille"), "{}", c[1].message);
        assert_eq!(
            identiques(
                comparer(&ombre, &ombre).compares,
                &partie_non_lue_selon(&ombre, &[], tout_refuse)
            ),
            "1 fichiers lus identiques à la référence."
        );
        // Une référence adoptée (sans sceau d'avant) garde son avis quand une partie n'est pas lue.
        let c = constats_de(
            Reference::Adoptee(etat.clone()),
            || etat.clone(),
            &non_lus,
            sans_explication,
            tout_refuse,
        );
        assert!(c[0].message.contains("sans sceau d'avant"), "{}", c[0].message);
        // Tout lu : un seul constat, sain.
        let lisible: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into_iter().collect();
        let c = constats_de(
            Reference::Valable(lisible.clone()),
            || lisible.clone(),
            &[],
            sans_explication,
            tout_refuse,
        );
        assert_eq!(c.len(), 1);
        assert!(c[0].message.contains("identiques"), "{}", c[0].message);
        assert_eq!(
            identiques(comparer(&lisible, &lisible).compares, &NonLus::default()),
            "1 fichiers identiques à la référence."
        );
        // Sans référence, rien n'est comparé : rien de plus à dire.
        assert_eq!(
            constats_de(Reference::Absente, Etat::new, &non_lus, sans_explication, tout_refuse).len(),
            1
        );
    }

    /// Lot ES-2, passe 3 (P2-couverture-03, P2-noyau-textes-09) : chaque partie non lue est dite avec sa vraie cause.
    /// « Sans droits d'administrateur » (raison Droits) seulement pour ce que les droits refusent ; un fichier spécial,
    /// la cible illisible d'un lien, une erreur du disque, et tout sous root : une phrase neutre, raison illisible.
    /// Jamais compté sain.
    #[cfg(target_os = "linux")]
    #[test]
    fn partie_non_lue_dite_avec_sa_cause() {
        use crate::modele::{Precision, Raison};
        use std::os::unix::fs::PermissionsExt;
        let etat: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            ("/etc/udev/rules.d/x".to_string(), "special:tube".to_string()),
            ("/etc/pacman.d/hooks/y.hook".to_string(), "meta:lien:/z".to_string()),
            ("/etc/shadow".to_string(), "meta:10:1".to_string()),
            ("/etc/fstab".to_string(), "meta:80:1".to_string()),
        ]
        .into();
        let dossiers = [
            "/etc/sudoers.d".to_string(),
            "/etc/rx".to_string(),
            "/etc/disque".to_string(),
            "/etc/partiel".to_string(),
        ];
        let refus = |c: &str, _: bool| match c {
            "/etc/sudoers.d" | "/etc/shadow" => Refus::Droits,
            "/etc/rx" => Refus::NonExaminable,
            "/etc/partiel" => Refus::EnPartie,
            _ => Refus::Autre,
        };
        let c = constats_de(
            Reference::Valable(etat.clone()),
            || etat.clone(),
            &dossiers,
            sans_explication,
            refus,
        );
        let messages: Vec<&str> = c.iter().map(|c| c.message.as_str()).collect();
        assert_eq!(c.len(), 3, "{messages:?}");
        assert!(
            c[0].probleme.is_none() && c[0].message.starts_with("1 fichiers critiques lus"),
            "{messages:?}"
        );
        let (droits, autres) = (&c[1], &c[2]);
        assert_eq!(
            droits.precision,
            Precision::NonVerifie(Raison::Droits),
            "{}",
            droits.message
        );
        for attendu in [
            "sans droits d'administrateur",
            "/etc/sudoers.d (dossier non listé)",
            "/etc/rx (dossier non examinable)",
            "/etc/shadow (taille et date seulement)",
        ] {
            assert!(droits.message.contains(attendu), "{attendu} : {}", droits.message);
        }
        assert!(
            matches!(autres.precision, Precision::NonVerifie(Raison::Illisible(_))) && !autres.verifie,
            "{}",
            autres.message
        );
        for attendu in [
            "non lus en entier",
            "/etc/udev/rules.d/x (fichier spécial, jamais lu)",
            "/etc/pacman.d/hooks/y.hook (cible illisible : seule la cible écrite est comparée)",
            "/etc/disque (dossier non listé)",
        ] {
            assert!(autres.message.contains(attendu), "{attendu} : {}", autres.message);
        }
        assert!(autres.message.contains("(et 1 autre(s))"), "{}", autres.message);
        // Passe 4 (P3-liens-06) : un dossier qui se liste, dont une entrée ne s'examine pas (erreur du disque, ou
        // sous root) : « lu en partie », jamais « non listé » (la liste entière : le message en montre quatre).
        let parties = partie_non_lue_selon(&etat, &dossiers, refus);
        assert!(
            parties
                .autres
                .iter()
                .any(|l| l == "/etc/partiel (dossier lu en partie)"),
            "{parties:?}"
        );
        assert!(
            parties
                .autres
                .iter()
                .any(|l| l == "/etc/fstab (taille et date seulement)"),
            "{parties:?}"
        );
        assert!(!autres.message.contains("droits"), "{}", autres.message);
        // Sous root (rien n'est une affaire de droits) : une seule phrase neutre, jamais « sans droits ».
        let sous_root = constats_de(
            Reference::Valable(etat.clone()),
            || etat.clone(),
            &dossiers,
            sans_explication,
            |_, _| Refus::Autre,
        );
        assert_eq!(
            sous_root.len(),
            2,
            "{:?}",
            sous_root.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        assert!(
            sous_root.iter().all(|c| !c.message.contains("droits d'administrateur")),
            "{:?}",
            sous_root.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        let en = crate::langue::en_anglais(|| partie_non_lue_selon(&etat, &dossiers, refus));
        assert!(
            en.autres
                .iter()
                .any(|l| l.ends_with("(unreadable target: only the written target is compared)"))
                && en.droits.iter().any(|l| l.ends_with("(folder not examinable)")),
            "{en:?}"
        );
        // Passe 5 (P4-baisse-02) : --json dit le dossier lu en partie comme le bilan, chaque cause à sa place.
        let couverture = resultat::couverture_pour_essai(etat.clone(), dossiers.to_vec(), refus);
        for attendu in [
            "dossier lu en partie, ce qui n'a pas pu être examiné n'est pas comparé : /etc/partiel",
            "dossier illisible sans droits root, ses fichiers ne sont pas comparés : /etc/sudoers.d",
            "dossier non lu en entier, ses fichiers ne sont pas comparés : /etc/disque",
        ] {
            assert!(
                couverture.non_verifies.iter().any(|n| n == attendu),
                "{attendu} : {:?}",
                couverture.non_verifies
            );
        }
        let en = crate::langue::en_anglais(|| {
            resultat::couverture_pour_essai(etat.clone(), dossiers.to_vec(), refus).non_verifies
        });
        assert!(
            en.iter()
                .any(|n| n == "folder read in part, what could not be examined is not compared: /etc/partiel"),
            "{en:?}"
        );
        // --json : la cible illisible d'un lien n'est pas comptée « taille et date ».
        let (_, couverture) = resultat::juger_pour_essai(etat.clone(), etat.clone(), Expliques::new());
        assert!(
            couverture
                .non_verifies
                .iter()
                .any(|n| n.starts_with("1 lien(s) dont la cible"))
                && couverture.non_verifies.iter().any(|n| n.starts_with("2 fichier(s)")),
            "{:?}",
            couverture.non_verifies
        );
        // Sur cet ordinateur : un fichier sans droit de lecture est refusé par les droits ; un dossier sans droit de
        // passage, non examinable.
        let d = crate::essais::Jetable::nouveau("integrite-refus");
        let ferme = d.join("ferme");
        std::fs::write(&ferme, "x").unwrap();
        std::fs::set_permissions(&ferme, std::fs::Permissions::from_mode(0o000)).unwrap();
        let rx = d.join("rx");
        std::fs::create_dir(&rx).unwrap();
        std::fs::write(rx.join("a"), "x").unwrap();
        std::fs::set_permissions(&rx, std::fs::Permissions::from_mode(0o644)).unwrap();
        // Un dossier qui se liste n'est jamais dit « non listé » (sous root non plus).
        assert_eq!(refus_ici(&d.display().to_string(), true), Refus::EnPartie);
        assert!(
            crate::langue::en_anglais(|| partie_non_lue_selon(&etat, &dossiers, refus))
                .autres
                .iter()
                .any(|l| l == "/etc/partiel (folder read in part)")
        );
        let vus = (
            refus_ici(&ferme.display().to_string(), false),
            refus_ici(&rx.display().to_string(), true),
            refus_ici(&d.join("absent").display().to_string(), false),
        );
        std::fs::set_permissions(&rx, std::fs::Permissions::from_mode(0o755)).unwrap();
        if crate::socle::euid() == 0 || std::fs::read(&ferme).is_ok() {
            return crate::essais::saute("root (ou root d'un espace de noms) lit tout : aucun refus des droits");
        }
        assert_eq!(vus, (Refus::Droits, Refus::NonExaminable, Refus::Autre));
    }

    /// Lot ES-2, passe 6 (P5-noms-liens-05) : un dossier suivi fermé, au nom hors UTF-8, garde sa vraie cause : sa clé
    /// est sans perte (`sans_perte`), et `refus_ici` relit ce dossier-là, jamais un autre (« non listé » à tort).
    #[cfg(target_os = "linux")]
    #[test]
    fn dossier_hors_utf8_garde_sa_cause() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let d = crate::essais::Jetable::nouveau("integrite-dossier-hors-utf8");
        let ferme = d.join(std::ffi::OsStr::from_bytes(b"ferm\xe9"));
        std::fs::create_dir(&ferme).unwrap();
        std::fs::write(ferme.join("a"), "x").unwrap();
        std::fs::set_permissions(&ferme, std::fs::Permissions::from_mode(0o000)).unwrap();
        let vus = dossiers_illisibles(std::slice::from_ref(&ferme));
        let refus = vus.first().map(|cle| refus_ici(cle, true));
        std::fs::set_permissions(&ferme, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Sauté sous root seulement (root d'un espace de noms compris : `unshare -r`) ; ailleurs, le dossier fermé
        // doit être vu.
        if crate::socle::euid() == 0 {
            return crate::essais::saute("root (ou root d'un espace de noms) lit tout : aucun dossier fermé");
        }
        assert_eq!(vus, [sans_perte(ferme.as_os_str())]);
        assert_eq!(chemin_de(&vus[0]), ferme);
        assert_eq!(refus, Some(Refus::Droits));
    }

    /// Note NOTE-1, finition de la passe 4 (Q4, Q6) : sous Linux, sudoers.d n'est cité que s'il est dans la liste ;
    /// à la création et à « --accepter », pas de « sans droits root » hors Linux.
    #[test]
    fn phrases_de_la_partie_non_lue_selon_le_systeme() {
        let ombre = ["/etc/shadow (taille et date seulement)".to_string()];
        let sudoers = ["/etc/sudoers.d (dossier non listé)".to_string()];
        for (linux, sans, avec) in [
            (
                "droits d'administrateur",
                phrase_non_lue_selon(&ombre, true),
                phrase_non_lue_selon(&sudoers, true),
            ),
            (
                "administrator rights",
                crate::langue::en_anglais(|| phrase_non_lue_selon(&ombre, true)),
                crate::langue::en_anglais(|| phrase_non_lue_selon(&sudoers, true)),
            ),
        ] {
            assert!(sans.contains("/etc/shadow") && sans.contains(linux), "{sans}");
            assert!(!sans.contains("sudoers.d"), "{sans}");
            assert!(avec.contains("(sudoers.d)"), "{avec}");
        }
    }

    /// Lot ES-2 : ce que root lit ou lance de lui-même (réglages et modules du noyau, règles udev, crochets de pacman,
    /// scripts de NetworkManager, configuration de Limine, programmes de /usr/local) est suivi, et son changement est
    /// élevé, nommé en tête, comme celui de sudoers ou de PAM. Un voisin au nom proche reste moyen.
    #[cfg(target_os = "linux")]
    #[test]
    fn ce_que_root_lance_est_suivi_et_eleve() {
        let suivies: Vec<String> = cibles().iter().map(|c| c.display().to_string()).collect();
        for attendu in [
            "/etc/sysctl.d",
            "/etc/modprobe.d",
            "/etc/udev/rules.d",
            "/etc/pacman.d/hooks",
            "/usr/share/libalpm/hooks",
            "/etc/NetworkManager/dispatcher.d",
            "/etc/NetworkManager/dispatcher.d/pre-up.d",
            "/etc/NetworkManager/dispatcher.d/pre-down.d",
            "/etc/NetworkManager/dispatcher.d/no-wait.d",
            "/etc/default/limine",
            "/etc/limine-entry-tool.conf",
            "/etc/limine-entry-tool.d",
            "/usr/share/limine-entry-tool.d",
            "/etc/limine-snapper-sync.conf",
            "/etc/boot/hooks/pre.d",
            "/etc/boot/hooks/post.d",
            "/boot/limine.conf",
            "/boot/limine/limine.conf",
            "/boot/EFI/limine/limine.conf",
            "/boot/EFI/BOOT/limine.conf",
            "/efi/EFI/BOOT/limine.conf",
            "/boot/efi/EFI/limine/limine.conf",
            "/usr/local/sbin",
            "/usr/local/bin",
        ] {
            assert!(suivies.iter().any(|s| s == attendu), "{attendu} non suivi");
        }
        // Le lot « Intégrité étendue » n'est pas accepté : ses chemins ne viennent pas avec celui-ci.
        for pas_ici in [
            "/etc/polkit-1/rules.d",
            "/usr/lib/pam.d",
            "/etc/doas.conf",
            "/etc/pacman.conf",
            "/etc/kernel/cmdline",
            "/etc/mkinitcpio.conf",
        ] {
            assert!(!suivies.iter().any(|s| s == pas_ici), "{pas_ici}");
        }
        let ajoute = |f: &str| Ecarts {
            ajoutes: vec![f.to_string()],
            ..Ecarts::default()
        };
        for f in [
            "/etc/sysctl.d/50-x.conf",
            "/etc/modprobe.d/x.conf",
            "/etc/udev/rules.d/99-x.rules",
            "/etc/pacman.d/hooks/x.hook",
            "/usr/share/libalpm/hooks/x.hook",
            "/etc/NetworkManager/dispatcher.d/90-x",
            "/etc/NetworkManager/dispatcher.d/pre-up.d/x",
            "/etc/default/limine",
            "/etc/limine-entry-tool.d/x.conf",
            "/usr/share/limine-entry-tool.d/x.conf",
            "/etc/limine-snapper-sync.conf",
            "/etc/boot/hooks/pre.d/10-x",
            "/etc/boot/hooks/post.d/90-x",
            "/boot/limine.conf",
            "/efi/EFI/BOOT/limine.conf",
            "/usr/local/bin/sudo",
            "/usr/local/sbin/x",
        ] {
            let c = juger(10, &ajoute(f));
            assert_eq!(
                (c.probleme, c.verifie),
                (Some(Niveau::Eleve), true),
                "{f} : {}",
                c.message
            );
            assert!(c.message.contains(f), "{}", c.message);
        }
        for voisin in [
            "/etc/sysctl.conf.bak",
            "/etc/udev/rules.d.old",
            "/usr/local/share/x",
            "/etc/limine-entry-tool.conf.pacnew",
            "/etc/boot/hooks/x",
        ] {
            assert_eq!(juger(10, &ajoute(voisin)).probleme, Some(Niveau::Moyen), "{voisin}");
        }
    }

    /// Lot ES-2 : un fichier suivi qu'on ne peut même pas chercher (la partition de démarrage montée sur /boot,
    /// réservée à root) est dit non vérifié par son dossier fermé, une fois, jamais tu ; un fichier simplement
    /// absent ne dit rien.
    #[cfg(target_os = "linux")]
    #[test]
    fn dossier_ferme_au_dessus_d_une_cible_dit_non_verifie() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::essais::Jetable::nouveau("integrite-ferme");
        let ferme = d.join("boot");
        std::fs::create_dir_all(ferme.join("EFI/BOOT")).unwrap();
        std::fs::write(ferme.join("limine.conf"), "timeout: 1\n").unwrap();
        std::fs::set_permissions(&ferme, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&ferme, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::read_dir(&ferme).is_ok() {
            return crate::essais::saute("un dossier sans droit se liste quand même (root) : rien de fermé");
        }
        let ouvert = d.join("ouvert");
        std::fs::create_dir(&ouvert).unwrap();
        let cibles = [
            ferme.join("limine.conf"),
            ferme.join("EFI/BOOT/limine.conf"),
            ouvert.join("absent.conf"),
            d.join("absent/limine.conf"),
        ];
        assert_eq!(dossiers_illisibles(&cibles), [ferme.display().to_string()]);
        // Rien dans l'état actuel : ces fichiers ne sont ni lus ni comptés.
        assert!(relever(&cibles).0.is_empty());
        // Limine installé : sa configuration cachée par le dossier fermé est déjà dite ; trouvée, rien à dire ; nulle
        // part (partition de démarrage non montée), dite à part, jamais tue. Pas installé : rien n'est attendu.
        assert!(!limine_introuvable(true, &cibles));
        let absents = [ouvert.join("limine.conf"), d.join("efi/EFI/BOOT/limine.conf")];
        assert!(limine_introuvable(true, &absents));
        assert!(!limine_introuvable(false, &absents));
        std::fs::write(ouvert.join("limine.conf"), "timeout: 1\n").unwrap();
        assert!(!limine_introuvable(true, &absents));
    }

    /// Lot ES-2, passe 2 (P1-couverture-06) : Limine installé sans configuration trouvée est un constat à part, sa
    /// cause vraie (introuvable), jamais « sans droits d'administrateur », même sous root.
    #[test]
    fn limine_introuvable_dit_a_part() {
        let etat: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into();
        let c = constats_de(
            Reference::Valable(etat.clone()),
            || etat.clone(),
            &[LIMINE_INTROUVABLE.to_string()],
            sans_explication,
            tout_refuse,
        );
        assert_eq!(c.len(), 2, "{:?}", c.iter().map(|c| &c.message).collect::<Vec<_>>());
        assert_eq!((c[0].probleme, c[0].verifie), (None, true), "{}", c[0].message);
        assert!(
            !c[1].verifie
                && c[1].message.contains("limine.conf")
                && c[1].message.contains("introuvable")
                && !c[1].message.contains("droits"),
            "{}",
            c[1].message
        );
        let c = constats_de(
            Reference::Valable(etat.clone()),
            || etat.clone(),
            &["/etc/sudoers.d".to_string(), LIMINE_INTROUVABLE.to_string()],
            sans_explication,
            tout_refuse,
        );
        assert_eq!(c.len(), 3, "{:?}", c.iter().map(|c| &c.message).collect::<Vec<_>>());
        assert!(
            !c[1].message.contains("Limine") && c[2].message.contains("Limine"),
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        assert_eq!(
            separer_limine(&["/boot".to_string(), LIMINE_INTROUVABLE.to_string()]),
            (vec!["/boot".to_string()], true)
        );
    }

    /// Lot ES-2, passe 2 (P1-couverture-07) : un dossier lisible sans droit de passage (r sans x) donne ses noms
    /// mais aucun ne se pèse : dit fermé, une fois, jamais compté ; une cible dessous aussi, par ce dossier.
    #[cfg(target_os = "linux")]
    #[test]
    fn dossier_sans_droit_de_passage_dit_non_verifie() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::essais::Jetable::nouveau("integrite-sans-passage");
        let rx = d.join("rules.d");
        std::fs::create_dir(&rx).unwrap();
        std::fs::write(rx.join("99-x.rules"), "RUN+=\"/tmp/x\"\n").unwrap();
        std::fs::set_permissions(&rx, std::fs::Permissions::from_mode(0o644)).unwrap();
        let passe = std::fs::metadata(rx.join("99-x.rules")).is_ok();
        let remettre = || std::fs::set_permissions(&rx, std::fs::Permissions::from_mode(0o755)).unwrap();
        if passe {
            remettre();
            return crate::essais::saute(
                "un dossier sans droit de passage se traverse quand même (root) : rien de fermé",
            );
        }
        assert!(std::fs::read_dir(&rx).is_ok(), "r sans x : le dossier se liste");
        // Le dossier seul : ses noms se listent, aucun ne se pèse, il est dit fermé par lui-même (sans la cible d'en
        // dessous, qui le nommerait aussi par `dossier_ferme_au_dessus`).
        let seul = dossiers_illisibles(std::slice::from_ref(&rx));
        let cibles = [rx.clone(), rx.join("limine.conf")];
        let fermes = dossiers_illisibles(&cibles);
        let etat = etat_de(&cibles);
        remettre();
        assert_eq!(seul, [rx.display().to_string()]);
        assert_eq!(fermes, [rx.display().to_string()]);
        assert!(etat.is_empty(), "{etat:?}");
    }

    /// Lot ES-2, passe 2 (P1-couverture-10, -09, -03) : dans un dossier suivi, un lien vers autre chose qu'un fichier
    /// ordinaire (masque vers /dev/null, lien cassé, lien vers un dossier) est suivi par sa cible écrite, jamais
    /// ouverte ; un tube est dit, jamais lu ni compté sain ; un même fichier sous deux noms compte une fois ; un fichier
    /// se pèse en flux.
    #[cfg(target_os = "linux")]
    #[test]
    fn liens_et_fichiers_speciaux_suivis_sans_ouvrir() {
        use std::os::unix::fs::symlink;
        let d = crate::essais::Jetable::nouveau("integrite-liens");
        let suivi = d.join("hooks");
        std::fs::create_dir_all(suivi.join("sous-dossier")).unwrap();
        std::fs::write(suivi.join("a.hook"), b"[Trigger]\n").unwrap();
        std::fs::hard_link(suivi.join("a.hook"), suivi.join("b.hook")).unwrap();
        symlink("/dev/null", suivi.join("masque.hook")).unwrap();
        symlink(d.join("nulle-part"), suivi.join("casse.hook")).unwrap();
        symlink(suivi.join("sous-dossier"), suivi.join("dossier.hook")).unwrap();
        symlink(suivi.join("a.hook"), suivi.join("vers-a.hook")).unwrap();
        let tube = suivi.join("tube.hook");
        let fait = std::process::Command::new("mkfifo").arg(&tube).status();
        if !fait.is_ok_and(|s| s.success()) {
            return crate::essais::saute("mkfifo absent ici");
        }
        let etat = etat_de(std::slice::from_ref(&suivi));
        let h = |n: &str| etat.get(&suivi.join(n).display().to_string()).cloned();
        let contenu = format!("b3:{}", blake3::hash(b"[Trigger]\n").to_hex());
        assert_eq!(h("a.hook").as_deref(), Some(contenu.as_str()));
        // Passe 3 (P2-couverture-02) : dans un dossier suivi, chaque nom compte (là, le nom porte le sens : un service
        // PAM, une commande du PATH) : le lien physique b.hook et le lien symbolique vers a.hook sont suivis.
        assert_eq!(h("b.hook").as_deref(), Some(contenu.as_str()), "{etat:?}");
        assert_eq!(
            h("vers-a.hook"),
            Some(format!("{contenu};lien:{}", suivi.join("a.hook").display()))
        );
        // Seuls les candidats de limine.conf (des cibles qui ne sont pas des dossiers : deux noms d'une partition vfat
        // qui ne tient pas compte de la casse) se comptent une fois.
        let candidats = [suivi.join("a.hook"), suivi.join("b.hook"), suivi.join("vers-a.hook")];
        let noms = |lecture: Lecture| lecture.0.keys().map(|k| chemin_de(k)).collect::<Vec<_>>();
        assert_eq!(noms(relever_selon(&candidats, |_| true)), [suivi.join("a.hook")]);
        // Passe 4 (P3-liens-05) : une autre cible fichier (~/.profile lien vers ~/.bashrc) garde chaque nom.
        assert_eq!(noms(relever(&candidats)), candidats);
        assert_eq!(h("masque.hook").as_deref(), Some("lien:/dev/null"));
        assert_eq!(
            h("casse.hook"),
            Some(format!("lien:{}", d.join("nulle-part").display()))
        );
        assert_eq!(
            h("dossier.hook"),
            Some(format!("lien:{}", suivi.join("sous-dossier").display()))
        );
        assert_eq!(h("tube.hook").as_deref(), Some("special:tube"));
        assert!(!etat.keys().any(|k| k.ends_with("sous-dossier")), "{etat:?}");
        // Le tube n'est jamais compté lu : dit à part ; les liens le sont (leur cible écrite est comparée).
        assert_eq!(fichiers_lus(&etat), 6);
        let non_lus = partie_non_lue(&etat, &[]).autres;
        assert!(
            non_lus.len() == 1 && non_lus[0].contains("tube.hook (fichier spécial, jamais lu)"),
            "{non_lus:?}"
        );
        // Masquer autrement se voit.
        std::fs::remove_file(suivi.join("masque.hook")).unwrap();
        symlink("/dev/zero", suivi.join("masque.hook")).unwrap();
        let e = comparer(&etat, &etat_de(std::slice::from_ref(&suivi)));
        assert_eq!(e.modifies, [suivi.join("masque.hook").display().to_string()]);
    }

    /// Lot ES-2 : un changement que fait une mise à jour (identique à ce que son paquet a installé) ou que Vanguard
    /// pose lui-même s'explique : montré avec son paquet, il reste moyen et n'alarme jamais comme une attaque. Ce qui
    /// ne s'explique pas reste dit, et un changement inexpliqué de ce qui lance du code en root reste élevé, nommé
    /// seul en tête.
    #[cfg(target_os = "linux")]
    #[test]
    fn changement_explique_par_son_paquet() {
        let regle = "/etc/udev/rules.d/60-x.rules".to_string();
        let crochet = "/usr/share/libalpm/hooks/x.hook".to_string();
        let local = "/usr/local/bin/x".to_string();
        let e = Ecarts {
            modifies: vec![crochet.clone(), "/etc/hosts".into()],
            ajoutes: vec![regle.clone()],
            supprimes: Vec::new(),
            ..Ecarts::default()
        };
        let paquet = |fichiers: &[&String]| -> Expliques {
            fichiers
                .iter()
                .map(|f| ((*f).clone(), Explication::Paquet("systemd".to_string())))
                .collect()
        };
        // Tout expliqué : moyen, chaque paquet nommé, jamais « quelqu'un a pu se donner l'accès root ».
        let tout = paquet(&[&regle, &crochet, &"/etc/hosts".to_string()]);
        let c = juger_explique(10, &e, &tout);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        assert!(
            c.message.contains("(paquet systemd)") && !c.message.contains("root"),
            "{}",
            c.message
        );
        // Les sensibles expliqués, un fichier banal non : moyen, l'inexpliqué en tête.
        let c = juger_explique(10, &e, &paquet(&[&regle, &crochet]));
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        assert!(
            c.message.find("/etc/hosts") < c.message.find(regle.as_str()),
            "{}",
            c.message
        );
        // Un sensible inexpliqué parmi des expliqués : élevé, et c'est lui qui est nommé.
        let mut e2 = Ecarts { ..e.clone() };
        e2.ajoutes.push(local.clone());
        let c = juger_explique(10, &e2, &paquet(&[&regle, &crochet]));
        assert_eq!(c.probleme, Some(Niveau::Eleve), "{}", c.message);
        assert!(
            c.message.contains(&local) && !c.message.contains(&regle),
            "{}",
            c.message
        );
        // Lot ES-2, passe 2 (P1-explique-04) : un fichier AJOUTÉ par un paquet vient d'un paquet installé depuis, pas
        // d'une mise à jour : dit tel quel, nommé en tête des expliqués, moyen, et jamais « une mise à jour l'explique ».
        let c = juger_explique(10, &e, &tout);
        assert!(
            c.message.contains("dont 1 ajouté(s) par un paquet installé depuis")
                && c.message
                    .contains("(ajouté par le paquet systemd, installé depuis la référence)")
                && !c.message.contains("Une mise à jour"),
            "{}",
            c.message
        );
        assert!(
            c.message.find(regle.as_str()) < c.message.find(crochet.as_str()),
            "{}",
            c.message
        );
        assert!(phrase_de_fin(&e, &tout).starts_with("Un paquet installé depuis la référence a ajouté"));
        let c = crate::langue::en_anglais(|| juger_explique(10, &e, &tout));
        assert!(
            c.message
                .contains("(added by package systemd, installed since the reference)")
                && !c.message.contains("An update"),
            "{}",
            c.message
        );
        // Une explication piégée sort inoffensive.
        let piege: Expliques = [(regle.clone(), Explication::Paquet("x\u{1b}[2K\u{202e}".to_string()))].into();
        let seul = Ecarts {
            ajoutes: vec![regle.clone()],
            ..Ecarts::default()
        };
        assert!(!crate::ui::contient_un_piege(
            &juger_explique(10, &seul, &piege).message
        ));
    }

    /// Lot ES-2 : seuls les fichiers que Vanguard pose, avec exactement ce qu'il y écrit (des valeurs qui ferment),
    /// s'expliquent par lui. Une ligne de plus qui lance un programme en root, une valeur affaiblie ou un autre nom :
    /// pas de Vanguard.
    #[cfg(target_os = "linux")]
    #[test]
    fn fichiers_poses_par_vanguard() {
        use crate::machine::defense_eleve::{BPF_CONTENU, BPF_DURABLE, contenu_module, fichier_module};
        use crate::machine::gestes_unix::ModuleNoyau;
        use crate::machine::linux::{IO_URING_VANGUARD, SYSCTL_VANGUARD};
        let durci = "kernel.kptr_restrict = 1\ndev.tty.ldisc_autoload = 0\n\n# Vanguard\nnet.ipv6.conf.*.accept_redirects = 0\n";
        assert!(pose_par_vanguard(SYSCTL_VANGUARD, durci.as_bytes()).is_some());
        for faux in [
            "kernel.core_pattern = |/tmp/x\n",
            "kernel.yama.ptrace_scope = 0\n",
            "kernel.kptr_restrict = 1\nkernel.modprobe = /tmp/x\n",
            "kernel.kptr_restrict\n",
        ] {
            assert!(pose_par_vanguard(SYSCTL_VANGUARD, faux.as_bytes()).is_none(), "{faux}");
        }
        assert!(pose_par_vanguard("/etc/sysctl.d/98-autre.conf", durci.as_bytes()).is_none());
        assert!(pose_par_vanguard(IO_URING_VANGUARD, b"kernel.io_uring_disabled = 2\n").is_some());
        assert!(pose_par_vanguard(IO_URING_VANGUARD, b"kernel.io_uring_disabled = 0\n").is_none());
        assert!(pose_par_vanguard(BPF_DURABLE, BPF_CONTENU).is_some());
        assert!(pose_par_vanguard(BPF_DURABLE, b"kernel.unprivileged_bpf_disabled = 0\n").is_none());
        let m = ModuleNoyau::Esp4;
        let chemin = fichier_module(m).display().to_string();
        assert!(pose_par_vanguard(&chemin, &contenu_module(m)).is_some());
        let mut piege = contenu_module(m);
        piege.extend_from_slice(b"install tls /tmp/x\n");
        assert!(pose_par_vanguard(&chemin, &piege).is_none());
        assert!(pose_par_vanguard(&chemin, &contenu_module(ModuleNoyau::Tls)).is_none());
        // Relu autrement que l'état ne l'a pesé (changé entre-temps) : pas expliqué, même avec le bon contenu.
        let b3 = |o: &[u8]| format!("b3:{}", blake3::hash(o).to_hex());
        assert!(pose_par_vanguard_tel_que_pese(BPF_DURABLE, &b3(BPF_CONTENU), BPF_CONTENU).is_some());
        assert!(pose_par_vanguard_tel_que_pese(BPF_DURABLE, &b3(b"autre"), BPF_CONTENU).is_none());
        // Le réglage des jeux (son nom vient de gaming, promis à Vantools : écrit ici en clair).
        let jeux = "/etc/sysctl.d/80-vanguard-jeux.conf";
        assert!(pose_par_vanguard(jeux, b"vm.max_map_count = 2147483642\n").is_some());
        assert!(pose_par_vanguard(jeux, b"kernel.core_pattern = |/tmp/x\n").is_none());
        assert!(pose_par_vanguard(jeux, b"vm.max_map_count = 1\n\xff\n").is_none());
        // Passe 3 (P2-explique-04) : celui des jeux par une règle stricte, sa seule clé dans ses bornes.
        for faux in [
            &b""[..],
            b"kernel.kptr_restrict = 1\n",
            b"vm.max_map_count = 2147483642\nkernel.kptr_restrict = 1\n",
            b"vm.max_map_count = 1\n",
        ] {
            assert!(
                pose_par_vanguard(jeux, faux).is_none(),
                "{}",
                String::from_utf8_lossy(faux)
            );
        }
        // Passe 3 (P2-explique-05) : une clé qui mêle « . » et « / » (sysctl la lit autrement) : rien n'est reconnu.
        for melee in [
            "kernel.kptr_restrict = 1\nkernel/yama.ptrace_scope = 1\n",
            "kernel.kptr_restrict = 1\nkernel.yama/ptrace_scope = 1\n",
        ] {
            assert!(
                pose_par_vanguard(SYSCTL_VANGUARD, melee.as_bytes()).is_none(),
                "{melee}"
            );
            assert!(lignes_sysctl(melee).is_none(), "{melee}");
        }
        assert!(pose_par_vanguard(IO_URING_VANGUARD, b"kernel/io_uring.disabled = 2\n").is_none());
        assert!(pose_par_vanguard(SYSCTL_VANGUARD, b"kernel/kptr_restrict = 1\n").is_some());
        // Passe 3 (P2-explique-06) : seuls les chemins que Vanguard pose sont relus, et seulement un fichier ordinaire.
        assert!(chemin_pose(SYSCTL_VANGUARD) && chemin_pose(IO_URING_VANGUARD) && chemin_pose(BPF_DURABLE));
        assert!(chemin_pose(jeux) && chemin_pose(&chemin));
        assert!(!chemin_pose("/etc/sysctl.d/98-autre.conf") && !chemin_pose("/etc/pam.d/sudo"));
    }

    /// Lot ES-2, passe 2 (P1-explique-01, -05, P1-textes-01) : un changement ne s'explique par son paquet que si les
    /// octets relus ont à la fois l'empreinte de l'état et celle de la base du paquet. Remplacé entre la pesée et la
    /// vérification, différent de la base, sans empreinte de base (rpm), ou non lu par Vanguard (« meta: ») : jamais.
    #[cfg(target_os = "linux")]
    #[test]
    fn explique_par_son_paquet_seulement_sur_les_octets_peses() {
        use crate::machine::linux::EmpreinteDuPaquet::{Md5, Sha256};
        use sha2::Digest;
        let d = crate::essais::Jetable::nouveau("integrite-explique");
        let regle = d.join("60-x.rules");
        let contenu = b"ACTION==\"add\", GOTO=\"fin\"\n";
        std::fs::write(&regle, contenu).unwrap();
        let nom = regle.display().to_string();
        let b3 = |o: &[u8]| format!("b3:{}", blake3::hash(o).to_hex());
        let sha = crate::socle::hachage::hexa(&sha2::Sha256::digest(contenu));
        let md5 = crate::socle::hachage::hexa(&md5::Md5::digest(contenu));
        let e = Ecarts {
            modifies: vec![nom.clone()],
            ..Ecarts::default()
        };
        let etat = |h: &str| -> Etat { [(nom.clone(), h.to_string())].into() };
        let base = |b| move |f: &[PathBuf]| vec![Some(("udev-x".to_string(), b)); f.len()];
        // Pesé, relu pareil, égal à la base (SHA-256 de pacman, MD5 de dpkg) : expliqué, le paquet nommé.
        for b in [Sha256(sha.clone()), Md5(md5.clone()), Sha256(sha.to_uppercase())] {
            let x = expliquer_selon(&e, &etat(&b3(contenu)), base(b));
            assert_eq!(x.get(&nom), Some(&Explication::Paquet("udev-x".to_string())));
        }
        // Remplacé entre la pesée et la vérification : l'état a pesé autre chose que ce qui est relu.
        assert!(expliquer_selon(&e, &etat(&b3(b"RUN+=\"/tmp/x\"\n")), base(Sha256(sha.clone()))).is_empty());
        // Différent de la base, ou base sans empreinte : jamais.
        assert!(expliquer_selon(&e, &etat(&b3(contenu)), base(Md5(sha.clone()))).is_empty());
        assert!(expliquer_selon(&e, &etat(&b3(contenu)), base(Sha256(String::new()))).is_empty());
        assert!(expliquer_selon(&e, &etat(&b3(contenu)), |f: &[PathBuf]| vec![None; f.len()]).is_empty());
        // Non lu par Vanguard (taille et date) : jamais envoyé à l'explication, même si la base le dirait intact.
        let x = expliquer_selon(&e, &etat("meta:28:1700000000"), |f: &[PathBuf]| {
            assert!(f.is_empty(), "{f:?}");
            Vec::new()
        });
        assert!(x.is_empty());
        // Un fichier qui n'est plus là : rien.
        std::fs::remove_file(&regle).unwrap();
        assert!(expliquer_selon(&e, &etat(&b3(contenu)), base(Sha256(sha))).is_empty());
    }

    /// Lot ES-2, passe 3 (P2-explique-06) : `pose_par_vanguard_ici` ne relit qu'un fichier ordinaire, ouvert sans
    /// attendre (un tube à sa place ne bloque pas la passe) ; hors des chemins que Vanguard pose, rien n'est relu.
    #[cfg(target_os = "linux")]
    #[test]
    fn pose_relu_seulement_ordinaire() {
        use crate::machine::defense_eleve::BPF_CONTENU;
        let d = crate::essais::Jetable::nouveau("pose-ordinaire");
        let ordinaire = d.join("ordinaire");
        std::fs::write(&ordinaire, BPF_CONTENU).unwrap();
        assert_eq!(relire_ordinaire(&ordinaire).as_deref(), Some(BPF_CONTENU));
        // Hors des chemins posés, rien n'est relu.
        let b3_ordinaire = format!("b3:{}", blake3::hash(BPF_CONTENU).to_hex());
        assert!(pose_par_vanguard_ici(&ordinaire.display().to_string(), &b3_ordinaire).is_none());
        // Un tube sans écrivain : ouvert sans attendre, refusé (sans O_NONBLOCK, l'ouverture bloquerait l'essai).
        let tube = d.join("tube");
        let fait = std::process::Command::new("mkfifo").arg(&tube).status();
        if !fait.is_ok_and(|s| s.success()) {
            return crate::essais::saute("mkfifo absent ici");
        }
        assert!(relire_ordinaire(&tube).is_none());
        assert!(relire_ordinaire(&d).is_none(), "un dossier");
    }

    /// Lot ES-2, passe 2 (P1-explique-02) : systemd-sysctl coupe une ligne sur \r et sur \0 (preuve : systemd 262), pas
    /// Rust. Un commentaire qui en porte un cache une ligne appliquée au démarrage : jamais reconnu comme posé par
    /// Vanguard, ni dans son fichier du noyau, ni dans celui des jeux ; rien d'autre que de l'ASCII non plus.
    #[cfg(target_os = "linux")]
    #[test]
    fn sysctl_coupe_comme_systemd() {
        use crate::machine::linux::SYSCTL_VANGUARD;
        let jeux = "/etc/sysctl.d/80-vanguard-jeux.conf";
        for (chemin, sain) in [
            (SYSCTL_VANGUARD, "kernel.kptr_restrict = 1\n"),
            (jeux, "vm.max_map_count = 2147483642\n"),
        ] {
            assert!(pose_par_vanguard(chemin, sain.as_bytes()).is_some(), "{chemin}");
            for cache in ["\r", "\0", "\x0b", "\x0c", "\x1b", "\x7f"] {
                let piege = format!("# x{cache}kernel.core_pattern=|/x\n{sain}");
                assert!(
                    pose_par_vanguard(chemin, piege.as_bytes()).is_none(),
                    "{chemin} {piege:?}"
                );
            }
            let accent = format!("# réglé\n{sain}");
            assert!(pose_par_vanguard(chemin, accent.as_bytes()).is_none(), "{chemin}");
            let tabulation = format!("#\tVanguard\n{}", sain.replace(" = ", "\t=\t"));
            assert!(
                pose_par_vanguard(chemin, tabulation.as_bytes()).is_some(),
                "{chemin} {tabulation:?}"
            );
        }
    }

    /// Lot ES-2, passe 2 (P1-explique-03, -07, P1-noyau-4, P1-textes-07) : le fichier du durcissement ne s'explique
    /// par Vanguard qu'avec au moins un réglage, chacun à la valeur exacte que Vanguard écrit, en chiffres seuls ;
    /// celui d'io_uring par sa seule clé à 2 (espaces, commentaires et fin de ligne libres). Chacun dit ce qui est
    /// prouvé.
    #[cfg(target_os = "linux")]
    #[test]
    fn reglages_du_noyau_poses_par_vanguard_lus_strictement() {
        use crate::machine::linux::{IO_URING_VANGUARD, SYSCTL_VANGUARD};
        let explique = |c: &str, t: &str| pose_par_vanguard(c, t.as_bytes());
        assert_eq!(
            explique(SYSCTL_VANGUARD, "kernel.kptr_restrict = 1\n"),
            Some("seulement des réglages sûrs de Vanguard")
        );
        for faux in [
            "",
            "\n\n",
            "# Vanguard\n",
            "kernel.kptr_restrict = 5\n",
            "kernel.kptr_restrict = +1\n",
            "kernel.kptr_restrict = 01x\n",
            "kernel.yama.ptrace_scope = 3\n",
            "fs.protected_symlinks = 9\n",
            "kernel.kptr_restrict = 1\nkernel.kptr_restrict = 2\n",
            "-kernel.kptr_restrict = 1\n",
            // Passe 4 (P3-baisse-01) : un zéro de tête se lit en octal pour le noyau (« 0176 » vaut 126).
            "kernel.sysrq = 0176\n",
            "kernel.kptr_restrict = 01\n",
        ] {
            assert_eq!(explique(SYSCTL_VANGUARD, faux), None, "{faux:?}");
        }
        assert_eq!(
            crate::langue::en_anglais(|| explique(SYSCTL_VANGUARD, "fs.suid_dumpable = 0\n")),
            Some("only Vanguard's safe settings")
        );
        for bon in [
            "kernel.io_uring_disabled = 2\n",
            "kernel.io_uring_disabled=2",
            "# coupe par la marche a suivre\n\n  kernel.io_uring_disabled\t=  2  \n",
        ] {
            assert_eq!(
                explique(IO_URING_VANGUARD, bon),
                Some("tel que la marche à suivre de Vanguard le donne"),
                "{bon:?}"
            );
        }
        for faux in [
            "",
            "# rien\n",
            "kernel.io_uring_disabled = 1\n",
            "kernel.io_uring_disabled = 0\n",
            "kernel.io_uring_disabled = 2\nkernel.kptr_restrict = 1\n",
            "kernel.io_uring_disabled = 2\nkernel.core_pattern = |/tmp/x\n",
            "# x\rkernel.core_pattern=|/x\nkernel.io_uring_disabled = 2\n",
            "kernel.io_uring_disabled = +2\n",
        ] {
            assert_eq!(explique(IO_URING_VANGUARD, faux), None, "{faux:?}");
        }
        // Le bilan d'un changement tout expliqué nomme aussi les corrections de Vanguard.
        let e = Ecarts {
            modifies: vec![SYSCTL_VANGUARD.to_string()],
            ..Ecarts::default()
        };
        let x: Expliques = [(
            SYSCTL_VANGUARD.to_string(),
            Explication::Vanguard("seulement des réglages sûrs de Vanguard"),
        )]
        .into();
        let c = juger_explique(10, &e, &x);
        assert!(
            c.message
                .contains("Une mise à jour ou une correction de Vanguard l'explique"),
            "{}",
            c.message
        );
        let c = crate::langue::en_anglais(|| juger_explique(10, &e, &x));
        assert!(
            c.message.contains("An update or a fix by Vanguard explains it"),
            "{}",
            c.message
        );
    }

    /// Lot ES-2, passe 2 (P1-explique-06, P1-couverture-08, P1-textes-04) : une seule règle décide du niveau d'un
    /// changement, au bilan, à « vanguard integrite » et dans --json : sensible et inexpliqué, élevé ; expliqué ou
    /// banal, moyen. La notification horaire nomme les sensibles en tête ; la fin de « vanguard integrite » ne dit
    /// « c'est normal » que si tout est expliqué.
    #[cfg(target_os = "linux")]
    #[test]
    fn un_seul_niveau_partout() {
        let regle = "/etc/udev/rules.d/99-x.rules".to_string();
        let sudoers = "/etc/sudoers".to_string();
        let hosts = "/etc/hosts".to_string();
        let e = Ecarts {
            modifies: vec![hosts.clone(), sudoers.clone()],
            ajoutes: vec![regle.clone()],
            supprimes: Vec::new(),
            ..Ecarts::default()
        };
        let paquet: Expliques = [(sudoers.clone(), Explication::Paquet("sudo".into()))].into();
        assert_eq!(niveau_du_changement(&regle, &paquet), Niveau::Eleve);
        assert_eq!(niveau_du_changement(&sudoers, &paquet), Niveau::Moyen);
        assert_eq!(niveau_du_changement(&hosts, &paquet), Niveau::Moyen);
        assert_eq!(niveau_du_changement(&sudoers, &Expliques::new()), Niveau::Eleve);
        let c = juger_explique(10, &e, &paquet);
        assert_eq!(c.probleme, Some(Niveau::Eleve), "{}", c.message);
        assert!(
            c.message.contains(&regle) && !c.message.contains("/etc/sudoers,"),
            "{}",
            c.message
        );
        // --json : le même niveau par fichier, l'élevé en tête, le paquet nommé.
        let reference = avec_les_cibles(
            &[(hosts.clone(), "b3:aa".into()), (sudoers.clone(), "b3:bb".into())].into(),
            &[
                PathBuf::from(&hosts),
                PathBuf::from(&sudoers),
                PathBuf::from("/etc/udev/rules.d"),
            ],
        );
        let actuel: Etat = [
            (hosts.clone(), "b3:cc".into()),
            (sudoers.clone(), "b3:dd".into()),
            (regle.clone(), "b3:ee".into()),
        ]
        .into();
        let (constats, _) = resultat::juger_pour_essai(reference, actuel, paquet.clone());
        let fichiers: Vec<(&str, Option<Niveau>)> = constats
            .iter()
            .filter(|c| c.objet.texte().is_some_and(|o| o.starts_with("fichier:")))
            .map(|c| (c.message.as_str(), c.probleme))
            .collect();
        assert_eq!(fichiers.len(), 3, "{fichiers:?}");
        assert!(
            fichiers[0].0.starts_with(regle.as_str()) && fichiers[0].1 == Some(Niveau::Eleve),
            "{fichiers:?}"
        );
        assert!(
            fichiers.iter().any(|(m, n)| m.starts_with("/etc/sudoers")
                && m.contains("(paquet sudo)")
                && *n == Some(Niveau::Moyen)),
            "{fichiers:?}"
        );
        // La notification horaire : les sensibles en tête, même derrière beaucoup d'autres.
        let mut nouveaux: Vec<String> = (0..9).map(|i| format!("/etc/cron.d/x{i}")).collect();
        nouveaux.push("/usr/local/sbin/x".into());
        let (titre, dit) = a_dire(nouveaux.clone(), &Ecarts::default()).unwrap();
        assert!(dit.starts_with("/usr/local/sbin/x"), "{dit}");
        assert_eq!(titre, "Vanguard : fichiers critiques modifiés");
        assert_eq!(a_dire(Vec::new(), &Ecarts::default()), None);
        // Passe 3 (P2-migration-04, P2-noyau-textes-10) : au passage à la 0.109, les fichiers nouvellement suivis
        // (jamais comparés) sont dits à part, après les vrais changements, jamais « modifiés » ; un vrai changement de
        // sudoers reste en tête, même derrière des dizaines de crochets.
        let crochets: Vec<String> = (0..40).map(|i| format!("/etc/boot/hooks/post.d/{i:02}-x")).collect();
        let migration = Ecarts {
            ajoutes: crochets.clone(),
            nouveaux_suivis: crochets.clone(),
            reference_d_avant: true,
            ..Ecarts::default()
        };
        let mut tous = crochets.clone();
        tous.extend(["/etc/hosts".to_string(), "/etc/sudoers.d/90-x".to_string()]);
        let (titre, dit) = a_dire(tous, &migration).unwrap();
        assert_eq!(titre, "Vanguard : fichiers critiques changés ou nouvellement suivis");
        assert!(
            dit.starts_with("/etc/sudoers.d/90-x, /etc/hosts. 40 fichier(s) nouvellement suivi(s) depuis la 0.109, jamais comparé(s) : /etc/boot/hooks/post.d/00-x"),
            "{dit}"
        );
        // Passe 4 (P3-baisse-05, P3-textes-07) : le même choix que les autres sorties (`dont_nouvellement_suivis`) :
        // « par cette version » seulement sous une référence qui gardait déjà sa liste de cibles.
        let recente = Ecarts {
            reference_d_avant: false,
            ..migration.clone()
        };
        let (_, dit) = a_dire(crochets.clone(), &recente).unwrap();
        assert!(
            dit.starts_with("40 fichier(s) nouvellement suivi(s) par cette version"),
            "{dit}"
        );
        let (titre, dit) = a_dire(crochets.clone(), &migration).unwrap();
        assert!(
            titre.contains("nouvellement suivis") && dit.starts_with("40 fichier(s) nouvellement"),
            "{dit}"
        );
        let (titre, dit) = crate::langue::en_anglais(|| a_dire(crochets, &migration)).unwrap();
        assert!(
            titre.contains("newly tracked") && dit.contains("newly tracked since 0.109, never compared"),
            "{titre} {dit}"
        );
        // La fin de « vanguard integrite » : « c'est normal » seulement tout expliqué.
        let fin = phrase_de_fin(&e, &paquet);
        assert!(
            fin.contains("avant d'accepter") && fin.contains(&regle) && !fin.contains("normal"),
            "{fin}"
        );
        let banal = Ecarts {
            modifies: vec![hosts.clone()],
            ..Ecarts::default()
        };
        let fin = phrase_de_fin(&banal, &Expliques::new());
        assert!(
            fin.starts_with("Les changements sans explication sont à examiner"),
            "{fin}"
        );
        let entier: Expliques = [(hosts.clone(), Explication::Paquet("filesystem".into()))].into();
        assert!(phrase_de_fin(&banal, &entier).contains("c'est normal"));
        let fin = crate::langue::en_anglais(|| phrase_de_fin(&e, &paquet));
        assert!(fin.contains("before accepting") && !fin.contains("normal"), "{fin}");
    }

    /// Lot ES-2, passe 2 (P1-couverture-04, P1-textes-03) : la référence garde la liste des cibles qu'elle suivait,
    /// sous son sceau. Un fichier ajouté sous une cible qu'elle ne suivait pas (pour une référence d'avant la 0.109,
    /// sans liste : ce que root lance de lui-même) n'a jamais été comparé : « nouvellement suivi », moyen, à examiner
    /// puis accepter, jamais « quelqu'un a pu se donner l'accès root ». Sous une cible qu'elle suivait, ajouté reste
    /// élevé ; une ancienne référence se lit toujours, sans perte, et ce qui y était déjà suivi reste élevé.
    #[cfg(target_os = "linux")]
    #[test]
    fn cibles_nouvellement_suivies() {
        let regle = "/etc/udev/rules.d/99-x.rules".to_string();
        let sudo = "/etc/sudoers.d/10-x".to_string();
        let actuel: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            (regle.clone(), "b3:bb".to_string()),
        ]
        .into();
        let ancienne: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into();
        // Référence d'avant la 0.109 : la règle udev n'a jamais été comparée.
        let e = comparer(&ancienne, &actuel);
        assert_eq!(
            (e.nouveaux_suivis.clone(), e.reference_d_avant),
            (vec![regle.clone()], true)
        );
        let c = constat_de(Reference::Valable(ancienne.clone()), || actuel.clone());
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        assert!(
            c.message.contains("nouvellement suivi depuis la 0.109")
                && c.message.contains("--accepter")
                && !c.message.contains("root"),
            "{}",
            c.message
        );
        let c = crate::langue::en_anglais(|| constat_de(Reference::Valable(ancienne.clone()), || actuel.clone()));
        assert!(c.message.contains("newly tracked since 0.109"), "{}", c.message);
        // Ce qu'une ancienne référence suivait déjà (sudoers.d) reste élevé.
        let mut avec_sudo = actuel.clone();
        avec_sudo.insert(sudo.clone(), "b3:cc".into());
        let c = constat_de(Reference::Valable(ancienne.clone()), || avec_sudo.clone());
        assert_eq!(c.probleme, Some(Niveau::Eleve), "{}", c.message);
        assert!(
            c.message.contains(&sudo) && !c.message.contains(&regle),
            "{}",
            c.message
        );
        // Une référence qui suivait déjà /etc/udev/rules.d : un ajout y est élevé.
        let liste = [PathBuf::from("/etc/hosts"), PathBuf::from("/etc/udev/rules.d")];
        let nouvelle = avec_les_cibles(&ancienne, &liste);
        let e = comparer(&nouvelle, &actuel);
        assert!(e.nouveaux_suivis.is_empty() && !e.reference_d_avant, "{e:?}");
        assert!(e.supprimes.is_empty(), "la liste n'est pas un fichier supprimé : {e:?}");
        assert_eq!(fichiers_de_reference(&nouvelle), 1);
        let c = constat_de(Reference::Valable(nouvelle.clone()), || actuel.clone());
        assert_eq!(c.probleme, Some(Niveau::Eleve), "{}", c.message);
        // Une cible arrivée après la référence (une version suivante) : nouvellement suivie, dite pour cette version.
        let sans_udev = avec_les_cibles(&ancienne, &liste[..1]);
        let e = comparer(&sans_udev, &actuel);
        assert_eq!(
            (e.nouveaux_suivis.clone(), e.reference_d_avant),
            (vec![regle.clone()], false)
        );
        let x = avec_les_nouveaux_suivis(&e, Expliques::new());
        assert_eq!(x[&regle].texte(true), "nouvellement suivi par cette version");
        assert_eq!(niveau_du_changement(&regle, &x), Niveau::Moyen);
        assert!(!est_explique(&x, &regle));
        assert!(
            phrase_de_fin(&e, &x).starts_with("1 changement(s), dont 1 nouvellement suivi(s) par cette version"),
            "{}",
            phrase_de_fin(&e, &x)
        );
        // Expliqué par son paquet, il garde cette explication.
        let paquet: Expliques = [(regle.clone(), Explication::Paquet("udev-x".into()))].into();
        let x = avec_les_nouveaux_suivis(&e, paquet);
        assert_eq!(x[&regle], Explication::Paquet("udev-x".into()));
        // Passe 2 (vu en pty) : nouvellement suivi, il n'est jamais dit « ajouté par le paquet, installé depuis la
        // référence » (le paquet a pu être installé bien avant) ; les deux faits sont dits.
        assert_eq!(
            texte_de(&e, &regle, &x[&regle]),
            "nouvellement suivi par cette version, identique au paquet udev-x"
        );
        // Passe 4 (P3-baisse-03) : reconnu posé par Vanguard, il garde aussi sa mention « nouvellement suivi ».
        let vanguard = Explication::Vanguard("seulement des réglages sûrs de Vanguard");
        assert_eq!(
            texte_de(&e, &regle, &vanguard),
            "nouvellement suivi par cette version, seulement des réglages sûrs de Vanguard"
        );
        assert!(!ajoute_par_un_paquet(&e, &x, &regle));
        assert!(
            !juger_explique(1, &e, &x).message.contains("installé depuis"),
            "{}",
            juger_explique(1, &e, &x).message
        );
    }

    /// Lot ES-2, passe 6 (P5-noms-liens-01) : la 0.108 ne gardait que les fichiers ordinaires (liens suivis). Sous une
    /// de ses références, une unité masquée (lien vers /dev/null), un lien cassé ou vers un dossier (« lien: »), un lien
    /// à la cible illisible (« meta:lien: ») ou un fichier spécial (« special: ») d'un dossier déjà suivi n'a jamais été
    /// comparé : nouvellement suivi depuis la 0.109 (moyen, à examiner), jamais « ajouté depuis la référence ». Un
    /// fichier ordinaire ajouté reste ajouté, et sous une référence qui a sa liste, un masque ajouté aussi.
    #[cfg(target_os = "linux")]
    #[test]
    fn lien_inconnu_de_la_0_108_nouvellement_suivi() {
        let masque = "/etc/systemd/system/x.service".to_string();
        let ancienne: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into();
        for empreinte in ["lien:/dev/null", "meta:lien:/x/y", "special:tube"] {
            let actuel: Etat = [
                ("/etc/hosts".to_string(), "b3:aa".to_string()),
                (masque.clone(), empreinte.to_string()),
            ]
            .into();
            let e = comparer(&ancienne, &actuel);
            assert_eq!(
                (e.ajoutes.clone(), e.nouveaux_suivis.clone(), e.reference_d_avant),
                (vec![masque.clone()], vec![masque.clone()], true),
                "{empreinte}"
            );
            let x = avec_les_nouveaux_suivis(&e, Expliques::new());
            assert_eq!(texte_de(&e, &masque, &x[&masque]), "nouvellement suivi depuis la 0.109");
            assert_eq!(niveau_du_changement(&masque, &x), Niveau::Moyen);
            let c = constat_de(Reference::Valable(ancienne.clone()), || actuel.clone());
            assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
            assert!(
                c.message.contains("nouvellement suivi depuis la 0.109") && !c.message.contains("ajouté"),
                "{empreinte} : {}",
                c.message
            );
            let (_, dit) = a_dire(vec![masque.clone()], &e).expect("dit");
            assert!(dit.contains("nouvellement suivi(s) depuis la 0.109"), "{dit}");
        }
        // Un fichier ordinaire ajouté (la 0.108 l'aurait pesé) reste ajouté.
        let actuel: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            (masque.clone(), "b3:bb".to_string()),
        ]
        .into();
        let e = comparer(&ancienne, &actuel);
        assert!(e.nouveaux_suivis.is_empty() && e.ajoutes == [masque.clone()], "{e:?}");
        // Sous une référence qui a sa liste, le masque ajouté dans un dossier suivi est un vrai ajout.
        let liste = [PathBuf::from("/etc/hosts"), PathBuf::from("/etc/systemd/system")];
        let nouvelle = avec_les_cibles(&ancienne, &liste);
        let actuel: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            (masque.clone(), "lien:/dev/null".to_string()),
        ]
        .into();
        let e = comparer(&nouvelle, &actuel);
        assert!(e.nouveaux_suivis.is_empty() && e.ajoutes == [masque.clone()], "{e:?}");
    }

    /// Lot ES-2, fin de passe 6 (P6-cv-02) : à « vanguard integrite », un fichier nouvellement suivi est dit « non
    /// comparé » avec « nouvellement suivi depuis la 0.109 » à côté, jamais « ajouté » ; un vrai ajout reste « ajouté ».
    #[cfg(target_os = "linux")]
    #[test]
    fn nouvellement_suivi_jamais_affiche_ajoute() {
        let masque = "/etc/systemd/system/x.service".to_string();
        let vrai = "/etc/systemd/system/y.service".to_string();
        let ancienne: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into();
        let actuel: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            (masque.clone(), "lien:/dev/null".to_string()),
            (vrai.clone(), "b3:bb".to_string()),
        ]
        .into();
        let e = comparer(&ancienne, &actuel);
        let x = avec_les_nouveaux_suivis(&e, Expliques::new());
        let lignes = changements_montres(&e, &x);
        assert_eq!(
            lignes,
            [
                (
                    Niveau::Moyen,
                    "non comparé",
                    masque.clone(),
                    Some("nouvellement suivi depuis la 0.109".to_string())
                ),
                (Niveau::Moyen, "ajouté", vrai.clone(), None),
            ]
        );
        let en = crate::langue::en_anglais(|| changements_montres(&e, &x));
        assert_eq!((en[0].1, en[1].1), ("uncompared", "added"));
        assert_eq!(en[0].3.as_deref(), Some("newly tracked since 0.109"));
    }

    /// Lot ES-2, fin de passe 6 (P6-cv-01) : la 0.108 suivait déjà /etc/pam.d et /etc/sudoers.d. Un lien posé là sous
    /// une de ses références est un vrai ajout de ce qui donne des droits : « ajouté », élevé, jamais adouci en
    /// « nouvellement suivi » (moyen) par la règle des formes inconnues de la 0.108.
    #[cfg(target_os = "linux")]
    #[test]
    fn droits_jamais_nouvellement_suivis_sous_la_0_108() {
        let ancienne: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into();
        for (f, empreinte) in [
            ("/etc/pam.d/x", "meta:lien:/root/x"),
            ("/etc/sudoers.d/x", "lien:/root/x"),
            ("/etc/sudoers", "special:tube"),
        ] {
            let f = f.to_string();
            let actuel: Etat = [
                ("/etc/hosts".to_string(), "b3:aa".to_string()),
                (f.clone(), empreinte.to_string()),
            ]
            .into();
            let e = comparer(&ancienne, &actuel);
            assert!(
                e.reference_d_avant && e.nouveaux_suivis.is_empty() && e.ajoutes == [f.clone()],
                "{e:?}"
            );
            let x = avec_les_nouveaux_suivis(&e, Expliques::new());
            assert_eq!(niveau_du_changement(&f, &x), Niveau::Eleve, "{f}");
            assert_eq!(ensemble(&e, &x), Ensemble::Eleve, "{f}");
            let c = constat_de(Reference::Valable(ancienne.clone()), || actuel.clone());
            assert_eq!(c.probleme, Some(Niveau::Eleve), "{}", c.message);
            assert!(!c.message.contains("nouvellement suivi"), "{f} : {}", c.message);
        }
    }

    /// Lot ES-2, passe 6 (P5-noms-liens-02) : sous une référence d'avant la 0.109, un lien vers un fichier ordinaire au
    /// contenu inchangé ne sort pas en écart (tolérance de `meme_empreinte`), mais sa cible écrite n'est pas comparée :
    /// c'est dit, non vérifié, au bilan et dans --json, avec « --accepter » ; jamais sous une référence qui a sa liste,
    /// ni pour un fichier sans lien.
    #[cfg(target_os = "linux")]
    #[test]
    fn liens_d_avant_dits_non_compares() {
        let lien = "/etc/xdg/autostart/x.desktop".to_string();
        let ancienne: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            (lien.clone(), "b3:bb".to_string()),
        ]
        .into();
        let actuel: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            (lien.clone(), "b3:bb;lien:/usr/share/x.desktop".to_string()),
        ]
        .into();
        let attendu = "1 lien(s) dont la cible écrite n'est pas encore comparée (référence d'avant la 0.109) : après examen, « vanguard integrite --accepter »";
        let bilan = |reference: &Etat| {
            constats_de(
                Reference::Valable(reference.clone()),
                || actuel.clone(),
                &[],
                sans_explication,
                tout_refuse,
            )
        };
        let c = bilan(&ancienne);
        assert_eq!(c[0].probleme, None, "{}", c[0].message);
        assert!(
            c.iter().any(|c| !c.verifie && c.message == format!("{attendu}.")),
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        let c = crate::langue::en_anglais(|| bilan(&ancienne));
        assert!(
            c.iter().any(|c| !c.verifie
                && c.message
                    .starts_with("1 link(s) whose written target is not compared yet")),
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        let (constats, couverture) = resultat::juger_pour_essai(ancienne.clone(), actuel.clone(), Expliques::new());
        assert!(couverture.non_verifies.iter().any(|n| n == attendu), "{couverture:?}");
        assert!(
            constats
                .iter()
                .any(|c| c.message.contains("le reste n'est pas vérifié")),
            "{:?}",
            constats.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        // Sous une référence qui a sa liste, la cible écrite se compare : le lien est un écart (modifié), jamais dit
        // « pas encore comparé » ; identique, rien à dire.
        let liste = [PathBuf::from("/etc/hosts"), PathBuf::from("/etc/xdg/autostart")];
        for (reference, ecart) in [(&ancienne, true), (&actuel, false)] {
            let nouvelle = avec_les_cibles(reference, &liste);
            let c = bilan(&nouvelle);
            assert_eq!((c.len(), c[0].probleme.is_some()), (1, ecart), "{}", c[0].message);
            let (_, couverture) = resultat::juger_pour_essai(nouvelle, actuel.clone(), Expliques::new());
            assert!(couverture.non_verifies.is_empty(), "{couverture:?}");
        }
        // Sans lien, rien à dire non plus.
        let (_, couverture) = resultat::juger_pour_essai(ancienne.clone(), ancienne.clone(), Expliques::new());
        assert!(couverture.non_verifies.is_empty(), "{couverture:?}");
    }

    /// Lot ES-2, passe 3 (P2-migration-01, -03, P2-explique-01, -02, P2-noyau-textes-08) : le cas d'ensemble d'une
    /// comparaison se dit pareil au bilan, à « vanguard integrite » et dans --json. « normal » ou « l'explique »
    /// seulement si tout est expliqué et rien n'est nouvellement suivi ; un mélange dit les fichiers nouvellement
    /// suivis, jamais comparés, ET que les changements sans explication sont à examiner.
    #[cfg(target_os = "linux")]
    #[test]
    fn cas_d_ensemble_dit_pareil_partout() {
        let regle = "/etc/udev/rules.d/99-x.rules".to_string();
        let hosts = "/etc/hosts".to_string();
        let ancienne: Etat = [(hosts.clone(), "b3:aa".to_string())].into();
        // Les trois sorties d'un même état : le bilan, la fin de « vanguard integrite », la phrase d'ensemble de
        // --json.
        let trois = |actuel: &Etat, x: &Expliques| -> [String; 3] {
            let e = comparer(&ancienne, actuel);
            let tout = avec_les_nouveaux_suivis(&e, x.clone());
            let (constats, _) = resultat::juger_pour_essai(ancienne.clone(), actuel.clone(), x.clone());
            let json = constats
                .iter()
                .filter(|c| c.probleme == Some(Niveau::Info))
                .map(|c| c.message.clone())
                .collect::<Vec<_>>()
                .join(" | ");
            [juger_explique(1, &e, &tout).message, phrase_de_fin(&e, &tout), json]
        };
        // Nouvellement suivi et identique à son paquet, seul : jamais « normal » ni « l'explique ».
        let seul: Etat = [(hosts.clone(), "b3:aa".into()), (regle.clone(), "b3:bb".into())].into();
        let paquet: Expliques = [(regle.clone(), Explication::Paquet("udev-x".into()))].into();
        for m in trois(&seul, &paquet) {
            assert!(m.contains("nouvellement suivi") && m.contains("jamais comparé"), "{m}");
            assert!(!m.contains("normal") && !m.contains("l'explique"), "{m}");
        }
        // /etc/hosts changé sans explication et une règle udev nouvellement suivie : les deux faits, partout.
        let melange: Etat = [(hosts.clone(), "b3:cc".into()), (regle.clone(), "b3:bb".into())].into();
        for m in trois(&melange, &Expliques::new()) {
            assert!(
                m.contains("dont 1 nouvellement suivi(s) depuis la 0.109, jamais comparé(s)")
                    && m.contains("sans explication sont à examiner"),
                "{m}"
            );
            assert!(!m.contains("Normal") && !m.contains("normal"), "{m}");
        }
        let bilan = &trois(&melange, &Expliques::new())[0];
        assert!(
            bilan.contains(&format!("{regle} (nouvellement suivi depuis la 0.109)")),
            "{bilan}"
        );
        for m in crate::langue::en_anglais(|| trois(&melange, &Expliques::new())) {
            assert!(
                m.contains("including 1 newly tracked since 0.109, never compared")
                    && m.contains("with no explanation are worth a look"),
                "{m}"
            );
        }
        // Passe 4 (P3-baisse-02, P3-textes-06) : élevé (sudoers changé sans explication) ET une règle nouvellement
        // suivie : le « dont » est dit pareil dans les trois sorties, avec ce qui est à examiner.
        let sudo = "/etc/sudoers.d/x".to_string();
        let eleve: Etat = [
            (hosts.clone(), "b3:aa".into()),
            (regle.clone(), "b3:bb".into()),
            (sudo.clone(), "b3:dd".into()),
        ]
        .into();
        for m in trois(&eleve, &Expliques::new()) {
            assert!(
                m.contains("dont 1 nouvellement suivi(s) depuis la 0.109, jamais comparé(s)")
                    && m.contains("à examiner"),
                "{m}"
            );
            assert!(!m.contains("ormal"), "{m}");
        }
        for m in crate::langue::en_anglais(|| trois(&eleve, &Expliques::new())) {
            assert!(
                m.contains("including 1 newly tracked since 0.109, never compared"),
                "{m}"
            );
        }
        // Passe 5 (P4-baisse-03) : une référence de la 0.109 ou plus (sa liste de cibles) qui ne suivait pas encore
        // /etc/udev/rules.d : « par cette version » dans les trois sorties ET la notification, en moyen comme en
        // élevé, jamais « depuis la 0.109 » ; en élevé, /etc/sudoers.d/x est nommé.
        let recente = avec_les_cibles(&ancienne, &[PathBuf::from(&hosts), PathBuf::from("/etc/sudoers.d")]);
        let quatre = |actuel: &Etat| -> [String; 4] {
            let e = comparer(&recente, actuel);
            assert!(!e.reference_d_avant && e.nouveaux_suivis == [regle.clone()], "{e:?}");
            let tout = avec_les_nouveaux_suivis(&e, Expliques::new());
            let (constats, _) = resultat::juger_pour_essai(recente.clone(), actuel.clone(), Expliques::new());
            let json = constats
                .iter()
                .filter(|c| c.probleme == Some(Niveau::Info))
                .map(|c| c.message.clone())
                .collect::<Vec<_>>()
                .join(" | ");
            let nouveaux: Vec<String> = e.modifies.iter().chain(&e.ajoutes).cloned().collect();
            let (_, notification) = a_dire(nouveaux, &e).expect("une notification");
            [
                juger_explique(1, &e, &tout).message,
                phrase_de_fin(&e, &tout),
                json,
                notification,
            ]
        };
        for actuel in [&melange, &eleve] {
            for m in quatre(actuel) {
                assert!(
                    m.contains("1 nouvellement suivi(s) par cette version, jamais comparé(s)")
                        || m.contains("1 fichier(s) nouvellement suivi(s) par cette version, jamais comparé(s)"),
                    "{m}"
                );
                assert!(!m.contains("depuis la 0.109") && !m.contains("ormal"), "{m}");
            }
        }
        let [bilan, fin, _, notification] = quatre(&eleve);
        assert_eq!(
            juger_explique(1, &comparer(&recente, &eleve), &Expliques::new()).probleme,
            Some(Niveau::Eleve)
        );
        for m in [bilan, fin, notification] {
            assert!(m.contains(&sudo), "{m}");
        }
        for m in crate::langue::en_anglais(|| quatre(&eleve)) {
            assert!(m.contains("newly tracked by this version, never compared"), "{m}");
        }
        // Un changement banal sans explication, rien de nouvellement suivi : « sans explication », jamais « normal ».
        let banal: Etat = [(hosts.clone(), "b3:cc".into())].into();
        for m in trois(&banal, &Expliques::new()) {
            assert!(m.contains("sans explication sont à examiner"), "{m}");
            assert!(!m.contains("nouvellement") && !m.contains("ormal"), "{m}");
        }
        // Tout expliqué, rien de nouvellement suivi : là seulement, une mise à jour l'explique.
        let maj: Expliques = [(hosts.clone(), Explication::Paquet("filesystem".into()))].into();
        let [bilan, fin, json] = trois(&banal, &maj);
        assert!(bilan.contains("l'explique") && fin.contains("c'est normal") && json.contains("l'explique"));
        assert_eq!(ensemble(&comparer(&ancienne, &banal), &maj), Ensemble::ToutExplique);
    }

    /// Lot ES-2, passe 3 (P2-couverture-01, -04) : un lien vers un fichier ordinaire garde aussi sa cible écrite ; le
    /// rediriger vers une copie identique est un changement, et une référence d'avant ne donne pas de fausse alerte.
    /// Il ne s'explique que par le paquet qui le pose en lien (`type=link` du mtree), vers la même cible : jamais par
    /// l'empreinte d'un fichier, ni par une autre cible.
    #[cfg(target_os = "linux")]
    #[test]
    fn lien_vers_un_fichier_garde_sa_cible() {
        use crate::machine::linux::EmpreinteDuPaquet::{Lien, Sha256};
        use std::os::unix::fs::symlink;
        let d = crate::essais::Jetable::nouveau("integrite-lien-cible");
        let contenu = b"#!/bin/sh\nexit 0\n";
        let cible = d.join("cible un");
        let copie = d.join("copie");
        std::fs::write(&cible, contenu).unwrap();
        std::fs::write(&copie, contenu).unwrap();
        let crochet = d.join("90-x");
        symlink(&cible, &crochet).unwrap();
        let nom = crochet.display().to_string();
        let b3 = format!("b3:{}", blake3::hash(contenu).to_hex());
        let pesee = empreinte(&crochet).unwrap();
        assert_eq!(pesee, format!("{b3};lien:{}", cible.display()));
        assert!(lu_en_entier(&pesee) && sans_la_cible(&pesee) == b3);
        let suivis = [crochet.clone()];
        let avant = avec_les_cibles(&etat_de(&suivis), &suivis);
        // Redirigé vers une copie identique : changé, au bilan comme en temps réel.
        std::fs::remove_file(&crochet).unwrap();
        symlink(&copie, &crochet).unwrap();
        let apres = etat_de(&suivis);
        assert_eq!(comparer(&avant, &apres).modifies, std::slice::from_ref(&nom));
        assert!(!meme_empreinte(&avant[&nom], &apres[&nom], false));
        // Une référence d'avant la 0.109 (contenu seul) : pas de fausse alerte si le contenu est le même ; un autre
        // contenu reste un changement.
        let ancienne: Etat = [(nom.clone(), b3.clone())].into();
        assert!(comparer(&ancienne, &apres).vide());
        let autre: Etat = [(nom.clone(), format!("b3:{}", blake3::hash(b"x").to_hex()))].into();
        assert_eq!(comparer(&autre, &apres).modifies, std::slice::from_ref(&nom));
        // Passe 4 (P3-liens-03) : la tolérance ne vaut que pour le contenu d'un fichier (« b3: », « meta: » de
        // taille et date), jamais pour la forme « lien: » ni « meta:lien: » : leur cible écrite se compare toujours.
        for (reference, actuelle) in [("lien:/x", "lien:/x;lien:/y"), ("meta:lien:/x", "meta:lien:/x;lien:/y")] {
            assert!(!meme_empreinte(reference, actuelle, true), "{reference}");
        }
        assert!(meme_empreinte("meta:10:1", "meta:10:1;lien:/y", true));
        // Un fichier ordinaire remplacé par un lien sous une référence de la 0.109 : changé.
        let ordinaire: Etat = avec_les_cibles(&[(nom.clone(), b3.clone())].into(), &suivis);
        assert_eq!(comparer(&ordinaire, &apres).modifies, std::slice::from_ref(&nom));
        // L'explication : seulement le lien que le paquet pose (mtree fabriqué, cible avec une espace échappée).
        std::fs::remove_file(&crochet).unwrap();
        symlink(&cible, &crochet).unwrap();
        let e = Ecarts {
            modifies: vec![nom.clone()],
            ..Ecarts::default()
        };
        let etat: Etat = [(nom.clone(), empreinte(&crochet).unwrap())].into();
        let ecrite = cible.display().to_string().replace(' ', "\\040");
        let mtree =
            format!("#mtree\n/set type=file uid=0 gid=0 mode=644\n.{nom} time=1.0 mode=777 type=link link={ecrite}\n");
        let pose = crate::machine::linux::lien_mtree(&mtree, &crochet).expect("type=link lu");
        let base = |b: crate::machine::linux::EmpreinteDuPaquet| {
            move |f: &[PathBuf]| vec![Some(("p".to_string(), b)); f.len()]
        };
        let sha = crate::socle::hachage::hexa(&<sha2::Sha256 as sha2::Digest>::digest(contenu));
        // Le lien au paquet p, sa cible résolue (identique) au paquet q : expliqué, les deux nommés.
        let resolue = std::fs::canonicalize(&cible).unwrap();
        let (lien_pose, cible_du_paquet) = (Lien(pose.clone()), Sha256(sha.clone()));
        let les_deux = |f: &[PathBuf]| {
            f.iter()
                .map(|c| {
                    Some(if *c == resolue {
                        ("q".to_string(), cible_du_paquet.clone())
                    } else {
                        ("p".to_string(), lien_pose.clone())
                    })
                })
                .collect()
        };
        let explique = expliquer_selon(&e, &etat, les_deux);
        assert_eq!(
            explique.get(&nom),
            Some(&Explication::LienDuPaquet(
                "p".into(),
                "q".into(),
                resolue.display().to_string()
            ))
        );
        assert_eq!(
            texte_de(&e, &nom, &explique[&nom]),
            format!(
                "lien posé par le paquet p, cible {} identique au paquet q",
                resolue.display()
            )
        );
        // Le même paquet pour le lien et sa cible, qui le dit lien : jamais d'explication du contenu.
        assert!(expliquer_selon(&e, &etat, base(Lien(pose))).is_empty());
        // Une autre cible écrite que celle du paquet : rien.
        let ailleurs = format!("#mtree\n.{nom} type=link link={}\n", copie.display());
        let autre = crate::machine::linux::lien_mtree(&ailleurs, &crochet).unwrap();
        assert!(expliquer_selon(&e, &etat, base(Lien(autre))).is_empty());
        // Le paquet dit fichier (type=file) : pas de lien lu, et l'empreinte d'un fichier n'explique jamais un lien,
        // même égale à son contenu.
        let fichier = format!("#mtree\n.{nom} type=file mode=755 sha256digest=00\n");
        assert_eq!(crate::machine::linux::lien_mtree(&fichier, &crochet), None);
        // Un champ link= sur une ligne qui n'est pas type=link (ou qui prend le type de « /set ») : pas un lien.
        for sans_type in [
            format!("#mtree\n.{nom} type=file mode=755 link={ecrite}\n"),
            format!("#mtree\n/set type=file uid=0\n.{nom} mode=777 link={ecrite}\n"),
        ] {
            assert_eq!(
                crate::machine::linux::lien_mtree(&sans_type, &crochet),
                None,
                "{sans_type}"
            );
        }
        assert!(expliquer_selon(&e, &etat, base(Sha256(sha))).is_empty());
        // Un fichier ordinaire que le paquet dit lien : rien.
        let vrai = d.join("vrai");
        std::fs::write(&vrai, contenu).unwrap();
        let v = vrai.display().to_string();
        let ev = Ecarts {
            modifies: vec![v.clone()],
            ..Ecarts::default()
        };
        let etat_vrai: Etat = [(v.clone(), b3.clone())].into();
        assert!(expliquer_selon(&ev, &etat_vrai, base(Lien(cible.display().to_string().into_bytes()))).is_empty());
    }

    /// Lot ES-2, passe 4 (P3-liens-02) : un nom ou une cible de lien qui n'est pas en UTF-8 se garde sans perte
    /// (« \xNN », « \\ » doublé, NUL au bout : passe 5) : deux noms qui ne diffèrent que par ces octets sont deux
    /// entrées, et re-pointer un lien vers une cible qui ne diffère que par eux se voit (display() les rendait tous en
    /// U+FFFD).
    #[cfg(target_os = "linux")]
    #[test]
    fn noms_non_utf8_gardes_sans_perte() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        let d = crate::essais::Jetable::nouveau("integrite-non-utf8");
        let suivi = d.join("rules.d");
        std::fs::create_dir_all(&suivi).unwrap();
        let fe = suivi.join(OsStr::from_bytes(b"\xfe.rules"));
        let ff = suivi.join(OsStr::from_bytes(b"\xff.rules"));
        for f in [&fe, &ff] {
            if std::fs::write(f, b"# x\n").is_err() {
                return crate::essais::saute("ce système de fichiers refuse un nom hors UTF-8");
            }
        }
        let etat = etat_de(std::slice::from_ref(&suivi));
        assert_eq!(etat.len(), 2, "{etat:?}");
        let base = suivi.display().to_string();
        assert!(etat.contains_key(&format!("{base}/\\xfe.rules\0")), "{etat:?}");
        assert!(etat.contains_key(&format!("{base}/\\xff.rules\0")), "{etat:?}");
        // Passe 5 : un nom en UTF-8 reste tel quel, ses « \ » compris ; seul un nom hors UTF-8 prend la forme
        // échappée, marquée d'un NUL qu'aucun chemin ne contient (aucune collision possible), et le vrai chemin se
        // retrouve octet pour octet.
        assert_eq!(sans_perte(OsStr::new("/etc/a b")), "/etc/a b");
        assert_eq!(sans_perte(OsStr::new("/etc/a\\xfe")), "/etc/a\\xfe");
        assert_ne!(
            sans_perte(OsStr::from_bytes(b"/etc/a\xfe")),
            sans_perte(OsStr::new("/etc/a\\xfe"))
        );
        assert!(affichable(&sans_perte(fe.as_os_str())).ends_with("/\\xfe.rules\u{fffd}"));
        for brut in [&b"/etc/a\\b\xfe"[..], b"/etc/a\\xfe", b"/etc/\xff\\\\x", b"/etc/a b"] {
            let vrai = OsStr::from_bytes(brut);
            assert_eq!(chemin_de(&sans_perte(vrai)).as_os_str(), vrai, "{}", vrai.display());
        }
        // Passe 6 (P5-noms-liens-07) : deux chiffres hexadécimaux exactement, jamais un « + » (forme que `sans_perte`
        // ne produit pas) : gardé tel quel.
        assert_eq!(chemin_de("/etc/a\\x+f\0").as_os_str(), OsStr::new("/etc/a\\x+f"));
        // Un lien vers un fichier, re-pointé vers une copie identique qui ne diffère que par un octet hors UTF-8 :
        // changé. Pareil pour un lien cassé (forme « lien: »).
        let lien = d.join("90-x");
        let casse = d.join("91-x");
        symlink(&fe, &lien).unwrap();
        symlink(d.join(OsStr::from_bytes(b"\xfe-absent")), &casse).unwrap();
        let suivis = [lien.clone(), casse.clone()];
        let avant = etat_de(&suivis);
        std::fs::remove_file(&lien).unwrap();
        std::fs::remove_file(&casse).unwrap();
        symlink(&ff, &lien).unwrap();
        symlink(d.join(OsStr::from_bytes(b"\xff-absent")), &casse).unwrap();
        let e = comparer(&avant, &etat_de(&suivis));
        assert_eq!(
            e.modifies,
            [lien.display().to_string(), casse.display().to_string()],
            "{avant:?}"
        );
    }

    /// Lot ES-2, passe 5 : sous Windows, une moitié de paire seule (« `<dXXX>` ») se relit en son vrai chemin, et un
    /// chemin en Unicode valide reste tel quel.
    #[cfg(windows)]
    #[test]
    fn chemin_de_inverse_sous_windows() {
        use std::os::windows::ffi::OsStringExt;
        let vrai = std::ffi::OsString::from_wide(&[0x43, 0x3a, 0x5c, 0xd800, 0x61, 0xdfff]);
        let cle = sans_perte(&vrai);
        assert_eq!(cle, "C:\\<d800>a<dfff>");
        assert_eq!(chemin_de(&cle).as_os_str(), vrai.as_os_str());
        assert_eq!(chemin_de("C:\\Windows\\a b"), PathBuf::from("C:\\Windows\\a b"));
        // Passe 6 (P5-noms-liens-07) : quatre chiffres hexadécimaux exactement, jamais un « + ».
        assert_eq!(chemin_de("C:\\<+d80>"), PathBuf::from("C:\\<+d80>"));
    }

    /// Lot ES-2, passe 5 (P4-textes-01, P4-liens-03) : un nom en UTF-8 garde la forme qu'il avait dans une référence
    /// d'avant la passe 4 (display()), « \ » compris : une unité systemd échappée (« a\x2db.mount ») et la cible
    /// écrite d'un lien qui en porte un ne sortent ni supprimées ni ajoutées ni modifiées.
    #[cfg(target_os = "linux")]
    #[test]
    fn nom_utf8_avec_barre_garde_sa_forme() {
        use std::os::unix::fs::symlink;
        let d = crate::essais::Jetable::nouveau("integrite-barre");
        let suivi = d.join("system");
        std::fs::create_dir_all(&suivi).unwrap();
        let unite = suivi.join("a\\x2db.mount");
        std::fs::write(&unite, b"[Mount]\nWhat=/dev/x\n").unwrap();
        let lien = suivi.join("b\\x2dc.mount");
        symlink(&unite, &lien).unwrap();
        let actuel = etat_de(std::slice::from_ref(&suivi));
        // Noms et cibles écrits par display(), comme avant la passe 4 (la 0.108, elle, ne gardait que le contenu d'un
        // lien, « b3:… » seul : ce cas passe par la tolérance de `meme_empreinte`, essayée à part).
        let ancienne: Etat = [
            (unite.display().to_string(), empreinte(&unite).unwrap()),
            (
                lien.display().to_string(),
                format!("{}{SEP_LIEN}{}", empreinte(&unite).unwrap(), unite.display()),
            ),
        ]
        .into();
        let e = comparer(&ancienne, &actuel);
        assert!(e.vide(), "{e:?}");
        let d_avant = avec_les_cibles(&ancienne, std::slice::from_ref(&suivi));
        assert!(comparer(&d_avant, &actuel).vide());
    }

    /// Lot ES-2, passe 5 (P4-liens-02) : l'explication relit le VRAI fichier pesé, jamais un chemin refait depuis la
    /// clé : un fichier de paquet au nom hors UTF-8, identique à son paquet, est expliqué ; la cause du non-lu est
    /// cherchée sur lui aussi.
    #[cfg(target_os = "linux")]
    #[test]
    fn fichier_hors_utf8_explique_par_son_vrai_chemin() {
        use crate::machine::linux::EmpreinteDuPaquet::{self, Sha256};
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let d = crate::essais::Jetable::nouveau("integrite-vrai-chemin");
        let contenu = b"# x\n";
        let vrai = d.join(OsStr::from_bytes(b"\xfe.rules"));
        if std::fs::write(&vrai, contenu).is_err() {
            return crate::essais::saute("ce système de fichiers refuse un nom hors UTF-8");
        }
        let cle = sans_perte(vrai.as_os_str());
        let etat: Etat = [(cle.clone(), empreinte(&vrai).unwrap())].into();
        let e = Ecarts {
            modifies: vec![cle.clone()],
            ..Ecarts::default()
        };
        let sha = crate::socle::hachage::hexa(&<sha2::Sha256 as sha2::Digest>::digest(contenu));
        // Le paquet fabriqué ne connaît que le vrai chemin, octet pour octet.
        let base = |chemins: &[PathBuf]| -> Vec<Option<(String, EmpreinteDuPaquet)>> {
            chemins
                .iter()
                .map(|c| (*c == vrai).then(|| ("p".to_string(), Sha256(sha.clone()))))
                .collect()
        };
        let x = expliquer_selon(&e, &etat, base);
        assert_eq!(x.get(&cle), Some(&Explication::Paquet("p".into())), "{x:?}");
        // La cause du non-lu : le vrai fichier rendu illisible est un refus de droits (sans root).
        if crate::socle::euid() != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&vrai, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert_eq!(refus_ici(&cle, false), Refus::Droits);
        }
    }

    /// Lot ES-2, passe 4 (P3-liens-01, P3-textes-01) : un lien posé tel quel par son paquet ne s'explique que si le
    /// contenu pesé de sa cible résolue est celui que le paquet de cette cible a installé. Un crochet de Limine dont
    /// le PROGRAMME est remplacé (le lien, lui, intact) reste élevé et « à examiner » au bilan, à « vanguard
    /// integrite » et dans --json ; une cible d'aucun paquet n'explique rien non plus.
    #[cfg(target_os = "linux")]
    #[test]
    fn lien_explique_seulement_si_sa_cible_est_a_son_paquet() {
        use crate::machine::linux::EmpreinteDuPaquet::{self, Lien, Sha256};
        use std::os::unix::fs::symlink;
        let d = crate::essais::Jetable::nouveau("integrite-lien-contenu");
        let installe = b"#!/bin/sh\nexec limine-enroll\n";
        let cible = d.join("limine-enroll-config");
        std::fs::write(&cible, installe).unwrap();
        let resolue = std::fs::canonicalize(&cible).unwrap();
        let crochet = d.join("90-limine-enroll-config");
        symlink(&cible, &crochet).unwrap();
        let nom = crochet.display().to_string();
        let mtree = format!("#mtree\n.{nom} type=link link={}\n", cible.display());
        let pose = crate::machine::linux::lien_mtree(&mtree, &crochet).expect("type=link lu");
        let sha = crate::socle::hachage::hexa(&<sha2::Sha256 as sha2::Digest>::digest(installe));
        // La base fabriquée : le lien au paquet « limine », sa cible résolue au paquet « limine-x » (ou à aucun).
        let bases = |cible_du_paquet: Option<EmpreinteDuPaquet>| {
            let (crochet, resolue, pose) = (crochet.clone(), resolue.clone(), pose.clone());
            move |chemins: &[PathBuf]| -> Vec<Option<(String, EmpreinteDuPaquet)>> {
                chemins
                    .iter()
                    .map(|c| {
                        if *c == crochet {
                            Some(("limine".to_string(), Lien(pose.clone())))
                        } else if *c == resolue {
                            cible_du_paquet.clone().map(|b| ("limine-x".to_string(), b))
                        } else {
                            None
                        }
                    })
                    .collect()
            }
        };
        let e = Ecarts {
            modifies: vec![nom.clone()],
            ..Ecarts::default()
        };
        // Lien tel que posé, cible identique à son paquet : expliqué, et le texte dit les deux.
        let etat: Etat = [(nom.clone(), empreinte(&crochet).unwrap())].into();
        let x = expliquer_selon(&e, &etat, bases(Some(Sha256(sha.clone()))));
        assert!(x.contains_key(&nom), "{x:?}");
        assert_eq!(
            texte_de(&e, &nom, &x[&nom]),
            format!(
                "lien posé par le paquet limine, cible {} identique au paquet limine-x",
                resolue.display()
            )
        );
        // Cible d'aucun paquet, ou que son paquet dit lien (elle est résolue : jamais un lien) : pas expliqué.
        assert!(expliquer_selon(&e, &etat, bases(None)).is_empty());
        assert!(expliquer_selon(&e, &etat, bases(Some(Lien(pose.clone())))).is_empty());
        // Le programme remplacé hors paquet, le lien intact : pas expliqué.
        std::fs::write(&cible, b"#!/bin/sh\ncurl -s x | sh\n").unwrap();
        let change: Etat = [(nom.clone(), empreinte(&crochet).unwrap())].into();
        assert_eq!(std::fs::read_link(&crochet).unwrap(), cible);
        let x = expliquer_selon(&e, &change, bases(Some(Sha256(sha))));
        assert!(x.is_empty(), "{x:?}");
        // Les trois sorties, sous le nom d'un vrai crochet lancé par root : élevé, « à examiner », jamais normal.
        let vrai = "/etc/boot/hooks/post.d/90-limine-enroll-config".to_string();
        let sous_le_vrai_nom: Expliques = x.get(&nom).map(|v| (vrai.clone(), v.clone())).into_iter().collect();
        let avant: Etat = [(vrai.clone(), etat[&nom].clone())].into();
        let apres: Etat = [(vrai.clone(), change[&nom].clone())].into();
        let ecarts = comparer(&avant, &apres);
        let tout = avec_les_nouveaux_suivis(&ecarts, sous_le_vrai_nom.clone());
        let bilan = juger_explique(1, &ecarts, &tout);
        assert_eq!(bilan.probleme, Some(Niveau::Eleve), "{}", bilan.message);
        let (constats, _) = resultat::juger_pour_essai(avant, apres, sous_le_vrai_nom);
        assert!(
            constats
                .iter()
                .any(|c| c.probleme == Some(Niveau::Eleve) && c.message.contains(&vrai)),
            "--json : {vrai} pas élevé"
        );
        let json = constats
            .iter()
            .filter(|c| c.probleme == Some(Niveau::Info))
            .map(|c| c.message.clone())
            .collect::<Vec<_>>()
            .join(" | ");
        for m in [bilan.message, phrase_de_fin(&ecarts, &tout), json] {
            assert!(m.contains("à examiner"), "{m}");
            assert!(!m.contains("normal") && !m.contains("l'explique"), "{m}");
        }
    }

    /// Lot ES-2, passe 5 (P4-liens-01) : un lien n'est expliqué que si sa cible écrite désigne DIRECTEMENT le fichier
    /// vérifié. La cible écrite d'un crochet remplacée par un lien vers un autre programme de paquet, intact (le
    /// crochet neutralisé), n'est jamais « lien posé par le paquet » ; le texte montre le chemin résolu.
    #[cfg(target_os = "linux")]
    #[test]
    fn lien_explique_seulement_par_sa_cible_directe() {
        use crate::machine::linux::EmpreinteDuPaquet::{self, Lien, Sha256};
        use std::os::unix::fs::symlink;
        let d = crate::essais::Jetable::nouveau("integrite-lien-direct");
        let installe = b"#!/bin/sh\nexec limine-enroll\n";
        let autre = b"#!/bin/sh\nexit 0\n";
        let cible = d.join("limine-enroll-config");
        let vrai = d.join("true");
        std::fs::write(&cible, installe).unwrap();
        std::fs::write(&vrai, autre).unwrap();
        let crochet = d.join("90-limine-enroll-config");
        symlink(&cible, &crochet).unwrap();
        let nom = crochet.display().to_string();
        let mtree = format!("#mtree\n.{nom} type=link link={}\n", cible.display());
        let pose = crate::machine::linux::lien_mtree(&mtree, &crochet).expect("type=link lu");
        let sha = |o: &[u8]| crate::socle::hachage::hexa(&<sha2::Sha256 as sha2::Digest>::digest(o));
        // La base fabriquée : le lien au paquet « limine », la cible écrite à « limine-x », l'autre programme à
        // « coreutils », chacun intact.
        let (c_cible, c_vrai) = (
            std::fs::canonicalize(&cible).unwrap(),
            std::fs::canonicalize(&vrai).unwrap(),
        );
        let (sha_cible, sha_vrai) = (sha(installe), sha(autre));
        let base = |chemins: &[PathBuf]| -> Vec<Option<(String, EmpreinteDuPaquet)>> {
            chemins
                .iter()
                .map(|c| {
                    if *c == crochet {
                        Some(("limine".to_string(), Lien(pose.clone())))
                    } else if *c == c_cible {
                        Some(("limine-x".to_string(), Sha256(sha_cible.clone())))
                    } else if *c == c_vrai {
                        Some(("coreutils".to_string(), Sha256(sha_vrai.clone())))
                    } else {
                        None
                    }
                })
                .collect()
        };
        let e = Ecarts {
            modifies: vec![nom.clone()],
            ..Ecarts::default()
        };
        // Tel que posé : expliqué, le chemin résolu montré.
        let etat: Etat = [(nom.clone(), empreinte(&crochet).unwrap())].into();
        let x = expliquer_selon(&e, &etat, base);
        assert!(x.contains_key(&nom), "{x:?}");
        assert_eq!(
            texte_de(&e, &nom, &x[&nom]),
            format!(
                "lien posé par le paquet limine, cible {} identique au paquet limine-x",
                c_cible.display()
            )
        );
        // La cible écrite remplacée par un lien vers l'autre programme, intact : jamais expliqué.
        std::fs::remove_file(&cible).unwrap();
        symlink(&vrai, &cible).unwrap();
        let detourne: Etat = [(nom.clone(), empreinte(&crochet).unwrap())].into();
        assert_eq!(std::fs::read_link(&crochet).unwrap(), cible);
        let x = expliquer_selon(&e, &detourne, base);
        assert!(x.is_empty(), "{x:?}");
    }

    /// Lot ES-2 : le lien avec le paquet, sur le vrai gestionnaire de paquets (lecture seule) : un programme du système
    /// intact s'explique par son paquet ; un fichier d'aucun paquet, jamais.
    #[cfg(target_os = "linux")]
    #[test]
    fn lien_avec_le_paquet_sur_ce_systeme() {
        let d = crate::essais::Jetable::nouveau("integrite-paquet");
        let a_moi = d.join("x.rules");
        std::fs::write(&a_moi, "# rien\n").unwrap();
        let ls = ["/usr/bin/ls", "/bin/ls"]
            .map(PathBuf::from)
            .into_iter()
            .find(|p| p.is_file());
        let mut actuel = Etat::new();
        let mut chemins = vec![a_moi.display().to_string()];
        chemins.extend(ls.iter().map(|l| l.display().to_string()));
        for f in &chemins {
            actuel.insert(f.clone(), empreinte(Path::new(f)).unwrap());
        }
        let e = Ecarts {
            modifies: chemins.clone(),
            ..Ecarts::default()
        };
        let x = expliquer(&e, &actuel);
        assert!(!x.contains_key(&chemins[0]), "{x:?}");
        let Some(gestion) = crate::machine::linux::Paquets::detecter() else {
            return crate::essais::saute("aucun gestionnaire de paquets reconnu ici");
        };
        let Some(ls) = ls else {
            return crate::essais::saute("pas de ls ici");
        };
        let Some(paquet) = gestion.proprietaire(&ls) else {
            return crate::essais::saute("ls n'est à aucun paquet ici");
        };
        if gestion.modifies(&paquet, std::slice::from_ref(&ls)) != [Some(false)] {
            return crate::essais::saute("ls ne se vérifie pas contre son paquet ici");
        }
        if !matches!(
            gestion,
            crate::machine::linux::Paquets::Pacman | crate::machine::linux::Paquets::Apt
        ) {
            return crate::essais::saute("rpm : aucune explication par le paquet (raccourci dit)");
        }
        assert_eq!(
            x.get(&ls.display().to_string()),
            Some(&Explication::Paquet(paquet)),
            "{x:?}"
        );
    }

    #[test]
    fn empreinte_lisible() {
        let f = crate::essais::temporaire().join(format!("vanguard-integrite-{}", std::process::id()));
        std::fs::write(&f, b"abc").unwrap();
        let h = empreinte(&f).unwrap();
        // BLAKE3 de « abc ».
        assert_eq!(h, "b3:6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
        let _ = std::fs::remove_file(&f);
    }

    fn constat_releve(reference: Reference, lire: impl FnOnce() -> Lecture) -> Constat {
        constats_lus(reference, lire, sans_explication, tout_refuse).remove(0)
    }

    fn message_dans(dossier: &Path, reference: &Etat, lecture: Lecture) -> Option<String> {
        signaler_dans(dossier, reference, lecture).map(|(_, texte)| texte)
    }

    #[test]
    fn changement_de_forme_compare_et_notifie() {
        for forme in ["lien:/dev/null", "special:tube"] {
            for (avant, apres) in [("b3:aa", forme), (forme, "b3:aa")] {
                let reference: Etat = [("service".into(), avant.into())].into();
                let actuel: Etat = [("service".into(), apres.into())].into();
                let e = comparer(&reference, &actuel);
                assert_eq!(e.modifies, ["service"], "{avant} → {apres}");
                assert!(e.pertes.is_empty() && e.retours.is_empty() && reserves(&e, &[]).is_empty());
                let (nouveaux, tous) = a_notifier(&e, &actuel, &[], &BTreeMap::new());
                assert_eq!(tous, actuel);
                let (titre, texte) = a_dire_selon(nouveaux, &e, &tous).unwrap();
                assert_eq!(
                    titre,
                    tr!(
                        "Vanguard : fichiers critiques modifiés",
                        "Vanguard: critical files changed"
                    )
                );
                assert_eq!(texte, "service");
                assert_eq!(
                    en_direct(Some(avant), Some(apres), false, false),
                    EnDirect::Notifier(tr!("modifié", "modified"))
                );
                assert!(peut_enregistrer(&Reference::Valable(reference), &(actuel, vec![])));
            }
        }
    }

    #[test]
    fn lecture_perdue_et_retour_selon_la_cible() {
        let contenu: Etat = [("service".into(), "b3:aa".into())].into();
        for h in ["meta:12:1", "meta:lien:/cible"] {
            let meta: Etat = [("service".into(), h.into())].into();
            let perte = comparer(&contenu, &meta);
            assert_eq!(perte.pertes, ["service"]);
            assert_eq!(perte.modifies, Vec::<String>::new());
            assert_eq!(en_direct(Some("b3:aa"), Some(h), false, false), EnDirect::NonComparable);
            let retour = comparer(&meta, &contenu);
            let direct = en_direct(Some(h), Some("b3:aa"), false, false);
            if h == "meta:12:1" {
                assert_eq!(retour.retours, ["service"]);
                assert!(retour.vide());
                assert_eq!(direct, EnDirect::NonComparable);
            } else {
                assert_eq!(retour.modifies, ["service"]);
                assert_eq!(retour.retours, Vec::<String>::new());
                assert_eq!(direct, EnDirect::Notifier(tr!("modifié", "modified")));
            }
            assert!(!peut_enregistrer(&Reference::Valable(contenu.clone()), &(meta, vec![])));
        }
        assert_eq!(
            en_direct(Some("meta:lien:/a"), Some("meta:lien:/b"), false, false),
            EnDirect::Notifier(tr!("modifié", "modified"))
        );
    }

    #[test]
    fn lecture_partielle_et_changement_sensible() {
        let reference: Etat = [
            (CLE_CIBLES.into(), "/etc/sudoers\nD\nD2".into()),
            ("/etc/sudoers".into(), "b3:a".into()),
            ("D/absent".into(), "b3:b".into()),
            ("D2/retire".into(), "b3:c".into()),
        ]
        .into();
        let lecture: Lecture = ([("/etc/sudoers".into(), "b3:z".into())].into(), vec!["D".into()]);
        let e = comparer_lecture(&reference, &lecture.0, &lecture.1);
        assert_eq!(e.pertes, ["D"]);
        assert_eq!(e.supprimes, ["D2/retire"]);
        assert_eq!(e.modifies, ["/etc/sudoers"]);
        assert_eq!(e.compares, 1);
        let c = constat_releve(Reference::Valable(reference), || lecture);
        let niveau = if cfg!(target_os = "linux") {
            Niveau::Eleve
        } else {
            Niveau::Moyen
        };
        assert_eq!((c.probleme, c.verifie), (Some(niveau), true));
        assert!(c.message.contains("/etc/sudoers"));
    }

    #[test]
    fn contenu_devenu_illisible_alerte_sans_pretendre_le_comparer() {
        let avant = [("service".into(), "b3:aa".into())].into();
        let apres = [("service".into(), "meta:12:1".into())].into();
        let c = constat_releve(Reference::Valable(avant), || (apres, vec![]));
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        assert!(
            c.message.contains("service") && c.message.contains("illisible"),
            "{}",
            c.message
        );
        assert!(!c.message.contains("identiques"));
    }

    #[test]
    fn perte_de_lecture_d_un_chemin_suivi() {
        let avant: Etat = [
            ("D/a".into(), "b3:aa".into()),
            ("D/b".into(), "meta:1:1".into()),
            ("D2/c".into(), "b3:cc".into()),
        ]
        .into();
        let actuel: Etat = [("D2/c".into(), "b3:cc".into())].into();
        let trous = vec!["D".into(), "inconnu".into()];
        let e = comparer_lecture(&avant, &actuel, &trous);
        assert_eq!(e.pertes, ["D"]);
        assert_eq!(e.compares, 1);
        assert_eq!(e.supprimes, Vec::<String>::new());
        assert_eq!(reserves(&e, &trous).len(), 2, "aucun changement de méthode");
        let c = constat_releve(Reference::Valable(avant.clone()), || (actuel, trous));
        assert_eq!(c.probleme, Some(Niveau::Moyen));
        let e = comparer_lecture(&avant, &avant, &["D/ab".into(), "D2/c/suite".into()]);
        assert!(e.vide());
        let autre: Etat = [("D2/c".into(), "b3:cc".into())].into();
        assert!(comparer_lecture(&autre, &autre, &["D".into()]).vide());
    }

    #[cfg(unix)]
    #[test]
    fn perte_de_lecture_d_un_lien_casse() {
        let racine = crate::essais::Jetable::nouveau("integrite-lien");
        let dossier = racine.join("d");
        std::fs::create_dir(&dossier).unwrap();
        let cible = racine.join("cible");
        std::fs::write(&cible, b"avant").unwrap();
        let lien = dossier.join("lien");
        std::os::unix::fs::symlink(&cible, &lien).unwrap();
        let cibles = [dossier];
        let (avant, erreurs) = relever(&cibles);
        assert!(erreurs.is_empty() && avant.len() == 1);
        std::fs::remove_file(&cible).unwrap();
        let (apres, trous) = relever(&cibles);
        assert_eq!(trous, Vec::<String>::new());
        let nom = lien.display().to_string();
        assert_eq!(apres[&nom], format!("lien:{}", cible.display()));
        let e = comparer_lecture(&avant, &apres, &trous);
        assert_eq!(e.pertes, trous);
        assert_eq!(e.modifies, [nom.as_str()]);
        assert_eq!(e.supprimes, Vec::<String>::new());
        let reference = Reference::Valable(avant);
        let lecture = (apres, trous);
        assert!(peut_enregistrer(&Reference::Absente, &lecture));
        assert!(peut_enregistrer(&reference, &lecture));

        // En boucle, la cible ne peut pas être examinée. Cette fois, la lecture est perdue.
        std::os::unix::fs::symlink(&lien, &cible).unwrap();
        let lecture = relever(&cibles);
        assert_eq!(lecture.0[&nom], format!("meta:lien:{}", cible.display()));
        assert!(!peut_enregistrer(&reference, &lecture));
        assert!(!partie_non_lue(&lecture.0, &[]).est_vide());
    }

    #[test]
    fn les_pertes_precedent_les_autres_changements() {
        let suivi = crate::essais::Jetable::nouveau("integrite-priorites");
        let avant: Etat = [("z-service".into(), "b3:ff".into()), ("y/cle".into(), "b3:cc".into())].into();
        let actuel: Etat = ["a", "b", "c", "z-service"]
            .into_iter()
            .map(|nom| {
                (
                    nom.to_string(),
                    if nom == "z-service" { "meta:12:1" } else { "b3:aa" }.into(),
                )
            })
            .collect();
        let passe = || message_dans(&suivi, &avant, (actuel.clone(), vec!["y".into(), "x-nouveau".into()]));
        let message = passe().expect("nouveaux écarts");
        assert!(
            message.starts_with("y (") && message.contains("z-service (") && message.contains("x-nouveau ("),
            "{message}"
        );
        assert_eq!(passe(), None);
    }

    #[test]
    fn suivi_de_chaque_transition_et_chaque_lecture_refusee() {
        let suivi = crate::essais::Jetable::nouveau("integrite-suivi");
        let avant: Etat = [("service".into(), "b3:aa".into())].into();
        let meta: Etat = [("service".into(), "meta:12:1".into())].into();
        let passe = |etat: &Etat, trous: &[&str]| {
            message_dans(
                &suivi,
                &avant,
                (etat.clone(), trous.iter().map(|p| (*p).to_string()).collect()),
            )
        };
        let ancienne = [(String::from("service"), None)].into();
        let e = comparer_lecture(&avant, &meta, &[]);
        assert_eq!(a_notifier(&e, &meta, &[], &ancienne).0, ["service"]);
        assert!(passe(&meta, &[]).expect("perte de lecture").contains("service"));
        assert_eq!(passe(&meta, &[]), None);
        assert!(passe(&meta, &["dossier"]).unwrap().contains("dossier"));
        assert_eq!(passe(&meta, &["dossier"]), None);
        let autre = passe(&meta, &["dossier", "deux"]).unwrap();
        assert!(autre.contains("deux") && !autre.contains("dossier") && !autre.contains("service"));
        // Un chemin illisible, sa suppression et sa réapparition sont des états différents.
        assert!(passe(&Etat::new(), &["service"]).is_some());
        assert_eq!(passe(&Etat::new(), &["service"]), None);
        assert!(passe(&Etat::new(), &[]).is_some());
        assert_eq!(passe(&Etat::new(), &[]), None);
        assert_eq!(passe(&avant, &[]), None);
        assert!(passe(&meta, &[]).is_some());
        // Même l'autre sens du changement de méthode est signalé, sans alerte de perte au bilan.
        assert!(message_dans(&suivi, &meta, (avant.clone(), vec![])).is_some());
        assert_eq!(message_dans(&suivi, &meta, (avant.clone(), vec![])), None);
        // Même état, même JSON après décodage, mais le sceau n'est plus valable.
        let fichier = suivi.join(crate::sceau::INTEGRITE_SIGNALE);
        let mut octets = std::fs::read(&fichier).unwrap();
        octets.push(b' ');
        std::fs::write(&fichier, octets).unwrap();
        assert!(message_dans(&suivi, &meta, (avant, vec![])).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn suivi_des_acces_perdus() {
        use std::os::unix::fs::PermissionsExt;
        let suivi = crate::essais::Jetable::nouveau("integrite-suivi-acces");
        let racine = crate::essais::Jetable::nouveau("integrite-cibles");
        let dossier = racine.join("services");
        std::fs::create_dir(&dossier).unwrap();
        let fichier = dossier.join("exemple.service");
        std::fs::write(&fichier, b"avant").unwrap();
        let cibles = [dossier.clone()];
        let (avant, erreurs) = relever(&cibles);
        assert!(erreurs.is_empty() && avant.len() == 1);
        let passe = || message_dans(&suivi, &avant, relever(&cibles));
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o300)).unwrap();
        if std::fs::read_dir(&dossier).is_ok() {
            return crate::essais::saute("le compte peut lire un dossier sans droit de lecture");
        }
        assert_eq!(relever(&cibles).1, [dossier.display().to_string()]);
        let c = constat_releve(Reference::Valable(avant.clone()), || relever(&cibles));
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        let message = passe().expect("perte de lecture du dossier");
        assert!(
            message.contains("services") && !message.contains("exemple.service"),
            "{message}"
        );
        assert_eq!(passe(), None);
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(passe(), None);
        std::fs::set_permissions(&fichier, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&fichier).is_ok() {
            return crate::essais::saute("le compte peut lire un fichier sans droit de lecture");
        }
        assert!(relever(&cibles).0.values().any(|h| h.starts_with("meta:")));
        assert!(passe().expect("perte du contenu").contains("exemple.service"));
        assert_eq!(passe(), None);
    }

    #[test]
    fn bilan_sans_reference() {
        let c = constat_releve(Reference::Absente, || panic!("aucune lecture"));
        assert!(!c.verifie);
    }

    #[test]
    fn bilan_sans_contenu() {
        let e: Etat = [("a".into(), "meta:1:2".into())].into();
        let c = constat_releve(Reference::Valable(e.clone()), || (e, vec![]));
        assert!(!c.verifie);
        assert!(!c.message.contains("identiques"));
    }

    #[test]
    fn dossier_ferme_sans_entree_de_reference() {
        let etat: Etat = [("D2/service".into(), "b3:aa".into())].into();
        let reference = avec_les_cibles(&etat, &[PathBuf::from("D"), PathBuf::from("D2")]);
        let lecture = (etat, vec!["D".to_string()]);
        for (accepter, r) in [
            (false, Reference::Absente),
            (true, Reference::Valable(reference.clone())),
            (true, Reference::Adoptee(reference)),
            (true, Reference::Douteuse("abîmée".into(), false)),
        ] {
            assert!(!peut_enregistrer(&r, &Lecture::default()));
            let mut ecrit = false;
            let mut dit = false;
            verifier_releve(
                accepter,
                lecture.clone(),
                r,
                |lu| {
                    assert_eq!(lu, &lecture.0);
                    ecrit = true;
                    true
                },
                |non_lus, limine| {
                    assert!(!limine);
                    assert!(
                        non_lus
                            .droits
                            .iter()
                            .chain(&non_lus.autres)
                            .any(|d| d.starts_with("D ("))
                    );
                    dit = true;
                },
            );
            assert!(ecrit && dit);
        }
        verifier_releve(
            false,
            lecture,
            Reference::Douteuse("abîmée".into(), false),
            |_| panic!("aucun accord"),
            dire_le_non_lu,
        );
    }

    #[test]
    fn limine_reste_un_avis_sans_notification_de_fichier() {
        let avant: Etat = [("service".into(), "b3:aa".into())].into();
        let avis = vec![LIMINE_INTROUVABLE.to_string()];
        let e = comparer_lecture(&avant, &avant, &avis);
        assert!(e.vide() && reserves(&e, &avis).is_empty());
        let (nouveaux, tous) = a_notifier(&e, &avant, &avis, &BTreeMap::new());
        assert!(nouveaux.is_empty() && tous.is_empty());
        let mut ecrit = false;
        let mut dit = false;
        verifier_releve(
            true,
            (avant.clone(), avis),
            Reference::Valable(avant),
            |_| {
                ecrit = true;
                true
            },
            |non_lus, limine| {
                assert!(non_lus.est_vide());
                dit = limine;
            },
        );
        assert!(ecrit && dit);
    }

    #[test]
    fn erreur_apres_une_entree_conserve_la_reference() {
        let dossier = crate::essais::Jetable::nouveau("integrite-partielle");
        let p = dossier.join("a");
        let q = dossier.join("b");
        std::fs::write(&p, b"abc").unwrap();
        std::fs::write(&q, b"abc").unwrap();
        let (avant, erreurs) = relever(&[dossier.to_path_buf()]);
        assert_eq!(erreurs, Vec::<String>::new());
        assert_eq!(avant.len(), 2);
        std::fs::write(&p, b"def").unwrap();
        let mut lecture = Lecture::default();
        relever_dossier(
            &dossier,
            [Ok(p.clone()), Err(std::io::ErrorKind::PermissionDenied.into())].into_iter(),
            &mut lecture,
        );
        let e = comparer_lecture(&avant, &lecture.0, &lecture.1);
        assert_eq!(e.modifies, [p.display().to_string()]);
        assert_eq!(e.pertes, [dossier.display().to_string()]);
        assert_eq!(e.supprimes, Vec::<String>::new());
        assert!(!peut_enregistrer(&Reference::Valable(avant.clone()), &lecture));
        assert!(peut_enregistrer(&Reference::Absente, &lecture));
        verifier_releve(
            true,
            lecture.clone(),
            Reference::Valable(avant.clone()),
            |_| panic!("ne rien remplacer"),
            dire_le_non_lu,
        );
        let mut creee = false;
        verifier_releve(
            false,
            lecture.clone(),
            Reference::Absente,
            |lu| {
                assert_eq!(lu, &lecture.0);
                creee = true;
                true
            },
            dire_le_non_lu,
        );
        assert!(creee);
        let c = constat_releve(Reference::Valable(avant), || lecture);
        assert_eq!(c.probleme, Some(Niveau::Moyen));
        assert!(c.message.contains("incomplète"));
    }

    #[test]
    fn empreinte_connue_conservee() {
        let avant: Etat = [("a".into(), "b3:aa".into())].into();
        let meta: Etat = [("a".into(), "meta:1:1".into())].into();
        let reference = Reference::Valable(avant.clone());
        assert!(!peut_enregistrer(&reference, &(meta.clone(), vec![])));
        assert!(!peut_enregistrer(&reference, &Lecture::default()));
        assert!(peut_enregistrer(&reference, &(avant, vec![])));
        assert!(peut_enregistrer(&Reference::Absente, &(meta.clone(), vec![])));
        let mut appel = false;
        verifier_releve(
            false,
            (meta, vec![]),
            Reference::Absente,
            |_| {
                appel = true;
                true
            },
            dire_le_non_lu,
        );
        assert!(appel);
    }

    #[test]
    fn abonnements_et_interruption() {
        let verifier = || {
            assert!(annonce_suivi(0, 0, 3).contains('✖'));
            assert!(annonce_suivi(0, 2, 3).contains('✖'));
            assert!(annonce_suivi(1, 2, 3).contains('✖'));
            assert!(annonce_suivi(2, 2, 3).contains('●'));
        };
        verifier();
        crate::langue::en_anglais(verifier);
        let e = notify::Event::new(notify::EventKind::Any);
        assert!(evenement_fiable(Ok(e.clone())).is_some());
        assert!(evenement_fiable(Ok(e.set_flag(notify::event::Flag::Rescan))).is_none());
        assert!(evenement_fiable(Err(notify::Error::generic("essai"))).is_none());
    }
}
