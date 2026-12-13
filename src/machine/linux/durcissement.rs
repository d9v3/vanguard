//! Durcissement : réglages de sécurité du noyau (sysctl) et module de sécurité (AppArmor, SELinux).

use super::*;

/// Réglages du noyau posés par Vanguard, gardés au redémarrage.
pub(crate) const SYSCTL_VANGUARD: &str = "/etc/sysctl.d/99-vanguard.conf";

/// Réglages de durcissement du noyau (lisibles sans droits) : (réglage, valeur sûre minimale, rôle en français
/// et en anglais ; une constante ne peut pas choisir la langue, `reglages_faibles` le fait).
pub(super) const DURCISSEMENT: &[(&str, i64, (&str, &str))] = &[
    (
        "kernel/randomize_va_space",
        2,
        ("adresses mémoire aléatoires (ASLR)", "random memory addresses (ASLR)"),
    ),
    (
        "kernel/kptr_restrict",
        1,
        ("adresses du noyau cachées", "hidden kernel addresses"),
    ),
    (
        "kernel/dmesg_restrict",
        1,
        ("journal du noyau réservé à root", "kernel log reserved for root"),
    ),
    (
        "kernel/yama/ptrace_scope",
        1,
        (
            "un programme ne peut pas espionner les autres",
            "a program cannot spy on the others",
        ),
    ),
    (
        "fs/protected_symlinks",
        1,
        (
            "protection des liens symboliques dans /tmp",
            "symbolic link protection in /tmp",
        ),
    ),
    (
        "fs/protected_hardlinks",
        1,
        ("protection des liens physiques", "hard link protection"),
    ),
    (
        "net/ipv4/tcp_syncookies",
        1,
        ("résistance aux inondations SYN", "SYN flood resistance"),
    ),
    (
        "fs/protected_fifos",
        1,
        ("protection des tubes nommés dans /tmp", "named pipe protection in /tmp"),
    ),
    (
        "fs/protected_regular",
        1,
        (
            "protection des fichiers ordinaires dans /tmp",
            "regular file protection in /tmp",
        ),
    ),
    (
        "kernel/perf_event_paranoid",
        2,
        (
            "les compteurs du processeur ne servent pas à espionner les autres programmes",
            "processor counters cannot be used to spy on other programs",
        ),
    ),
];

/// Quand la valeur lue d'un réglage de `INTERDITS` est risquée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Risque {
    /// Cette valeur exacte : les autres en sont d'autres réglages (suid_dumpable à 2 ; ldisc_autoload n'admet que 0
    /// et 1).
    Exacte(i64),
    /// Toute valeur non nulle : le noyau lit ce réglage en booléen (IN_DEV_ANDCONF, IN_DEV_ORCONF de
    /// include/linux/inetdevice.h) et en accepte tout entier ; 2 ou -1 y valent 1.
    NonNul,
    /// Toute valeur à ce seuil ou en dessous : rp_filter, dont le noyau prend le plus grand de `all` et de l'interface
    /// (IN_DEV_RPFILTER) ; il garde un négatif tel quel (noyau 7.3 :
    /// `unshare -rn sh -c 'echo -1 > /proc/sys/net/ipv4/conf/default/rp_filter; cat /proc/sys/net/ipv4/conf/default/rp_filter'` rend -1), qui ne filtre rien.
    AuPlus(i64),
    /// Un masque de bits (kernel.sysrq, Documentation/admin-guide/sysrq.rst : 1 permet toutes les fonctions, au-delà
    /// chaque bit en permet une ; le noyau teste `sysrq_enabled == 1 || (sysrq_enabled & masque)`) : risqué si la
    /// valeur vaut 1 ou lève un bit hors de ce masque sûr (176 : sync, remontage en lecture seule, redémarrage) ; un
    /// négatif lève tous les bits.
    HorsMasque(i64),
}

impl Risque {
    /// La valeur lue `v` est-elle risquée ?
    pub(super) fn risquee(self, v: i64) -> bool {
        match self {
            Risque::Exacte(r) => v == r,
            Risque::NonNul => v != 0,
            Risque::AuPlus(r) => v <= r,
            Risque::HorsMasque(sur) => v == 1 || v & !sur != 0,
        }
    }
}

/// Réglages dont une valeur précise est risquée, sans que « plus haut » veuille dire « plus sûr » : (réglage, valeur
/// risquée, valeur sûre écrite à sa place, rôle).
///
/// Réseau IPv4 : une interface prend la valeur de `default` tant que personne ne l'a réglée elle-même, y compris
/// quand `default` change après sa création (carte réseau montée avant que les réglages ne soient lus au
/// démarrage). Hors routage, une redirection est acceptée si `all` ou l'interface le permet : il faut les deux à 0.
/// Le filtre des adresses d'origine prend le plus fort de `all` et de l'interface : `default` à 2 (souple, ce que
/// systemd pose) suffit, et `all` à 2 relâcherait une interface réglée exprès en strict (1).
/// Le routage par la source n'est accepté que si `all` ET l'interface le permettent (ip-sysctl.rst) : `all` à 0
/// suffirait, `default` l'est aussi pour qu'un `all` remis à 1 plus tard ne rouvre pas les interfaces à venir.
/// `dev.tty.ldisc_autoload` à 0 : seul un programme qui a le droit de charger des modules (CAP_SYS_MODULE) fait encore
/// charger une discipline de ligne de terminal absente (drivers/tty/tty_ldisc.c), une porte connue des failles.
pub(super) const INTERDITS: &[(&str, Risque, i64, (&str, &str))] = &[
    (
        "fs/suid_dumpable",
        Risque::Exacte(1),
        0,
        (
            "un programme root qui plante ne laisse pas sa mémoire lisible par tous",
            "a crashing root program does not leave its memory readable by all",
        ),
    ),
    (
        "kernel/sysrq",
        Risque::HorsMasque(176),
        176,
        (
            "les touches magiques du noyau ne tuent ni ne vident la mémoire",
            "the kernel's magic keys neither kill programs nor dump memory",
        ),
    ),
    (
        "dev/tty/ldisc_autoload",
        Risque::Exacte(1),
        0,
        (
            "un programme ne fait pas charger au noyau de vieux modules de terminal ; rare : un outil de ligne série lancé sans root doit avoir son module déjà chargé",
            "a program cannot make the kernel load old terminal modules; rare: a serial line tool run without root needs its module already loaded",
        ),
    ),
    (
        "net/ipv4/conf/all/accept_redirects",
        Risque::NonNul,
        0,
        (
            "le réseau ne peut pas détourner le trafic par des redirections ICMP",
            "the network cannot divert traffic with ICMP redirects",
        ),
    ),
    (
        "net/ipv4/conf/default/accept_redirects",
        Risque::NonNul,
        0,
        (
            "les interfaces réseau sans réglage propre (et celles à venir) suivent les redirections ICMP",
            "network interfaces with no setting of their own (and those to come) follow ICMP redirects",
        ),
    ),
    (
        "net/ipv6/conf/default/accept_redirects",
        Risque::NonNul,
        0,
        (
            "pareil en IPv6 pour les interfaces à venir",
            "the same in IPv6 for interfaces to come",
        ),
    ),
    (
        "net/ipv4/conf/all/accept_source_route",
        Risque::NonNul,
        0,
        (
            "un paquet ne choisit pas lui-même son chemin à travers l'ordinateur (routage par la source)",
            "a packet cannot choose its own path through the computer (source routing)",
        ),
    ),
    (
        "net/ipv4/conf/default/accept_source_route",
        Risque::NonNul,
        0,
        (
            "valeur reprise par les interfaces sans réglage propre ; sans effet tant que all reste à 0",
            "value taken by interfaces with no setting of their own; no effect as long as all stays at 0",
        ),
    ),
    (
        "net/ipv4/conf/default/rp_filter",
        Risque::AuPlus(0),
        2,
        (
            "les paquets à l'adresse d'origine impossible sont écartés",
            "packets with an impossible source address are dropped",
        ),
    ),
];

/// IPv6 : chaque interface décide seule des redirections (ni `all` ni `default` ne comptent pour elle une fois créée),
/// et `default` ne change pas les interfaces déjà là. D'où un motif pour toutes (`*`) : systemd l'applique au
/// démarrage puis à chaque interface qui arrive ; procps l'applique depuis la 4.0, et la 3.3 (Ubuntu 22.04, Debian 11)
/// le saute sans erreur avec --system. Tout de suite, une boucle sur /proc le fait partout.
pub(super) const REDIRECTIONS_IPV6: &str = "net/ipv6/conf/*/accept_redirects";

/// Une interface IPv6 qui accepte les redirections (toute valeur non nulle : `Risque::NonNul`), parmi (nom,
/// valeur) ; `all`, `default` et la boucle locale à part. La première valeur ainsi lue, pour la dire.
pub(super) fn redirections_ipv6(interfaces: &[(String, i64)]) -> Option<i64> {
    interfaces
        .iter()
        .find(|(nom, v)| Risque::NonNul.risquee(*v) && !matches!(nom.as_str(), "all" | "default" | "lo"))
        .map(|(_, v)| *v)
}

/// Les interfaces IPv4 réglées pour suivre les redirections ICMP (toute valeur non nulle : `Risque::NonNul`), avec
/// leur valeur, parmi (nom, valeur) ; `all`, `default` et la boucle locale à part (lus clé par clé). Hors routage, le
/// noyau les suit si `all` OU l'interface le permet : `all` et `default` à 0 ne la ferment pas.
pub(super) fn redirections_ipv4(interfaces: &[(String, i64)]) -> Vec<(String, i64)> {
    interfaces
        .iter()
        .filter(|(nom, v)| Risque::NonNul.risquee(*v) && !matches!(nom.as_str(), "all" | "default" | "lo"))
        .cloned()
        .collect()
}

/// Ce que la lecture d'un réglage du noyau a donné : sa valeur, son absence de ce noyau (rien à y régler : IPv6 coupé
/// au démarrage, noyau sans Yama), ou rien de sûr (illisible, non numérique), jamais compté sain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Lu {
    Valeur(i64),
    Absent,
    Illisible,
}

impl Lu {
    fn valeur(self) -> Option<i64> {
        match self {
            Lu::Valeur(v) => Some(v),
            Lu::Absent | Lu::Illisible => None,
        }
    }
}

/// Un réglage de /proc/sys (`racine`), lu. Un « introuvable » ne vaut « absent de ce noyau » que si la famille de la
/// clé se lit (`famille_lue`) : sans elle, rien n'est prouvé absent, le réglage est illisible.
fn lire_proc(racine: &Path, chemin: impl AsRef<Path>) -> Lu {
    let chemin = racine.join(chemin);
    match crate::socle::lire_texte(&chemin) {
        Ok(t) => t.trim().parse().map_or(Lu::Illisible, Lu::Valeur),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && famille_lue(racine, &chemin) => Lu::Absent,
        Err(_) => Lu::Illisible,
    }
}

/// Le dossier de /proc/sys (`racine`) qui doit se lister, non vide, pour qu'une clé introuvable soit absente de ce
/// noyau, avec le témoin (`proc_sys_lu`) : net/ipv4 pour une clé IPv4 ; net pour une clé IPv6 (le noyau retire
/// net/ipv6 entier quand IPv6 est coupé au démarrage : l'exiger rendrait ce réglage voulu « non vérifié » à
/// jamais) ; sinon le premier dossier (kernel pour Yama, fs, dev). Un /proc/sys/net caché seul (un tmpfs vide posé
/// dessus) ne fait plus passer le réseau pour absent. De plus, le dossier le plus proche de la clé qui existe doit
/// être son parent direct ou cette famille, et se lister, non vide (`plus_proche_non_vide`) : net/ipv6 ou kernel/yama
/// vides (un masque posé dessus) ne prouvent rien, ni net/ipv6 présent sans conf (le noyau le montre toujours avec
/// IPv6) ; net/ipv6 retiré (ipv6.disable=1) remonte à net, la famille, qui se lit : absent, rien à régler.
/// raccourci : un faux /proc/sys fabriqué (témoin, famille et parent direct non vides, sans la clé) fait encore dire
/// une clé absente de ce noyau ; il faut pour cela poser un bac à sable autour de Vanguard (même principal) ; à
/// améliorer si un cas réel le demande.
fn famille_lue(racine: &Path, chemin: &Path) -> bool {
    let relatif = chemin.strip_prefix(racine).unwrap_or(chemin);
    let mut parties = relatif.components().map(std::path::Component::as_os_str);
    let famille = match (parties.next(), parties.next()) {
        (Some(net), Some(ipv4)) if net == "net" && ipv4 == "ipv4" => racine.join("net/ipv4"),
        (Some(premier), Some(_)) => racine.join(premier),
        _ => return false,
    };
    proc_sys_lu(racine) && non_vide(&famille) && plus_proche_non_vide(racine, chemin, &famille)
}

/// Le dossier se liste et n'est pas vide.
fn non_vide(dossier: &Path) -> bool {
    std::fs::read_dir(dossier).is_ok_and(|mut e| e.next().is_some())
}

/// Le dossier le plus proche de `chemin` qui existe, en remontant jusqu'à `racine`, est son parent direct ou
/// `famille`, se liste et n'est pas vide. Un dossier intermédiaire présent sans son enfant (net/ipv6 sans conf) ne
/// prouve rien ; un dossier qui ne s'examine pas (autre erreur qu'« introuvable ») arrête la remontée.
fn plus_proche_non_vide(racine: &Path, chemin: &Path, famille: &Path) -> bool {
    let parent = chemin.parent();
    let mut dossier = parent;
    while let Some(d) = dossier.filter(|d| d.starts_with(racine)) {
        match std::fs::metadata(d) {
            Ok(_) => return (Some(d) == parent || d == famille) && non_vide(d),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => dossier = d.parent(),
            Err(_) => return false,
        }
    }
    false
}

/// /proc/sys se lit sous `racine` : son témoin, `kernel/ostype`, est dans tout noyau Linux. Sans lui (bac à sable
/// ou unité sans /proc, conteneur qui le cache), une clé introuvable ne dit rien du noyau.
fn proc_sys_lu(racine: &Path) -> bool {
    crate::socle::lire_texte(racine.join("kernel/ostype")).is_ok()
}

/// Où le noyau montre ses réglages.
const PROC_SYS: &str = "/proc/sys";

/// Le constat d'une règle du noyau quand /proc/sys ne se lit pas : non vérifié, jamais « absent de ce noyau ».
fn proc_sys_illisible() -> Constat {
    crate::machine::impossible_par(
        "Noyau durci",
        crate::modele::Raison::Illisible(PROC_SYS.to_string()),
        tr!(
            "Réglages du noyau non vérifiés : /proc/sys illisible (par exemple caché par un bac à sable ou un conteneur).",
            "Kernel settings not checked: /proc/sys unreadable (for example hidden by a sandbox or a container)."
        ),
    )
}

/// Les interfaces réseau d'une famille (« ipv4 », « ipv6 ») et leur `accept_redirects` : celles lues, et le nom de ce
/// qui n'a pas pu l'être, jamais compté sain. Sans leur dossier (IPv6 coupé au démarrage), aucune, si leur famille se
/// lit (`famille_lue`) ; une interface partie entre-temps, rien.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Interfaces {
    pub(super) lues: Vec<(String, i64)>,
    pub(super) non_lues: Vec<String>,
    /// En IPv4, le `forwarding` propre de chaque interface à `accept_redirects` non nul : le noyau juge par lui
    /// (IN_DEV_RX_REDIRECTS), pas par `ip_forward`.
    pub(super) forwarding: Vec<(String, Lu)>,
}

/// Les interfaces d'une famille sous `racine` (/proc/sys) : à part pour l'essayer sans /proc.
fn interfaces_dans(racine: &Path, famille: &str) -> Interfaces {
    let toutes = format!("net.{famille}.conf.*.accept_redirects");
    let mut r = Interfaces::default();
    let conf = racine.join("net").join(famille).join("conf");
    let entrees = match std::fs::read_dir(&conf) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && famille_lue(racine, &conf) => return r,
        Err(_) => {
            r.non_lues.push(toutes);
            return r;
        }
    };
    for e in entrees {
        let Ok(e) = e else {
            if !r.non_lues.contains(&toutes) {
                r.non_lues.push(toutes.clone());
            }
            continue;
        };
        let nom = e.file_name().to_string_lossy().into_owned();
        match lire_proc(racine, e.path().join("accept_redirects")) {
            Lu::Valeur(v) => {
                if famille == "ipv4" && Risque::NonNul.risquee(v) {
                    r.forwarding
                        .push((nom.clone(), lire_proc(racine, e.path().join("forwarding"))));
                }
                r.lues.push((nom, v));
            }
            Lu::Absent => {}
            Lu::Illisible => r.non_lues.push(format!(
                "net.{famille}.conf.{}.accept_redirects",
                crate::ui::affichable(&nom)
            )),
        }
    }
    r
}

/// Une clé (« kernel/kptr_restrict ») que la correction du noyau durci peut changer : une note qui en désigne une
/// autre ne se remet pas.
pub(crate) fn cle_durcie(cle: &str) -> bool {
    DURCISSEMENT.iter().any(|(c, _, _)| *c == cle) || INTERDITS.iter().any(|(c, _, _, _)| *c == cle)
}

/// Une ligne que la correction du noyau écrit dans son fichier : une clé du durcissement à sa valeur sûre, ou les
/// redirections IPv6 coupées. Une note qui remettrait autre chose dans ce fichier lu en root au démarrage
/// (« ptrace_scope = 0 ») ne vient pas de Vanguard : elle affaiblirait le noyau au lieu de le remettre.
pub(crate) fn valeur_durcie(cle: &str, v: i64) -> bool {
    if let Some((_, min, _)) = DURCISSEMENT.iter().find(|(c, _, _)| *c == cle) {
        return v >= *min;
    }
    if let Some((_, _, sure, _)) = INTERDITS.iter().find(|(c, _, _, _)| *c == cle) {
        return v == *sure;
    }
    let ipv6 = cle == REDIRECTIONS_IPV6
        || cle
            .strip_prefix("net/ipv6/conf/")
            .and_then(|r| r.strip_suffix("/accept_redirects"))
            .is_some_and(|i| !i.is_empty() && !i.contains('/'));
    ipv6 && v == 0
}

/// La valeur exacte que la correction du noyau écrit pour `cle` (`commandes_noyau`) : la valeur sûre du durcissement,
/// celle d'un réglage interdit, 0 pour les redirections IPv6. Plus stricte que `valeur_durcie` (qui admet plus fort
/// pour une note) : l'intégrité n'explique par Vanguard que ce qu'il écrit lui-même.
pub(crate) fn valeur_ecrite(cle: &str, v: i64) -> bool {
    match DURCISSEMENT.iter().find(|(c, _, _)| *c == cle) {
        Some((_, sure, _)) => v == *sure,
        None => valeur_durcie(cle, v),
    }
}

/// Réglages trop faibles parmi les valeurs lues : (chemin, valeur lue, valeur sûre, rôle).
pub(super) fn reglages_faibles(lire: impl Fn(&str) -> Option<i64>) -> Vec<(&'static str, i64, i64, &'static str)> {
    let langue = |(fr, en): (&'static str, &'static str)| if crate::langue::anglais() { en } else { fr };
    let trop_bas = DURCISSEMENT.iter().filter_map(|&(cle, min, role)| {
        let v = lire(cle)?;
        (v < min).then(|| (cle, v, min, langue(role)))
    });
    let interdits = INTERDITS.iter().filter_map(|&(cle, risquee, sure, role)| {
        let v = lire(cle)?;
        // Le filtre effectif est le plus fort de `all` et de l'interface : `all` déjà réglé, rien de faible.
        if cle == "net/ipv4/conf/default/rp_filter" && lire("net/ipv4/conf/all/rp_filter").is_some_and(|a| a > 0) {
            return None;
        }
        risquee.risquee(v).then(|| (cle, v, sure, langue(role)))
    });
    trop_bas.chain(interdits).collect()
}

/// Les trois règles du noyau, chacune pour sa famille de réglages : la règle unique d'avant (LNX-NOY-003) en
/// couvrait une vingtaine sous un seul identifiant, si bien que l'historique et le rapport ne pouvaient pas suivre
/// un réglage précis ni citer sa référence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Groupe {
    /// LNX-NOY-003 : mémoire et processus (ASLR, adresses du noyau, ptrace, journal du noyau, compteurs, vidages,
    /// modules de terminal chargés à la demande).
    Memoire,
    /// LNX-NOY-007 : liens, tubes et fichiers des dossiers partagés comme /tmp.
    FichiersPartages,
    /// LNX-RES-003 : la pile réseau (inondations SYN, redirections ICMP, filtre des adresses d'origine, routage par la
    /// source).
    Reseau,
}

impl Groupe {
    pub(super) fn de(cle: &str) -> Groupe {
        if cle.starts_with("fs/protected_") {
            Groupe::FichiersPartages
        } else if cle.starts_with("net/") {
            Groupe::Reseau
        } else {
            Groupe::Memoire
        }
    }

    fn sain(self) -> &'static str {
        match self {
            Groupe::Memoire => tr!(
                "Réglages du noyau pour la mémoire et les processus corrects (ASLR, ptrace, dmesg, adresses du noyau…).",
                "Kernel settings for memory and processes are correct (ASLR, ptrace, dmesg, kernel addresses…)."
            ),
            Groupe::FichiersPartages => tr!(
                "Liens, tubes et fichiers de /tmp protégés par le noyau.",
                "Links, pipes and files in /tmp protected by the kernel."
            ),
            Groupe::Reseau => tr!(
                "Réglages réseau du noyau corrects (SYN, redirections ICMP, filtre d'origine, routage par la source).",
                "Kernel network settings are correct (SYN, ICMP redirects, source filter, source routing)."
            ),
        }
    }
}

pub(super) fn durcissement_noyau(groupe: Groupe) -> Constat {
    noyau_dans(groupe, Path::new(PROC_SYS))
}

/// `durcissement_noyau` sous `racine` (/proc/sys) : à part pour l'essayer sur un faux /proc.
fn noyau_dans(groupe: Groupe, racine: &Path) -> Constat {
    if !proc_sys_lu(racine) {
        return proc_sys_illisible();
    }
    let (ipv6, ipv4) = if groupe == Groupe::Reseau {
        (interfaces_dans(racine, "ipv6"), interfaces_dans(racine, "ipv4"))
    } else {
        (Interfaces::default(), Interfaces::default())
    };
    noyau_selon(groupe, |cle| lire_proc(racine, cle), &ipv6, &ipv4)
}

/// Le constat d'un groupe d'après une lecture des réglages (`Lu`) et les interfaces IPv6 et IPv4 : à part pour
/// l'essayer sans /proc. Une clé absente de ce noyau est nommée, ni saine ni en alerte ; une clé ou une interface non
/// lue rend le constat non vérifié (sauf s'il y a des réglages faibles, dits avec elle).
fn noyau_selon(groupe: Groupe, lire: impl Fn(&str) -> Lu, ipv6_lues: &Interfaces, ipv4_lues: &Interfaces) -> Constat {
    let reseau = groupe == Groupe::Reseau;
    let cles: Vec<&str> = DURCISSEMENT
        .iter()
        .map(|d| d.0)
        .chain(INTERDITS.iter().map(|i| i.0))
        .filter(|c| Groupe::de(c) == groupe)
        .collect();
    // Chaque clé lue UNE fois : une valeur qui change entre deux lectures ne passe pas entre « faible », « non lu »
    // et « absent » pour finir comptée correcte.
    let a_lire = cles
        .iter()
        .copied()
        .chain(reseau.then_some("net/ipv4/conf/all/rp_filter"));
    let lus: std::collections::BTreeMap<&str, Lu> = a_lire.map(|c| (c, lire(c))).collect();
    let lu = |c: &str| lus.get(c).copied().unwrap_or(Lu::Illisible);
    let mut faibles = reglages_faibles(|cle| {
        if Groupe::de(cle) == groupe {
            lu(cle).valeur()
        } else {
            None
        }
    });
    let ipv6_lue = redirections_ipv6(&ipv6_lues.lues).filter(|_| reseau);
    let ipv6 = ipv6_lue.is_some();
    if let Some(v) = ipv6_lue {
        let role = if crate::langue::anglais() {
            "network interfaces in IPv6 do not follow ICMP redirects"
        } else {
            "les interfaces réseau en IPv6 ne suivent pas les redirections ICMP"
        };
        faibles.push((REDIRECTIONS_IPV6, v, 0, role));
    }
    // Un réglage que la lecture n'a pas donné n'est ni faible ni sûr : absent de ce noyau, il est nommé (rien à y
    // régler si la fonction manque, protection non couverte sinon : `fonction_absente`) ; illisible, il rend le
    // constat non vérifié, jamais sain.
    let selon = |etat: Lu| -> Vec<String> {
        cles.iter()
            .filter(|c| lu(c) == etat)
            .map(|c| c.replace('/', "."))
            .collect()
    };
    let (mut non_lus, absents) = (selon(Lu::Illisible), selon(Lu::Absent));
    let mut interfaces_faibles = Vec::new();
    if reseau {
        non_lus.extend(ipv6_lues.non_lues.iter().cloned());
        non_lus.extend(ipv4_lues.non_lues.iter().cloned());
        // Le noyau juge chaque interface par son propre `forwarding` (IN_DEV_RX_REDIRECTS) : à 0, elle suit une
        // redirection si `all` OU elle le permet ; non nul, seulement si `all` ET elle (`all` déjà jugé). Elle est
        // dite, sauf dans le seul cas où `default`, lu « oui », est déjà compté faible : l'interface le suit peut-être
        // seulement, et sa correction la ferme. Toute autre valeur de `default` (0, absent, illisible) ne la couvre
        // pas. « Réglage propre » seulement quand `default` est lu à 0.
        let default = lu("net/ipv4/conf/default/accept_redirects");
        let couverte = matches!(default, Lu::Valeur(v) if Risque::NonNul.risquee(v))
            && faibles.iter().any(|f| f.0 == "net/ipv4/conf/default/accept_redirects");
        for (nom, v) in redirections_ipv4(&ipv4_lues.lues) {
            let forwarding = ipv4_lues.forwarding.iter().find(|(n, _)| *n == nom).map(|(_, f)| *f);
            match forwarding {
                Some(Lu::Valeur(0)) if couverte => {}
                Some(Lu::Valeur(0)) => interfaces_faibles.push((nom, v, default == Lu::Valeur(0))),
                // L'interface route (son forwarding non nul).
                Some(Lu::Valeur(_)) => {}
                None | Some(Lu::Absent | Lu::Illisible) => {
                    non_lus.push(format!("net.ipv4.conf.{}.forwarding", crate::ui::affichable(&nom)));
                }
            }
        }
    }
    if faibles.is_empty() && interfaces_faibles.is_empty() {
        let absents_dits = dire_absents(&absents);
        // Une protection absente de ce noyau n'est pas « correcte » : elle est dite à part, sans correction.
        let protection_absente = absents.iter().any(|a| !fonction_absente(a));
        if !non_lus.is_empty() {
            return crate::machine::impossible_par(
                "Noyau durci",
                crate::modele::Raison::Illisible(non_lus.join(", ")),
                trf!(
                    "Réglages du noyau non lus (illisibles ou non numériques) : {}. Non vérifiés.{}",
                    "Kernel settings not read (unreadable or not a number): {}. Not checked.{}",
                    non_lus.join(", "),
                    absents_dits
                ),
            );
        }
        if !cles.is_empty() && absents.len() == cles.len() && !protection_absente {
            return crate::machine::sans_objet(
                "Noyau durci",
                crate::modele::Absence::Plateforme,
                trf!(
                    "Réglages absents de ce noyau, rien à régler : {}.",
                    "Settings missing from this kernel, nothing to set: {}.",
                    absents.join(", ")
                ),
            );
        }
        if protection_absente {
            // « Les autres réglages lus » seulement s'il y en a un : tout le groupe absent n'a rien de correct.
            let message = if absents.len() < cles.len() {
                trf!(
                    "{} Les autres réglages lus sont corrects.",
                    "{} The other settings read are correct.",
                    absents_dits.trim_start()
                )
            } else {
                absents_dits.trim_start().to_string()
            };
            return alerte("Noyau durci", Niveau::Info, message);
        }
        return ok("Noyau durci", format!("{}{absents_dits}", groupe.sain()));
    }
    juger_noyau(&faibles, ipv6, &interfaces_faibles, &non_lus, &absents)
}

/// Une clé dont l'absence veut dire que la FONCTION n'existe pas dans ce noyau (IPv6 coupé au démarrage, compteurs
/// du processeur, touches magiques) : rien à régler. L'absence de toute autre clé (Yama, `protected_*`,
/// `ldisc_autoload`, `kptr_restrict`, `tcp_syncookies`…) veut dire que la PROTECTION manque : elle n'est jamais
/// comptée correcte.
fn fonction_absente(cle: &str) -> bool {
    let cle = cle.replace('.', "/");
    cle.starts_with("net/ipv6/") || matches!(cle.as_str(), "kernel/perf_event_paranoid" | "kernel/sysrq")
}

/// Ce qui suit une phrase pour les clés absentes de ce noyau : « Protection absente de ce noyau, non couverte : … »
/// (avec son rôle), puis « Absents de ce noyau, rien à régler : … » ; rien sans clé absente.
fn dire_absents(absents: &[String]) -> String {
    let (fonctions, protections): (Vec<&String>, Vec<&String>) = absents.iter().partition(|a| fonction_absente(a));
    let mut texte = String::new();
    if !protections.is_empty() {
        let langue = |(fr, en): (&'static str, &'static str)| if crate::langue::anglais() { en } else { fr };
        let avec_role: Vec<String> = protections
            .iter()
            .map(|a| {
                let cle = a.replace('.', "/");
                DURCISSEMENT
                    .iter()
                    .find(|d| d.0 == cle)
                    .map(|d| d.2)
                    .or_else(|| INTERDITS.iter().find(|i| i.0 == cle).map(|i| i.3))
                    .map_or_else(|| (*a).clone(), |r| format!("{a} ({})", langue(r)))
            })
            .collect();
        texte += &trf!(
            " Protection absente de ce noyau, non couverte : {}.",
            " Protection missing from this kernel, not covered: {}.",
            avec_role.join(", ")
        );
    }
    if !fonctions.is_empty() {
        let noms: Vec<&str> = fonctions.iter().map(|a| a.as_str()).collect();
        texte += &trf!(
            " Absents de ce noyau, rien à régler : {}.",
            " Missing from this kernel, nothing to set: {}.",
            noms.join(", ")
        );
    }
    texte
}

/// Le constat d'après les réglages faibles lus (et les redirections IPv6 suivies), les interfaces IPv4 qui suivent les
/// redirections (`interfaces` : vrai si c'est leur réglage propre, `default` lu à 0), ceux qui n'ont pas pu être lus
/// et ceux absents de ce noyau.
/// raccourci : le réglage propre d'une interface IPv4 est signalé, pas corrigé. Le modèle de l'IPv6 (une ligne
/// « net.ipv4.conf.*.accept_redirects = 0 » et une boucle sur /proc lancée en root) changerait la commande élevée et
/// ce que le fichier de durcissement admet (`valeur_durcie`, relu par l'intégrité) : à faire avec un geste de
/// `machine::gestes_unix` relu à part.
fn juger_noyau(
    faibles: &[(&str, i64, i64, &str)],
    ipv6: bool,
    interfaces: &[(String, i64, bool)],
    non_lus: &[String],
    absents: &[String],
) -> Constat {
    let niveau = if faibles.iter().any(|f| f.0 == "kernel/randomize_va_space") {
        Niveau::Moyen
    } else {
        Niveau::Info
    };
    let role = |propre: bool| {
        if propre {
            tr!(
                "cette interface suit les redirections ICMP par son propre réglage",
                "this interface follows ICMP redirects by its own setting"
            )
        } else {
            tr!(
                "cette interface suit les redirections ICMP",
                "this interface follows ICMP redirects"
            )
        }
    };
    let liste: Vec<String> = faibles
        .iter()
        .map(|(c, v, _, r)| format!("{} = {v} ({r})", c.replace('/', ".")))
        .chain(interfaces.iter().map(|(i, v, propre)| {
            format!(
                "net.ipv4.conf.{}.accept_redirects = {v} ({})",
                crate::ui::affichable(i),
                role(*propre)
            )
        }))
        .collect();
    let mut message = trf!("Réglages faibles : {}.", "Weak settings: {}.", liste.join(", "));
    if interfaces.iter().any(|(_, _, propre)| *propre) {
        message += tr!(
            " Vanguard ne corrige pas encore le réglage propre d'une interface : à remettre à 0 là où il a été posé (un fichier de /etc/sysctl.d, l'outil réseau).",
            " Vanguard does not fix an interface's own setting yet: set it back to 0 where it was set (a file in /etc/sysctl.d, the network tool)."
        );
    } else if !interfaces.is_empty() && !faibles.iter().any(|f| f.0 == "net/ipv4/conf/default/accept_redirects") {
        // Dite sans correction ni réglage propre prouvé (`default` absent ou illisible) : quoi faire, sans commande,
        // même quand un autre réglage faible a sa correction (elle ne touche pas l'interface).
        message += tr!(
            " Vanguard ne corrige pas encore une interface : la remettre à 0 là où son réglage a été posé (un fichier de /etc/sysctl.d, l'outil réseau), ou par `default` si elle n'a pas de réglage propre.",
            " Vanguard does not fix an interface yet: set it back to 0 where its setting was made (a file in /etc/sysctl.d, the network tool), or through `default` if it has no setting of its own."
        );
    }
    if !non_lus.is_empty() {
        message += &trf!(
            " Non lus (illisibles ou non numériques), donc non vérifiés : {}.",
            " Not read (unreadable or not a number), so not checked: {}.",
            non_lus.join(", ")
        );
    }
    message += &dire_absents(absents);
    let c = alerte("Noyau durci", niveau, message);
    if faibles.is_empty() {
        return c;
    }
    c.corriger(
        tr!(
            "Appliquer les valeurs sûres (fichier /etc/sysctl.d/99-vanguard.conf, gardé au redémarrage)",
            "Apply the safe values (file /etc/sysctl.d/99-vanguard.conf, kept after restart)"
        ),
        &commandes_noyau(faibles, ipv6),
    )
    // Une protection, comme le pare-feu ou SELinux : l'annuler rouvrirait ce qu'elle ferme (ptrace, ASLR, liens
    // de /tmp), et une note de reglages.json, que tout programme du compte peut réécrire, n'en décide pas.
    .protection()
}

/// Les commandes d'une correction du noyau. Ses lignes sont ajoutées au fichier, jamais le fichier réécrit : deux
/// corrections du noyau appliquées ensemble (une par règle) ne s'effacent pas l'une l'autre, et sysctl retient la
/// dernière valeur d'une clé écrite deux fois. Seules des constantes du code passent par printf.
fn commandes_noyau(faibles: &[(&str, i64, i64, &str)], ipv6: bool) -> Vec<String> {
    let lignes = faibles.iter().fold(String::new(), |mut texte, (c, _, sure, _)| {
        let _ = write!(texte, "{} = {sure}\\n", c.replace('/', "."));
        texte
    });
    [
        format!("printf '{lignes}' | sudo tee -a {SYSCTL_VANGUARD} >/dev/null"),
        "sudo sysctl --system >/dev/null".to_string(),
    ]
    .into_iter()
    .chain(ipv6.then(|| {
        "sudo sh -c 'for f in /proc/sys/net/ipv6/conf/*/accept_redirects; do echo 0 > \"$f\"; done'".to_string()
    }))
    .collect()
}

/// Le fichier que la marche à suivre d'io_uring fait poser : à part de celui du durcissement (`SYSCTL_VANGUARD`), car ce
/// n'est pas une protection posée par Vanguard mais un essai que la personne fait et défait elle-même. Vanguard ne le
/// pose pas : aucune commande élevée nouvelle hors des gestes de `machine::gestes_unix` (garde
/// `aucune_nouvelle_commande_sudo`), et ce réglage, qui peut casser des programmes, n'en mérite pas un.
pub(crate) const IO_URING_VANGUARD: &str = "/etc/sysctl.d/80-vanguard-io-uring.conf";

/// io_uring (`kernel.io_uring_disabled`, Linux 6.6 et suivants ; Documentation/admin-guide/sysctl/kernel.rst) : une
/// partie du noyau qui a donné beaucoup de failles d'élévation de droits, ouverte à tous par défaut (0). Le couper (2)
/// casse les programmes qui en ont besoin sans solution de rechange : c'est PROPOSÉ seulement, en marche à suivre
/// (jamais dans « Tout corriger », jamais appliqué par Vanguard), avec ce que ça casse et comment revenir. 1 (réservé
/// aux programmes du groupe `io_uring_group`, à root sinon ; ce groupe, s'il est réglé, est nommé, et dit ouvert à vos
/// programmes si le processus en est membre : `membre`) et 2 sont déjà fermés ; 2 avec le fichier de la marche à
/// suivre (`pose` : `None` sans lui, `Some(vrai)` s'il porte bien la ligne, relu strictement) rappelle comment revenir.
/// Réglage absent : rien à proposer ; illisible ou d'une valeur inconnue, groupe illisible, appartenance non lue :
/// non vérifié, jamais sain.
pub(super) fn juger_io_uring(
    lu: std::io::Result<String>,
    groupe: impl FnOnce() -> std::io::Result<String>,
    membre: impl FnOnce(u32) -> Membre,
    pose: impl FnOnce() -> Option<bool>,
) -> Constat {
    const CAT: &str = "Noyau durci";
    let texte = match lu {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return crate::machine::sans_objet(
                CAT,
                crate::modele::Absence::Plateforme,
                tr!(
                    "Ce noyau n'a pas le réglage io_uring_disabled (Linux d'avant la 6.6, ou noyau sans io_uring) : rien à proposer.",
                    "This kernel has no io_uring_disabled setting (Linux before 6.6, or kernel without io_uring): nothing to offer."
                ),
            );
        }
        Err(e) => {
            return crate::machine::impossible_par(
                CAT,
                crate::modele::Raison::Illisible(e.to_string()),
                trf!(
                    "Réglage io_uring_disabled illisible ({e}) : non vérifié.",
                    "io_uring_disabled setting unreadable ({e}): not checked."
                ),
            );
        }
    };
    let ferme = || {
        ok(
            CAT,
            tr!(
                "io_uring fermé aux programmes ordinaires.",
                "io_uring closed to ordinary programs."
            ),
        )
    };
    // La marche à suivre, jamais lancée par Vanguard ni écrite en commande élevée (`aucune_nouvelle_commande_sudo`).
    let proposer = |c: Constat| {
        c.manuel(
            trf!(
                "À essayer, si vous le voulez (droits d'administrateur nécessaires) : couper io_uring pour tous en créant le fichier {IO_URING_VANGUARD} avec la seule ligne « kernel.io_uring_disabled = 2 », puis en redémarrant ; notez ce chemin avant d'essayer. Ce qui en a besoin sans solution de rechange ne démarre plus (certaines bases de données, QEMU réglé pour io_uring) ; la plupart des programmes reviennent seuls à leur ancienne méthode. Si un programme, même le terminal, ne démarre plus : ouvrir une console texte (Ctrl+Alt+F3), supprimer ce fichier en administrateur, puis redémarrer. Pour revenir : supprimer ce fichier, puis redémarrer.",
                "To try, if you want (administrator rights needed): turn io_uring off for all by creating the file {IO_URING_VANGUARD} with the single line “kernel.io_uring_disabled = 2”, then restarting; note this path before trying. What needs it with no fallback no longer starts (some databases, QEMU set up for io_uring); most programs go back to their older method by themselves. If a program, even the terminal, no longer starts: open a text console (Ctrl+Alt+F3), delete that file as administrator, then restart. To go back: delete that file, then restart."
            ),
            &[],
        )
    };
    match texte.trim() {
        // Fermé : le chemin du retour reste dit, là où il servira, et « posé par » seulement si le fichier relu porte
        // bien la ligne ; un autre réglage peut le couper aussi.
        "2" => match pose() {
            Some(true) => ok(
                CAT,
                trf!(
                    "io_uring fermé aux programmes ordinaires, posé par {IO_URING_VANGUARD} ; pour revenir, supprimer ce fichier (et tout autre réglage qui le coupe) en administrateur, puis redémarrer.",
                    "io_uring closed to ordinary programs, set by {IO_URING_VANGUARD}; to go back, delete that file (and any other setting that turns it off) as administrator, then restart."
                ),
            ),
            Some(false) => ok(
                CAT,
                trf!(
                    "io_uring fermé aux programmes ordinaires ; le fichier {IO_URING_VANGUARD} est présent. Pour revenir, s'il en est la cause : supprimer ce fichier (et tout autre réglage qui le coupe) en administrateur, puis redémarrer.",
                    "io_uring closed to ordinary programs; the file {IO_URING_VANGUARD} is present. To go back, if it is the cause: delete that file (and any other setting that turns it off) as administrator, then restart."
                ),
            ),
            None => ferme(),
        },
        // 1 : réservé à root et aux membres de `io_uring_group` ; -1 (aucun groupe) ou réglage absent : fermé.
        "1" => juger_groupe_io_uring(groupe(), membre, proposer, ferme),
        "0" => proposer(alerte(
            CAT,
            Niveau::Info,
            tr!(
                "io_uring est ouvert à tous les programmes : une partie du noyau qui a donné beaucoup de failles d'élévation de droits. Le couper est proposé, jamais imposé.",
                "io_uring is open to all programs: a part of the kernel that has had many privilege escalation flaws. Turning it off is offered, never imposed."
            ),
        )),
        autre => crate::machine::impossible_par(
            CAT,
            crate::modele::Raison::Illisible(crate::ui::affichable(autre)),
            trf!(
                "Réglage io_uring_disabled d'une valeur inconnue ({}) : non vérifié.",
                "io_uring_disabled setting with an unknown value ({}): not checked.",
                crate::ui::affichable(autre)
            ),
        ),
    }
}

/// Le processus est-il membre du groupe d'io_uring ? Sous root, ses groupes ne disent rien de ceux du compte de la
/// personne : ce n'est pas lu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Membre {
    Oui,
    Non,
    /// La liste des groupes du processus ne s'est pas lue.
    NonLu,
    /// Lancé en root : l'appartenance du compte de la personne n'est pas vérifiée.
    SousRoot,
}

/// io_uring à 1 : réservé à root et au groupe `io_uring_group` (`lu`). Un groupe illisible (autre erreur que
/// « introuvable ») ou non numérique, ou une appartenance non lue : non vérifié, jamais « fermé ».
fn juger_groupe_io_uring(
    lu: std::io::Result<String>,
    membre: impl FnOnce(u32) -> Membre,
    proposer: impl FnOnce(Constat) -> Constat,
    ferme: impl FnOnce() -> Constat,
) -> Constat {
    const CAT: &str = "Noyau durci";
    let non_verifie = |pourquoi: String| {
        crate::machine::impossible_par(CAT, crate::modele::Raison::Illisible(pourquoi.clone()), pourquoi)
    };
    let texte = match lu {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return ferme(),
        Err(e) => {
            return non_verifie(trf!(
                "io_uring réservé à root et à un groupe illisible ({e}) : non vérifié.",
                "io_uring reserved to root and an unreadable group ({e}): not checked."
            ));
        }
    };
    let Ok(g) = texte.trim().parse::<i64>() else {
        return non_verifie(trf!(
            "io_uring réservé à root et à un groupe d'une valeur inconnue ({}) : non vérifié.",
            "io_uring reserved to root and a group with an unknown value ({}): not checked.",
            crate::ui::affichable(texte.trim())
        ));
    };
    // Négatif (-1) : aucun groupe, root seul.
    let Ok(numero) = u32::try_from(g) else {
        return ferme();
    };
    match membre(numero) {
        Membre::Oui => proposer(alerte(
            CAT,
            Niveau::Info,
            trf!(
                "io_uring est ouvert à vos programmes (groupe n° {g}, dont vous êtes membre) : une partie du noyau qui a donné beaucoup de failles d'élévation de droits. Le couper est proposé, jamais imposé.",
                "io_uring is open to your programs (group no. {g}, which you are a member of): a part of the kernel that has had many privilege escalation flaws. Turning it off is offered, never imposed."
            ),
        )),
        Membre::Non => ok(
            CAT,
            trf!(
                "io_uring réservé à root et au groupe n° {g}.",
                "io_uring reserved to root and group no. {g}."
            ),
        ),
        Membre::NonLu => non_verifie(trf!(
            "io_uring réservé à root et au groupe n° {g} ; les groupes de ce programme ne se lisent pas : non vérifié.",
            "io_uring reserved to root and group no. {g}; this program's groups cannot be read: not checked."
        )),
        Membre::SousRoot => non_verifie(trf!(
            "io_uring réservé à root et au groupe n° {g} (appartenance de votre compte non vérifiée sous root).",
            "io_uring reserved to root and group no. {g} (your account's membership not checked as root)."
        )),
    }
}

pub(super) fn io_uring() -> Constat {
    io_uring_dans(Path::new(PROC_SYS))
}

/// `io_uring` sous `racine` (/proc/sys) : sans /proc/sys lisible, non vérifié, jamais « Linux d'avant la 6.6 ».
fn io_uring_dans(racine: &Path) -> Constat {
    if !proc_sys_lu(racine) {
        return proc_sys_illisible();
    }
    juger_io_uring(
        crate::socle::lire_texte(racine.join("kernel/io_uring_disabled")),
        || crate::socle::lire_texte(racine.join("kernel/io_uring_group")),
        |g| {
            if crate::socle::euid() == 0 {
                Membre::SousRoot
            } else {
                match super::natif::gids() {
                    Some(l) if l.contains(&g) => Membre::Oui,
                    Some(_) => Membre::Non,
                    None => Membre::NonLu,
                }
            }
        },
        || io_uring_pose(Path::new(IO_URING_VANGUARD)),
    )
}

/// Le fichier de la marche à suivre d'io_uring : `None` s'il n'est pas là, `Some(vrai)` s'il porte bien la seule
/// ligne « kernel.io_uring_disabled = 2 », relu comme un fichier ordinaire et par le lecteur strict de l'intégrité
/// (`io_uring_coupe`) ; présent mais autre (vide, commenté, illisible) : `Some(faux)`.
fn io_uring_pose(f: &Path) -> Option<bool> {
    std::fs::symlink_metadata(f).ok()?;
    Some(
        crate::protection::integrite::relire_ordinaire(f)
            .is_some_and(|o| std::str::from_utf8(&o).is_ok_and(crate::protection::integrite::io_uring_coupe)),
    )
}

/// Module de sécurité obligatoire (AppArmor, SELinux) : actif par défaut sur Ubuntu, Debian et Fedora.
pub(super) fn module_securite() -> Constat {
    let lsm = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    if lsm.contains("selinux") {
        return match std::fs::read_to_string("/sys/fs/selinux/enforce").map(|v| v.trim().to_string()) {
            Ok(v) if v == "1" => ok(
                "AppArmor/SELinux",
                tr!("SELinux actif (mode strict).", "SELinux on (enforcing mode)."),
            ),
            Ok(_) => alerte(
                "AppArmor/SELinux",
                Niveau::Moyen,
                tr!(
                    "SELinux est en mode permissif : il signale mais ne bloque rien.",
                    "SELinux is in permissive mode: it reports but blocks nothing."
                ),
            )
            .corriger(
                tr!("Repasser SELinux en mode strict", "Put SELinux back in enforcing mode"),
                &["sudo setenforce 1"],
            )
            .protection(),
            Err(_) => impossible(
                "AppArmor/SELinux",
                tr!("état de SELinux illisible", "SELinux state unreadable"),
            ),
        };
    }
    if lsm.contains("apparmor") {
        return ok("AppArmor/SELinux", tr!("AppArmor actif.", "AppArmor on."));
    }
    // Arch ne l'active pas par défaut : simple information. Ailleurs, c'est qu'on l'a coupé.
    let attendu = matches!(Paquets::detecter(), Some(Paquets::Apt | Paquets::Dnf | Paquets::Zypper));
    if lsm.is_empty() {
        impossible(
            "AppArmor/SELinux",
            tr!(
                "liste des modules de sécurité illisible",
                "security module list unreadable"
            ),
        )
    } else if attendu {
        alerte(
            "AppArmor/SELinux",
            Niveau::Moyen,
            tr!(
                "Ni AppArmor ni SELinux n'est actif, alors que votre distribution l'active normalement.",
                "Neither AppArmor nor SELinux is on, although your distribution normally turns it on."
            ),
        )
        .manuel(
            tr!(
                "Vérifier pourquoi il a été désactivé (paramètres de démarrage du noyau, paquet retiré)",
                "Check why it was turned off (kernel boot parameters, package removed)"
            ),
            &[],
        )
    } else {
        alerte(
            "AppArmor/SELinux",
            Niveau::Info,
            tr!(
                "Ni AppArmor ni SELinux (normal sur Arch, où il faut l'activer soi-même).",
                "Neither AppArmor nor SELinux (normal on Arch, where you turn it on yourself)."
            ),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Le durcissement du noyau est une protection : jamais défait, comme le pare-feu (le modèle de menace le dit).
    /// Annulable, sa note remettait en root « ptrace_scope = 0 » ou l'ASLR coupée.
    #[test]
    fn noyau_durci_jamais_defait() {
        for (faibles, ipv6) in [
            (vec![("kernel/yama/ptrace_scope", 0, 1, "x")], false),
            (vec![("kernel/randomize_va_space", 0, 2, "x")], false),
            (vec![("fs/protected_symlinks", 0, 1, "x")], false),
            (vec![(REDIRECTIONS_IPV6, 1, 0, "x")], true),
        ] {
            let c = juger_noyau(&faibles, ipv6, &[], &[], &[]);
            let k = c.correctif.expect("une correction");
            assert_eq!(k.comment_defaire(), crate::machine::Defaire::Protection, "{faibles:?}");
        }
    }

    #[test]
    fn reglages_du_noyau() {
        // 2 partout, sauf les réglages lus en booléen (`Risque::NonNul`), où 0 seul est sûr, et sysrq (un masque de
        // bits), à sa valeur sûre.
        let fort = |c: &str| {
            if INTERDITS.iter().any(|i| i.0 == c && i.1 == Risque::NonNul) {
                0
            } else if c == "kernel/sysrq" {
                176
            } else {
                2
            }
        };
        let lu = |c: &str| Some(if c == "kernel/kptr_restrict" { 0 } else { fort(c) });
        let faibles = reglages_faibles(lu);
        assert_eq!(faibles.len(), 1);
        assert_eq!(faibles[0].0, "kernel/kptr_restrict");
        // Les protections de /tmp à 0 (noyau sans systemd pour les régler) : signalées.
        let tmp = reglages_faibles(|c| {
            Some(
                if c.starts_with("fs/protected_") && c != "fs/protected_symlinks" && c != "fs/protected_hardlinks" {
                    0
                } else {
                    fort(c)
                },
            )
        });
        let noms: Vec<&str> = tmp.iter().map(|f| f.0).collect();
        assert_eq!(noms, ["fs/protected_fifos", "fs/protected_regular"]);
        // Compteurs du processeur : 2 (noyau d'origine) et 3 (Debian) suffisent, 1 ou moins non.
        let compteurs =
            |v: i64| reglages_faibles(|c| Some(if c == "kernel/perf_event_paranoid" { v } else { fort(c) }));
        assert!(compteurs(2).is_empty() && compteurs(3).is_empty());
        assert_eq!(compteurs(1)[0].0, "kernel/perf_event_paranoid");
        assert_eq!(compteurs(-1)[0].2, 2);
        // Valeurs interdites : seulement la valeur risquée, remplacée par la valeur sûre.
        let lu = |suid: i64, sysrq: i64| {
            move |c: &str| {
                Some(match c {
                    "fs/suid_dumpable" => suid,
                    "kernel/sysrq" => sysrq,
                    _ => fort(c),
                })
            }
        };
        assert!(reglages_faibles(lu(0, 16)).is_empty() && reglages_faibles(lu(2, 176)).is_empty());
        let faibles = reglages_faibles(lu(1, 1));
        let noms: Vec<(&str, i64)> = faibles.iter().map(|f| (f.0, f.2)).collect();
        assert_eq!(noms, [("fs/suid_dumpable", 0), ("kernel/sysrq", 176)]);
        // Passe 6 (P5-noyau-03) : sysrq est un masque de bits (sysrq.rst) ; un bit hors de 176 (tuer, vider la mémoire,
        // 0x1ff : tout) ou un négatif (tous les bits) est faible ; 0, 16, 176 et leurs sous-masques non.
        for (sysrq, faible) in [
            (-1, true),
            (0x1ff, true),
            (64, true),
            (8, true),
            (0, false),
            (128, false),
        ] {
            assert_eq!(!reglages_faibles(lu(0, sysrq)).is_empty(), faible, "sysrq = {sysrq}");
        }
        // Réseau : valeurs d'origine du noyau (redirections acceptées, filtre coupé) contre celles d'un système durci ;
        // le filtre strict (1) n'est jamais relâché.
        let reseau = |redirections: i64, filtre: i64| {
            reglages_faibles(move |c| {
                Some(match c {
                    "net/ipv4/conf/all/accept_redirects" | "net/ipv4/conf/default/accept_redirects" => redirections,
                    "net/ipv4/conf/default/rp_filter" | "net/ipv4/conf/all/rp_filter" => filtre,
                    _ => fort(c),
                })
            })
        };
        assert!(reseau(0, 2).is_empty() && reseau(0, 1).is_empty());
        // `default` à 0 mais `all` en strict : chaque interface filtre déjà.
        let all_strict = reglages_faibles(|c| {
            Some(match c {
                "net/ipv4/conf/all/rp_filter" => 1,
                "net/ipv4/conf/default/rp_filter"
                | "net/ipv4/conf/all/accept_redirects"
                | "net/ipv4/conf/default/accept_redirects" => 0,
                _ => fort(c),
            })
        });
        assert_eq!(all_strict, []);
        // Passe 6 (P5-noyau-03) : le noyau garde -1 dans rp_filter (noyau 7.3 :
        // `unshare -rn sh -c 'echo -1 > /proc/sys/net/ipv4/conf/default/rp_filter; cat /proc/sys/net/ipv4/conf/default/rp_filter'` rend -1) et prend le plus
        // grand de all et de l'interface : -1 avec all à 0, aucun filtre ; avec all à 2, filtré.
        let filtre = |default: i64, all: i64| {
            reglages_faibles(move |c| {
                Some(match c {
                    "net/ipv4/conf/default/rp_filter" => default,
                    "net/ipv4/conf/all/rp_filter" => all,
                    _ => fort(c),
                })
            })
        };
        assert_eq!(
            filtre(-1, 0).iter().map(|f| f.0).collect::<Vec<_>>(),
            ["net/ipv4/conf/default/rp_filter"]
        );
        assert!(filtre(-1, 2).is_empty() && filtre(3, 0).is_empty());
        let noms: Vec<(&str, i64)> = reseau(1, 0).iter().map(|f| (f.0, f.2)).collect();
        assert_eq!(
            noms,
            [
                ("net/ipv4/conf/all/accept_redirects", 0),
                ("net/ipv4/conf/default/accept_redirects", 0),
                ("net/ipv4/conf/default/rp_filter", 2)
            ]
        );
        // Réglage absent (noyau sans Yama…) : ni faible ni fort ; `noyau_selon` le nomme non lu, jamais sain.
        assert_eq!(reglages_faibles(|_| None), [] as [(&str, i64, i64, &str); 0]);
    }

    /// Lot ES-2, passe 2 (P1-noyau-1), passe 3 (P2-noyau-textes-03) : un réglage du noyau non lu (illisible, non
    /// numérique) n'est jamais compté sain : le constat est non vérifié, sauf s'il y a des réglages faibles, dits avec
    /// lui.
    #[test]
    fn reglage_du_noyau_non_lu_jamais_sain() {
        let vide = Interfaces::default();
        for groupe in [Groupe::Memoire, Groupe::FichiersPartages, Groupe::Reseau] {
            let c = noyau_selon(groupe, |_| Lu::Illisible, &vide, &vide);
            assert!(c.probleme.is_some() && !c.verifie, "{groupe:?} : {}", c.message);
            assert!(
                matches!(
                    c.precision,
                    crate::modele::Precision::NonVerifie(crate::modele::Raison::Illisible(_))
                ),
                "{groupe:?}"
            );
        }
        // Tout lu et sûr : « corrects ».
        let sur = |c: &str| {
            DURCISSEMENT
                .iter()
                .find(|d| d.0 == c)
                .map(|d| d.1)
                .or_else(|| INTERDITS.iter().find(|i| i.0 == c).map(|i| i.2))
                .map_or(Lu::Illisible, Lu::Valeur)
        };
        assert!(noyau_selon(Groupe::Reseau, sur, &vide, &vide).probleme.is_none());
        // Le routage par la source seul non lu : nommé, non vérifié, jamais « corrects ».
        let c = noyau_selon(
            Groupe::Reseau,
            |c| {
                if c == "net/ipv4/conf/all/accept_source_route" {
                    Lu::Illisible
                } else {
                    sur(c)
                }
            },
            &vide,
            &vide,
        );
        assert!(c.probleme.is_some() && !c.verifie, "{}", c.message);
        assert!(
            c.message.contains("net.ipv4.conf.all.accept_source_route"),
            "{}",
            c.message
        );
        assert!(c.correctif.is_none(), "rien à corriger");
        // Un faible et un non lu : les deux dits, la correction ne porte que sur le faible.
        let c = noyau_selon(
            Groupe::Memoire,
            |c| match c {
                "kernel/yama/ptrace_scope" => Lu::Illisible,
                "kernel/dmesg_restrict" => Lu::Valeur(0),
                _ => sur(c),
            },
            &vide,
            &vide,
        );
        assert!(c.probleme.is_some(), "{}", c.message);
        assert!(
            c.message.contains("kernel.dmesg_restrict = 0") && c.message.contains("kernel.yama.ptrace_scope"),
            "{}",
            c.message
        );
        let k = c.correctif.expect("une correction");
        assert!(!k.commandes.concat().contains("ptrace"), "{:?}", k.commandes);
        crate::langue::en_anglais(|| {
            let c = noyau_selon(
                Groupe::Reseau,
                |c| {
                    if c == "net/ipv4/tcp_syncookies" {
                        Lu::Illisible
                    } else {
                        sur(c)
                    }
                },
                &vide,
                &vide,
            );
            assert!(c.message.contains("not read"), "{}", c.message);
        });
        // Passe 3 (P2-noyau-textes-03) : une clé ABSENTE de ce noyau (IPv6 coupé au démarrage, noyau sans touches
        // magiques) n'est ni saine ni une alerte permanente : nommée, sans alerte. Toutes absentes : sans objet.
        let absent =
            |absentes: &'static [&'static str]| move |c: &str| if absentes.contains(&c) { Lu::Absent } else { sur(c) };
        let c = noyau_selon(
            Groupe::Reseau,
            absent(&["net/ipv6/conf/default/accept_redirects"]),
            &vide,
            &vide,
        );
        assert_eq!((c.probleme, c.verifie), (None, true), "{}", c.message);
        assert!(
            c.message
                .contains("Absents de ce noyau, rien à régler : net.ipv6.conf.default.accept_redirects"),
            "{}",
            c.message
        );
        let c = noyau_selon(Groupe::Memoire, absent(&["kernel/sysrq"]), &vide, &vide);
        assert!(
            c.probleme.is_none() && c.message.contains("kernel.sysrq"),
            "{}",
            c.message
        );
        // Passe 4 (P3-noyau-04, P3-textes-03) : une PROTECTION absente (Yama, protected_*, ldisc_autoload,
        // kptr_restrict, tcp_syncookies) n'est jamais « correcte » : Info, sans correction, nommée avec son rôle ;
        // une fonction absente (sysrq, perf, IPv6) reste « rien à régler ».
        for (groupe, cle, nom) in [
            (
                Groupe::Memoire,
                &["kernel/yama/ptrace_scope"],
                "kernel.yama.ptrace_scope",
            ),
            (Groupe::Memoire, &["kernel/kptr_restrict"], "kernel.kptr_restrict"),
            (Groupe::Memoire, &["dev/tty/ldisc_autoload"], "dev.tty.ldisc_autoload"),
            (Groupe::FichiersPartages, &["fs/protected_fifos"], "fs.protected_fifos"),
            (Groupe::Reseau, &["net/ipv4/tcp_syncookies"], "net.ipv4.tcp_syncookies"),
        ] {
            let c = noyau_selon(groupe, absent(cle), &vide, &vide);
            assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), true), "{}", c.message);
            assert!(c.correctif.is_none(), "{}", c.message);
            assert!(
                c.message
                    .contains(&format!("Protection absente de ce noyau, non couverte : {nom} ("))
                    && c.message.contains("Les autres réglages lus sont corrects")
                    && !c.message.contains("rien à régler")
                    && !c.message.contains(groupe.sain()),
                "{}",
                c.message
            );
        }
        let c = noyau_selon(
            Groupe::Memoire,
            absent(&["kernel/sysrq", "kernel/yama/ptrace_scope"]),
            &vide,
            &vide,
        );
        assert!(
            c.probleme == Some(Niveau::Info)
                && c.message
                    .contains("non couverte : kernel.yama.ptrace_scope (un programme ne peut pas espionner")
                && c.message.contains("rien à régler : kernel.sysrq")
                && !c.message.contains("ptrace, dmesg"),
            "{}",
            c.message
        );
        let c = noyau_selon(Groupe::FichiersPartages, |_| Lu::Absent, &vide, &vide);
        assert_eq!(c.probleme, Some(Niveau::Info), "{}", c.message);
        assert!(c.message.contains("fs.protected_symlinks"), "{}", c.message);
        let en = crate::langue::en_anglais(|| {
            noyau_selon(Groupe::Memoire, absent(&["kernel/yama/ptrace_scope"]), &vide, &vide).message
        });
        assert!(
            en.contains("Protection missing from this kernel, not covered: kernel.yama.ptrace_scope (")
                && en.contains("The other settings read are correct"),
            "{en}"
        );
        // Absente et une autre illisible : non vérifié, les deux nommées.
        let c = noyau_selon(
            Groupe::Memoire,
            |c| match c {
                "kernel/sysrq" => Lu::Absent,
                "kernel/kptr_restrict" => Lu::Illisible,
                _ => sur(c),
            },
            &vide,
            &vide,
        );
        assert!(
            !c.verifie && c.message.contains("kernel.kptr_restrict") && c.message.contains("Absents de ce noyau"),
            "{}",
            c.message
        );
        let en =
            crate::langue::en_anglais(|| noyau_selon(Groupe::Memoire, absent(&["kernel/sysrq"]), &vide, &vide).message);
        assert!(
            en.contains("Missing from this kernel, nothing to set: kernel.sysrq"),
            "{en}"
        );
    }

    /// Lot ES-2, passe 4 (P3-noyau-03) : chaque clé d'un groupe est lue UNE fois ; une lecture qui changerait entre
    /// deux passes (illisible puis faible) ne finit pas comptée correcte. Ici, une clé lue « illisible » la première
    /// fois et faible ensuite reste non lue.
    #[test]
    fn chaque_cle_lue_une_fois() {
        use std::cell::RefCell;
        use std::collections::BTreeMap;
        let vide = Interfaces::default();
        for groupe in [Groupe::Memoire, Groupe::FichiersPartages, Groupe::Reseau] {
            let lectures: RefCell<BTreeMap<String, u32>> = RefCell::new(BTreeMap::new());
            let c = noyau_selon(
                groupe,
                |cle| {
                    let mut l = lectures.borrow_mut();
                    let n = l.entry(cle.to_string()).or_insert(0);
                    *n += 1;
                    // La première lecture échoue, les suivantes rendent une valeur faible.
                    if *n == 1 { Lu::Illisible } else { Lu::Valeur(0) }
                },
                &vide,
                &vide,
            );
            let l = lectures.borrow();
            assert!(!l.is_empty() && l.values().all(|n| *n == 1), "{groupe:?} : {l:?}");
            assert!(c.probleme.is_some() && !c.verifie, "{groupe:?} : {}", c.message);
        }
    }

    /// Lot ES-2, passe 4 (P3-noyau-01, P3-textes-04) : sans /proc/sys lisible (bac à sable, conteneur qui le cache),
    /// une clé introuvable ne prouve rien : les trois règles du noyau et io_uring sont non vérifiées, « /proc/sys
    /// illisible », jamais « absent de ce noyau » ni « rien à régler ». Avec son témoin, une clé introuvable est
    /// bien absente.
    #[test]
    fn sans_proc_sys_rien_n_est_absent() {
        let d = crate::essais::Jetable::nouveau("noyau-sans-proc");
        for c in [
            noyau_dans(Groupe::Memoire, &d),
            noyau_dans(Groupe::FichiersPartages, &d),
            noyau_dans(Groupe::Reseau, &d),
            io_uring_dans(&d),
        ] {
            assert!(c.probleme.is_some() && !c.verifie, "{}", c.message);
            assert!(
                c.message.contains("/proc/sys illisible")
                    && !c.message.contains("absent")
                    && !c.message.contains("rien à"),
                "{}",
                c.message
            );
        }
        assert_eq!(lire_proc(&d, "kernel/sysrq"), Lu::Illisible);
        let en = crate::langue::en_anglais(|| noyau_dans(Groupe::Memoire, &d).message);
        assert!(en.contains("/proc/sys unreadable"), "{en}");
        // Le témoin là : une clé introuvable est absente de ce noyau, une autre se lit.
        std::fs::create_dir_all(d.join("kernel")).unwrap();
        std::fs::write(d.join("kernel/ostype"), "Linux\n").unwrap();
        std::fs::write(d.join("kernel/sysrq"), "176\n").unwrap();
        assert_eq!(lire_proc(&d, "kernel/yama/ptrace_scope"), Lu::Absent);
        assert_eq!(lire_proc(&d, "kernel/sysrq"), Lu::Valeur(176));
        let c = io_uring_dans(&d);
        assert_eq!(
            c.precision,
            crate::modele::Precision::SansObjet(crate::modele::Absence::Plateforme),
            "{}",
            c.message
        );
    }

    /// Lot ES-2, passe 3 (P2-noyau-textes-02, -07), passe 4 (P3-noyau-02, -07, P3-textes-02, -08) : chaque interface
    /// est lue, en IPv6 comme en IPv4. Une interface ou un dossier illisible est nommé non lu, jamais sain. Une
    /// interface IPv4 à `accept_redirects` = 1 est jugée comme le noyau, par son propre `forwarding` : à 0, faible
    /// (dite, sans correction : raccourci), « par son propre réglage » seulement si `default` est lu à 0, pas dite à
    /// part si `default` vaut 1 (sa correction la ferme) ; à 1, rien ; illisible, nommé non lu.
    #[test]
    fn interfaces_lues_une_a_une() {
        let d = crate::essais::Jetable::nouveau("noyau-interfaces");
        for (famille, nom, fichier, valeur) in [
            ("ipv4", "eth0", "accept_redirects", "1\n"),
            ("ipv4", "eth0", "forwarding", "0\n"),
            ("ipv4", "lo", "accept_redirects", "1\n"),
            ("ipv4", "all", "accept_redirects", "0\n"),
            ("ipv4", "wlan0", "accept_redirects", "x\n"),
            ("ipv6", "eth0", "accept_redirects", "0\n"),
        ] {
            let dossier = d.join("net").join(famille).join("conf").join(nom);
            std::fs::create_dir_all(&dossier).unwrap();
            std::fs::write(dossier.join(fichier), valeur).unwrap();
        }
        std::fs::create_dir_all(d.join("kernel")).unwrap();
        std::fs::write(d.join("kernel/ostype"), "Linux\n").unwrap();
        // Une interface dont la clé manque (partie entre-temps) dans un dossier qui se lit : rien. Vide, son dossier ne
        // prouverait rien (passe 6, P5-noyau-01) : le noyau n'en montre jamais un.
        std::fs::create_dir_all(d.join("net/ipv4/conf/partie")).unwrap();
        std::fs::write(d.join("net/ipv4/conf/partie/forwarding"), "0\n").unwrap();
        let mut ipv4 = interfaces_dans(&d, "ipv4");
        ipv4.lues.sort();
        ipv4.forwarding.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            ipv4,
            Interfaces {
                lues: vec![("all".into(), 0), ("eth0".into(), 1), ("lo".into(), 1)],
                non_lues: vec!["net.ipv4.conf.wlan0.accept_redirects".into()],
                forwarding: vec![("eth0".into(), Lu::Valeur(0)), ("lo".into(), Lu::Absent)],
            }
        );
        assert_eq!(redirections_ipv4(&ipv4.lues), [("eth0".to_string(), 1)]);
        assert!(interfaces_dans(&d, "ipv6").forwarding.is_empty(), "IPv4 seulement");
        // Sans le dossier (IPv6 coupé), /proc/sys lisible : rien ; sans /proc/sys (pas de témoin), ou un dossier qui
        // ne se lit pas : nommé.
        let sans_ipv6 = d.join("sans-ipv6");
        std::fs::create_dir_all(sans_ipv6.join("kernel")).unwrap();
        std::fs::create_dir_all(sans_ipv6.join("net/ipv4")).unwrap();
        std::fs::write(sans_ipv6.join("kernel/ostype"), "Linux\n").unwrap();
        assert_eq!(interfaces_dans(&sans_ipv6, "ipv6"), Interfaces::default());
        assert_eq!(
            interfaces_dans(&d.join("absent"), "ipv6").non_lues,
            ["net.ipv6.conf.*.accept_redirects"]
        );
        std::fs::write(d.join("fichier"), "").unwrap();
        std::fs::create_dir_all(d.join("bloque/net")).unwrap();
        std::os::unix::fs::symlink(d.join("fichier"), d.join("bloque/net/ipv6")).unwrap();
        assert_eq!(
            interfaces_dans(&d.join("bloque"), "ipv6").non_lues,
            ["net.ipv6.conf.*.accept_redirects"]
        );
        // Le constat : tout le reste sûr (`default` à 0), sauf `default` donné.
        let sur = |c: &str| {
            DURCISSEMENT
                .iter()
                .find(|d| d.0 == c)
                .map(|d| d.1)
                .or_else(|| INTERDITS.iter().find(|i| i.0 == c).map(|i| i.2))
                .map_or(Lu::Illisible, Lu::Valeur)
        };
        let avec_default = |default: Lu| {
            move |c: &str| {
                if c == "net/ipv4/conf/default/accept_redirects" {
                    default
                } else {
                    sur(c)
                }
            }
        };
        let eth0 = |forwarding: Lu| Interfaces {
            lues: ipv4.lues.clone(),
            non_lues: Vec::new(),
            forwarding: vec![("eth0".into(), forwarding)],
        };
        let vide = Interfaces::default();
        let propre = "eth0.accept_redirects = 1 (cette interface suit les redirections ICMP par son propre réglage)";
        let c = noyau_selon(Groupe::Reseau, sur, &vide, &eth0(Lu::Valeur(0)));
        assert_eq!(c.probleme, Some(Niveau::Info), "{}", c.message);
        assert!(
            c.message.contains(propre)
                && c.message.contains("ne corrige pas encore")
                && !c.message.contains("conf.lo."),
            "{}",
            c.message
        );
        assert!(c.correctif.is_none(), "raccourci : signalé, pas corrigé");
        // L'interface route elle-même (son forwarding à 1) : elle ne suit les redirections que si `all` le permet
        // aussi, quel que soit ip_forward.
        assert!(
            noyau_selon(Groupe::Reseau, sur, &vide, &eth0(Lu::Valeur(1)))
                .probleme
                .is_none()
        );
        // Son forwarding illisible ou absent : nommé, non vérifié, jamais « corrects ».
        for f in [Lu::Illisible, Lu::Absent] {
            let c = noyau_selon(Groupe::Reseau, sur, &vide, &eth0(f));
            assert!(
                !c.verifie && c.message.contains("net.ipv4.conf.eth0.forwarding"),
                "{}",
                c.message
            );
        }
        // `default` à 1 : sa correction ferme l'interface, qui n'est pas dite à part, et rien ne dit « réglage
        // propre ».
        let c = noyau_selon(Groupe::Reseau, avec_default(Lu::Valeur(1)), &vide, &eth0(Lu::Valeur(0)));
        assert!(
            c.message.contains("net.ipv4.conf.default.accept_redirects = 1")
                && !c.message.contains("eth0")
                && !c.message.contains("propre réglage")
                && !c.message.contains("ne corrige pas encore"),
            "{}",
            c.message
        );
        // `default` illisible : l'interface est dite, sans « réglage propre », et `default` nommé non lu. Passe 6
        // (P5-noyau-04) : sans correction, une phrase neutre dit quoi faire, sans commande ; l'anglais aussi.
        let neutre = " Vanguard ne corrige pas encore une interface : la remettre à 0 là où son réglage a été posé (un fichier de /etc/sysctl.d, l'outil réseau), ou par `default` si elle n'a pas de réglage propre.";
        for default in [Lu::Illisible, Lu::Absent] {
            let c = noyau_selon(Groupe::Reseau, avec_default(default), &vide, &eth0(Lu::Valeur(0)));
            assert!(
                c.message
                    .contains("eth0.accept_redirects = 1 (cette interface suit les redirections ICMP)")
                    && c.message.contains(neutre)
                    && !c.message.contains("sudo")
                    && c.correctif.is_none(),
                "{}",
                c.message
            );
        }
        // Fin de passe 6 (cv-09) : un autre réglage faible, lui corrigé, ne fait pas taire la phrase de l'interface.
        let syncookies_faible = |c: &str| {
            if c == "net/ipv4/tcp_syncookies" {
                Lu::Valeur(0)
            } else {
                avec_default(Lu::Absent)(c)
            }
        };
        let c = noyau_selon(Groupe::Reseau, syncookies_faible, &vide, &eth0(Lu::Valeur(0)));
        assert!(
            c.message.contains("net.ipv4.tcp_syncookies = 0") && c.message.contains(neutre) && c.correctif.is_some(),
            "{}",
            c.message
        );
        let c = noyau_selon(Groupe::Reseau, avec_default(Lu::Illisible), &vide, &eth0(Lu::Valeur(0)));
        assert!(
            c.message.contains("Non lus") && c.message.contains("net.ipv4.conf.default.accept_redirects"),
            "{}",
            c.message
        );
        let en = crate::langue::en_anglais(|| {
            noyau_selon(Groupe::Reseau, avec_default(Lu::Illisible), &vide, &eth0(Lu::Valeur(0))).message
        });
        assert!(
            en.contains("Vanguard does not fix an interface yet: set it back to 0"),
            "{en}"
        );
        // Une interface IPv6 illisible, ou une interface IPv4 : jamais « corrects ».
        for (ipv6, ipv4) in [
            (
                Interfaces {
                    lues: Vec::new(),
                    non_lues: vec!["net.ipv6.conf.eth0.accept_redirects".into()],
                    forwarding: Vec::new(),
                },
                vide.clone(),
            ),
            // eth0 route elle-même : seul wlan0, illisible, reste.
            (
                vide.clone(),
                Interfaces {
                    forwarding: vec![("eth0".into(), Lu::Valeur(1))],
                    ..ipv4.clone()
                },
            ),
        ] {
            let c = noyau_selon(Groupe::Reseau, sur, &ipv6, &ipv4);
            assert!(!c.verifie && c.probleme.is_some(), "{}", c.message);
            assert!(c.message.contains(".accept_redirects"), "{}", c.message);
        }
        // Avec un autre réglage faible : sa correction seule, jamais l'interface.
        let c = noyau_selon(
            Groupe::Reseau,
            |c| {
                if c == "net/ipv4/tcp_syncookies" {
                    Lu::Valeur(0)
                } else {
                    sur(c)
                }
            },
            &vide,
            &eth0(Lu::Valeur(0)),
        );
        let k = c.correctif.expect("la correction du réglage faible");
        assert!(!k.commandes.concat().contains("eth0"), "{:?}", k.commandes);
        assert!(c.message.contains("eth0"), "{}", c.message);
        let en = crate::langue::en_anglais(|| noyau_selon(Groupe::Reseau, sur, &vide, &eth0(Lu::Valeur(0))).message);
        assert!(en.contains("by its own setting") && en.contains("does not fix"), "{en}");
    }

    /// Lot ES-2, passe 5 (P4-noyau-01, P4-noyau-02, P4-textes-02) : le noyau lit `accept_redirects` (IPv4 et IPv6)
    /// et `accept_source_route` en booléen (IN_DEV_ANDCONF, IN_DEV_ORCONF) : 2 ou -1 valent « oui », jugés faibles
    /// comme 1, la valeur lue affichée. Une interface IPv4 à une valeur non nulle, son forwarding à 0, est toujours
    /// dite, sauf quand `default`, lu « oui », est déjà faible (sa correction la couvre). sysrq et suid_dumpable
    /// gardent leur valeur exacte.
    #[test]
    fn cles_booleennes_jugees_comme_le_noyau() {
        let sur = |c: &str| {
            DURCISSEMENT
                .iter()
                .find(|d| d.0 == c)
                .map(|d| d.1)
                .or_else(|| INTERDITS.iter().find(|i| i.0 == c).map(|i| i.2))
                .map_or(Lu::Illisible, Lu::Valeur)
        };
        let vide = Interfaces::default();
        let avec = |cle: &'static str, v: i64| move |c: &str| if c == cle { Lu::Valeur(v) } else { sur(c) };
        for cle in [
            "net/ipv4/conf/all/accept_redirects",
            "net/ipv4/conf/default/accept_redirects",
            "net/ipv6/conf/default/accept_redirects",
            "net/ipv4/conf/all/accept_source_route",
            "net/ipv4/conf/default/accept_source_route",
        ] {
            for v in [2, -1] {
                let c = noyau_selon(Groupe::Reseau, avec(cle, v), &vide, &vide);
                assert_eq!(c.probleme, Some(Niveau::Info), "{cle} = {v} : {}", c.message);
                assert!(
                    c.message.contains(&format!("{} = {v} (", cle.replace('/', "."))) && c.correctif.is_some(),
                    "{}",
                    c.message
                );
            }
        }
        // Les autres gardent leur jugement : suid_dumpable sa valeur exacte, sysrq son masque (16, sous-masque de 176,
        // est sûr ; 2, la console, hors de lui, ne l'est plus depuis la passe 6).
        for (cle, v) in [("kernel/sysrq", 16), ("fs/suid_dumpable", 2)] {
            let c = noyau_selon(Groupe::Memoire, avec(cle, v), &vide, &vide);
            assert!(c.probleme.is_none(), "{cle} = {v} : {}", c.message);
        }
        // Les interfaces : une valeur non nulle compte, en IPv6 comme en IPv4.
        let i = |nom: &str, v: i64| (nom.to_string(), v);
        assert_eq!(redirections_ipv6(&[i("wlan0", 2)]), Some(2));
        assert_eq!(redirections_ipv6(&[i("lo", 1), i("wlan0", -1)]), Some(-1));
        assert_eq!(
            redirections_ipv4(&[i("eth0", 2), i("wlan0", -1), i("lo", 3), i("eth1", 0)]),
            [("eth0".to_string(), 2), ("wlan0".to_string(), -1)]
        );
        let d = crate::essais::Jetable::nouveau("noyau-booleen");
        for (chemin, valeur) in [
            ("kernel/ostype", "Linux\n"),
            ("net/ipv4/conf/eth0/accept_redirects", "2\n"),
            ("net/ipv4/conf/eth0/forwarding", "0\n"),
        ] {
            std::fs::create_dir_all(d.join(chemin).parent().unwrap()).unwrap();
            std::fs::write(d.join(chemin), valeur).unwrap();
        }
        let ipv4 = interfaces_dans(&d, "ipv4");
        assert_eq!(ipv4.forwarding, [("eth0".to_string(), Lu::Valeur(0))]);
        // Le cas de la régression : `default` à 2 ou -1, eth0 à 1, son forwarding à 0 : faible, jamais « corrects ».
        let eth0 = |v: i64| Interfaces {
            lues: vec![i("eth0", v)],
            non_lues: Vec::new(),
            forwarding: vec![("eth0".into(), Lu::Valeur(0))],
        };
        for v in [2, -1] {
            let c = noyau_selon(
                Groupe::Reseau,
                avec("net/ipv4/conf/default/accept_redirects", v),
                &vide,
                &eth0(1),
            );
            assert_eq!(c.probleme, Some(Niveau::Info), "{}", c.message);
            assert!(
                c.message
                    .contains(&format!("net.ipv4.conf.default.accept_redirects = {v} ("))
                    && !c.message.contains("propre réglage"),
                "{}",
                c.message
            );
        }
        // eth0 à 2, `default` à 0 : dite avec sa valeur, « par son propre réglage ».
        let c = noyau_selon(Groupe::Reseau, sur, &vide, &eth0(2));
        assert!(
            c.message
                .contains("net.ipv4.conf.eth0.accept_redirects = 2 (cette interface suit les redirections ICMP par son propre réglage)"),
            "{}",
            c.message
        );
    }

    /// Lot ES-2, passe 5 (P4-noyau-03, P4-textes-03, P4-textes-04) : une clé introuvable n'est « absente de ce
    /// noyau » que si le témoin se lit ET que le dossier de sa famille se liste, non vide (net/ipv4 pour une clé
    /// IPv4 ; net pour IPv6, que le noyau retire entier quand IPv6 est coupé ; kernel pour Yama ; fs ; dev). Un
    /// /proc/sys/net caché (vide) rend le réseau non vérifié. « Les autres réglages lus sont corrects » seulement si un
    /// autre réglage a été lu ; la cause de /proc/sys illisible n'est qu'un exemple.
    #[test]
    fn temoin_par_famille() {
        let d = crate::essais::Jetable::nouveau("noyau-famille");
        std::fs::create_dir_all(d.join("kernel")).unwrap();
        std::fs::write(d.join("kernel/ostype"), "Linux\n").unwrap();
        std::fs::create_dir_all(d.join("net")).unwrap();
        // net vide (un tmpfs posé dessus) : rien n'y est absent.
        for cle in ["net/ipv4/tcp_syncookies", "net/ipv6/conf/default/accept_redirects"] {
            assert_eq!(lire_proc(&d, cle), Lu::Illisible, "{cle}");
        }
        assert_eq!(lire_proc(&d, "fs/protected_fifos"), Lu::Illisible);
        let c = noyau_dans(Groupe::Reseau, &d);
        assert!(c.probleme.is_some() && !c.verifie, "{}", c.message);
        assert!(
            !c.message.contains("absent") && !c.message.contains("corrects"),
            "{}",
            c.message
        );
        assert_eq!(
            interfaces_dans(&d, "ipv4").non_lues,
            ["net.ipv4.conf.*.accept_redirects"]
        );
        // net/ipv4 là, sans IPv6 : IPv6 absent de ce noyau, rien à régler ; une clé IPv4 introuvable, absente.
        std::fs::create_dir_all(d.join("net/ipv4/conf/lo")).unwrap();
        std::fs::write(d.join("net/ipv4/conf/lo/accept_redirects"), "1\n").unwrap();
        assert_eq!(lire_proc(&d, "net/ipv6/conf/default/accept_redirects"), Lu::Absent);
        assert_eq!(lire_proc(&d, "net/ipv4/tcp_syncookies"), Lu::Absent);
        assert_eq!(interfaces_dans(&d, "ipv6"), Interfaces::default());
        assert_eq!(lire_proc(&d, "kernel/yama/ptrace_scope"), Lu::Absent);
        // Tout un groupe absent : la protection est dite, sans « les autres réglages lus ».
        let vide = Interfaces::default();
        let c = noyau_selon(Groupe::FichiersPartages, |_| Lu::Absent, &vide, &vide);
        assert!(
            c.message.contains("Protection absente de ce noyau") && !c.message.contains("autres réglages"),
            "{}",
            c.message
        );
        let en =
            crate::langue::en_anglais(|| noyau_selon(Groupe::FichiersPartages, |_| Lu::Absent, &vide, &vide).message);
        assert!(!en.contains("other settings"), "{en}");
        // La cause de /proc/sys illisible : un exemple, pas une certitude.
        let sans = d.join("sans-proc");
        let c = noyau_dans(Groupe::Memoire, &sans);
        assert!(
            c.message.contains("par exemple caché par un bac à sable"),
            "{}",
            c.message
        );
        let en = crate::langue::en_anglais(|| noyau_dans(Groupe::Memoire, &sans).message);
        assert!(en.contains("for example hidden by a sandbox"), "{en}");
    }

    /// Lot ES-2, passe 6 (P5-noyau-01) : une clé introuvable n'est absente de ce noyau que si son dossier le plus
    /// proche qui existe se liste, non vide. net/ipv6 vide (un masque posé dessus) sous un net lisible : le réseau est
    /// non vérifié, jamais « absent, rien à régler » ; kernel/yama vide : non lu. net/ipv6 retiré (ipv6.disable=1) :
    /// absent, rien à régler.
    #[test]
    fn dossier_plus_bas_cache_non_verifie() {
        let d = crate::essais::Jetable::nouveau("noyau-plus-bas");
        let ecrire = |cle: &str, v: &str| {
            let f = d.join(cle);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, format!("{v}\n")).unwrap();
        };
        ecrire("kernel/ostype", "Linux");
        ecrire("net/ipv4/tcp_syncookies", "1");
        for cle in ["accept_redirects", "accept_source_route"] {
            for i in ["all", "default", "lo"] {
                ecrire(&format!("net/ipv4/conf/{i}/{cle}"), "0");
            }
        }
        ecrire("net/ipv4/conf/default/rp_filter", "2");
        ecrire("net/ipv4/conf/all/rp_filter", "2");
        // Sans IPv6 du tout : absent, rien à régler (le constat reste correct).
        assert_eq!(lire_proc(&d, "net/ipv6/conf/default/accept_redirects"), Lu::Absent);
        let c = noyau_dans(Groupe::Reseau, &d);
        assert!(c.probleme.is_none() && c.verifie, "{}", c.message);
        // net/ipv6 là, mais vide : rien n'est prouvé absent.
        std::fs::create_dir_all(d.join("net/ipv6")).unwrap();
        assert_eq!(lire_proc(&d, "net/ipv6/conf/default/accept_redirects"), Lu::Illisible);
        assert_eq!(
            interfaces_dans(&d, "ipv6").non_lues,
            ["net.ipv6.conf.*.accept_redirects"]
        );
        let c = noyau_dans(Groupe::Reseau, &d);
        assert!(
            !c.verifie && !c.message.contains("Absents de ce noyau"),
            "{}",
            c.message
        );
        // kernel/yama vide : non lu ; absent seulement si kernel/yama n'existe pas.
        assert_eq!(lire_proc(&d, "kernel/yama/ptrace_scope"), Lu::Absent);
        std::fs::create_dir_all(d.join("kernel/yama")).unwrap();
        assert_eq!(lire_proc(&d, "kernel/yama/ptrace_scope"), Lu::Illisible);
    }

    /// Lot ES-2, fin de passe 6 (P6-cv-04) : une clé n'est absente que si le dossier le plus proche qui existe est
    /// son parent direct ou sa famille (net pour IPv6 : ipv6.disable=1). Un dossier intermédiaire présent, non vide,
    /// sans son enfant (net/ipv6 sans conf, que le noyau montre toujours avec IPv6) ne prouve rien : non vérifié.
    #[test]
    fn dossier_intermediaire_sans_enfant_non_verifie() {
        let d = crate::essais::Jetable::nouveau("noyau-intermediaire");
        let ecrire = |cle: &str, v: &str| {
            let f = d.join(cle);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, format!("{v}\n")).unwrap();
        };
        ecrire("kernel/ostype", "Linux");
        ecrire("net/ipv4/tcp_syncookies", "1");
        ecrire("net/ipv6/route/flush", "0");
        assert_eq!(lire_proc(&d, "net/ipv6/conf/default/accept_redirects"), Lu::Illisible);
        // Le parent direct là, sans la clé : absente de ce noyau.
        ecrire("net/ipv6/conf/default/autre", "0");
        assert_eq!(lire_proc(&d, "net/ipv6/conf/default/accept_redirects"), Lu::Absent);
        // conf là sans « default » : conf n'est ni le parent direct ni la famille.
        assert_eq!(lire_proc(&d, "net/ipv6/conf/lo/accept_redirects"), Lu::Illisible);
        // net/ipv6 retiré entier (ipv6.disable=1) : la famille, net, est le plus proche : absente.
        std::fs::remove_dir_all(d.join("net/ipv6")).unwrap();
        assert_eq!(lire_proc(&d, "net/ipv6/conf/default/accept_redirects"), Lu::Absent);
    }

    /// Chaque correction ajoute ses lignes (jamais le fichier réécrit) : deux règles corrigées ensemble ne
    /// s'effacent pas. Les clés sont réparties sans reste entre les trois règles.
    #[test]
    fn corrections_du_noyau_par_groupe() {
        let c = commandes_noyau(
            &[("kernel/dmesg_restrict", 0, 1, "x"), ("fs/protected_fifos", 0, 1, "y")],
            false,
        );
        assert_eq!(
            c,
            [
                format!(
                    "printf 'kernel.dmesg_restrict = 1\\nfs.protected_fifos = 1\\n' | sudo tee -a {SYSCTL_VANGUARD} >/dev/null"
                ),
                "sudo sysctl --system >/dev/null".to_string()
            ]
        );
        assert_eq!(commandes_noyau(&[], true).len(), 3);
        assert_eq!(Groupe::de("kernel/kptr_restrict"), Groupe::Memoire);
        assert_eq!(Groupe::de("fs/suid_dumpable"), Groupe::Memoire);
        assert_eq!(Groupe::de("fs/protected_regular"), Groupe::FichiersPartages);
        assert_eq!(Groupe::de("net/ipv4/tcp_syncookies"), Groupe::Reseau);
        assert_eq!(Groupe::de(REDIRECTIONS_IPV6), Groupe::Reseau);
        for g in [Groupe::Memoire, Groupe::FichiersPartages, Groupe::Reseau] {
            assert!(DURCISSEMENT.iter().any(|(c, _, _)| Groupe::de(c) == g) || g == Groupe::Reseau);
        }
    }

    /// Lot ES-2 : les vieux modules de terminal chargés à la demande de n'importe quel programme, et le routage par la
    /// source (IPv4, `all` et `default`), sont des réglages faibles, corrigés comme les autres (dans le fichier de
    /// Vanguard, jamais défaits) ; leur valeur sûre seule est admise dans ce fichier.
    #[test]
    fn terminal_et_routage_par_la_source() {
        let lu = |ldisc: i64, source: i64| {
            move |c: &str| {
                Some(match c {
                    "dev/tty/ldisc_autoload" => ldisc,
                    "net/ipv4/conf/all/accept_source_route" | "net/ipv4/conf/default/accept_source_route" => source,
                    "net/ipv4/conf/all/rp_filter" => 1,
                    "fs/suid_dumpable"
                    | "net/ipv4/conf/all/accept_redirects"
                    | "net/ipv4/conf/default/accept_redirects"
                    | "net/ipv6/conf/default/accept_redirects" => 0,
                    "kernel/sysrq" => 176,
                    _ => 2,
                })
            }
        };
        assert_eq!(reglages_faibles(lu(0, 0)), []);
        let noms: Vec<(&str, i64)> = reglages_faibles(lu(1, 1)).iter().map(|f| (f.0, f.2)).collect();
        assert_eq!(
            noms,
            [
                ("dev/tty/ldisc_autoload", 0),
                ("net/ipv4/conf/all/accept_source_route", 0),
                ("net/ipv4/conf/default/accept_source_route", 0)
            ]
        );
        assert_eq!(Groupe::de("dev/tty/ldisc_autoload"), Groupe::Memoire);
        assert_eq!(Groupe::de("net/ipv4/conf/all/accept_source_route"), Groupe::Reseau);
        for cle in [
            "dev/tty/ldisc_autoload",
            "net/ipv4/conf/all/accept_source_route",
            "net/ipv4/conf/default/accept_source_route",
        ] {
            assert!(cle_durcie(cle), "{cle}");
            assert!(valeur_durcie(cle, 0) && !valeur_durcie(cle, 1), "{cle}");
        }
        let c = juger_noyau(&reglages_faibles(lu(1, 0)), false, &[], &[], &[]);
        assert_eq!(c.probleme, Some(Niveau::Info), "{}", c.message);
        assert!(c.message.contains("dev.tty.ldisc_autoload = 1"), "{}", c.message);
        let k = c.correctif.expect("une correction");
        assert!(
            k.commandes[0].contains("dev.tty.ldisc_autoload = 0"),
            "{:?}",
            k.commandes
        );
        assert_eq!(k.comment_defaire(), crate::machine::Defaire::Protection);
    }

    /// `juger_io_uring` hors d'un groupe réglé et sans le fichier de la marche à suivre.
    fn io(lu: std::io::Result<String>, groupe: impl FnOnce() -> std::io::Result<String>) -> Constat {
        juger_io_uring(lu, groupe, |_| Membre::Non, || None)
    }

    // La forme du lecteur de /proc que `juger_io_uring` attend : aucun groupe réglé (-1).
    #[allow(clippy::unnecessary_wraps)]
    fn sans_groupe() -> std::io::Result<String> {
        Ok("-1\n".into())
    }

    /// Lot ES-2, passe 2 (P1-noyau-3), passe 4 (P3-noyau-05) : io_uring_disabled à 1 le réserve aussi au groupe
    /// `io_uring_group` ; un groupe réglé est nommé, jamais « fermé aux programmes ordinaires ». -1 ou réglage absent :
    /// fermé ; groupe illisible ou non numérique : non vérifié, jamais sain.
    #[test]
    fn io_uring_reserve_a_un_groupe_dit() {
        use std::io::{Error, ErrorKind};
        let c = io(Ok("1\n".into()), || Ok("1234\n".into()));
        assert!(
            c.message.contains("root") && c.message.contains("1234") && !c.message.contains("ordinaires"),
            "{}",
            c.message
        );
        let en = crate::langue::en_anglais(|| io(Ok("1".into()), || Ok("1234".into())).message);
        assert!(en.contains("group no. 1234"), "{en}");
        for groupe in [Ok("-1\n".to_string()), Err(Error::from(ErrorKind::NotFound))] {
            let c = io(Ok("1".into()), || groupe);
            assert!(c.message.contains("fermé aux programmes ordinaires"), "{}", c.message);
        }
        for groupe in [
            Err(Error::from(ErrorKind::PermissionDenied)),
            Ok("x".into()),
            Ok(String::new()),
        ] {
            let c = io(Ok("1".into()), || groupe);
            assert!(
                c.probleme.is_some() && !c.verifie && c.message.contains("non vérifié"),
                "{}",
                c.message
            );
            assert!(!c.message.contains("fermé"), "{}", c.message);
        }
        // 2 : fermé à tous, le groupe n'est pas lu.
        let c = io(Ok("2".into()), || panic!("groupe lu pour 2"));
        assert!(c.message.contains("fermé aux programmes ordinaires"), "{}", c.message);
    }

    /// Lot ES-2 : io_uring ouvert à tous est dit, et le couper seulement PROPOSÉ (une marche à suivre, jamais dans
    /// « Tout corriger » ni appliqué par Vanguard), avec ce que ça casse et comment revenir. Déjà fermé : sain. Réglage
    /// absent (noyau d'avant la 6.6, ou sans io_uring) : sans objet ; illisible ou d'une forme inconnue : non vérifié, jamais sain.
    #[test]
    fn io_uring_propose_jamais_impose() {
        use std::io::{Error, ErrorKind};
        let c = io(Ok("0\n".into()), sans_groupe);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), true), "{}", c.message);
        assert!(c.message.contains("io_uring"), "{}", c.message);
        let k = c.correctif.as_ref().expect("une marche à suivre");
        assert!(!k.automatique, "jamais dans « Tout corriger »");
        // Vanguard ne lance rien : la personne pose le fichier elle-même.
        assert!(k.commandes.is_empty(), "{:?}", k.commandes);
        // Quoi poser, ce que ça casse et comment revenir, dits en clair, dans les deux langues.
        // Passe 2 (P1-noyau-5, P1-textes-09) : les droits d'administrateur sont dits, la console texte aussi si le
        // terminal ne démarre plus ; aucun terminal ni programme nommé sans preuve.
        for (action, revenir, droits) in [
            (
                k.action.clone(),
                "supprimer ce fichier, puis redémarrer",
                "droits d'administrateur nécessaires",
            ),
            (
                crate::langue::en_anglais(|| io(Ok("0".into()), sans_groupe).correctif.unwrap().action),
                "delete that file, then restart",
                "administrator rights needed",
            ),
        ] {
            assert!(
                action.contains("QEMU")
                    && action.contains(IO_URING_VANGUARD)
                    && action.contains("kernel.io_uring_disabled = 2")
                    && action.contains(revenir)
                    && action.contains(droits)
                    && action.contains("Ctrl+Alt+F3")
                    && !action.contains("Node"),
                "{action}"
            );
        }
        for ferme in ["1", "2\n"] {
            let c = io(Ok(ferme.into()), sans_groupe);
            assert_eq!(
                (c.probleme, c.verifie, c.correctif.is_some()),
                (None, true, false),
                "{ferme}"
            );
        }
        let absent = io(Err(Error::from(ErrorKind::NotFound)), sans_groupe);
        assert_eq!(
            absent.precision,
            crate::modele::Precision::SansObjet(crate::modele::Absence::Plateforme)
        );
        for douteux in [
            io(Err(Error::from(ErrorKind::PermissionDenied)), sans_groupe),
            io(Ok("x".into()), sans_groupe),
            io(Ok("3".into()), sans_groupe),
        ] {
            assert!(!douteux.verifie && douteux.correctif.is_none(), "{}", douteux.message);
        }
        // Son fichier n'est pas celui du durcissement : une note ne peut pas y poser la clé, et Défaire ne le confond
        // pas avec une protection.
        assert_ne!(IO_URING_VANGUARD, SYSCTL_VANGUARD);
        assert!(!cle_durcie("kernel/io_uring_disabled"));
    }

    /// Lot ES-2, passe 3 (P2-noyau-textes-05, -06), passe 4 (P3-noyau-05, -06, P3-textes-05, -08) : io_uring à 1
    /// avec un groupe dont le processus est membre est ouvert à ses programmes (Info, la marche proposée) ;
    /// appartenance non lue, ou lancé en root : non vérifié, jamais « réservé ». À 2, « posé par » seulement si le
    /// fichier de la marche porte bien la ligne ; présent sans elle : « présent » ; le retour dit aussi « tout autre
    /// réglage qui le coupe ». La marche dit de noter le chemin avant d'essayer.
    #[test]
    fn io_uring_membre_et_retour() {
        let membre_de = |n: u32| move |g: u32| if g == n { Membre::Oui } else { Membre::Non };
        let c = juger_io_uring(Ok("1\n".into()), || Ok("1234\n".into()), membre_de(1234), || None);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), true), "{}", c.message);
        assert!(
            c.message.contains("1234") && c.message.contains("membre"),
            "{}",
            c.message
        );
        let k = c.correctif.expect("une marche à suivre");
        assert!(!k.automatique && k.commandes.is_empty(), "{:?}", k.commandes);
        assert!(k.action.contains("notez ce chemin avant d'essayer"), "{}", k.action);
        // Un autre groupe : réservé, sain.
        let c = juger_io_uring(Ok("1".into()), || Ok("1234".into()), membre_de(99), || None);
        assert!(c.probleme.is_none() && c.message.contains("1234"), "{}", c.message);
        // Les groupes du processus non lus, ou lancé en root : non vérifié, jamais « réservé » sain.
        for (membre, attendu) in [
            (Membre::NonLu, "ne se lisent pas"),
            (Membre::SousRoot, "appartenance de votre compte non vérifiée sous root"),
        ] {
            let c = juger_io_uring(Ok("1".into()), || Ok("1234".into()), |_| membre, || None);
            assert!(
                c.probleme.is_some() && !c.verifie && c.message.contains("1234") && c.message.contains(attendu),
                "{}",
                c.message
            );
        }
        // 2 posé par le fichier de la marche (relu, la ligne y est) : le retour rappelé, avec les autres réglages.
        let c = juger_io_uring(Ok("2".into()), sans_groupe, |_| Membre::Oui, || Some(true));
        assert!(c.probleme.is_none(), "{}", c.message);
        assert!(
            c.message.contains(&format!("posé par {IO_URING_VANGUARD}"))
                && c.message
                    .contains("supprimer ce fichier (et tout autre réglage qui le coupe)"),
            "{}",
            c.message
        );
        // Présent sans la ligne : jamais « posé par ».
        let c = juger_io_uring(Ok("2".into()), sans_groupe, |_| Membre::Oui, || Some(false));
        assert!(
            c.message
                .contains(&format!("le fichier {IO_URING_VANGUARD} est présent"))
                && !c.message.contains("posé par"),
            "{}",
            c.message
        );
        assert!(!io(Ok("2".into()), sans_groupe).message.contains(IO_URING_VANGUARD));
        // Le fichier relu pour de vrai : la ligne seule, ou autre chose.
        let d = crate::essais::Jetable::nouveau("io-uring-pose");
        let f = d.join("80-x.conf");
        assert_eq!(io_uring_pose(&f), None);
        std::fs::write(&f, "kernel.io_uring_disabled = 2\n").unwrap();
        assert_eq!(io_uring_pose(&f), Some(true));
        for autre in ["", "# kernel.io_uring_disabled = 2\n", "kernel.io_uring_disabled = 0\n"] {
            std::fs::write(&f, autre).unwrap();
            assert_eq!(io_uring_pose(&f), Some(false), "{autre:?}");
        }
        crate::langue::en_anglais(|| {
            let c = juger_io_uring(Ok("1".into()), || Ok("1234".into()), |_| Membre::Oui, || None);
            assert!(c.message.contains("which you are a member of"), "{}", c.message);
            assert!(
                c.correctif.unwrap().action.contains("note this path before trying"),
                "en"
            );
            let c = juger_io_uring(Ok("2".into()), sans_groupe, |_| Membre::Non, || Some(true));
            assert!(
                c.message
                    .contains("delete that file (and any other setting that turns it off)"),
                "{}",
                c.message
            );
            let c = juger_io_uring(Ok("1".into()), || Ok("7".into()), |_| Membre::SousRoot, || None);
            assert!(c.message.contains("not checked as root"), "{}", c.message);
        });
    }

    /// Lot ES-2, passe 3 (P2-noyau-textes-04) : les libellés de `default` disent ce que fait la valeur faible, sans
    /// parenthèse emboîtée dans celle du message.
    #[test]
    fn libelles_du_noyau() {
        let libelle = |cle: &str| INTERDITS.iter().find(|d| d.0 == cle).map(|d| d.3).unwrap();
        let (fr, en) = libelle("net/ipv4/conf/default/accept_redirects");
        assert!(
            fr.contains("sans réglage propre") && en.contains("no setting of their own"),
            "{fr} / {en}"
        );
        let (fr, en) = libelle("net/ipv4/conf/default/accept_source_route");
        assert!(
            fr.contains("tant que all reste à 0") && en.contains("as long as all stays at 0"),
            "{fr} / {en}"
        );
        let (fr, en) = libelle("dev/tty/ldisc_autoload");
        assert!(!fr.contains('(') && !en.contains('('), "{fr} / {en}");
    }

    #[test]
    fn redirections_en_ipv6() {
        let i = |nom: &str, v: i64| (nom.to_string(), v);
        assert_eq!(
            redirections_ipv6(&[i("all", 1), i("default", 1), i("lo", 1), i("eth0", 0)]),
            None
        );
        assert_eq!(redirections_ipv6(&[i("all", 0), i("wlan0", 1)]), Some(1));
        assert_eq!(redirections_ipv6(&[]), None);
    }
}
