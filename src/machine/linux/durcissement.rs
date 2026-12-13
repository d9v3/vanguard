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
pub(super) const INTERDITS: &[(&str, i64, i64, (&str, &str))] = &[
    (
        "fs/suid_dumpable",
        1,
        0,
        (
            "un programme root qui plante ne laisse pas sa mémoire lisible par tous",
            "a crashing root program does not leave its memory readable by all",
        ),
    ),
    (
        "kernel/sysrq",
        1,
        176,
        (
            "les touches magiques du noyau ne tuent ni ne vident la mémoire",
            "the kernel's magic keys neither kill programs nor dump memory",
        ),
    ),
    (
        "dev/tty/ldisc_autoload",
        1,
        0,
        (
            "un programme ne fait pas charger au noyau de vieux modules de terminal",
            "a program cannot make the kernel load old terminal modules",
        ),
    ),
    (
        "net/ipv4/conf/all/accept_redirects",
        1,
        0,
        (
            "le réseau ne peut pas détourner le trafic par des redirections ICMP",
            "the network cannot divert traffic with ICMP redirects",
        ),
    ),
    (
        "net/ipv4/conf/default/accept_redirects",
        1,
        0,
        (
            "pareil pour chaque interface réseau",
            "the same for each network interface",
        ),
    ),
    (
        "net/ipv6/conf/default/accept_redirects",
        1,
        0,
        (
            "pareil en IPv6 pour les interfaces à venir",
            "the same in IPv6 for interfaces to come",
        ),
    ),
    (
        "net/ipv4/conf/all/accept_source_route",
        1,
        0,
        (
            "un paquet ne choisit pas lui-même son chemin à travers l'ordinateur (routage par la source)",
            "a packet cannot choose its own path through the computer (source routing)",
        ),
    ),
    (
        "net/ipv4/conf/default/accept_source_route",
        1,
        0,
        (
            "pareil pour chaque interface réseau",
            "the same for each network interface",
        ),
    ),
    (
        "net/ipv4/conf/default/rp_filter",
        0,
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

/// Une interface IPv6 qui accepte les redirections, parmi (nom, valeur) ; `all`, `default` et la boucle locale à part.
pub(super) fn redirections_ipv6(interfaces: &[(String, i64)]) -> bool {
    interfaces
        .iter()
        .any(|(nom, v)| *v == 1 && !matches!(nom.as_str(), "all" | "default" | "lo"))
}

fn interfaces_ipv6() -> Vec<(String, i64)> {
    std::fs::read_dir("/proc/sys/net/ipv6/conf")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let v = std::fs::read_to_string(e.path().join("accept_redirects")).ok()?;
            Some((e.file_name().to_string_lossy().into_owned(), v.trim().parse().ok()?))
        })
        .collect()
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
        (v == risquee).then(|| (cle, v, sure, langue(role)))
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
    let mut faibles = reglages_faibles(|cle| {
        if Groupe::de(cle) != groupe {
            return None;
        }
        crate::socle::lire_texte(format!("/proc/sys/{cle}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    });
    let interfaces = interfaces_ipv6();
    let ipv6 = groupe == Groupe::Reseau && redirections_ipv6(&interfaces);
    if ipv6 {
        let role = if crate::langue::anglais() {
            "network interfaces in IPv6 do not follow ICMP redirects"
        } else {
            "les interfaces réseau en IPv6 ne suivent pas les redirections ICMP"
        };
        faibles.push((REDIRECTIONS_IPV6, 1, 0, role));
    }
    juger_noyau(groupe, &faibles, ipv6)
}

/// Le constat d'après les réglages faibles lus (et les redirections IPv6 suivies) : à part pour l'essayer sans /proc.
fn juger_noyau(groupe: Groupe, faibles: &[(&str, i64, i64, &str)], ipv6: bool) -> Constat {
    if faibles.is_empty() {
        return ok("Noyau durci", groupe.sain());
    }
    let niveau = if faibles.iter().any(|f| f.0 == "kernel/randomize_va_space") {
        Niveau::Moyen
    } else {
        Niveau::Info
    };
    let liste: Vec<String> = faibles
        .iter()
        .map(|(c, v, _, r)| format!("{} = {v} ({r})", c.replace('/', ".")))
        .collect();
    alerte(
        "Noyau durci",
        niveau,
        trf!("Réglages faibles : {}.", "Weak settings: {}.", liste.join(", ")),
    )
    .corriger(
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
/// aux programmes du groupe `io_uring_group`, à root sinon) et 2 sont déjà fermés. Réglage absent : rien à proposer ;
/// illisible ou d'une valeur inconnue : non vérifié, jamais sain.
pub(super) fn juger_io_uring(lu: std::io::Result<String>) -> Constat {
    const CAT: &str = "Noyau durci";
    let texte = match lu {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return crate::machine::sans_objet(
                CAT,
                crate::modele::Absence::Plateforme,
                tr!(
                    "Ce noyau n'a pas le réglage io_uring_disabled (Linux d'avant la 6.6) : rien à proposer.",
                    "This kernel has no io_uring_disabled setting (Linux before 6.6): nothing to offer."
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
    match texte.trim() {
        "1" | "2" => ok(
            CAT,
            tr!(
                "io_uring fermé aux programmes ordinaires.",
                "io_uring closed to ordinary programs."
            ),
        ),
        "0" => alerte(
            CAT,
            Niveau::Info,
            tr!(
                "io_uring est ouvert à tous les programmes : une partie du noyau qui a donné beaucoup de failles d'élévation de droits. Le couper est proposé, jamais imposé.",
                "io_uring is open to all programs: a part of the kernel that has had many privilege escalation flaws. Turning it off is offered, never imposed."
            ),
        )
        .manuel(
            trf!(
                "À essayer, si vous le voulez : couper io_uring pour tous en créant le fichier {IO_URING_VANGUARD} avec la seule ligne « kernel.io_uring_disabled = 2 », puis en redémarrant. Ce qui en a besoin sans solution de rechange ne démarre plus (certaines bases de données, QEMU réglé pour io_uring) ; la plupart des programmes (Node.js…) reviennent seuls à leur ancienne méthode. Pour revenir : supprimer ce fichier, puis redémarrer.",
                "To try, if you want: turn io_uring off for all by creating the file {IO_URING_VANGUARD} with the single line “kernel.io_uring_disabled = 2”, then restarting. What needs it with no fallback no longer starts (some databases, QEMU set up for io_uring); most programs (Node.js…) go back to their older method by themselves. To go back: delete that file, then restart."
            ),
            &[],
        ),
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

pub(super) fn io_uring() -> Constat {
    juger_io_uring(crate::socle::lire_texte("/proc/sys/kernel/io_uring_disabled"))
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
        for (groupe, faibles, ipv6) in [
            (Groupe::Memoire, vec![("kernel/yama/ptrace_scope", 0, 1, "x")], false),
            (Groupe::Memoire, vec![("kernel/randomize_va_space", 0, 2, "x")], false),
            (
                Groupe::FichiersPartages,
                vec![("fs/protected_symlinks", 0, 1, "x")],
                false,
            ),
            (Groupe::Reseau, vec![(REDIRECTIONS_IPV6, 1, 0, "x")], true),
        ] {
            let c = juger_noyau(groupe, &faibles, ipv6);
            let k = c.correctif.expect("une correction");
            assert_eq!(k.comment_defaire(), crate::machine::Defaire::Protection, "{faibles:?}");
        }
    }

    #[test]
    fn reglages_du_noyau() {
        let lu = |c: &str| Some(if c == "kernel/kptr_restrict" { 0 } else { 2 });
        let faibles = reglages_faibles(lu);
        assert_eq!(faibles.len(), 1);
        assert_eq!(faibles[0].0, "kernel/kptr_restrict");
        // Les protections de /tmp à 0 (noyau sans systemd pour les régler) : signalées.
        let tmp = reglages_faibles(|c| {
            Some(
                if c.starts_with("fs/protected_") && c != "fs/protected_symlinks" && c != "fs/protected_hardlinks" {
                    0
                } else {
                    2
                },
            )
        });
        let noms: Vec<&str> = tmp.iter().map(|f| f.0).collect();
        assert_eq!(noms, ["fs/protected_fifos", "fs/protected_regular"]);
        // Compteurs du processeur : 2 (noyau d'origine) et 3 (Debian) suffisent, 1 ou moins non.
        let compteurs = |v: i64| reglages_faibles(|c| Some(if c == "kernel/perf_event_paranoid" { v } else { 2 }));
        assert!(compteurs(2).is_empty() && compteurs(3).is_empty());
        assert_eq!(compteurs(1)[0].0, "kernel/perf_event_paranoid");
        assert_eq!(compteurs(-1)[0].2, 2);
        // Valeurs interdites : seulement la valeur risquée, remplacée par la valeur sûre.
        let lu = |suid: i64, sysrq: i64| {
            move |c: &str| {
                Some(match c {
                    "fs/suid_dumpable" => suid,
                    "kernel/sysrq" => sysrq,
                    _ => 2,
                })
            }
        };
        assert!(reglages_faibles(lu(0, 16)).is_empty() && reglages_faibles(lu(2, 176)).is_empty());
        let faibles = reglages_faibles(lu(1, 1));
        let noms: Vec<(&str, i64)> = faibles.iter().map(|f| (f.0, f.2)).collect();
        assert_eq!(noms, [("fs/suid_dumpable", 0), ("kernel/sysrq", 176)]);
        // Réseau : valeurs d'origine du noyau (redirections acceptées, filtre coupé) contre celles d'un système durci ;
        // le filtre strict (1) n'est jamais relâché.
        let reseau = |redirections: i64, filtre: i64| {
            reglages_faibles(move |c| {
                Some(match c {
                    "net/ipv4/conf/all/accept_redirects" | "net/ipv4/conf/default/accept_redirects" => redirections,
                    "net/ipv4/conf/default/rp_filter" | "net/ipv4/conf/all/rp_filter" => filtre,
                    _ => 2,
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
                _ => 2,
            })
        });
        assert_eq!(all_strict, []);
        let noms: Vec<(&str, i64)> = reseau(1, 0).iter().map(|f| (f.0, f.2)).collect();
        assert_eq!(
            noms,
            [
                ("net/ipv4/conf/all/accept_redirects", 0),
                ("net/ipv4/conf/default/accept_redirects", 0),
                ("net/ipv4/conf/default/rp_filter", 2)
            ]
        );
        // Réglage absent (noyau sans Yama…) : ni faible ni fort, on ne conclut pas.
        assert_eq!(reglages_faibles(|_| None), [] as [(&str, i64, i64, &str); 0]);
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
        let c = juger_noyau(Groupe::Memoire, &reglages_faibles(lu(1, 0)), false);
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

    /// Lot ES-2 : io_uring ouvert à tous est dit, et le couper seulement PROPOSÉ (une marche à suivre, jamais dans
    /// « Tout corriger » ni appliqué par Vanguard), avec ce que ça casse et comment revenir. Déjà fermé : sain. Réglage
    /// absent (noyau d'avant la 6.6) : sans objet ; illisible ou d'une forme inconnue : non vérifié, jamais sain.
    #[test]
    fn io_uring_propose_jamais_impose() {
        use std::io::{Error, ErrorKind};
        let c = juger_io_uring(Ok("0\n".into()));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), true), "{}", c.message);
        assert!(c.message.contains("io_uring"), "{}", c.message);
        let k = c.correctif.as_ref().expect("une marche à suivre");
        assert!(!k.automatique, "jamais dans « Tout corriger »");
        // Vanguard ne lance rien : la personne pose le fichier elle-même.
        assert!(k.commandes.is_empty(), "{:?}", k.commandes);
        // Quoi poser, ce que ça casse et comment revenir, dits en clair, dans les deux langues.
        for (action, revenir) in [
            (k.action.clone(), "supprimer ce fichier, puis redémarrer"),
            (
                crate::langue::en_anglais(|| juger_io_uring(Ok("0".into())).correctif.unwrap().action),
                "delete that file, then restart",
            ),
        ] {
            assert!(
                action.contains("QEMU")
                    && action.contains(IO_URING_VANGUARD)
                    && action.contains("kernel.io_uring_disabled = 2")
                    && action.contains(revenir),
                "{action}"
            );
        }
        for ferme in ["1", "2\n"] {
            let c = juger_io_uring(Ok(ferme.into()));
            assert_eq!(
                (c.probleme, c.verifie, c.correctif.is_some()),
                (None, true, false),
                "{ferme}"
            );
        }
        let absent = juger_io_uring(Err(Error::from(ErrorKind::NotFound)));
        assert_eq!(
            absent.precision,
            crate::modele::Precision::SansObjet(crate::modele::Absence::Plateforme)
        );
        for douteux in [
            juger_io_uring(Err(Error::from(ErrorKind::PermissionDenied))),
            juger_io_uring(Ok("x".into())),
            juger_io_uring(Ok("3".into())),
        ] {
            assert!(!douteux.verifie && douteux.correctif.is_none(), "{}", douteux.message);
        }
        // Son fichier n'est pas celui du durcissement : une note ne peut pas y poser la clé, et Défaire ne le confond
        // pas avec une protection.
        assert_ne!(IO_URING_VANGUARD, SYSCTL_VANGUARD);
        assert!(!cle_durcie("kernel/io_uring_disabled"));
    }

    #[test]
    fn redirections_en_ipv6() {
        let i = |nom: &str, v: i64| (nom.to_string(), v);
        assert!(!redirections_ipv6(&[
            i("all", 1),
            i("default", 1),
            i("lo", 1),
            i("eth0", 0)
        ]));
        assert!(redirections_ipv6(&[i("all", 0), i("wlan0", 1)]));
        assert!(!redirections_ipv6(&[]));
    }
}
