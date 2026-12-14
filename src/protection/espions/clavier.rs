//! Linux : qui lit le clavier ? Sous Wayland, un programme ordinaire ne voit pas les touches tapées ailleurs ; pour les
//! épier, un enregistreur de frappe ouvre directement le clavier, /dev/input/eventN (en root, ou depuis un compte du
//! groupe « input »). Les fichiers ouverts de chaque processus (`/proc/<pid>/fd`) le montrent, et /sys dit lesquels de
//! ces périphériques sont des claviers. Le compositeur, systemd-logind et les outils de remappage des touches en
//! tiennent aussi : reconnus et montrés, jamais cachés. Tout est lu dans /proc et /sys, sans lancer de commande.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use crate::risk::Niveau;

/// Les programmes qui lisent le clavier par nature : compositeurs Wayland et serveur X, gestion des sessions et des
/// touches spéciales (acpid), accessibilité (brltty), remappage et raccourcis, manettes et diffusion (Steam,
/// Sunshine, OBS). Comparés au nom de l'exécutable, sans égard à la casse ; au nom court du processus seulement quand
/// l'exécutable n'a pas pu être lu.
const LECTEURS_ATTENDUS: &[&str] = &[
    "hyprland",
    "sway",
    "kwin_wayland",
    "gnome-shell",
    "mutter",
    "xorg",
    "weston",
    "phoc",
    "river",
    "niri",
    "labwc",
    "wayfire",
    "cosmic-comp",
    "gamescope",
    "systemd-logind",
    "elogind",
    "seatd",
    "acpid",
    "brltty",
    "keyd",
    "kanata",
    "kmonad",
    "xremap",
    "udevmon",
    // interception-tools : udevmon lance « intercept -g », qui tient le clavier.
    "intercept",
    // libinput-gestures et fusuma passent par lui, sous le compte de la personne.
    "libinput-debug-events",
    // triggerhappy, installé d'office sur Raspberry Pi OS.
    "thd",
    "espanso",
    "logid",
    "ratbagd",
    "antimicrox",
    "steam",
    "sunshine",
    "obs",
];

/// Les lecteurs écrits en Python : leur exécutable est l'interpréteur, seul leur nom court (celui du script) les
/// reconnaît. Il se choisit aussi : ce n'est admis que pour un interpréteur, et pour ces noms seulement.
const SCRIPTS_ATTENDUS: &[&str] = &[
    "input-remapper",
    "input-remapper-service",
    "input-remapper-reader-service",
    "solaar",
    "sc-controller",
    "scc-daemon",
    "openrazer-daemon",
];

/// Un nom de la liste, sans égard à la casse ni au point de tête. Le noyau coupe le nom court à 15 octets
/// (« input-remapper- ») : un nom de 15 octets est aussi comparé au début des noms plus longs.
fn dans(liste: &[&str], nom: &str) -> bool {
    let n = nom.trim_start_matches('.');
    !n.is_empty()
        && liste.iter().any(|a| {
            a.eq_ignore_ascii_case(n)
                || (n.len() == 15 && a.len() > 15 && a.get(..15).is_some_and(|p| p.eq_ignore_ascii_case(n)))
        })
}

/// Un interpréteur (python3.14, perl…) : le programme qu'il fait tourner est un script.
fn interprete(exe: &str) -> bool {
    let bas = exe.to_ascii_lowercase();
    ["python", "perl", "ruby"].iter().any(|p| bas.starts_with(p)) || bas == "node"
}

/// Modules du noyau qui enregistrent les frappes : keysniffer (<https://github.com/jarun/keysniffer>).
const MODULES_ESPIONS: &[&str] = &["keysniffer"];

/// Un bit d'un masque de capacités de /sys (« 120013 », « 4057ff febeffdfffefffff fffffffffffffffe ») : des mots
/// hexadécimaux de 64 bits, le poids fort d'abord.
fn bits(masque: &str) -> Option<impl Fn(usize) -> bool> {
    let mots: Vec<u64> = masque
        .split_whitespace()
        .rev()
        .map(|m| u64::from_str_radix(m, 16))
        .collect::<Result<_, _>>()
        .ok()?;
    (!mots.is_empty()).then_some(move |n: usize| mots.get(n / 64).is_some_and(|m| m >> (n % 64) & 1 == 1))
}

/// Un clavier, d'après ses capacités : des touches (EV_KEY), et toutes les lettres et l'espace. Une souris (boutons
/// seulement) ou un bouton d'alimentation n'en est pas un.
fn est_clavier(ev: &str, key: &str) -> Option<bool> {
    const EV_KEY: usize = 1;
    // KEY_Q…KEY_P, KEY_A…KEY_L, KEY_Z…KEY_M, KEY_SPACE (linux/input-event-codes.h).
    let touches = (16..=25).chain(30..=38).chain(44..=50).chain([57]);
    Some(bits(ev)?(EV_KEY) && touches.into_iter().all(bits(key)?))
}

/// « event12 » pour un lien vers /dev/input/event12 ; rien pour un autre fichier ou une prise (« `socket:[1]` »).
pub(super) fn evenement(lien: &str) -> Option<&str> {
    let nom = lien.strip_prefix("/dev/input/")?;
    (nom.starts_with("event") && nom[5..].bytes().all(|o| o.is_ascii_digit()) && nom.len() > 5).then_some(nom)
}

/// Un programme qui tient un clavier ouvert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Lecteur {
    pub pid: u32,
    pub programme: String,
    /// Le chemin de son exécutable ; « (deleted) » à la fin quand le fichier a été effacé après le lancement.
    pub chemin: Option<String>,
    pub claviers: Vec<String>,
}

/// Le jugement d'un lecteur : `None` s'il est attendu (montré comme reconnu), sinon (niveau, raison).
pub(super) fn juger(l: &Lecteur, montages: &str) -> Option<(Niveau, String)> {
    let exe = l
        .chemin
        .as_deref()
        .map(|c| c.trim_end_matches(" (deleted)"))
        .and_then(|c| c.rsplit('/').next())
        .unwrap_or_default();
    // NixOS : wrapProgram lance le vrai programme sous le nom « .Hyprland-wrapped », depuis /nix/store.
    let exe = if l.chemin.as_deref().is_some_and(|c| c.starts_with("/nix/store/")) {
        exe.trim_start_matches('.').strip_suffix("-wrapped").unwrap_or(exe)
    } else {
        exe
    };
    if let Some(s) = super::connus::reconnu(&l.programme).or_else(|| super::connus::reconnu(exe)) {
        // Un contrôle parental ou une surveillance d'employeur peut être voulu : à regarder, pas « signes sérieux ».
        let niveau = if s.genre == super::connus::Genre::Espion {
            Niveau::Eleve
        } else {
            Niveau::Moyen
        };
        return Some((niveau, super::texte_genre(s)));
    }
    if let Some(c) = l.chemin.as_deref() {
        if c.ends_with(" (deleted)") {
            return Some((
                Niveau::Eleve,
                crate::tr!(
                    "programme effacé après son lancement",
                    "program deleted after it started"
                )
                .to_string(),
            ));
        }
        if let Some(ou) = crate::protection::sortantes::dossier_risque(c, montages) {
            return Some((Niveau::Eleve, crate::trf!("lancé depuis {ou}", "started from {ou}")));
        }
    }
    // Avant les noms : un nom attendu ne rachète pas un exécutable rangé dans un dossier caché.
    if l.chemin
        .as_deref()
        .is_some_and(|c| dossier_cache(c) && !crate::protection::sortantes::appimage(c, montages))
    {
        return Some((
            Niveau::Eleve,
            crate::tr!("lancé depuis un dossier caché", "started from a hidden folder").to_string(),
        ));
    }
    // Le nom court se choisit (prctl(PR_SET_NAME)) : quand l'exécutable est connu, c'est lui qui compte ; le nom
    // court ne sert que pour un script (l'exécutable est alors l'interpréteur) ou sans exécutable lisible.
    let attendu = if exe.is_empty() {
        dans(LECTEURS_ATTENDUS, &l.programme) || dans(SCRIPTS_ATTENDUS, &l.programme)
    } else if interprete(exe) {
        dans(SCRIPTS_ATTENDUS, &l.programme)
    } else {
        dans(LECTEURS_ATTENDUS, exe)
    };
    if attendu {
        return None;
    }
    Some((
        Niveau::Moyen,
        crate::tr!(
            "programme inconnu qui lit le clavier",
            "unknown program reading the keyboard"
        )
        .to_string(),
    ))
}

/// Un exécutable rangé dans un dossier caché (« ~/.cache/x ») ou caché lui-même (« ~/bin/.x »), hors des dossiers où
/// les programmes du compte s'installent d'ordinaire (~/.local/bin, ~/.cargo/bin ; Steam dans ~/.local/share/Steam).
/// Seule exception pour le nom : les enveloppes de NixOS (« /nix/store/…/bin/.Hyprland-wrapped »).
fn dossier_cache(chemin: &str) -> bool {
    let ordinaires = ["/.local/bin/", "/.cargo/bin/", "/.local/share/Steam/", "/.steam/"];
    let cache = |p: &str| p.starts_with('.') && p.len() > 1;
    let (dossier, fichier) = chemin.rsplit_once('/').unwrap_or(("", chemin));
    let enveloppe_nix = chemin.starts_with("/nix/store/") && fichier.ends_with("-wrapped");
    (dossier.split('/').any(cache) || (cache(fichier) && !enveloppe_nix))
        && !ordinaires.iter().any(|o| chemin.contains(o))
}

/// Un module du noyau enregistreur de frappes, dans le contenu de /proc/modules.
pub(super) fn module_espion(modules: &str) -> Option<&'static str> {
    MODULES_ESPIONS
        .iter()
        .copied()
        .find(|m| modules.lines().any(|l| l.split_whitespace().next() == Some(*m)))
}

/// Le groupe effectif (deuxième valeur de Gid) peut manquer parmi les groupes supplémentaires.
pub(super) fn dans_le_groupe_input(group: &str, status: &str) -> bool {
    let Some(gid) = group.lines().find_map(|l| {
        let mut champs = l.split(':');
        (champs.next() == Some("input")).then(|| champs.nth(1)).flatten()
    }) else {
        return false;
    };
    status.lines().any(|l| {
        l.strip_prefix("Groups:")
            .is_some_and(|g| g.split_whitespace().any(|n| n == gid))
            || l.strip_prefix("Gid:")
                .is_some_and(|g| g.split_whitespace().nth(1) == Some(gid))
    })
}

/// (Nom du clavier, examen complet). Un nom manquant ne doit pas cacher un clavier reconnu.
#[cfg(target_os = "linux")]
fn peripherique(ev: &str, lire: impl Fn(&str) -> std::io::Result<String>) -> (Option<String>, bool) {
    let clavier = lire("capabilities/ev").ok().and_then(|masque| {
        let touches = lire("capabilities/key").ok();
        est_clavier(&masque, touches.as_deref().unwrap_or_default())
    });
    match clavier {
        None => (None, false),
        Some(false) => (None, true),
        Some(true) => match lire("name") {
            Ok(nom) if !nom.trim().is_empty() => (Some(crate::ui::affichable(nom.trim())), true),
            _ => (Some(ev.to_string()), false),
        },
    }
}

/// Un seul doute par processus. La première entrée au-delà de la limite suffit à établir la coupure.
#[cfg(target_os = "linux")]
fn claviers_ouverts(
    fichiers: impl Iterator<Item = std::io::Result<std::path::PathBuf>>,
    limite: usize,
    lire_lien: impl Fn(std::path::PathBuf) -> std::io::Result<std::path::PathBuf>,
    mut clavier: impl FnMut(&str) -> (Option<String>, bool),
) -> (Vec<String>, bool) {
    let mut claviers = Vec::new();
    let mut complet = true;
    for (i, fichier) in fichiers.enumerate() {
        if i >= limite {
            complet = false;
            break;
        }
        let Ok(fichier) = fichier else {
            complet = false;
            continue;
        };
        match lire_lien(fichier) {
            // Un descripteur fermé entre-temps n'est pas une erreur de parcours.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => complet = false,
            Ok(l) => {
                if let Some(ev) = evenement(&l.to_string_lossy()) {
                    let (nom, lu) = clavier(ev);
                    complet &= lu;
                    claviers.extend(nom);
                }
            }
        }
    }
    claviers.sort();
    claviers.dedup();
    (claviers, complet)
}

/// Les programmes qui tiennent un clavier, et le nombre de processus dont les fichiers ouverts n'ont pas pu être lus
/// (ceux des autres comptes, sans root). Au plus 4 096 processus et 4 096 fichiers par processus : au-delà, ce qui
/// reste n'est pas lu et compte comme illisible.
#[cfg(target_os = "linux")]
pub(super) fn lecteurs() -> (Vec<Lecteur>, usize) {
    use std::collections::HashMap;
    const PROCESSUS_MAX: usize = 4096;
    const FICHIERS_MAX: usize = 4096;
    let soi = std::process::id();
    // Chaque périphérique n'est jugé qu'une fois : (clavier ?, nom).
    let mut vus = HashMap::new();
    let mut clavier = |ev: &str| {
        vus.entry(ev.to_string())
            .or_insert_with(|| {
                let dossier = format!("/sys/class/input/{ev}/device");
                peripherique(ev, |f| std::fs::read_to_string(format!("{dossier}/{f}")))
            })
            .clone()
    };
    let (mut lecteurs, mut illisibles) = (Vec::new(), 0usize);
    // /proc illisible : aucun processus n'a pu être regardé, ce qui se dit (un illisible), au lieu d'une liste vide
    // qui passait pour « aucun lecteur du clavier ».
    let Some(pids) = crate::socle::processus::pids() else {
        return (lecteurs, 1);
    };
    for (i, pid) in pids.into_iter().enumerate() {
        if pid == soi {
            continue;
        }
        if i >= PROCESSUS_MAX {
            illisibles = illisibles.saturating_add(1);
            continue;
        }
        let fd = match std::fs::read_dir(format!("/proc/{pid}/fd")) {
            Ok(fd) => fd,
            // Le processus a fini entre-temps : rien à dire.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                illisibles = illisibles.saturating_add(1);
                continue;
            }
        };
        let fichiers = fd.map(|e| e.map(|e| e.path()));
        let (claviers, complet) = claviers_ouverts(fichiers, FICHIERS_MAX, std::fs::read_link, &mut clavier);
        if !complet {
            illisibles = illisibles.saturating_add(1);
        }
        if claviers.is_empty() {
            continue;
        }
        lecteurs.push(Lecteur {
            pid,
            programme: crate::socle::processus::nom_court(pid).map_or_default(|n| crate::ui::affichable(&n)),
            chemin: crate::socle::processus::programme(pid).map(|c| c.to_string_lossy().into_owned()),
            claviers,
        });
    }
    (lecteurs, illisibles)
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
    fn groupe_effectif_input() {
        let groupe = "input:x:994:alice\n";
        assert!(dans_le_groupe_input(groupe, "Gid:\t42 994 42 42\nGroups:\t10 998\n"));
        assert!(!dans_le_groupe_input(groupe, "Gid:\t994 42 994 42\nGroups:\t10\n"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lecture_incomplete_et_clavier_reconnu() {
        use std::io::ErrorKind::PermissionDenied;
        let ev = "event3";
        let connu = |_: &str| (Some("clavier".to_string()), true);
        let lien = || Ok("/dev/input/event3".into());
        let erreur = || Err(PermissionDenied.into());
        let lire = |f: &str| match f {
            "capabilities/ev" => Ok("3".into()),
            "capabilities/key" => Ok("fffffffffffffffe".into()),
            _ => Err(PermissionDenied.into()),
        };
        assert_eq!(peripherique(ev, lire), (Some(ev.into()), false));
        assert_eq!(peripherique(ev, |_| Err(PermissionDenied.into())), (None, false));
        assert_eq!(
            peripherique(ev, |f| if f.ends_with("key") {
                Err(PermissionDenied.into())
            } else {
                lire(f)
            }),
            (None, false)
        );
        let (vus, complet) = claviers_ouverts([erreur(), lien(), erreur(), lien()].into_iter(), 4, Ok, connu);
        assert_eq!(vus, ["clavier"]);
        assert!(!complet);
        assert!(!claviers_ouverts([lien()].into_iter(), 1, Ok, |_| (None, false)).1);
        assert!(claviers_ouverts([lien(), lien()].into_iter(), 2, Ok, connu).1);
        let appels = std::cell::Cell::new(0);
        let lire_lien = |p| {
            appels.set(appels.get() + 1);
            Ok(p)
        };
        assert!(!claviers_ouverts([lien(), lien()].into_iter(), 1, lire_lien, connu).1);
        assert_eq!(appels.get(), 1);
        assert!(
            claviers_ouverts(
                [lien()].into_iter(),
                1,
                |_| Err(std::io::ErrorKind::NotFound.into()),
                connu
            )
            .1
        );
        assert!(!claviers_ouverts([lien()].into_iter(), 1, |_| Err(PermissionDenied.into()), connu).1);
    }

    #[test]
    fn claviers_reconnus_par_leurs_capacites() {
        // Relevées sur un vrai ordinateur : un clavier, la souris G600 (boutons seulement), un bouton d'alimentation.
        assert_eq!(
            est_clavier("120013", "4057ff febeffdfffefffff fffffffffffffffe"),
            Some(true)
        );
        assert_eq!(est_clavier("17", "ffff0000 0 0 0 0"), Some(false));
        assert_eq!(est_clavier("3", ""), None);
        assert_eq!(est_clavier("illisible", "1"), None);
        assert_eq!(est_clavier("120013", "1"), Some(false));
        // Des touches sans EV_KEY : pas un clavier.
        assert_eq!(
            est_clavier("4", "4057ff febeffdfffefffff fffffffffffffffe"),
            Some(false)
        );
        assert_eq!(evenement("/dev/input/event12"), Some("event12"));
        assert_eq!(evenement("/dev/input/mice"), None);
        assert_eq!(evenement("/dev/input/event"), None);
        assert_eq!(evenement("socket:[1]"), None);
    }

    #[test]
    fn lecteurs_attendus_ou_suspects() {
        let lecteur = |programme: &str, chemin: &str| Lecteur {
            pid: 42,
            programme: programme.into(),
            chemin: Some(chemin.into()),
            claviers: vec!["Clavier".into()],
        };
        assert_eq!(juger(&lecteur("Hyprland", "/usr/bin/Hyprland"), ""), None);
        assert_eq!(
            juger(&lecteur("systemd-logind", "/usr/lib/systemd/systemd-logind"), ""),
            None
        );
        assert_eq!(
            juger(&lecteur("x", "/home/alice/Téléchargements/x"), "").map(|j| j.0),
            Some(Niveau::Eleve)
        );
        assert_eq!(
            juger(&lecteur("outil", "/home/alice/.cache/outil"), "").map(|j| j.0),
            Some(Niveau::Eleve)
        );
        assert_eq!(
            juger(&lecteur("outil", "/usr/bin/outil (deleted)"), "").map(|j| j.0),
            Some(Niveau::Eleve)
        );
        assert_eq!(
            juger(&lecteur("logkeys", "/usr/bin/logkeys"), "").map(|j| j.0),
            Some(Niveau::Eleve)
        );
        assert_eq!(
            juger(&lecteur("outil", "/usr/bin/outil"), "").map(|j| j.0),
            Some(Niveau::Moyen)
        );
        // Un nom attendu lancé d'un endroit louche reste suspect.
        assert_eq!(
            juger(&lecteur("steam", "/tmp/steam"), "").map(|j| j.0),
            Some(Niveau::Eleve)
        );
        // Steam installé dans le dossier du compte, un outil dans ~/.local/bin : pas « caché ».
        assert_eq!(
            juger(
                &lecteur("steam", "/home/alice/.local/share/Steam/ubuntu12_32/steam"),
                ""
            ),
            None
        );
        assert_eq!(
            juger(&lecteur("outil", "/home/alice/.local/bin/outil"), "").map(|j| j.0),
            Some(Niveau::Moyen)
        );
        // Un nom attendu ne rachète pas un exécutable rangé dans un dossier caché.
        for (nom, chemin) in [
            ("steam", "/home/alice/.config/x/steam"),
            ("obs", "/home/alice/.cache/obs/obs"),
            ("Hyprland", "/home/alice/.cache/.k/kl"),
            ("Hyprland", "/home/alice/.cache/x"),
        ] {
            assert_eq!(
                juger(&lecteur(nom, chemin), "").map(|j| j.0),
                Some(Niveau::Eleve),
                "{nom} {chemin}"
            );
        }
        // Le nom court se choisit (prctl) : seul l'exécutable compte quand il est connu.
        assert_eq!(
            juger(&lecteur("systemd-logind", "/usr/local/sbin/kl"), "").map(|j| j.0),
            Some(Niveau::Moyen)
        );
        assert_eq!(
            juger(&lecteur("x", "/usr/local/bin/x"), "").map(|j| j.0),
            Some(Niveau::Moyen)
        );
        // Les services écrits en Python : l'exécutable est l'interpréteur, le nom court (coupé à 15 octets par le
        // noyau) les reconnaît.
        assert_eq!(juger(&lecteur("input-remapper-", "/usr/bin/python3.14"), ""), None);
        assert_eq!(juger(&lecteur("solaar", "/usr/bin/python3"), ""), None);
        for (nom, chemin) in [
            ("elogind", "/usr/lib/elogind/elogind"),
            ("seatd", "/usr/bin/seatd"),
            ("brltty", "/usr/bin/brltty"),
        ] {
            assert_eq!(juger(&lecteur(nom, chemin), ""), None, "{nom}");
        }
        // NixOS : les compositeurs enveloppés par wrapProgram ne sont pas « cachés ».
        for chemin in [
            "/nix/store/abc123-hyprland-0.50/bin/.Hyprland-wrapped",
            "/nix/store/abc123-gnome-shell-48/bin/.gnome-shell-wrapped",
            "/nix/store/abc123-kwin-6.4/bin/.kwin_wayland-wrapped",
        ] {
            assert_eq!(juger(&lecteur("x", chemin), ""), None, "{chemin}");
        }
        // Une enveloppe ailleurs que dans /nix/store, ou un programme caché lui-même, reste suspect.
        for chemin in ["/home/alice/bin/.Hyprland-wrapped", "/home/alice/bin/.x"] {
            assert_eq!(
                juger(&lecteur("x", chemin), "").map(|j| j.0),
                Some(Niveau::Eleve),
                "{chemin}"
            );
        }
        // Remappage et gestes : interception-tools, libinput-gestures, triggerhappy, openrazer.
        for (nom, chemin) in [
            ("intercept", "/usr/bin/intercept"),
            ("libinput-debug-", "/usr/lib/libinput/libinput-debug-events"),
            ("thd", "/usr/sbin/thd"),
            ("openrazer-daemo", "/usr/bin/python3.12"),
        ] {
            assert_eq!(juger(&lecteur(nom, chemin), ""), None, "{nom}");
        }
        assert_eq!(
            juger(&lecteur("intercept", "/home/alice/.cache/intercept"), "").map(|j| j.0),
            Some(Niveau::Eleve)
        );
        // Sans exécutable lisible, le nom court seul.
        let sans_chemin = Lecteur {
            chemin: None,
            ..lecteur("Hyprland", "")
        };
        assert_eq!(juger(&sans_chemin, ""), None);
        // Une surveillance d'employeur ou un contrôle parental : à regarder, pas « signes sérieux ».
        assert_eq!(
            juger(&lecteur("teramind", "/opt/teramind/teramind"), "").map(|j| j.0),
            Some(Niveau::Moyen)
        );
        assert_eq!(
            module_espion("keysniffer 16384 0 - Live 0x0\nnvidia 1 0 - Live 0x0\n"),
            Some("keysniffer")
        );
        assert_eq!(module_espion("nvidia 1 0 - Live 0x0\n"), None);
        let group = "wheel:x:998:alice\ninput:x:994:alice\n";
        assert!(dans_le_groupe_input(group, "Name:\tx\nGroups:\t10 994 998 \n"));
        assert!(!dans_le_groupe_input(group, "Groups:\t10 998\n"));
        assert!(!dans_le_groupe_input("wheel:x:998:\n", "Groups:\t994\n"));
    }
}
