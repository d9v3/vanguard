//! Bac à sable : lancer un programme inconnu à l'écart du reste. Linux : bubblewrap (ou firejail), système en
//! lecture seule, dossier personnel et /tmp vides, pas de réseau, programme copié dans un dossier jetable.
//! Windows : Windows Sandbox, une machine jetable effacée à la fermeture, dossier du programme en lecture seule,
//! réseau coupé.

use std::path::{Path, PathBuf};

use crate::ui::*;

/// Dossier jetable qui reçoit une copie du programme (le bac à sable n'écrit jamais à côté de l'original). Créé de
/// façon exclusive, sous un nom imprévisible et réservé à l'utilisateur : dans un /tmp partagé, un dossier préparé
/// d'avance par un autre compte (avec un lien piégé au nom du programme) aurait fait écraser un de tes fichiers par
/// la copie.
pub(crate) fn dossier_jetable() -> std::io::Result<PathBuf> {
    static COMPTEUR: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = COMPTEUR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let dossier = std::env::temp_dir().join(format!("vanguard-bac-{}-{nanos}-{n}", std::process::id()));
    #[cfg_attr(windows, allow(unused_mut))]
    let mut createur = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut createur, 0o700);
    createur.create(&dossier)?;
    Ok(dossier)
}

/// Arguments de bubblewrap. /run est masqué en entier : un système en lecture seule laisse quand même se connecter
/// aux sockets qu'il contient, et le réseau coupé ne touche pas aux sockets à chemin. Le bus du système s'y trouvait
/// (NetworkManager, logind, polkit : changer le réseau de l'ordinateur, ouvrir une vraie fenêtre de mot de passe),
/// comme les sockets de Docker, libvirt ou podman (root pour qui est dans leur groupe) et les disques montés sous
/// /run/media. Dans la session (/run/user/…), le bus de session permettrait de demander à systemd, hors du bac, de
/// lancer un programme : seul l'affichage Wayland en est rendu visible. `var_run` : /var/run est un vrai dossier
/// (vieux systèmes ; ailleurs, c'est un lien vers /run, masqué avec lui).
#[cfg(any(target_os = "linux", test))]
fn arguments_bwrap(
    jetable: &Path,
    programme: &Path,
    session: Option<&str>,
    wayland: Option<&str>,
    var_run: bool,
) -> Vec<String> {
    let mut a: Vec<String> = [
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/home",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/root",
        "--tmpfs",
        "/run",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    if var_run {
        a.extend(["--tmpfs".into(), "/var/run".into()]);
    }
    if let Some(s) = session {
        a.extend(["--tmpfs".into(), s.into()]);
        if let Some(w) = wayland {
            let socket = format!("{s}/{w}");
            a.extend(["--ro-bind-try".into(), socket.clone(), socket]);
        }
    }
    let j = jetable.display().to_string();
    a.extend([
        "--bind".into(),
        j.clone(),
        j.clone(),
        "--chdir".into(),
        j.clone(),
        "--setenv".into(),
        "HOME".into(),
        j,
    ]);
    a.push(programme.display().to_string());
    a
}

/// Les arguments de bubblewrap pour une extension lancée avec `--isole` : la recette du bac à sable (système en
/// lecture seule, /home, /tmp et /run masqués, pas de réseau, aucune capacité), puis le dossier personnel masqué lui
/// aussi (où qu'il soit) : un montage en lecture seule n'empêcherait ni de joindre une socket (Bitwarden, Docker
/// Desktop, un agent SSH) ni d'écrire dans un tube (celui de Steam), et un programme hors du bac agirait pour
/// l'extension. Seuls restent le dossier jetable (la seule écriture permise, HOME) et le dossier de l'extension, en
/// lecture seule, comme dossier courant. Une socket posée dans le dossier de l'extension elle-même resterait
/// joignable : il est à la personne, et une copie (celle qui tourne) n'en a pas. `None` : bubblewrap n'est pas là.
#[cfg(target_os = "linux")]
pub(crate) fn arguments_extension(jetable: &Path, dossier: &Path, commande: &[String]) -> Option<Vec<String>> {
    let programme = commande.first()?;
    if !present("bwrap") {
        return None;
    }
    let session = std::env::var("XDG_RUNTIME_DIR").ok();
    let var_run = std::fs::symlink_metadata("/var/run").is_ok_and(|m| m.is_dir());
    let mut a = arguments_bwrap(jetable, Path::new(programme), session.as_deref(), None, var_run);
    // Le programme, le dossier courant et HOME de la recette sont remplacés : ceux de l'extension suivent.
    a.pop();
    if let Some(i) = a.iter().rposition(|x| x == "--chdir") {
        a.truncate(i);
    }
    let (j, d) = (jetable.display().to_string(), dossier.display().to_string());
    if let Some(maison) = crate::socle::personnel::dossier_personnel() {
        a.extend(["--tmpfs".into(), maison.display().to_string()]);
    }
    // Après le masquage (le jetable et le dossier sont souvent dans le dossier personnel) : d'abord le jetable en
    // écriture, puis le dossier de l'extension par-dessus, en lecture seule.
    a.extend([
        "--bind".into(),
        j.clone(),
        j.clone(),
        "--ro-bind".into(),
        d.clone(),
        d.clone(),
    ]);
    a.extend(["--chdir".into(), d, "--setenv".into(), "HOME".into(), j]);
    a.extend(commande.iter().cloned());
    Some(a)
}

/// Fichier de configuration de Windows Sandbox : dossier du programme en lecture seule, réseau coupé, programme
/// lancé à l'ouverture.
#[cfg(any(windows, test))]
fn configuration_wsb(dossier: &str, nom: &str) -> String {
    let echapper = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    format!(
        "<Configuration>\r\n  <Networking>Disable</Networking>\r\n  <MappedFolders>\r\n    <MappedFolder>\r\n      \
         <HostFolder>{}</HostFolder>\r\n      <SandboxFolder>C:\\Users\\WDAGUtilityAccount\\Desktop\\Programme</SandboxFolder>\r\n      \
         <ReadOnly>true</ReadOnly>\r\n    </MappedFolder>\r\n  </MappedFolders>\r\n  <LogonCommand>\r\n    \
         <Command>explorer.exe C:\\Users\\WDAGUtilityAccount\\Desktop\\Programme\\{}</Command>\r\n  </LogonCommand>\r\n</Configuration>\r\n",
        echapper(dossier),
        echapper(nom)
    )
}

/// Le bac à sable (bwrap, firejail) est-il dans le PATH ? Lu sur le disque, sans lancer de shell.
#[cfg(target_os = "linux")]
fn present(cmd: &str) -> bool {
    crate::machine::linux::natif::present(cmd)
}

/// « vanguard isoler `<fichier>` » : lance le programme dans un bac à sable.
pub fn isoler(fichier: &Path) {
    titre(tr!("Bac à sable", "Sandbox"));
    // Le programme à isoler porte le nom que son auteur a choisi : montré, il est rendu inoffensif.
    let source = match fichier
        .canonicalize()
        .and_then(|p| std::fs::metadata(&p).map(|m| (p, m)))
    {
        Ok((p, m)) if m.is_file() => p,
        Ok(_) => {
            trp!(
                "  ✖ Ce n'est pas un fichier : {}",
                "  ✖ Not a file: {}",
                chemin_affichable(fichier)
            );
            return;
        }
        Err(e) => {
            let probleme = match e.kind() {
                std::io::ErrorKind::NotFound => tr!("Fichier introuvable", "File not found"),
                std::io::ErrorKind::PermissionDenied => tr!("Accès refusé", "Access denied"),
                _ => tr!("Fichier inaccessible", "File inaccessible"),
            };
            println!("  ✖ {probleme} : {}", chemin_affichable(fichier));
            return;
        }
    };
    lancer(&source);
}

/// Le dossier jetable et, dedans, la copie exécutable du programme ; `None` (déjà dit) si l'un des deux manque.
/// `reel` : le chemin réel du dossier, sans lien.
#[cfg(unix)]
fn copie_jetable(source: &Path, reel: bool) -> Option<(PathBuf, PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    let Ok(jetable) = dossier_jetable() else {
        trp!(
            "  ✖ Dossier jetable impossible à créer.",
            "  ✖ Could not create the disposable folder."
        );
        return None;
    };
    let nom = source.file_name().unwrap_or_default();
    let jetable = if reel {
        jetable.canonicalize().unwrap_or(jetable)
    } else {
        jetable
    };
    let copie = jetable.join(nom);
    if std::fs::copy(source, &copie)
        .and_then(|_| std::fs::set_permissions(&copie, std::fs::Permissions::from_mode(0o755)))
        .is_err()
    {
        trp!(
            "  ✖ Copie exécutable impossible dans le dossier jetable.",
            "  ✖ Could not prepare an executable copy in the disposable folder."
        );
        dire_le_nettoyage(&jetable);
        return None;
    }
    Some((jetable, copie))
}

/// Même si la préparation échoue, annoncer toute copie restée sur le disque.
fn nettoyage_refuse(jetable: &Path) -> String {
    trf!(
        "  ✖ Nettoyage non confirmé. Vérifiez le dossier jetable {}.",
        "  ✖ Cleanup not confirmed. Check the disposable folder {}.",
        chemin_affichable(jetable)
    )
}

#[cfg(unix)]
fn nettoyer(jetable: &Path) -> Result<(), String> {
    std::fs::remove_dir_all(jetable).map_err(|_| nettoyage_refuse(jetable))
}

#[cfg(unix)]
fn dire_le_nettoyage(jetable: &Path) {
    if let Err(message) = nettoyer(jetable) {
        println!("{message}");
    }
}

fn bilan(statut: &std::io::Result<std::process::ExitStatus>, nettoyage: Result<(), String>) -> String {
    let fin = match statut {
        Ok(s) if s.success() && nettoyage.is_ok() => trf!(
            "  {VERT}✔{RESET} Le lanceur a terminé avec succès.",
            "  {VERT}✔{RESET} The launcher finished successfully."
        ),
        Ok(s) if s.success() => tr!(
            "  Le lanceur a terminé avec succès.",
            "  The launcher finished successfully."
        )
        .into(),
        Ok(s) => match s.code() {
            Some(code) => trf!(
                "  ✖ Le lanceur a renvoyé le code {code}.",
                "  ✖ The launcher returned code {code}."
            ),
            None => tr!("  ✖ Le lanceur a été interrompu.", "  ✖ The launcher was interrupted.").into(),
        },
        Err(e) => trf!(
            "  ✖ Lancement ou attente impossible. {}",
            "  ✖ Could not start or wait. {}",
            affichable(&e.to_string())
        ),
    };
    let suite = nettoyage.err().unwrap_or_else(|| {
        tr!(
            "  Dossier jetable de Vanguard effacé.",
            "  Vanguard's disposable folder was removed."
        )
        .into()
    });
    format!("{fin}\n{suite}")
}

#[cfg(target_os = "linux")]
fn lancer(source: &Path) {
    let Some((jetable, copie)) = copie_jetable(source, false) else {
        return;
    };
    trp!(
        "  {GRIS}Isolé : système en lecture seule, dossier personnel invisible, pas de réseau. Copie jetable : {}{RESET}\n",
        "  {GRIS}Isolated: read-only system, home folder hidden, no network. Disposable copy: {}{RESET}\n",
        chemin_affichable(&copie)
    );
    let statut = if present("bwrap") {
        let session = std::env::var("XDG_RUNTIME_DIR").ok();
        let wayland = std::env::var("WAYLAND_DISPLAY").ok();
        // Un lien (le cas courant) n'est pas un dossier pour symlink_metadata : il suit /run, déjà masqué.
        let var_run = std::fs::symlink_metadata("/var/run").is_ok_and(|m| m.is_dir());
        crate::coulisses::Suivie::status_suivi(crate::commande::par_le_systeme("bwrap").args(arguments_bwrap(
            &jetable,
            &copie,
            session.as_deref(),
            wayland.as_deref(),
            var_run,
        )))
    } else if present("firejail") {
        crate::coulisses::Suivie::status_suivi(
            crate::commande::par_le_systeme("firejail")
                .args([
                    "--noprofile",
                    "--net=none",
                    "--private-tmp",
                    "--caps.drop=all",
                    "--nonewprivs",
                ])
                .arg(format!("--private={}", jetable.display()))
                .arg(&copie),
        )
    } else {
        trp!(
            "  ✖ Ni bubblewrap ni firejail. Pour installer bubblewrap : {}",
            "  ✖ Neither bubblewrap nor firejail. To install bubblewrap: {}",
            crate::machine::linux::commande_installation("bubblewrap")
        );
        dire_le_nettoyage(&jetable);
        return;
    };
    println!("{}", bilan(&statut, nettoyer(&jetable)));
}

#[cfg(windows)]
fn lancer(source: &Path) {
    let sandbox = crate::commande::systeme32("WindowsSandbox.exe");
    if !sandbox.is_file() {
        trp!(
            "  ✖ Windows Sandbox n'est pas activé. Il existe sur Windows 10/11 Pro, Entreprise et Éducation :\n    Paramètres > Applications > Fonctionnalités facultatives > Plus de fonctionnalités Windows > « Bac à sable Windows ».",
            "  ✖ Windows Sandbox is not turned on. It exists on Windows 10/11 Pro, Enterprise and Education:\n    Settings > Apps > Optional features > More Windows features > “Windows Sandbox”."
        );
        return;
    }
    let dossier = source.parent().map_or_default(|d| d.display().to_string());
    let nom = source.file_name().map_or_default(|n| n.to_string_lossy().into_owned());
    let Ok(jetable) = dossier_jetable() else {
        trp!(
            "  ✖ Configuration impossible à écrire.",
            "  ✖ Could not write the configuration."
        );
        return;
    };
    trp!(
        "  {GRIS}Windows Sandbox. Réseau coupé, dossier du programme en lecture seule.\n  Vanguard attend la fin du lanceur avant de retirer la configuration.{RESET}",
        "  {GRIS}Windows Sandbox. Network off, program folder read-only.\n  Vanguard waits for the launcher to exit before removing its settings.{RESET}"
    );
    let compte_rendu = avec_configuration(&jetable, &configuration_wsb(&dossier, &nom), |wsb| {
        crate::coulisses::Suivie::status_suivi(std::process::Command::new(&sandbox).arg(wsb))
    });
    println!("{compte_rendu}");
}

/// Le .wsb contient le chemin du programme sur l'hôte. La fermeture du bac ne l'efface pas.
/// Raccourci : attendre le lanceur ne prouve pas que la session invitée a démarré. À confirmer sur chaque
/// version de Windows si le lanceur délègue l'ouverture à un autre processus.
#[cfg(any(windows, test))]
fn avec_configuration(
    jetable: &Path,
    configuration: &str,
    lancer: impl FnOnce(&Path) -> std::io::Result<std::process::ExitStatus>,
) -> String {
    use std::io::Write;
    let wsb = jetable.join("vanguard.wsb");
    let mut cree = false;
    let ecriture = std::fs::File::create_new(&wsb).and_then(|mut f| {
        cree = true;
        f.write_all(configuration.as_bytes())
    });
    // En cas de collision, ne jamais retirer le fichier d'un autre ni vider le dossier de force.
    let retirer = || {
        let retrait = if cree { std::fs::remove_file(&wsb) } else { Ok(()) };
        retrait
            .and_then(|()| std::fs::remove_dir(jetable))
            .map_err(|_| nettoyage_refuse(jetable))
    };
    if ecriture.is_err() {
        let mut refus = tr!(
            "  ✖ Configuration impossible à écrire.",
            "  ✖ Could not write the configuration."
        )
        .to_string();
        if let Err(reste) = retirer() {
            refus.push('\n');
            refus.push_str(&reste);
        }
        return refus;
    }
    let statut = lancer(&wsb);
    bilan(&statut, retirer())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sur cet ordinateur, le PATH lu trouve les mêmes bacs à sable que `command -v`.
    #[cfg(target_os = "linux")]
    #[test]
    fn present_comme_command_v() {
        for cmd in ["bwrap", "firejail", "sh", "vanguard-introuvable"] {
            let Some(r) = crate::commande::lancer(
                std::process::Command::new("sh").args(["-c", &format!("command -v {cmd}")]),
                5,
            ) else {
                return crate::essais::saute("sh absent");
            };
            assert_eq!(present(cmd), r.code == Some(0), "{cmd}");
        }
    }

    #[test]
    fn dossier_jetable_exclusif() {
        let a = dossier_jetable().unwrap();
        let b = dossier_jetable().unwrap();
        // Deux dossiers distincts, chacun créé neuf (jamais un dossier préparé d'avance), réservés à l'utilisateur.
        assert_ne!(a, b);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&a).unwrap().permissions().mode() & 0o777, 0o700);
        }
        std::fs::remove_dir(&a).unwrap();
        std::fs::remove_dir(&b).unwrap();
    }

    #[test]
    fn arguments_du_bac() {
        let a = arguments_bwrap(
            Path::new("/tmp/j"),
            Path::new("/tmp/j/p"),
            Some("/run/user/1000"),
            Some("wayland-1"),
            false,
        );
        let texte = a.join(" ");
        assert!(texte.contains("--unshare-all") && texte.contains("--new-session") && texte.contains("--cap-drop ALL"));
        // /run masqué (bus du système, socket de Docker), avant que l'affichage Wayland ne repasse : bubblewrap monte
        // dans l'ordre, un /run masqué après coup cacherait aussi l'affichage.
        let run = texte.find("--tmpfs /run ").expect("/run masqué");
        let session = texte
            .find("--tmpfs /run/user/1000 --ro-bind-try /run/user/1000/wayland-1 /run/user/1000/wayland-1")
            .expect("session masquée, seul l'affichage Wayland repasse");
        assert!(run < session);
        assert!(!texte.contains("/var/run"));
        assert!(
            arguments_bwrap(Path::new("/tmp/j"), Path::new("/tmp/j/p"), None, None, true)
                .join(" ")
                .contains("--tmpfs /run --unshare-all --die-with-parent --new-session --cap-drop ALL --tmpfs /var/run")
        );
        assert_eq!(a.last().map(String::as_str), Some("/tmp/j/p"));
        let wsb = configuration_wsb(r"C:\Users\x\Downloads", "setup.exe");
        assert!(wsb.contains("<Networking>Disable</Networking>") && wsb.contains("<ReadOnly>true</ReadOnly>"));
        assert!(wsb.contains(r"Programme\setup.exe"));
    }

    #[test]
    fn fin_et_nettoyage_sont_distincts() {
        let verifier = || {
            let succes = Ok(std::process::ExitStatus::default());
            let echec = Err(std::io::ErrorKind::PermissionDenied.into());
            let ok = bilan(&succes, Ok(()));
            assert!(ok.contains('✔'));
            for statut in [&succes, &echec] {
                let reste = bilan(statut, Err("reste témoin".into()));
                assert!(!reste.contains('✔'));
                assert!(reste.contains("reste témoin"));
                assert!(!reste.contains("effacé") && !reste.contains("removed"));
            }
            assert!(!bilan(&echec, Ok(())).contains('✔'));
        };
        verifier();
        crate::langue::en_anglais(verifier);
    }

    #[cfg(unix)]
    #[test]
    fn code_non_nul_ou_signal() {
        use std::os::unix::process::ExitStatusExt;
        for brut in [7 << 8, 9] {
            let message = bilan(&Ok(std::process::ExitStatus::from_raw(brut)), Ok(()));
            assert!(!message.contains('✔'));
            assert!(message.contains('✖'));
        }
    }

    #[test]
    fn configuration_retiree_apres_le_lanceur() {
        for succes in [true, false] {
            let dossier = dossier_jetable().unwrap();
            let mut appele = false;
            let message = avec_configuration(&dossier, "essai", |p| {
                appele = true;
                assert_eq!(std::fs::read_to_string(p).unwrap(), "essai");
                if succes {
                    Ok(std::process::ExitStatus::default())
                } else {
                    Err(std::io::ErrorKind::PermissionDenied.into())
                }
            });
            assert!(appele);
            assert_eq!(message.contains('✔'), succes);
            assert!(!dossier.try_exists().unwrap());
        }
        let dossier = dossier_jetable().unwrap();
        let temoin = dossier.join("vanguard.wsb");
        std::fs::write(&temoin, "préexistant").unwrap();
        let message = avec_configuration(&dossier, "essai", |_| panic!("aucun lancement"));
        assert!(message.contains('✖') && !message.contains('✔'));
        assert_eq!(std::fs::read_to_string(&temoin).unwrap(), "préexistant");
        std::fs::remove_file(temoin).unwrap();
        std::fs::remove_dir(dossier).unwrap();
    }
}
