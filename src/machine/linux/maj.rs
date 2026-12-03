//! Mises à jour Linux : paquets, Flatpak, Snap, AUR, firmware, failles connues, noyau et pilotes DKMS.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use super::*;
use crate::modele::raison::Echec as Panne;
use crate::protection::classement_epss::{majuscule, phrase};
use crate::protection::kev::Indisponible;

/// Paquets à mettre à jour, un par ligne commençant par son nom ; `None` si on ne peut pas savoir.
pub(super) fn liste_mises_a_jour(gestion: Paquets) -> Option<Vec<String>> {
    // Ces outils interrogent les dépôts : hors ligne ou serveur lent, ils ne doivent pas figer l'audit.
    let lancer = |cmd: &str, args: &[&str]| {
        crate::commande::lancer(crate::commande::par_le_systeme(cmd).args(args).env("LC_ALL", "C"), 120)
    };
    let lignes = |t: &str| t.lines().map(str::to_string).collect::<Vec<_>>();
    match gestion {
        // checkupdates : 0 = mises à jour listées, 2 = rien à faire, autre = erreur (hors ligne…).
        Paquets::Pacman => {
            // Sans dossier à lui, aucune base sûre : on ne sait pas, jamais « à jour ».
            let Ok(base) = BasePrivee::creer(&std::env::temp_dir()) else {
                return None;
            };
            let r = crate::commande::lancer(
                crate::commande::par_le_systeme("checkupdates")
                    .env("CHECKUPDATES_DB", base.chemin())
                    .env("LC_ALL", "C"),
                120,
            );
            drop(base);
            let r = r?;
            match r.code {
                Some(0) => Some(lignes(&r.sortie)),
                Some(2) => Some(vec![]),
                _ => None,
            }
        }
        // Sorties en anglais (LC_ALL=C) : sinon les mots cherchés changent selon la langue du système.
        // Lit le cache d'apt sans le rafraîchir (il faudrait sudo) : il date du dernier « apt update ».
        // Sans cache, « rien à mettre à jour » ne voudrait rien dire.
        Paquets::Apt => {
            age_cache_apt()?;
            let r = lancer("apt", &["list", "--upgradable"])?;
            (r.code == Some(0)).then(|| {
                lignes(&r.sortie)
                    .into_iter()
                    .filter(|l| l.contains("[upgradable"))
                    .collect()
            })
        }
        // dnf check-update : 100 = mises à jour disponibles, 0 = rien, autre = erreur.
        Paquets::Dnf => {
            let r = lancer("dnf", &["-q", "check-update"])?;
            match r.code {
                Some(100) => Some(
                    lignes(&r.sortie)
                        .into_iter()
                        .filter(|l| !l.trim().is_empty() && !l.starts_with(' '))
                        .collect(),
                ),
                Some(0) => Some(vec![]),
                _ => None,
            }
        }
        Paquets::Zypper => {
            let r = lancer("zypper", &["-q", "list-updates"])?;
            (r.code == Some(0)).then(|| lignes(&r.sortie).into_iter().filter(|l| l.starts_with("v ")).collect())
        }
    }
}

/// La base de travail de checkupdates (E-2, recontrôle 0.95). Sans CHECKUPDATES_DB, il prend
/// `${TMPDIR:-/tmp}/checkup-db-<UID>`, un nom connu d'avance, y fait `mkdir -p` puis un lien `local` vers la base
/// des paquets installés qui n'écrase pas un `local` déjà là (/usr/bin/checkupdates) : un programme du compte qui y
/// posait une base locale vide faisait dire « rien à mettre à jour ». Ici, un dossier neuf, au nom tiré au hasard,
/// créé seul (un dossier ou un lien déjà là au même nom fait échouer, jamais suivi), 0700, effacé ensuite.
///
/// Ce que cela ne couvre pas : un programme du même compte qui guette la création du dossier et y glisse son `local`
/// avant checkupdates (le compte peut de toute façon écrire chez lui). Coût : les bases des dépôts sont retéléchargées
/// à chaque lecture, au lieu d'être rafraîchies.
struct BasePrivee(PathBuf);

impl BasePrivee {
    fn creer(dans: &Path) -> std::io::Result<Self> {
        use std::fmt::Write as _;
        use std::os::unix::fs::DirBuilderExt;
        let mut octets = [0u8; 12];
        getrandom::fill(&mut octets).map_err(|e| std::io::Error::other(e.to_string()))?;
        let nom = octets.iter().fold(String::from("vanguard-checkupdates-"), |mut n, o| {
            let _ = write!(n, "{o:02x}");
            n
        });
        let chemin = dans.join(nom);
        std::fs::DirBuilder::new().mode(0o700).create(&chemin)?;
        Ok(Self(chemin))
    }

    fn chemin(&self) -> &Path {
        &self.0
    }
}

impl Drop for BasePrivee {
    fn drop(&mut self) {
        // remove_dir_all ne suit pas le lien `local` : la vraie base des paquets n'est jamais touchée.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Logiciels installés hors du gestionnaire de paquets principal : Flatpak, Snap, AUR et firmware.
pub(super) fn autres_mises_a_jour() -> Vec<Constat> {
    let present = |c: &str| {
        ["/usr/bin", "/bin", "/usr/local/bin"]
            .iter()
            .any(|d| Path::new(d).join(c).exists())
    };
    let lignes = |t: &str| t.lines().filter(|l| !l.trim().is_empty()).count();
    let mut constats = Vec::new();
    std::thread::scope(|portee| {
        let flatpak = present("flatpak").then(|| {
            crate::socle::fil::dans_ou_ici(portee, "flatpak", || {
                let r = crate::commande::lancer(
                    crate::commande::par_le_systeme("flatpak").args([
                        "remote-ls",
                        "--updates",
                        "--columns=application",
                    ]),
                    DELAI_FLATPAK,
                );
                match r {
                    Some(r) if r.code == Some(0) => Ok(r.sortie),
                    Some(r) => Err(raison_flatpak(
                        r.code.map_or(FinFlatpak::Signal, FinFlatpak::Code),
                        &r.erreurs,
                    )),
                    None => Err(raison_flatpak(FinFlatpak::SansReponse, "")),
                }
            })
        });
        // snapd par son API (/run/snapd.socket) ; la CLI si la prise ne répond pas. Un nombre de snaps à mettre à
        // jour ; `None` : impossible à savoir.
        let snap = present("snap").then(|| {
            crate::socle::fil::dans_ou_ici(portee, "snap", || {
                match super::http_unix::snaps_a_mettre_a_jour(Path::new(super::http_unix::SNAPD)) {
                    Ok(l) => return Some(l.len()),
                    // snapd a répondu par une erreur (magasin injoignable…) : la CLI dirait la même chose.
                    Err(e) if e.to_string().contains("snapd") || e.to_string().starts_with("HTTP ") => return None,
                    Err(_) => {}
                }
                // « All snaps up to date » part sur la sortie d'erreur : sortie vide = à jour. Une ligne d'en-tête
                // sinon.
                sortie_delai("snap", &["refresh", "--list"], 30, &[0])
                    .map(|l| l.lines().filter(|x| !x.trim().is_empty()).count().saturating_sub(1))
            })
        });
        // L'assistant AUR ne sert plus qu'à nommer la commande proposée : la liste vient de l'AUR lui-même, qui reçoit
        // les noms des paquets étrangers, donc seulement avec l'accord donné dans Paramètres. Sans lui, rien ici :
        // la règle des paquets AUR (LNX-MAJ-006) dit seule, une fois, qu'ils ne sont pas vérifiés.
        let assistant_aur = ["yay", "paru"].into_iter().find(|c| present(c));
        let aur_permis = crate::parametres::paquets_aur();
        let aur = assistant_aur
            .filter(|_| aur_permis)
            .map(|c| (c, crate::socle::fil::dans_ou_ici(portee, "aur", aur_a_mettre_a_jour)));
        // fwupd par D-Bus d'abord ; fwupdmgr en secours si le bus ne répond pas.
        let firmware = present("fwupdmgr").then(|| {
            crate::socle::fil::dans_ou_ici(portee, "firmware", || {
                let erreur = match firmwares_par_dbus() {
                    Ok(v) => return Ok(v),
                    Err(e) => e.to_string(),
                };
                // fwupd a répondu par une erreur : fwupdmgr la tairait.
                if erreur.starts_with("org.freedesktop.fwupd.") {
                    return Err(raison_firmware(&erreur));
                }
                sortie_delai(
                    "fwupdmgr",
                    &["get-updates", "--json", "--no-unreported-check"],
                    40,
                    &[0, 2],
                )
                .and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok())
                .map(|v| firmwares_proposes(&v))
                .ok_or_else(|| raison_firmware(&erreur))
            })
        });

        if let Some(t) = flatpak {
            constats.push(match t.join() {
                Err(_) => impossible("Flatpak", tr!("lecture interrompue", "reading interrupted")),
                Ok(Err(raison)) => impossible("Flatpak", &raison),
                Ok(Ok(l)) if lignes(&l) == 0 => ok(
                    "Flatpak",
                    tr!("Applications Flatpak à jour.", "Flatpak apps up to date."),
                ),
                Ok(Ok(l)) => alerte(
                    "Flatpak",
                    Niveau::Moyen,
                    trf!(
                        "{} application(s) Flatpak à mettre à jour.",
                        "{} Flatpak app(s) to update.",
                        lignes(&l)
                    ),
                )
                .corriger(
                    tr!("Mettre à jour les applications Flatpak", "Update the Flatpak apps"),
                    &["flatpak update -y"],
                ),
            });
        }
        if let Some(t) = snap {
            constats.push(match t.join().ok().flatten() {
                None => impossible("Snap", tr!("snapd injoignable", "snapd unreachable")),
                Some(0) => ok("Snap", tr!("Paquets Snap à jour.", "Snap packages up to date.")),
                Some(n) => alerte(
                    "Snap",
                    Niveau::Moyen,
                    trf!("{n} paquet(s) Snap à mettre à jour.", "{n} Snap package(s) to update."),
                )
                .corriger(
                    tr!("Mettre à jour les paquets Snap", "Update the Snap packages"),
                    &["sudo snap refresh"],
                ),
            });
        }
        if let Some((outil, t)) = aur {
            constats.push(match t.join().ok().flatten() {
                None => impossible("AUR", tr!("hors ligne ?", "offline?")),
                Some(0) => ok("AUR", tr!("Paquets AUR à jour.", "AUR packages up to date.")),
                Some(n) => alerte(
                    "AUR",
                    Niveau::Moyen,
                    trf!("{} paquet(s) AUR à mettre à jour.", "{} AUR package(s) to update.", n),
                )
                .manuel(
                    tr!(
                        "Les paquets AUR se compilent : mettez-les à jour vous-même et relisez ce qui change",
                        "AUR packages are compiled: update them yourself and read what changes"
                    ),
                    &[&format!("{outil} -Sua")],
                ),
            });
        }
        if let Some(t) = firmware {
            constats.push(match t.join() {
                Err(_) => impossible("Firmware", tr!("lecture interrompue", "reading interrupted")),
                Ok(Err(raison)) => impossible("Firmware", &raison),
                Ok(Ok(appareils)) => {
                    if appareils.is_empty() {
                        ok(
                            "Firmware",
                            tr!(
                                "Firmwares à jour (BIOS, SSD, périphériques).",
                                "Firmware up to date (BIOS, SSD, devices)."
                            ),
                        )
                    } else {
                        alerte(
                            "Firmware",
                            Niveau::Moyen,
                            trf!(
                                "Mise à jour de firmware disponible : {}.",
                                "Firmware update available: {}.",
                                appareils.join(", ")
                            ),
                        )
                        .manuel(
                            tr!(
                                "Installer les firmwares (un redémarrage peut être demandé)",
                                "Install the firmware (a restart may be requested)"
                            ),
                            &["fwupdmgr update"],
                        )
                    }
                }
            });
        }
    });
    constats
}

/// Le bit « se met à jour » des drapeaux d'un appareil de fwupd (FWUPD_DEVICE_FLAG_UPDATABLE,
/// libfwupd/fwupd-device-struct.h).
const APPAREIL_MAJ: u64 = 1 << 1;

/// Les appareils de fwupd à interroger : (identifiant, nom), ceux qui se mettent à jour seulement, comme fwupdmgr
/// get-updates.
fn appareils_a_jour(liste: &dbus::Valeur) -> Vec<(String, String)> {
    liste
        .elements()
        .iter()
        .filter(|d| d.champ("Flags").and_then(dbus::Valeur::entier).unwrap_or(0) & APPAREIL_MAJ != 0)
        .filter_map(|d| {
            let id = d.champ("DeviceId")?.texte()?.to_string();
            let nom = d
                .champ("Name")
                .and_then(dbus::Valeur::texte)
                .unwrap_or_default()
                .to_string();
            Some((id, nom))
        })
        .collect()
}

/// Ce que dit GetUpgrades d'un appareil : `Ok(true)` s'il a une version plus récente, `Ok(false)` pour « rien à
/// faire » (NothingToDo : aucune version plus récente, appareil qui ne se met pas à jour) ou pour un appareil parti
/// entre la liste et la question (NotFound). NotSupported (« no components in silo » : métadonnées jamais
/// téléchargées) et toute autre erreur restent des erreurs : fwupdmgr les taisait et disait « à jour ».
fn reponse_upgrades(r: Result<Vec<dbus::Valeur>, String>) -> Result<bool, crate::modele::Echec> {
    match r {
        Ok(corps) => Ok(corps.first().is_some_and(|l| !l.elements().is_empty())),
        Err(e)
            if e.starts_with("org.freedesktop.fwupd.NothingToDo ")
                || e.starts_with("org.freedesktop.fwupd.NotFound ") =>
        {
            Ok(false)
        }
        Err(e) => Err(echec_fwupd(e)),
    }
}

/// Délai de `flatpak remote-ls --updates` : il lit le résumé de chaque dépôt sur le réseau.
const DELAI_FLATPAK: u64 = 40;

/// Comment `flatpak remote-ls` a fini quand il n'a pas rendu le code 0.
#[derive(Debug, Clone, Copy)]
enum FinFlatpak {
    /// Pas lancé, ou pas fini dans le délai (arrêté).
    SansReponse,
    /// Tué par un signal.
    Signal,
    /// Fini avec ce code de retour.
    Code(i32),
}

/// Pourquoi les applications Flatpak n'ont pas pu être lues (ticket #28 : la raison dite était toujours « hors
/// ligne ? », même pour un délai dépassé ou un dépôt en erreur). Avec un code ou un signal, la première ligne non vide
/// de sa sortie d'erreur est dite, rendue affichable et coupée à 160 caractères (elle vient du programme et du dépôt).
fn raison_flatpak(fin: FinFlatpak, erreurs: &str) -> String {
    let code = match fin {
        FinFlatpak::SansReponse => {
            return trf!(
                "flatpak sans réponse en {DELAI_FLATPAK} s",
                "no answer from flatpak within {DELAI_FLATPAK} s"
            );
        }
        FinFlatpak::Signal => tr!("arrêté par un signal", "stopped by a signal").to_string(),
        FinFlatpak::Code(c) => c.to_string(),
    };
    let premiere = erreurs
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or_default();
    let cause: String = crate::ui::affichable(premiere).chars().take(160).collect();
    if cause.is_empty() {
        trf!("flatpak a échoué (code {code})", "flatpak failed (code {code})")
    } else {
        trf!(
            "flatpak a échoué (code {code} : {cause})",
            "flatpak failed (code {code}: {cause})"
        )
    }
}

/// Pourquoi les firmwares n'ont pas pu être lus, d'après l'erreur de la lecture par D-Bus (ticket #28 : la raison
/// dite était toujours « métadonnées absentes : fwupdmgr refresh », un remède qui ne s'appliquait pas). Une erreur
/// rendue par fwupd est nommée (son nom seul : le reste du message vient du service) ; sinon fwupd était injoignable
/// et fwupdmgr, essayé en secours, n'a rien rendu.
fn raison_firmware(erreur: &str) -> String {
    if let Some(reste) = erreur.strip_prefix("org.freedesktop.fwupd.") {
        let nom = crate::ui::affichable(reste.split_whitespace().next().unwrap_or_default());
        trf!(
            "fwupd a répondu par une erreur ({nom})",
            "fwupd answered with an error ({nom})"
        )
    } else {
        let cause = crate::ui::affichable(erreur);
        trf!(
            "fwupd injoignable ({cause}), et fwupdmgr sans réponse",
            "fwupd unreachable ({cause}), and no answer from fwupdmgr"
        )
    }
}

/// Une erreur de fwupd ou du bus dans le canal d'erreur commun (son texte reste celui du bus).
fn echec_fwupd(e: String) -> crate::modele::Echec {
    crate::modele::Echec::echoue("maj/fwupd", e)
}

/// Les appareils à qui fwupd propose un nouveau firmware, lus par le client D-Bus maison (GetDevices puis GetUpgrades
/// pour chacun) au lieu de `fwupdmgr get-updates`. Une réponse d'un autre genre que « rien à faire » rend toute la
/// lecture impossible : jamais « à jour » sur une erreur.
fn firmwares_par_dbus() -> Result<Vec<String>, crate::modele::Echec> {
    if crate::socle::lire_texte("/proc/self/uid_map").is_ok_and(|m| !crate::machine::bluetooth::identite(&m)) {
        return Err(echec_fwupd("espace de noms isolé".into()));
    }
    let mut bus = dbus::Bus::systeme().map_err(echec_fwupd)?;
    let corps = bus
        .appeler(
            "org.freedesktop.fwupd",
            "/",
            "org.freedesktop.fwupd",
            "GetDevices",
            "",
            Vec::new(),
        )
        .map_err(echec_fwupd)?;
    let mut proposes = Vec::new();
    for (id, nom) in appareils_a_jour(corps.first().ok_or_else(|| echec_fwupd("réponse vide".into()))?) {
        let r = bus.appeler(
            "org.freedesktop.fwupd",
            "/",
            "org.freedesktop.fwupd",
            "GetUpgrades",
            "s",
            vec![dbus::Valeur::Texte(id)],
        );
        if reponse_upgrades(r)? {
            proposes.push(crate::ui::affichable(&nom));
        }
    }
    Ok(proposes)
}

/// Appareils à qui fwupd propose un nouveau firmware (`fwupdmgr get-updates --json`). Le nom vient souvent de
/// l'appareil lui-même (la chaîne que le fabricant d'une clé USB ou d'une souris y a gravée) : prêt à montrer.
fn firmwares_proposes(v: &serde_json::Value) -> Vec<String> {
    v["Devices"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|d| d["Releases"].as_array().is_some_and(|r| !r.is_empty()))
        .filter_map(|d| d["Name"].as_str().map(crate::ui::affichable))
        .collect()
}

/// Âge en jours de la liste des paquets d'apt, `None` si elle n'a jamais été téléchargée.
pub(super) fn age_cache_apt() -> Option<u64> {
    let plus_recent = std::fs::read_dir("/var/lib/apt/lists")
        .ok()?
        .flatten()
        .filter(|f| {
            f.file_name().to_string_lossy().ends_with("Packages")
                || f.file_name().to_string_lossy().contains("Packages.")
        })
        .filter_map(|f| f.metadata().ok()?.modified().ok())
        .max()?;
    Some(plus_recent.elapsed().map_or(0, |d| d.as_secs() / 86_400))
}

pub(super) fn mises_a_jour() -> Constat {
    let Some(gestion) = Paquets::detecter() else {
        return impossible(
            "Mises à jour",
            tr!("gestionnaire de paquets non reconnu", "package manager not recognized"),
        );
    };
    let Some(liste) = liste_mises_a_jour(gestion) else {
        let raison = if gestion == Paquets::Apt {
            tr!("liste des paquets jamais téléchargée", "package list never downloaded")
        } else {
            tr!("outil absent ou hors ligne", "tool missing or offline")
        };
        return impossible("Mises à jour", raison).corriger(
            tr!(
                "Télécharger la liste des paquets et mettre à jour",
                "Download the package list and update"
            ),
            &[gestion.mise_a_jour()],
        );
    };
    // apt ne connaît que les mises à jour vues à son dernier « apt update » : une vieille liste en cache tout.
    let vieux = (gestion == Paquets::Apt)
        .then(age_cache_apt)
        .flatten()
        .filter(|&j| j > 7);
    if liste.is_empty() {
        return match vieux {
            Some(j) => alerte(
                "Mises à jour",
                Niveau::Moyen,
                trf!(
                    "Aucune mise à jour connue, mais la liste date de {j} jours.",
                    "No known update, but the list is {j} days old."
                ),
            )
            .corriger(
                tr!("Rafraîchir la liste et mettre à jour", "Refresh the list and update"),
                &[gestion.mise_a_jour()],
            ),
            None => ok("Mises à jour", tr!("Système à jour.", "System up to date.")),
        };
    }
    let n = liste.len();
    let sensibles = liste.iter().filter(|l| paquet_sensible(gestion, l)).count();
    let niveau = if n > 50 || sensibles > 0 {
        Niveau::Eleve
    } else {
        Niveau::Moyen
    };
    alerte(
        "Mises à jour",
        niveau,
        // Sans paquet sensible, on ne cite pas « noyau, openssl… » : la phrase laissait croire qu'ils étaient touchés.
        if sensibles == 0 {
            trf!("{n} paquet(s) à mettre à jour.", "{n} package(s) to update.")
        } else {
            trf!(
                "{n} paquet(s) à mettre à jour, dont {sensibles} sensible(s) (noyau, openssl, navigateur…).",
                "{n} package(s) to update, {sensibles} of them sensitive (kernel, openssl, browser…)."
            )
        },
    )
    .corriger(
        tr!("Mettre le système à jour", "Update the system"),
        &[gestion.mise_a_jour()],
    )
}

/// Une ligne de la liste des mises à jour touche-t-elle un paquet sensible (noyau, chiffrement, navigateur…) ?
/// zypper écrit un tableau « v | dépôt | nom | … » : le nom est dans la 3e colonne. Le noyau s'appelle « linux »
/// sur Arch et Debian, « kernel » sur Fedora et openSUSE.
pub(super) fn paquet_sensible(gestion: Paquets, ligne: &str) -> bool {
    let nom = match gestion {
        Paquets::Zypper => ligne.split('|').nth(2).unwrap_or(ligne),
        _ => ligne,
    }
    .trim()
    .to_ascii_lowercase();
    [
        "linux", "kernel", "openssl", "libssl", "openssh", "glibc", "libc6", "sudo", "firefox", "chromium", "nvidia",
    ]
    .iter()
    .any(|p| nom.starts_with(p))
}

/// Paquet installé touché par une faille publiée (CVE, avis de sécurité de la distribution).
#[derive(Debug, PartialEq)]
pub(super) struct Faille {
    paquet: String,
    gravite: Niveau,
    /// Une version corrigée est déjà dans les dépôts : la mise à jour suffit.
    corrigee: bool,
    /// Ses CVE, quand le suivi les donne (Arch) : comparées au catalogue des failles exploitées. Partagées par les
    /// paquets d'un même groupe (`Arc`), jamais copiées pour chacun.
    cves: std::sync::Arc<[String]>,
    /// Le groupe du suivi d'Arch (son rang) : deux paquets d'un même groupe sont une seule faille. `None` ailleurs.
    groupe: Option<usize>,
}

/// Gravité écrite par les distributions (anglais), en niveau de Vanguard. Inconnue : on ne minimise pas.
pub(super) fn gravite(texte: &str) -> Niveau {
    match texte.trim().to_ascii_lowercase().as_str() {
        "critical" => Niveau::Critique,
        "high" | "important" => Niveau::Eleve,
        "low" | "unknown" | "none" => Niveau::Info,
        _ => Niveau::Moyen,
    }
}

/// Le suivi de sécurité d'Arch, que Vanguard télécharge lui-même (il lançait arch-audit, qui le téléchargeait sans
/// tenir compte du travail sans Internet) : la liste entière, rien de cet ordinateur ne part. Copie scellée et garde
/// de vraisemblance par `socle::cache`, lecture par `suivi_arch`, pur.
const SUIVI_ADRESSE: &str = "https://security.archlinux.org/issues/all.json";
/// La copie gardée : sous-dossier et nom, dans le dossier de Vanguard.
const SUIVI_LIEU: (&str, &str) = ("arch", "suivi.json");
const SUIVI_FRAICHE: std::time::Duration = std::time::Duration::from_hours(24);
/// Au-delà, la copie ne sert plus : le bilan dit « non vérifié ».
const SUIVI_TROP_VIEILLE: std::time::Duration = std::time::Duration::from_hours(30 * 24);
/// Au-dessous, ce n'est pas le suivi : il compte 2 456 groupes en juin 2026 et n'en retire jamais.
const SUIVI_PLANCHER: u64 = 1_000;

/// La garde de vraisemblance du suivi (`socle::cache::Garde`) : la même pour le programme et pour les canaris de la
/// veille de nuit (`canaris`). La liste n'écrit aucune date : sa mesure prend le 1er janvier de la plus grande année
/// de ses CVE (`suivi_arch::Suivi::date`). Cet anti-recul est grossier, à l'année : une liste rejouée de la même
/// année passe, une liste rejouée d'une année d'avant ou amputée de plus d'un cinquième de ses groupes est refusée.
pub(crate) const GARDE_SUIVI: crate::socle::cache::Garde = crate::socle::cache::Garde {
    plancher: SUIVI_PLANCHER,
    gonflement_min: 0,
    // Comme le KEV : une liste fausse acceptée une fois ne bloque les vraies qu'un mois au plus.
    base_max: SUIVI_TROP_VIEILLE,
    mesurer: mesurer_suivi,
};

/// Au-dessous de ce nombre de CVE distinctes pour l'année en cours et la précédente réunies, le suivi d'Arch est dit
/// peu tenu : « aucune faille » y prouve peu. Seuls comptent les groupes qui ne sont pas « Not affected » (ceux-là ne
/// disent rien des paquets d'Arch). Le suivi en comptait des centaines par an jusqu'en 2022 (428 cette année-là,
/// 1 838 en 2021), puis 20 en 2023, 13 en 2024, 59 en 2025 et 1 en 2026 (copie de juin 2026). Cent laisse de la marge
/// des deux côtés : un suivi repris en main en dépasse vite des centaines.
pub(super) const CVE_RECENTES_MIN: usize = 100;

/// Et au-dessous de ce nombre de groupes distincts (pas « Not affected ») portant une CVE de ces deux années : cent
/// CVE ne prouvent pas un suivi tenu si un ou deux groupes les portent toutes (une fiche qui en liste des centaines,
/// d'un seul logiciel). 153 groupes en 2022, 42 en 2025 et 1 en 2026 (copie de juin 2026) ; vingt reste loin d'une
/// fiche isolée et sous un suivi repris en main.
pub(super) const GROUPES_RECENTS_MIN: usize = 20;

/// La mesure du suivi pour sa garde : la date de ses CVE et ses groupes lus dans les bornes.
pub(crate) fn mesurer_suivi(octets: &[u8]) -> Option<crate::socle::cache::Mesure> {
    let suivi = super::suivi_arch::lire(octets)?;
    Some(crate::socle::cache::Mesure {
        date: suivi.date()?,
        entrees: u64::try_from(suivi.groupes_lus()).ok()?,
    })
}

/// Le contexte des échecs du suivi d'Arch (`modele::raison::Echec`, ici `Panne` : `Echec` est celui du cache).
const SUIVI_CONTEXTE: &str = "failles/suivi-arch";

/// La demande du suivi : la liste entière, bornée comme son lecteur.
pub(super) fn demande_suivi() -> crate::http::Demande<'static> {
    crate::http::Demande {
        taille_max: u64::try_from(super::suivi_arch::TAILLE_MAX).unwrap_or(u64::MAX),
        ..crate::http::Demande::get(SUIVI_ADRESSE, std::time::Duration::from_secs(60))
    }
}

/// Le suivi lu, et ce qui empêche de le croire à jour (`reserve`, `None` : une copie fraîche, acceptée).
pub(super) struct SuiviLu {
    pub suivi: super::suivi_arch::Suivi,
    pub reserve: Option<String>,
    /// La liste reçue a été refusée par la garde : la copie d'avant sert à sa place.
    pub refusee: bool,
}

/// Une durée lisible : en heures jusqu'à deux jours, en jours au-delà.
fn duree_lisible(d: std::time::Duration) -> String {
    let heures = d.as_secs() / 3600;
    if heures < 48 {
        trf!("{heures} h", "{heures} h")
    } else {
        trf!("{} jours", "{} days", heures / 24)
    }
}

/// Le suivi d'Arch, téléchargé au plus une fois par jour. `Err` : pourquoi il ne sert pas (pas de copie, copie de
/// plus d'un mois, illisible), et rien n'est alors conclu. Sans Internet demandé, rien ne part (`socle::cache`) :
/// la copie gardée sert, avec son âge.
pub(super) fn suivi() -> Result<SuiviLu, Panne> {
    suivi_de(crate::socle::cache::liste_gardee(
        demande_suivi(),
        SUIVI_LIEU,
        SUIVI_FRAICHE,
        suivi_lisible,
        &GARDE_SUIVI,
    ))
}

/// La liste se lit-elle comme le suivi ? (Ce que `socle::cache` garde.)
fn suivi_lisible(octets: &[u8]) -> bool {
    super::suivi_arch::lire(octets).is_some()
}

/// Le suivi tiré de ce que `socle::cache` a rendu (reçu, ou la copie gardée, avec ce qui a manqué) : les essais lui
/// donnent leur serveur local et leur dossier jetable.
pub(super) fn suivi_de(liste: crate::socle::cache::Liste) -> Result<SuiviLu, Panne> {
    use crate::socle::cache::Echec;
    let raison = |e: Echec| match e {
        Echec::Reponse(code) => trf!("le suivi d'Arch a répondu {code}", "the Arch tracker answered {code}"),
        Echec::SansReponse => tr!("pas d'Internet ?", "no Internet?").to_string(),
        autre => autre.raison(),
    };
    let manque = liste.manque;
    let (octets, age) = liste.resultat(false).map_err(|e| {
        Panne::echoue(
            SUIVI_CONTEXTE,
            trf!(
                "suivi de sécurité d'Arch pas lu : {}",
                "Arch security tracker not read: {}",
                raison(e)
            ),
        )
    })?;
    if age > SUIVI_TROP_VIEILLE {
        return Err(Panne::echoue(
            SUIVI_CONTEXTE,
            trf!(
                "copie du suivi de sécurité d'Arch vieille de {}, rafraîchissement impossible : {}",
                "Arch security tracker copy {} old, could not refresh it: {}",
                duree_lisible(age),
                manque.map_or_else(|| tr!("pas d'Internet ?", "no Internet?").to_string(), raison)
            ),
        ));
    }
    let suivi = super::suivi_arch::lire(&octets).ok_or_else(|| {
        Panne::echoue(
            SUIVI_CONTEXTE,
            tr!(
                "copie du suivi de sécurité d'Arch illisible",
                "Arch security tracker copy unreadable"
            ),
        )
    })?;
    let reserve = match manque {
        Some(Echec::Invraisemblable(i)) => Some(trf!(
            "suivi d'Arch reçu mais refusé ({}) : la copie d'avant, vieille de {}, sert",
            "Arch tracker received but refused ({}): the previous copy, {} old, is used",
            i.raison(),
            duree_lisible(age)
        )),
        _ if age >= SUIVI_FRAICHE => Some(trf!(
            "copie du suivi d'Arch vieille de {}, pas rafraîchie ({})",
            "Arch tracker copy {} old, not refreshed ({})",
            duree_lisible(age),
            manque.map_or_else(|| tr!("raison inconnue", "unknown reason").to_string(), raison)
        )),
        _ => None,
    };
    Ok(SuiviLu {
        suivi,
        reserve,
        refusee: matches!(manque, Some(Echec::Invraisemblable(_))),
    })
}

/// Ce qui nuance le bilan du suivi d'Arch, en plus de ses failles.
#[derive(Debug, Default)]
pub(super) struct NotesArch {
    /// La copie n'est pas à jour, ou la liste reçue a été refusée : jamais « aucune faille ».
    pub reserve: Option<String>,
    /// Groupes du suivi écartés (illisibles, hors bornes).
    pub ignores: usize,
    /// Paquets de la base locale dont la fiche ne se lit pas.
    pub rates: usize,
    /// Paquets installés qui fournissent un paquet suivi absent sous son propre nom (`variantes`) : pas jugés.
    pub variantes: usize,
    /// Le suivi est-il tenu (`CVE_RECENTES_MIN`), et sinon depuis quelle année.
    pub tenue: Tenue,
}

/// Les paquets installés qui fournissent (%PROVIDES%, %REPLACES%) un paquet nommé par un groupe du suivi qui n'est
/// pas « Not affected », alors que ce paquet n'est pas installé sous son propre nom : une variante (« openssh-hpn »
/// pour « openssh »). Le suivi ne la nomme pas, sa version n'est pas celle du paquet suivi : elle n'est pas jugée, et
/// le bilan le dit au lieu de la croire saine.
pub(super) fn variantes(paquets: &[natif::PaquetLu], suivi: &super::suivi_arch::Suivi) -> usize {
    let suivis = suivi.paquets_suivis();
    let noms: std::collections::HashSet<&str> = paquets.iter().map(|p| p.nom.as_str()).collect();
    paquets
        .iter()
        .filter(|p| {
            p.fournit
                .iter()
                .any(|f| *f != p.nom && suivis.contains(f.as_str()) && !noms.contains(f.as_str()))
        })
        .count()
}

/// Ce qui empêche de croire tous les paquets jugés, une phrase par réserve : entrées du suivi écartées, paquets de
/// pacman illisibles, variantes. Les mêmes pour le bilan et pour les dernières failles exploitées (`cves_du_suivi`).
fn reserves_arch(notes: &NotesArch) -> Vec<String> {
    let mut reserves: Vec<String> = Vec::new();
    if notes.ignores > 0 {
        reserves.push(trf!(
            "{} entrée(s) du suivi d'Arch illisible(s), écartée(s) : pas vérifiée(s)",
            "{} Arch tracker entries unreadable, set aside: not checked",
            notes.ignores
        ));
    }
    if notes.rates > 0 {
        reserves.push(trf!(
            "{} paquet(s) de la base de pacman illisible(s) : pas jugé(s)",
            "{} pacman database entries unreadable: those packages are not judged",
            notes.rates
        ));
    }
    if notes.variantes > 0 {
        reserves.push(trf!(
            "{} paquet(s) variante(s) d'un paquet suivi, non jugé(s)",
            "{} installed variants of a tracked package, not judged",
            notes.variantes
        ));
    }
    reserves
}

/// La base locale de pacman lue : `Err` si elle ne se lit pas, ou si elle est vide (aucun paquet, aucune fiche
/// illisible : une base vide ou cachée ne prouve pas qu'aucun paquet n'est touché).
pub(super) fn base_pacman(lu: Option<natif::PacmanLu>) -> Result<natif::PacmanLu, Panne> {
    match lu {
        None => Err(Panne::echoue(
            SUIVI_CONTEXTE,
            tr!("base locale de pacman illisible", "pacman's local database unreadable"),
        )),
        Some((paquets, rates)) if paquets.is_empty() && rates.is_empty() => Err(Panne::echoue(
            SUIVI_CONTEXTE,
            tr!("base locale de pacman vide", "pacman's local database empty"),
        )),
        Some(base) => Ok(base),
    }
}

/// La tenue du suivi : assez de CVE récentes, ou peu tenu depuis une année, ou jamais assez tenu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Tenue {
    #[default]
    Tenu,
    /// Peu tenu depuis cette année : celle qui suit la dernière où il a compté `CVE_RECENTES_MIN` CVE distinctes.
    PeuDepuis(u16),
    /// Peu tenu, sans aucune année qui ait compté `CVE_RECENTES_MIN` CVE distinctes.
    PeuJamais,
}

/// Le suivi est-il tenu, à l'année `annee` (l'horloge, donnée) ? Peu tenu : moins de `CVE_RECENTES_MIN` CVE
/// distinctes, ou moins de `GROUPES_RECENTS_MIN` groupes distincts, sur cette année et la précédente, sans compter
/// les groupes « Not affected ».
pub(super) fn tenue(suivi: &super::suivi_arch::Suivi, annee: u16) -> Tenue {
    let par_annee = suivi.annees(true);
    let recentes: usize = par_annee
        .range(annee.saturating_sub(1)..=annee)
        .map(|(_, n)| n.cves)
        .fold(0, usize::saturating_add);
    if recentes >= CVE_RECENTES_MIN && suivi.groupes_actifs_entre(annee.saturating_sub(1), annee) >= GROUPES_RECENTS_MIN
    {
        return Tenue::Tenu;
    }
    par_annee
        .iter()
        .filter(|(_, n)| n.cves >= CVE_RECENTES_MIN && n.groupes >= GROUPES_RECENTS_MIN)
        .map(|(a, _)| a.saturating_add(1))
        .next_back()
        .map_or(Tenue::PeuJamais, Tenue::PeuDepuis)
}

/// `(nom, version)` des paquets lus, ce que le lecteur du suivi compare.
fn noms_et_versions(paquets: &[natif::PaquetLu]) -> Vec<(String, String)> {
    paquets.iter().map(|p| (p.nom.clone(), p.version.clone())).collect()
}

/// Les notes du suivi lu face aux paquets installés, sans la tenue (`failles_du_suivi` l'ajoute).
fn notes_du_suivi(lu: &SuiviLu, paquets: &[natif::PaquetLu], rates: usize) -> NotesArch {
    NotesArch {
        reserve: lu.reserve.clone(),
        ignores: lu.suivi.ignores,
        rates,
        variantes: variantes(paquets, &lu.suivi),
        tenue: Tenue::Tenu,
    }
}

/// Les failles des paquets installés d'après le suivi lu, et ce qui nuance le bilan. `rates` : les fiches de la base
/// locale qui ne se lisent pas ; `annee` : l'année en cours (l'horloge, donnée). Les CVE d'un groupe sont lues une
/// fois et partagées par ses paquets touchés.
pub(super) fn failles_du_suivi(
    lu: &SuiviLu,
    paquets: &[natif::PaquetLu],
    rates: usize,
    annee: u16,
) -> (Vec<Faille>, NotesArch) {
    use super::suivi_arch::Gravite;
    let mut cves_des_groupes: HashMap<usize, std::sync::Arc<[String]>> = HashMap::new();
    let failles = lu
        .suivi
        .touches(&noms_et_versions(paquets))
        .into_iter()
        .map(|t| Faille {
            paquet: t.paquet,
            // Comme la table des distributions (`gravite`) : « Low » et « Unknown » en information.
            gravite: match t.gravite {
                Gravite::Critique => Niveau::Critique,
                Gravite::Haute => Niveau::Eleve,
                Gravite::Moyenne => Niveau::Moyen,
                Gravite::Basse | Gravite::Inconnue => Niveau::Info,
            },
            corrigee: t.corrige,
            cves: std::sync::Arc::clone(
                cves_des_groupes
                    .entry(t.groupe)
                    .or_insert_with(|| lu.suivi.cves_du_groupe(t.groupe).into()),
            ),
            groupe: Some(t.groupe),
        })
        .collect();
    let notes = NotesArch {
        tenue: tenue(&lu.suivi, annee),
        ..notes_du_suivi(lu, paquets, rates)
    };
    (failles, notes)
}

/// La phrase d'un suivi peu tenu : `None` s'il est tenu. `rien` : le suivi ne signale aucune faille pour ces paquets
/// (sinon, seulement des failles sans correctif publié).
fn phrase_peu_tenu(tenue: Tenue, rien: bool) -> Option<String> {
    Some(match (tenue, rien) {
        (Tenue::Tenu, _) => return None,
        (Tenue::PeuDepuis(a), true) => trf!(
            "Le suivi d'Arch est peu tenu depuis {a} : il ne signale aucune faille pour vos paquets, mais cela prouve peu. Gardez le système à jour.",
            "The Arch tracker has been barely maintained since {a}: it reports no flaw for your packages, but that proves little. Keep the system up to date."
        ),
        (Tenue::PeuJamais, true) => tr!(
            "Le suivi d'Arch est peu tenu : il ne signale aucune faille pour vos paquets, mais cela prouve peu. Gardez le système à jour.",
            "The Arch tracker is barely maintained: it reports no flaw for your packages, but that proves little. Keep the system up to date."
        )
        .to_string(),
        (Tenue::PeuDepuis(a), false) => trf!(
            "Le suivi d'Arch est peu tenu depuis {a} : ce qu'il ne signale pas prouve peu. Gardez le système à jour.",
            "The Arch tracker has been barely maintained since {a}: what it does not report proves little. Keep the system up to date."
        ),
        (Tenue::PeuJamais, false) => tr!(
            "Le suivi d'Arch est peu tenu : ce qu'il ne signale pas prouve peu. Gardez le système à jour.",
            "The Arch tracker is barely maintained: what it does not report proves little. Keep the system up to date."
        )
        .to_string(),
    })
}

/// La réserve d'un suivi peu tenu, pour qui conclut d'une CVE absente (les dernières failles exploitées,
/// `cves_du_suivi`) : `None` s'il est tenu.
fn reserve_peu_tenu(tenue: Tenue) -> Option<String> {
    match tenue {
        Tenue::Tenu => None,
        Tenue::PeuDepuis(a) => Some(trf!(
            "suivi d'Arch peu tenu depuis {a} : une CVE absente prouve peu",
            "Arch tracker barely maintained since {a}: a missing CVE proves little"
        )),
        Tenue::PeuJamais => Some(
            tr!(
                "suivi d'Arch peu tenu : une CVE absente prouve peu",
                "Arch tracker barely maintained: a missing CVE proves little"
            )
            .to_string(),
        ),
    }
}

/// L'année en cours selon l'horloge, la même pour le bilan et pour les dernières failles exploitées (`tenue`).
fn annee_d_horloge() -> u16 {
    u16::try_from(chrono::Datelike::year(&chrono::Utc::now())).unwrap_or(u16::MAX)
}

/// Le bilan des failles nuancé par le suivi d'Arch. Avec une faille corrigée en attente, la mise à jour est à faire
/// quoi qu'il manque : les notes s'ajoutent au message, sans changer le niveau. Sans aucune faille corrigible (aucune
/// faille, ou seulement des failles sans correctif publié) : une copie pas à jour ou refusée rend « non vérifié »
/// (la réserve, puis la ligne des failles sans correctif), jamais « aucune faille » ; des entrées écartées, des
/// paquets illisibles, des variantes ou un suivi peu tenu empêchent un « ok » : dits en information, non vérifiée
/// (MODELE-DE-MENACE.md, « non vérifié » tant qu'aucune faille corrigée n'est en attente). Un suivi peu tenu le dit
/// aussi quand une faille corrigée attend.
/// `monte` : un paquet exposé fera monter le constat (`avec_exposees`), compté vérifié ; une copie pas à jour ou
/// refusée y est alors une réserve, jamais « Impossible de vérifier ».
pub(super) fn avec_notes_arch(constat: Constat, failles: &[Faille], notes: &NotesArch, monte: bool) -> Constat {
    const CAT: &str = "Failles connues";
    let reserves = reserves_arch(notes);
    let avec_reserves = |mut c: Constat, liste: &[String]| {
        for n in liste {
            let _ = write!(c.message, " {}", trf!("Réserve : {n}.", "Caveat: {n}."));
        }
        c
    };
    let rien = failles.is_empty();
    let mut peu_tenu = phrase_peu_tenu(notes.tenue, rien);
    if failles.iter().any(|f| f.corrigee) {
        let toutes: Vec<String> = notes.reserve.iter().cloned().chain(reserves).collect();
        let mut c = avec_reserves(constat, &toutes);
        if let Some(p) = peu_tenu {
            let _ = write!(c.message, " {p}");
        }
        return c;
    }
    let mut c = match (&notes.reserve, rien) {
        (Some(r), _) => {
            let mut raison = r.clone();
            for n in &reserves {
                let _ = write!(raison, "{}{n}", tr!(" ; ", "; "));
            }
            let mut c = impossible(CAT, &raison);
            if monte {
                c.message = trf!("Réserve : {raison}.", "Caveat: {raison}.");
            }
            if !rien {
                let _ = write!(c.message, " {}", constat.message);
            }
            c
        }
        (None, true) if !reserves.is_empty() => alerte(
            CAT,
            Niveau::Info,
            trf!(
                "Aucune faille trouvée dans le suivi d'Arch, mais : {}.",
                "No flaw found in the Arch tracker, but: {}.",
                reserves.join(" ; ")
            ),
        ),
        (None, true) => match peu_tenu.take() {
            // Le « ok » d'un suivi peu tenu devient sa phrase, en information.
            Some(p) => alerte(CAT, Niveau::Info, p),
            None => return constat,
        },
        (None, false) => avec_reserves(constat, &reserves),
    };
    if let Some(p) = peu_tenu {
        let _ = write!(c.message, " {p}");
    }
    // Ce que le suivi n'a pas jugé (entrées écartées, fiches illisibles, variantes, suivi peu tenu) : la raison en
    // précision. Une copie refusée ou pas à jour a déjà rendu « impossible ».
    let non_juge: Vec<String> = reserves.into_iter().chain(reserve_peu_tenu(notes.tenue)).collect();
    if notes.reserve.is_none() && !non_juge.is_empty() && c.probleme.is_none_or(|n| n <= Niveau::Info) {
        c.verifie = false;
        c.precision = crate::modele::Precision::NonVerifie(crate::modele::Raison::Illisible(non_juge.join(" ; ")));
    }
    c
}

/// apt list --upgradable : une mise à jour venue d'un dépôt « -security » (noble-security, stable-security…)
/// corrige une faille. apt ne donne pas la gravité.
pub(super) fn failles_apt(lignes: &[String]) -> Vec<Faille> {
    lignes
        .iter()
        .filter_map(|l| {
            let (nom, reste) = l.split_once('/')?;
            let depots = reste.split_whitespace().next()?;
            depots.split(',').any(|d| d.ends_with("-security")).then(|| Faille {
                paquet: nom.to_string(),
                gravite: Niveau::Eleve,
                corrigee: true,
                cves: Vec::new().into(),
                groupe: None,
            })
        })
        .collect()
}

/// dnf updateinfo list --security. dnf 4 : « FEDORA-2024-1a2b Important/Sec. curl-8.6.0-7.fc40.x86_64 » ;
/// dnf 5 : « FEDORA-2024-1a2b security Important curl-8.6.0-7.fc40.x86_64 2024-04-01 00:43:20 ».
pub(super) fn failles_dnf(texte: &str) -> Vec<Faille> {
    texte
        .lines()
        .filter_map(|l| {
            let mots: Vec<&str> = l.split_whitespace().collect();
            let (gravite_txt, paquet) = match mots.as_slice() {
                [_, g, p, ..] if g.ends_with("/Sec.") => (g.trim_end_matches("/Sec."), *p),
                [_, "security", g, p, ..] => (*g, *p),
                _ => return None,
            };
            // nom-version-révision.arch → nom
            let nom = paquet.rsplitn(3, '-').nth(2)?;
            Some(Faille {
                paquet: nom.to_string(),
                gravite: gravite(gravite_txt),
                corrigee: true,
                cves: Vec::new().into(),
                groupe: None,
            })
        })
        .collect()
}

/// zypper list-patches --category security : tableau « dépôt | nom | catégorie | gravité | interactif | état | résumé ».
pub(super) fn failles_zypper(texte: &str) -> Vec<Faille> {
    texte
        .lines()
        .filter_map(|l| {
            let c: Vec<&str> = l.split('|').map(str::trim).collect();
            match c.as_slice() {
                [_, paquet, "security", g, _, etat, ..] if etat.starts_with("needed") => Some(Faille {
                    paquet: (*paquet).to_string(),
                    gravite: gravite(g),
                    corrigee: true,
                    cves: Vec::new().into(),
                    groupe: None,
                }),
                _ => None,
            }
        })
        .collect()
}

/// Failles connues des paquets installés, d'après le suivi de sécurité de la distribution.
pub(super) fn failles_connues() -> Constat {
    const CAT: &str = "Failles connues";
    let Some(gestion) = Paquets::detecter() else {
        return impossible(
            CAT,
            tr!("gestionnaire de paquets non reconnu", "package manager not recognized"),
        );
    };
    let mut notes_arch = None;
    let failles = match gestion {
        Paquets::Pacman => {
            let lu = match suivi() {
                Ok(lu) => lu,
                Err(raison) => return impossible(CAT, &raison.to_string()),
            };
            let (paquets, rates) = match base_pacman(natif::paquets_pacman_et_rates()) {
                Ok(base) => base,
                Err(raison) => return impossible(CAT, &raison.to_string()),
            };
            let (failles, notes) = failles_du_suivi(&lu, &paquets, rates.len(), annee_d_horloge());
            notes_arch = Some(notes);
            failles
        }
        Paquets::Apt => match liste_mises_a_jour(gestion) {
            Some(l) => failles_apt(&l),
            None => {
                return impossible(
                    CAT,
                    tr!("liste des paquets jamais téléchargée", "package list never downloaded"),
                );
            }
        },
        Paquets::Dnf => {
            // Par son chemin, dans un environnement vidé : un faux dnf du compte dirait « aucun avis ».
            match crate::commande::outil_propre("dnf").and_then(|mut c| {
                crate::commande::lancer(
                    c.args(["-q", "updateinfo", "list", "--security"]).env("LC_ALL", "C"),
                    120,
                )
            }) {
                Some(r) if r.code == Some(0) => failles_dnf(&r.sortie),
                _ => {
                    return impossible(
                        CAT,
                        tr!(
                            "avis de sécurité de dnf injoignables, hors ligne ?",
                            "dnf security advisories unreachable, offline?"
                        ),
                    );
                }
            }
        }
        Paquets::Zypper => {
            match crate::commande::lancer(
                crate::commande::par_le_systeme("zypper")
                    .args(["-q", "list-patches", "--category", "security"])
                    .env("LC_ALL", "C"),
                120,
            ) {
                Some(r) if r.code == Some(0) => failles_zypper(&r.sortie),
                _ => {
                    return impossible(
                        CAT,
                        tr!(
                            "avis de sécurité de zypper injoignables, hors ligne ?",
                            "zypper security advisories unreachable, offline?"
                        ),
                    );
                }
            }
        }
    };
    bilan_complet(
        gestion,
        &failles,
        notes_arch.as_ref(),
        || paquets_exposes(gestion),
        |cves| {
            (
                crate::protection::kev::exploitees(),
                crate::protection::classement_epss::classement(cves).map_err(Indisponible::en_phrase),
            )
        },
    )
}

/// Ce que `failles_connues` rend de failles lues, le même chemin pour ses essais : le bilan, les notes du suivi
/// d'Arch, les ports exposés, l'EPSS puis le catalogue de la CISA. Les ports ne sont lus que s'il y a des failles à
/// juger ; le catalogue et l'EPSS (`sources`) que s'il y a des CVE (le suivi d'Arch seul en donne). L'EPSS range les
/// noms (`bilan_failles_selon`) et nomme les plus probables (`avec_epss`), il ne baisse rien ; le catalogue passe en
/// dernier : une faille exploitée reste en tête, et critique, quel que soit son EPSS.
fn bilan_complet(
    gestion: Paquets,
    failles: &[Faille],
    notes: Option<&NotesArch>,
    exposes: impl FnOnce() -> HashMap<String, u16>,
    sources: impl FnOnce(
        &std::collections::HashSet<String>,
    ) -> (
        Result<(Kev, Vec<String>, bool), Indisponible>,
        Result<crate::protection::classement_epss::Classement, Indisponible>,
    ),
) -> Constat {
    let cves: std::collections::HashSet<String> = failles.iter().flat_map(|f| f.cves.iter().cloned()).collect();
    let sources = (!cves.is_empty()).then(|| sources(&cves));
    let (kev, epss) = match &sources {
        Some((kev, epss)) => (kev.as_ref().ok().map(|(k, _, _)| k), epss.as_ref().ok()),
        None => (None, None),
    };
    let mut constat = bilan_failles_selon(gestion, failles, kev, epss);
    // Les ports ne sont lus que s'il y a des failles à juger.
    let exposes = if failles.is_empty() { HashMap::new() } else { exposes() };
    if let Some(notes) = notes {
        constat = avec_notes_arch(constat, failles, notes, !exposees(failles, &exposes).is_empty());
    }
    if failles.is_empty() {
        return constat;
    }
    constat = avec_exposees(constat, failles, &exposes);
    let Some((kev, epss)) = sources else {
        return constat;
    };
    constat = avec_epss(constat, failles, kev.as_ref().ok().map(|(k, _, _)| k), &epss);
    avec_exploitees(constat, failles, kev)
}

/// Les CVE des failles connues des paquets installés, d'après le suivi de sécurité d'Arch (`suivi`, la même copie
/// que le bilan), et ce qui empêche de les croire complètes. `Err` : pourquoi on ne les connaît pas (une autre
/// distribution, suivi pas lu, liste reçue refusée, base de pacman illisible ou vide), et rien n'est alors dit « ne
/// touche pas cet ordinateur ».
pub(super) fn cves_des_paquets() -> Result<crate::protection::kev::CvesIci, Panne> {
    if Paquets::detecter() != Some(Paquets::Pacman) {
        return Err(Panne::echoue(
            SUIVI_CONTEXTE,
            tr!(
                "suivi de sécurité des paquets seulement sous Arch",
                "package security tracker only on Arch"
            ),
        ));
    }
    let lu = suivi()?;
    let (paquets, rates) = base_pacman(natif::paquets_pacman_et_rates())?;
    cves_du_suivi(lu, &paquets, rates.len(), annee_d_horloge())
}

/// Les CVE des groupes qui touchent ces paquets installés, d'après le suivi lu (« Not affected » et les versions déjà
/// corrigées n'en donnent pas), chaque groupe une fois. Une liste reçue refusée : la copie d'avant est peut-être la
/// fausse, rien n'est conclu d'elle ici (`Err`). Une copie pas fraîche, des entrées écartées, des paquets illisibles,
/// des variantes ou un suivi peu tenu à l'année `annee` (`tenue`, comme le bilan) : les CVE trouvées restent vraies,
/// mais une CVE absente ne prouve rien (`reserves`, les mêmes phrases que le bilan, puis celle du suivi peu tenu).
pub(super) fn cves_du_suivi(
    lu: SuiviLu,
    paquets: &[natif::PaquetLu],
    rates: usize,
    annee: u16,
) -> Result<crate::protection::kev::CvesIci, Panne> {
    if lu.refusee {
        return Err(Panne::refuse(SUIVI_CONTEXTE, lu.reserve.unwrap_or_default()));
    }
    let notes = NotesArch {
        tenue: tenue(&lu.suivi, annee),
        ..notes_du_suivi(&lu, paquets, rates)
    };
    let groupes: std::collections::BTreeSet<usize> = lu
        .suivi
        .touches(&noms_et_versions(paquets))
        .into_iter()
        .map(|t| t.groupe)
        .collect();
    let cves = groupes
        .into_iter()
        .flat_map(|g| lu.suivi.cves_du_groupe(g).iter().cloned())
        .collect();
    let reserves = notes
        .reserve
        .iter()
        .cloned()
        .chain(reserves_arch(&notes))
        .chain(reserve_peu_tenu(notes.tenue))
        .collect();
    Ok(crate::protection::kev::CvesIci { cves, reserves })
}

/// Le fichier d'une unité systemd (« php-fpm.service » ; une instance d'un modèle, nom@instance, a pour fichier celui
/// du modèle, nom@.service), là où les paquets les posent.
fn fichier_d_unite(unite: &str) -> Option<PathBuf> {
    let modele = match unite.split_once('@') {
        Some((debut, _)) => format!("{debut}@.service"),
        None => unite.to_string(),
    };
    ["/usr/lib/systemd/system", "/lib/systemd/system"]
        .into_iter()
        .map(|d| Path::new(d).join(&modele))
        .find(|c| c.is_file())
}

/// Les paquets des programmes joignables depuis un autre appareil (même critère que « Ports en écoute »), avec un
/// de leurs ports. Le programme quand il
/// est de ce compte (`/proc/<pid>/exe`) ; sinon, sans root, le fichier de son service systemd, posé par le même paquet
/// (php-fpm.service par php-fpm). Une bibliothèque qu'un serveur charge (openssl) n'est pas vue ici.
fn paquets_exposes(gestion: Paquets) -> HashMap<String, u16> {
    let Some(prises) = super::ecoute::prises_ou_ss() else {
        return HashMap::new();
    };
    let pids = crate::protection::sortantes::proprietaires();
    let adresses = super::adresses_exposees();
    let mut fichiers: Vec<(PathBuf, u16)> = Vec::new();
    for p in prises.iter().filter(|p| super::prise_exposee(p, &adresses)) {
        let programme = pids
            .get(&p.inode)
            .and_then(|pid| crate::socle::processus::programme(*pid));
        let unite = || {
            let groupe = p.groupe.as_deref()?;
            fichier_d_unite(groupe.rsplit('/').next().filter(|u| u.ends_with(".service"))?)
        };
        if let Some(f) = programme.or_else(unite) {
            fichiers.push((f, p.port));
        }
    }
    let chemins: Vec<PathBuf> = fichiers.iter().map(|(f, _)| f.clone()).collect();
    let mut exposes = HashMap::new();
    for (paquet, (_, port)) in gestion.proprietaires(&chemins).into_iter().zip(&fichiers) {
        if let Some(paquet) = paquet {
            exposes.entry(paquet).or_insert(*port);
        }
    }
    exposes
}

/// Les failles des paquets exposés au réseau, « paquet (port N) », chacune une fois.
fn exposees(failles: &[Faille], exposes: &HashMap<String, u16>) -> Vec<String> {
    let mut v: Vec<String> = failles
        .iter()
        .filter_map(|f| exposes.get(&f.paquet).map(|port| format!("{} (port {port})", f.paquet)))
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Une faille dans un paquet dont un programme écoute au-delà de cet ordinateur : on la dit en tête, et le constat est
/// au moins élevé. Pas critique d'office : un gros paquet (systemd) a d'autres programmes que celui qui écoute, et la
/// faille peut être ailleurs ; une faille exploitée (catalogue KEV), elle, le rend critique.
fn avec_exposees(mut constat: Constat, failles: &[Faille], exposes: &HashMap<String, u16>) -> Constat {
    let ex = exposees(failles, exposes);
    if !ex.is_empty() {
        constat.message = trf!(
            "Paquet dont un programme écoute sur le réseau : {}. {}",
            "Package with a program listening on the network: {}. {}",
            crate::ui::resume(&ex, 5, ", "),
            constat.message
        );
        constat.probleme = constat.probleme.max(Some(Niveau::Eleve));
        // Trouvée, elle est vraie même sous une réserve (suivi peu tenu, variante, copie pas à jour ou liste reçue
        // refusée, dite alors en réserve par `avec_notes_arch`) : le constat compte, comme dans `avec_exploitees` et
        // `avec_epss` (sinon « élevé non vérifié », incohérent).
        constat = verifie(constat);
    }
    constat
}

/// Le catalogue des failles exploitées : CVE → jour de son ajout.
type Kev = HashMap<String, Option<chrono::NaiveDate>>;

/// Les failles que la CISA sait exploitées, « paquet (CVE-…, au catalogue depuis le …) », chacune une fois.
fn exploitees(failles: &[Faille], kev: &Kev) -> Vec<String> {
    // Un groupe du suivi une fois, avec ses paquets touchés : ses CVE ne sont pas parcourues pour chacun d'eux.
    let mut groupes: Vec<(Vec<&str>, &[String])> = Vec::new();
    let mut rang_de: HashMap<usize, usize> = HashMap::new();
    for f in failles {
        if let Some(i) = f.groupe.and_then(|g| rang_de.get(&g).copied()) {
            if let Some((paquets, _)) = groupes.get_mut(i) {
                paquets.push(&f.paquet);
            }
        } else {
            if let Some(g) = f.groupe {
                rang_de.insert(g, groupes.len());
            }
            groupes.push((vec![f.paquet.as_str()], &f.cves));
        }
    }
    let mut v: Vec<String> = groupes
        .iter()
        .flat_map(|(paquets, cves)| {
            let noms = crate::ui::resume(paquets, 3, ", ");
            cves.iter().filter_map(move |c| {
                let ajoutee = kev.get(c)?;
                Some(match ajoutee {
                    Some(d) => trf!(
                        "{noms} ({c}, au catalogue depuis le {d})",
                        "{noms} ({c}, in the catalog since {d})"
                    ),
                    None => format!("{noms} ({c})"),
                })
            })
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Une faille exploitée passe en tête et rend le constat critique, avec ou sans correctif publié ; sans le catalogue,
/// c'est dit, sans rien conclure. Le booléen du catalogue : ses réserves ne viennent pas toutes d'une copie seulement
/// vieille (`kev::Catalogue::meme_hors_ligne`).
fn avec_exploitees(
    mut constat: Constat,
    failles: &[Faille],
    kev: Result<(Kev, Vec<String>, bool), Indisponible>,
) -> Constat {
    match kev {
        Ok((kev, reserves, meme_hors_ligne)) => {
            let ex = exploitees(failles, &kev);
            if !ex.is_empty() {
                constat.message = trf!(
                    "Activement exploitée (catalogue KEV de la CISA) : {}. {}",
                    "Actively exploited (CISA KEV catalog): {}. {}",
                    crate::ui::resume(&ex, 5, ", "),
                    constat.message
                );
                constat.probleme = Some(Niveau::Critique);
                // Trouvée, elle est vraie même sous une réserve (copie pas à jour) : le constat compte.
                constat = verifie(constat);
            }
            // Sous réserve (copie vieille, liste refusée ou figée), une faille absente du catalogue ne prouve rien :
            // dit, et un constat qu'il aurait pu faire monter n'est plus compté vérifié, comme sans catalogue.
            if !reserves.is_empty() {
                let texte = trf!(
                    "failles exploitées (catalogue KEV) sous réserve : {}",
                    "exploited flaws (KEV catalog) with a caveat: {}",
                    reserves.join(tr!(" ; ", "; "))
                );
                constat.message = format!("{} {}", constat.message, phrase(&majuscule(&texte)));
                if ex.is_empty() {
                    constat = source_manquante(constat, texte, meme_hors_ligne);
                }
            }
        }
        Err(Indisponible {
            raison,
            meme_hors_ligne,
        }) => {
            let texte = trf!(
                "failles exploitées (catalogue KEV) pas vérifiées : {raison}",
                "exploited flaws (KEV catalog) not checked: {raison}"
            );
            constat.message = format!("{} {}", constat.message, phrase(&majuscule(&texte)));
            constat = source_manquante(constat, texte, meme_hors_ligne);
        }
    }
    constat
}

/// Un constat compté vérifié parce qu'une faille trouvée est vraie (`avec_exposees`, `avec_exploitees`, `avec_epss`) :
/// une raison de « non vérifié » posée avant ne tient plus (sinon le constat serait incohérent).
fn verifie(mut constat: Constat) -> Constat {
    constat.verifie = true;
    if matches!(constat.precision, crate::modele::Precision::NonVerifie(_)) {
        constat.precision = crate::modele::Precision::Aucune;
    }
    constat
}

/// Une source qui manque (catalogue KEV, classement EPSS) ne baisse rien et les failles trouvées restent vraies. Mais
/// un constat qui n'est qu'en information (failles sans correctif seules) ou sain, qu'elle aurait pu faire monter,
/// n'est plus compté vérifié : la raison en précision, pour la note et « fiable », comme dans dernieres-failles. Déjà
/// moyen ou plus, rien ne change. Le travail sans Internet voulu (`parametres::hors_ligne`) se dit dans le message
/// seul pour une source sans copie ou une copie seulement vieille : un choix de l'auteur ne rend pas chaque bilan
/// « pas fiable ». `meme_hors_ligne` : un manque que l'absence de réseau n'explique pas (liste refusée, figée,
/// illisible, au sceau refusé, datée dans le futur, classement suspect), porté par la source (`kev::Indisponible`),
/// retire « vérifié » même alors.
fn source_manquante(mut constat: Constat, raison: String, meme_hors_ligne: bool) -> Constat {
    if constat.verifie
        && (meme_hors_ligne || !crate::parametres::hors_ligne())
        && constat.probleme.is_none_or(|n| n <= Niveau::Info)
    {
        constat.verifie = false;
        constat.precision = crate::modele::Precision::NonVerifie(crate::modele::Raison::Illisible(raison));
    }
    constat
}

/// Une faille au catalogue KEV, ou une probabilité élevée selon l'EPSS, sort nommée en tête (`avec_exploitees`,
/// `avec_epss`) ; seule la première rend le constat critique. L'EPSS ne fait que monter : une faille d'EPSS au moins
/// `epss::SEUIL` rend le constat au moins moyen, même sans correctif publié ; une faille sans score, ou un classement
/// qui manque, ne baisse rien et n'est jamais dite faible : la réserve le dit. Un classement suspect ou sous réserve
/// qui ne fait rien monter compte comme un classement qui manque (`source_manquante`).
fn avec_epss(
    mut constat: Constat,
    failles: &[Faille],
    kev: Option<&Kev>,
    epss: &Result<crate::protection::classement_epss::Classement, Indisponible>,
) -> Constat {
    use crate::protection::classement_epss::{non_disponible, pour_cent};
    let classement = match epss {
        Ok(c) => c,
        Err(i) => {
            let texte = non_disponible(&i.raison);
            constat.message = format!("{} {}", constat.message, phrase(&majuscule(&texte)));
            return source_manquante(constat, texte, i.meme_hors_ligne);
        }
    };
    // Les paquets touchés par chaque CVE, pour nommer la faille comme le fait `exploitees`.
    let mut paquets_de: HashMap<&str, Vec<&str>> = HashMap::new();
    for f in failles {
        for c in f.cves.iter() {
            paquets_de.entry(c.as_str()).or_default().push(&f.paquet);
        }
    }
    let au_kev = |c: &str| kev.is_some_and(|k| k.contains_key(c));
    let elevees: Vec<String> = classement
        .elevees(paquets_de.keys().copied(), &au_kev)
        .into_iter()
        .map(|(cve, score)| {
            let mut noms = paquets_de.get(cve).cloned().unwrap_or_default();
            noms.sort_unstable();
            noms.dedup();
            format!("{} ({cve}, {})", crate::ui::resume(&noms, 3, ", "), pour_cent(score))
        })
        .collect();
    if !elevees.is_empty() {
        constat.message = trf!(
            "Probabilité d'exploitation élevée selon l'EPSS de FIRST : {}. {}",
            "High exploitation probability according to FIRST's EPSS: {}. {}",
            crate::ui::resume(&elevees, 5, ", "),
            constat.message
        );
        constat.probleme = Some(constat.probleme.map_or(Niveau::Moyen, |p| p.max(Niveau::Moyen)));
        // Trouvée, elle est vraie même sous une réserve : le constat compte.
        constat = verifie(constat);
    }
    // Chaque réserve nomme déjà l'EPSS : une phrase à la suite, sans « Réserve EPSS : » devant.
    for r in classement.a_dire() {
        constat.message = format!("{} {}", constat.message, phrase(&majuscule(r)));
    }
    // Un classement qui n'a pas pu juger les CVE d'ici (liste suspecte, refusée, vieille, figée) et n'a rien fait
    // monter : comme un classement absent, le constat qu'il aurait pu faire monter n'est plus compté vérifié (la
    // règle de dernieres-failles, kev/resultat.rs, et de la chaîne de développement).
    if elevees.is_empty()
        && (classement.suspect || !classement.reserves.is_empty())
        && let Some(raison) = classement.reserves.first().or(classement.sans_score.as_ref())
    {
        constat = source_manquante(
            constat,
            raison.clone(),
            classement.suspect || classement.meme_hors_ligne,
        );
    }
    constat
}

/// `bilan_failles_selon` sans catalogue ni classement (essais).
#[cfg(test)]
pub(super) fn bilan_failles(gestion: Paquets, failles: &[Faille]) -> Constat {
    bilan_failles_selon(gestion, failles, None, None)
}

/// `bilan_failles`, les paquets rangés : celui d'une faille du catalogue KEV d'abord, puis par l'EPSS le plus haut de
/// ses failles, puis par nom (le seul ordre sans catalogue ni classement). Rien ne disparaît : seul l'ordre change, et
/// donc les huit noms montrés.
pub(super) fn bilan_failles_selon(
    gestion: Paquets,
    failles: &[Faille],
    kev: Option<&Kev>,
    epss: Option<&crate::protection::classement_epss::Classement>,
) -> Constat {
    const CAT: &str = "Failles connues";
    let noms = |corrigee: bool| {
        let mut rangs: Vec<(&str, bool, Option<f64>)> = Vec::new();
        for f in failles.iter().filter(|f| f.corrigee == corrigee) {
            let au_kev = kev.is_some_and(|k| f.cves.iter().any(|c| k.contains_key(c)));
            let score = epss.and_then(|e| f.cves.iter().filter_map(|c| e.score(c)).max_by(f64::total_cmp));
            match rangs.iter_mut().find(|(n, _, _)| *n == f.paquet) {
                Some(r) => {
                    r.1 |= au_kev;
                    r.2 = [r.2, score].into_iter().flatten().max_by(f64::total_cmp);
                }
                None => rangs.push((f.paquet.as_str(), au_kev, score)),
            }
        }
        rangs.sort_by(|a, b| crate::protection::classement_epss::comparer(a.1, a.2, b.1, b.2).then(a.0.cmp(b.0)));
        rangs.into_iter().map(|(n, _, _)| n).collect::<Vec<&str>>()
    };
    let (a_corriger, sans_correctif) = (noms(true), noms(false));
    let resume = |n: &[&str]| crate::ui::resume(n, 8, ", ");
    // Les failles sans correctif publié : une seule ligne d'information, groupée (rien à faire de ton côté, la mise
    // à jour viendra ; le suivi d'Arch garde souvent des failles corrigées en amont). Une faille du suivi est un
    // groupe (une fiche AVG, qui touche parfois plusieurs paquets) : comptée une fois. Une faille exploitée (KEV)
    // sort de ce groupe : `avec_exploitees` la nomme en tête et rend le constat critique.
    let attente = (!sans_correctif.is_empty()).then(|| {
        let mut groupes: Vec<usize> = Vec::new();
        let mut sans_groupe = 0usize;
        for f in failles.iter().filter(|f| !f.corrigee) {
            match f.groupe {
                Some(g) => groupes.push(g),
                None => sans_groupe = sans_groupe.saturating_add(1),
            }
        }
        groupes.sort_unstable();
        groupes.dedup();
        trf!(
            "{} faille(s) sans correctif publié touche(nt) {} paquet(s) : {}.",
            "{} flaw(s) with no published fix affect {} package(s): {}.",
            groupes.len().saturating_add(sans_groupe),
            sans_correctif.len(),
            resume(&sans_correctif)
        )
    });
    if a_corriger.is_empty() {
        return match attente {
            Some(t) => alerte(
                CAT,
                Niveau::Info,
                trf!("Aucune faille corrigée en attente. {t}", "No fixed flaw pending. {t}"),
            ),
            None => ok(
                CAT,
                tr!(
                    "Aucun paquet installé n'a de faille connue.",
                    "No installed package has a known flaw."
                ),
            ),
        };
    }
    let pire = failles
        .iter()
        .filter(|f| f.corrigee)
        .map(|f| f.gravite)
        .max()
        .unwrap_or(Niveau::Moyen)
        .max(Niveau::Moyen);
    let mut message = trf!(
        "{} paquet(s) avec une faille connue, déjà corrigée dans les dépôts : {}.",
        "{} package(s) with a known flaw, already fixed in the repositories: {}.",
        a_corriger.len(),
        resume(&a_corriger)
    );
    if let Some(t) = attente {
        let _ = write!(message, " {t}");
    }
    alerte(CAT, pire, message).corriger(
        tr!("Installer les correctifs de sécurité", "Install the security fixes"),
        &[gestion.mise_a_jour()],
    )
}

/// Version du noyau qui tourne (« 7.2.5-3-omarchy »). /proc/sys/kernel/osrelease est ce que uname lit : sans
/// lui, /proc n'est pas monté et uname ne saurait rien de plus.
pub(super) fn noyau_en_cours() -> String {
    crate::socle::lire_texte("/proc/sys/kernel/osrelease")
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Dossiers des noyaux installés, un par version. Un vrai noyau a son image (dans son dossier, ou /boot sous Debian)
/// ou ses modules ; on écarte les restes vides. /lib/modules est souvent le même dossier que /usr/lib/modules.
pub(super) fn noyaux_installes() -> Vec<std::path::PathBuf> {
    let mut noyaux: Vec<std::path::PathBuf> = ["/usr/lib/modules", "/lib/modules"]
        .iter()
        .filter_map(|d| std::fs::read_dir(d).ok())
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let nom = p.file_name().unwrap_or_default().to_string_lossy();
            p.join("modules.dep").exists()
                || p.join("vmlinuz").exists()
                || Path::new(&format!("/boot/vmlinuz-{nom}")).exists()
        })
        .collect();
    noyaux.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    noyaux.dedup_by(|a, b| a.file_name() == b.file_name());
    noyaux
}

pub(super) fn redemarrage() -> Constat {
    let noyau = noyau_en_cours();
    let installes = noyaux_installes();
    // Aucun noyau ici (conteneur, noyau fourni par l'hôte) : rien à comparer.
    if installes.is_empty() {
        return impossible(
            "Noyau",
            tr!(
                "aucun noyau installé ici, conteneur ?",
                "no kernel installed here, container?"
            ),
        );
    }
    let en_cours = installes
        .iter()
        .any(|p| p.file_name().is_some_and(|n| n.to_string_lossy() == noyau));
    // Fedora, openSUSE et Debian gardent plusieurs noyaux : le plus récemment installé doit être celui qui tourne.
    let plus_recent = installes
        .iter()
        .max_by_key(|p| p.metadata().and_then(|m| m.modified()).ok())
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned());
    // Arch efface le dossier de l'ancien noyau à la mise à jour : s'il existe encore, le noyau chargé est le bon.
    // La date n'y veut rien dire : avec linux + linux-lts (ou DKMS qui recompile pour chacun), le dernier
    // dossier touché n'est pas forcément celui qui devrait tourner.
    let dernier_installe =
        Paquets::detecter() == Some(Paquets::Pacman) || plus_recent.as_deref() == Some(noyau.as_str());
    let a_jour = en_cours && dernier_installe && !Path::new("/var/run/reboot-required").exists();
    if a_jour {
        ok(
            "Noyau",
            trf!(
                "Le noyau en cours ({noyau}) est le plus récent installé.",
                "The running kernel ({noyau}) is the newest installed."
            ),
        )
    } else {
        let nouveau = plus_recent
            .filter(|n| *n != noyau)
            .map_or_default(|n| format!(" ({n})"));
        alerte(
            "Noyau",
            Niveau::Moyen,
            trf!(
                "Noyau plus récent installé{nouveau} mais pas encore chargé : les correctifs ne sont pas actifs.",
                "Newer kernel installed{nouveau} but not loaded yet: its fixes are not active."
            ),
        )
        .manuel(
            tr!("Redémarrer quand c'est pratique", "Restart when convenient"),
            &["systemctl reboot"],
        )
    }
}

const DKMS: &str = "/var/lib/dkms";

/// Le texte de « dkms status », refait d'après son arbre : `/var/lib/dkms/<module>/<version>/source` pour un module
/// ajouté, `<version>/<noyau>/<arch>` une fois compilé pour ce noyau, et le lien `<module>/kernel-<noyau>-<arch>` vers
/// ce dossier quand il est installé (c'est ce lien que dkms consulte). « original_module » garde les modules du
/// noyau remplacés : ce n'est pas une version. `None` si l'arbre ne se lit pas.
fn status_dkms_dans(racine: &Path) -> Option<String> {
    let dossiers = |d: &Path| -> Vec<std::path::PathBuf> {
        let mut v: Vec<_> = std::fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect();
        v.sort();
        v
    };
    let nom = |p: &Path| p.file_name().map_or_default(|n| n.to_string_lossy().into_owned());
    std::fs::read_dir(racine).ok()?;
    let mut lignes = Vec::new();
    for module in dossiers(racine) {
        let m = nom(&module);
        for version in dossiers(&module).into_iter().filter(|v| nom(v) != "original_module") {
            let v = nom(&version);
            let mut compile = false;
            for noyau in dossiers(&version).into_iter().filter(|k| nom(k) != "source") {
                let k = nom(&noyau);
                for arch in dossiers(&noyau) {
                    let a = nom(&arch);
                    compile = true;
                    let lien = std::fs::read_link(module.join(format!("kernel-{k}-{a}"))).ok();
                    let installe = lien.is_some_and(|l| l.ends_with(Path::new(&v).join(&k).join(&a)));
                    let etat = if installe { "installed" } else { "built" };
                    lignes.push(format!("{m}/{v}, {k}, {a}: {etat}"));
                }
            }
            if !compile && version.join("source").exists() {
                lignes.push(format!("{m}/{v}: added"));
            }
        }
    }
    Some(lignes.join("\n"))
}

/// Modules de « dkms status » et, pour chacun, les noyaux de `noyaux` où il n'est pas installé.
/// Lignes « nvidia/610.57, 7.2.5-arch1, x86_64: installed » (ancien format : « nvidia, 610.57, 7.2.5, x86_64: »).
pub(super) fn dkms_manquants(status: &str, noyaux: &[String]) -> Vec<(String, Vec<String>)> {
    // Chaque module, dans l'ordre de « dkms status », avec les noyaux où il est installé.
    let mut modules: Vec<(String, Vec<String>)> = Vec::new();
    for l in status.lines() {
        let Some((gauche, etat)) = l.split_once(": ") else {
            continue;
        };
        let parties: Vec<&str> = gauche.split(", ").map(str::trim).collect();
        let (nom, noyau) = match parties.first() {
            Some(p) if p.contains('/') => (p.split('/').next().unwrap_or(p), parties.get(1)),
            Some(p) => (*p, parties.get(2)),
            None => continue,
        };
        if nom.is_empty() {
            continue;
        }
        if !modules.iter().any(|(m, _)| m == nom) {
            modules.push((nom.to_string(), Vec::new()));
        }
        if let Some(k) = noyau
            && etat.trim_start().starts_with("installed")
            && let Some((_, installes)) = modules.iter_mut().find(|(m, _)| m == nom)
        {
            installes.push((*k).to_string());
        }
    }
    modules
        .into_iter()
        .map(|(m, installes)| (m, noyaux.iter().filter(|k| !installes.contains(k)).cloned().collect()))
        .collect()
}

/// Pilotes DKMS (NVIDIA, manette, VirtualBox…) : recompilés pour chaque noyau. S'il en manque un pour le noyau
/// qu'on va démarrer, c'est l'écran noir ou un périphérique muet au prochain démarrage.
pub(super) fn pilotes_dkms() -> Option<Constat> {
    // Sans dkms, rien ne recompile : un arbre resté après sa désinstallation ne dit rien. L'arbre se lit
    // directement ; la commande seulement s'il ne se lit pas.
    if !natif::present("dkms") {
        return None;
    }
    let status = match status_dkms_dans(Path::new(DKMS)) {
        Some(s) => s,
        None if Path::new(DKMS).exists() => sortie("dkms", &["status"])?,
        None => return None,
    };
    let mut noyaux: Vec<String> = noyaux_installes()
        .iter()
        .filter_map(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
        .collect();
    let en_cours = noyau_en_cours();
    if !en_cours.is_empty() && !noyaux.contains(&en_cours) {
        noyaux.push(en_cours);
    }
    let modules = dkms_manquants(&status, &noyaux);
    if modules.is_empty() {
        return None;
    }
    let mut a_refaire: Vec<String> = modules.iter().flat_map(|(_, k)| k.clone()).collect();
    a_refaire.sort();
    a_refaire.dedup();
    if a_refaire.is_empty() {
        return Some(ok(
            "Pilotes DKMS",
            trf!(
                "{} compilé(s) pour chaque noyau installé.",
                "{} built for every installed kernel.",
                modules.iter().map(|(m, _)| m.as_str()).collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    let detail: Vec<String> = modules
        .iter()
        .filter(|(_, k)| !k.is_empty())
        .map(|(m, k)| trf!("{m} (noyau {})", "{m} (kernel {})", k.join(", ")))
        .collect();
    Some(
        alerte(
            "Pilotes DKMS",
            Niveau::Eleve,
            trf!(
                "Pilote pas compilé : {}. Écran noir ou périphérique muet possible au prochain démarrage.",
                "Driver not built: {}. Black screen or silent device possible at the next boot.",
                detail.join(", ")
            ),
        )
        .corriger(
            tr!(
                "Recompiler les pilotes DKMS (les en-têtes du noyau doivent être installés)",
                "Rebuild the DKMS drivers (the kernel headers must be installed)"
            ),
            &a_refaire
                .iter()
                .map(|k| format!("sudo dkms autoinstall -k {k}"))
                .collect::<Vec<_>>(),
        ),
    )
}

/// Tout ce qui doit être à jour : paquets, Flatpak, Snap, AUR, firmware, pilotes DKMS, noyau chargé. En parallèle :
/// la liste des paquets interroge les dépôts (jusqu'à 30 s) pendant que le reste se vérifie.
/// `seulement` : les catégories à revérifier (après une installation) ; le noyau chargé est toujours vérifié.
pub fn mises_a_jour_completes(seulement: Option<&[&str]>) -> Vec<Constat> {
    let voulu = |categories: &[&str]| seulement.is_none_or(|s| categories.iter().any(|c| s.contains(c)));
    std::thread::scope(|portee| {
        let paquets = voulu(&["Mises à jour"]).then(|| crate::socle::fil::dans_ou_ici(portee, "paquets", mises_a_jour));
        let autres = voulu(&["Flatpak", "Snap", "AUR", "Firmware"])
            .then(|| crate::socle::fil::dans_ou_ici(portee, "maj-autres", autres_mises_a_jour));
        let dkms = voulu(&["Pilotes DKMS"]).then(|| crate::socle::fil::dans_ou_ici(portee, "dkms", pilotes_dkms));
        let noyau = redemarrage();
        let mut constats: Vec<Constat> = paquets
            .map(|t| {
                t.join().unwrap_or_else(|_| {
                    impossible("Mises à jour", tr!("vérification interrompue", "check interrupted"))
                })
            })
            .into_iter()
            .collect();
        constats.extend(autres.map_or_default(|t| t.join().unwrap_or_default()));
        constats.extend(dkms.and_then(|t| t.join().ok().flatten()));
        constats.push(noyau);
        constats
    })
}

/// Paquets AUR introuvables dans la réponse de l'AUR (retirés ou construits à la main) et paquets orphelins.
pub(super) fn etat_aur(installes: &[&str], reponse: &serde_json::Value) -> (Vec<String>, Vec<String>) {
    let resultats: Vec<&serde_json::Value> = reponse["results"].as_array().into_iter().flatten().collect();
    let absents = installes
        .iter()
        .filter(|n| !resultats.iter().any(|r| r["Name"].as_str() == Some(**n)))
        .map(std::string::ToString::to_string)
        .collect();
    let orphelins = resultats
        .iter()
        .filter(|r| r["Maintainer"].is_null())
        .filter_map(|r| r["Name"].as_str().map(str::to_string))
        .collect();
    (absents, orphelins)
}

/// Encode un nom pour une adresse web : « libc++ » doit devenir « libc%2B%2B », sinon « + » est lu comme une
/// espace et le paquet passe pour absent de l'AUR (vérifié sur aewm++).
pub(super) fn encoder_url(texte: &str) -> String {
    texte
        .bytes()
        .map(|o| match o {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => char::from(o).to_string(),
            _ => format!("%{o:02X}"),
        })
        .collect()
}

/// Le nombre de paquets AUR dont l'AUR a une version plus récente que celle installée, ce que listait
/// « yay -Qua » : la même requête que la règle des paquets AUR (seuls les noms partent), comparée aux versions de
/// la base locale comme pacman les compare. `None` si on ne peut pas savoir (dépôts jamais lus, AUR injoignable).
fn aur_a_mettre_a_jour() -> Option<usize> {
    if Paquets::detecter() != Some(Paquets::Pacman) || !depots_pacman_lus() {
        return None;
    }
    aur_selon(&paquets_etrangers()?, fiches_aur, natif::paquets_pacman)
}

/// Le compte, l'AUR et la base locale passés en paramètres pour que les tests n'aillent ni sur le réseau ni dans
/// /var/lib/pacman. Aucun paquet étranger : tout est à jour, sans rien demander à l'AUR.
fn aur_selon(
    etrangers: &[String],
    fiches: impl FnOnce(&[&str]) -> Option<Vec<serde_json::Value>>,
    locaux: impl FnOnce() -> Option<Vec<(String, String)>>,
) -> Option<usize> {
    let installes: Vec<&str> = etrangers.iter().map(String::as_str).collect();
    if installes.is_empty() {
        return Some(0);
    }
    let fiches = fiches(&installes)?;
    let locales: HashMap<String, String> = locaux()?.into_iter().collect();
    Some(plus_recents_dans_l_aur(&locales, &fiches))
}

/// Les fiches de l'AUR dont la version (« Version ») dépasse celle installée.
fn plus_recents_dans_l_aur(locales: &HashMap<String, String>, fiches: &[serde_json::Value]) -> usize {
    fiches
        .iter()
        .filter(|f| {
            let (Some(nom), Some(aur)) = (f["Name"].as_str(), f["Version"].as_str()) else {
                return false;
            };
            locales
                .get(nom)
                .is_some_and(|installee| vercmp(installee, aur) == std::cmp::Ordering::Less)
        })
        .count()
}

// La comparaison des versions de pacman vit avec le lecteur du suivi d'Arch, pur (banc de fuzzing) ; AUR, cache
// de pacman et failles des logiciels la reprennent d'ici.
pub(super) use super::suivi_arch::vercmp;

/// Les paquets installés qu'aucun dépôt de pacman.conf ne fournit, ce que liste « pacman -Qmq » : les noms de la
/// base locale absents de toutes les bases sync/*.db. La commande ne reste qu'en secours, quand une base ne se lit
/// pas en Rust (abîmée, ou compressée en xz, que rien ici ne sait ouvrir) : compter un paquet comme étranger parce que
/// sa base est illisible ferait interroger l'AUR pour un paquet qui n'y est pas.
fn paquets_etrangers() -> Option<Vec<String>> {
    static ETRANGERS: std::sync::OnceLock<Option<Vec<String>>> = std::sync::OnceLock::new();
    ETRANGERS
        .get_or_init(|| etrangers_lus().or_else(etrangers_selon_pacman))
        .clone()
}

/// La lecture native ; `None` dès qu'un dépôt configuré manque ou ne se lit pas.
pub(super) fn etrangers_lus() -> Option<Vec<String>> {
    let depots = depots_configures(&std::fs::read_to_string("/etc/pacman.conf").ok()?);
    if depots.is_empty() {
        return None;
    }
    let mut fournis = std::collections::HashSet::new();
    for depot in &depots {
        let octets = std::fs::read(format!("/var/lib/pacman/sync/{depot}.db")).ok()?;
        fournis.extend(noms_base_sync(&octets)?);
    }
    Some(etrangers(&natif::paquets_pacman()?, &fournis))
}

/// Le secours : « pacman -Qmq » rend le code 1 quand aucun paquet ne passe le filtre (query.c : `if(!match) ret =
/// 1`) ; ce code avec une sortie vide veut dire « aucun paquet étranger », pas « on ne sait pas ».
fn etrangers_selon_pacman() -> Option<Vec<String>> {
    etrangers_selon_sortie(&crate::commande::lancer_en_anglais(
        crate::commande::par_le_systeme("pacman").arg("-Qmq"),
        30,
    )?)
}

fn etrangers_selon_sortie(r: &crate::commande::Resultat) -> Option<Vec<String>> {
    matches!(r.code, Some(0 | 1)).then(|| r.sortie.lines().filter(|l| !l.is_empty()).map(str::to_string).collect())
}

/// Les noms installés absents des dépôts, dans l'ordre de la base locale (celui de pacman).
fn etrangers(locaux: &[(String, String)], fournis: &std::collections::HashSet<String>) -> Vec<String> {
    locaux
        .iter()
        .filter(|(nom, _)| !fournis.contains(nom))
        .map(|(nom, _)| nom.clone())
        .collect()
}

/// Les dépôts de pacman.conf : chaque section sauf `[options]`. Les seules bases à compter : une base restée dans
/// sync/ après qu'on a retiré son dépôt (offline.db d'une installation, community.db d'avant la fusion) ne fournit
/// plus rien pour pacman, et la compter cacherait des paquets étrangers.
fn depots_configures(conf: &str) -> Vec<String> {
    conf.lines()
        .filter_map(|l| {
            let l = l.split('#').next().unwrap_or_default().trim();
            l.strip_prefix('[')?.strip_suffix(']').map(str::trim)
        })
        .filter(|s| !s.is_empty() && *s != "options")
        .map(str::to_string)
        .collect()
}

/// Les noms des paquets d'une base sync (une archive tar, en gzip, en zstd ou sans compression), lus dans le %NAME%
/// de chaque « desc » comme pour la base locale. `None` pour un autre format (xz) ou une archive abîmée.
fn noms_base_sync(octets: &[u8]) -> Option<Vec<String>> {
    let tar = if octets.starts_with(&[0x1f, 0x8b]) {
        crate::archives::gzip::degzip(octets, 256 << 20)?
    } else if super::zstd::est_zstd(octets) {
        // repo-add écrit en zstd quand on le lui demande (omarchy.db) ; la base d'extra fait 10 Mo décompressée, la
        // borne de degzip vaut ici aussi.
        super::zstd::decompresser(octets, 256 << 20)?
    } else if octets.get(257..262) == Some(b"ustar") {
        octets.to_vec()
    } else {
        return None;
    };
    noms_tar(&tar)
}

/// Les noms des paquets d'une archive tar de base sync, lus dans le %NAME% de chaque « …/desc » comme pour la base
/// locale (le nom complet d'un en-tête pax ou GNU n'importe pas, puisque le nom du paquet vient du contenu). `None` :
/// archive coupée avant ses blocs de fin (bsdtar et repo-add les écrivent toujours) : ce qui a été lu ne dit pas tout,
/// et un paquet de la partie perdue passerait pour étranger.
fn noms_tar(tar: &[u8]) -> Option<Vec<String>> {
    // La base d'extra a des dizaines de milliers d'entrées (un dossier et un desc par paquet, et leurs en-têtes pax) ;
    // seuls les desc, de quelques Kio, sont gardés.
    const BORNES: crate::archives::Bornes = crate::archives::Bornes {
        entrees: 2_000_000,
        fichier: 1 << 20,
        total: 256 << 20,
    };
    let lus = crate::archives::tar::fichiers(tar, &BORNES, |nom| nom.ends_with("/desc"))?;
    Some(
        lus.fichiers
            .iter()
            .filter_map(|(_, contenu)| {
                natif::champs_pacman(&String::from_utf8_lossy(contenu))
                    .get("NAME")
                    .and_then(|v| v.first())
                    .cloned()
            })
            .collect(),
    )
}

/// Les bases des dépôts ont-elles été téléchargées ? Sans elles, pacman -Qm prend chaque paquet pour un paquet de
/// l'AUR et toute la base serait déclarée « absente de l'AUR » (vu dans un conteneur Arch neuf).
fn depots_pacman_lus() -> bool {
    std::fs::read_dir("/var/lib/pacman/sync")
        .into_iter()
        .flatten()
        .flatten()
        .any(|f| f.path().extension().is_some_and(|e| e == "db"))
}

/// Pourquoi les paquets étrangers ne sont pas vérifiés sans l'accord.
fn sans_accord_aur() -> &'static str {
    tr!(
        "les noms des paquets hors des dépôts ne sont envoyés à aur.archlinux.org qu'avec votre accord (Paramètres › Paquets de l'AUR)",
        "the names of the packages outside the repositories are sent to aur.archlinux.org only with your consent (Settings › AUR packages)"
    )
}

/// Les fiches de ces paquets dans l'AUR. Même requête que yay ou paru : seuls les noms partent vers
/// aur.archlinux.org, par lots de 100 pour ne pas dépasser la longueur maximale d'une adresse. `None` : injoignable,
/// ou une réponse illisible.
fn fiches_aur(installes: &[&str]) -> Option<Vec<serde_json::Value>> {
    // Le travail sans Internet coupe ce que Vanguard demande à Internet de lui-même : cette requête aussi.
    if crate::parametres::hors_ligne() {
        return None;
    }
    let mut resultats = Vec::new();
    for lot in installes.chunks(100) {
        let requete = format!(
            "https://aur.archlinux.org/rpc/v5/info?{}",
            lot.iter()
                .map(|n| format!("arg[]={}", encoder_url(n)))
                .collect::<Vec<_>>()
                .join("&")
        );
        let json = crate::http::texte(&requete, std::time::Duration::from_secs(20))
            .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())?;
        // Une réponse sans liste de résultats (une erreur de l'AUR) ne dit rien des paquets : pas « absents ».
        resultats.extend(json.get("results")?.as_array()?.iter().cloned());
    }
    Some(resultats)
}

/// Un paquet retiré de l'AUR ne reçoit plus jamais de mise à jour, sans que rien ne prévienne.
pub(super) fn paquets_aur() -> Option<Constat> {
    if Paquets::detecter() != Some(Paquets::Pacman) {
        return None;
    }
    if !depots_pacman_lus() {
        return Some(impossible(
            "Paquets AUR",
            tr!(
                "liste des dépôts jamais téléchargée (sudo pacman -Sy)",
                "repository list never downloaded (sudo pacman -Sy)"
            ),
        ));
    }
    let liste = paquets_etrangers()?;
    let installes: Vec<&str> = liste.iter().map(String::as_str).collect();
    if installes.is_empty() {
        return None;
    }
    // Leurs noms sont une partie de la liste des logiciels : ils ne sortent qu'avec l'accord donné dans Paramètres.
    // Le choix de la personne, pas un défaut du code : typé `SansAccord`, le journal des erreurs ne le note pas.
    if !crate::parametres::paquets_aur() {
        let quoi = sans_accord_aur();
        return Some(crate::machine::impossible_par(
            "Paquets AUR",
            crate::modele::Raison::SansAccord,
            trf!("Impossible de vérifier ({quoi}).", "Could not check ({quoi})."),
        ));
    }
    let Some(resultats) = fiches_aur(&installes) else {
        return Some(impossible(
            "Paquets AUR",
            tr!(
                "AUR injoignable ou réponse illisible",
                "AUR unreachable or unreadable reply"
            ),
        ));
    };
    let (absents, orphelins) = etat_aur(&installes, &serde_json::json!({ "results": resultats }));
    Some(if !absents.is_empty() {
        alerte(
            "Paquets AUR",
            Niveau::Moyen,
            trf!(
                "Absent(s) de l'AUR : {} (retiré, ou construit à la main) : plus aucune mise à jour automatique.",
                "Missing from the AUR: {} (removed, or built by hand): no more automatic updates.",
                absents.join(", ")
            ),
        )
        .manuel(
            tr!(
                "Vérifier si un paquet de remplacement existe, sinon le désinstaller s'il n'est plus utile",
                "Check whether a replacement package exists, otherwise uninstall it if no longer needed"
            ),
            &["pacman -Qm"],
        )
    } else if !orphelins.is_empty() {
        alerte(
            "Paquets AUR",
            Niveau::Info,
            trf!(
                "Paquet(s) AUR sans mainteneur : {} (les mises à jour risquent de s'arrêter).",
                "Orphaned AUR package(s): {} (updates may stop).",
                orphelins.join(", ")
            ),
        )
    } else {
        ok(
            "Paquets AUR",
            trf!(
                "Les {} paquets AUR installés sont tous suivis dans l'AUR.",
                "The {} installed AUR packages are all tracked in the AUR.",
                installes.len()
            ),
        )
    })
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    /// Un en-tête tar ustar minimal : nom, mode, taille en octal, type, somme de contrôle comprise.
    fn entete_tar(nom: &str, taille: usize, type_: u8) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..nom.len()].copy_from_slice(nom.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{taille:011o}").as_bytes());
        h[156] = type_;
        h[257..263].copy_from_slice(b"ustar\0");
        h[148..156].copy_from_slice(b"        ");
        let somme: u32 = h.iter().map(|&o| u32::from(o)).sum();
        h[148..155].copy_from_slice(format!("{somme:06o}\0").as_bytes());
        h
    }

    /// Une archive comme une base sync : un dossier et un « desc » par paquet, un « files » à ignorer, un en-tête
    /// pax devant le second paquet (bsdtar en écrit pour les noms longs), puis les deux blocs de fin.
    fn base_inventee() -> Vec<u8> {
        let mut tar = Vec::new();
        let fichier = |tar: &mut Vec<u8>, nom: &str, contenu: &[u8], type_: u8| {
            tar.extend(entete_tar(nom, contenu.len(), type_));
            tar.extend(contenu);
            tar.resize(tar.len().div_ceil(512) * 512, 0);
        };
        fichier(&mut tar, "zorglub-1.0-1/", b"", b'5');
        fichier(
            &mut tar,
            "zorglub-1.0-1/desc",
            b"%FILENAME%\nzorglub.pkg\n\n%NAME%\nzorglub\n\n",
            b'0',
        );
        fichier(&mut tar, "zorglub-1.0-1/files", b"%FILES%\nusr/\n", b'0');
        fichier(&mut tar, "PaxHeader/x", b"30 path=python-3to2-1.1.1-1/desc\n", b'x');
        fichier(
            &mut tar,
            "python-3to2-1.1.1-1/desc",
            b"%NAME%\npython-3to2\n\n%VERSION%\n1.1.1-1\n",
            b'0',
        );
        tar.extend([0u8; 1024]);
        tar
    }

    #[test]
    fn base_sync_lue_en_tar_et_en_gzip() {
        let tar = base_inventee();
        let attendu = vec!["zorglub".to_string(), "python-3to2".to_string()];
        assert_eq!(noms_base_sync(&tar), Some(attendu.clone()));
        // Un gzip à la main : en-tête de 10 octets, flux deflate, puis CRC et taille (que `degzip` ne lit pas).
        let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        gz.extend(miniz_oxide::deflate::compress_to_vec(&tar, 6));
        gz.extend([0u8; 8]);
        assert_eq!(noms_base_sync(&gz), Some(attendu.clone()));
        // Une trame zstd à la main (un seul bloc en clair), comme repo-add en écrit avec --zstd.
        let mut zst = vec![0x28, 0xb5, 0x2f, 0xfd, 0, 0x50];
        zst.extend(&(1 | (u32::try_from(tar.len()).unwrap() << 3)).to_le_bytes()[..3]);
        zst.extend(&tar);
        assert_eq!(noms_base_sync(&zst), Some(attendu.clone()));
        // La même, précédée d'une trame à sauter (pzstd en écrit une en tête).
        let mut sautee = vec![0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0];
        sautee.extend(&zst);
        assert_eq!(noms_base_sync(&sautee), Some(attendu));
    }

    #[test]
    fn base_sync_illisible_dit_qu_on_ne_sait_pas() {
        // zstd abîmé (omarchy.db coupée) : la commande prendra le relais.
        assert_eq!(noms_base_sync(&[0x28, 0xb5, 0x2f, 0xfd, 4, 0x58]), None);
        // xz : aucun décodeur ici.
        assert_eq!(noms_base_sync(&[0xfd, b'7', b'z', b'X', b'Z', 0]), None);
        // Archive coupée au milieu d'un contenu.
        let tar = base_inventee();
        assert_eq!(noms_base_sync(&tar[..512 * 3 + 10]), None);
        // Coupée entre deux entrées, sans blocs de fin : ce qui manque pourrait fournir un paquet.
        assert_eq!(noms_tar(&tar[..512]), None);
    }

    #[test]
    fn depots_de_pacman_conf_sans_options() {
        let conf = "[options]\nHoldPkg = pacman\n#[testing]\n[omarchy]\nServer = x\n [core] # principal\n\
                    [extra]\nInclude = /etc/pacman.d/mirrorlist\n";
        assert_eq!(depots_configures(conf), ["omarchy", "core", "extra"]);
        assert_eq!(depots_configures("[options]\n"), Vec::<String>::new());
    }

    #[test]
    fn etrangers_selon_les_depots() {
        let locaux = vec![
            ("bash".to_string(), "5.2-1".to_string()),
            ("zorglub-git".to_string(), "r12-1".to_string()),
        ];
        let fournis: std::collections::HashSet<String> = ["bash".to_string()].into();
        assert_eq!(etrangers(&locaux, &fournis), ["zorglub-git"]);
        let tous: std::collections::HashSet<String> = ["bash".into(), "zorglub-git".into()].into();
        assert_eq!(etrangers(&locaux, &tous), Vec::<String>::new());
    }

    /// Le défaut relevé : sans paquet étranger, pacman -Qmq rend le code 1 ; c'est « à jour », pas « hors ligne ».
    #[test]
    fn aucun_paquet_etranger_veut_dire_a_jour() {
        let r = |code, sortie: &str| crate::commande::Resultat {
            code,
            sortie: sortie.to_string(),
            erreurs: String::new(),
        };
        assert_eq!(etrangers_selon_sortie(&r(Some(1), "")), Some(vec![]));
        assert_eq!(
            etrangers_selon_sortie(&r(Some(0), "yay-bin\n")),
            Some(vec!["yay-bin".to_string()])
        );
        assert_eq!(etrangers_selon_sortie(&r(None, "")), None);
        assert_eq!(etrangers_selon_sortie(&r(Some(2), "")), None);
        // Liste vide : Some(0) sans toucher à l'AUR ni à la base locale.
        assert_eq!(aur_selon(&[], |_| unreachable!(), || unreachable!()), Some(0));
        // Un paquet plus ancien que l'AUR est compté.
        let fiches = vec![serde_json::json!({ "Name": "zorglub-git", "Version": "r13-1" })];
        let locaux = vec![("zorglub-git".to_string(), "r12-1".to_string())];
        assert_eq!(
            aur_selon(&["zorglub-git".into()], |_| Some(fiches), || Some(locaux)),
            Some(1)
        );
    }

    /// Sur cet ordinateur, chaque base sync lue en Rust (gzip ou zstd) donne les mêmes noms que « pacman -Slq », quand
    /// les deux sont là.
    #[test]
    fn base_sync_comme_pacman_sl() {
        let Ok(conf) = std::fs::read_to_string("/etc/pacman.conf") else {
            return crate::essais::saute("pas de /etc/pacman.conf");
        };
        for depot in depots_configures(&conf) {
            let Ok(octets) = std::fs::read(format!("/var/lib/pacman/sync/{depot}.db")) else {
                continue;
            };
            let Some(r) = crate::commande::lancer_en_anglais(Command::new("pacman").args(["-Slq", &depot]), 30)
                .filter(|r| r.code == Some(0))
            else {
                continue;
            };
            let mut attendu: Vec<&str> = r.sortie.lines().collect();
            attendu.sort_unstable();
            // Une base dans un format qu'on ne lit pas (xz, bzip2…) rend None, et pacman -Qmq prend le relais : c'est
            // prévu. Une base en gzip, en zstd ou en clair, elle, doit se lire.
            let lue = octets.starts_with(&[0x1f, 0x8b])
                || super::super::zstd::est_zstd(&octets)
                || octets.get(257..262) == Some(b"ustar");
            if !lue {
                assert_eq!(noms_base_sync(&octets), None, "{depot}");
                continue;
            }
            let mut noms = noms_base_sync(&octets).unwrap_or_else(|| panic!("{depot}.db illisible"));
            noms.sort();
            assert_eq!(noms, attendu, "{depot}");
        }
    }

    /// Sur cet ordinateur, les paquets étrangers lus en Rust sont ceux de « pacman -Qmq », quand la lecture native
    /// est possible (aucune base en xz) et que pacman est là.
    #[test]
    fn etrangers_comme_pacman_qm() {
        crate::autotest::croisees::essayer("AUT-LNX-003");
    }

    use super::*;

    #[test]
    fn dnf_automatic_qui_installe() {
        let telecharge = "[commands]\nupgrade_type = security\napply_updates = no\n";
        let installe = "[commands]\napply_updates = yes\n";
        assert!(!juger_dnf_auto(false, true, telecharge));
        assert!(!juger_dnf_auto(false, true, ""));
        assert!(juger_dnf_auto(false, true, installe));
        assert!(juger_dnf_auto(true, false, ""));
        assert!(!juger_dnf_auto(false, false, installe));
        // Une autre section ne compte pas.
        assert!(!juger_dnf_auto(false, true, "[emitters]\napply_updates = yes\n"));
    }

    #[test]
    fn paquets_sensibles() {
        assert!(paquet_sensible(Paquets::Pacman, "linux 7.2.5.arch1-1 -> 7.2.6.arch1-1"));
        assert!(paquet_sensible(Paquets::Dnf, "kernel.x86_64 6.11.4-301.fc41 updates"));
        assert!(paquet_sensible(
            Paquets::Zypper,
            "v | Main Update Repository | kernel-default | 6.11.1-1.1 | 6.11.2-1.1 | x86_64"
        ));
        assert!(!paquet_sensible(
            Paquets::Zypper,
            "v | Main Update Repository | vim | 9.1.0-1.1 | 9.1.1-1.1 | x86_64"
        ));
        assert!(!paquet_sensible(
            Paquets::Apt,
            "vim/noble-updates 2:9.1 amd64 [upgradable from: 2:9.0]"
        ));
    }

    #[test]
    fn modules_dkms_par_noyau() {
        let noyaux = ["7.2.5-arch1".to_string(), "7.3.0-arch1".to_string()];
        let status = "nvidia/610.57.04, 7.2.5-arch1, x86_64: installed\n\
                      nvidia/610.57.04, 7.3.0-arch1, x86_64: built\n\
                      hid-xpadneo/v0.10.4, 7.2.5-arch1, x86_64: installed\n\
                      hid-xpadneo/v0.10.4, 7.3.0-arch1, x86_64: installed (WARNING! Diff between built and installed module!)\n\
                      vboxhost/7.1: added\n\
                      ancien, 1.0, 7.2.5-arch1, x86_64: installed\n";
        assert_eq!(
            dkms_manquants(status, &noyaux),
            [
                ("nvidia".to_string(), vec!["7.3.0-arch1".to_string()]),
                ("hid-xpadneo".to_string(), vec![]),
                ("vboxhost".to_string(), noyaux.to_vec()),
                ("ancien".to_string(), vec!["7.3.0-arch1".to_string()]),
            ]
        );
    }

    #[test]
    fn arbre_de_dkms() {
        let racine = crate::essais::temporaire().join(format!("vanguard-dkms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine);
        let dossier = |c: &str| std::fs::create_dir_all(racine.join(c)).unwrap();
        dossier("nvidia/610.57/source");
        dossier("nvidia/610.57/7.2.5-arch1/x86_64/module");
        dossier("nvidia/610.57/7.3.0-arch1/x86_64/module");
        dossier("nvidia/original_module/7.2.5-arch1/x86_64");
        dossier("vboxhost/7.1/source");
        std::os::unix::fs::symlink(
            "610.57/7.2.5-arch1/x86_64",
            racine.join("nvidia/kernel-7.2.5-arch1-x86_64"),
        )
        .unwrap();
        std::fs::write(racine.join("mok.pub"), "clé publique").unwrap();
        let status = status_dkms_dans(&racine).unwrap();
        assert_eq!(
            status,
            "nvidia/610.57, 7.2.5-arch1, x86_64: installed\n\
             nvidia/610.57, 7.3.0-arch1, x86_64: built\n\
             vboxhost/7.1: added"
        );
        let noyaux = ["7.2.5-arch1".to_string(), "7.3.0-arch1".to_string()];
        assert_eq!(
            dkms_manquants(&status, &noyaux),
            [
                ("nvidia".to_string(), vec!["7.3.0-arch1".to_string()]),
                ("vboxhost".to_string(), noyaux.to_vec()),
            ]
        );
        assert!(status_dkms_dans(&racine.join("absent")).is_none());
        let _ = std::fs::remove_dir_all(&racine);
    }

    /// Sur cet ordinateur, l'arbre de dkms donne les mêmes modules manquants que « dkms status », quand dkms est là.
    #[test]
    fn dkms_comme_dkms_status() {
        let Some(natif) = status_dkms_dans(Path::new(DKMS)) else {
            return crate::essais::saute("pas d'arbre dkms");
        };
        let Some(r) = crate::commande::lancer(Command::new("dkms").arg("status"), 60).filter(|r| r.code == Some(0))
        else {
            return crate::essais::saute("dkms absent");
        };
        let noyaux: Vec<String> = noyaux_installes()
            .iter()
            .filter_map(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
            .collect();
        let trier = |mut v: Vec<(String, Vec<String>)>| {
            v.sort();
            v
        };
        assert_eq!(
            trier(dkms_manquants(&natif, &noyaux)),
            trier(dkms_manquants(&r.sortie, &noyaux)),
            "natif : {natif}\ndkms : {}",
            r.sortie
        );
    }

    #[test]
    fn versions_comparees_comme_pacman() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        for (a, b, attendu) in [
            ("1.0-1", "1.0-1", Equal),
            ("1.0-1", "1.0-2", Less),
            ("1.0.1-1", "1.0-9", Greater),
            ("1:1.0-1", "2.0-1", Greater),
            ("0:2.0-1", "2.0-1", Equal),
            ("1.0a-1", "1.0-1", Less),
            ("1.0.a-1", "1.0.1-1", Less),
            ("1.0", "1.0-5", Equal),
            ("010", "10", Equal),
            ("1.0.r9.g54d9411-3", "1.0.r10.gabc-1", Less),
            ("2.0+git", "2.0", Greater),
            ("1..0", "1.0", Greater),
            // pacman ne connaît pas le tilde de Debian : ce qui reste après « 1.0 » gagne.
            ("1.0~rc1", "1.0", Greater),
            ("6.1.arch1-1", "6.1.arch2-1", Less),
        ] {
            assert_eq!(vercmp(a, b), attendu, "{a} {b}");
            assert_eq!(vercmp(b, a), attendu.reverse(), "{b} {a}");
        }
    }

    /// Sur cet ordinateur, les mêmes réponses que vercmp (le programme de pacman), quand il est là.
    #[test]
    fn versions_comme_vercmp() {
        let paires = [
            ("1.0-1", "1.0-2"),
            ("1:1.0", "2.0"),
            ("1.0a", "1.0"),
            ("1.0.a", "1.0.1"),
            ("1..0", "1.0"),
            ("1.0~rc1", "1.0"),
            ("2.0+git", "2.0"),
            ("7.1.0.r9.g54d9411-3", "7.1.0-1"),
            ("1.0alpha", "1.0.1"),
            ("1.0", "1.0-5"),
        ];
        for (a, b) in paires {
            let Some(r) = crate::commande::lancer(Command::new("vercmp").args([a, b]), 5).filter(|r| r.code == Some(0))
            else {
                return crate::essais::saute("vercmp absent");
            };
            let attendu = r.sortie.trim().parse::<i32>().unwrap().cmp(&0);
            assert_eq!(vercmp(a, b), attendu, "{a} {b}");
        }
    }

    /// Des paires tirées au hasard (graine fixe, puis graine du jour) : les mêmes réponses que /usr/bin/vercmp, avec
    /// « ~ », des « : » multiples, des « - » multiples et des séparateurs de longueurs différentes. Sauté sans vercmp.
    #[test]
    fn versions_tirees_comme_vercmp() {
        const MORCEAUX: [&str; 16] = [
            "0", "1", "2", "10", "007", "a", "b", "rc", "alpha", ".", "..", "_", "+", "~", ":", "-",
        ];
        let programme = std::path::Path::new("/usr/bin/vercmp");
        if !programme.exists() {
            return crate::essais::saute("/usr/bin/vercmp absent");
        }
        let jour = u64::try_from(chrono::Utc::now().timestamp() / 86_400).unwrap_or(1);
        for graine in [0x5eed_f1e1_d000_0001_u64, jour | 1] {
            let mut etat = graine;
            let mut tirer = |n: usize| {
                // xorshift64 : assez pour tirer des versions, sans dépendance.
                etat ^= etat << 13;
                etat ^= etat >> 7;
                etat ^= etat << 17;
                usize::try_from(etat % u64::try_from(n).unwrap()).unwrap()
            };
            let mut version = || {
                let longueur = 1 + tirer(7);
                (0..longueur)
                    .map(|_| MORCEAUX[tirer(MORCEAUX.len())])
                    .collect::<String>()
            };
            for _ in 0..150 {
                let (a, b) = (version(), version());
                let r = crate::commande::lancer(Command::new(programme).args([&a, &b]), 5)
                    .filter(|r| r.code == Some(0))
                    .unwrap_or_else(|| panic!("vercmp {a:?} {b:?} a échoué"));
                let attendu = r.sortie.trim().parse::<i32>().unwrap().cmp(&0);
                assert_eq!(vercmp(&a, &b), attendu, "graine {graine:#x} : {a:?} {b:?}");
            }
        }
    }

    #[test]
    fn paquets_aur_plus_recents() {
        let locales: HashMap<String, String> = [("yay", "12.4.2-1"), ("spotify", "1:1.2.3-1"), ("vieux", "1.0-1")]
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        let fiches = serde_json::json!([
            {"Name": "yay", "Version": "12.5.0-1"},
            {"Name": "spotify", "Version": "1.9.9-1"},
            {"Name": "vieux", "Version": "1.0-1"},
            {"Name": "inconnu", "Version": "9-1"},
            {"Name": "sans-version"}
        ]);
        assert_eq!(plus_recents_dans_l_aur(&locales, fiches.as_array().unwrap()), 1);
    }

    /// Un appareil branché choisit le nom que fwupd rapporte : piégé, il arrive inoffensif dans le constat.
    #[test]
    fn firmware_d_un_appareil_piege() {
        let v = serde_json::json!({"Devices": [
            {"Name": "Souris\u{1b}]52;c;eA==\u{7}\u{1b}[2K\r\u{202e}", "Releases": [{"Version": "1.2"}]},
            {"Name": "Disque", "Releases": []}
        ]});
        assert_eq!(firmwares_proposes(&v), ["Souris�]52;c;eA==��[2K��"]);
    }

    /// GetDevices fabriqué : seuls les appareils qui se mettent à jour sont interrogés ; « rien à faire » n'est pas
    /// une erreur, toute autre réponse d'erreur l'est (jamais « à jour » sur une erreur).
    #[test]
    fn firmwares_par_fwupd_fabrique() {
        use dbus::Valeur as V;
        let p = |k: &str, v: V| (V::texte_de(k), V::Variante(String::new(), Box::new(v)));
        let liste = V::Tableau(vec![
            V::Dictionnaire(vec![
                p("DeviceId", V::texte_de("a1")),
                p("Name", V::texte_de("SSD")),
                p("Flags", V::U64(APPAREIL_MAJ | 1)),
            ]),
            V::Dictionnaire(vec![p("DeviceId", V::texte_de("b2")), p("Flags", V::U64(1))]),
            V::Dictionnaire(vec![p("DeviceId", V::U32(3)), p("Flags", V::U64(APPAREIL_MAJ))]),
        ]);
        assert_eq!(appareils_a_jour(&liste), [("a1".to_string(), "SSD".to_string())]);
        let erreur = |e: &str| Err(e.to_string());
        assert_eq!(
            reponse_upgrades(erreur("org.freedesktop.fwupd.NothingToDo : No releases found")),
            Ok(false)
        );
        assert!(reponse_upgrades(erreur("org.freedesktop.fwupd.Internal : boom")).is_err());
        assert!(reponse_upgrades(erreur("org.freedesktop.fwupd.NotSupported : no components in silo")).is_err());
        assert_eq!(
            reponse_upgrades(erreur("org.freedesktop.fwupd.NotFound : gone")),
            Ok(false)
        );
        assert!(reponse_upgrades(erreur("le bus n'a pas répondu à temps")).is_err());
        assert_eq!(reponse_upgrades(Ok(vec![V::Tableau(Vec::new())])), Ok(false));
        assert_eq!(
            reponse_upgrades(Ok(vec![V::Tableau(vec![V::Dictionnaire(Vec::new())])])),
            Ok(true)
        );
    }

    /// L'oracle : les firmwares proposés par D-Bus contre `fwupdmgr get-updates --json`, sur cet ordinateur (des
    /// nombres seulement dans le message).
    #[test]
    fn raison_flatpak_dit_ce_qui_a_echoue() {
        // Ticket #28 : jamais « hors ligne ? » à la place de la vraie raison.
        for anglais in [false, true] {
            let dire = |code, e: &str| {
                if anglais {
                    crate::langue::en_anglais(|| raison_flatpak(code, e))
                } else {
                    raison_flatpak(code, e)
                }
            };
            let delai = dire(FinFlatpak::SansReponse, "");
            assert!(delai.contains("40 s"), "{delai}");
            let erreur = dire(
                FinFlatpak::Code(1),
                "\n  error: Unable to load summary from remote flathub\u{202e}\nsuite",
            );
            assert!(
                erreur.contains('1') && erreur.contains("Unable to load summary"),
                "{erreur}"
            );
            assert!(!erreur.contains("suite") && !erreur.contains('\u{202e}'), "{erreur}");
            let signal = dire(FinFlatpak::Signal, "");
            assert!(signal.contains("signal"), "{signal}");
            let long = dire(FinFlatpak::Code(2), &"x".repeat(1000));
            assert_eq!(long.matches('x').count(), 160, "{long}");
            for r in [&delai, &erreur, &signal, &long] {
                assert!(!r.contains("hors ligne") && !r.contains("offline"), "{r}");
            }
        }
    }

    #[test]
    fn raison_firmware_dit_ce_qui_a_echoue() {
        for anglais in [false, true] {
            let dire = |e: &str| {
                if anglais {
                    crate::langue::en_anglais(|| raison_firmware(e))
                } else {
                    raison_firmware(e)
                }
            };
            // Une erreur de fwupd : son nom, sans le reste du message (texte du service), jamais le faux remède.
            let r = dire("org.freedesktop.fwupd.NotSupported le reste\u{202e} du message");
            assert!(r.contains("(NotSupported)"), "{r}");
            assert!(!r.contains("reste") && !r.contains('\u{202e}'), "{r}");
            // fwupd injoignable, fwupdmgr muet : la cause du bus, nettoyée.
            let r = dire("espace de noms isolé");
            assert!(r.contains("(espace de noms isolé)") && r.contains("fwupdmgr"), "{r}");
            assert!(raison_firmware("bus\u{202e}fermé").contains("bus\u{fffd}fermé"));
            for r in [dire("org.freedesktop.fwupd.Internal x"), dire("délai dépassé")] {
                assert!(
                    !r.contains("refresh") && !r.contains("métadonnées") && !r.contains("metadata"),
                    "{r}"
                );
            }
        }
    }

    #[test]
    fn firmwares_par_dbus_comme_fwupdmgr() {
        let natif = match firmwares_par_dbus() {
            Ok(n) => n,
            Err(e) => return crate::essais::saute(&format!("fwupd injoignable ({e})")),
        };
        let Some(json) = sortie_delai(
            "fwupdmgr",
            &["get-updates", "--json", "--no-unreported-check"],
            60,
            &[0, 2],
        )
        .and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok()) else {
            return crate::essais::saute("fwupdmgr absent, muet ou sans métadonnées");
        };
        let mut outil = firmwares_proposes(&json);
        let mut lus = natif;
        outil.sort();
        lus.sort();
        assert!(lus == outil, "{} par D-Bus, {} par fwupdmgr", lus.len(), outil.len());
    }

    #[test]
    fn noms_encodes_pour_l_aur() {
        assert_eq!(encoder_url("aewm++"), "aewm%2B%2B");
        assert_eq!(encoder_url("python-foo_bar.1"), "python-foo_bar.1");
        assert_eq!(encoder_url("a@b"), "a%40b");
    }

    #[test]
    fn suivi_aur() {
        let reponse = serde_json::json!({"results": [
            {"Name": "nextdns-bin", "Maintainer": "quelquun"},
            {"Name": "vieux-outil", "Maintainer": null}
        ]});
        let (absents, orphelins) = etat_aur(&["nextdns-bin", "vieux-outil", "fait-maison"], &reponse);
        assert_eq!(absents, vec!["fait-maison"]);
        assert_eq!(orphelins, vec!["vieux-outil"]);
    }

    #[test]
    fn failles_des_distributions() {
        let apt = [
            "libssl3t64/noble-updates,noble-security 3.0.13-0ubuntu3.4 amd64 [upgradable from: 3.0.13-0ubuntu3.1]",
            "firefox/noble-updates 1:1snap1 amd64 [upgradable from: 1:1snap0]",
            "openssl/stable-security 3.0.15-1~deb12u1 amd64 [upgradable from: 3.0.14-1~deb12u2]",
        ]
        .map(String::from);
        let noms: Vec<String> = failles_apt(&apt).into_iter().map(|f| f.paquet).collect();
        assert_eq!(noms, ["libssl3t64", "openssl"]);

        let dnf4 = "FEDORA-2024-1a2b Important/Sec. curl-8.6.0-7.fc40.x86_64\nFEDORA-2024-9f9f bugfix   bash-5.2-1.fc40.x86_64\n";
        assert_eq!(
            failles_dnf(dnf4),
            [Faille {
                paquet: "curl".into(),
                gravite: Niveau::Eleve,
                corrigee: true,
                cves: Vec::new().into(),
                groupe: None
            }]
        );
        let dnf5 = "Name             Type     Severity  Package                         Issued\n\
                    FEDORA-2024-1a2b security Critical  python3-libs-3.12.4-1.fc40.x86_64 2024-04-01 00:43:20\n";
        let f = failles_dnf(dnf5);
        assert_eq!((f[0].paquet.as_str(), f[0].gravite), ("python3-libs", Niveau::Critique));

        let zypper = "Repository | Name                  | Category    | Severity  | Interactive | Status     | Summary\n\
                      -----------+-----------------------+-------------+-----------+-------------+------------+--------\n\
                      Update     | openSUSE-2024-123     | security    | important | ---         | needed     | openssl\n\
                      Update     | openSUSE-2024-124     | security    | low       | ---         | applied    | curl\n\
                      Update     | openSUSE-2024-125     | recommended | moderate  | ---         | needed     | vim\n";
        let f = failles_zypper(zypper);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].paquet.as_str(), f[0].gravite),
            ("openSUSE-2024-123", Niveau::Eleve)
        );
    }

    #[test]
    fn bilan_des_failles() {
        let f = |paquet: &str, gravite, corrigee| Faille {
            paquet: paquet.into(),
            gravite,
            corrigee,
            cves: Vec::new().into(),
            groupe: None,
        };
        assert!(bilan_failles(Paquets::Pacman, &[]).probleme.is_none());
        // Faille sans correctif : signalée, sans baisser la note ni proposer de correction.
        let c = bilan_failles(Paquets::Pacman, &[f("pam", Niveau::Eleve, false)]);
        assert_eq!(c.probleme, Some(Niveau::Info));
        assert!(c.correctif.is_none() && c.message.contains("pam"));
        // La pire gravité des failles corrigées donne le niveau ; jamais moins que Moyen.
        let c = bilan_failles(
            Paquets::Dnf,
            &[
                f("curl", Niveau::Info, true),
                f("curl", Niveau::Critique, true),
                f("pam", Niveau::Eleve, false),
            ],
        );
        assert_eq!(c.probleme, Some(Niveau::Critique));
        assert!(c.message.starts_with("1 paquet(s)") && c.message.contains("pam") && c.correctif.is_some());
        assert_eq!(
            bilan_failles(Paquets::Apt, &[f("vim", Niveau::Info, true)]).probleme,
            Some(Niveau::Moyen)
        );
    }

    /// Un paquet dont la faille n'a pas de score (sa ligne retirée de la liste EPSS) n'est pas relégué derrière huit
    /// paquets connus faibles : il reste parmi les huit noms montrés.
    #[test]
    fn sans_score_reste_montre() {
        let f = |paquet: String, cve: String| Faille {
            paquet,
            gravite: Niveau::Moyen,
            corrigee: true,
            cves: vec![cve].into(),
            groupe: None,
        };
        let mut failles = vec![f("aaa".into(), "CVE-2099-0100".into())];
        failles.extend((0..8).map(|i| f(format!("p{i}"), format!("CVE-2099-000{i}"))));
        let cves: Vec<String> = (0..8).map(|i| format!("CVE-2099-000{i}")).collect();
        let scores: Vec<(&str, f64)> = cves.iter().map(|c| (c.as_str(), 0.001)).collect();
        let classement = crate::protection::classement_epss::Classement::pour_essai(&scores, &[]);
        let c = bilan_failles_selon(Paquets::Pacman, &failles, None, Some(&classement));
        assert!(
            c.message.contains(": aaa, p0, p1, p2, p3, p4, p5, p6 (et 1 autre(s))"),
            "{}",
            c.message
        );
        assert!(!c.message.contains("p7"), "{}", c.message);
    }

    #[test]
    fn failles_exposees_en_tete() {
        let f = |paquet: &str, corrigee| Faille {
            paquet: paquet.into(),
            gravite: Niveau::Moyen,
            corrigee,
            cves: Vec::new().into(),
            groupe: None,
        };
        let failles = [f("php-fpm", true), f("libtiff", false)];
        let exposes: HashMap<String, u16> = [("php-fpm".to_string(), 9000), ("nginx".to_string(), 80)].into();
        assert_eq!(exposees(&failles, &exposes), ["php-fpm (port 9000)"]);
        let c = avec_exposees(bilan_failles(Paquets::Pacman, &failles), &failles, &exposes);
        assert_eq!(c.probleme, Some(Niveau::Eleve));
        assert!(
            c.message
                .starts_with("Paquet dont un programme écoute sur le réseau : php-fpm (port 9000)")
                && c.correctif.is_some()
        );
        // Rien d'exposé : le constat ne change pas.
        let avant = bilan_failles(Paquets::Pacman, &failles);
        let c = avec_exposees(bilan_failles(Paquets::Pacman, &failles), &failles, &HashMap::new());
        assert_eq!((c.probleme, c.message), (avant.probleme, avant.message));
    }

    #[test]
    fn failles_exploitees_en_tete() {
        let php = Faille {
            paquet: "php".into(),
            gravite: Niveau::Eleve,
            corrigee: true,
            cves: vec!["CVE-2026-109618".to_string(), "CVE-2026-109619".to_string()].into(),
            groupe: None,
        };
        let pam = Faille {
            paquet: "pam".into(),
            gravite: Niveau::Eleve,
            corrigee: false,
            cves: vec!["CVE-2025-6020".to_string()].into(),
            groupe: None,
        };
        let failles = [php, pam];
        let kev: Kev = [(
            "CVE-2026-109618".to_string(),
            chrono::NaiveDate::from_ymd_opt(2026, 10, 21),
        )]
        .into();
        assert_eq!(
            exploitees(&failles, &kev),
            ["php (CVE-2026-109618, au catalogue depuis le 2026-10-21)"]
        );
        // Exploitée : critique, en tête, la correction gardée.
        let c = avec_exploitees(
            bilan_failles(Paquets::Pacman, &failles),
            &failles,
            Ok((kev, Vec::new(), false)),
        );
        assert_eq!(c.probleme, Some(Niveau::Critique));
        assert!(
            c.message.starts_with("Activement exploitée")
                && c.message
                    .contains("php (CVE-2026-109618, au catalogue depuis le 2026-10-21)")
        );
        assert!(c.correctif.is_some());
        // Rien d'exploité : le constat ne change pas ; sans le catalogue : dit, sans changer le niveau.
        let avant = bilan_failles(Paquets::Pacman, &failles);
        let c = avec_exploitees(
            bilan_failles(Paquets::Pacman, &failles),
            &failles,
            Ok((Kev::default(), Vec::new(), false)),
        );
        assert_eq!(
            (c.probleme, c.message.as_str()),
            (avant.probleme, avant.message.as_str())
        );
        let c = avec_exploitees(
            bilan_failles(Paquets::Pacman, &failles),
            &failles,
            Err(Indisponible {
                raison: "pas d'Internet ?".into(),
                meme_hors_ligne: false,
            }),
        );
        assert_eq!(c.probleme, avant.probleme);
        assert!(c.message.contains("pas vérifiées : pas d'Internet ?"));
    }
}

/// Les mises à jour de sécurité installées toutes seules : unattended-upgrades sous Debian et Ubuntu, dnf-automatic
/// sous Fedora. Ailleurs (Arch, openSUSE, systèmes atomiques), rien à dire : la mise à jour se fait autrement, ou
/// l'outil met déjà le système entier à jour. Une information, avec la commande pour l'activer.
/// dnf-automatic installe-t-il vraiment ? Le minuteur « -install » toujours ; le minuteur ordinaire seulement si
/// automatic.conf dit « apply_updates = yes » dans `[commands]` (sinon il télécharge, sans rien installer : le réglage
/// livré par Fedora).
pub(super) fn juger_dnf_auto(minuteur_install: bool, minuteur: bool, conf: &str) -> bool {
    minuteur_install
        || (minuteur
            && super::valeur_ini(conf, |s| s == "commands", "apply_updates")
                .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "on")))
}

pub(super) fn maj_automatiques() -> Option<Constat> {
    if atomique().is_some() {
        return None;
    }
    let apt = std::path::Path::new("/usr/bin/apt-get").exists();
    let dnf = std::path::Path::new("/usr/bin/dnf").exists();
    let actives = if apt {
        // L'ordre d'APT : apt.conf.d trié, puis apt.conf ; la dernière valeur l'emporte.
        let mut fichiers: Vec<std::path::PathBuf> = std::fs::read_dir("/etc/apt/apt.conf.d")
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        fichiers.sort();
        fichiers.push("/etc/apt/apt.conf".into());
        let conf = fichiers
            .iter()
            .filter_map(|p| std::fs::read_to_string(p).ok())
            .collect::<Vec<_>>()
            .join("\n");
        juger_apt_auto(&conf, std::path::Path::new("/usr/bin/unattended-upgrade").exists())
    } else if dnf {
        // Les liens d'activation se lisent dans /etc/systemd ; systemctl seulement sans dossier de systemd.
        let actif = |t: &str| {
            natif::unite_activee(t, false)
                .unwrap_or_else(|| sortie("systemctl", &["is-enabled", t]).is_some_and(|s| s.trim() == "enabled"))
        };
        let conf = ["/etc/dnf/automatic.conf", "/etc/dnf/dnf5-plugins/automatic.conf"]
            .iter()
            .filter_map(|c| std::fs::read_to_string(c).ok())
            .collect::<Vec<_>>()
            .join("\n");
        juger_dnf_auto(
            actif("dnf-automatic-install.timer"),
            actif("dnf-automatic.timer") || actif("dnf5-automatic.timer"),
            &conf,
        )
    } else {
        return None;
    };
    Some(if actives {
        ok(
            "Mises à jour",
            tr!(
                "Les mises à jour de sécurité s'installent toutes seules.",
                "Security updates install by themselves."
            ),
        )
    } else if apt {
        alerte(
            "Mises à jour",
            Niveau::Info,
            tr!(
                "Les mises à jour de sécurité ne s'installent pas toutes seules : une faille corrigée reste ouverte ici jusqu'à la prochaine mise à jour faite à la main.",
                "Security updates do not install by themselves: a fixed flaw stays open here until the next update done by hand."
            ),
        )
        .manuel(
            tr!(
                "Activer les mises à jour de sécurité automatiques (unattended-upgrades)",
                "Turn on automatic security updates (unattended-upgrades)"
            ),
            &["sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades"],
        )
    } else {
        alerte(
            "Mises à jour",
            Niveau::Info,
            tr!(
                "Les mises à jour de sécurité ne s'installent pas toutes seules : une faille corrigée reste ouverte ici jusqu'à la prochaine mise à jour faite à la main.",
                "Security updates do not install by themselves: a fixed flaw stays open here until the next update done by hand."
            ),
        )
        .manuel(
            tr!(
                "Activer dnf-automatic en mode installation (le minuteur ordinaire ne fait que télécharger) : la commande ci-dessous jusqu'à Fedora 40 ; à partir de Fedora 41 (dnf5), « apply_updates = yes » dans la section [commands] de /etc/dnf/automatic.conf, puis sudo systemctl enable --now dnf5-automatic.timer",
                "Turn on dnf-automatic in install mode (the plain timer only downloads): the command below up to Fedora 40; from Fedora 41 (dnf5), “apply_updates = yes” in the [commands] section of /etc/dnf/automatic.conf, then sudo systemctl enable --now dnf5-automatic.timer"
            ),
            &["sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic-install.timer"],
        )
    })
}

/// apt : `APT::Periodic::Unattended-Upgrade "1";` dans la configuration, et l'outil installé.
fn juger_apt_auto(conf: &str, outil: bool) -> bool {
    // La dernière valeur l'emporte : un « 0 » dans un fichier lu après annule un « 1 » d'avant.
    outil
        && conf
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("//") && l.starts_with("APT::Periodic::Unattended-Upgrade"))
            .filter_map(|l| l.split('"').nth(1))
            .next_back()
            .is_some_and(|v| v.trim() != "0")
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests_maj_automatiques {
    use super::*;

    #[test]
    fn configuration_d_apt() {
        let actif = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        assert!(juger_apt_auto(actif, true));
        assert!(!juger_apt_auto(actif, false));
        assert!(!juger_apt_auto("APT::Periodic::Unattended-Upgrade \"0\";\n", true));
        assert!(!juger_apt_auto("// APT::Periodic::Unattended-Upgrade \"1\";\n", true));
        assert!(!juger_apt_auto("", true));
        // Annulé par un fichier lu après ; réactivé encore après.
        assert!(!juger_apt_auto(
            "APT::Periodic::Unattended-Upgrade \"1\";\nAPT::Periodic::Unattended-Upgrade \"0\";\n",
            true
        ));
        assert!(juger_apt_auto(
            "APT::Periodic::Unattended-Upgrade \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
            true
        ));
    }
}

/// G-1 (campagne 0.95, angle « gestes ») : checkupdates est un script bash du système, qui relance pacman-conf,
/// fakeroot et pacman par leur nom. Lancé avec l'environnement du compte, un faux pacman posé en tête de son PATH
/// (~/.local/bin sous Arch), un BASH_ENV ou une fonction exportée faisaient dire « Système à jour » sans rien vérifier.
#[cfg(test)]
mod tests_environnement_du_compte {
    use std::os::unix::fs::PermissionsExt;

    /// Posée dans le processus relancé, qui reçoit l'environnement piégé.
    const RELANCE: &str = "VANGUARD_ESSAI_G1_RELANCE";

    #[test]
    fn checkupdates_ne_prend_ni_le_path_ni_les_variables_du_compte() {
        if std::env::var_os(RELANCE).is_some() {
            let issue = match super::liste_mises_a_jour(super::Paquets::Pacman) {
                None => "non-verifie".to_string(),
                Some(l) => format!("{} paquets", l.len()),
            };
            println!("issue-g1:{issue}");
            return;
        }
        if crate::commande::outil_systeme("checkupdates").is_none() {
            return crate::essais::saute("checkupdates absent (pas Arch)");
        }
        let d = crate::essais::Jetable::nouveau("g1-path-du-compte");
        let bin = d.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let trace = d.join("piege-lance");
        for nom in ["pacman-conf", "pacman", "fakeroot"] {
            let f = bin.join(nom);
            std::fs::write(&f, format!("#!/bin/sh\necho {nom} >> '{}'\nexit 0\n", trace.display())).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let bash_env = d.join("bash_env");
        std::fs::write(&bash_env, format!("echo BASH_ENV >> '{}'\n", trace.display())).unwrap();
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
        let sortie = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "machine::linux::maj::tests_environnement_du_compte::checkupdates_ne_prend_ni_le_path_ni_les_variables_du_compte",
                "--nocapture",
            ])
            .env(RELANCE, "1")
            .env("PATH", path)
            .env("BASH_ENV", &bash_env)
            .env("BASH_FUNC_pacman%%", format!("() {{ echo fonction >> '{}'; }}", trace.display()))
            .output()
            .unwrap();
        let texte = String::from_utf8_lossy(&sortie.stdout);
        // Le test relancé a bien tourné (un filtre qui ne trouverait rien réussirait aussi).
        assert!(sortie.status.success() && texte.contains("1 passed"), "{texte}");
        let lances = match std::fs::read_to_string(&trace) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => panic!("trace illisible : {e}"),
        };
        assert!(
            lances.is_empty(),
            "checkupdates a pris ce que le compte lui a posé :\n{lances}\n{texte}"
        );
        // Sans réseau, le vrai checkupdates ne joint aucun dépôt : « non vérifié », jamais « à jour ».
        if std::env::var_os("VANGUARD_HORS_LIGNE").is_some() {
            assert!(texte.contains("issue-g1:non-verifie"), "{texte}");
        }
    }

    /// E-2 : le dossier de travail de checkupdates est neuf, privé (0700), et son effacement ne suit pas le lien
    /// `local` vers la vraie base des paquets.
    #[test]
    fn base_privee_neuve_0700_effacee_sans_suivre_les_liens() {
        let d = crate::essais::Jetable::nouveau("e2-base-privee");
        let cible = d.join("base-des-paquets");
        std::fs::create_dir_all(&cible).unwrap();
        std::fs::write(cible.join("ALPM_DB_VERSION"), "9").unwrap();
        let base = super::BasePrivee::creer(&d).unwrap();
        let chemin = base.chemin().to_path_buf();
        let meta = std::fs::symlink_metadata(&chemin).unwrap();
        assert!(meta.is_dir() && meta.permissions().mode() & 0o777 == 0o700, "{meta:?}");
        assert_ne!(
            chemin,
            super::BasePrivee::creer(&d).unwrap().chemin(),
            "nom tiré au hasard"
        );
        std::os::unix::fs::symlink(&cible, chemin.join("local")).unwrap();
        drop(base);
        assert!(!chemin.exists() && cible.join("ALPM_DB_VERSION").exists());
    }

    /// Posée dans le processus relancé par l'essai E-2.
    const RELANCE_E2: &str = "VANGUARD_ESSAI_E2_RELANCE";

    /// E-2 (recontrôle 0.95) : sans CHECKUPDATES_DB, checkupdates prend « ${TMPDIR:-/tmp}/checkup-db-<UID> », un nom
    /// connu d'avance, et n'écrase pas un `local` déjà là : un programme du compte qui y posait une base locale vide
    /// faisait dire « rien à mettre à jour ». Vanguard lui donne un dossier neuf à lui, effacé ensuite : le dossier
    /// connu n'est jamais créé ni lu, et rien ne reste.
    #[test]
    fn checkupdates_ne_prend_pas_la_base_au_nom_connu() {
        if std::env::var_os(RELANCE_E2).is_some() {
            let issue = match super::liste_mises_a_jour(super::Paquets::Pacman) {
                None => "non-verifie".to_string(),
                Some(l) => format!("{} paquets", l.len()),
            };
            println!("issue-e2:{issue}");
            return;
        }
        if crate::commande::outil_systeme("checkupdates").is_none() {
            return crate::essais::saute("checkupdates absent (pas Arch)");
        }
        let d = crate::essais::Jetable::nouveau("e2-base-checkupdates");
        let tmp = d.join("tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        let sortie = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "machine::linux::maj::tests_environnement_du_compte::checkupdates_ne_prend_pas_la_base_au_nom_connu",
                "--nocapture",
            ])
            .env(RELANCE_E2, "1")
            .env("TMPDIR", &tmp)
            .env("CHECKUPDATES_DB", d.join("base-du-compte"))
            .output()
            .unwrap();
        let texte = String::from_utf8_lossy(&sortie.stdout);
        assert!(sortie.status.success() && texte.contains("1 passed"), "{texte}");
        let restes: Vec<String> = std::fs::read_dir(&tmp)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            restes.is_empty(),
            "base de checkupdates hors du dossier privé, ou restée : {restes:?}\n{texte}"
        );
        assert!(!d.join("base-du-compte").exists(), "CHECKUPDATES_DB du compte suivi");
    }
}

/// Le suivi de sécurité d'Arch lu par Vanguard (FM-2) : téléchargé par un serveur local, gardé dans un dossier
/// jetable, jugé avec la vraie garde ; l'année de l'horloge est donnée. Aucune valeur réelle : paquets et CVE inventés.
#[cfg(test)]
mod tests_suivi_arch {
    use super::*;
    use crate::protection::classement_epss::Classement;
    use crate::socle::cache::{Echec, Invraisemblance};
    use std::io::{Read, Write};
    use std::time::Duration;

    const CAT: &str = "Failles connues";

    /// Un suivi inventé au format réel : `groupes` groupes « Fixed » (paquets « essai-N », jamais installés), les CVE
    /// de `cves` (année, combien) réparties un par groupe, puis les groupes de `en_plus`.
    fn suivi_invente(groupes: usize, cves: &[(u16, usize)], en_plus: &[serde_json::Value]) -> Vec<u8> {
        let mut liste_cves = cves
            .iter()
            .flat_map(|&(annee, n)| (0..n).map(move |i| format!("CVE-{annee}-{:05}", i.saturating_add(10_000))));
        let mut v: Vec<serde_json::Value> = (0..groupes)
            .map(|i| {
                let cves: Vec<String> = liste_cves.next().into_iter().collect();
                serde_json::json!({
                    "name": format!("AVG-{i}"), "packages": [format!("essai-{i}")], "status": "Fixed",
                    "severity": "Medium", "type": "unknown", "affected": "1.0-1", "fixed": "1.0-2",
                    "ticket": null, "issues": cves, "advisories": []
                })
            })
            .collect();
        assert!(liste_cves.next().is_none(), "plus de CVE que de groupes");
        v.extend_from_slice(en_plus);
        serde_json::to_vec(&v).unwrap()
    }

    fn groupe(paquet: &str, statut: &str, gravite: &str, corrige: Option<&str>, cves: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "name": "AVG-99999", "packages": [paquet], "status": statut, "severity": gravite, "type": "unknown",
            "affected": "1.0-1", "fixed": corrige, "ticket": null, "issues": cves, "advisories": []
        })
    }

    fn lu(octets: &[u8], reserve: Option<&str>, refusee: bool) -> SuiviLu {
        SuiviLu {
            suivi: super::super::suivi_arch::lire(octets).unwrap(),
            reserve: reserve.map(String::from),
            refusee,
        }
    }

    fn installes(liste: &[(&str, &str)]) -> Vec<natif::PaquetLu> {
        liste
            .iter()
            .map(|(n, v)| natif::PaquetLu {
                nom: n.to_string(),
                version: v.to_string(),
                fournit: Vec::new(),
            })
            .collect()
    }

    /// Le bilan d'Arch comme `failles_connues` le fait, sans les ports : bilan, notes, puis le catalogue KEV (l'EPSS
    /// sans aucun score).
    fn bilan(lu: &SuiviLu, installes: &[natif::PaquetLu], annee: u16, kev: Result<Kev, String>) -> Constat {
        bilan_avec(lu, installes, 0, annee, kev)
    }

    /// `bilan`, avec le classement EPSS `epss`.
    fn bilan_epss(
        lu: &SuiviLu,
        installes: &[natif::PaquetLu],
        kev: Result<Kev, String>,
        epss: Result<Classement, String>,
    ) -> Constat {
        let (failles, notes) = failles_du_suivi(lu, installes, 0, 2026);
        bilan_complet(Paquets::Pacman, &failles, Some(&notes), HashMap::new, |_| {
            (
                kev.map(|k| (k, Vec::new(), false)).map_err(sans_reseau),
                epss.map_err(sans_reseau),
            )
        })
    }

    /// Une source qui manque, que le réseau coupé explique (pas de copie).
    fn sans_reseau(raison: String) -> Indisponible {
        Indisponible {
            raison,
            meme_hors_ligne: false,
        }
    }

    /// `bilan`, avec `rates` fiches de pacman illisibles.
    fn bilan_avec(
        lu: &SuiviLu,
        installes: &[natif::PaquetLu],
        rates: usize,
        annee: u16,
        kev: Result<Kev, String>,
    ) -> Constat {
        let (failles, notes) = failles_du_suivi(lu, installes, rates, annee);
        bilan_complet(Paquets::Pacman, &failles, Some(&notes), HashMap::new, |_| {
            (
                kev.map(|k| (k, Vec::new(), false)).map_err(sans_reseau),
                Ok(Classement::default()),
            )
        })
    }

    /// L'anglais d'un message : rien de français dedans.
    fn anglais_pur(t: &str) {
        for mot in [
            " : ", " de ", " du ", " le ", " la ", "suivi", "paquet", "faille", "copie", "jours", "é", "è", "à",
        ] {
            assert!(!t.contains(mot), "« {mot} » dans : {t}");
        }
    }

    /// Un serveur local qui répond `reponse` à une demande, ou se tait (`None`) plus longtemps que la demande attend.
    fn serveur(reponse: Option<Vec<u8>>) -> (String, std::thread::JoinHandle<()>) {
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/issues/all.json", ecoute.local_addr().unwrap());
        let fil = std::thread::spawn(move || {
            let (mut prise, _) = ecoute.accept().unwrap();
            prise.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let _ = prise.read(&mut [0u8; 4096]);
            match reponse {
                Some(r) => {
                    let _ = prise.write_all(&r);
                }
                None => std::thread::sleep(Duration::from_secs(3)),
            }
        });
        (adresse, fil)
    }

    fn reponse_200(corps: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            corps.len()
        )
        .into_bytes();
        r.extend_from_slice(corps);
        r
    }

    /// Le suivi demandé au serveur local (`None` : il se tait), la copie toujours à redemander (note d'un refus
    /// oubliée), gardé à `lieu`.
    fn recu(lieu: (&str, &str), reponse: Option<Vec<u8>>) -> Result<SuiviLu, String> {
        crate::socle::cache::oublier_redemande_pour_essai(lieu);
        let (adresse, fil) = serveur(reponse);
        let l = crate::socle::cache::liste_gardee(
            crate::http::Demande::get(&adresse, Duration::from_secs(1)),
            lieu,
            Duration::ZERO,
            suivi_lisible,
            &GARDE_SUIVI,
        );
        fil.join().unwrap();
        suivi_de(l).map_err(|e| e.to_string())
    }

    fn propre(lieu: (&str, &str)) {
        let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
    }

    /// Relecture de FM-2 : 100 CVE récentes entassées dans moins de 20 groupes ne font pas un suivi tenu (un seul
    /// avis copieux ne dit pas que les paquets sont suivis) ; 20 groupes, oui. Les groupes « Not affected » ne
    /// comptent pas.
    #[test]
    fn tenue_exige_vingt_groupes() {
        let entasse = |groupes: usize, statut: &str| -> Vec<serde_json::Value> {
            (0..groupes)
                .map(|g| {
                    let cves: Vec<String> = (0..100 / groupes)
                        .map(|i| {
                            format!(
                                "CVE-2026-{:05}",
                                g.saturating_mul(1_000).saturating_add(i).saturating_add(50_000)
                            )
                        })
                        .collect();
                    let cves: Vec<&str> = cves.iter().map(String::as_str).collect();
                    groupe(&format!("entasse-{g}"), statut, "High", Some("1.0-2"), &cves)
                })
                .collect()
        };
        let lire = |o: &[u8]| super::super::suivi_arch::lire(o).unwrap();
        let dix = suivi_invente(1_200, &[], &entasse(10, "Fixed"));
        assert_eq!(tenue(&lire(&dix), 2026), Tenue::PeuJamais, "100 CVE dans 10 groupes");
        let avant = suivi_invente(1_200, &[(2020, 300)], &entasse(10, "Fixed"));
        assert_eq!(tenue(&lire(&avant), 2026), Tenue::PeuDepuis(2021));
        let vingt = suivi_invente(1_200, &[], &entasse(20, "Fixed"));
        assert_eq!(tenue(&lire(&vingt), 2026), Tenue::Tenu, "100 CVE dans 20 groupes");
        let hors = suivi_invente(1_200, &[], &entasse(20, "Not affected"));
        assert_eq!(
            tenue(&lire(&hors), 2026),
            Tenue::PeuJamais,
            "« Not affected » ne compte pas"
        );
    }

    /// Une base de pacman illisible ou vide (aucun paquet, aucune fiche illisible) n'est jamais « aucune faille » :
    /// non vérifié, dit ; une fiche illisible seule suffit pour lire la base (elle sera dite en réserve).
    #[test]
    fn base_pacman_vide_non_verifiee() {
        let vide = base_pacman(Some((Vec::new(), Vec::new()))).unwrap_err().to_string();
        assert!(vide.contains("base locale de pacman vide"), "{vide}");
        let illisible = base_pacman(None).unwrap_err().to_string();
        assert!(illisible.contains("base locale de pacman illisible"), "{illisible}");
        let en = crate::langue::en_anglais(|| base_pacman(Some((Vec::new(), Vec::new()))).unwrap_err().to_string());
        assert!(en.contains("pacman's local database empty"), "{en}");
        anglais_pur(&en);
        assert!(base_pacman(Some((Vec::new(), vec![String::new()]))).is_ok());
        assert!(base_pacman(Some((installes(&[("essai", "1.0-1")]), Vec::new()))).is_ok());
    }

    /// R2 : un suivi peu tenu (moins de `CVE_RECENTES_MIN` CVE sur l'année et la précédente) nuance « aucune
    /// faille » en information, sans relever la note ; un suivi tenu donne le « ok » ordinaire.
    #[test]
    fn peu_tenu_nuance_aucune_faille() {
        let peu = suivi_invente(1_200, &[(2021, 150), (2025, 20), (2026, 79)], &[]);
        let suivi = super::super::suivi_arch::lire(&peu).unwrap();
        assert_eq!(tenue(&suivi, 2026), Tenue::PeuDepuis(2022));
        // Une CVE de plus fait 100 : tenu.
        let tenu = suivi_invente(1_200, &[(2021, 150), (2025, 20), (2026, 80)], &[]);
        assert_eq!(
            tenue(&super::super::suivi_arch::lire(&tenu).unwrap(), 2026),
            Tenue::Tenu
        );
        // L'année d'avant compte, celle d'avant encore non.
        assert_eq!(tenue(&suivi, 2027), Tenue::PeuDepuis(2022));
        let jamais = suivi_invente(1_200, &[(2025, 3)], &[]);
        assert_eq!(
            tenue(&super::super::suivi_arch::lire(&jamais).unwrap(), 2026),
            Tenue::PeuJamais
        );

        let rien = installes(&[("autre-chose", "1.0-1")]);
        let c = bilan(&lu(&peu, None, false), &rien, 2026, Ok(Kev::default()));
        // Campagne FM, run 1, point 7 : peu tenu, « aucune faille » prouve peu : en information, non vérifiée.
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), false));
        assert!(c.coherent());
        assert_eq!(
            c.message,
            "Le suivi d'Arch est peu tenu depuis 2022 : il ne signale aucune faille pour vos paquets, mais cela prouve \
             peu. Gardez le système à jour."
        );
        let en = crate::langue::en_anglais(|| bilan(&lu(&peu, None, false), &rien, 2026, Ok(Kev::default())));
        assert_eq!(
            en.message,
            "The Arch tracker has been barely maintained since 2022: it reports no flaw for your packages, but that \
             proves little. Keep the system up to date."
        );
        anglais_pur(&en.message);
        let c = bilan(&lu(&jamais, None, false), &rien, 2026, Ok(Kev::default()));
        assert_eq!(
            c.message,
            "Le suivi d'Arch est peu tenu : il ne signale aucune faille pour vos paquets, mais cela prouve peu. Gardez \
             le système à jour."
        );
        let en = crate::langue::en_anglais(|| bilan(&lu(&jamais, None, false), &rien, 2026, Ok(Kev::default())));
        anglais_pur(&en.message);
        // Tenu : le « ok » ordinaire.
        let c = bilan(&lu(&tenu, None, false), &rien, 2026, Ok(Kev::default()));
        assert_eq!((c.probleme, c.verifie), (None, true));
        assert_eq!(c.message, "Aucun paquet installé n'a de faille connue.");
    }

    /// R3 : les failles sans correctif publié en une ligne d'information groupée, comptées par groupe ; une faille
    /// exploitée (KEV) sans correctif sort de la ligne, nommée, et rend le constat critique.
    #[test]
    fn sans_correctif_groupe_et_kev_critique() {
        let deux_paquets = serde_json::json!({
            "name": "AVG-99998", "packages": ["essai-lib", "lib32-essai-lib"], "status": "Vulnerable",
            "severity": "High", "type": "unknown", "affected": "1.0-1", "fixed": null, "ticket": null,
            "issues": ["CVE-2020-80001"], "advisories": []
        });
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[
                deux_paquets,
                groupe("essai-pam", "Vulnerable", "Medium", None, &["CVE-2020-80002"]),
                groupe("essai-zip", "Not affected", "Critical", None, &["CVE-2020-80003"]),
            ],
        );
        let ici = installes(&[
            ("essai-lib", "1.0-1"),
            ("lib32-essai-lib", "1.0-1"),
            ("essai-pam", "1.0-1"),
            ("essai-zip", "1.0-1"),
        ]);
        let c = bilan(&lu(&octets, None, false), &ici, 2026, Ok(Kev::default()));
        assert_eq!((c.probleme, c.correctif.is_none()), (Some(Niveau::Info), true));
        assert_eq!(
            c.message,
            "Aucune faille corrigée en attente. 2 faille(s) sans correctif publié touche(nt) 3 paquet(s) : essai-lib, \
             essai-pam, lib32-essai-lib."
        );
        let en = crate::langue::en_anglais(|| bilan(&lu(&octets, None, false), &ici, 2026, Ok(Kev::default())));
        assert!(
            en.message.contains(
                "2 flaw(s) with no published fix affect 3 package(s): essai-lib, essai-pam, lib32-essai-lib."
            ),
            "{}",
            en.message
        );
        anglais_pur(&en.message);
        // La CVE de essai-pam est au catalogue KEV : critique, nommée en tête, même sans correctif publié.
        let kev: Kev = [(
            "CVE-2020-80002".to_string(),
            chrono::NaiveDate::from_ymd_opt(2020, 5, 6),
        )]
        .into();
        let c = bilan(&lu(&octets, None, false), &ici, 2026, Ok(kev));
        assert_eq!(c.probleme, Some(Niveau::Critique));
        assert!(
            c.message
                .starts_with("Activement exploitée (catalogue KEV de la CISA) : essai-pam (CVE-2020-80002"),
            "{}",
            c.message
        );
        // « Not affected » ne compte jamais, même au catalogue.
        let kev: Kev = [("CVE-2020-80003".to_string(), None)].into();
        let c = bilan(&lu(&octets, None, false), &ici, 2026, Ok(kev));
        assert_eq!(c.probleme, Some(Niveau::Info));
    }

    /// R5 : l'EPSS ne fait que monter. Une faille du catalogue KEV reste critique et en tête, même d'EPSS 0 (forgé) ;
    /// une faille sans correctif d'EPSS au moins 10 % sort nommée, au moins en moyen ; les noms suivent l'EPSS.
    #[test]
    fn epss_monte_jamais_ne_baisse() {
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[
                groupe("essai-pam", "Vulnerable", "Low", None, &["CVE-2020-80002"]),
                groupe("essai-zip", "Vulnerable", "Low", None, &["CVE-2020-80003"]),
                groupe("essai-abc", "Fixed", "Medium", Some("1.0-2"), &["CVE-2020-80004"]),
                groupe("essai-xyz", "Fixed", "Medium", Some("1.0-2"), &["CVE-2020-80005"]),
            ],
        );
        let ici = installes(&[
            ("essai-pam", "1.0-1"),
            ("essai-zip", "1.0-1"),
            ("essai-abc", "1.0-1"),
            ("essai-xyz", "1.0-1"),
        ]);
        let lu = lu(&octets, None, false);
        let scores = [
            ("CVE-2020-80002", 0.34),
            ("CVE-2020-80003", 0.099_99),
            ("CVE-2020-80004", 0.001),
            ("CVE-2020-80005", 0.02),
        ];
        let sans = bilan_epss(&lu, &ici, Ok(Kev::default()), Ok(Classement::default()));
        assert_eq!(sans.probleme, Some(Niveau::Moyen));
        assert!(sans.message.contains(": essai-abc, essai-xyz."), "{}", sans.message);
        let c = bilan_epss(&lu, &ici, Ok(Kev::default()), Ok(Classement::pour_essai(&scores, &[])));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true));
        assert_eq!(
            c.message,
            "Probabilité d'exploitation élevée selon l'EPSS de FIRST : essai-pam (CVE-2020-80002, 34 %). 2 \
             paquet(s) avec une faille connue, déjà corrigée dans les dépôts : essai-xyz, essai-abc. 2 faille(s) \
             sans correctif publié touche(nt) 2 paquet(s) : essai-pam, essai-zip."
        );
        // Sans faille corrigée, la faille probable sort quand même, en moyen : jamais une simple information.
        let ici_sans = installes(&[("essai-pam", "1.0-1"), ("essai-zip", "1.0-1")]);
        let c = bilan_epss(
            &lu,
            &ici_sans,
            Ok(Kev::default()),
            Ok(Classement::pour_essai(&scores, &[])),
        );
        assert_eq!(c.probleme, Some(Niveau::Moyen));
        assert!(
            c.message
                .starts_with("Probabilité d'exploitation élevée selon l'EPSS de FIRST : essai-pam")
        );
        // Sous le seuil : une information, comme sans EPSS.
        let bas = [("CVE-2020-80002", 0.099_99), ("CVE-2020-80003", 0.0)];
        let c = bilan_epss(
            &lu,
            &ici_sans,
            Ok(Kev::default()),
            Ok(Classement::pour_essai(&bas, &[])),
        );
        assert_eq!(c.probleme, Some(Niveau::Info));
        // Au catalogue KEV, d'EPSS 0 (forgé) : critique, nommée en tête, jamais rangée par l'EPSS.
        let kev: Kev = [("CVE-2020-80004".to_string(), None)].into();
        let zero = [("CVE-2020-80004", 0.0), ("CVE-2020-80005", 0.9)];
        let c = bilan_epss(&lu, &ici, Ok(kev.clone()), Ok(Classement::pour_essai(&zero, &[])));
        assert_eq!(c.probleme, Some(Niveau::Critique));
        assert!(
            c.message.starts_with(
                "Activement exploitée (catalogue KEV de la CISA) : essai-abc (CVE-2020-80004). Probabilité \
                 d'exploitation élevée selon l'EPSS de FIRST : essai-xyz (CVE-2020-80005, 90 %)."
            ),
            "{}",
            c.message
        );
        assert!(c.message.contains("dépôts : essai-abc, essai-xyz."), "{}", c.message);
        // Et au catalogue d'EPSS élevé : nommée une fois, par le catalogue.
        let haut = [("CVE-2020-80004", 0.97)];
        let c = bilan_epss(&lu, &ici, Ok(kev), Ok(Classement::pour_essai(&haut, &[])));
        assert_eq!(c.probleme, Some(Niveau::Critique));
        assert_eq!(c.message.matches("CVE-2020-80004").count(), 1, "{}", c.message);
        assert!(!c.message.contains("EPSS"), "{}", c.message);
        // En anglais, sans un mot de français.
        let en = crate::langue::en_anglais(|| {
            bilan_epss(
                &lu,
                &ici,
                Ok(Kev::default()),
                Ok(Classement::pour_essai(&scores, &["x"])),
            )
            .message
        });
        assert!(
            en.starts_with("High exploitation probability according to FIRST's EPSS: essai-pam (CVE-2020-80002, 34%)."),
            "{en}"
        );
        assert!(en.ends_with(" X."), "{en}");
        anglais_pur(&en);
    }

    /// Sans classement (absent, refusé, panne) : rien ne baisse, rien n'est dit faible, la réserve est dite ; une
    /// réserve du classement (copie pas rafraîchie) est dite aussi.
    #[test]
    fn epss_absent_rien_ne_baisse() {
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[
                groupe("essai-pam", "Vulnerable", "Low", None, &["CVE-2020-80002"]),
                groupe("essai-abc", "Fixed", "High", Some("1.0-2"), &["CVE-2020-80004"]),
            ],
        );
        let ici = installes(&[("essai-pam", "1.0-1"), ("essai-abc", "1.0-1")]);
        let lu = lu(&octets, None, false);
        let avec = bilan_epss(&lu, &ici, Ok(Kev::default()), Ok(Classement::default()));
        for raison in [
            "pas d'Internet ?",
            "FIRST a répondu 503",
            "copie de la liste illisible (archive)",
        ] {
            let c = bilan_epss(&lu, &ici, Ok(Kev::default()), Err(raison.to_string()));
            assert_eq!((c.probleme, c.verifie), (avec.probleme, avec.verifie));
            assert_eq!(
                c.message,
                format!("{} Classement EPSS non disponible : {}", avec.message, phrase(raison))
            );
            assert!(!c.message.contains("faible"), "{}", c.message);
        }
        assert!(
            bilan_epss(&lu, &ici, Ok(Kev::default()), Err("pas d'Internet ?".into()))
                .message
                .ends_with("Classement EPSS non disponible : pas d'Internet ?")
        );
        let c = bilan_epss(
            &lu,
            &ici,
            Ok(Kev::default()),
            Ok(Classement::pour_essai(
                &[],
                &["copie EPSS vieille de 3 jours, pas rafraîchie (pas d'Internet ?)"],
            )),
        );
        assert_eq!(c.probleme, avec.probleme);
        assert!(
            c.message
                .ends_with(". Copie EPSS vieille de 3 jours, pas rafraîchie (pas d'Internet ?)."),
            "{}",
            c.message
        );
        assert!(
            !c.message.contains("Réserve EPSS") && !c.message.contains("?."),
            "{}",
            c.message
        );
        // Le catalogue manque aussi : la faille d'EPSS élevé sort, rien n'est conclu du catalogue.
        let c = bilan_epss(
            &lu,
            &ici,
            Err("pas d'Internet ?".into()),
            Ok(Classement::pour_essai(&[("CVE-2020-80002", 0.5)], &[])),
        );
        assert_eq!(c.probleme, Some(Niveau::Eleve));
        assert!(c.message.contains("pas vérifiées : pas d'Internet ?"), "{}", c.message);
        let en =
            crate::langue::en_anglais(|| bilan_epss(&lu, &ici, Ok(Kev::default()), Err("no Internet?".into())).message);
        assert!(en.ends_with(" EPSS ranking not available: no Internet?"), "{en}");
        anglais_pur(&en);
    }

    /// LNX-MAJ-003 sans classement EPSS (ou sans catalogue KEV) alors que seules des failles sans correctif sont là
    /// (l'EPSS aurait pu les faire monter) : rien ne baisse, mais le constat n'est plus compté vérifié, la raison en
    /// précision ; déjà moyen ou plus, rien ne change ; une faille trouvée le rend vérifié, sans précision restée.
    #[test]
    fn source_manquante_pas_comptee_verifiee() {
        use crate::modele::{Precision, Raison};
        // Hors ligne voulu, la réserve ne s'applique pas, exprès (essai `hors_ligne_par_le_vrai_reglage`).
        if crate::parametres::hors_ligne() {
            return crate::essais::saute("hors ligne voulu : la réserve ne s'y applique pas (voulu, essayé à part)");
        }
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[groupe("essai-pam", "Vulnerable", "Low", None, &["CVE-2020-80002"])],
        );
        let ici = installes(&[("essai-pam", "1.0-1")]);
        let l1 = lu(&octets, None, false);
        let avec = bilan_epss(&l1, &ici, Ok(Kev::default()), Ok(Classement::default()));
        assert_eq!((avec.probleme, avec.verifie), (Some(Niveau::Info), true));
        let c = bilan_epss(&l1, &ici, Ok(Kev::default()), Err("hôte injoignable".into()));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), false));
        assert!(
            matches!(&c.precision, Precision::NonVerifie(Raison::Illisible(r))
                if r == "classement EPSS non disponible : hôte injoignable"),
            "{:?}",
            c.precision
        );
        assert!(c.coherent());
        assert!(
            c.message
                .ends_with(" Classement EPSS non disponible : hôte injoignable."),
            "{}",
            c.message
        );
        // Sans catalogue KEV : la même règle.
        let c = bilan_epss(&l1, &ici, Err("pas d'Internet ?".into()), Ok(Classement::default()));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), false));
        assert!(c.coherent());
        assert!(
            c.message
                .ends_with(" Failles exploitées (catalogue KEV) pas vérifiées : pas d'Internet ?"),
            "{}",
            c.message
        );
        // Sans classement, mais la faille est au catalogue : critique et vérifiée, sans précision restée.
        let kev: Kev = [("CVE-2020-80002".to_string(), None)].into_iter().collect();
        let c = bilan_epss(&l1, &ici, Ok(kev), Err("hôte injoignable".into()));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Critique), true));
        assert!(matches!(c.precision, Precision::Aucune), "{:?}", c.precision);
        assert!(c.coherent());
        // Déjà plus qu'information (une faille corrigée en attente) : rien ne change.
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[
                groupe("essai-pam", "Vulnerable", "Low", None, &["CVE-2020-80002"]),
                groupe("essai-abc", "Fixed", "High", Some("1.0-2"), &["CVE-2020-80004"]),
            ],
        );
        let ici = installes(&[("essai-pam", "1.0-1"), ("essai-abc", "1.0-1")]);
        let l2 = lu(&octets, None, false);
        let avec = bilan_epss(&l2, &ici, Ok(Kev::default()), Ok(Classement::default()));
        let c = bilan_epss(&l2, &ici, Ok(Kev::default()), Err("hôte injoignable".into()));
        assert!(avec.probleme > Some(Niveau::Info));
        assert_eq!((c.probleme, c.verifie), (avec.probleme, avec.verifie));
    }

    /// Campagne FM, run 1, point 6 : les réserves du catalogue KEV (copie vieille, liste refusée ou figée) viennent
    /// avec lui au bilan d'Arch : dites, et un constat en information qu'il aurait pu faire monter n'est plus compté
    /// vérifié, comme sans catalogue ; une faille trouvée au catalogue reste critique et vérifiée.
    #[test]
    fn kev_sous_reserve_pas_compte_verifie() {
        use crate::modele::{Precision, Raison};
        // Hors ligne voulu, la réserve est dite mais ne retire pas « vérifié », exprès (`source_manquante`) : essayé
        // aussi, plutôt que sauté.
        let hors = crate::parametres::hors_ligne();
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[groupe("essai-pam", "Vulnerable", "Low", None, &["CVE-2020-80002"])],
        );
        let ici = installes(&[("essai-pam", "1.0-1")]);
        let l = lu(&octets, None, false);
        let reserve = "copie du catalogue vieille de 3 jours (pas rafraîchie) : les derniers ajouts peuvent manquer";
        let avec = |kev: Kev| {
            let (failles, notes) = failles_du_suivi(&l, &ici, 0, 2026);
            bilan_complet(Paquets::Pacman, &failles, Some(&notes), HashMap::new, |_| {
                (Ok((kev, vec![reserve.to_string()], false)), Ok(Classement::default()))
            })
        };
        let c = avec(Kev::default());
        let texte = format!("failles exploitées (catalogue KEV) sous réserve : {reserve}");
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), hors), "{}", c.message);
        assert!(
            hors || matches!(&c.precision, Precision::NonVerifie(Raison::Illisible(r)) if *r == texte),
            "{:?}",
            c.precision
        );
        assert!(c.coherent());
        assert!(
            c.message.ends_with(
                " Failles exploitées (catalogue KEV) sous réserve : copie du catalogue vieille de 3 jours \
                                 (pas rafraîchie) : les derniers ajouts peuvent manquer."
            ),
            "{}",
            c.message
        );
        let c = avec([("CVE-2020-80002".to_string(), None)].into());
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Critique), true));
        assert!(matches!(c.precision, Precision::Aucune), "{:?}", c.precision);
        assert!(c.message.contains("sous réserve : copie"), "{}", c.message);
        let en = crate::langue::en_anglais(|| avec(Kev::default()).message);
        assert!(
            en.contains(" Exploited flaws (KEV catalog) with a caveat: copie"),
            "{en}"
        );
    }

    /// Campagne FM, run 1, point 4 : un classement EPSS rendu mais suspect (la plupart des CVE sans score) ou sous
    /// réserve (liste reçue refusée, copie vieille) qui ne fait rien monter laisse le constat non vérifié, comme un
    /// classement absent ; la raison est sa première réserve, ou `sans_score`. Une faille qu'il fait monter le garde
    /// vérifié.
    #[test]
    fn epss_suspect_pas_compte_verifie() {
        use crate::modele::{Precision, Raison};
        // Hors ligne voulu, la réserve est dite mais ne retire pas « vérifié », exprès (`source_manquante`) : essayé
        // aussi, plutôt que sauté.
        let hors = crate::parametres::hors_ligne();
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[groupe("essai-pam", "Vulnerable", "Low", None, &["CVE-2020-80002"])],
        );
        let ici = installes(&[("essai-pam", "1.0-1")]);
        let l = lu(&octets, None, false);
        let mut suspect = Classement::pour_essai(&[], &[]);
        suspect.suspect = true;
        suspect.sans_score = Some("1 faille(s) sur 1 sans score EPSS".into());
        let refus = "copie EPSS d'avant (vieille de 2 jours) gardée : liste reçue refusée";
        let mut refusee = Classement::pour_essai(&[], &[refus]);
        refusee.meme_hors_ligne = true;
        // Passe 6 (verite-bilan-3) : hors ligne voulu, seul le classement absent garde « vérifié » ; un classement
        // suspect ou refusé ne vient pas du réseau coupé.
        let cas = [
            (
                bilan_epss(&l, &ici, Ok(Kev::default()), Ok(suspect)),
                "1 faille(s) sur 1 sans score EPSS",
                false,
            ),
            (bilan_epss(&l, &ici, Ok(Kev::default()), Ok(refusee)), refus, false),
            (
                bilan_epss(&l, &ici, Ok(Kev::default()), Err("pas d'Internet ?".into())),
                "classement EPSS non disponible : pas d'Internet ?",
                hors,
            ),
        ];
        for (c, raison, verifie) in &cas {
            assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), *verifie), "{}", c.message);
            assert!(
                *verifie || matches!(&c.precision, Precision::NonVerifie(Raison::Illisible(r)) if r == raison),
                "{:?}",
                c.precision
            );
            assert!(c.coherent());
        }
        // Quelques CVE sans score, sans réserve : la liste est crue, le constat reste vérifié.
        let mut note = Classement::pour_essai(&[], &[]);
        note.sans_score = Some("1 faille(s) sur 3 sans score EPSS".into());
        let c = bilan_epss(&l, &ici, Ok(Kev::default()), Ok(note));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), true));
        // Sous réserve, mais la faille monte : trouvée, elle est vraie.
        let c = bilan_epss(
            &l,
            &ici,
            Ok(Kev::default()),
            Ok(Classement::pour_essai(&[("CVE-2020-80002", 0.5)], &[refus])),
        );
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true));
        assert!(matches!(c.precision, Precision::Aucune), "{:?}", c.precision);
    }

    /// Campagne FM, run 1 : un suivi peu tenu est dit aux dernières failles exploitées comme au bilan. Les CVE trouvées
    /// restent vraies, mais une faille absente du suivi n'y est plus dite saine (la réserve fait « pas vérifiée »).
    #[test]
    fn kev_dit_le_suivi_peu_tenu() {
        let octets = suivi_invente(
            1_200,
            &[(2020, 200)],
            &[groupe("essai-pam", "Vulnerable", "Medium", None, &["CVE-2020-80002"])],
        );
        // Le témoin : ce suivi est bien peu tenu en 2026, et le bilan le dit.
        assert_eq!(tenue(&lu(&octets, None, false).suivi, 2026), Tenue::PeuDepuis(2021));
        let ici = installes(&[("essai-pam", "1.0-1")]);
        assert_eq!(
            failles_du_suivi(&lu(&octets, None, false), &ici, 0, 2026).1.tenue,
            Tenue::PeuDepuis(2021)
        );
        let r = cves_du_suivi(lu(&octets, None, false), &ici, 0, 2026).unwrap();
        assert_eq!(r.cves.len(), 1);
        assert_eq!(
            r.reserves,
            ["suivi d'Arch peu tenu depuis 2021 : une CVE absente prouve peu"]
        );
        let en = crate::langue::en_anglais(|| cves_du_suivi(lu(&octets, None, false), &ici, 0, 2026).unwrap());
        assert_eq!(
            en.reserves,
            ["Arch tracker barely maintained since 2021: a missing CVE proves little"]
        );
        anglais_pur(&en.reserves[0]);
        // Jamais tenu : la même réserve, sans année ; après les autres réserves.
        let jamais = suivi_invente(1_200, &[(2025, 3)], &[]);
        let r = cves_du_suivi(lu(&jamais, Some("copie vieille de 9 jours"), false), &ici, 0, 2026).unwrap();
        assert_eq!(
            r.reserves,
            [
                "copie vieille de 9 jours",
                "suivi d'Arch peu tenu : une CVE absente prouve peu"
            ]
        );
        // Le même suivi l'année d'après sa dernière bonne année : tenu, aucune réserve.
        assert_eq!(
            cves_du_suivi(lu(&octets, None, false), &ici, 0, 2021).unwrap().reserves,
            Vec::<String>::new()
        );
    }

    /// Les CVE que `kev::cves_ici` reçoit (`cves_installees` → `cves_des_paquets`) : celles du lecteur, pour les
    /// paquets touchés seulement ; une liste reçue refusée n'en donne aucune (`Err`).
    #[test]
    fn cves_pour_le_kev() {
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[
                groupe("essai-pam", "Vulnerable", "Medium", None, &["CVE-2020-80002"]),
                groupe(
                    "essai-ssl",
                    "Fixed",
                    "High",
                    Some("2.0-1"),
                    &["CVE-2020-80004", "CVE-2020-80005"],
                ),
                groupe("essai-zip", "Not affected", "Critical", None, &["CVE-2020-80003"]),
                groupe("essai-vim", "Fixed", "High", Some("9.0-1"), &["CVE-2020-80006"]),
            ],
        );
        let ici = installes(&[
            ("essai-pam", "1.0-1"),
            ("essai-ssl", "1.9-3"),
            ("essai-zip", "1.0-1"),
            ("essai-vim", "9.0-1"),
        ]);
        let sans = cves_du_suivi(lu(&octets, None, false), &ici, 0, 2026).unwrap();
        let mut cves: Vec<String> = sans.cves.into_iter().collect();
        cves.sort();
        assert_eq!(cves, ["CVE-2020-80002", "CVE-2020-80004", "CVE-2020-80005"]);
        assert_eq!(sans.reserves, Vec::<String>::new());
        let refus = cves_du_suivi(lu(&octets, Some("refusé"), true), &ici, 0, 2026);
        assert_eq!(refus.map_err(|e| e.to_string()).err(), Some("refusé".to_string()));
        // Une copie seulement pas fraîche sert encore, mais avec sa réserve : une CVE absente ne prouve rien.
        let vieille = cves_du_suivi(lu(&octets, Some("copie vieille de 9 jours"), false), &ici, 0, 2026).unwrap();
        assert_eq!(vieille.cves.len(), 3);
        assert_eq!(vieille.reserves, ["copie vieille de 9 jours"]);
        // Des fiches de pacman illisibles, une entrée du suivi écartée, une variante : autant de réserves.
        let r = cves_du_suivi(lu(&octets, None, false), &ici, 2, 2026).unwrap();
        assert_eq!(
            r.reserves,
            ["2 paquet(s) de la base de pacman illisible(s) : pas jugé(s)"]
        );
        let mut ecarte = octets.clone();
        ecarte.pop();
        ecarte.extend_from_slice(b",{\"packages\":[\"Mauvais\"]}]");
        let r = cves_du_suivi(lu(&ecarte, None, false), &ici, 0, 2026).unwrap();
        assert_eq!(
            r.reserves,
            ["1 entrée(s) du suivi d'Arch illisible(s), écartée(s) : pas vérifiée(s)"]
        );
        let mut variante = installes(&[("essai-pam", "1.0-1"), ("essai-ssl-hpn", "1.9-3")]);
        variante[1].fournit = vec!["essai-ssl".into()];
        let r = cves_du_suivi(lu(&octets, None, false), &variante, 0, 2026).unwrap();
        assert_eq!(r.reserves, ["1 paquet(s) variante(s) d'un paquet suivi, non jugé(s)"]);
    }

    /// Relecture de FM-4 (passe 6, verite-bilan-1) : chaque chemin qui monte un constat après `avec_notes_arch` (un
    /// paquet exposé, l'EPSS, le catalogue KEV) le rend vérifié et cohérent, même sous ce que le suivi n'a pas jugé
    /// (suivi peu tenu, variante) ou une copie pas à jour : une faille trouvée est vraie.
    #[test]
    fn monte_apres_non_juge_reste_coherent() {
        use crate::modele::Precision;
        let ici = installes(&[("essai-pam", "1.0-1")]);
        let passe = |l: &SuiviLu, ici: &[natif::PaquetLu], exposes: &[&str], kev: Kev, epss: Classement| {
            let (failles, notes) = failles_du_suivi(l, ici, 0, 2026);
            let ex: HashMap<String, u16> = exposes.iter().map(|p| ((*p).to_string(), 22)).collect();
            let c = bilan_complet(
                Paquets::Pacman,
                &failles,
                Some(&notes),
                || ex,
                |_| (Ok((kev, Vec::new(), false)), Ok(epss)),
            );
            assert!(c.coherent(), "{:?} {} : {}", c.probleme, c.verifie, c.message);
            c
        };
        let faille = [groupe("essai-pam", "Vulnerable", "Low", None, &["CVE-2020-80002"])];
        let peu = suivi_invente(1_200, &[(2020, 200)], &faille);
        let tenu = suivi_invente(1_200, &[(2026, 200)], &faille);
        let mut variante = installes(&[("essai-pam", "1.0-1"), ("essai-0-git", "1.0-1")]);
        variante[1].fournit = vec!["essai-0".into()];
        // Un paquet exposé : suivi peu tenu, variante, copie pas à jour ou liste reçue refusée (la branche
        // « impossible ») ; monté et vérifié, il ne dit jamais « Impossible de vérifier » (passe 7, verite-bilan-4).
        for (l, ici) in [
            (lu(&peu, None, false), &ici),
            (lu(&tenu, None, false), &variante),
            (lu(&tenu, Some("copie vieille de 9 jours"), false), &ici),
            (lu(&tenu, Some("liste reçue refusée (recul)"), true), &ici),
        ] {
            let c = passe(&l, ici, &["essai-pam"], Kev::default(), Classement::default());
            assert_eq!((c.probleme, c.verifie), (Some(Niveau::Eleve), true), "{}", c.message);
            assert!(matches!(c.precision, Precision::Aucune), "{:?}", c.precision);
            assert!(
                c.message
                    .starts_with("Paquet dont un programme écoute sur le réseau : essai-pam (port 22).")
                    && !c.message.contains("Impossible de vérifier"),
                "{}",
                c.message
            );
            if let Some(r) = &l.reserve {
                assert!(c.message.contains(&format!("Réserve : {r}")), "{}", c.message);
            }
        }
        // L'EPSS, puis le catalogue KEV, sur un suivi peu tenu.
        let l = lu(&peu, None, false);
        let c = passe(
            &l,
            &ici,
            &[],
            Kev::default(),
            Classement::pour_essai(&[("CVE-2020-80002", 0.5)], &[]),
        );
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        let kev: Kev = [("CVE-2020-80002".to_string(), None)].into();
        let c = passe(&l, &ici, &["essai-pam"], kev, Classement::default());
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Critique), true), "{}", c.message);
    }

    /// Campagne FM, run 1, point 7 : sans faille corrigée en attente, ce que le suivi n'a pas jugé (entrée écartée,
    /// fiche de pacman illisible, variante, suivi peu tenu) rend le constat non vérifié, la raison en précision, avec
    /// ou sans faille trouvée (MODELE-DE-MENACE.md) ; jamais une information comptée vérifiée. Une faille corrigée en
    /// attente garde le constat vérifié, et un suivi peu tenu y est dit aussi.
    #[test]
    fn non_juge_jamais_compte_verifie() {
        use crate::modele::{Precision, Raison};
        let raison = |c: &Constat| match &c.precision {
            Precision::NonVerifie(Raison::Illisible(r)) => r.clone(),
            autre => panic!("{autre:?} : {}", c.message),
        };
        let sans = |c: &Constat| {
            assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), false), "{}", c.message);
            assert!(c.coherent());
            raison(c)
        };
        let tenu = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[groupe("essai-pam", "Vulnerable", "Medium", None, &["CVE-2020-80002"])],
        );
        let rien = installes(&[("autre-chose", "1.0-1")]);
        let pam = installes(&[("essai-pam", "1.0-1")]);
        // Fiches de pacman illisibles, sans faille puis avec une faille sans correctif.
        for ici in [&rien, &pam] {
            let c = bilan_avec(&lu(&tenu, None, false), ici, 2, 2026, Ok(Kev::default()));
            assert_eq!(sans(&c), "2 paquet(s) de la base de pacman illisible(s) : pas jugé(s)");
        }
        // Une entrée du suivi écartée.
        let mut ecarte = tenu.clone();
        ecarte.pop();
        ecarte.extend_from_slice(b",{\"packages\":[\"Mauvais\"]}]");
        let c = bilan(&lu(&ecarte, None, false), &rien, 2026, Ok(Kev::default()));
        assert_eq!(
            sans(&c),
            "1 entrée(s) du suivi d'Arch illisible(s), écartée(s) : pas vérifiée(s)"
        );
        // Une variante.
        let mut variante = installes(&[("essai-pam-git", "1.0-1")]);
        variante[0].fournit = vec!["essai-pam".into()];
        let c = bilan(&lu(&tenu, None, false), &variante, 2026, Ok(Kev::default()));
        assert_eq!(sans(&c), "1 paquet(s) variante(s) d'un paquet suivi, non jugé(s)");
        // Un suivi peu tenu, sans faille puis avec une faille sans correctif.
        let peu = suivi_invente(
            1_200,
            &[(2020, 200)],
            &[groupe("essai-pam", "Vulnerable", "Medium", None, &["CVE-2020-80002"])],
        );
        for ici in [&rien, &pam] {
            let c = bilan(&lu(&peu, None, false), ici, 2026, Ok(Kev::default()));
            assert_eq!(
                sans(&c),
                "suivi d'Arch peu tenu depuis 2021 : une CVE absente prouve peu"
            );
        }
        // Tenu, rien d'écarté : vérifié, sans précision.
        let c = bilan(&lu(&tenu, None, false), &pam, 2026, Ok(Kev::default()));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), true));
        // Une faille corrigée en attente : la mise à jour est à faire, vérifiée ; le suivi peu tenu y est dit.
        let corrigee = suivi_invente(
            1_200,
            &[(2020, 200)],
            &[groupe("essai-ssl", "Fixed", "High", Some("2.0-1"), &["CVE-2020-80004"])],
        );
        let ssl = installes(&[("essai-ssl", "1.0-1")]);
        let c = bilan(&lu(&corrigee, None, false), &ssl, 2026, Ok(Kev::default()));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Eleve), true));
        assert!(
            c.message.ends_with(
                " Le suivi d'Arch est peu tenu depuis 2021 : ce qu'il ne signale pas prouve peu. Gardez le \
                           système à jour."
            ),
            "{}",
            c.message
        );
        let en = crate::langue::en_anglais(|| bilan(&lu(&corrigee, None, false), &ssl, 2026, Ok(Kev::default())));
        assert!(
            en.message
                .contains("The Arch tracker has been barely maintained since 2021"),
            "{}",
            en.message
        );
    }

    /// Une variante (un paquet qui fournit un paquet suivi absent sous son nom) n'est pas jugée : dit, jamais « ok » ;
    /// ni une variante d'un paquet « Not affected », ni un paquet installé sous son nom à côté, ni un paquet qui se
    /// fournit lui-même n'en sont.
    #[test]
    fn variantes_dites() {
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[
                groupe("essai-ssh", "Fixed", "High", Some("2.0-1"), &["CVE-2020-80010"]),
                groupe("essai-zip", "Not affected", "High", None, &["CVE-2020-80011"]),
            ],
        );
        let mut ici = installes(&[
            ("essai-ssh-hpn", "1.0-1"),
            ("essai-zip-git", "1.0-1"),
            ("autre", "1.0-1"),
        ]);
        ici[0].fournit = vec!["essai-ssh".into()];
        ici[1].fournit = vec!["essai-zip".into()];
        ici[2].fournit = vec!["autre".into()];
        let c = bilan(&lu(&octets, None, false), &ici, 2026, Ok(Kev::default()));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), false));
        assert_eq!(
            c.message,
            "Aucune faille trouvée dans le suivi d'Arch, mais : 1 paquet(s) variante(s) d'un paquet suivi, non jugé(s)."
        );
        let en = crate::langue::en_anglais(|| bilan(&lu(&octets, None, false), &ici, 2026, Ok(Kev::default())));
        anglais_pur(&en.message);
        // Le paquet suivi installé sous son nom à côté : il est jugé, la variante n'est plus comptée.
        ici.push(installes(&[("essai-ssh", "2.0-1")]).remove(0));
        let c = bilan(&lu(&octets, None, false), &ici, 2026, Ok(Kev::default()));
        assert_eq!((c.probleme, c.verifie), (None, true), "{}", c.message);
    }

    /// Un groupe touché « Vulnerable » sans correctif, dans un suivi peu tenu : la ligne des failles sans correctif,
    /// puis la nuance du suivi peu tenu (elle ne vaut pas que pour « aucune faille »).
    #[test]
    fn peu_tenu_avec_failles_sans_correctif() {
        let octets = suivi_invente(
            1_200,
            &[(2021, 150), (2026, 10)],
            &[groupe("essai-pam", "Vulnerable", "Medium", None, &["CVE-2020-80002"])],
        );
        let ici = installes(&[("essai-pam", "1.0-1")]);
        let c = bilan(&lu(&octets, None, false), &ici, 2026, Ok(Kev::default()));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Info), false));
        assert_eq!(
            c.message,
            "Aucune faille corrigée en attente. 1 faille(s) sans correctif publié touche(nt) 1 paquet(s) : essai-pam. \
             Le suivi d'Arch est peu tenu depuis 2022 : ce qu'il ne signale pas prouve peu. Gardez le système à jour."
        );
        let en = crate::langue::en_anglais(|| bilan(&lu(&octets, None, false), &ici, 2026, Ok(Kev::default())));
        assert!(
            en.message.ends_with(
                "The Arch tracker has been barely maintained since 2022: what it does not report proves little. \
                 Keep the system up to date."
            ),
            "{}",
            en.message
        );
        anglais_pur(&en.message);
    }

    /// Une copie pas à jour sans aucune faille corrigible : non vérifié (la réserve, puis la ligne des failles sans
    /// correctif), jamais « aucune faille corrigée en attente » compté sain ; avec une faille corrigée, la mise à
    /// jour reste dite, la réserve ajoutée.
    #[test]
    fn reserve_sans_faille_corrigible() {
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[
                groupe("essai-pam", "Vulnerable", "Medium", None, &["CVE-2020-80002"]),
                groupe("essai-ssl", "Fixed", "High", Some("2.0-1"), &["CVE-2020-80004"]),
            ],
        );
        let vieille = lu(&octets, Some("copie vieille de 9 jours"), false);
        let ici = installes(&[("essai-pam", "1.0-1")]);
        let c = bilan_avec(&vieille, &ici, 3, 2026, Ok(Kev::default()));
        assert!(!c.verifie);
        assert_eq!(
            c.message,
            "Impossible de vérifier (copie vieille de 9 jours ; 3 paquet(s) de la base de pacman illisible(s) : pas \
             jugé(s)). Aucune faille corrigée en attente. 1 faille(s) sans correctif publié touche(nt) 1 paquet(s) : \
             essai-pam."
        );
        let en = crate::langue::en_anglais(|| bilan_avec(&vieille, &ici, 3, 2026, Ok(Kev::default())));
        assert!(
            en.message
                .contains("3 pacman database entries unreadable: those packages are not judged")
        );
        // Exploitée (KEV) : trouvée, elle est vraie malgré la copie vieille, critique et comptée.
        let kev: Kev = [("CVE-2020-80002".to_string(), None)].into();
        let c = bilan(&vieille, &ici, 2026, Ok(kev));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Critique), true));
        // Une faille corrigée en attente : à faire quoi qu'il manque, la réserve en plus.
        let ici = installes(&[("essai-ssl", "1.0-1")]);
        let c = bilan(&vieille, &ici, 2026, Ok(Kev::default()));
        assert_eq!(c.probleme, Some(Niveau::Eleve));
        assert!(
            c.message.ends_with(" Réserve : copie vieille de 9 jours."),
            "{}",
            c.message
        );
    }

    /// Un groupe touché donne ses CVE une fois : ses paquets les partagent (`Arc`), et les CVE rendues au KEV ne
    /// dépassent pas celles des groupes distincts, même avec 50 groupes de 256 paquets et 1 000 CVE chacun.
    #[test]
    fn cves_partagees_par_groupe() {
        let noms: Vec<String> = (0..256).map(|i| format!("partage-{i}")).collect();
        let cves: Vec<String> = (0..1_000).map(|i| format!("CVE-2026-{}", 10_000 + i)).collect();
        let groupes: Vec<serde_json::Value> = (0..50)
            .map(|g| {
                serde_json::json!({
                    "name": format!("AVG-{g}"), "packages": noms, "status": "Vulnerable", "severity": "High",
                    "type": "unknown", "affected": "1.0-1", "fixed": null, "ticket": null, "issues": cves,
                    "advisories": []
                })
            })
            .collect();
        let octets = suivi_invente(1_200, &[(2026, 200)], &groupes);
        let ici: Vec<natif::PaquetLu> = installes(&noms.iter().map(|n| (n.as_str(), "1.0-1")).collect::<Vec<_>>());
        let l = lu(&octets, None, false);
        let (failles, _) = failles_du_suivi(&l, &ici, 0, 2026);
        assert_eq!(failles.len(), 50 * 256);
        for f in &failles {
            let premier = failles.iter().find(|g| g.groupe == f.groupe).unwrap();
            assert!(std::sync::Arc::ptr_eq(&f.cves, &premier.cves));
        }
        assert_eq!(std::sync::Arc::strong_count(&failles[0].cves), 256);
        let rendues = cves_du_suivi(l, &ici, 0, 2026).unwrap().cves;
        assert_eq!(rendues.len(), 1_000);
        // Les exploitées : une ligne par groupe et par CVE au catalogue, pas par paquet.
        let kev: Kev = [("CVE-2026-10000".to_string(), None)].into();
        assert_eq!(exploitees(&failles, &kev).len(), 1);
    }

    /// Reçu, le suivi sert ; un 503, un serveur muet, une copie de plus d'un mois : non vérifié, la raison et l'âge
    /// dits, jamais « aucune faille ».
    #[test]
    fn injoignable_non_verifie() {
        let lieu = ("essai-suivi-arch-injoignable", "suivi.json");
        propre(lieu);
        let rien = installes(&[("autre-chose", "1.0-1")]);
        // Sans copie : 503, puis un serveur qui se tait.
        let e = recu(
            lieu,
            Some(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()),
        );
        let e = e.err().unwrap();
        assert_eq!(e, "suivi de sécurité d'Arch pas lu : le suivi d'Arch a répondu 503");
        assert!(!impossible(CAT, &e).verifie);
        let e = recu(lieu, None).err().unwrap();
        assert!(e.starts_with("suivi de sécurité d'Arch pas lu : "), "{e}");
        // Reçu : la copie fraîche sert, sans réserve.
        let bonne = suivi_invente(1_200, &[(2020, 300)], &[]);
        let l = recu(lieu, Some(reponse_200(&bonne))).unwrap();
        assert_eq!((l.reserve.as_deref(), l.refusee), (None, false));
        // Vieille de deux jours, puis 503 : elle sert, mais « aucune faille » devient « non vérifié », âge et raison dits.
        crate::socle::cache::vieillir_pour_essai(lieu, Duration::from_hours(49));
        let mal = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let l = recu(lieu, Some(mal.clone())).unwrap();
        assert_eq!(
            l.reserve.as_deref(),
            Some("copie du suivi d'Arch vieille de 2 jours, pas rafraîchie (le suivi d'Arch a répondu 503)")
        );
        let c = bilan(&l, &rien, 2026, Ok(Kev::default()));
        assert!(!c.verifie && c.message.contains("vieille de 2 jours"), "{}", c.message);
        crate::socle::cache::vieillir_pour_essai(lieu, Duration::from_hours(49));
        let en = crate::langue::en_anglais(|| recu(lieu, Some(mal.clone()))).unwrap();
        assert_eq!(
            en.reserve.as_deref(),
            Some("Arch tracker copy 2 days old, not refreshed (the Arch tracker answered 503)")
        );
        anglais_pur(en.reserve.as_deref().unwrap());
        // Plus d'un mois : elle ne sert plus.
        crate::socle::cache::vieillir_pour_essai(lieu, Duration::from_hours(31 * 24));
        let e = recu(lieu, Some(mal.clone())).err().unwrap();
        assert_eq!(
            e,
            "copie du suivi de sécurité d'Arch vieille de 31 jours, rafraîchissement impossible : le suivi d'Arch a \
             répondu 503"
        );
        let e = crate::langue::en_anglais(|| recu(lieu, Some(mal))).err().unwrap();
        anglais_pur(&e);
        propre(lieu);
    }

    /// La garde : une liste reçue sous le plancher (999 groupes), gonflée d'un quart ou rejouée d'une année d'avant
    /// est refusée ; la copie d'avant sert, mais « aucune faille » devient « non vérifié », et le KEV n'en reçoit
    /// aucune CVE.
    #[test]
    fn garde_refuse_non_verifie() {
        let lieu = ("essai-suivi-arch-garde", "suivi.json");
        propre(lieu);
        let rien = installes(&[("autre-chose", "1.0-1")]);
        let bonne = suivi_invente(1_200, &[(2019, 100), (2020, 300)], &[]);
        assert!(recu(lieu, Some(reponse_200(&bonne))).is_ok());
        for (corps, refus) in [
            (suivi_invente(999, &[(2020, 300)], &[]), Invraisemblance::SousPlancher),
            (suivi_invente(1_501, &[(2020, 300)], &[]), Invraisemblance::Gonflee),
            (suivi_invente(1_200, &[(2019, 300)], &[]), Invraisemblance::Recul),
        ] {
            let l = recu(lieu, Some(reponse_200(&corps))).unwrap();
            assert!(l.refusee);
            let reserve = l.reserve.clone().unwrap();
            assert!(
                reserve.starts_with("suivi d'Arch reçu mais refusé (") && reserve.contains(refus.raison()),
                "{reserve}"
            );
            assert_eq!(l.suivi.groupes_lus(), 1_200, "la copie d'avant sert");
            let c = bilan(&l, &rien, 2026, Ok(Kev::default()));
            assert!(!c.verifie, "{}", c.message);
            assert!(cves_du_suivi(l, &rien, 0, 2026).is_err());
            let en = crate::langue::en_anglais(|| recu(lieu, Some(reponse_200(&corps)))).unwrap();
            anglais_pur(en.reserve.as_deref().unwrap());
        }
        // Relecture de FM-3 : le refus n'est pas retéléchargé à l'appel suivant (moins de 15 minutes), il est redit.
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/issues/all.json", ecoute.local_addr().unwrap());
        let l = suivi_de(crate::socle::cache::liste_gardee(
            crate::http::Demande::get(&adresse, Duration::from_secs(1)),
            lieu,
            Duration::ZERO,
            suivi_lisible,
            &GARDE_SUIVI,
        ))
        .unwrap();
        ecoute.set_nonblocking(true).unwrap();
        assert!(
            matches!(ecoute.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "un refus retéléchargé tout de suite"
        );
        assert!(l.refusee && l.suivi.groupes_lus() == 1_200);
        assert!(
            l.reserve
                .as_deref()
                .is_some_and(|r| r.contains(Invraisemblance::Recul.raison()))
        );
        // Une liste qui ne se lit pas comme le suivi n'est pas gardée.
        let l = recu(lieu, Some(reponse_200(b"{\"pas\": \"une liste\"}"))).unwrap();
        assert_eq!(l.suivi.groupes_lus(), 1_200);
        propre(lieu);
    }

    /// Sans Internet : rien ne part vers le serveur local qui compte les connexions ; sans copie, non vérifié avec la
    /// raison ; avec une copie, elle sert avec son âge.
    #[test]
    fn hors_ligne_rien_ne_part() {
        let lieu = ("essai-suivi-arch-hors-ligne", "suivi.json");
        propre(lieu);
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/issues/all.json", ecoute.local_addr().unwrap());
        let demande = || crate::http::Demande::get(&adresse, Duration::from_secs(1));
        let liste = || {
            crate::socle::cache::liste_gardee_selon(true, demande(), lieu, Duration::ZERO, suivi_lisible, &GARDE_SUIVI)
        };
        let l = liste();
        assert_eq!(l.manque, Some(Echec::HorsLigne));
        let e = suivi_de(l).err().unwrap().to_string();
        assert!(e.starts_with("suivi de sécurité d'Arch pas lu : "), "{e}");
        crate::socle::cache::garder(lieu, &suivi_invente(1_200, &[(2020, 300)], &[])).unwrap();
        crate::socle::cache::vieillir_pour_essai(lieu, Duration::from_hours(72));
        let l = suivi_de(liste()).unwrap();
        assert!(
            l.reserve.as_deref().is_some_and(|r| r.contains("vieille de 3 jours")),
            "{:?}",
            l.reserve
        );
        ecoute.set_nonblocking(true).unwrap();
        assert!(
            matches!(ecoute.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "une demande est partie hors ligne"
        );
        propre(lieu);
    }

    /// Posée dans le processus relancé par `hors_ligne_reserves_hors_reseau`.
    const RELANCE_RESERVES: &str = "VANGUARD_ESSAI_RESERVES_HORS_LIGNE";

    /// Relecture de FM-4 (passe 6, verite-bilan-3), par le vrai réglage (`parametres::forcer_hors_ligne`, dans un
    /// processus relancé à part) : une copie seulement vieille du catalogue KEV ou de l'EPSS se dit dans le message
    /// seul, le constat reste vérifié ; une liste figée ou refusée, ou un classement suspect, retire « vérifié » même
    /// alors.
    #[test]
    fn hors_ligne_reserves_hors_reseau() {
        use crate::protection::kev::CopieDEssai as Copie;
        if std::env::var_os(RELANCE_RESERVES).is_none() {
            let s = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "machine::linux::maj::tests_suivi_arch::hors_ligne_reserves_hors_reseau",
                    "--nocapture",
                ])
                .env(RELANCE_RESERVES, "1")
                .env_remove("VANGUARD_HORS_LIGNE")
                .output()
                .unwrap();
            let sortie = String::from_utf8_lossy(&s.stdout);
            assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}");
            assert!(sortie.contains("reserves-hors-ligne-verifie"), "{sortie}");
            return;
        }
        crate::parametres::forcer_hors_ligne();
        assert!(crate::parametres::hors_ligne());
        let octets = suivi_invente(
            1_200,
            &[(2026, 200)],
            &[groupe("essai-pam", "Vulnerable", "Low", None, &["CVE-2020-80002"])],
        );
        let ici = installes(&[("essai-pam", "1.0-1")]);
        let l = lu(&octets, None, false);
        let passe = |reserves: &[&str], meme_hors_ligne: bool, epss: Classement| {
            let (failles, notes) = failles_du_suivi(&l, &ici, 0, 2026);
            let reserves: Vec<String> = reserves.iter().map(|r| (*r).to_string()).collect();
            let c = bilan_complet(Paquets::Pacman, &failles, Some(&notes), HashMap::new, |_| {
                (Ok((Kev::default(), reserves, meme_hors_ligne)), Ok(epss))
            });
            assert!(c.coherent(), "{}", c.message);
            (c.probleme, c.verifie)
        };
        let info = Some(Niveau::Info);
        // Copies seulement vieilles : vérifié.
        let vieille = "copie du catalogue vieille de 3 jours (pas rafraîchie)";
        assert_eq!(passe(&[vieille], false, Classement::default()), (info, true));
        let epss_vieille = Classement::pour_essai(&[], &["copie EPSS vieille de 30 h, pas rafraîchie"]);
        assert_eq!(passe(&[], false, epss_vieille), (info, true));
        // Ce que le réseau coupé n'explique pas : non vérifié.
        let figee = "catalogue pas mis à jour par la CISA depuis 20 jours quand la copie a été prise \
                     (liste figée ou rejouée ?)";
        assert_eq!(passe(&[figee], true, Classement::default()), (info, false));
        let mut suspect = Classement::pour_essai(&[], &[]);
        suspect.suspect = true;
        suspect.sans_score = Some("1 faille(s) sur 1 sans score EPSS".into());
        assert_eq!(passe(&[], false, suspect), (info, false));
        let mut refusee = Classement::pour_essai(&[], &["copie EPSS d'avant gardée : liste reçue refusée"]);
        refusee.meme_hors_ligne = true;
        assert_eq!(passe(&[], false, refusee), (info, false));
        // Passe 7 (recherche-textes-02, verite-bilan-1 et -2) : par le vrai chemin des sources, une cause à la fois, la
        // marque portée par la réserve ou par l'erreur. Pas de copie, ou une copie seulement vieille (15 et 40 jours) :
        // vérifié ; figée (à la prise, dans le délai ou au-delà d'un mois), illisible, au sceau refusé ou datée dans
        // le futur : non vérifié.
        let par_les_sources = |kev, epss| {
            let (failles, notes) = failles_du_suivi(&l, &ici, 0, 2026);
            let c = bilan_complet(Paquets::Pacman, &failles, Some(&notes), HashMap::new, |_| (kev, epss));
            assert!(c.coherent(), "{}", c.message);
            (c.probleme, c.verifie, c.message)
        };
        for (copie, verifie) in [
            (Copie::Aucune, true),
            (Copie::Saine { copie: 15, liste: 1 }, true),
            (Copie::Saine { copie: 40, liste: 1 }, true),
            (Copie::Saine { copie: 1, liste: 20 }, false),
            (Copie::Saine { copie: 1, liste: 40 }, false),
            // Passe 8 (hors-ligne-signaler-01 et -02) : figée à la prise, même si la copie a vieilli depuis ; passé un
            // mois de copie, elle n'est plus lue : une absence de copie, même figée.
            (Copie::Saine { copie: 15, liste: 20 }, false),
            (Copie::Saine { copie: 40, liste: 20 }, true),
            (Copie::Illisible, false),
            (Copie::SceauRefuse, false),
            (Copie::Future, false),
        ] {
            let kev = crate::protection::kev::catalogue_hors_ligne_pour_essai(("essai-maj-kev", "kev.json"), &copie)
                .map(|c| {
                    let k: Kev = c.failles.into_iter().map(|e| (e.cve, e.ajoutee)).collect();
                    (k, c.reserves, c.meme_hors_ligne)
                });
            let (n, v, m) = par_les_sources(kev, Ok(Classement::default()));
            assert_eq!((n, v), (info, verifie), "KEV {copie:?} : {m}");
            let epss = crate::protection::classement_epss::classement_hors_ligne_pour_essai(
                ("essai-maj-epss", "epss_scores.csv.gz"),
                &copie,
            );
            let (n, v, m) = par_les_sources(Ok((Kev::default(), Vec::new(), false)), epss);
            assert_eq!((n, v), (info, verifie), "EPSS {copie:?} : {m}");
        }
        println!("reserves-hors-ligne-verifie");
    }

    /// Posée dans le processus relancé par `hors_ligne_par_le_vrai_reglage`.
    const RELANCE_HORS_LIGNE: &str = "VANGUARD_ESSAI_SUIVI_HORS_LIGNE";

    /// Par le vrai réglage (`parametres::forcer_hors_ligne`, sans retour : dans un processus relancé à part) : le suivi
    /// à sa vraie adresse et les CVE que le KEV reçoit (`kev::cves_ici`) ne demandent rien ; sans copie, non vérifié
    /// avec la raison ; avec une copie de trois jours, elle sert sous sa réserve, que le KEV reçoit aussi.
    #[test]
    fn hors_ligne_par_le_vrai_reglage() {
        if std::env::var_os(RELANCE_HORS_LIGNE).is_none() {
            let s = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "machine::linux::maj::tests_suivi_arch::hors_ligne_par_le_vrai_reglage",
                    "--nocapture",
                ])
                .env(RELANCE_HORS_LIGNE, "1")
                .env_remove("VANGUARD_HORS_LIGNE")
                .output()
                .unwrap();
            let sortie = String::from_utf8_lossy(&s.stdout);
            assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}");
            assert!(sortie.contains("hors-ligne-verifie"), "{sortie}");
            return;
        }
        crate::parametres::forcer_hors_ligne();
        let attendu = crate::parametres::raison_hors_ligne();
        // Hors ligne voulu, une source qui manque se dit dans le message seul : le constat reste vérifié.
        let c = source_manquante(
            alerte("Failles connues", Niveau::Info, "m".to_string()),
            attendu.to_string(),
            false,
        );
        assert!(c.verifie && matches!(c.precision, crate::modele::Precision::Aucune));
        let arch = Paquets::detecter() == Some(Paquets::Pacman);
        // Le dossier des essais est propre à ce processus : aucune copie du suivi.
        let e = suivi().err().unwrap().to_string();
        assert!(e.contains(attendu), "{e}");
        let ici = crate::protection::kev::cves_ici();
        assert!(ici.is_err(), "{ici:?}");
        if arch {
            assert!(ici.unwrap_err().to_string().contains(attendu));
        }
        crate::socle::cache::garder(SUIVI_LIEU, &suivi_invente(1_200, &[(2020, 300)], &[])).unwrap();
        crate::socle::cache::vieillir_pour_essai(SUIVI_LIEU, Duration::from_hours(72));
        let l = suivi().unwrap();
        let reserve = l.reserve.clone().unwrap();
        assert!(
            reserve.contains("vieille de 3 jours") && reserve.contains(attendu),
            "{reserve}"
        );
        if arch && natif::paquets_pacman_et_rates().is_some_and(|(p, r)| !p.is_empty() || !r.is_empty()) {
            let ici = crate::protection::kev::cves_ici().unwrap();
            assert_eq!(ici.reserves.first(), Some(&reserve), "{:?}", ici.reserves);
        }
        println!("hors-ligne-verifie");
    }

    /// Des groupes écartés par le lecteur empêchent le « ok » : dits en information.
    #[test]
    fn groupes_ecartes_dits() {
        let mut octets = suivi_invente(1_200, &[(2026, 200)], &[]);
        octets.pop();
        octets.extend_from_slice(b",{\"packages\":[\"Mauvais\"]}]");
        let rien = installes(&[("autre-chose", "1.0-1")]);
        let c = bilan(&lu(&octets, None, false), &rien, 2026, Ok(Kev::default()));
        assert_eq!(c.probleme, Some(Niveau::Info));
        assert_eq!(
            c.message,
            "Aucune faille trouvée dans le suivi d'Arch, mais : 1 entrée(s) du suivi d'Arch illisible(s), écartée(s) \
             : pas vérifiée(s)."
        );
        let en = crate::langue::en_anglais(|| bilan(&lu(&octets, None, false), &rien, 2026, Ok(Kev::default())));
        anglais_pur(&en.message);
    }
}
