//! Gaming sous Linux : les paquets de base pour jouer (Steam, pilotes Vulkan 32 et 64 bits, GameMode, MangoHud,
//! Gamescope, Wine, Lutris, Heroic, ProtonUp-Qt, règles des manettes) et deux réglages utiles (vm.max_map_count,
//! module ntsync). Le pilote NVIDIA lui-même n'est jamais installé ici : une erreur casse l'affichage ; seules ses
//! bibliothèques 32 bits le sont quand il est déjà en place.

use std::collections::HashSet;
use std::path::Path;

use super::{Element, element, proposer};
use crate::machine::linux::natif::present;
use crate::machine::linux::paquets::{flatpak_installe, installer_flatpak, installes_parmi, noms_installes};
use crate::machine::linux::{Paquets, natif};
use crate::optimiser::Geste;
use crate::ui::*;

/// Fabricant de la carte graphique principale, lu dans /sys (sans lspci).
#[derive(Debug, PartialEq, Clone, Copy)]
enum Carte {
    Nvidia,
    Amd,
    Intel,
    Inconnue,
}

fn carte_graphique() -> Carte {
    let mut trouvee = Carte::Inconnue;
    for e in std::fs::read_dir("/sys/class/drm").into_iter().flatten().flatten() {
        let fabricant = std::fs::read_to_string(e.path().join("device/vendor")).unwrap_or_default();
        match fabricant.trim() {
            // Une carte dédiée l'emporte sur la puce graphique intégrée du processeur.
            "0x10de" => return Carte::Nvidia,
            "0x1002" => trouvee = Carte::Amd,
            "0x8086" if trouvee == Carte::Inconnue => trouvee = Carte::Intel,
            _ => {}
        }
    }
    trouvee
}

fn reussit(cmd: &str, args: &[&str]) -> bool {
    crate::commande::lancer(crate::commande::par_le_systeme(cmd).args(args), 20).is_some_and(|r| r.code == Some(0))
}

/// Le module `nom` existe-t-il pour le noyau en service (ce que vérifiait `modinfo`) ? Il est soit compilé dans le
/// noyau (modules.builtin), soit un fichier .ko listé dans modules.dep. `None` si aucune des deux listes ne se lit.
fn module_existe(nom: &str) -> Option<bool> {
    let version = crate::socle::lire_texte("/proc/sys/kernel/osrelease").ok()?;
    let version = version.trim();
    ["/lib/modules", "/usr/lib/modules"].iter().find_map(|d| {
        let dossier = Path::new(d).join(version);
        let listes: Vec<String> = ["modules.builtin", "modules.dep"]
            .iter()
            .filter_map(|f| std::fs::read_to_string(dossier.join(f)).ok())
            .collect();
        (!listes.is_empty()).then(|| listes.iter().any(|l| module_dans(l, nom)))
    })
}

/// Une ligne de modules.builtin (« kernel/drivers/misc/ntsync.ko ») ou de modules.dep (« kernel/…/ntsync.ko.zst:
/// dépendances ») : le nom du module est celui du fichier, sans « .ko » ni compression. Le noyau tient « - » et
/// « _ » pour le même caractère dans un nom de module.
fn module_dans(liste: &str, nom: &str) -> bool {
    let normal = |n: &str| n.replace('-', "_");
    let cherche = normal(nom);
    liste.lines().any(|l| {
        let fichier = l
            .split(':')
            .next()
            .unwrap_or_default()
            .rsplit('/')
            .next()
            .unwrap_or_default();
        fichier
            .split_once(".ko")
            .is_some_and(|(module, reste)| (reste.is_empty() || reste.starts_with('.')) && normal(module) == cherche)
    })
}

/// Un composant en paquets de la distribution : `None` si la distribution n'en a pas de nom connu.
fn composant(
    gestion: Paquets,
    connus: Option<&HashSet<String>>,
    titre: &str,
    pourquoi: &str,
    noms: (&[&str], &[&str], &[&str], &[&str]),
) -> Option<Element> {
    let paquets = match gestion {
        Paquets::Pacman => noms.0,
        Paquets::Apt => noms.1,
        Paquets::Dnf => noms.2,
        Paquets::Zypper => noms.3,
    };
    if paquets.is_empty() {
        return None;
    }
    Some(element(
        titre,
        pourquoi,
        Some(installes_parmi(connus, gestion, paquets)),
        vec![gestion.installer(&paquets.join(" "))],
    ))
}

/// Une lecture incertaine ne doit proposer aucune commande, même si la ligne est cochée à la main.
fn inconnu(titre: &'static str, raison: &'static str) -> Element {
    let mut el = element(titre, raison, None, vec![]);
    el.deconseille = Some(tr!("Aucun changement proposé.", "No change offered."));
    el
}

/// Numéro de l'en-tête et état du dépôt. Une seule section, sans directive active qui changerait de dépôt.
/// raccourci : pour activer un modèle personnalisé, il faudra en reconnaître et en vérifier les directives.
fn section_multilib(conf: &str) -> Option<(usize, bool)> {
    fn commentaire(ligne: &str) -> Option<&str> {
        ligne.strip_prefix('#').map(|l| l.trim_start_matches([' ', '\t']))
    }
    // lines() retire aussi le retour de chariot, alors que sed le garderait.
    if conf.contains(['\r', '\0']) {
        return None;
    }
    let mut sections = conf.lines().enumerate().filter(|(_, ligne)| {
        ligne
            .trim_start_matches(['#', ' ', '\t'])
            .split('#')
            .next()
            .is_some_and(|s| s.trim() == "[multilib]")
    });
    let (i, entete) = sections.next()?;
    if sections.next().is_some() {
        return None;
    }
    let ligne = i.checked_add(1)?;
    let mut suite = conf.lines().skip(ligne);
    if entete.trim() == "[multilib]" {
        let present = suite.map(str::trim).take_while(|l| !l.starts_with('[')).any(|l| {
            l.split('#')
                .next()
                .and_then(|directive| directive.split_once('='))
                .is_some_and(|(cle, valeur)| matches!(cle.trim(), "Include" | "Server") && !valeur.trim().is_empty())
        });
        return present.then_some((ligne, true));
    }
    if commentaire(entete) != Some("[multilib]")
        || commentaire(suite.next()?) != Some("Include = /etc/pacman.d/mirrorlist")
        || suite
            .map(str::trim)
            .take_while(|l| !l.starts_with('['))
            .any(|l| !l.is_empty() && !l.starts_with('#'))
    {
        return None;
    }
    Some((ligne, false))
}

fn multilib(conf: Option<&str>, omarchy: bool) -> Element {
    let titre = tr!(
        "Dépôt multilib (paquets 32 bits)",
        "multilib repository (32-bit packages)"
    );
    let Some((ligne, actif)) = conf.and_then(section_multilib) else {
        return inconnu(
            titre,
            tr!(
                "État inconnu. Vérifiez la section [multilib] dans /etc/pacman.conf.",
                "Unknown state. Check the [multilib] section in /etc/pacman.conf."
            ),
        );
    };
    // N ne joint que la ligne suivante. Revérifier les deux lignes ensemble au moment d'écrire :
    // même si le fichier a changé depuis la lecture, aucune autre section ne peut être décommentée.
    let paire = r"^#[[:blank:]]*\[multilib\]\n#[[:blank:]]*Include = /etc/pacman\.d/mirrorlist$";
    let script = format!(r"{ligne}{{N;s|{paire}|[multilib]\nInclude = /etc/pacman.d/mirrorlist|;}}");
    let argument = crate::commande::sh_chaine(&script);
    let activer = format!(r"sudo sed -i {argument} /etc/pacman.conf && grep -Fxq '[multilib]' /etc/pacman.conf");
    element(
        titre,
        tr!(
            "Steam et la plupart des jeux Windows ont besoin des bibliothèques 32 bits. Le système se met à jour en même temps, comme Arch le demande.",
            "Steam and most Windows games need the 32-bit libraries. The system is updated at the same time, as Arch requires."
        ),
        Some(actif),
        vec![
            activer,
            // Relire la base sans mettre à jour les paquets laisserait Arch dans un état partiellement mis à jour.
            if omarchy { "omarchy update" } else { "sudo pacman -Syu" }.into(),
        ],
    )
}

fn composants(gestion: Paquets) -> Vec<Element> {
    // La base des paquets lue une fois pour tous les composants.
    let noms = noms_installes(gestion);
    let connus = noms.as_ref();
    let mut l = Vec::new();
    // Paquets 32 bits : Steam et la plupart des jeux en ont besoin.
    match gestion {
        Paquets::Pacman => l.push(multilib(
            std::fs::read_to_string("/etc/pacman.conf").ok().as_deref(),
            crate::machine::linux::omarchy(),
        )),
        Paquets::Apt => l.push(element(
            tr!(
                "Architecture i386 (paquets 32 bits)",
                "i386 architecture (32-bit packages)"
            ),
            tr!(
                "Steam et la plupart des jeux Windows ont besoin des bibliothèques 32 bits.",
                "Steam and most Windows games need the 32-bit libraries."
            ),
            // /var/lib/dpkg/arch tient la liste des architectures ; dpkg en secours, quand le fichier manque.
            Some(natif::architectures_dpkg().map_or_else(
                || {
                    crate::commande::lancer(
                        crate::commande::par_le_systeme("dpkg").arg("--print-foreign-architectures"),
                        10,
                    )
                    .is_some_and(|r| r.sortie.contains("i386"))
                },
                |a| a.iter().any(|x| x == "i386"),
            )),
            vec!["sudo dpkg --add-architecture i386".into(), "sudo apt-get update".into()],
        )),
        _ => {}
    }
    // Steam : paquet de la distribution, ou Flatpak là où il n'y en a pas de simple.
    match gestion {
        Paquets::Pacman | Paquets::Apt => l.extend(composant(
            gestion,
            connus,
            "Steam",
            tr!(
                "La bibliothèque de jeux, avec Proton pour lancer les jeux Windows.",
                "The game library, with Proton to run Windows games."
            ),
            (&["steam"], &["steam-installer"], &[], &[]),
        )),
        _ => l.push(element(
            "Steam (Flatpak)",
            tr!(
                "La bibliothèque de jeux, avec Proton pour lancer les jeux Windows.",
                "The game library, with Proton to run Windows games."
            ),
            Some(flatpak_installe("com.valvesoftware.Steam")),
            installer_flatpak("com.valvesoftware.Steam"),
        )),
    }
    // Pilotes Vulkan 32 et 64 bits selon la carte (DXVK et VKD3D traduisent DirectX en Vulkan).
    let vulkan = tr!(
        "Les jeux Windows passent par Vulkan (DXVK, VKD3D) : il faut le pilote Vulkan en 64 et en 32 bits.",
        "Windows games go through Vulkan (DXVK, VKD3D): the Vulkan driver is needed in 64 and 32 bits."
    );
    match (gestion, carte_graphique()) {
        (Paquets::Pacman, Carte::Nvidia) => {
            if installes_parmi(connus, gestion, &["nvidia-utils"]) {
                l.extend(composant(
                    gestion,
                    connus,
                    tr!("Vulkan NVIDIA 32 bits", "NVIDIA Vulkan 32-bit"),
                    vulkan,
                    (&["lib32-nvidia-utils", "lib32-vulkan-icd-loader"], &[], &[], &[]),
                ));
            } else {
                let mut el = element(
                    tr!("Pilote NVIDIA", "NVIDIA driver"),
                    tr!(
                        "Pilote absent : installez-le avec l'outil de votre distribution (sous Omarchy, il est installé d'office).",
                        "Driver missing: install it with your distribution's tool (Omarchy installs it by default)."
                    ),
                    Some(false),
                    Vec::new(),
                );
                el.deconseille = Some(tr!(
                    "à installer avec l'outil de votre distribution",
                    "install it with your distribution's tool"
                ));
                l.push(el);
            }
        }
        (Paquets::Pacman, Carte::Amd) => l.extend(composant(
            gestion,
            connus,
            "Vulkan AMD (RADV)",
            vulkan,
            (
                &[
                    "vulkan-radeon",
                    "lib32-vulkan-radeon",
                    "vulkan-icd-loader",
                    "lib32-vulkan-icd-loader",
                ],
                &[],
                &[],
                &[],
            ),
        )),
        (Paquets::Pacman, Carte::Intel) => l.extend(composant(
            gestion,
            connus,
            "Vulkan Intel",
            vulkan,
            (
                &[
                    "vulkan-intel",
                    "lib32-vulkan-intel",
                    "vulkan-icd-loader",
                    "lib32-vulkan-icd-loader",
                ],
                &[],
                &[],
                &[],
            ),
        )),
        (Paquets::Apt | Paquets::Dnf | Paquets::Zypper, Carte::Amd | Carte::Intel) => l.extend(composant(
            gestion,
            connus,
            "Vulkan (Mesa)",
            vulkan,
            (
                &[],
                &[
                    "mesa-vulkan-drivers",
                    "mesa-vulkan-drivers:i386",
                    "libvulkan1",
                    "libvulkan1:i386",
                ],
                &[
                    "mesa-vulkan-drivers",
                    "mesa-vulkan-drivers.i686",
                    "vulkan-loader",
                    "vulkan-loader.i686",
                ],
                &["libvulkan_radeon", "libvulkan_intel", "libvulkan1"],
            ),
        )),
        _ => {}
    }
    l.extend(composant(
        gestion,
        connus,
        "GameMode",
        tr!(
            "Donne la priorité au jeu (processeur, carte graphique) pendant qu'il tourne.",
            "Gives the game priority (processor, graphics card) while it runs."
        ),
        (
            &["gamemode", "lib32-gamemode"],
            &["gamemode"],
            &["gamemode"],
            &["gamemode"],
        ),
    ));
    l.extend(composant(
        gestion,
        connus,
        "MangoHud",
        tr!(
            "Affiche en jeu les images par seconde, les températures et la charge.",
            "Shows frames per second, temperatures and load in game."
        ),
        (
            &["mangohud", "lib32-mangohud"],
            &["mangohud"],
            &["mangohud"],
            &["mangohud"],
        ),
    ));
    l.extend(composant(
        gestion,
        connus,
        "Gamescope",
        tr!(
            "Fenêtre de jeu dédiée (mise à l'échelle, limite d'images, HDR), celle du Steam Deck.",
            "Dedicated game window (scaling, frame limit, HDR), the one used on the Steam Deck."
        ),
        (&["gamescope"], &["gamescope"], &["gamescope"], &["gamescope"]),
    ));
    l.extend(composant(
        gestion,
        connus,
        "Wine + winetricks",
        tr!(
            "Pour les jeux et lanceurs hors Steam (Battle.net, Ubisoft…).",
            "For games and launchers outside Steam (Battle.net, Ubisoft…)."
        ),
        (
            &["wine", "winetricks"],
            &["wine", "winetricks"],
            &["wine", "winetricks"],
            &["wine", "winetricks"],
        ),
    ));
    l.extend(composant(
        gestion,
        connus,
        "Lutris",
        tr!(
            "Installe et lance les jeux hors Steam (Battle.net, EA, Ubisoft, émulateurs).",
            "Installs and runs games outside Steam (Battle.net, EA, Ubisoft, emulators)."
        ),
        (&["lutris"], &["lutris"], &["lutris"], &["lutris"]),
    ));
    if !present("flatpak") {
        l.extend(composant(
            gestion,
            connus,
            tr!("Flatpak (pour Heroic et ProtonUp-Qt)", "Flatpak (for Heroic and ProtonUp-Qt)"),
            tr!(
                "Magasin d'applications de toutes les distributions : Heroic (Epic, GOG) et ProtonUp-Qt s'y installent sans mot de passe.",
                "App store for every distribution: Heroic (Epic, GOG) and ProtonUp-Qt install from it without a password."
            ),
            (&["flatpak"], &["flatpak"], &["flatpak"], &["flatpak"]),
        ));
    }
    if present("flatpak") {
        l.push(element(
            "Heroic Games Launcher (Flatpak)",
            tr!(
                "Les jeux Epic Games et GOG, avec Proton.",
                "Epic Games and GOG games, with Proton."
            ),
            Some(flatpak_installe("com.heroicgameslauncher.hgl")),
            installer_flatpak("com.heroicgameslauncher.hgl"),
        ));
        let maison = crate::socle::maison();
        let ge_proton = std::fs::read_dir(maison.join(".local/share/Steam/compatibilitytools.d"))
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("GE-Proton"));
        l.push(element(
            "ProtonUp-Qt (Flatpak)",
            tr!(
                "Installe et met à jour GE-Proton, souvent meilleur que Proton pour les jeux récents.",
                "Installs and updates GE-Proton, often better than Proton for recent games."
            ),
            Some(ge_proton || flatpak_installe("net.davidotek.pupgui2")),
            installer_flatpak("net.davidotek.pupgui2"),
        ));
    }
    // Règles udev des manettes (Steam, PlayStation, Xbox) : le paquet steam d'Arch les fournit déjà.
    l.extend(composant(
        gestion,
        connus,
        tr!("Règles des manettes", "Controller rules"),
        tr!(
            "Permet aux jeux de reconnaître les manettes (Steam, PlayStation, Xbox, Switch).",
            "Lets games recognize controllers (Steam, PlayStation, Xbox, Switch)."
        ),
        (&[], &["steam-devices"], &["steam-devices"], &[]),
    ));
    l
}

/// Les fichiers de Vanguard, à son nom : jamais 80-gamer.conf ou ntsync.conf, que la personne ou sa distribution ont pu
/// écrire avant lui et qu'il écraserait sans pouvoir les rendre.
pub(crate) const SYSCTL_JEUX: &str = "/etc/sysctl.d/80-vanguard-jeux.conf";
pub(crate) const NTSYNC_CONF: &str = "/etc/modules-load.d/vanguard-ntsync.conf";

/// Un fichier que Vanguard pose dans /etc, noté sous son nom d'aujourd'hui ou sous l'ancien (note écrite avant le
/// changement de nom, `passage`).
fn fichier_de_vanguard(nom: &str) -> bool {
    [SYSCTL_JEUX, NTSYNC_CONF]
        .iter()
        .any(|f| crate::passage::les_deux(f).iter().any(|n| n == nom))
}

/// Une valeur notée par jeux.json, dans la forme d'Optimiser : son geste et sa valeur (le contenu d'un fichier, la
/// valeur du noyau, « charge » pour un module chargé). `None` : un nom que Vanguard n'a jamais noté.
pub(super) fn convertir(nom: &str, v: Option<&str>) -> Option<(Geste, Option<String>)> {
    let geste = match nom {
        "vm.max_map_count" => Geste::sysctl(nom),
        "ntsync" => Geste::module(nom),
        n if fichier_de_vanguard(n) => Geste::fichier(n),
        _ => return None,
    };
    Some((geste, v.map(str::to_string)))
}

fn limite_memoire(texte: Option<&str>) -> Element {
    // vm.max_map_count : certains jeux récents (Hogwarts Legacy, Starfield, CS2…) plantent sous la valeur de SteamOS.
    let Some(actuel) = texte.and_then(|t| t.trim().parse::<i32>().ok()).filter(|&n| n > 0) else {
        return inconnu(
            "vm.max_map_count",
            tr!(
                "Limite de mémoire inconnue. Vérifiez /proc/sys/vm/max_map_count.",
                "Unknown memory limit. Check /proc/sys/vm/max_map_count."
            ),
        );
    };
    element(
        trf!(
            "vm.max_map_count (actuel : {actuel})",
            "vm.max_map_count (current: {actuel})"
        ),
        tr!(
            "Certains jeux récents plantent si cette limite de mémoire est basse ; SteamOS utilise 2147483642.",
            "Some recent games crash if this memory limit is low; SteamOS uses 2147483642."
        ),
        Some(actuel >= 1_048_576),
        vec![
            format!("echo 'vm.max_map_count = 2147483642' | sudo tee {SYSCTL_JEUX} >/dev/null"),
            format!("sudo sysctl -p {SYSCTL_JEUX} >/dev/null"),
        ],
    )
    .annulable(
        "max_map_count",
        vec![Geste::fichier(SYSCTL_JEUX), Geste::sysctl("vm.max_map_count")],
    )
}

fn reglages() -> Vec<Element> {
    let mut l = vec![limite_memoire(
        crate::socle::lire_texte("/proc/sys/vm/max_map_count").ok().as_deref(),
    )];
    // ntsync : synchronisation de Wine/Proton faite par le noyau (Linux 6.14 et plus), plus rapide.
    let module_present = module_existe("ntsync").unwrap_or_else(|| reussit("modinfo", &["ntsync"]));
    if module_present || Path::new("/dev/ntsync").exists() {
        l.push(element(
            tr!("Module ntsync (Wine plus rapide)", "ntsync module (faster Wine)"),
            tr!(
                "Le noyau gère la synchronisation de Wine et Proton récents : moins de saccades dans certains jeux.",
                "The kernel handles synchronization for recent Wine and Proton: less stutter in some games."
            ),
            Some(Path::new("/dev/ntsync").exists()),
            vec![
                format!("echo ntsync | sudo tee {NTSYNC_CONF} >/dev/null"),
                "sudo modprobe ntsync".into(),
            ],
        )
        .annulable("ntsync", vec![Geste::fichier(NTSYNC_CONF), Geste::module("ntsync")]));
    }
    l
}

pub(super) fn menu() {
    let Some(gestion) = Paquets::detecter() else {
        let inconnu = tr!(
            "Gestionnaire de paquets non reconnu (pacman, apt, dnf ou zypper attendu).",
            "Package manager not recognized (pacman, apt, dnf or zypper expected)."
        );
        afficher_aligne("  ✖ ", inconnu, 4, "");
        return;
    };
    match super::choisir_liste(
        (
            tr!("Paquets de base pour jouer", "Base packages for gaming"),
            tr!("Steam, Vulkan, GameMode, Wine…", "Steam, Vulkan, GameMode, Wine…"),
        ),
        (
            tr!("Réglages du système pour jouer", "System settings for gaming"),
            "vm.max_map_count, ntsync",
        ),
        None,
    )
    .as_deref()
    {
        Some("1") => {
            trp!(
                "  {GRIS}Lecture des paquets installés…{RESET}",
                "  {GRIS}Reading installed packages…{RESET}"
            );
            // Dépôt ajouté, mise à jour complète, architecture i386 : un point de restauration d'abord.
            proposer(
                tr!("Paquets de base pour jouer", "Base packages for gaming"),
                &composants(gestion),
                true,
            );
        }
        Some("2") => proposer(
            tr!("Réglages du système pour jouer", "System settings for gaming"),
            &reglages(),
            true,
        ),
        Some("3") => super::remettre(),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_du_noyau_lu_dans_ses_listes() {
        let dep = "kernel/drivers/misc/ntsync.ko.zst:\nkernel/fs/fuse/fuse.ko.zst: kernel/lib/x.ko.zst\n";
        assert!(module_dans(dep, "ntsync"));
        assert!(module_dans("kernel/drivers/misc/nt_sync.ko\n", "nt-sync"));
        assert!(!module_dans(dep, "ntsy"));
        assert!(!module_dans(dep, "x.ko"));
        assert!(!module_dans("", "ntsync"));
    }

    /// Sur cet ordinateur, la liste des modules lue donne la même réponse que modinfo, quand il est là.
    #[test]
    fn comme_modinfo() {
        if present("modinfo")
            && let Some(lu) = module_existe("ntsync")
        {
            assert_eq!(lu, reussit("modinfo", &["ntsync"]));
        }
    }

    /// Chaque ligne tient dans la liste à cocher, et chaque commande est du shell valide.
    #[test]
    fn listes_de_cette_machine() {
        let mut l = reglages();
        if let Some(g) = Paquets::detecter() {
            l.extend(composants(g));
        }
        super::super::tests::tient_dans_la_liste(&l);
        for c in l.iter().flat_map(|el| &el.commandes) {
            assert!(
                std::process::Command::new("bash")
                    .args(["-n", "-c", c])
                    .status()
                    .unwrap()
                    .success(),
                "{c}"
            );
        }
        // La mise à jour partielle d'Arch (« pacman -Sy » sans « u ») n'est jamais proposée.
        assert!(
            !l.iter()
                .flat_map(|el| &el.commandes)
                .any(|c| c.contains("pacman -Sy") && !c.contains("-Syu"))
        );
    }

    // Vanguard n'écrit que dans ses propres fichiers : un 80-gamer.conf ou un ntsync.conf posé par la personne ou sa
    // distribution n'est jamais écrasé.
    #[test]
    fn fichiers_existants_gardes() {
        for c in reglages().iter().flat_map(|el| &el.commandes) {
            assert!(
                !c.contains("80-gamer.conf") && !c.contains("modules-load.d/ntsync.conf"),
                "{c}"
            );
        }
        assert!(SYSCTL_JEUX.contains("vanguard") && NTSYNC_CONF.contains("vanguard"));
    }

    /// Les notes de jeux.json se convertissent en gestes d'Optimiser, sous le nom d'aujourd'hui comme sous l'ancien ;
    /// un nom jamais noté par Vanguard ne se convertit pas.
    #[test]
    fn notes_d_avant_converties() {
        assert_eq!(
            convertir("vm.max_map_count", Some("65530")),
            Some((Geste::sysctl("vm.max_map_count"), Some("65530".into())))
        );
        assert_eq!(convertir("ntsync", None), Some((Geste::module("ntsync"), None)));
        let ancien = crate::passage::les_deux(SYSCTL_JEUX)[1].clone();
        assert_eq!(
            convertir(&ancien, Some("vm.max_map_count = 262144\n")),
            Some((Geste::fichier(&ancien), Some("vm.max_map_count = 262144\n".into())))
        );
        assert_eq!(convertir("/etc/sysctl.d/99-autre.conf", None), None);
    }

    /// jeux.json est dans le dossier du compte : un contenu d'avant qui n'est pas celui que Vanguard écrit (une
    /// commande lancée à chaque plantage, un module choisi, une limite qui bloquerait tout programme) n'est jamais
    /// réécrit en root dans /etc. La reprise par le mécanisme commun le refuse, comme la remise.
    #[test]
    fn contenu_d_avant_etranger_jamais_reecrit() {
        use crate::optimiser::linux::Changement;
        let admis = |nom: &str, contenu: &str| {
            let (g, v) = convertir(nom, Some(contenu)).expect("un fichier de Vanguard");
            Changement::depuis_geste(&g.0).is_some_and(|c| c.valeur_admise(v.as_deref()))
        };
        assert!(!admis(SYSCTL_JEUX, "kernel.core_pattern=|/home/bob/x\n"));
        assert!(!admis(
            SYSCTL_JEUX,
            "vm.max_map_count = 262144\nkernel.core_pattern=|/home/bob/x\n"
        ));
        assert!(!admis(SYSCTL_JEUX, "vm.max_map_count = 0\n"));
        assert!(admis(SYSCTL_JEUX, "vm.max_map_count = 262144\n"));
        assert!(!admis(NTSYNC_CONF, "evil\n"));
        assert!(admis(NTSYNC_CONF, "ntsync\n"));
        let (g, v) = convertir("vm.max_map_count", Some("0")).unwrap();
        assert!(!Changement::depuis_geste(&g.0).is_some_and(|c| c.valeur_admise(v.as_deref())));
    }

    #[test]
    fn multilib_ne_touche_que_ses_deux_lignes() {
        let dossier = crate::essais::Jetable::nouveau("multilib");
        let chemin = dossier.join("pacman.conf");
        let suite = "#[autre]\n#Include = fictif\n";
        for espace in ["", " ", "\t"] {
            let conf = format!("[core]\n#[multilib]\n#{espace}Include = /etc/pacman.d/mirrorlist\n{suite}");
            let el = multilib(Some(&conf), false);
            assert_eq!(el.fait, Some(false));
            assert_eq!(el.commandes[1], "sudo pacman -Syu");
            // Exécute seulement le programme de sed sur une copie jetable, sans droits.
            let script = el.commandes[0]
                .strip_prefix("sudo sed -i '")
                .unwrap()
                .split_once("' /etc/pacman.conf")
                .unwrap()
                .0;
            let appliquer = |texte: &str| {
                std::fs::write(&chemin, texte).unwrap();
                let mut sed = crate::commande::par_le_systeme("sed");
                let sortie = crate::commande::lancer(sed.args(["-i", script]).arg(&chemin), 5).unwrap();
                assert_eq!(sortie.code, Some(0), "{}", sortie.erreurs);
                std::fs::read_to_string(&chemin).unwrap()
            };
            assert_eq!(
                appliquer(&conf),
                format!("[core]\n[multilib]\nInclude = /etc/pacman.d/mirrorlist\n{suite}")
            );
            // Entre la présentation et la confirmation, l'une des deux lignes a changé.
            for change in [conf.replace("multilib", "tiers"), conf.replace("mirrorlist", "autre")] {
                assert_eq!(appliquer(&change), change);
            }
        }
    }

    #[test]
    fn multilib_ambigu_ou_illisible_ne_propose_aucune_ecriture() {
        let standard = "#[multilib]\n#Include = /etc/pacman.d/mirrorlist\n";
        let double = standard.repeat(2);
        for texte in [
            None,
            Some(""),
            Some("#[multilib]\n#[autre]\n#Include = fictif\n"),
            Some("#[multilib]\n#Include = /autre\n"),
            Some(double.as_str()),
            Some("#[multilib]\r\n#Include = /etc/pacman.d/mirrorlist\r\n"),
            Some("[multilib]\nInclude = # sans chemin\n"),
            Some("[multilib]\n#Include = /etc/pacman.d/mirrorlist\n"),
            Some("#[multilib]\n#Include = /etc/pacman.d/mirrorlist\nServer = autre\n"),
            Some("[multilib]\nInclude = autre\n#[multilib]\n#Include = /etc/pacman.d/mirrorlist\n"),
        ] {
            let el = multilib(texte, true);
            assert_eq!(el.fait, None, "{texte:?}");
            assert_eq!(el.commandes, Vec::<String>::new(), "{texte:?}");
            assert!(!super::super::case(&el).recommandee);
            super::super::tests::tient_dans_la_liste(&[el]);
        }
        let el = multilib(Some(standard), true);
        assert_eq!(el.commandes[1], "omarchy update");
        assert!(super::super::case(&el).recommandee);
    }

    #[test]
    fn limite_illisible_sans_zero_invente() {
        for texte in [None, Some(""), Some("inconnu\n"), Some("0")] {
            let el = limite_memoire(texte);
            assert_eq!(el.fait, None);
            assert!(!el.titre.contains('0'));
            assert_eq!(el.commandes, Vec::<String>::new(), "{texte:?}");
            assert!(!super::super::case(&el).recommandee);
            super::super::tests::tient_dans_la_liste(&[el]);
        }
        let basse = limite_memoire(Some("65530\n"));
        assert_eq!(basse.fait, Some(false));
        assert!(super::super::case(&basse).recommandee && basse.titre.contains("65530"));
        assert_eq!(limite_memoire(Some("1048576")).fait, Some(true));
    }

    #[test]
    fn depot_multilib() {
        let conf = "[core]\nInclude = x\n\n[multilib]\nInclude = /etc/pacman.d/mirrorlist\n";
        let actif = multilib(Some(conf), false);
        assert_eq!(actif.fait, Some(true));
        assert!(super::super::case(&actif).fixe);
        let inactif = "[core]\n#[multilib]\n#Include = /etc/pacman.d/mirrorlist\n";
        assert_eq!(multilib(Some(inactif), false).fait, Some(false));
    }
}
