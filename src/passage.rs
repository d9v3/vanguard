//! Passage de l'ancien nom à Vanguard. Le programme s'appelait autrement jusqu'à la 0.78 : ce qu'une version d'avant a
//! posé sur un ordinateur porte encore cet ancien nom (dossier des données, minuteries, tâches planifiées, raccourcis,
//! règles du pare-feu, dossiers sur les disques, fichiers posés par une correction). Ce module est le seul endroit du
//! code qui le connaît : au premier lancement, il reprend ce qui peut l'être, et il aide les autres modules à
//! reconnaître le reste, pour pouvoir encore l'annuler ou le retirer. Rien ne se perd, même sur un ordinateur oublié.
//! Le garde des lancements (service vanguard-garde, /etc/vanguard, /opt/vanguard, /var/lib/vanguard) est né
//! après le changement de nom : il n'a pas d'ancien nom, rien à reprendre ici ; « Retirer Vanguard » le propose.
//! À retirer à la 1.0.

use std::path::{Path, PathBuf};

use crate::ui::*;

/// L'ancien nom d'un nom de Vanguard, dans la même casse : « vanguard-surveillance » → son équivalent d'avant.
pub(crate) fn ancien(nom: &str) -> String {
    nom.replace("VANGUARD", "GARDIEN")
        .replace("Vanguard", "Gardien")
        .replace("vanguard", "gardien")
}

/// Le nom et son ancien équivalent, pour reconnaître l'un ou l'autre.
pub(crate) fn les_deux(nom: &str) -> [String; 2] {
    [nom.to_string(), ancien(nom)]
}

/// Le nom et son ancien équivalent en liste PowerShell (« 'a','b' »), pour un paramètre qui accepte plusieurs noms.
#[cfg(any(windows, test))]
pub(crate) fn liste_ps(nom: &str) -> String {
    les_deux(nom)
        .iter()
        .map(|n| format!("'{}'", crate::commande::ps_texte(n)))
        .collect::<Vec<_>>()
        .join(",")
}

/// Une variable d'environnement de Vanguard, ou à défaut son ancien nom : une clé HIBP ou une langue posée avant le
/// changement de nom continue de servir.
pub(crate) fn variable(nom: &str) -> Option<String> {
    std::env::var(nom).ok().or_else(|| std::env::var(ancien(nom)).ok())
}

/// Un fichier JSON de Vanguard (sauvegarde des données, manifeste de la clé) écrit sous l'ancien nom : son format et
/// ses champs reprennent le nouveau. Rien ne change pour un autre fichier.
pub(crate) fn reprendre_format(valeur: &mut serde_json::Value, format: &str) {
    let Some(objet) = valeur.as_object_mut() else {
        return;
    };
    if objet.get("format").and_then(|f| f.as_str()) != Some(ancien(format).as_str()) {
        return;
    }
    let a_renommer: Vec<String> = objet
        .keys()
        .filter(|k| k.contains(&ancien("vanguard")))
        .cloned()
        .collect();
    for cle in a_renommer {
        if let Some(v) = objet.remove(&cle) {
            objet.insert(cle.replace(&ancien("vanguard"), "vanguard"), v);
        }
    }
    objet.insert("format".into(), format.into());
}

/// Au lancement : si le dossier des données d'une version d'avant existe encore, tout ce qu'elle a posé passe à
/// Vanguard, avec reprise sur interruption. Jamais depuis un test : les vraies
/// données de l'ordinateur de développement ne doivent pas bouger.
pub(crate) fn au_lancement() {
    if cfg!(test) {
        return;
    }
    let nouveau = crate::socle::dossier_local();
    let vieux = nouveau.with_file_name(ancien("vanguard"));
    migrer(&vieux, &nouveau, crate::reseau::surveillance::executable, |exe| {
        reprendre_reglages(&nouveau, exe)
    });
}

fn migrer(vieux: &Path, nouveau: &Path, copie: impl FnOnce() -> Option<String>, reglages: impl FnOnce(&str) -> bool) {
    // Un dossier du même nom sans rien de la version d'avant est à une autre application : jamais repris.
    const TEMOIN: &str = "reprise-reglages.en-cours";
    let attente = nouveau.join(TEMOIN);
    let a_deplacer = donnees_d_avant(vieux);
    if !a_deplacer && !std::fs::symlink_metadata(&attente).is_ok_and(|m| m.is_file()) {
        return;
    }
    eprintln!(
        "{}",
        crate::tr!(
            "  Ce programme s'appelle maintenant Vanguard : reprise des données et des réglages de la version d'avant.",
            "  This program is now called Vanguard: taking over the data and settings of the previous version."
        )
    );
    // Poser le témoin avant le déplacement qui fait disparaître le déclencheur.
    // Ne jamais écraser un fichier préexistant ni suivre un lien pour l'écrire.
    let tenter = || -> std::io::Result<()> {
        if a_deplacer {
            // Sans dossier de destination, le témoin voyage avec le renommage atomique.
            let temoin = if nouveau.try_exists()? {
                attente.clone()
            } else {
                vieux.join(TEMOIN)
            };
            if !temoin.try_exists()? {
                std::fs::File::create_new(&temoin)?;
            }
            if !std::fs::symlink_metadata(&temoin)?.is_file() {
                return Err(std::io::ErrorKind::AlreadyExists.into());
            }
            deplacer_donnees(vieux, nouveau)?;
        }
        if !copie().as_deref().is_some_and(reglages) {
            return Err(std::io::Error::other(tr!("réglages incomplets", "incomplete settings")));
        }
        std::fs::remove_file(attente)
    };
    if let Err(e) = tenter() {
        eprintln!(
            "{}",
            trf!(
                "  ✖ Reprise incomplète ({e}). Nouvel essai au prochain lancement.",
                "  ✖ Incomplete migration ({e}). Will retry at next start."
            )
        );
    }
}

fn reprendre_reglages(nouveau: &Path, exe: &str) -> bool {
    let mut repris = Vec::new();
    let mut complet = true;
    let mut bilan = |etat: Result<bool, ()>, nom| match etat {
        Ok(true) => repris.push(nom),
        Ok(false) => (),
        Err(()) => complet = false,
    };
    bilan(
        reprendre_minuterie("vanguard-surveillance", || {
            crate::reseau::surveillance::reprendre(exe) && crate::reseau::surveillance::installee()
        }),
        tr!("surveillance horaire", "hourly monitoring"),
    );
    bilan(
        reprendre_minuterie("vanguard-entretien", || {
            crate::entretien::reprendre(exe) && crate::entretien::active()
        }),
        tr!("entretien du mois", "monthly check-up"),
    );
    #[cfg(target_os = "linux")]
    bilan(
        reprendre_sauvegarde(),
        tr!("sauvegarde automatique", "automatic backup"),
    );
    bilan(reprendre_raccourci(exe), tr!("raccourci", "shortcut"));
    if complet {
        let _ = std::fs::remove_file(nouveau.join("bin").join(format!(
            "{}{}",
            ancien("vanguard"),
            std::env::consts::EXE_SUFFIX
        )));
    }
    if !repris.is_empty() {
        eprintln!(
            "{}",
            crate::trf!(
                "  ✔ Repris sous le nom Vanguard : {}.",
                "  ✔ Taken over under the Vanguard name: {}.",
                repris.join(", ")
            )
        );
    }
    complet
}

/// Le dossier des données change de nom. Si Vanguard en a déjà un (lancé avant la reprise), ce qui n'y est pas encore
/// y passe, et le reste de l'ancien dossier y est gardé à part, jamais effacé.
fn deplacer_donnees(vieux: &Path, nouveau: &Path) -> std::io::Result<()> {
    if !nouveau.exists() {
        return std::fs::rename(vieux, nouveau);
    }
    for entree in std::fs::read_dir(vieux)? {
        let entree = entree?;
        let cible = nouveau.join(entree.file_name());
        if !cible.exists() {
            std::fs::rename(entree.path(), cible)?;
        }
    }
    let reste = nouveau.join("reprise-version-d-avant");
    if std::fs::read_dir(vieux)?.next().is_none() {
        std::fs::remove_dir(vieux)
    } else if reste.exists() {
        std::fs::rename(
            vieux,
            reste.join(chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()),
        )
    } else {
        std::fs::rename(vieux, reste)
    }
}

/// Une panne de systemd n'est pas une minuterie désactivée.
#[cfg(target_os = "linux")]
fn activation(timer: &str) -> Option<bool> {
    let r = crate::commande::lancer(
        crate::commande::par_le_systeme("systemctl").args(["--user", "is-enabled", timer]),
        30,
    )?;
    match (r.code, r.sortie.trim()) {
        (Some(0), "enabled" | "enabled-runtime") => Some(true),
        (Some(1), "disabled") => Some(false),
        _ => None,
    }
}

/// Ok(false) si absente ou désactivée, Err si une nouvelle tentative est nécessaire.
fn reprendre_minuterie(nom: &str, poser: impl FnOnce() -> bool) -> Result<bool, ()> {
    let nom = ancien(nom);
    #[cfg(target_os = "linux")]
    {
        let dossier = dossier_systemd();
        let timer = format!("{nom}.timer");
        if !dossier.join(&timer).try_exists().map_err(|_| ())? {
            return Ok(false);
        }
        let actif = activation(&timer).ok_or(())?;
        if actif && !poser() {
            return Err(());
        }
        retirer_unites(&nom, &dossier).map_err(|_| ())?;
        Ok(actif)
    }
    #[cfg(windows)]
    {
        use crate::machine::windows::planificateur::{EtatTache, etat};
        let tache = tache_windows(&nom);
        let actif = match etat(&[&tache]).ok_or(())? {
            EtatTache::Absente => return Ok(false),
            EtatTache::Active => true,
            EtatTache::Desactivee => false,
        };
        if actif && !poser() {
            return Err(());
        }
        retirer_tache(&tache).map_err(|_| ())?;
        if etat(&[&tache]) != Some(EtatTache::Absente) {
            return Err(());
        }
        Ok(actif)
    }
}

/// Le nom lisible de la tâche planifiée Windows d'avant, d'après le nom court de la minuterie.
fn tache_windows(nom: &str) -> String {
    let (programme, quoi) = nom.split_once('-').unwrap_or((nom, ""));
    let lisible = match quoi {
        "surveillance" => "surveillance du reseau",
        "entretien" => "entretien du mois",
        autre => autre,
    };
    format!("{programme} - {lisible}")
}

#[cfg(target_os = "linux")]
fn dossier_systemd() -> PathBuf {
    crate::socle::maison().join(".config/systemd/user")
}

/// Sauvegarde automatique de Linux (minuterie rsync) : ses deux unités prennent le nouveau nom, avec le même contenu
/// (le même disque, le même dossier dessus : pas de nouvelle copie complète à côté de l'ancienne), et la note qui sert
/// à l'annuler suit. Dit si elle a été reprise.
#[cfg(target_os = "linux")]
fn reprendre_sauvegarde() -> Result<bool, ()> {
    let dossier = dossier_systemd();
    if !dossier
        .join(ancien("vanguard-sauvegarde.timer"))
        .try_exists()
        .map_err(|_| ())?
        && !dossier
            .join(ancien("vanguard-sauvegarde.service"))
            .try_exists()
            .map_err(|_| ())?
    {
        return Ok(false);
    }
    sauvegarde_dans(
        &dossier,
        crate::reseau::surveillance::reussit,
        activation,
        crate::sauvegarde::reprendre_note,
    )
    .then_some(true)
    .ok_or(())
}

#[cfg(target_os = "linux")]
fn sauvegarde_dans(
    dossier: &Path,
    systeme: impl Fn(&str, &[&str]) -> bool,
    active: impl Fn(&str) -> Option<bool>,
    noter: impl Fn(&str, &str) -> bool,
) -> bool {
    let [timer, service] = ["vanguard-sauvegarde.timer", "vanguard-sauvegarde.service"];
    let (vieux_timer, vieux_service) = (dossier.join(ancien(timer)), dossier.join(ancien(service)));
    let (Ok(t), Ok(s)) = (
        std::fs::read_to_string(&vieux_timer),
        std::fs::read_to_string(&vieux_service),
    ) else {
        return false;
    };
    let Some(actif) = active(&ancien(timer)) else {
        return false;
    };
    let (t, s) = (unite_sauvegarde(&t), unite_sauvegarde(&s));
    // Une relance accepte les mêmes unités, jamais une autre sauvegarde déjà en place.
    for (nom, texte) in [(service, &s), (timer, &t)] {
        let p = dossier.join(nom);
        match std::fs::File::create_new(&p) {
            Ok(mut f) => {
                use std::io::Write;
                if f.write_all(texte.as_bytes()).is_err() {
                    let _ = std::fs::remove_file(p);
                    return false;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file())
                    && std::fs::read_to_string(p).is_ok_and(|lu| lu == *texte) =>
            {
                ()
            }
            Err(_) => return false,
        }
    }
    if !systeme("systemctl", &["--user", "daemon-reload"])
        || (actif
            && (!systeme("systemctl", &["--user", "enable", "--now", timer])
                || active(timer) != Some(true)
                || !systeme("systemctl", &["--user", "is-active", timer])))
        || !noter(&t, &s)
        || !systeme("systemctl", &["--user", "disable", "--now", &ancien(timer)])
    {
        return false;
    }
    if std::fs::remove_file(vieux_timer).is_err() || std::fs::remove_file(vieux_service).is_err() {
        return false;
    }
    true
}

/// Une unité de la sauvegarde d'avant, au nouveau nom : le nom du programme dans la description (le premier : la
/// suite est le chemin du disque) et le témoin des copies en cours exclu de la sauvegarde. Le dossier sur le disque
/// reste le même, la description continue de le dire tel qu'il est.
#[cfg(any(target_os = "linux", test))]
fn unite_sauvegarde(texte: &str) -> String {
    texte
        .lines()
        .map(|l| {
            if l.starts_with("Description=") {
                l.replacen(&ancien("Vanguard"), "Vanguard", 1)
            } else if l.starts_with("ExecStart=") {
                let temoin = ".vanguard-copie-en-cours";
                l.replace(&format!("--exclude={}", ancien(temoin)), &format!("--exclude={temoin}"))
            } else {
                l.to_string()
            }
        })
        .map(|l| l + "\n")
        .collect()
}

/// Ne retirer l'ancien raccourci qu'une fois le nouveau en place.
fn reprendre_raccourci(exe: &str) -> Result<bool, ()> {
    let nouveau = crate::raccourci::chemin().ok_or(())?;
    let nom = nouveau.file_name().ok_or(())?.to_string_lossy();
    let vieux = nouveau.with_file_name(ancien(&nom));
    if !vieux.try_exists().map_err(|_| ())? || !raccourci_d_avant(&vieux) {
        return Ok(false);
    }
    if !nouveau.try_exists().map_err(|_| ())? && !crate::raccourci::reprendre(exe, &nouveau) {
        return Err(());
    }
    if !crate::raccourci::de_vanguard(&nouveau) {
        return Err(());
    }
    retirer_reste(&Reste::Raccourci(vieux)).map_err(|_| ())?;
    // L'icône d'avant seulement si c'est bien la sienne : une icône du même nom venue d'ailleurs reste.
    if let Some(icone) = icone_d_avant(&nouveau) {
        retirer_reste(&Reste::Icone(icone)).map_err(|_| ())?;
    }
    Ok(true)
}

/// La marque d'avant doit occuper une ligne entière d'un fichier ordinaire. Les anciens
/// .lnk ne portaient pas de marque propre. Même le nom du bon programme peut apparaître
/// dans un raccourci personnel, que la migration et le retrait doivent conserver.
fn raccourci_d_avant(vieux: &Path) -> bool {
    if !vieux.extension().is_some_and(|e| e == "desktop")
        || !std::fs::symlink_metadata(vieux).is_ok_and(|m| m.is_file())
    {
        return false;
    }
    let marque = ancien(crate::raccourci::MARQUE);
    std::fs::read_to_string(vieux).is_ok_and(|t| t.lines().any(|l| l == marque))
}

/// Ce dossier est-il celui des données de la version d'avant ? Il doit en garder un témoin (carnet, historique,
/// quarantaine, réglages, copie du programme) : un dossier du même nom venu d'une autre application n'est ni repris
/// ni proposé à l'effacement.
pub(crate) fn donnees_d_avant(vieux: &Path) -> bool {
    let programme = format!("bin/{}{}", ancien("vanguard"), std::env::consts::EXE_SUFFIX);
    // Le carnet chiffré a pu porter l'un ou l'autre nom.
    let chiffre = format!("appareils.json.{}", ancien("vanguard"));
    vieux.is_dir()
        && [
            "appareils.json",
            crate::chiffrement::CARNET_CHIFFRE,
            chiffre.as_str(),
            "historique.json",
            "quarantaine/quarantaine.json",
            "reglages.json",
            "parametres.json",
            programme.as_str(),
        ]
        .iter()
        .any(|t| std::fs::symlink_metadata(vieux.join(t)).is_ok())
}

/// L'icône posée par la version d'avant à côté du raccourci du menu des applications (Linux), si elle est là et
/// reconnue à son empreinte.
fn icone_d_avant(raccourci: &Path) -> Option<PathBuf> {
    let icone = crate::raccourci::icone(raccourci)?.with_file_name(format!("{}.png", ancien("vanguard")));
    icone_reconnue(&icone).then_some(icone)
}

fn icone_reconnue(icone: &Path) -> bool {
    std::fs::symlink_metadata(icone).is_ok_and(|m| m.is_file())
        && std::fs::read(icone).is_ok_and(|o| crate::raccourci::icone_de_vanguard(&o))
}

/// Ce qu'une version d'avant a laissé sur cet ordinateur, retrouvé par l'ancien nom pour la désinstallation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reste {
    /// Les unités systemd d'avant (« nom.timer », « nom.service »), dans ce dossier.
    Minuterie {
        nom: String,
        dossier: PathBuf,
    },
    /// Une tâche du Planificateur d'avant, par son nom.
    Tache(String),
    Raccourci(PathBuf),
    Icone(PathBuf),
    /// La copie du programme d'avant dans bin/.
    Programme(PathBuf),
    /// L'ancien dossier des données, que `au_lancement` n'a pas pu déplacer.
    Donnees(PathBuf),
}

impl Reste {
    /// Ce que c'est, en quelques mots (26 colonnes au plus : la ligne à cocher les fait précéder de « Version d'avant : »).
    pub(crate) fn quoi(&self) -> String {
        let genre = |nom: &str| {
            if nom.ends_with("surveillance") {
                0
            } else if nom.ends_with("entretien") {
                1
            } else {
                2
            }
        };
        match self {
            Reste::Minuterie { nom, .. } => match genre(nom) {
                0 => tr!("minuterie de surveillance", "monitoring timer"),
                1 => tr!("minuterie d'entretien", "check-up timer"),
                _ => tr!("minuterie de sauvegarde", "backup timer"),
            },
            Reste::Tache(nom) if nom.ends_with("du mois") => tr!("tâche d'entretien", "check-up task"),
            Reste::Tache(_) => tr!("tâche de surveillance", "monitoring task"),
            Reste::Raccourci(_) => tr!("raccourci", "shortcut"),
            Reste::Icone(_) => tr!("icône", "icon"),
            Reste::Programme(_) => tr!("copie du programme", "program copy"),
            Reste::Donnees(_) => tr!("dossier de données", "data folder"),
        }
        .to_string()
    }

    /// Les fichiers ou le dossier qu'il touche (une tâche Windows n'en a pas).
    pub(crate) fn chemins(&self) -> Vec<PathBuf> {
        match self {
            Reste::Minuterie { nom, dossier } => ["timer", "service"]
                .iter()
                .map(|e| dossier.join(format!("{nom}.{e}")))
                .filter(|p| std::fs::symlink_metadata(p).is_ok())
                .collect(),
            Reste::Raccourci(p) | Reste::Icone(p) | Reste::Programme(p) | Reste::Donnees(p) => vec![p.clone()],
            Reste::Tache(_) => Vec::new(),
        }
    }
}

/// Les tâches du Planificateur qu'une version d'avant posait, par leur nom.
pub(crate) fn taches_d_avant() -> Vec<String> {
    ["vanguard-surveillance", "vanguard-entretien"]
        .iter()
        .map(|n| tache_windows(&ancien(n)))
        .collect()
}

/// Tout ce qu'une version d'avant a laissé dans les lieux `l`, sans rien retirer, avec le chemin à montrer. Les mêmes
/// règles que la reprise (`reprendre_minuterie`, `tache_windows`, `reprendre_raccourci`) : un nom exact, la marque d'avant
/// pour un raccourci, l'empreinte pour une icône. Ce que la version d'avant n'a pas posé n'y est jamais.
pub(crate) fn restes(l: &crate::desinstaller::Lieux) -> Vec<(Reste, PathBuf)> {
    let mut restes = Vec::new();
    for dossier in &l.unites {
        for quoi in ["surveillance", "entretien", "sauvegarde"] {
            let nom = ancien(&format!("vanguard-{quoi}"));
            let timer = dossier.join(format!("{nom}.timer"));
            let service = dossier.join(format!("{nom}.service"));
            if timer.exists() || service.exists() {
                let montre = if timer.exists() { timer } else { service };
                restes.push((
                    Reste::Minuterie {
                        nom,
                        dossier: dossier.clone(),
                    },
                    montre,
                ));
            }
        }
    }
    for t in l.taches.iter().flatten() {
        if taches_d_avant().iter().any(|n| n.eq_ignore_ascii_case(&t.nom)) {
            restes.push((Reste::Tache(t.nom.clone()), PathBuf::from(&t.nom)));
        }
    }
    if let Some(nouveau) = &l.raccourci
        && let Some(nom) = nouveau.file_name()
    {
        let vieux = nouveau.with_file_name(ancien(&nom.to_string_lossy()));
        if vieux.is_file() && raccourci_d_avant(&vieux) {
            restes.push((Reste::Raccourci(vieux.clone()), vieux));
        }
        if let Some(icone) = icone_d_avant(nouveau) {
            restes.push((Reste::Icone(icone.clone()), icone));
        }
    }
    let programme = l
        .donnees
        .join("bin")
        .join(format!("{}{}", ancien("vanguard"), std::env::consts::EXE_SUFFIX));
    if std::fs::symlink_metadata(&programme).is_ok() {
        restes.push((Reste::Programme(programme.clone()), programme));
    }
    let vieux = l.donnees.with_file_name(ancien("vanguard"));
    if donnees_d_avant(&vieux) {
        restes.push((Reste::Donnees(vieux.clone()), vieux));
    }
    restes
}

/// Un dossier au nom de celui de la version d'avant, mais sans rien d'elle : à une autre application, jamais touché.
pub(crate) fn dossier_d_un_autre(l: &crate::desinstaller::Lieux) -> Option<PathBuf> {
    let vieux = l.donnees.with_file_name(ancien("vanguard"));
    (vieux.is_dir() && !donnees_d_avant(&vieux)).then_some(vieux)
}

/// Retire un reste d'une version d'avant, sans rien demander (la désinstallation l'a montré et fait accepter) ; rend
/// la raison d'un échec. Le dossier de données d'avant, lui, s'efface avec le reste des données
/// (`desinstaller::effacer_dossier`).
pub(crate) fn retirer_reste(r: &Reste) -> Result<(), String> {
    match r {
        Reste::Minuterie { nom, dossier } => retirer_unites(nom, dossier),
        Reste::Tache(nom) => retirer_tache(nom),
        // Le fichier a pu changer entre le relevé et la confirmation du retrait.
        // raccourci : la dernière lecture et le retrait restent distincts. Revoir si le dossier
        // peut être modifié par un autre compte pendant le geste.
        Reste::Raccourci(p) if !raccourci_d_avant(p) => Err(trf!(
            "{} : ancien raccourci non reconnu, conservé",
            "{}: previous shortcut not recognized, kept",
            p.display()
        )),
        Reste::Icone(p) if !icone_reconnue(p) => Err(trf!(
            "{} : ancienne icône non reconnue, conservée",
            "{}: previous icon not recognized, kept",
            p.display()
        )),
        Reste::Raccourci(p) | Reste::Icone(p) | Reste::Programme(p) => {
            std::fs::remove_file(p).map_err(|e| e.to_string())
        }
        Reste::Donnees(d) => Err(trf!(
            "{} : un dossier s'efface avec les données",
            "{}: a folder is erased with the data",
            d.display()
        )),
    }
}

/// Les deux unités d'une minuterie d'avant : arrêtée, ses fichiers retirés, systemd rechargé. Dit si systemctl n'a
/// pas répondu, jamais compté comme fait.
fn retirer_unites(nom: &str, dossier: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let arretee =
        crate::reseau::surveillance::reussit("systemctl", &["--user", "disable", "--now", &format!("{nom}.timer")]);
    #[cfg(not(target_os = "linux"))]
    let arretee = false;
    let mut echecs = Vec::new();
    for e in ["timer", "service"] {
        let f = dossier.join(format!("{nom}.{e}"));
        if std::fs::symlink_metadata(&f).is_ok()
            && let Err(x) = std::fs::remove_file(&f)
        {
            echecs.push(format!("{} ({x})", f.display()));
        }
    }
    #[cfg(target_os = "linux")]
    let recharge = crate::reseau::surveillance::reussit("systemctl", &["--user", "daemon-reload"]);
    #[cfg(not(target_os = "linux"))]
    let recharge = false;
    if !echecs.is_empty() {
        return Err(trf!("non retiré : {}", "not removed: {}", echecs.join(", ")));
    }
    if !(arretee && recharge) {
        return Err(tr!(
            "fichiers retirés, mais systemctl --user n'a pas répondu : la minuterie peut rester chargée jusqu'à la prochaine ouverture de session, où elle disparaît",
            "files removed, but systemctl --user did not answer: the timer may stay loaded until the next sign-in, where it goes away"
        )
        .to_string());
    }
    Ok(())
}

/// Une tâche du Planificateur d'avant : arrêtée (une passe en cours n'écrit plus rien), puis retirée.
fn retirer_tache(nom: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        let e = crate::commande::ps_texte(nom);
        crate::machine::windows::ps(&format!(
            "Stop-ScheduledTask -TaskName '{e}' -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName '{e}' -Confirm:$false"
        ))
        .map(|_| ())
        .ok_or_else(|| tr!("PowerShell n'a pas pu retirer la tâche", "PowerShell could not remove the task").to_string())
    }
    #[cfg(not(windows))]
    Err(trf!(
        "« {nom} » : une tâche de Windows, pas de cet ordinateur",
        "“{nom}”: a Windows task, not of this computer"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ancien_nom_dans_chaque_casse() {
        assert_eq!(ancien("Vanguard : bloquer *"), "Gardien : bloquer *");
        assert_eq!(ancien("VANGUARD_HIBP_CLE"), "GARDIEN_HIBP_CLE");
        assert_eq!(ancien(".vanguard-copie-en-cours"), ".gardien-copie-en-cours");
        assert_eq!(les_deux("Vanguard-copie-"), ["Vanguard-copie-", "Gardien-copie-"]);
        assert_eq!(
            liste_ps("Vanguard : bloquer *"),
            "'Vanguard : bloquer *','Gardien : bloquer *'"
        );
    }

    #[test]
    fn format_d_avant_repris() {
        let mut v: serde_json::Value =
            serde_json::from_str(r#"{"format":"gardien-sauvegarde","version_gardien":"0.77.0","base":{}}"#).unwrap();
        reprendre_format(&mut v, "vanguard-sauvegarde");
        assert_eq!(v["format"], "vanguard-sauvegarde");
        assert_eq!(v["version_vanguard"], "0.77.0");
        assert!(v.get("version_gardien").is_none());
        // Un autre fichier n'est pas touché.
        let mut autre: serde_json::Value = serde_json::from_str(r#"{"format":"autre","gardien":1}"#).unwrap();
        reprendre_format(&mut autre, "vanguard-sauvegarde");
        assert_eq!(autre["gardien"], 1);
    }

    #[test]
    fn taches_windows_d_avant() {
        assert_eq!(
            tache_windows("gardien-surveillance"),
            "gardien - surveillance du reseau"
        );
        assert_eq!(tache_windows("gardien-entretien"), "gardien - entretien du mois");
    }

    #[test]
    fn unites_de_sauvegarde_reprises() {
        let service = "[Unit]\nDescription=Sauvegarde Gardien vers /run/media/alice/Externe/Sauvegarde-Gardien/pc\n\
                       ConditionPathIsMountPoint=/run/media/alice/Externe\n\n[Service]\nType=oneshot\n\
                       ExecStart=\"/usr/bin/rsync\" -a --exclude=.cache --exclude=.gardien-copie-en-cours \"/home/alice/Documents\" \"/run/media/alice/Externe/Sauvegarde-Gardien/pc/\"\n";
        let repris = unite_sauvegarde(service);
        assert!(repris.contains("Description=Sauvegarde Vanguard vers /run/media/alice/Externe/Sauvegarde-Gardien/pc"));
        // Le dossier sur le disque ne bouge pas, seul le témoin exclu suit.
        assert!(repris.contains("--exclude=.vanguard-copie-en-cours \"/home/alice/Documents\" \"/run/media/alice/Externe/Sauvegarde-Gardien/pc/\""));
    }

    /// Les restes d'une version d'avant, dans un ordinateur jetable : reconnus à leur nom exact, à la marque d'avant
    /// pour un raccourci, à l'empreinte pour une icône ; le reste n'y est jamais.
    #[test]
    fn restes_d_une_version_d_avant() {
        let racine = crate::socle::dossier_local().join("passage-restes");
        let _ = std::fs::remove_dir_all(&racine);
        let l = crate::desinstaller::Lieux::jetable(&racine);
        let ecrire = |p: &Path, t: &[u8]| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, t).unwrap();
        };
        let unites = &l.unites[0];
        ecrire(&unites.join("gardien-surveillance.timer"), b"[Timer]\n");
        ecrire(&unites.join("gardien-entretien.service"), b"[Service]\n");
        ecrire(&unites.join("gardien-autre.timer"), b"[Timer]\n");
        ecrire(&l.unites[1].join("gardien-sauvegarde.timer"), b"[Timer]\n");
        let raccourci = l.raccourci.clone().unwrap();
        let vieux = raccourci.with_file_name("Gardien.desktop");
        ecrire(
            &vieux,
            format!("[Desktop Entry]\n{}\n", ancien(crate::raccourci::MARQUE)).as_bytes(),
        );
        let icone = crate::raccourci::icone(&raccourci)
            .unwrap()
            .with_file_name("gardien.png");
        ecrire(&icone, include_bytes!("../assets/icones/vanguard-128.png"));
        let bin = l
            .donnees
            .join("bin")
            .join(format!("gardien{}", std::env::consts::EXE_SUFFIX));
        ecrire(&bin, b"avant");
        let donnees = l.donnees.with_file_name("gardien");
        ecrire(&donnees.join("historique.json"), b"[]");
        let trouves: Vec<Reste> = restes(&l).into_iter().map(|(r, _)| r).collect();
        assert_eq!(
            trouves,
            [
                Reste::Minuterie {
                    nom: "gardien-surveillance".into(),
                    dossier: unites.clone()
                },
                Reste::Minuterie {
                    nom: "gardien-entretien".into(),
                    dossier: unites.clone()
                },
                Reste::Minuterie {
                    nom: "gardien-sauvegarde".into(),
                    dossier: l.unites[1].clone()
                },
                Reste::Raccourci(vieux.clone()),
                Reste::Icone(icone.clone()),
                Reste::Programme(bin),
                Reste::Donnees(donnees.clone()),
            ]
        );
        assert!(trouves.iter().all(|r| r.quoi().chars().count() <= 26));
        // Sans la marque d'avant, le raccourci n'est pas à elle ; une icône d'autres octets non plus.
        std::fs::write(&vieux, "[Desktop Entry]\nName=Gardien\n").unwrap();
        std::fs::write(&icone, "une autre icone").unwrap();
        let apres: Vec<Reste> = restes(&l).into_iter().map(|(r, _)| r).collect();
        assert!(
            !apres.iter().any(|r| matches!(r, Reste::Raccourci(_) | Reste::Icone(_))),
            "{apres:?}"
        );
        // Rien n'est retiré sur la foi du premier relevé si ces deux fichiers ont changé.
        let avant = std::fs::read(&vieux).unwrap();
        assert!(retirer_reste(&Reste::Raccourci(vieux.clone())).is_err());
        assert_eq!(std::fs::read(&vieux).unwrap(), avant);
        assert!(retirer_reste(&Reste::Icone(icone.clone())).is_err());
        assert_eq!(std::fs::read(&icone).unwrap(), b"une autre icone");
        #[cfg(unix)]
        {
            let autre = racine.join("autre.desktop");
            ecrire(&autre, ancien(crate::raccourci::MARQUE).as_bytes());
            std::fs::remove_file(&vieux).unwrap();
            std::os::unix::fs::symlink(&autre, &vieux).unwrap();
            assert!(!raccourci_d_avant(&vieux));
            assert!(retirer_reste(&Reste::Raccourci(vieux.clone())).is_err());
            std::fs::remove_file(&vieux).unwrap();
        }
        ecrire(&vieux, ancien(crate::raccourci::MARQUE).as_bytes());
        retirer_reste(&Reste::Raccourci(vieux.clone())).unwrap();
        assert!(!vieux.try_exists().unwrap());
        // Un dossier du même nom sans rien de la version d'avant : à une autre application, jamais proposé.
        std::fs::remove_file(donnees.join("historique.json")).unwrap();
        ecrire(&donnees.join("notes-d-une-autre-appli.txt"), b"x");
        assert!(!restes(&l).iter().any(|(r, _)| matches!(r, Reste::Donnees(_))));
        assert_eq!(dossier_d_un_autre(&l), Some(donnees.clone()));
        // Un .lnk personnel peut aussi nommer le programme d'avant, même en UTF-16.
        let lnk = racine.join("Bureau").join("Gardien.lnk");
        ecrire(&lnk, b"L\0\0\0C:\\Program Files\\Autre\\autre.exe");
        assert!(!raccourci_d_avant(&lnk));
        ecrire(&lnk, b"L\0\0\0E:\\Windows\\GARDIEN.EXE");
        assert!(!raccourci_d_avant(&lnk));
        let large: Vec<u8> = "C:\\x\\gardien.exe".bytes().flat_map(|o| [o, 0]).collect();
        ecrire(&lnk, &[b"L\0\0\0".as_slice(), &large].concat());
        assert!(!raccourci_d_avant(&lnk));
        assert!(retirer_reste(&Reste::Raccourci(lnk.clone())).is_err());
        assert!(lnk.try_exists().unwrap());
        // Des tâches de Windows lues : celles d'avant seulement.
        let mut w = crate::desinstaller::Lieux::jetable(&racine.join("w"));
        w.taches = Some(
            [
                "gardien - surveillance du reseau",
                "vanguard - surveillance du reseau",
                "autre",
            ]
            .into_iter()
            .map(|nom| crate::desinstaller::TacheLue {
                nom: nom.into(),
                programme: String::new(),
                active: true,
            })
            .collect(),
        );
        assert_eq!(
            restes(&w).into_iter().map(|(r, _)| r).collect::<Vec<_>>(),
            [Reste::Tache("gardien - surveillance du reseau".into())]
        );
        let _ = std::fs::remove_dir_all(&racine);
    }

    #[test]
    fn donnees_d_avant_deplacees_sans_rien_perdre() {
        let base = crate::essais::temporaire().join(format!("vanguard-passage-{}", std::process::id()));
        let (vieux, nouveau) = (base.join("ancien"), base.join("nouveau"));
        std::fs::create_dir_all(vieux.join("quarantaine")).unwrap();
        std::fs::write(vieux.join("historique.json"), "avant").unwrap();
        std::fs::write(vieux.join("appareils.json"), "avant").unwrap();
        // Vanguard a déjà tourné une fois : son historique reste, celui d'avant est gardé à part.
        std::fs::create_dir_all(&nouveau).unwrap();
        std::fs::write(nouveau.join("historique.json"), "nouveau").unwrap();
        deplacer_donnees(&vieux, &nouveau).unwrap();
        assert!(!vieux.exists());
        assert_eq!(
            std::fs::read_to_string(nouveau.join("historique.json")).unwrap(),
            "nouveau"
        );
        assert_eq!(
            std::fs::read_to_string(nouveau.join("appareils.json")).unwrap(),
            "avant"
        );
        assert!(nouveau.join("quarantaine").is_dir());
        assert_eq!(
            std::fs::read_to_string(nouveau.join("reprise-version-d-avant/historique.json")).unwrap(),
            "avant"
        );
        // Sans dossier de Vanguard : simple changement de nom.
        let (vieux2, nouveau2) = (base.join("ancien2"), base.join("nouveau2"));
        std::fs::create_dir_all(&vieux2).unwrap();
        std::fs::write(vieux2.join("a"), "1").unwrap();
        deplacer_donnees(&vieux2, &nouveau2).unwrap();
        assert_eq!(std::fs::read_to_string(nouveau2.join("a")).unwrap(), "1");
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn relance_sans_copie() {
        let d = crate::essais::temporaire().join(format!("relance-{}", std::process::id()));
        let (a, b) = (d.join("a"), d.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::write(a.join("historique.json"), "[]").unwrap();
        let mut appels = 0;
        for copie in [None, Some("programme"), Some("programme"), Some("programme")] {
            migrer(
                &a,
                &b,
                || copie.map(str::to_owned),
                |exe| {
                    assert_eq!(exe, "programme");
                    appels += 1;
                    appels == 2
                },
            );
        }
        assert_eq!(appels, 2);
        assert!(b.join("historique.json").is_file());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn activation_refusee() {
        let d = crate::essais::temporaire().join(format!("activation-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let timer = "vanguard-sauvegarde.timer";
        let service = "vanguard-sauvegarde.service";
        for n in [timer, service] {
            std::fs::write(d.join(ancien(n)), "avant").unwrap();
        }
        for (commande, confirmee, ecrite) in [
            (false, false, false),
            (false, true, false),
            (true, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            let termine = commande && confirmee && ecrite;
            let note = std::cell::Cell::new(false);
            let ok = sauvegarde_dans(
                &d,
                |_, args| !args.contains(&"enable") || commande,
                |n| Some(n == ancien(timer) || confirmee),
                |_, _| {
                    note.set(true);
                    ecrite
                },
            );
            assert_eq!(ok, termine);
            assert_eq!(note.get(), commande && confirmee);
            for n in [timer, service] {
                assert_eq!(d.join(ancien(n)).exists(), !termine);
            }
        }
        std::fs::remove_dir_all(d).unwrap();
    }
}
