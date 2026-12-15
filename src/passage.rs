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

/// Seul un obstacle temporaire garde le témoin de migration. Un conflit
/// durable laisse l'installation ancienne en place et indique comment le résoudre.
#[derive(Debug, PartialEq, Eq)]
enum Suite {
    Reessayer,
    Conserver(&'static str),
}

type Reprise = Result<bool, Suite>;

fn reprendre_reglages(nouveau: &Path, exe: &str) -> bool {
    bilan_reglages(
        nouveau,
        [
            (
                reprendre_minuterie("vanguard-surveillance", || {
                    crate::reseau::surveillance::reprendre(exe) && crate::reseau::surveillance::installee()
                }),
                tr!("surveillance horaire", "hourly monitoring"),
            ),
            (
                reprendre_minuterie("vanguard-entretien", || {
                    crate::entretien::reprendre(exe) && crate::entretien::active()
                }),
                tr!("entretien du mois", "monthly check-up"),
            ),
            #[cfg(target_os = "linux")]
            (
                reprendre_sauvegarde(),
                tr!("sauvegarde automatique", "automatic backup"),
            ),
            (reprendre_raccourci(exe), tr!("raccourci", "shortcut")),
        ],
    )
}

fn bilan_reglages(nouveau: &Path, etats: impl IntoIterator<Item = (Reprise, &'static str)>) -> bool {
    let mut repris = Vec::new();
    let mut reessayer = false;
    let mut conserver = false;
    for (etat, nom) in etats {
        match etat {
            Ok(true) => repris.push(nom),
            Ok(false) => (),
            Err(Suite::Reessayer) => reessayer = true,
            Err(Suite::Conserver(raison)) => {
                conserver = true;
                eprintln!(
                    "{}",
                    trf!(
                        "  ⚠ Reprise interrompue pour {nom}. {raison}",
                        "  ⚠ Could not migrate {nom}. {raison}"
                    )
                );
            }
        }
    }
    if !reessayer && !conserver {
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
    !reessayer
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
fn activation(timer: &str) -> Reprise {
    let r = crate::commande::lancer(
        crate::commande::par_le_systeme("systemctl").args(["--user", "is-enabled", timer]),
        30,
    )
    .ok_or(Suite::Reessayer)?;
    decoder_activation(r.code, r.sortie.trim())
}

#[cfg(target_os = "linux")]
fn decoder_activation(code: Option<i32>, sortie: &str) -> Reprise {
    match (code, sortie) {
        (Some(0), "enabled" | "enabled-runtime") => Ok(true),
        (Some(1), "disabled") => Ok(false),
        (
            Some(0 | 1),
            "static" | "masked" | "masked-runtime" | "linked" | "linked-runtime" | "indirect" | "generated"
            | "transient",
        ) => Err(Suite::Conserver(tr!(
            "Ancienne minuterie gérée à part, conservée sans l’activer. Vérifiez sa configuration dans systemd.",
            "The previous timer is managed separately and was kept without enabling it. Check its systemd configuration."
        ))),
        _ => Err(Suite::Reessayer),
    }
}

#[cfg(target_os = "linux")]
fn lecture_unite(lecture: std::io::Result<String>, conflit: &'static str) -> Result<Option<String>, Suite> {
    match lecture {
        Ok(texte) => Ok(Some(texte)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
            ) =>
        {
            Err(Suite::Reessayer)
        }
        Err(_) => Err(Suite::Conserver(conflit)),
    }
}

/// Une unité manquante ne permet pas de reconstituer l'autre. Ne jamais déplacer
/// une moitié d'installation, ni prendre une impossibilité de lecture pour une absence.
#[cfg(target_os = "linux")]
fn unites_d_avant(dossier: &Path, nom: &str) -> Result<Option<(String, String)>, Suite> {
    let lire = |extension: &str| {
        lecture_unite(
            crate::sauvegarde::lire_unite(&dossier.join(format!("{nom}.{extension}"))),
            tr!(
                "Ancienne unité non vérifiée. Vérifiez le service et sa minuterie dans systemd. Les fichiers sont conservés.",
                "Could not verify a previous unit. Check the service and its timer in systemd. The files were kept."
            ),
        )
    };
    match (lire("timer")?, lire("service")?) {
        (None, None) => Ok(None),
        (Some(t), Some(s)) => Ok(Some((t, s))),
        _ => Err(Suite::Conserver(tr!(
            "Le service ou sa minuterie manque. L’autre unité est conservée. Vérifiez la configuration dans systemd.",
            "The service or its timer is missing. The remaining unit was kept. Check the systemd configuration."
        ))),
    }
}

fn reprendre_minuterie(nom: &str, poser: impl FnOnce() -> bool) -> Reprise {
    let nom = ancien(nom);
    #[cfg(target_os = "linux")]
    {
        let dossier = dossier_systemd();
        let timer = format!("{nom}.timer");
        if unites_d_avant(&dossier, &nom)?.is_none() {
            return Ok(false);
        }
        let actif = activation(&timer)?;
        if actif && !poser() {
            return Err(Suite::Reessayer);
        }
        retirer_unites(&nom, &dossier).map_err(|_| Suite::Reessayer)?;
        Ok(actif)
    }
    #[cfg(windows)]
    {
        use crate::machine::windows::planificateur::{EtatTache, etat};
        let tache = tache_windows(&nom);
        let actif = match etat(&[&tache]).ok_or(Suite::Reessayer)? {
            EtatTache::Absente => return Ok(false),
            EtatTache::Active => true,
            EtatTache::Desactivee => false,
        };
        if actif && !poser() {
            return Err(Suite::Reessayer);
        }
        retirer_tache(&tache).map_err(|_| Suite::Reessayer)?;
        if etat(&[&tache]) != Some(EtatTache::Absente) {
            return Err(Suite::Reessayer);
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
fn reprendre_sauvegarde() -> Reprise {
    sauvegarde_dans(
        &dossier_systemd(),
        crate::reseau::surveillance::reussit,
        activation,
        crate::sauvegarde::reprendre_note,
    )
}

#[cfg(target_os = "linux")]
fn retour_incomplet() -> &'static str {
    tr!(
        "Retour incomplet. Vérifiez le service de sauvegarde et sa minuterie dans systemd. Les anciennes unités sont conservées.",
        "Rollback incomplete. Check the backup service and its timer in systemd. The previous units were kept."
    )
}

/// Garder le fichier ouvert empêche de confondre son numéro avec celui
/// d'un remplaçant. Après une écriture complète, vérifier aussi le contenu.
#[cfg(target_os = "linux")]
fn retirer_unite(
    chemin: &Path,
    fichier: &std::fs::File,
    attendu: Option<&str>,
    relire: impl FnOnce(&Path) -> std::io::Result<String>,
) -> Result<(), Suite> {
    use std::os::unix::fs::MetadataExt;
    let incomplet = || Suite::Conserver(retour_incomplet());
    let avant = fichier.metadata().map_err(|_| incomplet())?;
    // Vérifier le numéro après la lecture. Un remplacement reste un conflit,
    // même si la lecture a été interrompue.
    let relecture = attendu.map(|texte| (texte, relire(chemin)));
    match std::fs::symlink_metadata(chemin) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(m) if (m.dev(), m.ino()) == (avant.dev(), avant.ino()) => {
            if let Some((texte, lu)) = relecture
                && lecture_unite(lu, retour_incomplet())?.as_deref() != Some(texte)
            {
                return Err(incomplet());
            }
            std::fs::remove_file(chemin).map_err(|_| incomplet())
        }
        _ => Err(incomplet()),
    }
}

/// Seule une unité créée ici peut être retirée si la seconde pose échoue.
#[cfg(target_os = "linux")]
fn copier_unite(chemin: &Path, texte: &str) -> Result<Option<std::fs::File>, Suite> {
    use std::io::Write;
    match std::fs::File::create_new(chemin) {
        Ok(mut f) => {
            if f.write_all(texte.as_bytes()).and_then(|()| f.sync_all()).is_err() {
                retirer_unite(chemin, &f, None, crate::sauvegarde::lire_unite)?;
                return Err(Suite::Reessayer);
            }
            Ok(Some(f))
        }
        // Une relance accepte les mêmes unités, jamais une autre installation.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let conflit = tr!(
                "Unité de destination différente ou non vérifiée. Vérifiez les deux configurations de sauvegarde avant de les réunir.",
                "The destination unit is different or unverified. Check both backup configurations before merging them."
            );
            match lecture_unite(crate::sauvegarde::lire_unite(chemin), conflit)? {
                Some(lu) if lu == texte => Ok(None),
                Some(_) => Err(Suite::Conserver(conflit)),
                None => Err(Suite::Reessayer),
            }
        }
        Err(_) => Err(Suite::Reessayer),
    }
}

/// Si la minuterie échoue, le retour ne concerne que le service créé pendant cet appel.
#[cfg(target_os = "linux")]
fn copier_paire(
    service: &Path,
    s: &str,
    minuterie: &Path,
    t: &str,
    relire: impl FnOnce(&Path) -> std::io::Result<String>,
) -> Result<(), Suite> {
    let cree = copier_unite(service, s)?;
    if let Err(raison) = copier_unite(minuterie, t) {
        if let Some(fichier) = cree {
            // Un retard de lecture laisse le service en place. La cause de
            // l'échec de la minuterie décide alors si la reprise reste à faire.
            match retirer_unite(service, &fichier, Some(s), relire) {
                Err(Suite::Reessayer) => eprintln!("{}", retour_incomplet()),
                autre => autre?,
            }
        }
        return Err(raison);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn sauvegarde_dans(
    dossier: &Path,
    systeme: impl Fn(&str, &[&str]) -> bool,
    active: impl Fn(&str) -> Reprise,
    noter: impl Fn(&str, &str) -> bool,
) -> Reprise {
    let [timer, service] = ["vanguard-sauvegarde.timer", "vanguard-sauvegarde.service"];
    let Some((t, s)) = unites_d_avant(dossier, &ancien("vanguard-sauvegarde"))? else {
        return Ok(false);
    };
    let vieux = ancien(timer);
    let actif = active(&vieux)?;
    let (t, s) = (unite_sauvegarde(&t), unite_sauvegarde(&s));
    copier_paire(
        &dossier.join(service),
        &s,
        &dossier.join(timer),
        &t,
        crate::sauvegarde::lire_unite,
    )?;
    if !systeme("systemctl", &["--user", "daemon-reload"]) {
        return Err(Suite::Reessayer);
    }
    let desactiver = |nom: &str| systeme("systemctl", &["--user", "disable", "--now", nom]);
    // Même un refus de la commande peut suivre une activation partielle.
    // L'ancienne reste en place tant que la note de la nouvelle n'est pas certaine.
    let revenir = |raison| {
        if actif
            && !(desactiver(timer)
                && active(timer) == Ok(false)
                && !systeme("systemctl", &["--user", "is-active", timer]))
        {
            return Err(Suite::Conserver(tr!(
                "Arrêt de la nouvelle minuterie non confirmé. Les deux sauvegardes pourraient tourner. Vérifiez les deux minuteries dans systemd.",
                "Could not confirm that the new timer stopped. Both backups may run. Check both timers in systemd."
            )));
        }
        Err(raison)
    };
    if actif
        && (!systeme("systemctl", &["--user", "enable", "--now", timer])
            || active(timer) != Ok(true)
            || !systeme("systemctl", &["--user", "is-active", timer]))
    {
        return revenir(Suite::Reessayer);
    }
    if !noter(&t, &s) {
        return revenir(Suite::Conserver(tr!(
            "Note d’annulation non vérifiée. L’ancienne sauvegarde est conservée. Vérifiez la note avant de reconfigurer la sauvegarde.",
            "Could not verify the undo record. The previous backup was kept. Check the record before reconfiguring the backup."
        )));
    }
    if !desactiver(&vieux) {
        // Si l'ancienne tourne toujours, éviter deux copies à chaque échéance.
        // Faute de pouvoir le prouver, ne pas couper la seule sauvegarde confirmée.
        if actif && active(&vieux) == Ok(true) && systeme("systemctl", &["--user", "is-active", &vieux]) {
            return revenir(Suite::Reessayer);
        }
        return Err(Suite::Reessayer);
    }
    for n in [vieux, ancien(service)] {
        std::fs::remove_file(dossier.join(n)).map_err(|_| Suite::Reessayer)?;
    }
    Ok(true)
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
fn reprendre_raccourci(exe: &str) -> Reprise {
    raccourci_dans(crate::raccourci::chemin(), |p| crate::raccourci::reprendre(exe, p))
}

fn raccourci_dans(nouveau: Option<PathBuf>, poser: impl FnOnce(&Path) -> bool) -> Reprise {
    let absent = || {
        Suite::Conserver(tr!(
            "Emplacement du raccourci introuvable. Recréez le raccourci depuis Vanguard une fois le bureau disponible.",
            "Could not find the shortcut location. Recreate the shortcut from Vanguard once the desktop is available."
        ))
    };
    let nouveau = nouveau.ok_or_else(absent)?;
    let nom = nouveau.file_name().ok_or_else(absent)?.to_string_lossy();
    let vieux = nouveau.with_file_name(ancien(&nom));
    if !vieux.try_exists().map_err(|_| Suite::Reessayer)? || !raccourci_d_avant(&vieux) {
        return Ok(false);
    }
    match std::fs::symlink_metadata(&nouveau) {
        Ok(_) if !crate::raccourci::de_vanguard(&nouveau) => {
            return Err(Suite::Conserver(tr!(
                "Le nom du nouveau raccourci est déjà pris. Les deux fichiers sont conservés. Renommez votre fichier avant de recréer le raccourci.",
                "The new shortcut name is already taken. Both files were kept. Rename your file before recreating the shortcut."
            )));
        }
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !poser(&nouveau) || !crate::raccourci::de_vanguard(&nouveau) {
                return Err(Suite::Reessayer);
            }
        }
        Err(_) => return Err(Suite::Reessayer),
    }
    retirer_reste(&Reste::Raccourci(vieux)).map_err(|_| Suite::Reessayer)?;
    // L'icône d'avant seulement si c'est bien la sienne : une icône du même nom venue d'ailleurs reste.
    if let Some(icone) = icone_d_avant(&nouveau) {
        retirer_reste(&Reste::Icone(icone)).map_err(|_| Suite::Reessayer)?;
    }
    Ok(true)
}

/// La marque d'avant doit occuper une ligne entière d'un fichier ordinaire. Les anciens
/// .lnk ne portaient pas de marque propre. Même le nom du bon programme peut apparaître
/// dans un raccourci personnel, que la migration et le retrait doivent conserver.
fn raccourci_d_avant(vieux: &Path) -> bool {
    if vieux.extension().is_none_or(|e| e != "desktop") || !std::fs::symlink_metadata(vieux).is_ok_and(|m| m.is_file())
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
                |n| Ok(n == ancien(timer) || confirmee),
                |_, _| {
                    note.set(true);
                    ecrite
                },
            );
            assert_eq!(ok == Ok(true), termine);
            assert_eq!(note.get(), commande && confirmee);
            for n in [timer, service] {
                assert_eq!(d.join(ancien(n)).exists(), !termine);
            }
        }
        std::fs::remove_dir_all(d).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_lien_unite() {
        let d = crate::essais::temporaire().join("migration-lien");
        std::fs::create_dir_all(&d).unwrap();
        let t = "vanguard-sauvegarde.timer";
        let s = "vanguard-sauvegarde.service";
        std::fs::write(d.join(ancien(t)), "minuterie").unwrap();
        std::fs::write(d.join("autre"), "contenu de l'autre").unwrap();
        std::os::unix::fs::symlink(d.join("autre"), d.join(ancien(s))).unwrap();
        let appels = std::cell::Cell::new(0);
        let r = sauvegarde_dans(
            &d,
            |_, _| {
                appels.set(appels.get() + 1);
                true
            },
            |_| Ok(true),
            |_, _| true,
        );
        assert!(matches!(r, Err(Suite::Conserver(_))));
        assert_eq!(appels.get(), 0);
        assert!(d.join(ancien(s)).is_symlink());
        assert!(!d.join(s).exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_note_refusee() {
        let d = crate::essais::temporaire().join("migration-note");
        std::fs::create_dir_all(&d).unwrap();
        let t = "vanguard-sauvegarde.timer";
        let s = "vanguard-sauvegarde.service";
        for n in [t, s] {
            std::fs::write(d.join(ancien(n)), "ancienne").unwrap();
        }
        let ancien_actif = std::cell::Cell::new(true);
        let nouvelle = std::cell::Cell::new(false);
        let notes = std::cell::Cell::new(0);
        let r = sauvegarde_dans(
            &d,
            |_, args| {
                match args {
                    ["--user", "enable", "--now", nom] if *nom == t => nouvelle.set(true),
                    ["--user", "disable", "--now", nom] if *nom == t => nouvelle.set(false),
                    ["--user", "disable", "--now", nom] if *nom == ancien(t) => ancien_actif.set(false),
                    ["--user", "is-active", nom] if *nom == t => return nouvelle.get(),
                    ["--user", "daemon-reload"] => (),
                    _ => panic!("{args:?}"),
                }
                true
            },
            |nom| Ok(if nom == t { nouvelle.get() } else { ancien_actif.get() }),
            |_, _| {
                assert!(nouvelle.get());
                notes.set(notes.get() + 1);
                false
            },
        );
        assert!(matches!(r, Err(Suite::Conserver(_))));
        assert_eq!(notes.get(), 1);
        assert!(ancien_actif.get());
        assert!(!nouvelle.get());
        for n in [t, s] {
            assert_eq!(std::fs::read_to_string(d.join(ancien(n))).unwrap(), "ancienne");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_activation_speciale() {
        for (code, etat) in [
            (1, "masked"),
            (1, "masked-runtime"),
            (0, "static"),
            (0, "linked"),
            (1, "linked-runtime"),
            (0, "indirect"),
        ] {
            assert!(
                matches!(decoder_activation(Some(code), etat), Err(Suite::Conserver(_))),
                "{etat}"
            );
        }
        assert_eq!(decoder_activation(Some(0), "enabled"), Ok(true));
        assert_eq!(decoder_activation(Some(0), "enabled-runtime"), Ok(true));
        assert_eq!(decoder_activation(Some(1), "disabled"), Ok(false));
        assert_eq!(decoder_activation(None, "enabled"), Err(Suite::Reessayer));
        assert_eq!(decoder_activation(Some(1), ""), Err(Suite::Reessayer));
    }

    #[test]
    fn reprise_sans_emplacement() {
        let d = crate::essais::temporaire().join("migration-sans-bureau");
        std::fs::create_dir_all(&d).unwrap();
        assert!(bilan_reglages(&d, [(raccourci_dans(None, |_| panic!()), "test")]));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn reprise_raccourci_personnel() {
        let d = crate::essais::temporaire().join("migration-personnel");
        std::fs::create_dir_all(&d).unwrap();
        let n = d.join("Vanguard.desktop");
        let v = d.join(ancien("Vanguard.desktop"));
        std::fs::write(&n, "personnel").unwrap();
        std::fs::write(&v, ancien(crate::raccourci::MARQUE)).unwrap();
        let attente = d.join("reprise-reglages.en-cours");
        std::fs::write(&attente, "").unwrap();
        let programme = d
            .join("bin")
            .join(format!("{}{}", ancien("vanguard"), std::env::consts::EXE_SUFFIX));
        std::fs::create_dir_all(programme.parent().unwrap()).unwrap();
        std::fs::write(&programme, "ancien").unwrap();
        let mut passages = 0;
        for _ in 0..2 {
            migrer(
                &d.join("ancien"),
                &d,
                || Some(String::new()),
                |_| {
                    passages += 1;
                    bilan_reglages(&d, [(raccourci_dans(Some(n.clone()), |_| panic!()), "test")])
                },
            );
        }
        assert_eq!(passages, 1);
        assert!(!attente.exists());
        assert_eq!(std::fs::read_to_string(n).unwrap(), "personnel");
        assert!(v.is_file() && programme.is_file());
        std::fs::remove_dir_all(d).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_unite_seule() {
        let d = crate::essais::temporaire().join("migration-orpheline");
        std::fs::create_dir_all(&d).unwrap();
        let essayer = || {
            sauvegarde_dans(
                &d,
                |_, _| panic!("commande inattendue"),
                |_| panic!("activation inattendue"),
                |_, _| panic!("note inattendue"),
            )
        };
        assert_eq!(essayer(), Ok(false));
        let ancien_nom = ancien("vanguard-sauvegarde");
        for extension in ["timer", "service"] {
            let p = d.join(format!("{ancien_nom}.{extension}"));
            std::fs::write(&p, "ancien").unwrap();
            let r = essayer();
            assert!(matches!(r, Err(Suite::Conserver(_))));
            assert!(bilan_reglages(&d, [(r, "essai")]));
            assert_eq!(std::fs::read_to_string(&p).unwrap(), "ancien");
            std::fs::remove_file(p).unwrap();
        }
        std::fs::remove_dir(d).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_etat_temporaire_ou_durable() {
        let d = crate::essais::temporaire().join("migration-incertaine");
        std::fs::create_dir_all(&d).unwrap();
        let minuterie = "vanguard-sauvegarde.timer";
        let service = "vanguard-sauvegarde.service";
        for nom in [minuterie, service] {
            std::fs::write(d.join(ancien(nom)), "avant").unwrap();
        }
        let essayer = |etat: &str| {
            sauvegarde_dans(
                &d,
                |_, _| panic!("commande inattendue"),
                |_| decoder_activation(Some(0), etat),
                |_, _| panic!("note inattendue"),
            )
        };
        let durable = essayer("static");
        assert!(matches!(durable, Err(Suite::Conserver(_))));
        let temporaire = essayer("");
        assert_eq!(temporaire, Err(Suite::Reessayer));
        assert!(!bilan_reglages(&d, [(durable, "durable"), (temporaire, "temporaire")]));
        for nom in [minuterie, service] {
            assert!(!d.join(nom).exists());
            assert!(d.join(ancien(nom)).is_file());
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_minuterie_differente() {
        use std::os::unix::fs::MetadataExt;
        let d = crate::essais::temporaire().join("migration-minuterie-differente");
        std::fs::create_dir_all(&d).unwrap();
        let t = "vanguard-sauvegarde.timer";
        let s = "vanguard-sauvegarde.service";
        std::fs::write(d.join(ancien(t)), "minuterie\n").unwrap();
        std::fs::write(d.join(ancien(s)), "service\n").unwrap();
        std::fs::write(d.join(t), "personnelle\n").unwrap();
        for existe in [false, true] {
            let avant = existe.then(|| {
                std::fs::write(d.join(s), "service\n").unwrap();
                std::fs::File::open(d.join(s)).unwrap()
            });
            let r = sauvegarde_dans(
                &d,
                |_, _| panic!("commande inattendue"),
                |nom| {
                    assert_eq!(nom, ancien(t));
                    Ok(true)
                },
                |_, _| panic!("note inattendue"),
            );
            assert!(matches!(r, Err(Suite::Conserver(_))));
            assert!(bilan_reglages(&d, [(r, "essai")]));
            assert_eq!(std::fs::read_to_string(d.join(ancien(t))).unwrap(), "minuterie\n");
            assert_eq!(std::fs::read_to_string(d.join(ancien(s))).unwrap(), "service\n");
            assert_eq!(std::fs::read_to_string(d.join(t)).unwrap(), "personnelle\n");
            if let Some(f) = avant {
                assert_eq!(
                    std::fs::symlink_metadata(d.join(s)).unwrap().ino(),
                    f.metadata().unwrap().ino()
                );
                assert_eq!(std::fs::read_to_string(d.join(s)).unwrap(), "service\n");
            } else {
                assert_eq!(
                    std::fs::symlink_metadata(d.join(s)).unwrap_err().kind(),
                    std::io::ErrorKind::NotFound
                );
            }
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_lecture_unite() {
        use std::io::ErrorKind;
        let d = crate::essais::temporaire().join("migration-lecture-unite");
        std::fs::create_dir_all(&d).unwrap();
        let temoin = d.join("reprise-reglages.en-cours");
        std::fs::write(&temoin, "").unwrap();
        for erreur in [
            ErrorKind::TimedOut,
            ErrorKind::WouldBlock,
            ErrorKind::Interrupted,
            ErrorKind::InvalidData,
        ] {
            let temporaire = erreur != ErrorKind::InvalidData;
            migrer(
                &d.join("avant"),
                &d,
                || Some("programme".to_owned()),
                |_| {
                    let r = lecture_unite(Err(erreur.into()), "conflit").map(|_| false);
                    if temporaire {
                        assert_eq!(r, Err(Suite::Reessayer));
                    } else {
                        assert_eq!(r, Err(Suite::Conserver("conflit")));
                    }
                    bilan_reglages(&d, [(r, "essai")])
                },
            );
            assert_eq!(temoin.try_exists().unwrap(), temporaire);
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_apres_nettoyage_interrompu() {
        use std::io::ErrorKind;
        use std::os::unix::fs::MetadataExt;
        for cause in [ErrorKind::TimedOut, ErrorKind::WouldBlock, ErrorKind::Interrupted] {
            let d = crate::essais::Jetable::nouveau("nettoyage-temporaire");
            let service = "vanguard-sauvegarde.service";
            let timer = "vanguard-sauvegarde.timer";
            let nouveau = d.join(service);
            let attente = d.join("reprise-reglages.en-cours");
            std::fs::write(&attente, "").unwrap();
            std::fs::write(d.join(ancien(service)), "service\n").unwrap();
            std::fs::write(d.join(ancien(timer)), "minuterie\n").unwrap();
            let mut relu = false;
            migrer(
                &d.join("avant"),
                &d,
                || Some("programme".into()),
                |_| {
                    // Le dossier manquant fait échouer la création de la minuterie
                    // après la création du service. Seule la relecture est simulée.
                    let r = copier_paire(
                        &nouveau,
                        "service\n",
                        &d.join("absent").join(timer),
                        "minuterie\n",
                        |p| {
                            assert_eq!(p, nouveau);
                            assert_eq!(std::fs::read_to_string(p).unwrap(), "service\n");
                            relu = true;
                            Err(cause.into())
                        },
                    )
                    .map(|()| true);
                    bilan_reglages(&d, [(r, "essai")])
                },
            );
            assert!(relu);
            assert!(attente.try_exists().unwrap(), "{cause:?}");
            let reste = std::fs::File::open(&nouveau).unwrap();
            assert_eq!(std::fs::read_to_string(&nouveau).unwrap(), "service\n");
            assert_eq!(std::fs::read_to_string(d.join(ancien(service))).unwrap(), "service\n");
            assert_eq!(std::fs::read_to_string(d.join(ancien(timer))).unwrap(), "minuterie\n");
            let note = std::cell::Cell::new(false);
            migrer(
                &d.join("avant"),
                &d,
                || Some("programme".into()),
                |_| {
                    let r = sauvegarde_dans(
                        &d,
                        |_, _| true,
                        |_| Ok(false),
                        |t, s| {
                            assert_eq!((t, s), ("minuterie\n", "service\n"));
                            note.set(true);
                            true
                        },
                    );
                    assert_eq!(r, Ok(true));
                    bilan_reglages(&d, [(r, "essai")])
                },
            );
            assert!(note.get());
            assert!(!attente.try_exists().unwrap());
            assert_eq!(
                std::fs::symlink_metadata(&nouveau).unwrap().ino(),
                reste.metadata().unwrap().ino()
            );
            assert_eq!(std::fs::read_to_string(&nouveau).unwrap(), "service\n");
            assert_eq!(std::fs::read_to_string(d.join(timer)).unwrap(), "minuterie\n");
            for nom in [service, timer] {
                assert!(!d.join(ancien(nom)).try_exists().unwrap());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_conflit_pendant_nettoyage() {
        use std::io::ErrorKind;
        use std::os::unix::fs::MetadataExt;
        let dossier = crate::essais::Jetable::nouveau("conflit-nettoyage");
        let service = dossier.join("vanguard-sauvegarde.service");
        let minuterie = dossier.join("vanguard-sauvegarde.timer");
        let temoin = dossier.join("reprise-reglages.en-cours");
        let anciennes = [
            (ancien("vanguard-sauvegarde.service"), "service"),
            (ancien("vanguard-sauvegarde.timer"), "minuterie"),
        ]
        .map(|(nom, texte)| {
            let p = dossier.join(nom);
            std::fs::write(&p, texte).unwrap();
            let f = std::fs::File::open(&p).unwrap();
            (p, texte, f)
        });
        let verifier_bilan = |resultat: Result<(), Suite>| {
            assert!(matches!(resultat, Err(Suite::Conserver(_))));
            std::fs::File::create_new(&temoin).unwrap();
            migrer(
                &dossier.join("avant"),
                &dossier,
                || Some("programme".into()),
                |_| bilan_reglages(&dossier, [(resultat.map(|()| true), "essai")]),
            );
            assert!(!temoin.try_exists().unwrap());
            for (p, texte, f) in &anciennes {
                assert_eq!(std::fs::symlink_metadata(p).unwrap().ino(), f.metadata().unwrap().ino());
                assert_eq!(std::fs::read_to_string(p).unwrap(), *texte);
            }
            assert_eq!(std::fs::read_to_string(&service).unwrap(), "service");
            assert_eq!(std::fs::read_to_string(&minuterie).unwrap(), "personnelle");
        };
        std::fs::write(&minuterie, "personnelle").unwrap();
        let mut relu = false;
        let resultat = copier_paire(&service, "service", &minuterie, "minuterie", |p| {
            assert_eq!(p, service);
            relu = true;
            Err(ErrorKind::TimedOut.into())
        });
        assert!(relu);
        verifier_bilan(resultat);
        // À la relance, un service déjà présent n'est plus à retirer.
        let resultat = copier_paire(&service, "service", &minuterie, "minuterie", |_| {
            panic!("nettoyage d'une unité préexistante")
        });
        verifier_bilan(resultat);

        for (cas, erreur) in [
            ("remplacement", ErrorKind::TimedOut),
            ("refus", ErrorKind::PermissionDenied),
        ] {
            let destination = dossier.join(cas);
            let resultat = copier_paire(
                &destination,
                "service",
                &dossier.join("absent/timer"),
                "minuterie",
                |chemin| {
                    if cas == "remplacement" {
                        std::fs::rename(chemin, dossier.join("deplace")).unwrap();
                        std::fs::write(chemin, "service").unwrap();
                    }
                    Err(erreur.into())
                },
            );
            let Err(Suite::Conserver(raison)) = &resultat else {
                panic!("conflit non conservé")
            };
            assert!(raison.contains(tr!("Retour incomplet", "Rollback incomplete")));
            verifier_bilan(resultat);
            assert_eq!(std::fs::read_to_string(destination).unwrap(), "service");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_unite_remplacee() {
        let d = crate::essais::temporaire().join("migration-remplacement");
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("vanguard-sauvegarde.service");
        let f = copier_unite(&p, "service").unwrap().unwrap();
        assert!(copier_unite(&p, "service").unwrap().is_none());
        std::fs::write(&p, "modifie").unwrap();
        let incomplet = || {
            let Err(Suite::Conserver(raison)) = retirer_unite(&p, &f, Some("service"), crate::sauvegarde::lire_unite)
            else {
                panic!("retour incomplet non signalé");
            };
            assert!(raison.contains(tr!("Retour incomplet", "Rollback incomplete")));
        };
        incomplet();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "modifie");
        std::fs::rename(&p, d.join("deplace")).unwrap();
        std::fs::write(&p, "service").unwrap();
        incomplet();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "service");
        std::fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink(d.join("deplace"), &p).unwrap();
        assert!(matches!(
            retirer_unite(&p, &f, None, crate::sauvegarde::lire_unite),
            Err(Suite::Conserver(_))
        ));
        assert!(p.is_symlink());
        std::fs::remove_file(&p).unwrap();
        assert_eq!(
            retirer_unite(&p, &f, Some("service"), crate::sauvegarde::lire_unite),
            Ok(())
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reprise_unite_speciale() {
        let d = crate::essais::temporaire().join("migration-tube");
        std::fs::create_dir_all(&d).unwrap();
        let t = "vanguard-sauvegarde.timer";
        let s = "vanguard-sauvegarde.service";
        let p = d.join(ancien(s));
        std::fs::write(d.join(ancien(t)), "timer").unwrap();
        let essayer = || {
            sauvegarde_dans(
                &d,
                |_, _| panic!("commande inattendue"),
                |_| Ok(true),
                |_, _| panic!("note inattendue"),
            )
        };
        crate::essais::tube_nomme(&p).unwrap();
        assert!(matches!(essayer(), Err(Suite::Conserver(_))));
        std::fs::remove_file(&p).unwrap();
        // Avec le même texte, seul le refus du lien interdit la poursuite.
        std::fs::write(&p, "avant\n").unwrap();
        std::os::unix::fs::symlink(&p, d.join(s)).unwrap();
        assert!(matches!(essayer(), Err(Suite::Conserver(_))));
        assert!(d.join(s).is_symlink());
        assert!(!d.join(t).exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn reprise_creation_ou_conflit() {
        let d = crate::essais::temporaire().join("migration-creation");
        std::fs::create_dir_all(&d).unwrap();
        let n = d.join("Vanguard.desktop");
        let v = d.join(ancien("Vanguard.desktop"));
        assert_eq!(raccourci_dans(Some(n.clone()), |_| panic!()), Ok(false));
        std::fs::write(&v, ancien(crate::raccourci::MARQUE)).unwrap();
        assert_eq!(raccourci_dans(Some(n.clone()), |_| false), Err(Suite::Reessayer));
        assert!(v.is_file());
        assert_eq!(raccourci_dans(Some(n.clone()), |_| true), Err(Suite::Reessayer));
        assert!(v.is_file());
        assert_eq!(
            raccourci_dans(Some(n.clone()), |p| std::fs::write(p, crate::raccourci::MARQUE).is_ok()),
            Ok(true)
        );
        assert!(n.is_file() && !v.exists());
        std::fs::remove_dir_all(d).unwrap();
    }
}
