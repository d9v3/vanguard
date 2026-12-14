//! Caméra et micro : qui s'en sert ? En lecture seule. Sous Windows, le système note pour chaque programme la
//! dernière fois qu'il a utilisé la caméra ou le micro (et s'il s'en sert en ce moment) : Vanguard le lit et le date,
//! en signalant un programme lancé depuis un dossier temporaire ou Téléchargements. Sous Linux, aucun historique
//! n'existe : Vanguard dit ce qui tient la caméra (/dev/video*) et ce qui enregistre le micro (flux de PipeWire ou
//! PulseAudio) en ce moment, pour les programmes de ce compte.

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use crate::ui::*;

/// Un programme vu avec la caméra ou le micro.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Usage {
    /// Nom montré (application du Store) ou chemin du programme.
    programme: String,
    /// Dernier usage, « AAAA-MM-JJ HH:MM » ; `None` : jamais daté (Linux : en ce moment).
    dernier: Option<String>,
    en_cours: bool,
}

/// Un programme qui n'a rien à faire avec la caméra ou le micro, d'après l'endroit d'où il se lance.
pub(crate) fn lieu_suspect(programme: &str) -> bool {
    let bas = programme.to_lowercase().replace('/', "\\");
    [
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\downloads\\",
        "\\téléchargements\\",
        "\\users\\public\\",
    ]
    .iter()
    .any(|d| bas.contains(d))
}

/// Une lecture incomplète peut avoir trouvé des programmes. Ne jamais en déduire qu'il n'y en a aucun.
#[derive(Debug, Default)]
struct Lecture {
    usages: Vec<Usage>,
    complete: bool,
}

impl Lecture {
    fn liste(&self) -> Option<&[Usage]> {
        (self.complete || !self.usages.is_empty()).then_some(&self.usages)
    }
}

#[cfg(windows)]
fn relever() -> (Lecture, Lecture) {
    let lire = |appareil| usages_windows(windows::consentement(false, appareil).ok());
    (lire("webcam"), lire("microphone"))
}

#[cfg(target_os = "linux")]
fn relever() -> (Lecture, Lecture) {
    (linux::camera(), linux::micro())
}

fn afficher(titre_appareil: &str, lecture: &Lecture, manque: &str) {
    section(titre_appareil);
    let usages = &lecture.usages;
    if !lecture.complete {
        afficher_aligne("  ? ", manque, 4, GRIS);
    } else if usages.is_empty() {
        trp!("  {GRIS}Aucun programme.{RESET}", "  {GRIS}No program.{RESET}");
        return;
    }
    for u in usages.iter().take(15) {
        let marque = if lieu_suspect(&u.programme) {
            format!("{}⚠{RESET}", couleur(crate::risk::Niveau::Eleve))
        } else if u.en_cours {
            format!("{}●{RESET}", couleur(crate::risk::Niveau::Moyen))
        } else {
            format!("{GRIS}·{RESET}")
        };
        let quand = match (&u.dernier, u.en_cours) {
            (_, true) => tr!("en ce moment", "right now").to_string(),
            (Some(d), false) => d.clone(),
            (None, false) => String::new(),
        };
        afficher_aligne(
            &format!("  {marque} {GRIS}{quand:<16}{RESET} "),
            &affichable(&u.programme),
            21,
            "",
        );
    }
    if usages.len() > 15 {
        trp!(
            "  {GRIS}… et {} autre(s).{RESET}",
            "  {GRIS}… and {} more.{RESET}",
            usages.len().saturating_sub(15)
        );
    }
}

/// `vanguard camera-micro` et le menu Antivirus et protection.
pub fn afficher_tout() {
    titre(tr!(
        "Caméra et micro : qui s'en sert ?",
        "Camera and microphone: who uses them?"
    ));
    #[cfg(any(windows, target_os = "linux"))]
    let (camera, micro) = relever();
    #[cfg(windows)]
    {
        let manque = tr!(
            "Lecture incomplète du registre de ce compte. Usage non vérifié.",
            "This account's registry could not be read in full. Use not verified."
        );
        afficher(tr!("CAMÉRA", "CAMERA"), &camera, manque);
        afficher(tr!("MICRO", "MICROPHONE"), &micro, manque);
    }
    #[cfg(target_os = "linux")]
    {
        afficher(
            tr!("CAMÉRA, EN CE MOMENT", "CAMERA, RIGHT NOW"),
            &camera,
            tr!(
                "Lecture incomplète des processus de ce compte (/proc). Usage non vérifié.",
                "Could not check all processes for this account (/proc). Use not verified."
            ),
        );
        afficher(
            tr!("MICRO, EN CE MOMENT", "MICROPHONE, RIGHT NOW"),
            &micro,
            tr!(
                "Impossible de lire tous les flux du micro avec pactl. Usage non vérifié.",
                "Could not read all microphone streams with pactl. Use not verified."
            ),
        );
        println!();
        for l in envelopper(
            tr!(
                "Linux ne garde pas d'historique : seul ce qui s'en sert maintenant se voit, pour les programmes de ce compte. Relancez l'outil quand le voyant de la caméra s'allume sans raison.",
                "Linux keeps no history: only what uses them now is visible, for this account's programs. Run the tool again when the camera light turns on for no reason."
            ),
            LARGEUR - 2,
        ) {
            println!("  {GRIS}{l}{RESET}");
        }
    }
    #[cfg(any(windows, target_os = "linux"))]
    conclure(&camera, &micro);
}

/// Une liste illisible vaut `null`. Si elle est partielle, garder les usages connus et dire le manque.
pub fn json() {
    #[cfg(any(windows, target_os = "linux"))]
    {
        let (camera, micro) = relever();
        println!("{}", vue_json(&camera, &micro, cfg!(windows)));
    }
}

/// La vue JSON : chaque programme (affichable), sa dernière fois, en cours ou non, lancé d'un lieu suspect ; puis ce
/// qu'il faut en conclure, dans la langue de l'interface. `historique` : Windows (des dates), sinon en ce moment.
#[cfg(any(windows, target_os = "linux", test))]
fn vue_json(camera: &Lecture, micro: &Lecture, historique: bool) -> serde_json::Value {
    let liste = |u: Option<&[Usage]>| {
        u.map(|l| {
            l.iter()
                .map(|u| {
                    serde_json::json!({
                        "programme": affichable(&u.programme),
                        "dernier": u.dernier,
                        "en_cours": u.en_cours,
                        "lieu_suspect": lieu_suspect(&u.programme),
                    })
                })
                .collect::<Vec<_>>()
        })
    };
    let vus: Vec<&Usage> = camera.usages.iter().chain(&micro.usages).collect();
    let suspects = vus.iter().filter(|u| lieu_suspect(&u.programme)).count();
    let tout_lu = camera.complete && micro.complete;
    let conclusion = if vus.is_empty() && !tout_lu {
        tr!(
            "Rien vu, mais tout n'a pas pu être lu : non vérifié. Rien n'a été changé.",
            "Nothing seen, but not everything could be read: not verified. Nothing was changed."
        )
    } else if vus.is_empty() {
        tr!(
            "Aucun programme ne s'en sert. Rien n'a été changé.",
            "No program uses them. Nothing was changed."
        )
    } else if suspects == 0 {
        tr!(
            "Un programme que vous ne reconnaissez pas : cherchez son nom, puis retirez-le. Rien n'a été changé.",
            "A program you do not recognize: look up its name, then remove it. Nothing was changed."
        )
    } else {
        tr!(
            "Un programme lancé depuis un dossier temporaire ou Téléchargements s'est servi de la caméra ou du micro : faites vérifier le fichier avant tout. Rien n'a été changé.",
            "A program started from a temporary folder or Downloads used the camera or microphone: have the file checked first. Nothing was changed."
        )
    };
    let conclusion = if !tout_lu && !vus.is_empty() {
        trf!(
            "Lecture incomplète. Certains usages restent non vérifiés. {conclusion}",
            "Incomplete reading. Some uses remain unverified. {conclusion}"
        )
    } else {
        conclusion.to_string()
    };
    serde_json::json!({
        "schema": 1,
        "historique": historique,
        "camera": liste(camera.liste()),
        "micro": liste(micro.liste()),
        "tout_lu": tout_lu,
        "suspects": suspects,
        "conclusion": conclusion,
    })
}

#[cfg(any(windows, target_os = "linux"))]
fn conclure(camera: &Lecture, micro: &Lecture) {
    let usages: Vec<&Usage> = camera.usages.iter().chain(&micro.usages).collect();
    let suspects = usages.iter().filter(|u| lieu_suspect(&u.programme)).count();
    println!();
    if usages.is_empty() && !(camera.complete && micro.complete) {
        trp!(
            "  {GRIS}Lecture incomplète. Usage non vérifié. Rien n'a été changé.{RESET}",
            "  {GRIS}Incomplete reading. Use not verified. Nothing was changed.{RESET}"
        );
    } else if usages.is_empty() {
        trp!(
            "  {VERT}✔{RESET} Aucun programme ne s'en sert. Rien n'a été changé.",
            "  {VERT}✔{RESET} No program uses them. Nothing was changed."
        );
    } else if suspects == 0 {
        for l in envelopper(
            tr!(
                "Un programme que vous ne reconnaissez pas : cherchez son nom, puis retirez-le (Logiciels, ou « Mon ordinateur est-il contrôlé ? » pour un logiciel de prise de contrôle). Rien n'a été changé.",
                "A program you do not recognize: look up its name, then remove it (Software, or “Is my computer being controlled?” for a remote access tool). Nothing was changed."
            ),
            LARGEUR - 2,
        ) {
            println!("  {l}");
        }
    } else {
        for l in envelopper(
            tr!(
                "⚠ Un programme lancé depuis un dossier temporaire ou Téléchargements s'est servi de la caméra ou du micro : un logiciel espion se cache souvent là. Faites vérifier le fichier (Vérifier un fichier téléchargé, Analyse YARA) avant tout. Rien n'a été changé.",
                "⚠ A program started from a temporary folder or Downloads used the camera or microphone: spyware often hides there. Have the file checked (Check a downloaded file, YARA scan) first. Nothing was changed."
            ),
            LARGEUR - 2,
        ) {
            println!("  {l}");
        }
    }
}

/// « 2026-10-18 21:04 » d'un FILETIME de Windows (centaines de nanosecondes depuis 1601), en heure locale.
#[cfg(any(windows, test))]
pub(crate) fn date_filetime(ft: u64) -> Option<String> {
    if ft == 0 {
        return None;
    }
    let secondes = (i64::try_from(ft / 10_000_000).ok()?).saturating_sub(11_644_473_600);
    let utc = chrono::DateTime::from_timestamp(secondes, 0)?;
    Some(utc.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
}

/// Les usages d'après le registre : (nom de la sous-clé, début, fin) ; un programme hors du Store a pour nom son
/// chemin, « \ » écrit « # ». Fin à zéro et début non nul : en cours. Les plus récents en tête.
#[cfg(any(windows, test))]
fn juger_windows(entrees: &[(String, u64, u64)]) -> Vec<Usage> {
    let mut usages: Vec<(u64, Usage)> = entrees
        .iter()
        .filter(|(_, debut, _)| *debut != 0)
        .map(|(nom, debut, fin)| {
            let programme = nom_programme(nom);
            let en_cours = *fin == 0;
            (
                (*debut).max(*fin),
                Usage {
                    programme,
                    dernier: date_filetime((*debut).max(*fin)),
                    en_cours,
                },
            )
        })
        .collect();
    usages.sort_by_key(|(t, u)| (!u.en_cours, std::cmp::Reverse(*t)));
    usages.into_iter().map(|(_, u)| u).collect()
}

/// Le nom montré d'une sous-clé du registre : un programme hors du Store a pour nom son chemin, « \ » écrit « # ».
#[cfg(any(windows, test))]
pub(crate) fn nom_programme(nom: &str) -> String {
    if nom.contains('#') {
        nom.replace('#', "\\")
    } else {
        nom.to_string()
    }
}

/// Ce que le registre (ConsentStore de CapabilityAccessManager) dit d'une capacité : `webcam`, `microphone`,
/// `location` ou `contacts`. Partagé avec le bilan de confidentialité (`acces`), qui lit aussi l'autorisation.
#[cfg(any(windows, test))]
#[derive(Debug, Default, Clone)]
pub(crate) struct Consentement {
    /// « Allow » ou « Deny » de la clé de la capacité : l'interrupteur de tout le compte (HKCU) ou de l'appareil
    /// (HKLM).
    pub(crate) global: Option<String>,
    /// La même chose pour les programmes classiques (sous-clé « NonPackaged »).
    pub(crate) hors_store: Option<String>,
    pub(crate) entrees: Vec<Entree>,
    pub(crate) incomplet: bool,
}

#[cfg(any(windows, test))]
impl Consentement {
    pub(crate) fn incomplet(&self) -> bool {
        self.incomplet || self.entrees.iter().any(|e| e.usage.is_none())
    }
}

/// Une application notée sous la capacité.
#[cfg(any(windows, test))]
#[derive(Debug, Clone)]
pub(crate) struct Entree {
    /// Nom de la sous-clé : famille du paquet (Store) ou chemin, « \ » écrit « # » (programme classique).
    pub(crate) nom: String,
    /// « Allow » ou « Deny » ; les programmes classiques n'en ont souvent pas.
    pub(crate) valeur: Option<String>,
    /// FILETIME du début et de la fin. (0, 0) si jamais utilisé, None si illisible.
    pub(crate) usage: Option<(u64, u64)>,
    pub(crate) hors_store: bool,
}

/// Une fin absente ou illisible ne prouve pas que le programme utilise encore l'appareil.
#[cfg(any(windows, test))]
fn dates(debut: std::io::Result<u64>, fin: std::io::Result<u64>) -> Option<(u64, u64)> {
    use std::io::ErrorKind::NotFound;
    match (debut, fin) {
        (Ok(d), Ok(f)) if d != 0 || f == 0 => Some((d, f)),
        (Err(d), Err(f)) if d.kind() == NotFound && f.kind() == NotFound => Some((0, 0)),
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn usages_windows(compte: Option<Consentement>) -> Lecture {
    let Some(c) = compte else { return Lecture::default() };
    let complete = !c.incomplet();
    let entrees: Vec<_> = c
        .entrees
        .into_iter()
        .filter_map(|e| {
            let (debut, fin) = e.usage?;
            Some((e.nom, debut, fin))
        })
        .collect();
    Lecture {
        usages: juger_windows(&entrees),
        complete,
    }
}

#[cfg(windows)]
pub(crate) mod windows {
    use super::{Consentement, Entree, dates};
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    /// Les valeurs facultatives ne sont pas toujours présentes, même sous une clé lisible.
    fn facultatif<T>(r: std::io::Result<T>, incomplet: &mut bool) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(e) => {
                *incomplet |= e.kind() != std::io::ErrorKind::NotFound;
                None
            }
        }
    }

    fn lire_cle(c: &mut Consentement, cle: &RegKey, hors_store: bool) {
        for nom in cle.enum_keys() {
            let Ok(nom) = nom else {
                c.incomplet = true;
                continue;
            };
            if !hors_store && nom == "NonPackaged" {
                continue;
            }
            let Ok(k) = cle.open_subkey(&nom) else {
                c.incomplet = true;
                continue;
            };
            c.entrees.push(Entree {
                valeur: facultatif(k.get_value("Value"), &mut c.incomplet),
                usage: dates(k.get_value("LastUsedTimeStart"), k.get_value("LastUsedTimeStop")),
                nom,
                hors_store,
            });
        }
    }

    /// La capacité de ce compte (HKCU) ou de tout l'ordinateur (HKLM).
    pub(crate) fn consentement(machine: bool, capacite: &str) -> std::io::Result<Consentement> {
        let ruche = RegKey::predef(if machine { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER });
        let racine = ruche.open_subkey(format!(
            r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{capacite}"
        ))?;
        let mut c = Consentement::default();
        c.global = facultatif(racine.get_value("Value"), &mut c.incomplet);
        lire_cle(&mut c, &racine, false);
        if let Some(h) = facultatif(racine.open_subkey("NonPackaged"), &mut c.incomplet) {
            lire_cle(&mut c, &h, true);
            c.hors_store = facultatif(h.get_value("Value"), &mut c.incomplet);
        }
        Ok(c)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{Lecture, Usage};
    use std::io::{ErrorKind, Result};
    use std::os::unix::fs::MetadataExt;

    /// Un descripteur refermé ou un processus terminé pendant la lecture n'est pas un refus.
    pub(super) fn tient_camera(fichiers: Result<std::fs::ReadDir>) -> Result<bool> {
        let mut erreur = None;
        for fd in fichiers? {
            match fd.and_then(|f| std::fs::read_link(f.path())) {
                Ok(lien) if lien.as_os_str().as_encoded_bytes().starts_with(b"/dev/video") => return Ok(true),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => erreur = Some(e),
            }
        }
        erreur.map_or(Ok(false), Err)
    }

    fn examiner(dossier: &std::path::Path) -> Result<bool> {
        if dossier.metadata()?.uid() != crate::socle::euid() {
            return Ok(false);
        }
        tient_camera(std::fs::read_dir(dossier.join("fd")))
    }

    pub(super) fn relever_camera(
        pids: Option<Vec<u32>>,
        examiner: impl Fn(u32) -> Result<bool>,
        nom: impl Fn(u32) -> Option<String>,
    ) -> Lecture {
        let Some(pids) = pids else { return Lecture::default() };
        let mut lecture = Lecture {
            usages: Vec::new(),
            complete: true,
        };
        for pid in pids {
            match examiner(pid) {
                Ok(true) => {
                    let programme = nom(pid).map_or_else(|| format!("PID {pid}"), |n| format!("{} ({pid})", n.trim()));
                    lecture.usages.push(Usage {
                        programme,
                        dernier: None,
                        en_cours: true,
                    });
                }
                Ok(false) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(_) => lecture.complete = false,
            }
        }
        lecture
    }

    pub(super) fn camera() -> Lecture {
        relever_camera(
            crate::socle::processus::pids(),
            |pid| examiner(std::path::Path::new(&format!("/proc/{pid}"))),
            crate::socle::processus::nom_court,
        )
    }

    pub(super) fn micro() -> Lecture {
        crate::commande::lancer_en_anglais(
            crate::commande::par_le_systeme("pactl").args(["list", "source-outputs"]),
            5,
        )
        .filter(|r| r.code == Some(0))
        .map(|r| super::lire_pactl(&r.sortie))
        .unwrap_or_default()
    }
}

/// Un en-tête en début de ligne par flux. Un nom d'application peut lui-même contenir « Source Output # ».
#[cfg(any(target_os = "linux", test))]
fn lire_pactl(texte: &str) -> Lecture {
    let mut lecture = Lecture {
        usages: Vec::new(),
        complete: true,
    };
    let mut lignes = texte.lines().peekable();
    while let Some(entete) = lignes.next() {
        if entete.trim().is_empty() {
            continue;
        }
        if entete
            .strip_prefix("Source Output #")
            .and_then(|n| n.trim_end().parse::<u32>().ok())
            .is_none()
        {
            lecture.complete = false;
            continue;
        }
        let mut nom = None;
        let mut binaire = None;
        while let Some(ligne) = lignes.next_if(|l| l.is_empty() || l.starts_with(char::is_whitespace)) {
            let Some((cle, valeur)) = ligne.trim().split_once(" = ") else {
                continue;
            };
            let valeur = valeur.trim().trim_matches('"');
            if !valeur.is_empty() {
                match cle {
                    "application.process.binary" => binaire = Some(valeur),
                    "application.name" => nom = Some(valeur),
                    _ => {}
                }
            }
        }
        let programme = binaire
            .or(nom)
            .unwrap_or_else(|| tr!("programme inconnu", "unknown program"));
        if !lecture.usages.iter().any(|u| u.programme == programme) {
            lecture.usages.push(Usage {
                programme: programme.to_string(),
                dernier: None,
                en_cours: true,
            });
        }
    }
    lecture
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    /// La vue JSON : une lecture manquée vaut `null` et « non vérifié », jamais « aucun programme ».
    #[test]
    fn la_vue_json_ne_conclut_pas_sans_tout_lire() {
        let u = Usage {
            programme: r"C:\Users\alice\Downloads\outil.exe".into(),
            dernier: None,
            en_cours: true,
        };
        let vide = Lecture {
            usages: vec![],
            complete: true,
        };
        let v = super::vue_json(&Lecture::default(), &vide, false);
        assert!(v["camera"].is_null() && v["tout_lu"] == false);
        assert!(
            v["conclusion"].as_str().unwrap().contains("non vérifié")
                || v["conclusion"].as_str().unwrap().contains("not verified")
        );
        let v = super::vue_json(
            &Lecture {
                usages: vec![u],
                complete: true,
            },
            &vide,
            true,
        );
        assert_eq!(
            (v["suspects"].as_u64(), v["camera"][0]["lieu_suspect"].as_bool()),
            (Some(1), Some(true))
        );
    }

    use super::*;

    #[test]
    fn registre_incomplet() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        let absent = usages_windows(None);
        let v = vue_json(&absent, &absent, true);
        assert!(v["camera"].is_null() && v["micro"].is_null() && v["tout_lu"] == false);
        let vide = usages_windows(Some(Consentement::default()));
        assert_eq!(vide.liste(), Some([].as_slice()));
        assert_eq!(vue_json(&vide, &vide, true)["tout_lu"], true);
        let partiel = usages_windows(Some(Consentement {
            incomplet: true,
            ..Consentement::default()
        }));
        assert!(partiel.liste().is_none());
        assert_eq!(dates(Err(NotFound.into()), Err(NotFound.into())), Some((0, 0)));
        assert_eq!(dates(Ok(42), Err(PermissionDenied.into())), None);
        assert_eq!(dates(Err(PermissionDenied.into()), Ok(0)), None);
        assert_eq!(dates(Ok(42), Err(NotFound.into())), None);
        let entree = |usage| Entree {
            nom: "Visio".into(),
            valeur: None,
            usage,
            hors_store: false,
        };
        let compte = Consentement {
            entrees: vec![entree(None), entree(dates(Ok(42), Ok(0)))],
            ..Consentement::default()
        };
        let v = vue_json(&usages_windows(Some(compte)), &vide, true);
        assert_eq!(v["tout_lu"], false);
        assert_eq!(v["camera"].as_array().unwrap().len(), 1);
        assert_eq!(v["camera"][0]["en_cours"], true);
        assert!(
            v["conclusion"]
                .as_str()
                .unwrap()
                .contains(tr!("incomplète", "Incomplete"))
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn processus_illisible() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        let examiner = |pid| match pid {
            42 => linux::tient_camera(Err(PermissionDenied.into())),
            43 => linux::tient_camera(Err(NotFound.into())),
            _ => Ok(true),
        };
        let relever = |pids| linux::relever_camera(pids, examiner, |_| Some("Visio".into()));
        assert!(relever(None).liste().is_none());
        assert!(relever(Some(vec![42])).liste().is_none());
        assert_eq!(relever(Some(vec![43])).liste(), Some([].as_slice()));
        let partiel = relever(Some(vec![42, 44]));
        assert!(!partiel.complete);
        assert_eq!(partiel.liste().unwrap()[0].programme, "Visio (44)");
        let v = vue_json(&partiel, &lire_pactl(""), false);
        assert_eq!(v["tout_lu"], false);
        assert_eq!(v["camera"][0]["en_cours"], true);
    }

    #[test]
    fn flux_inconnu() {
        assert!(lire_pactl("format inconnu").liste().is_none());
        assert!(lire_pactl("Source Output #invalide").liste().is_none());
        assert_eq!(lire_pactl("  \n").liste(), Some([].as_slice()));
        let flux = lire_pactl("Source Output #4\n\tapplication.name = \"Source Output #11\"\nillisible");
        assert!(!flux.complete);
        assert_eq!(flux.usages.len(), 1);
        assert_eq!(flux.usages[0].programme, "Source Output #11");
    }

    #[test]
    fn historique_de_windows() {
        // 2026-10-18 01:00:00 UTC en FILETIME, et une heure plus tard.
        let t = (1_792_285_200 + 11_644_473_600) * 10_000_000_u64;
        let h = 3600 * 10_000_000_u64;
        let usages = juger_windows(&[
            ("Microsoft.WindowsCamera_8wekyb3d8bbwe".into(), t, t + h),
            ("C:#Users#alice#AppData#Local#Temp#svc.exe".into(), t + 2 * h, 0),
            ("C:#Program Files#Zoom#bin#Zoom.exe".into(), t + 3 * h, t + 4 * h),
            ("Jamais.Utilisee_123".into(), 0, 0),
        ]);
        assert_eq!(usages.len(), 3);
        // En cours d'abord, puis du plus récent au plus ancien.
        assert!(usages[0].en_cours && usages[0].programme == r"C:\Users\alice\AppData\Local\Temp\svc.exe");
        assert!(lieu_suspect(&usages[0].programme));
        assert_eq!(usages[1].programme, r"C:\Program Files\Zoom\bin\Zoom.exe");
        assert!(!lieu_suspect(&usages[1].programme));
        assert_eq!(usages[2].programme, "Microsoft.WindowsCamera_8wekyb3d8bbwe");
        assert!(usages[2].dernier.as_deref().is_some_and(|d| d.starts_with("2026-10-1")));
        assert_eq!(date_filetime(0), None);
    }

    #[test]
    fn flux_du_micro() {
        let sortie = "Source Output #42\n\tDriver: PipeWire\n\tProperties:\n\t\tapplication.name = \"Firefox\"\n\
                      \t\tapplication.process.binary = \"firefox\"\nSource Output #43\n\tProperties:\n\
                      \t\tapplication.name = \"Discord\"\nSource Output #44\n\tProperties:\n\
                      \t\tapplication.process.binary = \"firefox\"\n";
        let flux = lire_pactl(sortie);
        assert!(flux.complete);
        let u = flux.usages;
        assert_eq!(
            u.iter().map(|x| x.programme.as_str()).collect::<Vec<_>>(),
            ["firefox", "Discord"]
        );
        assert!(u.iter().all(|x| x.en_cours));
        assert_eq!(lire_pactl("").liste(), Some([].as_slice()));
        assert!(lieu_suspect(
            "/home/alice/Téléchargements/x".replace('/', "\\").as_str()
        ));
    }
}
