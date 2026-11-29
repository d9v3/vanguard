//! Le noyau qui tourne face aux failles exploitées du catalogue KEV de la CISA (`failles_connues::NOYAU`). La version
//! se lit dans /proc/sys/kernel/osrelease, sans lancer de programme. Seul un noyau qui suit les versions amont (Arch
//! et ses dérivées, Fedora, un noyau compilé sans suffixe) se juge par son numéro : une distribution qui reporte ses
//! correctifs (Debian, Ubuntu, Red Hat) garde un numéro ancien sur un noyau corrigé, et le constat y reste non
//! vérifié, jamais « vulnérable » ni « sain » à tort.
//!
//! Quand la faille passe par un module que rien ne charge ni n'emploie, Vanguard propose de le bloquer (un fichier
//! `/etc/modprobe.d/vanguard-<module>.conf`, écrit seulement s'il n'existe pas) : un geste de défense
//! (`Defense::BloquerModule`), rejugé par l'enfant root, appliqué après l'accord de la personne, jamais seul ; son
//! contenu est noté avant, et Défaire retire le fichier s'il est encore identique (l'état d'avant, exactement).

use std::collections::{HashMap, HashSet};

use super::failles_connues::{FailleNoyau, NOYAU, Verdict, au_dela_des_plages, juger, lire_texte, rc_sans_source};
use super::*;
use crate::machine::gestes_unix::{Defense, ModuleNoyau, modprobe};
use crate::machine::regles::{Os, regle};
use crate::modele::{Objet, Raison};

regle!(
    "LNX-NOY-008",
    Os::Linux,
    231,
    (
        "noyau face aux failles exploitées (catalogue KEV)",
        "kernel against exploited flaws (KEV catalog)"
    ),
    &[
        "CIS Controls v8 7.3",
        "CISA Known Exploited Vulnerabilities Catalog",
        "MITRE ATT&CK M1016",
        "MITRE ATT&CK M1051"
    ],
    || failles_du_noyau(&lire())
);

const CAT: &str = "Noyau";

/// Le dossier où Vanguard pose ses blocages de modules.
const MODPROBE_VANGUARD: &str = "/etc/modprobe.d/vanguard-";

/// Les failles dont les modules ne sont qu'un chemin parmi d'autres possibles : la source nomme le chemin (Fragnesia :
/// l'entrée ESP, esp4 et esp6), mais le code fautif est au cœur du noyau (la fusion des tampons réseau) et rien ne
/// dit qu'il ne s'atteint que par eux. Leurs modules bloqués ne la font jamais compter atténuée.
const BLOCAGE_PARTIEL: &[&str] = &["CVE-2026-46300"];

/// Une liste de modules nommée dans un texte : les premiers, puis combien d'autres.
const NOMMES_MAX: usize = 8;

/// Ce qui a été lu de l'ordinateur ; `None` quand la lecture a échoué.
pub(super) struct Lecture {
    /// /proc/sys/kernel/osrelease.
    pub(super) release: Option<String>,
    /// La distribution est de la famille d'Arch (ses noyaux suivent les versions amont).
    pub(super) arch: bool,
    /// os-release dit ID=fedora (`fedora_meme`).
    pub(super) fedora: bool,
    /// Les modules chargés (/proc/modules).
    pub(super) charges: Option<HashSet<String>>,
    /// Les modules intégrés au noyau (modules.builtin).
    pub(super) integres: Option<HashSet<String>>,
    /// Les modules installés pour ce noyau (modules.dep) ; `None` aussi pour une liste vide, qui ne prouve rien.
    pub(super) presents: Option<HashSet<String>>,
    /// La configuration de modprobe (modprobe.d, modules.softdep du noyau).
    pub(super) config: modprobe::Config,
    /// Pour chaque module de `ModuleNoyau`, ceux qui en dépendent (modules.dep).
    pub(super) dependants: HashMap<String, Vec<String>>,
    /// Pour chaque module, ce qui s'en sert sur cet ordinateur.
    pub(super) utilisateurs: HashMap<String, Vec<String>>,
}

/// Le nom d'un module tel que le noyau l'écrit (« - » et « _ » se valent).
fn module_normal(nom: &str) -> String {
    nom.replace('-', "_")
}

/// Les modules chargés selon /proc/modules (le premier champ de chaque ligne).
pub(super) fn modules_charges(texte: &str) -> HashSet<String> {
    texte
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(module_normal)
        .collect()
}

/// Les noms de modules d'une liste de fichiers .ko (modules.builtin, ou la partie avant « : » de modules.dep).
pub(crate) fn modules_des_fichiers(texte: &str) -> HashSet<String> {
    texte
        .lines()
        .filter_map(|l| l.split(':').next())
        .filter_map(modprobe::nom_module)
        .collect()
}

/// Les modules présents d'après modules.dep. Un modules.dep vide ou sans module ne prouve aucune absence : inconnu.
fn presents(dep: Option<&str>) -> Option<HashSet<String>> {
    dep.map(modules_des_fichiers).filter(|p| !p.is_empty())
}

/// Un nom de version sûr dans un chemin (`/lib/modules/<release>`).
pub(crate) fn release_sure(release: &str) -> bool {
    !release.is_empty()
        && release != "."
        && release != ".."
        && release
            .bytes()
            .all(|o| o.is_ascii_alphanumeric() || b"._+-~".contains(&o))
}

/// Les noms d'un dossier de modprobe : vide s'il n'existe pas ; `Err` s'il ne se lit pas en entier (droits, trop
/// d'entrées, un nom de configuration qui n'est pas en UTF-8).
fn noms_du_dossier(d: &Path) -> Result<Vec<String>, ()> {
    let entrees = match std::fs::read_dir(d) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(()),
    };
    let mut noms = Vec::new();
    for e in entrees {
        let nom = e.map_err(|_| ())?.file_name();
        if noms.len() >= modprobe::ENTREES_MAX {
            return Err(());
        }
        match nom.into_string() {
            Ok(n) => noms.push(n),
            Err(brut) => {
                let o = brut.as_encoded_bytes();
                if o.ends_with(b".conf") || o.ends_with(b".alias") {
                    return Err(());
                }
            }
        }
    }
    Ok(noms)
}

/// Un fichier retenu de modprobe.d : un lien vers /dev/null le masque (vide) ; un dossier, un lien cassé ou un fichier
/// qui ne se lit pas reste inconnu.
fn lire_conf(p: &Path) -> modprobe::Lu {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return modprobe::Lu::Illisible;
    };
    let cible = if m.file_type().is_symlink() {
        match std::fs::canonicalize(p) {
            Ok(c) => c,
            Err(_) => return modprobe::Lu::Illisible,
        }
    } else {
        p.to_path_buf()
    };
    if cible == Path::new("/dev/null") {
        return modprobe::Lu::Texte(String::new());
    }
    lire_texte(&cible, u64::try_from(modprobe::FICHIER_MAX).unwrap_or(u64::MAX))
        .map_or(modprobe::Lu::Illisible, modprobe::Lu::Texte)
}

/// La configuration de modprobe que kmod lirait : ces dossiers (du plus fort au plus faible), puis `modules.softdep`
/// du noyau quand il existe.
fn lire_modprobe(dossiers: &[&Path], softdep: Option<&Path>) -> modprobe::Config {
    let mut lus = Vec::new();
    let mut noms = Vec::new();
    for d in dossiers {
        noms.push(noms_du_dossier(d).unwrap_or_else(|()| {
            lus.push((d.display().to_string(), modprobe::Lu::Illisible));
            Vec::new()
        }));
    }
    for (i, nom) in modprobe::retenus(&noms) {
        if let Some(d) = dossiers.get(i) {
            let p = d.join(&nom);
            lus.push((p.display().to_string(), lire_conf(&p)));
        }
    }
    let noyau = softdep.and_then(|p| match lire_texte(p, 16 * 1024 * 1024) {
        Ok(t) => Some(modprobe::Lu::Texte(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(modprobe::Lu::Illisible),
    });
    modprobe::Config::lire(&lus, noyau.as_ref())
}

fn lire() -> Lecture {
    let release = lire_texte(Path::new("/proc/sys/kernel/osrelease"), 256)
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let dossier = release
        .as_deref()
        .filter(|r| release_sure(r))
        .map(|r| PathBuf::from("/lib/modules").join(r));
    let texte = |nom: &str| {
        dossier
            .as_ref()
            .and_then(|d| lire_texte(&d.join(nom), 16 * 1024 * 1024).ok())
    };
    let dep = texte("modules.dep");
    let dossiers: Vec<&Path> = modprobe::DOSSIERS.iter().map(Path::new).collect();
    let softdep = dossier.as_ref().map(|d| d.join("modules.softdep"));
    let utilisateurs = ModuleNoyau::TOUS
        .iter()
        .map(|m| {
            let (commandes, chemins) = m.utilisateurs();
            let presents: Vec<String> = commandes
                .iter()
                .filter(|c| natif::present_systeme(c))
                .map(|c| (*c).to_string())
                .chain(
                    chemins
                        .iter()
                        .filter(|c| Path::new(c).exists())
                        .map(|c| (*c).to_string()),
                )
                .collect();
            (m.mot().to_string(), presents)
        })
        .collect();
    let dependants = ModuleNoyau::TOUS
        .iter()
        .map(|m| {
            let d = dep
                .as_deref()
                .map_or_else(Vec::new, |t| modprobe::dependants(t, m.mot()));
            (m.mot().to_string(), d)
        })
        .collect();
    Lecture {
        release,
        arch: famille(crate::socle::systeme::os_release()) == Some(Paquets::Pacman),
        fedora: fedora_meme(crate::socle::systeme::os_release()),
        charges: lire_texte(Path::new("/proc/modules"), 4 * 1024 * 1024)
            .ok()
            .map(|t| modules_charges(&t)),
        integres: texte("modules.builtin").map(|t| modules_des_fichiers(&t)),
        presents: presents(dep.as_deref()),
        config: lire_modprobe(&dossiers, softdep.as_deref()),
        dependants,
        utilisateurs,
    }
}

/// La version d'un noyau : sa version amont (« 6.12.85 »), son numéro -rc, et ce qui suit.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct VersionNoyau {
    pub(super) amont: String,
    pub(super) rc: Option<u32>,
    pub(super) suffixe: String,
}

pub(super) fn analyser(release: &str) -> Option<VersionNoyau> {
    let fin = release
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(release.len());
    let amont = release[..fin].trim_end_matches('.');
    if amont.split('.').filter(|p| !p.is_empty()).count() < 2 || amont.contains("..") {
        return None;
    }
    let reste = &release[fin..];
    let rc = reste.strip_prefix("-rc").and_then(|r| {
        let chiffres: String = r.chars().take_while(char::is_ascii_digit).collect();
        chiffres.parse().ok()
    });
    // Une marque « rc » suivie d'un chiffre ailleurs que juste après le numéro (« 7.1.0-0.rc3….fc45 »,
    // « 7.1.0-070100rc3-generic », une seconde marque) : une forme que Vanguard ne connaît pas, peut-être un -rc.
    // Jugée comme la version finale, elle ferait disparaître les failles que la table dit touchées pour ses -rc :
    // la version n'est pas reconnue.
    let hors_rc = match rc {
        Some(_) => reste
            .get(3..)
            .map_or("", |r| r.trim_start_matches(|c: char| c.is_ascii_digit())),
        None => reste,
    };
    if marque_rc(hors_rc) {
        return None;
    }
    Some(VersionNoyau {
        amont: amont.to_string(),
        rc,
        suffixe: reste.to_string(),
    })
}

/// « rc » (sans égard à la casse) suivi d'un chiffre, n'importe où.
fn marque_rc(texte: &str) -> bool {
    let o = texte.as_bytes();
    o.windows(3).any(|w| match w {
        [r, c, n] => r.eq_ignore_ascii_case(&b'r') && c.eq_ignore_ascii_case(&b'c') && n.is_ascii_digit(),
        _ => false,
    })
}

/// La distribution est Fedora même (ID=fedora), pas une dérivée qui garde sa marque « .fc » avec ses propres
/// noyaux (Nobara, Bazzite, Qubes, qui ne la disent que dans ID_LIKE).
pub(super) fn fedora_meme(os_release: &str) -> bool {
    crate::socle::systeme::valeur(os_release, "ID") == Some("fedora")
}

/// Un morceau d'un suffixe de noyau d'Arch : un nombre, un mot exact, ou un mot suivi d'un nombre (« arch1 »).
#[derive(Clone, Copy)]
enum Morceau {
    Nombre,
    Mot(&'static str),
    MotNombre(&'static str),
}

/// Les suffixes des noyaux d'Arch (PKGBUILD : la balise amont « -arch1 », puis « `-<pkgrel>` » et le nom du paquet
/// sans « linux ») : linux, linux-lts, linux-zen, linux-hardened, linux-rt, linux-rt-lts, linux-mainline. Tout
/// autre noyau sous une distribution de la famille d'Arch (un noyau maison, celui d'un dérivé, un conteneur sur un
/// autre noyau) n'est pas cru sur son numéro.
const SUFFIXES_ARCH: &[&[Morceau]] = {
    use Morceau::{Mot, MotNombre, Nombre};
    &[
        &[MotNombre("arch"), Nombre],
        &[Nombre, Mot("lts")],
        &[MotNombre("zen"), Nombre, Mot("zen")],
        &[MotNombre("hardened"), Nombre, Mot("hardened")],
        &[MotNombre("rt"), MotNombre("arch"), Nombre, Mot("rt")],
        &[MotNombre("rt"), MotNombre("arch"), Nombre, Mot("rt"), Mot("lts")],
        &[Nombre, Mot("mainline")],
    ]
};

fn nombre(t: &str) -> bool {
    !t.is_empty() && t.bytes().all(|o| o.is_ascii_digit())
}

fn suffixe_arch(suffixe: &str) -> bool {
    let Some(reste) = suffixe.strip_prefix('-') else {
        return false;
    };
    let parts: Vec<&str> = reste.split('-').collect();
    SUFFIXES_ARCH.iter().any(|motif| {
        motif.len() == parts.len()
            && motif.iter().zip(&parts).all(|(m, t)| match m {
                Morceau::Nombre => nombre(t),
                Morceau::Mot(w) => t == w,
                Morceau::MotNombre(w) => t.strip_prefix(w).is_some_and(nombre),
            })
    })
}

/// Le numéro dit-il le code ? Oui pour un noyau qui suit l'amont : un noyau d'Arch connu à son suffixe (sous une
/// distribution de la famille d'Arch), Fedora (« .fc43 », sous Fedora même : `fedora`), un noyau compilé sans
/// suffixe. Les autres reportent leurs correctifs sous un numéro figé, ou ne sont pas connus.
pub(super) fn numero_fiable(v: &VersionNoyau, arch: bool, fedora: bool) -> bool {
    let marque_fedora = v.suffixe.match_indices(".fc").any(|(i, _)| {
        v.suffixe
            .get(i.saturating_add(3)..)
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    });
    // « -rcN » vient de l'amont ; ce qui le suit dit la distribution.
    let apres_rc = match v.suffixe.strip_prefix("-rc") {
        Some(r) => r.trim_start_matches(|c: char| c.is_ascii_digit()),
        None => v.suffixe.as_str(),
    };
    (arch && suffixe_arch(apres_rc)) || (fedora && marque_fedora) || apres_rc.is_empty()
}

/// Ce que la table dit de ce noyau pour une faille.
pub(super) fn verdict(f: &FailleNoyau, v: &VersionNoyau, fiable: bool) -> Verdict {
    let branche: String = v.amont.split('.').take(2).collect::<Vec<_>>().join(".");
    let lue = match v.rc {
        // Un -rc d'une version stable (« 6.12.90-rc1 ») : la table ne nomme que les -rc d'une branche neuve.
        Some(_)
            if v.amont
                .split('.')
                .nth(2)
                .is_some_and(|z| !z.trim_start_matches('0').is_empty()) =>
        {
            return Verdict::Douteuse;
        }
        Some(_) => format!("{branche}.0"),
        None => v.amont.clone(),
    };
    let brut = match (v.rc, f.rc.iter().find(|(b, _)| *b == branche)) {
        (Some(n), Some((_, dernier))) if n <= *dernier => Verdict::Touchee,
        (Some(_), Some(_)) => Verdict::Corrigee,
        (Some(_), None) if rc_sans_source(&branche, f.plages, f.rc) => Verdict::Douteuse,
        _ => juger(&lue, f.plages, f.doutes),
    };
    match brut {
        // Une distribution qui reporte ses correctifs garde un numéro ancien : touché ou antérieur selon la table,
        // le code peut être corrigé ou le code en cause reporté. Entre deux plages aussi, le code en cause a pu être
        // reporté. Seul un numéro plus récent que toutes les plages dit vrai : une distribution n'avance jamais
        // son numéro au-delà de son code.
        Verdict::Touchee | Verdict::Anterieure if !fiable => Verdict::Douteuse,
        Verdict::Corrigee if !fiable && !au_dela_des_plages(&lue, f.plages) => Verdict::Douteuse,
        autre => autre,
    }
}

/// L'état d'un module en cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EtatModule {
    Charge,
    Integre,
    Bloque,
    Absent,
    Chargeable,
    Inconnu,
    /// modprobe.d le vise d'une façon que Vanguard ne tranche pas (`modprobe::Blocage::NonVerifie`).
    NonVerifie,
}

pub(super) fn etat_module(l: &Lecture, m: &str) -> EtatModule {
    let Some(charges) = &l.charges else {
        return EtatModule::Inconnu;
    };
    if charges.contains(m) {
        return EtatModule::Charge;
    }
    let Some(integres) = &l.integres else {
        return EtatModule::Inconnu;
    };
    if integres.contains(m) {
        return EtatModule::Integre;
    }
    if l.presents.as_ref().is_some_and(|p| !p.contains(m)) {
        return EtatModule::Absent;
    }
    match l.config.blocage(m) {
        modprobe::Blocage::Bloque => EtatModule::Bloque,
        modprobe::Blocage::NonVerifie(_) => EtatModule::NonVerifie,
        modprobe::Blocage::Libre => EtatModule::Chargeable,
    }
}

/// Pourquoi un blocage ne se vérifie pas, dans la langue de l'interface.
fn doute(d: &modprobe::Doute) -> String {
    match d {
        modprobe::Doute::Illisible(nom) => trf!("{nom} ne se lit pas", "{nom} cannot be read"),
        modprobe::Doute::Plusieurs => tr!(
            "plusieurs commandes install le visent",
            "several install commands target it"
        )
        .to_string(),
        modprobe::Doute::Commande => tr!(
            "une commande install qui peut le charger le vise",
            "an install command that may load it targets it"
        )
        .to_string(),
        modprobe::Doute::Softdep => tr!(
            "un softdep le vise, et passe avant install",
            "a softdep targets it, and takes precedence over install"
        )
        .to_string(),
        modprobe::Doute::Douteux => tr!(
            "une ligne de modprobe.d que Vanguard ne sait pas lire comme modprobe",
            "a modprobe.d line Vanguard cannot read the way modprobe does"
        )
        .to_string(),
    }
}

/// Les premiers noms d'une liste, et « et N autres ».
fn nommes(liste: &[String]) -> String {
    let (vus, reste) = modprobe::premiers(liste, NOMMES_MAX);
    if reste == 0 {
        vus
    } else {
        trf!("{vus} et {reste} autres", "{vus} and {reste} others")
    }
}

fn nom_faille(f: &FailleNoyau) -> String {
    match f.surnom {
        Some(s) => format!("{} ({s})", f.cve),
        None => f.cve.to_string(),
    }
}

fn partie(f: &FailleNoyau) -> &'static str {
    if crate::langue::anglais() {
        f.partie.1
    } else {
        f.partie.0
    }
}

fn mettre_a_jour() -> String {
    tr!(
        "Installer le noyau corrigé (mise à jour du système), puis redémarrer",
        "Install the fixed kernel (system update), then restart"
    )
    .to_string()
}

/// Les gestes de défense qui bloquent ces modules, un par module, tous ou aucun : un nom hors de la liste fermée
/// de `gestes_unix::ModuleNoyau` laisse toute la correction à la main.
pub(super) fn gestes_blocage(modules: &[&str]) -> Vec<Defense> {
    crate::machine::defense::tous(modules.iter().copied(), |m| {
        ModuleNoyau::depuis_mot(m).map(Defense::BloquerModule)
    })
}

/// Le jugement d'une faille qui touche ce noyau.
fn juger_touchee(f: &FailleNoyau, l: &Lecture, release: &str) -> Constat {
    let nom = nom_faille(f);
    let partie = partie(f);
    let (kev, source) = (f.kev, f.source);
    let tete = trf!(
        "Le noyau {release} a la faille exploitée {nom}, dans {partie} (catalogue de la CISA depuis le {kev} ; versions corrigées : {source}) : un programme du compte peut prendre les droits d'administrateur.",
        "Kernel {release} has the exploited flaw {nom}, in {partie} (CISA catalog since {kev}; fixed versions: {source}): a program of the account can take administrator rights."
    );
    let objet = Objet::de("cve", f.cve);
    if f.modules.is_empty() {
        return alerte(CAT, Niveau::Eleve, tete)
            .manuel(mettre_a_jour(), &[])
            .avec_objet(objet);
    }
    let etats: Vec<(&str, EtatModule)> = f.modules.iter().map(|m| (*m, etat_module(l, m))).collect();
    let avec = |e: EtatModule| -> Vec<&str> { etats.iter().filter(|(_, x)| *x == e).map(|(m, _)| *m).collect() };
    let (charges, integres, inconnus, chargeables) = (
        avec(EtatModule::Charge),
        avec(EtatModule::Integre),
        avec(EtatModule::Inconnu),
        avec(EtatModule::Chargeable),
    );
    if !charges.is_empty() {
        let liste = charges.join(", ");
        return alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "{tete} Module en cause chargé : {liste}.",
                "{tete} Module involved loaded: {liste}."
            ),
        )
        .manuel(mettre_a_jour(), &[])
        .avec_objet(objet);
    }
    if !integres.is_empty() {
        let liste = integres.join(", ");
        return alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "{tete} Module en cause intégré au noyau, impossible à bloquer : {liste}.",
                "{tete} Module involved built into the kernel, cannot be blocked: {liste}."
            ),
        )
        .manuel(mettre_a_jour(), &[])
        .avec_objet(objet);
    }
    if !inconnus.is_empty() {
        return alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "{tete} L'état de ses modules ne se lit pas (/proc/modules, modules.builtin).",
                "{tete} The state of its modules cannot be read (/proc/modules, modules.builtin)."
            ),
        )
        .manuel(mettre_a_jour(), &[])
        .avec_objet(objet);
    }
    let douteux: Vec<&str> = avec(EtatModule::NonVerifie);
    if !douteux.is_empty() {
        let liste = douteux.join(", ");
        let raisons: Vec<String> = douteux
            .iter()
            .filter_map(|m| match l.config.blocage(m) {
                modprobe::Blocage::NonVerifie(d) => Some(format!("{m} : {}", doute(&d))),
                _ => None,
            })
            .collect();
        let raisons = raisons.join(" ; ");
        return alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "{tete} Le blocage de {liste} par modprobe.d ne se vérifie pas ({raisons}) : Vanguard ne le compte pas comme bloqué, et ne pose pas le sien par-dessus.",
                "{tete} Blocking {liste} through modprobe.d cannot be checked ({raisons}): Vanguard does not count it as blocked, and does not add its own on top."
            ),
        )
        .manuel(mettre_a_jour(), &[])
        .avec_objet(objet);
    }
    let partiel = BLOCAGE_PARTIEL.contains(&f.cve);
    if chargeables.is_empty() && partiel {
        let liste = f.modules.join(", ");
        return alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "{tete} Ses modules sont bloqués ou absents ({liste}), mais rien ne montre que la faille ne passe que par eux : elle n'est pas comptée atténuée ; le noyau corrigé reste à installer.",
                "{tete} Its modules are blocked or missing ({liste}), but nothing shows the flaw only goes through them: it is not counted as mitigated; the fixed kernel still needs installing."
            ),
        )
        .manuel(mettre_a_jour(), &[])
        .avec_objet(objet);
    }
    if chargeables.is_empty() {
        let liste = f.modules.join(", ");
        return alerte(
            CAT,
            Niveau::Info,
            trf!(
                "{tete} Atténuée : ses modules sont bloqués ou absents ({liste}) ; le noyau corrigé reste à installer.",
                "{tete} Mitigated: its modules are blocked or missing ({liste}); the fixed kernel still needs installing."
            ),
        )
        .manuel(mettre_a_jour(), &[])
        .avec_objet(objet);
    }
    let liste = chargeables.join(", ");
    if !f.bloquable {
        return alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "{tete} Le module {liste} se charge à la demande ; le bloquer casserait le chiffrement des disques ou le Wi-Fi.",
                "{tete} Module {liste} loads on demand; blocking it would break disk encryption or Wi-Fi."
            ),
        )
        .manuel(mettre_a_jour(), &[])
        .avec_objet(objet);
    }
    let employes: Vec<String> = chargeables
        .iter()
        .flat_map(|m| l.utilisateurs.get(*m).cloned().unwrap_or_default())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !employes.is_empty() {
        let qui = employes.join(", ");
        return alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "{tete} Le module {liste} se charge à la demande, et sert ici ({qui}) : Vanguard ne propose pas de le bloquer.",
                "{tete} Module {liste} loads on demand, and is used here ({qui}): Vanguard does not offer to block it."
            ),
        )
        .manuel(mettre_a_jour(), &[])
        .avec_objet(objet);
    }
    let gestes = gestes_blocage(&chargeables);
    let effet = if chargeables.contains(&"algif_aead") {
        tr!(
            " Bloqué, il ne sert plus à ouvrir un disque BitLocker avec cryptsetup.",
            " Once blocked, it can no longer open a BitLocker disk with cryptsetup."
        )
    } else {
        ""
    };
    let dependants: Vec<String> = chargeables
        .iter()
        .flat_map(|m| l.dependants.get(*m).cloned().unwrap_or_default())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let suite = if dependants.is_empty() {
        String::new()
    } else {
        let qui = nommes(&dependants);
        trf!(
            " Ce qui en dépend ne se chargera plus non plus : {qui}.",
            " What depends on it will no longer load either: {qui}."
        )
    };
    let reserve = if partiel {
        tr!(
            " Le blocage ferme le chemin que la source nomme, sans garantir que la faille n'en a pas d'autre : elle restera comptée non atténuée.",
            " Blocking closes the path the source names, without guaranteeing the flaw has no other: it will still be counted as not mitigated."
        )
    } else {
        ""
    };
    let c = alerte(
        CAT,
        Niveau::Eleve,
        trf!(
            "{tete} Le module {liste} n'est pas chargé, sans usage que Vanguard connaisse ici : Vanguard peut le bloquer, après votre accord, en attendant le noyau corrigé.{effet}{suite}{reserve}",
            "{tete} Module {liste} is not loaded, with no use Vanguard knows of here: Vanguard can block it, with your consent, until the fixed kernel is installed.{effet}{suite}{reserve}"
        ),
    )
    // Sans le hasard d'une note, la correction reste à la main : le fichier dit, sans rien lancer.
    .manuel(
        trf!(
            "Bloquer {liste} à la main : un fichier {MODPROBE_VANGUARD}<module>.conf qui dit « install <module> /bin/false » et « blacklist <module> », puis installer le noyau corrigé",
            "Block {liste} by hand: a file {MODPROBE_VANGUARD}<module>.conf saying \"install <module> /bin/false\" and \"blacklist <module>\", then install the fixed kernel"
        ),
        &[],
    )
    .avec_objet(objet);
    // Un geste de défense par module : l'enfant root revoit que le module n'est ni chargé ni intégré, pose un fichier
    // neuf (jamais sur un fichier qui existe), note son contenu ; Défaire le retire s'il est encore identique.
    crate::machine::defense::corriger(
        c,
        trf!(
            "Bloquer {liste} (fichier {MODPROBE_VANGUARD}<module>.conf, retiré par Défaire), puis installer le noyau corrigé.{suite}",
            "Block {liste} (file {MODPROBE_VANGUARD}<module>.conf, removed by Undo), then install the fixed kernel.{suite}"
        ),
        &gestes,
    )
}

/// Les constats du noyau : un par faille qui le touche, un « non vérifié » pour celles que la version ne tranche pas,
/// « sain » seulement quand toutes sont tranchées et aucune ne le touche.
pub(super) fn failles_du_noyau(l: &Lecture) -> Vec<Constat> {
    let Some(release) = l.release.as_deref() else {
        return vec![crate::machine::impossible_par(
            CAT,
            Raison::Illisible("/proc/sys/kernel/osrelease".into()),
            tr!(
                "Failles exploitées du noyau non vérifiées : sa version ne se lit pas.",
                "Exploited kernel flaws not checked: its version cannot be read."
            ),
        )];
    };
    let Some(v) = analyser(release) else {
        return vec![crate::machine::impossible_par(
            CAT,
            Raison::Illisible(release.to_string()),
            trf!(
                "Failles exploitées du noyau non vérifiées : version {release} non reconnue.",
                "Exploited kernel flaws not checked: version {release} not recognized."
            ),
        )];
    };
    let fiable = numero_fiable(&v, l.arch, l.fedora);
    let mut constats = Vec::new();
    let mut douteuses = Vec::new();
    for f in NOYAU {
        match verdict(f, &v, fiable) {
            Verdict::Touchee => constats.push(juger_touchee(f, l, release)),
            Verdict::Douteuse => douteuses.push(nom_faille(f)),
            Verdict::Corrigee | Verdict::Anterieure => {}
        }
    }
    if !douteuses.is_empty() {
        let liste = douteuses.join(", ");
        let (raison, suite) = if fiable {
            (
                tr!(
                    "la source ne nomme aucune correction pour cette branche",
                    "the source names no fix for this branch"
                ),
                tr!(
                    "Passer à une branche du noyau encore entretenue tranche la question.",
                    "Moving to a kernel branch that is still maintained settles the question."
                ),
            )
        } else {
            (
                tr!(
                    "noyau de distribution, ou inconnu : ses correctifs reportés ne changent pas son numéro",
                    "distribution or unknown kernel: its backported fixes do not change its number"
                ),
                tr!(
                    "Seuls les avis de sécurité de qui fournit ce noyau tranchent.",
                    "Only the security notices of whoever ships this kernel settle it."
                ),
            )
        };
        constats.push(
            crate::machine::impossible_par(
                CAT,
                Raison::AuditCoupe(raison.to_string()),
                trf!(
                    "Failles exploitées du noyau {release} non vérifiées ({raison}) : {liste}. {suite}",
                    "Exploited flaws of kernel {release} not checked ({raison}): {liste}. {suite}"
                ),
            )
            .avec_objet(Objet::de(
                "verification",
                if fiable { "source" } else { "distribution" },
            )),
        );
    }
    if constats.is_empty() {
        let n = NOYAU.len();
        constats.push(
            ok(
                CAT,
                trf!(
                    "Le noyau {release} n'a aucune des {n} failles exploitées que Vanguard connaît.",
                    "Kernel {release} has none of the {n} exploited flaws Vanguard knows."
                ),
            )
            .avec_objet(Objet::Seul),
        );
    }
    constats
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lecture(release: &str) -> Lecture {
        Lecture {
            release: Some(release.to_string()),
            arch: true,
            fedora: false,
            charges: Some(HashSet::new()),
            integres: Some(HashSet::new()),
            presents: Some(
                ["algif_aead", "esp4", "esp6", "tls", "ebt_snat", "af_alg"]
                    .map(String::from)
                    .into(),
            ),
            config: modprobe::Config::default(),
            dependants: HashMap::new(),
            utilisateurs: HashMap::new(),
        }
    }

    fn conf(texte: &str) -> modprobe::Config {
        modprobe::Config::lire(&[("a.conf".into(), modprobe::Lu::Texte(texte.into()))], None)
    }

    fn du_cve<'a>(c: &'a [Constat], cve: &str) -> Option<&'a Constat> {
        c.iter().find(|c| c.message.contains(cve) && c.probleme.is_some())
    }

    #[test]
    fn analyse_des_versions() {
        let v = analyser("6.12.84-1-lts").unwrap();
        assert_eq!(
            (v.amont.as_str(), v.rc, v.suffixe.as_str()),
            ("6.12.84", None, "-1-lts")
        );
        let v = analyser("7.0.0-rc3-1-mainline").unwrap();
        assert_eq!((v.amont.as_str(), v.rc), ("7.0.0", Some(3)));
        assert_eq!(analyser("7.1-rc2").unwrap().rc, Some(2));
        assert!(analyser("").is_none() && analyser("abc").is_none() && analyser("6").is_none());
        assert!(analyser("6..1").is_none());
    }

    #[test]
    fn numero_fiable_selon_la_distribution() {
        let n = |r: &str, arch| numero_fiable(&analyser(r).unwrap(), arch, false);
        assert!(n("6.12.84-1-lts", true));
        assert!(numero_fiable(&analyser("6.17.7-300.fc43.x86_64").unwrap(), false, true));
        assert!(n("6.12.84", false), "noyau compilé sans suffixe");
        assert!(!n("6.8.0-48-generic", false), "Ubuntu");
        assert!(!n("6.1.0-27-amd64", false), "Debian");
        assert!(!n("4.18.0-553.el8_10.x86_64", false), "Red Hat");
        // Sous une distribution de la famille d'Arch, seuls les noyaux d'Arch connus à leur suffixe.
        for r in [
            "7.3.6-arch1-1",
            "6.18.65-1-lts",
            "7.3.6-zen1-1-zen",
            "7.3.6-hardened1-1-hardened",
            "7.2.15-rt3-arch1-1-rt",
            "6.18.58-rt9-arch1-1-rt-lts",
            "7.0.0-rc3-1-mainline",
            "7.1-rc2",
        ] {
            assert!(n(r, true), "{r}");
        }
        for r in [
            "6.8.0-48-generic",
            "5.14.0-427.el9.x86_64",
            "6.11.11-valve27-1-neptune-611",
            "7.2.15-4-omarchy",
            "6.12.1-arch1-1-x",
            "6.12.1-arch-1",
        ] {
            assert!(!n(r, true), "{r}");
        }
    }

    /// Un noyau de distribution entre deux plages touchées : le code en cause a pu y être reporté.
    #[test]
    fn trou_entre_plages_non_cru_sans_numero_fiable() {
        let f = NOYAU.iter().find(|f| f.cve == "CVE-2026-53266").unwrap();
        let v = analyser("5.8.0-63-generic").unwrap();
        assert_eq!(verdict(f, &v, false), Verdict::Douteuse);
        assert_eq!(
            verdict(f, &v, true),
            Verdict::Corrigee,
            "le même numéro, cru, est hors des plages"
        );
        assert_eq!(
            verdict(f, &analyser("7.3.1-1-generic").unwrap(), false),
            Verdict::Corrigee
        );
    }

    /// Un -rc d'une version stable n'est jamais jugé comme la branche neuve.
    #[test]
    fn rc_d_une_version_stable_douteux() {
        let c = failles_du_noyau(&lecture("6.12.90-rc1"));
        assert!(
            !c.iter()
                .any(|c| c.verifie && c.probleme == Some(Niveau::Eleve) && c.message.contains("CVE-2026-31431")),
            "jamais élevée sur un -rc stable"
        );
        assert!(
            c.iter().any(|c| !c.verifie && c.message.contains("CVE-2026-31431")),
            "non vérifiée"
        );
        let f = NOYAU.iter().find(|f| f.cve == "CVE-2026-31431").unwrap();
        assert_eq!(verdict(f, &analyser("6.12.90-rc1").unwrap(), true), Verdict::Douteuse);
    }

    /// La fin 5.16 de CVE-2022-0995 vient du ChangeLog de kernel.org (5.16.15), pas de la NVD (5.16.5).
    #[test]
    fn watch_queue_corrige_en_5_16_15() {
        let f = NOYAU.iter().find(|f| f.cve == "CVE-2022-0995").unwrap();
        let v = analyser("5.16.10-arch1-1").unwrap();
        assert_eq!(verdict(f, &v, true), Verdict::Touchee);
        assert_eq!(
            verdict(f, &analyser("5.16.15-arch1-1").unwrap(), true),
            Verdict::Corrigee
        );
    }

    #[test]
    fn coeur_touche_sans_blocage() {
        let c = failles_du_noyau(&lecture("6.12.80-1-lts"));
        let a = du_cve(&c, "CVE-2026-53362").expect("faille du cœur");
        assert_eq!(a.probleme, Some(Niveau::Eleve));
        assert!(
            a.correctif.as_ref().is_some_and(|x| !x.automatique),
            "jamais de blocage pour le cœur"
        );
    }

    #[test]
    fn module_libre_bloque_apres_accord() {
        use crate::machine::gestes_unix::{self, GesteUnix};
        let c = failles_du_noyau(&lecture("6.12.80-1-lts"));
        let a = du_cve(&c, "CVE-2026-31431").expect("Copy Fail");
        let corr = a.correctif.as_ref().expect("correction proposée");
        assert!(corr.automatique);
        // Vanguard ne connaît qu'une liste d'usages : il ne dit jamais que rien ne se sert du module.
        assert!(
            !a.message.contains("rien ne s'en sert") && !a.message.contains("nothing uses it"),
            "{}",
            a.message
        );
        assert!(a.message.contains("après votre accord") || a.message.contains("with your consent"));
        assert!(
            matches!(corr.defaire, crate::machine::Defaire::Gestes(_)),
            "défait exactement par son geste : {:?}",
            corr.defaire
        );
        let [ligne] = corr.commandes.as_slice() else {
            panic!("une seule ligne : {:?}", corr.commandes)
        };
        assert!(
            matches!(
                gestes_unix::analyser(ligne),
                Some(GesteUnix::Defense(Defense::BloquerModule(ModuleNoyau::AlgifAead), _))
            ),
            "{ligne}"
        );
        // Fragnesia : deux modules (esp4, esp6), deux gestes.
        let a = du_cve(&c, "CVE-2026-46300").expect("Fragnesia");
        let lignes = &a.correctif.as_ref().unwrap().commandes;
        assert_eq!(lignes.len(), 2, "{lignes:?}");
        assert!(lignes.iter().all(|l| gestes_unix::analyser(l).is_some()));
    }

    /// Un module hors de la liste fermée des gestes : rien n'est proposé à root, toute la correction reste à la main.
    #[test]
    fn module_hors_liste_a_la_main() {
        assert_eq!(gestes_blocage(&["esp4", "esp4;rm"]), []);
        assert_eq!(gestes_blocage(&["ext4"]), []);
        assert_eq!(gestes_blocage(&["esp4", "esp6"]).len(), 2);
    }

    /// Chaque module bloquable de la table a son geste : sinon la correction retomberait à la main sans le dire.
    #[test]
    fn modules_bloquables_ont_leur_geste() {
        for f in NOYAU.iter().filter(|f| f.bloquable) {
            for m in f.modules {
                assert!(ModuleNoyau::depuis_mot(m).is_some(), "{} : {m} sans geste", f.cve);
            }
        }
    }

    #[test]
    fn module_charge_pas_de_blocage() {
        let mut l = lecture("6.12.80-1-lts");
        l.charges = Some(["algif_aead".to_string()].into());
        let c = failles_du_noyau(&l);
        let a = du_cve(&c, "CVE-2026-31431").unwrap();
        assert!(a.correctif.as_ref().is_some_and(|x| !x.automatique), "{}", a.message);
    }

    #[test]
    fn module_integre_ou_illisible_pas_de_blocage() {
        let mut l = lecture("6.12.80-1-lts");
        l.integres = Some(["algif_aead".to_string()].into());
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert!(a.correctif.as_ref().is_some_and(|x| !x.automatique));
        let mut l = lecture("6.12.80-1-lts");
        l.charges = None;
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert!(a.correctif.as_ref().is_some_and(|x| !x.automatique));
    }

    #[test]
    fn utilisateur_connu_pas_de_blocage() {
        let mut l = lecture("6.12.80-1-lts");
        l.utilisateurs
            .insert("algif_aead".into(), vec!["/usr/lib/iwd/iwd".into()]);
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert!(a.correctif.as_ref().is_some_and(|x| !x.automatique), "{}", a.message);
        assert!(a.message.contains("/usr/lib/iwd/iwd"));
    }

    #[test]
    fn af_alg_jamais_bloque() {
        let a = du_cve(&failles_du_noyau(&lecture("6.12.40-1-lts")), "CVE-2025-39964")
            .unwrap()
            .clone();
        assert!(a.correctif.as_ref().is_some_and(|x| !x.automatique));
    }

    #[test]
    fn modules_bloques_attenuee() {
        let mut l = lecture("6.12.80-1-lts");
        l.config = conf("install algif_aead /bin/false\n");
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert_eq!(a.probleme, Some(Niveau::Info));
        // « blacklist » seul : la faille reste élevée, le blocage reste proposé.
        let mut l = lecture("6.12.80-1-lts");
        l.config = conf("blacklist algif_aead\n");
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert_eq!(a.probleme, Some(Niveau::Eleve), "{}", a.message);
        assert!(a.correctif.as_ref().is_some_and(|x| x.automatique));
        let mut l = lecture("6.12.80-1-lts");
        l.presents = Some(["tls".to_string()].into());
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert_eq!(a.probleme, Some(Niveau::Info), "module absent");
    }

    #[test]
    fn distribution_jamais_vulnerable_ni_saine_a_tort() {
        let mut l = lecture("6.8.0-48-generic");
        l.arch = false;
        let c = failles_du_noyau(&l);
        assert!(
            c.iter()
                .all(|c| !matches!(c.etat(), crate::modele::Etat::Probleme { .. })),
            "jamais vulnérable par un numéro figé"
        );
        let nv: Vec<_> = c.iter().filter(|c| !c.verifie).collect();
        assert_eq!(nv.len(), 1);
        assert!(nv[0].message.contains("CVE-2026-31431"), "{}", nv[0].message);
        assert!(!c.iter().any(|c| c.verifie && c.probleme.is_none()), "jamais sain");
    }

    #[test]
    fn distribution_recente_saine() {
        let mut l = lecture("7.3.1-1-generic");
        l.arch = false;
        let c = failles_du_noyau(&l);
        assert_eq!(c.len(), 1);
        assert!(c[0].verifie && c[0].probleme.is_none(), "{}", c[0].message);
    }

    #[test]
    fn noyau_corrige_sain() {
        let c = failles_du_noyau(&lecture("7.1.5-arch1-1"));
        assert_eq!(c.len(), 1);
        assert!(c[0].verifie && c[0].probleme.is_none(), "{}", c[0].message);
    }

    #[test]
    fn branche_sans_correction_non_verifiee() {
        let c = failles_du_noyau(&lecture("5.10.258-1-lts"));
        let nv: Vec<_> = c.iter().filter(|c| !c.verifie).collect();
        assert_eq!(nv.len(), 1);
        assert!(nv[0].message.contains("CVE-2026-46300"));
        // Rien ne dit que la distribution corrige une branche que l'amont n'entretient plus.
        let m = &nv[0].message;
        assert!(!m.contains("corrigent") && !m.contains("fix them"), "{m}");
    }

    #[test]
    fn versions_de_developpement() {
        let c = failles_du_noyau(&lecture("7.0.0-rc5-1-mainline"));
        assert!(du_cve(&c, "CVE-2026-31431").is_some(), "rc5 ≤ rc6 touché");
        let c = failles_du_noyau(&lecture("7.0.0-rc7-1-mainline"));
        assert!(du_cve(&c, "CVE-2026-31431").is_none(), "rc7 corrigé");
        // 7.1-rc3 : Fragnesia (≤ rc4) et 53266 (≤ rc6) ; 53362 se juge comme 7.1.0, touché.
        let c = failles_du_noyau(&lecture("7.1.0-rc3"));
        for cve in ["CVE-2026-46300", "CVE-2026-53266", "CVE-2026-53362"] {
            assert!(du_cve(&c, cve).is_some(), "{cve}");
        }
    }

    #[test]
    fn version_illisible_non_verifiee() {
        let mut l = lecture("x");
        l.release = None;
        let c = failles_du_noyau(&l);
        assert!(c.len() == 1 && !c[0].verifie);
        let c = failles_du_noyau(&lecture("pas-un-noyau"));
        assert!(c.len() == 1 && !c[0].verifie);
    }

    #[test]
    fn lectures_des_fichiers() {
        assert_eq!(
            modules_charges("algif_aead 16384 0 - Live 0x0\nesp-4 1 0 - Live 0x0\n"),
            ["algif_aead".to_string(), "esp_4".to_string()].into()
        );
        let dep =
            "kernel/crypto/algif_aead.ko.zst: kernel/crypto/af_alg.ko.zst\nkernel/net/tls/tls.ko.xz:\nbizarre\n.ko:\n";
        assert_eq!(
            modules_des_fichiers(dep),
            ["algif_aead".to_string(), "tls".to_string()].into()
        );
    }

    #[test]
    fn modprobe_lu_dans_les_dossiers() {
        let d = crate::essais::Jetable::nouveau("modprobe-failles");
        let (etc, usr) = (d.join("etc"), d.join("usr"));
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(usr.join("dossier.conf")).unwrap();
        std::fs::write(usr.join("a.conf"), "install ebt_snat /bin/false\n").unwrap();
        std::fs::write(usr.join("b.txt"), "install tls /bin/false\n").unwrap();
        let config = |dossiers: &[&Path]| lire_modprobe(dossiers, None);
        let introuvable = d.join("introuvable");
        // Le dossier « dossier.conf » : kmod ne le lit pas ; Vanguard ne sait pas ce qu'il masquerait.
        assert!(matches!(
            config(&[&etc, &usr, &introuvable]).blocage("ebt_snat"),
            modprobe::Blocage::NonVerifie(modprobe::Doute::Illisible(_))
        ));
        std::fs::remove_dir(usr.join("dossier.conf")).unwrap();
        let c = config(&[&etc, &usr, &introuvable]);
        assert_eq!(c.blocage("ebt_snat"), modprobe::Blocage::Bloque);
        assert_eq!(c.blocage("tls"), modprobe::Blocage::Libre, "seuls les .conf comptent");
        // Un lien vers /dev/null dans /etc masque le fichier de même nom : vide.
        std::os::unix::fs::symlink("/dev/null", etc.join("a.conf")).unwrap();
        assert_eq!(config(&[&etc, &usr]).blocage("ebt_snat"), modprobe::Blocage::Libre);
        // modules.softdep du noyau : absent, rien ; présent, lu.
        let softdep = d.join("modules.softdep");
        std::fs::remove_file(etc.join("a.conf")).unwrap();
        assert_eq!(
            lire_modprobe(&[&usr], Some(&softdep)).blocage("ebt_snat"),
            modprobe::Blocage::Bloque
        );
        std::fs::write(&softdep, "softdep ebt_snat pre: x_tables\n").unwrap();
        assert_eq!(
            lire_modprobe(&[&usr], Some(&softdep)).blocage("ebt_snat"),
            modprobe::Blocage::NonVerifie(modprobe::Doute::Softdep)
        );
    }

    #[test]
    fn release_sure_dans_un_chemin() {
        assert!(release_sure("6.12.84-1-lts"));
        assert!(!release_sure("..") && !release_sure("6.1/../x") && !release_sure(""));
    }

    #[test]
    fn table_bien_couverte() {
        for f in NOYAU {
            for m in f.modules {
                assert!(
                    !f.bloquable
                        || ModuleNoyau::depuis_mot(m).is_some_and(|x| {
                            let (commandes, fichiers) = x.utilisateurs();
                            !commandes.is_empty() || !fichiers.is_empty()
                        }),
                    "{} : le module bloquable {m} n'a pas de liste de ce qui s'en sert",
                    f.cve
                );
            }
        }
    }

    // --- Campagne des failles du moment, groupe G1 (modules du noyau) : essais ajoutés par ses corrections. ---

    /// Un fichier de /etc masque par son nom celui de /usr/lib : le blocage de /usr/lib ne compte plus.
    #[test]
    fn g1_masque_par_le_nom_de_fichier() {
        let d = crate::essais::Jetable::nouveau("modprobe-masque");
        let (etc, usr) = (d.join("etc"), d.join("usr"));
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&usr).unwrap();
        std::fs::write(usr.join("bloque.conf"), "install algif_aead /bin/false\n").unwrap();
        assert_eq!(
            lire_modprobe(&[&etc, &usr], None).blocage("algif_aead"),
            modprobe::Blocage::Bloque
        );
        std::fs::write(etc.join("bloque.conf"), "").unwrap();
        let mut l = lecture("6.12.80-1-lts");
        l.config = lire_modprobe(&[&etc, &usr], None);
        assert_eq!(etat_module(&l, "algif_aead"), EtatModule::Chargeable, "masqué par /etc");
    }

    /// Deux install, ou un softdep : jamais « Atténuée », et aucun blocage proposé par-dessus.
    #[test]
    fn g1_install_non_gagnant_jamais_attenuee() {
        for texte in [
            "install algif_aead /sbin/modprobe --ignore-install algif_aead\ninstall algif_aead /bin/false\n",
            "install algif_aead /bin/false\nsoftdep algif_aead pre: af_alg\n",
        ] {
            let mut l = lecture("6.12.80-1-lts");
            l.config = conf(texte);
            let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
            assert_eq!(a.probleme, Some(Niveau::Eleve), "{}", a.message);
            assert!(a.message.contains("ne se vérifie pas") || a.message.contains("cannot be checked"));
            assert!(a.correctif.as_ref().is_some_and(|x| !x.automatique), "{}", a.message);
        }
    }

    /// espintcp n'est pas un module : hors de la liste des gestes. esp4 et esp6 bloqués ne suffisent pas à dire
    /// Fragnesia atténuée.
    #[test]
    fn g1_fragnesia_jamais_attenuee_par_esp4_esp6() {
        assert!(ModuleNoyau::depuis_mot("espintcp").is_none());
        let f = NOYAU.iter().find(|f| f.cve == "CVE-2026-46300").unwrap();
        assert_eq!(f.modules, ["esp4", "esp6"]);
        let mut l = lecture("6.12.80-1-lts");
        l.config = conf("install esp4 /bin/false\ninstall esp6 /bin/false\n");
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-46300").unwrap().clone();
        assert_eq!(a.probleme, Some(Niveau::Eleve), "{}", a.message);
        l.presents = Some(["tls".to_string()].into());
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-46300").unwrap().clone();
        assert_eq!(a.probleme, Some(Niveau::Eleve), "absents aussi : {}", a.message);
        // Proposé quand même, avec sa réserve.
        let a = du_cve(&failles_du_noyau(&lecture("6.12.80-1-lts")), "CVE-2026-46300")
            .unwrap()
            .clone();
        assert!(
            a.message.contains("sans garantir") || a.message.contains("without guaranteeing"),
            "{}",
            a.message
        );
        // Chaque faille à blocage partiel est dans la table, avec des modules.
        for cve in BLOCAGE_PARTIEL {
            assert!(NOYAU.iter().any(|f| f.cve == *cve && !f.modules.is_empty()), "{cve}");
        }
    }

    /// Un modules.dep vide ne prouve aucune absence.
    #[test]
    fn g1_modules_dep_vide_jamais_absent() {
        let mut l = lecture("6.12.80-1-lts");
        l.presents = None;
        assert_eq!(etat_module(&l, "algif_aead"), EtatModule::Chargeable);
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert_eq!(a.probleme, Some(Niveau::Eleve), "{}", a.message);
        for vide in ["", "\n", "# rien\n"] {
            assert_eq!(presents(Some(vide)), None, "{vide:?}");
        }
        assert_eq!(presents(None), None);
        assert!(presents(Some("kernel/net/tls/tls.ko.zst:\n")).is_some_and(|p| p.contains("tls")));
    }

    /// Ce qui dépend du module est nommé dans la proposition, borné.
    #[test]
    fn g1_dependants_nommes() {
        let mut l = lecture("6.12.40-1-lts");
        let dix: Vec<String> = (0..10).map(|i| format!("pilote{i}")).collect();
        l.dependants.insert("tls".into(), dix);
        let c = failles_du_noyau(&l);
        let tls = NOYAU.iter().find(|f| f.modules == ["tls"]).expect("une faille par tls");
        let a = du_cve(&c, tls.cve).unwrap();
        assert!(
            a.message.contains("pilote0") && a.message.contains("pilote7"),
            "{}",
            a.message
        );
        assert!(!a.message.contains("pilote8"), "{}", a.message);
        assert!(
            a.message.contains("et 2 autres") || a.message.contains("and 2 others"),
            "{}",
            a.message
        );
    }

    /// Chaque module de la liste fermée est un vrai module : son nom est dans un modules.dep, jamais intégré
    /// (l'essai sur une copie des noms de ce noyau-ci, réduite).
    #[test]
    fn g1_chaque_module_des_gestes_est_un_module() {
        let dep = "kernel/crypto/algif_aead.ko.zst: kernel/crypto/af_alg.ko.zst\nkernel/net/ipv4/esp4.ko.zst:\nkernel/net/ipv6/esp6.ko.zst:\nkernel/net/tls/tls.ko.zst:\nkernel/net/bridge/netfilter/ebt_snat.ko.zst: kernel/net/netfilter/x_tables.ko.zst\n";
        let presents = modules_des_fichiers(dep);
        for m in ModuleNoyau::TOUS {
            assert!(presents.contains(m.mot()), "{} absent de modules.dep", m.mot());
            assert!(
                NOYAU.iter().any(|f| f.bloquable && f.modules.contains(&m.mot())),
                "{} sans faille bloquable",
                m.mot()
            );
        }
    }

    /// Essais du groupe G2 (versions) : marque rc hors du préfixe, marque Fedora, -rc d'une branche que la table ne
    /// nomme pas. À part pour la fusion avec les essais du groupe G1.
    mod versions_g2 {
        use super::*;

        const RC_FEDORA_7_1: &str = "7.1.0-0.rc3.20260301gitabc1234.25.fc45.x86_64";
        const RC_UBUNTU_7_1: &str = "7.1.0-070100rc3-generic";

        #[test]
        fn rc_hors_prefixe_jamais_version_finale() {
            for r in [
                RC_FEDORA_7_1,
                RC_UBUNTU_7_1,
                "7.0.0-070000rc3-generic",
                "6.17.0-0.rc2.20250801gitabc1234.25.fc43.x86_64",
                "7.1rc2",
                "7.1.0-1-RC2",
                "7.0.0-rc3-1-rc4",
            ] {
                // La lecture la plus confiante (Arch et Fedora crus) : seule la garde d'`analyser` protège.
                let mut l = lecture(r);
                l.arch = true;
                l.fedora = true;
                let c = failles_du_noyau(&l);
                assert!(
                    c.iter().all(|c| !c.verifie),
                    "{r} : {:?}",
                    c.iter().map(|c| &c.message).collect::<Vec<_>>()
                );
            }
        }

        #[test]
        fn rc_reconnu_garde() {
            assert_eq!(analyser("7.0.0-rc3-1-mainline").map(|v| v.rc), Some(Some(3)));
            assert_eq!(analyser("7.1-rc2").map(|v| v.rc), Some(Some(2)));
            assert_eq!(analyser("6.8.0-48-generic").map(|v| v.rc), Some(None));
            assert_eq!(analyser("6.1.0-27-amd64").map(|v| v.rc), Some(None));
            assert_eq!(analyser("6.17.7-300.fc43.x86_64").map(|v| v.rc), Some(None));
        }

        /// La marque « .fc » n'est crue que sous Fedora même : ses dérivées la gardent avec leurs propres noyaux.
        #[test]
        fn marque_fedora_crue_sous_fedora_seulement() {
            let v = analyser("6.17.7-300.fc43.x86_64").unwrap();
            assert!(numero_fiable(&v, false, true));
            assert!(!numero_fiable(&v, false, false));
            assert!(!numero_fiable(&v, true, false), "famille d'Arch, pas un suffixe d'Arch");
            assert!(fedora_meme("NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=43\n"));
            assert!(fedora_meme("ID=\"fedora\"\n"));
            for autre in [
                "ID=nobara\nID_LIKE=\"rhel centos fedora\"\n",
                "ID=bazzite\nID_LIKE=\"fedora\"\n",
                "ID=qubes\nID_LIKE=fedora\n",
                "ID_LIKE=fedora\n",
                "ID=fedora-remix\n",
                "",
            ] {
                assert!(!fedora_meme(autre), "{autre}");
            }
            let mut l = lecture("6.17.7-300.fc43.x86_64");
            l.arch = false;
            assert!(
                failles_du_noyau(&l).iter().all(|c| !c.verifie),
                "dérivée de Fedora : non vérifié"
            );
        }

        /// Un -rc d'une branche que la table ne nomme pas, juste après la dernière branche touchée : la source ne
        /// dit pas quel -rc a reçu la correction.
        #[test]
        fn rc_d_une_branche_neuve_sans_liste_rc_douteux() {
            let f = |cve| NOYAU.iter().find(|f| f.cve == cve).unwrap();
            let v = |r| analyser(r).unwrap();
            assert_eq!(verdict(f("CVE-2026-53362"), &v("7.2.0-rc1"), true), Verdict::Douteuse);
            assert_eq!(
                verdict(f("CVE-2026-53362"), &v("7.2.0-rc7-1-mainline"), true),
                Verdict::Douteuse
            );
            assert_eq!(verdict(f("CVE-2018-14634"), &v("4.15.0-rc1"), true), Verdict::Douteuse);
        }

        /// Une branche plus loin, ou un -rc nommé plus tôt : la correction est dans la branche principale.
        #[test]
        fn rc_apres_la_correction_corrige() {
            let f = |cve| NOYAU.iter().find(|f| f.cve == cve).unwrap();
            let v = |r| analyser(r).unwrap();
            assert_eq!(verdict(f("CVE-2026-53362"), &v("7.3.0-rc1"), true), Verdict::Corrigee);
            assert_eq!(verdict(f("CVE-2018-14634"), &v("4.16.0-rc1"), true), Verdict::Corrigee);
            assert_eq!(verdict(f("CVE-2026-31431"), &v("7.1.0-rc1"), true), Verdict::Corrigee);
            assert_eq!(verdict(f("CVE-2026-31431"), &v("7.0.0-rc7"), true), Verdict::Corrigee);
            assert_eq!(verdict(f("CVE-2026-31431"), &v("7.0.0-rc6"), true), Verdict::Touchee);
        }

        /// CVE-2018-14634 : la NVD ne nomme pas 3.0 à 3.9, ni 3.11 à 4.12 ; la table les dit douteuses, et tient 4.13
        /// pour corrigée.
        #[test]
        fn mutagen_astronomy_bornes_des_doutes() {
            let f = NOYAU.iter().find(|f| f.cve == "CVE-2018-14634").unwrap();
            let j = |v| juger(v, f.plages, f.doutes);
            assert_eq!(j("3.2.0"), Verdict::Douteuse);
            assert_eq!(j("3.10.103"), Verdict::Douteuse);
            assert_eq!(j("4.12.14"), Verdict::Douteuse);
            assert_eq!(j("4.13.0"), Verdict::Corrigee);
        }
    }
}
