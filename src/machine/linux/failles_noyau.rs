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

use super::failles_connues::{FailleNoyau, NOYAU, Verdict, au_dela_des_plages, juger, lire_texte};
use super::*;
use crate::machine::gestes_unix::{Defense, ModuleNoyau};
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

/// Les dossiers de modprobe, dans l'ordre où kmod les lit.
const DOSSIERS_MODPROBE: &[&str] = &[
    "/etc/modprobe.d",
    "/run/modprobe.d",
    "/usr/local/lib/modprobe.d",
    "/usr/lib/modprobe.d",
    "/lib/modprobe.d",
];

/// Ce qui se sert d'un module : bloquer celui-ci le casserait. (module, programmes du système, fichiers).
const UTILISATEURS: &[(&str, &[&str], &[&str])] = &[
    ("algif_aead", &["iwctl"], &["/usr/lib/iwd/iwd", "/usr/libexec/iwd"]),
    (
        "esp4",
        &["ipsec", "swanctl", "charon-systemd"],
        &[
            "/etc/ipsec.conf",
            "/etc/swanctl/swanctl.conf",
            "/usr/lib/strongswan/charon",
            "/usr/libexec/ipsec/pluto",
        ],
    ),
    (
        "esp6",
        &["ipsec", "swanctl", "charon-systemd"],
        &[
            "/etc/ipsec.conf",
            "/etc/swanctl/swanctl.conf",
            "/usr/lib/strongswan/charon",
            "/usr/libexec/ipsec/pluto",
        ],
    ),
    (
        "espintcp",
        &["ipsec", "swanctl", "charon-systemd"],
        &[
            "/etc/ipsec.conf",
            "/etc/swanctl/swanctl.conf",
            "/usr/lib/strongswan/charon",
            "/usr/libexec/ipsec/pluto",
        ],
    ),
    ("tls", &["tlshd"], &[]),
    ("ebt_snat", &["libvirtd", "virtqemud", "ebtables-legacy"], &[]),
];

/// Ce qui a été lu de l'ordinateur ; `None` quand la lecture a échoué.
pub(super) struct Lecture {
    /// /proc/sys/kernel/osrelease.
    pub(super) release: Option<String>,
    /// La distribution est de la famille d'Arch (ses noyaux suivent les versions amont).
    pub(super) arch: bool,
    /// Les modules chargés (/proc/modules).
    pub(super) charges: Option<HashSet<String>>,
    /// Les modules intégrés au noyau (modules.builtin).
    pub(super) integres: Option<HashSet<String>>,
    /// Les modules installés pour ce noyau (modules.dep).
    pub(super) presents: Option<HashSet<String>>,
    /// Les modules bloqués par modprobe.
    pub(super) bloques: HashSet<String>,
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
pub(super) fn modules_des_fichiers(texte: &str) -> HashSet<String> {
    texte
        .lines()
        .filter_map(|l| l.split(':').next())
        .filter_map(|chemin| {
            let base = chemin.trim().rsplit('/').next()?;
            let nom = [".ko.zst", ".ko.xz", ".ko.gz", ".ko"]
                .iter()
                .find_map(|ext| base.strip_suffix(ext))?;
            (!nom.is_empty()).then(|| module_normal(nom))
        })
        .collect()
}

/// Les modules qu'un fichier de modprobe bloque : « install m /bin/false » (ou /bin/true), qui remplace tout
/// chargement. « blacklist m » seul ne compte pas : il n'écarte que les alias internes du module, et le noyau
/// demande ces modules par leur nom (modprobe sans -b), que blacklist laisse charger.
pub(super) fn modules_bloques(texte: &str) -> HashSet<String> {
    texte
        .lines()
        .filter_map(|l| {
            let mots: Vec<&str> = l.split('#').next()?.split_whitespace().collect();
            match mots.as_slice() {
                ["install", m, commande] => {
                    let base = commande.rsplit('/').next().unwrap_or(commande);
                    matches!(base, "false" | "true").then(|| module_normal(m))
                }
                _ => None,
            }
        })
        .collect()
}

/// Un nom de version sûr dans un chemin (`/lib/modules/<release>`).
fn release_sure(release: &str) -> bool {
    !release.is_empty()
        && release != "."
        && release != ".."
        && release
            .bytes()
            .all(|o| o.is_ascii_alphanumeric() || b"._+-~".contains(&o))
}

fn lire_modprobe(dossiers: &[&Path]) -> HashSet<String> {
    let mut bloques = HashSet::new();
    for d in dossiers {
        let Ok(entrees) = std::fs::read_dir(d) else {
            continue;
        };
        for e in entrees.flatten().take(1024) {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "conf")
                && let Some(texte) = lire_texte(&p, 256 * 1024).ok()
            {
                bloques.extend(modules_bloques(&texte));
            }
        }
    }
    bloques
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
    let liste = |nom: &str| {
        dossier
            .as_ref()
            .and_then(|d| lire_texte(&d.join(nom), 16 * 1024 * 1024).ok())
            .map(|t| modules_des_fichiers(&t))
    };
    let dossiers: Vec<&Path> = DOSSIERS_MODPROBE.iter().map(Path::new).collect();
    let utilisateurs = UTILISATEURS
        .iter()
        .map(|(m, commandes, chemins)| {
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
            ((*m).to_string(), presents)
        })
        .collect();
    Lecture {
        release,
        arch: famille(crate::socle::systeme::os_release()) == Some(Paquets::Pacman),
        charges: lire_texte(Path::new("/proc/modules"), 4 * 1024 * 1024)
            .ok()
            .map(|t| modules_charges(&t)),
        integres: liste("modules.builtin"),
        presents: liste("modules.dep"),
        bloques: lire_modprobe(&dossiers),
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
    Some(VersionNoyau {
        amont: amont.to_string(),
        rc,
        suffixe: reste.to_string(),
    })
}

/// Un morceau d'un suffixe de noyau d'Arch : un nombre, un mot exact, ou un mot suivi d'un nombre (« arch1 »).
#[derive(Clone, Copy)]
enum Morceau {
    Nombre,
    Mot(&'static str),
    MotNombre(&'static str),
}

/// Les suffixes des noyaux d'Arch (PKGBUILD : la balise amont « -arch1 », puis « -<pkgrel> » et le nom du paquet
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
/// distribution de la famille d'Arch), Fedora (« .fc43 »), un noyau compilé sans suffixe. Les autres reportent
/// leurs correctifs sous un numéro figé, ou ne sont pas connus.
pub(super) fn numero_fiable(v: &VersionNoyau, arch: bool) -> bool {
    let fedora = v.suffixe.match_indices(".fc").any(|(i, _)| {
        v.suffixe
            .get(i.saturating_add(3)..)
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    });
    // « -rcN » vient de l'amont ; ce qui le suit dit la distribution.
    let apres_rc = match v.suffixe.strip_prefix("-rc") {
        Some(r) => r.trim_start_matches(|c: char| c.is_ascii_digit()),
        None => v.suffixe.as_str(),
    };
    (arch && suffixe_arch(apres_rc)) || fedora || apres_rc.is_empty()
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
    if l.bloques.contains(m) {
        return EtatModule::Bloque;
    }
    match &l.presents {
        Some(p) if !p.contains(m) => EtatModule::Absent,
        _ => EtatModule::Chargeable,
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
    let c = alerte(
        CAT,
        Niveau::Eleve,
        trf!(
            "{tete} Le module {liste} n'est pas chargé, sans usage que Vanguard connaisse ici : Vanguard peut le bloquer, après votre accord, en attendant le noyau corrigé.{effet}",
            "{tete} Module {liste} is not loaded, with no use Vanguard knows of here: Vanguard can block it, with your consent, until the fixed kernel is installed.{effet}"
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
            "Bloquer {liste} (fichier {MODPROBE_VANGUARD}<module>.conf, retiré par Défaire), puis installer le noyau corrigé",
            "Block {liste} (file {MODPROBE_VANGUARD}<module>.conf, removed by Undo), then install the fixed kernel"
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
    let fiable = numero_fiable(&v, l.arch);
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
            charges: Some(HashSet::new()),
            integres: Some(HashSet::new()),
            presents: Some(
                ["algif_aead", "esp4", "esp6", "espintcp", "tls", "ebt_snat", "af_alg"]
                    .map(String::from)
                    .into(),
            ),
            bloques: HashSet::new(),
            utilisateurs: HashMap::new(),
        }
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
        let n = |r: &str, arch| numero_fiable(&analyser(r).unwrap(), arch);
        assert!(n("6.12.84-1-lts", true));
        assert!(n("6.17.7-300.fc43.x86_64", false));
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
        // Fragnesia : trois modules, trois gestes.
        let a = du_cve(&c, "CVE-2026-46300").expect("Fragnesia");
        let lignes = &a.correctif.as_ref().unwrap().commandes;
        assert_eq!(lignes.len(), 3, "{lignes:?}");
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
        l.bloques = modules_bloques("install algif_aead /bin/false\n");
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert_eq!(a.probleme, Some(Niveau::Info));
        // « blacklist » seul : la faille reste élevée, le blocage reste proposé.
        let mut l = lecture("6.12.80-1-lts");
        l.bloques = modules_bloques("blacklist algif_aead\n");
        let a = du_cve(&failles_du_noyau(&l), "CVE-2026-31431").unwrap().clone();
        assert_eq!(a.probleme, Some(Niveau::Eleve), "{}", a.message);
        assert!(a.correctif.as_ref().is_some_and(|x| x.automatique));
        let mut l = lecture("6.12.80-1-lts");
        l.presents = Some(HashSet::new());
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
        let conf = "# install tls /bin/false\ninstall algif-aead /bin/false\ninstall esp4 /bin/false\ninstall esp6 /sbin/modprobe --ignore-install esp6\ninstall tls /usr/bin/true # fin\ninstall\n";
        assert_eq!(
            modules_bloques(conf),
            ["algif_aead".to_string(), "esp4".to_string(), "tls".to_string()].into()
        );
        // « blacklist » seul n'empêche pas un chargement par le nom, celui que le noyau demande.
        assert!(modules_bloques("blacklist algif_aead\nblacklist ebt_snat\n").is_empty());
    }

    #[test]
    fn modprobe_lu_dans_les_dossiers() {
        let d = crate::essais::Jetable::nouveau("modprobe-failles");
        std::fs::write(d.join("a.conf"), "install ebt_snat /bin/false\n").unwrap();
        std::fs::write(d.join("b.txt"), "install tls /bin/false\n").unwrap();
        let bloques = lire_modprobe(&[&d, Path::new("/introuvable-vanguard")]);
        assert_eq!(bloques, ["ebt_snat".to_string()].into(), "seuls les .conf comptent");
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
                    !f.bloquable || UTILISATEURS.iter().any(|(u, _, _)| u == m),
                    "{} : le module bloquable {m} n'a pas de liste de ce qui s'en sert",
                    f.cve
                );
            }
        }
    }
}
