//! Lot « failles du moment » : un module du noyau empêché de se charger, en attendant le noyau corrigé. Le fichier
//! `/etc/modprobe.d/vanguard-<module>.conf` est neuf (jamais posé sur un fichier qui existe), son contenu entier est
//! gardé dans la note, et Défaire le retire seulement s'il est encore à root et identique : l'état d'avant revient
//! exactement. L'enfant root revoit lui-même que le module n'est ni chargé, ni intégré au noyau (modules.builtin),
//! ni employé par un programme qu'il connaît (`ModuleNoyau::utilisateurs`) : bloquer un module en service casserait
//! ce qui s'en sert au prochain démarrage (un VPN IPsec, le TLS du noyau). La question dit aussi ce qui ne marchera
//! plus, un usage que Vanguard ne connaît pas restant possible.

use super::*;
use crate::machine::gestes_unix::ModuleNoyau;

const MODPROBE_D: &str = "/etc/modprobe.d";
const MODULES: &str = "/proc/modules";
/// /proc/modules tient en quelques dizaines de Kio ; au-delà, la lecture est refusée.
const MODULES_MAX: usize = 4 * 1024 * 1024;
const OSRELEASE: &str = "/proc/sys/kernel/osrelease";
/// modules.builtin d'un noyau tient en quelques dizaines de Kio.
const INTEGRES_MAX: usize = 16 * 1024 * 1024;

pub(super) fn fichier_module(m: ModuleNoyau) -> PathBuf {
    PathBuf::from(format!("{MODPROBE_D}/vanguard-{}.conf", m.mot()))
}

/// Le contenu posé, en ASCII : `install` empêche aussi un chargement demandé par son nom (`modprobe <m>`),
/// `blacklist` un chargement par alias (un programme qui ouvre un type de prise réseau).
pub(super) fn contenu_module(m: ModuleNoyau) -> Vec<u8> {
    let n = m.mot();
    format!(
        "# Vanguard : geste de defense / defense step. Defaire (Undo) le retire.\ninstall {n} /bin/false\nblacklist {n}\n"
    )
    .into_bytes()
}

/// Le module est-il chargé ? `None` : /proc/modules ne se lit pas.
fn charge(m: ModuleNoyau, a: &dyn Acces) -> Option<bool> {
    let texte = a.lire(Path::new(MODULES), MODULES_MAX)?;
    Some(
        texte
            .split(|o| *o == b'\n')
            .any(|l| l.split(|o| *o == b' ').next() == Some(m.mot().as_bytes())),
    )
}

/// Ce qui, de la liste du module, est sur cet ordinateur : un programme des dossiers du système, ou un fichier.
fn employe_par(m: ModuleNoyau, a: &dyn Acces) -> Vec<String> {
    let (commandes, fichiers) = m.utilisateurs();
    commandes
        .iter()
        .filter(|c| a.outil(c))
        .chain(fichiers.iter().filter(|f| a.fiche(Path::new(f)).is_some()))
        .map(|c| (*c).to_string())
        .collect()
}

/// Le module est-il intégré au noyau qui tourne, d'après `/lib/modules/<version>/modules.builtin` ? `Err` : on ne sait
/// pas (le refus à montrer).
fn integre(m: ModuleNoyau, a: &dyn Acces) -> Result<bool, Echec> {
    let nom = m.mot();
    let version = a
        .lire(Path::new(OSRELEASE), 256)
        .and_then(|o| String::from_utf8(o).ok())
        .map(|t| t.trim().to_string())
        .filter(|r| crate::machine::linux::release_sure(r))
        .ok_or_else(|| {
            refus(trf!(
                "{OSRELEASE} ne se lit pas : Vanguard ne sait pas si {nom} est intégré au noyau. Rien n'est fait",
                "{OSRELEASE} cannot be read: Vanguard does not know whether {nom} is built into the kernel. Nothing is done"
            ))
        })?;
    let liste = Path::new("/lib/modules").join(&version).join("modules.builtin");
    let vu = lisible(&liste);
    let texte = a
        .lire(&liste, INTEGRES_MAX)
        .and_then(|o| String::from_utf8(o).ok())
        .ok_or_else(|| {
            refus(trf!(
                "{vu} ne se lit pas : Vanguard ne sait pas si {nom} est intégré au noyau. Rien n'est fait",
                "{vu} cannot be read: Vanguard does not know whether {nom} is built into the kernel. Nothing is done"
            ))
        })?;
    Ok(crate::machine::linux::modules_des_fichiers(&texte).contains(nom))
}

/// Ce qui ne marchera plus, le module bloqué.
fn ce_qui_casse(m: ModuleNoyau) -> &'static str {
    match m {
        ModuleNoyau::AlgifAead => tr!(
            "le Wi-Fi d'iwd et l'ouverture d'un disque BitLocker par cryptsetup",
            "iwd's Wi-Fi and opening a BitLocker disk with cryptsetup"
        ),
        ModuleNoyau::Esp4 | ModuleNoyau::Esp6 | ModuleNoyau::Espintcp => tr!(
            "un VPN IPsec (strongSwan, Libreswan, ip xfrm)",
            "an IPsec VPN (strongSwan, Libreswan, ip xfrm)"
        ),
        ModuleNoyau::Tls => tr!(
            "le TLS du noyau (tlshd, NFS sur TLS, un serveur web qui s'en sert)",
            "kernel TLS (tlshd, NFS over TLS, a web server that uses it)"
        ),
        ModuleNoyau::EbtSnat => tr!(
            "les règles réseau ebtables (libvirt)",
            "ebtables network rules (libvirt)"
        ),
    }
}

pub(super) fn juger_module(m: ModuleNoyau, a: &mut dyn Acces) -> Jugement {
    let p = fichier_module(m);
    let vu = lisible(&p);
    let contenu = contenu_module(m);
    if a.fiche(&p).is_some() {
        let f = fiche_designee(&p, Genre::Fichier, a)?;
        // Déjà posé par Vanguard, intact : rien à faire. Tout autre fichier à ce nom n'est jamais remplacé.
        if f.uid == 0 && a.lire(&p, 4096).as_deref() == Some(contenu.as_slice()) {
            return Ok(None);
        }
        return Err(refus(trf!(
            "{vu} existe déjà, avec un autre contenu : Vanguard ne le remplace pas. Rien n'est fait",
            "{vu} already exists, with other content: Vanguard does not replace it. Nothing is done"
        )));
    }
    let nom = m.mot();
    match charge(m, a) {
        None => {
            return Err(refus(trf!(
                "{MODULES} ne se lit pas : Vanguard ne sait pas si {nom} sert. Rien n'est fait",
                "{MODULES} cannot be read: Vanguard does not know whether {nom} is in use. Nothing is done"
            )));
        }
        Some(true) => {
            return Err(refus(trf!(
                "le module {nom} est chargé : quelque chose s'en sert, le bloquer le casserait au prochain démarrage. Rien n'est fait (installez le noyau corrigé)",
                "the module {nom} is loaded: something uses it, blocking it would break that at the next startup. Nothing is done (install the fixed kernel)"
            )));
        }
        Some(false) => {}
    }
    let employe = employe_par(m, a);
    if !employe.is_empty() {
        let qui = employe.join(", ");
        return Err(refus(trf!(
            "le module {nom} sert ici ({qui}) : le bloquer casserait ce programme au prochain démarrage. Rien n'est fait (installez le noyau corrigé)",
            "the module {nom} is used here ({qui}): blocking it would break that program at the next startup. Nothing is done (install the fixed kernel)"
        )));
    }
    if integre(m, a)? {
        return Err(refus(trf!(
            "le module {nom} est intégré au noyau (modules.builtin) : un fichier de modprobe.d n'y changerait rien. Rien n'est fait",
            "the module {nom} is built into the kernel (modules.builtin): a modprobe.d file would change nothing. Nothing is done"
        )));
    }
    // Un module intégré au noyau a son dossier dans /sys/module sans être dans /proc/modules : modprobe.d n'y peut
    // rien, le fichier serait sans effet.
    if a.fiche(&Path::new("/sys/module").join(nom)).is_some() {
        return Err(refus(trf!(
            "le module {nom} est déjà dans le noyau (intégré, ou chargé à l'instant) : un fichier de modprobe.d n'y changerait rien. Rien n'est fait",
            "the module {nom} is already in the kernel (built in, or just loaded): a modprobe.d file would change nothing. Nothing is done"
        )));
    }
    let d = fiche_designee(Path::new(MODPROBE_D), Genre::Dossier, a)?;
    if d.uid != 0 || d.mode & 0o022 != 0 {
        return Err(refus(trf!(
            "{MODPROBE_D} n'est pas à root, ou un autre compte peut le changer : rien n'est fait",
            "{MODPROBE_D} is not root's, or another account can change it: nothing is done"
        )));
    }
    Ok(Some(Plan {
        texte: trf!(
            "Module du noyau {nom} : ni chargé ni intégré, sans usage que Vanguard connaisse ici ; une faille exploitée y passe tant que le noyau corrigé n'est pas installé.\nFichier posé : {vu} (« install {nom} /bin/false », « blacklist {nom} ») : le module ne se charge plus. Défaire retire le fichier.",
            "Kernel module {nom}: neither loaded nor built in, with no use Vanguard knows of here; an exploited flaw goes through it until the fixed kernel is installed.\nFile added: {vu} (\"install {nom} /bin/false\", \"blacklist {nom}\"): the module no longer loads. Undo removes the file."
        ),
        avertissement: Some(trf!(
            "bloqué, ce module ne sert plus à {}, jusqu'à Défaire.",
            "once blocked, this module can no longer serve {}, until Undo.",
            ce_qui_casse(m)
        )),
        non_annulable: false,
        seconde: None,
        champs: vec![("contenu".into(), contenu.clone())],
        action: Action::Ecrire(p, contenu, 0o644),
    }))
}

/// Défaire : le fichier part seulement s'il est encore celui qui a été posé (à root, même empreinte que la note).
pub(super) fn remettre_module(m: ModuleNoyau, note: &Note, a: &mut dyn Acces) -> Jugement {
    let p = fichier_module(m);
    let vu = lisible(&p);
    let contenu = note.champ("contenu").ok_or_else(note_abimee)?;
    let Some(f) = a.fiche(&p) else {
        return Ok(None);
    };
    let attendu: [u8; 32] = Sha256::digest(contenu).into();
    if f.genre != Genre::Fichier || f.uid != 0 || a.reel(&p).as_deref() != Some(p.as_path()) {
        return Err(change_depuis(&vu));
    }
    if a.empreinte(&p, &f) != Some(attendu) {
        return Err(change_depuis(&vu));
    }
    Ok(Some(Plan {
        texte: trf!(
            "Retirer {vu} : le module {} peut de nouveau se charger.",
            "Remove {vu}: the module {} can load again.",
            m.mot()
        ),
        avertissement: None,
        non_annulable: false,
        seconde: None,
        champs: Vec::new(),
        action: Action::Retirer(p, f, attendu),
    }))
}
