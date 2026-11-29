//! Lot « failles du moment » : un module du noyau empêché de se charger, en attendant le noyau corrigé. Le fichier
//! `/etc/modprobe.d/vanguard-<module>.conf` est neuf (jamais posé sur un fichier qui existe), son contenu entier est
//! gardé dans la note, et Défaire le retire seulement s'il est encore à root et identique : l'état d'avant revient
//! exactement. L'enfant root revoit lui-même que le module n'est ni chargé, ni intégré au noyau (modules.builtin),
//! ni employé par un programme qu'il connaît (`ModuleNoyau::utilisateurs`) : bloquer un module en service casserait
//! ce qui s'en sert au prochain démarrage (un VPN IPsec, le TLS du noyau). La question dit aussi ce qui ne marchera
//! plus, un usage que Vanguard ne connaît pas restant possible, et nomme les modules qui en dépendent (modules.dep ;
//! l'un d'eux chargé, le geste est refusé).
//!
//! Avant d'écrire, l'enfant relit la configuration de modprobe comme kmod la lit (`gestes_unix::modprobe`, les mêmes
//! règles que le bilan) : une autre commande `install`, un `softdep` ou ce qu'il ne sait pas lire pour ce module, et
//! le geste est refusé, le blocage n'aurait pas d'effet sûr. Sa relecture d'après le geste exige le fichier de
//! Vanguard comme seul blocage du module, pas seulement sa présence.

use super::*;
use crate::machine::gestes_unix::{ModuleNoyau, modprobe};

const MODPROBE_D: &str = "/etc/modprobe.d";
const MODULES: &str = "/proc/modules";
/// /proc/modules tient en quelques dizaines de Kio ; au-delà, la lecture est refusée.
const MODULES_MAX: usize = 4 * 1024 * 1024;
const OSRELEASE: &str = "/proc/sys/kernel/osrelease";
/// modules.builtin, modules.dep et modules.softdep d'un noyau tiennent en quelques centaines de Kio.
const INTEGRES_MAX: usize = 16 * 1024 * 1024;
/// Les modules qui dépendent du module, nommés dans la question : les premiers, puis combien d'autres.
const NOMMES_MAX: usize = 8;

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

/// Les modules chargés, d'après /proc/modules ; `None` : il ne se lit pas.
fn charges(a: &dyn Acces) -> Option<Vec<Vec<u8>>> {
    let texte = a.lire(Path::new(MODULES), MODULES_MAX)?;
    Some(
        texte
            .split(|o| *o == b'\n')
            .filter_map(|l| l.split(|o| *o == b' ').next())
            .filter(|n| !n.is_empty())
            .map(<[u8]>::to_vec)
            .collect(),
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

/// La version du noyau qui tourne (/proc/sys/kernel/osrelease), sûre dans un chemin ; `Err` : le refus à montrer.
fn version(m: ModuleNoyau, a: &dyn Acces) -> Result<String, Echec> {
    let nom = m.mot();
    a
        .lire(Path::new(OSRELEASE), 256)
        .and_then(|o| String::from_utf8(o).ok())
        .map(|t| t.trim().to_string())
        .filter(|r| crate::machine::linux::release_sure(r))
        .ok_or_else(|| {
            refus(trf!(
                "{OSRELEASE} ne se lit pas : Vanguard ne sait pas si {nom} est intégré au noyau. Rien n'est fait",
                "{OSRELEASE} cannot be read: Vanguard does not know whether {nom} is built into the kernel. Nothing is done"
            ))
        })
}

/// Le module est-il intégré à ce noyau, d'après `/lib/modules/<version>/modules.builtin` ? `Err` : on ne sait pas
/// (le refus à montrer).
fn integre(m: ModuleNoyau, version: &str, a: &dyn Acces) -> Result<bool, Echec> {
    let nom = m.mot();
    let liste = Path::new("/lib/modules").join(version).join("modules.builtin");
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

/// Un fichier retenu de modprobe.d, relu par root : un lien vers /dev/null le masque (vide) ; un lien vers un fichier
/// ordinaire se lit à sa cible ; un dossier, un lien cassé ou un fichier illisible reste inconnu.
fn lire_conf(p: &Path, a: &dyn Acces) -> modprobe::Lu {
    let texte = |p: &Path| {
        a.lire(p, modprobe::FICHIER_MAX)
            .and_then(|o| String::from_utf8(o).ok())
            .map_or(modprobe::Lu::Illisible, modprobe::Lu::Texte)
    };
    match a.fiche(p) {
        None => modprobe::Lu::Illisible,
        Some(f) if f.genre == Genre::Fichier => texte(p),
        Some(_) => match a.reel(p) {
            Some(c) if c == Path::new("/dev/null") => modprobe::Lu::Texte(String::new()),
            Some(c) if c != p => texte(&c),
            _ => modprobe::Lu::Illisible,
        },
    }
}

/// La configuration de modprobe que kmod lirait (`gestes_unix::modprobe`, les mêmes règles que le bilan), relue par
/// root : les dossiers de modprobe.d, puis `modules.softdep` du noyau. Rendue avec le dossier le plus faible où le nom
/// du fichier de Vanguard existe déjà (au-delà de /etc), qu'il masquerait.
fn config(m: ModuleNoyau, version: &str, a: &dyn Acces) -> (modprobe::Config, Option<&'static str>) {
    let nom_fichier = format!("vanguard-{}.conf", m.mot());
    let mut lus = Vec::new();
    let mut noms = Vec::new();
    let mut masque = None;
    for d in modprobe::DOSSIERS {
        let mut liste = Vec::new();
        match a.lister(Path::new(d), modprobe::ENTREES_MAX) {
            None => lus.push((d.to_string(), modprobe::Lu::Illisible)),
            Some(entrees) => {
                for n in entrees {
                    match n.into_string() {
                        Ok(n) => liste.push(n),
                        Err(brut) => {
                            let o = brut.as_encoded_bytes();
                            if o.ends_with(b".conf") || o.ends_with(b".alias") {
                                lus.push((d.to_string(), modprobe::Lu::Illisible));
                            }
                        }
                    }
                }
            }
        }
        if d != MODPROBE_D && liste.contains(&nom_fichier) {
            masque = Some(d);
        }
        noms.push(liste);
    }
    for (i, nom) in modprobe::retenus(&noms) {
        if let Some(d) = modprobe::DOSSIERS.get(i) {
            let p = Path::new(d).join(&nom);
            lus.push((lisible(&p), lire_conf(&p, a)));
        }
    }
    let softdep = Path::new("/lib/modules").join(version).join("modules.softdep");
    let noyau = a.fiche(&softdep).map(|_| {
        a.lire(&softdep, INTEGRES_MAX)
            .and_then(|o| String::from_utf8(o).ok())
            .map_or(modprobe::Lu::Illisible, modprobe::Lu::Texte)
    });
    (modprobe::Config::lire(&lus, noyau.as_ref()), masque)
}

/// Pourquoi le blocage ne se vérifie pas.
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

/// La configuration de modprobe, telle que le geste l'attend : `attendu` (rien pour le module avant le geste, le seul
/// blocage de Vanguard après). `Err` : le refus, rien ne se relâche.
fn config_attendue(m: ModuleNoyau, version: &str, attendu: &modprobe::Blocage, a: &dyn Acces) -> Result<(), Echec> {
    let nom = m.mot();
    let (c, masque) = config(m, version, a);
    if let Some(d) = masque {
        let vu = lisible(&Path::new(d).join(format!("vanguard-{nom}.conf")));
        return Err(refus(trf!(
            "{vu} existe déjà : le fichier de Vanguard dans {MODPROBE_D} le masquerait. Rien n'est fait",
            "{vu} already exists: Vanguard's file in {MODPROBE_D} would hide it. Nothing is done"
        )));
    }
    let b = c.blocage(nom);
    if &b == attendu {
        return Ok(());
    }
    let pourquoi = match b {
        modprobe::Blocage::NonVerifie(d) => doute(&d),
        modprobe::Blocage::Bloque => tr!(
            "une commande install le bloque déjà",
            "an install command already blocks it"
        )
        .to_string(),
        modprobe::Blocage::Libre => {
            tr!("aucune commande install ne le bloque", "no install command blocks it").to_string()
        }
    };
    Err(refus(trf!(
        "la configuration de modprobe vise déjà {nom} ({pourquoi}) : le blocage de Vanguard n'aurait pas d'effet sûr. Rien n'est fait",
        "the modprobe configuration already targets {nom} ({pourquoi}): Vanguard's block would have no sure effect. Nothing is done"
    )))
}

/// Les modules qui dépendent de `m` (modules.dep), qui ne se chargeront plus non plus ; `Err` : modules.dep ne se lit
/// pas, ou l'un d'eux est chargé (le refus).
fn dependants(m: ModuleNoyau, version: &str, charges: &[Vec<u8>], a: &dyn Acces) -> Result<Vec<String>, Echec> {
    let nom = m.mot();
    let liste = Path::new("/lib/modules").join(version).join("modules.dep");
    let vu = lisible(&liste);
    let texte = a
        .lire(&liste, INTEGRES_MAX)
        .and_then(|o| String::from_utf8(o).ok())
        .ok_or_else(|| {
            refus(trf!(
                "{vu} ne se lit pas : Vanguard ne sait pas ce qui dépend de {nom}. Rien n'est fait",
                "{vu} cannot be read: Vanguard does not know what depends on {nom}. Nothing is done"
            ))
        })?;
    let d = modprobe::dependants(&texte, nom);
    let en_service: Vec<&str> = d
        .iter()
        .filter(|x| charges.iter().any(|c| c.as_slice() == x.as_bytes()))
        .map(String::as_str)
        .collect();
    if !en_service.is_empty() {
        let qui = en_service.join(", ");
        return Err(refus(trf!(
            "un module qui dépend de {nom} est chargé ({qui}) : le bloquer le casserait au prochain démarrage. Rien n'est fait (installez le noyau corrigé)",
            "a module that depends on {nom} is loaded ({qui}): blocking it would break that at the next startup. Nothing is done (install the fixed kernel)"
        )));
    }
    Ok(d)
}

/// Ce qui ne marchera plus, le module bloqué.
fn ce_qui_casse(m: ModuleNoyau) -> &'static str {
    match m {
        ModuleNoyau::AlgifAead => tr!(
            "le Wi-Fi d'iwd et l'ouverture d'un disque BitLocker par cryptsetup",
            "iwd's Wi-Fi and opening a BitLocker disk with cryptsetup"
        ),
        ModuleNoyau::Esp4 | ModuleNoyau::Esp6 => tr!(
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
        // Après le geste aussi (sa relecture) : le fichier seul ne suffit pas, il doit être le seul blocage du module.
        if f.uid == 0 && a.lire(&p, 4096).as_deref() == Some(contenu.as_slice()) {
            let v = version(m, a)?;
            config_attendue(m, &v, &modprobe::Blocage::Bloque, a)?;
            return Ok(None);
        }
        return Err(refus(trf!(
            "{vu} existe déjà, avec un autre contenu : Vanguard ne le remplace pas. Rien n'est fait",
            "{vu} already exists, with other content: Vanguard does not replace it. Nothing is done"
        )));
    }
    let nom = m.mot();
    let charges = charges(a);
    match charges
        .as_ref()
        .map(|c| c.iter().any(|n| n.as_slice() == nom.as_bytes()))
    {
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
    let v = version(m, a)?;
    if integre(m, &v, a)? {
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
    config_attendue(m, &v, &modprobe::Blocage::Libre, a)?;
    let dependants = dependants(m, &v, charges.as_deref().unwrap_or_default(), a)?;
    let d = fiche_designee(Path::new(MODPROBE_D), Genre::Dossier, a)?;
    if d.uid != 0 || d.mode & 0o022 != 0 {
        return Err(refus(trf!(
            "{MODPROBE_D} n'est pas à root, ou un autre compte peut le changer : rien n'est fait",
            "{MODPROBE_D} is not root's, or another account can change it: nothing is done"
        )));
    }
    let suite = if dependants.is_empty() {
        String::new()
    } else {
        let (qui, reste) = modprobe::premiers(&dependants, NOMMES_MAX);
        let qui = if reste == 0 {
            qui
        } else {
            trf!("{qui} et {reste} autres", "{qui} and {reste} others")
        };
        trf!(
            "\nCe qui en dépend ne se chargera plus non plus : {qui}.",
            "\nWhat depends on it will no longer load either: {qui}."
        )
    };
    Ok(Some(Plan {
        texte: trf!(
            "Module du noyau {nom} : ni chargé ni intégré, sans usage que Vanguard connaisse ici ; une faille exploitée y passe tant que le noyau corrigé n'est pas installé.\nFichier posé : {vu} (« install {nom} /bin/false », « blacklist {nom} ») : le module ne se charge plus. Défaire retire le fichier.{suite}",
            "Kernel module {nom}: neither loaded nor built in, with no use Vanguard knows of here; an exploited flaw goes through it until the fixed kernel is installed.\nFile added: {vu} (\"install {nom} /bin/false\", \"blacklist {nom}\"): the module no longer loads. Undo removes the file.{suite}"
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
