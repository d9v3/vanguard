//! La langue de l'interface, reprise de la crate des textes (texte/, van-texte) sous son ancien nom : les appels
//! `crate::langue::…` du programme n'ont pas changé. Reste ici ce que la crate ne peut pas faire : lire la langue de
//! Windows (une FFI ; la crate refuse l'unsafe), que les réglages lui prêtent au démarrage
//! (`parametres::pour_la_langue`), et l'essai qui relit le code de Vanguard (chaque catégorie a son nom anglais).

#[cfg(unix)]
pub use van_texte::langue::forcer;
pub use van_texte::langue::{Choix, Reponse, anglais, categorie, decimal, oui, poser_choix, role, tout};
#[cfg(test)]
pub use van_texte::langue::{en_anglais, en_francais};

#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // même signature que sous Linux, où la langue peut être inconnue
// FFI de kernel32 : GetUserDefaultUILanguage.
#[allow(unsafe_code)]
pub(crate) fn langue_systeme() -> Option<String> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    // SAFETY: fonction sans argument de l'API Windows, toujours disponible.
    let id = unsafe { GetUserDefaultUILanguage() };
    // 10 bits bas = langue principale ; 0x0C = français (France, Canada, Belgique, Suisse…).
    Some(if id & 0x3ff == 0x0c { "fr" } else { "en" }.to_string())
}

#[cfg(not(windows))]
pub(crate) fn langue_systeme() -> Option<String> {
    van_texte::langue::langue_de_l_environnement()
}

/// Catégories qui s'écrivent pareil dans les deux langues (pour le test qui relit le code, hors Windows).
#[cfg(all(test, unix))]
const MEMES_EN: &[&str] = &[
    "AUR",
    "AirDrop",
    "Antivirus",
    "AppArmor/SELinux",
    "Audit",
    "Bluetooth",
    "DNS",
    "Docker",
    "Firmware",
    "Flatpak",
    "Homebrew",
    "NAT",
    "SMBv1",
    "SSH",
    "Secure Boot",
    "Segmentation",
    "Services",
    "Signatures",
    "Snap",
    "Sudo",
    "UAC",
    "Wi-Fi",
    "Windows Update",
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Chaque catégorie écrite dans le code (alerte, ok, impossible…) a son nom anglais, ou s'écrit pareil : sans
    /// cela, l'interface anglaise montrait « Affichage X11 ». Le code est relu sur le disque (pas sous Wine).
    #[cfg(unix)]
    #[test]
    fn chaque_categorie_a_son_nom_anglais() {
        fn fichiers(dossier: &std::path::Path, tous: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dossier).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    fichiers(&p, tous);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    tous.push(p);
                }
            }
        }
        let mut tous = Vec::new();
        fichiers(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut tous);
        let mut manquantes = std::collections::BTreeSet::new();
        for f in tous {
            let texte = std::fs::read_to_string(&f).unwrap();
            for appel in ["alerte(", "ok(", "impossible(", "illisible(", "registre_illisible("] {
                for (i, _) in texte.match_indices(appel) {
                    // Un appel de fonction, pas la fin d'un autre nom (« pas_ok(… »).
                    let avant = texte[..i].chars().last();
                    // Ni dans une chaîne (« "ok(" », la liste de ce test).
                    if avant.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '"') {
                        continue;
                    }
                    let reste = texte[i + appel.len()..].trim_start();
                    let Some(dedans) = reste.strip_prefix('"') else {
                        continue;
                    };
                    let Some((nom, _)) = dedans.split_once('"') else {
                        continue;
                    };
                    if van_texte::langue::categorie_en(nom).is_none() && !MEMES_EN.contains(&nom) {
                        manquantes.insert(nom.to_string());
                    }
                }
            }
        }
        assert_eq!(manquantes, std::collections::BTreeSet::new());
    }
}
