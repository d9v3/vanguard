//! Windows : les logiciels de surveillance connus parmi les programmes installés, les processus, les services et les
//! programmes lancés au démarrage (clés Run et RunOnce, dossiers Démarrage), lus dans le registre (winreg) et par les fonctions de Windows, sans
//! PowerShell. Les mêmes clés que « Mon ordinateur est-il contrôlé ? » (`distance.rs`) : la petite répétition est
//! voulue, chaque outil garde son propre relevé.

use super::Releve;
use super::echap::Indicateurs;
use crate::tr;

/// Le nom de fichier d'une commande ou d'un chemin d'image (« "C:\x\outil.exe" -a » → « outil.exe »).
fn fichier_de(commande: &str) -> &str {
    let c = commande.trim();
    let chemin = if let Some(r) = c.strip_prefix('"') {
        r.split('"').next().unwrap_or_default()
    } else {
        // Sans guillemets : jusqu'au premier « .exe », sinon jusqu'au premier blanc.
        let bas = c.to_ascii_lowercase();
        bas.find(".exe")
            .map_or_else(|| c.split(' ').next().unwrap_or_default(), |i| &c[..i + 4])
    };
    chemin.rsplit(['\\', '/']).next().unwrap_or_default()
}

struct Service {
    affiche: std::io::Result<String>,
    image: std::io::Result<String>,
    debut: std::io::Result<u32>,
}

/// DisplayName et ImagePath sont facultatifs. Un refus ou une valeur indéchiffrable laisse un doute.
fn texte_facultatif(valeur: std::io::Result<String>, complet: &mut bool) -> String {
    valeur.unwrap_or_else(|e| {
        *complet &= e.kind() == std::io::ErrorKind::NotFound;
        String::new()
    })
}

fn services_lus(
    r: &mut Releve,
    ind: Option<&Indicateurs>,
    noms: impl Iterator<Item = std::io::Result<String>>,
    lire: impl Fn(&str) -> std::io::Result<Service>,
) {
    let mut partiel = false;
    let mut lu = false;
    for nom in noms {
        let Ok(nom) = nom else {
            partiel = true;
            continue;
        };
        let ou = crate::trf!("service : {}", "service: {}", crate::ui::affichable(&nom));
        let Ok(service) = lire(&nom) else {
            // La clé donne encore un nom utilisable. Son état de démarrage reste inconnu.
            partiel = true;
            r.programme(&nom, ou, false, ind);
            continue;
        };
        // Sans valeur Start, la clé n'est pas un service démarrable. Son nom reste à comparer.
        let (demarre, mut complet) = match service.debut {
            Ok(d) => (d <= 2, true),
            Err(e) => (false, e.kind() == std::io::ErrorKind::NotFound),
        };
        let affiche = texte_facultatif(service.affiche, &mut complet);
        let image = texte_facultatif(service.image, &mut complet);
        lu |= complet;
        partiel |= !complet;
        for texte in [nom.as_str(), affiche.as_str(), fichier_de(&image)] {
            if !texte.is_empty() && !texte.starts_with('@') {
                r.programme(texte, ou.clone(), demarre, ind);
            }
        }
    }
    if lu {
        r.verifies += 1;
    }
    if partiel || !lu {
        r.non_verifie(tr!("services non vérifiés en entier", "services not fully checked"));
    }
}

fn raccourcis(
    r: &mut Releve,
    ind: Option<&Indicateurs>,
    base: &str,
    entrees: std::io::Result<impl Iterator<Item = std::io::Result<std::ffi::OsString>>>,
) {
    let doute = || {
        crate::trf!(
            "dossier Démarrage ({base}) non vérifié en entier",
            "Startup folder ({base}) not fully checked"
        )
    };
    let entrees = match entrees {
        Ok(entrees) => entrees,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(_) => {
            r.non_verifie(doute());
            return;
        }
    };
    let avant = r.programmes_vus;
    let mut partiel = false;
    for fichier in entrees {
        let Ok(fichier) = fichier else {
            partiel = true;
            continue;
        };
        partiel |= fichier.to_str().is_none();
        let fichier = fichier.to_string_lossy();
        if fichier.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let nom = fichier
            .rsplit_once('.')
            .filter(|(_, ext)| ext.eq_ignore_ascii_case("lnk"))
            .map_or(fichier.as_ref(), |(nom, _)| nom);
        let ou = crate::trf!(
            "dossier Démarrage : {}",
            "Startup folder: {}",
            crate::ui::affichable(&fichier)
        );
        r.programme(nom, ou, true, ind);
    }
    if partiel {
        r.non_verifie(doute());
    }
    if r.programmes_vus > avant {
        r.verifies += 1;
    }
}

pub(super) fn relever(r: &mut Releve, ind: Option<&Indicateurs>) {
    use crate::machine::windows::{installes, processus};
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    match installes::noms() {
        Some(noms) => {
            r.verifies += 1;
            for n in noms {
                let ou = crate::trf!("installé : {}", "installed: {}", crate::ui::affichable(&n));
                r.programme(&n, ou, false, ind);
            }
        }
        None => r.non_verifie(tr!("programmes installés illisibles", "installed programs unreadable")),
    }
    let liste = processus::liste();
    // Une liste vide est un échec de l'appel (au moins Vanguard tourne) : dit, jamais compté comme vérifié.
    if liste.is_empty() {
        r.non_verifie(tr!("processus illisibles", "processes unreadable"));
    } else {
        r.verifies += 1;
    }
    for p in liste {
        let ou = crate::trf!(
            "en cours : {} (pid {})",
            "running: {} (pid {})",
            crate::machine::chasse::nom_montre(&p.nom),
            p.pid
        );
        r.programme(&p.nom, ou, true, ind);
    }
    // Les services : nom, nom affiché et fichier ; démarrage automatique (Start ≤ 2) compté comme en marche.
    if let Ok(services) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(crate::machine::windows::CLE_SERVICES) {
        services_lus(r, ind, services.enum_keys(), |nom| {
            let s = services.open_subkey(nom)?;
            Ok(Service {
                affiche: s.get_value("DisplayName"),
                image: s.get_value("ImagePath"),
                debut: s.get_value("Start"),
            })
        });
    } else {
        r.non_verifie(tr!("services illisibles", "services unreadable"));
    }
    // La lecture commune des clés Run et RunOnce : une valeur que winreg ne rend pas n'est plus jetée sans rien dire,
    // et une clé illisible est dite non vérifiée.
    let (valeurs, illisibles) = crate::machine::windows::persistance::lignes_run();
    for cle in illisibles {
        r.non_verifie(crate::trf!("clé {cle} illisible", "key {cle} unreadable"));
    }
    let avant = r.programmes_vus;
    for v in valeurs {
        let ou = crate::trf!("au démarrage : {}", "at startup: {}", crate::ui::affichable(&v.nom));
        for texte in [v.nom.as_str(), fichier_de(&v.valeur)] {
            if !texte.is_empty() {
                r.programme(texte, ou.clone(), true, ind);
            }
        }
    }
    if r.programmes_vus > avant {
        r.verifies += 1;
    }
    // Les dossiers Démarrage (du compte, puis de tous les comptes) : le nom de chaque raccourci.
    let demarrage = r"Microsoft\Windows\Start Menu\Programs\Startup";
    for base in ["APPDATA", "ProgramData"] {
        // Une base absente ou relative ne doit jamais conduire à examiner le dossier courant.
        let entrees = std::env::var_os(base)
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
            .and_then(|p| std::fs::read_dir(p.join(demarrage)))
            .map(|d| d.map(|e| e.map(|e| e.file_name())));
        raccourcis(r, ind, base, entrees);
    }
    r.non_verifie(tr!(
        "sous Windows, les crochets clavier ne se voient pas sans pilote : non vérifiable",
        "on Windows, keyboard hooks cannot be seen without a driver: not checkable"
    ));
    r.non_verifie(tr!(
        "tâches planifiées non vérifiées (les lire demande une API de Windows encore à écrire)",
        "scheduled tasks not checked (reading them needs a Windows API not written yet)"
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fichier_d_une_commande() {
        assert_eq!(fichier_de(r#""C:\Program Files\rvlkl\rvlkl.exe" /s"#), "rvlkl.exe");
        assert_eq!(fichier_de(r"C:\Program Files\Outil\outil.exe -a"), "outil.exe");
        assert_eq!(fichier_de(r"system32\drivers\tmfsdrv2.sys"), "tmfsdrv2.sys");
        assert_eq!(fichier_de(""), "");
    }

    #[test]
    fn services_incomplets() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        let mut r = Releve::default();
        services_lus(&mut r, None, std::iter::empty(), |_| unreachable!());
        assert_eq!(r.verifies, 0);
        assert_eq!(r.non_verifies.len(), 1);
        let mut r = Releve::default();
        let noms = [Err(PermissionDenied.into()), Ok("cache".into()), Ok("visible".into())];
        services_lus(&mut r, None, noms.into_iter(), |nom| {
            if nom == "cache" {
                return Err(PermissionDenied.into());
            }
            Ok(Service {
                affiche: Err(PermissionDenied.into()),
                image: Ok("outil.exe".into()),
                debut: Ok(2),
            })
        });
        assert_eq!(r.verifies, 0);
        assert_eq!(r.non_verifies.len(), 1);
        assert_eq!(r.programmes_vus, 3);
        let mut r = Releve::default();
        services_lus(&mut r, None, std::iter::once(Ok("visible".into())), |_| {
            Ok(Service {
                affiche: Err(NotFound.into()),
                image: Err(NotFound.into()),
                debut: Ok(3),
            })
        });
        assert_eq!(r.verifies, 1);
        assert_eq!(r.non_verifies, Vec::<String>::new());
    }

    #[test]
    fn start_absent_ou_illisible() {
        use std::io::ErrorKind::{InvalidData, NotFound, PermissionDenied};
        for erreur in [NotFound, PermissionDenied, InvalidData] {
            let mut r = Releve::default();
            services_lus(&mut r, None, std::iter::once(Ok("rvlkl".into())), |_| {
                Ok(Service {
                    affiche: Err(NotFound.into()),
                    image: Err(NotFound.into()),
                    debut: Err(erreur.into()),
                })
            });
            assert_eq!(r.programmes_vus, 1);
            assert_eq!(r.trouvailles.len(), 1);
            assert_eq!(r.trouvailles[0].niveau, crate::risk::Niveau::Moyen);
            assert_eq!(r.verifies, usize::from(erreur == NotFound));
            assert_eq!(r.non_verifies.len(), usize::from(erreur != NotFound));
        }
    }

    #[test]
    fn demarrage_partiel() {
        use std::io::ErrorKind::{NotFound, PermissionDenied};
        let mut r = Releve::default();
        let erreur = |e: std::io::ErrorKind| Err::<std::iter::Empty<_>, _>(e.into());
        raccourcis(&mut r, None, "APPDATA", erreur(NotFound));
        assert_eq!(r.non_verifies, Vec::<String>::new());
        raccourcis(&mut r, None, "APPDATA", erreur(PermissionDenied));
        assert_eq!(r.verifies, 0);
        assert_eq!(r.non_verifies.len(), 1);
        assert!(r.non_verifies[0].contains("APPDATA"));
        let contenu = [
            Err(PermissionDenied.into()),
            Ok("Desktop.ini".into()),
            Ok("outil.LNK".into()),
        ];
        raccourcis(&mut r, None, "ProgramData", Ok(contenu.into_iter()));
        assert_eq!(r.non_verifies.len(), 2);
        assert_eq!(r.programmes_vus, 1);
        assert_eq!(r.verifies, 1);
    }
}
