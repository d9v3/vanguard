//! Les projets de la personne, cherchés pour leurs fichiers de verrouillage (`verrous`), en lecture seule : une liste
//! courte de dossiers nommés (`DOSSIERS`, ou ceux de `VANGUARD_DOSSIERS_DE_PROJETS`), et le registre de Cargo
//! (`~/.cargo/registry`, ou celui de `CARGO_HOME`), dont seuls les noms des paquets sont lus. À part, les extensions
//! des éditeurs de code (`EDITEURS`), chacune lue dans son manifeste (`package.json`).
//!
//! Bornes : aucun lien symbolique suivi (un lien vers /etc ou vers un disque réseau ne sort pas du dossier), une
//! profondeur, un nombre d'entrées, un nombre de fichiers et une durée bornés, chaque fichier ouvert sans suivre de
//! lien puis jugé sur sa taille annoncée avant d'être lu (`socle::lire_ordinaire`). Les dossiers cachés,
//! `node_modules` (son verrou est à la racine du projet) et `target` ne sont pas parcourus. Rien n'est exécuté. Ce
//! qui n'a pas pu être lu est rendu (`non_lus`, `coupee`) : le jugement en fait une réserve, jamais un projet sain.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::verrous::{self, Lu};

/// Les dossiers cherchés quand la personne n'en nomme pas, sous son dossier personnel.
pub(crate) const DOSSIERS: [&str; 4] = ["Projects", "src", "code", "dev"];
/// La variable qui les remplace (des chemins complets, séparés comme ceux de PATH).
pub(crate) const VARIABLE: &str = "VANGUARD_DOSSIERS_DE_PROJETS";
/// Sous chaque dossier cherché : ~/Projects/groupe/projet/crates/x/Cargo.lock est à 4.
pub(crate) const PROFONDEUR_MAX: usize = 8;
/// Entrées de dossiers lues en tout, registre de Cargo compris.
pub(crate) const ENTREES_MAX: usize = 500_000;
/// Fichiers de verrouillage lus en tout.
pub(crate) const FICHIERS_MAX: usize = 2_000;
const DUREE_MAX: Duration = Duration::from_mins(1);
/// Les plus gros `package-lock.json` connus font quelques dizaines de Mo.
const PACKAGE_LOCK_MAX: u64 = 64 << 20;
const CARGO_LOCK_MAX: u64 = 16 << 20;
const REQUIREMENTS_MAX: u64 = 1 << 20;
/// Le manifeste d'une extension fait quelques dizaines de Ko (ses contributions comprises).
const MANIFESTE_MAX: u64 = 1 << 20;
/// Les éditeurs de code dont les extensions sont jugées, et leur dossier sous le dossier personnel (le même sous
/// Linux et sous Windows) : `<dossier>/extensions/<éditeur.extension-version>/package.json`.
pub(crate) const EDITEURS: [(&str, &str); 5] = [
    ("VS Code", ".vscode"),
    ("VS Code Insiders", ".vscode-insiders"),
    ("VS Code Server", ".vscode-server"),
    ("VSCodium", ".vscode-oss"),
    ("Cursor", ".cursor"),
];
/// Jamais parcourus : cachés (`.git`, `.venv`), dépendances installées, sorties de compilation.
const SAUTES: [&str; 3] = ["node_modules", "target", "__pycache__"];

/// Une sorte de fichier de verrouillage, reconnue à son nom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sorte {
    CargoLock,
    PackageLock,
    Requirements,
    /// Le `package.json` d'une extension d'éditeur (jamais reconnu à son nom dans un projet).
    Manifeste,
}

/// Le lecteur pur d'un fichier de verrouillage.
type Lecteur = fn(&[u8]) -> Option<Lu>;

fn sorte(nom: &str) -> Option<Sorte> {
    match nom {
        "Cargo.lock" => Some(Sorte::CargoLock),
        "package-lock.json" | "npm-shrinkwrap.json" => Some(Sorte::PackageLock),
        _ if nom.starts_with("requirements")
            && std::path::Path::new(nom)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("txt")) =>
        {
            Some(Sorte::Requirements)
        }
        _ => None,
    }
}

/// Pourquoi un chemin n'a pas été lu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NonLu {
    /// Un lien symbolique là où on attendait un dossier cherché ou un fichier de verrouillage : jamais suivi.
    Lien,
    /// Annonce plus que la borne de sa sorte (octets).
    TropGros(u64),
    /// Ouvert, mais ce n'est pas un fichier de verrouillage de sa sorte.
    Illisible,
    /// Le système a refusé (droits, disque) : ce qu'il en dit.
    Systeme(String),
    /// Un dossier nommé par `VARIABLE` qui n'est pas un chemin complet.
    Relatif,
}

/// Ce qu'a donné la recherche.
#[derive(Debug, Default)]
pub(crate) struct Recherche {
    /// Les dossiers cherchés qui existent.
    pub dossiers: Vec<PathBuf>,
    /// Les dossiers nommés qui n'existent pas (rien à juger là, pas une réserve).
    pub absents: Vec<PathBuf>,
    /// Chaque fichier lu (ou le registre de Cargo), et ce qu'il a donné.
    pub fichiers: Vec<(PathBuf, Lu)>,
    pub non_lus: Vec<(PathBuf, NonLu)>,
    /// Dossiers laissés parce qu'ils sont plus profonds que `PROFONDEUR_MAX`.
    pub trop_profonds: usize,
    /// Liens symboliques rencontrés en route (dossiers ou fichiers ordinaires), non suivis.
    pub liens: usize,
    /// Une borne atteinte (entrées, fichiers, durée) : la recherche s'est arrêtée là.
    pub coupee: Option<Coupure>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coupure {
    Entrees,
    Fichiers,
    Duree,
}

/// Les dossiers à chercher : ceux de `VARIABLE` s'il est posé (les chemins relatifs sont refusés et rendus), sinon
/// `DOSSIERS` sous `maison`. `None` : le dossier personnel est inconnu et la variable n'est pas posée.
pub(crate) fn dossiers(maison: &Path, variable: Option<&std::ffi::OsStr>) -> Option<(Vec<PathBuf>, Vec<PathBuf>)> {
    match variable.filter(|v| !v.is_empty()) {
        Some(v) => {
            let (complets, relatifs): (Vec<PathBuf>, Vec<PathBuf>) = std::env::split_paths(v)
                .filter(|p| !p.as_os_str().is_empty())
                .partition(|p| p.is_absolute());
            Some((complets, relatifs))
        }
        None if crate::socle::maison_inconnue(maison) => None,
        None => Some((DOSSIERS.iter().map(|d| maison.join(d)).collect(), Vec::new())),
    }
}

/// Le registre de Cargo : `CARGO_HOME/registry`, sinon `~/.cargo/registry`.
pub(crate) fn registre_cargo(maison: &Path, cargo_home: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    match cargo_home.map(PathBuf::from).filter(|p| p.is_absolute()) {
        Some(c) => Some(c.join("registry")),
        None => (!crate::socle::maison_inconnue(maison)).then(|| maison.join(".cargo").join("registry")),
    }
}

struct Parcours {
    r: Recherche,
    entrees: usize,
    echeance: Instant,
}

impl Parcours {
    /// Une entrée de plus : `false` si une borne est atteinte (elle est alors notée).
    fn compter(&mut self) -> bool {
        if self.r.coupee.is_some() {
            return false;
        }
        self.entrees = self.entrees.saturating_add(1);
        if self.entrees > ENTREES_MAX {
            self.r.coupee = Some(Coupure::Entrees);
        } else if self.r.fichiers.len().saturating_add(self.r.non_lus.len()) >= FICHIERS_MAX {
            self.r.coupee = Some(Coupure::Fichiers);
        } else if Instant::now() > self.echeance {
            self.r.coupee = Some(Coupure::Duree);
        }
        self.r.coupee.is_none()
    }

    fn lire_fichier(&mut self, chemin: PathBuf, s: Sorte) {
        let (max, lire): (u64, Lecteur) = match s {
            Sorte::CargoLock => (CARGO_LOCK_MAX, verrous::cargo_lock),
            Sorte::PackageLock => (PACKAGE_LOCK_MAX, verrous::package_lock),
            Sorte::Requirements => (REQUIREMENTS_MAX, verrous::requirements),
            Sorte::Manifeste => (MANIFESTE_MAX, verrous::manifeste_vscode),
        };
        // Le refus se dit d'après ce qui a été ouvert, sans suivre de lien : jamais d'après un chemin relu après coup.
        let lu = crate::socle::ouvrir_ordinaire(&chemin, max).and_then(|(f, _)| {
            use std::io::Read;
            let mut octets = Vec::new();
            f.take(max).read_to_end(&mut octets)?;
            Ok(octets)
        });
        let non_lu = match lu {
            Ok(octets) => match lire(&octets) {
                Some(lu) => {
                    self.r.fichiers.push((chemin, lu));
                    return;
                }
                None => NonLu::Illisible,
            },
            Err(e) => match e.kind() {
                // Effacé entre la liste du dossier et l'ouverture : il n'y a plus rien à juger.
                std::io::ErrorKind::NotFound => return,
                std::io::ErrorKind::FileTooLarge => NonLu::TropGros(max),
                // Devenu un lien (ou un tube) entre la liste du dossier et l'ouverture.
                std::io::ErrorKind::InvalidData => NonLu::Lien,
                _ => NonLu::Systeme(e.to_string()),
            },
        };
        self.r.non_lus.push((chemin, non_lu));
    }

    /// Un dossier cherché, en largeur, sans jamais suivre de lien.
    fn chercher_sous(&mut self, racine: &Path) {
        if !self.dossier_attendu(racine) {
            return;
        }
        let mut a_voir = std::collections::VecDeque::from([(racine.to_path_buf(), 0usize)]);
        while let Some((dossier, profondeur)) = a_voir.pop_front() {
            let lecture = match std::fs::read_dir(&dossier) {
                Ok(l) => l,
                Err(e) => {
                    self.r.non_lus.push((dossier, NonLu::Systeme(e.to_string())));
                    continue;
                }
            };
            for entree in lecture {
                if !self.compter() {
                    return;
                }
                let Ok(entree) = entree else { continue };
                // Le genre de l'entrée elle-même (lstat) : un lien n'est jamais pris pour ce qu'il désigne.
                let Ok(genre) = entree.file_type() else { continue };
                let nom = entree.file_name();
                let nom = nom.to_string_lossy();
                if genre.is_symlink() {
                    match sorte(&nom) {
                        Some(_) => self.r.non_lus.push((entree.path(), NonLu::Lien)),
                        None => self.r.liens = self.r.liens.saturating_add(1),
                    }
                } else if genre.is_dir() {
                    if nom.starts_with('.') || SAUTES.contains(&nom.as_ref()) {
                        continue;
                    }
                    if profondeur >= PROFONDEUR_MAX {
                        self.r.trop_profonds = self.r.trop_profonds.saturating_add(1);
                    } else {
                        a_voir.push_back((entree.path(), profondeur.saturating_add(1)));
                    }
                } else if genre.is_file()
                    && let Some(s) = sorte(&nom)
                {
                    self.lire_fichier(entree.path(), s);
                }
            }
        }
    }

    /// Le dossier d'un chemin attendu : `true` s'il est à parcourir ; absent, lien ou refus sont notés.
    fn dossier_attendu(&mut self, racine: &Path) -> bool {
        match std::fs::symlink_metadata(racine) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.r.absents.push(racine.to_path_buf());
                false
            }
            Err(e) => {
                self.r
                    .non_lus
                    .push((racine.to_path_buf(), NonLu::Systeme(e.to_string())));
                false
            }
            Ok(m) if m.file_type().is_symlink() => {
                self.r.non_lus.push((racine.to_path_buf(), NonLu::Lien));
                false
            }
            Ok(m) if !m.is_dir() => {
                self.r.absents.push(racine.to_path_buf());
                false
            }
            Ok(_) => {
                self.r.dossiers.push(racine.to_path_buf());
                true
            }
        }
    }

    /// Les extensions d'un éditeur : chaque dossier de `racine` (un seul niveau), lu par son manifeste. Un lien n'est
    /// jamais suivi (une extension liée n'est pas lue : elle est nommée) ; un dossier sans manifeste lisible est rendu
    /// comme non lu ; les dossiers cachés (installations en cours) et les fichiers d'état sont laissés.
    fn extensions_sous(&mut self, racine: &Path) {
        if !self.dossier_attendu(racine) {
            return;
        }
        let lecture = match std::fs::read_dir(racine) {
            Ok(l) => l,
            Err(e) => {
                self.r
                    .non_lus
                    .push((racine.to_path_buf(), NonLu::Systeme(e.to_string())));
                return;
            }
        };
        for entree in lecture {
            if !self.compter() {
                return;
            }
            let Ok(entree) = entree else { continue };
            let Ok(genre) = entree.file_type() else { continue };
            if entree.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            if genre.is_symlink() {
                self.r.non_lus.push((entree.path(), NonLu::Lien));
            } else if genre.is_dir() {
                let manifeste = entree.path().join("package.json");
                let avant = self.r.fichiers.len().saturating_add(self.r.non_lus.len());
                self.lire_fichier(manifeste.clone(), Sorte::Manifeste);
                // Effacé entre la liste et l'ouverture, ou jamais là : une extension que Vanguard n'a pas lue.
                if self.r.fichiers.len().saturating_add(self.r.non_lus.len()) == avant {
                    self.r.non_lus.push((manifeste, NonLu::Illisible));
                }
            }
        }
    }

    /// Le registre de Cargo : les noms de `cache/<index>/*.crate` et de `src/<index>/<paquet>`, rien d'autre.
    fn registre(&mut self, registre: &Path) {
        let dossier_sur = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
        if !dossier_sur(registre) {
            return;
        }
        let mut lu = Lu::default();
        let mut vu = false;
        for sous in ["cache", "src"] {
            let sous = registre.join(sous);
            if !dossier_sur(&sous) {
                continue;
            }
            let Ok(index) = std::fs::read_dir(&sous) else {
                self.r.non_lus.push((sous, NonLu::Systeme(String::new())));
                continue;
            };
            for i in index.flatten() {
                if !i.file_type().is_ok_and(|g| g.is_dir()) {
                    continue;
                }
                let Ok(paquets) = std::fs::read_dir(i.path()) else {
                    self.r.non_lus.push((i.path(), NonLu::Systeme(String::new())));
                    continue;
                };
                vu = true;
                for p in paquets {
                    if !self.compter() {
                        break;
                    }
                    let Ok(p) = p else { continue };
                    if p.file_type().is_ok_and(|g| g.is_symlink()) {
                        continue;
                    }
                    match verrous::du_registre_cargo(&p.file_name().to_string_lossy()) {
                        Some(paquet) if lu.paquets.len() < verrous::PAQUETS_MAX => lu.paquets.push(paquet),
                        Some(_) => {
                            self.r.coupee.get_or_insert(Coupure::Fichiers);
                            break;
                        }
                        // Les fichiers d'état de Cargo (`.cache`, `.package-cache`) ne sont pas des paquets.
                        None => {}
                    }
                }
            }
        }
        if vu {
            lu.paquets.sort();
            lu.paquets.dedup();
            self.r.fichiers.push((registre.to_path_buf(), lu));
        }
    }
}

/// Cherche sous `dossiers` (et `relatifs`, refusés), puis dans le `registre` de Cargo.
pub(crate) fn chercher(dossiers: &[PathBuf], relatifs: &[PathBuf], registre: Option<&Path>) -> Recherche {
    chercher_avant(dossiers, relatifs, registre, Instant::now().checked_add(DUREE_MAX))
}

/// Les extensions des éditeurs de code (`EDITEURS`) installées sous `maison`. Un éditeur absent n'est pas une
/// réserve : il est rendu dans `absents`.
pub(crate) fn extensions_des_editeurs(maison: &Path) -> Recherche {
    extensions_avant(maison, Instant::now().checked_add(DUREE_MAX))
}

/// `extensions_des_editeurs`, arrêtée à `echeance` (`None` : rien n'est lu et la coupure le dit).
pub(crate) fn extensions_avant(maison: &Path, echeance: Option<Instant>) -> Recherche {
    let mut p = Parcours {
        r: Recherche::default(),
        entrees: 0,
        echeance: echeance.unwrap_or_else(Instant::now),
    };
    if echeance.is_none() {
        p.r.coupee = Some(Coupure::Duree);
        return p.r;
    }
    for (_, dossier) in EDITEURS {
        let editeur = maison.join(dossier);
        // `~/.vscode` lié ailleurs (un gestionnaire de fichiers de configuration) : non suivi, nommé.
        if std::fs::symlink_metadata(&editeur).is_ok_and(|m| m.file_type().is_symlink()) {
            p.r.non_lus.push((editeur, NonLu::Lien));
            continue;
        }
        p.extensions_sous(&editeur.join("extensions"));
    }
    p.r
}

/// `chercher`, arrêtée à `echeance` (`None` : la date ne se calcule pas, rien n'est lu et la coupure le dit).
pub(crate) fn chercher_avant(
    dossiers: &[PathBuf],
    relatifs: &[PathBuf],
    registre: Option<&Path>,
    echeance: Option<Instant>,
) -> Recherche {
    let mut p = Parcours {
        r: Recherche::default(),
        entrees: 0,
        echeance: echeance.unwrap_or_else(Instant::now),
    };
    p.r.non_lus.extend(relatifs.iter().map(|d| (d.clone(), NonLu::Relatif)));
    if echeance.is_none() {
        p.r.coupee = Some(Coupure::Duree);
        return p.r;
    }
    for d in dossiers {
        p.chercher_sous(d);
    }
    if let Some(r) = registre {
        p.registre(r);
    }
    p.r
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "essais")]
mod tests {
    use super::*;
    use crate::essais::Jetable;

    const CARGO_LOCK: &str = "[[package]]\nname = \"paquet-invente\"\nversion = \"1.0.0\"\n\
                              source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

    fn ecrire(chemin: &Path, contenu: &str) {
        std::fs::create_dir_all(chemin.parent().unwrap()).unwrap();
        std::fs::write(chemin, contenu).unwrap();
    }

    fn lus(r: &Recherche) -> Vec<PathBuf> {
        r.fichiers.iter().map(|(p, _)| p.clone()).collect()
    }

    #[test]
    fn dossiers_nommes_et_reglables() {
        // Des chemins complets sous chaque système (« /a » n'en est pas un sous Windows, sans lecteur).
        let (maison, projets) = if cfg!(windows) {
            (Path::new(r"C:\maison\inventee"), Path::new(r"D:\projets"))
        } else {
            (Path::new("/maison/inventee"), Path::new("/a/projets"))
        };
        let (d, rel) = dossiers(maison, None).unwrap();
        assert_eq!(d, ["Projects", "src", "code", "dev"].map(|n| maison.join(n)));
        assert_eq!(rel.len(), 0);
        let v = std::env::join_paths([projets, Path::new("relatif")]).unwrap();
        let (d, rel) = dossiers(maison, Some(&v)).unwrap();
        assert_eq!(d, vec![projets.to_path_buf()]);
        assert_eq!(rel, vec![PathBuf::from("relatif")]);
        // Sans dossier personnel ni variable : rien n'est cherché au hasard (jamais le dossier courant).
        assert!(dossiers(Path::new(""), None).is_none());
        assert_eq!(
            registre_cargo(maison, None),
            Some(maison.join(".cargo").join("registry"))
        );
        assert_eq!(registre_cargo(Path::new(""), Some("relatif".as_ref())), None);
    }

    #[test]
    fn verrous_trouves_sans_les_dossiers_sautes() {
        let j = Jetable::nouveau("osv-projets");
        ecrire(&j.join("a/Cargo.lock"), CARGO_LOCK);
        ecrire(&j.join("a/b/requirements-dev.txt"), "paquet-invente==1.0\n");
        ecrire(&j.join("a/package-lock.json"), r#"{"lockfileVersion":3,"packages":{}}"#);
        ecrire(&j.join("a/node_modules/x/Cargo.lock"), CARGO_LOCK);
        ecrire(&j.join("a/.cache/Cargo.lock"), CARGO_LOCK);
        ecrire(&j.join("a/target/Cargo.lock"), CARGO_LOCK);
        ecrire(
            &j.join("a/illisible/Cargo.lock"),
            "[[package]]\nname = \"a\"\nname = \"b\"\n",
        );
        let r = chercher(&[j.to_path_buf(), j.join("absent")], &[PathBuf::from("rel")], None);
        let mut l = lus(&r);
        l.sort();
        assert_eq!(
            l,
            vec![
                j.join("a/Cargo.lock"),
                j.join("a/b/requirements-dev.txt"),
                j.join("a/package-lock.json")
            ]
        );
        assert_eq!(r.dossiers, vec![j.to_path_buf()]);
        assert_eq!(r.absents, vec![j.join("absent")]);
        assert_eq!(
            r.non_lus,
            vec![
                (PathBuf::from("rel"), NonLu::Relatif),
                (j.join("a/illisible/Cargo.lock"), NonLu::Illisible)
            ]
        );
        assert_eq!(r.coupee, None);
    }

    /// Un lien vers /etc (dossier ou fichier) n'est jamais suivi, ni un dossier cherché qui est un lien.
    #[cfg(unix)]
    #[test]
    fn lien_vers_etc_jamais_suivi() {
        let j = Jetable::nouveau("osv-projets-lien");
        std::fs::create_dir_all(j.join("p")).unwrap();
        std::os::unix::fs::symlink("/etc", j.join("p/etc")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", j.join("p/Cargo.lock")).unwrap();
        std::os::unix::fs::symlink("/etc", j.join("racine-lien")).unwrap();
        let r = chercher(&[j.join("p"), j.join("racine-lien")], &[], None);
        assert_eq!(r.fichiers.len(), 0);
        assert_eq!(r.liens, 1);
        assert_eq!(
            r.non_lus,
            vec![
                (j.join("p/Cargo.lock"), NonLu::Lien),
                (j.join("racine-lien"), NonLu::Lien)
            ]
        );
    }

    /// Un `package-lock.json` qui annonce 1 Gio (creux : rien n'est écrit) est refusé sur sa taille, avant toute
    /// lecture.
    #[test]
    fn package_lock_de_1_gio_annonce() {
        let j = Jetable::nouveau("osv-projets-gros");
        std::fs::File::create(j.join("package-lock.json"))
            .unwrap()
            .set_len(1 << 30)
            .unwrap();
        let r = chercher(&[j.to_path_buf()], &[], None);
        assert_eq!(r.fichiers.len(), 0);
        assert_eq!(
            r.non_lus,
            vec![(j.join("package-lock.json"), NonLu::TropGros(PACKAGE_LOCK_MAX))]
        );
    }

    #[test]
    fn profondeur_bornee() {
        let j = Jetable::nouveau("osv-projets-profond");
        let mut d = j.to_path_buf();
        for i in 1..=PROFONDEUR_MAX + 1 {
            d = d.join(format!("n{i}"));
            ecrire(&d.join("Cargo.lock"), CARGO_LOCK);
        }
        let r = chercher(&[j.to_path_buf()], &[], None);
        assert_eq!(r.fichiers.len(), PROFONDEUR_MAX);
        assert_eq!(r.trop_profonds, 1);
    }

    #[test]
    fn echeance_passee_rien_n_est_lu() {
        let j = Jetable::nouveau("osv-projets-echeance");
        ecrire(&j.join("Cargo.lock"), CARGO_LOCK);
        let r = chercher_avant(
            &[j.to_path_buf()],
            &[],
            None,
            Instant::now().checked_sub(Duration::from_secs(1)),
        );
        assert_eq!(r.fichiers.len(), 0);
        assert_eq!(r.coupee, Some(Coupure::Duree));
        let r = chercher_avant(&[j.to_path_buf()], &[], None, None);
        assert_eq!(r.coupee, Some(Coupure::Duree));
    }

    #[test]
    fn registre_de_cargo_par_les_noms() {
        let j = Jetable::nouveau("osv-projets-registre");
        ecrire(&j.join("cache/index.crates.io-0000/paquet-invente-1.0.0.crate"), "");
        ecrire(&j.join("cache/index.crates.io-0000/.package-cache"), "");
        ecrire(&j.join("src/index.crates.io-0000/autre-invente-0.2.0/Cargo.toml"), "");
        let r = chercher(&[], &[], Some(&*j));
        assert_eq!(r.fichiers.len(), 1);
        let noms: Vec<_> = r.fichiers[0].1.paquets.iter().map(|p| p.nom.as_str()).collect();
        assert_eq!(noms, ["autre-invente", "paquet-invente"]);
    }

    const MANIFESTE: &str = r#"{"publisher":"editeur-invente","name":"ext-inventee","version":"1.0.0"}"#;

    #[test]
    fn extensions_lues_par_leur_manifeste() {
        let j = Jetable::nouveau("osv-extensions");
        ecrire(
            &j.join(".vscode/extensions/editeur-invente.ext-inventee-1.0.0/package.json"),
            MANIFESTE,
        );
        ecrire(&j.join(".vscode/extensions/extensions.json"), "[]");
        ecrire(&j.join(".vscode/extensions/.en-cours/package.json"), MANIFESTE);
        std::fs::create_dir_all(j.join(".vscode/extensions/sans-manifeste")).unwrap();
        ecrire(
            &j.join(".vscode-oss/extensions/autre.x-2.0.0/package.json"),
            "pas du json",
        );
        ecrire(&j.join(".cursor/extensions/a.b-1/package.json"), &"x".repeat(2 << 20));
        let r = extensions_des_editeurs(&j);
        assert_eq!(
            lus(&r),
            [j.join(".vscode/extensions/editeur-invente.ext-inventee-1.0.0/package.json")]
        );
        assert_eq!(r.fichiers[0].1.paquets[0].nom, "editeur-invente.ext-inventee");
        let mut non_lus = r.non_lus.clone();
        non_lus.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            non_lus,
            vec![
                (
                    j.join(".cursor/extensions/a.b-1/package.json"),
                    NonLu::TropGros(MANIFESTE_MAX)
                ),
                (
                    j.join(".vscode/extensions/sans-manifeste/package.json"),
                    NonLu::Illisible
                ),
                (
                    j.join(".vscode-oss/extensions/autre.x-2.0.0/package.json"),
                    NonLu::Illisible
                ),
            ]
        );
        assert_eq!(r.dossiers.len(), 3);
        assert_eq!(r.absents.len(), 2);
        // Échéance passée : rien n'est lu, la coupure le dit.
        let r = extensions_avant(&j, Instant::now().checked_sub(Duration::from_secs(1)));
        assert_eq!((r.fichiers.len(), r.coupee), (0, Some(Coupure::Duree)));
        assert_eq!(extensions_avant(&j, None).coupee, Some(Coupure::Duree));
    }

    #[cfg(unix)]
    #[test]
    fn extensions_liees_jamais_suivies() {
        let j = Jetable::nouveau("osv-extensions-liens");
        std::fs::create_dir_all(j.join(".vscode/extensions")).unwrap();
        std::os::unix::fs::symlink("/etc", j.join(".vscode/extensions/e.etc-1.0.0")).unwrap();
        std::fs::create_dir_all(j.join(".vscode/extensions/e.lien-1.0.0")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", j.join(".vscode/extensions/e.lien-1.0.0/package.json")).unwrap();
        std::os::unix::fs::symlink("/etc", j.join(".cursor")).unwrap();
        std::fs::create_dir_all(j.join(".vscode-oss")).unwrap();
        std::os::unix::fs::symlink("/etc", j.join(".vscode-oss/extensions")).unwrap();
        let r = extensions_des_editeurs(&j);
        assert_eq!(r.fichiers.len(), 0);
        let mut non_lus = r.non_lus.clone();
        non_lus.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            non_lus,
            vec![
                (j.join(".cursor"), NonLu::Lien),
                (j.join(".vscode/extensions/e.etc-1.0.0"), NonLu::Lien),
                (j.join(".vscode/extensions/e.lien-1.0.0/package.json"), NonLu::Lien),
                (j.join(".vscode-oss/extensions"), NonLu::Lien),
            ]
        );
    }
}
