//! Les projets de la personne, cherchés pour leurs fichiers de verrouillage (`verrous`), en lecture seule : une liste
//! courte de dossiers nommés (`DOSSIERS`, ou ceux de `VANGUARD_DOSSIERS_DE_PROJETS`), et le registre de Cargo
//! (`~/.cargo/registry`, ou celui de `CARGO_HOME`), dont seuls les noms des paquets sont lus. À part, les extensions
//! des éditeurs de code (`EDITEURS`), chacune lue dans son manifeste (`package.json`).
//!
//! Bornes : aucun lien symbolique suivi ni même regardé à travers (un lien vers /etc ou vers un disque réseau mort ne
//! sort pas du dossier et ne bloque pas : seul son texte est lu, `std::fs::read_link`), une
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
/// Paquets gardés en tout, tous fichiers ensemble (environ 100 octets chacun en mémoire) : un dépôt cloné de 2 000
/// verrous de 100 000 paquets chacun demanderait plus de 20 Gio et ferait tomber le bilan entier. Un vrai poste en a
/// quelques dizaines de milliers ; au-delà, la recherche s'arrête et le dit.
pub(crate) const PAQUETS_TOTAL_MAX: usize = 500_000;
/// Renvois de `requirements.txt` suivis à la suite (`-r` d'un fichier lu par un `-r`…) : pip n'en limite pas, un
/// projet en enchaîne deux ou trois.
const RENVOIS_PROFONDEUR_MAX: usize = 8;
/// Les index du registre de Cargo qui sont crates.io (HTTP, puis Git) : un autre index est un registre privé, dont
/// les paquets ne sont pas ceux de crates.io qui auraient le même nom.
/// L'index Git porte l'empreinte de son adresse : `1ecc6299db9ec823` avant Cargo 1.85, `25cdd57fae9f0462` depuis (vu
/// sous Cargo 1.100 avec `CARGO_REGISTRIES_CRATES_IO_PROTOCOL=git`, sans réseau).
const INDEX_CRATES_IO: [&str; 3] = [
    "index.crates.io-",
    "github.com-1ecc6299db9ec823",
    "github.com-25cdd57fae9f0462",
];
const DUREE_MAX: Duration = Duration::from_mins(1);
/// Les plus gros `package-lock.json` connus font quelques dizaines de Mo. Lu entier en `serde_json::Value` (32 octets
/// par valeur, plus ses textes et ses tables), un fichier forgé fait de petites valeurs coûte bien plus que sa taille
/// au pic. Mesuré (serde_json 1.0.154 sans `preserve_order`, comme le programme publié, cible musl, 32 Mio, pic du
/// processus) : des tableaux d'un seul élément (`[[0],[0],…]`), 1,44 Gio ; des objets à une clé (`[{"":0},…]`,
/// chacun une feuille de BTreeMap), 3,23 Gio ; les mêmes imbriqués sur 120 niveaux, 4,30 Gio. Cette borne seule ne
/// borne donc pas la mémoire : le nombre d'objets et de tableaux l'est aussi, avant l'analyse (`verrous::OUVRANTS_MAX`,
/// 1,7 million ; 1,49 Gio au pire mesuré, ces objets puis des « 0, » jusqu'à 32 Mio). `Value` est gardé plutôt qu'une
/// structure typée : le lecteur suit trois formes de verrou (v1 à v3) et leurs clés inconnues.
const PACKAGE_LOCK_MAX: u64 = 32 << 20;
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
/// Les fichiers de verrouillage d'un format que Vanguard ne lit pas : comptés (sous la même borne de fichiers que les
/// autres, liens compris), jamais ouverts. Le jugement en fait une réserve : un projet yarn ou pnpm n'est jamais dit
/// sain. raccourci : leurs paquets ne sont pas jugés ; à lire quand un lecteur fermé de chacun existe (yarn et pnpm
/// d'abord). Liste non complète : tout autre verrou (`pylock.<nom>.toml`, `pixi.lock`…) n'est ni lu ni compté.
pub(crate) const FORMATS_NON_LUS: [&str; 11] = [
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "pdm.lock",
    "deno.lock",
    "pylock.toml",
    "conda-lock.yml",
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

/// La sorte d'un fichier de verrouillage, à son nom, sans casse (sous Windows et macOS, « cargo.lock » est
/// « Cargo.lock » ; ailleurs, lire de plus ne fait jamais rien taire).
fn sorte(nom: &str) -> Option<Sorte> {
    let egal = |n: &str| nom.eq_ignore_ascii_case(n);
    if egal("Cargo.lock") {
        Some(Sorte::CargoLock)
    } else if egal("package-lock.json") || egal("npm-shrinkwrap.json") {
        Some(Sorte::PackageLock)
    } else if nom
        .get(.."requirements".len())
        .is_some_and(|d| d.eq_ignore_ascii_case("requirements"))
        && Path::new(nom)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("txt"))
    {
        Some(Sorte::Requirements)
    } else {
        None
    }
}

/// Le format non lu (`FORMATS_NON_LUS`) que `nom` porte, sans casse comme `sorte`.
fn format_non_lu(nom: &str) -> Option<&'static str> {
    FORMATS_NON_LUS.into_iter().find(|f| nom.eq_ignore_ascii_case(f))
}

/// `chemin` a le nom d'un fichier de verrouillage (le jugement filtre ses réserves avec : un dossier non lu, lui, est
/// toujours dit).
pub(crate) fn est_verrou(chemin: &Path) -> bool {
    chemin
        .file_name()
        .is_some_and(|n| sorte(&n.to_string_lossy()).is_some())
}

/// `chemin` est un `Cargo.lock` (sans casse, comme `sorte`).
pub(crate) fn est_cargo_lock(chemin: &Path) -> bool {
    chemin
        .file_name()
        .is_some_and(|n| sorte(&n.to_string_lossy()) == Some(Sorte::CargoLock))
}

/// Pourquoi un chemin n'a pas été lu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NonLu {
    /// Un lien symbolique là où on attendait un dossier cherché ou un fichier de verrouillage : jamais suivi.
    Lien,
    /// Pas un simple fichier à l'ouverture (lien, tube nommé, périphérique, dossier) : ni suivi, ni lu.
    Special,
    /// Annonce plus que la borne de sa sorte (octets), ou en donne plus à la lecture.
    TropGros(u64),
    /// Ouvert, mais ce n'est pas un fichier de verrouillage de sa sorte.
    Illisible,
    /// Un `package-lock.json` de plus de `verrous::OUVRANTS_MAX` objets et tableaux : refusé avant l'analyse.
    TropDObjets,
    /// Le système a refusé (droits, disque) : ce qu'il en dit.
    Systeme(String),
    /// Un dossier nommé par `VARIABLE` qui n'est pas un chemin complet.
    Relatif,
    /// Un renvoi (`-r`, `-c`) de ce `requirements.txt` qui n'a pas été suivi (hors du projet, adresse, lien, absent,
    /// trop de renvois à la suite) : tel qu'écrit.
    Renvoi(String),
}

/// Ce qu'a donné la recherche.
#[derive(Debug, Default)]
pub(crate) struct Recherche {
    /// Les dossiers cherchés qui existent.
    pub dossiers: Vec<PathBuf>,
    /// Les dossiers cherchés qui n'existent pas ou ne sont pas des dossiers : rien à juger là, sauf s'ils sont
    /// `nommes` (le jugement en fait alors une réserve).
    pub absents: Vec<PathBuf>,
    /// Les dossiers viennent de `VARIABLE` : la personne les a nommés, un absent est une réserve (faute de frappe,
    /// disque non monté), jamais un dossier vide.
    pub nommes: bool,
    /// `CARGO_HOME` posé, mais relatif, absent ou pas un dossier (`cargo_home_manquant`) : le registre de Cargo de la
    /// personne n'est pas lu, une réserve.
    pub cargo_home_manquant: Option<PathBuf>,
    /// Chaque fichier lu (ou le registre de Cargo), et ce qu'il a donné.
    pub fichiers: Vec<(PathBuf, Lu)>,
    /// Dernière source lue en partie et nombre de paquets laissés hors du plafond global.
    pub partiel: Option<(PathBuf, usize)>,
    pub non_lus: Vec<(PathBuf, NonLu)>,
    /// Dossiers laissés parce qu'ils sont plus profonds que `PROFONDEUR_MAX`.
    pub trop_profonds: usize,
    /// Liens symboliques rencontrés en route, non suivis, dont la cible n'est pas sous un dossier parcouru (ou est
    /// douteuse) : nommés (les premiers) et comptés, une réserve. Sans regarder la cible (un stat traverserait un
    /// partage réseau mort), un lien vers un simple fichier est compté aussi ; un lien au nom d'un verrou va dans
    /// `non_lus`.
    pub liens: usize,
    pub liens_nommes: Vec<PathBuf>,
    /// Liens dont la cible, lue sans la suivre, est sous un dossier déjà parcouru (sans « .. », ni dossier caché ou
    /// sauté en route) : elle y est jugée de toute façon ; dits en note, nommés (les premiers) et comptés.
    pub liens_internes: usize,
    pub liens_internes_nommes: Vec<PathBuf>,
    /// Index du registre de Cargo qui ne sont pas crates.io (registres privés) : leurs paquets ne sont pas jugés.
    pub autres_registres: usize,
    /// Fichiers de verrouillage d'un format non lu (`FORMATS_NON_LUS`), comptés sans être ouverts, et les formats vus.
    pub formats_non_lus: usize,
    pub formats_vus: std::collections::BTreeSet<&'static str>,
    /// Une borne atteinte (entrées, fichiers, paquets, durée) : la recherche s'est arrêtée là.
    pub coupee: Option<Coupure>,
}

/// Liens nommés au plus (les suivants sont comptés).
const LIENS_NOMMES_MAX: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coupure {
    Entrees,
    Fichiers,
    /// `PAQUETS_TOTAL_MAX`, ou `verrous::PAQUETS_MAX` dans le registre de Cargo : la borne atteinte.
    Paquets(usize),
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

/// `CARGO_HOME` posé (non vide) mais relatif, absent ou pas un dossier (un lien vers un dossier en est un) : son
/// chemin. Non posé : `None`, le `~/.cargo` par défaut absent n'est rien à dire.
pub(crate) fn cargo_home_manquant(cargo_home: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let c = PathBuf::from(cargo_home.filter(|c| !c.is_empty())?);
    (!c.is_absolute() || !std::fs::metadata(&c).is_ok_and(|m| m.is_dir())).then_some(c)
}

/// Lit au plus `max` octets de `f` : un de plus est un refus (`FileTooLarge`), comme `socle::lire_simple`. La taille
/// annoncée a déjà été jugée à l'ouverture ; un fichier qui grossit entre-temps n'est pas jugé coupé.
fn lire_au_plus(f: impl std::io::Read, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut octets = Vec::new();
    f.take(max.saturating_add(1)).read_to_end(&mut octets)?;
    if u64::try_from(octets.len()).unwrap_or(u64::MAX) > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            crate::trf!("plus de {max} octets", "over {max} bytes"),
        ));
    }
    Ok(octets)
}

/// Ce que dit un refus de lecture d'un fichier de verrouillage de borne `max` ; `None` : il n'existe plus (effacé
/// entre la liste du dossier et l'ouverture), rien à juger.
fn non_lu_de(e: &std::io::Error, max: u64) -> Option<NonLu> {
    match e.kind() {
        std::io::ErrorKind::NotFound => None,
        std::io::ErrorKind::FileTooLarge => Some(NonLu::TropGros(max)),
        // `ouvrir_ordinaire` : pas un simple fichier (lien, tube nommé, périphérique, dossier).
        std::io::ErrorKind::InvalidData => Some(NonLu::Special),
        _ => Some(NonLu::Systeme(e.to_string())),
    }
}

struct Parcours {
    r: Recherche,
    entrees: usize,
    paquets: usize,
    echeance: Instant,
    /// Le dossier cherché en cours : un renvoi n'en sort pas.
    racine: PathBuf,
    /// Les `requirements.txt` déjà lus (par la recherche ou par un renvoi) : jamais deux fois, jamais en boucle.
    deja: std::collections::HashSet<PathBuf>,
}

impl Parcours {
    fn nouveau(echeance: Option<Instant>) -> Parcours {
        Parcours {
            r: Recherche::default(),
            entrees: 0,
            paquets: 0,
            echeance: echeance.unwrap_or_else(Instant::now),
            racine: PathBuf::new(),
            deja: std::collections::HashSet::new(),
        }
    }

    /// Un dossier vide ne passe jamais par le compteur d'entrées.
    /// raccourci : une ouverture déjà lancée peut dépasser le délai, à isoler si elle bloque.
    fn interrompu(&mut self) -> bool {
        if Instant::now() >= self.echeance {
            self.r.coupee.get_or_insert(Coupure::Duree);
        }
        self.r.coupee.is_some()
    }

    /// Le registre dédoublonné et les fichiers se partagent le même plafond.
    fn garder(&mut self, chemin: PathBuf, mut lu: Lu) {
        let solde = PAQUETS_TOTAL_MAX.saturating_sub(self.paquets);
        if lu.paquets.len() > solde {
            self.r.partiel = Some((chemin.clone(), lu.paquets.len().saturating_sub(solde)));
            self.r.coupee.get_or_insert(Coupure::Paquets(PAQUETS_TOTAL_MAX));
            if solde == 0 {
                return;
            }
            lu.paquets.truncate(solde);
        }
        self.paquets = self.paquets.saturating_add(lu.paquets.len());
        self.r.fichiers.push((chemin, lu));
    }

    /// Une entrée de plus : `false` si une borne est atteinte (elle est alors notée).
    fn compter(&mut self) -> bool {
        if self.interrompu() {
            return false;
        }
        self.entrees = self.entrees.saturating_add(1);
        if self.entrees > ENTREES_MAX {
            self.r.coupee = Some(Coupure::Entrees);
        } else if self
            .r
            .fichiers
            .len()
            .saturating_add(self.r.non_lus.len())
            .saturating_add(self.r.formats_non_lus)
            >= FICHIERS_MAX
        {
            self.r.coupee = Some(Coupure::Fichiers);
        }
        self.r.coupee.is_none()
    }

    fn lire_fichier(&mut self, chemin: PathBuf, s: Sorte) {
        self.lire_fichier_a(chemin, s, 0);
    }

    /// `lire_fichier`, à `profondeur` renvois du fichier trouvé par la recherche.
    fn lire_fichier_a(&mut self, chemin: PathBuf, s: Sorte, profondeur: usize) {
        if s == Sorte::Requirements && !self.deja.insert(chemin.clone()) {
            return;
        }
        let (max, lire): (u64, Lecteur) = match s {
            Sorte::CargoLock => (CARGO_LOCK_MAX, verrous::cargo_lock),
            Sorte::PackageLock => (PACKAGE_LOCK_MAX, verrous::package_lock),
            Sorte::Requirements => (REQUIREMENTS_MAX, verrous::requirements),
            Sorte::Manifeste => (MANIFESTE_MAX, verrous::manifeste_vscode),
        };
        // Le refus se dit d'après ce qui a été ouvert, sans suivre de lien : jamais d'après un chemin relu après coup.
        let lu = crate::socle::ouvrir_ordinaire(&chemin, max).and_then(|(f, _)| lire_au_plus(f, max));
        let non_lu = match lu {
            Ok(octets) => match lire(&octets) {
                Some(lu) => {
                    let renvois = lu.renvois.clone();
                    self.garder(chemin.clone(), lu);
                    if self.r.coupee.is_some() {
                        return;
                    }
                    self.suivre_renvois(&chemin, &renvois, profondeur);
                    return;
                }
                None if s == Sorte::PackageLock && verrous::trop_d_ouvrants(&octets) => NonLu::TropDObjets,
                None => NonLu::Illisible,
            },
            Err(e) => match non_lu_de(&e, max) {
                Some(n) => n,
                // Effacé entre la liste du dossier et l'ouverture : il n'y a plus rien à juger.
                None => return,
            },
        };
        self.r.non_lus.push((chemin, non_lu));
    }

    /// Les renvois (`-r`, `-c`) du `requirements.txt` `fichier`, lus comme lui ; ceux qui ne peuvent pas l'être sont
    /// rendus non lus, nommés.
    fn suivre_renvois(&mut self, fichier: &Path, renvois: &[String], profondeur: usize) {
        for r in renvois {
            if self.interrompu() {
                return;
            }
            match self.cible_de_renvoi(fichier, r) {
                Some(cible) if profondeur < RENVOIS_PROFONDEUR_MAX && self.compter() => {
                    self.lire_fichier_a(cible, Sorte::Requirements, profondeur.saturating_add(1));
                }
                // Une borne atteinte : la coupure le dit déjà.
                Some(_) if self.r.coupee.is_some() => return,
                _ => self.r.non_lus.push((fichier.to_path_buf(), NonLu::Renvoi(r.clone()))),
            }
        }
    }

    /// Le fichier d'un renvoi écrit `r` dans `fichier` : relatif au dossier de `fichier` (comme pip), sous le dossier
    /// cherché, chaque dossier en route un vrai dossier (aucun lien suivi), et le fichier présent. `None` sinon :
    /// une adresse, un chemin complet, une sortie du dossier cherché, un lien, un fichier absent.
    fn cible_de_renvoi(&self, fichier: &Path, r: &str) -> Option<PathBuf> {
        use std::path::Component;
        // Une adresse pour pip (`SCHEME_RE` : `http:`, `https:` ou `file:` en tête, sans tenir compte de la casse), même
        // sans « // » : `-r file:depots.txt` est lu par pip depuis son dossier courant, jamais un fichier nommé ainsi.
        let adresse = ["http:", "https:", "file:"]
            .iter()
            .any(|s| r.get(..s.len()).is_some_and(|d| d.eq_ignore_ascii_case(s)));
        if adresse || r.contains("://") || Path::new(r).is_absolute() || Path::new(r).has_root() {
            return None;
        }
        let mut cible = fichier.parent()?.to_path_buf();
        for c in Path::new(r).components() {
            match c {
                Component::Normal(n) => cible.push(n),
                Component::ParentDir if cible != self.racine => {
                    cible.pop();
                }
                Component::CurDir => {}
                _ => return None,
            }
        }
        let sous = cible.strip_prefix(&self.racine).ok()?;
        // Chaque dossier entre le dossier cherché et le fichier : un vrai dossier, jamais un lien.
        let mut d = self.racine.clone();
        let mut parties = sous.components().peekable();
        while let Some(c) = parties.next() {
            d.push(c);
            let m = std::fs::symlink_metadata(&d).ok()?;
            let attendu = if parties.peek().is_some() {
                m.is_dir()
            } else {
                m.is_file()
            };
            if m.file_type().is_symlink() || !attendu {
                return None;
            }
        }
        Some(cible)
    }

    /// Un dossier cherché, en largeur, sans jamais suivre de lien.
    fn chercher_sous(&mut self, racine: &Path) {
        if !self.dossier_attendu(racine) {
            return;
        }
        racine.clone_into(&mut self.racine);
        let mut a_voir = std::collections::VecDeque::from([(racine.to_path_buf(), 0usize)]);
        while let Some((dossier, profondeur)) = a_voir.pop_front() {
            if self.interrompu() {
                return;
            }
            let lecture = match std::fs::read_dir(&dossier) {
                Ok(l) => l,
                Err(e) => {
                    self.r.non_lus.push((dossier, NonLu::Systeme(e.to_string())));
                    continue;
                }
            };
            // Une entrée illisible (ou son genre) : le dossier est dit non lu en entier, une seule fois.
            let mut entree_illisible = false;
            for entree in lecture {
                if !self.compter() {
                    return;
                }
                // Le genre de l'entrée elle-même (lstat) : un lien n'est jamais pris pour ce qu'il désigne.
                let (entree, genre) = match entree.and_then(|e| e.file_type().map(|g| (e, g))) {
                    Ok(eg) => eg,
                    Err(e) => {
                        if !std::mem::replace(&mut entree_illisible, true) {
                            self.r.non_lus.push((dossier.clone(), NonLu::Systeme(e.to_string())));
                        }
                        continue;
                    }
                };
                let nom = entree.file_name();
                let nom = nom.to_string_lossy();
                if genre.is_symlink() {
                    if sorte(&nom).is_some() {
                        self.r.non_lus.push((entree.path(), NonLu::Lien));
                    } else if let Some(f) = format_non_lu(&nom) {
                        // Un verrou d'un format non lu, même en lien : compté (sa cible, d'un autre nom, ne l'est pas).
                        self.r.formats_non_lus = self.r.formats_non_lus.saturating_add(1);
                        self.r.formats_vus.insert(f);
                    } else if !nom.starts_with('.') && !SAUTES.contains(&nom.as_ref()) {
                        // Jamais de stat de la cible (un partage réseau mort bloquerait) : seul le texte du lien.
                        self.noter_lien(&dossier, &entree.path());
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
                } else if genre.is_file()
                    && let Some(f) = format_non_lu(&nom)
                {
                    self.r.formats_non_lus = self.r.formats_non_lus.saturating_add(1);
                    self.r.formats_vus.insert(f);
                }
            }
        }
    }

    /// Un lien non caché rencontré en route (ni un verrou, ni sauté) : sa cible, lue sans la suivre ni la regarder,
    /// résolue par le texte. Sous un dossier déjà parcouru (ou celui-ci), sans « .. » et sans dossier caché ou sauté en
    /// route, elle y est jugée de toute façon : une note. Toute autre, ou douteuse (illisible, « .. ») : une réserve.
    fn noter_lien(&mut self, dossier: &Path, lien: &Path) {
        use std::path::Component;
        let interne = std::fs::read_link(lien).ok().and_then(|cible| {
            let cible = if cible.is_absolute() {
                cible
            } else {
                dossier.join(cible)
            };
            let mut propre = PathBuf::new();
            for c in cible.components() {
                match c {
                    Component::RootDir | Component::Prefix(_) | Component::Normal(_) => propre.push(c),
                    Component::CurDir => {}
                    Component::ParentDir => return None,
                }
            }
            let sous = std::iter::once(&self.racine)
                .chain(self.r.dossiers.iter())
                .find_map(|d| propre.strip_prefix(d).ok())?;
            let parties: Vec<String> = sous
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            (parties.len() <= PROFONDEUR_MAX
                && parties
                    .iter()
                    .all(|p| !p.starts_with('.') && !SAUTES.contains(&p.as_str())))
            .then_some(())
        });
        let (compte, nommes) = if interne.is_some() {
            (&mut self.r.liens_internes, &mut self.r.liens_internes_nommes)
        } else {
            (&mut self.r.liens, &mut self.r.liens_nommes)
        };
        *compte = compte.saturating_add(1);
        if nommes.len() < LIENS_NOMMES_MAX {
            nommes.push(lien.to_path_buf());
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
        let mut entree_illisible = false;
        for entree in lecture {
            if !self.compter() {
                return;
            }
            let (entree, genre) = match entree.and_then(|e| e.file_type().map(|g| (e, g))) {
                Ok(eg) => eg,
                Err(e) => {
                    if !std::mem::replace(&mut entree_illisible, true) {
                        self.r
                            .non_lus
                            .push((racine.to_path_buf(), NonLu::Systeme(e.to_string())));
                    }
                    continue;
                }
            };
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

    /// Un dossier du registre de Cargo : `true` s'il est à lire ; absent (pas de registre, ou pas encore de
    /// `cache`), rien n'est dit ; un lien ou un refus du système est rendu non lu, comme pour un dossier cherché.
    fn dossier_du_registre(&mut self, d: &Path) -> bool {
        match std::fs::symlink_metadata(d) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                self.r.non_lus.push((d.to_path_buf(), NonLu::Systeme(e.to_string())));
                false
            }
            Ok(m) if m.file_type().is_symlink() => {
                self.r.non_lus.push((d.to_path_buf(), NonLu::Lien));
                false
            }
            Ok(m) => m.is_dir(),
        }
    }

    /// Le registre de Cargo : les noms de `cache/<index>/*.crate` et de `src/<index>/<paquet>`, rien d'autre, pour
    /// les index de crates.io seulement (`INDEX_CRATES_IO`) ; chaque entrée comptée comme celles des dossiers.
    fn registre(&mut self, registre: &Path) {
        if self.interrompu() || !self.dossier_du_registre(registre) {
            return;
        }
        let mut lu = Lu::default();
        let mut vu = false;
        'sous: for sous in ["cache", "src"] {
            if self.interrompu() {
                break;
            }
            let sous = registre.join(sous);
            if !self.dossier_du_registre(&sous) {
                continue;
            }
            let index = match std::fs::read_dir(&sous) {
                Ok(i) => i,
                Err(e) => {
                    self.r.non_lus.push((sous, NonLu::Systeme(e.to_string())));
                    continue;
                }
            };
            for i in index {
                if !self.compter() {
                    break 'sous;
                }
                let i = match i {
                    Ok(i) => i,
                    Err(e) => {
                        self.r.non_lus.push((sous.clone(), NonLu::Systeme(e.to_string())));
                        continue;
                    }
                };
                let nom = i.file_name().to_string_lossy().into_owned();
                // Un genre illisible : un index qu'on n'a pas pu juger, dit (jamais sauté en silence).
                let genre = match i.file_type() {
                    Ok(g) => g,
                    Err(e) => {
                        self.r.non_lus.push((i.path(), NonLu::Systeme(e.to_string())));
                        continue;
                    }
                };
                if nom.starts_with('.') || !(genre.is_dir() || genre.is_symlink()) {
                    continue;
                }
                if !INDEX_CRATES_IO.iter().any(|c| nom.starts_with(c)) {
                    self.r.autres_registres = self.r.autres_registres.saturating_add(1);
                    continue;
                }
                if !self.dossier_du_registre(&i.path()) {
                    continue;
                }
                let paquets = match std::fs::read_dir(i.path()) {
                    Ok(p) => p,
                    Err(e) => {
                        self.r.non_lus.push((i.path(), NonLu::Systeme(e.to_string())));
                        continue;
                    }
                };
                vu = true;
                let mut entree_illisible = false;
                for p in paquets {
                    if !self.compter() {
                        break 'sous;
                    }
                    // Un lien au niveau d'un paquet est jugé par son nom, comme un dossier : rien n'y est lu. Une
                    // entrée illisible : le dossier de l'index est dit non lu, une fois.
                    let p = match p {
                        Ok(p) => p,
                        Err(e) => {
                            if !std::mem::replace(&mut entree_illisible, true) {
                                self.r.non_lus.push((i.path(), NonLu::Systeme(e.to_string())));
                            }
                            continue;
                        }
                    };
                    match verrous::du_registre_cargo(&p.file_name().to_string_lossy()) {
                        Some(paquet) if lu.paquets.len() < verrous::PAQUETS_MAX => lu.paquets.push(paquet),
                        Some(_) => {
                            self.r.coupee.get_or_insert(Coupure::Paquets(verrous::PAQUETS_MAX));
                            break 'sous;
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
            self.garder(registre.to_path_buf(), lu);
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
    let mut p = Parcours::nouveau(echeance);
    if echeance.is_none() {
        p.r.coupee = Some(Coupure::Duree);
        return p.r;
    }
    for (_, dossier) in EDITEURS {
        if p.interrompu() {
            break;
        }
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
    let mut p = Parcours::nouveau(echeance);
    p.r.non_lus.extend(relatifs.iter().map(|d| (d.clone(), NonLu::Relatif)));
    if echeance.is_none() {
        p.r.coupee = Some(Coupure::Duree);
        return p.r;
    }
    for d in dossiers {
        if p.interrompu() {
            return p.r;
        }
        p.chercher_sous(d);
    }
    if let Some(r) = registre {
        p.registre(r);
    }
    p.r
}

#[allow(clippy::arithmetic_side_effects, reason = "essais")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::essais::Jetable;

    const CARGO_LOCK: &str = "[[package]]\nname = \"paquet-invente\"\nversion = \"1.0.0\"\n\
                              source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

    /// Relecture de FM-4 (passe 5) : un lecteur qui donne plus que la borne (un fichier qui grossit après l'ouverture)
    /// est refusé, jamais coupé à la borne puis jugé ; à la borne pile, il est lu.
    #[test]
    fn lire_au_plus_refuse_au_dela() {
        assert_eq!(lire_au_plus(&b"abc"[..], 3).unwrap(), b"abc");
        assert_eq!(
            lire_au_plus(&b"abcd"[..], 3).unwrap_err().kind(),
            std::io::ErrorKind::FileTooLarge
        );
        let e = lire_au_plus(std::io::repeat(b'a'), 16).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::FileTooLarge);
        assert_eq!(non_lu_de(&e, 16), Some(NonLu::TropGros(16)));
    }

    /// Chaque refus de lecture dit ce qu'il est : effacé (rien), pas un simple fichier (lien ou fichier spécial), le
    /// reste tel que le système le dit.
    #[test]
    fn non_lu_de_chaque_refus() {
        use std::io::{Error, ErrorKind};
        assert_eq!(non_lu_de(&Error::from(ErrorKind::NotFound), 1), None);
        assert_eq!(non_lu_de(&Error::from(ErrorKind::InvalidData), 1), Some(NonLu::Special));
        assert!(matches!(
            non_lu_de(&Error::from(ErrorKind::PermissionDenied), 1),
            Some(NonLu::Systeme(_))
        ));
    }

    /// Les verrous d'un format non lu sont comptés (sans casse, à toute profondeur parcourue) et leurs formats nommés,
    /// jamais ouverts ; un fichier voisin d'un autre nom n'est pas compté.
    #[test]
    fn formats_non_lus_comptes() {
        let j = Jetable::nouveau("projets-formats-non-lus");
        ecrire(&j.join("a/yarn.lock"), "pas lu");
        ecrire(&j.join("b/Yarn.lock"), "pas lu");
        ecrire(&j.join("c/d/pnpm-lock.yaml"), "pas lu");
        ecrire(&j.join("e/poetry.lock"), "pas lu");
        ecrire(&j.join("e/yarn.lock.bak"), "pas lu");
        ecrire(&j.join("node_modules/x/yarn.lock"), "sauté");
        let r = chercher(&[j.to_path_buf()], &[], None);
        assert_eq!(r.formats_non_lus, 4);
        assert_eq!(
            r.formats_vus.into_iter().collect::<Vec<_>>(),
            ["pnpm-lock.yaml", "poetry.lock", "yarn.lock"]
        );
        assert!(r.fichiers.is_empty() && r.non_lus.is_empty());
    }

    /// `CARGO_HOME` posé mais relatif, absent ou pas un dossier : nommé ; non posé, vide ou un vrai dossier : rien.
    #[test]
    fn cargo_home_manquant_nomme() {
        use std::ffi::OsStr;
        let j = Jetable::nouveau("projets-cargo-home");
        std::fs::create_dir_all(j.join("cargo")).unwrap();
        std::fs::write(j.join("fichier"), "").unwrap();
        assert_eq!(cargo_home_manquant(None), None);
        assert_eq!(cargo_home_manquant(Some(OsStr::new(""))), None);
        assert_eq!(cargo_home_manquant(Some(j.join("cargo").as_os_str())), None);
        // « . » existe (le dossier courant) : relatif, il est refusé quand même.
        for manquant in [
            PathBuf::from("."),
            PathBuf::from("cargo-relatif"),
            j.join("absent"),
            j.join("fichier"),
        ] {
            assert_eq!(cargo_home_manquant(Some(manquant.as_os_str())), Some(manquant.clone()));
        }
    }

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
        // Sans regarder la cible (jamais de stat à travers un lien), un lien vers un simple fichier est compté aussi ;
        // un lien caché (comme les dossiers cachés, jamais parcouru) non.
        std::os::unix::fs::symlink("/etc/hostname", j.join("p/LISEZMOI")).unwrap();
        std::os::unix::fs::symlink("/etc", j.join("p/.venv")).unwrap();
        let r = chercher(&[j.join("p"), j.join("racine-lien")], &[], None);
        assert_eq!(r.fichiers.len(), 0);
        assert_eq!((r.liens, r.liens_internes), (2, 0));
        let mut nommes = r.liens_nommes.clone();
        nommes.sort();
        assert_eq!(nommes, [j.join("p/LISEZMOI"), j.join("p/etc")]);
        assert_eq!(
            r.non_lus,
            vec![
                (j.join("p/Cargo.lock"), NonLu::Lien),
                (j.join("racine-lien"), NonLu::Lien)
            ]
        );
    }

    /// Relecture de FM-4 (lecteurs-07, -08) : un lien dont la cible, lue par son texte, est sous le dossier parcouru
    /// (relative ou complète) est une note, la cible jugée de toute façon ; une cible au-dehors, douteuse (« .. »),
    /// cachée, sautée ou un dossier mort (jamais regardé : aucun stat ne la traverse) reste une réserve nommée.
    #[cfg(unix)]
    #[test]
    fn liens_internes_en_note() {
        let j = Jetable::nouveau("osv-projets-liens-internes");
        std::fs::create_dir_all(j.join("p/vrai/sous")).unwrap();
        std::fs::write(j.join("p/vrai/sous/Cargo.lock"), b"").unwrap();
        std::os::unix::fs::symlink("vrai/sous", j.join("p/relatif")).unwrap();
        std::os::unix::fs::symlink(j.join("p/vrai"), j.join("p/complet")).unwrap();
        std::os::unix::fs::symlink("../p/vrai", j.join("p/remonte")).unwrap();
        std::os::unix::fs::symlink("node_modules/x", j.join("p/saute")).unwrap();
        std::os::unix::fs::symlink("/nfs-mort-invente/projet", j.join("p/reseau")).unwrap();
        let r = chercher(&[j.join("p")], &[], None);
        let mut internes = r.liens_internes_nommes.clone();
        internes.sort();
        assert_eq!(internes, [j.join("p/complet"), j.join("p/relatif")]);
        let mut autres = r.liens_nommes.clone();
        autres.sort();
        assert_eq!(autres, [j.join("p/remonte"), j.join("p/reseau"), j.join("p/saute")]);
        assert_eq!((r.liens_internes, r.liens), (2, 3));
    }

    /// Relecture de FM-4 (passe 6, lecteurs-07a) : un `package-lock.json` refusé pour trop d'objets et de tableaux est
    /// dit tel quel, pas « forme non reconnue » ; un JSON quelconque reste illisible.
    #[test]
    fn package_lock_trop_d_objets_dit() {
        let j = Jetable::nouveau("osv-projets-trop-d-objets");
        let mut t = String::from("{\"lockfileVersion\":3,\"x\":[");
        t.push_str(&vec!["[]"; verrous::OUVRANTS_MAX].join(","));
        t.push_str("]}");
        ecrire(&j.join("a/package-lock.json"), &t);
        ecrire(&j.join("b/package-lock.json"), "[1]");
        let mut r = chercher(&[j.to_path_buf()], &[], None);
        r.non_lus.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            r.non_lus,
            [
                (j.join("a/package-lock.json"), NonLu::TropDObjets),
                (j.join("b/package-lock.json"), NonLu::Illisible),
            ]
        );
    }

    /// Relecture de FM-4 (passe 6, recherche-02) : un verrou d'un format non lu qui est un lien (vers un voisin du même
    /// projet) est compté comme les autres, jamais une note « cible jugée ».
    #[cfg(unix)]
    #[test]
    fn format_non_lu_en_lien_compte() {
        let j = Jetable::nouveau("osv-projets-yarn-lien");
        ecrire(&j.join("p/verrous/yarn-v1.lock"), "pas lu");
        std::os::unix::fs::symlink("verrous/yarn-v1.lock", j.join("p/yarn.lock")).unwrap();
        let r = chercher(&[j.join("p")], &[], None);
        assert_eq!(r.formats_non_lus, 1);
        assert_eq!(r.formats_vus.into_iter().collect::<Vec<_>>(), ["yarn.lock"]);
        assert_eq!((r.liens_internes, r.liens), (0, 0));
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

    /// Le registre de Cargo : les index de crates.io seulement (un registre privé homonyme d'un paquet malveillant
    /// n'en est pas un) ; les autres comptés et dits ; un lien nommé, jamais suivi.
    #[test]
    fn registre_de_cargo_par_les_noms() {
        let j = Jetable::nouveau("osv-projets-registre");
        ecrire(&j.join("cache/index.crates.io-0000/paquet-invente-1.0.0.crate"), "");
        ecrire(&j.join("cache/index.crates.io-0000/.package-cache"), "");
        ecrire(&j.join("src/index.crates.io-0000/autre-invente-0.2.0/Cargo.toml"), "");
        ecrire(
            &j.join("cache/prive.example.invalid-1111/piege-invente-1.0.0.crate"),
            "",
        );
        let r = chercher(&[], &[], Some(&*j));
        assert_eq!(r.fichiers.len(), 1);
        let noms: Vec<_> = r.fichiers[0].1.paquets.iter().map(|p| p.nom.as_str()).collect();
        assert_eq!(noms, ["autre-invente", "paquet-invente"]);
        assert_eq!((r.autres_registres, r.non_lus.len()), (1, 0));
    }

    #[cfg(unix)]
    #[test]
    fn registre_de_cargo_lie_nomme() {
        let j = Jetable::nouveau("osv-projets-registre-lie");
        ecrire(&j.join("ailleurs/index.crates.io-0000/paquet-invente-1.0.0.crate"), "");
        std::fs::create_dir_all(j.join("registre")).unwrap();
        std::os::unix::fs::symlink(j.join("ailleurs"), j.join("registre/cache")).unwrap();
        let r = chercher(&[], &[], Some(&j.join("registre")));
        assert_eq!(r.fichiers.len(), 0);
        assert_eq!(r.non_lus, [(j.join("registre/cache"), NonLu::Lien)]);
    }

    /// Les noms des fichiers de verrouillage, sans casse.
    #[test]
    fn noms_sans_casse() {
        let j = Jetable::nouveau("osv-projets-casse");
        ecrire(&j.join("a/cargo.lock"), CARGO_LOCK);
        ecrire(&j.join("b/Requirements-Dev.TXT"), "paquet-invente==1.0\n");
        ecrire(&j.join("c/Package-Lock.json"), r#"{"lockfileVersion":3,"packages":{}}"#);
        let r = chercher(&[j.to_path_buf()], &[], None);
        assert_eq!(r.fichiers.len(), 3, "{:?}", lus(&r));
        assert!(est_cargo_lock(&j.join("a/cargo.lock")) && !est_cargo_lock(&j.join("b/Requirements-Dev.TXT")));
    }

    /// Les renvois `-r` et `-c` d'un `requirements.txt` sont suivis, relatifs à lui, sous le dossier cherché, une fois
    /// chacun (une boucle s'arrête) ; ceux qui sortent du dossier, qui n'existent pas ou qui passent par un lien sont
    /// nommés, jamais sautés en silence.
    #[test]
    fn renvois_de_requirements() {
        let j = Jetable::nouveau("osv-projets-renvois");
        let racine = j.join("projets");
        ecrire(
            &racine.join("app/requirements.txt"),
            "-r requirements/base.txt\n--constraint=contraintes.txt\n-r ../../dehors.txt\n-r absent.txt\n\
             -r https://example.invalid/r.txt\n",
        );
        ecrire(
            &racine.join("app/requirements/base.txt"),
            "base-inventee==1.0\n-r ../boucle.txt\n",
        );
        ecrire(
            &racine.join("app/boucle.txt"),
            "boucle-inventee==2.0\n-r requirements/base.txt\n",
        );
        ecrire(&racine.join("app/contraintes.txt"), "contrainte-inventee==3.0\n");
        ecrire(&j.join("dehors.txt"), "dehors-invente==1.0\n");
        let r = chercher(std::slice::from_ref(&racine), &[], None);
        let mut noms: Vec<String> = r
            .fichiers
            .iter()
            .flat_map(|(_, l)| l.paquets.iter().map(|p| p.nom.clone()))
            .collect();
        noms.sort();
        assert_eq!(noms, ["base-inventee", "boucle-inventee", "contrainte-inventee"]);
        assert_eq!(r.fichiers.len(), 4);
        let mut renvois: Vec<String> = r
            .non_lus
            .iter()
            .map(|(p, n)| match n {
                NonLu::Renvoi(c) => {
                    assert_eq!(p, &racine.join("app/requirements.txt"));
                    c.clone()
                }
                autre => panic!("{autre:?}"),
            })
            .collect();
        renvois.sort();
        assert_eq!(
            renvois,
            ["../../dehors.txt", "absent.txt", "https://example.invalid/r.txt"]
        );
    }

    /// Relecture de FM-4 (passe 7, lecteurs-02) : un renvoi lu comme pip le lit, jamais vers un fichier leurre posé à
    /// côté. `-r base.txt x` (le mot en trop jeté par optparse) est écarté ; `-r base.txt\x1f` renvoie à base.txt
    /// (`str.strip()` ôte \x1f) ; `-r file:base.txt` est une adresse pour pip : non suivie, nommée.
    #[test]
    fn renvois_leurres_jamais_suivis() {
        let j = Jetable::nouveau("osv-projets-renvois-leurres");
        let racine = j.join("projets");
        ecrire(
            &racine.join("app/requirements.txt"),
            "-r base.txt x\n-r base.txt\x1f\n-r file:base.txt\n-r FILE:base.txt\n",
        );
        ecrire(&racine.join("app/base.txt"), "vrai-invente==1.0\n");
        ecrire(&racine.join("app/base.txt x"), "leurre-invente==1.0\n");
        // Ni « \x1f » ni « : » dans un nom de fichier sous Windows.
        if cfg!(unix) {
            ecrire(&racine.join("app/base.txt\x1f"), "leurre-invente==2.0\n");
            ecrire(&racine.join("app/file:base.txt"), "leurre-invente==3.0\n");
        }
        let r = chercher(std::slice::from_ref(&racine), &[], None);
        let noms: Vec<&str> = r
            .fichiers
            .iter()
            .flat_map(|(_, l)| l.paquets.iter().map(|p| p.nom.as_str()))
            .collect();
        assert_eq!(noms, ["vrai-invente"], "{:?}", lus(&r));
        let ecartees: usize = r.fichiers.iter().map(|(_, l)| l.options_ecartees).sum();
        assert_eq!(ecartees, 1);
        let mut renvois: Vec<&str> = r
            .non_lus
            .iter()
            .filter_map(|(_, n)| match n {
                NonLu::Renvoi(c) => Some(c.as_str()),
                _ => None,
            })
            .collect();
        renvois.sort_unstable();
        assert_eq!(renvois, ["FILE:base.txt", "file:base.txt"]);
    }

    /// Un renvoi par un dossier lié n'est pas suivi : nommé.
    #[cfg(unix)]
    #[test]
    fn renvoi_par_un_lien_nomme() {
        let j = Jetable::nouveau("osv-projets-renvoi-lien");
        let racine = j.join("projets");
        ecrire(&j.join("ailleurs/base.txt"), "piege-invente==1.0\n");
        ecrire(&racine.join("app/requirements.txt"), "-r lie/base.txt\n");
        std::os::unix::fs::symlink(j.join("ailleurs"), racine.join("app/lie")).unwrap();
        let r = chercher(std::slice::from_ref(&racine), &[], None);
        assert!(r.fichiers.iter().all(|(_, l)| l.paquets.is_empty()));
        assert!(r.non_lus.contains(&(
            racine.join("app/requirements.txt"),
            NonLu::Renvoi("lie/base.txt".into())
        )));
    }

    #[test]
    fn solde_des_paquets_fichier_et_registre() {
        let j = Jetable::nouveau("osv-solde-paquets");
        let fichier = j.join("requirements.txt");
        ecrire(&fichier, "alpha==1\nbeta==2\n");
        ecrire(&j.join("cache/index.crates.io-0000/alpha-1.0.0.crate"), "");
        ecrire(&j.join("cache/index.crates.io-0000/beta-1.0.0.crate"), "");
        for registre in [true, false] {
            for solde in [1, 2, 0] {
                let mut p = Parcours::nouveau(Instant::now().checked_add(DUREE_MAX));
                p.paquets = PAQUETS_TOTAL_MAX - solde;
                if registre {
                    p.registre(&j);
                } else {
                    p.lire_fichier(fichier.clone(), Sorte::Requirements);
                }
                assert_eq!(p.paquets, PAQUETS_TOTAL_MAX);
                let source = if registre { j.to_path_buf() } else { fichier.clone() };
                assert_eq!(p.r.partiel, (solde < 2).then_some((source, 2 - solde)));
                let retenus: Vec<_> = p.r.fichiers.iter().flat_map(|(_, l)| &l.paquets).collect();
                assert_eq!(retenus.len(), solde);
                if solde > 0 {
                    assert_eq!(retenus[0].nom, "alpha");
                }
                assert_eq!(p.r.coupee, (solde < 2).then_some(Coupure::Paquets(PAQUETS_TOTAL_MAX)));
            }
        }
    }

    #[test]
    fn delai_avant_un_dossier_vide() {
        let j = Jetable::nouveau("osv-delai-vide");
        let passe = Instant::now().checked_sub(Duration::from_secs(1));
        let r = chercher_avant(&[j.to_path_buf()], &[], None, passe);
        assert_eq!(r.coupee, Some(Coupure::Duree));
        assert_eq!(r.dossiers, Vec::<PathBuf>::new());
        assert_eq!(chercher_avant(&[], &[], Some(&j), passe).coupee, Some(Coupure::Duree));
        assert_eq!(
            chercher_avant(&[], &[], Some(&j.join("absent")), passe).coupee,
            Some(Coupure::Duree)
        );
        assert_eq!(extensions_avant(&j, passe).coupee, Some(Coupure::Duree));
    }

    /// Les paquets gardés en tout sont bornés : un dépôt aux verrous démesurés arrête la recherche, et c'est dit.
    #[test]
    fn paquets_bornes_en_tout() {
        let j = Jetable::nouveau("osv-projets-paquets");
        let fichier: String = (0..verrous::PAQUETS_MAX - 1).fold(String::new(), |mut t, i| {
            use std::fmt::Write as _;
            let _ = writeln!(t, "p{i}==1");
            t
        });
        let n = PAQUETS_TOTAL_MAX / (verrous::PAQUETS_MAX - 1) + 2;
        for i in 0..n {
            ecrire(&j.join(format!("d{i}/requirements.txt")), &fichier);
        }
        let r = chercher(&[j.to_path_buf()], &[], None);
        assert_eq!(r.coupee, Some(Coupure::Paquets(PAQUETS_TOTAL_MAX)));
        assert!(r.fichiers.len() < n);
        assert_eq!(
            r.fichiers.iter().map(|(_, lu)| lu.paquets.len()).sum::<usize>(),
            PAQUETS_TOTAL_MAX
        );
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
                // Ouvert sans suivre de lien : refusé à l'ouverture, « lien ou fichier spécial ».
                (j.join(".vscode/extensions/e.lien-1.0.0/package.json"), NonLu::Special),
                (j.join(".vscode-oss/extensions"), NonLu::Lien),
            ]
        );
    }
}
