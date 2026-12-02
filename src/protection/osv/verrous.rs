//! Les paquets d'un projet, lus dans ses fichiers de verrouillage (`Cargo.lock`, `package-lock.json` v1 à v3,
//! `requirements*.txt`), dans les noms du registre de Cargo (`~/.cargo/registry`) et dans le manifeste
//! (`package.json`) de chaque extension d'un éditeur de code (VS Code, VSCodium, Cursor) : écrits par n'importe qui (un
//! dépôt cloné, une archive dépaquetée), donc lus comme hostiles. Rien n'est exécuté, rien n'est résolu : seuls les
//! noms et les versions écrits sont gardés. Module pur, sans `crate::` (le banc de fuzzing l'inclut tel quel,
//! fuzz/fuzz_targets/osv_cargo_lock.rs, osv_package_lock.rs, osv_requirements.rs, osv_manifeste.rs).
//!
//! Ne sont gardés que les paquets tirés du registre de leur écosystème (crates.io, le registre de npm, PyPI) : un
//! membre du projet, un chemin local, un dépôt Git ou une adresse ne portent pas le paquet du registre qui aurait le
//! même nom. Un paquet du registre dont le nom ou la version n'a pas la forme permise est compté comme écarté, jamais
//! comme un paquet sain.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![forbid(unsafe_code)]

use serde_json::Value;

/// Au-delà, le fichier n'est pas lu (un projet en tire quelques milliers au plus).
pub(crate) const PAQUETS_MAX: usize = 100_000;
/// Au-delà, le fichier n'est pas lu.
const LIGNES_MAX: usize = 2_000_000;
/// Un nom de paquet : 214 au plus chez npm (portée comprise), 64 chez crates.io.
const NOM_MAX: usize = 214;
const VERSION_MAX: usize = 128;

/// Les écosystèmes jugés par le nom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Ecosysteme {
    Crates,
    Npm,
    PyPI,
    /// Les extensions de VS Code et de ses dérivés, nommées `éditeur.extension` (celles d'Open VSX comprises :
    /// OSV range sous ce nom les extensions malveillantes des deux places de marché).
    VSCode,
}

impl Ecosysteme {
    /// Son nom dans OSV (champ `ecosystem` des fiches).
    pub(crate) fn nom_osv(self) -> &'static str {
        match self {
            Ecosysteme::Crates => "crates.io",
            Ecosysteme::Npm => "npm",
            Ecosysteme::PyPI => "PyPI",
            Ecosysteme::VSCode => "VSCode",
        }
    }
}

/// Un paquet lu : `version` absente quand le fichier ne la fixe pas (un `requirements.txt` sans `==`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Paquet {
    pub ecosysteme: Ecosysteme,
    pub nom: String,
    pub version: Option<String>,
}

/// Au-delà, les renvois d'un `requirements.txt` sont comptés écartés (un projet en a deux ou trois).
pub(crate) const RENVOIS_MAX: usize = 64;

/// Ce qu'un fichier a donné.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Lu {
    pub paquets: Vec<Paquet>,
    /// Paquets du registre dont le nom ou la version n'a pas la forme permise.
    pub ecartes: usize,
    /// Paquets qui ne viennent pas du registre de leur écosystème (Cargo : une autre source que crates.io ; npm : un
    /// dossier, un lien, un dépôt Git, une adresse sans la forme d'une archive de registre ; pip : une adresse, un
    /// chemin, `nom @ adresse`, `-e`) : non jugés (un paquet du registre au même nom n'est pas le leur), comptés et dits.
    pub hors_registre: usize,
    /// npm : paquets tirés d'un autre hôte que le registre (ou en clair), à la forme d'une archive de registre : jugés
    /// sous leur nom, mais leur contenu vient d'un hôte que rien ne vérifie (un miroir d'entreprise, ou pas) : dits.
    pub miroirs: usize,
    /// pip : un autre index nommé (`--index-url`, `--extra-index-url`, `--find-links`) : les noms sont jugés comme
    /// ceux de PyPI, alors qu'ils peuvent venir d'ailleurs ; dit.
    pub autre_index: bool,
    /// npm : paquets dont l'archive (`resolved`) ne porte pas le nom ou la version de leur entrée : jugés sous les deux,
    /// et dits (un verrou retouché peut installer une autre archive que celle qu'il nomme).
    pub discordants: usize,
    /// PyPI : les fichiers nommés par `-r` et `-c`, tels qu'écrits (suivis par `projets`, sous le même projet).
    pub renvois: Vec<String>,
}

impl Lu {
    fn poser(&mut self, p: Option<Paquet>) -> Option<()> {
        match p {
            Some(p) => {
                if self.paquets.len() >= PAQUETS_MAX {
                    return None;
                }
                self.paquets.push(p);
            }
            None => self.ecartes = self.ecartes.saturating_add(1),
        }
        Some(())
    }

    /// Triés, sans doublon.
    fn fini(mut self) -> Lu {
        self.paquets.sort();
        self.paquets.dedup();
        self
    }
}

/// Le nom sous lequel OSV et le registre le reconnaissent : PyPI ignore la casse et confond « - », « _ » et « . »
/// (PEP 503) ; crates.io ignore la casse et confond « - » et « _ » ; npm compare les noms tels quels ; VS Code
/// ignore la casse des identifiants d'extension.
pub(crate) fn nom_normalise(eco: Ecosysteme, nom: &str) -> String {
    match eco {
        Ecosysteme::Npm => nom.to_string(),
        Ecosysteme::VSCode => nom.to_ascii_lowercase(),
        Ecosysteme::Crates => nom.to_ascii_lowercase().replace('_', "-"),
        Ecosysteme::PyPI => {
            let mut s = String::with_capacity(nom.len());
            let mut sep = false;
            for c in nom.chars() {
                if matches!(c, '-' | '_' | '.') {
                    sep = true;
                } else {
                    if sep && !s.is_empty() {
                        s.push('-');
                    }
                    sep = false;
                    s.push(c.to_ascii_lowercase());
                }
            }
            s
        }
    }
}

fn nom_crate_sur(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && n.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
}

/// npm : minuscules permises et majuscules d'avant 2017, chiffres, « - . _ ~ », une portée « @x/ » au plus.
fn nom_npm_sur(n: &str) -> bool {
    let simple = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    };
    if n.len() > NOM_MAX {
        return false;
    }
    match n.strip_prefix('@') {
        Some(reste) => reste.split_once('/').is_some_and(|(p, s)| simple(p) && simple(s)),
        None => simple(n),
    }
}

/// PEP 508 : lettres, chiffres, « - _ . », commençant et finissant par une lettre ou un chiffre.
fn nom_pypi_sur(n: &str) -> bool {
    let b = n.as_bytes();
    (1..=NOM_MAX).contains(&n.len())
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.last().is_some_and(u8::is_ascii_alphanumeric)
}

/// VS Code : `éditeur.extension`, l'éditeur sans point, chacun commençant par une lettre ou un chiffre ; lettres,
/// chiffres, « - _ . » seulement.
fn nom_vscode_sur(n: &str) -> bool {
    let partie = |s: &str| {
        s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    n.len() <= NOM_MAX
        && n.split_once('.')
            .is_some_and(|(e, x)| !e.contains('.') && partie(e) && partie(x))
}

/// Une version écrite : imprimable, sans espace, commençant par un chiffre ; jamais une adresse ni un chemin.
fn version_sure(v: &str) -> bool {
    (1..=VERSION_MAX).contains(&v.len())
        && v.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_' | b'!' | b'*'))
}

fn paquet(eco: Ecosysteme, nom: &str, version: Option<&str>) -> Option<Paquet> {
    let nom_sur = match eco {
        Ecosysteme::Crates => nom_crate_sur(nom),
        Ecosysteme::Npm => nom_npm_sur(nom),
        Ecosysteme::PyPI => nom_pypi_sur(nom),
        Ecosysteme::VSCode => nom_vscode_sur(nom),
    };
    if !nom_sur || version.is_some_and(|v| !version_sure(v)) {
        return None;
    }
    Some(Paquet {
        ecosysteme: eco,
        nom: nom.to_string(),
        version: version.map(str::to_string),
    })
}

/// Le texte d'un fichier : UTF-8 (une marque d'ordre en tête permise), `LIGNES_MAX` lignes au plus.
fn texte(octets: &[u8]) -> Option<&str> {
    let t = std::str::from_utf8(octets).ok()?;
    let t = t.strip_prefix('\u{feff}').unwrap_or(t);
    (t.lines().count() <= LIGNES_MAX).then_some(t)
}

/// La valeur d'une ligne `cle = "valeur"` d'un `Cargo.lock` : une chaîne TOML simple, sans échappement ni commentaire.
fn valeur_toml(valeur: &str) -> Option<&str> {
    let v = valeur.trim().strip_prefix('"')?.strip_suffix('"')?;
    (!v.contains(['"', '\\'])).then_some(v)
}

/// Un tableau TOML de chaînes simples sur une ligne (`[]`, `["a", "b 1.0"]`), sans commentaire après lui.
fn tableau_sur_une_ligne(valeur: &str) -> Option<()> {
    let dedans = valeur.strip_prefix('[')?.strip_suffix(']')?.trim();
    let dedans = dedans.strip_suffix(',').unwrap_or(dedans);
    if dedans.is_empty() {
        return Some(());
    }
    dedans.split(',').try_for_each(|v| valeur_toml(v).map(|_| ()))
}

/// Le registre de crates.io, par Git ou par HTTP (« sparse »).
fn source_crates_io(source: &str) -> bool {
    matches!(
        source,
        "registry+https://github.com/rust-lang/crates.io-index" | "sparse+https://index.crates.io/"
    )
}

/// Les en-têtes qu'écrit Cargo (v1 à v4) : tout autre en-tête, même du TOML valide, rend le fichier illisible.
const EN_TETES_CARGO: [&str; 4] = ["[[package]]", "[metadata]", "[[patch.unused]]", "[root]"];

/// Les paquets de crates.io d'un `Cargo.lock`, lu ligne par ligne : chaque `[[package]]` et ses clés `name`,
/// `version` et `source` (les autres, et les tableaux sur plusieurs lignes, sont ignorés). Ce que Cargo n'écrit pas,
/// même valide en TOML (clé citée, en-tête commenté ou inconnu, valeur suivie d'un commentaire, ligne sans « = »),
/// rend le fichier illisible, dit comme tel : jamais un paquet sauté en silence. `None` : ce n'est pas un `Cargo.lock`
/// (pas d'UTF-8, trop de lignes ou de paquets, une clé en double, d'une autre forme ou illisible).
pub(crate) fn cargo_lock(octets: &[u8]) -> Option<Lu> {
    #[derive(Default)]
    struct EnCours<'a> {
        nom: Option<&'a str>,
        version: Option<&'a str>,
        source: Option<&'a str>,
    }
    fn clore(lu: &mut Lu, p: Option<EnCours<'_>>) -> Option<()> {
        let Some(p) = p else { return Some(()) };
        if !p.source.is_some_and(source_crates_io) {
            // Sans source : un membre du projet ou un chemin local. Une autre source (Git, registre privé) : comptée.
            if p.source.is_some() {
                lu.hors_registre = lu.hors_registre.saturating_add(1);
            }
            return Some(());
        }
        match (p.nom, p.version) {
            (Some(n), Some(v)) => lu.poser(paquet(Ecosysteme::Crates, n, Some(v))),
            _ => lu.poser(None),
        }
    }
    let mut lu = Lu::default();
    let mut en_cours: Option<EnCours<'_>> = None;
    let mut vu_paquet = false;
    let mut dans_tableau = false;
    for ligne in texte(octets)?.lines() {
        let ligne = ligne.trim();
        // Dans un tableau sur plusieurs lignes, Cargo n'écrit qu'une chaîne simple par ligne, puis « ] » seul.
        if dans_tableau {
            if ligne == "]" {
                dans_tableau = false;
            } else {
                valeur_toml(ligne.strip_suffix(',').unwrap_or(ligne))?;
            }
            continue;
        }
        if ligne.is_empty() || ligne.starts_with('#') {
            continue;
        }
        if ligne.starts_with('[') {
            clore(&mut lu, en_cours.take())?;
            if !EN_TETES_CARGO.contains(&ligne) {
                return None;
            }
            if ligne == "[[package]]" {
                en_cours = Some(EnCours::default());
                vu_paquet = true;
            }
            continue;
        }
        let Some(p) = en_cours.as_mut() else { continue };
        let (cle_ecrite, valeur) = ligne.split_once('=')?;
        let cle_ecrite = cle_ecrite.trim();
        let cle = cle_ecrite.trim_matches(['"', '\'']).trim();
        let valeur = valeur.trim();
        // Une clé citée (Cargo n'en cite aucune ; « \u0073ource » serait `source` pour un lecteur TOML) : illisible.
        if cle_ecrite != cle {
            return None;
        }
        let place = match cle {
            "name" => &mut p.nom,
            "version" => &mut p.version,
            "source" => &mut p.source,
            // Les autres clés qu'écrit Cargo, sous la forme qu'il leur donne ; toute autre clé, même du TOML valide
            // (une chaîne sur plusieurs lignes qui cacherait un `[[package]]`), rend le fichier illisible.
            "checksum" | "replace" => {
                valeur_toml(valeur)?;
                continue;
            }
            "dependencies" => {
                if valeur == "[" {
                    dans_tableau = true;
                } else {
                    tableau_sur_une_ligne(valeur)?;
                }
                continue;
            }
            _ => return None,
        };
        if place.is_some() {
            return None;
        }
        *place = Some(valeur_toml(valeur)?);
    }
    clore(&mut lu, en_cours)?;
    vu_paquet.then(|| lu.fini())
}

/// Le nom d'un paquet de npm d'après son chemin dans `packages` (v2, v3) : ce qui suit le dernier `node_modules/`.
/// `None` : un dossier du projet (espace de travail), pas un paquet du registre.
fn nom_du_chemin_npm(chemin: &str) -> Option<&str> {
    let i = chemin.rfind("node_modules/")?;
    let suite = chemin.get(i.checked_add("node_modules/".len())?..)?;
    (i == 0 || chemin.get(..i)?.ends_with('/')).then_some(suite)
}

/// Le nom et la version d'une archive de registre npm, tirés de son adresse : `…/<nom>/-/<base>-<version>.tgz`, le nom
/// avec sa portée (`@portee/nom`, ou `@portee%2fnom`) et la base sans elle. `None` : pas cette forme.
fn archive_npm(adresse: &str) -> Option<(String, &str)> {
    let chemin = adresse.split(['?', '#']).next()?;
    let (avant, fichier) = chemin.rsplit_once("/-/")?;
    let (avant, dernier) = avant.rsplit_once('/')?;
    let nom = match dernier.split_once("%2f").or_else(|| dernier.split_once("%2F")) {
        Some((portee, nom)) => format!("{portee}/{nom}"),
        None => match avant.rsplit_once('/') {
            Some((_, portee)) if portee.starts_with('@') => format!("{portee}/{dernier}"),
            _ => dernier.to_string(),
        },
    };
    let base = nom.rsplit('/').next()?;
    let version = fichier.strip_suffix(".tgz")?.strip_prefix(base)?.strip_prefix('-')?;
    (nom_npm_sur(&nom) && version_sure(version)).then_some((nom, version))
}

/// D'où vient une entrée de npm.
enum Origine<'a> {
    /// Le registre (ou un miroir à son image) : son archive, quand l'adresse en a la forme ; `miroir` : un autre
    /// hôte que le registre, ou une adresse en clair.
    Registre {
        archive: Option<(String, &'a str)>,
        miroir: bool,
    },
    /// Un lien vers un dossier, un dépôt Git, un chemin : pas un paquet du registre qui aurait le même nom.
    Locale,
    /// Une adresse inconnue, sans la forme d'une archive de registre : non jugée, comptée.
    Inconnue,
}

fn origine_npm(e: &serde_json::Map<String, Value>) -> Origine<'_> {
    if e.get("link").and_then(Value::as_bool) == Some(true) {
        return Origine::Locale;
    }
    match e.get("resolved").and_then(Value::as_str) {
        None => Origine::Registre {
            archive: None,
            miroir: false,
        },
        Some(r) if r.starts_with("https://") || r.starts_with("http://") => {
            let registre =
                r.starts_with("https://registry.npmjs.org/") || r.starts_with("https://registry.yarnpkg.com/");
            match archive_npm(r) {
                Some(a) => Origine::Registre {
                    archive: Some(a),
                    miroir: !registre,
                },
                None if registre => Origine::Registre {
                    archive: None,
                    miroir: false,
                },
                None => Origine::Inconnue,
            }
        }
        Some(_) => Origine::Locale,
    }
}

impl Lu {
    /// Une entrée de npm `nom`@`version` venue de `origine` : jugée sous son nom, et sous celui de son archive s'il
    /// diffère (comme sa version).
    fn poser_npm(&mut self, nom: &str, version: Option<&str>, origine: Origine<'_>) -> Option<()> {
        match origine {
            Origine::Locale | Origine::Inconnue => {
                self.hors_registre = self.hors_registre.saturating_add(1);
                Some(())
            }
            Origine::Registre { archive, miroir } => {
                if miroir {
                    self.miroirs = self.miroirs.saturating_add(1);
                }
                self.poser(version.and_then(|v| paquet(Ecosysteme::Npm, nom, Some(v))))?;
                match archive {
                    Some((a_nom, a_version)) if a_nom != nom || Some(a_version) != version => {
                        self.discordants = self.discordants.saturating_add(1);
                        self.poser(paquet(Ecosysteme::Npm, &a_nom, Some(a_version)))
                    }
                    _ => Some(()),
                }
            }
        }
    }
}

/// Les paquets du registre de npm d'un `package-lock.json` (ou `npm-shrinkwrap.json`), lus comme npm les installe
/// (arborist, `shrinkwrap.js`) : `packages` dès qu'il est là, quelle que soit `lockfileVersion` (1 à 3) ;
/// `dependencies` (imbriquées) seulement sans lui ; `packages` d'une autre forme qu'un objet : illisible. Un alias (`"name"` dans l'entrée) est jugé sous le nom du vrai paquet ; une
/// archive (`resolved`) d'un autre nom aussi. `None` : ce n'est pas un fichier de verrouillage de npm lisible (JSON
/// trop imbriqué compris : serde refuse au-delà de 128 niveaux).
pub(crate) fn package_lock(octets: &[u8]) -> Option<Lu> {
    let racine: Value = serde_json::from_slice(octets).ok()?;
    let racine = racine.as_object()?;
    racine
        .get("lockfileVersion")
        .and_then(Value::as_u64)
        .filter(|v| (1..=3).contains(v))?;
    let mut lu = Lu::default();
    match racine.get("packages") {
        Some(Value::Object(paquets)) => {
            for (chemin, entree) in paquets {
                let Some(nom) = nom_du_chemin_npm(chemin) else { continue };
                let Some(e) = entree.as_object() else {
                    lu.poser(None)?;
                    continue;
                };
                let nom = e.get("name").and_then(Value::as_str).unwrap_or(nom);
                let version = e.get("version").and_then(Value::as_str);
                lu.poser_npm(nom, version, origine_npm(e))?;
            }
        }
        Some(_) => return None,
        None => {
            // En largeur, avec une pile bornée par le nombre de paquets : aucune récursion.
            let mut pile: Vec<&serde_json::Map<String, Value>> = Vec::new();
            if let Some(d) = racine.get("dependencies").and_then(Value::as_object) {
                pile.push(d);
            }
            while let Some(deps) = pile.pop() {
                for (nom, entree) in deps {
                    let Some(e) = entree.as_object() else {
                        lu.poser(None)?;
                        continue;
                    };
                    if let Some(d) = e.get("dependencies").and_then(Value::as_object) {
                        if pile.len() >= PAQUETS_MAX {
                            return None;
                        }
                        pile.push(d);
                    }
                    let version = e.get("version").and_then(Value::as_str);
                    // v1 : un alias s'écrit « npm:vrai-nom@1.2.3 » dans `version`.
                    let (nom, version) = match version.and_then(|v| v.strip_prefix("npm:")) {
                        Some(alias) => {
                            let Some(i) = alias.get(1..).and_then(|s| s.rfind('@')).and_then(|i| i.checked_add(1))
                            else {
                                lu.poser(None)?;
                                continue;
                            };
                            match alias.get(i.checked_add(1)?..) {
                                // « npm:nom@ » : un alias sans version, d'une forme refusée.
                                Some("") | None => {
                                    lu.poser(None)?;
                                    continue;
                                }
                                v => (alias.get(..i)?, v),
                            }
                        }
                        None => (nom.as_str(), version),
                    };
                    // « github:… », « file:… », une adresse : pas une version du registre, comptée.
                    if version.is_some_and(|v| !v.starts_with(|c: char| c.is_ascii_digit())) {
                        lu.hors_registre = lu.hors_registre.saturating_add(1);
                        continue;
                    }
                    lu.poser_npm(nom, version, origine_npm(e))?;
                }
            }
        }
    }
    Some(lu.fini())
}

/// Les paquets de PyPI d'un `requirements*.txt` : le nom de chaque exigence, et sa version seulement si elle est
/// fixée par un seul `==` exact (`==1.2.3`, pas `==1.*` ni `>=1,<2`). Les renvois (`-r`, `-c`, leurs formes longues)
/// sont rendus pour être suivis ; les autres options (`-e`, `--hash`…), adresses, chemins et références directes
/// (`nom @ adresse`) sont laissés : ils ne viennent pas de PyPI. Comme pip, une ligne qui finit par « \ » continue
/// sur la suivante, sauf un commentaire, et la dernière ligne aussi est lue. `None` : pas de l'UTF-8, ou trop de
/// lignes ou de paquets.
pub(crate) fn requirements(octets: &[u8]) -> Option<Lu> {
    let mut lu = Lu::default();
    let mut ligne_entiere = String::new();
    for brute in texte(octets)?.lines() {
        // Une ligne qui finit par « \ » continue sur la suivante ; pas un commentaire (pip ne le joint pas).
        if let Some(debut) = brute.strip_suffix('\\')
            && !brute.trim_start().starts_with('#')
        {
            if ligne_entiere.len().saturating_add(debut.len()) > 64 << 10 {
                return None;
            }
            ligne_entiere.push_str(debut);
            continue;
        }
        ligne_entiere.push_str(brute);
        let ligne = std::mem::take(&mut ligne_entiere);
        lu.poser_ligne(&ligne)?;
    }
    // Un fichier qui finit par « \ » : sa dernière ligne compte (pip la lit).
    if !ligne_entiere.is_empty() {
        lu.poser_ligne(&ligne_entiere)?;
    }
    Some(lu.fini())
}

impl Lu {
    /// Une ligne entière d'un `requirements.txt` : un renvoi, un paquet, ou rien.
    fn poser_ligne(&mut self, ligne: &str) -> Option<()> {
        if let Some(r) = renvoi(ligne) {
            if self.renvois.len() >= RENVOIS_MAX {
                self.ecartes = self.ecartes.saturating_add(1);
            } else {
                self.renvois.push(r.to_string());
            }
            return Some(());
        }
        if autre_index(ligne) {
            self.autre_index = true;
        }
        match exigence(ligne) {
            Exigence::Paquet(p) => self.poser(p),
            Exigence::HorsRegistre => {
                self.hors_registre = self.hors_registre.saturating_add(1);
                Some(())
            }
            Exigence::Rien => Some(()),
        }
    }
}

/// Une option de pip qui nomme un autre index que PyPI (`--index-url`, `-i`, `--extra-index-url`, `--find-links`,
/// `-f`) ; l'index de PyPI lui-même n'en est pas un autre.
fn autre_index(ligne: &str) -> bool {
    let ligne = ligne.trim();
    let Some(reste) = ["--index-url", "--extra-index-url", "--find-links", "-i", "-f"]
        .iter()
        .find_map(|o| ligne.strip_prefix(o))
    else {
        return false;
    };
    let valeur = reste
        .strip_prefix('=')
        .unwrap_or(reste)
        .split_whitespace()
        .next()
        .unwrap_or("");
    !matches!(
        valeur.trim_end_matches('/'),
        "https://pypi.org/simple" | "https://pypi.python.org/simple"
    )
}

/// Ce que dit une ligne de `requirements.txt`.
enum Exigence {
    /// Vide, commentaire, option.
    Rien,
    /// Un paquet qui ne vient pas de PyPI : une adresse, un chemin, `nom @ adresse`, `-e`.
    HorsRegistre,
    /// Un paquet de PyPI ; `None` : d'une forme refusée (compté).
    Paquet(Option<Paquet>),
}

/// Le fichier nommé par un renvoi de pip (`-r x`, `-rx`, `--requirement x`, `--requirement=x`, et `-c` pour les
/// contraintes, dont les noms sont jugés aussi), tel qu'écrit, sans son commentaire.
fn renvoi(ligne: &str) -> Option<&str> {
    let ligne = ligne.trim();
    let reste = ["--requirement", "--constraint", "-r", "-c"]
        .iter()
        .find_map(|o| ligne.strip_prefix(o))?;
    let reste = reste.strip_prefix('=').unwrap_or(reste);
    let cible = match reste.find(" #").or_else(|| reste.find("\t#")) {
        Some(i) => reste.get(..i)?,
        None => reste,
    }
    .trim();
    (!cible.is_empty()).then_some(cible)
}

/// Une ligne de `requirements.txt`.
fn exigence(ligne: &str) -> Exigence {
    exigence_ou_rien(ligne).unwrap_or(Exigence::Rien)
}

fn exigence_ou_rien(ligne: &str) -> Option<Exigence> {
    // Un commentaire commence en début de ligne ou après une espace (PEP 508 : « # » ailleurs n'en est pas un).
    let ligne = match ligne.find(" #").or_else(|| ligne.find("\t#")) {
        Some(i) => ligne.get(..i)?,
        None => ligne,
    };
    let ligne = ligne.trim();
    if ligne.starts_with("-e") || ligne.starts_with("--editable") || ligne.starts_with(['.', '/', '\\']) {
        return Some(Exigence::HorsRegistre);
    }
    if ligne.is_empty() || ligne.starts_with(['#', '-']) {
        return None;
    }
    // Les marqueurs d'environnement (« ; python_version < "3.9" ») ne changent ni le nom ni la version : coupés avant
    // de chercher une adresse (une adresse dans un marqueur ne fait pas une référence directe).
    let exigence = ligne.split(';').next()?.trim();
    if exigence.contains("://") {
        return Some(Exigence::HorsRegistre);
    }
    let fin_nom = exigence
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(exigence.len());
    let nom = exigence.get(..fin_nom)?;
    let mut reste = exigence.get(fin_nom..)?.trim_start();
    if nom.is_empty() {
        return Some(Exigence::Paquet(None));
    }
    if let Some(apres) = reste.strip_prefix('[') {
        reste = apres.split_once(']').map(|(_, r)| r.trim_start())?;
    }
    if reste.starts_with('@') {
        return Some(Exigence::HorsRegistre);
    }
    let reste = reste
        .strip_prefix('(')
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or(reste)
        .trim();
    // La version jusqu'à la première espace : la suite ne peut être que des options (`--hash=…`).
    let mut mots = reste.strip_prefix("==").map(str::split_whitespace);
    let version = match mots.as_mut().and_then(Iterator::next) {
        Some(v)
            if !v.starts_with('=')
                && !v.contains([',', '*'])
                && mots.as_mut().is_some_and(|m| m.all(|o| o.starts_with("--"))) =>
        {
            Some(v)
        }
        _ => None,
    };
    // Une version d'une forme refusée (« ==v1.0 ») : le nom reste jugé, sa version non fixée.
    Some(Exigence::Paquet(
        paquet(Ecosysteme::PyPI, nom, version).or_else(|| paquet(Ecosysteme::PyPI, nom, None)),
    ))
}

/// L'extension que décrit le manifeste (`package.json`) d'une extension de VS Code : `publisher.name` et `version`.
/// `None` : ce n'est pas un manifeste (pas un objet JSON) ; un manifeste sans éditeur, sans nom ou à la forme non
/// permise est compté comme écarté, jamais comme une extension saine. Rien d'autre n'est lu (ni scripts, ni
/// dépendances : une extension s'installe déjà construite).
pub(crate) fn manifeste_vscode(octets: &[u8]) -> Option<Lu> {
    let racine: Value = serde_json::from_slice(texte(octets)?.as_bytes()).ok()?;
    let m = racine.as_object()?;
    let champ = |c: &str| m.get(c).and_then(Value::as_str);
    let mut lu = Lu::default();
    let p = match (champ("publisher"), champ("name")) {
        (Some(e), Some(n)) if !e.contains('.') => {
            let id = format!("{e}.{n}");
            match m.get("version") {
                None => paquet(Ecosysteme::VSCode, &id, None),
                Some(v) => v.as_str().and_then(|v| paquet(Ecosysteme::VSCode, &id, Some(v))),
            }
        }
        _ => None,
    };
    lu.poser(p)?;
    Some(lu.fini())
}

/// Le paquet d'un nom du registre de Cargo : `nom-1.2.3.crate` (dans `cache/`) ou `nom-1.2.3` (dans `src/`). Le nom
/// n'a jamais de point, la version commence par `chiffres.` : la coupure est le premier « - » qui les sépare ainsi.
pub(crate) fn du_registre_cargo(nom_de_fichier: &str) -> Option<Paquet> {
    let base = nom_de_fichier.strip_suffix(".crate").unwrap_or(nom_de_fichier);
    let mut depart = 0usize;
    while let Some(i) = base.get(depart..)?.find('-') {
        let coupe = depart.checked_add(i)?;
        let (nom, version) = (base.get(..coupe)?, base.get(coupe.checked_add(1)?..)?);
        let majeure = version.split('.').next()?;
        if !nom.contains('.')
            && !majeure.is_empty()
            && majeure.bytes().all(|b| b.is_ascii_digit())
            && version.contains('.')
        {
            return paquet(Ecosysteme::Crates, nom, Some(version));
        }
        depart = coupe.checked_add(1)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(eco: Ecosysteme, nom: &str, version: Option<&str>) -> Paquet {
        Paquet {
            ecosysteme: eco,
            nom: nom.into(),
            version: version.map(Into::into),
        }
    }

    #[test]
    fn cargo_lock_lu_ligne_par_ligne() {
        let l = cargo_lock(
            br#"# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "projet-invente"
version = "0.1.0"
dependencies = [
 "name = piege",
 "serde",
]

[[package]]
name = "serde"
version = "1.0.229"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0000"

[[package]]
name = "depuis-git"
version = "0.2.0"
source = "git+https://example.invalid/x#abc"

[[package]]
name = "Nom_Invente"
version = "2.0.0-rc.1+build"
source = "sparse+https://index.crates.io/"

[[package]]
name = "../evade"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[metadata]
name = "pas-un-paquet"
"#,
        )
        .unwrap();
        assert_eq!(
            l.paquets,
            vec![
                p(Ecosysteme::Crates, "Nom_Invente", Some("2.0.0-rc.1+build")),
                p(Ecosysteme::Crates, "serde", Some("1.0.229")),
            ]
        );
        assert_eq!(l.ecartes, 1);
        assert_eq!(cargo_lock(b"pas un verrou"), None);
        assert_eq!(cargo_lock(b"[[package]]\nname = \"a\"\nname = \"b\"\n"), None);
        assert_eq!(cargo_lock(&[0xff, 0xfe]), None);
        assert_eq!(cargo_lock(b"[[package]]\nname = \"a\\\"\"\n"), None);
    }

    /// Relecture de FM-4 : ce que Cargo écrit autrement (indentation) se lit ; ce qu'il n'écrit pas, même valide en
    /// TOML (clé citée, en-tête commenté ou inconnu, valeur commentée), rend le fichier illisible, jamais un paquet
    /// sauté en silence.
    #[test]
    fn cargo_lock_ferme_sur_l_inconnu() {
        let paquet_piege = |entete: &str, nom: &str, valeur: &str| {
            format!(
                "{entete}\n{nom} = {valeur}\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
            )
        };
        let indente = "[[package]]\n  name = \"piege-invente\"\n  version = \"1.0.0\"\n  \
                       source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
        assert_eq!(
            cargo_lock(indente.as_bytes()).unwrap().paquets,
            [p(Ecosysteme::Crates, "piege-invente", Some("1.0.0"))]
        );
        for piege in [
            paquet_piege("[[package]] # x", "name", "\"piege-invente\""),
            paquet_piege("[[package]]", "\"name\"", "\"piege-invente\""),
            paquet_piege("[[package]]", "'name'", "\"piege-invente\""),
            paquet_piege("[[package]]", "name", "\"piege-invente\" # commentaire"),
            paquet_piege("[[package]]", "name", "'piege-invente'"),
            paquet_piege("[[ package ]]", "name", "\"piege-invente\""),
            format!("{}[autre]\nx = 1\n", paquet_piege("[[package]]", "name", "\"a\"")),
            "[[package]]\nname\n".to_string(),
            // Relecture de FM-4 (lecteurs-01) : un commentaire après un tableau (il avalait la suite du fichier),
            // une clé échappée (`source` pour un lecteur TOML), une clé inconnue (une chaîne sur plusieurs lignes y
            // cacherait un `[[package]]`), un tableau qui ne se ferme pas comme Cargo l'écrit.
            format!(
                "{}dependencies = [\"a\"] # x\n{}",
                paquet_piege("[[package]]", "name", "\"a\""),
                paquet_piege("[[package]]", "name", "\"piege-invente\"")
            ),
            "[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\n\"\\u0073ource\" = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
                .to_string(),
            format!(
                "[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\nx = \"\"\"\n{}y = \"\"\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
                paquet_piege("[[package]]", "name", "\"serde\"")
            ),
            format!(
                "{}dependencies = [\n \"a\",\n[[package]]\n",
                paquet_piege("[[package]]", "name", "\"a\"")
            ),
            format!("{}dependencies = [\"a\"\n", paquet_piege("[[package]]", "name", "\"a\"")),
        ] {
            assert_eq!(cargo_lock(piege.as_bytes()), None, "{piege}");
        }
        // Ce que Cargo écrit reste lu : tableaux sur une ou plusieurs lignes, empreinte, source Git comptée.
        let ecrit = format!(
            "{}checksum = \"abc123\"\ndependencies = [\n \"b\",\n \"c 1.0.0\",\n]\n\n\
             [[package]]\nname = \"g\"\nversion = \"0.1.0\"\nsource = \"git+https://example.invalid/g#abc\"\n\
             dependencies = []\n",
            paquet_piege("[[package]]", "name", "\"a\"")
        );
        let l = cargo_lock(ecrit.as_bytes()).unwrap();
        assert_eq!(l.paquets, [p(Ecosysteme::Crates, "a", Some("1.0.0"))]);
        assert_eq!(l.hors_registre, 1);
    }

    /// Un paquet tiré d'un miroir : jugé par le nom de son archive quand l'adresse en a la forme, sinon compté et dit ;
    /// une archive d'un autre nom que son entrée (injection de verrou) : jugée sous les deux noms, et dite.
    #[test]
    fn package_lock_miroir_et_injection() {
        let v3 = br#"{"lockfileVersion":3,"packages":{
            "node_modules/evil":{"version":"1.0.0","resolved":"https://registry.npmmirror.com/evil/-/evil-1.0.0.tgz"},
            "node_modules/@p/s":{"version":"2.0.0","resolved":"https://miroir.example.invalid/api/npm/@p%2fs/-/s-2.0.0.tgz"},
            "node_modules/inconnu":{"version":"1.0.0","resolved":"https://example.invalid/inconnu.tgz"},
            "node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/piege-invente/-/piege-invente-1.0.0.tgz"},
            "node_modules/git":{"version":"1.0.0","resolved":"git+ssh://git@example.invalid/x.git"}
        }}"#;
        let l = package_lock(v3).unwrap();
        assert_eq!(
            l.paquets,
            vec![
                p(Ecosysteme::Npm, "@p/s", Some("2.0.0")),
                p(Ecosysteme::Npm, "evil", Some("1.0.0")),
                p(Ecosysteme::Npm, "lodash", Some("4.17.21")),
                p(Ecosysteme::Npm, "piege-invente", Some("1.0.0")),
            ]
        );
        // Hors registre : l'adresse inconnue et le dépôt Git ; d'un autre hôte, à la forme d'une archive : deux.
        assert_eq!((l.hors_registre, l.discordants, l.ecartes, l.miroirs), (2, 1, 0, 2));
        let v1 = br#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","resolved":"https://example.invalid/a.tgz"},
            "b":{"version":"1.0.0","resolved":"https://registry.npmjs.org/c/-/c-1.0.0.tgz"}
        }}"#;
        let l = package_lock(v1).unwrap();
        assert_eq!((l.hors_registre, l.discordants, l.paquets.len()), (1, 1, 2));
    }

    #[test]
    fn package_lock_v1_a_v3() {
        let v3 = br#"{"name":"projet","lockfileVersion":3,"packages":{
            "":{"name":"projet","version":"1.0.0"},
            "node_modules/gauche-invente":{"version":"1.2.3","resolved":"https://registry.npmjs.org/gauche-invente/-/x.tgz"},
            "node_modules/a/node_modules/@portee/b":{"version":"0.0.1"},
            "node_modules/alias":{"name":"vrai-nom","version":"2.0.0"},
            "node_modules/local":{"resolved":"lib/local","link":true},
            "node_modules/git":{"version":"1.0.0","resolved":"git+ssh://git@example.invalid/x.git"},
            "packages/espace":{"version":"1.0.0"},
            "node_modules/MAUVAIS NOM":{"version":"1.0.0"},
            "node_modules/sans-version":{}
        }}"#;
        let l = package_lock(v3).unwrap();
        assert_eq!(
            l.paquets,
            vec![
                p(Ecosysteme::Npm, "@portee/b", Some("0.0.1")),
                p(Ecosysteme::Npm, "gauche-invente", Some("1.2.3")),
                p(Ecosysteme::Npm, "vrai-nom", Some("2.0.0")),
            ]
        );
        assert_eq!(l.ecartes, 2);
        let v1 = br#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},
            "c":{"version":"npm:@portee/vrai@3.0.0"},
            "d":{"version":"github:x/y"},
            "e":{"version":"file:../e"},
            "f":{"version":"npm:alias-vide@"}
        }}"#;
        let l = package_lock(v1).unwrap();
        assert_eq!(
            (l.hors_registre, l.ecartes),
            (2, 1),
            "github:, file: comptés ; alias sans version écarté"
        );
        assert_eq!(
            package_lock(v1).unwrap().paquets,
            vec![
                p(Ecosysteme::Npm, "@portee/vrai", Some("3.0.0")),
                p(Ecosysteme::Npm, "a", Some("1.0.0")),
                p(Ecosysteme::Npm, "b", Some("2.0.0")),
            ]
        );
        assert_eq!(package_lock(br#"{"lockfileVersion":9,"packages":{}}"#), None);
        // Comme npm : `packages` dès qu'il est là, quelle que soit la version ; `dependencies` seulement sans lui ;
        // `packages` d'une autre forme : illisible (relecture de FM-4, lecteurs-02).
        let v1_piege = br#"{"lockfileVersion":1,"requires":true,
            "dependencies":{"sain-invente":{"version":"1.0.0"}},
            "packages":{"node_modules/evil":{"version":"6.6.6"}}}"#;
        assert_eq!(
            package_lock(v1_piege).unwrap().paquets,
            [p(Ecosysteme::Npm, "evil", Some("6.6.6"))]
        );
        let v3_sans_packages = br#"{"lockfileVersion":3,"dependencies":{"d":{"version":"1.0.0"}}}"#;
        assert_eq!(
            package_lock(v3_sans_packages).unwrap().paquets,
            [p(Ecosysteme::Npm, "d", Some("1.0.0"))]
        );
        for autre in [r#"[]"#, "null", "1", r#""x""#] {
            let f =
                format!(r#"{{"lockfileVersion":1,"packages":{autre},"dependencies":{{"d":{{"version":"1.0.0"}}}}}}"#);
            assert_eq!(package_lock(f.as_bytes()), None, "{autre}");
        }
        assert_eq!(package_lock(b"[]"), None);
        // JSON hostile : imbriqué au-delà de ce que serde accepte.
        let profond = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert_eq!(package_lock(profond.as_bytes()), None);
    }

    #[test]
    fn requirements_noms_et_versions_exactes() {
        let l = requirements(
            b"\xef\xbb\xbf# commentaire\n\
              Paquet_Invente==1.2.3  # fixe\n\
              autre>=1.0,<2\n\
              etoile==1.*\n\
              extras[x,y]==0.4 ; python_version < \"3.9\"\n\
              arbitraire===1.0\n\
              -r autres.txt\n\
              -e git+https://example.invalid/x#egg=piege\n\
              direct @ https://example.invalid/d.whl\n\
              ./local\n\
              suite\\\n==9.9\n\
              -bad-\n",
        )
        .unwrap();
        assert_eq!(
            l.paquets,
            vec![
                p(Ecosysteme::PyPI, "Paquet_Invente", Some("1.2.3")),
                p(Ecosysteme::PyPI, "arbitraire", None),
                p(Ecosysteme::PyPI, "autre", None),
                p(Ecosysteme::PyPI, "etoile", None),
                p(Ecosysteme::PyPI, "extras", Some("0.4")),
                p(Ecosysteme::PyPI, "suite", Some("9.9")),
            ]
        );
        assert_eq!(requirements(&[0xff]), None);
    }

    /// Relecture de FM-4 : les écarts avec pip qui perdaient un paquet ou sa version. Une ligne de commentaire qui finit
    /// par « \ » ne mange pas la suivante ; la dernière ligne qui finit par « \ » est lue ; une adresse dans un
    /// marqueur ne fait pas une référence directe ; les empreintes (`--hash`) n'empêchent pas de fixer la version ;
    /// une version d'une forme refusée garde le nom ; les renvois sont rendus.
    #[test]
    fn requirements_comme_pip() {
        let l = requirements(
            b"# note \\\npiege-a==1.0\n\
              piege-b==2.0 ; python_version >= \"3\" and platform_machine != \"https://x\"\n\
              piege-c==3.0 --hash=sha256:00 \\\n    --hash=sha256:11\n\
              piege-d==v1.0\n\
              -r base.txt\n--requirement=autre.txt # commentaire\n-c contraintes.txt\n-rcolle.txt\n\
              piege-e==5.0\\",
        )
        .unwrap();
        assert_eq!(
            l.paquets,
            vec![
                p(Ecosysteme::PyPI, "piege-a", Some("1.0")),
                p(Ecosysteme::PyPI, "piege-b", Some("2.0")),
                p(Ecosysteme::PyPI, "piege-c", Some("3.0")),
                p(Ecosysteme::PyPI, "piege-d", None),
                p(Ecosysteme::PyPI, "piege-e", Some("5.0")),
            ]
        );
        assert_eq!(l.renvois, ["base.txt", "autre.txt", "contraintes.txt", "colle.txt"]);
        assert_eq!(l.ecartes, 0);
    }

    /// Relecture de FM-4 (lecteurs-04) : ce qui ne vient pas de PyPI est compté, jamais tu ; un autre index est dit.
    #[test]
    fn requirements_hors_registre_et_autre_index() {
        let l = requirements(
            b"-e .\n./local-invente\ngit+https://example.invalid/x.git\nnom-invente @ https://example.invalid/n.whl\n\
              sain-invente==1.0\n--extra-index-url https://index.example.invalid/simple\n",
        )
        .unwrap();
        assert_eq!(l.paquets, [p(Ecosysteme::PyPI, "sain-invente", Some("1.0"))]);
        assert_eq!((l.hors_registre, l.autre_index), (4, true));
        let pypi = requirements(b"--index-url https://pypi.org/simple/\nsain-invente==1.0\n").unwrap();
        assert!(!pypi.autre_index);
        assert!(
            requirements(b"-i=https://exemple.invalid/simple\n")
                .unwrap()
                .autre_index
        );
        // npm : en clair, même vers le registre, l'hôte n'est pas vérifié : compté.
        let clair = br#"{"lockfileVersion":3,"packages":{
            "node_modules/a":{"version":"1.0.0","resolved":"http://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}"#;
        assert_eq!(package_lock(clair).unwrap().miroirs, 1);
    }

    #[test]
    fn noms_normalises() {
        assert_eq!(nom_normalise(Ecosysteme::PyPI, "Paquet__Invente.x"), "paquet-invente-x");
        assert_eq!(nom_normalise(Ecosysteme::Crates, "Nom_Invente"), "nom-invente");
        assert_eq!(nom_normalise(Ecosysteme::Npm, "Nom"), "Nom");
        assert_eq!(
            nom_normalise(Ecosysteme::VSCode, "Editeur-Invente.Ext"),
            "editeur-invente.ext"
        );
    }

    #[test]
    fn manifeste_d_extension() {
        let ext = |nom: &str, version: Option<&str>| p(Ecosysteme::VSCode, nom, version);
        let lu = |j: &str| manifeste_vscode(j.as_bytes());
        let un = |j: &str| lu(j).map(|l| (l.paquets, l.ecartes));
        assert_eq!(
            un(r#"{"name":"theme-invente","publisher":"Editeur-Invente","version":"1.2.3","scripts":{"x":"rm"}}"#),
            Some((vec![ext("Editeur-Invente.theme-invente", Some("1.2.3"))], 0))
        );
        assert_eq!(
            un("\u{feff}{\"name\":\"a.b\",\"publisher\":\"e\"}"),
            Some((vec![ext("e.a.b", None)], 0))
        );
        // Écartés, jamais sains : sans éditeur, éditeur à point, chemin, version adresse ou non-chaîne, nom trop long.
        for j in [
            r#"{"name":"x"}"#,
            r#"{"name":"x","publisher":"a.b","version":"1.0.0"}"#,
            r#"{"name":"../../etc","publisher":"e","version":"1.0.0"}"#,
            r#"{"name":"x","publisher":"e","version":"https://example.invalid/1"}"#,
            r#"{"name":"x","publisher":"e","version":1}"#,
            r#"{"name":"x","publisher":"","version":"1.0.0"}"#,
        ] {
            assert_eq!(un(j), Some((Vec::new(), 1)), "{j}");
        }
        let long = format!(r#"{{"name":"{}","publisher":"e"}}"#, "x".repeat(NOM_MAX));
        assert_eq!(un(&long), Some((Vec::new(), 1)));
        // Pas un manifeste.
        assert_eq!(lu("[]"), None);
        assert_eq!(lu("{"), None);
        assert_eq!(manifeste_vscode(&[0xff]), None);
        let profond = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
        assert_eq!(lu(&profond), None);
    }

    #[test]
    fn registre_de_cargo() {
        assert_eq!(
            du_registre_cargo("serde-1.0.229.crate"),
            Some(p(Ecosysteme::Crates, "serde", Some("1.0.229")))
        );
        assert_eq!(
            du_registre_cargo("nom-2-invente-1.0.0-1"),
            Some(p(Ecosysteme::Crates, "nom-2-invente", Some("1.0.0-1")))
        );
        assert_eq!(du_registre_cargo("pas-de-version"), None);
        assert_eq!(du_registre_cargo("../x-1.0.0"), None);
    }
}
