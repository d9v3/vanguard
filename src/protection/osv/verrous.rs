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
/// Au-delà, un `package-lock.json` n'est pas analysé : les octets « { » et « [ » (ceux des textes compris), un
/// majorant de ses objets et tableaux, comptés avant `serde_json::from_slice`. Sans `preserve_order` (le programme
/// publié), un objet non vide réserve une feuille de BTreeMap : environ 700 octets au pic, pour 5 octets lus.
/// Mesuré (serde_json 1.0.154, cible musl, pic du processus) à cette borne : 1,7 million d'objets à une clé, 1,15 Gio
/// à plat et 1,09 Gio imbriqués ; autant de tableaux, 0,29 Gio ; le pire mesuré, ces objets puis des « 0, »
/// jusqu'aux 32 Mio permis, 1,49 Gio (des chaînes longues à la place des « 0, », 1,20 Gio). À 2 millions, ce pire
/// faisait 1,66 Gio.
/// Un vrai verrou en a environ 6 par Kio (190 000 pour 32 Mio).
pub(crate) const OUVRANTS_MAX: usize = 1_700_000;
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
    /// Paquets locaux, hors du registre de leur écosystème (npm : un lien, `file:` ; pip : un chemin, `-e .`,
    /// `nom @ file:…`) : rien à télécharger, non jugés (un paquet du registre au même nom n'est pas le leur), dits en
    /// note. Un paquet de Cargo sans source (membre du projet, chemin) n'est pas compté ; un lien de npm l'est, même
    /// vers un membre de l'espace de travail.
    pub hors_registre: usize,
    /// Paquets tirés d'une source distante qu'on ne peut pas juger (Cargo : Git, registre privé ; npm : Git, adresse
    /// sans nom ni version lisibles ; pip : Git, adresse) : non vérifiés, dits en réserve, jamais comptés sains.
    pub distants: usize,
    /// npm : paquets tirés d'un autre hôte que le registre (ou en clair), avec un nom et une version lisibles : jugés
    /// sous leur nom, mais leur contenu vient d'un hôte que rien ne vérifie (un miroir d'entreprise, ou pas) : dits.
    pub miroirs: usize,
    /// pip : un autre index nommé (`--index-url`, `--pypi-url`, `--extra-index-url`, `--find-links`) : les noms sont
    /// jugés comme ceux de PyPI, alors qu'ils peuvent venir d'ailleurs ; dit.
    pub autre_index: bool,
    /// npm : paquets dont l'archive (`resolved`) ne porte pas le nom ou la version de leur entrée, ou, sur l'hôte du
    /// registre, n'a pas la forme d'une archive : jugés sous les noms lisibles, et dits (un verrou retouché peut
    /// installer une autre archive que celle qu'il nomme).
    pub discordants: usize,
    /// PyPI : les fichiers nommés par `-r` et `-c`, tels qu'écrits (suivis par `projets`, sous le même projet).
    pub renvois: Vec<String>,
    /// pip : lignes d'options que nous ne lisons pas comme pip (`options_refusees`), et toute ligne à variable
    /// d'environnement (`${`, développée par pip) : un renvoi, une source ou un paquet peut s'y cacher ; dites en
    /// réserve, à part des paquets d'une forme refusée.
    pub options_ecartees: usize,
    /// pip : un fichier non ASCII sans BOM UTF-8 ni déclaration utf-8, qu'un pip ancien décode selon la langue du
    /// poste (`requirements`) ; dit en réserve.
    pub codage_non_declare: bool,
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

/// Une ligne `cle = valeur` de `[metadata]` : la clé nue, ou citée sans échappement (les lignes « checksum … » de
/// la v1), et la valeur en chaîne simple. Toute autre forme (une chaîne sur plusieurs lignes qui cacherait un
/// `[[package]]`) : `None`.
fn ligne_de_metadata(ligne: &str) -> Option<()> {
    let (cle, valeur) = ligne.split_once(" = ")?;
    let nue = !cle.is_empty()
        && cle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let citee = cle
        .strip_prefix('"')
        .and_then(|c| c.strip_suffix('"'))
        .is_some_and(|c| !c.contains(['"', '\\']));
    (nue || citee).then_some(())?;
    valeur_toml(valeur).map(|_| ())
}

/// Les paquets de crates.io d'un `Cargo.lock`, lu ligne par ligne : chaque `[[package]]` (et `[root]`, lu comme
/// lui) et ses clés `name`, `version` et `source` (les autres, et les tableaux sur plusieurs lignes, sont ignorés).
/// Ce que Cargo n'écrit pas, même valide en TOML (clé citée, en-tête commenté ou inconnu, valeur suivie d'un
/// commentaire, ligne sans « = »), rend le fichier illisible, dit comme tel : jamais un paquet sauté en silence. Hors
/// d'un paquet aussi : avant le premier en-tête, seul `version = <chiffres>` ; sous `[metadata]`, des chaînes
/// simples ; `[[patch.unused]]` a les clés d'un paquet, lues puis laissées. `None` : ce n'est pas un `Cargo.lock`
/// (pas d'UTF-8, trop de lignes ou de paquets, une clé en double, d'une autre forme ou illisible).
pub(crate) fn cargo_lock(octets: &[u8]) -> Option<Lu> {
    #[derive(Default)]
    struct EnCours<'a> {
        nom: Option<&'a str>,
        version: Option<&'a str>,
        source: Option<&'a str>,
        /// `[[patch.unused]]` : un correctif que Cargo n'a pas employé, rien d'installé.
        laisse: bool,
    }
    fn clore(lu: &mut Lu, p: Option<EnCours<'_>>) -> Option<()> {
        let Some(p) = p else { return Some(()) };
        if p.laisse {
            return Some(());
        }
        if !p.source.is_some_and(source_crates_io) {
            // Sans source : un membre du projet ou un chemin local. Une autre source (Git, registre privé) : distante,
            // non vérifiée.
            if p.source.is_some() {
                lu.distants = lu.distants.saturating_add(1);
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
    // Avant tout en-tête ; sinon, hors d'un paquet, c'est `[metadata]`.
    let mut debut = true;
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
            debut = false;
            if ligne == "[[package]]" || ligne == "[root]" {
                en_cours = Some(EnCours::default());
                vu_paquet = true;
            } else if ligne == "[[patch.unused]]" {
                en_cours = Some(EnCours {
                    laisse: true,
                    ..EnCours::default()
                });
            }
            continue;
        }
        let Some(p) = en_cours.as_mut() else {
            // Hors d'un paquet, rien n'est sauté sans être lu : un « package = [...] » en tête, ou une chaîne sur
            // plusieurs lignes sous [metadata], cacheraient un paquet que Cargo, lui, lit.
            if debut {
                let (cle, valeur) = ligne.split_once('=')?;
                let valeur = valeur.trim();
                (cle.trim() == "version" && !valeur.is_empty() && valeur.bytes().all(|b| b.is_ascii_digit()))
                    .then_some(())?;
            } else {
                ligne_de_metadata(ligne)?;
            }
            continue;
        };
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
    // Une sauvegarde interrompue au milieu du dernier tableau n'est pas un inventaire complet.
    if dans_tableau {
        return None;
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
    /// hôte que le registre, ou une adresse en clair ; `sans_forme` : l'hôte du registre, mais une adresse qui n'a
    /// pas la forme d'une archive (`%2d`, barre finale) : on ne sait pas ce que le registre y sert.
    Registre {
        archive: Option<(String, &'a str)>,
        miroir: bool,
        sans_forme: bool,
    },
    /// Un lien vers un dossier, `file:` : rien à télécharger, pas un paquet du registre qui aurait le même nom.
    Locale,
    /// Un dépôt Git (`git+…`, `github:…`) : distant, non jugé.
    Distante,
    /// Une adresse http(s) d'un autre hôte, sans la forme d'une archive de registre : jugée par le nom et la version
    /// de l'entrée s'ils se lisent (comme un miroir), sinon distante.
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
            sans_forme: false,
        },
        Some(r) if r.starts_with("https://") || r.starts_with("http://") => {
            let registre =
                r.starts_with("https://registry.npmjs.org/") || r.starts_with("https://registry.yarnpkg.com/");
            match archive_npm(r) {
                Some(a) => Origine::Registre {
                    archive: Some(a),
                    miroir: !registre,
                    sans_forme: false,
                },
                None if registre => Origine::Registre {
                    archive: None,
                    miroir: false,
                    sans_forme: true,
                },
                None => Origine::Inconnue,
            }
        }
        Some(r) if r.starts_with("file:") || !r.contains(':') => Origine::Locale,
        Some(_) => Origine::Distante,
    }
}

impl Lu {
    /// Une entrée de npm `nom`@`version` venue de `origine` : jugée sous son nom, et sous celui de son archive s'il
    /// diffère (comme sa version).
    fn poser_npm(&mut self, nom: &str, version: Option<&str>, origine: Origine<'_>) -> Option<()> {
        match origine {
            Origine::Locale => {
                self.hors_registre = self.hors_registre.saturating_add(1);
                Some(())
            }
            Origine::Distante => {
                self.distants = self.distants.saturating_add(1);
                Some(())
            }
            // Un hôte inconnu : jugée par son nom quand il se lit (plus de noms comparés, jamais moins), dite.
            Origine::Inconnue => {
                if let Some(p) = version.and_then(|v| paquet(Ecosysteme::Npm, nom, Some(v))) {
                    self.miroirs = self.miroirs.saturating_add(1);
                    self.poser(Some(p))
                } else {
                    self.distants = self.distants.saturating_add(1);
                    Some(())
                }
            }
            Origine::Registre {
                archive,
                miroir,
                sans_forme,
            } => {
                if miroir {
                    self.miroirs = self.miroirs.saturating_add(1);
                }
                if sans_forme {
                    self.discordants = self.discordants.saturating_add(1);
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
/// `dependencies` (imbriquées) seulement sans lui ; `packages` d'une autre forme qu'un objet : illisible. Un alias
/// (`"name"` dans l'entrée) est jugé sous le nom du vrai paquet ; une archive (`resolved`) d'un autre nom aussi. `None` : ce n'est pas un fichier de verrouillage de npm lisible (JSON
/// trop imbriqué compris : serde refuse au-delà de 128 niveaux), ou plus de `OUVRANTS_MAX` objets et tableaux.
pub(crate) fn package_lock(octets: &[u8]) -> Option<Lu> {
    // Le pic de l'analyse dépend de la forme, pas de la taille : borné avant elle (`OUVRANTS_MAX`).
    if trop_d_ouvrants(octets) {
        return None;
    }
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
            // Une section absente est permise. Une section illisible peut cacher tout un sous-arbre.
            // En largeur, avec une pile bornée par le nombre de paquets : aucune récursion.
            let mut pile: Vec<&serde_json::Map<String, Value>> = Vec::new();
            if let Some(d) = racine.get("dependencies") {
                pile.push(d.as_object()?);
            }
            while let Some(deps) = pile.pop() {
                for (nom, entree) in deps {
                    let Some(e) = entree.as_object() else {
                        lu.poser(None)?;
                        continue;
                    };
                    if let Some(d) = e.get("dependencies") {
                        if pile.len() >= PAQUETS_MAX {
                            return None;
                        }
                        pile.push(d.as_object()?);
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
                    // « github:… », « file:… », une adresse : pas une version du registre, comptée (locale, distante).
                    if let Some(v) = version.filter(|v| !v.starts_with(|c: char| c.is_ascii_digit())) {
                        if v.starts_with("file:") {
                            lu.hors_registre = lu.hors_registre.saturating_add(1);
                        } else {
                            lu.distants = lu.distants.saturating_add(1);
                        }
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
/// (`nom @ adresse`) sont laissés : ils ne viennent pas de PyPI. Les lignes continuées sont jointes comme pip le fait
/// (`join_lines`), et la dernière ligne aussi est lue. `None` : pas de l'UTF-8, trop de lignes ou de paquets, ou un
/// texte que pip ne coupe pas comme nous (voir `coupe_comme_pip`).
pub(crate) fn requirements(octets: &[u8]) -> Option<Lu> {
    let mut lu = Lu::default();
    let mut ligne_entiere = String::new();
    let texte = texte(octets)?;
    let declare_utf8 = coupe_comme_pip(texte)?;
    lu.codage_non_declare = !declare_utf8 && !octets.starts_with(b"\xef\xbb\xbf") && lu_selon_la_langue(texte);
    for brute in texte.lines() {
        // Comme `join_lines` de pip (req_file.py, le même code en 24.0 et en 26.2.2) : une ligne qui finit par « \ »
        // et n'est pas un commentaire continue sur la suivante, privée de TOUTES ses barres inverses aux deux bouts
        // (`line.strip("\\")` : « \nom==1\ » est le paquet « nom==1 » pour pip, jamais un chemin) ; un commentaire
        // est joint après une espace, pour rester un commentaire.
        let commentaire = commentaire_pour_pip(brute);
        if brute.ends_with('\\') && !commentaire {
            let debut = brute.trim_matches('\\');
            if ligne_entiere.len().saturating_add(debut.len()) > 64 << 10 {
                return None;
            }
            ligne_entiere.push_str(debut);
            continue;
        }
        if commentaire {
            ligne_entiere.push(' ');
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

/// Un blanc de Python (`str.isspace`, `\s` de `re`) : ceux de Rust, plus \x1c à \x1f.
fn blanc_python(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

/// `str.strip()` de Python, que pip passe sur chaque ligne (`ignore_comments`) : les blancs de Python ôtés aux deux
/// bouts (\x1f compris, que `trim` de Rust garde). La seule coupe des blancs du lecteur de `requirements.txt`.
fn rogner(t: &str) -> &str {
    t.trim_matches(blanc_python)
}

/// Une ligne de commentaire pour pip (`COMMENT_RE.match`, `(^|\s+)#`) : « # » après des blancs de Python.
fn commentaire_pour_pip(ligne: &str) -> bool {
    ligne.trim_start_matches(blanc_python).starts_with('#')
}

/// pip coupe les lignes comme Python (`splitlines` : aussi « \r » seul, \x0b, \x0c, \x1c à \x1e, U+0085, U+2028,
/// U+2029) et décode le fichier selon un commentaire « coding: » de ses deux premières lignes (PEP 263) : un paquet
/// caché derrière un commentaire pour nous serait installé par lui. `None` : la forme n'est pas reconnue (dite) ;
/// sinon, si une déclaration utf-8 a été lue.
fn coupe_comme_pip(texte: &str) -> Option<bool> {
    let fin_de_ligne_etrangere = texte.char_indices().any(|(i, c)| match c {
        '\r' => texte.as_bytes().get(i.saturating_add(1)) != Some(&b'\n'),
        '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}' => true,
        _ => false,
    });
    // Comme `PEP263_ENCODING_RE.search` de pip (`rb"coding[:=]\s*([-\w.]+)"`, sur des octets : `\s` et `\w` ASCII
    // seulement) : identique sur l'occurrence lue, fermé sur le reste. Plus d'une occurrence dans les deux premières
    // lignes, un nom vide (pip passerait à l'occurrence suivante) ou un autre codage que l'UTF-8 : refusé.
    let declarations: Vec<&str> = texte
        .split('\n')
        .take(2)
        .filter(|ligne| ligne.starts_with('#'))
        .flat_map(|ligne| {
            ligne
                .match_indices("coding")
                .filter_map(|(i, m)| ligne.get(i.saturating_add(m.len())..)?.strip_prefix([':', '=']))
        })
        .collect();
    let utf8 = match declarations.as_slice() {
        [] => false,
        [nom] => {
            let nom: String = nom
                .trim_start_matches([' ', '\t', '\r', '\x0b', '\x0c'])
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            matches!(nom.to_ascii_lowercase().as_str(), "utf-8" | "utf8" | "utf_8").then_some(true)?
        }
        _ => return None,
    };
    (!fin_de_ligne_etrangere).then_some(utf8)
}

/// Sans BOM ni déclaration, pip 24.0 décode selon la langue du poste (`auto_decode` :
/// `locale.getpreferredencoding`, cp1252 sous Windows avant Python 3.15) ; pip 26 essaie l'UTF-8 d'abord. Les octets
/// ASCII restent les mêmes dans ces pages de codes, et « # », les blancs ASCII et « \n » ne sont jamais le second
/// octet d'un caractère à deux octets (cp932, cp936…) ; « \ » peut l'être. Ce qui précède le « # » d'un commentaire,
/// s'il est tout en ASCII, est donc lu pareil, et ce commentaire aussi. Vrai, donc lu autrement par un pip ancien,
/// sans imiter les pages de codes : un octet non ASCII avant le « # » du commentaire (trouvé comme
/// `sans_commentaire`, la suite de blancs comprise : un blanc Unicode n'en est pas un en cp1252), ou sur toute la
/// ligne sans commentaire ; une ligne non ASCII finie par « \ » (sa barre peut être avalée, et pip joint une ligne à
/// commentaire de fin) ; l'octet 0x85 n'importe où (une fin de ligne en latin-1).
fn lu_selon_la_langue(texte: &str) -> bool {
    texte.as_bytes().contains(&0x85)
        || texte.split('\n').any(|ligne| {
            let ligne = ligne.strip_suffix('\r').unwrap_or(ligne);
            let avant = ligne.get(..commentaire(ligne).map_or(ligne.len(), |(_, diese)| diese));
            !ligne.is_ascii() && (!avant.is_some_and(str::is_ascii) || ligne.ends_with('\\'))
        })
}

impl Lu {
    /// Une ligne entière d'un `requirements.txt` : un renvoi, un paquet, ou rien. Une ligne d'options que nous ne
    /// lisons pas comme pip (`options_refusees`), ou toute ligne à variable (`${`), est comptée à part
    /// (`options_ecartees`) : jamais rien.
    fn poser_ligne(&mut self, ligne: &str) -> Option<()> {
        // pip développe `${NOM}` sur TOUTE ligne, une fois le commentaire ôté (`expand_env_variables`) : un nom, une
        // version, une adresse ou une option peut en naître. Écartée, sans imiter pip, à part des paquets refusés.
        if options_refusees(ligne) || sans_commentaire(ligne).contains("${") {
            self.options_ecartees = self.options_ecartees.saturating_add(1);
            return Some(());
        }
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
            Exigence::Locale => {
                self.hors_registre = self.hors_registre.saturating_add(1);
                Some(())
            }
            Exigence::Distante => {
                self.distants = self.distants.saturating_add(1);
                Some(())
            }
            Exigence::Rien => Some(()),
        }
    }
}

/// Les options longues de pip qui renvoient à un autre fichier, à une installation modifiable ou à un autre index :
/// optparse accepte aussi leurs abréviations sans ambiguïté (« --requirem », lu dans `_match_abbrev`, Python 3.11 à
/// 3.15, pour pip 24.0 et 26.2.2), que nous ne suivons pas.
const OPTIONS_LONGUES: [&str; 7] = [
    "--requirement",
    "--constraint",
    "--editable",
    "--index-url",
    "--extra-index-url",
    "--pypi-url",
    "--find-links",
];

/// Une ligne d'options que pip lit autrement que nous, fermée sur l'inconnu. pip coupe toute ligne qui commence par
/// un tiret en mots (shlex) et la donne à optparse, qui prend chaque option où qu'elle soit et accepte une forme
/// longue abrégée : `--pre -r autre.txt` installe autre.txt, `--requirem autre.txt` aussi. Nous ne lisons qu'une
/// option, en tête : une ligne qui en porte plus d'une, ou une abréviation de `OPTIONS_LONGUES`, est refusée (comptée
/// à part). shlex ôte aussi guillemets et barres inverses où qu'ils soient dans un mot (`-"r"` est `-r`, `-\r` aussi) :
/// une ligne d'options qui en porte est refusée sans imiter shlex. Refusés aussi, sans imiter pip : un caractère de
/// contrôle autre que la tabulation (`${`, lui, l'est sur toute ligne : `poser_ligne`), et des mots en trop,
/// qu'optparse jette sans rien dire (`-r base.txt x` renvoie à base.txt, pas à « base.txt x ») : plus d'un mot après
/// l'option, ou un mot après une forme collée (`-rbase.txt x`, `--requirement=base.txt x`).
fn options_refusees(ligne: &str) -> bool {
    let ligne = rogner(sans_commentaire(ligne));
    if !ligne.starts_with('-') {
        return false;
    }
    if ligne.contains(['\'', '"', '\\']) || ligne.chars().any(|c| c.is_control() && c != '\t') {
        return true;
    }
    let mots: Vec<&str> = ligne.split([' ', '\t']).filter(|m| !m.is_empty()).collect();
    let options = mots.iter().filter(|m| m.starts_with('-')).count();
    let abregee = |mot: &&str| {
        let nom = mot.split('=').next().unwrap_or(mot);
        nom.len() > 2
            && nom.starts_with("--")
            && OPTIONS_LONGUES
                .iter()
                .any(|o| o.len() > nom.len() && o.starts_with(nom))
    };
    let collee = mots.first().is_some_and(|o| match o.strip_prefix("--") {
        Some(longue) => longue.contains('='),
        None => o.chars().count() > 2,
    });
    let valeurs = mots.len().saturating_sub(1);
    options > 1 || mots.iter().any(abregee) || valeurs > 1 || (collee && valeurs > 0)
}

/// La ligne sans son commentaire, coupée comme `COMMENT_RE.sub` de pip (`(^|\s+)#.*$`) : au premier « # » en début
/// de ligne ou précédé d'un blanc de Python, depuis le début de cette suite de blancs (« # » collé à un mot n'en est
/// pas un, PEP 508). La seule coupe du commentaire, pour les options, les renvois et les exigences.
fn sans_commentaire(ligne: &str) -> &str {
    ligne
        .get(..commentaire(ligne).map_or(ligne.len(), |(blancs, _)| blancs))
        .unwrap_or("")
}

/// Le commentaire de `sans_commentaire` : le début de la suite de blancs qui le précède, et la place de son « # ».
fn commentaire(ligne: &str) -> Option<(usize, usize)> {
    let mut blancs: Option<usize> = None;
    for (i, c) in ligne.char_indices() {
        if c == '#' && (i == 0 || blancs.is_some()) {
            return Some((blancs.unwrap_or(0), i));
        }
        if !blanc_python(c) {
            blancs = None;
        } else if blancs.is_none() {
            blancs = Some(i);
        }
    }
    None
}

/// La valeur d'une option en tête de ligne, comme optparse la lit après shlex : derrière une forme longue, le reste
/// sans le « = » collé ; derrière une forme courte, le reste tel quel (`-r=x` nomme « =x »). Les blancs qui séparent
/// l'option de sa valeur sont ceux de shlex (espace, tabulation), pas tous ceux de Python ; ceux de la fin sont déjà
/// ôtés par `rogner`, chez chaque appelant.
fn valeur<'a>(ligne: &'a str, longues: &[&str], courtes: &[&str]) -> Option<&'a str> {
    let reste = match longues.iter().find_map(|o| ligne.strip_prefix(o)) {
        Some(r) => r.strip_prefix('=').unwrap_or(r),
        None => courtes.iter().find_map(|o| ligne.strip_prefix(o))?,
    };
    Some(reste.trim_start_matches([' ', '\t']))
}

/// Une option de pip qui nomme un autre index que PyPI (`--index-url`, `-i`, `--pypi-url`, `--extra-index-url`,
/// `--find-links`, `-f`) ; l'index de PyPI lui-même n'en est pas un autre.
fn autre_index(ligne: &str) -> bool {
    let Some(reste) = valeur(
        rogner(ligne),
        &["--index-url", "--extra-index-url", "--find-links", "--pypi-url"],
        &["-i", "-f"],
    ) else {
        return false;
    };
    let valeur = reste.split_whitespace().next().unwrap_or("");
    !matches!(
        valeur.trim_end_matches('/'),
        "https://pypi.org/simple" | "https://pypi.python.org/simple"
    )
}

/// Ce que dit une ligne de `requirements.txt`.
enum Exigence {
    /// Vide, commentaire, option.
    Rien,
    /// Un paquet local, hors de PyPI : un chemin, `-e .`, `nom @ file:…`, une archive nommée par son fichier.
    Locale,
    /// Un paquet distant, hors de PyPI : une adresse, un dépôt Git (`-e git+…`, `nom @ https://…`) : non vérifié.
    Distante,
    /// Un paquet de PyPI ; `None` : d'une forme refusée (compté).
    Paquet(Option<Paquet>),
}

/// Le fichier nommé par un renvoi de pip (`-r x`, `-rx`, `--requirement x`, `--requirement=x`, et `-c` pour les
/// contraintes, dont les noms sont jugés aussi), tel qu'écrit, sans son commentaire ; `-r=x` nomme « =x » (`valeur`).
fn renvoi(ligne: &str) -> Option<&str> {
    let ligne = rogner(sans_commentaire(ligne));
    let cible = valeur(ligne, &["--requirement", "--constraint"], &["-r", "-c"])?;
    (!cible.is_empty()).then_some(cible)
}

/// Une cible qui n'est pas un fichier de ce disque : distante. Jugée sur son début (son schéma), jamais sur ce qu'elle
/// contient plus loin (« https://h/p.whl#x=file:// » est téléchargé par pip) : locale seulement si elle commence par
/// `file:` (casse ignorée) ou n'a aucun schéma. Un schéma d'un gestionnaire de versions (`vcs+…:`, comme
/// `bzr+lp:projet`, sans « // ») est distant aussi, comme `git:`, `hg:`, `svn:` et `bzr:` sans « + », et `http:`,
/// `https:` et `ftp:` sans « // » (`http:/hôte/x.whl`), guillemets et barres inverses de tête ôtés d'abord (shlex les
/// ôte). Sous Windows, pip tire d'un partage réseau un chemin UNC
/// (`\\hôte\…`, `//hôte/…`) et `file://hôte/…` (`url_to_path`) : distants sur toutes les plateformes, comme
/// `file:////hôte/…` (`url2pathname`).
fn distante(cible: &str) -> bool {
    let cible = rogner(cible).trim_start_matches(['\'', '"']);
    if partage(cible) {
        return true;
    }
    let cible = cible.trim_start_matches('\\');
    let fichier = debut_sans_casse(cible, "file:");
    if let Some(reste) = cible.get(5..).filter(|_| fichier) {
        // Sous Windows, `urlsplit` ôte tabulation, CR et LF (`file:/<TAB>/hôte`) et `url2pathname` décode les
        // « %XX » (`file:%5C%5Chôte`) : un hôte ou un chemin UNC peut naître après notre lecture. Fermé, sans imiter :
        // un caractère de contrôle, « %2F » ou « %5C » (casse ignorée) rend la cible distante ; les autres « % » non.
        let reste_min = reste.to_ascii_lowercase();
        if reste.chars().any(char::is_control) || reste_min.contains("%2f") || reste_min.contains("%5c") {
            return true;
        }
        // L'hôte d'une adresse `file:` : jusqu'au premier « / », « ? » ou « # » (`urlsplit`) ; pip ne garde que
        // vide et « localhost ».
        let (hote, chemin) = match reste.strip_prefix("//") {
            Some(r) => r.split_at(r.find(['/', '?', '#']).unwrap_or(r.len())),
            None => ("", reste),
        };
        if !(hote.is_empty() || hote == "localhost") || partage(chemin) {
            return true;
        }
    }
    let schema_vcs = cible.split_once(':').is_some_and(|(schema, _)| {
        schema.contains('+')
            && schema.starts_with(|c: char| c.is_ascii_alphabetic())
            && schema
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    // `-e git:dépôt` : pip préfixe le nom du gestionnaire (`_parse_pip_syntax_editable`, casse ignorée), un clone.
    // `http:`, `https:` et `ftp:` sans « // » : un lien pour pip sur une ligne sans `-e` (`is_url`) ; sous `-e`, pip
    // n'y lit qu'un dossier local de ce nom ou refuse la ligne : distante aussi, du côté fermé.
    let vcs_nu = ["git:", "hg:", "svn:", "bzr:", "http:", "https:", "ftp:"]
        .iter()
        .any(|v| debut_sans_casse(cible, v));
    schema_vcs || vcs_nu || cible.contains("git+") || (cible.contains("://") && !fichier)
}

/// Un chemin UNC de Windows : deux séparateurs en tête (« \\ », « // », ou mêlés).
fn partage(chemin: &str) -> bool {
    chemin.chars().take(2).filter(|c| matches!(c, '/' | '\\')).count() == 2
}

/// `texte` commence par `debut`, casse ASCII ignorée.
fn debut_sans_casse(texte: &str, debut: &str) -> bool {
    texte.get(..debut.len()).is_some_and(|d| d.eq_ignore_ascii_case(debut))
}

/// La cible d'une référence directe (`nom @ cible`, `nom[extras] @ cible`), sinon l'exigence entière (une adresse nue).
fn cible_directe(exigence: &str) -> &str {
    let fin_nom = exigence
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(exigence.len());
    let mut reste = exigence.get(fin_nom..).unwrap_or("").trim_start_matches(blanc_python);
    if let Some(apres) = reste.strip_prefix('[') {
        reste = apres
            .split_once(']')
            .map_or("", |(_, r)| r.trim_start_matches(blanc_python));
    }
    reste.strip_prefix('@').unwrap_or(exigence)
}

/// Les fins d'un fichier que pip prend pour une archive locale, jamais pour un nom de PyPI (`ARCHIVE_EXTENSIONS` de
/// pip 24.0 et 26.2.2).
const ARCHIVES_DE_PIP: [&str; 12] = [
    ".zip",
    ".whl",
    ".tar.gz",
    ".tgz",
    ".tar",
    ".tar.bz2",
    ".tbz",
    ".tar.xz",
    ".txz",
    ".tlz",
    ".tar.lz",
    ".tar.lzma",
];

/// Le chemin sans son `[extras]` final, comme `strip_extras` de pip (`^(.+)(\[[^\]]+\])$`) : seulement si la chaîne
/// finit par « ] », après un « [ » suivi d'au moins un caractère sans « ] », lui-même après au moins un caractère ;
/// les blancs de fin de la partie gardée ôtés, comme le `rstrip()` de pip 26 (`p.zip [x]` est une archive).
fn sans_extras(chemin: &str) -> &str {
    chemin
        .strip_suffix(']')
        .and_then(|c| c.rsplit_once('['))
        .filter(|(avant, extras)| !avant.is_empty() && !extras.is_empty() && !extras.contains(']'))
        .map_or(chemin, |(avant, _)| avant.trim_end_matches(blanc_python))
}

/// Une ligne de `requirements.txt`.
fn exigence(ligne: &str) -> Exigence {
    exigence_ou_rien(ligne).unwrap_or(Exigence::Rien)
}

fn exigence_ou_rien(ligne: &str) -> Option<Exigence> {
    let ligne = rogner(sans_commentaire(ligne));
    if ligne.starts_with("-e") || ligne.starts_with("--editable") || ligne.starts_with(['.', '/', '\\']) {
        let cible = valeur(ligne, &["--editable"], &["-e"]).unwrap_or(ligne);
        return Some(if distante(cible) {
            Exigence::Distante
        } else {
            Exigence::Locale
        });
    }
    if ligne.is_empty() || ligne.starts_with(['#', '-']) {
        return None;
    }
    // Les marqueurs d'environnement (« ; python_version < "3.9" ») ne changent ni le nom ni la version : coupés avant
    // de chercher une adresse (une adresse dans un marqueur ne fait pas une référence directe).
    let exigence = rogner(ligne.split(';').next()?);
    // Une adresse (« :// », schéma distant, `file:`) : pip n'y coupe le marqueur qu'à « ; » suivi d'une espace
    // (`is_url`) et lit sinon la ligne entière (`file://;hôte/partage/p.whl` : sous Windows, un partage). Un « ; »
    // collé, coupé ici, rend l'adresse distante, du côté fermé, sans imiter pip.
    let adresse = exigence.contains("://") || distante(exigence) || debut_sans_casse(exigence, "file:");
    if adresse
        && ligne
            .split_once(';')
            .is_some_and(|(_, marqueur)| !marqueur.starts_with(' '))
    {
        return Some(Exigence::Distante);
    }
    // Un schéma `vcs+…:` sans « // » (`bzr+lp:projet`) est un lien pour pip, pas le paquet « bzr ».
    if exigence.contains("://") || distante(exigence) {
        return Some(if distante(cible_directe(exigence)) {
            Exigence::Distante
        } else {
            Exigence::Locale
        });
    }
    // `file:` sans « // » (`file:paquet`) : un lien local pour pip (`is_url`, schéma « file »), pas le paquet « file ».
    if debut_sans_casse(exigence, "file:") {
        return Some(Exigence::Locale);
    }
    // pip coupe les options (`--config-settings=a=b.zip`) avant de lire l'exigence, puis juge la fin d'archive avant
    // le nom, un `[extras]` final ôté (`strip_extras`), casse ignorée, sur toute sa liste (`is_archive_file`) :
    // `p.zip[x]`, `p.zip [x]` et `p[x.zip` sont des fichiers locaux. Le fichier passe aussi avant la lecture d'un
    // « @ » qui ne suit pas le nom (`p==1.0@~x.zip[x]`, s'il existe) : (b) locale, même avec ce « @ ». La coupe des
    // options se fait à l'espace seule, comme pip (`line.split(" ")`) : un blanc Unicode (U+00A0) ne cache pas la fin
    // de la ligne. Les espaces de fin ôtées ensuite, comme `name.strip()` de pip (`p.zip  --hash=…`, une ligne
    // continuée : une archive).
    let sans_options = exigence
        .split(' ')
        .take_while(|m| !m.starts_with('-'))
        .collect::<Vec<_>>()
        .join(" ")
        .trim_end_matches(' ')
        .to_ascii_lowercase();
    let fin_d_archive = ARCHIVES_DE_PIP.iter().any(|f| sans_extras(&sans_options).ends_with(f));
    // Une adresse distante après le premier « @ », où qu'il soit (`nom @ git:x.zip`, `p==1.0@git:x.zip/`) : toujours
    // distante, jamais un nom ; sauter les règles suivantes laissait la ligne finir en nom de PyPI.
    if exigence.split_once('@').is_some_and(|(_, apres)| distante(apres)) {
        return Some(Exigence::Distante);
    }
    // (a) pip ne coupe une ligne qu'à l'espace (`break_args_options`) et `urlsplit` ôte tabulation, CR et LF d'une
    // adresse (`fi<TAB>le:`) : un caractère de contrôle hors des bords, tabulation comprise, écarte la ligne de
    // paquet, sans imiter pip, comme `options_refusees` pour une ligne d'options. Une adresse distante (plus haut)
    // le reste. Jugé sur l'exigence, marqueur coupé : pip le coupe au premier « ; » et y accepte une tabulation
    // (`p==1.0<TAB>; python_version < "3.9"`) ; le nom ne peut pas naître après lui.
    if exigence.chars().any(char::is_control) {
        return Some(Exigence::Paquet(None));
    }
    // Une référence directe (`nom @ cible`, `nom[extras] @ cible`) : jugée avant (b) et la règle du « / »
    // (`nom @ vendor/x`, `nom @ http:/hôte/x.whl`, `nom @ git@hôte:org/dépôt`). Locale seulement vers un `file:`
    // local ; distante sinon, du côté fermé : une cible que nous ne reconnaissons pas reste en réserve, jamais en
    // simple note.
    // `cible_directe` rend l'exigence entière hors d'une référence (`p==1.0@~x.zip[x]` : le « @ » ne suit pas le nom).
    let cible = cible_directe(exigence);
    let nom_en_tete = exigence.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if nom_en_tete && cible.len() != exigence.len() {
        let cible = cible.trim_start_matches(blanc_python);
        return Some(if debut_sans_casse(cible, "file:") && !distante(cible) {
            Exigence::Locale
        } else {
            Exigence::Distante
        });
    }
    if fin_d_archive {
        return Some(Exigence::Locale);
    }
    // Un « / » ou un « \ » n'importe où avant les options : un chemin pour pip (`_looks_like_path`), qui installe le
    // dossier s'il existe (`requests==2.31.0/`, `a b/`) ; aucun nom, extra ni version de PEP 508 n'en porte. Après les
    // adresses distantes (`p==1.0@//hôte/x`, un partage), après (a) (`fi<TAB>le:\\hôte\p`) et après une référence
    // directe (`nom @ vendor/x` : distante).
    if sans_options.contains(['/', '\\']) {
        return Some(Exigence::Locale);
    }
    // (c) Le filet : une extension d'archive ailleurs qu'à la fin, suivie d'un signe hors lettres et chiffres
    // (`x.zip-autre`, `p==1.0@~x.zip#y`), est une forme que nous ne jugeons pas : écartée. Suivie d'une lettre,
    // elle fait partie d'un nom (`backports.tarfile`). Mesuré le 3 déc. 2026 sur l'index de PyPI (956 249 noms) :
    // deux noms seulement portent une extension suivie d'un autre signe, aucun courant. Pas compté (il faudrait le
    // réseau) : les noms qui FINISSENT par une extension, écartés ici quand la ligne les fait suivre de « == » ou
    // « [ » (`nom.tar==1.0`) ; sans version, ils sont locaux par (b), comme chez pip.
    let au_milieu = ARCHIVES_DE_PIP.iter().any(|f| {
        sans_options.match_indices(f).any(|(i, _)| {
            sans_options
                .get(i.saturating_add(f.len())..)
                .and_then(|apres| apres.chars().next())
                .is_some_and(|c| !c.is_ascii_alphanumeric())
        })
    });
    if au_milieu {
        return Some(Exigence::Paquet(None));
    }
    let fin_nom = exigence
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(exigence.len());
    let nom = exigence.get(..fin_nom)?;
    let mut reste = exigence.get(fin_nom..)?.trim_start_matches(blanc_python);
    if nom.is_empty() {
        return Some(Exigence::Paquet(None));
    }
    if let Some(apres) = reste.strip_prefix('[') {
        // Un « [ » sans « ] » : une forme refusée, écartée (jamais rien sur une ligne de paquet).
        let Some((_, r)) = apres.split_once(']') else {
            return Some(Exigence::Paquet(None));
        };
        reste = r.trim_start_matches(blanc_python);
    }
    // Un chemin sans « ./ » (`vendor/paquet`, `C:\x`) : pas PyPI (la référence directe est jugée plus haut).
    if reste.starts_with(['/', '\\']) || reste.starts_with(":\\") || reste.starts_with(":/") {
        return Some(Exigence::Locale);
    }
    let reste = reste
        .strip_prefix('(')
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or(reste);
    let reste = rogner(reste);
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
    // Liste blanche avant tout nom de PyPI : le texte avant les options (nom, extras, version, le marqueur déjà coupé)
    // n'a que des signes de PEP 508 et de packaging (lettres et chiffres ASCII, `. _ -`, l'espace, `[ ] ,`,
    // `< > = ! ~ * + ( )`). Tout autre signe (blanc Unicode, « : », « % », « # », « @ » qui ne suit pas le nom) : une
    // forme que nous ne jugeons pas, écartée et dite, jamais un nom de PyPI. Seule forme légitime perdue : `===` suivi
    // d'un texte libre à signes rares.
    let pep_508 = |c: char| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '.' | '_' | '-' | ' ' | '[' | ']' | ',' | '<' | '>' | '=' | '!' | '~' | '*' | '+' | '(' | ')'
            )
    };
    if !sans_options.chars().all(pep_508) {
        return Some(Exigence::Paquet(None));
    }
    // Une option modifiable après le nom (`requests==2.31.0 -e x`, `--editable=x`) : pip 26 installe alors le nom
    // lui-même comme un dossier local modifiable, s'il existe (`is_editable` vrai même avec un nom). La partie
    // options est coupée comme pip (`break_args_options`) : sur la ligne entière, commentaire ôté (le marqueur ne la
    // cache pas), depuis le premier mot qui commence par « - ». shlex y ôte guillemets et barres inverses (`-"e"`,
    // `-\e`) et coupe aussi à la tabulation : un guillemet, une barre inverse ou un mot `-e…` ou `--e…` (abréviations
    // de `--editable` comprises) écarte la ligne, sans imiter pip.
    let partie_options = ligne
        .split(' ')
        .skip_while(|m| !m.starts_with('-'))
        .collect::<Vec<_>>()
        .join(" ");
    if partie_options.contains(['\'', '"', '\\'])
        || partie_options
            .split(blanc_python)
            .any(|m| m.starts_with("-e") || m.starts_with("--e"))
    {
        return Some(Exigence::Paquet(None));
    }
    // Une version d'une forme refusée (« ==v1.0 ») : le nom reste jugé, sa version non fixée.
    Some(Exigence::Paquet(
        paquet(Ecosysteme::PyPI, nom, version).or_else(|| paquet(Ecosysteme::PyPI, nom, None)),
    ))
}

/// Plus de `OUVRANTS_MAX` octets « { » et « [ » : un `package-lock.json` refusé avant l'analyse (`package_lock`), dit
/// à part d'une forme non reconnue.
pub(crate) fn trop_d_ouvrants(octets: &[u8]) -> bool {
    octets.iter().filter(|o| matches!(o, b'{' | b'[')).count() > OUVRANTS_MAX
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
    fn dernier_tableau_cargo_interrompu() {
        let debut = r#"[[package]]
name = "exemple"
version = "1.0.0"
source = "sparse+https://index.crates.io/"
dependencies = ["#;
        for fin in ["", "\n", "\n \"outil\",", "\n \"outil\",\n"] {
            assert_eq!(cargo_lock(format!("{debut}{fin}").as_bytes()), None);
        }
        assert_eq!(
            cargo_lock(format!("{debut}\n \"outil\",\n]").as_bytes())
                .unwrap()
                .paquets,
            [p(Ecosysteme::Crates, "exemple", Some("1.0.0"))]
        );
    }

    #[test]
    fn dependances_npm_de_forme_inconnue() {
        for autre in ["[]", "null", "1", "false", r#""inconnu""#] {
            let racine = format!(r#"{{"lockfileVersion":1,"dependencies":{autre}}}"#);
            assert_eq!(package_lock(racine.as_bytes()), None, "{autre}");
        }
        for fichier in [
            br#"{"lockfileVersion":1}"#.as_slice(),
            br#"{"lockfileVersion":1,"dependencies":{}}"#,
        ] {
            assert_eq!(package_lock(fichier), Some(Lu::default()));
        }
        // Le format récent se lit dans packages, même avec une ancienne section inutilisable.
        let moderne = br#"{"lockfileVersion":3,"dependencies":null,"packages":{"node_modules/a":{"version":"1.0.0"}}}"#;
        assert_eq!(
            package_lock(moderne).unwrap().paquets,
            [p(Ecosysteme::Npm, "a", Some("1.0.0"))]
        );
    }

    #[test]
    fn dependances_npm_imbriquees_de_forme_inconnue() {
        for autre in ["[]", "null", "1", "false", r#""inconnu""#] {
            let paquet = format!(
                r#"{{"lockfileVersion":1,"dependencies":{{"a":{{"version":"1.0.0","dependencies":{autre}}}}}}}"#
            );
            assert_eq!(package_lock(paquet.as_bytes()), None, "{autre}");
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
            // La forme du corpus de fuzzing : le paquet caché n'a pas de source à lui, c'est la clé inconnue seule
            // qui doit refuser (avec une source, la clé en double refusait déjà, et l'essai ne prouvait rien).
            CHAINE_LONGUE.to_string(),
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nedition = \"2024\"\n".to_string(),
            // Relecture de FM-4 (lecteurs-06) : `checksum` et `replace` aussi en chaîne simple, sinon la source
            // irait au mauvais paquet.
            "[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\nchecksum = \"\"\"\n[[package]]\nname = \"a\"\n\
             version = \"1.0.0\"\nreplace = \"\"\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
                .to_string(),
            // Relecture de FM-4 (lecteurs-01) : hors d'un paquet aussi, un tableau en ligne en tête ou une chaîne
            // sur plusieurs lignes sous [metadata] cacheraient un paquet que Cargo lit.
            "version = 4\npackage = [{ name = \"evil\", version = \"1.0.0\", source = \"registry+https://github.com/rust-lang/crates.io-index\" }]\n\n\
             [metadata]\nx = \"\"\"\n[[package]]\n[metadata]\n\"\"\"\n"
                .to_string(),
            format!("{}[metadata]\nx = 1\n", paquet_piege("[[package]]", "name", "\"a\"")),
            format!("{}[metadata]\n\"a\\u0062\" = \"c\"\n", paquet_piege("[[package]]", "name", "\"a\"")),
            format!("version = \"4\"\n{}", paquet_piege("[[package]]", "name", "\"a\"")),
            format!("{}[[patch.unused]]\nname = \"a\"\nedition = \"2024\"\n", paquet_piege("[[package]]", "name", "\"b\"")),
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
        assert_eq!(
            (l.hors_registre, l.distants),
            (0, 1),
            "source Git : distante, non vérifiée"
        );
        // [root] (v1) est un paquet comme un autre ; [[patch.unused]] n'installe rien ; [metadata] de la v1 se lit.
        let v1 = "[root]\nname = \"evil\"\nversion = \"1.0.0\"\n\
                  source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
                  [[patch.unused]]\nname = \"c\"\nversion = \"2.0.0\"\n\
                  source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
                  [metadata]\n\"checksum evil 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)\" = \"00\"\n";
        let l = cargo_lock(v1.as_bytes()).unwrap();
        assert_eq!(l.paquets, [p(Ecosysteme::Crates, "evil", Some("1.0.0"))]);
    }

    /// Les cas piégés du corpus de fuzzing (`fm4r2-*`, hors du dépôt) : là-bas, la cible ne prouve que l'absence de
    /// panique ; ici, chacun doit rendre le fichier illisible.
    const CHAINE_LONGUE: &str = "[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\nx = \"\"\"\n[[package]]\n\
                                 name = \"serde\"\nversion = \"1.0.0\"\ny = \"\"\"\n\
                                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

    #[test]
    fn pieges_du_corpus_illisibles() {
        for piege in [
            CHAINE_LONGUE,
            "[[package]]\nname = \"evil\"\nversion = \"1.0.0\"\n\
             \"\\u0073ource\" = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\ndependencies = [\"a\"] # x\n\n\
             [[package]]\nname = \"b\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
        ] {
            assert_eq!(cargo_lock(piege.as_bytes()), None, "{piege}");
        }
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
                p(Ecosysteme::Npm, "inconnu", Some("1.0.0")),
                p(Ecosysteme::Npm, "lodash", Some("4.17.21")),
                p(Ecosysteme::Npm, "piege-invente", Some("1.0.0")),
            ]
        );
        // Relecture de FM-4 (lecteurs-03) : l'adresse inconnue est jugée par le nom de son entrée, comme un miroir
        // (trois) ; le dépôt Git est distant, non vérifié (jamais une simple note).
        assert_eq!(
            (l.hors_registre, l.distants, l.discordants, l.ecartes, l.miroirs),
            (0, 1, 1, 0, 3)
        );
        let v1 = br#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","resolved":"https://example.invalid/a.tgz"},
            "b":{"version":"1.0.0","resolved":"https://registry.npmjs.org/c/-/c-1.0.0.tgz"},
            "d":{"resolved":"https://example.invalid/d.tgz"}
        }}"#;
        let l = package_lock(v1).unwrap();
        assert_eq!((l.miroirs, l.distants, l.discordants, l.paquets.len()), (1, 1, 1, 3));
        // Relecture de FM-4 (lecteurs-08) : l'hôte du registre, mais une adresse sans la forme d'une archive : on ne
        // sait pas ce qu'il y sert, dite comme une discordance.
        for adresse in [
            "https://registry.npmjs.org/evil/%2d/evil-1.0.0.tgz",
            "https://registry.npmjs.org/evil/-/evil-1.0.0%2etgz",
            "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz/",
        ] {
            let verrou = format!(
                r#"{{"lockfileVersion":3,"packages":{{"node_modules/evil":{{"version":"1.0.0","resolved":"{adresse}"}}}}}}"#
            );
            let l = package_lock(verrou.as_bytes()).unwrap();
            assert_eq!(
                (l.discordants, l.paquets.clone()),
                (1, vec![p(Ecosysteme::Npm, "evil", Some("1.0.0"))]),
                "{adresse}"
            );
        }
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
        // Le lien : local ; le dépôt Git : distant ; l'archive du registre d'une autre forme : discordante.
        assert_eq!((l.hors_registre, l.distants, l.discordants), (1, 1, 1));
        let v1 = br#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},
            "c":{"version":"npm:@portee/vrai@3.0.0"},
            "d":{"version":"github:x/y"},
            "e":{"version":"file:../e"},
            "f":{"version":"npm:alias-vide@"}
        }}"#;
        let l = package_lock(v1).unwrap();
        assert_eq!(
            (l.hors_registre, l.distants, l.ecartes),
            (1, 1, 1),
            "file: local, github: distant ; alias sans version écarté"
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
        for autre in ["[]", "null", "1", r#""x""#] {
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

    /// Campagne FM, run 1, point 5 : un `package-lock.json` valide qui dépasse d'un seul `OUVRANTS_MAX` objets et
    /// tableaux est illisible, avant l'analyse (le pic en dépend : 3,23 Gio mesurés pour 32 Mio d'objets à une clé) ;
    /// à la borne, il est lu. Les tableaux vides, que serde lit sans allocation, gardent l'essai léger.
    #[test]
    fn package_lock_borne_en_objets() {
        let verrou = |entete: &[u8], n: usize, element: &[u8]| -> Vec<u8> {
            let mut t = entete.to_vec();
            for i in 0..n {
                if i > 0 {
                    t.push(b',');
                }
                t.extend_from_slice(element);
            }
            t.extend_from_slice(b"]}");
            t
        };
        let entete = b"{\"lockfileVersion\":3,\"packages\":{},\"x\":[";
        let ouvrants = |t: &[u8]| t.iter().filter(|o| matches!(o, b'{' | b'[')).count();
        let a_la_borne = verrou(entete, OUVRANTS_MAX.saturating_sub(3), b"[]");
        assert_eq!(ouvrants(&a_la_borne), OUVRANTS_MAX);
        assert!(package_lock(&a_la_borne).is_some());
        let au_dela = verrou(entete, OUVRANTS_MAX.saturating_sub(2), b"[]");
        assert_eq!(ouvrants(&au_dela), OUVRANTS_MAX.saturating_add(1));
        assert_eq!(package_lock(&au_dela), None);
        // Des objets à une clé, la forme la plus chère : refusés sans être analysés.
        let objets = verrou(entete, OUVRANTS_MAX.saturating_sub(2), b"{\"\":0}");
        assert_eq!(package_lock(&objets), None);
    }

    /// Campagne FM, run 1, point 2 : pip lit chaque option d'une ligne d'options, où qu'elle soit, et une forme longue
    /// abrégée (optparse) ; nous ne lisons qu'une option en tête. Toute autre ligne d'options est écartée (une
    /// réserve), jamais rien : `--pre -r x` ne fait plus taire le fichier que pip installe.
    #[test]
    fn requirements_options_hors_tete_refusees() {
        let l =
            requirements(b"--pre -r depots.txt\n--requirem autre.txt\n--pre -e git+https://hote.example.invalid/x\n")
                .unwrap();
        assert_eq!((l.renvois.len(), l.options_ecartees, l.distants), (0, 3, 0));
        for ligne in [
            "--no-index '-r' depots.txt",
            "--no-index \\-r depots.txt",
            "-i https://pypi.org/simple -r depots.txt",
            "-r base.txt -c contraintes.txt",
            "--cons=contraintes.txt",
            "--edit git+https://hote.example.invalid/x",
            "--index-u https://hote.example.invalid/simple",
            "--extra-i https://hote.example.invalid/simple",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!((l.options_ecartees, l.renvois.len(), l.distants), (1, 0, 0), "{ligne}");
            assert!(!l.autre_index, "{ligne}");
        }
        // La forme exacte à une seule option garde son traitement : renvoi suivi, source distante, autre index, rien.
        let l = requirements(
            b"-r base.txt # -c pas-une-option\n--requirement=autre.txt\n-e git+https://hote.example.invalid/y\n\
              --index-url https://hote.example.invalid/simple\n--pre\n",
        )
        .unwrap();
        assert_eq!(l.renvois, ["base.txt", "autre.txt"]);
        assert_eq!((l.options_ecartees, l.distants, l.autre_index), (0, 1, true));
    }

    /// Campagne FM, run 1, point 3 : les lignes continuées jointes comme `join_lines` de pip, qui ôte toutes les barres
    /// inverses aux deux bouts. « \nom==6.6.6\ » est un paquet de PyPI pour pip : jugé, jamais « local » ; un renvoi
    /// écrit de même est suivi. Un commentaire qui suit une ligne continuée reste un commentaire. Un schéma `vcs+…:`
    /// sans « // » (`bzr+lp:`) est une source distante.
    #[test]
    fn requirements_jointes_comme_pip() {
        let l = requirements(b"\\nom-invente==6.6.6\\\n\n").unwrap();
        assert_eq!(l.paquets, [p(Ecosysteme::PyPI, "nom-invente", Some("6.6.6"))]);
        assert_eq!(l.hors_registre, 0);
        let l = requirements(b"\\-r depots.txt\\\n").unwrap();
        assert_eq!(
            (l.renvois.as_slice(), l.hors_registre),
            (["depots.txt".to_string()].as_slice(), 0)
        );
        let l = requirements(b"\\\\autre-invente\\\\\n==1.0\\\n# fin\n").unwrap();
        assert_eq!(l.paquets, [p(Ecosysteme::PyPI, "autre-invente", Some("1.0"))]);
        let l = requirements(b"-e bzr+lp:projet\n-e hg+https://hote.example.invalid/x\n-e ./local\n").unwrap();
        assert_eq!((l.distants, l.hors_registre), (2, 1));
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
        // Relecture de FM-4 (lecteurs-02) : pip coupe aussi à « \r » seul, \x0c… et suit « # coding: » ; un paquet
        // caché derrière un commentaire pour nous serait installé par lui : forme non reconnue.
        for piege in [
            &b"# x\revil-invente==1.0\n"[..],
            b"sain==1.0 #\x0cevil-invente==6.6.6\n",
            b"sain==1.0\n# x\xc2\x85evil-invente==6.6.6\n",
            b"# coding: utf-7\n# +AAo-evil-invente==6.6.6\n",
            b"#!/usr/bin/env x\n# -*- coding=unicode_escape -*-\n",
            // Passe finale (lecteurs-02) : pip prend le premier « coding » suivi de « : » ou « = ».
            b"# decoding notes, coding: utf-7\n# +AAo-evil-invente==6.6.6\n",
            b"# xcoding coding: utf-7\n# a +AAo-nom-invente==1.0\n",
        ] {
            assert!(requirements(piege).is_none(), "{piege:?}");
        }
        for sain in [
            &b"# -*- coding: utf-8 -*-\nsain==1.0\r\n"[..],
            b"# coding=UTF8\nsain==1.0\n",
            b"# encoding notes, coding: utf-8\nsain==1.0\n",
        ] {
            assert_eq!(
                requirements(sain).unwrap().paquets,
                [p(Ecosysteme::PyPI, "sain", Some("1.0"))]
            );
        }
    }

    /// Relecture de FM-4 (passe 7, lecteurs-01) : la déclaration de codage lue comme le motif d'octets de pip (blancs
    /// et lettres ASCII seulement), fermée sur le reste. Un blanc que pip ne saute pas (U+00A0, U+3000, \x1f) lui fait
    /// prendre l'occurrence suivante (latin-1, où l'octet 85 coupe la ligne) : refusé, seul (nom vide) comme suivi
    /// d'une autre ; deux occurrences, refusées même lisibles.
    #[test]
    fn requirements_codage_lu_comme_pip() {
        for piege in [
            "# coding:\u{a0}utf-8 coding:latin-1\n# note \u{145}paquet-invente==6.6.6\n".as_bytes(),
            "# coding:\u{3000}utf-8 coding:latin-1\n# note \u{145}paquet-invente==6.6.6\n".as_bytes(),
            b"# coding:\x1futf-8 coding:latin-1\n# note \xc5\x85paquet-invente==6.6.6\n",
            "# coding:\u{a0}utf-8\nsain==1.0\n".as_bytes(),
            "# coding:\u{3000}utf-8\nsain==1.0\n".as_bytes(),
            b"# coding:\x1futf-8\nsain==1.0\n",
            b"# coding: \nsain==1.0\n",
            b"# coding: utf-8\n# coding: utf-8\nsain==1.0\n",
            b"# coding: utf-8 coding: latin-1\nsain==1.0\n",
        ] {
            assert!(requirements(piege).is_none(), "{piege:?}");
        }
        for sain in [
            &b"# coding:\tutf-8\nsain==1.0\n"[..],
            b"# -*- coding=utf_8 -*-\nsain==1.0\n",
            // Le nom s'arrête au premier octet non ASCII, comme pour pip : « utf-8 ».
            "# coding: utf-8\u{e9}t\u{e9}\nsain==1.0\n".as_bytes(),
            b"sain==1.0 # coding: latin-1\n",
        ] {
            assert_eq!(
                requirements(sain).unwrap().paquets,
                [p(Ecosysteme::PyPI, "sain", Some("1.0"))],
                "{sain:?}"
            );
        }
    }

    /// Relecture de FM-4 (passe 7, lecteurs-02 et -03) : les blancs de bord sont ceux de `str.strip()` de Python
    /// (\x1f compris) ; une ligne d'options aux mots en trop (qu'optparse jette sans rien dire), à un caractère de
    /// contrôle ou à une variable d'environnement (`${`) est écartée, comptée, jamais un renvoi vers un leurre.
    #[test]
    fn requirements_blancs_et_mots_comme_pip() {
        for ligne in [
            "-r base.txt x",
            "\x1f-r base.txt x",
            "-c base.txt x",
            "--requirement base.txt x",
            "--requirement=base.txt x",
            "-rbase.txt x",
            "-r base.txt\x1fx",
            "-r\x01base.txt",
            "-r base.txt\u{9f}x",
            "-r dep-${OS}.txt",
            "-e git+https://hote.example.invalid/${X}",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!(
                (l.options_ecartees, l.renvois.len(), l.distants, l.ecartes),
                (1, 0, 0, 0),
                "{ligne:?}"
            );
        }
        for (ligne, cible) in [
            ("-r base.txt\x1f", "base.txt"),
            ("\x1f-r depots.txt", "depots.txt"),
            ("\x1f-r depots.txt\x1f # x", "depots.txt"),
            ("-r file:base.txt", "file:base.txt"),
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!(
                (l.renvois.as_slice(), l.options_ecartees, l.ecartes),
                ([cible.to_string()].as_slice(), 0, 0),
                "{ligne:?}"
            );
        }
        let l =
            requirements(b"\x1f-e git+https://hote.example.invalid/x\n\x1fnom-invente==1.0\x1f\n--pre x\n").unwrap();
        assert_eq!((l.distants, l.options_ecartees, l.ecartes), (1, 0, 0));
        assert_eq!(l.paquets, [p(Ecosysteme::PyPI, "nom-invente", Some("1.0"))]);
        // Le blanc de tête rogné avant le tri des lignes locales (« -e », « . ») : un chemin, pas un paquet.
        let l = requirements(b"\x1f./local-invente\n\x1f-e ./autre-invente\n").unwrap();
        assert_eq!((l.hors_registre, l.distants, l.ecartes), (2, 0, 0));
        assert!(l.paquets.is_empty(), "{:?}", l.paquets);
    }

    /// Relecture de FM-4 (lecteurs-04) : ce qui ne vient pas de PyPI est compté, jamais tu ; un autre index est dit.
    #[test]
    fn requirements_hors_registre_et_autre_index() {
        let l = requirements(
            b"-e .\n./local-invente\ngit+https://example.invalid/x.git\nnom-invente @ https://example.invalid/n.whl\n\
              sain-invente==1.0\n--extra-index-url https://index.example.invalid/simple\n\
              nom-invente @ file:../dossier-x\nvendor/paquet-invente\npaquet_invente-1.0-py3-none-any.whl\n",
        )
        .unwrap();
        assert_eq!(l.paquets, [p(Ecosysteme::PyPI, "sain-invente", Some("1.0"))]);
        // Locaux : -e ., ./local, @ file:, vendor/…, l'archive ; distants : le dépôt Git, l'adresse.
        assert_eq!((l.hors_registre, l.distants, l.autre_index), (5, 2, true));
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

    /// Passe finale de FM-4 (lecteurs-01, lecteurs-03) : une option qui finit par une archive ne fait pas d'un paquet
    /// de PyPI un paquet local ; une adresse distante qui contient « file:// » plus loin reste distante.
    #[test]
    fn requirements_options_et_schemas() {
        let l = requirements(
            b"nom-invente==6.6.6 --config-settings=a=b.zip
autre-invente==1.0 --global-option=x.whl
              ./x.zip
paquet-1.0.whl
",
        )
        .unwrap();
        assert_eq!(
            l.paquets,
            [
                p(Ecosysteme::PyPI, "autre-invente", Some("1.0")),
                p(Ecosysteme::PyPI, "nom-invente", Some("6.6.6")),
            ]
        );
        assert_eq!((l.hors_registre, l.distants), (2, 0));
        for distante in [
            &b"nom-invente @ https://hote.example.invalid/p.whl#file://
"[..],
            b"https://hote.example.invalid/p.tar.gz?x=file://
",
            b"-e hg+https://hote.example.invalid/d#file://
",
        ] {
            let l = requirements(distante).unwrap();
            assert_eq!((l.hors_registre, l.distants), (0, 1), "{distante:?}");
        }
        for locale in [
            &b"nom-invente @ file:///x
"[..],
            b"-e .
",
            b"-e file:///x
",
        ] {
            let l = requirements(locale).unwrap();
            assert_eq!((l.hors_registre, l.distants), (1, 0), "{locale:?}");
        }
    }

    /// Relecture de FM-4 (passe 6, lecteurs-01) : shlex recolle les guillemets et barres inverses au milieu d'un mot
    /// (`-"r"` est `-r` pour pip) : une ligne d'options qui en porte est écartée, fermée sur l'inconnu.
    #[test]
    fn requirements_guillemets_d_options_refuses() {
        for ligne in [
            "-\"r\" depots.txt",
            "-\\r depots.txt",
            "-''r depots.txt",
            "--req\"uirement\" depots.txt",
            "-\"e\" git+https://hote.example.invalid/x",
            "-e \"bzr+lp:projet#egg=x\"",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!(
                (l.options_ecartees, l.renvois.len(), l.distants, l.hors_registre),
                (1, 0, 0, 0),
                "{ligne}"
            );
        }
        // Un guillemet dans le commentaire seul ne compte pas (pip ôte le commentaire avant shlex).
        let l = requirements(b"-r base.txt # l'autre\n").unwrap();
        assert_eq!(
            (l.options_ecartees, l.renvois.as_slice()),
            (0, ["base.txt".to_string()].as_slice())
        );
    }

    /// Relecture de FM-4 (passe 6, lecteurs-02) : optparse donne à une option courte collée tout le reste du mot ;
    /// seule une forme longue perd son « = ». `-r=base.txt` nomme « =base.txt » pour pip.
    #[test]
    fn requirements_egal_des_seules_formes_longues() {
        let l = requirements(
            b"-r=base.txt\n--requirement=autre.txt\n-c=contraintes.txt\n--constraint=c2.txt\n-r =x.txt\n\
              --requirement =y.txt\n",
        )
        .unwrap();
        assert_eq!(
            l.renvois,
            [
                "=base.txt",
                "autre.txt",
                "=contraintes.txt",
                "c2.txt",
                "=x.txt",
                "=y.txt"
            ]
        );
        // `-i=` et `-f=` nomment « =https://… » : un autre index que PyPI pour pip ; `-e=file:` n'est pas un chemin.
        for ligne in ["-i=https://pypi.org/simple", "-f=https://pypi.org/simple"] {
            assert!(requirements(ligne.as_bytes()).unwrap().autre_index, "{ligne}");
        }
        assert!(
            !requirements(b"--index-url=https://pypi.org/simple\n")
                .unwrap()
                .autre_index
        );
        assert_eq!(requirements(b"-e=file:///x\n").unwrap().distants, 1);
        assert_eq!(requirements(b"--editable=file:///x\n").unwrap().hors_registre, 1);
        // Le blanc qui sépare l'option de sa valeur est celui de shlex : « \u{a0} » reste dans le nom.
        assert_eq!(
            requirements("-r\u{a0}base.txt\n".as_bytes()).unwrap().renvois,
            ["\u{a0}base.txt"]
        );
    }

    /// Relecture de FM-4 (passe 6, lecteurs-03) : `--pypi-url` est un autre index pour pip ; les abréviations de
    /// `--pypi-url` et de `--find-links` sont refusées.
    #[test]
    fn requirements_pypi_url_et_find_links() {
        let l = requirements(b"--pypi-url https://hote.example.invalid/simple\n").unwrap();
        assert_eq!((l.autre_index, l.options_ecartees), (true, 0));
        for ligne in [
            "--py https://hote.example.invalid/simple",
            "--find x",
            "--f x",
            "--find-l x",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!((l.options_ecartees, l.autre_index), (1, false), "{ligne}");
        }
        assert!(
            requirements(b"--find-links https://hote.example.invalid/\n")
                .unwrap()
                .autre_index
        );
    }

    /// Relecture de FM-4 (passe 6, lecteurs-04) : un schéma `vcs+…:` sans « // » est distant aussi sur une ligne sans
    /// `-e` ; guillemets et barres inverses de tête ôtés d'abord. Un nom de PyPI ordinaire reste un paquet.
    #[test]
    fn requirements_vcs_sans_e_distant() {
        let l = requirements(b"bzr+lp:projet\ngit+ssh:x\n\\bzr+lp:projet\nnom-invente==1.0\n").unwrap();
        assert_eq!((l.distants, l.hors_registre), (3, 0));
        assert_eq!(l.paquets, [p(Ecosysteme::PyPI, "nom-invente", Some("1.0"))]);
        for cible in ["\"bzr+lp:projet", "'hg+lp:x", "\\bzr+lp:x"] {
            assert!(distante(cible), "{cible}");
        }
        assert!(!distante("./local") && !distante("C:\\x"));
    }

    /// Relecture de FM-4 (passe 6, lecteurs-05) : le commentaire est coupé comme `COMMENT_RE` de pip, au premier « # »
    /// précédé d'un blanc de Python (U+00A0, \x1f, U+3000, tabulation…), depuis le début de cette suite de blancs.
    #[test]
    fn requirements_commentaire_coupe_comme_pip() {
        for ligne in [
            "nom-invente==6.6.6\u{a0}#x",
            "nom-invente==6.6.6\x1f#x",
            "nom-invente==6.6.6\u{3000}#x",
            "nom-invente==6.6.6\t#a #b",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!(
                l.paquets,
                [p(Ecosysteme::PyPI, "nom-invente", Some("6.6.6"))],
                "{ligne:?}"
            );
        }
        for (ligne, cible) in [
            ("-r base.txt\u{a0}#x", "base.txt"),
            ("-r base.txt\t#a #b", "base.txt"),
            ("-r a#b.txt", "a#b.txt"),
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!(
                (l.renvois.as_slice(), l.options_ecartees),
                ([cible.to_string()].as_slice(), 0),
                "{ligne:?}"
            );
        }
        assert_eq!(sans_commentaire("# tout"), "");
        assert_eq!(sans_commentaire("a \u{a0} #b #c"), "a");
        assert_eq!(sans_commentaire("a#b"), "a#b");
    }

    /// Relecture de FM-4 (passe 8) : pip développe `${NOM}` sur toutes les lignes, une fois le commentaire ôté : une
    /// ligne de paquet qui en porte est écartée et comptée, jamais un paquet jugé sous un nom que pip n'installe pas.
    #[test]
    fn requirements_variable_sur_toute_ligne() {
        for ligne in [
            "paquet-${NOM}==1.0",
            "${X}-r autre.txt",
            "nom-invente @ https://${JETON}@hote.example.invalid/x.whl",
            "nom-invente==${VERSION}",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!(
                (
                    l.options_ecartees,
                    l.paquets.len(),
                    l.renvois.len(),
                    l.distants,
                    l.ecartes
                ),
                (1, 0, 0, 0, 0),
                "{ligne:?}"
            );
        }
        // Dans le commentaire, rien : pip l'ôte avant de développer.
        let l = requirements(b"sain-invente==1.0 # ${X}\n").unwrap();
        assert_eq!(
            (l.paquets.as_slice(), l.options_ecartees),
            ([p(Ecosysteme::PyPI, "sain-invente", Some("1.0"))].as_slice(), 0)
        );
    }

    /// Relecture de FM-4 (passe 7, pip-01) : sans BOM ni déclaration utf-8, pip 24.0 décode selon la langue du poste
    /// (`auto_decode`). Le fichier reste lu, mais dit en réserve s'il porte un octet non ASCII hors d'un pur
    /// commentaire, l'octet 0x85 (une fin de ligne en latin-1), ou un commentaire non ASCII fini par « \ ».
    #[test]
    fn requirements_codage_non_declare() {
        for (texte, cas) in [
            ("# note \u{145}paquet-invente==6.6.6\nsain==1.0\n", "0x85"),
            ("-r base.txt\u{3000}#/../autre.txt\nsain==1.0\n", "hors commentaire"),
            ("# d\u{e9}pendances \\\nsain==1.0\n", "commentaire fini par \\"),
        ] {
            let l = requirements(texte.as_bytes()).unwrap();
            assert!(l.codage_non_declare, "{cas} : {texte:?}");
            // Déclaré, ou en UTF-8 marqué (BOM) : pip le lit en UTF-8, comme nous.
            let declare = format!("# -*- coding: utf-8 -*-\n{texte}");
            assert!(!requirements(declare.as_bytes()).unwrap().codage_non_declare, "{cas}");
            let marque = format!("\u{feff}{texte}");
            assert!(!requirements(marque.as_bytes()).unwrap().codage_non_declare, "{cas}");
        }
        for sain in [
            "# d\u{e9}pendances\nsain==1.0\n",
            "  \t# d\u{e9}pendances \u{e0} jour\r\nsain==1.0\n",
            "sain==1.0 # ascii\n",
        ] {
            let l = requirements(sain.as_bytes()).unwrap();
            assert!(!l.codage_non_declare, "{sain:?}");
            assert_eq!(l.paquets, [p(Ecosysteme::PyPI, "sain", Some("1.0"))], "{sain:?}");
        }
    }

    /// Relecture de FM-4 (passe 7, pip-02) : une archive aux extensions de pip (`is_archive_file`, casse ignorée) et
    /// `file:` sans « / » sont des fichiers locaux pour pip, jamais un nom de PyPI.
    #[test]
    fn requirements_archives_et_file_locales() {
        for ligne in [
            "paquet-invente.tgz",
            "paquet-invente-1.0.tar.bz2",
            "paquet-invente.tar",
            "paquet-invente.ZIP",
            "paquet-invente.WHL",
            "file:paquet-invente",
            "FILE:paquet-invente",
            "paquet-invente.tbz",
            "paquet-invente.tar.xz",
            "paquet-invente.txz",
            "paquet-invente.tlz",
            "paquet-invente.tar.lz",
            "paquet-invente.Tar.Lzma",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!((l.hors_registre, l.distants, l.ecartes), (1, 0, 0), "{ligne}");
            assert!(l.paquets.is_empty(), "{ligne} : {:?}", l.paquets);
        }
    }

    /// Relecture de FM-4 (passe 7, pip-03 et pip-04) : sous Windows, pip tire `file://hôte/…` et un chemin UNC d'un
    /// partage distant ; `-e git:…` (et `hg:`, `svn:`, `bzr:`) devient `git+git:…`, un clone. Distants, sur toutes les
    /// plateformes ; `file://localhost/…` et `file:///…` restent locaux.
    #[test]
    fn requirements_partages_et_vcs_nus_distants() {
        for ligne in [
            "paquet-invente @ file://serveur.example.invalid/partage/p-1.0-py3-none-any.whl",
            "file://serveur.example.invalid/partage/p.whl",
            "-e file://serveur.example.invalid/partage/projet",
            "\\\\serveur.example.invalid\\partage\\p.whl",
            "//serveur.example.invalid/partage/p.whl",
            "-e //serveur.example.invalid/partage/projet",
            "File:////serveur.example.invalid/partage/p.whl",
            "nom-invente @ file:\\\\serveur.example.invalid\\p.whl",
            "-e git:depot-invente#egg=nom-invente",
            "-e Hg:depot-invente#egg=nom-invente",
            "-e svn:depot-invente#egg=nom-invente",
            "-e BZR:depot-invente#egg=nom-invente",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!((l.hors_registre, l.distants, l.ecartes), (0, 1, 0), "{ligne}");
            assert!(l.paquets.is_empty(), "{ligne} : {:?}", l.paquets);
        }
        for ligne in [
            "file://localhost/x/p.whl",
            "file:///x/p.whl",
            "-e file://localhost/x",
            "nom-invente @ file:///x",
            "nom-invente @ file:../dossier-x",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!((l.hors_registre, l.distants), (1, 0), "{ligne}");
        }
    }

    /// Relecture de FM-4 (passe 8, pip-et-textes-03) : un octet non ASCII seulement dans le commentaire de fin d'une
    /// ligne de paquet est lu pareil par tout pip (ce qui précède « # », blancs compris, est de l'ASCII) : pas de
    /// réserve. Elle reste pour un octet non ASCII avant le « # » (un blanc Unicode compris), une ligne non ASCII finie
    /// par « \ » (barre avalée en cp932) et l'octet 0x85.
    #[test]
    fn requirements_codage_commentaire_de_fin() {
        let l = requirements("requests==2.31.0  # biblioth\u{e8}que HTTP\n".as_bytes()).unwrap();
        assert!(!l.codage_non_declare);
        assert_eq!(l.paquets, [p(Ecosysteme::PyPI, "requests", Some("2.31.0"))]);
        for texte in [
            "paquet-invente==1.0 # \u{c1}\\\nautre-invente==2.0\n",
            "paquet-\u{e9}==1.0 # x\n",
            "paquet-invente==1.0\u{3000}# x\n",
            "paquet-invente==1.0 # \u{145}\n",
        ] {
            assert!(requirements(texte.as_bytes()).unwrap().codage_non_declare, "{texte:?}");
        }
    }

    /// Relecture de FM-4 (passe 8, pip-et-textes-02) : pip ôte un `[extras]` final avant de juger l'archive
    /// (`_strip_extras`), et prend `x[y.zip` pour une archive locale. Un « [ » sans « ] » sur une ligne de paquet
    /// est écarté, jamais rien ; `nom @ git:x.zip` reste une référence directe distante.
    #[test]
    fn requirements_archive_a_extras_et_crochet_ouvert() {
        for ligne in [
            "paquet-invente.zip[extra]",
            "paquet-invente.TAR.GZ[a,b]",
            "paquet-invente[x.zip",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!((l.hors_registre, l.distants, l.ecartes), (1, 0, 0), "{ligne}");
            assert!(l.paquets.is_empty(), "{ligne} : {:?}", l.paquets);
        }
        let l = requirements(b"paquet-invente[x\n").unwrap();
        assert_eq!((l.hors_registre, l.distants, l.ecartes), (0, 0, 1));
        assert!(l.paquets.is_empty(), "{:?}", l.paquets);
        let l = requirements(b"nom-invente @ git:depot-invente.zip\n").unwrap();
        assert_eq!((l.hors_registre, l.distants), (0, 1));
    }

    /// (hors_registre, distants, ecartes) d'une ligne de paquet qui ne doit donner aucun paquet.
    fn compte_sans_paquet(ligne: &str) -> (usize, usize, usize) {
        let l = requirements(ligne.as_bytes()).unwrap();
        assert!(l.paquets.is_empty(), "{ligne:?} : {:?}", l.paquets);
        (l.hors_registre, l.distants, l.ecartes)
    }

    /// Relecture de FM-4 (passe 10, pip-01) : une adresse distante après « @ » sautait (a) et (c) ; si le « @ » ne
    /// suivait pas le nom, la ligne finissait nom de PyPI (`p==1.0@git:x.zip/`, que pip installe s'il existe). Elle est
    /// maintenant toujours dite distante.
    #[test]
    fn requirements_distante_apres_arobase_toujours_distante() {
        for ligne in [
            "p==1.0@git:x.zip/",
            "p==1.0@//x.zip/",
            "paquet-invente\t-x@git:y.zip",
            "p==1.0@git:x.zip[a]",
        ] {
            assert_eq!(compte_sans_paquet(ligne), (0, 1, 0), "{ligne:?}");
        }
        // Un « @ » dans les extras passe avant celui de la référence : la cible `file:` encodée reste jugée par
        // `distante` après le nom (la ceinture sous le retour direct).
        assert_eq!(
            compte_sans_paquet("nom-invente[x@y] @ file:%5C%5Chote.example.invalid%5Cp"),
            (0, 1, 0)
        );
    }

    /// Relecture de FM-4 (passe 10, pip-03, geste 1) : pip coupe les options à l'espace seule (`line.split(" ")`).
    /// Un blanc Unicode (U+00A0, U+3000) devant un mot à tiret ne cache plus la fin d'archive.
    #[test]
    fn requirements_coupe_a_l_espace_comme_pip() {
        for ligne in ["paquet-invente\u{a0}-x.zip", "paquet-invente\u{3000}-x.whl"] {
            assert_eq!(compte_sans_paquet(ligne), (1, 0, 0), "{ligne:?}");
        }
    }

    /// Relecture de FM-4 (passe 10, pip-02) : pip prend pour un chemin toute exigence qui porte « / » ou « \ »
    /// (`_looks_like_path`) et installe le dossier s'il existe. Un « / » ou un « \ » n'importe où rend la ligne locale,
    /// pas seulement juste après le nom.
    #[test]
    fn requirements_chemin_n_importe_ou_local() {
        for ligne in ["requests==2.31.0/", "a b/", "p>=1/x", "a\u{a0}b/", "p==1.0\\x"] {
            assert_eq!(compte_sans_paquet(ligne), (1, 0, 0), "{ligne:?}");
        }
    }

    /// Une ligne qui reste un paquet de PyPI, rien d'écarté.
    fn reste_un_paquet(ligne: &str, nom: &str, version: Option<&str>) {
        let l = requirements(ligne.as_bytes()).unwrap();
        assert_eq!((l.hors_registre, l.distants, l.ecartes), (0, 0, 0), "{ligne:?}");
        assert_eq!(l.paquets, [p(Ecosysteme::PyPI, nom, version)], "{ligne:?}");
    }

    /// Relecture de FM-4 (passe 10, pip-03, geste 2) : une liste blanche avant tout nom de PyPI. Le nom, les extras et
    /// la version (avant les options) ne portent que des signes de PEP 508 ; tout autre signe écarte la ligne (comptée,
    /// dite), jamais un nom de PyPI.
    #[test]
    fn requirements_liste_blanche_pep508() {
        for ligne in [
            "nom-invente\u{a0}==1.0",
            "nom-invente==1.0\u{a0}x",
            "nom-invente==1.0:x",
            "nom-invente==1.0%x",
            "nom-invente==1.0#x",
            "p==1.0@~y",
            "nom-invente\u{3000}[a]==1.0",
        ] {
            assert_eq!(compte_sans_paquet(ligne), (0, 0, 1), "{ligne:?}");
        }
        // Témoins : les formes courantes restent des paquets.
        for (ligne, nom, version) in [
            ("requests==2.31.0", "requests", Some("2.31.0")),
            ("requests[security]>=2.0,<3", "requests", None),
            ("pywin32==306; sys_platform == \"win32\"", "pywin32", Some("306")),
            ("pywin32==306 ; sys_platform == 'win32'", "pywin32", Some("306")),
            ("backports.tarfile==1.2.0", "backports.tarfile", Some("1.2.0")),
            ("nom-invente (>=1.0)", "nom-invente", None),
            ("nom-invente[a, b]~=1.0.*", "nom-invente", None),
            ("nom-invente==1!2.0+local.1", "nom-invente", Some("1!2.0+local.1")),
            ("nom-invente!=1.0,<=2.0", "nom-invente", None),
            ("nom-invente===1.0-x_y", "nom-invente", None),
            ("nom-invente==1.0 --hash=sha256:abc", "nom-invente", Some("1.0")),
        ] {
            reste_un_paquet(ligne, nom, version);
        }
    }

    /// Relecture de FM-4 (passe 10, pip-04) : (a) jugée sur l'exigence, pas sur la ligne : pip coupe le marqueur au
    /// premier « ; » et accepte une tabulation autour de lui (packaging, `[ \t]+`).
    #[test]
    fn requirements_controle_juge_sur_l_exigence() {
        reste_un_paquet("p==1.0\t; python_version < \"3.9\"", "p", Some("1.0"));
        reste_un_paquet("p==1.0 ;\tpython_version < \"3.9\"", "p", Some("1.0"));
        for ligne in ["paquet-invente\t-x.zip", "paquet-invente\x01==1.0"] {
            assert_eq!(compte_sans_paquet(ligne), (0, 0, 1), "{ligne:?}");
        }
    }

    /// Relecture de FM-4 (passe 11, liste-blanche-01) : la coupe à l'espace seule laissait une espace de fin quand deux
    /// espaces (ou une ligne continuée) précèdent l'option ; l'archive passait de locale à écartée. pip ôte ces blancs
    /// (`name.strip()`) : locale.
    #[test]
    fn requirements_archive_puis_deux_espaces_locale() {
        for ligne in ["paquet-invente.zip  --hash=sha256:abc", "paquet-invente.zip[x]  -x"] {
            assert_eq!(compte_sans_paquet(ligne), (1, 0, 0), "{ligne:?}");
        }
    }

    /// Relecture de FM-4 (passe 11, liste-blanche-02) : une référence directe (un nom suivi de « @ ») est jugée avant
    /// la fin d'archive et la règle du « / » : distante, sauf vers un `file:` local. Une forme que nous ne
    /// reconnaissons pas reste en réserve, jamais en simple note.
    #[test]
    fn requirements_reference_directe_distante_avant_chemin() {
        for ligne in [
            "nom-invente @ vendor/x",
            "nom-invente @ C:\\x",
            "nom-invente @ http:/hote.example.invalid/x.whl",
            "nom-invente @ git@hote.example.invalid:org/depot.git",
            "nom-invente @ x.zip-autre",
        ] {
            assert_eq!(compte_sans_paquet(ligne), (0, 1, 0), "{ligne:?}");
        }
        // Témoins locaux : pas de nom suivi de « @ » (un « @ » en tête n'en suit aucun : un chemin pour pip), ou une
        // cible `file:` locale.
        for ligne in [
            "requests==2.31.0/",
            "p==1.0@~x.zip[x]",
            "@ vendor/x",
            "nom-invente @ file:/x/y",
            "nom-invente @ file:x.zip#y",
        ] {
            assert_eq!(compte_sans_paquet(ligne), (1, 0, 0), "{ligne:?}");
        }
    }

    /// Relecture de FM-4 (passe 11, liste-blanche-03) : pour une adresse, pip ne coupe le marqueur qu'à « ; » suivi
    /// d'une espace et lit sinon la ligne entière (`file://;hôte/partage`, un partage sous Windows). Un « ; » collé
    /// coupé dans une adresse la rend distante, sans imiter ; un vrai marqueur ne change rien.
    #[test]
    fn requirements_adresse_a_point_virgule_colle_distante() {
        for ligne in [
            "file://;LanmanRedirector/hote.example.invalid/partage/p.whl",
            "file://localhost;x/partage/p.whl",
        ] {
            assert_eq!(compte_sans_paquet(ligne), (0, 1, 0), "{ligne:?}");
        }
        assert_eq!(
            compte_sans_paquet("file:///x/p.whl ; python_version < \"3.9\""),
            (1, 0, 0)
        );
    }

    /// Relecture de FM-4 (passes 12 et 13, reference-et-adresse-01) : sur une ligne sans `-e`, pip prend pour un lien
    /// toute ligne au schéma `http:`, `https:` ou `ftp:` (`is_url`), même sans « // » ; lue comme un chemin, elle
    /// était dite locale. Distante, casse ignorée, comme `git:`, et avec un « ; » collé ; sous `-e`, pip n'y lit qu'un
    /// dossier local de ce nom ou refuse la ligne : distante aussi, du côté fermé. Témoins (passe 14, finitions-03) :
    /// le schéma se juge avec son « : », donc `httpx` et `ftputil` restent des paquets ; « @ » et la barre inverse de
    /// tête ne le cachent pas.
    #[test]
    fn requirements_adresse_sans_barres_distante() {
        for ligne in [
            "http:/hote.example.invalid/x.whl",
            "https:/hote.example.invalid/x",
            "ftp:/hote.example.invalid/x.whl",
            "http:/hote.example.invalid/x.whl;m",
            "HTTP:/hote.example.invalid/x.whl",
            "-e http:/hote.example.invalid/x",
            "p==1.0@http:x.zip",
            "\\http:x",
        ] {
            assert_eq!(compte_sans_paquet(ligne), (0, 1, 0), "{ligne:?}");
        }
        reste_un_paquet("httpx==0.27.0", "httpx", Some("0.27.0"));
        reste_un_paquet("ftputil==5.0.4", "ftputil", Some("5.0.4"));
    }

    /// Relecture de FM-4 (passe 11, liste-blanche-00) : une option modifiable après le nom (`requests==2.31.0 -e x`)
    /// fait installer par pip 26 le dossier local nommé comme l'exigence (`is_editable` vrai même avec un nom), s'il
    /// existe ; jugée comme le paquet de PyPI, elle mentait. Une partie options (coupée comme pip, sur la ligne
    /// entière) qui porte un guillemet, une barre inverse ou un mot `-e…` ou `--e…` écarte la ligne, sans imiter pip.
    #[test]
    fn requirements_option_modifiable_apres_le_nom_ecartee() {
        for ligne in [
            "requests==2.31.0 -e x",
            "requests --editable=x",
            "requests --edit x",
            "requests --hash=sha256:a -\"e\" y",
            "requests --hash=sha256:a -'e' y",
            "requests -\\e y",
            "requests==2.31.0 ; python_version >= \"3.8\" -e x",
            "requests ; python_version >= \"3.8\" --hash=sha256:a\t-e\ty",
            "requests --e x",
            "requests -ex",
        ] {
            assert_eq!(compte_sans_paquet(ligne), (0, 0, 1), "{ligne:?}");
        }
        // Témoins : des empreintes, la forme continuée de pip-compile, et un marqueur à guillemets avant les options.
        for ligne in [
            "requests==2.31.0 --hash=sha256:abc",
            "requests==2.31.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n",
            "requests==2.31.0 ; python_version >= \"3.8\" \\\n    --hash=sha256:aa\n",
            "requests==2.31.0 ; python_version >= \"3.8\"",
        ] {
            reste_un_paquet(ligne, "requests", Some("2.31.0"));
        }
        // La forme à apostrophes (export de uv ou de poetry) : le marqueur précède les options.
        reste_un_paquet(
            "colorama==0.4.6 ; sys_platform == 'win32' \\\n    --hash=sha256:aa\n",
            "colorama",
            Some("0.4.6"),
        );
    }

    /// Relecture de FM-4 (passe 9, pip-01, -02, -03, -05) : une archive locale ne finit plus en nom de PyPI. Fermé en
    /// trois règles, avant la découpe du nom : (a) un caractère de contrôle (tabulation comprise) hors des bords écarte
    /// la ligne ; (b) une fin d'archive, l'`[extras]` final et les blancs de fin ôtés, la rend locale, même avec « @ »
    /// (sauf une adresse distante après lui) ; (c) une extension d'archive ailleurs, suivie d'un signe hors lettres et
    /// chiffres, écarte la ligne.
    #[test]
    fn requirements_archive_locale_famille_fermee() {
        let compte = |ligne: &str| {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert!(l.paquets.is_empty(), "{ligne:?} : {:?}", l.paquets);
            (l.hors_registre, l.distants, l.ecartes)
        };
        // (b) : locales.
        for ligne in [
            "paquet-invente.zip [extra]",
            "p==1.0@~x.zip[extra]",
            "paquet-invente.whl\u{a0}[a]",
        ] {
            assert_eq!(compte(ligne), (1, 0, 0), "{ligne:?}");
        }
        // (a) : écartées, la tabulation comprise (avant `[extras]` aussi : la règle passe avant la fin d'archive).
        for ligne in [
            "paquet-invente\t-x.zip",
            "paquet-invente.zip\t[a]",
            "fi\tle:%5C%5Chote.example.invalid%5Cp.zip",
            "\x01fi\tle:%5C%5Chote.example.invalid%5Cp.zip",
            "paquet-invente\x01==1.0",
        ] {
            assert_eq!(compte(ligne), (0, 0, 1), "{ligne:?}");
        }
        // (c) : une extension au milieu, suivie d'un signe hors lettres et chiffres.
        for ligne in ["x.zip-autre", "paquet-invente.TAR.GZ-x==1.0", "p==1.0@~x.zip#y"] {
            assert_eq!(compte(ligne), (0, 0, 1), "{ligne:?}");
        }
        // L'exception : une adresse distante après « @ » garde la priorité.
        for ligne in [
            "nom-invente @ git:depot-invente.zip",
            "nom-invente @ git:depot-invente.zip#egg=x",
        ] {
            assert_eq!(compte(ligne), (0, 1, 0), "{ligne:?}");
        }
        // Témoins : un paquet de PyPI, et un nom qui porte « .tar » suivi d'une lettre (backports.tarfile).
        for (ligne, nom, version) in [
            ("requests==2.31.0", "requests", "2.31.0"),
            ("backports.tarfile==1.2.0", "backports.tarfile", "1.2.0"),
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!((l.hors_registre, l.distants, l.ecartes), (0, 0, 0), "{ligne}");
            assert_eq!(l.paquets, [p(Ecosysteme::PyPI, nom, Some(version))], "{ligne}");
        }
    }

    /// Relecture de FM-4 (passe 8, pip-et-textes-01) : sous Windows, pip décode les « %XX » d'une cible `file:` et
    /// `urlsplit` ôte tabulation, CR et LF : `file:%5C%5Chôte…` et `file:/<TAB>/hôte…` tirent d'un partage. Fermé :
    /// toute cible `file:` à caractère de contrôle, « %2F » ou « %5C » (casse ignorée) est distante ; les autres « % »
    /// restent locaux.
    #[test]
    fn requirements_file_encode_ou_a_controle_distant() {
        let formes = [
            "file:%5C%5Cserveur.example.invalid%5Cpartage/p-1.0.zip",
            "file:%2F%2Fserveur.example.invalid/partage/p-1.0.zip",
            "file:%5c%5cserveur.example.invalid%5cpartage/p-1.0.zip",
            "file:/\t/serveur.example.invalid/partage/p-1.0.zip",
            "file:\t//serveur.example.invalid/partage/p-1.0.zip",
        ];
        for forme in formes {
            for ligne in [forme.to_string(), format!("nom-invente @ {forme}")] {
                let l = requirements(ligne.as_bytes()).unwrap();
                assert_eq!((l.hors_registre, l.distants, l.ecartes), (0, 1, 0), "{ligne:?}");
                assert!(l.paquets.is_empty(), "{ligne:?} : {:?}", l.paquets);
            }
            let ligne = format!("-e {forme}");
            let l = requirements(ligne.as_bytes()).unwrap();
            if forme.contains('\t') {
                // Deux mots après l'option : la ligne d'options est écartée, fermé aussi.
                assert_eq!(
                    (l.hors_registre, l.distants, l.options_ecartees),
                    (0, 0, 1),
                    "{ligne:?}"
                );
            } else {
                assert_eq!((l.hors_registre, l.distants), (0, 1), "{ligne:?}");
            }
        }
        for ligne in [
            "file:///C:/Mes%20docs/p.zip",
            "nom-invente @ file:///x/p%2Bq.zip",
            "-e file:///x%41y",
        ] {
            let l = requirements(ligne.as_bytes()).unwrap();
            assert_eq!((l.hors_registre, l.distants), (1, 0), "{ligne}");
        }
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
