//! Une fiche d'OSV (format OSV 1.x, en JSON), lue d'un export téléchargé (`protection::osv`) : écrite par des tiers
//! (RustSec, GitHub, PyPA, OpenSSF), servie sous TLS par Google, donc lue comme hostile. Module pur, sans `crate::`
//! (le banc de fuzzing l'inclut tel quel, fuzz/fuzz_targets/osv_fiche.rs).
//!
//! Seul ce que le jugement lit est gardé : l'identifiant, la date de dernière modification (`modified`, la mesure de
//! la garde des exports), le retrait, les alias CVE (pour l'EPSS et le KEV), le résumé et, par paquet touché, son
//! écosystème, son nom, ses plages et ses versions. Tout est borné (longueurs, nombres) ; une fiche hors bornes, sans
//! date lisible, ou dont une plage n'a pas la forme d'OSV (un événement à deux clés, une plage sans événement), est
//! refusée entière (`None`) : le jugement la compte comme écartée, jamais comme une fiche qui ne touche rien.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Au-delà, ce n'est pas une fiche : les plus grosses font quelques centaines de Kio (de longues listes de versions).
pub(crate) const FICHE_MAX: usize = 1 << 20;
const ID_MAX: usize = 64;
const ECOSYSTEME_MAX: usize = 64;
/// Un nom de paquet : 214 au plus chez npm, 64 chez crates.io ; « éditeur.extension » chez VS Code.
pub(crate) const NOM_MAX: usize = 256;
pub(crate) const VERSION_MAX: usize = 128;
const RESUME_MAX: usize = 512;
const TOUCHES_MAX: usize = 256;
const PLAGES_MAX: usize = 64;
const EVENEMENTS_MAX: usize = 1024;
const VERSIONS_MAX: usize = 20_000;
const ALIAS_MAX: usize = 64;
/// 1er janvier 2100 : une date au-delà n'est pas lue (la garde juge, elle, la date future à l'heure près).
const DATE_MAX: i64 = 4_102_444_800;

/// Une fiche lue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fiche {
    pub id: String,
    /// `modified`, en secondes depuis 1970.
    pub modifiee: i64,
    /// `withdrawn` présent : la fiche est retirée, elle ne juge plus rien.
    pub retiree: bool,
    /// Les alias de la forme CVE-AAAA-NNNN seulement.
    pub cves: Vec<String>,
    /// La fiche nomme une faille : un identifiant CVE ou GHSA en alias ou en `related`, ou une gravité déclarée
    /// (`severity`). Un avis « plus maintenue » qui en porte une n'est pas une simple information
    /// (`chaine_dev::Touchee::niveau`).
    pub faille_nommee: bool,
    /// `summary`, vide s'il manque ou dépasse `RESUME_MAX` (le jugement nomme alors la fiche par son identifiant).
    pub resume: String,
    pub touches: Vec<Touche>,
}

impl Fiche {
    /// Une fiche de paquet malveillant (OpenSSF, « MAL-… ») : jugée par le nom.
    pub(crate) fn malveillante(&self) -> bool {
        self.id.starts_with("MAL-")
    }
}

/// Un paquet touché par une fiche.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Touche {
    pub ecosysteme: String,
    pub nom: String,
    pub plages: Vec<Plage>,
    pub versions: Vec<String>,
    /// RustSec : un avis informatif (`database_specific.informational`), pas une faille.
    #[serde(default)]
    pub informatif: Option<Informatif>,
}

/// Le genre d'un avis informatif de RustSec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Informatif {
    /// « unmaintained » : plus maintenu.
    NonMaintenu,
    /// « unsound » : du code qui peut corrompre la mémoire s'il est mal appelé.
    NonSur,
    /// « notice », ou un genre que Vanguard ne connaît pas encore.
    Note,
}

/// Une plage d'OSV : son genre et ses événements, dans l'ordre de la fiche.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Plage {
    pub genre: Genre,
    pub evenements: Vec<Evenement>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Genre {
    Semver,
    Ecosysteme,
    Git,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Evenement {
    /// « introduced » ; « 0 » : depuis toujours.
    Introduite(String),
    Corrigee(String),
    DerniereTouchee(String),
    Limite(String),
}

#[derive(Deserialize)]
struct Brute {
    id: String,
    modified: String,
    #[serde(default)]
    withdrawn: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    aliases: Vec<String>,
    /// Seulement compté : un identifiant de faille y est-il ? Jamais gardé ni montré.
    #[serde(default)]
    related: Vec<String>,
    /// Seulement compté : une gravité est-elle déclarée ?
    #[serde(default)]
    severity: Vec<serde::de::IgnoredAny>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    affected: Vec<ToucheBrute>,
}

#[derive(Deserialize)]
struct ToucheBrute {
    #[serde(default)]
    package: Option<PaquetBrut>,
    #[serde(default)]
    ranges: Vec<PlageBrute>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    database_specific: Option<SpecifiqueBrut>,
}

/// Le seul champ lu de `database_specific` : les autres (catégories, CVSS…) sont ignorés.
#[derive(Deserialize)]
struct SpecifiqueBrut {
    #[serde(default)]
    informational: Option<String>,
}

#[derive(Deserialize)]
struct PaquetBrut {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct PlageBrute {
    #[serde(rename = "type")]
    genre: String,
    events: Vec<EvenementBrut>,
}

#[derive(Deserialize)]
struct EvenementBrut {
    introduced: Option<String>,
    fixed: Option<String>,
    last_affected: Option<String>,
    limit: Option<String>,
}

/// Un texte court sur une ligne : ni vide, ni plus long que `max`, ni caractère de contrôle.
fn texte_sur(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// Un identifiant d'OSV : « RUSTSEC-2024-0001 », « GHSA-xxxx-xxxx-xxxx », « MAL-2026-19050 », « PYSEC-… ».
pub(crate) fn identifiant_sur(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= ID_MAX
        && id
            .bytes()
            .all(|o| o.is_ascii_alphanumeric() || matches!(o, b'-' | b'.' | b'_' | b':'))
}

/// « CVE-AAAA-N… » (quatre chiffres, puis quatre à sept).
pub(crate) fn cve_sure(a: &str) -> bool {
    let Some(reste) = a.strip_prefix("CVE-") else {
        return false;
    };
    let Some((annee, numero)) = reste.split_once('-') else {
        return false;
    };
    annee.len() == 4
        && (4..=7).contains(&numero.len())
        && annee.bytes().all(|o| o.is_ascii_digit())
        && numero.bytes().all(|o| o.is_ascii_digit())
}

/// Une date RFC 3339 d'OSV, en secondes depuis 1970 ; `None` si elle ne se lit pas ou sort de [1970, 2100].
pub(crate) fn date(s: &str) -> Option<i64> {
    if s.len() > 64 {
        return None;
    }
    let t = chrono::DateTime::parse_from_rfc3339(s).ok()?.timestamp();
    (0..=DATE_MAX).contains(&t).then_some(t)
}

fn evenement(e: EvenementBrut) -> Option<Evenement> {
    let mut v = [
        e.introduced.map(Evenement::Introduite),
        e.fixed.map(Evenement::Corrigee),
        e.last_affected.map(Evenement::DerniereTouchee),
        e.limit.map(Evenement::Limite),
    ]
    .into_iter()
    .flatten();
    let un = v.next()?;
    if v.next().is_some() {
        return None;
    }
    let (Evenement::Introduite(s) | Evenement::Corrigee(s) | Evenement::DerniereTouchee(s) | Evenement::Limite(s)) =
        &un;
    texte_sur(s, VERSION_MAX).then_some(un)
}

fn plage(p: PlageBrute) -> Option<Plage> {
    let genre = match p.genre.as_str() {
        "SEMVER" => Genre::Semver,
        "ECOSYSTEM" => Genre::Ecosysteme,
        "GIT" => Genre::Git,
        _ => return None,
    };
    if p.events.is_empty() || p.events.len() > EVENEMENTS_MAX {
        return None;
    }
    let evenements = p.events.into_iter().map(evenement).collect::<Option<Vec<_>>>()?;
    Some(Plage { genre, evenements })
}

fn touche(t: ToucheBrute) -> Option<Touche> {
    let paquet = t.package?;
    if !texte_sur(&paquet.ecosystem, ECOSYSTEME_MAX)
        || !texte_sur(&paquet.name, NOM_MAX)
        || t.ranges.len() > PLAGES_MAX
        || t.versions.len() > VERSIONS_MAX
        || !t.versions.iter().all(|v| texte_sur(v, VERSION_MAX))
    {
        return None;
    }
    let plages = t.ranges.into_iter().map(plage).collect::<Option<Vec<_>>>()?;
    let informatif = t
        .database_specific
        .and_then(|d| d.informational)
        .map(|i| match i.as_str() {
            "unmaintained" => Informatif::NonMaintenu,
            "unsound" => Informatif::NonSur,
            _ => Informatif::Note,
        });
    Some(Touche {
        ecosysteme: paquet.ecosystem,
        nom: paquet.name,
        plages,
        informatif,
        versions: t.versions,
    })
}

/// La fiche de `octets` (une entrée d'un export), ou `None` si elle n'est pas lisible dans ses bornes.
pub(crate) fn lire(octets: &[u8]) -> Option<Fiche> {
    if octets.len() > FICHE_MAX {
        return None;
    }
    let b: Brute = serde_json::from_slice(octets).ok()?;
    if !identifiant_sur(&b.id)
        || b.affected.len() > TOUCHES_MAX
        || b.aliases.len() > ALIAS_MAX
        || !b.aliases.iter().all(|a| a.len() <= ID_MAX)
    {
        return None;
    }
    let modifiee = date(&b.modified)?;
    let touches = b.affected.into_iter().map(touche).collect::<Option<Vec<_>>>()?;
    let resume = b.summary.filter(|s| texte_sur(s, RESUME_MAX)).unwrap_or_default();
    let nomme = |a: &String| cve_sure(a) || a.starts_with("GHSA-");
    let faille_nommee = !b.severity.is_empty() || b.aliases.iter().chain(&b.related).any(nomme);
    Some(Fiche {
        faille_nommee,
        id: b.id,
        modifiee,
        retiree: b.withdrawn.is_some(),
        cves: b.aliases.into_iter().filter(|a| cve_sure(a)).collect(),
        resume,
        touches,
    })
}

#[allow(clippy::arithmetic_side_effects, reason = "essais : y déborder fait échouer l'essai")]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Une fiche inventée, au format d'OSV.
    pub(crate) fn inventee(id: &str, eco: &str, nom: &str, evenements: &str) -> String {
        format!(
            r#"{{"schema_version":"1.7.3","id":"{id}","modified":"2026-11-30T10:00:00.123456Z","summary":"Paquet invente",
            "aliases":["CVE-2026-0001","GHSA-aaaa-bbbb-cccc"],
            "affected":[{{"package":{{"ecosystem":"{eco}","name":"{nom}"}},
            "ranges":[{{"type":"SEMVER","events":[{evenements}]}}],"versions":["1.0.0"]}}]}}"#
        )
    }

    /// Note NOTE-1, passe 3 : une fiche nomme une faille par une CVE ou un GHSA, en alias ou en `related`, ou par une
    /// gravité déclarée ; un autre identifiant (RUSTSEC seul) n'en nomme pas.
    #[test]
    fn faille_nommee_par_alias_related_ou_gravite() {
        let fiche = |extra: &str| {
            lire(
                format!(
                    r#"{{"id":"RUSTSEC-2026-0099","modified":"2026-11-30T10:00:00Z",{extra}
                    "affected":[{{"package":{{"ecosystem":"crates.io","name":"lib-inventee"}},"ranges":[],
                    "database_specific":{{"informational":"unmaintained"}}}}]}}"#
                )
                .as_bytes(),
            )
            .unwrap()
        };
        assert!(!fiche("").faille_nommee);
        assert!(!fiche(r#""aliases":["RUSTSEC-2025-0001"],"#).faille_nommee);
        assert!(fiche(r#""aliases":["GHSA-aaaa-bbbb-cccc"],"#).faille_nommee);
        assert!(fiche(r#""related":["CVE-2026-0001"],"#).faille_nommee);
        assert!(fiche(r#""severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}],"#).faille_nommee);
    }

    #[test]
    fn fiche_lue() {
        let f = lire(inventee("MAL-2026-1", "npm", "paquet-invente", r#"{"introduced":"0"}"#).as_bytes()).unwrap();
        assert_eq!(f.id, "MAL-2026-1");
        assert!(f.malveillante() && !f.retiree);
        assert_eq!(f.modifiee, 1_796_032_800);
        assert_eq!(f.cves, ["CVE-2026-0001"]);
        assert_eq!(f.resume, "Paquet invente");
        assert_eq!(f.touches.len(), 1);
        assert_eq!(f.touches[0].nom, "paquet-invente");
        assert_eq!(f.touches[0].plages[0].evenements, [Evenement::Introduite("0".into())]);
        assert_eq!(f.touches[0].versions, ["1.0.0"]);
        let f = lire(
            inventee(
                "RUSTSEC-2026-0001",
                "crates.io",
                "caisse",
                r#"{"introduced":"0"},{"fixed":"1.2.3"}"#,
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(!f.malveillante());
        assert_eq!(f.touches[0].plages[0].evenements.len(), 2);
        assert_eq!(f.touches[0].informatif, None);
        // L'avis informatif de RustSec, dans `affected[].database_specific` ; les autres champs y sont ignorés.
        let avec = |info: &str| {
            format!(
                r#"{{"id":"RUSTSEC-2026-0002","modified":"2026-11-30T10:00:00Z","affected":[{{"package":
                {{"ecosystem":"crates.io","name":"caisse"}},"database_specific":{{"categories":["x"],"cvss":null,
                "informational":{info}}}}}]}}"#
            )
        };
        let genre = |info: &str| lire(avec(info).as_bytes()).map(|f| f.touches[0].informatif);
        assert_eq!(genre(r#""unmaintained""#), Some(Some(Informatif::NonMaintenu)));
        assert_eq!(genre(r#""unsound""#), Some(Some(Informatif::NonSur)));
        assert_eq!(genre(r#""notice""#), Some(Some(Informatif::Note)));
        assert_eq!(genre("null"), Some(None));
        assert_eq!(
            genre("3"),
            None,
            "une forme inattendue refuse la fiche, qui est comptée illisible"
        );
        let retiree = r#"{"id":"MAL-2026-2","modified":"2026-11-30T10:00:00Z","withdrawn":"2026-11-30T11:00:00Z"}"#;
        assert!(lire(retiree.as_bytes()).unwrap().retiree);
    }

    /// JSON hostile et plages absurdes : refusés entiers, jamais de panique.
    #[test]
    fn fiches_hostiles_refusees() {
        let base = |ev: &str| inventee("GHSA-aaaa-bbbb-cccc", "crates.io", "caisse", ev);
        for ev in [
            // Deux clés dans un événement, aucune, une version vide, une version trop longue.
            r#"{"introduced":"0","fixed":"1"}"#,
            r"{}",
            r#"{"introduced":""}"#,
            &format!(r#"{{"introduced":"{}"}}"#, "9".repeat(VERSION_MAX + 1)),
            r#"{"introduced":"0\u0007"}"#,
            r#"{"introduced":0}"#,
        ] {
            assert_eq!(lire(base(ev).as_bytes()), None, "{ev}");
        }
        for hostile in [
            &b"pas du json"[..],
            b"[]",
            b"null",
            br#"{"id":"MAL-1"}"#,
            br#"{"id":"MAL-1","modified":"hier"}"#,
            br#"{"id":"MAL-1","modified":"9999-12-31T00:00:00Z"}"#,
            br#"{"id":"MAL-1","modified":"1969-12-31T00:00:00Z"}"#,
            br#"{"id":"../x","modified":"2026-11-30T10:00:00Z"}"#,
            br#"{"id":"","modified":"2026-11-30T10:00:00Z"}"#,
            br#"{"id":"MAL-1","modified":"2026-11-30T10:00:00Z","affected":[{"package":{"ecosystem":"npm","name":""}}]}"#,
            br#"{"id":"MAL-1","modified":"2026-11-30T10:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"a\nb"}}]}"#,
            br#"{"id":"MAL-1","modified":"2026-11-30T10:00:00Z","affected":[{"ranges":[{"type":"X","events":[{"introduced":"0"}]}],"package":{"ecosystem":"npm","name":"a"}}]}"#,
            br#"{"id":"MAL-1","modified":"2026-11-30T10:00:00Z","affected":[{"ranges":[{"type":"SEMVER","events":[]}],"package":{"ecosystem":"npm","name":"a"}}]}"#,
        ] {
            assert_eq!(lire(hostile), None, "{}", String::from_utf8_lossy(hostile));
        }
        // Une fiche plus grande que la borne n'est pas même lue.
        let mut grosse = base(r#"{"introduced":"0"}"#).into_bytes();
        grosse.resize(FICHE_MAX + 1, b' ');
        assert_eq!(lire(&grosse), None);
        // Trop de paquets touchés : refusée.
        let touche = r#"{"package":{"ecosystem":"npm","name":"a"}}"#;
        let trop = format!(
            r#"{{"id":"MAL-1","modified":"2026-11-30T10:00:00Z","affected":[{}]}}"#,
            vec![touche; TOUCHES_MAX + 1].join(",")
        );
        assert_eq!(lire(trop.as_bytes()), None);
        let assez = format!(
            r#"{{"id":"MAL-1","modified":"2026-11-30T10:00:00Z","affected":[{}]}}"#,
            vec![touche; TOUCHES_MAX].join(",")
        );
        assert_eq!(lire(assez.as_bytes()).unwrap().touches.len(), TOUCHES_MAX);
        // Un résumé trop long ou piégé n'est pas gardé (la fiche, si).
        let resume = format!(
            r#"{{"id":"MAL-1","modified":"2026-11-30T10:00:00Z","summary":"{}"}}"#,
            "a".repeat(RESUME_MAX + 1)
        );
        assert_eq!(lire(resume.as_bytes()).unwrap().resume, "");
    }

    #[test]
    fn cves_et_identifiants() {
        assert!(cve_sure("CVE-2026-0001") && cve_sure("CVE-2026-1234567"));
        for faux in [
            "CVE-26-0001",
            "CVE-2026-001",
            "CVE-2026-12345678",
            "cve-2026-0001",
            "CVE-2026-00a1",
        ] {
            assert!(!cve_sure(faux), "{faux}");
        }
        assert!(identifiant_sur("GHSA-aaaa-bbbb-cccc") && identifiant_sur("MAL-2026-19050"));
        for faux in ["", "MAL 1", "MAL/1", "a".repeat(65).as_str()] {
            assert!(!identifiant_sur(faux), "{faux}");
        }
        assert_eq!(date("2026-12-01T16:32:19.611546647Z"), Some(1_796_142_739));
        assert_eq!(date("2026-12-01"), None);
    }
}
