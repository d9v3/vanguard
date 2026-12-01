//! Le suivi de sécurité d'Arch (security.archlinux.org, `issues/all.json`), lu sans rien lancer : une liste JSON de
//! groupes de failles (« AVG-… »), chacun avec ses paquets, son état, sa gravité, la version qui le corrige et ses
//! CVE. Ce lecteur est PUR : ni réseau, ni fichier, ni programme, ni `crate::` (le banc de fuzzing l'inclut tel quel,
//! fuzz/fuzz_targets/suivi_arch.rs). Le téléchargement, la copie scellée et sa garde sont dans `maj`.
//!
//! La liste vient d'Internet : c'est une donnée hostile. La liste entière est bornée (`TAILLE_MAX`, `GROUPES_MAX`) et
//! refusée au-delà ; chaque groupe l'est aussi (`PAQUETS_MAX`, `CVE_MAX`, `VERSION_MAX`, forme des noms, des versions
//! et des CVE) : un groupe hors de ces bornes est écarté ET compté (`Suivi::ignores`), jamais tu ni cru sain. Les noms
//! de paquets ne servent que de clés, comparés à ceux de la base locale de pacman : jamais dans une commande ni dans
//! un chemin. Seuls un nom de paquet (égal à un nom installé) et des CVE en sont montrés : leur forme stricte,
//! vérifiée ici, n'a aucun caractère de contrôle ni d'échappement.
//!
//! La règle est celle d'arch-audit (qu'on ne lance plus) : un paquet installé est touché par un groupe qui n'est pas
//! « Not affected » quand le groupe n'a pas de version corrigée, ou quand la version installée est plus vieille que
//! celle-là (`vercmp`, la comparaison de pacman).

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// La liste entière au-delà de laquelle rien n'est lu : la vraie fait moins de 1 Mio (903 116 octets en juin 2026).
pub(crate) const TAILLE_MAX: usize = 16 << 20;
/// Les groupes au-delà desquels la liste est refusée : 2 456 en juin 2026, le suivi en ajoute quelques centaines par
/// an au plus.
pub(crate) const GROUPES_MAX: usize = 20_000;
/// Les paquets d'un groupe : 5 au plus en juin 2026.
pub(crate) const PAQUETS_MAX: usize = 256;
/// Les CVE d'un groupe : 108 au plus en juin 2026.
pub(crate) const CVE_MAX: usize = 1_000;
/// Une version (« 1:2.0.0-1 ») ou un nom de paquet : 25 octets au plus en juin 2026.
pub(crate) const VERSION_MAX: usize = 128;
/// Les chiffres d'une époque (« 1: ») : au-delà, la version est piégée, jamais une vraie.
const EPOQUE_MAX: usize = 9;
/// La plus longue CVE lue (« CVE-2026-1234567 » en fait 16).
const CVE_LONGUEUR_MAX: usize = 32;

/// L'état d'un groupe dans le suivi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Statut {
    /// « Fixed » : une version corrigée est dans les dépôts.
    Corrige,
    /// « Vulnerable » : pas de version corrigée publiée.
    Vulnerable,
    /// « Unknown » : le suivi ne sait pas ; avec une version corrigée, elle compte.
    Inconnu,
    /// « Testing » : la version corrigée n'est que dans le dépôt de test, pas encore pour tout le monde. arch-audit
    /// ne la montre qu'avec --show-testing ; ici, elle compte comme une faille sans correctif publié.
    EnEssai,
    /// « Not affected » : le paquet d'Arch n'est pas touché. Ne compte jamais.
    NonTouche,
}

/// La gravité écrite par le suivi.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Gravite {
    Inconnue,
    Basse,
    Moyenne,
    Haute,
    Critique,
}

/// Un groupe lu et dans ses bornes.
#[derive(Debug)]
struct Groupe {
    paquets: Vec<String>,
    statut: Statut,
    gravite: Gravite,
    corrige_en: Option<String>,
    cves: Vec<String>,
}

/// Le suivi lu : ses groupes dans les bornes, et combien ont été écartés.
#[derive(Debug)]
pub(crate) struct Suivi {
    groupes: Vec<Groupe>,
    /// Les groupes écartés : illisibles ou hors des bornes. Jamais comptés sains : l'appelant le dit.
    pub ignores: usize,
}

/// Un paquet installé touché par un groupe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Touche {
    /// Son nom, tel que la base locale et le suivi l'écrivent (les deux sont égaux).
    pub paquet: String,
    /// Le rang du groupe dans la liste : deux paquets touchés par le même groupe sont une seule faille.
    pub groupe: usize,
    /// Une version corrigée est publiée et plus récente que l'installée : la mise à jour suffit.
    pub corrige: bool,
    pub gravite: Gravite,
    pub cves: Vec<String>,
}

/// Le groupe tel qu'écrit dans la liste (les autres champs, `affected`, `ticket`, `advisories`, `type`, ne servent
/// pas).
#[derive(serde::Deserialize)]
struct Brut {
    packages: Vec<String>,
    status: String,
    severity: String,
    fixed: Option<String>,
    issues: Vec<String>,
}

/// Lit le suivi. `None` : ce n'est pas une liste JSON, ou elle dépasse `TAILLE_MAX` ou `GROUPES_MAX` (refusée
/// entière : la vraie est loin de ces bornes). Un groupe illisible ou hors bornes est écarté et compté.
pub(crate) fn lire(octets: &[u8]) -> Option<Suivi> {
    if octets.len() > TAILLE_MAX {
        return None;
    }
    let texte = std::str::from_utf8(octets).ok()?;
    let mut lecteur = serde_json::Deserializer::from_str(texte);
    let bruts = serde::Deserializer::deserialize_seq(&mut lecteur, Elements).ok()?;
    lecteur.end().ok()?;
    let mut suivi = Suivi {
        groupes: Vec::with_capacity(bruts.len()),
        ignores: 0,
    };
    for brut in bruts {
        match serde_json::from_str::<Brut>(brut.get()).ok().and_then(groupe) {
            Some(g) => suivi.groupes.push(g),
            None => suivi.ignores = suivi.ignores.saturating_add(1),
        }
    }
    Some(suivi)
}

/// Les éléments de la liste, chacun encore en texte, sans jamais en garder plus de `GROUPES_MAX` : une liste de
/// millions de « {} » s'arrête au premier de trop, sans que la mémoire suive.
struct Elements;

impl<'de> serde::de::Visitor<'de> for Elements {
    type Value = Vec<&'de serde_json::value::RawValue>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("une liste de groupes")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut v = Vec::new();
        while let Some(e) = seq.next_element::<&'de serde_json::value::RawValue>()? {
            if v.len() >= GROUPES_MAX {
                return Err(serde::de::Error::custom("trop de groupes"));
            }
            v.push(e);
        }
        Ok(v)
    }
}

/// Un groupe dans ses bornes, ou `None` (écarté). Un groupe « Fixed » sans version corrigée se contredit : écarté.
fn groupe(b: Brut) -> Option<Groupe> {
    let statut = match b.status.as_str() {
        "Fixed" => Statut::Corrige,
        "Vulnerable" => Statut::Vulnerable,
        "Unknown" => Statut::Inconnu,
        "Testing" => Statut::EnEssai,
        "Not affected" => Statut::NonTouche,
        _ => return None,
    };
    let gravite = match b.severity.as_str() {
        "Critical" => Gravite::Critique,
        "High" => Gravite::Haute,
        "Medium" => Gravite::Moyenne,
        "Low" => Gravite::Basse,
        "Unknown" => Gravite::Inconnue,
        _ => return None,
    };
    if b.packages.is_empty() || b.packages.len() > PAQUETS_MAX || !b.packages.iter().all(|p| nom_valide(p)) {
        return None;
    }
    if b.issues.len() > CVE_MAX || !b.issues.iter().all(|c| cve_valide(c)) {
        return None;
    }
    if let Some(v) = &b.fixed
        && !version_valide(v)
    {
        return None;
    }
    if statut == Statut::Corrige && b.fixed.is_none() {
        return None;
    }
    Some(Groupe {
        paquets: b.packages,
        statut,
        gravite,
        corrige_en: b.fixed,
        cves: b.issues,
    })
}

/// Un nom de paquet d'Arch : minuscules, chiffres et « @._+- », `VERSION_MAX` octets au plus.
pub(crate) fn nom_valide(nom: &str) -> bool {
    !nom.is_empty()
        && nom.len() <= VERSION_MAX
        && nom
            .bytes()
            .all(|o| o.is_ascii_lowercase() || o.is_ascii_digit() || b"@._+-".contains(&o))
}

/// Une version de pacman, « \[époque:\]version-révision » : l'époque en chiffres (`EPOQUE_MAX` au plus), la version en
/// lettres, chiffres et « ._+~ », un seul tiret, la révision en chiffres et points ; ASCII, `VERSION_MAX` octets au
/// plus. Toutes les versions du vrai suivi ont cette forme (4 709 en juin 2026).
pub(crate) fn version_valide(v: &str) -> bool {
    if v.is_empty() || v.len() > VERSION_MAX || !v.is_ascii() {
        return false;
    }
    let reste = match v.split_once(':') {
        Some((epoque, reste)) => {
            if epoque.is_empty() || epoque.len() > EPOQUE_MAX || !epoque.bytes().all(|o| o.is_ascii_digit()) {
                return false;
            }
            reste
        }
        None => v,
    };
    let Some((version, revision)) = reste.split_once('-') else {
        return false;
    };
    !version.is_empty()
        && version
            .bytes()
            .all(|o| o.is_ascii_alphanumeric() || b"._+~".contains(&o))
        && !revision.is_empty()
        && revision.bytes().all(|o| o.is_ascii_digit() || o == b'.')
}

/// Une CVE de la forme stricte `CVE-AAAA-NNNN+`, en chiffres ASCII, sans espace ni minuscule : celle du suivi. Le
/// catalogue KEV (`protection::kev`) a sa propre lecture, plus souple (il rogne et met en majuscules), liée à son
/// JSON : ce module-ci reste pur pour le banc de fuzzing, et ne la partage donc pas.
pub(crate) fn cve_valide(c: &str) -> bool {
    let Some(reste) = c.strip_prefix("CVE-") else {
        return false;
    };
    let Some((annee, numero)) = reste.split_once('-') else {
        return false;
    };
    c.len() <= CVE_LONGUEUR_MAX
        && annee.len() == 4
        && annee.bytes().all(|o| o.is_ascii_digit())
        && numero.len() >= 4
        && numero.bytes().all(|o| o.is_ascii_digit())
}

/// L'année d'une CVE déjà validée (« CVE-2024-3400 » → 2024).
fn annee_de(cve: &str) -> Option<u16> {
    cve.get(4..8)?.parse().ok()
}

impl Suivi {
    /// Les groupes lus dans leurs bornes, « Not affected » compris : le nombre d'entrées de la mesure de la garde.
    pub(crate) fn groupes_lus(&self) -> usize {
        self.groupes.len()
    }

    /// Les CVE distinctes de la liste, par année (celle de leur numéro).
    pub(crate) fn cves_par_annee(&self) -> BTreeMap<u16, usize> {
        let distinctes: BTreeSet<&str> = self
            .groupes
            .iter()
            .flat_map(|g| g.cves.iter().map(String::as_str))
            .collect();
        let mut par_annee = BTreeMap::new();
        for annee in distinctes.into_iter().filter_map(annee_de) {
            let n: &mut usize = par_annee.entry(annee).or_default();
            *n = n.saturating_add(1);
        }
        par_annee
    }

    /// La date de la liste pour la garde de vraisemblance : le 1er janvier (UTC, secondes depuis 1970) de la plus
    /// grande année de ses CVE. La liste n'écrit aucune date : c'est la seule qu'elle porte. Elle ne bouge qu'une fois
    /// l'an : la garde n'arrête donc qu'une liste rejouée d'une année d'avant, pas d'une semaine (voir
    /// MODELE-DE-MENACE.md). `None` : aucune CVE.
    pub(crate) fn date(&self) -> Option<i64> {
        let annee = *self.cves_par_annee().keys().next_back()?;
        let jour = chrono::NaiveDate::from_ymd_opt(i32::from(annee), 1, 1)?;
        Some(jour.and_hms_opt(0, 0, 0)?.and_utc().timestamp())
    }

    /// Les paquets installés (`(nom, version)`, de la base locale) que des groupes touchent, dans l'ordre de la
    /// liste. « Not affected » ne compte jamais ; une version corrigée publiée compte quand l'installée est plus
    /// vieille (`vercmp`, égale : corrigée) ; sans elle (« Vulnerable », « Unknown »), ou seulement en test, le paquet
    /// installé est touché sans correctif publié.
    pub(crate) fn touches(&self, installes: &[(String, String)]) -> Vec<Touche> {
        let versions: HashMap<&str, &str> = installes.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        let mut touches = Vec::new();
        for (rang, g) in self.groupes.iter().enumerate() {
            if g.statut == Statut::NonTouche {
                continue;
            }
            for p in &g.paquets {
                let Some(version_installee) = versions.get(p.as_str()) else {
                    continue;
                };
                let corrige = match (&g.corrige_en, g.statut) {
                    (Some(_), Statut::EnEssai) | (None, _) => false,
                    (Some(version_corrigee), _) => {
                        if vercmp(version_installee, version_corrigee) != Ordering::Less {
                            continue;
                        }
                        true
                    }
                };
                touches.push(Touche {
                    paquet: p.clone(),
                    groupe: rang,
                    corrige,
                    gravite: g.gravite,
                    cves: g.cves.clone(),
                });
            }
        }
        touches
    }
}

/// Deux versions de paquet comparées comme pacman (alpm_pkg_vercmp) : « époque:version-révision », l'époque
/// d'abord (0 si absente), puis la version, puis la révision quand les deux en ont une. Sur n'importe quel texte,
/// sans paniquer : une époque géante se compare par sa longueur, jamais convertie en nombre.
pub(crate) fn vercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    // Les chiffres de tête suivis de « : » sont l'époque ; la révision suit le dernier tiret de ce qui reste.
    let decouper = |evr: &str| -> (String, String, Option<String>) {
        let chiffres = evr.bytes().take_while(u8::is_ascii_digit).count();
        let (epoque, reste) = match evr[chiffres..].strip_prefix(':') {
            Some(reste) if chiffres > 0 => (evr[..chiffres].to_string(), reste),
            Some(reste) => ("0".to_string(), reste),
            None => ("0".to_string(), evr),
        };
        match reste.rsplit_once('-') {
            Some((v, r)) => (epoque, v.to_string(), Some(r.to_string())),
            None => (epoque, reste.to_string(), None),
        }
    };
    let (e1, v1, r1) = decouper(a);
    let (e2, v2, r2) = decouper(b);
    rpmvercmp(&e1, &e2)
        .then_with(|| rpmvercmp(&v1, &v2))
        .then_with(|| match (r1, r2) {
            (Some(r1), Some(r2)) => rpmvercmp(&r1, &r2),
            _ => Ordering::Equal,
        })
}

/// La comparaison de rpm que pacman reprend : des segments de chiffres ou de lettres, séparés par le reste. Un
/// segment numérique bat un segment de lettres ; les nombres se comparent sans leurs zéros de tête ; à la fin, ce
/// qui reste gagne, sauf des lettres (« 1.0 » est plus récent que « 1.0beta »).
fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    // Les deux restes avancent segment par segment, sans indice.
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    while !a.is_empty() && !b.is_empty() {
        let (sep_a, reste_a) = debut_tant_que(a, |o| !o.is_ascii_alphanumeric());
        let (sep_b, reste_b) = debut_tant_que(b, |o| !o.is_ascii_alphanumeric());
        (a, b) = (reste_a, reste_b);
        if a.is_empty() || b.is_empty() {
            break;
        }
        // Des séparateurs de longueurs différentes décident à eux seuls.
        if sep_a.len() != sep_b.len() {
            return sep_a.len().cmp(&sep_b.len());
        }
        let nombre = a.first().is_some_and(u8::is_ascii_digit);
        let genre = if nombre {
            u8::is_ascii_digit
        } else {
            u8::is_ascii_alphabetic
        };
        let (s1, reste_a) = debut_tant_que(a, genre);
        let (s2, reste_b) = debut_tant_que(b, genre);
        // Deux segments de genres différents : les chiffres sont plus récents.
        if s2.is_empty() {
            return if nombre { Ordering::Greater } else { Ordering::Less };
        }
        let (mut s1, mut s2) = (s1, s2);
        if nombre {
            s1 = debut_tant_que(s1, |o| *o == b'0').1;
            s2 = debut_tant_que(s2, |o| *o == b'0').1;
            if s1.len() != s2.len() {
                return s1.len().cmp(&s2.len());
            }
        }
        if s1 != s2 {
            return s1.cmp(s2);
        }
        (a, b) = (reste_a, reste_b);
    }
    if a.is_empty() && b.is_empty() {
        return Ordering::Equal;
    }
    let lettre = |s: &[u8]| s.first().is_some_and(u8::is_ascii_alphabetic);
    if (a.is_empty() && !lettre(b)) || lettre(a) {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

/// Le début de `o` tant que `garder` dit oui, et ce qui suit.
fn debut_tant_que(o: &[u8], garder: impl Fn(&u8) -> bool) -> (&[u8], &[u8]) {
    let n = o.iter().take_while(|c| garder(c)).count();
    // `n` compte des octets de `o` : la coupe ne manque jamais ; sans elle, tout serait le début.
    o.split_at_checked(n).unwrap_or((o, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un groupe écrit comme le vrai suivi (tous ses champs), aux valeurs inventées.
    fn groupe_json(
        nom: &str,
        paquets: &[&str],
        statut: &str,
        gravite: &str,
        corrige: Option<&str>,
        cves: &[&str],
    ) -> String {
        serde_json::json!({
            "name": nom,
            "packages": paquets,
            "status": statut,
            "severity": gravite,
            "type": "arbitrary code execution",
            "affected": "0.1-1",
            "fixed": corrige,
            "ticket": null,
            "issues": cves,
            "advisories": []
        })
        .to_string()
    }

    fn liste(groupes: &[String]) -> Vec<u8> {
        format!("[{}]", groupes.join(",")).into_bytes()
    }

    /// Le jeu réduit, au format réel : un cas par règle.
    fn jeu() -> Suivi {
        lire(&liste(&[
            // 0 : correctif publié.
            groupe_json(
                "AVG-9001",
                &["essai-ssl", "lib32-essai-ssl"],
                "Fixed",
                "High",
                Some("3.5.1-1"),
                &["CVE-2026-90001"],
            ),
            // 1 : pas de correctif.
            groupe_json(
                "AVG-9002",
                &["essai-pam"],
                "Vulnerable",
                "High",
                None,
                &["CVE-2025-90002"],
            ),
            // 2 : « Not affected » : jamais compté, même avec une version installée plus vieille.
            groupe_json(
                "AVG-9003",
                &["essai-lua"],
                "Not affected",
                "Low",
                Some("9.9-1"),
                &["CVE-2025-90003"],
            ),
            // 3 : la version installée est celle qui corrige.
            groupe_json(
                "AVG-9004",
                &["essai-curl"],
                "Fixed",
                "Medium",
                Some("8.10.0-1"),
                &["CVE-2026-90004"],
            ),
            // 4 : l'époque compte d'abord : 2.5-1 (époque 0) est plus vieux que 1:2.0-1.
            groupe_json(
                "AVG-9005",
                &["essai-epoque", "essai-epoque2"],
                "Fixed",
                "Critical",
                Some("1:2.0-1"),
                &["CVE-2026-90005"],
            ),
            // 5 : la révision (pkgrel) : 5.2-2 est plus vieux que 5.2-3, 5.2-10 plus récent.
            groupe_json(
                "AVG-9006",
                &["essai-bash", "essai-bash2"],
                "Fixed",
                "Low",
                Some("5.2-3"),
                &["CVE-2026-90006"],
            ),
            // 6 : correctif seulement en test.
            groupe_json(
                "AVG-9007",
                &["essai-fox"],
                "Testing",
                "High",
                Some("150.0-1"),
                &["CVE-2026-90007"],
            ),
            // 7 : état inconnu, avec et sans version corrigée.
            groupe_json(
                "AVG-9008",
                &["essai-glib"],
                "Unknown",
                "Unknown",
                Some("2.80.0-1"),
                &["CVE-2026-90008"],
            ),
            groupe_json(
                "AVG-9009",
                &["essai-zip"],
                "Unknown",
                "Medium",
                None,
                &["CVE-2026-90009"],
            ),
        ]))
        .unwrap()
    }

    fn installes() -> Vec<(String, String)> {
        [
            ("essai-ssl", "3.5.0-1"),
            ("lib32-essai-ssl", "3.5.1-1"),
            ("essai-pam", "1.7.0-1"),
            ("essai-lua", "1.0-1"),
            ("essai-curl", "8.10.0-1"),
            ("essai-epoque", "2.5-1"),
            ("essai-epoque2", "1:2.0-1"),
            ("essai-bash", "5.2-2"),
            ("essai-bash2", "5.2-10"),
            ("essai-fox", "149.0-1"),
            ("essai-glib", "2.79.0-1"),
            ("essai-zip", "3.0-1"),
            ("pas-dans-le-suivi", "1.0-1"),
        ]
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .to_vec()
    }

    /// Ce qu'arch-audit donnerait sur ce jeu, écrit à la main d'après sa règle (src/lib.rs d'arch-audit) : un paquet
    /// est montré s'il est installé, que son groupe n'est pas « Not affected », et que le groupe n'a pas de version
    /// corrigée (fixed None) ou que vercmp(installée, corrigée) == Less ; « Testing » seulement avec --show-testing.
    /// arch-audit n'est pas lancé : la table est la référence.
    ///
    /// (paquet, montré par arch-audit, montré avec --show-testing, avec un correctif publié)
    const ARCH_AUDIT: [(&str, bool, bool, bool); 12] = [
        ("essai-ssl", true, true, true),
        ("lib32-essai-ssl", false, false, false),
        ("essai-pam", true, true, false),
        ("essai-lua", false, false, false),
        ("essai-curl", false, false, false),
        ("essai-epoque", true, true, true),
        ("essai-epoque2", false, false, false),
        ("essai-bash", true, true, true),
        ("essai-bash2", false, false, false),
        ("essai-fox", false, true, false),
        ("essai-glib", true, true, true),
        ("essai-zip", true, true, false),
    ];

    /// Les mêmes paquets qu'arch-audit --show-testing, avec le même « correctif publié » ; seul écart voulu, un
    /// correctif en test compte comme pas encore publié (arch-audit le tait sans --show-testing : ici, il est dit).
    #[test]
    fn comme_arch_audit() {
        let suivi = jeu();
        assert_eq!((suivi.groupes_lus(), suivi.ignores), (9, 0));
        let touches = suivi.touches(&installes());
        for (paquet, montre, montre_en_essai, corrige) in ARCH_AUDIT {
            let t = touches.iter().find(|t| t.paquet == paquet);
            assert_eq!(t.is_some(), montre_en_essai, "{paquet}");
            if montre {
                assert_eq!(t.map(|t| t.corrige), Some(corrige), "{paquet}");
            }
        }
        assert!(!touches.iter().any(|t| t.paquet == "pas-dans-le-suivi"));
        let fox = touches.iter().find(|t| t.paquet == "essai-fox").unwrap();
        assert!(!fox.corrige);
        assert_eq!(touches.len(), 7);
        // Le rang du groupe, sa gravité et ses CVE suivent chaque paquet touché.
        let ssl = &touches[0];
        assert_eq!(
            (ssl.groupe, ssl.gravite, ssl.cves.as_slice()),
            (0, Gravite::Haute, ["CVE-2026-90001".to_string()].as_slice())
        );
        let epoque = touches.iter().find(|t| t.paquet == "essai-epoque").unwrap();
        assert_eq!((epoque.groupe, epoque.gravite), (4, Gravite::Critique));
    }

    /// Les CVE distinctes par année, et la date de la mesure : le 1er janvier UTC de la plus grande année.
    #[test]
    fn annees_et_date() {
        let suivi = jeu();
        let par_annee = suivi.cves_par_annee();
        assert_eq!(par_annee.get(&2025), Some(&2));
        assert_eq!(par_annee.get(&2026), Some(&7));
        // 2026-01-01T00:00:00Z.
        assert_eq!(suivi.date(), Some(1_767_225_600));
        // Une même CVE dans deux groupes ne compte qu'une fois.
        let double = lire(&liste(&[
            groupe_json(
                "AVG-1",
                &["a"],
                "Vulnerable",
                "Low",
                None,
                &["CVE-2024-10001", "CVE-2024-10001"],
            ),
            groupe_json("AVG-2", &["b"], "Vulnerable", "Low", None, &["CVE-2024-10001"]),
        ]))
        .unwrap();
        assert_eq!(double.cves_par_annee().get(&2024), Some(&1));
        // Sans CVE, pas de date : la garde refuse la mesure.
        let sans = lire(&liste(&[groupe_json("AVG-1", &["a"], "Vulnerable", "Low", None, &[])])).unwrap();
        assert_eq!(sans.date(), None);
    }

    /// Les pièges : un groupe hors bornes est écarté et compté, une liste hors bornes refusée ; jamais de panique.
    #[test]
    fn pieges() {
        let ecarte = |g: String| {
            let s = lire(&liste(&[
                g,
                groupe_json("AVG-2", &["sain"], "Vulnerable", "Low", None, &[]),
            ]))
            .unwrap();
            assert_eq!((s.groupes_lus(), s.ignores), (1, 1));
            assert_eq!(s.touches(&[("x".into(), "1-1".into())]).len(), 0);
        };
        let g = |paquets: &[&str], statut: &str, gravite: &str, corrige: Option<&str>, cves: &[&str]| {
            groupe_json("AVG-1", paquets, statut, gravite, corrige, cves)
        };
        // Versions : 129 octets, époque géante, plusieurs tirets, Unicode, sans révision, vide.
        let longue = format!("{}-1", "1".repeat(VERSION_MAX - 1));
        assert_eq!(longue.len(), VERSION_MAX + 1);
        let juste = format!("{}-1", "1".repeat(VERSION_MAX - 2));
        assert!(version_valide(&juste));
        for v in [
            longue.as_str(),
            "99999999999999999999:1.0-1",
            "1.0-1-1",
            "1.0é-1",
            "1.0",
            "",
            ":1.0-1",
            "1.0-",
            "-1",
            "1.0-1a",
            "1 .0-1",
        ] {
            assert!(!version_valide(v), "{v}");
            ecarte(g(&["x"], "Fixed", "High", Some(v), &[]));
        }
        assert!(version_valide("123456789:1.0-1") && version_valide("1.0+r2~rc1-1.1"));
        // Noms hors de l'alphabet (majuscule, Unicode, barre, espace, vide, trop long).
        let nom_long = "a".repeat(VERSION_MAX + 1);
        for n in ["Essai", "essaié", "a/b", "a b", "", nom_long.as_str(), "a\u{0}"] {
            ecarte(g(&[n], "Vulnerable", "High", None, &[]));
        }
        // 257 paquets : écarté ; 256 : lu.
        let noms: Vec<String> = (0..=PAQUETS_MAX).map(|i| format!("p{i}")).collect();
        let refs: Vec<&str> = noms.iter().map(String::as_str).collect();
        ecarte(g(&refs, "Vulnerable", "High", None, &[]));
        let s = lire(&liste(&[g(&refs[..PAQUETS_MAX], "Vulnerable", "High", None, &[])])).unwrap();
        assert_eq!((s.groupes_lus(), s.ignores), (1, 0));
        ecarte(g(&[], "Vulnerable", "High", None, &[]));
        // CVE : de forme stricte, et pas plus de `CVE_MAX`.
        for c in [
            "cve-2024-1234",
            "CVE-24-1234",
            "CVE-2024-123",
            "CVE-2024-12a4",
            " CVE-2024-1234",
            "AVG-1",
        ] {
            assert!(!cve_valide(c), "{c}");
            ecarte(g(&["x"], "Vulnerable", "High", None, &[c]));
        }
        let trop_longue = format!("CVE-2024-{}", "1".repeat(CVE_LONGUEUR_MAX));
        assert!(!cve_valide(&trop_longue));
        let cves: Vec<String> = (0..=CVE_MAX).map(|i| format!("CVE-2024-{i:05}")).collect();
        let refs: Vec<&str> = cves.iter().map(String::as_str).collect();
        ecarte(g(&["x"], "Vulnerable", "High", None, &refs));
        // État ou gravité inconnus, « Fixed » sans version, champs manquants ou d'un autre type.
        ecarte(g(&["x"], "Corrigé", "High", None, &[]));
        ecarte(g(&["x"], "Vulnerable", "Grave", None, &[]));
        ecarte(g(&["x"], "Fixed", "High", None, &[]));
        ecarte("{}".to_string());
        ecarte(r#"{"packages":"x","status":"Vulnerable","severity":"High","fixed":null,"issues":[]}"#.to_string());
        ecarte("42".to_string());
    }

    /// La liste entière : 20 000 groupes lus, 21 000 refusés ; plus de 16 Mio, pas du JSON, pas une liste, des
    /// octets après la liste : refusée.
    #[test]
    fn liste_hors_bornes() {
        let n = |groupes: usize| format!("[{}]", vec!["{}"; groupes].join(",")).into_bytes();
        let s = lire(&n(GROUPES_MAX)).unwrap();
        assert_eq!((s.groupes_lus(), s.ignores), (0, GROUPES_MAX));
        assert!(lire(&n(21_000)).is_none());
        let mut grosse = b"[".to_vec();
        grosse.resize(17 << 20, b' ');
        grosse.push(b']');
        assert!(lire(&grosse).is_none());
        for o in [&b"{}"[..], b"", b"[", b"[] []", b"\xff[]", b"null"] {
            assert!(lire(o).is_none(), "{o:?}");
        }
        assert_eq!(lire(b"[]").map(|s| s.groupes_lus()), Some(0));
    }

    /// vercmp sur des pièges : époque géante, Unicode, tirets en trop, vide ; jamais de panique, et symétrique.
    #[test]
    fn vercmp_pieges() {
        assert_eq!(vercmp("99999999999999999999:1-1", "1:1-1"), Ordering::Greater);
        assert_eq!(vercmp("1:2.0-1", "2.0-1"), Ordering::Greater);
        assert_eq!(vercmp("5.2-10", "5.2-3"), Ordering::Greater);
        for (a, b) in [
            ("é1-1", "1-1"),
            ("1-1-1", "1-1"),
            ("", "1"),
            (":", "-"),
            ("1:", "1:-"),
            ("~~", "~"),
        ] {
            assert_eq!(vercmp(a, b), vercmp(b, a).reverse(), "{a} {b}");
        }
    }
}
