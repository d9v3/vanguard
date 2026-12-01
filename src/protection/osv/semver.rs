//! Les versions SemVer 2.0 (crates.io, npm) et les plages des fiches d'OSV (`introduced`, `fixed`,
//! `last_affected`, `limit`) : un lecteur maison prudent, sans `crate::` (le banc de fuzzing l'inclut tel quel,
//! fuzz/fuzz_targets/osv_semver.rs). Une version qui n'a pas exactement la forme de SemVer 2.0 n'est pas lue, et
//! une plage dont un bout n'est pas lu ne se juge pas : `None`, « à vérifier », jamais « épargné ».
//!
//! L'ordre est celui de SemVer 2.0 (§ 11) : majeur, mineur, correctif ; une préversion passe avant la version ; ses
//! identifiants se comparent un à un, numériques par valeur et avant les autres, les autres en ASCII, le plus court
//! avant quand l'un prolonge l'autre ; les métadonnées de construction (`+…`) ne comptent pas. Ses essais le
//! comparent au crate `semver`, celui de Cargo.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![forbid(unsafe_code)]

use std::cmp::Ordering;

/// Au-delà, une version n'est pas lue.
const LONGUEUR_MAX: usize = 128;

/// Un identifiant de préversion.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Identifiant {
    Nombre(u64),
    Texte(String),
}

impl Ord for Identifiant {
    fn cmp(&self, autre: &Self) -> Ordering {
        match (self, autre) {
            (Identifiant::Nombre(a), Identifiant::Nombre(b)) => a.cmp(b),
            (Identifiant::Nombre(_), Identifiant::Texte(_)) => Ordering::Less,
            (Identifiant::Texte(_), Identifiant::Nombre(_)) => Ordering::Greater,
            (Identifiant::Texte(a), Identifiant::Texte(b)) => a.as_bytes().cmp(b.as_bytes()),
        }
    }
}

impl PartialOrd for Identifiant {
    fn partial_cmp(&self, autre: &Self) -> Option<Ordering> {
        Some(self.cmp(autre))
    }
}

/// Une version SemVer 2.0, sans ses métadonnées de construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Version {
    noyau: [u64; 3],
    pre: Vec<Identifiant>,
}

impl Ord for Version {
    fn cmp(&self, autre: &Self) -> Ordering {
        self.noyau
            .cmp(&autre.noyau)
            .then_with(|| match (self.pre.is_empty(), autre.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&autre.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, autre: &Self) -> Option<Ordering> {
        Some(self.cmp(autre))
    }
}

/// Un nombre sans zéro de tête (« 0 » seul est permis), qui tient dans un `u64`.
fn nombre(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

/// Un identifiant : `[0-9A-Za-z-]+`, non vide.
fn identifiant_bien_forme(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// La version écrite `s`, ou `None` si elle n'a pas exactement la forme de SemVer 2.0.
pub(crate) fn lire(s: &str) -> Option<Version> {
    if s.len() > LONGUEUR_MAX {
        return None;
    }
    let (sans_construction, construction) = match s.split_once('+') {
        Some((v, c)) => (v, Some(c)),
        None => (s, None),
    };
    if let Some(c) = construction
        && !c.split('.').all(identifiant_bien_forme)
    {
        return None;
    }
    let (noyau, pre) = match sans_construction.split_once('-') {
        Some((n, p)) => (n, Some(p)),
        None => (sans_construction, None),
    };
    let mut parties = noyau.split('.');
    let noyau = [
        nombre(parties.next()?)?,
        nombre(parties.next()?)?,
        nombre(parties.next()?)?,
    ];
    if parties.next().is_some() {
        return None;
    }
    let pre = match pre {
        None => Vec::new(),
        Some(p) => p
            .split('.')
            .map(|i| {
                if !identifiant_bien_forme(i) {
                    None
                } else if i.bytes().all(|b| b.is_ascii_digit()) {
                    nombre(i).map(Identifiant::Nombre)
                } else {
                    Some(Identifiant::Texte(i.to_string()))
                }
            })
            .collect::<Option<Vec<_>>>()?,
    };
    Some(Version { noyau, pre })
}

/// Un événement d'une plage d'OSV, sa version écrite telle quelle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Borne<'a> {
    /// « introduced » : « 0 » veut dire depuis toujours.
    Introduite(&'a str),
    Corrigee(&'a str),
    DerniereTouchee(&'a str),
    Limite(&'a str),
}

/// `version` est-elle dans la plage de ces bornes ? L'algorithme du schéma d'OSV (« Evaluation ») : les événements
/// triés par version, une version touchée à partir d'un `introduced` qu'elle atteint, plus à partir d'un `fixed`
/// qu'elle atteint ou d'un `last_affected` qu'elle dépasse ; une `limit` atteinte la sort de la plage. `None` : la
/// version ou une borne n'est pas lue (rien n'est conclu), ou la plage n'a pas d'`introduced`.
pub(crate) fn dans(version: &str, bornes: &[Borne<'_>]) -> Option<bool> {
    let v = lire(version)?;
    if !bornes.iter().any(|b| matches!(b, Borne::Introduite(_))) {
        return None;
    }
    // « 0 » : avant toute version (la plus petite, 0.0.0-0, la vaut).
    let plus_petite = Version {
        noyau: [0; 3],
        pre: vec![Identifiant::Nombre(0)],
    };
    let mut triees = Vec::with_capacity(bornes.len());
    for b in bornes {
        let (texte, ordre) = match *b {
            Borne::Introduite(t) => (t, 0u8),
            Borne::Corrigee(t) => (t, 1),
            Borne::DerniereTouchee(t) => (t, 2),
            Borne::Limite(t) => (t, 3),
        };
        let bout = if ordre == 0 && texte == "0" {
            plus_petite.clone()
        } else {
            lire(texte)?
        };
        triees.push((bout, ordre));
    }
    triees.sort();
    if triees.iter().any(|(l, ordre)| *ordre == 3 && v >= *l) {
        return Some(false);
    }
    let mut touchee = false;
    for (bout, ordre) in &triees {
        match ordre {
            0 if v >= *bout => touchee = true,
            1 if v >= *bout => touchee = false,
            2 if v > *bout => touchee = false,
            _ => {}
        }
    }
    Some(touchee)
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::as_conversions, reason = "essais")]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn forme_de_semver() {
        for bonne in [
            "0.0.0",
            "1.2.3",
            "1.2.3-alpha.1",
            "1.2.3-0.a-b",
            "1.2.3+build.01",
            "10.20.30-rc.1+x",
        ] {
            assert!(lire(bonne).is_some(), "{bonne}");
        }
        for mauvaise in [
            "",
            "0",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.3-",
            "1.2.3-01",
            "1.2.3-a..b",
            "1.2.3+",
            "v1.2.3",
            " 1.2.3",
            "1.2.3 ",
            "1.2.3-é",
            "18446744073709551616.0.0",
            "1.2.3-a+b+c",
            "^1.2.3",
            "1.2.x",
        ] {
            assert!(lire(mauvaise).is_none(), "{mauvaise}");
        }
        assert!(lire(&format!("1.2.3-{}", "a".repeat(200))).is_none());
    }

    #[test]
    fn ordre_de_semver_2() {
        let suite = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.10.0",
            "2.0.0",
        ];
        for paire in suite.windows(2) {
            assert!(lire(paire[0]).unwrap() < lire(paire[1]).unwrap(), "{paire:?}");
        }
        assert_eq!(lire("1.0.0+a"), lire("1.0.0+b"));
    }

    #[test]
    fn plages_d_osv() {
        use Borne::*;
        let p = [Introduite("0"), Corrigee("1.2.0")];
        assert_eq!(dans("1.1.9", &p), Some(true));
        assert_eq!(dans("1.2.0-rc.1", &p), Some(true));
        assert_eq!(dans("1.2.0", &p), Some(false));
        let p = [
            Introduite("1.0.0"),
            Corrigee("1.0.5"),
            Introduite("2.0.0"),
            DerniereTouchee("2.1.0"),
        ];
        assert_eq!(dans("0.9.0", &p), Some(false));
        assert_eq!(dans("1.0.4", &p), Some(true));
        assert_eq!(dans("1.5.0", &p), Some(false));
        assert_eq!(dans("2.1.0", &p), Some(true));
        assert_eq!(dans("2.1.1", &p), Some(false));
        // Dans le désordre de la fiche : le même jugement.
        let p = [
            Corrigee("1.0.5"),
            DerniereTouchee("2.1.0"),
            Introduite("2.0.0"),
            Introduite("1.0.0"),
        ];
        assert_eq!(dans("1.0.4", &p), Some(true));
        assert_eq!(dans("2.0.5", &p), Some(true));
        assert_eq!(dans("1.9.0", &p), Some(false));
        assert_eq!(dans("3.0.0", &[Introduite("0"), Limite("2.0.0")]), Some(false));
        // Prudence : rien n'est conclu d'une borne ou d'une version illisible, ni d'une plage sans début.
        assert_eq!(dans("1.0.0", &[Introduite("0"), Corrigee("1.x")]), None);
        assert_eq!(dans("1.0", &[Introduite("0"), Corrigee("2.0.0")]), None);
        assert_eq!(dans("1.0.0", &[Corrigee("2.0.0")]), None);
        assert_eq!(dans("1.0.0", &[]), None);
    }

    /// Des versions tirées au hasard dans un petit alphabet (pour que les égalités et les préfixes arrivent).
    fn version_au_hasard() -> impl Strategy<Value = String> {
        let n = prop_oneof![Just("0"), Just("1"), Just("2"), Just("10"), Just("01")];
        let pre = prop::collection::vec(
            prop_oneof![
                Just("alpha"),
                Just("beta"),
                Just("1"),
                Just("0"),
                Just("11"),
                Just("a-1"),
                Just("01")
            ],
            0..3,
        );
        let construction = prop_oneof![Just(""), Just("+b"), Just("+01.x")];
        (n.clone(), n.clone(), n, pre, construction).prop_map(|(a, b, c, pre, construction)| {
            let pre = if pre.is_empty() {
                String::new()
            } else {
                format!("-{}", pre.join("."))
            };
            format!("{a}.{b}.{c}{pre}{construction}")
        })
    }

    proptest! {
        /// Comparé au crate `semver` (celui de Cargo) : une version lue l'est aussi par lui, et l'ordre est le même.
        #[test]
        fn comme_le_crate_semver(a in version_au_hasard(), b in version_au_hasard()) {
            let (oa, ob) = (::semver::Version::parse(&a), ::semver::Version::parse(&b));
            prop_assert_eq!(lire(&a).is_some(), oa.is_ok(), "{}", a);
            if let (Some(va), Some(vb), Ok(oa), Ok(ob)) = (lire(&a), lire(&b), oa, ob) {
                prop_assert_eq!(va.cmp(&vb), oa.cmp_precedence(&ob), "{} {}", a, b);
            }
        }

        /// N'importe quel texte : jamais de panique, et ce qui est lu l'est aussi par `semver`.
        #[test]
        fn texte_quelconque(s in "[0-9a-z.+-]{0,16}") {
            if lire(&s).is_some() {
                prop_assert!(::semver::Version::parse(&s).is_ok(), "{}", s);
            }
        }
    }
}
