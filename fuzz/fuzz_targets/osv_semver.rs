//! Les versions SemVer et les plages des fiches d'OSV (src/protection/osv/semver.rs), comparées au crate `semver`
//! (celui de Cargo) : une version lue l'est aussi par lui, dans le même ordre ; une plage dont un bout n'est pas lu
//! ne conclut rien. Jamais de panique, quelle que soit la plage (bornes en désordre, en double, absurdes).
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/protection/osv/semver.rs"]
mod semver;

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let texte = String::from_utf8_lossy(octets);
    // Ligne 1 : la version ; lignes suivantes : « i x », « f x », « l x », « m x » (introduced, fixed,
    // last_affected, limit), seize au plus.
    let mut lignes = texte.lines();
    let version = lignes.next().unwrap_or_default();
    let bornes: Vec<semver::Borne<'_>> = lignes
        .take(16)
        .filter_map(|l| {
            let (genre, v) = l.split_once(' ')?;
            Some(match genre {
                "i" => semver::Borne::Introduite(v),
                "f" => semver::Borne::Corrigee(v),
                "l" => semver::Borne::DerniereTouchee(v),
                _ => semver::Borne::Limite(v),
            })
        })
        .collect();
    let lue = semver::lire(version);
    if let Some(v) = &lue {
        let cargo = ::semver::Version::parse(version);
        assert!(cargo.is_ok(), "{version:?} lue ici, refusée par semver");
        for b in &bornes {
            let (semver::Borne::Introduite(t)
            | semver::Borne::Corrigee(t)
            | semver::Borne::DerniereTouchee(t)
            | semver::Borne::Limite(t)) = *b;
            if let (Some(w), Ok(c), Ok(d)) = (semver::lire(t), &cargo, ::semver::Version::parse(t)) {
                assert_eq!(v.cmp(&w), c.cmp_precedence(&d), "{version:?} {t:?}");
            }
        }
    }
    let dans = semver::dans(version, &bornes);
    if lue.is_none() {
        assert_eq!(dans, None, "{version:?} : non lue, et pourtant jugée");
    }
    // Une borne illisible (hors « introduced 0 ») : rien n'est conclu.
    let illisible = bornes.iter().any(|b| match *b {
        semver::Borne::Introduite("0") => false,
        semver::Borne::Introduite(t)
        | semver::Borne::Corrigee(t)
        | semver::Borne::DerniereTouchee(t)
        | semver::Borne::Limite(t) => semver::lire(t).is_none(),
    });
    if illisible {
        assert_eq!(dans, None, "{version:?} {bornes:?}");
    }
});
