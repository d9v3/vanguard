//! Un `package-lock.json` v1 à v3 (écrit par n'importe qui) : JSON profond, types faux, chemins `node_modules` piégés,
//! dépendances imbriquées sans fin, adresses en guise de version. Lecteur pur de src/protection/osv/verrous.rs : jamais
//! de panique, et chaque paquet gardé a un nom et une version de la forme permise (jamais un chemin ni une adresse),
//! triés, sans doublon, en nombre borné.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/protection/osv/verrous.rs"]
mod verrous;

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let Some(lu) = verrous::package_lock(octets) else { return };
    assert!(lu.paquets.len() <= verrous::PAQUETS_MAX);
    assert!(lu.paquets.windows(2).all(|p| p[0] < p[1]), "non trié ou en double");
    for p in &lu.paquets {
        // Le nom, sans sa portée npm (« @portée/ ») : jamais un chemin, une adresse ni un blanc.
        let nom = match (p.ecosysteme, p.nom.strip_prefix('@')) {
            (verrous::Ecosysteme::Npm, Some(r)) => r.split_once('/').map_or("/", |(_, n)| n),
            _ => p.nom.as_str(),
        };
        assert!(!nom.is_empty() && !nom.contains(['/', '\\', ':']), "{p:?}");
        assert!(!nom.chars().any(|c| c.is_whitespace() || c.is_control()), "{p:?}");
        if let Some(v) = &p.version {
            assert!(v.as_bytes().first().is_some_and(u8::is_ascii_digit), "{p:?}");
            assert!(!v.contains(['/', '\\', ':', ' ']), "{p:?}");
        }
    }
});
