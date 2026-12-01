//! Le suivi de sécurité d'Arch (issues/all.json, téléchargé depuis security.archlinux.org) : la liste lue par
//! src/machine/linux/suivi_arch.rs, ses bornes (taille, groupes, paquets, CVE, versions), puis les paquets touchés.
//! Listes tronquées, groupes au mauvais type, versions et noms piégés, époques géantes.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../../src/machine/linux/suivi_arch.rs"]
mod suivi_arch;

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    let Some(suivi) = suivi_arch::lire(octets) else {
        return;
    };
    // Jamais plus de groupes que la borne, lus ou écartés.
    assert!(suivi.groupes_lus().saturating_add(suivi.ignores) <= suivi_arch::GROUPES_MAX);
    let _ = suivi.date();
    let par_annee = suivi.cves_par_annee();
    // Quelques paquets installés inventés, dont des versions piégées : jamais de panique.
    let installes: Vec<(String, String)> = ["essai", "lib32-essai", "a", "x"]
        .iter()
        .zip(["1.0-1", "99999999999999999999:1-1", "", "1:2-3-4"])
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    let touches = suivi.touches(&installes);
    let mut paires = std::collections::BTreeSet::new();
    let mut groupes = std::collections::BTreeSet::new();
    for t in &touches {
        // Un paquet touché est installé, une seule fois par groupe, et les CVE de son groupe ont la forme stricte.
        assert!(installes.iter().any(|(n, _)| *n == t.paquet));
        assert!(t.groupe < suivi.groupes_lus());
        assert!(paires.insert((t.paquet.as_str(), t.groupe)), "paire (paquet, groupe) en double");
        if groupes.insert(t.groupe) {
            assert!(suivi.cves_du_groupe(t.groupe).iter().all(|c| suivi_arch::cve_valide(c)));
        }
    }
    // Les CVE rendues (celles des groupes distincts touchés) restent bornées : jamais une copie par paquet.
    let rendues: usize = groupes.iter().map(|g| suivi.cves_du_groupe(*g).len()).sum();
    assert!(rendues <= groupes.len().saturating_mul(suivi_arch::CVE_MAX));
    assert!(touches.len() <= suivi.groupes_lus().saturating_mul(installes.len()));
    assert!(par_annee.values().sum::<usize>() <= suivi.groupes_lus().saturating_mul(suivi_arch::CVE_MAX));
});
