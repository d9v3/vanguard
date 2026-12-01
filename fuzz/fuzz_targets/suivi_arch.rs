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
    for t in suivi.touches(&installes) {
        // Un paquet touché est installé, et sa CVE a passé la forme stricte.
        assert!(installes.iter().any(|(n, _)| *n == t.paquet));
        assert!(t.cves.iter().all(|c| suivi_arch::cve_valide(c)));
        assert!(t.groupe < suivi.groupes_lus());
    }
    assert!(par_annee.values().sum::<usize>() <= suivi.groupes_lus().saturating_mul(suivi_arch::CVE_MAX));
});
