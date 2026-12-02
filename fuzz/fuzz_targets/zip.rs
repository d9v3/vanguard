//! Les archives zip téléchargées (tldr-pages, exports d'OSV), lues ou contrôlées entières : répertoire central qui
//! ment sur les tailles et les positions, fin zip64 piégée, noms démesurés ou qui sont des chemins, flux deflate
//! abîmés, bombes, CRC faux, entrées en nombre.
#![no_main]
// Aucun unsafe ici ni dans ce que la cible inclut (src/, cales) : refusé sans recours, un allow ne compile pas.
#![forbid(unsafe_code)]

/// Les bornes du lecteur (`archives::Bornes`), à la place où il les attend.
#[derive(Clone, Copy)]
pub struct Bornes {
    pub entrees: usize,
    pub fichier: usize,
    pub total: usize,
}

#[path = "../../src/archives/crc32.rs"]
mod crc32;

#[allow(dead_code)]
#[path = "../../src/archives/deflate.rs"]
mod deflate;

#[allow(dead_code)]
#[path = "../../src/archives/zip.rs"]
mod zip;

const BORNES: Bornes = Bornes {
    entrees: 1000,
    fichier: 1 << 16,
    total: 1 << 18,
};

libfuzzer_sys::fuzz_target!(|octets: &[u8]| {
    // Le parcours entrée par entrée de l'analyse des fichiers, puis chaque entrée extraite, bornée.
    let p = zip::parcourir(octets, BORNES.entrees);
    assert!(p.entrees.len() <= BORNES.entrees);
    for vue in &p.entrees {
        if let Ok(x) = zip::extraire_avant(octets, vue, BORNES.fichier, None) {
            assert!(x.contenu.len() <= BORNES.fichier);
        }
    }
    let lus = zip::lire(octets, &BORNES);
    assert!(lus.len() <= BORNES.entrees);
    assert!(lus.iter().map(|(_, c)| c.len()).sum::<usize>() <= BORNES.total);
    assert!(lus.iter().all(|(_, c)| c.len() <= BORNES.fichier));
    // Une échéance déjà passée : la première entrée seulement se lit, et l'archive est alors refusée entière s'il en
    // reste d'autres ; jamais une liste partielle prise pour l'archive.
    let presse = zip::lire_avant(octets, &BORNES, std::time::Instant::now());
    assert!(presse.is_empty() || presse == lus);
    let flux = deflate::inflater_avant(octets, BORNES.fichier, Some(std::time::Instant::now()));
    assert!(flux.contenu.len() <= BORNES.fichier && flux.lus <= octets.len());
    // Les exports d'OSV, fiche par fiche : chacune à plat, bornée, jamais plus grande que 100 fois ses octets
    // compressés (elle se lit à sa taille annoncée) ; ce qui est compté est ce qui a été donné.
    let mut donnees = 0usize;
    let echeance = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let fiches = zip::fiches_avant(octets, &BORNES, 100, echeance, &mut |nom, contenu, compresse| {
        assert!(!nom.is_empty() && !nom.contains(&b'/') && !nom.contains(&b'\\') && nom != b"..");
        assert!(contenu.len() <= BORNES.fichier);
        assert!(contenu.len() <= compresse.saturating_mul(100));
        donnees += 1;
    });
    if let Ok(p) = fiches {
        assert_eq!(p.lues, donnees);
        assert!(p.lues.saturating_add(p.hors_bornes).saturating_add(p.ecartees) <= BORNES.entrees);
    }
    // Le contrôle entier (archives de tldr-pages de la clé) : une archive acceptée a des noms lisibles par `lire`
    // aussi, entrée pour entrée.
    if let Ok(noms) = zip::controler(octets, &BORNES) {
        assert!(noms.len() <= BORNES.entrees);
        assert_eq!(noms.len(), lus.len());
    }
});
