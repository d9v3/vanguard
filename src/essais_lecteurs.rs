//! Pour les tests seulement : les essais des lecteurs purs (crate vanguard-lecteurs, lecteurs/) qui ont besoin de
//! Vanguard lui-même : le dossier jetable et les sauts comptés de `essais`, le vanguard.exe compilé à côté des tests
//! et sa version (celle de ../Cargo.toml). Le reste de leurs essais tourne dans la crate, avec leur code.

use crate::pe::essais::{Fabrique, pe};
use crate::pe::{Echec, version};

#[test]
fn fichier_ordinaire_seulement() {
    let dossier = crate::essais::temporaire().join(format!("vanguard-pe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dossier);
    std::fs::create_dir_all(&dossier).unwrap();
    let exe = dossier.join("chrome.exe");
    std::fs::write(&exe, pe(&Fabrique::default())).unwrap();
    assert_eq!(version(&exe).map(|i| i.fichier), Ok([1, 2, 3, 4]));
    // Un dossier : refusé à l'ouverture sous Windows, refusé comme pas un fichier ailleurs.
    if cfg!(windows) {
        assert!(version(&dossier).is_err());
    } else {
        assert_eq!(version(&dossier), Err(Echec::PasUnFichier));
    }
    assert!(matches!(version(&dossier.join("absent.exe")), Err(Echec::Ouverture(_))));
    std::fs::write(&exe, b"MZ").unwrap();
    assert_eq!(version(&exe), Err(Echec::Format));
    std::fs::remove_dir_all(&dossier).unwrap();
}

/// Sous Windows (Wine) : notre propre programme, compilé à côté des tests, porte la version de Cargo.toml
/// (winresource la grave à la compilation). Absent : le test le dit et sort.
#[cfg(windows)]
#[test]
fn version_de_vanguard_exe() {
    let Some(exe) = std::env::current_exe()
        .ok()
        .and_then(|t| Some(t.parent()?.parent()?.join("vanguard.exe")))
        .filter(|e| e.is_file())
    else {
        return crate::essais::saute("vanguard.exe pas encore compilé à côté des tests : version non vérifiée");
    };
    let info = version(&exe).unwrap_or_else(|e| panic!("{}: {e:?}", exe.display()));
    let attendue: Vec<u16> = env!("CARGO_PKG_VERSION")
        .split('.')
        .map(|n| n.parse().unwrap())
        .collect();
    assert_eq!(&info.fichier[..3], &attendue[..], "{}", exe.display());
    assert_eq!(info.machine, crate::pe::Machine::X64);
}
