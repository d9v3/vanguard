//! Les notes des réglages pour jouer d'avant la reprise par Optimiser : jeux.json, jamais scellé, où chaque réglage
//! gardait ses valeurs d'avant (nom, valeur). Elles sont reprises une fois dans reglages.json, scellé
//! (`optimiser::annulables::reprendre_jeux`), qui note désormais les réglages pour jouer comme le reste ; ce qui ne se
//! reprend pas reste ici, intact. Une valeur de jeux.json n'est jamais remise telle quelle : tout programme du compte
//! pouvait l'écrire, et elle repartait en administrateur.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::optimiser::Geste;
use crate::ui::*;

/// Une valeur notée : son nom (valeur du registre, fichier, réglage du noyau) et ce qu'elle valait (`None` : absente).
pub(crate) type Valeur = (String, Option<String>);

/// Le fichier des notes d'avant, dans les données de cet ordinateur.
pub(crate) const FICHIER: &str = "jeux.json";

#[derive(Serialize, Deserialize, Default, Debug, PartialEq)]
pub(crate) struct Notes {
    pub(crate) reglages: BTreeMap<String, Avant>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(crate) struct Avant {
    pub(crate) titre: String,
    pub(crate) date: String,
    pub(crate) valeurs: Vec<Valeur>,
}

/// Seule une absence confirmée ou une mise de côté réussie permet de conclure
/// qu'il ne reste aucune note. En cas d'erreur, la reprise doit pouvoir réessayer.
pub(crate) fn lire(dossier: &Path) -> Result<Option<Notes>, ()> {
    const NOTE_MAX: u64 = 16 << 20;
    let chemin = dossier.join(FICHIER);
    let texte = match crate::socle::lire_texte_ordinaire(&chemin, NOTE_MAX) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            tre!(
                "Lecture de jeux.json impossible ({e}). Le fichier reste en place.",
                "Could not read jeux.json ({e}). The file was left in place."
            );
            return Err(());
        }
    };
    if let Ok(n) = serde_json::from_str(texte.trim_start_matches('\u{feff}')) {
        return Ok(Some(n));
    }
    // Le nom dépend du contenu. Deux erreurs dans la même seconde ne doivent
    // pas remplacer la première copie par la seconde.
    let copie = chemin.with_extension(format!("illisible-{}.json", blake3::hash(texte.as_bytes())));
    // Raccourci : le dossier n'a qu'un écrivain pendant la reprise. Si la reprise
    // devient concurrente, réserver la destination et vérifier l'original sous le même verrou.
    let sauvegarde = match crate::socle::lire_texte_ordinaire(&copie, NOTE_MAX) {
        Ok(autre) if autre != texte => Err(std::io::ErrorKind::AlreadyExists.into()),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => crate::socle::ecrire_atomique(&copie, &texte),
    };
    if let Err(e) = sauvegarde {
        tre!(
            "Format de jeux.json invalide. Copie impossible ({e}). L'original reste en place.",
            "Invalid jeux.json format. Could not save a copy ({e}). The original was left in place."
        );
        return Err(());
    }
    tre!(
        "Format de jeux.json invalide. Copie gardée dans {}.",
        "Invalid jeux.json format. Copy saved to {}.",
        copie.display()
    );
    if let Err(e) = std::fs::remove_file(&chemin) {
        tre!(
            "Impossible de retirer le fichier jeux.json illisible ({e}).",
            "Could not remove the unreadable jeux.json file ({e})."
        );
        return Err(());
    }
    Ok(None)
}

/// Réécrit ce qui reste à reprendre, d'un bloc ; sans rien, le fichier part.
pub(crate) fn garder(dossier: &Path, reste: &Notes) {
    let chemin = dossier.join(FICHIER);
    let ecrit = if reste.reglages.is_empty() {
        match std::fs::remove_file(&chemin) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    } else {
        serde_json::to_string_pretty(reste)
            .map_err(std::io::Error::other)
            .and_then(|texte| crate::socle::ecrire_atomique(&chemin, &texte))
    };
    if let Err(e) = ecrit {
        tre!(
            "Attention : jeux.json non réécrit ({e}).",
            "Warning: jeux.json not rewritten ({e})."
        );
    }
}

/// Une note d'avant dans la forme d'Optimiser : chaque valeur avec son geste. `None` si l'une ne se convertit pas.
pub(crate) fn convertir(id: &str, valeurs: &[Valeur]) -> Option<Vec<(Geste, Option<String>)>> {
    valeurs
        .iter()
        .map(|(nom, v)| convertir_une(id, nom, v.as_deref()))
        .collect()
}

#[cfg(target_os = "linux")]
fn convertir_une(_id: &str, nom: &str, v: Option<&str>) -> Option<(Geste, Option<String>)> {
    super::linux::convertir(nom, v)
}

#[cfg(windows)]
fn convertir_une(id: &str, nom: &str, v: Option<&str>) -> Option<(Geste, Option<String>)> {
    super::windows::convertir(id, nom, v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dossier(nom: &str) -> std::path::PathBuf {
        let d = crate::essais::temporaire().join(format!("vanguard-jeux-{nom}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn notes_relues_puis_retirees() {
        let d = dossier("notes");
        let mut n = Notes::default();
        n.reglages.insert(
            "souris".into(),
            Avant {
                titre: "Souris".into(),
                date: "2026-10-20 10:00".into(),
                valeurs: vec![("valeur".into(), Some("1".into()))],
            },
        );
        garder(&d, &n);
        assert_eq!(lire(&d), Ok(Some(n)));
        // Plus rien à reprendre : le fichier part.
        garder(&d, &Notes::default());
        assert!(!d.join(FICHIER).exists());
        assert_eq!(lire(&d), Ok(None));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn une_copie_modifiee_reste_intacte() {
        let d = crate::essais::Jetable::nouveau("jeux-copie-modifiee");
        let original = d.join(FICHIER);
        std::fs::write(&original, "{").unwrap();
        assert_eq!(lire(&d), Ok(None));
        let copie = std::fs::read_dir(&d).unwrap().next().unwrap().unwrap().path();
        std::fs::write(&copie, "autre contenu").unwrap();
        std::fs::write(&original, "{").unwrap();
        assert!(lire(&d).is_err());
        assert_eq!(std::fs::read(copie).unwrap(), b"autre contenu");
        assert_eq!(std::fs::read(original).unwrap(), b"{");
    }

    #[test]
    fn note_illisible_mise_de_cote() {
        let d = dossier("illisible");
        std::fs::write(d.join(FICHIER), "{ pas du json").unwrap();
        assert_eq!(lire(&d), Ok(None));
        assert!(!d.join(FICHIER).exists());
        let copies = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(copies.len(), 1);
        assert_eq!(std::fs::read(&copies[0]).unwrap(), b"{ pas du json");
        std::fs::write(d.join(FICHIER), "{ autre").unwrap();
        assert_eq!(lire(&d), Ok(None));
        assert_eq!(std::fs::read(&copies[0]).unwrap(), b"{ pas du json");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }
}
