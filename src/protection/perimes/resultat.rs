//! Le résultat de l'examen des logiciels pas à jour (`modele::resultat`) : le jugement du bilan, sans l'écran. Versé
//! au rapport (`examens/PRO-PER-001.json`), au journal des événements, et rendu par `--json`.

use crate::modele::resultat::{Couverture, Resultat};

/// L'identifiant de l'outil (`modele::registre::OUTILS`).
pub(crate) const ID: &str = "PRO-PER-001";

type Debut = (chrono::DateTime<chrono::Utc>, std::time::Instant);

/// Le résultat d'un bilan : un constat par logiciel ou groupe jugé, les logiciels dont la version n'a pas pu être
/// comparée comptés non vérifiés.
#[cfg(any(windows, test))] // l'écran ne tourne que sous Windows
pub(super) fn resultat(b: &super::rapport::Bilan, debut: Debut) -> Resultat {
    // Les alertes d'âge ou de faille ne prouvent pas que la version a pu être comparée.
    let mut verifies = 0u32;
    let mut non_verifies = Vec::new();
    for j in &b.juges {
        if let Some(r) = j.version_non_verifiee() {
            non_verifies.push(r);
        } else {
            verifies = verifies.saturating_add(1);
        }
    }
    non_verifies.extend(b.non_lus.iter().map(super::inventaire::NonLu::texte));
    non_verifies.extend(super::rapport::reserves_failles(b));
    // Le classement EPSS absent ou sous réserve : dit dans la couverture, sans constat « impossible » (les failles
    // restent critiques, rien n'est baissé).
    non_verifies.extend(b.epss.iter().cloned());
    // Les réserves du catalogue de la CISA (copie vieille, liste refusée ou figée) : de même.
    if let Ok(c) = &b.kev {
        non_verifies.extend(c.reserves.iter().cloned());
    }
    // Rien de suivi trouvé : le verdict reste « non vérifié » (un logiciel installé ailleurs n'est pas vu), mais il
    // dit pourquoi, comme l'écran ; sans cela le rapport disait « pas tout vérifié » sans aucune ligne « ? ».
    if b.juges.is_empty() && b.non_lus.is_empty() {
        non_verifies.push(super::rapport::aucun().to_string());
    }
    Resultat::nouveau(
        ID,
        debut,
        &super::rapport::constats_de(b),
        Couverture { verifies, non_verifies },
    )
}

/// Hors de Windows, l'outil ne juge rien : le gestionnaire de paquets tient les versions. Un résultat
/// sans objet, jamais sain (rien n'a été vérifié).
#[cfg(any(not(windows), test))]
pub(crate) fn hors_portee(debut: Debut) -> Resultat {
    use crate::modele::Absence;
    Resultat::nouveau(
        ID,
        debut,
        &[crate::machine::sans_objet(
            "Logiciels pas à jour",
            Absence::Plateforme,
            crate::tr!(
                "Ce contrôle vise Windows ; sous Linux, le gestionnaire de paquets tient les versions.",
                "This check is for Windows; on Linux, the package manager keeps the versions."
            ),
        )],
        Couverture::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Aucun logiciel suivi trouvé : jamais sain, et la raison est dite (comme à l'écran).
    #[test]
    fn aucun_logiciel_suivi_dit_pourquoi() {
        let b = super::super::rapport::Bilan {
            juges: Vec::new(),
            non_lus: Vec::new(),
            kev: Ok(crate::protection::kev::Catalogue {
                failles: Vec::new(),
                reserves: Vec::new(),
                genres: Vec::new(),
                meme_hors_ligne: false,
            }),
            age: None,
            manques: Vec::new(),
            epss: Vec::new(),
        };
        let r = resultat(&b, (chrono::Utc::now(), std::time::Instant::now()));
        assert_eq!(r.verdict(), "non-verifie");
        // Campagne FM, run 1, point 6 : une réserve du catalogue de la CISA est dite dans la couverture.
        let mut b = b;
        if let Ok(c) = &mut b.kev {
            c.reserves = vec!["copie du catalogue vieille de 3 jours".into()];
        }
        let r2 = resultat(&b, (chrono::Utc::now(), std::time::Instant::now()));
        assert!(
            r2.couverture
                .non_verifies
                .contains(&"copie du catalogue vieille de 3 jours".to_string())
        );
        assert_ne!(r.couverture.non_verifies, Vec::<String>::new());
        assert_eq!(r.couverture.verifies, 0);
    }

    #[test]
    fn hors_portee_jamais_sain() {
        let r = hors_portee((chrono::Utc::now(), std::time::Instant::now()));
        assert_eq!(r.verdict(), "non-verifie");
        assert_eq!(r.constats[0].etat, "sans-objet");
    }
}
