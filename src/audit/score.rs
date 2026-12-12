//! La note, en un seul calcul pour le bilan de la machine, la note des projets de code et chaque domaine de l'audit
//! du réseau : 100 moins les pénalités des constats VÉRIFIÉS (`Niveau::penalite`), plafonnées par règle, bornée à 0 ;
//! et pas de note dès qu'un tiers des vérifications n'a pas pu se faire (le garde-fou d'`Audit::fiable`), sinon
//! un domaine peu vérifié obtiendrait un « A » rassurant. La note de l'audit est la plus basse des six, et aucune dès
//! qu'un domaine n'en a pas.
//!
//! Un constat non vérifié ne retire aucun point : une lecture qui a échoué ne prouve pas un problème. Il n'est pas
//! sain pour autant : il est compté et dit à part (« N non vérifiés »), et il compte dans le tiers qui retire la
//! note. Ce qui est PROUVÉ (un fichier de Vanguard changé hors de lui, un programme remplacé) est un constat vérifié,
//! même quand ce qu'il cachait ne se lit plus : sinon un programme hostile qui rend une lecture impossible ferait
//! monter la note.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::collections::BTreeMap;

use crate::machine::Constat;
use crate::risk::Niveau;

/// Ce qu'une règle retire au plus, d'après son pire constat vérifié et son nombre de critiques : la pénalité du
/// niveau au-dessus. Une règle rend un constat par objet (un par port, par clé, par bibliothèque) : sans plafond, dix
/// bibliothèques touchées par une faille moyenne, d'une même règle (10 × 5), pesaient plus qu'un pare-feu éteint (30). Le plafond dit
/// « beaucoup de moyens d'une même sorte valent un élevé, beaucoup d'élevés valent un critique » :
/// - moyen : 15 (un élevé) ;
/// - élevé : 30 (un critique) ;
/// - critique : 30, plus 15 par critique de plus : deux critiques d'une même règle retirent 45, trois 60 (D), quatre
///   75 (F) ; sans plafond, trois en retiraient 90.
///
/// Le plafond n'est jamais sous la pénalité du pire constat : un élevé vérifié retire toujours au moins 15 points,
/// un critique au moins 30. Chaque constat reste affiché.
pub fn plafond(pire: Niveau, critiques: u32) -> u32 {
    match pire {
        Niveau::Info => 0,
        Niveau::Moyen => Niveau::Eleve.penalite(),
        Niveau::Eleve => Niveau::Critique.penalite(),
        Niveau::Critique => Niveau::Critique
            .penalite()
            .saturating_add(critiques.saturating_sub(1).saturating_mul(Niveau::Eleve.penalite())),
    }
}

/// 100 moins les pénalités des constats vérifiés, plafonnées par règle (`plafond`), borné à 0. Un constat sans
/// règle (les essais, un constat hors du registre) compte seul : jamais regroupé avec un autre, donc jamais allégé.
pub fn score<'a>(constats: impl IntoIterator<Item = &'a Constat>) -> u32 {
    // Par règle : (somme des pénalités, pire niveau, nombre de critiques).
    let mut par_regle: BTreeMap<&str, (u32, Niveau, u32)> = BTreeMap::new();
    let mut sans_regle = 0u32;
    for c in constats.into_iter().filter(|c| c.verifie) {
        let Some(n) = c.probleme else { continue };
        if c.regle.is_empty() {
            sans_regle = sans_regle.saturating_add(n.penalite());
            continue;
        }
        let r = par_regle.entry(c.regle).or_insert((0, Niveau::Info, 0));
        r.0 = r.0.saturating_add(n.penalite());
        r.1 = r.1.max(n);
        if n == Niveau::Critique {
            r.2 = r.2.saturating_add(1);
        }
    }
    let retire = par_regle
        .values()
        .map(|&(somme, pire, critiques)| somme.min(plafond(pire, critiques)))
        .fold(sans_regle, u32::saturating_add);
    100u32.saturating_sub(retire)
}

/// Les constats vérifiés qui ne retirent plus aucun point parce que leur règle a atteint son plafond (`plafond`) :
/// rangés du plus grave au moins grave, ceux qui arrivent quand la règle a déjà retiré tout son plafond. Dits sous
/// la note (« plafond de la règle atteint »), pour qu'un constat de plus sous une règle pleine ne passe pas pour
/// pesé. Un constat sans règle n'est jamais plafonné.
pub fn sans_points<'a>(constats: impl IntoIterator<Item = &'a Constat>) -> usize {
    let mut par_regle: BTreeMap<&str, Vec<Niveau>> = BTreeMap::new();
    for c in constats.into_iter().filter(|c| c.verifie && !c.regle.is_empty()) {
        if let Some(n) = c.probleme.filter(|n| n.penalite() > 0) {
            par_regle.entry(c.regle).or_default().push(n);
        }
    }
    par_regle
        .into_values()
        .map(|mut niveaux| {
            niveaux.sort_unstable_by(|a, b| b.cmp(a));
            let critiques = niveaux.iter().filter(|n| **n == Niveau::Critique).count();
            let pire = niveaux.first().copied().unwrap_or(Niveau::Info);
            let plafond = plafond(pire, u32::try_from(critiques).unwrap_or(u32::MAX));
            let mut retire = 0u32;
            niveaux
                .iter()
                .filter(|n| {
                    let plein = retire >= plafond;
                    retire = retire.saturating_add(n.penalite());
                    plein
                })
                .count()
        })
        .fold(0, usize::saturating_add)
}

/// Une note du Bilan global : sans objet ici (pas de scan du réseau, aucun projet de code), attendue mais qui manque
/// (trop de vérifications impossibles), ou sa valeur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteDuBilan {
    SansObjet,
    Manque,
    Valeur(u32),
}

impl NoteDuBilan {
    /// `Valeur(n)` pour `Some(n)`, `Manque` pour `None` : une note attendue.
    pub fn attendue(note: Option<u32>) -> NoteDuBilan {
        note.map_or(NoteDuBilan::Manque, NoteDuBilan::Valeur)
    }
}

/// La note du Bilan global : le minimum des notes ; aucune dès qu'une note attendue manque (une note absente n'est
/// jamais ignorée en silence : le Global d'une machine sans note serait celui des seuls projets), ni sans aucune
/// note. Le terminal, le rapport HTML et le Markdown passent tous par elle.
pub fn globale_du_bilan(notes: &[NoteDuBilan]) -> Option<u32> {
    let mut presentes = Vec::new();
    for n in notes {
        match n {
            NoteDuBilan::SansObjet => {}
            NoteDuBilan::Manque => return None,
            NoteDuBilan::Valeur(v) => presentes.push(Some(*v)),
        }
    }
    if presentes.is_empty() {
        return None;
    }
    globale(&presentes)
}

/// Le nombre de vérifications qui n'ont pas pu se faire.
pub fn non_verifies(constats: &[Constat]) -> usize {
    constats.iter().filter(|c| !c.verifie).count()
}

/// La note du domaine, ou `None` quand un tiers ou plus des vérifications n'a pas pu se faire (ou sans aucun
/// constat) : on montre alors « incomplet » et la liste des non vérifiés.
pub fn noter(constats: &[Constat]) -> Option<u32> {
    (!constats.is_empty() && non_verifies(constats).saturating_mul(3) < constats.len()).then(|| score(constats))
}

/// La note de l'audit : la plus basse des domaines, aucune dès qu'un domaine n'en a pas.
pub fn globale(scores: &[Option<u32>]) -> Option<u32> {
    scores.iter().copied().try_fold(100, |min, s| Some(min.min(s?)))
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::machine::{alerte, ok};

    fn impossible() -> Constat {
        crate::machine::impossible("Postes", "essai")
    }

    #[test]
    fn score_borne_et_sans_les_non_verifies() {
        let constats = vec![
            ok("Postes", "bien"),
            alerte("Postes", Niveau::Critique, "a"),
            alerte("Postes", Niveau::Moyen, "b"),
            alerte("Postes", Niveau::Info, "c"),
        ];
        assert_eq!(score(&constats), 65);
        let beaucoup: Vec<Constat> = (0..5).map(|_| alerte("Postes", Niveau::Critique, "a")).collect();
        assert_eq!(score(&beaucoup), 0);
        // Un constat non vérifié ne pèse pas, même s'il porte un niveau.
        let mut n = alerte("Postes", Niveau::Critique, "x");
        n.verifie = false;
        assert_eq!(score(&[n]), 100);
        assert_eq!(score(&[]), 100);
    }

    /// Un constat d'une règle donnée.
    fn de(regle: &'static str, n: Niveau) -> Constat {
        Constat {
            regle,
            ..alerte("Postes", n, "x")
        }
    }

    fn plusieurs(regle: &'static str, n: Niveau, combien: usize) -> Vec<Constat> {
        (0..combien).map(|_| de(regle, n)).collect()
    }

    /// Le plafond par règle : beaucoup de moyens d'une règle valent un élevé (15), beaucoup d'élevés un critique (30),
    /// et chaque critique de plus retire encore 15. Les règles se plafonnent chacune à part ; un constat sans règle
    /// n'est jamais plafonné.
    #[test]
    fn plafond_par_regle() {
        // Sept bibliothèques vieillies d'une règle (vu sur une vraie machine : 35 points) : 15 au plus.
        assert_eq!(score(&plusieurs("COM-CHN-002", Niveau::Moyen, 7)), 85);
        // Deux moyens : sous le plafond, 10.
        assert_eq!(score(&plusieurs("COM-CHN-002", Niveau::Moyen, 2)), 90);
        // Trois élevés d'une règle : 30, comme un critique.
        assert_eq!(score(&plusieurs("LNX-PRS-002", Niveau::Eleve, 3)), 70);
        // Un élevé et des moyens dans une règle : plafond de l'élevé (30).
        let mut melange = plusieurs("LNX-RES-001", Niveau::Moyen, 5);
        melange.push(de("LNX-RES-001", Niveau::Eleve));
        assert_eq!(score(&melange), 70);
        // Trois critiques d'une règle : 30 + 15 + 15 ; quatre : F.
        assert_eq!(score(&plusieurs("COM-MAJ-002", Niveau::Critique, 3)), 40);
        assert!(score(&plusieurs("COM-MAJ-002", Niveau::Critique, 5)) < 40);
        // Deux règles : chacune son plafond.
        let mut deux = plusieurs("COM-CHN-002", Niveau::Moyen, 7);
        deux.extend(plusieurs("LNX-RES-001", Niveau::Moyen, 7));
        assert_eq!(score(&deux), 70);
        // Sans règle : jamais regroupé, jamais allégé.
        assert_eq!(score(&plusieurs("", Niveau::Moyen, 7)), 65);
        assert_eq!(plafond(Niveau::Info, 0), 0);
        assert_eq!(plafond(Niveau::Moyen, 0), 15);
        assert_eq!(plafond(Niveau::Eleve, 0), 30);
        assert_eq!(plafond(Niveau::Critique, 1), 30);
        assert_eq!(plafond(Niveau::Critique, 2), 45);
    }

    /// Des bilans fabriqués, la note d'avant (toute pénalité, non vérifiés compris, sans plafond) et celle d'après.
    #[test]
    fn note_avant_apres_sur_des_bilans_fabriques() {
        let avant = |c: &[Constat]| {
            100u32.saturating_sub(c.iter().filter_map(|c| c.probleme).map(Niveau::penalite).sum::<u32>())
        };
        // La machine de l'étude du 8 déc. : 7 bibliothèques (moyen), mises à jour (élevé), lancements (élevé),
        // intégrité (moyen), clé SSH (moyen), et un piège illisible (non vérifié, moyen).
        let mut bilan = plusieurs("COM-CHN-002", Niveau::Moyen, 7);
        bilan.push(de("LNX-MAJ-001", Niveau::Eleve));
        bilan.push(de("LNX-PRS-002", Niveau::Eleve));
        bilan.push(de("COM-INT-001", Niveau::Moyen));
        bilan.push(de("LNX-SSH-003", Niveau::Moyen));
        let mut doute = de("COM-INT-002", Niveau::Moyen);
        doute.verifie = false;
        bilan.push(doute);
        assert_eq!((avant(&bilan), score(&bilan)), (20, 45));
        // Un pare-feu éteint seul (critique) : 70 avant comme après.
        let pare_feu = [de("LNX-PFE-001", Niveau::Critique)];
        assert_eq!((avant(&pare_feu), score(&pare_feu)), (70, 70));
        // Rien que du sain et de l'information : 100 avant comme après.
        let sain = [ok("Postes", "a"), de("COM-NAV-001", Niveau::Info)];
        assert_eq!((avant(&sain), score(&sain)), (100, 100));
    }

    use proptest::prelude::*;

    fn niveau() -> impl Strategy<Value = Niveau> {
        prop_oneof![
            Just(Niveau::Info),
            Just(Niveau::Moyen),
            Just(Niveau::Eleve),
            Just(Niveau::Critique)
        ]
    }

    /// Un constat tiré au hasard : (règle parmi trois et sans règle, problème, vérifié). `Constat` n'a pas `Debug` :
    /// proptest montre ces triplets.
    type Tire = (usize, Option<Niveau>, bool);

    const REGLES: [&str; 4] = ["", "LNX-RES-001", "COM-CHN-002", "LNX-PRS-002"];

    fn tires() -> impl Strategy<Value = Vec<Tire>> {
        prop::collection::vec((0usize..4, prop::option::of(niveau()), any::<bool>()), 0..16)
    }

    fn faits(t: &[Tire]) -> Vec<Constat> {
        t.iter()
            .map(|&(r, probleme, verifie)| Constat {
                regle: REGLES[r],
                probleme,
                verifie,
                ..ok("Postes", "x")
            })
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

        /// Ajouter un constat, vérifié ou non, ne fait jamais monter la note ; un non vérifié ne la change pas.
        #[test]
        fn ajouter_ne_fait_jamais_monter(base in tires(), r in 0usize..4, n in niveau(), verifie in any::<bool>()) {
            let mut plus = base.clone();
            plus.push((r, Some(n), verifie));
            let (base, plus) = (faits(&base), faits(&plus));
            prop_assert!(score(&plus) <= score(&base));
            if !verifie {
                prop_assert_eq!(score(&plus), score(&base));
            }
        }

        /// Aggraver un constat vérifié, ou rendre vérifié un constat, ne fait jamais monter la note.
        #[test]
        fn aggraver_ne_fait_jamais_monter(base in tires(), i in any::<prop::sample::Index>(), n in niveau()) {
            prop_assume!(!base.is_empty());
            let i = i.index(base.len());
            let mut pire = base.clone();
            pire[i].1 = pire[i].1.max(Some(n));
            if base[i].2 {
                prop_assert!(score(&faits(&pire)) <= score(&faits(&base)));
            }
            let mut verifie = base.clone();
            verifie[i].2 = true;
            prop_assert!(score(&faits(&verifie)) <= score(&faits(&base)));
        }

        /// Aucune note ne passe au-dessus de ce que retire le pire constat vérifié : avec un élevé, 85 au plus ; avec
        /// un critique, 70 au plus. Le plafond n'allège jamais un risque sous son propre poids.
        #[test]
        fn un_eleve_ou_un_critique_retire_toujours_ses_points(base in tires()) {
            let base = faits(&base);
            let pire = base.iter().filter(|c| c.verifie).filter_map(|c| c.probleme).max();
            if let Some(p) = pire {
                prop_assert!(score(&base) <= 100 - p.penalite());
            }
            // Jamais plus que l'ancien calcul (toute pénalité, sans plafond) ne retirait : le plafond ne fait que rendre.
            let sans_plafond: u32 =
                base.iter().filter(|c| c.verifie).filter_map(|c| c.probleme).map(Niveau::penalite).sum();
            prop_assert!(score(&base) >= 100u32.saturating_sub(sans_plafond));
        }
    }

    #[test]
    fn pas_de_note_au_dela_du_tiers() {
        assert_eq!(noter(&[]), None);
        assert_eq!(noter(&[impossible()]), None);
        // Un sur trois : un tiers, pas de note ; un sur quatre : une note.
        assert_eq!(noter(&[ok("Postes", "a"), ok("Postes", "b"), impossible()]), None);
        assert_eq!(
            noter(&[
                ok("Postes", "a"),
                ok("Postes", "b"),
                alerte("Postes", Niveau::Moyen, "c"),
                impossible()
            ]),
            Some(95)
        );
        assert_eq!(noter(&[ok("Postes", "a")]), Some(100));
    }

    /// Ce qui est dit sous la note : les constats au-delà du plafond de leur règle.
    #[test]
    fn constats_sans_points_au_plafond() {
        // Sept moyens d'une règle : trois remplissent les 15 points, quatre de plus sans points.
        assert_eq!(sans_points(&plusieurs("COM-CHN-002", Niveau::Moyen, 7)), 4);
        // Deux moyens : sous le plafond.
        assert_eq!(sans_points(&plusieurs("COM-CHN-002", Niveau::Moyen, 2)), 0);
        // Un critique et deux élevés : le critique remplit le plafond, les deux élevés ne pèsent pas.
        let mut c = plusieurs("LNX-PRS-002", Niveau::Eleve, 2);
        c.push(de("LNX-PRS-002", Niveau::Critique));
        assert_eq!(sans_points(&c), 2);
        // Sans règle, non vérifié ou information : jamais compté.
        assert_eq!(sans_points(&plusieurs("", Niveau::Moyen, 7)), 0);
        let mut doutes = plusieurs("COM-CHN-002", Niveau::Moyen, 7);
        for d in &mut doutes {
            d.verifie = false;
        }
        assert_eq!(sans_points(&doutes), 0);
        assert_eq!(sans_points(&plusieurs("COM-CHN-002", Niveau::Info, 9)), 0);
    }

    /// Le Global : le minimum des notes, aucune dès qu'une note attendue manque, aucune sans note du tout.
    #[test]
    fn global_du_bilan_jamais_une_note_ignoree() {
        use NoteDuBilan::{Manque, SansObjet, Valeur};
        assert_eq!(
            globale_du_bilan(&[Valeur(85), Valeur(70), SansObjet, SansObjet]),
            Some(70)
        );
        // La machine sans note : pas de Global avec la seule note des projets.
        assert_eq!(globale_du_bilan(&[Manque, Valeur(100), SansObjet, SansObjet]), None);
        // Les projets attendus sans note : pas de Global non plus.
        assert_eq!(globale_du_bilan(&[Valeur(85), Manque, SansObjet, SansObjet]), None);
        assert_eq!(globale_du_bilan(&[SansObjet, SansObjet]), None);
        assert_eq!(NoteDuBilan::attendue(None), Manque);
    }

    #[test]
    fn note_globale_la_plus_basse() {
        assert_eq!(globale(&[Some(90), Some(40), Some(100)]), Some(40));
        assert_eq!(globale(&[Some(90), None]), None);
        assert_eq!(globale(&[]), Some(100));
    }
}
