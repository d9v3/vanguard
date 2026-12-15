//! Le résultat de l'intégrité des fichiers critiques (`modele::resultat`), pour `vanguard integrite --json` : la
//! comparaison avec la référence, sans l'écran, versée au rapport (`examens/PRO-INT-001.json`) et au journal.
//!
//! Lecture seule : sans référence, aucune n'est posée ici. Une référence prise en silence par un script figerait
//! comme « normal » un fichier déjà changé ; elle se pose depuis le menu (ou « vanguard integrite »), où c'est montré.
//! Ce qui n'a pas pu être comparé par son contenu (fichier illisible sans droits root, suivi par sa taille et sa
//! date ; dossier qui ne se liste pas) est dit non vérifié : jamais compté sain.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use super::{CAT, Ecarts, Etat, Expliques, Reference, comparer_lecture, douteuse, niveau_du_changement};
use crate::machine::{Constat, alerte, impossible_par, ok};
use crate::modele::resultat::{Couverture, Resultat, nom_pour_cle, nom_sans_piege};
use crate::modele::{Objet, Raison};
use crate::risk::Niveau;
use crate::{tr, trf};

/// L'identifiant de l'outil (`modele::registre::OUTILS`). Pas SUR-FIC-001 : celui-là nomme l'alerte de la
/// surveillance horaire (un fichier changé, notifié), et un résultat d'outil se range sous un identifiant d'outil.
pub(crate) const ID: &str = "PRO-INT-001";

/// Au-delà, les fichiers changés se résument en une ligne : après une mise à jour du système, des dizaines changent
/// d'un coup, et la fenêtre n'a pas à en lister des centaines.
const FICHIERS_MONTRES: usize = 20;

type Debut = (chrono::DateTime<chrono::Utc>, std::time::Instant);

/// Ce qu'on lit de l'ordinateur, seulement s'il y a une référence à quoi comparer : les empreintes actuelles, et les
/// dossiers suivis qui existent mais ne se listent pas.
pub(super) type Lecture = (Etat, Vec<String>);

/// Le résultat d'après la référence retrouvée et l'état actuel (lu par `lire`, seulement s'il y a de quoi comparer),
/// les changements expliqués par `expliquer` (`super::expliquer`) comme au bilan.
pub(super) fn resultat(
    reference: Reference,
    lire: impl FnOnce() -> Lecture,
    expliquer: impl FnOnce(&Ecarts, &Etat) -> Expliques,
    debut: Debut,
) -> Resultat {
    let (constats, couverture) = juger(reference, lire, expliquer);
    Resultat::nouveau(ID, debut, &constats, couverture)
}

/// Le jugement seul, sans l'heure : ce que le corpus de détection exerce (`corpus`). Chaque fichier changé a le niveau
/// du bilan (`niveau_du_changement` : ce qui donne root ou lance du code en root, sans explication, élevé), et son
/// explication.
fn juger(
    reference: Reference,
    lire: impl FnOnce() -> Lecture,
    expliquer: impl FnOnce(&Ecarts, &Etat) -> Expliques,
) -> (Vec<Constat>, Couverture) {
    juger_selon(reference, lire, expliquer, super::refus_ici)
}

/// `juger`, la cause de ce qui n'est pas lu revue par `refus` (comme `super::refus_ici`).
fn juger_selon(
    reference: Reference,
    lire: impl FnOnce() -> Lecture,
    expliquer: impl FnOnce(&Ecarts, &Etat) -> Expliques,
    refus: impl Fn(&str, bool) -> super::Refus,
) -> (Vec<Constat>, Couverture) {
    let (reference, adoptee) = match reference {
        Reference::Valable(r) => (r, false),
        Reference::Adoptee(r) => (r, true),
        Reference::Douteuse(pourquoi, falsifiee) => {
            let manque = trf!(
                "la référence ne peut pas servir : {}",
                "the reference cannot be used: {}",
                pourquoi
            );
            return (
                vec![douteuse(&pourquoi, falsifiee)],
                Couverture {
                    verifies: 0,
                    non_verifies: vec![manque],
                },
            );
        }
        Reference::Absente => {
            let c = impossible_par(
                CAT,
                Raison::Introuvable,
                tr!(
                    "Pas encore de référence pour les fichiers critiques : à poser depuis le menu (ou « vanguard integrite »). Rien n'est comparé : non vérifié.",
                    "No reference yet for critical files: set it from the menu (or “vanguard integrity”). Nothing is compared: not verified."
                ),
            );
            return (
                vec![c],
                Couverture {
                    verifies: 0,
                    non_verifies: vec![
                        tr!(
                            "pas de référence, à poser depuis le menu",
                            "no reference, to be set from the menu"
                        )
                        .to_string(),
                    ],
                },
            );
        }
    };
    let (actuel, dossiers_illisibles) = lire();
    let mut non_verifies = Vec::new();
    // Comparés par leur contenu : les seuls qui comptent comme vérifiés.
    let e = comparer_lecture(&reference, &actuel, &dossiers_illisibles);
    let lus = e.compares;
    non_verifies.extend(super::changement_de_methode(&e, &dossiers_illisibles));
    let speciaux = actuel.values().filter(|h| h.starts_with("special:")).count();
    // Un lien dont la cible ne s'examine pas : seule sa cible écrite est comparée, ni taille ni date.
    let liens = actuel.values().filter(|h| h.starts_with("meta:lien:")).count();
    let par_date: Vec<&String> = actuel
        .iter()
        .filter(|(_, h)| super::taille_et_date(h))
        .map(|(f, _)| f)
        .collect();
    // « sans droits root » seulement pour ce que les droits refusent (`super::refus_ici`), jamais sous root.
    let par_les_droits =
        |f: &str, dossier: bool| matches!(refus(f, dossier), super::Refus::Droits | super::Refus::NonExaminable);
    if liens > 0 {
        non_verifies.push(trf!(
            "{} lien(s) dont la cible ne s'examine pas : seule leur cible écrite est comparée",
            "{} link(s) whose target cannot be examined: only their written target is compared",
            liens
        ));
    }
    if speciaux > 0 {
        non_verifies.push(trf!(
            "{} fichier(s) spécial(aux) (tube, périphérique) dans un dossier suivi : jamais lus",
            "{} special file(s) (pipe, device) in a tracked folder: never read",
            speciaux
        ));
    }
    if !par_date.is_empty() {
        non_verifies.push(if par_date.iter().all(|f| par_les_droits(f, false)) {
            trf!(
                "{} fichier(s) illisible(s) sans droits root : seules leur taille et leur date sont comparées",
                "{} file(s) unreadable without root rights: only their size and date are compared",
                par_date.len()
            )
        } else {
            trf!(
                "{} fichier(s) non lu(s) en entier : seules leur taille et leur date sont comparées",
                "{} file(s) not read in full: only their size and date are compared",
                par_date.len()
            )
        });
    }
    for d in &dossiers_illisibles {
        if d == super::LIMINE_INTROUVABLE {
            non_verifies.push(
                tr!(
                    "configuration de Limine introuvable aux emplacements connus (partition de démarrage non montée ?) : non comparée",
                    "Limine configuration not found in the known places (boot partition not mounted?): not compared"
                )
                .to_string(),
            );
            continue;
        }
        if actuel.contains_key(d) || std::fs::symlink_metadata(super::chemin_de(d)).is_ok_and(|m| !m.is_dir()) {
            non_verifies.push(trf!(
                "entrée non lue en entier, contenu non vérifié pour {}",
                "entry not read in full, content unverified for {}",
                nom_sans_piege(d, 120)
            ));
            continue;
        }
        // La cause revue une fois par dossier, comme au bilan (`super::partie_non_lue_selon`).
        non_verifies.push(match refus(d, true) {
            super::Refus::Droits | super::Refus::NonExaminable => trf!(
                "dossier illisible sans droits root, ses fichiers ne sont pas comparés : {}",
                "folder unreadable without root rights, its files are not compared: {}",
                nom_sans_piege(d, 120)
            ),
            // Il se liste : ses fichiers lus sont comparés, comme au bilan (« dossier lu en partie »).
            super::Refus::EnPartie => trf!(
                "dossier lu en partie, ce qui n'a pas pu être examiné n'est pas comparé : {}",
                "folder read in part, what could not be examined is not compared: {}",
                nom_sans_piege(d, 120)
            ),
            super::Refus::Autre => trf!(
                "dossier non lu en entier, ses fichiers ne sont pas comparés : {}",
                "folder not read in full, its files are not compared: {}",
                nom_sans_piege(d, 120)
            ),
        });
    }
    let liens_d_avant = super::liens_d_avant(&reference, &actuel);
    if liens_d_avant > 0 {
        non_verifies.push(super::phrase_liens_d_avant(liens_d_avant));
    }
    if adoptee {
        non_verifies.push(
            tr!(
                "référence acceptée telle quelle, sans sceau d'avant : rien ne prouve qu'elle n'a pas été réécrite",
                "reference accepted as it was, without an earlier seal: nothing proves it was not rewritten"
            )
            .to_string(),
        );
    }
    if lus == 0 && e.vide() && non_verifies.is_empty() {
        non_verifies.push(tr!("Aucun contenu à comparer.", "No file content to compare.").into());
    }
    let raisons = if e.vide() {
        Expliques::new()
    } else {
        super::avec_les_nouveaux_suivis(&e, expliquer(&e, &actuel))
    };
    let mut constats: Vec<Constat> = Vec::new();
    let changes = e
        .pertes
        .iter()
        .map(|f| (f, tr!("contenu devenu illisible", "content became unreadable")))
        .chain(
            e.modifies
                .iter()
                .map(|f| (f, tr!("modifié depuis la référence", "modified since the reference"))),
        )
        .chain(
            e.ajoutes
                .iter()
                .map(|f| (f, tr!("ajouté depuis la référence", "added since the reference"))),
        )
        .chain(
            e.supprimes
                .iter()
                .map(|f| (f, tr!("supprimé depuis la référence", "removed since the reference"))),
        );
    // Les élevés d'abord (tri stable) : plafonnée, la liste ne les laisse pas dans le résumé.
    let mut changes: Vec<(&String, &str)> = changes.collect();
    changes.sort_by_key(|(f, _)| niveau_du_changement(f, &raisons) != Niveau::Eleve);
    for (f, quoi) in changes.into_iter().take(FICHIERS_MONTRES) {
        // Un fichier nouvellement suivi n'a jamais été comparé : jamais « ajouté depuis la référence » (son explication
        // dit « nouvellement suivi », comme au bilan et à « vanguard integrite »).
        let quoi = if e.nouveaux_suivis.contains(f) {
            tr!("jamais comparé à la référence", "never compared with the reference")
        } else {
            quoi
        };
        let pourquoi = raisons
            .get(f)
            .map_or_default(|x| format!(" ({})", nom_sans_piege(&super::texte_de(&e, f, x), 120)));
        constats.push(
            alerte(
                CAT,
                niveau_du_changement(f, &raisons),
                format!("{} : {quoi}{pourquoi}", nom_sans_piege(f, 200)),
            )
            .avec_objet(Objet::de("fichier", &nom_pour_cle(f))),
        );
    }
    let reste = e.total().saturating_sub(FICHIERS_MONTRES);
    if reste > 0 {
        constats.push(alerte(
            CAT,
            Niveau::Moyen,
            trf!(
                "… et {} autre(s) fichier(s) critique(s) changé(s) : la liste entière dans « vanguard integrite ».",
                "… and {} other critical file(s) changed: the whole list in “vanguard integrity”.",
                reste
            ),
        ));
    }
    if !e.pertes.is_empty() {
        constats.push(alerte(CAT, Niveau::Info, tr!(
            "Vérifiez les droits des fichiers ou dossiers devenus illisibles. Leur contenu ne peut plus être comparé.",
            "Check access to files or folders that became unreadable. Their contents can no longer be compared."
        )));
    }
    if !e.vide() {
        // La phrase d'ensemble, du même cas que le bilan et « vanguard integrite » (`super::ensemble`).
        let dont = super::dont_nouvellement_suivis(&e)
            .map_or_default(|d| trf!("{} changement(s), {d}", "{} change(s), {d}", e.total()));
        let message = match super::ensemble(&e, &raisons) {
            super::Ensemble::ToutExplique => tr!(
                "Une mise à jour du système ou une correction de Vanguard l'explique. Après examen, la référence se refait depuis le menu.",
                "A system update or a fix by Vanguard explains it. After a look, the reference is remade from the menu."
            )
            .to_string(),
            super::Ensemble::AjoutesParUnPaquet => tr!(
                "Des fichiers ont été ajoutés par un paquet installé depuis la référence : à examiner si vous ne l'avez pas installé, avant de refaire la référence (depuis le menu).",
                "Files were added by a package installed since the reference: worth a look if you did not install it, before remaking the reference (from the menu)."
            )
            .to_string(),
            super::Ensemble::NouvellementSuivis => trf!(
                "{dont} : à examiner avant de refaire la référence (depuis le menu).",
                "{dont}: worth a look before remaking the reference (from the menu)."
            ),
            super::Ensemble::Eleve | super::Ensemble::SansExplication => {
                let debut = if dont.is_empty() { dont } else { format!("{dont}. ") };
                debut
                    + tr!(
                        "Les changements sans explication sont à examiner avant de refaire la référence (depuis le menu).",
                        "The changes with no explanation are worth a look before remaking the reference (from the menu)."
                    )
            }
        };
        constats.push(alerte(CAT, Niveau::Info, message));
    } else if lus > 0 && !non_verifies.is_empty() {
        // Une partie n'est pas lue en entier (dite dans la couverture) : seuls les fichiers lus sont comptés, comme au
        // bilan et à la commande.
        constats.push(ok(
            CAT,
            trf!(
                "{lus} fichiers critiques lus identiques à la référence ; le reste n'est pas vérifié (voir la couverture).",
                "{lus} critical files read identical to the reference; the rest is not checked (see the coverage)."
            ),
        ));
    } else if lus > 0 {
        constats.push(ok(
            CAT,
            trf!(
                "{} fichiers critiques identiques à la référence.",
                "{} critical files identical to the reference.",
                lus
            ),
        ));
    }
    let verifies = u32::try_from(lus).unwrap_or(u32::MAX);
    (constats, Couverture { verifies, non_verifies })
}

/// PRO-INT-001 au corpus de détection : `reference|fichier|empreinte` (la référence) et `actuel|fichier|empreinte` (ce
/// qui se lit maintenant), comme COM-INT-001.
#[cfg(test)]
pub(crate) fn corpus(e: &crate::modele::corpus::Entree) -> Vec<Constat> {
    let etat = |genre: &str| -> Etat {
        e.de(genre)
            .iter()
            .map(|c| (c[0].to_string(), c[1].to_string()))
            .collect()
    };
    let paquets: Expliques = e
        .de("paquet")
        .iter()
        .map(|c| (c[0].to_string(), super::Explication::Paquet(c[1].to_string())))
        .collect();
    juger(
        Reference::Valable(super::reference_du_corpus(e)),
        || (etat("actuel"), Vec::new()),
        |_, _| paquets,
    )
    .0
}

/// La couverture de `juger` pour cet état, ces dossiers non lus et ces causes (`refus`), la référence identique.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn couverture_pour_essai(
    actuel: Etat,
    dossiers: Vec<String>,
    refus: impl Fn(&str, bool) -> super::Refus,
) -> Couverture {
    let reference = actuel.clone();
    juger_selon(
        Reference::Valable(reference),
        || (actuel, dossiers),
        |_, _| Expliques::new(),
        refus,
    )
    .1
}

/// `juger` d'une référence et d'un état donnés, avec ces explications.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn juger_pour_essai(reference: Etat, actuel: Etat, expliques: Expliques) -> (Vec<Constat>, Couverture) {
    juger(Reference::Valable(reference), || (actuel, Vec::new()), |_, _| expliques)
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    fn debut() -> Debut {
        (chrono::Utc::now(), std::time::Instant::now())
    }

    /// Des empreintes inventées.
    fn etat(paires: &[(&str, &str)]) -> Etat {
        paires.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    /// Sans référence : rien n'est lu ni comparé, couverture nulle, jamais sain.
    #[test]
    fn sans_reference_couverture_nulle() {
        let r = resultat(
            Reference::Absente,
            || panic!("rien à lire sans référence"),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!(r.outil, ID);
        assert_eq!(r.couverture.verifies, 0);
        assert_eq!(r.verdict(), "non-verifie");
        assert!(r.constats.iter().all(|c| c.etat == "non-verifie"));
        assert!(r.couverture.non_verifies[0].contains("menu"), "{:?}", r.couverture);
    }

    /// Une référence changée hors de Vanguard : rien n'est comparé, non vérifié, la raison dite.
    #[test]
    fn reference_douteuse_non_verifiee() {
        let r = resultat(
            Reference::Douteuse("abîmée".into(), false),
            || panic!("rien à comparer"),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!((r.couverture.verifies, r.verdict()), (0, "non-verifie"));
        assert!(r.couverture.non_verifies[0].contains("abîmée"));
    }

    /// Tout identique et tout lu : le seul cas sain.
    #[test]
    fn tout_identique_sain() {
        let e = etat(&[("/etc/hosts", "b3:aa"), ("/etc/passwd", "b3:bb")]);
        let r = resultat(
            Reference::Valable(e.clone()),
            || (e, vec![]),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!((r.couverture.verifies, r.verdict()), (2, "sain"));
    }

    /// Un fichier lu par sa seule date, un dossier qui ne se liste pas, une référence adoptée : couverture partielle,
    /// jamais sain, même sans aucun changement.
    #[test]
    fn partiel_jamais_sain() {
        let e = etat(&[("/etc/hosts", "b3:aa"), ("/etc/shadow", "meta:10:1")]);
        let r = resultat(
            Reference::Valable(e.clone()),
            || (e.clone(), vec![]),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!((r.couverture.verifies, r.verdict()), (1, "non-verifie"));
        // Jamais « 2 fichiers identiques » : seul le fichier lu en entier est compté.
        let (constats, _) = juger(
            Reference::Valable(e.clone()),
            || (e.clone(), vec![]),
            super::super::sans_explication,
        );
        let sains: Vec<&str> = constats.iter().map(|c| c.message.as_str()).collect();
        assert!(
            sains
                .iter()
                .any(|m| m.starts_with("1 fichiers critiques lus identiques")),
            "{sains:?}"
        );
        let r = resultat(
            Reference::Valable(etat(&[("/etc/hosts", "b3:aa")])),
            || (etat(&[("/etc/hosts", "b3:aa")]), vec!["/etc/sudoers.d".into()]),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!(r.verdict(), "non-verifie");
        assert!(r.couverture.non_verifies[0].contains("/etc/sudoers.d"));
        let r = resultat(
            Reference::Adoptee(etat(&[("/etc/hosts", "b3:aa")])),
            || (etat(&[("/etc/hosts", "b3:aa")]), vec![]),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!(r.verdict(), "non-verifie");
    }

    /// Des changements : un constat par fichier (objet « fichier:… »), plafonné, le reste résumé ; un nom piégé posé
    /// dans un dossier suivi sort inoffensif.
    #[test]
    fn changements_plafonnes() {
        let reference = etat(&[("/etc/passwd", "b3:aa"), ("/etc/shadow", "b3:bb")]);
        let mut actuel = etat(&[("/etc/passwd", "b3:cc")]);
        for i in 0..30 {
            actuel.insert(format!("/etc/cron.d/essai{i}\u{202e}"), "b3:dd".into());
        }
        let r = resultat(
            Reference::Valable(reference),
            || (actuel, vec![]),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!(r.verdict(), "probleme");
        let fichiers: Vec<_> = r
            .constats
            .iter()
            .filter(|c| c.objet.as_deref().is_some_and(|o| o.starts_with("fichier:")))
            .collect();
        assert_eq!(fichiers.len(), FICHIERS_MONTRES);
        assert_eq!(fichiers[0].objet.as_deref(), Some("fichier:/etc/passwd"));
        assert!(
            r.constats.iter().any(|c| c.message.contains(" 12 ")),
            "32 changés, 20 montrés"
        );
        assert!(r.constats.iter().all(|c| !c.message.contains('\u{202e}')));
        assert!(r.constats.len() <= FICHIERS_MONTRES + 2);
    }

    /// Lot ES-2, fin de passe 6 (P6-cv-02) : dans --json, un fichier nouvellement suivi (référence d'avant la 0.109,
    /// unité masquée) est « jamais comparé à la référence (nouvellement suivi depuis la 0.109) », jamais « ajouté
    /// depuis la référence » ; un vrai ajout le reste.
    #[cfg(target_os = "linux")]
    #[test]
    fn nouvellement_suivi_jamais_dit_ajoute() {
        let ancienne = etat(&[("/etc/hosts", "b3:aa")]);
        let actuel = etat(&[
            ("/etc/hosts", "b3:aa"),
            ("/etc/systemd/system/x.service", "lien:/dev/null"),
            ("/etc/systemd/system/y.service", "b3:bb"),
        ]);
        let messages = || {
            let r = resultat(
                Reference::Valable(ancienne.clone()),
                || (actuel.clone(), vec![]),
                super::super::sans_explication,
                debut(),
            );
            let de = |objet: &str| {
                r.constats
                    .iter()
                    .find(|c| c.objet.as_deref() == Some(objet))
                    .map(|c| c.message.clone())
            };
            (
                de("fichier:/etc/systemd/system/x.service"),
                de("fichier:/etc/systemd/system/y.service"),
            )
        };
        let (x, y) = messages();
        assert_eq!(
            x.as_deref(),
            Some("/etc/systemd/system/x.service : jamais comparé à la référence (nouvellement suivi depuis la 0.109)")
        );
        assert_eq!(
            y.as_deref(),
            Some("/etc/systemd/system/y.service : ajouté depuis la référence")
        );
        let (x, _) = crate::langue::en_anglais(messages);
        assert_eq!(
            x.as_deref(),
            Some("/etc/systemd/system/x.service : never compared with the reference (newly tracked since 0.109)")
        );
    }

    /// Le fil entier, comme `vanguard integrite --json` : dans un dossier sans référence, rien n'est écrit ; une
    /// référence posée avant se compare sans être refaite.
    #[test]
    fn sans_reference_rien_n_est_ecrit() {
        let dossier = crate::essais::Jetable::nouveau("integrite-json");
        let r = super::super::examiner_dans(&dossier, || panic!("rien à lire sans référence"), debut());
        assert_eq!((r.couverture.verifies, r.verdict()), (0, "non-verifie"));
        assert!(!dossier.join(crate::sceau::INTEGRITE).exists());
        assert!(matches!(
            crate::sceau::lire_dans(&dossier, crate::sceau::INTEGRITE),
            crate::sceau::Lecture::Absent
        ));
        let e = etat(&[("/etc/hosts", "b3:aa")]);
        crate::sceau::ecrire_dans(
            &dossier,
            crate::sceau::INTEGRITE,
            serde_json::to_string(&e).unwrap().as_bytes(),
        )
        .unwrap();
        let avant = std::fs::read(dossier.join(crate::sceau::INTEGRITE)).unwrap();
        let r = super::super::examiner_dans(&dossier, || (etat(&[("/etc/hosts", "b3:ff")]), vec![]), debut());
        assert_eq!(r.verdict(), "probleme");
        assert_eq!(std::fs::read(dossier.join(crate::sceau::INTEGRITE)).unwrap(), avant);
    }

    #[cfg(unix)]
    #[test]
    fn dossier_suivi_sans_lecture_ou_sans_traversee() {
        use std::os::unix::fs::PermissionsExt;
        let racine = crate::essais::Jetable::nouveau("integrite-droits-dossier");
        let d = racine.join("d");
        std::fs::create_dir(&d).unwrap();
        let f = d.join("service");
        std::fs::write(&f, b"avant").unwrap();
        let lire = || super::super::relever(std::slice::from_ref(&d));
        let (avant, erreurs) = lire();
        assert!(erreurs.is_empty() && avant.len() == 1);
        for (mode, attendu) in [(0o000, &d), (0o600, &f)] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
            let lecture = lire();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            if lecture.1.is_empty() && lecture.0 == avant {
                return crate::essais::saute("le compte lit même sans les droits du dossier");
            }
            assert_eq!(lecture.1, [attendu.display().to_string()]);
            let r = resultat(
                Reference::Valable(avant.clone()),
                || lecture,
                super::super::sans_explication,
                debut(),
            );
            assert_eq!(r.verdict(), "probleme");
            assert_eq!(r.couverture.verifies, 0);
            assert_eq!(r.couverture.non_verifies.len(), 1);
            assert!(r.constats.iter().any(|c| c.niveau == Some(Niveau::Moyen)
                && c.message.contains(&attendu.display().to_string())
                && c.message.contains(tr!("illisible", "unreadable"))));
        }
    }

    #[test]
    fn illisible_avec_et_sans_reference_du_chemin() {
        for nom in ["D", "D/a"] {
            let r = resultat(
                Reference::Valable(etat(&[("D/a", "b3:aa")])),
                || (Etat::new(), vec![nom.into()]),
                super::super::sans_explication,
                debut(),
            );
            assert_eq!(r.verdict(), "probleme");
            assert_eq!(r.couverture.verifies, 0);
            assert_eq!(r.couverture.non_verifies.len(), 1);
            let alertes: Vec<_> = r.constats.iter().filter(|c| c.niveau == Some(Niveau::Moyen)).collect();
            assert_eq!(alertes.len(), 1);
            assert!(alertes[0].message.contains(nom) && alertes[0].message.contains(tr!("illisible", "unreadable")));
            assert_eq!(alertes[0].objet, Some(format!("fichier:{nom}")));
        }
        let e = etat(&[("D2/a", "b3:aa")]);
        let r = resultat(
            Reference::Valable(e.clone()),
            || (e, vec!["D".into()]),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!(r.verdict(), "non-verifie");
        assert_eq!(r.couverture.verifies, 1);
        assert!(!r.constats.iter().any(|c| c.niveau == Some(Niveau::Moyen)));
    }

    #[test]
    fn dossier_refuse_et_ancien_enfant() {
        let reference = etat(&[("D/a", "b3:aa"), ("D2/b", "b3:bb")]);
        let r = resultat(
            Reference::Valable(reference),
            || (Etat::new(), vec!["D".into()]),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!(r.verdict(), "probleme");
        assert!(!r.constats.iter().any(|c| c.message.contains("D/a")));
        assert!(r.constats.iter().any(|c| c.message.contains("D2/b")));
        let avis = |debut: &str| {
            r.constats
                .iter()
                .any(|c| c.niveau == Some(Niveau::Info) && c.message.starts_with(debut))
        };
        assert!(avis(tr!("Vérifiez les droits", "Check access")));
        assert!(avis(tr!(
            "Les changements sans explication",
            "The changes with no explanation"
        )));
    }

    #[test]
    fn identiques_seulement_par_contenu() {
        let e = etat(&[("a", "b3:aa"), ("b", "meta:1:1")]);
        let r = resultat(
            Reference::Valable(e.clone()),
            || (e, vec![]),
            super::super::sans_explication,
            debut(),
        );
        assert_eq!(r.couverture.verifies, 1);
        assert!(r.constats.iter().any(|c| c.message.starts_with("1 ")));
    }

    #[test]
    fn changement_de_methode_seul() {
        for (avant, apres) in [("b3:aa", "meta:1:1"), ("meta:1:1", "b3:aa")] {
            let r = resultat(
                Reference::Valable(etat(&[("a", avant)])),
                || (etat(&[("a", apres)]), vec![]),
                super::super::sans_explication,
                debut(),
            );
            assert_eq!(r.couverture.verifies, 0);
            if avant.starts_with("b3:") {
                assert_eq!(r.verdict(), "probleme");
                assert!(r.constats.iter().any(|c| c.niveau == Some(Niveau::Moyen)
                    && c.objet.as_deref() == Some("fichier:a")
                    && c.message.contains("illisible")));
            } else {
                assert_eq!(r.verdict(), "non-verifie");
                assert_eq!(r.constats, Vec::<crate::modele::resultat::ConstatEcrit>::new());
            }
            assert!(
                r.couverture
                    .non_verifies
                    .iter()
                    .any(|m| m.contains("Méthode de lecture"))
            );
        }
    }
}
