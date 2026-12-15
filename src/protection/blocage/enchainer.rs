//! Dérouler une suite (`suites`) : chaque geste à son tour, fait par le geste de R1 qui le rejuge lui-même
//! (`suspension::suspendre` et ses gardes, `coupure::couper`, `gestes::preparer` puis `faire`, `surveiller::ajouter`,
//! `ordres::juger`).
//! Un geste refusé par un garde-fou reste refusé dans une suite ; un geste sauté ou refusé ne casse jamais la suite,
//! la suivante se fait.
//!
//! Chaque geste qui change quelque chose se note comme seul (la suspension dans sa liste scellée et au journal, le
//! blocage dans « Ce que Vanguard a changé », la surveillance au journal) et s'annule comme seul, un par un ; la suite
//! entière est notée à la fin, une ligne par geste, avec ce qui a été sauté et pourquoi.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::path::PathBuf;

use super::gestes::{self, Contexte, Pret, ReleveBlocage};
use super::menaces::{Geste, Menace};
use super::suites::{Cible, Etape, Plan, Type, planifier};
use super::{coupure, ordres, surveiller, suspension};
use crate::modele::Echec;
use crate::{tr, trf};

/// Ce qu'un geste de la suite est devenu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Issue {
    Fait(String),
    /// Geste effectué avec une réserve sur la relecture du chemin ou le suivi.
    FaitAvecReserve(String),
    /// Posé, donc annulable, mais sans preuve de son effet.
    NonVerifie(String),
    /// Fait par le geste Bloquer de la même suite (la preuve juste avant lui, les connexions avec lui).
    AvecBloquer(String),
    /// Sauté, sans objet ici : la suite continue.
    Saute(String),
    /// Refusé (garde-fou, droits) ou échoué : la suite continue.
    Echoue(String),
}

impl Issue {
    /// La ligne montrée et notée : le geste, puis ce qu'il est devenu.
    pub(super) fn ligne(&self, e: Etape) -> String {
        let marque = match self {
            Issue::Fait(_) | Issue::FaitAvecReserve(_) | Issue::AvecBloquer(_) => "✔",
            Issue::NonVerifie(_) => "⚠",
            Issue::Saute(_) => "–",
            Issue::Echoue(_) => "✖",
        };
        format!("{marque} {}", self.phrase(e))
    }

    /// Le geste et ce qu'il est devenu, sans la marque.
    pub(super) fn phrase(&self, e: Etape) -> String {
        let (Issue::Fait(t)
        | Issue::FaitAvecReserve(t)
        | Issue::NonVerifie(t)
        | Issue::AvecBloquer(t)
        | Issue::Saute(t)
        | Issue::Echoue(t)) = self;
        trf!("{} : {t}", "{}: {t}", e.texte())
    }
}

fn issue_blocage(fait: &Result<gestes::Fait, String>) -> Issue {
    match fait {
        Ok(f) if f.verifie => Issue::Fait(f.quoi.clone()),
        Ok(f) => Issue::NonVerifie(trf!("{} (non vérifié)", "{} (not verified)", f.quoi)),
        Err(e) => Issue::Echoue(e.clone()),
    }
}

fn suite_reussie(issues: &[(Etape, Issue)]) -> bool {
    !issues
        .iter()
        .any(|(_, i)| matches!(i, Issue::Echoue(_) | Issue::NonVerifie(_)))
}

/// Ce que la suite a fait jusqu'ici, pour le geste Prévenir.
pub(super) struct Deroule {
    pub(super) issues: Vec<(Etape, Issue)>,
    /// Le geste Bloquer : ce qui a été fait (vérifié ou non), ou pourquoi pas ; `None` : pas encore, ou pas dans la
    /// suite.
    pub(super) bloque: Option<Result<gestes::Fait, String>>,
    /// Suspendu par la suite et toujours là, même sans note de reprise.
    pub(super) a_reprendre: bool,
}

/// Le type d'alerte d'une menace, qui choisit sa suite : celui que lui a donné ce qui l'a désignée (`Menace::type_alerte`,
/// jamais déduit du texte de sa détection, qui change avec la langue) ; `None` : pas de suite (un démarrage, la liste
/// des pilotes, le reste des programmes douteux de COM-PRG-001, un fichier seulement suspect), le menu des gestes de
/// R1 seul.
pub(super) fn type_de(m: &Menace) -> Option<Type> {
    m.type_alerte
}

/// Ce que la suite sait de sa cible, lu une fois avant le premier geste : l'empreinte du fichier, avant que la
/// quarantaine ne le déplace.
pub(super) struct Avant {
    pub(super) cible: Cible,
    surveiller: Option<(PathBuf, [u8; 32])>,
}

pub(super) fn avant(m: &Menace) -> Avant {
    let surveiller = m
        .fichier_du_programme()
        .map(std::path::Path::to_path_buf)
        .zip(m.empreinte());
    let cible = match &m.geste {
        Geste::Programme { pid, chemin, .. } => Cible::Programme {
            en_marche: pid.is_some() && chemin.is_some(),
            empreinte: surveiller.is_some(),
        },
        Geste::Adresse { .. } => Cible::Adresse,
        Geste::ServeurIa { .. } => Cible::Port,
        _ => Cible::Reglage,
    };
    Avant { cible, surveiller }
}

/// Le plan de la suite pour cette menace : chaque geste fait ou sauté, avec pourquoi. `bloquer_possible` : le geste
/// Bloquer est prêt (ses garde-fous l'acceptent) ; sinon la preuve se relève seule et la coupure se fait à part.
pub(super) fn plan(etapes: &[Etape], a: &Avant, bloquer_possible: bool) -> Vec<(Etape, Plan)> {
    planifier(etapes, a.cible, cfg!(target_os = "linux"), bloquer_possible)
}

/// Un geste prévu avec Bloquer peut précéder son résultat dans la suite. Aucune coche sur la seule
/// promesse du plan, même si « Prévenir » tombe entre les deux.
fn lie_a_bloquer(
    e: Etape,
    bloque: Option<&Result<gestes::Fait, String>>,
    releve: Option<ReleveBlocage>,
    traite: bool,
) -> Issue {
    let Some(fait) = bloque else {
        return Issue::Saute(tr!("en attente de Bloquer", "waiting for Block").into());
    };
    if e == Etape::Preuve {
        return match releve {
            Some(ReleveBlocage::Note) => Issue::AvecBloquer(tr!("relevée et notée", "collected and recorded").into()),
            Some(ReleveBlocage::SansObjet) => Issue::Saute(tr!("rien à relever", "nothing to record").into()),
            _ => Issue::Echoue(tr!("relevé incomplet ou non noté", "collection incomplete or not recorded").into()),
        };
    }
    match fait {
        Ok(f) if traite && f.verifie => Issue::AvecBloquer(tr!("traité avec Bloquer", "handled by Block").into()),
        _ => Issue::Echoue(tr!("coupure non confirmée", "cut not confirmed").into()),
    }
}

fn apres_blocage(
    e: Etape,
    cible: Cible,
    bloque: Option<&Result<gestes::Fait, String>>,
    raison: &str,
    traite: bool,
) -> Issue {
    let raison = if matches!(e, Etape::Suspendre | Etape::CouperReseau)
        && matches!(cible, Cible::Programme { en_marche: true, .. })
        && let Some(resultat) = bloque
    {
        match resultat {
            Ok(f) if traite && f.verifie => tr!("programme terminé", "program ended"),
            _ => tr!(
                "arrêt non confirmé, geste non tenté",
                "stop unconfirmed, action not attempted"
            ),
        }
    } else {
        raison
    };
    Issue::Saute(raison.into())
}

/// Déroule la suite, dans son ordre. `pret` : le geste Bloquer préparé (et rejugé) avant le premier geste, ou
/// pourquoi il ne se fera pas ; `automatique` : sans clic (protection active), les gardes sont alors plus strictes ;
/// `prevenir` : le geste Prévenir (notification et tableau de bord), avec ce qui a été fait jusque-là.
pub(super) fn derouler(
    m: &Menace,
    etapes: &[Etape],
    ctx: &Contexte,
    automatique: bool,
    pret: Result<Pret, Echec>,
    prevenir: &mut dyn FnMut(&Deroule) -> Issue,
) -> Deroule {
    let releve = avant(m);
    let plan = plan(etapes, &releve, pret.is_ok());
    let traite = pret.as_ref().is_ok_and(Pret::traite_connexions);
    let mut pret = Some(pret);
    let mut d = Deroule {
        issues: Vec::with_capacity(plan.len()),
        bloque: None,
        a_reprendre: false,
    };
    // `gestes::faire` note son propre geste au journal : la suite ne le redit pas seule (`a_noter`).
    let mut faire_appele = false;
    let mut preuve = None;
    for &(e, ref p) in &plan {
        let issue = match p {
            Plan::SansObjet(r) => apres_blocage(e, releve.cible, d.bloque.as_ref(), r, traite),
            Plan::AvecBloquer(_) => lie_a_bloquer(e, d.bloque.as_ref(), preuve, traite),
            Plan::Faire => match e {
                Etape::Suspendre => suspendre(m, ctx, automatique),
                Etape::CouperConnexions => couper(m, ctx, automatique),
                Etape::Preuve if gestes::relever_seule(m) => Issue::Fait(tr!("relevée", "recorded").to_string()),
                Etape::Preuve => Issue::Saute(tr!("rien à relever", "nothing to record").to_string()),
                Etape::Bloquer => {
                    let fait = match pret.take() {
                        Some(Ok(p)) => {
                            if automatique && ctx.interactif {
                                super::montrer(m, &p);
                            }
                            faire_appele = true;
                            let (resultat, etat) = gestes::faire_avec_releve(m, p, automatique);
                            preuve = Some(etat);
                            resultat.map_err(|e| e.to_string())
                        }
                        Some(Err(e)) => Err(e.to_string()),
                        None => Err(tr!("déjà fait plus haut", "already done above").to_string()),
                    };
                    let issue = issue_blocage(&fait);
                    arrete_apres_suspension(m, &mut d, &fait);
                    // Reprendre les seules lignes en attente, sans refaire aucun geste.
                    for ((_, planifie), (etape, ligne)) in plan.iter().zip(&mut d.issues) {
                        if matches!(planifie, Plan::AvecBloquer(_)) {
                            *ligne = lie_a_bloquer(*etape, Some(&fait), preuve, traite);
                        }
                    }
                    d.bloque = Some(fait);
                    issue
                }
                Etape::Surveiller => match &releve.surveiller {
                    Some((fichier, empreinte)) => {
                        match surveiller::ajouter(&fichier.to_string_lossy(), empreinte, &m.quoi) {
                            Ok(fin) => Issue::Fait(trf!("jusqu'au {fin}", "until {fin}")),
                            Err(e) => Issue::Echoue(e.to_string()),
                        }
                    }
                    None => Issue::Saute(
                        tr!(
                            "aucun fichier dont l'empreinte se lit",
                            "no file whose fingerprint can be read"
                        )
                        .to_string(),
                    ),
                },
                Etape::Prevenir => prevenir(&d),
                Etape::CouperReseau => couper_reseau(m, ctx, automatique),
            },
        };
        ajouter_issue(&mut d, e, issue);
    }
    if a_noter(&d.issues, faire_appele) {
        noter(m, automatique, &d);
    }
    d
}

fn ajouter_issue(d: &mut Deroule, e: Etape, issue: Issue) {
    if e == Etape::Suspendre && matches!(issue, Issue::Fait(_) | Issue::FaitAvecReserve(_)) {
        d.a_reprendre = true;
    }
    d.issues.push((e, issue));
}

/// La disparition du processus se constate même si aucune note n'a pu être écrite.
/// Le bilan peut nettoyer la liste plus tard si elle est encore occupée.
fn arrete_apres_suspension(m: &Menace, d: &mut Deroule, fait: &Result<gestes::Fait, String>) {
    let Geste::Programme {
        pid: Some(pid),
        chemin: Some(chemin),
        ..
    } = &m.geste
    else {
        return;
    };
    if marquer_arrete(d, fait, || {
        suspension::lire(*pid, &chemin.to_string_lossy(), None) == suspension::Lu::Fini
    }) {
        crate::socle::Verrou::borner_attente(std::time::Instant::now(), || suspension::oublier_s_il_est_fini(*pid));
    }
}

fn marquer_arrete(d: &mut Deroule, fait: &Result<gestes::Fait, String>, fini: impl FnOnce() -> bool) -> bool {
    if !d.a_reprendre || !fait.as_ref().is_ok_and(|f| f.verifie) || !fini() {
        return false;
    }
    d.a_reprendre = false;
    for (e, i) in &mut d.issues {
        if *e == Etape::Suspendre {
            match i {
                Issue::Fait(t) => {
                    *t = tr!("gelé, puis arrêté par Bloquer", "frozen, then stopped by Block").to_string();
                }
                Issue::FaitAvecReserve(t) => {
                    *t = tr!(
                        "⚠ gelé avec réserve, puis arrêté par Bloquer",
                        "⚠ frozen with a caveat, then stopped by Block"
                    )
                    .to_string();
                }
                _ => {}
            }
        }
    }
    true
}

/// La suite se note-t-elle au journal ? Pas quand elle ne dirait que le geste Bloquer, déjà noté par
/// `gestes::faire` (`faire_appele`), avec Prévenir et ce qui s'est fait avec Bloquer : deux actions pour un seul
/// geste, sinon, au tableau de bord. Dès qu'un autre geste est fait, sauté ou manqué, ou que Bloquer ne s'est pas
/// fait (refusé d'avance : rien d'autre ne le note), elle se note.
fn a_noter(issues: &[(Etape, Issue)], faire_appele: bool) -> bool {
    !faire_appele
        || issues
            .iter()
            .any(|(e, i)| !matches!(e, Etape::Bloquer | Etape::Prevenir) && !matches!(i, Issue::AvecBloquer(_)))
}

/// La suite entière au journal, une ligne par geste (ce qui a été sauté aussi, avec pourquoi), sous la clé de la
/// menace : le fil va de l'alerte aux gestes, chacun noté et annulable à part.
fn noter(m: &Menace, automatique: bool, d: &Deroule) {
    use crate::modele::evenement::{Evenement, Source};
    let lignes: Vec<String> = d.issues.iter().map(|(e, i)| i.ligne(*e)).collect();
    let reussi = suite_reussie(&d.issues);
    let quoi = if automatique {
        trf!(
            "Suite de gestes faite toute seule (protection active) : {}",
            "Suite of actions run by itself (active protection): {}",
            m.quoi
        )
    } else {
        trf!("Suite de gestes : {}", "Suite of actions: {}", m.quoi)
    };
    crate::modele::journal::noter(Evenement::action(Source::Blocage, &quoi, reussi, &lignes).cle(Some(&m.cle)));
}

/// Suspendre, à son tour : sous les gardes du gel (`suspension::suspendre` les rejuge). Un programme du système se
/// suspend seulement à part (Suspendre), montré et confirmé : jamais dans une suite. Sans clic, rien ne demande de
/// droits à personne.
fn suspendre(m: &Menace, ctx: &Contexte, automatique: bool) -> Issue {
    let Geste::Programme {
        pid: Some(pid),
        chemin: Some(chemin),
        ..
    } = &m.geste
    else {
        return Issue::Saute(tr!("aucun processus en marche", "no running process").to_string());
    };
    let chemin = chemin.to_string_lossy();
    if let Some(role) = suspension::role(*pid, &chemin) {
        return Issue::Saute(trf!(
            "c'est {role} : il se suspend seulement à part (Suspendre), montré et confirmé",
            "this is {role}: it is only suspended on its own (Suspend), shown and confirmed"
        ));
    }
    if automatique && !ctx.admin && !ctx.interactif && !suspension::sans_droits_de_plus(*pid) {
        return Issue::Echoue(gestes::droits_manquants());
    }
    // Sans clic, la protection active l'a fait : le journal le dit (jamais « demandé par la personne »).
    let source = if automatique {
        crate::modele::evenement::Source::Blocage
    } else {
        crate::modele::evenement::Source::Utilisateur
    };
    let resultat = suspension::suspendre(
        *pid,
        &chemin,
        &m.quoi,
        Some(&m.cle_normale()),
        &ctx.intouchables,
        source,
        ctx.interactif,
    );
    issue_du_gel(*pid, resultat)
}

fn issue_du_gel(pid: u32, resultat: Result<suspension::Gel, Echec>) -> Issue {
    match resultat {
        Ok(suspension::Gel::NonConfirme(message)) => Issue::NonVerifie(message),
        Ok(suspension::Gel::Fini(message)) => Issue::Saute(message),
        Ok(suspension::Gel::SuiviAvecReserve(message) | suspension::Gel::SansSuivi { message, .. }) => {
            Issue::FaitAvecReserve(format!("⚠ {message}"))
        }
        Ok(suspension::Gel::Suivi) => Issue::Fait(trf!(
            "« vanguard blocage reprendre {pid} » le reprend",
            "“vanguard blocking resume {pid}” resumes it"
        )),
        Err(e) => Issue::Echoue(e.to_string()),
    }
}

/// Couper le réseau du processus, à son tour : sous ses gardes (`coupure::couper` les rejuge, l'élevé aussi). Un
/// programme du système se coupe seulement à part (`vanguard blocage couper-reseau`), montré et confirmé : jamais
/// dans une suite. Il faut toujours les droits d'administrateur : sans clic, rien ne les demande à personne.
fn couper_reseau(m: &Menace, ctx: &Contexte, automatique: bool) -> Issue {
    let Geste::Programme {
        pid: Some(pid),
        chemin: Some(chemin),
        ..
    } = &m.geste
    else {
        return Issue::Saute(tr!("aucun processus en marche", "no running process").to_string());
    };
    let chemin = chemin.to_string_lossy();
    if let Some(role) = coupure::role(*pid, &chemin) {
        return Issue::Saute(trf!(
            "c'est {role} : son réseau se coupe seulement à part (vanguard blocage couper-reseau), montré et confirmé",
            "this is {role}: its network is only cut on its own (vanguard blocking cut-network), shown and confirmed"
        ));
    }
    if automatique && !ctx.admin && !ctx.interactif {
        return Issue::Echoue(gestes::droits_manquants());
    }
    let source = if automatique {
        crate::modele::evenement::Source::Blocage
    } else {
        crate::modele::evenement::Source::Utilisateur
    };
    match coupure::couper(
        *pid,
        &chemin,
        &m.quoi,
        Some(&m.cle_normale()),
        &ctx.intouchables,
        source,
    ) {
        Ok(c) => {
            let rendre = trf!(
                "« vanguard blocage rendre-reseau {pid} » le lui rend",
                "“vanguard blocking restore-network {pid}” gives it back"
            );
            let texte = if c.precision.is_empty() {
                rendre
            } else {
                format!("{} ; {rendre}", c.precision)
            };
            // Partielle : la règle reste (les nouvelles connexions coupées), mais ce n'est pas fait ; Bloquer, s'il
            // suit dans la suite, ferme le reste en arrêtant le programme.
            if c.partielle {
                Issue::Echoue(texte)
            } else {
                Issue::Fait(texte)
            }
        }
        Err(e) => Issue::Echoue(e.to_string()),
    }
}

/// Couper seules les connexions déjà ouvertes vers une adresse (sans la règle de Bloquer) : l'ordre est rejugé ici,
/// puis par celui qui a les droits.
fn couper(m: &Menace, ctx: &Contexte, automatique: bool) -> Issue {
    use crate::modele::evenement::{Evenement, Source};
    let Geste::Adresse { ip } = &m.geste else {
        return Issue::Saute(tr!("aucune adresse désignée", "no address designated").to_string());
    };
    let o = ordres::Ordre::CouperConnexions { ip: ip.to_canonical() };
    if !o.permis_ici() {
        return Issue::Saute(
            tr!(
                "pas sous ce système : seules les nouvelles connexions sont bloquées",
                "not on this system: only new connections are blocked"
            )
            .to_string(),
        );
    }
    if let Some(raison) = ordres::juger(&o, &ordres::Juge::lire(None).avec(&ctx.intouchables)) {
        return Issue::Echoue(raison);
    }
    if automatique && !ctx.admin && !ctx.interactif {
        return Issue::Echoue(gestes::droits_manquants());
    }
    let (reussi, lancees) = crate::machine::appliquer_sans_noter(&[o.ligne()]);
    crate::modele::journal::noter(Evenement::action(Source::Blocage, &o.texte(), reussi, &lancees).cle(Some(&m.cle)));
    if reussi {
        Issue::Fait(tr!("coupées", "cut").to_string())
    } else {
        Issue::Echoue(lancees.join(" ; "))
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::blocage::parametres::Categorie;

    #[test]
    fn bilan_apres_gel_sans_suivi() {
        let mut d = Deroule {
            issues: Vec::new(),
            bloque: None,
            a_reprendre: false,
        };
        let etape = Etape::Suspendre;
        ajouter_issue(
            &mut d,
            etape,
            issue_du_gel(
                42,
                Ok(suspension::Gel::SansSuivi {
                    message: "réserve".into(),
                    reserve: None,
                }),
            ),
        );
        assert!(d.a_reprendre);
        assert!(matches!(d.issues[0].1, Issue::FaitAvecReserve(_)));
        let bloque = Ok(gestes::Fait {
            quoi: "terminé".into(),
            verifie: true,
        });
        assert!(matches!(issue_blocage(&bloque), Issue::Fait(_)));
        let doute = Ok(gestes::Fait {
            quoi: "incertain".into(),
            verifie: false,
        });
        assert!(!marquer_arrete(&mut d, &doute, || panic!("arrêt non vérifié")));
        assert!(!marquer_arrete(&mut d, &bloque, || false));
        assert!(d.a_reprendre);
        assert!(marquer_arrete(&mut d, &bloque, || true));
        assert!(matches!(d.issues[0].1, Issue::FaitAvecReserve(_)));
        assert!(!d.a_reprendre);
        assert!(
            d.issues[0]
                .1
                .ligne(etape)
                .contains(tr!("arrêté par Bloquer", "stopped by Block"))
        );
    }

    #[test]
    fn gel_non_confirme_sans_succes() {
        let i = issue_du_gel(42, Ok(suspension::Gel::NonConfirme("non confirmé".into())));
        assert!(matches!(i, Issue::NonVerifie(_)));
        assert!(i.ligne(Etape::Suspendre).starts_with('⚠'));
        let mut d = Deroule {
            issues: Vec::new(),
            bloque: None,
            a_reprendre: false,
        };
        ajouter_issue(&mut d, Etape::Suspendre, i);
        assert!(!suite_reussie(&d.issues));
        assert!(!d.a_reprendre);
        let i = issue_du_gel(42, Ok(suspension::Gel::Fini("terminé".into())));
        assert!(matches!(i, Issue::Saute(_)));
        assert!(i.ligne(Etape::Suspendre).contains("terminé"));
        ajouter_issue(&mut d, Etape::Suspendre, i);
        assert!(!d.a_reprendre);
    }

    #[test]
    fn gel_non_note_reste_un_geste_fait_avec_reserve() {
        let i = issue_du_gel(
            42,
            Ok(suspension::Gel::SansSuivi {
                message: "suivi incomplet".into(),
                reserve: None,
            }),
        );
        let ligne = i.ligne(Etape::Suspendre);
        assert!(ligne.starts_with('✔') && ligne.contains("⚠ suivi incomplet"), "{ligne}");
        assert!(matches!(i, Issue::FaitAvecReserve(_)));
        assert!(suite_reussie(&[(Etape::Suspendre, i)]));
        assert!(matches!(issue_du_gel(42, Ok(suspension::Gel::Suivi)), Issue::Fait(_)));
        assert!(matches!(
            issue_du_gel(42, Err(suspension::deja_gele(42))),
            Issue::Echoue(_)
        ));
    }

    #[test]
    fn bilan_blocage_incertain() {
        for verifie in [true, false] {
            let resultat = Ok(gestes::Fait {
                quoi: "essai".into(),
                verifie,
            });
            let issue = issue_blocage(&resultat);
            let ligne = issue.ligne(Etape::Bloquer);
            let suite = [
                (Etape::Bloquer, issue),
                (Etape::Surveiller, Issue::Saute("essai".into())),
            ];
            assert!(a_noter(&suite, true));
            assert_eq!(suite_reussie(&suite), verifie);
            assert_eq!(ligne.starts_with('✔'), verifie);
        }
    }

    #[test]
    fn bilan_des_gestes_lies() {
        let refus = Err("échec fictif".into());
        let incertain = Ok(gestes::Fait {
            quoi: "pose".into(),
            verifie: false,
        });
        let fait = Ok(gestes::Fait {
            quoi: "pose".into(),
            verifie: true,
        });
        let coupe = Etape::CouperConnexions;
        assert!(!lie_a_bloquer(coupe, None, None, true).ligne(coupe).contains('✔'));
        for resultat in [&refus, &incertain] {
            assert!(matches!(
                lie_a_bloquer(coupe, Some(resultat), None, true),
                Issue::Echoue(_)
            ));
        }
        assert!(matches!(
            lie_a_bloquer(coupe, Some(&fait), None, true),
            Issue::AvecBloquer(_)
        ));
        // Une quarantaine seule ne dit rien de l'arrêt du processus.
        assert!(matches!(
            lie_a_bloquer(coupe, Some(&fait), None, false),
            Issue::Echoue(_)
        ));
        let preuve = |r, p| lie_a_bloquer(Etape::Preuve, Some(r), Some(p), true);
        assert!(matches!(preuve(&refus, ReleveBlocage::Note), Issue::AvecBloquer(_)));
        assert!(matches!(preuve(&fait, ReleveBlocage::SansObjet), Issue::Saute(_)));
        assert!(matches!(preuve(&fait, ReleveBlocage::Incomplet), Issue::Echoue(_)));
        let prog = Cible::Programme {
            en_marche: true,
            empreinte: false,
        };
        for e in [Etape::Suspendre, Etape::CouperReseau] {
            let manque = apres_blocage(e, prog, Some(&refus), "avant", true);
            assert!(matches!(manque, Issue::Saute(ref t) if t.contains(tr!("non confirmé", "unconfirmed"))));
            assert_ne!(manque, apres_blocage(e, prog, Some(&fait), "avant", true));
            assert_eq!(manque, apres_blocage(e, prog, Some(&fait), "avant", false));
        }
    }

    /// Une suite sans Bloquer sur un programme qui n'est plus là : rien ne se fait sur le système, chaque geste est
    /// sauté avec sa raison (« couper le réseau » : aucun processus en marche), Prévenir se fait quand même, à son
    /// tour, et la suite entière est notée.
    #[test]
    fn suite_sans_objet_sautee_sans_casser() {
        let m = Menace {
            categorie: Categorie::Programmes,
            certaine: false,
            type_alerte: None,
            quoi: "« essai » : x".into(),
            cle: "programme:essai-suite".into(),
            geste: Geste::Programme {
                pid: None,
                nom: "essai".into(),
                chemin: None,
                fichier: None,
                detection: "x".into(),
            },
        };
        let ctx = Contexte {
            os: crate::machine::regles::Os::actuel(),
            intouchables: std::collections::HashSet::new(),
            sessions: None,
            pare_feu: Err(Echec::refuse("essai", "x")),
            admin: false,
            interactif: false,
            mon_programme: None,
            examine: None,
        };
        let s = [
            Etape::Suspendre,
            Etape::CouperReseau,
            Etape::CouperConnexions,
            Etape::Surveiller,
            Etape::Prevenir,
        ];
        let mut prevenus = 0;
        let d = derouler(&m, &s, &ctx, false, Err(Echec::refuse("essai", "refusé")), &mut |d| {
            prevenus += 1;
            assert_eq!(d.issues.len(), 4);
            Issue::Fait("prévenu".into())
        });
        assert_eq!(prevenus, 1);
        assert_eq!(d.issues.iter().map(|(e, _)| *e).collect::<Vec<_>>(), s);
        assert!(
            d.issues[..4].iter().all(|(_, i)| matches!(i, Issue::Saute(_))),
            "{:?}",
            d.issues
        );
        assert!(d.bloque.is_none());
    }

    /// Une seule action au journal pour un seul geste : la suite par défaut (preuve et coupure avec Bloquer,
    /// Bloquer, Prévenir) ne redit pas ce que `gestes::faire` a noté ; un autre geste, ou Bloquer refusé d'avance
    /// (personne d'autre ne le note), et elle se note.
    #[test]
    fn suite_notee_sans_doublon() {
        let fait = || Issue::Fait("x".into());
        let avec = || Issue::AvecBloquer("x".into());
        let defaut = [
            (Etape::Preuve, avec()),
            (Etape::Bloquer, fait()),
            (Etape::CouperConnexions, avec()),
            (Etape::Prevenir, fait()),
        ];
        assert!(!a_noter(&defaut, true));
        assert!(a_noter(&defaut, false));
        let refuse = [
            (Etape::Bloquer, Issue::Echoue("pas administrateur".into())),
            (Etape::Prevenir, fait()),
        ];
        assert!(a_noter(&refuse, false));
        let gele = [
            (Etape::Suspendre, fait()),
            (Etape::Bloquer, fait()),
            (Etape::Prevenir, fait()),
        ];
        assert!(a_noter(&gele, true));
        let saute = [(Etape::Bloquer, fait()), (Etape::Surveiller, Issue::Saute("x".into()))];
        assert!(a_noter(&saute, true));
    }

    /// Le type d'alerte vient de ce qui a désigné la menace, jamais du texte de sa détection : « outil offensif : »
    /// écrit dans un nom de fichier ne choisit pas la suite des outils d'attaque.
    #[test]
    fn type_d_alerte() {
        let programme = |type_alerte: Option<Type>, detection: &str| Menace {
            categorie: Categorie::Programmes,
            certaine: false,
            quoi: "q".into(),
            cle: "programme:1:/x".into(),
            geste: Geste::Programme {
                pid: Some(1),
                nom: "x".into(),
                chemin: None,
                fichier: None,
                detection: detection.into(),
            },
            type_alerte,
        };
        assert_eq!(type_de(&programme(None, "outil offensif : mimikatz")), None);
        assert_eq!(
            type_de(&programme(None, super::super::menaces::raison_rancongiciel())),
            None
        );
        for t in Type::TOUS {
            assert_eq!(type_de(&programme(Some(t), "x")), Some(t));
        }
    }

    /// Bloquer refusé par ses garde-fous reste refusé dans la suite : dit, et la suite continue.
    #[test]
    fn bloquer_refuse_reste_refuse() {
        let m = Menace {
            categorie: Categorie::Programmes,
            certaine: true,
            type_alerte: None,
            quoi: "« essai » : x".into(),
            cle: "programme:essai-refus".into(),
            geste: Geste::Programme {
                pid: None,
                nom: "essai".into(),
                chemin: None,
                fichier: None,
                detection: "x".into(),
            },
        };
        let ctx = Contexte {
            os: crate::machine::regles::Os::actuel(),
            intouchables: std::collections::HashSet::new(),
            sessions: None,
            pare_feu: Err(Echec::refuse("essai", "x")),
            admin: false,
            interactif: false,
            mon_programme: None,
            examine: None,
        };
        let mut apres = false;
        let d = derouler(
            &m,
            &[Etape::Bloquer, Etape::Prevenir],
            &ctx,
            true,
            Err(Echec::refuse("essai", "garde-fou")),
            &mut |d| {
                apres = matches!(d.bloque, Some(Err(_)));
                Issue::Fait("prévenu".into())
            },
        );
        assert!(apres);
        assert!(matches!(&d.issues[0].1, Issue::Echoue(r) if r.contains("garde-fou")));
        assert_eq!(d.issues[1].1, Issue::Fait("prévenu".into()));
    }
}
