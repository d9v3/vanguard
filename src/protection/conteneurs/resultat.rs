//! Le résultat des failles des images de conteneurs (`modele::resultat`) : une ligne par image analysée par trivy,
//! sans l'écran. Versé au rapport (`examens/PRO-CTN-001.json`), au journal des événements, et rendu par `--json`.
//!
//! Le mode `--json` ne télécharge rien et n'installe rien : sans trivy, ou sans sa base des failles, les images sont
//! dites non analysées, jamais saines. Une base de plus d'une semaine est dite aussi : les failles plus récentes n'y
//! sont pas.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use chrono::{DateTime, Utc};

use super::{Faille, Rapport};
use crate::machine::{Constat, alerte, impossible_par, ok, sans_objet};
use crate::modele::resultat::{Couverture, Resultat};
use crate::modele::{Absence, Objet, Raison};
use crate::risk::Niveau;
use crate::{tr, trf};

/// L'identifiant de l'outil (`modele::registre::OUTILS`).
pub(crate) const ID: &str = "PRO-CTN-001";

const CAT: &str = "Conteneurs";

/// Au-delà, la base des failles ne connaît pas les plus récentes : c'est dit.
const BASE_JOURS_MAX: i64 = 7;

/// Les identifiants de failles critiques nommés par image ; les autres sont comptés.
const IDS_MAX: usize = 5;

type Debut = (DateTime<Utc>, std::time::Instant);

/// Seul le premier moteur disponible est consulté. Les références écartées ne sont pas des images saines.
#[derive(Clone, Copy, Debug)]
pub(super) struct Portee {
    pub source: &'static str,
    pub ecartees: usize,
}

impl Portee {
    pub(super) fn omissions(self) -> String {
        let Self { source, ecartees } = self;
        trf!(
            "{source} — {ecartees} référence(s) sans étiquette ou inutilisables, non analysées",
            "{source} — {ecartees} untagged or unusable reference(s) not scanned"
        )
    }
}

/// Ce que `super::relever` a pu voir, étape par étape.
#[derive(Debug)]
pub(super) enum Releve {
    SansMoteur,
    /// Le démon que la CLI de la personne lirait est désigné par cette origine (DOCKER_HOST…, ou le config.json de la
    /// maison) : ses images ne sont pas lues (`super::demon_designe`).
    DemonDesigne(&'static str),
    ListeIllisible(&'static str),
    SansImage(Portee),
    SansTrivy {
        portee: Portee,
        images: usize,
    },
    SansBase {
        portee: Portee,
        images: usize,
    },
    /// Ce trivy ne connaît pas `--skip-version-check` et `--disable-telemetry` (`super::trivy_propre_possible`) : pas
    /// lancé, il enverrait sa requête de version et de télémétrie.
    TrivyAncien {
        portee: Portee,
        images: usize,
    },
    /// trivy n'a pas répondu à son aide (pas lancé, délai dépassé, échec) : rien n'est analysé.
    TrivyPasLance {
        portee: Portee,
        images: usize,
    },
    /// Le dossier vide d'où trivy est lancé n'a pas pu être créé : pas lancé.
    SansDossierNeutre {
        portee: Portee,
        images: usize,
    },
    Analyse {
        portee: Portee,
        images: usize,
        /// La date de la base des failles de trivy.
        base: DateTime<Utc>,
        /// Les images analysées, dans l'ordre (nom affichable ; `None` : trivy a échoué ou n'a pas eu le temps).
        analysees: Vec<(String, Option<Rapport>)>,
    },
}

/// La date de la base des failles, d'après `trivy version --format json` ; `None` : pas de base, ou illisible.
pub(super) fn date_de_la_base(json: &str) -> Option<DateTime<Utc>> {
    let valeur: serde_json::Value = serde_json::from_str(json).ok()?;
    let date = valeur.get("VulnerabilityDB")?.get("UpdatedAt")?.as_str()?;
    DateTime::parse_from_rfc3339(date).ok().map(|d| d.with_timezone(&Utc))
}

pub(super) fn resultat(r: &Releve, debut: Debut) -> Resultat {
    let (constats, couverture) = juger(r, debut.0);
    Resultat::nouveau(ID, debut, &constats, couverture)
}

/// Le non vérifié d'un démon désigné, à l'écran comme dans le résultat.
pub(super) fn demon_non_lu(origine: &str) -> String {
    trf!(
        "Non vérifié : le démon désigné par {origine} n'est pas lu : Vanguard ne suit pas un démon choisi par le compte (variable ou fichier de réglage), et ses images ne sont pas analysées.",
        "Not checked: the daemon set by {origine} is not read: Vanguard does not follow a daemon chosen by the account (variable or settings file), and its images are not scanned."
    )
}

/// Pourquoi un trivy trop ancien n'est pas lancé, à l'écran comme dans le résultat.
pub(super) fn trivy_ancien() -> &'static str {
    tr!(
        "trivy est trop ancien : il ne connaît pas --skip-version-check et --disable-telemetry, et enverrait à chaque analyse une requête avec un identifiant de cet ordinateur. Il n'est pas lancé ; mettez-le à jour.",
        "trivy is too old: it does not know --skip-version-check and --disable-telemetry, and would send a request with an identifier of this computer at each scan. It is not run; update it."
    )
}

/// Pourquoi trivy n'a pas analysé quand son aide n'a pas répondu, à l'écran comme dans le résultat.
pub(super) fn trivy_pas_lance() -> &'static str {
    tr!(
        "trivy n'a pas pu être lancé : il n'a pas répondu à son aide (programme qui ne s'exécute pas, délai dépassé ou échec). Rien n'est analysé.",
        "trivy could not be run: it did not answer its help (program that does not execute, time limit exceeded or failure). Nothing is scanned."
    )
}

fn non_analysees(n: usize) -> String {
    match n {
        1 => tr!("1 image non analysée", "1 image not scanned").to_string(),
        n => trf!("{n} images non analysées", "{n} images not scanned"),
    }
}

fn juger(r: &Releve, maintenant: DateTime<Utc>) -> (Vec<Constat>, Couverture) {
    let mut constats = Vec::new();
    let mut non_verifies = Vec::new();
    let mut verifies = 0u32;
    // Un constat non vérifié, et sa raison dans la couverture.
    let manque = |c: Constat, pourquoi: String, constats: &mut Vec<Constat>, non_verifies: &mut Vec<String>| {
        constats.push(c);
        non_verifies.push(pourquoi);
    };
    match r {
        // Rien de vérifié : un autre moteur (containerd, nerdctl) n'est pas regardé.
        Releve::SansMoteur => constats.push(sans_objet(
            CAT,
            Absence::Logiciel,
            tr!(
                "Ni Docker ni Podman sur cet ordinateur : rien à analyser.",
                "Neither Docker nor Podman on this computer: nothing to scan."
            ),
        )),
        Releve::DemonDesigne(origine) => {
            let pourquoi = trf!(
                "images du démon désigné par {origine} non lues",
                "images of the daemon set by {origine} not read"
            );
            let c = impossible_par(CAT, Raison::Echoue(pourquoi.clone()), demon_non_lu(origine));
            manque(c, pourquoi, &mut constats, &mut non_verifies);
        }
        Releve::ListeIllisible(source) => {
            let raison = trf!(
                "liste des images de {source} illisible",
                "could not read the {source} image list"
            );
            let c = impossible_par(
                CAT,
                Raison::Echoue(raison.clone()),
                trf!("Non vérifié : {raison}.", "Not checked: {raison}."),
            );
            manque(c, raison, &mut constats, &mut non_verifies);
        }
        Releve::SansImage(portee) => {
            let source = portee.source;
            if portee.ecartees == 0 {
                constats.push(sans_objet(
                    CAT,
                    Absence::Inactif,
                    trf!(
                        "Aucune image dans {source}. Seul ce moteur a été examiné.",
                        "No images in {source}. Only this engine was checked."
                    ),
                ));
                verifies = 1;
            } else {
                let raison = portee.omissions();
                let c = impossible_par(CAT, Raison::Echoue(raison.clone()), format!("{raison}."));
                manque(c, raison, &mut constats, &mut non_verifies);
            }
        }
        Releve::SansTrivy { portee, images } => {
            let source = portee.source;
            let pourquoi = trf!(
                "{source} — {} : trivy (libre, licence Apache 2.0) n'est pas installé ; « vanguard conteneurs » propose de l'installer",
                "{source} — {}: trivy (open source, Apache 2.0 license) is not installed; “vanguard containers” offers to install it",
                non_analysees(*images)
            );
            let c = impossible_par(CAT, Raison::Absente("trivy".into()), format!("{pourquoi}."));
            manque(c, pourquoi, &mut constats, &mut non_verifies);
        }
        Releve::SansBase { portee, images } => {
            let source = portee.source;
            let pourquoi = trf!(
                "{source} — {} : la base des failles de trivy est absente ou illisible ; « vanguard conteneurs » la télécharge",
                "{source} — {}: trivy's flaw database is missing or unreadable; “vanguard containers” downloads it",
                non_analysees(*images)
            );
            let c = impossible_par(CAT, Raison::Echoue(pourquoi.clone()), format!("{pourquoi}."));
            manque(c, pourquoi, &mut constats, &mut non_verifies);
        }
        Releve::TrivyAncien { portee, images } => {
            let source = portee.source;
            let pourquoi = trf!(
                "{source} — {} : trivy trop ancien, pas lancé (il enverrait un identifiant de cet ordinateur)",
                "{source} — {}: trivy too old, not run (it would send an identifier of this computer)",
                non_analysees(*images)
            );
            let c = impossible_par(
                CAT,
                Raison::Echoue(pourquoi.clone()),
                format!("{pourquoi}. {}", trivy_ancien()),
            );
            manque(c, pourquoi, &mut constats, &mut non_verifies);
        }
        Releve::TrivyPasLance { portee, images } => {
            let source = portee.source;
            let pourquoi = trf!(
                "{source} — {} : trivy n'a pas pu être lancé",
                "{source} — {}: trivy could not be run",
                non_analysees(*images)
            );
            let c = impossible_par(
                CAT,
                Raison::Echoue(pourquoi.clone()),
                format!("{pourquoi}. {}", trivy_pas_lance()),
            );
            manque(c, pourquoi, &mut constats, &mut non_verifies);
        }
        Releve::SansDossierNeutre { portee, images } => {
            let source = portee.source;
            let pourquoi = trf!(
                "{source} — {} : le dossier de travail de trivy n'a pas pu être créé",
                "{source} — {}: trivy's working folder could not be created",
                non_analysees(*images)
            );
            let c = impossible_par(CAT, Raison::Echoue(pourquoi.clone()), format!("{pourquoi}."));
            manque(c, pourquoi, &mut constats, &mut non_verifies);
        }
        Releve::Analyse {
            portee,
            images,
            base,
            analysees,
        } => {
            let age = maintenant.signed_duration_since(*base);
            if age < chrono::Duration::zero() {
                non_verifies.push(
                    tr!(
                        "la date de la base de trivy est dans le futur",
                        "trivy's database is dated in the future"
                    )
                    .to_string(),
                );
            } else if age > chrono::Duration::days(BASE_JOURS_MAX) {
                non_verifies.push(trf!(
                    "la base de trivy date de plus de {BASE_JOURS_MAX} jours, les failles récentes peuvent manquer",
                    "trivy's database is over {BASE_JOURS_MAX} days old, recent flaws may be missing"
                ));
            }
            for (nom, rapport) in analysees {
                let objet = Objet::de("image", nom);
                let nom = format!("{} — {nom}", portee.source);
                let Some(rapport) = rapport else {
                    let pourquoi = trf!(
                        "{nom} : pas pu être analysée, rien n'est conclu pour elle",
                        "{nom}: could not be scanned, nothing is concluded for it"
                    );
                    let c = impossible_par(CAT, Raison::Echoue(pourquoi.clone()), format!("{pourquoi}."));
                    manque(c.avec_objet(objet), pourquoi, &mut constats, &mut non_verifies);
                    continue;
                };
                if rapport.partiel {
                    non_verifies.push(trf!("rapport incomplet pour {nom}", "incomplete report for {nom}"));
                } else {
                    verifies = verifies.saturating_add(1);
                }
                constats.push(image(&nom, &rapport.failles).avec_objet(objet));
            }
            let restantes = images.saturating_sub(analysees.len());
            if restantes > 0 {
                non_verifies.push(trf!(
                    "{} — {}. Au plus {} images et {} minutes après l'inventaire et la lecture de la base",
                    "{} — {}. At most {} images and {} minutes after listing images and checking the database",
                    portee.source,
                    non_analysees(restantes),
                    super::IMAGES_MAX,
                    super::BUDGET_S / 60
                ));
            }
        }
    }
    if let Releve::Analyse { portee, .. }
    | Releve::SansBase { portee, .. }
    | Releve::TrivyAncien { portee, .. }
    | Releve::TrivyPasLance { portee, .. }
    | Releve::SansDossierNeutre { portee, .. }
    | Releve::SansTrivy { portee, .. } = r
        && portee.ecartees > 0
    {
        non_verifies.push(portee.omissions());
    }
    (constats, Couverture { verifies, non_verifies })
}

/// Le constat d'une image analysée : élevé s'il y a une faille critique, moyen si elles sont graves seulement.
fn image(nom: &str, failles: &[Faille]) -> Constat {
    if failles.is_empty() {
        return ok(
            CAT,
            trf!("{nom} : aucune faille grave connue.", "{nom}: no known serious flaw."),
        );
    }
    let critiques: Vec<&Faille> = failles.iter().filter(|f| f.critique).collect();
    let corrigees = failles.iter().filter(|f| f.corrigee).count();
    let mut message = trf!(
        "{nom} : {} critique(s), {} grave(s) ; {corrigees} corrigée(s) par une version plus récente : récupérez sa dernière version, puis recréez les conteneurs qui s'en servent.",
        "{nom}: {} critical, {} serious; {corrigees} fixed by a newer version: fetch its latest version, then recreate the containers that use it.",
        critiques.len(),
        failles.len().saturating_sub(critiques.len())
    );
    if !critiques.is_empty() {
        let ids: Vec<String> = critiques
            .iter()
            .take(IDS_MAX)
            .map(|f| format!("{} ({})", f.id, f.paquet))
            .collect();
        message.push_str(&trf!(" Critiques : {}", " Critical: {}", ids.join(", ")));
        let reste = critiques.len().saturating_sub(IDS_MAX);
        if reste > 0 {
            message.push_str(&trf!(", et {reste} autre(s)", ", and {reste} more"));
        }
        message.push('.');
    }
    let niveau = if critiques.is_empty() {
        Niveau::Moyen
    } else {
        Niveau::Eleve
    };
    alerte(CAT, niveau, message)
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    const DOCKER: Portee = Portee {
        source: "docker",
        ecartees: 0,
    };

    fn rapport(failles: Vec<Faille>) -> Rapport {
        Rapport {
            failles,
            partiel: false,
        }
    }

    fn maintenant() -> DateTime<Utc> {
        date_de_la_base(r#"{"VulnerabilityDB":{"UpdatedAt":"2030-01-10T06:00:00.123456789Z"}}"#).unwrap()
    }

    fn faille(n: usize, critique: bool) -> Faille {
        Faille {
            id: format!("CVE-2030-{n:04}"),
            paquet: "paquet-essai".into(),
            critique,
            corrigee: n.is_multiple_of(2),
        }
    }

    fn ecrit(r: &Releve) -> Resultat {
        resultat(r, (maintenant(), std::time::Instant::now()))
    }

    fn verdict(r: &Releve) -> &'static str {
        ecrit(r).verdict()
    }

    #[test]
    fn base_de_trivy() {
        assert_eq!(maintenant().timestamp(), 1_894_255_200);
        assert_eq!(date_de_la_base(r#"{"Version":"0.0.1"}"#), None);
        assert_eq!(date_de_la_base("pas du json"), None);
    }

    /// Ce qui n'a pas été analysé n'est jamais sain ; aucune image : sain.
    #[test]
    fn etapes_non_verifiees() {
        for r in [
            Releve::SansMoteur,
            Releve::DemonDesigne("DOCKER_HOST"),
            Releve::ListeIllisible("docker"),
            Releve::SansTrivy {
                portee: DOCKER,
                images: 3,
            },
            Releve::SansBase {
                portee: DOCKER,
                images: 1,
            },
            Releve::TrivyAncien {
                portee: DOCKER,
                images: 2,
            },
            Releve::TrivyPasLance {
                portee: DOCKER,
                images: 2,
            },
            Releve::SansDossierNeutre {
                portee: DOCKER,
                images: 1,
            },
        ] {
            assert_eq!(verdict(&r), "non-verifie", "{r:?}");
        }
        assert_eq!(verdict(&Releve::SansImage(DOCKER)), "sain");
        let c = ecrit(&Releve::SansTrivy {
            portee: DOCKER,
            images: 2,
        })
        .constats;
        assert_eq!(c[0].raison.as_deref(), Some("absente"));
        // Le démon désigné : nommé, jamais vérifié.
        let r = ecrit(&Releve::DemonDesigne("~/.docker/config.json"));
        assert!(r.couverture.verifies == 0 && r.couverture.non_verifies.len() == 1);
        assert!(r.constats.len() == 1 && r.constats[0].message.contains("~/.docker/config.json"));
    }

    /// Une image critique, une grave, une saine, une en échec, et deux au-delà des bornes.
    #[test]
    fn images_jugees() {
        let critiques: Vec<Faille> = (0..8).map(|n| faille(n, true)).chain([faille(9, false)]).collect();
        let r = Releve::Analyse {
            portee: DOCKER,
            images: 6,
            base: maintenant(),
            analysees: vec![
                ("a:1".into(), Some(rapport(critiques))),
                ("b:1".into(), Some(rapport(vec![faille(1, false)]))),
                ("c:1".into(), Some(Rapport::default())),
                ("d:1".into(), None),
            ],
        };
        let Resultat {
            constats: c,
            couverture,
            ..
        } = ecrit(&r);
        assert_eq!(couverture.verifies, 3);
        assert_eq!(couverture.non_verifies.len(), 2);
        assert_eq!(c[0].niveau, Some(Niveau::Eleve));
        assert!(c[0].message.contains("CVE-2030-0004") && !c[0].message.contains("CVE-2030-0005"));
        assert!(c[0].message.contains(", et 3") || c[0].message.contains(", and 3"));
        assert_eq!(c[1].niveau, Some(Niveau::Moyen));
        assert_eq!(c[2].niveau, None);
        assert_eq!(c[3].raison.as_deref(), Some("echoue"));
        assert_eq!(verdict(&r), "probleme");
    }

    #[test]
    fn base_hors_delai_exact() {
        let analyser = |base| {
            verdict(&Releve::Analyse {
                portee: DOCKER,
                images: 1,
                base,
                analysees: vec![("a:1".into(), Some(Rapport::default()))],
            })
        };
        let limite = maintenant() - chrono::Duration::days(BASE_JOURS_MAX);
        assert_eq!(analyser(limite), "sain");
        assert_eq!(analyser(limite - chrono::Duration::seconds(1)), "non-verifie");
    }

    #[test]
    fn base_dans_le_futur() {
        assert_eq!(
            verdict(&Releve::Analyse {
                portee: DOCKER,
                images: 1,
                base: maintenant() + chrono::Duration::seconds(1),
                analysees: vec![("a:1".into(), Some(Rapport::default()))],
            }),
            "non-verifie"
        );
    }

    #[test]
    fn couverture_de_la_liste_et_du_rapport() {
        let (noms, ecartees) = super::super::images("<none>:<none>\n<none>:<none>\n--inutilisable:1");
        assert_eq!((noms, ecartees), (Vec::new(), 3));
        let ecartees = Portee {
            source: "podman",
            ecartees,
        };
        for releve in [
            Releve::TrivyAncien {
                portee: ecartees,
                images: 1,
            },
            Releve::TrivyPasLance {
                portee: ecartees,
                images: 1,
            },
            Releve::SansDossierNeutre {
                portee: ecartees,
                images: 1,
            },
        ] {
            let r = ecrit(&releve);
            assert_eq!(r.verdict(), "non-verifie");
            assert_eq!(r.couverture.verifies, 0);
            assert_eq!(r.couverture.non_verifies.len(), 2);
            assert!(r.couverture.non_verifies[0].contains("podman"));
            assert_eq!(r.couverture.non_verifies[1], ecartees.omissions());
        }
        let r = ecrit(&Releve::SansImage(ecartees));
        assert_eq!(r.verdict(), "non-verifie");
        assert_eq!(r.couverture.verifies, 0);
        assert!(r.couverture.non_verifies[0].contains("podman") && r.couverture.non_verifies[0].contains('3'));

        let lire = |portee, texte| {
            ecrit(&Releve::Analyse {
                portee,
                images: 1,
                base: maintenant(),
                analysees: vec![("a:1".into(), super::super::lire_rapport(texte))],
            })
        };
        let r = lire(ecartees, r#"{"Results":[{"Target":"a"}]}"#);
        assert_eq!(r.verdict(), "non-verifie");
        assert_eq!(r.couverture.verifies, 1);
        assert!(r.couverture.non_verifies[0].contains("podman"));
        let r = lire(DOCKER, r#"{"Results":[{"Target":"a","Vulnerabilities":false}]}"#);
        assert_eq!(r.verdict(), "non-verifie");
        assert_eq!(r.couverture.verifies, 0);
        // Un résultat illisible ne fait pas oublier les alertes lisibles.
        let r = lire(
            DOCKER,
            r#"{"Results":[null,{"Target":"a","Vulnerabilities":[
            {"VulnerabilityID":"CVE-2030-0001","PkgName":"paquet","Severity":"CRITICAL"}]}]}"#,
        );
        assert_eq!(r.verdict(), "probleme");
        assert_eq!(r.couverture.verifies, 0);
        assert_eq!(r.couverture.non_verifies.len(), 1);
        assert_eq!(r.constats[0].niveau, Some(Niveau::Eleve));
    }

    /// Une base de plus d'une semaine : ce qui est sain y est dit non vérifié.
    #[test]
    fn base_trop_vieille() {
        let base = maintenant() - chrono::Duration::days(BASE_JOURS_MAX + 1);
        let r = Releve::Analyse {
            portee: DOCKER,
            images: 1,
            base,
            analysees: vec![("a:1".into(), Some(Rapport::default()))],
        };
        assert_eq!(verdict(&r), "non-verifie");
        let r = Releve::Analyse {
            portee: DOCKER,
            images: 1,
            base: maintenant(),
            analysees: vec![("a:1".into(), Some(Rapport::default()))],
        };
        assert_eq!(verdict(&r), "sain");
    }
}
