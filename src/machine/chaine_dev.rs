//! La chaîne de développement : les paquets des projets de la personne (`protection::osv::projets`), jugés contre
//! les fiches d'OSV gardées sur cet ordinateur (`protection::osv`). Un paquet malveillant connu (fiche `MAL-`, par
//! son nom) est critique et nommé avec le fichier qui le tire. Rien ne part d'ici : les copies ont été rafraîchies au
//! bilan (`osv::rafraichir`, appelé ici, une fois pour toutes les règles), jamais avec un nom ni une version d'ici.
//!
//! Ce qui n'a pas pu être lu (une copie absente, refusée ou vieille, un fichier illisible, une borne atteinte) est
//! dit en réserve : jamais « aucun paquet malveillant » sans elle.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::collections::BTreeMap;
use std::path::Path;

use super::{Constat, alerte, impossible, ok};
use crate::protection::osv::projets::{self, Coupure, NonLu, Recherche};
use crate::protection::osv::verrous::{Ecosysteme, Paquet, nom_normalise};
use crate::protection::osv::{self, Avis, Source, Verdict};
use crate::risk::Niveau;
use crate::ui::{affichable, couper, tr, trf};

const CAT: &str = "Chaîne de développement";
/// Au-delà, les paquets touchés suivants sont comptés dans une seule alerte.
const ALERTES_MAX: usize = 40;
/// Fichiers ou chemins nommés au plus dans une phrase.
const NOMMES_MAX: usize = 5;
/// Longueur affichée d'une phrase de réserve.
const PHRASE_MAX: usize = 1_200;

/// COM-CHN-001 : les paquets malveillants connus dans les projets.
pub(super) fn paquets_malveillants() -> Vec<Constat> {
    let rafraichi = osv::rafraichir();
    let maison = crate::socle::maison();
    let variable = std::env::var_os(projets::VARIABLE);
    let Some((dossiers, relatifs)) = projets::dossiers(&maison, variable.as_deref()) else {
        return vec![impossible(
            CAT,
            &trf!(
                "dossier personnel inconnu ; nommez les dossiers de projets dans {}",
                "home folder unknown; name the project folders in {}",
                projets::VARIABLE
            ),
        )];
    };
    let registre = projets::registre_cargo(&maison, std::env::var_os("CARGO_HOME").as_deref());
    let r = projets::chercher(&dossiers, &relatifs, registre.as_deref());
    juger(&r, &mut |eco| osv::source(eco, rafraichi.npm))
}

fn chemin(p: &Path) -> String {
    affichable(&p.display().to_string())
}

/// Les `NOMMES_MAX` premiers, puis « et N autres ».
fn liste(noms: &[String]) -> String {
    let mut t = noms.iter().take(NOMMES_MAX).cloned().collect::<Vec<_>>().join(", ");
    if let Some(reste) = noms.len().checked_sub(NOMMES_MAX).filter(|r| *r > 0) {
        t.push_str(&trf!(" et {reste} autres", " and {reste} more"));
    }
    t
}

fn version(p: &Paquet) -> String {
    p.version.as_deref().map_or_else(
        || tr!("version non fixée", "version not pinned").to_string(),
        affichable,
    )
}

fn non_lu(n: &NonLu) -> String {
    match n {
        NonLu::Lien => tr!("lien symbolique, non suivi", "symbolic link, not followed").to_string(),
        NonLu::TropGros(max) => trf!(
            "plus de {}, non lu",
            "over {}, not read",
            crate::socle::taille_lisible(*max)
        ),
        NonLu::Illisible => tr!("forme non reconnue", "unrecognised format").to_string(),
        NonLu::Systeme(e) if e.is_empty() => tr!("illisible", "unreadable").to_string(),
        NonLu::Systeme(e) => affichable(e),
        NonLu::Relatif => tr!("pas un chemin complet", "not a full path").to_string(),
    }
}

/// Ce que la recherche n'a pas pu lire, en phrases de réserve.
fn reserves_de_la_recherche(r: &Recherche) -> Vec<String> {
    let mut v = Vec::new();
    if !r.non_lus.is_empty() {
        let noms: Vec<String> = r
            .non_lus
            .iter()
            .map(|(p, n)| format!("{} ({})", chemin(p), non_lu(n)))
            .collect();
        v.push(trf!(
            "{} non lus : {}",
            "{} not read: {}",
            r.non_lus.len(),
            liste(&noms)
        ));
    }
    if r.trop_profonds > 0 {
        v.push(trf!(
            "{} dossiers à plus de {} niveaux non parcourus",
            "{} folders deeper than {} levels not searched",
            r.trop_profonds,
            projets::PROFONDEUR_MAX
        ));
    }
    if r.liens > 0 {
        v.push(trf!(
            "{} liens symboliques non suivis",
            "{} symbolic links not followed",
            r.liens
        ));
    }
    if let Some(c) = r.coupee {
        v.push(match c {
            Coupure::Entrees => trf!(
                "recherche arrêtée après {} entrées",
                "search stopped after {} entries",
                projets::ENTREES_MAX
            ),
            Coupure::Fichiers => trf!(
                "recherche arrêtée après {} fichiers",
                "search stopped after {} files",
                projets::FICHIERS_MAX
            ),
            Coupure::Duree => tr!("recherche arrêtée, trop longue", "search stopped, too long").to_string(),
        });
    }
    let ecartes: usize = r.fichiers.iter().map(|(_, l)| l.ecartes).sum();
    if ecartes > 0 {
        v.push(trf!(
            "{ecartes} paquets d'une forme refusée",
            "{ecartes} packages in a refused form"
        ));
    }
    v
}

/// Un paquet touché, et ce qui le dit.
struct Touche<'a> {
    paquet: &'a Paquet,
    avis: &'a Avis,
    verdict: Verdict,
    fichiers: &'a [&'a Path],
}

fn alerte_de(t: &Touche<'_>) -> Constat {
    let eco = t.paquet.ecosysteme.nom_osv();
    let nom = affichable(&t.paquet.nom);
    let version = version(t.paquet);
    let id = affichable(&t.avis.id);
    let resume = if t.avis.resume.is_empty() {
        String::new()
    } else {
        format!(" : {}", couper(&affichable(&t.avis.resume), 160))
    };
    let fichiers = liste(&t.fichiers.iter().map(|f| chemin(f)).collect::<Vec<_>>());
    match t.verdict {
        Verdict::Touche => alerte(
            CAT,
            Niveau::Critique,
            trf!(
                "Paquet malveillant connu : {eco} « {nom} » {version} ({id}{resume}), dans {fichiers}. Retirez-le \
                 du projet sans le lancer, puis changez les mots de passe et les clés que cet ordinateur a pu exposer.",
                "Known malicious package: {eco} \"{nom}\" {version} ({id}{resume}), in {fichiers}. Remove it from the \
                 project without running it, then change the passwords and keys this computer may have exposed."
            ),
        ),
        Verdict::AVerifier => alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "Paquet au nom d'un paquet malveillant connu : {eco} « {nom} » {version} ({id}{resume}), dans \
                 {fichiers}. Sa version n'a pas pu être comparée à la fiche : à vérifier avant de lancer le projet.",
                "Package named like a known malicious package: {eco} \"{nom}\" {version} ({id}{resume}), in \
                 {fichiers}. Its version could not be compared with the record: check it before running the project."
            ),
        ),
    }
}

/// Le jugement d'une recherche, les fiches de chaque écosystème données par `source` (demandée seulement pour un
/// écosystème dont un paquet a été trouvé).
pub(crate) fn juger(r: &Recherche, source: &mut dyn FnMut(Ecosysteme) -> Source) -> Vec<Constat> {
    let mut par_eco: BTreeMap<Ecosysteme, BTreeMap<&Paquet, Vec<&Path>>> = BTreeMap::new();
    for (f, lu) in &r.fichiers {
        for p in &lu.paquets {
            par_eco
                .entry(p.ecosysteme)
                .or_default()
                .entry(p)
                .or_default()
                .push(f.as_path());
        }
    }
    let mut reserves = Vec::new();
    let mut notes = Vec::new();
    let mut juges = 0usize;
    let mut constats = Vec::new();
    let mut de_plus = 0usize;
    for (eco, paquets) in &par_eco {
        let nom_eco = eco.nom_osv();
        let base = match source(*eco) {
            Source::Manque(raison) => {
                reserves.push(trf!(
                    "{nom_eco} : {} paquets non jugés ({raison})",
                    "{nom_eco}: {} packages not judged ({raison})",
                    paquets.len()
                ));
                continue;
            }
            Source::Lue(b) => b,
        };
        juges = juges.saturating_add(paquets.len());
        if base.age > osv::AGE_MAX {
            let jours = base.age.as_secs().checked_div(86_400).unwrap_or(0);
            reserves.push(trf!(
                "copie de {nom_eco} vieille de {jours} jours",
                "{nom_eco} copy {jours} days old"
            ));
        }
        if base.ecartees > 0 {
            reserves.push(trf!(
                "{nom_eco} : {} fiches illisibles",
                "{nom_eco}: {} unreadable records",
                base.ecartees
            ));
        }
        if base.restantes > 0 {
            reserves.push(trf!(
                "{nom_eco} : {} fiches nouvelles pas encore lues (au prochain bilan)",
                "{nom_eco}: {} new records not read yet (next scan)",
                base.restantes
            ));
        }
        if let Some(depuis) = base.depuis.and_then(|d| chrono::DateTime::from_timestamp(d, 0)) {
            notes.push(trf!(
                "les paquets malveillants de {nom_eco} sont ceux signalés depuis le {}",
                "{nom_eco} malicious packages are those reported since {}",
                depuis.format("%Y-%m-%d")
            ));
        }
        for (paquet, fichiers) in paquets {
            let Some(avis) = base.mal.get(&nom_normalise(*eco, &paquet.nom)) else {
                continue;
            };
            // Le verdict le plus grave des fiches de ce nom.
            let pire = avis
                .iter()
                .map(|a| (osv::verdict(paquet, &a.touche), a))
                .min_by_key(|(v, _)| *v != Verdict::Touche);
            let Some((verdict, avis)) = pire else { continue };
            if constats.len() >= ALERTES_MAX {
                de_plus = de_plus.saturating_add(1);
                continue;
            }
            constats.push(alerte_de(&Touche {
                paquet,
                avis,
                verdict,
                fichiers,
            }));
        }
    }
    if de_plus > 0 {
        constats.push(alerte(
            CAT,
            Niveau::Critique,
            trf!(
                "Et {de_plus} autres paquets au nom d'un paquet malveillant connu.",
                "And {de_plus} more packages named like a known malicious package."
            ),
        ));
    }
    reserves.extend(reserves_de_la_recherche(r));
    let fichiers = r.fichiers.len();
    let dossiers = liste(&r.dossiers.iter().map(|d| chemin(d)).collect::<Vec<_>>());
    let dossiers = if dossiers.is_empty() {
        tr!(
            "aucun des dossiers de projets n'existe",
            "none of the project folders exists"
        )
        .to_string()
    } else {
        dossiers
    };
    let notes = if notes.is_empty() {
        String::new()
    } else {
        format!(" ; {}", notes.join(" ; "))
    };
    if !reserves.is_empty() {
        constats.push(impossible(
            CAT,
            &couper(
                &trf!(
                    "{juges} paquets jugés dans {fichiers} fichiers ({dossiers}){notes} ; non vérifié : {}",
                    "{juges} packages judged in {fichiers} files ({dossiers}){notes}; not checked: {}",
                    reserves.join(" ; ")
                ),
                PHRASE_MAX,
            ),
        ));
    } else if constats.is_empty() {
        constats.push(ok(
            CAT,
            if fichiers == 0 {
                trf!(
                    "Aucun fichier de verrouillage (Cargo.lock, package-lock.json, requirements*.txt) dans : \
                     {dossiers}.",
                    "No lock file (Cargo.lock, package-lock.json, requirements*.txt) in: {dossiers}."
                )
            } else {
                trf!(
                    "Aucun paquet malveillant connu parmi {juges} paquets de {fichiers} fichiers ({dossiers}){notes}.",
                    "No known malicious package among {juges} packages in {fichiers} files ({dossiers}){notes}."
                )
            },
        ));
    }
    constats
}

/// COM-CHN-001 au corpus de détection : `fiche|écosystème|identifiant|nom` (une fiche `MAL-`, toutes versions) et
/// `paquet|écosystème|nom|version|fichier` (un paquet lu dans un fichier de verrouillage).
#[cfg(test)]
pub(super) fn corpus(e: &crate::modele::corpus::Entree) -> Vec<Constat> {
    use crate::protection::osv::fiche::{Evenement, Genre, Plage, Touche as ToucheOsv};
    use crate::protection::osv::verrous::Lu;
    let eco = |nom: &str| match nom {
        "crates.io" => Ecosysteme::Crates,
        "npm" => Ecosysteme::Npm,
        _ => Ecosysteme::PyPI,
    };
    let mut bases: BTreeMap<Ecosysteme, osv::Base> = BTreeMap::new();
    for c in e.de("fiche") {
        let ecosysteme = eco(c[0]);
        bases
            .entry(ecosysteme)
            .or_default()
            .mal
            .entry(nom_normalise(ecosysteme, c[2]))
            .or_default()
            .push(Avis {
                id: c[1].into(),
                resume: String::new(),
                touche: ToucheOsv {
                    ecosysteme: c[0].into(),
                    nom: c[2].into(),
                    plages: vec![Plage {
                        genre: Genre::Ecosysteme,
                        evenements: vec![Evenement::Introduite("0".into())],
                    }],
                    versions: Vec::new(),
                },
            });
    }
    let mut r = Recherche {
        dossiers: vec!["/corpus/Projects".into()],
        ..Recherche::default()
    };
    for c in e.de("paquet") {
        r.fichiers.push((
            c[3].into(),
            Lu {
                paquets: vec![Paquet {
                    ecosysteme: eco(c[0]),
                    nom: c[1].into(),
                    version: Some(c[2].into()),
                }],
                ecartes: 0,
            },
        ));
    }
    juger(&r, &mut |eco| Source::Lue(bases.remove(&eco).unwrap_or_default()))
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "essais")]
mod tests;
