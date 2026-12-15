//! La chaîne de développement : les paquets des projets de la personne (`protection::osv::projets`), jugés contre
//! les fiches d'OSV gardées sur cet ordinateur (`protection::osv`). Un paquet malveillant connu (fiche `MAL-`, par
//! son nom) est critique et nommé avec le fichier qui le tire ; une bibliothèque Rust d'un `Cargo.lock` touchée par
//! une faille connue (RustSec, GHSA), comparée en SemVer à la plage de la fiche, est au moins moyenne (critique au
//! catalogue KEV, nommée par l'EPSS). Les extensions des éditeurs de code (VS Code, VSCodium, Cursor), lues dans leur
//! manifeste, sont jugées de même contre les fiches `MAL-` de VS Code. Rien ne part d'ici : les copies ont été
//! rafraîchies au bilan (`osv::rafraichir`, appelé ici, une fois pour toutes les règles), jamais avec un nom ni une
//! version d'ici.
//!
//! Ce qui n'a pas pu être lu (une copie absente, refusée ou vieille, un fichier illisible, une borne atteinte) est
//! dit en réserve : jamais « aucun paquet malveillant » sans elle.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use super::{Constat, ParBilan, alerte, impossible, ok};
use crate::protection::classement_epss::{self, Classement};
use crate::protection::osv::fiche::Informatif;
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
/// Longueur affichée d'un chemin nommé.
const CHEMIN_MAX: usize = 120;
/// Longueur affichée des dossiers en tête d'une phrase de réserve : cinq dossiers longs (de la variable, ou par défaut
/// absents) ne poussent pas une réserve courte au-delà de `PHRASE_MAX`.
const EN_TETE_MAX: usize = 300;

/// La recherche des projets de ce bilan, faite une fois pour les règles de la chaîne de développement ; `None` : le
/// dossier personnel est inconnu.
fn recherche() -> Option<Arc<Recherche>> {
    static DU_BILAN: ParBilan<Option<Arc<Recherche>>> = ParBilan::new();
    DU_BILAN.lire(|| {
        let maison = crate::socle::maison();
        let variable = std::env::var_os(projets::VARIABLE);
        let (dossiers, relatifs) = projets::dossiers(&maison, variable.as_deref())?;
        let cargo_home = std::env::var_os("CARGO_HOME");
        let registre = projets::registre_cargo(&maison, cargo_home.as_deref());
        let mut r = projets::chercher(&dossiers, &relatifs, registre.as_deref());
        r.nommes = variable.is_some_and(|v| !v.is_empty());
        r.cargo_home_manquant = projets::cargo_home_manquant(cargo_home.as_deref());
        Some(Arc::new(r))
    })
}

fn maison_inconnue() -> Vec<Constat> {
    vec![impossible(
        CAT,
        &trf!(
            "dossier personnel inconnu ; nommez les dossiers de projets dans {}",
            "home folder unknown; name the project folders in {}",
            projets::VARIABLE
        ),
    )]
}

/// COM-CHN-001 : les paquets malveillants connus dans les projets.
pub(super) fn paquets_malveillants() -> Vec<Constat> {
    let rafraichi = osv::rafraichir();
    let Some(r) = recherche() else {
        return maison_inconnue();
    };
    juger(&r, &mut |eco| osv::source(eco, &rafraichi))
}

/// COM-CHN-003 : les extensions malveillantes connues des éditeurs de code.
pub(super) fn extensions_des_editeurs() -> Vec<Constat> {
    let rafraichi = osv::rafraichir();
    let maison = crate::socle::maison();
    if crate::socle::maison_inconnue(&maison) {
        return vec![impossible(
            CAT,
            tr!(
                "dossier personnel inconnu : les extensions des éditeurs de code n'ont pas été cherchées",
                "home folder unknown: the code editor extensions were not searched"
            ),
        )];
    }
    let r = projets::extensions_des_editeurs(&maison);
    juger_selon(&r, Sujet::Editeurs, &mut |eco| osv::source(eco, &rafraichi))
}

/// L'objet de la réserve de COM-CHN-002 quand une partie des bibliothèques a été jugée (« reserve:partielle »), ou
/// aucune (« reserve:totale »). « reserve:partielle-critiques » : une partie jugée, mais le catalogue KEV, qui rend
/// une faille critique, n'a pas pu être lu ; une critique d'avant peut donc manquer sans avoir été corrigée.
/// « reserve:recherche » : aucune bibliothèque lue dans un `Cargo.lock`, et seulement une réserve de la recherche
/// (lien, dossier absent ou non lu, recherche coupée) : pas de note des projets, comme une réserve totale, mais rien
/// de ce qui a été lu n'avait de critique à juger.
const RESERVE_PARTIELLE: &str = "partielle";
const RESERVE_CRITIQUES: &str = "partielle-critiques";
const RESERVE_TOTALE: &str = "totale";
const RESERVE_RECHERCHE: &str = "recherche";

/// Ce constat est-il la réserve PARTIELLE de COM-CHN-002 (des bibliothèques jugées, le reste non vérifié) ? La note
/// des projets se calcule alors sur ce qui a été jugé, dite « partielle » ; toute autre vérification ratée de la
/// règle (réserve totale, plantage, délai) laisse les projets sans note.
pub(crate) fn reserve_partielle(c: &Constat) -> bool {
    !c.verifie
        && [RESERVE_PARTIELLE, RESERVE_CRITIQUES]
            .iter()
            .any(|r| c.objet.texte() == Some(&format!("reserve:{r}")))
}

/// COM-CHN-002 n'a pas pu juger les critiques cette fois : la règle n'a pas tourné (plantage, délai : constat
/// « Audit » à son nom), ou sa réserve est totale (copie de crates.io non lue, aucune version comparée), ou elle n'a
/// pas lu du tout le catalogue KEV, qui rend une faille critique. Une autre réserve n'en est pas une : celles de la
/// recherche (paquets distants, liens, recherche coupée, même sans aucune bibliothèque lue : `reserve:recherche`),
/// l'EPSS, des versions non comparées, une copie vieille ou pas rafraîchie, des fiches écartées, un catalogue KEV lu
/// sous réserve ; les critiques ont été jugées. La surveillance horaire ne garde les critiques d'avant que dans ce cas.
pub(crate) fn critiques_pas_jugees(c: &Constat) -> bool {
    c.regle == "COM-CHN-002"
        && !c.verifie
        && ![RESERVE_PARTIELLE, RESERVE_RECHERCHE]
            .iter()
            .any(|r| c.objet.texte() == Some(&format!("reserve:{r}")))
}

/// COM-CHN-002 : les bibliothèques Rust des projets touchées par une faille connue (RustSec, GHSA), jugées par leur
/// version ; le catalogue KEV et l'EPSS (listes entières, au bilan) ne font que monter ou ranger.
pub(super) fn failles_des_bibliotheques() -> Vec<Constat> {
    let rafraichi = osv::rafraichir();
    let Some(r) = recherche() else {
        return maison_inconnue();
    };
    juger_failles(&r, || osv::source(Ecosysteme::Crates, &rafraichi), &mut |cves| {
        (
            crate::protection::kev::catalogue_selon(None)
                .map(|c| (c.failles.into_iter().map(|e| e.cve).collect(), c.reserves))
                .map_err(String::from),
            crate::protection::classement_epss::classement(cves).map_err(String::from),
        )
    })
}

/// Un chemin affiché, raccourci par le milieu au-delà de `CHEMIN_MAX` caractères : cinq chemins de 255 caractères ne
/// poussent pas les autres réserves hors de la phrase (`PHRASE_MAX`).
fn chemin(p: &Path) -> String {
    let c = affichable(&p.display().to_string());
    let n = c.chars().count();
    if n <= CHEMIN_MAX {
        return c;
    }
    let moitie = CHEMIN_MAX.saturating_sub(1) / 2;
    let debut: String = c.chars().take(moitie).collect();
    let fin: String = c.chars().skip(n.saturating_sub(moitie)).collect();
    format!("{debut}…{fin}")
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
        NonLu::Special => tr!(
            "pas un simple fichier (lien, dossier ou fichier spécial), non lu",
            "not a plain file (link, folder or special file), not read"
        )
        .to_string(),
        NonLu::TropGros(max) => trf!(
            "plus de {}, non lu",
            "over {}, not read",
            crate::socle::taille_lisible(*max)
        ),
        NonLu::Illisible => trf!(
            "forme non reconnue, ou plus de {} paquets",
            "unrecognised format, or over {} packages",
            crate::protection::osv::verrous::PAQUETS_MAX
        ),
        // Le compte prend aussi ceux des textes : « objets ou tableaux » serait faux à la lettre.
        NonLu::TropDObjets => trf!(
            "plus de {} « {{ » ou « [ », textes compris, non lu",
            "over {} \"{{\" or \"[\", strings included, not read",
            crate::protection::fuites::milliers(
                u64::try_from(crate::protection::osv::verrous::OUVRANTS_MAX).unwrap_or(u64::MAX)
            )
        ),
        NonLu::Systeme(e) if e.is_empty() => tr!("illisible", "unreadable").to_string(),
        NonLu::Systeme(e) => affichable(e),
        NonLu::Relatif => tr!("pas un chemin complet", "not a full path").to_string(),
        // La cible coupée comme un chemin : une ligne de 64 Kio ne pousse pas les autres réserves hors de la phrase.
        NonLu::Renvoi(cible) => trf!(
            "renvoi « {} » non suivi : hors du projet, adresse, lien ou absent",
            "reference \"{}\" not followed: outside the project, address, link or missing",
            chemin(Path::new(cible))
        ),
    }
}

/// Ce que la recherche n'a pas pu lire, en phrases de réserve : seulement les fichiers de verrouillage que `garder`
/// retient (les `Cargo.lock` pour les failles) ; un dossier non lu (lien, droits, chemin relatif, registre de Cargo),
/// un dossier nommé par la personne et introuvable, les liens vers des dossiers et une recherche coupée, toujours : un
/// `Cargo.lock` a pu s'y trouver. Un `CARGO_HOME` introuvable, seulement si `garder` retient son registre.
fn reserves_de_la_recherche(r: &Recherche, garder: fn(&Path) -> bool) -> Vec<String> {
    // Les réserves courtes d'abord ; les listes de chemins, que contrôle un dépôt, en dernier.
    let mut v = Vec::new();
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
            Coupure::Paquets(borne) => trf!(
                "recherche arrêtée après {borne} paquets",
                "search stopped after {borne} packages"
            ),
            Coupure::Duree => tr!("recherche arrêtée, trop longue", "search stopped, too long").to_string(),
        });
    }
    if let Some((source, nombre)) = &r.partiel
        && garder(source)
    {
        v.push(trf!(
            "limite atteinte dans {} (paquets non vérifiés : {nombre})",
            "limit reached in {} (packages not checked: {nombre})",
            chemin(source)
        ));
    }
    // Un dossier que la personne a nommé et que Vanguard ne trouve pas : ses projets ne sont pas jugés. Le compte ici,
    // la liste des chemins à la fin, avec les autres listes.
    if r.nommes && !r.absents.is_empty() {
        v.push(trf!(
            "{} nomme des dossiers absents ou qui n'en sont pas : {}",
            "{} names folders that are missing or are not folders: {}",
            projets::VARIABLE,
            r.absents.len()
        ));
    }
    // Une variable posée qui ne donne aucun dossier (« : », un reste de « $A:$B ») : rien n'a été cherché.
    // Les chemins relatifs de la variable sont rangés en non lus (`NonLu::Relatif`) : seuls eux font taire cette
    // réserve, pas ce que le registre de Cargo n'a pas pu lire.
    if r.nommes
        && r.dossiers.is_empty()
        && r.absents.is_empty()
        && !r.non_lus.iter().any(|(_, n)| matches!(n, NonLu::Relatif))
    {
        v.push(trf!(
            "{} posée sans dossier : aucun dossier de projets n'est cherché",
            "{} set without a folder: no project folder is searched",
            projets::VARIABLE
        ));
    }
    // Le registre de Cargo ne compte que si `garder` le retient (pas pour les failles, jugées sur les `Cargo.lock`).
    if let Some(c) = &r.cargo_home_manquant
        && garder(&c.join("registry"))
    {
        v.push(trf!(
            "CARGO_HOME ({}) relatif, absent ou pas un dossier : son registre n'est pas lu",
            "CARGO_HOME ({}) relative, missing or not a folder: its registry is not read",
            chemin(c)
        ));
    }
    let somme = |f: fn(&crate::protection::osv::verrous::Lu) -> usize| -> usize {
        r.fichiers.iter().filter(|(p, _)| garder(p)).map(|(_, l)| f(l)).sum()
    };
    let ecartes = somme(|l| l.ecartes);
    if ecartes > 0 {
        v.push(trf!(
            "{ecartes} paquets d'une forme refusée",
            "{ecartes} packages in a refused form"
        ));
    }
    // Une ligne d'options que pip lit autrement que nous, ou une ligne à variable (`${…}`, que pip développe) : c'est
    // un fichier, une source ou un paquet qui peut s'y cacher.
    let options = somme(|l| l.options_ecartees);
    if options > 0 {
        v.push(trf!(
            "pip : lignes d'options ou à variable (${{…}}) non lues comme pip (un renvoi, une source ou un paquet \
             peut s'y cacher) : {options}",
            "pip: option lines or lines with a variable (${{…}}) not read as pip reads them (a reference, a source \
             or a package may hide there): {options}"
        ));
    }
    // Un fichier lu en UTF-8 ici, qu'un pip ancien décode selon la langue du poste : ses lignes peuvent y être autres.
    let codage = somme(|l| usize::from(l.codage_non_declare));
    if codage > 0 {
        v.push(trf!(
            "pip : {codage} fichier(s) au codage non déclaré : un pip ancien les lit selon la langue du poste (ajouter \
             « # -*- coding: utf-8 -*- » en tête)",
            "pip: {codage} file(s) with an undeclared encoding: an older pip reads them according to the computer's \
             language (add \"# -*- coding: utf-8 -*-\" at the top)"
        ));
    }
    let distants = somme(|l| l.distants);
    if distants > 0 {
        v.push(trf!(
            "{distants} paquets d'une source distante (dépôt Git, adresse, registre privé) non jugés",
            "{distants} packages from a remote source (Git repository, address, private registry) not judged"
        ));
    }
    let discordants = somme(|l| l.discordants);
    if discordants > 0 {
        v.push(trf!(
            "npm : {discordants} paquets dont l'archive ne porte pas le nom ou la version de leur entrée, ou sans la \
             forme d'une archive (verrou retouché ?), jugés sous les noms lisibles",
            "npm: {discordants} packages whose archive does not carry the name or version of their entry, or without \
             the form of an archive (tampered lock file?), judged under the readable names"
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
    // Le compte des liens parmi les réserves courtes ; leurs noms, comme ceux des non lus, à la fin.
    if r.liens > 0 {
        v.push(trf!(
            "{} liens symboliques non suivis",
            "{} symbolic links not followed",
            r.liens
        ));
    }
    let noms: Vec<String> = r
        .non_lus
        .iter()
        .filter(|(p, _)| garder(p) || !projets::est_verrou(p))
        .map(|(p, n)| format!("{} ({})", chemin(p), non_lu(n)))
        .collect();
    if !noms.is_empty() {
        v.push(trf!("{} non lus : {}", "{} not read: {}", noms.len(), liste(&noms)));
    }
    if r.liens > 0 {
        let mut noms = liste(&r.liens_nommes.iter().map(|p| chemin(p)).collect::<Vec<_>>());
        if let Some(plus) = r.liens.checked_sub(r.liens_nommes.len()).filter(|n| *n > 0) {
            noms.push_str(&trf!(" et {plus} autres", " and {plus} more"));
        }
        v.push(trf!("liens non suivis : {noms}", "links not followed: {noms}"));
    }
    if r.nommes && !r.absents.is_empty() {
        v.push(trf!(
            "dossiers nommés introuvables : {}",
            "named folders not found: {}",
            liste(&r.absents.iter().map(|d| chemin(d)).collect::<Vec<_>>())
        ));
    }
    v
}

/// Ce que la recherche a vu sans le juger, sans que cela cache un paquet du registre : des notes, jamais des réserves
/// (index privés du registre de Cargo, paquets locaux, autre hôte ou autre index, liens internes). Les sources
/// distantes, elles, sont des réserves (`reserves_de_la_recherche`).
fn notes_de_la_recherche(r: &Recherche, garder: fn(&Path) -> bool) -> Vec<String> {
    let mut v = Vec::new();
    if r.autres_registres > 0 {
        v.push(trf!(
            "{} index de registres privés de Cargo non jugés",
            "{} private Cargo registry indexes not judged",
            r.autres_registres
        ));
    }
    let somme = |f: fn(&crate::protection::osv::verrous::Lu) -> usize| -> usize {
        r.fichiers.iter().filter(|(p, _)| garder(p)).map(|(_, l)| f(l)).sum()
    };
    let hors_registre = somme(|l| l.hors_registre);
    if hors_registre > 0 {
        v.push(trf!(
            "{hors_registre} paquets locaux hors registre (chemin, lien) non jugés",
            "{hors_registre} local packages outside the registry (path, link) not judged"
        ));
    }
    let miroirs = somme(|l| l.miroirs);
    if miroirs > 0 {
        v.push(trf!(
            "npm : {miroirs} paquets tirés d'un autre hôte que le registre, jugés par leur nom",
            "npm: {miroirs} packages fetched from another host than the registry, judged by their name"
        ));
    }
    if r.fichiers.iter().any(|(p, l)| garder(p) && l.autre_index) {
        v.push(
            tr!(
                "pip : un autre index nommé (--index-url, --pypi-url, --extra-index-url, --find-links), paquets jugés \
                 comme ceux de PyPI",
                "pip: another index named (--index-url, --pypi-url, --extra-index-url, --find-links), packages judged \
                 as PyPI ones"
            )
            .to_string(),
        );
    }
    if r.liens_internes > 0 {
        let mut noms = liste(&r.liens_internes_nommes.iter().map(|p| chemin(p)).collect::<Vec<_>>());
        if let Some(plus) = r
            .liens_internes
            .checked_sub(r.liens_internes_nommes.len())
            .filter(|n| *n > 0)
        {
            noms.push_str(&trf!(" et {plus} autres", " and {plus} more"));
        }
        v.push(trf!(
            "{} liens vers un dossier déjà parcouru, cible jugée : {noms}",
            "{} links to an already searched folder, target judged: {noms}",
            r.liens_internes
        ));
    }
    v
}

/// Les dossiers de projets parcourus, nommés (la liste est réglable : la sortie dit où Vanguard a cherché), et les
/// dossiers par défaut absents, même quand d'autres existent. Ceux que la variable nomme et qui manquent sont dans
/// la réserve (`reserves_de_la_recherche`), pas répétés ici.
fn dossiers_lus(r: &Recherche) -> String {
    let dossiers = liste(&r.dossiers.iter().map(|d| chemin(d)).collect::<Vec<_>>());
    if r.nommes {
        return if dossiers.is_empty() {
            tr!(
                "aucun des dossiers nommés n'est cherché",
                "none of the named folders is searched"
            )
            .to_string()
        } else {
            dossiers
        };
    }
    let absents = liste(&r.absents.iter().map(|d| chemin(d)).collect::<Vec<_>>());
    match (dossiers.is_empty(), absents.is_empty()) {
        (true, true) => tr!(
            "aucun des dossiers de projets n'existe",
            "none of the project folders exists"
        )
        .to_string(),
        (true, false) => trf!(
            "aucun des dossiers de projets cherchés n'existe : {absents}",
            "none of the searched project folders exists: {absents}"
        ),
        (false, true) => dossiers,
        (false, false) => trf!("{dossiers} ; absents : {absents}", "{dossiers}; missing: {absents}"),
    }
}

/// Ce qui est jugé : les paquets des projets (COM-CHN-001) ou les extensions des éditeurs de code (COM-CHN-003).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sujet {
    Projets,
    Editeurs,
}

/// Les éditeurs de code cherchés, nommés.
fn editeurs() -> String {
    projets::EDITEURS.map(|(nom, _)| nom).join(", ")
}

/// Un paquet touché, et ce qui le dit.
struct Touche<'a> {
    paquet: &'a Paquet,
    avis: &'a Avis,
    /// Sa version est touchée ; sinon, elle n'a pas pu être comparée.
    critique: bool,
    fichiers: &'a [&'a Path],
}

fn alerte_de(t: &Touche<'_>, sujet: Sujet) -> Constat {
    let eco = t.paquet.ecosysteme.nom_osv();
    let nom = affichable(&t.paquet.nom);
    let version = version(t.paquet);
    let id = affichable(&t.avis.id);
    let resume = if t.avis.resume.is_empty() {
        String::new()
    } else {
        format!("{}{}", tr!(" : ", ": "), couper(&affichable(&t.avis.resume), 160))
    };
    let fichiers = liste(&t.fichiers.iter().map(|f| chemin(f)).collect::<Vec<_>>());
    if sujet == Sujet::Editeurs {
        return if t.critique {
            alerte(
                CAT,
                Niveau::Critique,
                trf!(
                    "Extension malveillante connue : « {nom} » {version} ({id}{resume}), dans {fichiers}. \
                     Désinstallez-la de l'éditeur, puis changez les mots de passe et les clés que cet ordinateur a \
                     pu exposer.",
                    "Known malicious extension: \"{nom}\" {version} ({id}{resume}), in {fichiers}. Uninstall it from \
                     the editor, then change the passwords and keys this computer may have exposed."
                ),
            )
        } else {
            alerte(
                CAT,
                Niveau::Eleve,
                trf!(
                    "Extension au nom d'une extension malveillante connue : « {nom} » {version} ({id}{resume}), dans \
                     {fichiers}. Sa version n'a pas pu être comparée à la fiche : à vérifier avant de rouvrir \
                     l'éditeur.",
                    "Extension named like a known malicious extension: \"{nom}\" {version} ({id}{resume}), in \
                     {fichiers}. Its version could not be compared with the record: check it before reopening the \
                     editor."
                ),
            )
        };
    }
    if t.critique {
        alerte(
            CAT,
            Niveau::Critique,
            trf!(
                "Paquet malveillant connu : {eco} « {nom} » {version} ({id}{resume}), dans {fichiers}. Retirez-le \
                 du projet sans le lancer, puis changez les mots de passe et les clés que cet ordinateur a pu exposer.",
                "Known malicious package: {eco} \"{nom}\" {version} ({id}{resume}), in {fichiers}. Remove it from the \
                 project without running it, then change the passwords and keys this computer may have exposed."
            ),
        )
    } else {
        alerte(
            CAT,
            Niveau::Eleve,
            trf!(
                "Paquet au nom d'un paquet malveillant connu : {eco} « {nom} » {version} ({id}{resume}), dans \
                 {fichiers}. Sa version n'a pas pu être comparée à la fiche : à vérifier avant de lancer le projet.",
                "Package named like a known malicious package: {eco} \"{nom}\" {version} ({id}{resume}), in \
                 {fichiers}. Its version could not be compared with the record: check it before running the project."
            ),
        )
    }
}

/// Du plus grave au moins grave : touché, à vérifier, épargné.
fn rang(v: Verdict) -> u8 {
    match v {
        Verdict::Touche => 0,
        Verdict::AVerifier => 1,
        Verdict::Epargne => 2,
    }
}

/// Le jugement d'une recherche de projets, les fiches de chaque écosystème données par `source` (demandée seulement
/// pour un écosystème dont un paquet a été trouvé).
pub(crate) fn juger(r: &Recherche, source: &mut dyn FnMut(Ecosysteme) -> Source) -> Vec<Constat> {
    juger_selon(r, Sujet::Projets, source)
}

/// `juger`, pour les projets ou pour les extensions des éditeurs (`sujet` ne change que les phrases).
pub(crate) fn juger_selon(r: &Recherche, sujet: Sujet, source: &mut dyn FnMut(Ecosysteme) -> Source) -> Vec<Constat> {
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
                reserves.push(match sujet {
                    Sujet::Projets => trf!(
                        "{nom_eco} : {} paquets non jugés ({raison})",
                        "{nom_eco}: {} packages not judged ({raison})",
                        paquets.len()
                    ),
                    Sujet::Editeurs => trf!(
                        "{} extensions non jugées ({raison})",
                        "{} extensions not judged ({raison})",
                        paquets.len()
                    ),
                });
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
            reserves.push(match (eco, base.ecartees) {
                (Ecosysteme::Npm, 1) => trf!(
                    "{nom_eco} : 1 ligne illisible dans la liste des fiches",
                    "{nom_eco}: 1 unreadable line in the record list"
                ),
                (Ecosysteme::Npm, n) => trf!(
                    "{nom_eco} : {n} lignes illisibles dans la liste des fiches",
                    "{nom_eco}: {n} unreadable lines in the record list"
                ),
                (_, 1) => trf!("{nom_eco} : 1 fiche illisible", "{nom_eco}: 1 unreadable record"),
                (_, n) => trf!("{nom_eco} : {n} fiches illisibles", "{nom_eco}: {n} unreadable records"),
            });
        }
        if base.restantes > 0 {
            reserves.push(if base.restantes <= osv::FICHES_PAR_BILAN {
                // Relecture de FM-4 (npm-6) : sans date promise (une fiche qui répond toujours 403, ou refusée liste
                // des échecs pleine, reste à lire sans fin) ; comptée, jamais tue.
                trf!(
                    "{nom_eco} : {} fiches nouvelles pas encore lues (redemandées aux bilans suivants)",
                    "{nom_eco}: {} new records not read yet (requested again at the next checks)",
                    base.restantes
                )
            } else {
                trf!(
                    "{nom_eco} : {} fiches nouvelles pas encore lues (aux bilans suivants, {} au plus par bilan)",
                    "{nom_eco}: {} new records not read yet (over the next checks, at most {} per check)",
                    base.restantes,
                    osv::FICHES_PAR_BILAN
                )
            });
        }
        if base.echecs_pleins {
            reserves.push(trf!(
                "{nom_eco} : liste des fiches en échec pleine, les nouveaux échecs restent à lire",
                "{nom_eco}: list of failed records full, new failures stay unread"
            ));
        }
        if !base.illisibles.is_empty() {
            reserves.push(trf!(
                "{nom_eco} : {} fiches illisibles ou introuvables : {}",
                "{nom_eco}: {} unreadable or missing records: {}",
                base.illisibles.len(),
                liste(&base.illisibles.iter().map(|i| affichable(i)).collect::<Vec<_>>())
            ));
        }
        reserves.extend(base.refus.iter().map(|r| format!("{nom_eco} : {r}")));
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
            // Le verdict le plus grave des fiches de ce nom ; une version hors de toutes leurs plages est épargnée.
            let pire = avis
                .iter()
                .map(|a| (osv::verdict(paquet, &a.touche), a))
                .min_by_key(|(v, _)| rang(*v));
            let Some((verdict, avis)) = pire else { continue };
            let critique = match verdict {
                Verdict::Touche => true,
                Verdict::AVerifier => false,
                Verdict::Epargne => continue,
            };
            if constats.len() >= ALERTES_MAX {
                de_plus = de_plus.saturating_add(1);
                continue;
            }
            constats.push(alerte_de(
                &Touche {
                    paquet,
                    avis,
                    critique,
                    fichiers,
                },
                sujet,
            ));
        }
    }
    if de_plus > 0 {
        constats.push(alerte(
            CAT,
            Niveau::Critique,
            match sujet {
                Sujet::Projets => trf!(
                    "Et {de_plus} autres paquets au nom d'un paquet malveillant connu.",
                    "And {de_plus} more packages named like a known malicious package."
                ),
                Sujet::Editeurs => trf!(
                    "Et {de_plus} autres extensions au nom d'une extension malveillante connue.",
                    "And {de_plus} more extensions named like a known malicious extension."
                ),
            },
        ));
    }
    // Des projets dont Vanguard ne lit pas le verrou (yarn, pnpm, Poetry…) : leurs paquets ne sont jamais dits sains.
    if r.formats_non_lus > 0 {
        let formats = r.formats_vus.iter().copied().collect::<Vec<_>>().join(", ");
        reserves.push(trf!(
            "fichiers de verrouillage d'un format non lu : {} ({formats}) ; leurs paquets ne sont pas jugés",
            "lock files in a format that is not read: {} ({formats}); their packages are not judged",
            r.formats_non_lus
        ));
    }
    reserves.extend(reserves_de_la_recherche(r, |_| true));
    notes.extend(notes_de_la_recherche(r, |_| true));
    let fichiers = r.fichiers.len();
    let dossiers = match sujet {
        Sujet::Projets => dossiers_lus(r),
        Sujet::Editeurs => liste(&r.dossiers.iter().map(|d| chemin(d)).collect::<Vec<_>>()),
    };
    // Avec des alertes et sans réserve, aucune phrase de bilan n'est écrite : les notes vont à la première alerte.
    if reserves.is_empty()
        && !notes.is_empty()
        && let Some(premiere) = constats.first_mut()
    {
        premiere
            .message
            .push_str(&trf!(" (note : {})", " (note: {})", notes.join(" ; ")));
    }
    // La phrase de réserve dit d'abord ce qui n'est pas vérifié, puis les notes : une coupe à `PHRASE_MAX` touche
    // d'abord les notes et les listes de chemins, que contrôle un dépôt, pas les réserves courtes d'avant.
    let notes_apres = if notes.is_empty() {
        String::new()
    } else {
        trf!(" (note : {})", " (note: {})", notes.join(" ; "))
    };
    let notes = if notes.is_empty() {
        String::new()
    } else {
        format!(" ; {}", notes.join(" ; "))
    };
    if !reserves.is_empty() {
        let reserves = reserves.join(" ; ");
        let dossiers = couper(&dossiers, EN_TETE_MAX);
        constats.push(impossible(
            CAT,
            &couper(
                &match sujet {
                    Sujet::Projets => trf!(
                        "{juges} paquets jugés dans {fichiers} fichiers ({dossiers}) ; non vérifié : \
                         {reserves}{notes_apres}",
                        "{juges} packages judged in {fichiers} files ({dossiers}); not checked: {reserves}{notes_apres}"
                    ),
                    Sujet::Editeurs => trf!(
                        "{juges} extensions d'éditeurs de code jugées ({}) ; un éditeur installé autrement (Flatpak, \
                         dossier déplacé) n'est pas cherché ; non vérifié : {reserves}",
                        "{juges} code editor extensions judged ({}); an editor installed otherwise (Flatpak, moved \
                         folder) is not searched; not checked: {reserves}",
                        if dossiers.is_empty() {
                            editeurs()
                        } else {
                            dossiers.clone()
                        }
                    ),
                },
                PHRASE_MAX,
            ),
        ));
    } else if constats.is_empty() && sujet == Sujet::Editeurs {
        constats.push(ok(
            CAT,
            if r.dossiers.is_empty() {
                trf!(
                    "Aucun dossier d'extensions de {} dans ce compte (~/.vscode/extensions et voisins) ; un éditeur \
                     installé autrement (Flatpak, dossier d'extensions déplacé) n'a pas été cherché.",
                    "No extensions folder of {} in this account (~/.vscode/extensions and the like); an editor \
                     installed otherwise (Flatpak, moved extensions folder) was not searched.",
                    editeurs()
                )
            } else {
                trf!(
                    "Aucune extension malveillante connue parmi {juges} extensions ({dossiers}) ; un éditeur installé \
                     autrement (Flatpak, dossier d'extensions déplacé) n'est pas cherché.",
                    "No known malicious extension among {juges} extensions ({dossiers}); an editor installed \
                     otherwise (Flatpak, moved extensions folder) is not searched."
                )
            },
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

/// Ce que le catalogue KEV (les CVE exploitées, et ses réserves : copie vieille, liste refusée ou figée) et l'EPSS
/// disent des CVE demandées, ou pourquoi ils manquent.
type Sources = (
    Result<(HashSet<String>, Vec<String>), String>,
    Result<Classement, String>,
);

/// Un `Cargo.lock` : seul fichier jugé pour les failles. Le registre de Cargo garde aussi les versions remplacées
/// depuis longtemps : il dirait des failles déjà corrigées dans chaque projet.
fn cargo_lock(p: &Path) -> bool {
    projets::est_cargo_lock(p)
}

/// Une bibliothèque touchée, avec ses fiches.
struct Touchee<'a> {
    paquet: &'a Paquet,
    fichiers: &'a [&'a Path],
    avis: Vec<&'a Avis>,
    au_kev: Vec<&'a str>,
    epss: Option<(&'a str, f64)>,
}

impl Touchee<'_> {
    /// Critique au catalogue KEV ; Info quand tous ses avis disent seulement « plus maintenue » (RustSec
    /// `unmaintained` : aucune faille connue, un conseil de remplacement) et qu'aucun ne nomme de faille (CVE ou GHSA,
    /// en alias ou en `related`, ni gravité déclarée : `faille_nommee`) ; moyen sinon. Relevé du 12 déc. 2026 sur
    /// l'export de crates.io : 293 avis « unmaintained », 3 avec un GHSA seul (moyens désormais), aucun avec une
    /// gravité sans CVE.
    /// Une vraie faille garde sa gravité ; un avis « code non sûr » (mémoire), une note informative ou un avis « plus
    /// maintenue » qui porte une CVE restent moyens : ils peuvent cacher une faille (et une CVE n'est pas jugée au
    /// catalogue KEV quand il ne se lit pas).
    fn niveau(&self) -> Niveau {
        if !self.au_kev.is_empty() {
            Niveau::Critique
        } else if !self.avis.is_empty()
            && self
                .avis
                .iter()
                .all(|a| a.touche.informatif == Some(Informatif::NonMaintenu) && a.cves.is_empty() && !a.faille_nommee)
        {
            Niveau::Info
        } else {
            Niveau::Moyen
        }
    }

    fn score(&self) -> Option<f64> {
        self.epss.map(|(_, s)| s)
    }
}

/// Le genre d'un avis informatif, dit en clair.
fn informatif(i: Informatif) -> &'static str {
    match i {
        Informatif::NonMaintenu => tr!("plus maintenue", "no longer maintained"),
        Informatif::NonSur => tr!("code non sûr (mémoire)", "unsound code (memory)"),
        Informatif::Note => tr!("avis informatif", "informational advisory"),
    }
}

fn alerte_de_faille(t: &Touchee<'_>) -> Constat {
    let nom = affichable(&t.paquet.nom);
    let version = version(t.paquet);
    let ids = liste(&t.avis.iter().map(|a| affichable(&a.id)).collect::<Vec<_>>());
    let resume = t
        .avis
        .iter()
        .find(|a| !a.resume.is_empty())
        .map_or_else(String::new, |a| {
            format!("{}{}", tr!(" : ", ": "), couper(&affichable(&a.resume), 160))
        });
    let fichiers = liste(&t.fichiers.iter().map(|f| chemin(f)).collect::<Vec<_>>());
    // Seulement des avis informatifs (plus maintenue, code non sûr) : pas une faille, dit autrement.
    let genres: Option<Vec<Informatif>> = t.avis.iter().map(|a| a.touche.informatif).collect();
    let mut message = match genres {
        Some(mut g) => {
            g.dedup();
            let g = g.into_iter().map(informatif).collect::<Vec<_>>().join(", ");
            trf!(
                "Bibliothèque Rust signalée par RustSec ({g}) : « {nom} » {version} ({ids}{resume}), dans {fichiers}. \
                 Remplacez-la, ou mettez-la à jour si une version corrigée existe.",
                "Rust library flagged by RustSec ({g}): \"{nom}\" {version} ({ids}{resume}), in {fichiers}. Replace \
                 it, or update it if a fixed version exists."
            )
        }
        None => trf!(
            "Bibliothèque Rust avec une faille connue : « {nom} » {version} ({ids}{resume}), dans {fichiers}. \
             Mettez-la à jour (cargo update -p {nom}), puis recompilez le projet.",
            "Rust library with a known flaw: \"{nom}\" {version} ({ids}{resume}), in {fichiers}. Update it (cargo \
             update -p {nom}), then rebuild the project."
        ),
    };
    if let Some((cve, score)) = t.epss {
        message = trf!(
            "Probabilité d'exploitation élevée selon l'EPSS de FIRST : {cve} ({}). {message}",
            "High exploitation probability according to FIRST's EPSS: {cve} ({}). {message}",
            classement_epss::pour_cent(score)
        );
    }
    if !t.au_kev.is_empty() {
        message = trf!(
            "Activement exploitée (catalogue KEV de la CISA) : {}. {message}",
            "Actively exploited (CISA KEV catalog): {}. {message}",
            liste(&t.au_kev.iter().map(|c| (*c).to_string()).collect::<Vec<_>>())
        );
    }
    // La clé : la bibliothèque et sa version, jamais le texte, qui change avec les réserves (la note de fin), l'EPSS,
    // le résumé de l'avis ou les projets qui l'embarquent : la même faille ne se renotifie pas à l'heure, et
    // « Depuis le dernier bilan » la suit d'un bilan à l'autre.
    // raccourci : une deuxième CVE du catalogue KEV sur la même bibliothèque et la même version garde la même clé et
    // le même niveau : la surveillance horaire ne la renotifie pas (le bilan la dit ; le remède, mettre à jour, est le
    // même). À corriger en mettant les CVE du catalogue KEV, triées, dans l'objet, comme la tête de « Failles
    // connues ».
    alerte(CAT, t.niveau(), message).avec_objet(crate::modele::Objet::de(
        "paquet",
        &format!("{}@{version}", couper(&affichable(&t.paquet.nom), 80)),
    ))
}

/// Le jugement des failles des bibliothèques Rust d'une recherche : les fiches de crates.io données par `source`
/// (demandée seulement s'il y a un `Cargo.lock`), le catalogue KEV et l'EPSS par `sources` (seulement s'il y a des
/// CVE). Une bibliothèque touchée est au moins moyenne, critique si une de ses CVE est exploitée ; l'EPSS la nomme et
/// la range, sans jamais rien baisser. Une version qui n'a pas pu être comparée est dite en réserve.
pub(crate) fn juger_failles(
    r: &Recherche,
    source: impl FnOnce() -> Source,
    sources: &mut dyn FnMut(&HashSet<String>) -> Sources,
) -> Vec<Constat> {
    let mut paquets: BTreeMap<&Paquet, Vec<&Path>> = BTreeMap::new();
    let mut locks = 0usize;
    for (f, lu) in r.fichiers.iter().filter(|(f, _)| cargo_lock(f)) {
        locks = locks.saturating_add(1);
        for p in lu.paquets.iter().filter(|p| p.ecosysteme == Ecosysteme::Crates) {
            paquets.entry(p).or_default().push(f.as_path());
        }
    }
    // Les réserves de la recherche (listes de chemins, que contrôle un dépôt) après celles de la copie, de KEV et
    // d'EPSS : une coupe à `PHRASE_MAX` ne les perd pas.
    let recherche = reserves_de_la_recherche(r, cargo_lock);
    let mut reserves = Vec::new();
    // Relecture de FM-4 (lecteurs-04) : ce qu'on a vu sans le juger est dit ici aussi, comme pour COM-CHN-001.
    let notes = notes_de_la_recherche(r, cargo_lock);
    let dossiers = dossiers_lus(r);
    let juges = paquets.len();
    let base = if paquets.is_empty() {
        None
    } else {
        match source() {
            Source::Lue(b) => Some(b),
            Source::Manque(raison) => {
                reserves.insert(
                    0,
                    trf!(
                        "crates.io : {juges} bibliothèques non jugées ({raison})",
                        "crates.io: {juges} libraries not judged ({raison})"
                    ),
                );
                None
            }
        }
    };
    let mut touchees: Vec<Touchee<'_>> = Vec::new();
    let mut a_verifier: Vec<String> = Vec::new();
    // Les bibliothèques dont aucune fiche n'a pu être comparée, sans fiche qui les touche : pas jugées.
    let mut non_jugees = 0usize;
    // Le catalogue KEV, qui rend une faille critique, n'a pas pu être lu du tout (pas seulement sous réserve).
    let mut critiques_non_lues = false;
    if let Some(base) = &base {
        if base.age > osv::AGE_MAX {
            let jours = base.age.as_secs().checked_div(86_400).unwrap_or(0);
            reserves.push(trf!(
                "copie de crates.io vieille de {jours} jours",
                "crates.io copy {jours} days old"
            ));
        }
        // Des fiches écartées ne bloquent pas le jugement des critiques : l'export de crates.io en a presque toujours
        // une ou deux, et la surveillance horaire garderait alors pour toujours une critique corrigée.
        if base.ecartees > 0 {
            reserves.push(trf!(
                "crates.io : {} fiches illisibles",
                "crates.io: {} unreadable records",
                base.ecartees
            ));
        }
        reserves.extend(base.refus.iter().map(|r| format!("crates.io : {r}")));
        for (paquet, fichiers) in &paquets {
            let Some(fiches) = base.failles.get(&nom_normalise(Ecosysteme::Crates, &paquet.nom)) else {
                continue;
            };
            let mut avis = Vec::new();
            let mut douteux = false;
            for a in fiches {
                match osv::verdict(paquet, &a.touche) {
                    Verdict::Touche => avis.push(a),
                    Verdict::AVerifier => douteux = true,
                    Verdict::Epargne => {}
                }
            }
            if douteux {
                a_verifier.push(format!("{} {}", affichable(&paquet.nom), version(paquet)));
                // Touchée par une autre fiche : elle a été jugée (et le dit), une fiche non comparée n'y change rien.
                if avis.is_empty() {
                    non_jugees = non_jugees.saturating_add(1);
                }
            }
            if !avis.is_empty() {
                touchees.push(Touchee {
                    paquet,
                    fichiers,
                    avis,
                    au_kev: Vec::new(),
                    epss: None,
                });
            }
        }
    }
    if !a_verifier.is_empty() {
        reserves.push(trf!(
            "{} versions non comparées à leurs fiches : {}",
            "{} versions not compared with their records: {}",
            a_verifier.len(),
            liste(&a_verifier)
        ));
    }
    let cves: HashSet<String> = touchees
        .iter()
        .flat_map(|t| t.avis.iter().flat_map(|a| a.cves.iter().cloned()))
        .collect();
    if !cves.is_empty() {
        let (kev, epss) = sources(&cves);
        match &kev {
            Ok((kev, reserves_kev)) => {
                // Sous réserve, une CVE absente du catalogue ne prouve rien : une réserve, comme celles de l'EPSS.
                // Mais le catalogue a été lu : une bibliothèque qui y est reste critique, les critiques sont jugées
                // (`reserve:partielle`). Sinon une copie pas rafraîchie, presque permanente hors ligne, garderait pour
                // toujours une critique corrigée dans la surveillance horaire, et son retour ne serait plus notifié.
                reserves.extend(
                    reserves_kev
                        .iter()
                        .map(|r| trf!("catalogue KEV : {r}", "KEV catalog: {r}")),
                );
                for t in &mut touchees {
                    let mut au_kev: Vec<&str> = t
                        .avis
                        .iter()
                        .flat_map(|a| a.cves.iter().map(String::as_str))
                        .filter(|c| kev.contains(*c))
                        .collect();
                    au_kev.sort_unstable();
                    au_kev.dedup();
                    t.au_kev = au_kev;
                }
            }
            Err(raison) => {
                critiques_non_lues = true;
                reserves.push(trf!(
                    "failles exploitées (catalogue KEV) pas vérifiées : {raison}",
                    "exploited flaws (KEV catalog) not checked: {raison}"
                ));
            }
        }
        match &epss {
            Ok(classement) => {
                for t in &mut touchees {
                    // Déjà critique par le catalogue : l'EPSS n'a rien à ajouter.
                    let deja_critique = |_: &str| !t.au_kev.is_empty();
                    t.epss = classement
                        .elevees(
                            t.avis.iter().flat_map(|a| a.cves.iter().map(String::as_str)),
                            &deja_critique,
                        )
                        .first()
                        .copied();
                }
                reserves.extend(classement.reserves.iter().cloned());
                if classement.suspect {
                    reserves.extend(classement.sans_score.iter().cloned());
                }
            }
            Err(raison) => reserves.push(classement_epss::non_disponible(raison)),
        }
    }
    reserves.extend(recherche);
    // Celle du catalogue KEV d'abord, puis les failles avant les « plus maintenue » (Info) : une faille n'est jamais
    // poussée dans le résumé du reste par des avis informatifs ; puis la plus probable selon l'EPSS, puis par nom.
    touchees.sort_by(|a, b| {
        b.niveau()
            .cmp(&a.niveau())
            .then_with(|| classement_epss::comparer(!a.au_kev.is_empty(), a.score(), !b.au_kev.is_empty(), b.score()))
            .then(a.paquet.cmp(b.paquet))
    });
    let reste = touchees.split_off(touchees.len().min(ALERTES_MAX));
    let mut constats: Vec<Constat> = touchees.iter().map(alerte_de_faille).collect();
    let (notes_apres, notes) = if notes.is_empty() {
        (String::new(), String::new())
    } else {
        let n = notes.join(" ; ");
        (trf!(" (note : {})", " (note: {})", &n), format!(" ; {n}"))
    };
    if reserves.is_empty()
        && let Some(premiere) = constats.first_mut()
    {
        premiere.message.push_str(&notes_apres);
    }
    if let Some(pire) = reste.iter().map(Touchee::niveau).max() {
        let texte = if pire == Niveau::Info {
            trf!(
                "Et {} autres bibliothèques Rust avec un avis « plus maintenue », sans faille connue.",
                "And {} more Rust libraries with a “no longer maintained” advisory, no known flaw.",
                reste.len()
            )
        } else {
            trf!(
                "Et {} autres bibliothèques Rust avec une faille connue ou un avis.",
                "And {} more Rust libraries with a known flaw or an advisory.",
                reste.len()
            )
        };
        // Un objet fixe : reformulé d'une version à l'autre, ce résumé reste le même problème (clé, pas texte).
        constats.push(alerte(CAT, pire, texte).avec_objet(crate::modele::Objet::de("reste", "bibliotheques")));
    }
    // Sans la copie de crates.io, aucune bibliothèque n'a été jugée : la réserve compte celles qui ne l'ont pas été.
    // Une version non comparée à ses fiches n'est pas jugée non plus, sauf si une autre fiche la touche : toutes
    // ainsi, la réserve est totale.
    let juges = if base.is_some() {
        juges.saturating_sub(non_jugees)
    } else {
        0
    };
    if !reserves.is_empty() {
        let dossiers = couper(&dossiers, EN_TETE_MAX);
        // Partielle quand des bibliothèques ont été jugées : la note des projets se calcule sur elles et se dit
        // « partielle » (`Audit::note_projets`) ; totale sinon (aucune jugée) : pas de note. Ce constat en résume
        // plusieurs : jamais compté comme une seule vérification sur trois.
        let reserve = match (juges > 0, critiques_non_lues) {
            // Aucune bibliothèque lue : rien n'a été demandé à la copie ni au catalogue, seule la recherche a des
            // réserves. Pas de note, mais pas de critique non jugée non plus.
            (false, _) if paquets.is_empty() => RESERVE_RECHERCHE,
            (false, _) => RESERVE_TOTALE,
            (true, true) => RESERVE_CRITIQUES,
            (true, false) => RESERVE_PARTIELLE,
        };
        constats.push(Constat {
            objet: crate::modele::Objet::de("reserve", reserve),
            ..impossible(
                CAT,
                &couper(
                    &trf!(
                        "{juges} bibliothèques Rust jugées dans {locks} Cargo.lock ({dossiers}) ; non vérifié : \
                     {}{notes_apres}",
                        "{juges} Rust libraries judged in {locks} Cargo.lock files ({dossiers}); not checked: \
                     {}{notes_apres}",
                        reserves.join(" ; ")
                    ),
                    PHRASE_MAX,
                ),
            )
        });
    } else if constats.is_empty() {
        constats.push(if locks == 0 {
            // Aucun projet Rust : rien à juger, et c'est prouvé ; pas de note des projets de code (`note_projets`).
            super::sans_objet(
                CAT,
                crate::modele::Absence::Logiciel,
                trf!("Aucun Cargo.lock dans : {dossiers}.", "No Cargo.lock in: {dossiers}."),
            )
        } else {
            ok(
                CAT,
                trf!(
                    "Aucune faille connue (RustSec, GHSA) parmi {juges} bibliothèques Rust de {locks} Cargo.lock \
                     ({dossiers}){notes}.",
                    "No known flaw (RustSec, GHSA) among {juges} Rust libraries in {locks} Cargo.lock files \
                     ({dossiers}){notes}."
                ),
            )
        });
    }
    constats
}

/// COM-CHN-001 au corpus de détection : `fiche|écosystème|identifiant|nom` (une fiche `MAL-`, toutes versions) et
/// `paquet|écosystème|nom|version|fichier` (un paquet lu dans un fichier de verrouillage).
#[cfg(test)]
pub(super) fn corpus(e: &crate::modele::corpus::Entree) -> Vec<Constat> {
    corpus_selon(e, Sujet::Projets)
}

/// COM-CHN-003 au corpus de détection : les mêmes lignes, l'écosystème « VSCode » et le fichier, le manifeste d'une
/// extension.
#[cfg(test)]
pub(super) fn corpus_editeurs(e: &crate::modele::corpus::Entree) -> Vec<Constat> {
    corpus_selon(e, Sujet::Editeurs)
}

#[cfg(test)]
fn corpus_selon(e: &crate::modele::corpus::Entree, sujet: Sujet) -> Vec<Constat> {
    use crate::protection::osv::fiche::{Evenement, Genre, Plage, Touche as ToucheOsv};
    use crate::protection::osv::verrous::Lu;
    let eco = |nom: &str| match nom {
        "crates.io" => Ecosysteme::Crates,
        "npm" => Ecosysteme::Npm,
        "VSCode" => Ecosysteme::VSCode,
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
                cves: Vec::new(),
                faille_nommee: false,
                touche: ToucheOsv {
                    ecosysteme: c[0].into(),
                    nom: c[2].into(),
                    plages: vec![Plage {
                        genre: Genre::Ecosysteme,
                        evenements: vec![Evenement::Introduite("0".into())],
                    }],
                    versions: Vec::new(),
                    informatif: None,
                },
            });
    }
    let mut r = Recherche {
        dossiers: vec![match sujet {
            Sujet::Projets => "/corpus/Projects".into(),
            Sujet::Editeurs => "/corpus/.vscode/extensions".into(),
        }],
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
                ..Lu::default()
            },
        ));
    }
    juger_selon(&r, sujet, &mut |eco| {
        Source::Lue(bases.remove(&eco).unwrap_or_default())
    })
}

// Ouvert à la crate pour `failles_sous_reserve_kev`, que les essais de la surveillance horaire passent d'heure en heure.
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, reason = "essais")]
pub(crate) mod tests;
