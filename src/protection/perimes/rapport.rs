//! L'écran et le bilan des logiciels pas à jour : chaque logiciel trouvé, jugé (`verdicts`), avec ce qui l'expose.
//! Firefox l'est faille par faille (avis de Mozilla), Edge aussi (les CVE que Microsoft dit corrigées par chaque
//! version Stable) ; pour les autres, le catalogue de la CISA dit combien de failles exploitées leur produit compte,
//! sans conclure pour la version installée. Un navigateur qui ne se compare pas reprend l'âge de son fichier (plus de
//! 60 jours : sa mise à jour automatique ne se fait plus), comme le faisait la fin de support, qui ne le juge plus :
//! un seul constat par navigateur.
//!
//! Au bilan : un seul constat pour tous les logiciels dépassés (la note additionne les pénalités, un par logiciel la
//! ferait chuter), un constat critique à part pour Firefox ou Edge antérieur au correctif d'une faille exploitée, et un
//! seul « impossible » qui donne tout ce qui n'a pas pu être vérifié, jamais compté comme sain.
//!
//! L'EPSS de FIRST (`classement_epss`) classe les failles exploitées déjà jugées de Firefox et d'Edge (la plus
//! probable nommée d'abord) ; il ne juge aucun logiciel par son nom et ne baisse rien : elles restent critiques.
//! Sans classement, la réserve est dite.

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::time::Duration;

use super::inventaire::{Installe, NonLu};
use super::mozilla_avis::{self, Jugement};
use super::produits::Produit;
use super::verdicts::{self, Faits, Verdict};
use super::version::Version;
use crate::machine::{Constat, alerte, impossible, impossible_par, ok};
use crate::protection::classement_epss::{self, Classement};
use crate::protection::kev::{Catalogue, Exploitee};
use crate::risk::Niveau;
use crate::ui::*;
use crate::{tr, trf};

const CAT: &str = "Logiciels pas à jour";

/// Un logiciel jugé.
pub(crate) struct Juge {
    pub installe: Installe,
    pub verdict: Verdict,
    /// Non vérifié, mais pas mis à jour depuis tant de jours (un navigateur, au-delà de 60).
    pub vieux: Option<u64>,
    /// Firefox et Edge : les failles exploitées corrigées dans une version plus récente que la sienne (CVE,
    /// correctif).
    pub failles: Vec<(String, Version)>,
    /// Firefox et Edge : pourquoi des failles exploitées n'ont pas été jugées une à une.
    pub failles_non_jugees: Option<String>,
    /// L'EPSS de la première faille de `failles` (la plus probable, `classer`), s'il est connu.
    pub epss: Option<f64>,
}

impl Juge {
    fn touche(&self) -> bool {
        !self.failles.is_empty()
    }

    fn depasse(&self) -> bool {
        !self.touche() && matches!(self.verdict, Verdict::Depassee { .. } | Verdict::BrancheFinie { .. })
    }

    fn a_jour(&self) -> bool {
        !self.touche() && matches!(self.verdict, Verdict::AJour { .. })
    }

    pub(super) fn version_non_verifiee(&self) -> Option<String> {
        let r = self.verdict.raison_non_verifiee()?;
        Some(if self.touche() {
            format!("{} ({r})", nomme(&self.installe))
        } else {
            ligne(self)
        })
    }

    /// Une alerte d'âge ou de faille tient déjà lieu de constat. La comparaison de
    /// version reste alors à signaler dans la couverture si elle n'a pas pu se faire.
    fn a_signaler_a_part(&self) -> bool {
        !self.touche() && self.vieux.is_none() && self.verdict.raison_non_verifiee().is_some()
    }
}

/// Tout ce que l'écran et le bilan montrent.
pub(crate) struct Bilan {
    pub juges: Vec<Juge>,
    pub non_lus: Vec<NonLu>,
    /// Le catalogue de la CISA et ses réserves (copie vieille, liste refusée ou figée), dites comme celles de l'EPSS.
    pub kev: Result<Catalogue, String>,
    /// L'âge de la plus vieille copie qui a servi.
    pub age: Option<Duration>,
    /// Pourquoi des copies n'ont pas été rafraîchies (la copie d'avant a servi).
    pub manques: Vec<String>,
    /// Les réserves du classement EPSS des failles (`classer`) : absent, refusé, vieux ; vide sinon.
    pub epss: Vec<String>,
}

fn navigateur(produit: Produit) -> bool {
    matches!(
        produit,
        Produit::Chrome | Produit::Edge | Produit::Firefox | Produit::Brave
    )
}

fn manque_kev(r: &str) -> String {
    trf!("catalogue de la CISA : {r}", "CISA catalog: {r}")
}

/// Un catalogue absent concerne le relevé entier. Les avis manquants restent
/// propres à chaque installation, même à jour ou déjà visée par une alerte.
pub(super) fn reserves_failles(b: &Bilan) -> Vec<String> {
    if let Err(r) = &b.kev {
        return vec![manque_kev(r)];
    }
    b.juges
        .iter()
        .filter_map(|j| {
            j.failles_non_jugees
                .as_ref()
                .map(|r| format!("{} ({r})", nomme(&j.installe)))
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Les failles exploitées de Firefox (catalogue de la CISA) jugées une à une contre sa version et sa branche.
fn failles_firefox(
    i: &Installe,
    faits: &Faits,
    kev: &Result<Catalogue, String>,
) -> (Vec<(String, Version)>, Option<String>) {
    let Some(v) = i.version else {
        return (Vec::new(), None);
    };
    let kev = match kev {
        Ok(k) => &k.failles,
        Err(r) => return (Vec::new(), Some(manque_kev(r))),
    };
    let index = match &faits.avis {
        Ok(lu) => &lu.valeur,
        Err(r) => {
            return (
                Vec::new(),
                Some(trf!("avis de Mozilla : {r}", "Mozilla advisories: {r}")),
            );
        }
    };
    let ff = faits.firefox.as_ref().ok().map(|l| &l.valeur);
    let Ok(branche) = verdicts::branche_firefox(i, v, ff) else {
        return (Vec::new(), None);
    };
    let regle = Produit::Firefox.fiche().kev;
    let (mut failles, mut inconnues) = (Vec::new(), 0usize);
    for e in kev.iter().filter(|e| regle(&e.editeur, &e.produit)) {
        match mozilla_avis::juger(index, &e.cve, v, branche) {
            Jugement::Anterieure(z) => failles.push((e.cve.clone(), z)),
            Jugement::Corrigee => {}
            Jugement::Inconnu => inconnues = inconnues.saturating_add(1),
        }
    }
    let non_jugees = (inconnues > 0).then(|| {
        trf!(
            "{inconnues} faille(s) exploitée(s) sans correctif connu pour votre branche dans les avis de Mozilla",
            "{inconnues} exploited flaw(s) without a known fix for your branch in Mozilla's advisories"
        )
    });
    (failles, non_jugees)
}

/// Les failles exploitées d'Edge (catalogue de la CISA) jugées une à une, d'après les CVE que Microsoft dit corrigées
/// par chaque version Stable de sa plateforme.
fn failles_edge(
    i: &Installe,
    faits: &Faits,
    kev: &Result<Catalogue, String>,
) -> (Vec<(String, Version)>, Option<String>) {
    let Some(v) = i.version else {
        return (Vec::new(), None);
    };
    let kev = match kev {
        Ok(k) => &k.failles,
        Err(r) => return (Vec::new(), Some(manque_kev(r))),
    };
    let exploitees: std::collections::HashSet<&str> = kev.iter().map(|e| e.cve.as_str()).collect();
    verdicts::failles_edge(i, v, faits, &|c| exploitees.contains(c))
}

/// Chaque logiciel de l'inventaire jugé ; `age_fichier` donne l'âge du fichier d'un navigateur, en jours.
pub(crate) fn juger_tout(
    installes: Vec<Installe>,
    faits: &Faits,
    kev: &Result<Catalogue, String>,
    age_fichier: &dyn Fn(&Installe) -> Option<u64>,
) -> Vec<Juge> {
    installes
        .into_iter()
        .map(|i| {
            let verdict = verdicts::juger(&i, faits);
            let vieux = (verdict.raison_non_verifiee().is_some() && navigateur(i.produit))
                .then(|| age_fichier(&i))
                .flatten()
                .filter(|j| *j > crate::machine::fin_de_support::NAVIGATEUR_JOURS);
            let (failles, failles_non_jugees) = match i.produit {
                Produit::Firefox => failles_firefox(&i, faits, kev),
                Produit::Edge => failles_edge(&i, faits, kev),
                _ => (Vec::new(), None),
            };
            Juge {
                installe: i,
                verdict,
                vieux,
                failles,
                failles_non_jugees,
                epss: None,
            }
        })
        .collect()
}

/// Les CVE des failles exploitées jugées : les seules que l'EPSS classe ici (aucun nom de logiciel traduit en CVE).
pub(crate) fn cves_jugees(juges: &[Juge]) -> std::collections::HashSet<String> {
    juges
        .iter()
        .flat_map(|j| j.failles.iter().map(|(c, _)| c.clone()))
        .collect()
}

/// Les failles exploitées de chaque logiciel rangées par l'EPSS, la plus probable d'abord (une faille sans score au
/// rang neutre de `classement_epss::comparer`, sans en rien conclure) ; elles restent toutes critiques. Le score de
/// la première n'est gardé, pour être montré, qu'au seuil ou plus : à côté d'une faille exploitée, un EPSS bas n'a
/// jamais l'air de rassurer. Rend ce qui est à dire du classement : sa raison s'il manque, alors que des failles sont
/// à classer.
pub(crate) fn classer(juges: &mut [Juge], epss: &Result<Classement, String>) -> Vec<String> {
    if juges.iter().all(|j| j.failles.is_empty()) {
        return Vec::new();
    }
    let classement = match epss {
        Ok(c) => c,
        Err(raison) => return vec![classement_epss::non_disponible(raison)],
    };
    for j in juges.iter_mut() {
        j.failles
            .sort_by(|a, b| classement_epss::comparer(true, classement.score(&a.0), true, classement.score(&b.0)));
        j.epss = j
            .failles
            .first()
            .and_then(|(c, _)| classement.score(c))
            .filter(|s| *s >= crate::protection::epss::SEUIL);
    }
    classement.a_dire().cloned().collect()
}

// ───────────────────────────── Textes ─────────────────────────────

/// « Google Chrome 156.0.8078.48 (compte alice) ».
fn nomme(i: &Installe) -> String {
    let mut t = i.produit.nom().to_string();
    if !i.brute.is_empty() {
        t = format!("{t} {}", i.brute);
    }
    match &i.compte {
        Some(c) if !c.is_empty() => trf!("{t} (compte {c})", "{t} (account {c})"),
        _ => t,
    }
}

/// Le nom d'une source tel qu'il est montré : Adobe ne publie que le fichier de sa piste Continuous.
fn nom_source(source: &str) -> String {
    if source == "Adobe" {
        tr!("Adobe, piste Continuous", "Adobe, Continuous track").to_string()
    } else {
        source.to_string()
    }
}

/// La ligne d'un logiciel jugé.
fn ligne(j: &Juge) -> String {
    let i = &j.installe;
    let nom = nomme(i);
    if let Some((cve, z)) = j.failles.first() {
        let court = match i.produit {
            Produit::Edge => "Edge",
            _ => "Firefox",
        };
        let epss = j.epss.map_or_else(String::new, |p| {
            trf!(
                ", EPSS {} : probabilité d'exploitation",
                ", EPSS {}: exploitation probability",
                classement_epss::pour_cent(p)
            )
        });
        let mut t = trf!(
            "{nom} : la faille exploitée {cve} (catalogue de la CISA{epss}) est corrigée dans {court} {z}, et votre version est antérieure.",
            "{nom}: the exploited flaw {cve} (CISA catalog{epss}) is fixed in {court} {z}, and your version is older."
        );
        if let [_, autres @ ..] = j.failles.as_slice()
            && !autres.is_empty()
        {
            let autres: Vec<&str> = autres.iter().map(|(c, _)| c.as_str()).collect();
            t += &trf!(" Et aussi : {}.", " Also: {}.", resume(&autres, 4, ", "));
        }
        if let Some(raison) = j.verdict.raison_non_verifiee() {
            t += &trf!(" Version non comparée : {raison}.", " Version not compared: {raison}.");
        }
        return t;
    }
    if let (Some(jours), Some(raison)) = (j.vieux, j.verdict.raison_non_verifiee()) {
        return trf!(
            "{nom} — pas mis à jour depuis {jours} jours (version non comparée : {raison})",
            "{nom} — not updated for {jours} days (version not compared: {raison})"
        );
    }
    let mut t = match &j.verdict {
        Verdict::AJour { source, .. } => format!("{nom} ({})", nom_source(source)),
        Verdict::Depassee { derniere, source } => {
            let mut t = trf!(
                "{nom} — dernière : {derniere} ({})",
                "{nom} — latest: {derniere} ({})",
                nom_source(source)
            );
            if i.attente {
                t += tr!(
                    " ; mise à jour posée, appliquée en redémarrant le navigateur",
                    "; update downloaded, applied when the browser restarts"
                );
            }
            t
        }
        Verdict::BrancheFinie {
            depuis: Some(d),
            source,
        } => trf!(
            "{nom} — branche plus corrigée depuis le {d} ({source})",
            "{nom} — branch no longer fixed since {d} ({source})"
        ),
        Verdict::BrancheFinie { depuis: None, source } => trf!(
            "{nom} — branche plus corrigée ({source})",
            "{nom} — branch no longer fixed ({source})"
        ),
        Verdict::NonVerifie(raison) | Verdict::EnCours(raison) => format!("{nom} ({raison})"),
    };
    // L'exécutable et le dossier de version d'un navigateur ne disent pas la même chose : la plus haute a été
    // gardée, l'autre se dit.
    if let Some(e) = i.ecart {
        t += &trf!(
            " ; autre version vue au même endroit : {e}",
            "; other version seen in the same place: {e}"
        );
    }
    t
}

/// Le nom d'un produit au catalogue de la CISA (ses lignes couvrent toutes ses éditions).
fn nom_kev(produit: Produit) -> &'static str {
    match produit {
        Produit::Chrome => tr!("Chrome et Chromium", "Chrome and Chromium"),
        Produit::Edge => tr!("Chromium, sur lequel Edge repose,", "Chromium, on which Edge is built,"),
        Produit::Firefox => "Firefox",
        Produit::Office => "Office",
        Produit::Acrobat | Produit::Reader => tr!("Acrobat et Reader", "Acrobat and Reader"),
        Produit::Java(_) => "Java",
        Produit::Brave => "Brave",
        Produit::SevenZip => "7-Zip",
        Produit::PuTTY => "PuTTY",
        Produit::Slack => "Slack",
    }
}

/// Les failles exploitées du produit au catalogue : leur nombre et le jour de la dernière ajoutée.
fn exposition(produit: Produit, kev: &[Exploitee]) -> (usize, Option<chrono::NaiveDate>) {
    let regle = produit.fiche().kev;
    let liste: Vec<&Exploitee> = kev.iter().filter(|e| regle(&e.editeur, &e.produit)).collect();
    (liste.len(), liste.iter().filter_map(|e| e.ajoutee).max())
}

/// « Chrome et Chromium compte 71 faille(s) exploitée(s) au catalogue de la CISA (la dernière ajoutée le …) ; rien
/// ne dit si ta version en a. » ; `None` si le produit n'en compte aucune.
fn ligne_kev(produit: Produit, kev: &[Exploitee]) -> Option<String> {
    let (n, derniere) = exposition(produit, kev);
    if n == 0 {
        return None;
    }
    let nom = nom_kev(produit);
    Some(match derniere {
        Some(d) => trf!(
            "{nom} compte {n} faille(s) exploitée(s) au catalogue de la CISA (la dernière ajoutée le {d}) ; rien ne dit si votre version en a.",
            "{nom} has {n} exploited flaw(s) in CISA's catalog (latest added {d}); nothing says whether your version has any."
        ),
        None => trf!(
            "{nom} compte {n} faille(s) exploitée(s) au catalogue de la CISA ; rien ne dit si votre version en a.",
            "{nom} has {n} exploited flaw(s) in CISA's catalog; nothing says whether your version has any."
        ),
    })
}

/// L'âge d'une copie, tel qu'il est montré.
fn age_montre(age: Duration) -> String {
    match age.as_secs() / 3600 {
        0 => tr!("moins d'une heure", "less than an hour").to_string(),
        h @ 1..48 => trf!("{h} h", "{h} h"),
        h => trf!("{} jours", "{} days", h / 24),
    }
}

/// D'où viennent les verdicts, leurs licences, et ce qui part de l'ordinateur (rien de lui).
pub(crate) fn mention(age: Option<Duration>) -> String {
    let copies = age.map_or_else(String::new, |a| {
        trf!(" ; copies de {}", "; copies {} old", age_montre(a))
    });
    let epss = classement_epss::mention();
    trf!(
        "Versions : sites des éditeurs, endoflife.date (MIT), formules de Homebrew (BSD-2-Clause) pour 7-Zip et PuTTY ; avis de Mozilla (MPL-2.0) ; failles exploitées : CISA KEV (CC0) ; {epss}. Fichiers publics téléchargés en entier, les mêmes pour tous : rien de cet ordinateur n'est envoyé{copies}. Couper : vanguard parametres versions-logiciels non.",
        "Versions: publishers' sites, endoflife.date (MIT), Homebrew formulae (BSD-2-Clause) for 7-Zip and PuTTY; Mozilla advisories (MPL-2.0); exploited flaws: CISA KEV (CC0); {epss}. Public files downloaded in full, the same for everyone: nothing about this computer is sent{copies}. Turn off: vanguard settings software-versions no."
    )
}

/// La mention, courte, reprise au bilan.
fn mention_bilan() -> &'static str {
    tr!(
        "Versions : sites des éditeurs, endoflife.date et Homebrew ; failles : catalogue de la CISA. Détail : vanguard logiciels-perimes",
        "Versions: publishers' sites, endoflife.date and Homebrew; flaws: CISA's catalog. Details: vanguard outdated-software"
    )
}

/// Les réserves du classement EPSS, à la suite des failles qu'il range (« » sans réserve) : chacune une phrase finie,
/// qui nomme déjà l'EPSS (jamais « Réserve EPSS : classement EPSS… », ni « ?. »).
fn reserves_epss(b: &Bilan) -> String {
    use crate::protection::classement_epss::{majuscule, phrase};
    b.epss.iter().fold(String::new(), |mut texte, r| {
        texte.push(' ');
        texte.push_str(&phrase(&majuscule(r)));
        texte
    })
}

/// Les réserves du catalogue de la CISA (copie vieille, liste refusée ou figée), à la suite de ce qu'il juge (« » sans
/// réserve), comme celles de l'EPSS (`reserves_epss`) : une faille exploitée absente d'une copie sous réserve ne prouve
/// rien, et c'est dit. Le constat « À jour » ne les porte pas : il se juge par la version seule, pas par le catalogue
/// (ses réserves vont à la couverture et à l'écran).
fn reserves_kev(b: &Bilan) -> String {
    use crate::protection::classement_epss::{majuscule, phrase};
    match &b.kev {
        Ok(c) if !c.reserves.is_empty() => format!(
            " {}",
            phrase(&majuscule(&trf!(
                "failles exploitées (catalogue de la CISA) sous réserve : {}",
                "exploited flaws (CISA catalog) with a caveat: {}",
                c.reserves.join(tr!(" ; ", "; "))
            )))
        ),
        _ => String::new(),
    }
}

/// Les raisons à présenter à part, en plus des alertes.
fn non_verifies(b: &Bilan) -> Vec<String> {
    b.juges
        .iter()
        .filter(|j| j.a_signaler_a_part())
        .map(ligne)
        .chain(b.non_lus.iter().map(NonLu::texte))
        .collect()
}

// ───────────────────────────── Bilan ─────────────────────────────

/// L'objet d'un constat des logiciels périmés : chaque logiciel jugé, son produit et sa version lue (« firefox@128.0 »),
/// sans langue. Une autre version encore périmée est un autre objet : déclarer normal une version ne tait jamais la
/// suivante.
fn objet_des(juges: &[&Juge], genre: &str) -> crate::modele::Objet {
    let mut tous: Vec<String> = juges
        .iter()
        .map(|j| format!("{:?}@{}", j.installe.produit, j.installe.brute).to_lowercase())
        .collect();
    tous.sort();
    tous.dedup();
    crate::modele::Objet::de(genre, &tous.join(","))
}

/// Les constats du bilan, d'après un relevé.
pub(crate) fn constats_de(b: &Bilan) -> Vec<Constat> {
    let mut constats = Vec::new();
    // Un constat critique par produit, chacun avec sa façon de se mettre à jour.
    for (produit, manuel) in [
        (
            Produit::Firefox,
            tr!(
                "Mettre Firefox à jour : Menu › Aide › À propos de Firefox ; sinon le réinstaller depuis mozilla.org",
                "Update Firefox: Menu › Help › About Firefox; otherwise reinstall it from mozilla.org"
            ),
        ),
        (
            Produit::Edge,
            tr!(
                "Mettre Edge à jour : Menu › Aide et commentaires › À propos de Microsoft Edge ; sinon le réinstaller depuis microsoft.com/edge",
                "Update Edge: Menu › Help and feedback › About Microsoft Edge; otherwise reinstall it from microsoft.com/edge"
            ),
        ),
    ] {
        let juges: Vec<&Juge> = b
            .juges
            .iter()
            .filter(|j| j.touche() && j.installe.produit == produit)
            .collect();
        let touches: Vec<String> = juges.iter().map(|j| ligne(j)).collect();
        if !touches.is_empty() {
            constats.push(
                alerte(
                    CAT,
                    Niveau::Critique,
                    format!(
                        "{}{}{} {}",
                        touches.join(" "),
                        reserves_kev(b),
                        reserves_epss(b),
                        mention_bilan()
                    ),
                )
                .avec_objet(objet_des(&juges, "exploite"))
                .manuel(manuel, &[]),
            );
        }
    }
    let depasses: Vec<&Juge> = b.juges.iter().filter(|j| j.depasse()).collect();
    if !depasses.is_empty() {
        let lignes: Vec<String> = depasses.iter().map(|j| ligne(j)).collect();
        let mut message = trf!(
            "{} logiciel(s) pas à jour : {}.",
            "{} outdated program(s): {}.",
            depasses.len(),
            resume(&lignes, 5, " ; ")
        );
        match &b.kev {
            Ok(Catalogue { failles: kev, .. }) => {
                let plus_expose = depasses
                    .iter()
                    .map(|j| (exposition(j.installe.produit, kev).0, j.installe.produit))
                    .max_by_key(|(n, _)| *n);
                if let Some(t) = plus_expose.and_then(|(_, p)| ligne_kev(p, kev)) {
                    message = format!("{message} {t}");
                }
            }
            Err(r) => {
                message += &trf!(
                    " Failles exploitées (catalogue de la CISA) pas vérifiées : {r}.",
                    " Exploited flaws (CISA catalog) not checked: {r}."
                );
            }
        }
        message += &reserves_kev(b);
        constats.push(
            alerte(CAT, Niveau::Moyen, format!("{message} {}", mention_bilan()))
                .avec_objet(objet_des(&depasses, "perimes"))
                .manuel(
                tr!(
                    "Ouvrir chacun, puis Aide › À propos (navigateurs) ou Fichier › Compte › Options de mise à jour (Office) ; sinon le réinstaller depuis le site de son éditeur. Détail : vanguard logiciels-perimes",
                    "Open each one, then Help › About (browsers) or File › Account › Update Options (Office); otherwise reinstall it from its publisher's site. Details: vanguard outdated-software"
                ),
                &[],
            ),
        );
    }
    for j in b.juges.iter().filter(|j| !j.touche()) {
        if let Some(jours) = j.vieux {
            constats.push(crate::machine::fin_de_support::constat_navigateur(
                j.installe.produit.nom(),
                jours,
            ));
        }
    }
    let alertes = !constats.is_empty();
    let a_jour: Vec<String> = b
        .juges
        .iter()
        .filter(|j| j.a_jour())
        .map(|j| nomme(&j.installe))
        .collect();
    if !alertes && !a_jour.is_empty() {
        constats.push(ok(
            CAT,
            trf!(
                "À jour : {}. {}",
                "Up to date: {}. {}",
                resume(&a_jour, 5, ", "),
                mention_bilan()
            ),
        ));
    }
    let raisons = non_verifies(b);
    if !alertes && b.juges.is_empty() && b.non_lus.is_empty() {
        constats.push(ok(CAT, aucun()));
    }
    if !raisons.is_empty() {
        let texte = resume(&raisons, 5, " ; ");
        // Un déploiement en cours (Edge, Office) est un état passager de la machine : typé `Raison::EnCours`, que le
        // journal des erreurs tait, mais seulement quand c'est la seule chose non vérifiée ; sinon la raison reste non
        // précisée et le constat est noté. Toujours un seul constat : le bilan, la note et la couverture ne changent pas.
        let seulement_en_cours = b.non_lus.is_empty()
            && b.juges
                .iter()
                .filter(|j| j.a_signaler_a_part())
                .all(|j| matches!(j.verdict, Verdict::EnCours(_)));
        constats.push(if seulement_en_cours {
            impossible_par(
                CAT,
                crate::modele::Raison::EnCours(texte.clone()),
                trf!("Impossible de vérifier ({texte}).", "Could not check ({texte})."),
            )
        } else {
            impossible(CAT, &texte)
        });
    }
    constats
}

pub(super) fn aucun() -> &'static str {
    tr!(
        "Aucun des logiciels suivis (navigateurs, Office, Acrobat, Java, 7-Zip, PuTTY, Slack) aux emplacements connus ; un logiciel portable ou installé ailleurs n'est pas vu.",
        "None of the followed programs (browsers, Office, Acrobat, Java, 7-Zip, PuTTY, Slack) in the usual places; a portable program or one installed elsewhere is not seen."
    )
}

// ───────────────────────────── Écran ─────────────────────────────

/// L'écran, d'après un relevé.
#[cfg(test)]
fn ecran(b: &Bilan) {
    entete();
    corps(b);
}

/// Le titre et ce que l'écran fait.
fn entete() {
    titre(tr!("Logiciels pas à jour", "Outdated software"));
    for l in envelopper(
        tr!(
            "La version installée des navigateurs, d'Office, d'Acrobat, de Java, de 7-Zip, de PuTTY et de Slack, comparée à la dernière publiée. Lecture seule : rien n'est mis à jour ici.",
            "The installed version of browsers, Office, Acrobat, Java, 7-Zip, PuTTY and Slack, compared with the latest published. Read-only: nothing is updated here."
        ),
        LARGEUR - 2,
    ) {
        println!("  {l}");
    }
}

/// Les logiciels jugés, ce qui n'a pas été vérifié, et d'où viennent les verdicts.
fn corps(b: &Bilan) {
    println!();
    let lieu = |i: &Installe| afficher_aligne("      ", &chemin_affichable(&i.lieu), 6, GRIS);
    for j in b.juges.iter().filter(|j| j.touche()) {
        afficher_aligne(&format!("  {}✖{RESET} ", couleur(Niveau::Critique)), &ligne(j), 4, "");
        lieu(&j.installe);
    }
    let reserves = format!("{}{}", reserves_kev(b), reserves_epss(b));
    if !reserves.is_empty() {
        afficher_aligne(
            &format!("  {}⚠{RESET} ", couleur(Niveau::Moyen)),
            reserves.trim_start(),
            4,
            "",
        );
    }
    for j in b
        .juges
        .iter()
        .filter(|j| j.depasse() || (!j.touche() && j.vieux.is_some()))
    {
        afficher_aligne(&format!("  {}⚠{RESET} ", couleur(Niveau::Moyen)), &ligne(j), 4, "");
        lieu(&j.installe);
        if j.depasse()
            && let Ok(c) = &b.kev
            && let Some(t) = ligne_kev(j.installe.produit, &c.failles)
        {
            afficher_aligne("      ", &t, 6, GRIS);
        }
    }
    let a_jour: Vec<String> = b.juges.iter().filter(|j| j.a_jour()).map(ligne).collect();
    if !a_jour.is_empty() {
        afficher_aligne(
            &format!("  {VERT}✔{RESET} "),
            &trf!("À jour : {}", "Up to date: {}", a_jour.join(", ")),
            4,
            "",
        );
    }
    if b.juges.is_empty() && b.non_lus.is_empty() {
        afficher_aligne(&format!("  {VERT}✔{RESET} "), aucun(), 4, "");
    }
    for r in reserves_failles(b) {
        afficher_aligne(
            &format!("  {GRIS}?{RESET} "),
            &trf!("Failles non vérifiées : {r}", "Flaws not checked: {r}"),
            4,
            GRIS,
        );
    }
    let raisons = non_verifies(b);
    if !raisons.is_empty() {
        afficher_aligne(
            &format!("  {GRIS}?{RESET} "),
            &trf!("Non vérifiés : {}", "Not checked: {}", raisons.join(" ; ")),
            4,
            GRIS,
        );
    }
    println!();
    afficher_aligne(
        "  ",
        tr!(
            "Pour mettre à jour : ouvrir le logiciel (Aide › À propos pour un navigateur), ou Cet ordinateur › Mises à jour du système (vanguard mises-a-jour).",
            "To update: open the program (Help › About for a browser), or This computer › System updates (vanguard updates)."
        ),
        2,
        GRIS,
    );
    afficher_aligne("  ", &mention(b.age), 2, DISCRET);
    if !b.manques.is_empty() {
        afficher_aligne(
            "  ",
            &trf!(
                "Copies d'avant gardées : {}",
                "Previous copies kept: {}",
                b.manques.join(" ; ")
            ),
            2,
            DISCRET,
        );
    }
}

// ───────────────────────────── Lectures ─────────────────────────────

/// L'âge, en jours, du fichier qui change à chaque mise à jour d'un navigateur : son exécutable.
#[cfg(windows)]
fn age_fichier(i: &Installe) -> Option<u64> {
    let exe = match i.produit {
        Produit::Chrome => "chrome.exe",
        Produit::Edge => "msedge.exe",
        Produit::Brave => "brave.exe",
        Produit::Firefox => "firefox.exe",
        _ => return None,
    };
    crate::machine::fin_de_support::age_jours(&i.lieu.join(exe))
}

/// Le relevé de cet ordinateur : l'inventaire, les sources et le catalogue de la CISA lus en même temps (une minute
/// au pire), puis chaque logiciel jugé.
#[cfg(windows)]
fn relever() -> Bilan {
    use super::sources::{self, Systeme};
    let systeme = Systeme::Windows;
    let coupure = sources::coupure();
    let (inventaire, releve, kev) = std::thread::scope(|portee| {
        let releve = crate::socle::fil::dans_ou_ici(portee, "perimes-sources", || sources::rafraichir(systeme));
        let kev = crate::socle::fil::dans_ou_ici(portee, "kev", || {
            crate::protection::kev::catalogue_selon(coupure.as_deref()).map_err(String::from)
        });
        #[cfg(windows)]
        let inventaire = super::windows::inventaire();
        let releve = releve
            .join()
            .unwrap_or_else(|_| sources::Releve { sources: Vec::new() });
        let kev = kev
            .join()
            .unwrap_or_else(|_| Err(tr!("lecture interrompue", "reading interrupted").to_string()));
        (inventaire, releve, kev)
    });
    let faits = Faits::de(&releve, systeme, chrono::Utc::now().naive_utc());
    let mut age: Option<Duration> = None;
    let mut manques: Vec<String> = Vec::new();
    for (_, copie) in &releve.sources {
        if let Ok(c) = copie {
            age = Some(age.map_or(c.age, |a| a.max(c.age)));
            if let Some(m) = &c.manque
                && !manques.contains(m)
            {
                manques.push(m.clone());
            }
        }
    }
    let mut juges = juger_tout(inventaire.installes, &faits, &kev, &age_fichier);
    // L'EPSS seulement pour les failles déjà jugées (aucune CVE : rien ne part), sous la même coupure.
    let epss = classement_epss::classement_selon(coupure.as_deref(), &cves_jugees(&juges)).map_err(String::from);
    let epss = classer(&mut juges, &epss);
    Bilan {
        juges,
        non_lus: inventaire.non_lus,
        kev,
        age,
        manques,
        epss,
    }
}

/// `vanguard logiciels-perimes`.
#[cfg(windows)]
pub(crate) fn afficher() {
    entete();
    afficher_aligne(
        "  ",
        tr!(
            "Lecture des versions installées et publiées (une minute au plus)…",
            "Reading installed and published versions (one minute at most)…"
        ),
        2,
        GRIS,
    );
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let b = relever();
    crate::modele::resultat::verser(&super::resultat::resultat(&b, debut));
    corps(&b);
}

/// Le relevé jugé en résultat, versé au rapport et au journal (`--json`).
#[cfg(windows)]
pub(super) fn resultat_verse(
    debut: (chrono::DateTime<chrono::Utc>, std::time::Instant),
) -> crate::modele::resultat::Resultat {
    let r = super::resultat::resultat(&relever(), debut);
    crate::modele::resultat::verser(&r);
    r
}

/// Les constats du bilan : le même relevé que l'écran (téléchargé une fois par jour, sauf réglage coupé).
#[cfg(windows)]
pub(crate) fn constats() -> Vec<Constat> {
    constats_de(&relever())
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::protection::perimes::inventaire::{Branche, Plateforme};
    use crate::protection::perimes::sources::Systeme;
    use crate::protection::perimes::verdicts::{Lu, tests::faits};

    fn kev() -> Vec<Exploitee> {
        crate::protection::kev::analyser(include_bytes!("../../../assets/essais/kev-extrait.json")).unwrap()
    }

    /// La copie réduite du catalogue, sans réserve.
    fn catalogue() -> Catalogue {
        Catalogue {
            failles: kev(),
            reserves: Vec::new(),
            genres: Vec::new(),
            meme_hors_ligne: false,
        }
    }

    fn installe(produit: Produit, version: &str, branche: Branche) -> Installe {
        let normale = match produit {
            Produit::Firefox => super::super::version::firefox(version),
            Produit::Java(_) => super::super::version::java_release(version),
            _ => Version::lire(version),
        };
        let mut i = Installe::nouveau(produit, version, normale, Path::new(r"C:\\Program Files\\Essai"));
        i.branche = branche;
        i.plateforme = Plateforme::X64;
        i
    }

    /// Les couples exacts du catalogue, sur une copie réduite du vrai : Chrome for Android, l'ancien Edge et WordPad
    /// écartés.
    #[test]
    fn rapprochement_du_catalogue() {
        let kev = kev();
        let n = |p| exposition(p, &kev).0;
        assert_eq!(n(Produit::Chrome), 3);
        assert_eq!(n(Produit::Edge), 3);
        assert_eq!(n(Produit::Firefox), 3);
        assert_eq!(n(Produit::Office), 2);
        assert_eq!(n(Produit::Reader), 2);
        assert_eq!(n(Produit::Acrobat), 2);
        assert_eq!(n(Produit::Java(super::super::produits::Distribution::Temurin)), 2);
        assert_eq!(n(Produit::Brave), 0);
        assert_eq!(n(Produit::SevenZip), 1);
        assert_eq!(n(Produit::PuTTY), 0);
        // Slack embarque Chromium, mais les failles de Chromium ne se reportent pas sur lui.
        assert_eq!(n(Produit::Slack), 0);
        assert!(ligne_kev(Produit::SevenZip, &kev).is_some_and(|t| t.starts_with("7-Zip compte 1")));
        assert_eq!(
            exposition(Produit::Chrome, &kev).1,
            chrono::NaiveDate::from_ymd_opt(2026, 9, 9)
        );
        let t = ligne_kev(Produit::Edge, &kev).unwrap();
        assert!(t.contains("Edge") && t.contains('3') && t.contains("2026-09-09"), "{t}");
        assert!(ligne_kev(Produit::Brave, &kev).is_none());
    }

    /// Un index des avis inventé : la CVE de Firefox du catalogue (CVE-2024-9680) corrigée en 131.0.2 et ESR 128.3.1.
    fn faits_avec_avis() -> Faits {
        let mut f = faits(Systeme::Windows);
        let mut index = mozilla_avis::Index::default();
        let avis = mozilla_avis::avis(
            "mfsa.yml",
            b"fixed_in:\n- Firefox 131.0.2\n- Firefox ESR 128.3.1\nadvisories:\n  CVE-2024-9680:\n",
        )
        .unwrap();
        index.ajouter(&avis);
        f.avis = Ok(Lu {
            valeur: index,
            age: Duration::ZERO,
        });
        f
    }

    #[test]
    fn firefox_faille_par_faille() {
        let f = faits_avec_avis();
        let kev = Ok(catalogue());
        let jugés = juger_tout(
            vec![
                installe(Produit::Firefox, "131.0.1", Branche::Release),
                installe(Produit::Firefox, "128.3.1", Branche::Esr),
                installe(Produit::Firefox, "158.0.1", Branche::Inconnue),
            ],
            &f,
            &kev,
            &|_| None,
        );
        assert_eq!(
            jugés[0].failles,
            [("CVE-2024-9680".to_string(), Version::lire("131.0.2").unwrap())]
        );
        // Les deux autres failles de Firefox de la copie n'ont pas d'avis ici : dites non jugées.
        assert!(
            jugés[0]
                .failles_non_jugees
                .as_deref()
                .is_some_and(|t| t.starts_with('2'))
        );
        assert_eq!(jugés[1].failles, []);
        assert!(jugés[2].failles.is_empty() && jugés[2].a_jour());
        let t = ligne(&jugés[0]);
        assert!(
            t.contains("CVE-2024-9680") && t.contains("131.0.2") && t.contains("antérieure"),
            "{t}"
        );
        // Sans l'archive : la version seule, et pourquoi pas faille par faille.
        let sans = juger_tout(
            vec![installe(Produit::Firefox, "131.0.1", Branche::Release)],
            &faits(Systeme::Windows),
            &kev,
            &|_| None,
        );
        assert!(sans[0].failles.is_empty() && sans[0].depasse());
        assert!(
            sans[0]
                .failles_non_jugees
                .as_deref()
                .is_some_and(|t| t.contains("Mozilla"))
        );
    }

    /// Edge faille par faille, sur une liste de Microsoft inventée qui dit corrigée dans la 156 une faille de
    /// Chromium de la copie réduite du catalogue : antérieure au correctif, critique, à part de Firefox et avec sa
    /// propre façon de se mettre à jour ; l'Extended Stable n'est jamais jugé ainsi.
    #[test]
    fn edge_faille_par_faille() {
        use crate::protection::perimes::sources::editeurs::CorrectifEdge;
        let mut f = faits_avec_avis();
        if let Ok(lu) = &mut f.edge {
            lu.valeur[0].correctifs = vec![
                CorrectifEdge {
                    version: Version::lire("156.0.4314.42").unwrap(),
                    cves: Some(vec!["CVE-2099-0001".into(), "CVE-2026-87491".into()]),
                },
                CorrectifEdge {
                    version: Version::lire("155.0.4283.61").unwrap(),
                    cves: None,
                },
            ];
        }
        let kev = Ok(catalogue());
        let jugés = juger_tout(
            vec![
                installe(Produit::Edge, "153.0.1.2", Branche::Inconnue),
                installe(Produit::Edge, "153.0.1.2", Branche::Canal("extended".into())),
                installe(Produit::Firefox, "131.0.1", Branche::Release),
                installe(Produit::Edge, "156.0.4314.42", Branche::Inconnue),
            ],
            &f,
            &kev,
            &|_| None,
        );
        assert_eq!(
            jugés[0].failles,
            [("CVE-2026-87491".to_string(), Version::lire("156.0.4314.42").unwrap())]
        );
        assert!(
            jugés[0]
                .failles_non_jugees
                .as_deref()
                .is_some_and(|t| t.contains("Microsoft"))
        );
        assert!(jugés[3].failles_non_jugees.is_none());
        assert!(jugés[1].failles.is_empty() && jugés[1].failles_non_jugees.is_none());
        assert!(jugés[3].failles.is_empty() && jugés[3].a_jour());
        let t = ligne(&jugés[0]);
        assert!(
            t.contains("CVE-2026-87491") && t.contains("Edge 156.0.4314.42") && t.contains("antérieure"),
            "{t}"
        );
        let b = Bilan {
            juges: jugés,
            non_lus: vec![],
            kev,
            age: None,
            manques: vec![],
            epss: vec![],
        };
        assert!(
            resultat_du(&b)
                .couverture
                .non_verifies
                .iter()
                .any(|r| r.contains("Edge") && r.contains("Microsoft"))
        );
        let c = constats_de(&b);
        let critiques: Vec<&Constat> = c.iter().filter(|c| c.probleme == Some(Niveau::Critique)).collect();
        assert_eq!(
            critiques.len(),
            2,
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        assert!(critiques[0].message.contains("Firefox") && !critiques[0].message.contains("Edge 1"));
        assert!(critiques[1].message.contains("Microsoft Edge 153.0.1.2"));
        // Sans le catalogue : pas faille par faille, et pourquoi.
        let sans = juger_tout(
            vec![installe(Produit::Edge, "153.0.1.2", Branche::Inconnue)],
            &f,
            &Err("pas d'Internet ?".into()),
            &|_| None,
        );
        assert!(sans[0].failles.is_empty() && sans[0].depasse());
        assert!(
            sans[0]
                .failles_non_jugees
                .as_deref()
                .is_some_and(|t| t.contains("CISA"))
        );
    }

    fn bilan(installes: Vec<Installe>, non_lus: Vec<NonLu>, age_fichier: &dyn Fn(&Installe) -> Option<u64>) -> Bilan {
        let f = faits_avec_avis();
        let kev = Ok(catalogue());
        Bilan {
            juges: juger_tout(installes, &f, &kev, age_fichier),
            non_lus,
            kev,
            age: Some(Duration::from_hours(3)),
            manques: vec!["pas d'Internet ?".into()],
            epss: vec![],
        }
    }

    fn resultat_du(b: &Bilan) -> crate::modele::resultat::Resultat {
        super::super::resultat::resultat(b, (chrono::Utc::now(), std::time::Instant::now()))
    }

    #[test]
    fn alerte_age_sans_comparaison() {
        let b = bilan(
            vec![installe(Produit::Edge, "150.0.1.2", Branche::Canal("extended".into()))],
            vec![],
            &|_| Some(90),
        );
        let r = resultat_du(&b);
        assert_eq!(r.constats.len(), 1);
        assert_eq!(r.verdict(), "probleme");
        assert_eq!(r.couverture.verifies, 0);
        assert!(r.couverture.non_verifies.iter().any(|t| t.contains("Extended")));
    }

    #[test]
    fn avis_manquants_sur_version_a_jour() {
        let mut b = bilan(vec![], vec![], &|_| None);
        b.juges = juger_tout(
            vec![installe(Produit::Firefox, "158.0.1", Branche::Release)],
            &faits(Systeme::Windows),
            &b.kev,
            &|_| None,
        );
        assert!(b.juges[0].a_jour());
        assert_eq!(reserves_failles(&b).len(), 1);
        ecran(&b);
        let r = resultat_du(&b);
        assert_eq!(r.couverture.verifies, 1);
        assert_eq!(r.verdict(), "non-verifie");
        assert!(
            r.couverture
                .non_verifies
                .iter()
                .any(|t| t.contains("Firefox") && t.contains("Mozilla"))
        );
    }

    #[test]
    fn alerte_et_avis_manquants() {
        let mut b = bilan(
            vec![installe(Produit::Firefox, "131.0.1", Branche::Release)],
            vec![],
            &|_| None,
        );
        ecran(&b);
        let r = resultat_du(&b);
        assert_eq!(r.verdict(), "probleme");
        assert!(
            r.couverture
                .non_verifies
                .iter()
                .any(|t| t.contains("2 faille") && t.contains("Mozilla"))
        );
        b.juges[0].verdict = Verdict::NonVerifie("version inconnue".into());
        ecran(&b);
        assert!(ligne(&b.juges[0]).contains("version inconnue"));
        let r = resultat_du(&b);
        assert_eq!(r.couverture.verifies, 0);
        assert!(r.couverture.non_verifies.iter().any(|t| t.contains("version inconnue")));
        assert_eq!(r.constats.len(), 1);
        assert_eq!(r.constats[0].niveau, Some(Niveau::Critique));
    }

    #[test]
    fn catalogue_non_lu_dit_une_fois() {
        let verifier = || {
            let mut b = bilan(vec![], vec![], &|_| None);
            b.kev = Err("indisponible".to_string());
            b.juges = juger_tout(
                vec![
                    installe(Produit::Firefox, "158.0.1", Branche::Release),
                    installe(Produit::Edge, "156.0.4314.42", Branche::Inconnue),
                ],
                &faits_avec_avis(),
                &b.kev,
                &|_| None,
            );
            ecran(&b);
            let r = resultat_du(&b);
            assert_eq!(r.couverture.verifies, 2);
            assert_eq!(r.verdict(), "non-verifie");
            assert_eq!(
                r.couverture
                    .non_verifies
                    .iter()
                    .filter(|t| t.contains("indisponible"))
                    .count(),
                1
            );
            b.juges.clear();
            assert!(
                resultat_du(&b)
                    .couverture
                    .non_verifies
                    .iter()
                    .any(|t| t.contains("indisponible"))
            );
        };
        verifier();
        crate::langue::en_anglais(verifier);
    }

    /// Campagne FM, run 1, point 6 : les réserves du catalogue de la CISA (copie vieille, liste refusée ou figée) sont
    /// dites comme celles de l'EPSS, avec les failles exploitées critiques et dans le constat des logiciels dépassés
    /// (déjà moyens ou plus : le catalogue ne pouvait que les monter), jamais tues ; « à jour » se juge par la version.
    #[test]
    fn reserves_du_catalogue_dites() {
        let mut b = bilan(
            vec![
                installe(Produit::Chrome, "150.0.1.2", Branche::Release),
                installe(Produit::Firefox, "131.0.1", Branche::Release),
            ],
            vec![],
            &|_| None,
        );
        let reserve = "copie du catalogue vieille de 3 jours (pas rafraîchie) : les derniers ajouts peuvent manquer";
        let sans = constats_de(&b);
        assert!(sans.iter().all(|c| !c.message.contains("sous réserve")));
        if let Ok(c) = &mut b.kev {
            c.reserves = vec![reserve.to_string()];
        }
        let c = constats_de(&b);
        let attendu = format!("Failles exploitées (catalogue de la CISA) sous réserve : {reserve}.");
        for niveau in [Niveau::Critique, Niveau::Moyen] {
            let k = c.iter().find(|c| c.probleme == Some(niveau)).unwrap();
            assert!(k.message.contains(&attendu), "{}", k.message);
        }
        let en = crate::langue::en_anglais(|| constats_de(&b));
        assert!(
            en.iter().filter(|c| c.probleme >= Some(Niveau::Moyen)).all(|c| c
                .message
                .contains("Exploited flaws (CISA catalog) with a caveat: copie")),
            "{:?}",
            en.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
    }

    #[test]
    fn constats_du_bilan() {
        // Tout à jour : un seul « ok » qui les nomme.
        let b = bilan(
            vec![
                installe(Produit::Chrome, "156.0.8078.48", Branche::Release),
                installe(
                    Produit::Java(super::super::produits::Distribution::Temurin),
                    "21.0.13",
                    Branche::Release,
                ),
            ],
            vec![],
            &|_| None,
        );
        let c = constats_de(&b);
        assert_eq!(c.len(), 1);
        assert!(c[0].probleme.is_none() && c[0].message.contains("Google Chrome 156.0.8078.48"));
        // Dépassés : un seul constat moyen, avec le plus exposé au catalogue ; Firefox antérieur au correctif d'une
        // faille exploitée : critique à part ; non vérifiés et comptes non lus : un seul « impossible ».
        let mut chrome = installe(Produit::Chrome, "150.0.1.2", Branche::Release);
        chrome.compte = Some("alice".into());
        let b = bilan(
            vec![
                chrome,
                installe(Produit::Reader, "26.1.21662", Branche::Release),
                installe(Produit::Firefox, "131.0.1", Branche::Release),
                installe(Produit::Edge, "150.0.1.2", Branche::Canal("extended".into())),
                installe(Produit::Acrobat, "24.1.30200", Branche::Classic),
            ],
            vec![NonLu::Comptes(2)],
            &|_| Some(10),
        );
        let c = constats_de(&b);
        let niveaux: Vec<Option<Niveau>> = c.iter().map(|c| c.probleme).collect();
        assert_eq!(
            niveaux,
            [Some(Niveau::Critique), Some(Niveau::Moyen), Some(Niveau::Info)],
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        assert!(c[0].message.contains("CVE-2024-9680"));
        assert!(c[1].message.starts_with("2 logiciel(s)"), "{}", c[1].message);
        assert!(c[1].message.contains("(compte alice)") && c[1].message.contains("Chrome et Chromium compte 3"));
        assert!(
            !c[1].message.contains("Firefox"),
            "Firefox est dans le constat critique"
        );
        assert!(!c[2].verifie && c[2].message.contains("Extended") && c[2].message.contains("Classic"));
        assert!(c[2].message.contains("2 autre(s) compte(s)"));
        // Un navigateur non comparé mais vieux de 90 jours : le constat de la fin de support, un seul.
        let b = bilan(
            vec![installe(Produit::Edge, "150.0.1.2", Branche::Canal("extended".into()))],
            vec![],
            &|_| Some(90),
        );
        let c = constats_de(&b);
        assert_eq!(c.len(), 1, "{:?}", c.iter().map(|c| &c.message).collect::<Vec<_>>());
        assert!(c[0].categorie == "Navigateur" && c[0].message.contains("90"));
        // Un inventaire vide ne vaut « aucun » que si tous les emplacements ont pu être lus.
        let c = constats_de(&bilan(vec![], vec![], &|_| None));
        assert!(c.len() == 1 && c[0].message.contains("portable"));
        let incomplet = bilan(vec![], vec![NonLu::Comptes(1)], &|_| None);
        let c = constats_de(&incomplet);
        assert_eq!(c.len(), 1);
        assert!(!c[0].verifie && c[0].message.contains("compte") && !c[0].message.contains("Aucun"));
        ecran(&incomplet);
        // Seulement des non vérifiés : jamais « ok ».
        let c = constats_de(&bilan(
            vec![installe(Produit::Office, "16.0.1.2", Branche::Inconnue)],
            vec![],
            &|_| None,
        ));
        assert!(c.len() == 1 && !c[0].verifie);
    }

    /// Un déploiement en cours (Edge, Office), seul non vérifié : le même constat « impossible », typé `EnCours` pour
    /// que le journal des erreurs le taise. Avec autre chose de non vérifié, la raison reste non précisée (notée). Le
    /// nombre de constats, leur message et la couverture ne changent pas.
    #[test]
    fn deploiement_en_cours_type_a_part() {
        use crate::modele::{Etat, Raison};
        let office = || installe(Produit::Office, "16.0.1.2", Branche::Inconnue);
        let en_cours = || Verdict::EnCours("déploiement de la 16.0.9 en cours".into());
        let mut b = bilan(vec![office()], vec![], &|_| None);
        b.juges[0].verdict = en_cours();
        let c = constats_de(&b);
        assert_eq!(c.len(), 1, "{:?}", c.iter().map(|c| &c.message).collect::<Vec<_>>());
        assert!(!c[0].verifie && c[0].probleme == Some(Niveau::Info));
        assert!(
            matches!(c[0].etat(), Etat::NonVerifie(Raison::EnCours(_))),
            "{:?}",
            c[0].etat()
        );
        assert!(c[0].message.contains("16.0.9"), "{}", c[0].message);
        assert_eq!(non_verifies(&b).len(), 1);
        assert!(!b.juges[0].a_jour() && b.juges[0].a_signaler_a_part());
        // Un autre logiciel non vérifié pour une autre raison : un seul constat, raison non précisée.
        let mut b = bilan(vec![office(), office()], vec![], &|_| None);
        b.juges[0].verdict = en_cours();
        let c = constats_de(&b);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].etat(), Etat::NonVerifie(Raison::NonPrecisee));
        assert_eq!(non_verifies(&b).len(), 2);
        // Des comptes non lus : pareil.
        let mut b = bilan(vec![office()], vec![NonLu::Comptes(1)], &|_| None);
        b.juges[0].verdict = en_cours();
        let c = constats_de(&b);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].etat(), Etat::NonVerifie(Raison::NonPrecisee));
    }

    /// Sur de vraies copies, gardées à la main hors du dépôt (jamais versionnées : sources sans licence publiée ou
    /// MPL-2.0), si `VANGUARD_ESSAI_PERIMES` donne leur dossier : `firefox_versions.json`, `products` (Edge),
    /// `OfficeReleases`, `chrome-win-stable.json`, `foundation-security-advisories.tar.gz`, `kev.json`, et s'ils y
    /// est `slack-windows.json`. Sans lui, rien.
    #[test]
    fn vraies_copies_si_presentes() {
        use crate::protection::perimes::sources::editeurs;
        let Some(dossier) = std::env::var_os("VANGUARD_ESSAI_PERIMES").map(std::path::PathBuf::from) else {
            return crate::essais::saute("VANGUARD_ESSAI_PERIMES non donné");
        };
        let lire = |nom: &str| std::fs::read(dossier.join(nom)).unwrap();
        let ff = editeurs::firefox(&lire("firefox_versions.json")).unwrap();
        assert!(ff.release.majeur() > 100 && !ff.esr.is_empty());
        assert!(
            editeurs::edge(&lire("products"))
                .unwrap()
                .iter()
                .any(|e| e.plateforme == "Windows")
        );
        // Chaque Edge Stable de Windows a sa liste de CVE corrigées, lue à leur forme. Une liste vide est un vrai état
        // de la source : une mise à jour sans correctif de sécurité (157.0.4341.60, 15 nov. 2026). Un champ disparu ou
        // une CVE à une autre forme donne `None`, refusé ici.
        let edge = editeurs::edge(&lire("products")).unwrap();
        for e in edge.iter().filter(|e| e.plateforme == "Windows") {
            assert!(e.correctifs.iter().all(|c| c.cves.is_some()), "{e:?}");
        }
        let office = editeurs::office(&lire("OfficeReleases")).unwrap();
        assert!(office.iter().all(|c| !c.guids.is_empty()), "chaque canal a son GUID");
        assert!(editeurs::chrome(&lire("chrome-win-stable.json"), "win", "stable").is_some());
        if let Ok(o) = std::fs::read(dossier.join("slack-windows.json")) {
            assert!(editeurs::slack(&o, "win32").is_some());
        }
        let tar =
            crate::archives::gzip::degzip_controle(&lire("foundation-security-advisories.tar.gz"), 64 << 20).unwrap();
        let index = super::super::avis_de_l_archive(&tar).unwrap();
        let kev = crate::protection::kev::analyser(&lire("kev.json")).unwrap();
        let firefox: Vec<&Exploitee> = kev
            .iter()
            .filter(|e| (Produit::Firefox.fiche().kev)(&e.editeur, &e.produit))
            .collect();
        let connues = firefox.iter().filter(|e| index.cves.contains_key(&e.cve)).count();
        println!(
            "{} avis ; {connues} des {} failles exploitées de Firefox dans l'index",
            index.avis,
            firefox.len()
        );
        assert!(index.avis > 1000 && connues * 2 > firefox.len());
        // Le Firefox d'aujourd'hui n'est antérieur à aucun correctif ; un Firefox 115.0 l'est.
        let jugés = |v: &str| {
            let v = Version::lire(v).unwrap();
            firefox
                .iter()
                .filter(|e| {
                    matches!(
                        mozilla_avis::juger(&index, &e.cve, v, mozilla_avis::BrancheFx::Release),
                        Jugement::Anterieure(_)
                    )
                })
                .count()
        };
        assert_eq!(jugés(&ff.release.to_string()), 0);
        assert!(jugés("115.0") > 0);
    }

    /// L'écran se dessine pour chaque cas sans paniquer ; la mention dit les licences et que rien ne part.
    #[test]
    fn ecran_et_mention() {
        let b = bilan(
            vec![
                installe(Produit::Chrome, "150.0.1.2", Branche::Release),
                installe(Produit::Firefox, "131.0.1", Branche::Release),
                installe(Produit::Edge, "156.0.4314.42", Branche::Release),
                installe(Produit::Brave, "", Branche::Release),
            ],
            vec![NonLu::Comptes(1)],
            &|_| Some(61),
        );
        ecran(&b);
        ecran(&bilan(vec![], vec![], &|_| None));
        let m = mention(Some(Duration::from_hours(3)));
        for attendu in [
            "endoflife.date (MIT)",
            "Homebrew (BSD-2-Clause)",
            "MPL-2.0",
            "CC0",
            "rien de cet ordinateur",
            "3 h",
            "versions-logiciels non",
            "données EPSS de FIRST",
        ] {
            assert!(m.contains(attendu), "{attendu} : {m}");
        }
        assert!(mention(Some(Duration::from_hours(80))).contains("3 jours"));
        assert!(!mention(None).contains("copies"));
    }

    /// T4 : le produit et la version lus, sans langue ; une autre version est une autre clé.
    #[test]
    fn cles_sans_langue() {
        let b = bilan(
            vec![
                installe(Produit::Chrome, "150.0.1.2", Branche::Release),
                installe(Produit::Firefox, "131.0.1", Branche::Release),
            ],
            vec![],
            &|_| Some(10),
        );
        let cles = crate::machine::controler_regle("WIN-MAJ-002", || constats_de(&b));
        assert_eq!(
            cles,
            [
                "WIN-MAJ-002|exploite:firefox@131.0.1",
                "WIN-MAJ-002|perimes:chrome@150.0.1.2"
            ]
        );
    }

    /// R5 et R10 : l'EPSS range les failles déjà jugées (la plus probable nommée d'abord, son score dit) ; un EPSS
    /// forgé à 0 ne baisse rien (critique) ; sans classement, la réserve est dite au constat et dans la couverture,
    /// en français comme en anglais ; sans faille jugée, rien n'est classé ni réservé.
    #[test]
    fn epss_range_sans_rien_baisser() {
        let juges = || {
            let mut j = juger_tout(
                vec![installe(Produit::Firefox, "131.0.1", Branche::Release)],
                &faits_avec_avis(),
                &Ok(catalogue()),
                &|_| None,
            );
            let z = Version::lire("131.0.2").unwrap();
            j[0].failles = vec![
                ("CVE-2024-9680".into(), z),
                ("CVE-2099-0002".into(), z),
                ("CVE-2099-0003".into(), z),
            ];
            j
        };
        let bilan_de = |juges, epss| Bilan {
            juges,
            non_lus: vec![],
            kev: Ok(catalogue()),
            age: None,
            manques: vec![],
            epss,
        };
        let mut jg = juges();
        let scores = [("CVE-2024-9680", 0.0), ("CVE-2099-0003", 0.97)];
        let reserves = classer(&mut jg, &Ok(Classement::pour_essai(&scores, &[])));
        assert_eq!(reserves, Vec::<String>::new());
        let ordre: Vec<&str> = jg[0].failles.iter().map(|(c, _)| c.as_str()).collect();
        // Sans score, CVE-2099-0002 garde un rang neutre : devant CVE-2024-9680, connue à 0.
        assert_eq!(ordre, ["CVE-2099-0003", "CVE-2099-0002", "CVE-2024-9680"]);
        assert_eq!(jg[0].epss, Some(0.97));
        let t = ligne(&jg[0]);
        assert!(
            t.contains("CVE-2099-0003 (catalogue de la CISA, EPSS 97 % : probabilité"),
            "{t}"
        );
        let c = constats_de(&bilan_de(jg, reserves));
        assert_eq!(c[0].probleme, Some(Niveau::Critique));
        // Sans classement : l'ordre du jugement, toujours critique, la réserve dite.
        let mut jg = juges();
        let reserves = classer(&mut jg, &Err("pas d'Internet ?".into()));
        assert_eq!(reserves, ["classement EPSS non disponible : pas d'Internet ?"]);
        assert_eq!(jg[0].failles[0].0, "CVE-2024-9680");
        assert_eq!(jg[0].epss, None);
        let b = bilan_de(jg, reserves);
        let c = constats_de(&b);
        assert_eq!(c[0].probleme, Some(Niveau::Critique));
        assert!(
            c[0].message
                .contains(". Classement EPSS non disponible : pas d'Internet ? Versions : "),
            "{}",
            c[0].message
        );
        let r = super::super::resultat::resultat(&b, (chrono::Utc::now(), std::time::Instant::now()));
        assert_eq!(r.verdict(), "probleme");
        assert!(
            r.couverture
                .non_verifies
                .iter()
                .any(|n| n.starts_with("classement EPSS non disponible"))
        );
        // En anglais, sans un mot de français.
        let en = crate::langue::en_anglais(|| {
            let mut jg = juges();
            let mut reserves = classer(&mut jg, &Ok(Classement::pour_essai(&scores, &["old EPSS copy"])));
            reserves.extend(classer(&mut juges(), &Err("no Internet?".into())));
            let b = bilan_de(jg, reserves);
            (constats_de(&b)[0].message.clone(), mention(None))
        });
        assert!(
            en.0.contains("CVE-2099-0003 (CISA catalog, EPSS 97%: exploitation probability)"),
            "{}",
            en.0
        );
        assert!(
            en.0.contains(". Old EPSS copy. EPSS ranking not available: no Internet? Versions: "),
            "{}",
            en.0
        );
        let fin = &en.0[en.0.find("Old EPSS copy").unwrap()..];
        crate::protection::classement_epss::anglais_pur(fin);
        assert!(en.1.contains("EPSS data from FIRST"), "{}", en.1);
        // Aucune faille jugée : rien à classer, pas de réserve.
        let mut sans = juger_tout(
            vec![installe(Produit::Chrome, "156.0.8078.48", Branche::Release)],
            &faits_avec_avis(),
            &Ok(catalogue()),
            &|_| None,
        );
        assert!(cves_jugees(&sans).is_empty());
        assert_eq!(
            classer(&mut sans, &Err("pas d'Internet ?".into())),
            Vec::<String>::new()
        );
    }

    /// À côté d'une faille exploitée, un EPSS bas (ou forgé à 0) n'est jamais montré ; au seuil ou plus, il l'est.
    /// Une faille sans score n'est pas reléguée derrière des failles connues à 0 : elle reste nommée.
    #[test]
    fn epss_bas_jamais_montre_pres_d_une_kev() {
        let z = Version::lire("131.0.2").unwrap();
        let juges = |cves: &[&str]| {
            let mut j = juger_tout(
                vec![installe(Produit::Firefox, "131.0.1", Branche::Release)],
                &faits_avec_avis(),
                &Ok(catalogue()),
                &|_| None,
            );
            j[0].failles = cves.iter().map(|c| ((*c).to_string(), z)).collect();
            j
        };
        for (score, montre) in [(0.0, None), (0.004, None), (0.099_99, None), (0.97, Some("97 %"))] {
            let mut jg = juges(&["CVE-2024-9680"]);
            classer(&mut jg, &Ok(Classement::pour_essai(&[("CVE-2024-9680", score)], &[])));
            let (fr, en) = (ligne(&jg[0]), crate::langue::en_anglais(|| ligne(&jg[0])));
            match montre {
                None => assert!(!fr.contains("EPSS") && !en.contains("EPSS"), "{fr} / {en}"),
                Some(p) => {
                    assert!(fr.contains(&format!("EPSS {p} : probabilité")), "{fr}");
                    assert!(en.contains("EPSS 97%: exploitation probability"), "{en}");
                }
            }
        }
        // Cinq failles exploitées, quatre à 0 et une sans score (sa ligne retirée de la liste) : elle reste nommée.
        let cves = [
            "CVE-2099-0001",
            "CVE-2099-0002",
            "CVE-2099-0003",
            "CVE-2099-0004",
            "CVE-2099-0005",
        ];
        let zero: Vec<(&str, f64)> = cves[..4].iter().map(|c| (*c, 0.0)).collect();
        let mut jg = juges(&cves);
        classer(&mut jg, &Ok(Classement::pour_essai(&zero, &[])));
        let t = ligne(&jg[0]);
        assert!(t.contains("CVE-2099-0005"), "{t}");
        assert_eq!(jg[0].failles[0].0, "CVE-2099-0005");
        assert!(!t.contains("(et "), "{t}");
    }
}
