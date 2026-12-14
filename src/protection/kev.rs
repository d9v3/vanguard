//! Le catalogue des failles exploitées de la CISA (Known Exploited Vulnerabilities) : les CVE dont une attaque réelle
//! est connue. Une faille connue d'un logiciel installé qui y figure passe avant les autres. Téléchargé en entier (la
//! liste des logiciels de l'ordinateur ne sort jamais), gardé un jour ; hors ligne, la copie d'avant sert jusqu'à un
//! mois. Le catalogue suit les faits : une faille exploitée d'hier peut ne pas y être encore (PHP2Shell, 21 oct. 2026).
//! Il n'est protégé que par TLS : une réponse qui recule dans le temps, maigrit d'un coup, passe sous le plancher ou
//! se date dans le futur est refusée par la garde du cache (`GARDE`), et la copie d'avant sert, ce que le résultat
//! dit. La fraîcheur se juge aussi sur la date que la CISA écrit dans la liste (`SOURCE_FIGEE`) : un miroir figé qui
//! renvoie chaque jour la même liste ne la fait pas passer pour neuve.

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::time::Duration;

use chrono::NaiveDate;

use crate::cache::{Garde, Invraisemblance, Mesure};
use crate::modele::raison::Echec;
use crate::{tr, trf};

mod resultat;
#[cfg(test)]
pub(crate) use resultat::corpus;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use tests::{CopieDEssai, catalogue_hors_ligne_pour_essai};

const ADRESSE: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const FRAICHE: Duration = Duration::from_hours(24);
const TROP_VIEILLE: Duration = Duration::from_hours(30 * 24);
/// Au-delà, la liste que la CISA a publiée (`dateReleased`) est dite figée : la CISA publie plusieurs fois par
/// semaine ; deux semaines laissent passer une pause des fêtes sans fausse alarme. Une même liste renvoyée chaque jour
/// (miroir, CDN figé, proxy) est acceptée par la garde (sa date n'a pas reculé) et sa copie paraît neuve : seule cette
/// date-là dit qu'elle ne bouge plus.
const SOURCE_FIGEE: Duration = Duration::from_hours(14 * 24);
/// La copie gardée : sous-dossier et nom, dans le dossier de Vanguard.
const LIEU: (&str, &str) = ("kev", "kev.json");
/// Au-dessous, ce n'est pas le catalogue : il en compte 1 808 le 27 nov. 2026, et n'en retire presque jamais.
const PLANCHER: u64 = 1_000;

/// La garde de vraisemblance du catalogue (`crate::cache::Garde`) : la même pour le programme et pour les canaris de
/// la veille de nuit (`canaris`), qui voient ainsi un changement de format avant les utilisateurs.
pub(crate) const GARDE: Garde = Garde {
    plancher: PLANCHER,
    gonflement_min: 0,
    // La copie d'avant cesse d'être la base quand elle ne sert plus elle-même (`TROP_VIEILLE`) : une liste fausse
    // acceptée une fois ne bloque les vraies qu'un mois au plus, et ce mois-là le résultat le dit (`note_de_refus`).
    base_max: TROP_VIEILLE,
    mesurer,
};

/// Une faille du catalogue.
pub(crate) struct Exploitee {
    /// En majuscules.
    pub cve: String,
    /// Le jour où la CISA l'a ajoutée, pas celui de la première attaque.
    pub ajoutee: Option<NaiveDate>,
    pub editeur: String,
    pub produit: String,
    pub nom: String,
    /// Des rançongiciels s'en servent.
    pub rancongiciel: bool,
}

/// Le catalogue donné à ceux qui s'en servent : ses failles, et ce qui empêche de le croire complet et à jour
/// (`reserves` : copie pas rafraîchie, liste reçue refusée, liste figée chez la CISA ; vide pour une liste crue et
/// fraîche). Une faille trouvée reste vraie ; sous une réserve, une faille absente ne prouve rien : chacun le dit selon
/// sa règle, comme les réserves de l'EPSS, jamais un « sain » muet.
pub(crate) struct Catalogue {
    pub failles: Vec<Exploitee>,
    pub reserves: Vec<String>,
    /// Le genre de chaque réserve, pour un texte qui part chez un tiers (le brouillon de signalement) : la phrase
    /// entière est tournée vers l'auteur (« c'est peut-être elle la fausse »).
    pub genres: Vec<GenreDeReserve>,
    /// Une réserve qui ne vient pas d'une copie seulement pas rafraîchie (liste reçue refusée, liste figée, date
    /// illisible) : le travail sans Internet voulu ne l'explique pas.
    #[cfg_attr(
        not(any(target_os = "linux", test)),
        allow(dead_code, reason = "seul le bilan d'Arch, sous Linux, le lit")
    )]
    pub meme_hors_ligne: bool,
}

/// Le genre d'une réserve du catalogue (`reserves`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GenreDeReserve {
    /// Copie pas rafraîchie.
    Vieille,
    /// Liste reçue refusée par la garde, la copie d'avant servant.
    Refusee,
    /// Liste que la CISA n'avait pas republiée depuis `SOURCE_FIGEE` quand la copie a été prise.
    Figee,
    /// Date de publication illisible ou dans le futur.
    DateIllisible,
}

/// Une source (catalogue KEV, classement EPSS) qui ne sert pas : pourquoi, et si le travail sans Internet voulu ne
/// l'explique pas. Seuls « pas de copie » et « copie pas rafraîchie, vieille » s'expliquent par le réseau coupé
/// (`meme_hors_ligne` faux) ; une liste figée, illisible, au sceau refusé ou datée dans le futur, non : la cause est
/// portée par l'erreur, jamais devinée plus loin.
#[derive(Debug)]
pub(crate) struct Indisponible<R = String> {
    pub raison: R,
    #[cfg_attr(
        not(any(target_os = "linux", test)),
        allow(dead_code, reason = "seul le bilan d'Arch, sous Linux, le lit")
    )]
    pub meme_hors_ligne: bool,
}

impl<R: std::fmt::Display> std::fmt::Display for Indisponible<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.raison.fmt(f)
    }
}

impl<R: std::fmt::Display> From<Indisponible<R>> for String {
    fn from(i: Indisponible<R>) -> String {
        i.raison.to_string()
    }
}

impl<R: std::fmt::Display> Indisponible<R> {
    /// La même, sa raison en phrase.
    pub(crate) fn en_phrase(self) -> Indisponible {
        Indisponible {
            raison: self.raison.to_string(),
            meme_hors_ligne: self.meme_hors_ligne,
        }
    }
}

/// Les CVE exploitées et le jour de leur ajout au catalogue.
#[cfg(target_os = "linux")]
pub(crate) type Exploitees = std::collections::HashMap<String, Option<NaiveDate>>;

/// Les CVE exploitées et le jour de leur ajout au catalogue, avec ses réserves et `Catalogue::meme_hors_ligne`.
/// `Err` : pourquoi le catalogue ne sert pas ; rien n'est alors dit « pas exploité ».
#[cfg(target_os = "linux")]
pub(crate) fn exploitees() -> Result<(Exploitees, Vec<String>, bool), Indisponible> {
    let c = catalogue()?;
    Ok((
        c.failles.into_iter().map(|e| (e.cve, e.ajoutee)).collect(),
        c.reserves,
        c.meme_hors_ligne,
    ))
}

/// Le catalogue entier ; `Err` : pourquoi il ne sert pas. Linux seulement (`exploitees`) : l'écran passe par
/// `catalogue_et_age`, pour dire un refus de la garde.
#[cfg(target_os = "linux")]
pub(crate) fn catalogue() -> Result<Catalogue, Indisponible> {
    catalogue_selon(None)
}

/// `catalogue`, ou, quand `coupure` dit pourquoi rien ne doit partir (réglage, travail sans Internet, tests), la
/// copie gardée seule, sans rien demander. Ses réserves sont les mêmes phrases qu'à l'écran (`reserves`).
pub(crate) fn catalogue_selon(coupure: Option<&str>) -> Result<Catalogue, Indisponible> {
    catalogue_et_age(coupure)
        .map(Catalogue::de)
        .map_err(Indisponible::en_phrase)
}

impl Catalogue {
    /// Le catalogue lu, avec ses réserves (`reserves`) : jamais ses failles seules.
    fn de(lu: Lu) -> Catalogue {
        let (genres, reserves) = reserves_et_genres(&lu).into_iter().unzip();
        Catalogue {
            reserves,
            genres,
            meme_hors_ligne: lu.refus.is_some() || lu.a_la_prise().is_none_or(|a| a > SOURCE_FIGEE),
            failles: lu.failles,
        }
    }
}

/// Le contexte des échecs de lecture du catalogue (`modele::raison::Echec`).
const LECTURE: &str = "dernieres-failles/catalogue";

/// Le catalogue lu : ses failles, l'âge de la copie, depuis quand la CISA l'a publié et, quand la CISA a envoyé une
/// liste que la garde refuse (`GARDE`), pourquoi : c'est alors la copie d'avant qui sert, et le résultat le dit
/// (`reserves`).
pub(crate) struct Lu {
    pub failles: Vec<Exploitee>,
    pub age: Duration,
    /// L'âge de sa `dateReleased` à la lecture ; `None` : date illisible ou dans le futur.
    pub age_source: Option<Duration>,
    pub refus: Option<Invraisemblance>,
}

impl Lu {
    /// L'âge de la liste chez la CISA quand la copie a été prise : seul celui-là dit une liste figée ou rejouée. Le
    /// reste est l'âge de la copie, déjà dit (« pas rafraîchie ») : hors ligne, la CISA n'est pas en cause (comme
    /// l'EPSS, `age_a_la_prise`). `None` : date illisible ou dans le futur.
    fn a_la_prise(&self) -> Option<Duration> {
        self.age_source.map(|a| a.saturating_sub(self.age))
    }
}

/// Une durée lisible : en heures jusqu'à deux jours, en jours au-delà. La même pour l'EPSS (`classement_epss`).
pub(crate) fn duree(d: Duration) -> String {
    let heures = d.as_secs() / 3600;
    if heures < 48 {
        trf!("{heures} h", "{heures} h")
    } else {
        trf!("{} jours", "{} days", heures / 24)
    }
}

/// La note d'une copie qui n'a pas été rafraîchie : vieille de `FRAICHE` ou plus. La même pour l'écran et le
/// résultat (`reserves`).
pub(crate) fn note_d_age(age: Duration) -> Option<String> {
    (age >= FRAICHE).then(|| {
        trf!(
            "copie du catalogue vieille de {} (pas rafraîchie) : les derniers ajouts peuvent manquer",
            "catalog copy {} old (not refreshed): the latest additions may be missing",
            duree(age)
        )
    })
}

/// La note d'une liste reçue refusée, la copie d'avant (vieille de `age`) servant à sa place. Un refus contre la
/// copie d'avant (recul, liste amputée) peut venir de la copie elle-même, si c'est elle la fausse : la note dit
/// depuis quand aucune liste n'est acceptée, et quand la garde cessera de juger contre elle (`GARDE.base_max`).
pub(crate) fn note_de_refus(refus: Invraisemblance, age: Duration) -> String {
    if matches!(refus, Invraisemblance::Recul | Invraisemblance::Retrecie) {
        let reste = GARDE.base_max.saturating_sub(age);
        let jours = reste.as_secs().div_ceil(24 * 3600);
        return trf!(
            "catalogue de la CISA reçu mais refusé : {} ; aucune liste reçue n'est acceptée depuis {} : la copie gardée sert encore, peut manquer les derniers ajouts, et c'est peut-être elle la fausse ; Vanguard reprendra une liste neuve quand elle aura un mois (dans {} j au plus)",
            "CISA catalog received but refused: {}; no received list has been accepted for {}: the kept copy is still used, may miss the latest additions, and may itself be the fake one; Vanguard will take a new list once it is a month old (in {} days at most)",
            refus.raison(),
            duree(age),
            jours
        );
    }
    trf!(
        "catalogue de la CISA reçu mais refusé : {} ; la copie d'avant, vieille de {}, sert encore et peut manquer les derniers ajouts",
        "CISA catalog received but refused: {}; the previous copy, {} old, is still used and may miss the latest additions",
        refus.raison(),
        duree(age)
    )
}

/// Ce qui empêche de croire le catalogue lu complet et à jour, une phrase par réserve : la liste reçue refusée (ou,
/// sans refus, une copie pas rafraîchie), et une liste que la CISA n'a pas republiée depuis `SOURCE_FIGEE`. Vide :
/// une liste crue et fraîche. Les mêmes pour l'écran, PRO-KEV-001 et `--json`.
pub(crate) fn reserves(lu: &Lu) -> Vec<String> {
    reserves_et_genres(lu).into_iter().map(|(_, r)| r).collect()
}

/// Une liste figée ou rejouée : `a_la_prise`, son âge quand la copie a été prise. La même phrase pour la réserve et
/// pour l'erreur d'une liste de plus d'un mois.
fn figee_a_la_prise(a_la_prise: Duration) -> String {
    trf!(
        "catalogue pas mis à jour par la CISA depuis {} jours quand la copie a été prise \
         (liste figée ou rejouée ?)",
        "catalog not updated by CISA for {} days when the copy was taken (frozen or replayed list?)",
        a_la_prise.as_secs() / (24 * 3600)
    )
}

/// `reserves`, chacune avec son genre (`Catalogue::genres`).
fn reserves_et_genres(lu: &Lu) -> Vec<(GenreDeReserve, String)> {
    let mut notes: Vec<(GenreDeReserve, String)> = match lu.refus {
        Some(refus) => vec![(GenreDeReserve::Refusee, note_de_refus(refus, lu.age))],
        None => note_d_age(lu.age)
            .map(|n| (GenreDeReserve::Vieille, n))
            .into_iter()
            .collect(),
    };
    match lu.a_la_prise() {
        Some(a) if a > SOURCE_FIGEE => notes.push((GenreDeReserve::Figee, figee_a_la_prise(a))),
        Some(_) => {}
        None => notes.push((
            GenreDeReserve::DateIllisible,
            tr!(
                "date de publication du catalogue illisible ou dans le futur : sa fraîcheur n'est pas vérifiée",
                "catalog publication date unreadable or in the future: its freshness is not verified"
            )
            .to_string(),
        )),
    }
    notes
}

/// `catalogue_selon`, avec l'âge de la copie lue : `--json` dit qu'une copie de plus d'un jour (hors ligne, la CISA
/// injoignable) peut manquer les derniers ajouts, au lieu de la croire complète, et pourquoi une liste reçue a été
/// refusée. L'échec se montre par sa phrase seule (`Raison::Echoue`), comme avant le canal d'erreur commun.
fn catalogue_et_age(coupure: Option<&str>) -> Result<Lu, Indisponible<Echec>> {
    catalogue_par(demande(), LIEU, FRAICHE, coupure, crate::cache::maintenant_signe())
}

fn manque(meme_hors_ligne: bool, phrase: String) -> Indisponible<Echec> {
    Indisponible {
        raison: Echec::echoue(LECTURE, phrase),
        meme_hors_ligne,
    }
}

/// `catalogue_et_age`, la demande, le lieu de la copie, l'âge où elle se redemande et l'heure donnés (les essais : un
/// serveur local, un dossier jetable, une copie redemandée à chaque passe).
fn catalogue_par(
    demande: crate::http::Demande,
    lieu: (&str, &str),
    fraiche: Duration,
    coupure: Option<&str>,
    maintenant: i64,
) -> Result<Lu, Indisponible<Echec>> {
    use crate::protection::abuse_ch::Echec as Liste;
    let ((octets, age), refus) = match coupure {
        None => {
            let liste = crate::cache::liste_gardee(demande, lieu, fraiche, |o| analyser(o).is_some(), &GARDE);
            // `resultat` rend la copie d'avant sans son manque : le refus de la garde se garde ici, pour être dit.
            let refus = match liste.manque {
                Some(Liste::Invraisemblable(i)) => Some(i),
                _ => None,
            };
            let copie = liste.resultat(false).map_err(|e| {
                manque(
                    matches!(
                        e,
                        Liste::CopieRefusee(..) | Liste::Illisible | Liste::Invraisemblable(_)
                    ),
                    match e {
                        Liste::Reponse(code) => trf!("la CISA a répondu {code}", "CISA answered {code}"),
                        Liste::SansReponse => tr!("pas d'Internet ?", "no Internet?").to_string(),
                        autre => autre.raison(),
                    },
                )
            })?;
            (copie, refus)
        }
        // L'âge vient du sceau de la copie, pas de la date du fichier (`crate::cache::gardee`).
        Some(pourquoi) => match crate::cache::gardee(lieu, crate::cache::LISTE_MAX) {
            Ok(Some(copie)) => (copie, None),
            Ok(None) => return Err(manque(false, pourquoi.to_string())),
            Err(refus) => {
                return Err(manque(true, trf!("{pourquoi} ; {}", "{pourquoi}; {}", refus.texte())));
            }
        },
    };
    lire_copie(&octets, age, refus, maintenant)
}

fn lire_copie(
    octets: &[u8],
    age: Duration,
    refus: Option<Invraisemblance>,
    maintenant: i64,
) -> Result<Lu, Indisponible<Echec>> {
    // Le réseau coupé peut expliquer une copie périmée, jamais le refus
    // d'une nouvelle liste. Le bilan d'Arch se fie à cette distinction.
    let indisponible = |autre_cause: bool, raison: String| {
        let Some(i) = refus else {
            return manque(autre_cause, raison);
        };
        manque(true, trf!("{raison} ({})", "{raison} ({})", i.texte()))
    };
    if age > TROP_VIEILLE {
        let vieille = tr!(
            "copie de plus d'un mois, rafraîchissement impossible",
            "copy more than a month old, could not refresh it"
        );
        return Err(indisponible(false, vieille.to_string()));
    }
    // L'âge de la liste chez la CISA ; une date au-delà de la marge d'horloge ne vaut rien (`None`, dit).
    let age_source = date_de(octets)
        .filter(|d| *d <= crate::cache::limite_du_futur(maintenant))
        .map(|d| Duration::from_secs(u64::try_from(maintenant.saturating_sub(d)).unwrap_or(0)));
    // Une liste que la CISA n'a pas republiée depuis plus d'un mois, même copiée hier : comme une copie d'un mois.
    // Figée ou rejouée seulement si elle l'était déjà quand la copie a été prise (`Lu::a_la_prise`), dite par la phrase
    // de la réserve ; sinon, la copie seule n'a pas été rafraîchie.
    if let Some(a) = age_source.filter(|a| *a > TROP_VIEILLE) {
        let a_la_prise = a.saturating_sub(age);
        let figee = a_la_prise > SOURCE_FIGEE;
        return Err(indisponible(
            figee,
            if figee {
                figee_a_la_prise(a_la_prise)
            } else {
                tr!(
                    "catalogue de plus d'un mois : copie pas rafraîchie",
                    "catalog more than a month old: copy not refreshed"
                )
                .to_string()
            },
        ));
    }
    analyser(octets)
        .map(|failles| Lu {
            failles,
            age,
            age_source,
            refus,
        })
        .ok_or_else(|| {
            indisponible(
                true,
                tr!(
                    "catalogue illisible (page d'un portail Wi-Fi ?)",
                    "catalog unreadable (a Wi-Fi portal page?)"
                )
                .to_string(),
            )
        })
}

/// Le contexte des échecs de lecture des CVE d'ici (`modele::raison::Echec`).
const PAQUETS: &str = "dernieres-failles/paquets";

/// Les CVE des paquets de cet ordinateur, et ce qui empêche de les croire complètes : une copie du suivi pas à jour,
/// des entrées du suivi écartées, des paquets de pacman illisibles, des variantes, ou un suivi d'Arch peu tenu. Avec
/// une réserve, une faille trouvée reste vraie, mais une faille absente n'est jamais dite « ne touche pas cet
/// ordinateur ».
#[derive(Debug, Default)]
pub(crate) struct CvesIci {
    pub cves: std::collections::HashSet<String>,
    pub reserves: Vec<String>,
}

/// Les CVE des paquets de cet ordinateur : sous Arch, le suivi de sécurité d'Arch les donne, lu par Vanguard
/// (`machine::linux::cves_installees`, sa copie gardée ; sans Internet demandé, rien ne part). `Err` : pourquoi on
/// ne les connaît pas, et rien n'est alors dit « ne touche pas cet ordinateur ».
pub(crate) fn cves_ici() -> Result<CvesIci, Echec> {
    cves_du_systeme()
}

#[cfg(target_os = "linux")]
fn cves_du_systeme() -> Result<CvesIci, Echec> {
    // L'échec du suivi d'Arch dit déjà tout (« suivi de sécurité d'Arch pas lu : … ») : seul le contexte change.
    crate::machine::linux::cves_installees().map_err(|e| Echec { contexte: PAQUETS, ..e })
}

#[cfg(not(target_os = "linux"))]
fn cves_du_systeme() -> Result<CvesIci, Echec> {
    Err(Echec::echoue(
        PAQUETS,
        tr!(
            "pas de suivi de sécurité des paquets sous Windows : le bilan (Failles connues) juge les logiciels",
            "no package security tracker on Windows: the check-up (Known flaws) judges the software"
        ),
    ))
}

/// Le premier jour de la période : `jours` avant `aujourd_hui`.
fn depuis(aujourd_hui: NaiveDate, jours: u32) -> NaiveDate {
    aujourd_hui
        .checked_sub_signed(chrono::Duration::days(i64::from(jours)))
        .unwrap_or(NaiveDate::MIN)
}

/// `vanguard dernieres-failles --json` : les mêmes failles que l'écran, jugées en résultat et versées au rapport. Rien
/// n'est demandé ni changé ; sans Internet ni copie gardée, le résultat dit pourquoi il ne conclut pas.
pub fn json(jours: u32) {
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let aujourd_hui = chrono::Local::now().date_naive();
    let r = resultat::resultat(
        catalogue_et_age(None).map_err(|i| i.raison),
        jours,
        aujourd_hui,
        cves_ici,
        |cves| crate::protection::classement_epss::classement(cves).map_err(|i| i.raison),
        debut,
    );
    crate::modele::resultat::verser(&r);
    println!("{}", crate::modele::resultat::json(&r));
}

/// La demande du catalogue : la même pour le programme et pour les canaris de la veille de nuit (`canaris`).
pub(crate) fn demande() -> crate::http::Demande<'static> {
    crate::http::Demande {
        taille_max: 64 << 20,
        ..crate::http::Demande::get(ADRESSE, Duration::from_secs(60))
    }
}

/// Les entrées du catalogue : celles qui ont une CVE (`cve_de`) sont lues, les autres ignorées.
fn entrees(v: &serde_json::Value) -> Option<&Vec<serde_json::Value>> {
    v.get("vulnerabilities")?.as_array()
}

/// La CVE d'une entrée, seule condition pour qu'elle soit lue (`analyser`) et comptée (`mesurer`) : de la forme
/// `CVE-AAAA-NNNN`, quatre chiffres ou plus à la fin, en chiffres ASCII. Une entrée vide ou d'une autre forme ne
/// compte jamais pour une faille. La même forme que l'EPSS (`epss::cve_stricte`) : une CVE se retrouve d'une liste à
/// l'autre.
fn cve_de(e: &serde_json::Value) -> Option<String> {
    super::epss::cve_stricte(e["cveID"].as_str()?)
}

/// Garder le jour civil de la publication pour comparer les dates d'ajout.
fn publication(v: &serde_json::Value) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(v.get("dateReleased")?.as_str()?.trim()).ok()
}

fn date_de(octets: &[u8]) -> Option<i64> {
    Some(publication(&serde_json::from_slice(octets).ok()?)?.timestamp())
}

/// La mesure du catalogue pour sa garde (`GARDE`) : `dateReleased` en secondes (`date_de`), et le nombre de CVE
/// distinctes, qui doit égaler son `count`. `None` si l'un manque ou ne tient pas, ou si une seule entrée n'a pas de
/// CVE de la bonne forme : un changement de format, ou une liste retouchée (entrées vidées, doublons qui regonflent
/// une liste amputée), n'est pas crue.
pub(crate) fn mesurer(octets: &[u8]) -> Option<Mesure> {
    let v: serde_json::Value = serde_json::from_slice(octets).ok()?;
    let date = publication(&v)?.timestamp();
    let mut cves = std::collections::HashMap::new();
    for e in entrees(&v)? {
        // Un doublon exact ne compte qu'une fois. Deux versions différentes
        // de la même fiche ne doivent pas être départagées par leur ordre.
        if let Some(avant) = cves.insert(cve_de(e)?, e)
            && avant != e
        {
            return None;
        }
    }
    let distinctes = u64::try_from(cves.len()).ok()?;
    (v.get("count")?.as_u64()? == distinctes).then_some(Mesure {
        date,
        entrees: distinctes,
    })
}

/// `{"vulnerabilities": [{"cveID": "CVE-…", "dateAdded": "2026-10-20", …}, …]}`. `None` pour tout autre texte :
/// jamais un catalogue vide, donc « rien d'exploité », à sa place.
pub(crate) fn analyser(octets: &[u8]) -> Option<Vec<Exploitee>> {
    let v: serde_json::Value = serde_json::from_slice(octets).ok()?;
    let texte =
        |e: &serde_json::Value, champ: &str| crate::ui::affichable(e[champ].as_str().unwrap_or_default().trim());
    let publiee = publication(&v).map(|d| d.date_naive());
    let mut vues = std::collections::HashSet::new();
    let liste: Vec<Exploitee> = entrees(&v)?
        .iter()
        .filter(|e| vues.insert(*e))
        .filter_map(|e| {
            Some(Exploitee {
                cve: cve_de(e)?,
                ajoutee: e["dateAdded"]
                    .as_str()
                    .filter(|d| d.len() == 10)
                    .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
                    .filter(|d| publiee.is_none_or(|p| *d <= p)),
                editeur: texte(e, "vendorProject"),
                produit: texte(e, "product"),
                nom: texte(e, "vulnerabilityName"),
                rancongiciel: e["knownRansomwareCampaignUse"] == "Known",
            })
        })
        .collect();
    (!liste.is_empty()).then_some(liste)
}

struct Ajouts<'a> {
    /// Les ajouts récents et les correspondances locales impossibles à dater.
    liste: Vec<&'a Exploitee>,
    recents: usize,
    reserve: Option<String>,
}

impl Exploitee {
    fn jour(&self, aujourd_hui: NaiveDate) -> Option<NaiveDate> {
        self.ajoutee.filter(|d| *d <= aujourd_hui)
    }

    fn date_affichee(&self, aujourd_hui: NaiveDate) -> String {
        self.jour(aujourd_hui).map_or_else(
            || tr!("date d'ajout inconnue", "date added unknown").to_string(),
            |d| d.to_string(),
        )
    }
}

/// Une date inconnue empêche de situer l'ajout dans la période. Une faille
/// reconnue sur cet ordinateur reste critique même sans cette date.
fn ajouts<'a>(
    catalogue: &'a [Exploitee],
    depuis: NaiveDate,
    aujourd_hui: NaiveDate,
    ici: &std::collections::HashSet<String>,
) -> Ajouts<'a> {
    let mut liste = Vec::new();
    let mut inconnues = 0usize;
    let mut recents = 0usize;
    for e in catalogue {
        match e.jour(aujourd_hui) {
            Some(d) if d < depuis => continue,
            Some(_) => recents = recents.saturating_add(1),
            None => {
                inconnues = inconnues.saturating_add(1);
                if !ici.contains(&e.cve) {
                    continue;
                }
            }
        }
        liste.push(e);
    }
    liste.sort_by(|a, b| {
        ici.contains(&b.cve)
            .cmp(&ici.contains(&a.cve))
            .then_with(|| b.jour(aujourd_hui).cmp(&a.jour(aujourd_hui)))
            .then(a.cve.cmp(&b.cve))
    });
    let reserve = (inconnues > 0).then(|| trf!(
        "La date d'ajout manque ou est incohérente pour {inconnues} fiche(s). Le total de la période est incertain",
        "The date added is missing or inconsistent for {inconnues} record(s). The total for this period is uncertain"
    ));
    Ajouts {
        liste,
        recents,
        reserve,
    }
}

/// Les notes EPSS de l'écran, chacune une phrase finie (jamais « ?. ») : les failles d'ici probables hors catalogue,
/// puis les réserves du classement, ou pourquoi il manque.
fn notes_epss(
    classement: &Result<crate::protection::classement_epss::Classement, String>,
    cves: &std::collections::HashSet<String>,
    catalogue: &[Exploitee],
) -> Vec<String> {
    use crate::protection::classement_epss::{non_disponible, phrase};
    match classement {
        Ok(c) => resultat::texte_epss(c, cves, catalogue)
            .into_iter()
            .chain(c.a_dire().map(|r| phrase(r)))
            .collect(),
        Err(raison) => vec![phrase(&non_disponible(raison))],
    }
}

/// `vanguard dernieres-failles [--jours N]` : les failles exploitées ajoutées au catalogue ces derniers jours.
pub fn ecran(jours: u32) {
    use crate::ui::*;
    let lu = match catalogue_et_age(None) {
        Ok(lu) => lu,
        Err(raison) => {
            trp!(
                "  ✖ Catalogue des failles exploitées (CISA) pas lu : {raison}.",
                "  ✖ Exploited flaws catalog (CISA) not read: {raison}."
            );
            return;
        }
    };
    let aujourd_hui = chrono::Local::now().date_naive();
    let depuis = depuis(aujourd_hui, jours);
    let lu_ici = cves_ici();
    let vide = std::collections::HashSet::new();
    // Les CVE d'ici, avec ce qui les nuance : jamais une liste sans ✖ qui laisserait croire « rien ne touche ».
    let (ici, notes_ici): (Option<std::collections::HashSet<String>>, Vec<String>) = match lu_ici {
        Ok(CvesIci { cves, reserves }) => (Some(cves), reserves),
        Err(raison) if cfg!(target_os = "linux") => (None, vec![raison.to_string()]),
        Err(_) => (None, Vec::new()),
    };
    let Ajouts {
        liste,
        recents,
        reserve,
    } = ajouts(&lu.failles, depuis, aujourd_hui, ici.as_ref().unwrap_or(&vide));
    println!();
    trp!(
        "  {GRAS}Failles exploitées ajoutées au catalogue de la CISA ces {jours} derniers jours : {}{RESET}",
        "  {GRAS}Exploited flaws added to CISA's catalog in the last {jours} days: {}{RESET}",
        recents
    );
    // Jamais un compte muet : une copie pas rafraîchie, la liste reçue refusée (rejouée, amputée ?) ou une liste
    // figée chez la CISA se disent avant la liste, comme dans le résultat (`reserves`).
    for note in reserves(&lu).into_iter().chain(reserve) {
        afficher_aligne("  ", &format!("⚠ {note}."), 2, couleur(crate::risk::Niveau::Moyen));
    }
    for note in &notes_ici {
        let texte = trf!(
            "⚠ Failles rapprochées des paquets de cet ordinateur sous réserve : {note}.",
            "⚠ Flaws matched against this computer's packages with a caveat: {note}."
        );
        afficher_aligne("  ", &texte, 2, couleur(crate::risk::Niveau::Moyen));
    }
    // L'EPSS, comme dans le résultat : les failles d'ici probables hors catalogue, ou pourquoi elles ne sont pas
    // classées ; rien n'est dit faible.
    if let Some(cves) = ici.as_ref().filter(|c| !c.is_empty()) {
        let classement = crate::protection::classement_epss::classement(cves).map_err(|e| e.to_string());
        for note in notes_epss(&classement, cves, &lu.failles) {
            afficher_aligne("  ", &format!("⚠ {note}"), 2, couleur(crate::risk::Niveau::Moyen));
        }
    }
    println!();
    for e in &liste {
        let date = e.date_affichee(aujourd_hui);
        let touche = ici.as_ref().is_some_and(|i| i.contains(&e.cve));
        let marque = if touche {
            format!("{}✖{RESET} ", couleur(crate::risk::Niveau::Critique))
        } else {
            "  ".to_string()
        };
        println!("  {marque}{date}  {}  {} {}", e.cve, e.editeur, e.produit);
        let mut detail = e.nom.clone();
        if e.rancongiciel {
            detail.push_str(tr!(" — utilisée par des rançongiciels", " — used by ransomware"));
        }
        if touche {
            detail.push_str(tr!(
                " — touche un paquet de cet ordinateur",
                " — affects a package on this computer"
            ));
        }
        afficher_aligne("      ", &detail, 6, GRIS);
    }
    println!();
    let touche_ici = liste.iter().any(|e| ici.as_ref().is_some_and(|i| i.contains(&e.cve)));
    let fin = if touche_ici {
        tr!(
            "✖ : touche un paquet de cet ordinateur (suivi de sécurité de la distribution). Le bilan (Failles connues) dit quoi mettre à jour.",
            "✖: affects a package on this computer (the distribution's security tracker). The check-up (Known flaws) says what to update."
        )
    } else {
        tr!(
            "Ce qui touche vos logiciels : le bilan (Failles connues). Le catalogue ne liste que des failles dont une attaque réelle est connue.",
            "What affects your software: the check-up (Known flaws). The catalog only lists flaws with a known real attack."
        )
    };
    afficher_aligne("  ", fin, 2, GRIS);
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periode_et_alertes_non_datees() {
        let corps = br#"{"vulnerabilities":[
            {"cveID":"CVE-2026-0001","dateAdded":"2026-11-03"},
            {"cveID":"CVE-2026-0002","dateAdded":"2026-11-02"},
            {"cveID":"CVE-2026-0003","dateAdded":"2026-11-11"},
            {"cveID":"CVE-2026-0004"},
            {"cveID":"CVE-2026-0005","dateAdded":"2026-11-10"}]}"#;
        let cat = analyser(corps).unwrap();
        let jour = NaiveDate::from_ymd_opt(2026, 11, 10).unwrap();
        let ici = ["CVE-2026-0003".to_string()].into();
        let choix = ajouts(&cat, depuis(jour, 7), jour, &ici);
        assert_eq!(choix.recents, 2);
        assert_eq!(choix.liste.len(), 3);
        assert_eq!(choix.liste[0].cve, "CVE-2026-0003");
        assert_eq!(
            choix.liste[0].date_affichee(jour),
            tr!("date d'ajout inconnue", "date added unknown")
        );
        assert_eq!(choix.liste[1].date_affichee(jour), "2026-11-10");
        assert_eq!(choix.liste[2].date_affichee(jour), "2026-11-03");
        assert!(choix.reserve.unwrap().contains(" 2 "));
    }

    #[test]
    fn dates_apres_publication_ou_mal_formees() {
        let corps = br#"{"dateReleased":"2026-11-10T08:30:00Z","vulnerabilities":[
            {"cveID":"CVE-2026-0001","dateAdded":"2026-11-10"},
            {"cveID":"CVE-2026-0002","dateAdded":"2026-11-11"},
            {"cveID":"CVE-2026-0003","dateAdded":"2026-11-10x"}]}"#;
        let lues = analyser(corps).unwrap();
        assert_eq!(lues.len(), 3);
        assert_eq!(lues[0].ajoutee, NaiveDate::from_ymd_opt(2026, 11, 10));
        assert_eq!(lues[1].ajoutee, None);
        assert_eq!(lues[2].ajoutee, None);
    }

    #[test]
    fn doublons_dans_le_total() {
        let mut v: serde_json::Value =
            serde_json::from_slice(&catalogue_invente(1000, Some(1000), Some(DATE))).unwrap();
        let doublon = v["vulnerabilities"][0].clone();
        v["vulnerabilities"].as_array_mut().unwrap().push(doublon);
        let octets = serde_json::to_vec(&v).unwrap();
        assert_eq!(mesurer(&octets).unwrap().entrees, 1000);
        let liste = analyser(&octets).unwrap();
        assert_eq!(liste.len(), 1000);
        // Deux fiches contradictoires pour la même CVE ne doivent pas
        // remplacer le catalogue gardé.
        v["vulnerabilities"][1000]["dateAdded"] = "2026-02-03".into();
        assert!(mesurer(&serde_json::to_vec(&v).unwrap()).is_none());
    }

    #[test]
    fn catalogue_lu() {
        let json = br#"{"title":"CISA Catalog","vulnerabilities":[{"cveID":"CVE-2021-44228","product":"Log4j","dateAdded":"2021-12-10","knownRansomwareCampaignUse":"Known"},{"cveID":"cve-2024-3400"}]}"#;
        let c = analyser(json).unwrap();
        assert_eq!(c.len(), 2);
        assert!(c[0].cve == "CVE-2021-44228" && c[0].rancongiciel && c[0].ajoutee.is_some());
        assert!(c[1].cve == "CVE-2024-3400" && !c[1].rancongiciel && c[1].ajoutee.is_none());
        // Portail Wi-Fi, catalogue vide ou d'une autre forme : pas lu, jamais « rien d'exploité ».
        for t in [
            &b"<html>Salon</html>"[..],
            br#"{"vulnerabilities":[]}"#,
            br#"{"title":"x"}"#,
        ] {
            assert!(analyser(t).is_none());
        }
    }

    /// Une copie réduite du vrai catalogue (CC0, voir assets/essais/LICENCES-ESSAIS.txt) se lit entière, éditeur et
    /// produit compris : le rapprochement des logiciels pas à jour s'en servira.
    #[test]
    fn copie_reduite_du_vrai_catalogue() {
        let c = analyser(include_bytes!("../../assets/essais/kev-extrait.json")).unwrap();
        assert_eq!(c.len(), 16);
        assert!(
            c.iter()
                .all(|e| e.cve.starts_with("CVE-") && e.ajoutee.is_some() && !e.produit.is_empty())
        );
        for (editeur, produit) in [
            ("Google", "Chromium V8"),
            ("Google", "Chrome for Android UI"),
            ("Mozilla", "Firefox"),
            ("Microsoft", "WordPad"),
            ("Adobe", "Reader and Acrobat"),
            ("Oracle", "Java SE and JRockit"),
            ("7-Zip", "7-Zip"),
        ] {
            assert!(
                c.iter().any(|e| e.editeur == editeur && e.produit == produit),
                "{editeur} {produit}"
            );
        }
    }

    /// Les bornes de `--jours` (1 et 3650) et au-delà : le premier jour se calcule sans déborder ni paniquer.
    /// Un catalogue inventé de `n` entrées, avec son `count` et sa `dateReleased` quand on les donne.
    fn catalogue_invente(n: u64, count: Option<u64>, date: Option<&str>) -> Vec<u8> {
        let failles: Vec<serde_json::Value> = (0..n)
            .map(|i| serde_json::json!({"cveID": format!("CVE-2099-{:05}", i), "dateAdded": "2026-01-02"}))
            .collect();
        let mut v = serde_json::json!({"title": "Catalogue d'essai", "vulnerabilities": failles});
        if let Some(c) = count {
            v["count"] = c.into();
        }
        if let Some(d) = date {
            v["dateReleased"] = d.into();
        }
        serde_json::to_vec(&v).unwrap()
    }

    /// Une date passée : la garde refuse une liste datée dans le futur.
    const DATE: &str = "2026-03-04T05:06:07.1234Z";

    /// La mesure : `dateReleased` en secondes et le nombre d'entrées lues, qui doit égaler `count` ; la garde refuse
    /// un `count` faux ou absent, une date absente ou illisible, et moins de 1 000 entrées.
    #[test]
    fn mesure_et_garde_du_catalogue() {
        let juge = |o: &[u8]| crate::cache::juger(&GARDE, None, o, crate::cache::maintenant_signe());
        let m = juge(&catalogue_invente(1_000, Some(1_000), Some(DATE))).unwrap();
        assert_eq!(m.entrees, 1_000);
        assert_eq!(m.date, chrono::DateTime::parse_from_rfc3339(DATE).unwrap().timestamp());
        for (octets, attendu) in [
            (
                catalogue_invente(1_000, Some(1_001), Some(DATE)),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, Some(999), Some(DATE)),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, None, Some(DATE)),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, Some(1_000), None),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_000, Some(1_000), Some("hier")),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(999, Some(999), Some(DATE)),
                Invraisemblance::SousPlancher,
            ),
        ] {
            assert_eq!(juge(&octets), Err(attendu));
        }
        // Un `count` écrit en texte n'est pas un nombre.
        let mut v: serde_json::Value = serde_json::from_slice(&catalogue_invente(1_000, None, Some(DATE))).unwrap();
        v["count"] = "1000".into();
        assert_eq!(
            juge(&serde_json::to_vec(&v).unwrap()),
            Err(Invraisemblance::MesureIllisible)
        );
        // La copie réduite du vrai catalogue se mesure (son `count` tient), mais reste sous le plancher.
        let extrait = include_bytes!("../../assets/essais/kev-extrait.json");
        assert_eq!(mesurer(extrait).map(|m| m.entrees), Some(16));
        assert_eq!(juge(extrait), Err(Invraisemblance::SousPlancher));
    }

    /// De bout en bout, avec la vraie garde et un serveur local : un catalogue rejoué (plus vieux d'un jour) est
    /// refusé et la copie d'avant sert ; un catalogue au `count` faux aussi.
    #[test]
    fn catalogue_rejoue_refuse() {
        let lieu = ("essai-kev-garde", "kev.json");
        let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
        let recu = |corps: Vec<u8>| {
            let (adresse, fil) = servir(corps);
            // Un refus n'est pas redemandé avant 15 minutes : la note oubliée, chaque réponse est bien demandée.
            crate::cache::oublier_redemande_pour_essai(lieu);
            let l = crate::cache::liste_gardee(
                crate::http::Demande::get(&adresse, Duration::from_secs(5)),
                lieu,
                Duration::ZERO,
                |o| analyser(o).is_some(),
                &GARDE,
            );
            fil.join().unwrap();
            l
        };
        let bonne = catalogue_invente(1_500, Some(1_500), Some(DATE));
        assert_eq!(recu(bonne.clone()).manque, None);
        for (corps, refus) in [
            (
                catalogue_invente(1_500, Some(1_500), Some("2026-03-03T05:06:07.1234Z")),
                Invraisemblance::Recul,
            ),
            (
                catalogue_invente(1_500, Some(1_400), Some(DATE)),
                Invraisemblance::MesureIllisible,
            ),
            (
                catalogue_invente(1_876, Some(1_876), Some(DATE)),
                Invraisemblance::Gonflee,
            ),
            (
                catalogue_invente(1_000, Some(1_000), Some(DATE)),
                Invraisemblance::Retrecie,
            ),
        ] {
            let l = recu(corps);
            assert_eq!(l.manque, Some(crate::cache::Echec::Invraisemblable(refus)));
            assert_eq!(l.copie.map(|c| c.0), Some(bonne.clone()));
        }
        // Relecture de FM-3 : le refus n'est pas retéléchargé à l'appel suivant (moins de 15 minutes) ; il est redit,
        // la copie d'avant sert.
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/kev.json", ecoute.local_addr().unwrap());
        let l = crate::cache::liste_gardee(
            crate::http::Demande::get(&adresse, Duration::from_secs(5)),
            lieu,
            Duration::ZERO,
            |o| analyser(o).is_some(),
            &GARDE,
        );
        ecoute.set_nonblocking(true).unwrap();
        assert!(
            matches!(ecoute.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "un refus retéléchargé tout de suite"
        );
        assert_eq!(
            l.manque,
            Some(crate::cache::Echec::Invraisemblable(Invraisemblance::Retrecie))
        );
        assert_eq!(l.copie.map(|c| c.0), Some(bonne));
        let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
    }

    #[test]
    fn depuis_aux_bornes() {
        let d = |t: &str| NaiveDate::parse_from_str(t, "%Y-%m-%d").unwrap();
        assert_eq!(depuis(d("2026-11-16"), 1), d("2026-11-15"));
        assert_eq!(depuis(d("2026-11-16"), 3650), d("2016-11-18"));
        assert_eq!(depuis(NaiveDate::MIN, 3650), NaiveDate::MIN);
        assert!(depuis(d("2026-11-16"), u32::MAX) < d("1000-01-01"));
    }

    #[test]
    fn recentes_d_abord_et_celles_d_ici_en_tete() {
        let e = |cve: &str, d: &str| Exploitee {
            cve: cve.into(),
            ajoutee: NaiveDate::parse_from_str(d, "%Y-%m-%d").ok(),
            editeur: String::new(),
            produit: String::new(),
            nom: String::new(),
            rancongiciel: false,
        };
        let cat = [
            e("CVE-1", "2026-10-01"),
            e("CVE-2", "2026-10-20"),
            e("CVE-3", "2026-10-16"),
            e("CVE-4", "sans date"),
        ];
        let depuis = NaiveDate::parse_from_str("2026-10-15", "%Y-%m-%d").unwrap();
        let ordre = |ici: &[&str]| -> Vec<String> {
            let ici: std::collections::HashSet<String> = ici.iter().map(|s| (*s).to_string()).collect();
            let jour = NaiveDate::from_ymd_opt(2026, 10, 20).unwrap();
            let choix = ajouts(&cat, depuis, jour, &ici);
            assert_eq!(choix.recents, 2);
            assert!(choix.reserve.is_some());
            choix.liste.iter().map(|e| e.cve.clone()).collect()
        };
        // Trop vieille ou sans date : hors de la liste ; la plus récente d'abord.
        assert_eq!(ordre(&[]), ["CVE-2", "CVE-3"]);
        // Celle qui touche cet ordinateur passe en tête.
        assert_eq!(ordre(&["CVE-3"]), ["CVE-3", "CVE-2"]);
        assert_eq!(ordre(&["CVE-4"]), ["CVE-4", "CVE-2", "CVE-3"]);
    }

    /// Relecture de FM-1 : seule une CVE de la forme `CVE-AAAA-NNNN+`, en chiffres ASCII, compte ; une seule entrée
    /// d'une autre forme rend la mesure illisible ; les doublons ne comptent qu'une fois (une liste amputée regonflée
    /// par des doublons jusqu'à son `count` n'est pas crue).
    #[test]
    fn forme_des_cve_et_doublons() {
        let cve = |t: &str| cve_de(&serde_json::json!({ "cveID": t }));
        assert_eq!(cve(" cve-2024-3400 ").as_deref(), Some("CVE-2024-3400"));
        assert_eq!(cve("CVE-2024-123456").as_deref(), Some("CVE-2024-123456"));
        for faux in [
            "",
            "CVE-",
            "CVE-2024-123",
            "CVE-24-1234",
            "CVE-20245-1234",
            "CVE-2024-12a4",
            "CVE-2024-1234-5",
            "CVE-２０２４-1234",
            "CVE-2024-١٢٣٤",
            "XCVE-2024-1234",
            "CVE-2024 -1234",
        ] {
            assert_eq!(cve(faux), None, "{faux}");
        }
        assert_eq!(cve_de(&serde_json::json!({ "cveID": 20_241_234 })), None);
        let mut v: serde_json::Value =
            serde_json::from_slice(&catalogue_invente(1_000, Some(1_000), Some(DATE))).unwrap();
        assert_eq!(
            mesurer(&serde_json::to_vec(&v).unwrap()).map(|m| m.entrees),
            Some(1_000)
        );
        // Un doublon : 999 distinctes ; `count` 1 000 ne tient plus, 999 tient.
        v["vulnerabilities"][1] = v["vulnerabilities"][0].clone();
        assert_eq!(mesurer(&serde_json::to_vec(&v).unwrap()), None);
        v["count"] = 999.into();
        assert_eq!(mesurer(&serde_json::to_vec(&v).unwrap()).map(|m| m.entrees), Some(999));
        // Une entrée d'une autre forme, même avec le bon `count` : illisible.
        v["vulnerabilities"][1] = serde_json::json!({"cveID": "pas une CVE"});
        assert_eq!(mesurer(&serde_json::to_vec(&v).unwrap()), None);
    }

    /// La note d'âge sort à `FRAICHE` exactement (l'écran et le résultat la partagent, `reserves`) ; la note de
    /// source figée au-delà de `SOURCE_FIGEE` ; une date de source inconnue se dit.
    #[test]
    fn notes_d_age_et_de_source() {
        let lu = |age, age_source| Lu {
            failles: Vec::new(),
            age,
            age_source,
            refus: None,
        };
        let une_seconde = Duration::from_secs(1);
        let juste_avant = FRAICHE.checked_sub(une_seconde).unwrap();
        assert!(note_d_age(juste_avant).is_none());
        assert!(note_d_age(FRAICHE).is_some_and(|n| n.contains("24 h") && n.contains("pas rafraîchie")));
        assert_eq!(reserves(&lu(juste_avant, Some(SOURCE_FIGEE))), Vec::<String>::new());
        assert_eq!(reserves(&lu(FRAICHE, Some(SOURCE_FIGEE))).len(), 1);
        let figee = reserves(&lu(Duration::ZERO, Some(SOURCE_FIGEE + une_seconde)));
        assert_eq!(figee.len(), 1);
        assert!(
            figee[0].contains("depuis 14 jours") && figee[0].contains("figée"),
            "{}",
            figee[0]
        );
        let inconnue = reserves(&lu(Duration::ZERO, None));
        assert!(inconnue.len() == 1 && inconnue[0].contains("illisible"), "{inconnue:?}");
        crate::langue::en_anglais(|| {
            for n in reserves(&lu(FRAICHE * 3, Some(SOURCE_FIGEE * 2))) {
                assert!(n.is_ascii() && !n.contains("copie") && !n.contains("depuis"), "{n}");
            }
        });
    }

    /// Campagne FM, run 1, point 6 : le catalogue donné aux autres outils (COM-CHN-002, bilan d'Arch, logiciels
    /// périmés) porte ses réserves, les mêmes qu'à l'écran : une copie vieille ou une liste reçue refusée n'en sortent
    /// plus comme une liste crue et fraîche.
    #[test]
    fn catalogue_donne_avec_ses_reserves() {
        let lu = |age, refus| Lu {
            failles: Vec::new(),
            age,
            age_source: Some(Duration::ZERO),
            refus,
        };
        assert_eq!(Catalogue::de(lu(Duration::ZERO, None)).reserves, Vec::<String>::new());
        let vieille = Catalogue::de(lu(FRAICHE * 3, None));
        assert_eq!(vieille.reserves, reserves(&lu(FRAICHE * 3, None)));
        assert!(vieille.reserves[0].contains("pas rafraîchie"), "{:?}", vieille.reserves);
        let refusee = Catalogue::de(lu(Duration::ZERO, Some(Invraisemblance::Retrecie)));
        assert!(
            refusee.reserves[0].contains("reçu mais refusé"),
            "{:?}",
            refusee.reserves
        );
    }

    /// Relecture de FM-4 (passe 6, verite-bilan-3) : seule une copie pas rafraîchie s'explique par l'absence de réseau
    /// ; une liste reçue refusée, figée chez la CISA ou de date illisible est marquée `meme_hors_ligne`.
    #[test]
    fn reserves_hors_reseau_marquees() {
        let lu = |age, age_source, refus| Lu {
            failles: Vec::new(),
            age,
            age_source,
            refus,
        };
        let jours = |n: u64| Duration::from_hours(24 * n);
        assert!(!Catalogue::de(lu(Duration::ZERO, Some(Duration::ZERO), None)).meme_hors_ligne);
        let vieille = Catalogue::de(lu(FRAICHE * 3, Some(jours(3)), None));
        assert!(!vieille.meme_hors_ligne && !vieille.reserves.is_empty());
        for (age_source, refus) in [
            (Some(jours(20)), None),
            (None, None),
            (Some(Duration::ZERO), Some(Invraisemblance::Recul)),
        ] {
            let c = Catalogue::de(lu(Duration::ZERO, age_source, refus));
            assert!(c.meme_hors_ligne && !c.reserves.is_empty(), "{:?}", c.reserves);
        }
        // Passe 7 (verite-bilan-1) : figée se mesure à la prise de la copie. Une copie de 20 jours d'une liste qui en
        // avait 1 n'est que vieille ; une copie d'un jour d'une liste qui en avait 20 est figée.
        let vieille = Catalogue::de(lu(jours(20), Some(jours(21)), None));
        assert!(!vieille.meme_hors_ligne, "{:?}", vieille.reserves);
        assert!(
            vieille.reserves.iter().all(|r| !r.contains("figée")),
            "{:?}",
            vieille.reserves
        );
        let figee = Catalogue::de(lu(jours(1), Some(jours(21)), None));
        assert!(figee.meme_hors_ligne, "{:?}", figee.reserves);
        assert!(
            figee
                .reserves
                .iter()
                .any(|r| r.contains("depuis 20 jours quand la copie a été prise")),
            "{:?}",
            figee.reserves
        );
    }

    /// Une copie gardée posée pour l'essai relancé hors ligne du bilan d'Arch (`maj::hors_ligne_reserves_hors_reseau`),
    /// une cause par variante ; la même pour le KEV et l'EPSS (`classement_epss::classement_hors_ligne_pour_essai`).
    #[cfg(target_os = "linux")]
    #[derive(Debug)]
    pub(crate) enum CopieDEssai {
        Aucune,
        /// Prise il y a `copie` jours, d'une liste alors vieille de `liste` jours.
        Saine {
            copie: u64,
            liste: u64,
        },
        Illisible,
        /// Changée hors de Vanguard depuis son sceau.
        SceauRefuse,
        /// Une liste datée de trois jours dans le futur.
        Future,
    }

    #[cfg(target_os = "linux")]
    impl CopieDEssai {
        /// La copie posée à `lieu` (le dossier vidé d'abord), `liste(h)` donnant une liste datée d'il y a `h` heures.
        pub(crate) fn poser(&self, lieu: (&str, &str), liste: impl Fn(i64) -> Vec<u8>) {
            use crate::cache::{garder, vieillir_pour_essai};
            let dossier = crate::socle::dossier_local().join(lieu.0);
            let _ = std::fs::remove_dir_all(&dossier);
            crate::cache::oublier_redemande_pour_essai(lieu);
            match *self {
                CopieDEssai::Aucune => {}
                CopieDEssai::Saine { copie, liste: l } => {
                    garder(lieu, &liste(i64::try_from((copie + l) * 24).unwrap())).unwrap();
                    vieillir_pour_essai(lieu, Duration::from_hours(copie * 24));
                }
                CopieDEssai::Illisible => {
                    garder(lieu, b"pas une liste").unwrap();
                    vieillir_pour_essai(lieu, Duration::from_hours(48));
                }
                CopieDEssai::SceauRefuse => {
                    garder(lieu, &liste(24)).unwrap();
                    std::fs::write(dossier.join(lieu.1), b"changee hors de Vanguard").unwrap();
                }
                CopieDEssai::Future => garder(lieu, &liste(-72)).unwrap(),
            }
        }
    }

    /// Le catalogue lu d'une copie posée à `lieu` comme le dit `copie`, par le vrai chemin (`catalogue_par`, rien
    /// demandé sous le travail sans Internet voulu).
    #[cfg(target_os = "linux")]
    pub(crate) fn catalogue_hors_ligne_pour_essai(
        lieu: (&str, &str),
        copie: &CopieDEssai,
    ) -> Result<Catalogue, Indisponible> {
        let ici = crate::cache::maintenant_signe();
        copie.poser(lieu, |h| {
            let date = chrono::DateTime::from_timestamp(ici - h * 3600, 0)
                .unwrap()
                .to_rfc3339();
            catalogue_invente(1_500, Some(1_500), Some(&date))
        });
        catalogue_par(demande(), lieu, FRAICHE, None, ici)
            .map(Catalogue::de)
            .map_err(Indisponible::en_phrase)
    }

    fn copie_expiree(copie: u64, publication: u64, refus: Option<Invraisemblance>) -> Indisponible {
        let date = chrono::DateTime::parse_from_rfc3339(DATE).unwrap().timestamp();
        let octets = catalogue_invente(1, Some(1), Some(DATE));
        let maintenant = date + i64::try_from(publication * 86_400).unwrap();
        let Err(e) = lire_copie(&octets, Duration::from_hours(24 * copie), refus, maintenant) else {
            panic!("catalogue périmé accepté");
        };
        e.en_phrase()
    }

    #[test]
    fn refus_avec_copie_expiree() {
        let refus = Invraisemblance::SousPlancher;
        let e = copie_expiree(31, 32, Some(refus));
        assert!(e.meme_hors_ligne);
        assert!(e.raison.contains(&refus.texte()));
        assert!(e.raison.contains(tr!("copie de plus", "copy more than")));
        assert!(!copie_expiree(31, 32, None).meme_hors_ligne);
    }

    #[test]
    fn refus_avec_publication_expiree() {
        let refus = Invraisemblance::DateFuture;
        for (copie, figee) in [(29, false), (2, true)] {
            let e = copie_expiree(copie, 31, Some(refus));
            assert!(e.meme_hors_ligne);
            assert!(e.raison.contains(&refus.texte()));
            assert_eq!(e.raison.contains(tr!("figée", "frozen")), figee);
            assert_eq!(copie_expiree(copie, 31, None).meme_hors_ligne, figee);
        }
    }

    /// Bloqué contre la copie gardée (recul, liste amputée) : la note dit depuis quand aucune liste n'est acceptée,
    /// que la copie gardée est peut-être la fausse, et dans combien de jours une liste neuve sera reprise.
    #[test]
    fn note_du_blocage() {
        let n = note_de_refus(Invraisemblance::Retrecie, Duration::from_hours(24 * 10));
        assert!(
            n.contains("aucune liste reçue n'est acceptée depuis 10 jours")
                && n.contains("peut-être elle la fausse")
                && n.contains("quand elle aura un mois (dans 20 j"),
            "{n}"
        );
        let n = note_de_refus(Invraisemblance::Recul, TROP_VIEILLE * 2);
        assert!(n.contains("dans 0 j"), "{n}");
        // Un refus qui ne dépend pas de la copie gardée ne l'accuse pas.
        let n = note_de_refus(Invraisemblance::SousPlancher, Duration::from_hours(3));
        assert!(!n.contains("fausse") && n.contains("3 h"), "{n}");
        crate::langue::en_anglais(|| {
            let n = note_de_refus(Invraisemblance::Recul, Duration::from_hours(24 * 10));
            assert!(
                n.is_ascii() && n.contains("may itself be the fake one") && n.contains("in 20 days"),
                "{n}"
            );
        });
    }

    #[test]
    fn serveur_sans_client() {
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = ecoute.local_addr().unwrap();
        let (envoi, fin) = std::sync::mpsc::channel();
        let fil = std::thread::spawn(move || {
            envoi
                .send(crate::essais::accepter(&ecoute, Duration::ZERO).map(|_| ()))
                .unwrap();
        });
        let recu = fin.recv_timeout(crate::essais::LECTURE_SERVEUR);
        if recu.is_err() {
            // Libérer aussi une ancienne version restée dans accept.
            let _ = std::net::TcpStream::connect_timeout(&adresse, Duration::from_secs(1));
        }
        assert!(
            matches!(recu, Ok(Err(ref e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "{recu:?}"
        );
        fil.join().unwrap();
    }

    /// Un serveur local qui répond 200 avec `corps` à une seule demande.
    fn servir(corps: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/kev.json", ecoute.local_addr().unwrap());
        let fil = std::thread::spawn(move || {
            let mut prise = crate::essais::accepter(&ecoute, crate::essais::LECTURE_SERVEUR)
                .expect("demande du catalogue attendue");
            assert!(prise.read(&mut [0u8; 4096]).unwrap() > 0);
            let tete = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                corps.len()
            );
            prise.write_all(&[tete.as_bytes(), &corps].concat()).unwrap();
        });
        (adresse, fil)
    }

    /// Relecture de FM-1, le câblage entier (`catalogue_par`, serveur local, dossier jetable) : la garde, la date de
    /// la source, jusqu'au résultat PRO-KEV-001 et à `--json`. Une liste rejouée : refusée, la copie d'avant sert, le
    /// refus dit. Une liste que la CISA n'a pas republiée depuis 20 jours : acceptée mais dite figée. Depuis 40
    /// jours : pas lue, comme une copie de plus d'un mois.
    #[test]
    fn cablage_de_la_garde_jusqu_au_json() {
        let ici = crate::cache::maintenant_signe();
        let date = |jours: i64| {
            chrono::DateTime::from_timestamp(ici - jours * 86_400, 0)
                .unwrap()
                .to_rfc3339()
        };
        let lu_par = |lieu: (&'static str, &'static str), corps: Vec<u8>| {
            crate::cache::oublier_redemande_pour_essai(lieu);
            let (adresse, fil) = servir(corps);
            let lu = catalogue_par(
                crate::http::Demande::get(&adresse, Duration::from_secs(5)),
                lieu,
                Duration::ZERO,
                None,
                ici,
            );
            fil.join().unwrap();
            lu
        };
        // Les failles inventées sont ajoutées en 2026 : jugé le 31 décembre 2099 sur 7 jours, rien d'ajouté.
        let juge = |lu| {
            resultat::resultat(
                lu,
                7,
                NaiveDate::from_ymd_opt(2099, 12, 31).unwrap(),
                || Ok(CvesIci::default()),
                |_| Ok(crate::protection::classement_epss::Classement::default()),
                (chrono::Utc::now(), std::time::Instant::now()),
            )
        };
        let propre = |lieu: (&str, &str)| {
            let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
        };
        let lieu = ("essai-kev-cablage", "kev.json");
        propre(lieu);
        let lu = lu_par(lieu, catalogue_invente(1_500, Some(1_500), Some(&date(1)))).unwrap();
        assert!(lu.refus.is_none() && lu.age_source.is_some_and(|a| a >= Duration::from_hours(24)));
        assert_eq!(juge(Ok(lu)).verdict(), "sain");
        let lu = lu_par(lieu, catalogue_invente(1_500, Some(1_500), Some(&date(2)))).unwrap();
        assert_eq!(lu.refus, Some(Invraisemblance::Recul));
        let r = juge(Ok(lu));
        assert_eq!(r.verdict(), "non-verifie");
        let json = crate::modele::resultat::json(&r);
        assert!(
            json.contains("refusé") && json.contains("aucune liste reçue n'est acceptée"),
            "{json}"
        );
        propre(lieu);
        let lieu = ("essai-kev-cablage-figee", "kev.json");
        propre(lieu);
        let lu = lu_par(lieu, catalogue_invente(1_500, Some(1_500), Some(&date(20)))).unwrap();
        assert!(lu.refus.is_none());
        let r = juge(Ok(lu));
        assert_eq!(r.verdict(), "non-verifie");
        let json = crate::modele::resultat::json(&r);
        assert!(json.contains("pas mis à jour par la CISA depuis 20 jours"), "{json}");
        propre(lieu);
        let lieu = ("essai-kev-cablage-mois", "kev.json");
        propre(lieu);
        let Err(echec) = lu_par(lieu, catalogue_invente(1_500, Some(1_500), Some(&date(40)))) else {
            panic!("une liste publiée il y a 40 jours est lue");
        };
        assert!(
            echec.meme_hors_ligne,
            "figée dès la prise : le réseau coupé ne l'explique pas"
        );
        let r = juge(Err(echec.raison));
        assert_eq!(r.verdict(), "non-verifie");
        let json = crate::modele::resultat::json(&r);
        assert!(
            json.contains("pas mis à jour par la CISA depuis 40 jours quand la copie a été prise"),
            "{json}"
        );
        propre(lieu);
    }

    /// Les notes EPSS de l'écran : sans Internet, une phrase finie sans « ?. » ; les réserves et les CVE sans score
    /// aussi, en français comme en anglais.
    #[test]
    fn notes_epss_de_l_ecran() {
        use crate::protection::classement_epss::Classement;
        let cves: std::collections::HashSet<String> = ["CVE-2099-0001".to_string()].into();
        let sans = Err("pas d'Internet ?".to_string());
        assert_eq!(
            notes_epss(&sans, &cves, &[]),
            ["classement EPSS non disponible : pas d'Internet ?"]
        );
        let c = Ok(Classement::pour_essai(
            &[],
            &["copie EPSS vieille de 2 jours, pas rafraîchie"],
        ));
        assert_eq!(
            notes_epss(&c, &cves, &[]),
            ["copie EPSS vieille de 2 jours, pas rafraîchie."]
        );
        let en = crate::langue::en_anglais(|| notes_epss(&Err("no Internet?".to_string()), &cves, &[]));
        assert_eq!(en, ["EPSS ranking not available: no Internet?"]);
        for n in [&notes_epss(&sans, &cves, &[])[0], &en[0]] {
            assert!(!n.contains("?.") && !n.contains(".."), "{n}");
        }
    }
}
