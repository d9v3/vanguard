//! Le classement des failles par l'EPSS de FIRST : la probabilité, prévue sur 30 jours, qu'une CVE soit exploitée.
//! La liste entière (un gzip d'environ 3 Mio) est téléchargée une fois par jour par `socle::cache`, le seul endroit
//! qui télécharge : rien de cet ordinateur ne part (on prend la liste entière), et sans Internet demandé rien ne
//! part du tout. Elle est lue en flux par `epss` (lecteur pur, fuzzé), qui ne garde que les CVE demandées.
//!
//! La règle est asymétrique (R5 de l'étude du 30 nov. 2026) : l'EPSS ne fait que MONTER ou CLASSER, jamais baisser.
//! Une faille du catalogue KEV de la CISA reste critique quel que soit son EPSS (un EPSS forgé à 0 n'y change rien) ;
//! une faille d'EPSS au moins `epss::SEUIL` sort, nommée, au moins en Moyen ; les autres se rangent dans l'ordre de
//! l'EPSS. Sans classement (pas de liste, liste illisible, refusée par la garde ou trop vieille), rien ne baisse et
//! rien n'est dit faible : la réserve « classement EPSS non disponible : … » est dite (`non_disponible`).
//!
//! La liste n'est protégée que par TLS : une réponse qui recule dans le temps (`score_date`), maigrit d'un coup, passe
//! sous le plancher ou se date dans le futur est refusée par la garde du cache (`GARDE`), et la copie d'avant sert, ce
//! que la réserve dit. Une liste forgée plus récente passerait : elle peut faire MONTER une faille à tort, jamais en
//! cacher une, puisque rien ne baisse.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

use super::epss::{self, SEUIL};
use crate::modele::raison::Echec as Panne;
use crate::socle::cache::{Echec, Garde, Liste, Mesure};
use crate::{tr, trf};

/// L'adresse officielle du fichier courant. FIRST l'a confié à Empirical Security en 2025 : l'ancien domaine
/// (epss.cyentia.com) ne sert plus. Elle redirige vers le fichier du jour, sur le même hôte.
const ADRESSE: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
/// FIRST recalcule les scores chaque jour.
const FRAICHE: Duration = Duration::from_hours(24);
/// Au-delà, la copie ne sert plus (hors ligne, FIRST injoignable), comme celle du catalogue de la CISA.
const TROP_VIEILLE: Duration = Duration::from_hours(30 * 24);
/// Au-delà, des scores que FIRST n'a pas recalculés sont dits figés : elle publie tous les jours ; une semaine laisse
/// passer une panne chez elle sans fausse alarme. Une même liste renvoyée chaque jour (miroir, CDN figé, proxy) est
/// acceptée par la garde (sa date n'a pas reculé) et sa copie paraît neuve : seule `score_date` dit qu'elle ne bouge
/// plus.
pub(crate) const SOURCE_FIGEE: Duration = Duration::from_hours(7 * 24);
/// La copie gardée : sous-dossier et nom, dans le dossier de Vanguard.
pub(crate) const LIEU: (&str, &str) = ("epss", "epss_scores.csv.gz");
/// Au-dessous, ce n'est pas la liste : elle compte 414 463 CVE le 30 nov. 2026, et ne fait que grandir.
const PLANCHER: u64 = 200_000;
/// Le contexte de ses échecs (`modele::raison::Echec`, ici `Panne` : `Echec` est celui du cache).
const CONTEXTE: &str = "protection/epss";

/// La garde de vraisemblance de la liste (`socle::cache::Garde`) : la même pour le programme et pour les canaris de
/// la veille de nuit (`canaris`), qui voient ainsi un changement de format avant les utilisateurs.
pub(crate) const GARDE: Garde = Garde {
    plancher: PLANCHER,
    // La copie d'avant cesse d'être la base quand elle ne sert plus elle-même (`TROP_VIEILLE`) : une liste fausse
    // acceptée une fois ne bloque les vraies qu'un mois au plus.
    base_max: TROP_VIEILLE,
    mesurer,
};

/// La mesure de la liste pour sa garde : `score_date` et le nombre de CVE distinctes. `None` si elle est illisible
/// (`epss::lire`), ou si plus d'une ligne sur cent est écartée : un changement de format, ou une liste retouchée, n'est
/// pas crue.
pub(crate) fn mesurer(octets: &[u8]) -> Option<Mesure> {
    let lu = epss::lire(octets, &HashSet::new()).ok()?;
    (u128::from(lu.refusees).saturating_mul(100) <= u128::from(lu.lignes)).then_some(Mesure {
        date: lu.date,
        entrees: lu.lignes,
    })
}

/// Une réponse 200 qui est la liste (une page de portail Wi-Fi ne remplace jamais la copie d'avant).
fn lisible(octets: &[u8]) -> bool {
    epss::lire(octets, &HashSet::new()).is_ok()
}

/// La demande de la liste : la même pour le programme et pour les canaris de la veille de nuit (`canaris`).
pub(crate) fn demande() -> crate::http::Demande<'static> {
    crate::http::Demande {
        taille_max: u64::try_from(epss::COMPRESSE_MAX).unwrap_or(u64::MAX),
        ..crate::http::Demande::get(ADRESSE, Duration::from_secs(60))
    }
}

/// Les scores des CVE demandées, et ce qui empêche de croire la liste lue complète et à jour (une phrase par
/// réserve : copie pas rafraîchie, liste reçue refusée, scores figés, lignes écartées). Une CVE sans score n'est
/// jamais dite « faible » : elle garde sa place.
#[derive(Debug, Default)]
pub(crate) struct Classement {
    scores: HashMap<String, f64>,
    pub reserves: Vec<String>,
}

impl Classement {
    /// Un classement inventé, pour les essais de ceux qui s'en servent.
    #[cfg(test)]
    pub(crate) fn pour_essai(scores: &[(&str, f64)], reserves: &[&str]) -> Classement {
        Classement {
            scores: scores.iter().map(|(c, s)| ((*c).to_string(), *s)).collect(),
            reserves: reserves.iter().map(|r| (*r).to_string()).collect(),
        }
    }

    /// Le score d'une CVE, s'il est connu.
    pub(crate) fn score(&self, cve: &str) -> Option<f64> {
        self.scores.get(cve).copied()
    }

    /// Les CVE de `cves` qui ne sont pas au catalogue KEV (`au_kev`, déjà critiques) et dont l'EPSS atteint le
    /// seuil, la plus probable d'abord, chacune une fois.
    pub(crate) fn elevees<'a>(
        &self,
        cves: impl IntoIterator<Item = &'a str>,
        au_kev: &dyn Fn(&str) -> bool,
    ) -> Vec<(&'a str, f64)> {
        let mut v: Vec<(&str, f64)> = cves
            .into_iter()
            .filter(|c| !au_kev(c))
            .filter_map(|c| self.score(c).filter(|s| *s >= SEUIL).map(|s| (c, s)))
            .collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(b.0)));
        v.dedup_by(|a, b| a.0 == b.0);
        v
    }
}

/// L'ordre de deux failles : celle du catalogue KEV d'abord, toujours ; puis la plus haute probabilité ; une faille
/// sans score après celles qui en ont un (sans rien en conclure : elle n'est pas dite faible).
pub(crate) fn comparer(kev_a: bool, epss_a: Option<f64>, kev_b: bool, epss_b: Option<f64>) -> Ordering {
    kev_b.cmp(&kev_a).then_with(|| match (epss_a, epss_b) {
        (Some(a), Some(b)) => b.total_cmp(&a),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    })
}

/// « 34 % » : une probabilité de l'EPSS, arrondie à l'unité ; sous 1 %, « < 1 % ».
pub(crate) fn pour_cent(p: f64) -> String {
    let arrondi = format!("{:.0}", p * 100.0);
    if arrondi == "0" {
        return tr!("< 1 %", "< 1%").to_string();
    }
    trf!("{arrondi} %", "{arrondi}%")
}

/// La réserve d'un classement qui manque : rien n'est baissé ni dit faible.
pub(crate) fn non_disponible(raison: &str) -> String {
    trf!(
        "classement EPSS non disponible : {raison}",
        "EPSS ranking not available: {raison}"
    )
}

/// La mention de la source, pour les pages qui citent leurs sources (l'écran des logiciels pas à jour, sous Windows).
#[cfg_attr(
    not(any(windows, test)),
    allow(dead_code, reason = "l'écran qui la cite est celui de Windows")
)]
pub(crate) fn mention() -> &'static str {
    tr!(
        "probabilités d'exploitation : données EPSS de FIRST",
        "exploitation probabilities: EPSS data from FIRST"
    )
}

/// Le classement des CVE de `cves`. Vide (aucune CVE) : rien n'est demandé.
pub(crate) fn classement(cves: &HashSet<String>) -> Result<Classement, Panne> {
    classement_selon(None, cves)
}

/// `classement`, ou, quand `coupure` dit pourquoi rien ne doit partir (réglage des versions des logiciels), la copie
/// gardée seule, sans rien demander.
pub(crate) fn classement_selon(coupure: Option<&str>, cves: &HashSet<String>) -> Result<Classement, Panne> {
    if cves.is_empty() {
        return Ok(Classement::default());
    }
    let maintenant = crate::socle::cache::maintenant_signe();
    match coupure {
        None => classement_de(
            crate::socle::cache::liste_gardee(demande(), LIEU, FRAICHE, lisible, &GARDE),
            cves,
            maintenant,
        ),
        Some(pourquoi) => match crate::socle::cache::gardee(LIEU, crate::socle::cache::LISTE_MAX) {
            Ok(Some(copie)) => lire_copie(copie, None, cves, maintenant),
            Ok(None) => Err(Panne::echoue(CONTEXTE, pourquoi)),
            Err(refus) => Err(Panne::echoue(
                CONTEXTE,
                trf!("{pourquoi} ; {}", "{pourquoi}; {}", refus.texte()),
            )),
        },
    }
}

/// Le classement d'après une liste demandée au cache : sa copie (la nouvelle ou celle d'avant), et pourquoi elle n'a
/// pas été rafraîchie.
fn classement_de(liste: Liste, cves: &HashSet<String>, maintenant: i64) -> Result<Classement, Panne> {
    // `resultat` rend la copie d'avant sans son manque : il se garde ici, pour être dit.
    let manque = liste.manque;
    let copie = liste.resultat(false).map_err(|e| {
        Panne::echoue(
            CONTEXTE,
            match e {
                Echec::Reponse(code) => trf!("FIRST a répondu {code}", "FIRST answered {code}"),
                Echec::SansReponse => tr!("pas d'Internet ?", "no Internet?").to_string(),
                autre => autre.raison(),
            },
        )
    })?;
    lire_copie(copie, manque, cves, maintenant)
}

/// Le classement d'une copie gardée (`age` : depuis son téléchargement), à l'heure `maintenant`.
fn lire_copie(
    (octets, age): (Vec<u8>, Duration),
    manque: Option<Echec>,
    cves: &HashSet<String>,
    maintenant: i64,
) -> Result<Classement, Panne> {
    if age > TROP_VIEILLE {
        let vieille = tr!(
            "copie de plus d'un mois, rafraîchissement impossible",
            "copy more than a month old, could not refresh it"
        );
        return Err(Panne::echoue(
            CONTEXTE,
            match manque {
                Some(m) => trf!("{vieille} ({})", "{vieille} ({})", m.raison()),
                None => vieille.to_string(),
            },
        ));
    }
    let lu = epss::lire(&octets, cves).map_err(|i| {
        Panne::echoue(
            CONTEXTE,
            trf!(
                "copie de la liste illisible ({})",
                "copy of the list unreadable ({})",
                i.raison()
            ),
        )
    })?;
    // Une date au-delà de la marge d'horloge ne vaut rien : jamais une liste qui ne vieillirait pas.
    if lu.date > crate::socle::cache::limite_du_futur(maintenant) {
        return Err(Panne::echoue(
            CONTEXTE,
            tr!(
                "scores datés dans le futur (l'horloge de cet ordinateur retarde, ou la liste est forgée)",
                "scores dated in the future (this computer's clock is behind, or the list is forged)"
            ),
        ));
    }
    let age_source = Duration::from_secs(u64::try_from(maintenant.saturating_sub(lu.date)).unwrap_or(0));
    if age_source > TROP_VIEILLE {
        return Err(Panne::echoue(
            CONTEXTE,
            tr!(
                "scores pas recalculés par FIRST depuis plus d'un mois (liste figée ou rejouée ?)",
                "scores not recomputed by FIRST for more than a month (frozen or replayed list?)"
            ),
        ));
    }
    let mut reserves = Vec::new();
    match manque {
        Some(Echec::Invraisemblable(i)) => reserves.push(trf!(
            "copie EPSS d'avant (vieille de {}) gardée : liste reçue refusée, {}",
            "previous EPSS copy ({} old) kept: received list refused, {}",
            super::kev::duree(age),
            i.raison()
        )),
        autre if age >= FRAICHE => reserves.push(match autre {
            Some(m) => trf!(
                "copie EPSS vieille de {}, pas rafraîchie ({})",
                "EPSS copy {} old, not refreshed ({})",
                super::kev::duree(age),
                m.raison()
            ),
            None => trf!(
                "copie EPSS vieille de {}, pas rafraîchie",
                "EPSS copy {} old, not refreshed",
                super::kev::duree(age)
            ),
        }),
        _ => {}
    }
    if age_source > SOURCE_FIGEE {
        reserves.push(trf!(
            "scores EPSS pas recalculés par FIRST depuis {} jours (liste figée ou rejouée ?)",
            "EPSS scores not recomputed by FIRST for {} days (frozen or replayed list?)",
            age_source.as_secs() / (24 * 3600)
        ));
    }
    if lu.refusees > 0 {
        reserves.push(trf!(
            "{} ligne(s) de la liste EPSS illisible(s), écartée(s)",
            "{} unreadable line(s) of the EPSS list, set aside",
            lu.refusees
        ));
    }
    Ok(Classement {
        scores: lu.scores,
        reserves,
    })
}

// Les aides que d'autres essais empruntent (canaris, dernières failles, logiciels pas à jour) : le module d'essais
// reste privé et en `mod tests`, comme le veut la garde des prises réseau (http/envois.rs) qui le met de côté.
#[cfg(test)]
pub(crate) use tests::{anglais_pur, liste_inventee};

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::epss::tests::{csv_invente, ensemble, gzip};
    use crate::socle::cache::Invraisemblance;
    use std::io::{Read, Write};

    /// Une liste inventée au format réel, compressée : `n` CVE (`CVE-2099-1000000` et suivantes), datée `date`, et
    /// les lignes de `en_plus` à la fin.
    pub(crate) fn liste_inventee(date: &str, n: u32, en_plus: &str) -> Vec<u8> {
        let mut csv = csv_invente(date, n);
        csv.extend_from_slice(en_plus.as_bytes());
        gzip(&csv)
    }

    /// La date d'il y a `heures` heures, au format de `score_date`.
    fn il_y_a(heures: i64) -> String {
        (chrono::Utc::now() - chrono::Duration::hours(heures))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string()
    }

    /// Un serveur local qui répond `reponse` à une demande.
    fn serveur(reponse: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/epss_scores-current.csv.gz", ecoute.local_addr().unwrap());
        let fil = std::thread::spawn(move || {
            let (mut prise, _) = ecoute.accept().unwrap();
            prise.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let _ = prise.read(&mut [0u8; 4096]);
            let _ = prise.write_all(&reponse);
        });
        (adresse, fil)
    }

    fn reponse(code: &str, corps: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            corps.len()
        )
        .into_bytes();
        r.extend_from_slice(corps);
        r
    }

    /// La liste demandée au serveur local (copie toujours à redemander), gardée à `lieu`, puis classée.
    fn recu(lieu: (&str, &str), reponse: Vec<u8>, cves: &HashSet<String>) -> Result<Classement, String> {
        let (adresse, fil) = serveur(reponse);
        let l = crate::socle::cache::liste_gardee(
            crate::http::Demande::get(&adresse, Duration::from_secs(5)),
            lieu,
            Duration::ZERO,
            lisible,
            &GARDE,
        );
        fil.join().unwrap();
        classement_de(l, cves, crate::socle::cache::maintenant_signe()).map_err(String::from)
    }

    fn propre(lieu: (&str, &str)) {
        let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
    }

    /// L'anglais d'une phrase : rien de français dedans.
    pub(crate) fn anglais_pur(t: &str) {
        for mot in [
            " : ", " de ", " du ", " le ", " la ", "copie", "liste", "jours", "pas ", "é", "è", "à",
        ] {
            assert!(!t.contains(mot), "« {mot} » dans : {t}");
        }
    }

    const UNE: &str = "CVE-2099-1000042";
    const AUTRE: &str = "CVE-2026-55555";

    /// La garde : mesurée par `score_date` et les CVE distinctes ; sous le plancher, plus d'une ligne sur cent
    /// écartée, rejouée (plus ancienne que la copie) ou rétrécie : refusée.
    #[test]
    fn garde_de_la_liste() {
        let maintenant = crate::socle::cache::maintenant_signe();
        let gz = liste_inventee(&il_y_a(2), 200_000, "");
        let m = mesurer(&gz).unwrap();
        assert_eq!(m.entrees, 200_000);
        assert_eq!(crate::socle::cache::juger(&GARDE, None, &gz, maintenant), Ok(m));
        let court = liste_inventee(&il_y_a(2), 199_999, "");
        assert_eq!(
            crate::socle::cache::juger(&GARDE, None, &court, maintenant),
            Err(Invraisemblance::SousPlancher)
        );
        // Plus d'une ligne sur cent écartée : mesure illisible ; une sur cent : crue.
        let fautes = "CVE-2099-1,1.5,0.1\n".repeat(2_001);
        assert_eq!(mesurer(&liste_inventee(&il_y_a(2), 200_000, &fautes)), None);
        let fautes = "CVE-2099-1,1.5,0.1\n".repeat(2_000);
        assert!(mesurer(&liste_inventee(&il_y_a(2), 200_000, &fautes)).is_some());
        // Rejouée : plus ancienne que la base.
        let base = Mesure {
            date: m.date + 3600,
            entrees: 200_000,
        };
        assert_eq!(
            crate::socle::cache::juger(&GARDE, Some(base), &gz, maintenant),
            Err(Invraisemblance::Recul)
        );
        // Rétrécie : plus d'un cinquième de moins que la base.
        let base = Mesure {
            date: m.date,
            entrees: 300_000,
        };
        assert_eq!(
            crate::socle::cache::juger(&GARDE, Some(base), &gz, maintenant),
            Err(Invraisemblance::Retrecie)
        );
        // Datée dans le futur.
        let futur = (chrono::Utc::now() + chrono::Duration::hours(2))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        assert_eq!(
            crate::socle::cache::juger(&GARDE, None, &liste_inventee(&futur, 200_000, ""), maintenant),
            Err(Invraisemblance::DateFuture)
        );
        // Sans en-tête : illisible, jamais une liste vide.
        assert!(!lisible(&gzip(b"cve,epss,percentile\nCVE-2099-0001,0.5,0.5\n")));
        assert_eq!(mesurer(b"<html>portail</html>"), None);
    }

    /// Téléchargée par le cache (serveur local), gardée, classée ; puis une liste plus vieille rejouée est refusée,
    /// la copie d'avant sert et la réserve le dit ; une liste rétrécie aussi ; une panne garde la copie.
    #[test]
    fn telechargee_puis_rejeu_refuse() {
        let lieu = ("essai-epss-rejeu", "epss_scores.csv.gz");
        propre(lieu);
        let cves = ensemble(&[UNE, AUTRE]);
        let plus = format!("{AUTRE},0.31,0.97\n");
        // Une seule date : deux appels à `il_y_a` feraient reculer la seconde liste d'une fraction de seconde.
        let date = il_y_a(1);
        let neuve = liste_inventee(&date, 200_000, &plus);
        let c = recu(lieu, reponse("200 OK", &neuve), &cves).unwrap();
        assert_eq!(c.score(UNE), Some(0.000_42));
        assert_eq!(c.score(AUTRE), Some(0.31));
        assert!(c.reserves.is_empty(), "{:?}", c.reserves);
        // Rejeu : une liste d'il y a trois jours, où AUTRE aurait 0.
        let vieille = liste_inventee(&il_y_a(72), 200_000, &format!("{AUTRE},0.0,0.0\n"));
        let c = recu(lieu, reponse("200 OK", &vieille), &cves).unwrap();
        assert_eq!(c.score(AUTRE), Some(0.31), "la copie d'avant sert");
        assert_eq!(c.reserves.len(), 1, "{:?}", c.reserves);
        assert!(
            c.reserves[0]
                .starts_with("copie EPSS d'avant (vieille de 0 h) gardée : liste reçue refusée, plus ancienne"),
            "{}",
            c.reserves[0]
        );
        assert_eq!(
            crate::socle::cache::gardee(lieu, crate::socle::cache::LISTE_MAX)
                .unwrap()
                .unwrap()
                .0,
            neuve,
            "la copie gardée n'a pas changé"
        );
        // Rétrécie : 200 000 contre 260 000.
        let grande = liste_inventee(&date, 260_000, &plus);
        recu(lieu, reponse("200 OK", &grande), &cves).unwrap();
        let c = recu(lieu, reponse("200 OK", &neuve), &cves).unwrap();
        assert!(c.reserves[0].contains("cinquième"), "{:?}", c.reserves);
        // Panne : la copie d'avant sert, rien n'est dit faible.
        let c = recu(lieu, reponse("500 Internal Server Error", b"panne"), &cves).unwrap();
        assert_eq!(c.score(AUTRE), Some(0.31));
        // Une page qui n'est pas la liste : la copie d'avant sert aussi.
        let c = recu(lieu, reponse("200 OK", b"<html>portail Wi-Fi</html>"), &cves).unwrap();
        assert_eq!(c.score(AUTRE), Some(0.31));
        propre(lieu);
        // Sans copie : la panne est dite, jamais un classement vide.
        let e = recu(lieu, reponse("503 Service Unavailable", b""), &cves).unwrap_err();
        assert_eq!(e, "FIRST a répondu 503");
        let e = recu(lieu, reponse("200 OK", b"<html>portail</html>"), &cves).unwrap_err();
        assert!(e.contains("illisible"), "{e}");
        propre(lieu);
    }

    /// Une copie trop vieille, des scores figés chez FIRST ou datés dans le futur, une copie illisible : jamais un
    /// classement sans réserve.
    #[test]
    fn copie_vieille_ou_figee() {
        let cves = ensemble(&[UNE]);
        let maintenant = crate::socle::cache::maintenant_signe();
        let lire = |date: &str, age_h: u64, manque| {
            lire_copie(
                (liste_inventee(date, 10, ""), Duration::from_hours(age_h)),
                manque,
                &cves,
                maintenant,
            )
            .map_err(String::from)
        };
        assert_eq!(lire(&il_y_a(1), 1, None).unwrap().reserves, Vec::<String>::new());
        let c = lire(&il_y_a(30), 30, Some(Echec::SansReponse)).unwrap();
        assert_eq!(
            c.reserves,
            ["copie EPSS vieille de 30 h, pas rafraîchie (pas d'Internet ?)"]
        );
        let c = lire(&il_y_a(8 * 24), 1, None).unwrap();
        assert_eq!(
            c.reserves,
            ["scores EPSS pas recalculés par FIRST depuis 8 jours (liste figée ou rejouée ?)"]
        );
        let e = lire(&il_y_a(31 * 24), 1, None).unwrap_err();
        assert!(e.contains("plus d'un mois"), "{e}");
        let e = lire(&il_y_a(1), 31 * 24, Some(Echec::SansReponse)).unwrap_err();
        assert_eq!(
            e,
            "copie de plus d'un mois, rafraîchissement impossible (pas d'Internet ?)"
        );
        let futur = (chrono::Utc::now() + chrono::Duration::hours(2))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        assert!(lire(&futur, 1, None).unwrap_err().contains("futur"));
        let e = lire_copie((b"abime".to_vec(), Duration::ZERO), None, &cves, maintenant)
            .unwrap_err()
            .to_string();
        assert_eq!(e, "copie de la liste illisible (archive)");
        let c = lire_copie(
            (
                gzip(&[csv_invente(&il_y_a(1), 10), b"CVE-2099-1,NaN,0.1\n".to_vec()].concat()),
                Duration::ZERO,
            ),
            None,
            &cves,
            maintenant,
        )
        .unwrap();
        assert_eq!(c.reserves, ["1 ligne(s) de la liste EPSS illisible(s), écartée(s)"]);
        // En anglais, sans un mot de français.
        let en = crate::langue::en_anglais(|| {
            let mut v = lire(&il_y_a(8 * 24), 30, Some(Echec::SansReponse)).unwrap().reserves;
            v.push(lire(&il_y_a(31 * 24), 1, None).unwrap_err());
            v.push(lire(&il_y_a(1), 31 * 24, None).unwrap_err());
            v.push(lire(&futur, 1, None).unwrap_err());
            v.push(
                lire_copie((b"x".to_vec(), Duration::ZERO), None, &cves, maintenant)
                    .unwrap_err()
                    .to_string(),
            );
            v.push(non_disponible("no Internet?"));
            v.push(mention().to_string());
            v.push(pour_cent(0.004));
            v
        });
        assert_eq!(en.len(), 9, "{en:?}");
        for t in &en {
            anglais_pur(t);
        }
        assert_eq!(en[0], "EPSS copy 30 h old, not refreshed (no Internet?)");
        assert_eq!(en[6], "EPSS ranking not available: no Internet?");
        let refus = Some(Echec::Invraisemblable(Invraisemblance::Recul));
        let fr = lire(&il_y_a(1), 2, refus).unwrap().reserves;
        assert_eq!(
            fr,
            [
                "copie EPSS d'avant (vieille de 2 h) gardée : liste reçue refusée, plus ancienne que la copie déjà gardée \
              (une liste d'hier renvoyée ?)"
            ]
        );
        let refus = Some(Echec::Invraisemblable(Invraisemblance::Recul));
        let en = crate::langue::en_anglais(|| lire(&il_y_a(1), 2, refus).unwrap().reserves);
        assert_eq!(
            en,
            [
                "previous EPSS copy (2 h old) kept: received list refused, older than the copy already kept (yesterday's \
              list sent again?)"
            ]
        );
        anglais_pur(&en[0]);
    }

    /// L'ordre : le KEV d'abord, toujours, même d'EPSS 0 ; puis l'EPSS ; sans score, après, sans être dit faible.
    #[test]
    fn ordre_kev_d_abord() {
        assert_eq!(comparer(true, Some(0.0), false, Some(0.99)), Ordering::Less);
        assert_eq!(comparer(true, None, false, Some(0.99)), Ordering::Less);
        assert_eq!(comparer(false, Some(0.5), false, Some(0.2)), Ordering::Less);
        assert_eq!(comparer(false, None, false, Some(0.0)), Ordering::Greater);
        assert_eq!(comparer(true, Some(0.1), true, Some(0.9)), Ordering::Greater);
        let c = Classement {
            scores: [
                (UNE, 0.5),
                (AUTRE, 0.1),
                ("CVE-2099-0001", 0.099_99),
                ("CVE-2099-0002", 0.97),
            ]
            .into_iter()
            .map(|(c, s)| (c.to_string(), s))
            .collect(),
            reserves: Vec::new(),
        };
        let toutes = [UNE, AUTRE, "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", UNE];
        // CVE-2099-0002 au KEV : déjà critique, pas répétée ici ; sous le seuil et sans score : pas nommées.
        assert_eq!(c.elevees(toutes, &|c| c == "CVE-2099-0002"), [(UNE, 0.5), (AUTRE, 0.1)]);
        assert_eq!(pour_cent(0.31), "31 %");
        assert_eq!(pour_cent(0.004_9), "< 1 %");
        assert_eq!(pour_cent(1.0), "100 %");
    }

    /// Sans Internet : rien ne part vers le serveur local qui compte les connexions ; sans copie, la raison ; avec
    /// une copie, elle sert avec son âge.
    #[test]
    fn hors_ligne_rien_ne_part() {
        let lieu = ("essai-epss-hors-ligne", "epss_scores.csv.gz");
        propre(lieu);
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/epss_scores-current.csv.gz", ecoute.local_addr().unwrap());
        let cves = ensemble(&[UNE]);
        let classe = || {
            let l = crate::socle::cache::liste_gardee_selon(
                true,
                crate::http::Demande::get(&adresse, Duration::from_secs(1)),
                lieu,
                Duration::ZERO,
                lisible,
                &GARDE,
            );
            classement_de(l, &cves, crate::socle::cache::maintenant_signe())
        };
        let e = classe().unwrap_err().to_string();
        assert_ne!(e, "");
        crate::socle::cache::garder(lieu, &liste_inventee(&il_y_a(1), 100, "")).unwrap();
        crate::socle::cache::vieillir_pour_essai(lieu, Duration::from_hours(72));
        let c = classe().unwrap();
        assert_eq!(c.score(UNE), Some(0.000_42));
        assert!(c.reserves[0].contains("vieille de 3 jours"), "{:?}", c.reserves);
        ecoute.set_nonblocking(true).unwrap();
        assert!(
            matches!(ecoute.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "une demande est partie hors ligne"
        );
        propre(lieu);
    }

    /// Posée dans le processus relancé par `hors_ligne_par_le_vrai_reglage`.
    const RELANCE: &str = "VANGUARD_ESSAI_EPSS_HORS_LIGNE";

    /// Par le vrai réglage (`parametres::forcer_hors_ligne`, sans retour : dans un processus relancé à part), à la
    /// vraie adresse : sans copie, non disponible avec la raison ; avec une copie de trois jours, elle sert sous sa
    /// réserve, qui dit pourquoi elle n'est pas rafraîchie. Aucune CVE demandée : rien n'est lu ni demandé.
    #[test]
    fn hors_ligne_par_le_vrai_reglage() {
        if std::env::var_os(RELANCE).is_none() {
            let s = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "protection::classement_epss::tests::hors_ligne_par_le_vrai_reglage",
                    "--nocapture",
                ])
                .env(RELANCE, "1")
                .env_remove("VANGUARD_HORS_LIGNE")
                .output()
                .unwrap();
            let sortie = String::from_utf8_lossy(&s.stdout);
            assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}");
            assert!(sortie.contains("hors-ligne-verifie"), "{sortie}");
            return;
        }
        crate::parametres::forcer_hors_ligne();
        let attendu = crate::parametres::raison_hors_ligne();
        let cves = ensemble(&[UNE]);
        // Le dossier des essais est propre à ce processus : aucune copie.
        assert_eq!(classement(&cves).unwrap_err().to_string(), attendu);
        assert_eq!(classement(&HashSet::new()).unwrap().reserves, Vec::<String>::new());
        crate::socle::cache::garder(LIEU, &liste_inventee(&il_y_a(1), 100, "")).unwrap();
        crate::socle::cache::vieillir_pour_essai(LIEU, Duration::from_hours(72));
        let c = classement(&cves).unwrap();
        assert_eq!(c.score(UNE), Some(0.000_42));
        assert_eq!(
            c.reserves,
            [format!("copie EPSS vieille de 3 jours, pas rafraîchie ({attendu})")]
        );
        println!("hors-ligne-verifie");
    }
}
