//! La liste des CNA du programme CVE, pour le contact du fournisseur dans un brouillon de `signaler` : téléchargée
//! par `socle::cache` (le seul endroit qui télécharge) avec sa garde de vraisemblance, gardée scellée, lue par `cna`
//! (lecteur pur, fuzzé). `signaler` ne télécharge rien lui-même : il reçoit le chargeur (`pour_signaler`) en
//! paramètre, et l'essai « aucun code réseau » de `signaler` le tient.
//!
//! La source est le fichier que montre cve.org (son dépôt public sur GitHub), lu entier : rien de cet ordinateur ne
//! part, ni l'éditeur cherché, ni le produit. Sans Internet demandé, rien ne part du tout : la copie gardée sert,
//! avec son âge, ou la raison pour laquelle elle manque, que le brouillon dit sous « liste des CNA non disponible ».
//!
//! La liste ne porte aucune date : sa mesure de garde porte toujours la date 0 (`mesurer`), si bien que la garde ne
//! peut juger ni un recul ni une date future ; elle juge le plancher (`PLANCHER`), la forme (plus d'une entrée sur
//! vingt écartée : refusée), le rétrécissement (plus d'un cinquième) et le gonflement (plus d'un quart). Une liste
//! d'hier rejouée de même taille passe : elle ne change qu'un contact, que le brouillon dit toujours « à vérifier ».
//! Ce que la garde n'arrête pas : une entrée falsifiée dans une liste de taille vraisemblable (seul TLS la tient) ; un
//! contact forgé mène chez qui l'a écrit, peut-être un hameçonneur : d'où « à vérifier » et le CCCS toujours nommé.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::time::Duration;

use super::cna::{self, Annuaire};
use crate::socle::cache::{Echec, Garde, Liste, Mesure};
use crate::{tr, trf};

/// Le fichier de cve.org, dans son dépôt (branche `dev`, celle que le site publie). Le seul chemin permis de ce dépôt
/// (`http::CHEMINS`).
const ADRESSE: &str = "https://raw.githubusercontent.com/CVEProject/cve-website/dev/src/assets/data/CNAsList.json";
/// Une semaine : la liste change quelques fois par mois (une organisation entre, un contact change) ; un brouillon
/// n'a pas besoin de mieux, et un rapport ne retélécharge pas 750 Kio à chaque fois.
const FRAICHE: Duration = Duration::from_hours(7 * 24);
/// Au-delà, la copie ne sert plus (hors ligne, GitHub injoignable) : deux mois, un contact a pu changer.
const TROP_VIEILLE: Duration = Duration::from_hours(60 * 24);
/// La copie gardée : sous-dossier et nom, dans le dossier de Vanguard.
pub(crate) const LIEU: (&str, &str) = ("cna", "CNAsList.json");
/// Au-dessous, ce n'est pas la liste : 570 organisations le 1er déc. 2026, et elle ne fait que grandir (une centaine
/// de plus par an) ; la marge laisse passer des retraits en lot sans fausse alarme, pas une liste vidée.
const PLANCHER: u64 = 300;

/// La garde de vraisemblance de la liste (`socle::cache::Garde`) : la même pour le programme et pour les canaris de
/// la veille de nuit (`canaris`).
pub(crate) const GARDE: Garde = Garde {
    plancher: PLANCHER,
    // La copie d'avant cesse d'être la base quand elle ne sert plus elle-même : une liste fausse acceptée une fois ne
    // bloque les vraies que deux mois au plus.
    base_max: TROP_VIEILLE,
    mesurer,
};

/// La mesure de la liste pour sa garde : la date 0 (la liste n'en porte pas) et le nombre d'entrées gardées. `None`
/// si elle est illisible (`cna::lire`), ou si plus d'une entrée sur vingt est écartée : un changement de format, ou
/// une liste retouchée, n'est pas cru.
pub(crate) fn mesurer(octets: &[u8]) -> Option<Mesure> {
    let l = cna::lire(octets)?;
    let gardees = u64::try_from(l.cnas.len()).unwrap_or(u64::MAX);
    (u128::from(l.ecartees).saturating_mul(20) <= u128::from(gardees).saturating_add(u128::from(l.ecartees))).then_some(
        Mesure {
            date: 0,
            entrees: gardees,
        },
    )
}

/// Une réponse 200 qui est la liste (une page de portail Wi-Fi ne remplace jamais la copie d'avant).
fn lisible(octets: &[u8]) -> bool {
    cna::lire(octets).is_some()
}

/// La demande de la liste : la même pour le programme et pour les canaris de la veille de nuit (`canaris`).
pub(crate) fn demande() -> crate::http::Demande<'static> {
    crate::http::Demande {
        taille_max: u64::try_from(cna::TAILLE_MAX).unwrap_or(u64::MAX),
        ..crate::http::Demande::get(ADRESSE, Duration::from_secs(30))
    }
}

/// Pourquoi la liste n'est pas disponible, par le canal d'erreur commun : sa phrase, déjà dans la langue de
/// l'interface, que le brouillon dit telle quelle.
pub(crate) type Indisponible = crate::modele::Echec;

/// Le contexte de ses échecs.
const CONTEXTE: &str = "signaler/cna";

fn indisponible(phrase: impl Into<String>) -> Indisponible {
    Indisponible::echoue(CONTEXTE, phrase)
}

/// La liste pour un brouillon de `signaler`. `telecharger` : la demander au cache (rafraîchie au-delà de `FRAICHE`,
/// sauf hors ligne) ; sinon (le brouillon en JSON, fait sans question) la copie gardée seule, rien ne part. `Err` :
/// pourquoi elle n'est pas disponible (le brouillon la dit, avec le CCCS et la phrase de security.txt).
pub(crate) fn pour_signaler(telecharger: bool) -> Result<Annuaire, Indisponible> {
    if telecharger {
        return annuaire_de(crate::socle::cache::liste_gardee(
            demande(),
            LIEU,
            FRAICHE,
            lisible,
            &GARDE,
        ));
    }
    match crate::socle::cache::gardee(LIEU, crate::socle::cache::LISTE_MAX) {
        Ok(Some(copie)) => lire_copie(copie, None),
        Ok(None) => Err(indisponible(tr!(
            "aucune copie gardée, et rien n'est téléchargé pour un brouillon en JSON",
            "no kept copy, and nothing is downloaded for a JSON draft"
        ))),
        Err(refus) => Err(Indisponible::refuse(CONTEXTE, refus.texte())),
    }
}

/// L'annuaire d'après une liste demandée au cache : sa copie (la nouvelle ou celle d'avant), et pourquoi elle n'a pas
/// été rafraîchie.
fn annuaire_de(liste: Liste) -> Result<Annuaire, Indisponible> {
    // `resultat` rend la copie d'avant sans son manque : il se garde ici, pour être dit.
    let manque = liste.manque;
    let copie = liste.resultat(false).map_err(|e| {
        indisponible(match e {
            Echec::Reponse(code) => trf!("GitHub a répondu {code}", "GitHub answered {code}"),
            Echec::SansReponse => tr!("pas d'Internet ?", "no Internet?").to_string(),
            autre => autre.raison(),
        })
    })?;
    lire_copie(copie, manque)
}

/// L'annuaire d'une copie gardée (`age` : depuis son téléchargement).
fn lire_copie((octets, age): (Vec<u8>, Duration), manque: Option<Echec>) -> Result<Annuaire, Indisponible> {
    if age > TROP_VIEILLE {
        let vieille = tr!(
            "copie de plus de deux mois, rafraîchissement impossible",
            "copy more than two months old, could not refresh it"
        );
        return Err(indisponible(match manque {
            Some(m) => trf!("{vieille} ({})", "{vieille} ({})", m.raison()),
            None => vieille.to_string(),
        }));
    }
    let lu = cna::lire(&octets)
        .ok_or_else(|| indisponible(tr!("copie de la liste illisible", "copy of the list unreadable")))?;
    let mut reserves = Vec::new();
    match manque {
        Some(Echec::Invraisemblable(i)) => reserves.push(trf!(
            "copie d'avant de la liste des CNA (vieille de {}) gardée : liste reçue refusée, {}",
            "previous copy of the CNA list ({} old) kept: received list refused, {}",
            super::kev::duree(age),
            i.raison()
        )),
        autre if age >= FRAICHE => reserves.push(match autre {
            Some(m) => trf!(
                "copie de la liste des CNA vieille de {}, pas rafraîchie ({})",
                "CNA list copy {} old, not refreshed ({})",
                super::kev::duree(age),
                m.raison()
            ),
            None => trf!(
                "copie de la liste des CNA vieille de {}, pas rafraîchie",
                "CNA list copy {} old, not refreshed",
                super::kev::duree(age)
            ),
        }),
        _ => {}
    }
    if lu.ecartees > 0 {
        reserves.push(trf!(
            "{} entrée(s) de la liste des CNA illisible(s) ou hors bornes, écartée(s)",
            "{} entry(ies) of the CNA list unreadable or out of bounds, set aside",
            lu.ecartees
        ));
    }
    Ok(Annuaire {
        cnas: lu.cnas,
        reserves,
    })
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::classement_epss::anglais_pur;
    use crate::protection::cna::{entree_inventee, liste_inventee};
    use crate::socle::cache::Invraisemblance;
    use std::io::{Read, Write};

    /// Un serveur local qui répond `reponse` à une demande.
    fn serveur(reponse: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/CNAsList.json", ecoute.local_addr().unwrap());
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

    /// La liste demandée au serveur local (copie toujours à redemander, note d'un refus oubliée), gardée à `lieu`.
    fn recu(lieu: (&str, &str), reponse: Vec<u8>) -> Result<Annuaire, Indisponible> {
        crate::socle::cache::oublier_redemande_pour_essai(lieu);
        let (adresse, fil) = serveur(reponse);
        let l = crate::socle::cache::liste_gardee(
            crate::http::Demande::get(&adresse, Duration::from_secs(5)),
            lieu,
            Duration::ZERO,
            lisible,
            &GARDE,
        );
        fil.join().unwrap();
        annuaire_de(l)
    }

    fn propre(lieu: (&str, &str)) {
        let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
    }

    /// La garde : sans date (0), le recul et la date future ne jouent pas ; le plancher, la forme, le rétrécissement
    /// et le gonflement, si.
    #[test]
    fn garde_de_la_liste() {
        let maintenant = crate::socle::cache::maintenant_signe();
        let juger = |base, octets: &[u8]| crate::socle::cache::juger(&GARDE, base, octets, maintenant);
        let l = liste_inventee(300, &[]);
        assert_eq!(juger(None, &l), Ok(Mesure { date: 0, entrees: 300 }));
        assert_eq!(
            juger(None, &liste_inventee(299, &[])),
            Err(Invraisemblance::SousPlancher)
        );
        assert_eq!(juger(None, b"[]"), Err(Invraisemblance::SousPlancher));
        assert_eq!(
            juger(None, b"<html>portail</html>"),
            Err(Invraisemblance::MesureIllisible)
        );
        // Plus d'une entrée sur vingt écartée : mesure illisible ; une sur vingt : crue.
        let fautes: Vec<String> = vec!["{}".to_string(); 16];
        assert_eq!(mesurer(&liste_inventee(320, &fautes)).unwrap().entrees, 320);
        let fautes: Vec<String> = vec!["{}".to_string(); 17];
        assert_eq!(mesurer(&liste_inventee(320, &fautes)), None);
        // Rétrécie : plus d'un cinquième de moins que la base.
        let base = |n| Some(Mesure { date: 0, entrees: n });
        assert_eq!(juger(base(400), &l), Err(Invraisemblance::Retrecie));
        assert!(juger(base(375), &l).is_ok());
        // Gonflée : plus d'un quart de plus.
        assert_eq!(juger(base(239), &l), Err(Invraisemblance::Gonflee));
        assert!(juger(base(240), &l).is_ok());
        // Même liste rejouée : la garde ne peut pas la voir (pas de date), elle passe.
        assert!(juger(base(300), &l).is_ok());
    }

    /// Téléchargée par le cache (serveur local), gardée, lue ; puis une liste rétrécie est refusée, la copie d'avant
    /// sert et la réserve le dit ; une panne ou une page de portail gardent la copie ; sans copie, la raison.
    #[test]
    fn telechargee_puis_retrecie_refusee() {
        let lieu = ("essai-cna-retrecie", "CNAsList.json");
        propre(lieu);
        let zoe = entree_inventee("zoe", "Zoé Logiciels", "securite@zoe.example", "https://zoe.example/s");
        let neuve = liste_inventee(400, std::slice::from_ref(&zoe));
        let a = recu(lieu, reponse("200 OK", &neuve)).unwrap();
        assert_eq!(a.cnas.len(), 401);
        assert!(a.reserves.is_empty(), "{:?}", a.reserves);
        // Rétrécie : 310 contre 401, où Zoé aurait une autre adresse.
        let piege = entree_inventee(
            "zoe",
            "Zoé Logiciels",
            "securite@hameconneur.example",
            "https://h.example",
        );
        let a = recu(lieu, reponse("200 OK", &liste_inventee(310, &[piege]))).unwrap();
        assert_eq!(a.cnas.len(), 401, "la copie d'avant sert");
        assert_eq!(a.cnas[400].courriel.as_deref(), Some("securite@zoe.example"));
        assert_eq!(
            a.reserves,
            [
                "copie d'avant de la liste des CNA (vieille de 0 h) gardée : liste reçue refusée, plus d'un cinquième \
              de ses entrées a disparu d'un coup"
            ]
        );
        // Sous le plancher : refusée aussi.
        let a = recu(lieu, reponse("200 OK", &liste_inventee(10, &[]))).unwrap();
        assert!(a.reserves[0].contains("bien trop courte"), "{:?}", a.reserves);
        // Panne, puis page de portail : la copie d'avant sert.
        assert_eq!(
            recu(lieu, reponse("500 Internal Server Error", b"panne"))
                .unwrap()
                .cnas
                .len(),
            401
        );
        assert_eq!(
            recu(lieu, reponse("200 OK", b"<html>portail</html>"))
                .unwrap()
                .cnas
                .len(),
            401
        );
        propre(lieu);
        // Sans copie : la panne est dite, jamais un annuaire vide.
        assert_eq!(
            recu(lieu, reponse("503 Service Unavailable", b""))
                .unwrap_err()
                .to_string(),
            "GitHub a répondu 503"
        );
        assert!(recu(lieu, reponse("200 OK", b"[1]")).is_err());
        propre(lieu);
    }

    /// Une copie trop vieille ou illisible : jamais un annuaire ; vieille d'une semaine : une réserve ; des entrées
    /// écartées : dites.
    #[test]
    fn copie_vieille_illisible_ou_ecornee() {
        let lire = |octets: Vec<u8>, jours: u64, manque| lire_copie((octets, Duration::from_hours(jours * 24)), manque);
        let e = lire(liste_inventee(300, &[]), 61, Some(Echec::HorsLigne))
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            format!(
                "copie de plus de deux mois, rafraîchissement impossible ({})",
                Echec::HorsLigne.raison()
            )
        );
        assert_eq!(
            lire(b"pas du json".to_vec(), 0, None).unwrap_err().to_string(),
            "copie de la liste illisible"
        );
        let a = lire(liste_inventee(300, &[]), 8, None).unwrap();
        assert_eq!(
            a.reserves,
            ["copie de la liste des CNA vieille de 8 jours, pas rafraîchie"]
        );
        assert_eq!(
            lire(liste_inventee(300, &[]), 6, None).unwrap().reserves,
            Vec::<String>::new()
        );
        let a = lire(liste_inventee(300, &["{}".to_string(), "3".to_string()]), 0, None).unwrap();
        assert_eq!(
            a.reserves,
            ["2 entrée(s) de la liste des CNA illisible(s) ou hors bornes, écartée(s)"]
        );
        // L'anglais de chaque phrase, sans français.
        let en = crate::langue::en_anglais(|| {
            let mut v = lire(liste_inventee(300, &["{}".to_string()]), 8, Some(Echec::HorsLigne))
                .unwrap()
                .reserves;
            v.push(lire(liste_inventee(300, &[]), 61, None).unwrap_err().to_string());
            v.push(lire(b"x".to_vec(), 0, None).unwrap_err().to_string());
            v.push(
                lire(
                    liste_inventee(300, &[]),
                    0,
                    Some(Echec::Invraisemblable(Invraisemblance::Retrecie)),
                )
                .unwrap()
                .reserves
                .remove(0),
            );
            v
        });
        assert_eq!(en.len(), 5, "{en:?}");
        for t in &en {
            anglais_pur(t);
        }
    }

    /// Sans Internet : rien ne part vers le serveur local qui compte les connexions ; sans copie, la raison ; avec
    /// une copie, elle sert avec son âge.
    #[test]
    fn hors_ligne_rien_ne_part() {
        let lieu = ("essai-cna-hors-ligne", "CNAsList.json");
        propre(lieu);
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/CNAsList.json", ecoute.local_addr().unwrap());
        let lu = || {
            annuaire_de(crate::socle::cache::liste_gardee_selon(
                true,
                crate::http::Demande::get(&adresse, Duration::from_secs(1)),
                lieu,
                Duration::ZERO,
                lisible,
                &GARDE,
            ))
        };
        assert_eq!(lu().unwrap_err().to_string(), Echec::HorsLigne.raison());
        crate::socle::cache::garder(lieu, &liste_inventee(300, &[])).unwrap();
        crate::socle::cache::vieillir_pour_essai(lieu, Duration::from_hours(9 * 24));
        let a = lu().unwrap();
        assert_eq!(a.cnas.len(), 300);
        assert!(a.reserves[0].contains("vieille de 9 jours"), "{:?}", a.reserves);
        ecoute.set_nonblocking(true).unwrap();
        assert!(
            matches!(ecoute.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "une demande est partie hors ligne"
        );
        propre(lieu);
    }

    /// Posée dans le processus relancé par `hors_ligne_par_le_vrai_reglage`.
    const RELANCE: &str = "VANGUARD_ESSAI_CNA_HORS_LIGNE";

    /// Par le vrai réglage (`parametres::forcer_hors_ligne`, sans retour : dans un processus relancé à part), à la
    /// vraie adresse : sans copie, non disponible avec la raison ; avec une copie de neuf jours, elle sert sous sa
    /// réserve. Le brouillon en JSON (`telecharger` faux) ne lit que la copie, en ligne ou non.
    #[test]
    fn hors_ligne_par_le_vrai_reglage() {
        if std::env::var_os(RELANCE).is_none() {
            let s = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "protection::liste_cna::tests::hors_ligne_par_le_vrai_reglage",
                    "--nocapture",
                ])
                .env(RELANCE, "1")
                .env_remove("VANGUARD_HORS_LIGNE")
                // Si le réglage cassait un jour, rien ne sortirait : un mandataire injoignable par construction
                // (port 9 de la boucle locale), et aucune adresse exemptée.
                .env("https_proxy", "http://127.0.0.1:9")
                .env("HTTPS_PROXY", "http://127.0.0.1:9")
                .env("all_proxy", "http://127.0.0.1:9")
                .env("ALL_PROXY", "http://127.0.0.1:9")
                .env_remove("no_proxy")
                .env_remove("NO_PROXY")
                .output()
                .unwrap();
            let sortie = String::from_utf8_lossy(&s.stdout);
            assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}");
            assert!(sortie.contains("hors-ligne-verifie"), "{sortie}");
            return;
        }
        // Le dossier des essais est propre à ce processus : aucune copie.
        assert!(
            pour_signaler(false)
                .unwrap_err()
                .to_string()
                .contains("aucune copie gardée")
        );
        crate::parametres::forcer_hors_ligne();
        let attendu = crate::parametres::raison_hors_ligne();
        assert_eq!(pour_signaler(true).unwrap_err().to_string(), attendu);
        crate::socle::cache::garder(LIEU, &liste_inventee(300, &[])).unwrap();
        crate::socle::cache::vieillir_pour_essai(LIEU, Duration::from_hours(9 * 24));
        let a = pour_signaler(true).unwrap();
        assert_eq!(a.cnas.len(), 300);
        assert_eq!(
            a.reserves,
            [format!(
                "copie de la liste des CNA vieille de 9 jours, pas rafraîchie ({attendu})"
            )]
        );
        // Sans téléchargement : la copie seule, sans dire pourquoi elle n'est pas rafraîchie (rien n'a été demandé).
        assert_eq!(
            pour_signaler(false).unwrap().reserves,
            ["copie de la liste des CNA vieille de 9 jours, pas rafraîchie"]
        );
        println!("hors-ligne-verifie");
    }
}
