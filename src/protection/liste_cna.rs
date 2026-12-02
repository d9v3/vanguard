//! La liste des CNA du programme CVE, pour le contact du fournisseur dans un brouillon de `signaler` : téléchargée
//! par `socle::cache` (le seul endroit qui télécharge) avec sa garde de vraisemblance, gardée scellée, lue par `cna`
//! (lecteur pur, fuzzé).
//!
//! QUAND elle part : au bilan seulement (`rafraichir`, appelé par `machine::audit` avec les autres règles, au même
//! moment neutre que le catalogue KEV), quand la copie a une semaine ou plus ; après un échec ou une liste refusée,
//! à un bilan suivant (pas avant un quart d'heure, `socle::cache`). Jamais pendant un signalement : `signaler` ne
//! télécharge rien (`pour_signaler` lit la copie gardée seule), si bien que le moment d'une demande à GitHub ne dit
//! pas qu'un rapport se prépare. Sans Internet demandé, rien ne part du tout.
//!
//! CE QUI part : la demande du fichier que montre cve.org (son dépôt public sur GitHub), lu entier : rien de cet
//! ordinateur, ni l'éditeur cherché, ni le produit. Sans copie, ou avec une copie qui ne sert pas, le brouillon dit
//! pourquoi (`cna::Manque`, dans sa propre langue), avec le CCCS et la phrase de security.txt.
//!
//! La liste ne porte aucune date : sa mesure de garde porte toujours la date 0 (`mesurer`), si bien que la garde ne
//! peut juger ni un recul ni une date future ; elle juge le plancher (`PLANCHER`), la forme (plus d'une entrée sur
//! vingt écartée : refusée), le rétrécissement (plus d'un cinquième) et le gonflement (plus d'un quart) par rapport à
//! la copie d'avant. Cette base relative ne vaut que deux mois (`TROP_VIEILLE`) : au-delà de deux mois sans
//! rafraîchir, seuls le plancher et la forme jugent. Une liste d'hier rejouée de même taille passe : elle ne change
//! qu'un contact, que le brouillon dit toujours « à vérifier ». Ce que la garde n'arrête pas : une entrée falsifiée
//! dans une liste de taille vraisemblable (seul TLS la tient) ; un contact forgé mène chez qui l'a écrit, peut-être
//! un hameçonneur : d'où « à vérifier » et le CCCS toujours nommé.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::time::Duration;

use super::cna::{self, Annuaire, Manque, Reserve};
use crate::socle::cache::{Garde, Liste, Mesure};

/// Le fichier de cve.org, dans son dépôt (branche `dev`, celle que le site publie). Le seul chemin permis de ce dépôt
/// (`http::CHEMINS`).
const ADRESSE: &str = "https://raw.githubusercontent.com/CVEProject/cve-website/dev/src/assets/data/CNAsList.json";
/// Une semaine : la liste change quelques fois par mois (une organisation entre, un contact change) ; un brouillon
/// n'a pas besoin de mieux, et le bilan ne retélécharge pas 750 Kio à chaque passe.
const FRAICHE: Duration = Duration::from_hours(7 * 24);
/// Au-delà, la copie ne sert plus (hors ligne, GitHub injoignable) : deux mois, un contact a pu changer.
const TROP_VIEILLE: Duration = Duration::from_hours(60 * 24);
/// La copie gardée : sous-dossier et nom, dans le dossier de Vanguard.
pub(crate) const LIEU: (&str, &str) = ("cna", "CNAsList.json");
/// Au-dessous, ce n'est pas la liste : 570 organisations le 1er déc. 2026, et elle ne fait que grandir (une centaine
/// de plus par an). 450, c'est un cinquième de moins qu'aujourd'hui, le seuil même du rétrécissement : quand la base
/// relative a expiré (deux mois sans rafraîchir), le plancher seul arrête encore une liste amputée d'autant, sans
/// fausse alarme sur des retraits en lot ordinaires (quelques entrées).
const PLANCHER: u64 = 450;

/// La garde de vraisemblance de la liste (`socle::cache::Garde`) : la même pour le programme et pour les canaris de
/// la veille de nuit (`canaris`).
pub(crate) const GARDE: Garde = Garde {
    plancher: PLANCHER,
    gonflement_min: 0,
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

/// Rafraîchit la copie gardée au bilan (`machine::audit`), en même temps que ses règles : redemandée à GitHub quand
/// elle a `FRAICHE` ou plus, jamais hors ligne (`socle::cache`), rien pendant les essais (qui passent par
/// `rafraichir_par`, vers un serveur local). Ce que la demande a donné n'est pas dit ici : le brouillon le dira, par
/// l'âge de la copie.
pub(crate) fn rafraichir() {
    if cfg!(test) {
        return;
    }
    let _ = rafraichir_par(demande(), LIEU);
}

/// `rafraichir`, la demande et le lieu donnés.
fn rafraichir_par(demande: crate::http::Demande, lieu: (&str, &str)) -> Liste {
    crate::socle::cache::liste_gardee(demande, lieu, FRAICHE, lisible, &GARDE)
}

/// La liste pour un brouillon de `signaler` : la copie gardée seule, rien ne part jamais d'ici (c'est le bilan qui
/// la rafraîchit, `rafraichir`). `Err` : pourquoi elle ne sert pas (le brouillon le dit, avec le CCCS et la phrase de
/// security.txt).
pub(crate) fn pour_signaler() -> Result<Annuaire, Manque> {
    lire_au(LIEU)
}

/// `pour_signaler`, la copie lue à `lieu`.
fn lire_au(lieu: (&str, &str)) -> Result<Annuaire, Manque> {
    match crate::socle::cache::gardee(lieu, crate::socle::cache::LISTE_MAX) {
        Ok(Some(copie)) => lire_copie(copie),
        Ok(None) => Err(Manque::PasEncore),
        Err(_) => Err(Manque::NonCrue),
    }
}

/// L'annuaire d'une copie gardée (`age` : depuis son téléchargement), avec ses réserves.
fn lire_copie((octets, age): (Vec<u8>, Duration)) -> Result<Annuaire, Manque> {
    if age > TROP_VIEILLE {
        return Err(Manque::TropVieille);
    }
    let lu = cna::lire(&octets).ok_or(Manque::Illisible)?;
    let mut reserves = Vec::new();
    if age >= FRAICHE {
        reserves.push(Reserve::Vieille {
            heures: age.as_secs() / 3600,
        });
    }
    if lu.ecartees > 0 {
        reserves.push(Reserve::Ecartees(lu.ecartees));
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
    use crate::protection::cna::{entree_inventee, liste_inventee};
    use crate::socle::cache::{Echec, Invraisemblance};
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

    /// Le rafraîchissement du bilan vers le serveur local (copie toujours à redemander, note d'un refus oubliée),
    /// gardé à `lieu`, puis ce qu'un brouillon en lit (`lire_au`, comme `pour_signaler`).
    fn recu(lieu: (&str, &str), reponse: Vec<u8>) -> Result<Annuaire, Manque> {
        crate::socle::cache::oublier_redemande_pour_essai(lieu);
        let (adresse, fil) = serveur(reponse);
        let mut demande = crate::http::Demande::get(&adresse, Duration::from_secs(5));
        demande.taille_max = u64::try_from(cna::TAILLE_MAX).unwrap();
        let _ = crate::socle::cache::liste_gardee(demande, lieu, Duration::ZERO, lisible, &GARDE);
        fil.join().unwrap();
        lire_au(lieu)
    }

    fn propre(lieu: (&str, &str)) {
        let _ = std::fs::remove_dir_all(crate::socle::dossier_local().join(lieu.0));
    }

    /// La garde : sans date (0), le recul et la date future ne jouent pas ; le plancher (450), la forme, le
    /// rétrécissement et le gonflement, si.
    #[test]
    fn garde_de_la_liste() {
        let maintenant = crate::socle::cache::maintenant_signe();
        let juger = |base, octets: &[u8]| crate::socle::cache::juger(&GARDE, base, octets, maintenant);
        let l = liste_inventee(450, &[]);
        assert_eq!(juger(None, &l), Ok(Mesure { date: 0, entrees: 450 }));
        assert_eq!(
            juger(None, &liste_inventee(449, &[])),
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
        assert_eq!(juger(base(600), &l), Err(Invraisemblance::Retrecie));
        assert!(juger(base(562), &l).is_ok());
        // Gonflée : plus d'un quart de plus.
        assert_eq!(juger(base(359), &l), Err(Invraisemblance::Gonflee));
        assert!(juger(base(360), &l).is_ok());
        // Même liste rejouée : la garde ne peut pas la voir (pas de date), elle passe.
        assert!(juger(base(450), &l).is_ok());
        // Le plancher seul arrête, sans base, une liste amputée d'un cinquième de la vraie (570 le 1er déc. 2026).
        assert_eq!(
            juger(None, &liste_inventee(570 * 4 / 5 - 7, &[])),
            Err(Invraisemblance::SousPlancher)
        );
    }

    /// Rafraîchie par le bilan (serveur local), gardée, lue ; puis une liste rétrécie est refusée et la copie d'avant
    /// sert ; une panne ou une page de portail gardent la copie ; sans copie, « pas encore téléchargée ».
    #[test]
    fn rafraichie_puis_retrecie_refusee() {
        let lieu = ("essai-cna-retrecie", "CNAsList.json");
        propre(lieu);
        let zoe = entree_inventee("zoe", "Zoé Logiciels", "securite@zoe.example", "https://zoe.example/s");
        let neuve = liste_inventee(600, std::slice::from_ref(&zoe));
        let a = recu(lieu, reponse("200 OK", &neuve)).unwrap();
        assert_eq!(a.cnas.len(), 601);
        assert!(a.reserves.is_empty(), "{:?}", a.reserves);
        // Rétrécie (au-dessus du plancher) : 471 contre 601, où Zoé aurait une autre adresse.
        let piege = entree_inventee(
            "zoe",
            "Zoé Logiciels",
            "securite@hameconneur.example",
            "https://h.example",
        );
        let a = recu(lieu, reponse("200 OK", &liste_inventee(470, &[piege]))).unwrap();
        assert_eq!(a.cnas.len(), 601, "la copie d'avant sert");
        assert_eq!(a.cnas[600].courriel.as_deref(), Some("securite@zoe.example"));
        // Sous le plancher, panne, puis page de portail : la copie d'avant sert.
        for r in [
            reponse("200 OK", &liste_inventee(10, &[])),
            reponse("500 Internal Server Error", b"panne"),
            reponse("200 OK", b"<html>portail</html>"),
        ] {
            assert_eq!(recu(lieu, r).unwrap().cnas.len(), 601);
        }
        propre(lieu);
        // Sans copie : pas encore téléchargée, jamais un annuaire vide.
        assert_eq!(
            recu(lieu, reponse("503 Service Unavailable", b"")),
            Err(Manque::PasEncore)
        );
        assert_eq!(recu(lieu, reponse("200 OK", b"[1]")), Err(Manque::PasEncore));
        propre(lieu);
    }

    /// Une copie trop vieille ou illisible : jamais un annuaire ; vieille d'une semaine : une réserve ; des entrées
    /// écartées : dites. Une copie changée hors de Vanguard : pas crue.
    #[test]
    fn copie_vieille_illisible_ou_ecornee() {
        let lire = |octets: Vec<u8>, jours: u64| lire_copie((octets, Duration::from_hours(jours * 24)));
        assert_eq!(lire(liste_inventee(450, &[]), 61), Err(Manque::TropVieille));
        assert_eq!(lire(b"pas du json".to_vec(), 0), Err(Manque::Illisible));
        assert_eq!(
            lire(liste_inventee(450, &[]), 8).unwrap().reserves,
            [Reserve::Vieille { heures: 8 * 24 }]
        );
        assert_eq!(lire(liste_inventee(450, &[]), 6).unwrap().reserves, []);
        assert_eq!(
            lire(liste_inventee(450, &["{}".to_string(), "3".to_string()]), 0)
                .unwrap()
                .reserves,
            [Reserve::Ecartees(2)]
        );
        let lieu = ("essai-cna-changee", "CNAsList.json");
        propre(lieu);
        crate::socle::cache::garder(lieu, &liste_inventee(450, &[])).unwrap();
        assert_eq!(lire_au(lieu).unwrap().cnas.len(), 450);
        std::fs::write(
            crate::socle::dossier_local().join(lieu.0).join(lieu.1),
            liste_inventee(451, &[]),
        )
        .unwrap();
        assert_eq!(lire_au(lieu), Err(Manque::NonCrue));
        propre(lieu);
    }

    /// Sans Internet : le rafraîchissement ne fait rien partir vers le serveur local qui compte les connexions.
    #[test]
    fn hors_ligne_rien_ne_part() {
        let lieu = ("essai-cna-hors-ligne", "CNAsList.json");
        propre(lieu);
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/CNAsList.json", ecoute.local_addr().unwrap());
        let l = crate::socle::cache::liste_gardee_selon(
            true,
            crate::http::Demande::get(&adresse, Duration::from_secs(1)),
            lieu,
            Duration::ZERO,
            lisible,
            &GARDE,
        );
        assert!(matches!(l.manque, Some(Echec::HorsLigne)));
        assert_eq!(lire_au(lieu), Err(Manque::PasEncore));
        ecoute.set_nonblocking(true).unwrap();
        assert!(
            matches!(ecoute.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "une demande est partie hors ligne"
        );
        propre(lieu);
    }

    /// Posée dans le processus relancé par `signaler_ne_demande_jamais_rien`.
    const RELANCE: &str = "VANGUARD_ESSAI_CNA_SANS_DEMANDE";

    /// Le chargeur de `signaler` (`pour_signaler`) ne fait rien partir, EN LIGNE, sans copie comme avec une copie à
    /// rafraîchir : dans un processus relancé, les mandataires mènent à un écouteur local qui compte les connexions
    /// (et les ferme : rien n'atteint GitHub). Témoin : le rafraîchissement du bilan, lui, y arrive (une connexion),
    /// preuve que l'écouteur aurait vu une demande ; puis, hors ligne par le vrai réglage, il n'y arrive plus.
    #[test]
    fn signaler_ne_demande_jamais_rien() {
        if std::env::var_os(RELANCE).is_none() {
            let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mandataire = format!("http://{}", ecoute.local_addr().unwrap());
            let compte = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let c = std::sync::Arc::clone(&compte);
            std::thread::spawn(move || {
                for prise in ecoute.incoming() {
                    if prise.is_ok() {
                        c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
            });
            let mut commande = std::process::Command::new(std::env::current_exe().unwrap());
            commande
                .args([
                    "--exact",
                    "protection::liste_cna::tests::signaler_ne_demande_jamais_rien",
                    "--nocapture",
                ])
                .env(RELANCE, "1")
                .env_remove("VANGUARD_HORS_LIGNE")
                .env_remove("no_proxy")
                .env_remove("NO_PROXY");
            for variable in [
                "https_proxy",
                "HTTPS_PROXY",
                "all_proxy",
                "ALL_PROXY",
                "http_proxy",
                "HTTP_PROXY",
            ] {
                commande.env(variable, &mandataire);
            }
            let s = commande.output().unwrap();
            let sortie = String::from_utf8_lossy(&s.stdout);
            assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}");
            assert!(sortie.contains("sans-demande-verifie"), "{sortie}");
            assert_eq!(
                compte.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "seul le témoin du bilan devait joindre le mandataire"
            );
            return;
        }
        // Le dossier des essais est propre à ce processus : aucune copie.
        assert!(!crate::parametres::hors_ligne());
        assert_eq!(pour_signaler(), Err(Manque::PasEncore));
        crate::socle::cache::garder(LIEU, &liste_inventee(450, &[])).unwrap();
        crate::socle::cache::vieillir_pour_essai(LIEU, Duration::from_hours(9 * 24));
        let a = pour_signaler().unwrap();
        assert_eq!(a.cnas.len(), 450);
        assert_eq!(a.reserves, [Reserve::Vieille { heures: 9 * 24 }]);
        // Le témoin : le rafraîchissement du bilan, à la vraie adresse, passe par le mandataire.
        let temoin = ("essai-cna-temoin", "CNAsList.json");
        let mut demande = demande();
        demande.delai = Duration::from_secs(5);
        let l = rafraichir_par(demande, temoin);
        assert!(l.manque.is_some() && l.copie.is_none());
        // Hors ligne par le vrai réglage : plus rien, même pour le bilan.
        crate::parametres::forcer_hors_ligne();
        crate::socle::cache::oublier_redemande_pour_essai(LIEU);
        let l = rafraichir_par(super::demande(), LIEU);
        assert!(matches!(l.manque, Some(Echec::HorsLigne)), "{:?}", l.manque);
        println!("sans-demande-verifie");
    }

    /// Le bilan rafraîchit la liste (`machine::audit`) ; `signaler` ne reçoit que le chargeur de la copie gardée, dont
    /// le code ne demande rien (ni `liste_gardee`, ni `rafraichir`, ni `demande`).
    #[test]
    fn rafraichie_au_bilan_seulement() {
        let racine = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let machine = std::fs::read_to_string(racine.join("src/machine/mod.rs")).unwrap();
        assert!(machine.contains("protection::liste_cna::rafraichir"));
        let ici = std::fs::read_to_string(racine.join("src/protection/liste_cna.rs")).unwrap();
        let corps = |nom: &str| {
            let debut = ici.find(&format!("fn {nom}(")).unwrap();
            let fin = ici[debut..].find("\n}\n").unwrap();
            ici[debut..debut + fin].to_string()
        };
        for nom in ["pour_signaler", "lire_au", "lire_copie"] {
            let c = corps(nom);
            for interdit in ["liste_gardee", "rafraichir", "demande", "http"] {
                assert!(!c.contains(interdit), "{nom} contient « {interdit} »");
            }
        }
    }

    /// La table des invisibles du lecteur pur (`cna::invisible`) est celle de l'interface (`ui::piege` et
    /// `ui::invisible_rare`), pour chaque caractère d'Unicode.
    #[test]
    fn invisibles_egaux_a_ceux_de_l_interface() {
        for n in 0..=0x10_FFFFu32 {
            if let Some(c) = char::from_u32(n) {
                assert_eq!(
                    cna::invisible(c),
                    crate::ui::piege(c) || crate::ui::invisible_rare(c),
                    "U+{n:04X}"
                );
            }
        }
    }
}
