//! Le résultat de « Qui parle à Internet ? » (`modele::resultat`) : le jugement du relevé, sans l'écran. Versé au
//! rapport (`examens/PRO-SOR-001.json`), au journal des événements, et rendu par `--json`. Ce que l'écran signale
//! (programme à regarder de près, serveur de commande de botnet, site dangereux demandé) devient une alerte de même
//! gravité ; ce qu'il marque « ? » (chemin ou programme invisible sans droits, liste ou mémoire DNS manquante) est dit
//! non vérifié.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::collections::BTreeSet;
use std::net::SocketAddr;

use super::{Analyse, Releve, sites_trouves};
use crate::machine::{Constat, alerte, impossible, impossible_par, ok};
use crate::modele::resultat::{Couverture, Resultat};
use crate::modele::{Objet, Raison};
use crate::risk::Niveau;

/// L'identifiant de l'outil (`modele::registre::OUTILS`).
pub(crate) const ID: &str = "PRO-SOR-001";

const CAT: &str = "Connexions sortantes";

type Debut = (chrono::DateTime<chrono::Utc>, std::time::Instant);

/// Le résultat d'un relevé commencé à `debut`, jugé par `analyser` : les connexions programme par programme, puis la
/// mémoire DNS. Points vérifiés : les connexions, la mémoire DNS contre les serveurs de commande, contre URLhaus.
pub(super) fn resultat(r: &Releve, a: &Analyse, debut: Debut) -> Resultat {
    let mut constats: Vec<Constat> = Vec::new();
    let mut verifies = 0u32;
    let mut non_verifies: Vec<String> = r.listes_absentes.clone();
    match &r.connexions {
        None => constats.push(impossible(
            CAT,
            crate::tr!(
                "les connexions de cet ordinateur ne se lisent pas",
                "this computer's connections cannot be read"
            ),
        )),
        Some(tables) => {
            if let Some(raison) = tables.reserve() {
                non_verifies.push(raison);
            } else {
                verifies = verifies.saturating_add(1);
                if tables.lignes.is_empty() {
                    constats.push(ok(
                        CAT,
                        crate::tr!(
                            "Aucune connexion vers Internet en ce moment.",
                            "No connection to the Internet right now."
                        ),
                    ));
                }
            }
            // Une table manquante ne dédouane jamais les lignes d'une autre.
            constats.extend(programmes(a, &mut non_verifies));
            constats.extend(cachees(r, a, &mut non_verifies));
        }
    }
    match &r.memoire_dns {
        Err(raison) => non_verifies.push(crate::trf!(
            "Mémoire DNS pas vérifiée : {raison}.",
            "DNS cache not checked: {raison}."
        )),
        // Vide : rien n'a été comparé, ce n'est pas « aucun nom dangereux » (un autre résolveur répond peut-être).
        Ok(cache) if cache.noms.is_empty() => {
            let (motif, raison) = match cache.reserve() {
                Some(m) => (Raison::Illisible(m.to_string()), m),
                None => (Raison::Introuvable, super::memoire_dns_vide()),
            };
            constats.push(impossible_par(CAT, motif, raison));
            non_verifies.push(raison.to_string());
        }
        Ok(cache) => {
            non_verifies.extend(cache.reserve().map(String::from));
            let complet = u32::from(!cache.incomplet);
            // Liste des domaines absente : déjà dite dans `listes_absentes`, rien n'est déclaré sain.
            if r.botnets.domaines.is_some() {
                verifies = verifies.saturating_add(complet);
                constats.extend(domaines_de_commande(r, cache));
            }
            match &r.urlhaus {
                Some(Ok((hotes, note))) => {
                    if let Some(n) = note {
                        non_verifies.push(crate::trf!("liste d'URLhaus : {n}", "URLhaus list: {n}"));
                    }
                    verifies = verifies.saturating_add(complet);
                    constats.extend(sites(cache, hotes));
                }
                Some(Err(raison)) => non_verifies.push(raison.clone()),
                None => {}
            }
        }
    }
    Resultat::nouveau(ID, debut, &constats, Couverture { verifies, non_verifies })
}

/// Un constat par programme : une alerte quand l'écran le marque à regarder de près (sa gravité, ses signes), sinon
/// un « rien de suspect » ; le chemin manquant est dit à part, même en cas d'alerte.
fn programmes(a: &Analyse, non_verifies: &mut Vec<String>) -> Vec<Constat> {
    let mut constats = Vec::new();
    let mut sans_chemin = 0usize;
    for p in &a.programmes {
        let nom = &p.nom;
        let serveurs = &p.serveurs;
        let objet = Objet::de("programme", nom);
        if p.chemin.is_none() {
            sans_chemin = sans_chemin.saturating_add(1);
        }
        if let Some(niveau) = p.pire {
            let signes: Vec<&str> = p
                .signes
                .iter()
                .filter(|(n, _)| *n > Niveau::Info)
                .map(|(_, t)| t.as_str())
                .collect();
            let signes = signes.join(" ");
            constats.push(
                alerte(
                    CAT,
                    niveau,
                    crate::trf!("{nom} → {serveurs} : {signes}", "{nom} → {serveurs}: {signes}"),
                )
                .avec_objet(objet),
            );
        } else if p.chemin.is_some() {
            let n = p.connexions;
            constats.push(
                ok(
                    CAT,
                    crate::trf!(
                        "{nom} → {serveurs} : {n} connexion(s), rien de suspect.",
                        "{nom} → {serveurs}: {n} connection(s), nothing suspicious."
                    ),
                )
                .avec_objet(objet),
            );
        }
    }
    if sans_chemin > 0 {
        non_verifies.push(crate::trf!(
            "{sans_chemin} programme(s) dont le chemin n'a pas pu être vérifié",
            "{sans_chemin} program(s) whose path could not be checked"
        ));
    }
    constats
}

/// Les connexions des programmes d'autres comptes : invisibles sans droits, donc non vérifiées, sauf vers un serveur
/// de commande connu, qui se juge à l'adresse seule.
fn cachees(r: &Releve, a: &Analyse, non_verifies: &mut Vec<String>) -> Vec<Constat> {
    if a.cachees.is_empty() {
        return Vec::new();
    }
    let n = a.cachees.len();
    non_verifies.push(crate::trf!(
        "{n} connexion(s) de programmes d'autres comptes (système, services) : invisibles sans droits d'administrateur",
        "{n} connection(s) from other accounts' programs (system, services): invisible without administrator rights"
    ));
    let mut vus = BTreeSet::new();
    a.cachees
        .iter()
        .filter_map(|(c, _)| {
            let serveur = r.botnets.serveur(c)?;
            let adresse = SocketAddr::new(c.distante.to_canonical(), c.port).to_string();
            vus.insert(adresse.clone()).then(|| {
                alerte(
                    CAT,
                    Niveau::Eleve,
                    crate::trf!(
                        "Un programme d'un autre compte parle à un serveur de commande de botnet connu : {serveur}.",
                        "Another account's program talks to a known botnet command server: {serveur}."
                    ),
                )
                .avec_objet(Objet::de("serveur", &adresse))
            })
        })
        .collect()
}

/// La mémoire DNS contre les domaines des serveurs de commande (ThreatFox).
fn domaines_de_commande(r: &Releve, cache: &crate::protection::memoire_dns::Cache) -> Vec<Constat> {
    let noms = &cache.noms;
    let mut vus = BTreeSet::new();
    let trouves: Vec<Constat> = noms
        .iter()
        .filter_map(|n| {
            let montre = r.botnets.domaine(n)?;
            let nom = n.trim_end_matches('.').to_lowercase();
            vus.insert(nom.clone()).then(|| {
                alerte(
                    CAT,
                    Niveau::Eleve,
                    crate::trf!(
                        "Nom demandé : {montre} : un serveur de commande de botnet connu.",
                        "Name asked: {montre}: a known botnet command server."
                    ),
                )
                .avec_objet(Objet::de("domaine", &nom))
            })
        })
        .collect();
    if cache.incomplet || !trouves.is_empty() {
        return trouves;
    }
    let n = noms.len();
    vec![ok(
        CAT,
        crate::trf!(
            "Mémoire DNS : aucun des {n} noms demandés récemment n'est un serveur de commande connu.",
            "DNS cache: none of the {n} recently asked names is a known command server."
        ),
    )]
}

/// La mémoire DNS contre les hôtes d'URLhaus.
fn sites(cache: &crate::protection::memoire_dns::Cache, hotes: &std::collections::HashSet<String>) -> Vec<Constat> {
    let noms = &cache.noms;
    let trouves = sites_trouves(noms, hotes);
    if trouves.is_empty() && !cache.incomplet {
        let n = noms.len();
        return vec![ok(
            CAT,
            crate::trf!(
                "Mémoire DNS : aucun des {n} noms demandés récemment ne distribue de logiciels malveillants (URLhaus).",
                "DNS cache: none of the {n} recently asked names distributes malware (URLhaus)."
            ),
        )];
    }
    trouves
        .into_iter()
        .map(|site| {
            alerte(
                CAT,
                Niveau::Eleve,
                crate::trf!(
                    "Site qui distribue des logiciels malveillants demandé récemment : {site} (URLhaus). Un téléchargement a pu suivre.",
                    "Site that distributes malware asked recently: {site} (URLhaus). A download may have followed."
                ),
            )
            .avec_objet(Objet::de("site", &site))
        })
        .collect()
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::super::{Botnets, Connexion, analyser};
    use super::*;
    use std::collections::HashMap;
    use std::net::IpAddr;

    fn debut() -> Debut {
        (chrono::Utc::now(), std::time::Instant::now())
    }

    fn releve(connexions: Option<Vec<Connexion>>) -> Releve {
        Releve {
            botnets: Botnets::default(),
            listes_absentes: Vec::new(),
            connexions: connexions.map(|lignes| super::super::Tables {
                lignes,
                manquantes: Vec::new(),
            }),
            noms: HashMap::new(),
            montages: String::new(),
            memoire_dns: Err("réservé à root".into()),
            urlhaus: None,
        }
    }

    #[test]
    fn rien_de_lu_jamais_sain() {
        let r = releve(None);
        let res = resultat(&r, &analyser(&r), debut());
        assert_eq!(res.verdict(), "non-verifie");
        assert_eq!(res.couverture.verifies, 0);
        // Aucune connexion, mais la mémoire DNS ne se lit pas : pas « sain » non plus.
        let r = releve(Some(Vec::new()));
        let res = resultat(&r, &analyser(&r), debut());
        assert_eq!((res.verdict(), res.couverture.verifies), ("non-verifie", 1));
    }

    /// Une mémoire DNS vide n'a rien comparé : ni les serveurs de commande ni URLhaus ne comptent vérifiés.
    #[test]
    fn memoire_dns_vide_non_verifiee() {
        let mut r = releve(Some(Vec::new()));
        r.botnets.domaines = Some(HashMap::new());
        r.urlhaus = Some(Ok((std::collections::HashSet::new(), None)));
        r.memoire_dns = Ok(crate::protection::memoire_dns::Cache::default());
        let res = resultat(&r, &analyser(&r), debut());
        assert_eq!((res.verdict(), res.couverture.verifies), ("non-verifie", 1));
        assert!(
            res.constats
                .iter()
                .any(|c| c.etat == "non-verifie" && c.message.contains("vide")),
            "{:?}",
            res.constats
        );
        // Un seul nom lu suffit : les deux comparaisons sont faites.
        r.memoire_dns = Ok(crate::protection::memoire_dns::Cache {
            incomplet: false,
            noms: vec!["exemple.org".into()],
        });
        let res = resultat(&r, &analyser(&r), debut());
        assert_eq!((res.verdict(), res.couverture.verifies), ("sain", 3));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn table_refusee_meme_apres_filtrage() {
        let tables = super::super::connexions_linux(|p| match p {
            "/proc/net/tcp6" => Err(std::io::ErrorKind::PermissionDenied.into()),
            "/proc/net/tcp" => Ok("sl local_address rem_address st\n0: x 0100007F:01BB 01 0 0 0 0 0 42".into()),
            _ => Ok("sl local_address rem_address st".into()),
        })
        .unwrap();
        assert_eq!(tables.lignes.len(), 1);
        let mut r = releve(None);
        r.connexions = Some(super::super::vers_internet(tables));
        r.botnets.domaines = Some(HashMap::new());
        r.memoire_dns = Ok(crate::protection::memoire_dns::Cache {
            incomplet: false,
            noms: vec!["exemple.org".into()],
        });
        r.urlhaus = Some(Ok((std::collections::HashSet::new(), None)));
        let res = resultat(&r, &analyser(&r), debut());
        assert_eq!((res.verdict(), res.couverture.verifies), ("non-verifie", 2));
        assert_eq!(res.constats.len(), 2);
        assert!(res.couverture.non_verifies.iter().any(|n| n.contains("TCP IPv6")));
        let serveur = "192.0.2.18".parse().unwrap();
        r.botnets.feodo.insert(serveur);
        r.connexions
            .as_mut()
            .unwrap()
            .lignes
            .push(Connexion::vers(serveur, 443));
        let res = resultat(&r, &analyser(&r), debut());
        assert_eq!((res.verdict(), res.couverture.verifies), ("probleme", 2));
        assert!(res.couverture.non_verifies.iter().any(|n| n.contains("TCP IPv6")));
    }

    #[test]
    fn chemin_invisible_meme_en_alerte() {
        let serveur = "192.0.2.18".parse().unwrap();
        let mut r = releve(Some(vec![Connexion {
            programme: Some("exemple".into()),
            ..Connexion::vers(serveur, 443)
        }]));
        r.botnets.feodo.insert(serveur);
        r.memoire_dns = Ok(crate::protection::memoire_dns::Cache {
            incomplet: false,
            noms: vec!["exemple.org".into()],
        });
        let res = resultat(&r, &analyser(&r), debut());
        assert_eq!(res.verdict(), "probleme");
        assert_eq!(res.couverture.non_verifies.len(), 1);
        assert!(res.couverture.non_verifies[0].contains("chemin"));
    }

    #[test]
    fn age_urlhaus_au_rapport() {
        let mut r = releve(Some(Vec::new()));
        r.memoire_dns = Ok(crate::protection::memoire_dns::Cache {
            incomplet: false,
            noms: vec!["exemple.org".into()],
        });
        r.urlhaus = Some(Ok((std::collections::HashSet::new(), Some("âge incertain".into()))));
        let res = resultat(&r, &analyser(&r), debut());
        assert_eq!(res.verdict(), "non-verifie");
        assert!(res.couverture.non_verifies.iter().any(|n| n.contains("âge incertain")));
        r.memoire_dns.as_mut().unwrap().incomplet = true;
        let partiel = resultat(&r, &analyser(&r), debut());
        assert_eq!(partiel.couverture.verifies, 1);
        assert_eq!(partiel.couverture.non_verifies.len(), 2);
        assert!(
            partiel
                .couverture
                .non_verifies
                .iter()
                .any(|n| n.contains("âge incertain"))
        );
        assert!(partiel.couverture.non_verifies.iter().any(|n| n.contains("DNS")));
    }

    #[test]
    fn cache_partiel_sans_faux_vert_avec_ou_sans_alerte() {
        let mut r = releve(Some(Vec::new()));
        r.botnets.domaines = Some(HashMap::from([("mal.example".into(), "Essai".into())]));
        r.urlhaus = Some(Ok((["mal.example".to_string()].into(), None)));
        for noms in [vec![], vec!["ok.example".to_string()], vec!["mal.example".to_string()]] {
            let alerte = noms.iter().any(|n| n == "mal.example");
            r.memoire_dns = Ok(crate::protection::memoire_dns::Cache { noms, incomplet: true });
            let res = resultat(&r, &analyser(&r), debut());
            assert_eq!(res.verdict(), if alerte { "probleme" } else { "non-verifie" });
            assert_eq!(res.couverture.verifies, 1);
            assert_eq!(res.couverture.non_verifies.len(), 1);
            assert_eq!(
                res.constats.iter().filter(|c| c.etat == "probleme").count(),
                if alerte { 2 } else { 0 }
            );
            assert_eq!(res.constats.iter().filter(|c| c.etat == "sain").count(), 1);
            let montrer = || super::super::afficher_memoire_dns(&r);
            assert_eq!(montrer().len(), usize::from(alerte));
            assert_eq!(crate::langue::en_anglais(montrer).len(), usize::from(alerte));
        }
    }

    #[test]
    fn programme_vers_un_serveur_de_commande() {
        let serveur: IpAddr = "203.0.113.7".parse().unwrap();
        let mut r = releve(Some(vec![
            Connexion {
                pid: Some(42),
                programme: Some("facture".into()),
                chemin: Some("/usr/bin/facture".into()),
                ..Connexion::vers(serveur, 443)
            },
            // Celle d'un autre compte, vers le même serveur.
            Connexion::vers(serveur, 8080),
        ]));
        r.botnets.feodo.insert(serveur);
        r.botnets.domaines = Some(HashMap::from([("mal.example".to_string(), "Emotet".to_string())]));
        r.memoire_dns = Ok(crate::protection::memoire_dns::Cache {
            incomplet: false,
            noms: vec!["a.mal.example.".into(), "exemple.org".into()],
        });
        r.urlhaus = Some(Ok((["telechargement.example".to_string()].into(), None)));
        let a = analyser(&r);
        let res = resultat(&r, &a, debut());
        assert_eq!(res.verdict(), "probleme");
        assert_eq!(res.pire(), Some(Niveau::Eleve));
        assert_eq!(res.couverture.verifies, 3);
        let objets: Vec<&str> = res
            .constats
            .iter()
            .filter(|c| c.etat == "probleme")
            .filter_map(|c| c.objet.as_deref())
            .collect();
        assert_eq!(
            objets,
            ["programme:facture", "serveur:203.0.113.7:8080", "domaine:a.mal.example"]
        );
        assert!(
            res.couverture.non_verifies.iter().any(|n| n.contains("autres comptes")),
            "{:?}",
            res.couverture.non_verifies
        );
    }
}
