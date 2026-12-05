//! L'échange de clés hybride post-quantique du TLS de Vanguard : X25519MLKEM768 (groupe 0x11EC,
//! draft-ietf-tls-ecdhe-mlkem), offert en premier, X25519 seul ensuite en repli. Sans lui, tout ce que Vanguard
//! reçoit ou envoie en HTTPS (mises à jour, listes de menaces, clés d'API) pourrait être enregistré aujourd'hui et
//! déchiffré le jour où un ordinateur quantique casserait X25519.
//!
//! `ring`, le fournisseur de rustls ici, n'a pas ML-KEM, et aws-lc (qui l'a) compile du C et pèse le double : la
//! moitié post-quantique vient de la crate `ml-kem` de RustCrypto (FIPS 203, Rust pur), la moitié classique reste
//! l'X25519 de ring, celui que rustls utilise déjà. Hybride : tant que l'une des deux tient, le secret tient ; un
//! défaut de `ml-kem` ne rend donc pas Vanguard moins sûr qu'avec X25519 seul.
//!
//! Format (draft-ietf-tls-ecdhe-mlkem §4.3), ML-KEM d'abord dans les deux sens :
//! - part du client : clé d'encapsulation ML-KEM-768 (1184 octets) puis clé publique X25519 (32) ;
//! - part du serveur : chiffré ML-KEM-768 (1088 octets) puis clé publique X25519 (32) ;
//! - secret partagé : secret ML-KEM (32) puis secret X25519 (32).
//!
//! La part reçue est une donnée hostile : longueur exacte exigée, clé X25519 toute à zéro et secret X25519 nul
//! refusés, aucune panique. Les secrets (clé de décapsulation, aléa, secret ML-KEM) sont effacés au mieux à leur
//! libération : la clé de décapsulation est rangée sur le tas (fonction « alloc » de ml-kem : une fois rangée, un
//! déplacement ne copie qu'un pointeur), l'aléa de l'encapsulation est passé par référence, et le secret final est
//! confié à rustls, qui l'efface lui aussi (`SharedSecret`). « Au mieux » : la graine passe par valeur à `from_seed`,
//! ml-kem calcule ses valeurs internes sur la pile avant de les ranger, et l'X25519 de ring n'efface pas sa clé ;
//! le compilateur ne garantit l'effacement d'aucune de ces copies-là. Ce n'est jamais moins que X25519 seul.

// Ni débordement ni `as` : la part du pair est une donnée hostile.
#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![forbid(unsafe_code)]

use std::sync::Arc;

use ml_kem::array::Array;
use ml_kem::{ArraySize, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
#[cfg(unix)]
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::ring::kx_group::X25519;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

use crate::modele::Echec;
use crate::{tr, trf};

/// Une clé publique X25519 (RFC 7748).
pub(crate) const LONGUEUR_X25519: usize = 32;
/// La clé d'encapsulation ML-KEM-768 (FIPS 203, 384 × 3 + 32).
pub(crate) const LONGUEUR_CLE_MLKEM: usize = 1184;
/// Le chiffré ML-KEM-768 (FIPS 203).
pub(crate) const LONGUEUR_CHIFFRE_MLKEM: usize = 1088;
/// Un secret partagé ML-KEM ou X25519.
pub(crate) const LONGUEUR_SECRET: usize = 32;
/// La part du client, envoyée dans le ClientHello.
pub(crate) const PART_CLIENT: usize = LONGUEUR_CLE_MLKEM + LONGUEUR_X25519;
/// La part du serveur, reçue dans le ServerHello.
pub(crate) const PART_SERVEUR: usize = LONGUEUR_CHIFFRE_MLKEM + LONGUEUR_X25519;

/// Le groupe hybride, tel que rustls le prend.
pub(crate) static X25519MLKEM768: &dyn SupportedKxGroup = &Hybride;

/// Le fournisseur de rustls de Vanguard : celui de ring, avec X25519MLKEM768 en tête des groupes. Les autres
/// restent derrière, dans l'ordre de ring (X25519, puis P-256 et P-384 pour les serveurs qui n'ont qu'eux) : un
/// serveur sans ML-KEM choisit X25519, déjà offert dans le même ClientHello (`hybrid_component`), sans aller-retour
/// de plus.
pub(crate) fn fournisseur() -> CryptoProvider {
    let mut fournisseur = rustls::crypto::ring::default_provider();
    fournisseur.kx_groups.insert(0, X25519MLKEM768);
    fournisseur
}

/// Les protocoles d'application offerts, comme reqwest les offre de lui-même avec HTTP/2.
const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// La configuration TLS de chaque connexion HTTPS de Vanguard (`http::client`, `http::poster_sans_lire`) : le
/// fournisseur ci-dessus, et les certificats vérifiés par les autorités du système (`verificateur` : celui de Windows,
/// ou sous Linux le magasin du système lu sans les variables du compte ; `dangerous()` n'est que le nom de l'API qui
/// accepte un vérificateur choisi, pas un vérificateur qui accepte tout). TLS 1.3 seul, sauf `tls12` : TLS 1.3 d'abord, TLS 1.2 en repli, seulement vers
/// un hôte de `http::TLS12_PERMIS`. Sous TLS 1.2, l'hybride n'est pas offert (`usable_for_version`) : X25519 reste.
pub(crate) fn config_client(tls12: bool) -> Result<rustls::ClientConfig, Error> {
    let fournisseur = Arc::new(fournisseur());
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls12 {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let verificateur = verificateur(&fournisseur)?;
    let mut config = rustls::ClientConfig::builder_with_provider(fournisseur)
        .with_protocol_versions(versions)?
        .dangerous()
        .with_custom_certificate_verifier(verificateur)
        .with_no_client_auth();
    config.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

/// Le vérificateur des certificats de Windows : celui du système (CryptoAPI), qui ne lit aucune variable du compte.
/// raccourci : il juge avec le moteur de l'utilisateur, qui croit aussi le magasin Root du compte, où un programme
/// sans droits ajoute une racine par le registre (HKCU), sans invite ; le même S-1 reste donc ouvert sous Windows
/// (dit dans MODELE-DE-MENACE.md). À fermer par un lot à part, essayé dans la VM : juger avec le moteur de
/// l'ordinateur seul (HCCE_LOCAL_MACHINE), que rustls-platform-verifier n'offre pas.
#[cfg(windows)]
fn verificateur(fournisseur: &Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>, Error> {
    Ok(Arc::new(rustls_platform_verifier::Verifier::new(Arc::clone(
        fournisseur,
    ))?))
}

/// Les fichiers d'autorités des distributions, dans l'ordre d'openssl-probe 0.2.1 (celui que suit
/// rustls-platform-verifier) : le premier qui donne des autorités est pris. Sans celui d'Entware (/opt/etc/…) : /opt peut
/// appartenir au compte, et Vanguard ne vise pas ces routeurs. raccourci : liste recopiée à la main (celle de la
/// crate est privée) ; la relire à chaque montée d'openssl-probe ou de rustls-native-certs.
#[cfg(unix)]
const FICHIERS_AUTORITES: [&str; 7] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/cacert.pem",
];

/// Les dossiers d'autorités des distributions (openssl-probe 0.2.1), lus seulement si aucun fichier ne donne
/// d'autorité.
#[cfg(unix)]
const DOSSIERS_AUTORITES: [&str; 3] = ["/etc/ssl/certs", "/etc/pki/tls/certs", "/etc/security/certificates"];

/// Le vérificateur des certificats sous Linux : les autorités du système, lues dans ses chemins fixes, avec la
/// vérification de webpki, la même que celle de rustls-platform-verifier sous Linux. Lui seul ne suffit pas : il
/// lit les autorités par rustls-native-certs, qui, si SSL_CERT_FILE ou SSL_CERT_DIR est posé, ne lit QUE ce qu'ils
/// désignent. Ces variables, n'importe quel programme du compte les pose (environment.d, ~/.profile) : son autorité
/// à lui ferait passer un proxy qui intercepte pour le vrai serveur, et une liste de menaces trafiquée pour saine.
/// La personne qui doit faire confiance à l'autorité de son entreprise l'ajoute par l'outil de sa distribution
/// (update-ca-certificates, update-ca-trust, trust anchor), qui refait le fichier groupé ; un certificat posé à la main
/// dans /etc/ssl/certs seulement n'est pas cru tant qu'un fichier groupé donne des autorités.
/// Un fichier illisible est passé comme le faisait rustls-platform-verifier ; aucune autorité lue est une erreur :
/// rien n'est alors téléchargé (`http::Panne::Autorites`).
#[cfg(unix)]
fn verificateur(fournisseur: &Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>, Error> {
    use std::path::Path;
    let racines = racines(
        FICHIERS_AUTORITES.iter().map(Path::new).filter(|p| p.is_file()),
        DOSSIERS_AUTORITES.iter().map(Path::new).filter(|p| p.is_dir()),
    );
    if racines.is_empty() {
        return Err(Error::General(
            crate::tr!(
                "aucune autorité de certification lue dans le magasin du système",
                "no certificate authority read from the system store"
            )
            .to_string(),
        ));
    }
    WebPkiServerVerifier::builder_with_provider(Arc::new(racines), Arc::clone(fournisseur))
        .build()
        .map(|v| -> Arc<dyn ServerCertVerifier> { v })
        .map_err(|e| Error::General(e.to_string()))
}

/// Les autorités du système, sans regarder l'environnement (`load_certs_from_paths` ne le lit pas, contrairement à
/// `load_native_certs`) : le premier fichier groupé qui en donne, que la distribution écrit depuis son magasin
/// (update-ca-certificates, update-ca-trust, trust extract-compat) ; un fichier vide ou illisible passe au suivant.
/// Les dossiers ne sont lus qu'à défaut de tout fichier : ils portent aussi des certificats qui ne sont pas des
/// autorités (le « snakeoil » de Debian, dont la clé est lisible par le groupe ssl-cert), que webpki croirait comme
/// racines. Un dossier qui est un lien vers un autre (Fedora : /etc/ssl/certs vers /etc/pki/tls/certs) n'est lu qu'une
/// fois.
#[cfg(unix)]
fn racines<'a>(
    fichiers: impl Iterator<Item = &'a std::path::Path>,
    dossiers: impl Iterator<Item = &'a std::path::Path>,
) -> rustls::RootCertStore {
    let mut racines = rustls::RootCertStore::empty();
    for fichier in fichiers {
        racines.add_parsable_certificates(rustls_native_certs::load_certs_from_paths(Some(fichier), None).certs);
        if !racines.is_empty() {
            return racines;
        }
    }
    let mut vus = std::collections::BTreeSet::new();
    for dossier in dossiers {
        if vus.insert(std::fs::canonicalize(dossier).unwrap_or_else(|_| dossier.to_path_buf())) {
            racines.add_parsable_certificates(rustls_native_certs::load_certs_from_paths(None, Some(dossier)).certs);
        }
    }
    racines
}

/// Ce que le TLS de Vanguard offre vraiment, lu dans le ClientHello que sa configuration écrit (`offre_de_vanguard`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offre {
    /// Les groupes de supported_groups, dans l'ordre offert.
    pub groupes: Vec<u16>,
    /// Les parts de clé de key_share : groupe et longueur.
    pub parts: Vec<(u16, usize)>,
    /// Les versions de supported_versions.
    pub versions: Vec<u16>,
    /// Un échange hybride complet, client et serveur de ce module, a donné le même secret des deux côtés.
    pub aller_retour: bool,
}

impl Offre {
    /// Le premier écart avec l'offre voulue, dit dans la langue de l'interface ; `None` : X25519MLKEM768 offert en
    /// premier avec sa part de la bonne longueur, X25519 offert en repli dans le même message, les versions voulues
    /// (`tls12` : TLS 1.3 puis TLS 1.2 ; sinon TLS 1.3 seul), et l'échange qui marche.
    pub(crate) fn ecart(&self, tls12: bool) -> Option<String> {
        let hybride = u16::from(NamedGroup::X25519MLKEM768);
        let x25519 = u16::from(NamedGroup::X25519);
        let tls13 = u16::from(ProtocolVersion::TLSv1_3);
        let versions: &[u16] = if tls12 {
            &[tls13, u16::from(ProtocolVersion::TLSv1_2)]
        } else {
            &[tls13]
        };
        if self.groupes.first() != Some(&hybride) {
            let premier = self
                .groupes
                .first()
                .map_or_else(|| "-".to_string(), |g| format!("0x{g:04x}"));
            return Some(trf!(
                "X25519MLKEM768 n'est pas le premier groupe offert (premier : {})",
                "X25519MLKEM768 is not the first group offered (first: {})",
                premier
            ));
        }
        if !self.groupes.contains(&x25519) {
            return Some(tr!("X25519 n'est pas offert en repli", "X25519 is not offered as fallback").to_string());
        }
        if self.parts.first() != Some(&(hybride, PART_CLIENT)) {
            return Some(
                tr!(
                    "la part de clé X25519MLKEM768 manque, n'est pas la première ou n'a pas 1216 octets",
                    "the X25519MLKEM768 key share is missing, not first or not 1216 bytes long"
                )
                .to_string(),
            );
        }
        if !self.parts.contains(&(x25519, LONGUEUR_X25519)) {
            return Some(
                tr!(
                    "la part de clé X25519 manque ou n'a pas 32 octets",
                    "the X25519 key share is missing or not 32 bytes long"
                )
                .to_string(),
            );
        }
        if self.versions != versions {
            let lues: Vec<String> = self.versions.iter().map(|v| format!("0x{v:04x}")).collect();
            return Some(trf!(
                "versions de TLS offertes inattendues ({})",
                "unexpected TLS versions offered ({})",
                lues.join(", ")
            ));
        }
        if !self.aller_retour {
            return Some(
                tr!(
                    "l'échange hybride complet entre les deux moitiés de Vanguard a échoué",
                    "the full hybrid exchange between Vanguard's two halves failed"
                )
                .to_string(),
            );
        }
        None
    }
}

/// Les deux configurations des demandes de Vanguard, relues chacune (`offre_de_vanguard`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Offres {
    /// TLS 1.3 seul : toutes les demandes, GitHub et le relais compris.
    pub tls13_seul: Offre,
    /// TLS 1.2 en repli : les exceptions de `http::TLS12_PERMIS` et la lecture du certificat de l'audit.
    pub repli_tls12: Offre,
}

impl Offres {
    /// Le premier écart, avec la configuration où il est ; `None` : les deux offrent ce qui est voulu.
    pub(crate) fn ecart(&self) -> Option<String> {
        if let Some(e) = self.tls13_seul.ecart(false) {
            return Some(trf!(
                "connexions en TLS 1.3 seul : {}",
                "TLS 1.3-only connections: {}",
                e
            ));
        }
        self.repli_tls12.ecart(true).map(|e| {
            trf!(
                "connexions avec TLS 1.2 en repli : {}",
                "connections with TLS 1.2 fallback: {}",
                e
            )
        })
    }
}

/// L'auto-vérification du TLS de Vanguard (bilan post-quantique, « soi-même compris ») : chacune des deux
/// configurations de ses demandes HTTPS écrit un vrai ClientHello, en mémoire (rien ne part sur le réseau), et ce
/// qu'il offre est relu octet par octet ; puis un échange hybride complet tourne entre les deux moitiés de ce module.
/// Les configurations relues sont neuves, sœurs de celles des demandes : `config_client` est la seule source des
/// unes et des autres ; une configuration un jour gardée d'une demande à l'autre devrait être relue elle-même ici.
/// `Err` : une configuration n'a pas pu être construite, ou un message ne se lit pas.
pub(crate) fn offre_de_vanguard() -> Result<Offres, Echec> {
    let construite = |tls12| {
        config_client(tls12).map_err(|e| {
            echec(
                tr!(
                    "la configuration TLS de Vanguard n'a pas pu être construite",
                    "Vanguard's TLS configuration could not be built"
                ),
                e,
            )
        })
    };
    let mut tls13_seul = offre_de(construite(false)?)?;
    let mut repli_tls12 = offre_de(construite(true)?)?;
    let marche = aller_retour().is_ok();
    tls13_seul.aller_retour = marche;
    repli_tls12.aller_retour = marche;
    Ok(Offres {
        tls13_seul,
        repli_tls12,
    })
}

/// Ce que `config` offre dans son premier message, écrit en mémoire.
fn offre_de(config: rustls::ClientConfig) -> Result<Offre, Echec> {
    // Un nom réservé (RFC 6761) : la connexion n'est jamais ouverte, seul le premier message est écrit.
    let pas_ecrit = |e: &dyn std::fmt::Display| {
        echec(
            tr!(
                "le premier message de connexion n'a pas pu être écrit en mémoire",
                "the first connection message could not be written in memory"
            ),
            e,
        )
    };
    let nom = rustls::pki_types::ServerName::try_from("vanguard.invalid").map_err(|e| pas_ecrit(&e))?;
    let mut connexion = rustls::ClientConnection::new(Arc::new(config), nom).map_err(|e| pas_ecrit(&e))?;
    let mut message = Vec::new();
    while connexion.wants_write() {
        connexion.write_tls(&mut message).map_err(|e| pas_ecrit(&e))?;
    }
    lire_client_hello(&message).ok_or_else(|| {
        Echec::echoue(
            "bilan/pqc-vanguard",
            tr!("ClientHello illisible", "unreadable ClientHello"),
        )
    })
}

/// Un échec de l'auto-vérification : la phrase, dans la langue de l'interface, et ce que rustls ou le système en a
/// dit (en anglais), en détail technique borné.
fn echec(phrase: &str, e: impl std::fmt::Display) -> Echec {
    Echec::echoue("bilan/pqc-vanguard", phrase).detail(e.to_string().chars().take(200).collect::<String>())
}

/// Un échange X25519MLKEM768 complet entre le client et le serveur de ce module : même secret de 64 octets des
/// deux côtés.
fn aller_retour() -> Result<(), Error> {
    let client = X25519MLKEM768.start()?;
    let serveur = X25519MLKEM768.start_and_complete(client.pub_key())?;
    let secret = client.complete(&serveur.pub_key)?;
    let attendu = LONGUEUR_SECRET.saturating_mul(2);
    if secret.secret_bytes().len() == attendu && secret.secret_bytes() == serveur.secret.secret_bytes() {
        Ok(())
    } else {
        Err(Error::General("X25519MLKEM768 : secrets différents".into()))
    }
}

/// `n` octets lus à partir de `*i`, sans jamais déborder.
fn prendre<'a>(o: &'a [u8], i: &mut usize, n: usize) -> Option<&'a [u8]> {
    let fin = i.checked_add(n)?;
    let morceau = o.get(*i..fin)?;
    *i = fin;
    Some(morceau)
}

fn u16_lu(o: &[u8], i: &mut usize) -> Option<u16> {
    let &[a, b] = prendre(o, i, 2)? else { return None };
    Some(u16::from_be_bytes([a, b]))
}

/// Une liste de `u16` précédée de sa longueur en octets (sur `entete` octets).
fn liste_u16(contenu: &[u8], entete: usize) -> Option<Vec<u16>> {
    let mut pos = 0;
    let longueur = match prendre(contenu, &mut pos, entete)? {
        [court] => usize::from(*court),
        [haut, bas] => usize::from(u16::from_be_bytes([*haut, *bas])),
        _ => return None,
    };
    let liste = prendre(contenu, &mut pos, longueur)?;
    let (paires, reste) = liste.as_chunks::<2>();
    if pos != contenu.len() || !reste.is_empty() {
        return None;
    }
    Some(paires.iter().map(|p| u16::from_be_bytes(*p)).collect())
}

/// Le premier ClientHello écrit par rustls (un seul enregistrement TLS) : supported_groups, key_share et
/// supported_versions. `None` : autre chose, ou une longueur qui ne tombe pas juste.
fn lire_client_hello(message: &[u8]) -> Option<Offre> {
    let mut pos = 0;
    let &[0x16, 0x03, _] = prendre(message, &mut pos, 3)? else {
        return None;
    };
    let longueur = usize::from(u16_lu(message, &mut pos)?);
    let enregistrement = prendre(message, &mut pos, longueur)?;
    let mut pos = 0;
    // Type 1 (ClientHello), puis sa longueur sur 3 octets.
    let &[1, haut, milieu, bas] = prendre(enregistrement, &mut pos, 4)? else {
        return None;
    };
    let longueur = usize::try_from(u32::from_be_bytes([0, haut, milieu, bas])).ok()?;
    let corps = prendre(enregistrement, &mut pos, longueur)?;
    let mut pos = 0;
    // Version héritée (2 octets) et aléa du client (32).
    prendre(corps, &mut pos, 34)?;
    let &[session] = prendre(corps, &mut pos, 1)? else {
        return None;
    };
    prendre(corps, &mut pos, usize::from(session))?;
    let suites = usize::from(u16_lu(corps, &mut pos)?);
    prendre(corps, &mut pos, suites)?;
    let &[compression] = prendre(corps, &mut pos, 1)? else {
        return None;
    };
    prendre(corps, &mut pos, usize::from(compression))?;
    let total = usize::from(u16_lu(corps, &mut pos)?);
    let extensions = prendre(corps, &mut pos, total)?;
    let mut offre = Offre {
        groupes: Vec::new(),
        parts: Vec::new(),
        versions: Vec::new(),
        aller_retour: false,
    };
    let mut pos = 0;
    while pos < extensions.len() {
        let genre = u16_lu(extensions, &mut pos)?;
        let taille = usize::from(u16_lu(extensions, &mut pos)?);
        let contenu = prendre(extensions, &mut pos, taille)?;
        match genre {
            10 => offre.groupes = liste_u16(contenu, 2)?,
            43 => offre.versions = liste_u16(contenu, 1)?,
            51 => offre.parts = parts_de_cle(contenu)?,
            _ => {}
        }
    }
    Some(offre)
}

/// Les parts de l'extension key_share : (groupe, longueur de la part), dans l'ordre offert.
fn parts_de_cle(contenu: &[u8]) -> Option<Vec<(u16, usize)>> {
    let mut pos = 0;
    let taille = usize::from(u16_lu(contenu, &mut pos)?);
    let entrees = prendre(contenu, &mut pos, taille)?;
    let mut parts = Vec::new();
    let mut pos = 0;
    while pos < entrees.len() {
        let groupe = u16_lu(entrees, &mut pos)?;
        let longueur = usize::from(u16_lu(entrees, &mut pos)?);
        prendre(entrees, &mut pos, longueur)?;
        parts.push((groupe, longueur));
    }
    Some(parts)
}

/// Le refus d'une part reçue : rustls coupe la poignée de main avec l'alerte qui convient.
fn part_refusee() -> Error {
    Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)
}

/// `octets` tout à zéro, lu en entier quel que soit le contenu (pas de sortie au premier octet non nul).
fn tout_a_zero(octets: &[u8]) -> bool {
    octets.iter().fold(0u8, |cumul, o| cumul | o) == 0
}

/// Une clé publique X25519 reçue : 32 octets, jamais toute à zéro. ring refuse déjà un secret nul (point d'ordre
/// faible) ; ce refus-ci est écrit ici pour ne pas dépendre de lui seul.
fn verifier_x25519(cle: &[u8]) -> Result<(), Error> {
    if cle.len() != LONGUEUR_X25519 || tout_a_zero(cle) {
        return Err(part_refusee());
    }
    Ok(())
}

/// Un secret X25519 calculé : 32 octets, jamais nul (RFC 7748 §6.1 : le vérifier est permis, et recommandé).
fn verifier_secret(secret: &SharedSecret) -> Result<(), Error> {
    let octets = secret.secret_bytes();
    if octets.len() != LONGUEUR_SECRET || tout_a_zero(octets) {
        return Err(part_refusee());
    }
    Ok(())
}

/// `N` octets tirés du générateur du système, écrits tout droit dans le tableau que ml-kem prend, effacés à leur
/// libération. Une panne du générateur arrête la poignée de main, jamais une clé faible.
fn alea<N: ArraySize>() -> Result<Zeroizing<Array<u8, N>>, Error> {
    let mut octets = Zeroizing::new(Array::<u8, N>::default());
    getrandom::fill(octets.as_mut_slice()).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(octets)
}

/// Le secret hybride : ML-KEM d'abord, puis X25519. Écrit d'un coup dans sa place finale (aucune copie laissée par un
/// agrandissement), confiée à rustls qui l'efface.
fn secret_hybride(mlkem: &[u8], x25519: &[u8]) -> SharedSecret {
    let mut secret = Vec::with_capacity(LONGUEUR_SECRET.saturating_mul(2));
    secret.extend_from_slice(mlkem);
    secret.extend_from_slice(x25519);
    SharedSecret::from(secret)
}

/// X25519MLKEM768, côté client (`start`) et côté serveur (`start_and_complete`).
#[derive(Debug)]
struct Hybride;

impl SupportedKxGroup for Hybride {
    /// Le client : une paire ML-KEM-768 neuve (graine de 64 octets, FIPS 203 §6.1) et une paire X25519 de ring.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classique = X25519.start()?;
        let graine = alea::<ml_kem::array::sizes::U64>()?;
        // `from_seed` est la génération de FIPS 203 (ML-KEM.KeyGen_internal) sur l'aléa du système ; la clé garde la
        // graine et l'efface à sa libération (fonction « zeroize » de ml-kem). `from_seed` prend la graine par
        // valeur : cette copie-là n'est effacée qu'au mieux (voir l'en-tête du module).
        let decapsulation = DecapsulationKey::<MlKem768>::from_seed(*graine);
        let mut part = Vec::with_capacity(PART_CLIENT);
        part.extend_from_slice(&decapsulation.encapsulation_key().to_bytes());
        part.extend_from_slice(classique.pub_key());
        if part.len() != PART_CLIENT {
            return Err(Error::General(
                "X25519MLKEM768 : part du client de mauvaise longueur".into(),
            ));
        }
        Ok(Box::new(EnCours {
            classique,
            decapsulation,
            part,
        }))
    }

    /// Le serveur : encapsule pour la clé ML-KEM du client et répond par sa propre part X25519.
    fn start_and_complete(&self, part_client: &[u8]) -> Result<CompletedKeyExchange, Error> {
        repondre(X25519, part_client)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    /// TLS 1.3 seulement : TLS 1.2 n'a pas d'échange par encapsulation.
    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// Le côté serveur de l'échange hybride, sur la moitié classique `classique` (l'X25519 de ring ; un faux dans les
/// essais, qui accepte tout, pour prouver que les contrôles d'ici tiennent sans ceux de ring).
fn repondre(classique: &dyn SupportedKxGroup, part_client: &[u8]) -> Result<CompletedKeyExchange, Error> {
    if part_client.len() != PART_CLIENT {
        return Err(part_refusee());
    }
    let (cle_mlkem, cle_x25519) = part_client
        .split_at_checked(LONGUEUR_CLE_MLKEM)
        .ok_or_else(part_refusee)?;
    verifier_x25519(cle_x25519)?;
    let cle_mlkem = <&Array<u8, _>>::try_from(cle_mlkem).map_err(|_| part_refusee())?;
    // La vérification de FIPS 203 §7.2 (chaque coefficient sous q) : une clé qui ne la passe pas est refusée.
    let encapsulation = EncapsulationKey::<MlKem768>::new(cle_mlkem).map_err(|_| part_refusee())?;
    let m = alea::<ml_kem::array::sizes::U32>()?;
    // L'encapsulation de FIPS 203 (ML-KEM.Encaps_internal) sur 32 octets du générateur du système : c'est ce que
    // fait `encapsulate_with_rng`, sans faire passer le générateur par une autre version de rand_core. L'aléa
    // est prêté, jamais copié hors de son `Zeroizing`.
    let (chiffre, secret_mlkem) = encapsulation.encapsulate_deterministic(&m);
    let secret_mlkem = Zeroizing::new(secret_mlkem);
    let classique = classique.start_and_complete(cle_x25519)?;
    verifier_secret(&classique.secret)?;
    let mut pub_key = Vec::with_capacity(PART_SERVEUR);
    pub_key.extend_from_slice(&chiffre);
    pub_key.extend_from_slice(&classique.pub_key);
    if pub_key.len() != PART_SERVEUR {
        return Err(Error::General(
            "X25519MLKEM768 : part du serveur de mauvaise longueur".into(),
        ));
    }
    Ok(CompletedKeyExchange {
        group: NamedGroup::X25519MLKEM768,
        pub_key,
        secret: secret_hybride(secret_mlkem.as_slice(), classique.secret.secret_bytes()),
    })
}

/// L'échange en cours côté client : la paire X25519 de ring, la clé de décapsulation (effacée à sa libération) et
/// la part envoyée.
struct EnCours {
    classique: Box<dyn ActiveKeyExchange>,
    decapsulation: DecapsulationKey<MlKem768>,
    part: Vec<u8>,
}

impl ActiveKeyExchange for EnCours {
    /// Le serveur a choisi X25519MLKEM768 : décapsule son chiffré, complète X25519, joint les deux secrets.
    fn complete(self: Box<Self>, part_serveur: &[u8]) -> Result<SharedSecret, Error> {
        if part_serveur.len() != PART_SERVEUR {
            return Err(part_refusee());
        }
        let (chiffre, cle_x25519) = part_serveur
            .split_at_checked(LONGUEUR_CHIFFRE_MLKEM)
            .ok_or_else(part_refusee)?;
        verifier_x25519(cle_x25519)?;
        let chiffre = <&Array<u8, _>>::try_from(chiffre).map_err(|_| part_refusee())?;
        // Un chiffré trafiqué ne fait pas d'erreur ici : ML-KEM rend alors un secret pseudo-aléatoire (rejet
        // implicite, FIPS 203 §6.3), et la poignée de main échoue au message Finished.
        let secret_mlkem = Zeroizing::new(self.decapsulation.decapsulate(chiffre));
        let EnCours { classique, .. } = *self;
        let secret_x25519 = classique.complete(cle_x25519)?;
        verifier_secret(&secret_x25519)?;
        Ok(secret_hybride(secret_mlkem.as_slice(), secret_x25519.secret_bytes()))
    }

    /// La part X25519 offerte aussi seule dans le même ClientHello : un serveur sans ML-KEM la choisit sans
    /// HelloRetryRequest.
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, self.classique.pub_key()))
    }

    /// Le serveur a choisi X25519 seul : la clé ML-KEM est jetée (effacée), X25519 se complète avec les mêmes
    /// contrôles.
    fn complete_hybrid_component(self: Box<Self>, cle_x25519: &[u8]) -> Result<SharedSecret, Error> {
        verifier_x25519(cle_x25519)?;
        let EnCours { classique, .. } = *self;
        let secret = classique.complete(cle_x25519)?;
        verifier_secret(&secret)?;
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.part
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests;
