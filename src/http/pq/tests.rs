use super::*;
use proptest::prelude::*;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::sync::Arc;

fn hexa(texte: &str) -> Vec<u8> {
    (0..texte.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&texte[i..i + 2], 16).unwrap())
        .collect()
}

fn empreinte(octets: &[u8]) -> String {
    Sha256::digest(octets).iter().fold(String::new(), |mut texte, o| {
        use std::fmt::Write as _;
        let _ = write!(texte, "{o:02x}");
        texte
    })
}

fn refusee<T>(r: &Result<T, Error>) -> bool {
    matches!(r, Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare)))
}

/// La paire ML-KEM-768 de la graine 00 01 … 3f.
fn cle_connue() -> DecapsulationKey<MlKem768> {
    let graine: [u8; 64] = std::array::from_fn(|i| u8::try_from(i).unwrap());
    DecapsulationKey::<MlKem768>::from_seed(Array::from(graine))
}

/// Vecteur connu de ML-KEM-768, calculé par une autre implémentation (OpenSSL 3.6.5, le 19 nov. 2026) :
/// `openssl genpkey -algorithm ML-KEM-768 -pkeyopt hexseed:000102…3f`, puis
/// `openssl pkeyutl -encap -pkeyopt hexikme:646566…83` (m = 100 à 131) et `-decap` ; les clé et chiffré de
/// 1184 et 1088 octets sont comparés par leur SHA-256, le secret en entier. Le rejet implicite (premier octet du
/// chiffré inversé) vient aussi d'OpenSSL.
#[test]
fn ml_kem_768_vecteur_connu() {
    let dk = cle_connue();
    let ek = dk.encapsulation_key().to_bytes();
    assert_eq!(ek.len(), LONGUEUR_CLE_MLKEM);
    assert_eq!(
        empreinte(&ek),
        "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9"
    );
    let m: [u8; 32] = std::array::from_fn(|i| u8::try_from(100 + i).unwrap());
    let (chiffre, secret) = dk.encapsulation_key().encapsulate_deterministic(&Array::from(m));
    assert_eq!(chiffre.len(), LONGUEUR_CHIFFRE_MLKEM);
    assert_eq!(
        empreinte(&chiffre),
        "57fe559432dbb3c5547c73f155820622f7efdd532e4330360a36ebf7d2ddec55"
    );
    let attendu = hexa("c5a74110c158acbaf9c01deb86fa6cc10c14533feda54bec1fdd000d61f07e4e");
    assert_eq!(secret.as_slice(), attendu.as_slice());
    assert_eq!(dk.decapsulate(&chiffre).as_slice(), attendu.as_slice());
    let mut trafique = chiffre;
    trafique[0] ^= 1;
    assert_eq!(
        dk.decapsulate(&trafique).as_slice(),
        hexa("bb28c25ed3222c13ce49d65f663f1c9f148565a664747e142f1abe06f33f4826").as_slice()
    );
}

/// Client et serveur de ce module s'entendent : mêmes 64 octets de secret, parts de la bonne longueur.
#[test]
fn client_et_serveur_s_entendent() {
    let client = X25519MLKEM768.start().unwrap();
    assert_eq!(client.pub_key().len(), PART_CLIENT);
    assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
    let (nom, part_x25519) = client.hybrid_component().unwrap();
    assert_eq!(nom, NamedGroup::X25519);
    assert_eq!(part_x25519, &client.pub_key()[LONGUEUR_CLE_MLKEM..]);
    let serveur = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
    assert_eq!(serveur.group, NamedGroup::X25519MLKEM768);
    assert_eq!(serveur.pub_key.len(), PART_SERVEUR);
    let secret = client.complete(&serveur.pub_key).unwrap();
    assert_eq!(secret.secret_bytes().len(), 2 * LONGUEUR_SECRET);
    assert_eq!(secret.secret_bytes(), serveur.secret.secret_bytes());
    // Deux échanges ne donnent jamais le même secret.
    let autre = X25519MLKEM768.start().unwrap();
    let autre_serveur = X25519MLKEM768.start_and_complete(autre.pub_key()).unwrap();
    assert_ne!(autre_serveur.secret.secret_bytes(), serveur.secret.secret_bytes());
}

/// L'ordre du brouillon de l'IETF, vérifié moitié par moitié : part du client = clé ML-KEM puis X25519 ; part du
/// serveur = chiffré ML-KEM puis X25519 ; secret = ML-KEM puis X25519.
#[test]
fn ordre_ml_kem_puis_x25519() {
    let dk = cle_connue();
    let x25519 = X25519.start().unwrap();
    let mut part = dk.encapsulation_key().to_bytes().to_vec();
    part.extend_from_slice(x25519.pub_key());
    let serveur = X25519MLKEM768.start_and_complete(&part).unwrap();
    let (chiffre, x25519_serveur) = serveur.pub_key.split_at(LONGUEUR_CHIFFRE_MLKEM);
    let chiffre = <&Array<u8, _>>::try_from(chiffre).unwrap();
    let secret_mlkem = dk.decapsulate(chiffre);
    let secret_x25519 = x25519.complete(x25519_serveur).unwrap();
    let (premier, second) = serveur.secret.secret_bytes().split_at(LONGUEUR_SECRET);
    assert_eq!(premier, secret_mlkem.as_slice());
    assert_eq!(second, secret_x25519.secret_bytes());
}

/// Le repli : un serveur qui choisit X25519 seul reçoit la part X25519 déjà offerte, et le client complète avec
/// elle.
#[test]
fn repli_sur_x25519() {
    let client = X25519MLKEM768.start().unwrap();
    let part_x25519 = client.hybrid_component().unwrap().1.to_vec();
    let serveur = X25519.start_and_complete(&part_x25519).unwrap();
    let secret = client.complete_hybrid_component(&serveur.pub_key).unwrap();
    assert_eq!(secret.secret_bytes(), serveur.secret.secret_bytes());
}

/// Une part de la mauvaise longueur, d'un octet de trop ou de moins, est refusée des deux côtés.
#[test]
fn longueurs_exactes() {
    let client = X25519MLKEM768.start().unwrap();
    let bonne = client.pub_key().to_vec();
    for n in [
        0,
        1,
        32,
        LONGUEUR_CLE_MLKEM,
        PART_CLIENT - 1,
        PART_SERVEUR,
        PART_CLIENT + 1,
        4096,
    ] {
        let mut part = bonne.clone();
        part.resize(n, 7);
        assert!(
            refusee(&X25519MLKEM768.start_and_complete(&part)),
            "part du client de {n} octets"
        );
    }
    let serveur = X25519MLKEM768.start_and_complete(&bonne).unwrap();
    for n in [
        0,
        32,
        LONGUEUR_CHIFFRE_MLKEM,
        PART_SERVEUR - 1,
        PART_SERVEUR + 1,
        PART_CLIENT,
    ] {
        let mut part = serveur.pub_key.clone();
        part.resize(n, 7);
        let client = X25519MLKEM768.start().unwrap();
        assert!(refusee(&client.complete(&part)), "part du serveur de {n} octets");
    }
    for n in [0, 31, 33, PART_SERVEUR] {
        let client = X25519MLKEM768.start().unwrap();
        assert!(
            refusee(&client.complete_hybrid_component(&vec![9; n])),
            "X25519 seul de {n} octets"
        );
    }
}

/// Une clé X25519 toute à zéro, ou d'ordre faible (secret nul), est refusée, dans la part hybride comme seule.
#[test]
fn x25519_nul_refuse() {
    let dk = cle_connue();
    // u = 0 et u = 1 : le premier est refusé par ce module, le second (point d'ordre faible, secret nul) par le
    // contrôle du secret ; ring refuse aussi ce secret nul (`refus_du_zero_sans_ring` prouve les nôtres seuls).
    let mut un = [0u8; 32];
    un[0] = 1;
    for faible in [[0u8; 32], un] {
        let mut part = dk.encapsulation_key().to_bytes().to_vec();
        part.extend_from_slice(&faible);
        assert!(refusee(&X25519MLKEM768.start_and_complete(&part)), "client {faible:?}");

        let client = X25519MLKEM768.start().unwrap();
        let serveur = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
        let mut part = serveur.pub_key[..LONGUEUR_CHIFFRE_MLKEM].to_vec();
        part.extend_from_slice(&faible);
        assert!(refusee(&client.complete(&part)), "serveur {faible:?}");

        let client = X25519MLKEM768.start().unwrap();
        assert!(refusee(&client.complete_hybrid_component(&faible)), "seul {faible:?}");
    }
}

/// Les deux refus du zéro, pris seuls. L'essai de bout en bout ci-dessus passe encore sans eux, car ring refuse
/// aussi un secret nul (vu le 27 nov. 2026 en les retirant) : celui-ci prouve que les nôtres tiennent sans ring.
#[test]
fn refus_du_zero_sans_ring() {
    let mut un = [0u8; 32];
    un[0] = 1;
    assert!(refusee(&verifier_x25519(&[0u8; 32])));
    assert!(verifier_x25519(&un).is_ok());
    assert!(refusee(&verifier_secret(&SharedSecret::from(&[0u8; 32][..]))));
    assert!(verifier_secret(&SharedSecret::from(&un[..])).is_ok());
    // Un seul octet non nul, à la fin : le cumul lit tout.
    let mut fin = [0u8; 32];
    fin[31] = 0x80;
    assert!(verifier_x25519(&fin).is_ok());
    assert!(verifier_secret(&SharedSecret::from(&fin[..])).is_ok());
}

/// Une moitié classique d'essai qui accepte toute clé et rend toujours `secret` : à la place de l'X25519 de ring,
/// elle montre que les contrôles de ce module tiennent à leur point d'appel, sans le refus de ring.
#[derive(Debug, Clone, Copy)]
struct FauxClassique {
    secret: [u8; 32],
}

/// La part publique de la fausse moitié classique, jamais nulle.
const PART_FAUSSE: [u8; 32] = [9; 32];

impl SupportedKxGroup for FauxClassique {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(*self))
    }

    fn start_and_complete(&self, _: &[u8]) -> Result<CompletedKeyExchange, Error> {
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519,
            pub_key: PART_FAUSSE.to_vec(),
            secret: SharedSecret::from(&self.secret[..]),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for FauxClassique {
    fn complete(self: Box<Self>, _: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(&self.secret[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &PART_FAUSSE
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

/// Un échange client en cours dont la moitié classique est le faux ci-dessus.
fn en_cours_faux(secret: [u8; 32]) -> EnCours {
    EnCours {
        classique: Box::new(FauxClassique { secret }),
        decapsulation: cle_connue(),
        part: Vec::new(),
    }
}

/// Les refus du zéro à chacun de leurs points d'appel (serveur, client hybride, client X25519 seul), la moitié
/// classique de ring remplacée par un faux qui accepte tout : sans les contrôles de ce module, rien ne refuserait.
/// Témoin d'abord : avec une clé et un secret non nuls, les trois chemins acceptent ; le refus vient donc bien du
/// zéro.
#[test]
fn refus_du_zero_a_chaque_appel() {
    let non_nul = [5u8; 32];
    let nul = [0u8; 32];
    let ek = cle_connue().encapsulation_key().to_bytes().to_vec();
    let part_client = |cle: &[u8; 32]| [ek.as_slice(), cle].concat();
    // Le chiffré : n'importe quels 1088 octets passent (rejet implicite).
    let part_serveur = |cle: &[u8; 32]| [vec![7u8; LONGUEUR_CHIFFRE_MLKEM].as_slice(), cle].concat();

    assert!(repondre(&FauxClassique { secret: non_nul }, &part_client(&PART_FAUSSE)).is_ok());
    assert!(
        Box::new(en_cours_faux(non_nul))
            .complete(&part_serveur(&PART_FAUSSE))
            .is_ok()
    );
    assert!(
        Box::new(en_cours_faux(non_nul))
            .complete_hybrid_component(&PART_FAUSSE)
            .is_ok()
    );

    // Clé du pair toute à zéro, secret non nul : seul `verifier_x25519` peut refuser.
    assert!(
        refusee(&repondre(&FauxClassique { secret: non_nul }, &part_client(&nul))),
        "serveur, clé nulle"
    );
    assert!(
        refusee(&Box::new(en_cours_faux(non_nul)).complete(&part_serveur(&nul))),
        "client, clé nulle"
    );
    assert!(
        refusee(&Box::new(en_cours_faux(non_nul)).complete_hybrid_component(&nul)),
        "X25519 seul, clé nulle"
    );

    // Clé non nulle, secret nul : seul `verifier_secret` peut refuser.
    assert!(
        refusee(&repondre(&FauxClassique { secret: nul }, &part_client(&PART_FAUSSE))),
        "serveur, secret nul"
    );
    assert!(
        refusee(&Box::new(en_cours_faux(nul)).complete(&part_serveur(&PART_FAUSSE))),
        "client, secret nul"
    );
    assert!(
        refusee(&Box::new(en_cours_faux(nul)).complete_hybrid_component(&PART_FAUSSE)),
        "X25519 seul, secret nul"
    );
}

/// La clé de décapsulation vit sur le tas (fonction « alloc » de module-lattice, nommée dans Cargo.toml) : en ligne,
/// elle pèserait plusieurs kilo-octets et chacun de ses déplacements pourrait laisser une copie sur la pile.
#[test]
fn cle_de_decapsulation_sur_le_tas() {
    let taille = std::mem::size_of::<DecapsulationKey<MlKem768>>();
    assert!(taille < 1024, "clé de décapsulation en ligne : {taille} octets");
}

/// Une clé ML-KEM hors de FIPS 203 §7.2 (un coefficient ≥ q = 3329) est refusée par le serveur.
#[test]
fn cle_ml_kem_invalide_refusee() {
    let client = X25519MLKEM768.start().unwrap();
    let mut part = client.pub_key().to_vec();
    // Les 12 premiers bits : le premier coefficient, mis à 4095.
    part[0] = 0xFF;
    part[1] |= 0x0F;
    assert!(refusee(&X25519MLKEM768.start_and_complete(&part)));
}

/// Un chiffré trafiqué ne fait pas d'erreur (rejet implicite) mais donne un autre secret : la poignée de main
/// échouera au message Finished.
#[test]
fn chiffre_trafique_autre_secret() {
    let client = X25519MLKEM768.start().unwrap();
    let mut serveur = X25519MLKEM768.start_and_complete(client.pub_key()).unwrap();
    serveur.pub_key[5] ^= 0x40;
    let secret = client.complete(&serveur.pub_key).unwrap();
    assert_ne!(secret.secret_bytes(), serveur.secret.secret_bytes());
    // La moitié X25519, elle, est la même : seul ML-KEM a changé.
    assert_eq!(&secret.secret_bytes()[32..], &serveur.secret.secret_bytes()[32..]);
}

/// Le fournisseur de Vanguard : X25519MLKEM768 en tête, X25519 juste derrière, le reste de ring ensuite ; pour TLS
/// 1.3 seulement.
#[test]
fn fournisseur_hybride_en_tete() {
    let f = fournisseur();
    let noms: Vec<NamedGroup> = f.kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(
        noms,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
    assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
    assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
    assert_eq!(u16::from(NamedGroup::X25519MLKEM768), 0x11EC);
    assert_eq!(u16::from(NamedGroup::X25519MLKEM768), crate::audit::tls_pq::GROUPE);
}

proptest! {
    /// Une part hostile, de n'importe quelle longueur et n'importe quel contenu : jamais de panique, et refusée dès
    /// que la longueur n'est pas exacte.
    #[test]
    fn part_hostile_sans_panique(octets in proptest::collection::vec(any::<u8>(), 0..1400)) {
        let serveur = X25519MLKEM768.start_and_complete(&octets);
        if octets.len() != PART_CLIENT {
            prop_assert!(refusee(&serveur));
        }
        let client = X25519MLKEM768.start().unwrap();
        let r = client.complete(&octets);
        if octets.len() != PART_SERVEUR {
            prop_assert!(refusee(&r));
        }
        let client = X25519MLKEM768.start().unwrap();
        let r = client.complete_hybrid_component(&octets);
        if octets.len() != LONGUEUR_X25519 {
            prop_assert!(refusee(&r));
        }
    }

    /// Une part de la longueur exacte mais au contenu tiré au hasard : jamais de panique.
    #[test]
    fn part_exacte_hostile_sans_panique(
        client_hostile in proptest::collection::vec(any::<u8>(), PART_CLIENT..=PART_CLIENT),
        serveur_hostile in proptest::collection::vec(any::<u8>(), PART_SERVEUR..=PART_SERVEUR),
    ) {
        let _ = X25519MLKEM768.start_and_complete(&client_hostile);
        let client = X25519MLKEM768.start().unwrap();
        let _ = client.complete(&serveur_hostile);
    }
}

// ── Poignée de main TLS 1.3 complète, en mémoire (rustls des deux côtés) ──

/// Un vérificateur d'essai qui accepte tout certificat : seul l'échange de clés est essayé ici.
#[derive(Debug)]
struct ToutAccepter;

impl rustls::client::danger::ServerCertVerifier for ToutAccepter {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

/// Le serveur d'essai présente un faux certificat et signe avec une clé Ed25519 inventée (graine de 32 × 7).
#[derive(Debug)]
struct CleInventee(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for CleInventee {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn cle_inventee() -> Arc<CleInventee> {
    // PKCS#8 v1 d'une clé Ed25519 (RFC 8410) : en-tête fixe, puis la graine.
    let mut pkcs8 = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    pkcs8.extend_from_slice(&[7u8; 32]);
    let signature = rustls::crypto::ring::sign::any_eddsa_type(&PrivatePkcs8KeyDer::from(pkcs8)).unwrap();
    let certificat = CertificateDer::from(b"certificat d'essai".to_vec());
    Arc::new(CleInventee(Arc::new(rustls::sign::CertifiedKey::new(
        vec![certificat],
        signature,
    ))))
}

/// Une poignée de main complète entre `client` et `serveur`, en mémoire : le groupe choisi, vu des deux côtés, et
/// si le serveur a dû demander une autre part (HelloRetryRequest : un aller-retour de plus).
fn poignee(client: CryptoProvider, serveur: CryptoProvider) -> Option<(NamedGroup, NamedGroup, bool)> {
    let config_client = rustls::ClientConfig::builder_with_provider(Arc::new(client))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ToutAccepter))
        .with_no_client_auth();
    let config_serveur = rustls::ServerConfig::builder_with_provider(Arc::new(serveur))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(cle_inventee());
    let mut c =
        rustls::ClientConnection::new(Arc::new(config_client), ServerName::try_from("salon.exemple").unwrap()).unwrap();
    let mut s = rustls::ServerConnection::new(Arc::new(config_serveur)).unwrap();
    for _ in 0..10 {
        let mut tampon = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut tampon).unwrap();
        }
        let mut lu = tampon.as_slice();
        while !lu.is_empty() {
            s.read_tls(&mut lu).unwrap();
        }
        s.process_new_packets().ok()?;
        let mut tampon = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut tampon).unwrap();
        }
        let mut lu = tampon.as_slice();
        while !lu.is_empty() {
            c.read_tls(&mut lu).unwrap();
        }
        c.process_new_packets().ok()?;
        if !c.is_handshaking() && !s.is_handshaking() {
            // Les données passent dans les deux sens : le secret est le même des deux côtés.
            c.writer().write_all(b"bonjour").unwrap();
            let mut tampon = Vec::new();
            c.write_tls(&mut tampon).unwrap();
            s.read_tls(&mut tampon.as_slice()).unwrap();
            s.process_new_packets().unwrap();
            let mut recu = [0u8; 7];
            s.reader().read_exact(&mut recu).unwrap();
            assert_eq!(&recu, b"bonjour");
            return Some((
                c.negotiated_key_exchange_group()?.name(),
                s.negotiated_key_exchange_group()?.name(),
                c.handshake_kind() == Some(rustls::HandshakeKind::FullWithHelloRetryRequest),
            ));
        }
    }
    None
}

/// Vanguard contre Vanguard : X25519MLKEM768. Vanguard contre un ring sans ML-KEM, dans les deux rôles : X25519,
/// sans HelloRetryRequest (la part X25519 est déjà dans le premier message). Un serveur qui n'a que l'hybride face à
/// un client sans ML-KEM : pas de connexion. Un serveur P-256 seul : Vanguard y arrive par un HelloRetryRequest.
#[test]
fn poignee_de_main_en_memoire() {
    use NamedGroup::{X25519, X25519MLKEM768 as HYBRIDE, secp256r1};
    let ring = rustls::crypto::ring::default_provider;
    assert_eq!(poignee(fournisseur(), fournisseur()), Some((HYBRIDE, HYBRIDE, false)));
    assert_eq!(poignee(fournisseur(), ring()), Some((X25519, X25519, false)));
    assert_eq!(poignee(ring(), fournisseur()), Some((X25519, X25519, false)));
    let mut seulement_pq = ring();
    seulement_pq.kx_groups = vec![X25519MLKEM768];
    assert_eq!(poignee(ring(), seulement_pq.clone()), None);
    // Un client qui n'offre que P-256 : le serveur de Vanguard le prend encore (ring, derrière l'hybride).
    let mut p256 = ring();
    p256.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
    assert_eq!(
        poignee(p256.clone(), fournisseur()),
        Some((secp256r1, secp256r1, false))
    );
    // Un serveur P-256 seul : Vanguard n'en a pas offert la part, le serveur la demande (un aller-retour de plus).
    assert_eq!(poignee(fournisseur(), p256), Some((secp256r1, secp256r1, true)));
    // Un serveur qui n'a que l'hybride, face à Vanguard : hybride.
    assert_eq!(poignee(fournisseur(), seulement_pq), Some((HYBRIDE, HYBRIDE, false)));
}

/// Un échec des essais réseau réels, avec le texte de la bibliothèque tel quel (imprimé seulement).
fn echec(e: impl std::fmt::Display) -> Echec {
    Echec::echoue("essai", e.to_string())
}

/// La version et le groupe négociés avec un vrai serveur d'Internet, par la configuration même des demandes de
/// Vanguard (`config_client`, certificat vérifié par le système). Poignée de main seulement : aucune demande HTTP.
fn groupe_reel(hote: &str, tls12: bool) -> Result<(ProtocolVersion, NamedGroup), Echec> {
    let config = config_client(tls12).map_err(echec)?;
    let nom = ServerName::try_from(hote.to_string()).map_err(echec)?;
    let mut connexion = rustls::ClientConnection::new(Arc::new(config), nom).map_err(echec)?;
    let adresse = std::net::ToSocketAddrs::to_socket_addrs(&(hote, 443))
        .map_err(echec)?
        .next()
        .ok_or_else(|| echec("pas d'adresse"))?;
    let mut prise =
        std::net::TcpStream::connect_timeout(&adresse, std::time::Duration::from_secs(10)).map_err(echec)?;
    prise
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .map_err(echec)?;
    while connexion.is_handshaking() {
        connexion.complete_io(&mut prise).map_err(echec)?;
    }
    let version = connexion.protocol_version().ok_or_else(|| echec("aucune version"))?;
    let groupe = connexion
        .negotiated_key_exchange_group()
        .map(rustls::crypto::SupportedKxGroup::name)
        .ok_or_else(|| echec("aucun groupe"))?;
    Ok((version, groupe))
}

/// Essai réseau réel, à la main (`cargo test --locked -- --ignored poignee_reelle --nocapture`), par la
/// configuration même des demandes de Vanguard, poignée de main seulement : X25519MLKEM768 en TLS 1.3 vers les
/// fichiers des mises à jour et vers le bord de Cloudflare du relais ; TLS 1.3 vers github.com. Puis chaque hôte de
/// `HOTES` est mesuré (TLS 1.3 seul, et le groupe), pour fonder `TLS12_PERMIS` : imprimé seulement, un hôte tiers
/// peut changer.
#[test]
#[ignore = "réseau réel : à la main"]
fn poignee_reelle() {
    if crate::parametres::hors_ligne() {
        return crate::essais::saute("hors ligne");
    }
    // Les fichiers des mises à jour (GitHub) : l'hybride est négocié par la configuration même de Vanguard.
    for hote in ["objects.githubusercontent.com", "release-assets.githubusercontent.com"] {
        assert_eq!(
            groupe_reel(hote, false),
            Ok((ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768)),
            "{hote}"
        );
    }
    // github.com : TLS 1.3, mais X25519 seul le 27 nov. 2026 (OpenSSL 3.6.5 obtient le même groupe) ; le repli
    // passe, et l'hybride sera pris dès que GitHub l'offrira.
    let github = groupe_reel("github.com", false);
    assert!(
        matches!(
            github,
            Ok((
                ProtocolVersion::TLSv1_3,
                NamedGroup::X25519MLKEM768 | NamedGroup::X25519
            ))
        ),
        "{github:?}"
    );
    // Le relais n'est pas déployé (`envoi::RELAIS`) : workers.dev, le bord de Cloudflare qui le servirait.
    assert_eq!(
        groupe_reel("workers.dev", false),
        Ok((ProtocolVersion::TLSv1_3, NamedGroup::X25519MLKEM768))
    );
    eprintln!("github.com : {github:?}");
    for hote in crate::http::HOTES {
        let tls13 = groupe_reel(hote, false);
        let repli = if tls13.is_err() {
            format!(" ; avec TLS 1.2 : {:?}", groupe_reel(hote, true))
        } else {
            String::new()
        };
        eprintln!("{hote} : {tls13:?}{repli}");
    }
}

/// L'auto-vérification lit le vrai ClientHello de chacune des deux configurations des demandes de Vanguard :
/// X25519MLKEM768 en tête avec sa part de 1216 octets, X25519 en repli dans le même message ; TLS 1.3 seul, ou
/// TLS 1.3 puis TLS 1.2 pour les exceptions.
#[test]
fn vanguard_offre_l_hybride_en_tete() {
    let offres = offre_de_vanguard().unwrap();
    let offre = &offres.tls13_seul;
    assert_eq!(
        offre.groupes.first().copied(),
        Some(u16::from(NamedGroup::X25519MLKEM768))
    );
    assert_eq!(offre.parts, [(0x11ec, PART_CLIENT), (0x001d, LONGUEUR_X25519)]);
    assert_eq!(offre.versions, [0x0304]);
    assert!(offre.aller_retour);
    assert_eq!(offre.ecart(false), None);
    let repli = &offres.repli_tls12;
    assert_eq!(repli.groupes, offre.groupes);
    assert_eq!(repli.parts, offre.parts);
    assert_eq!(repli.versions, [0x0304, 0x0303]);
    assert_eq!(repli.ecart(true), None);
    assert_eq!(offres.ecart(), None);
}

/// Un échec de l'auto-vérification se dit dans la langue de l'interface (la phrase) ; le texte de la bibliothèque,
/// en anglais, n'en est qu'un détail technique, borné.
#[test]
fn echec_dit_dans_la_langue_de_l_interface() {
    let e = super::echec("phrase inventée", "y".repeat(500));
    assert_eq!(e.contexte, "bilan/pqc-vanguard");
    assert_eq!(e.detail.chars().count(), 200);
    assert!(e.to_string().starts_with("phrase inventée ("), "{e}");
}

/// Le juge de l'offre refuse chaque écart, un seul défaut suffit, et nomme le critère qui manque.
#[test]
fn offre_juge_chaque_ecart() {
    let bonne = Offre {
        groupes: vec![0x11ec, 0x001d, 0x0017],
        parts: vec![(0x11ec, PART_CLIENT), (0x001d, LONGUEUR_X25519)],
        versions: vec![0x0304],
        aller_retour: true,
    };
    assert_eq!(bonne.ecart(false), None);
    let ecarts = [
        (
            Offre {
                groupes: vec![0x001d, 0x11ec],
                ..bonne.clone()
            },
            "premier : 0x001d",
        ),
        (
            Offre {
                groupes: vec![],
                ..bonne.clone()
            },
            "premier : -",
        ),
        (
            Offre {
                groupes: vec![0x11ec],
                ..bonne.clone()
            },
            "X25519 n'est pas offert en repli",
        ),
        (
            Offre {
                parts: vec![(0x001d, LONGUEUR_X25519), (0x11ec, PART_CLIENT)],
                ..bonne.clone()
            },
            "part de clé X25519MLKEM768",
        ),
        (
            Offre {
                parts: vec![(0x11ec, PART_CLIENT - 1), (0x001d, LONGUEUR_X25519)],
                ..bonne.clone()
            },
            "part de clé X25519MLKEM768",
        ),
        (
            Offre {
                parts: vec![(0x11ec, PART_CLIENT)],
                ..bonne.clone()
            },
            "part de clé X25519 manque",
        ),
        (
            Offre {
                versions: vec![0x0304, 0x0303],
                ..bonne.clone()
            },
            "versions de TLS offertes inattendues (0x0304, 0x0303)",
        ),
        (
            Offre {
                aller_retour: false,
                ..bonne.clone()
            },
            "échange hybride complet",
        ),
    ];
    for (ecart, attendu) in ecarts {
        let dit = ecart.ecart(false).unwrap_or_default();
        assert!(dit.contains(attendu), "{ecart:?} : {dit}");
    }
    // Avec TLS 1.2 en repli, les versions attendues changent : TLS 1.3 d'abord, puis TLS 1.2, rien d'autre.
    let repli = Offre {
        versions: vec![0x0304, 0x0303],
        ..bonne.clone()
    };
    assert_eq!(repli.ecart(true), None);
    for versions in [vec![0x0304], vec![0x0303, 0x0304], vec![0x0304, 0x0303, 0x0302]] {
        let o = Offre {
            versions,
            ..bonne.clone()
        };
        assert!(o.ecart(true).is_some_and(|e| e.contains("versions")), "{o:?}");
    }
    // Les deux configurations : l'écart est nommé avec celle où il est.
    let offres = Offres {
        tls13_seul: bonne.clone(),
        repli_tls12: repli,
    };
    assert_eq!(offres.ecart(), None);
    let a_repli = Offres {
        tls13_seul: Offre {
            versions: vec![0x0304, 0x0303],
            ..bonne.clone()
        },
        ..offres.clone()
    };
    assert!(
        a_repli
            .ecart()
            .is_some_and(|e| e.starts_with("connexions en TLS 1.3 seul"))
    );
    let sans_hybride = Offres {
        repli_tls12: Offre {
            groupes: vec![0x001d],
            versions: vec![0x0304, 0x0303],
            ..bonne
        },
        ..offres
    };
    assert!(
        sans_hybride
            .ecart()
            .is_some_and(|e| e.starts_with("connexions avec TLS 1.2 en repli") && e.contains("0x001d"))
    );
}

/// La configuration des demandes : TLS 1.3 seul par défaut ; TLS 1.2 seulement si demandé, et alors en repli.
#[test]
fn config_client_tls13_seul_par_defaut() {
    let seule = config_client(false).unwrap();
    assert_eq!(seule.alpn_protocols, [b"h2".to_vec(), b"http/1.1".to_vec()]);
    assert_eq!(offre_de(seule).unwrap().versions, [0x0304]);
    let repli = offre_de(config_client(true).unwrap()).unwrap();
    assert_eq!(repli.versions, [0x0304, 0x0303]);
    // L'hybride reste en tête même quand TLS 1.2 est permis en repli.
    assert_eq!(repli.groupes.first().copied(), Some(0x11ec));
}

/// reqwest accepte la configuration (même version de rustls) : sinon chaque demande échouerait sans bruit.
#[test]
fn reqwest_prend_la_configuration() {
    assert!(
        reqwest::Client::builder()
            .tls_backend_preconfigured(config_client(false).unwrap())
            .build()
            .is_ok()
    );
}

proptest! {
    /// Un message quelconque ne fait jamais paniquer la lecture du ClientHello.
    #[test]
    fn client_hello_hostile_sans_panique(octets in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = lire_client_hello(&octets);
    }
}

/// TLS 1.2 n'est permis que vers des sites tiers de `HOTES`, jamais vers les serveurs de Vanguard (GitHub, le
/// relais), et chaque exception dit sa raison.
#[test]
fn tls12_jamais_vers_nos_serveurs() {
    let nos_serveurs = [
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "raw.githubusercontent.com",
        "codeload.github.com",
    ];
    for (hote, raison) in crate::http::TLS12_PERMIS {
        assert!(crate::http::HOTES.contains(hote), "{hote}");
        assert!(!nos_serveurs.contains(hote), "{hote}");
        assert!(!raison.trim().is_empty(), "{hote}");
    }
    for hote in nos_serveurs {
        assert!(!crate::http::tls12_permis(Some(hote)), "{hote}");
    }
    assert!(!crate::http::tls12_permis(None));
    if let Some(relais) = crate::envoi::RELAIS {
        let hote = reqwest::Url::parse(relais)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string));
        assert!(!crate::http::tls12_permis(hote.as_deref()), "{relais}");
        assert!(!crate::http::tls12_pour_le_certificat(hote.as_deref()), "{relais}");
    }
    // La lecture du certificat (`certificat_presente`) : TLS 1.2 vers l'hôte de l'audit seulement, celui que l'audit
    // demande vraiment, jamais vers un autre hôte de la liste.
    assert!(!nos_serveurs.contains(&crate::http::AUDIT_TLS12));
    let audit = reqwest::Url::parse(crate::audit::dns_tls::SITE_TLS).unwrap();
    assert_eq!(audit.host_str(), Some(crate::http::AUDIT_TLS12));
    assert!(crate::http::tls12_pour_le_certificat(audit.host_str()));
    for hote in crate::http::HOTES.iter().filter(|h| **h != crate::http::AUDIT_TLS12) {
        assert!(!crate::http::tls12_pour_le_certificat(Some(hote)), "{hote}");
    }
    assert!(!crate::http::tls12_pour_le_certificat(None));
}

/// Essai réseau réel, à la main (`cargo test --locked -- --ignored demandes_reelles`) : de vraies demandes par
/// `http::envoyer`, donc par reqwest et la configuration commune. Vers chaque exception de `TLS12_PERMIS` (un site
/// en TLS 1.2 seul, un registre en TLS 1.2 seul derrière rdap.org), et l'audit du certificat présenté.
#[test]
#[ignore = "réseau réel : à la main"]
fn demandes_reelles() {
    if crate::parametres::hors_ligne() {
        return crate::essais::saute("hors ligne");
    }
    let delai = std::time::Duration::from_secs(20);
    let liste = crate::http::envoyer(crate::http::Demande::get(
        "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        delai,
    ));
    assert_eq!(liste.map(|r| r.code), Some(200));
    // isnic.is : rdap.org renvoie à rdap.isnic.is, qui ne parle que TLS 1.2.
    let rdap = crate::http::envoyer(crate::http::Demande::get("https://rdap.org/domain/isnic.is", delai));
    assert_eq!(rdap.map(|r| r.code), Some(200));
    assert!(crate::http::certificat_presente("https://1.1.1.1/", delai).is_ok());
}

/// Le premier message qu'un vrai client des demandes écrit, tel qu'un serveur local le reçoit, octet pour octet :
/// l'en-tête de l'enregistrement TLS (5 octets) donne sa longueur, et le message, plus long que 1,4 Ko, peut arriver
/// en plusieurs lectures. Le serveur ferme ensuite : l'erreur du client ne compte pas.
fn premier_message_de(client: reqwest::Client) -> Offre {
    let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let adresse = format!("https://{}/", ecoute.local_addr().unwrap());
    let fil = std::thread::spawn(move || {
        // Jamais d'attente sans fin : un client qui ne se connecte pas fait échouer l'essai au lieu de le figer.
        ecoute.set_nonblocking(true).unwrap();
        let echeance = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut prise = loop {
            match ecoute.accept() {
                Ok((prise, _)) => break prise,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < echeance => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("aucun client venu : {e}"),
            }
        };
        prise.set_nonblocking(false).unwrap();
        prise.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut message = vec![0u8; 5];
        prise.read_exact(&mut message).unwrap();
        let longueur = usize::from(u16::from_be_bytes([message[3], message[4]]));
        message.resize(5 + longueur, 0);
        prise.read_exact(&mut message[5..]).unwrap();
        message
    });
    let _ = crate::http::a_part(async move { client.get(adresse).send().await.is_ok() });
    let message = fil.join().unwrap();
    let mut offre = lire_client_hello(&message).expect("premier message illisible");
    // L'échange complet est éprouvé ailleurs (`aller_retour`) : ici, seul le message écrit compte.
    offre.aller_retour = true;
    offre
}

/// Les clients que les demandes emploient vraiment (pas des configurations sœurs) écrivent l'hybride en tête : TLS 1.3
/// seul vers chaque hôte de la liste hors de `TLS12_PERMIS` (GitHub compris) et vers le relais, TLS 1.3 puis TLS 1.2
/// vers les seules exceptions.
#[test]
fn le_vrai_client_ecrit_l_offre() {
    let delai = std::time::Duration::from_secs(5);
    for hote in crate::http::HOTES {
        let adresse = reqwest::Url::parse(&format!("https://{hote}/")).unwrap();
        let tls12 = crate::http::TLS12_PERMIS.iter().any(|(h, _)| h == hote);
        let client = crate::http::client_de_la_demande(&adresse, delai, false).unwrap();
        assert_eq!(premier_message_de(client).ecart(tls12), None, "{hote}");
    }
    let relais = crate::http::client_du_relais(delai, delai).unwrap();
    let offre = premier_message_de(relais);
    assert_eq!(offre.ecart(false), None);
    assert_eq!(offre.versions, [0x0304]);
    assert_eq!(offre.parts.first(), Some(&(0x11EC, PART_CLIENT)));
}

/// Une autorité inventée (« Autorite du compte (essai) », EC P-256, 2026-2036), comme celle qu'un programme du compte
/// désignerait par SSL_CERT_FILE. Sa clé privée n'a jamais quitté le dossier jetable où elle a été tirée.
#[cfg(unix)]
const AUTORITE_DU_COMPTE: &str = "-----BEGIN CERTIFICATE-----
MIIBtTCCAVqgAwIBAgIUO8f39aZ3Xrde6sh4Kyl8Uy745WkwCgYIKoZIzj0EAwIw
ODEjMCEGA1UEAwwaQXV0b3JpdGUgZHUgY29tcHRlIChlc3NhaSkxETAPBgNVBAoM
CFZhbmd1YXJkMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowODEjMCEG
A1UEAwwaQXV0b3JpdGUgZHUgY29tcHRlIChlc3NhaSkxETAPBgNVBAoMCFZhbmd1
YXJkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEz4XJc42sL2Pr7ly3RTc/OK6R
Dy1OkKhH/+Bo2WIytk5Alxa3tLApbb4+Yq7Q4gaTMgfDs7vQgBo5FSTs7sqayqNC
MEAwHQYDVR0OBBYEFBiaZTCbkxMFpWgtbrBv56qFATvsMA8GA1UdEwEB/wQFMAMB
Af8wDgYDVR0PAQH/BAQDAgEGMAoGCCqGSM49BAMCA0kAMEYCIQD4Rb7+dQMdZJo9
ki60QsSom69CXFbbnQcN8G9UwOT+QgIhAProntWo62P4F7k+hzV69oqjQaYe4Osp
syhXlz4CbiaR
-----END CERTIFICATE-----
";

/// Un certificat de « github.com » (un hôte de `http::HOTES`) signé par cette autorité, valable 2026-2036.
#[cfg(unix)]
const GITHUB_DE_L_AUTORITE: &str = "-----BEGIN CERTIFICATE-----
MIIBmDCCAT6gAwIBAgIUCkR2OT+dQcioYNIFDzGZMxf+XdMwCgYIKoZIzj0EAwIw
ODEjMCEGA1UEAwwaQXV0b3JpdGUgZHUgY29tcHRlIChlc3NhaSkxETAPBgNVBAoM
CFZhbmd1YXJkMB4XDTI2MDEwMTAwMDAwMFoXDTM2MDEwMTAwMDAwMFowFTETMBEG
A1UEAwwKZ2l0aHViLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKLJtMVe
5bfmKIT4cA6ihj5l5g9RSBVC2VIXA61m95oisH+FiBhDpqlmb559Eguuk5Q92WJI
7XbwKkEKtYgDKx6jSTBHMAkGA1UdEwQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1Ud
JQQMMAoGCCsGAQUFBwMBMBUGA1UdEQQOMAyCCmdpdGh1Yi5jb20wCgYIKoZIzj0E
AwIDSAAwRQIhAORWb8fgVpvKWX3ey7VdMz3HVaWMzNWIU6Kqy7GGxUaAAiAPd77z
ur+ux7kPpRMXhgmdiaVV7wr/Kz8qEr7AwUZJqg==
-----END CERTIFICATE-----
";

#[cfg(unix)]
fn der(pem: &str) -> CertificateDer<'static> {
    use rustls::pki_types::pem::PemObject;
    CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
}

/// Le 1er janvier 2027 : dans la validité des deux certificats, quel que soit le jour où l'essai tourne.
#[cfg(unix)]
fn le_1er_janvier_2027() -> UnixTime {
    UnixTime::since_unix_epoch(std::time::Duration::from_hours(499_656))
}

/// Le témoin : le certificat est bon pour qui fait confiance à l'autorité. Un refus de `autorites_du_compte_ignorees`
/// vient donc de l'autorité absente, pas d'un certificat mal formé ou périmé.
#[cfg(unix)]
#[test]
fn certificat_de_l_autorite_bon_pour_qui_la_croit() {
    let mut racines = rustls::RootCertStore::empty();
    racines.add(der(AUTORITE_DU_COMPTE)).unwrap();
    let verificateur = WebPkiServerVerifier::builder_with_provider(Arc::new(racines), Arc::new(fournisseur()))
        .build()
        .unwrap();
    let nom = ServerName::try_from("github.com").unwrap();
    let r = verificateur.verify_server_cert(&der(GITHUB_DE_L_AUTORITE), &[], &nom, &[], le_1er_janvier_2027());
    assert!(r.is_ok(), "{r:?}");
}

/// S-1 : SSL_CERT_FILE et SSL_CERT_DIR, posés par un programme du compte, ne font pas croire Vanguard à une autre
/// autorité que celles du système. L'essai se relance lui-même avec les deux variables vers l'autorité inventée
/// (l'environnement d'un processus en cours ne se change pas sans `unsafe`) ; le relancé construit le vérificateur
/// de Vanguard et lui présente le certificat qu'elle a signé. Avec rustls-platform-verifier sous Linux, il passait.
#[cfg(unix)]
#[test]
fn autorites_du_compte_ignorees() {
    const RELANCE: &str = "VANGUARD_ESSAI_AUTORITES_DU_COMPTE";
    if std::env::var_os(RELANCE).is_none() {
        let dossier = crate::essais::temporaire().join("autorites-du-compte");
        std::fs::create_dir_all(&dossier).unwrap();
        let fichier = dossier.join("autorite.pem");
        std::fs::write(&fichier, AUTORITE_DU_COMPTE).unwrap();
        // Le relancé ne note pas son saut lui-même : ce parent le fait, une seule fois.
        let s = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "http::pq::tests::autorites_du_compte_ignorees",
                "--nocapture",
            ])
            .env(RELANCE, "1")
            .env("SSL_CERT_FILE", &fichier)
            .env("SSL_CERT_DIR", &dossier)
            .env_remove("VANGUARD_TESTS_SAUTES")
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dossier);
        let sortie = String::from_utf8_lossy(&s.stdout);
        let erreurs = String::from_utf8_lossy(&s.stderr);
        assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}\n{erreurs}");
        // Une preuve positive, jamais une absence : le relancé a armé le piège puis vu l'autorité refusée.
        if sortie.contains(PREUVE) {
            return;
        }
        assert!(erreurs.contains(SAUTE), "ni preuve ni saut : {sortie}\n{erreurs}");
        return crate::essais::saute(SAUTE);
    }
    // Le piège est armé : la lecture d'avant (rustls-platform-verifier sous Linux) ne voyait que l'autorité inventée.
    assert!(std::env::var_os("SSL_CERT_FILE").is_some());
    assert_eq!(
        rustls_native_certs::load_native_certs().certs,
        [der(AUTORITE_DU_COMPTE)]
    );
    let verificateur = match verificateur(&Arc::new(fournisseur())) {
        Ok(v) => v,
        // Aucune autorité dans le magasin du système : rien n'est cru, et surtout pas celle du compte.
        Err(Error::General(_)) => return crate::essais::saute(SAUTE),
        Err(e) => panic!("{e:?}"),
    };
    let nom = ServerName::try_from("github.com").unwrap();
    let r = verificateur.verify_server_cert(&der(GITHUB_DE_L_AUTORITE), &[], &nom, &[], le_1er_janvier_2027());
    assert!(
        matches!(
            r,
            Err(Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
        ),
        "{r:?}"
    );
    println!("{PREUVE}");
}

/// Ce que le relancé d'`autorites_du_compte_ignorees` écrit quand il a prouvé, et quand il saute.
#[cfg(unix)]
const PREUVE: &str = "piège armé, autorité du compte refusée";
#[cfg(unix)]
const SAUTE: &str = "aucune autorité dans le magasin du système";

/// `racines` : le premier fichier groupé qui donne des autorités (un vide passe au suivant) ; les dossiers seulement à
/// défaut de tout fichier, et un dossier lié à un autre lu une fois. Côté positif de S-1 : un certificat signé par
/// l'autorité du fichier groupé est cru par un vérificateur bâti sur ces racines.
#[cfg(unix)]
#[test]
fn racines_du_fichier_puis_des_dossiers() {
    let banc = crate::essais::temporaire().join("racines");
    let _ = std::fs::remove_dir_all(&banc);
    let (fichier, vide, dossier) = (banc.join("groupe.pem"), banc.join("vide.pem"), banc.join("certs"));
    std::fs::create_dir_all(&dossier).unwrap();
    std::fs::write(&fichier, AUTORITE_DU_COMPTE).unwrap();
    std::fs::write(&vide, "").unwrap();
    // Un certificat qui n'est pas une autorité, comme le « snakeoil » de Debian dans /etc/ssl/certs.
    std::fs::write(dossier.join("snakeoil.pem"), GITHUB_DE_L_AUTORITE).unwrap();
    let lien = banc.join("lien");
    std::os::unix::fs::symlink(&dossier, &lien).unwrap();
    let sujets = |r: &rustls::RootCertStore| r.roots.iter().map(|a| a.subject.as_ref().to_vec()).collect::<Vec<_>>();
    // Un fichier qui donne une autorité, même après un vide : les dossiers ne sont pas lus.
    let du_fichier = racines(
        [vide.as_path(), fichier.as_path()].into_iter(),
        [dossier.as_path()].into_iter(),
    );
    assert_eq!(du_fichier.len(), 1);
    assert_eq!(
        sujets(&du_fichier),
        sujets(&racines([fichier.as_path()].into_iter(), std::iter::empty()))
    );
    let verificateur =
        WebPkiServerVerifier::builder_with_provider(Arc::new(du_fichier.clone()), Arc::new(fournisseur()))
            .build()
            .unwrap();
    let nom = ServerName::try_from("github.com").unwrap();
    let r = verificateur.verify_server_cert(&der(GITHUB_DE_L_AUTORITE), &[], &nom, &[], le_1er_janvier_2027());
    assert!(r.is_ok(), "{r:?}");
    // Aucun fichier, ou seulement des vides : les dossiers, et le lien vers le même dossier une seule fois.
    for fichiers in [&[][..], &[vide.as_path()][..]] {
        let r = racines(
            fichiers.iter().copied(),
            [dossier.as_path(), lien.as_path()].into_iter(),
        );
        assert_eq!(r.len(), 1, "{fichiers:?}");
        assert_ne!(sujets(&r), sujets(&du_fichier));
    }
    assert!(racines(std::iter::empty(), std::iter::empty()).is_empty());
    let _ = std::fs::remove_dir_all(&banc);
}
