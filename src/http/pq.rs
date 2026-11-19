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
//! refusés, aucune panique. Les secrets (clé de décapsulation, aléa, secret ML-KEM) sont effacés à leur libération ;
//! le secret final est confié à rustls, qui l'efface lui aussi (`SharedSecret`).

// Ni débordement ni `as` : la part du pair est une donnée hostile.
#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
#![forbid(unsafe_code)]

use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768};
use rustls::crypto::ring::kx_group::X25519;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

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

/// `N` octets tirés du générateur du système, effacés à leur libération. Une panne du générateur arrête la
/// poignée de main, jamais une clé faible.
fn alea<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut octets = Zeroizing::new([0u8; N]);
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
        let graine = alea::<64>()?;
        // `from_seed` est la génération de FIPS 203 (ML-KEM.KeyGen_internal) sur l'aléa du système ; la clé garde la
        // graine et l'efface à sa libération (fonction « zeroize » de ml-kem).
        let decapsulation = DecapsulationKey::<MlKem768>::from_seed(Array::from(*graine));
        let mut part = Vec::with_capacity(PART_CLIENT);
        part.extend_from_slice(&decapsulation.encapsulation_key().to_bytes());
        part.extend_from_slice(classique.pub_key());
        if part.len() != PART_CLIENT {
            return Err(Error::General("X25519MLKEM768 : part du client de mauvaise longueur".into()));
        }
        Ok(Box::new(EnCours {
            classique,
            decapsulation,
            part,
        }))
    }

    /// Le serveur : encapsule pour la clé ML-KEM du client et répond par sa propre part X25519.
    fn start_and_complete(&self, part_client: &[u8]) -> Result<CompletedKeyExchange, Error> {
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
        let m = alea::<32>()?;
        // L'encapsulation de FIPS 203 (ML-KEM.Encaps_internal) sur 32 octets du générateur du système : c'est ce que
        // fait `encapsulate_with_rng`, sans faire passer le générateur par une autre version de rand_core.
        let (chiffre, secret_mlkem) = encapsulation.encapsulate_deterministic(&Array::from(*m));
        let secret_mlkem = Zeroizing::new(secret_mlkem);
        let classique = X25519.start_and_complete(cle_x25519)?;
        verifier_secret(&classique.secret)?;
        let mut pub_key = Vec::with_capacity(PART_SERVEUR);
        pub_key.extend_from_slice(&chiffre);
        pub_key.extend_from_slice(&classique.pub_key);
        if pub_key.len() != PART_SERVEUR {
            return Err(Error::General("X25519MLKEM768 : part du serveur de mauvaise longueur".into()));
        }
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: secret_hybride(secret_mlkem.as_slice(), classique.secret.secret_bytes()),
        })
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
