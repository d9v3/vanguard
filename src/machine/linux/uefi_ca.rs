//! Les certificats de démarrage de Microsoft de 2011 ont expiré en 2026 (Microsoft Corporation UEFI CA 2011 et KEK CA
//! 2011 en juin, Windows Production PCA 2011 en octobre). Le micrologiciel ne regarde pas la date : ce qui est déjà
//! signé démarre encore. Mais les nouveaux chargeurs (shim, qui ouvre Linux sous Secure Boot) ne sont plus signés que
//! par « Microsoft UEFI CA 2023 » : sans lui dans la base db, une mise à jour de shim ne démarre plus. Les cartes
//! (option ROM) ont leur propre certificat de 2023, « Microsoft Option ROM UEFI CA 2023 », que la règle ne juge pas.
//!
//! La règle lit db et dbx dans efivarfs, en lecture seule : une suite de listes EFI_SIGNATURE_LIST (UEFI 2.10,
//! §32.4.1), chacune avec son type (GUID), sa taille, la taille de ses entrées, puis les entrées (16 octets du
//! propriétaire, puis la signature : un certificat X.509 en DER pour le type X509). Le nom de chaque certificat est le
//! CN de son sujet, trouvé par une marche DER bornée. Toute taille incohérente : donnée abîmée, non vérifié. Un
//! certificat dont le nom ne se lit pas est compté : quand aucun certificat reconnu ne tranche, la base reste non
//! vérifiée.

use super::*;
use crate::machine::regles::{Os, regle};
use crate::modele::{Absence, Objet, Raison};

regle!(
    "LNX-DEM-002",
    Os::Linux,
    281,
    (
        "certificats de démarrage de 2023 (Secure Boot)",
        "2023 boot certificates (Secure Boot)"
    ),
    &["CIS Controls v8 4.1", "MITRE ATT&CK M1046"],
    || certificats_de_demarrage(Path::new("/sys/firmware/efi"), Path::new(EFIVARS))
);

const CAT: &str = "Secure Boot";

/// Le GUID des variables de sécurité (db, dbx) : EFI_IMAGE_SECURITY_DATABASE_GUID.
const GUID_BASES: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
/// EFI_CERT_X509_GUID (a5c059a1-94e4-4aa7-87b5-ab155c2bf072), tel qu'écrit en mémoire (trois premiers champs en
/// petit-boutiste).
const GUID_X509: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
/// Les types d'empreintes que dbx peut révoquer, tels qu'écrits en mémoire, et la longueur de l'empreinte en tête de
/// chaque entrée (efivar -L ; efisec-types.h : l'empreinte de la partie signée, puis la date de révocation) :
/// EFI_CERT_SHA256 (c1c41626-…), EFI_CERT_X509_SHA256 (3bd2a492-…), X509_SHA384 (7076876e-…), X509_SHA512
/// (446dbf63-…).
const EMPREINTES: [([u8; 16], usize); 4] = [
    (
        [
            0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
        ],
        32,
    ),
    (
        [
            0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed,
        ],
        32,
    ),
    (
        [
            0x6e, 0x87, 0x76, 0x70, 0xc2, 0x80, 0xe6, 0x4e, 0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b,
        ],
        48,
    ),
    (
        [
            0x63, 0xbf, 0x6d, 0x44, 0x02, 0x25, 0xda, 0x4c, 0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0, 0xfe, 0x9d,
        ],
        64,
    ),
];

/// Bornes : une base db tient en quelques dizaines de kilo-octets ; dbx en quelques centaines.
const TAILLE_MAX: u64 = 4 * 1024 * 1024;
const ENTREES_MAX: usize = 100_000;

pub(super) const UEFI_CA_2023: &str = "Microsoft UEFI CA 2023";
const WINDOWS_CA_2023: &str = "Windows UEFI CA 2023";
const UEFI_CA_2011: &str = "Microsoft Corporation UEFI CA 2011";
const PCA_2011: &str = "Microsoft Windows Production PCA 2011";

/// Une base de signatures lue : les noms des certificats X.509, le nombre total d'entrées et celui des certificats
/// X.509 dont le nom ne se lit pas ; pour recouper db avec dbx, chaque certificat nommé (nom, DER) et les empreintes.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Base {
    pub noms: Vec<String>,
    pub entrees: usize,
    pub sans_nom: usize,
    pub certificats: Vec<(String, Vec<u8>)>,
    pub empreintes: Vec<Vec<u8>>,
}

fn u32_le(b: &[u8], a: usize) -> Option<usize> {
    let o: [u8; 4] = b.get(a..a.checked_add(4)?)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(o)).ok()
}

/// Les listes EFI_SIGNATURE_LIST d'une variable (ses 4 premiers octets sont ses attributs). `None` : donnée abîmée.
pub(super) fn lire_base(variable: &[u8]) -> Option<Base> {
    let mut reste = variable.get(4..)?;
    let mut base = Base::default();
    while !reste.is_empty() {
        let genre = reste.get(..16)?;
        let taille = u32_le(reste, 16)?;
        let entete = u32_le(reste, 20)?;
        let taille_entree = u32_le(reste, 24)?;
        let liste = reste.get(..taille)?;
        let corps = liste.get(28usize.checked_add(entete)?..)?;
        if taille_entree < 16 || corps.len().checked_rem(taille_entree) != Some(0) {
            return None;
        }
        for entree in corps.chunks_exact(taille_entree) {
            base.entrees = base.entrees.checked_add(1)?;
            if base.entrees > ENTREES_MAX {
                return None;
            }
            let donnees = entree.get(16..)?;
            if genre == GUID_X509 {
                match nom_du_sujet(donnees) {
                    Some(nom) => {
                        base.noms.push(nom.clone());
                        base.certificats.push((nom, donnees.to_vec()));
                    }
                    None => base.sans_nom = base.sans_nom.saturating_add(1),
                }
            } else if let Some((_, n)) = EMPREINTES.iter().find(|(g, _)| genre == g.as_slice()) {
                // Une entrée trop courte pour son empreinte : donnée abîmée.
                base.empreintes.push(donnees.get(..*n)?.to_vec());
            }
        }
        reste = reste.get(taille..)?;
    }
    Some(base)
}

/// Un élément DER : (étiquette, contenu, ce qui suit). Longueur courte ou longue (au plus 4 octets).
fn element(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let etiquette = *b.first()?;
    let premier = *b.get(1)?;
    let (longueur, debut) = if premier < 0x80 {
        (usize::from(premier), 2usize)
    } else {
        let n = usize::from(premier & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for o in b.get(2..n.checked_add(2)?)? {
            l = l.checked_mul(256)?.checked_add(usize::from(*o))?;
        }
        (l, n.checked_add(2)?)
    };
    let fin = debut.checked_add(longueur)?;
    Some((etiquette, b.get(debut..fin)?, b.get(fin..)?))
}

/// Le CN du sujet d'un certificat X.509 (Certificate → tbsCertificate → version?, série, algorithme, émetteur,
/// validité, sujet). `None` : pas un certificat lisible, ou un CN d'un type de texte inconnu ou mal encodé (jamais un
/// autre nom à sa place).
pub(super) fn nom_du_sujet(der: &[u8]) -> Option<String> {
    let (0x30, certificat, _) = element(der)? else {
        return None;
    };
    let (0x30, tbs, _) = element(certificat)? else {
        return None;
    };
    let mut champs = tbs;
    if champs.first() == Some(&0xa0) {
        champs = element(champs)?.2;
    }
    // Série (INTEGER), algorithme, émetteur, validité (SEQUENCE) : chacun de son type. Sans cela, un champ manquant
    // décale la marche, et un autre nom du certificat serait lu comme son sujet.
    for attendu in [0x02, 0x30, 0x30, 0x30] {
        let (etiquette, _, suite) = element(champs)?;
        if etiquette != attendu {
            return None;
        }
        champs = suite;
    }
    let (0x30, mut sujet, _) = element(champs)? else {
        return None;
    };
    // Le sujet : des SET de SEQUENCE (OID, valeur). Le dernier CN l'emporte (le plus précis).
    let mut nom = None;
    while !sujet.is_empty() {
        let (_, ensemble, suite) = element(sujet)?;
        let mut attributs = ensemble;
        while !attributs.is_empty() {
            let (_, attribut, apres) = element(attributs)?;
            let (0x06, oid, valeur) = element(attribut)? else {
                return None;
            };
            if oid == [0x55, 0x04, 0x03] {
                let (genre, texte, _) = element(valeur)?;
                nom = Some(match genre {
                    0x0c | 0x13 | 0x16 => std::str::from_utf8(texte).ok()?.to_string(),
                    0x1e => {
                        let unites: Option<Vec<u16>> = texte
                            .chunks(2)
                            .map(|c| <[u8; 2]>::try_from(c).ok().map(u16::from_be_bytes))
                            .collect();
                        String::from_utf16(&unites?).ok()?
                    }
                    _ => return None,
                });
            }
            attributs = apres;
        }
        sujet = suite;
    }
    nom
}

/// La partie signée d'un certificat (tbsCertificate), avec son en-tête DER puis sans.
fn partie_signee(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (0x30, certificat, _) = element(der)? else {
        return None;
    };
    let (0x30, tbs, suite) = element(certificat)? else {
        return None;
    };
    Some((certificat.get(..certificat.len().checked_sub(suite.len())?)?, tbs))
}

/// Un certificat que dbx révoque : le même certificat X.509, ou une empreinte (SHA-256, SHA-384, SHA-512) de sa partie
/// signée. efivar dit « hash of the TBSData » sans dire si l'en-tête DER en est, et la spécification n'est pas sur la
/// machine : les deux formes se comparent, et le certificat entier aussi (EFI_CERT_SHA256). Une empreinte de trop ne
/// fait que retirer un certificat ; une de moins dirait présent un certificat révoqué.
fn revoque(der: &[u8], dbx: &Base) -> bool {
    use sha2::Digest as _;
    if dbx.certificats.iter().any(|(_, d)| d.as_slice() == der) {
        return true;
    }
    if dbx.empreintes.is_empty() {
        return false;
    }
    let mut parties = vec![der];
    if let Some((avec, sans)) = partie_signee(der) {
        parties.extend([avec, sans]);
    }
    let calculees: Vec<Vec<u8>> = parties
        .iter()
        .flat_map(|p| {
            [
                sha2::Sha256::digest(p).to_vec(),
                sha2::Sha384::digest(p).to_vec(),
                sha2::Sha512::digest(p).to_vec(),
            ]
        })
        .collect();
    dbx.empreintes.iter().any(|e| calculees.contains(e))
}

/// Une variable lue : son contenu, ou la raison d'un échec.
fn lire_variable(efivars: &Path, nom: &str) -> Result<Vec<u8>, Raison> {
    let chemin = efivars.join(format!("{nom}-{GUID_BASES}"));
    match crate::machine::temoins::lire_borne(&chemin, TAILLE_MAX) {
        Ok(lu) if lu.entier => Ok(lu.octets),
        Ok(_) => Err(Raison::Refuse(tr!("trop grosse", "too big").into())),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(Raison::Droits),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Raison::Introuvable),
        Err(e) => Err(Raison::Illisible(e.to_string())),
    }
}

/// Les constats : `efi` est /sys/firmware/efi (absent sans UEFI), `efivars` le dossier des variables.
pub(super) fn certificats_de_demarrage(efi: &Path, efivars: &Path) -> Vec<Constat> {
    vec![juger(efi, efivars).avec_objet(Objet::Seul)]
}

fn juger(efi: &Path, efivars: &Path) -> Constat {
    if !efi.exists() {
        return crate::machine::sans_objet(
            CAT,
            Absence::Plateforme,
            tr!(
                "Démarrage sans UEFI (BIOS ancien) : pas de certificats de démarrage à juger.",
                "Boot without UEFI (legacy BIOS): no boot certificates to judge."
            ),
        );
    }
    match secure_boot_dans(efivars) {
        None => {
            return crate::machine::impossible_par(
                CAT,
                Raison::Illisible(tr!("variable SecureBoot", "SecureBoot variable").into()),
                tr!(
                    "Certificats de démarrage non vérifiés : la variable SecureBoot ne se lit pas (efivarfs absent ?).",
                    "Boot certificates not checked: the SecureBoot variable cannot be read (efivarfs missing?)."
                ),
            );
        }
        Some(false) => {
            return crate::machine::sans_objet(
                CAT,
                Absence::Inactif,
                tr!(
                    "Secure Boot éteint : les certificats de démarrage ne servent pas (la règle du Secure Boot le dit).",
                    "Secure Boot off: the boot certificates are not used (the Secure Boot rule says so)."
                ),
            );
        }
        Some(true) => {}
    }
    let db = match lire_variable(efivars, "db") {
        Ok(o) => o,
        Err(raison) => {
            return crate::machine::impossible_par(
                CAT,
                raison,
                tr!(
                    "Certificats de démarrage non vérifiés : la base db ne se lit pas.",
                    "Boot certificates not checked: the db database cannot be read."
                ),
            );
        }
    };
    let Some(db) = lire_base(&db) else {
        return crate::machine::impossible_par(
            CAT,
            Raison::Illisible(tr!("base db abîmée", "damaged db database").into()),
            tr!(
                "Certificats de démarrage non vérifiés : la base db est mal formée.",
                "Boot certificates not checked: the db database is malformed."
            ),
        );
    };
    // dbx, ce que le micrologiciel révoque : absente, rien n'est révoqué ; illisible ou abîmée, on ne sait pas.
    let (dbx, revoques) = match lire_variable(efivars, "dbx").map(|o| lire_base(&o)) {
        Ok(Some(b)) => {
            let n = b.entrees;
            (Some(b), trf!("dbx : {n} révocations", "dbx: {n} revocations"))
        }
        Err(Raison::Introuvable) => (
            Some(Base::default()),
            tr!("pas de dbx : aucune révocation", "no dbx: no revocation").to_string(),
        ),
        _ => (None, tr!("dbx non lue", "dbx not read").to_string()),
    };
    // Un certificat de db révoqué par dbx n'est pas présent : le micrologiciel refuse ce qu'il signe.
    let presents: Vec<&str> = db
        .certificats
        .iter()
        .filter(|(_, d)| dbx.as_ref().is_none_or(|x| !revoque(d, x)))
        .map(|(n, _)| n.as_str())
        .collect();
    let retires = db.certificats.len().saturating_sub(presents.len());
    let revoques = if retires > 0 {
        trf!(
            "{revoques}, dont {retires} certificat(s) de db",
            "{revoques}, {retires} of them db certificate(s)"
        )
    } else {
        revoques
    };
    let a = |n: &str| presents.contains(&n);
    if dbx.is_none() && (a(UEFI_CA_2023) || a(WINDOWS_CA_2023)) {
        return crate::machine::impossible_par(
            CAT,
            Raison::Illisible(tr!("dbx illisible ou abîmée", "dbx unreadable or damaged").into()),
            tr!(
                "Certificats de démarrage non vérifiés : dbx ne se lit pas, et le certificat de 2023 de la base db pourrait y être révoqué.",
                "Boot certificates not checked: dbx cannot be read, and the 2023 certificate of the db database could be revoked there."
            ),
        );
    }
    if a(UEFI_CA_2023) {
        return ok(
            CAT,
            trf!(
                "La base db porte « Microsoft UEFI CA 2023 » : les chargeurs (shim) signés après 2026 démarrent ; les cartes (option ROM) ne sont pas jugées ({revoques}).",
                "The db database holds “Microsoft UEFI CA 2023”: loaders (shim) signed after 2026 boot; cards (option ROM) are not judged ({revoques})."
            ),
        );
    }
    if a(UEFI_CA_2011) {
        return alerte(
            CAT,
            Niveau::Moyen,
            trf!(
                "La base db n'a que « Microsoft Corporation UEFI CA 2011 », expiré en juin 2026 : un shim signé après ne démarrera plus sous Secure Boot ({revoques}).",
                "The db database only has “Microsoft Corporation UEFI CA 2011”, expired in June 2026: a shim signed later will no longer boot under Secure Boot ({revoques})."
            ),
        )
        .manuel(
            tr!(
                "Ajouter les certificats de 2023 : mise à jour du micrologiciel par fwupd (LVFS), ou par le fabricant (BIOS)",
                "Add the 2023 certificates: firmware update through fwupd (LVFS), or from the maker (BIOS)"
            ),
            &["fwupdmgr refresh", "fwupdmgr update"],
        );
    }
    if a(PCA_2011) && !a(WINDOWS_CA_2023) {
        return alerte(
            CAT,
            Niveau::Info,
            trf!(
                "La base db n'a que « Microsoft Windows Production PCA 2011 », expiré en octobre 2026 : Windows Update ajoute « Windows UEFI CA 2023 » ; Linux démarre ici par d'autres clés ({revoques}).",
                "The db database only has “Microsoft Windows Production PCA 2011”, expired in October 2026: Windows Update adds “Windows UEFI CA 2023”; Linux boots here with other keys ({revoques})."
            ),
        )
        .manuel(
            tr!(
                "Faire les mises à jour de Windows, ou celle du micrologiciel par fwupd",
                "Run the Windows updates, or the firmware update through fwupd"
            ),
            &["fwupdmgr refresh", "fwupdmgr update"],
        );
    }
    if db.sans_nom > 0 {
        let n = db.sans_nom;
        return crate::machine::impossible_par(
            CAT,
            Raison::Illisible(tr!("certificat sans nom lisible", "certificate without a readable name").into()),
            trf!(
                "Certificats de démarrage non vérifiés : {n} certificat(s) de la base db n'ont pas de nom lisible, et aucun certificat reconnu ne tranche ({revoques}).",
                "Boot certificates not checked: {n} certificate(s) of the db database have no readable name, and no recognized certificate decides ({revoques})."
            ),
        );
    }
    let nombre = presents.len();
    if nombre == 0 {
        return crate::machine::impossible_par(
            CAT,
            Raison::Illisible(tr!("aucun certificat dans db", "no certificate in db").into()),
            trf!(
                "Certificats de démarrage non vérifiés : la base db n'a aucun certificat X.509 en vigueur, rien ne dit par quelles clés cet ordinateur démarre ({revoques}).",
                "Boot certificates not checked: the db database has no X.509 certificate in force, nothing tells which keys this computer boots with ({revoques})."
            ),
        );
    }
    if a(PCA_2011) {
        return ok(
            CAT,
            trf!(
                "La base db a « Windows UEFI CA 2023 » à côté de « Microsoft Windows Production PCA 2011 » ; Linux démarre ici par d'autres clés ({nombre} certificats ; {revoques}).",
                "The db database has “Windows UEFI CA 2023” next to “Microsoft Windows Production PCA 2011”; Linux boots here with other keys ({nombre} certificates; {revoques})."
            ),
        );
    }
    ok(
        CAT,
        trf!(
            "La base db ne dépend d'aucun certificat de Microsoft de 2011 ({nombre} certificats, clés propres ou de 2023 ; {revoques}).",
            "The db database does not rely on any 2011 Microsoft certificate ({nombre} certificates, own or 2023 keys; {revoques})."
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un élément DER (longueur courte ou longue).
    fn der(etiquette: u8, contenu: &[u8]) -> Vec<u8> {
        let mut v = vec![etiquette];
        let n = contenu.len();
        if n < 0x80 {
            v.push(u8::try_from(n).unwrap());
        } else {
            v.extend([0x82, u8::try_from(n >> 8).unwrap(), u8::try_from(n & 0xff).unwrap()]);
        }
        v.extend_from_slice(contenu);
        v
    }

    fn nom_der(cn: &str, genre: u8) -> Vec<u8> {
        let valeur = if genre == 0x1e {
            cn.encode_utf16().flat_map(u16::to_be_bytes).collect()
        } else {
            cn.as_bytes().to_vec()
        };
        let pays = der(
            0x31,
            &der(0x30, &[der(0x06, &[0x55, 0x04, 0x06]), der(0x13, b"ZZ")].concat()),
        );
        let cn = der(
            0x31,
            &der(0x30, &[der(0x06, &[0x55, 0x04, 0x03]), der(genre, &valeur)].concat()),
        );
        der(0x30, &[pays, cn].concat())
    }

    /// Un faux certificat : seuls l'émetteur et le sujet comptent ; la signature est du remplissage.
    fn certificat(emetteur: &str, sujet: &str, genre: u8) -> Vec<u8> {
        certificat_de(emetteur, nom_der(sujet, genre))
    }

    /// Un faux certificat dont le sujet est donné tel quel (en DER).
    fn certificat_de(emetteur: &str, sujet: Vec<u8>) -> Vec<u8> {
        let tbs = [
            der(0xa0, &der(0x02, &[2])),
            der(0x02, &[0x01, 0x02, 0x03]),
            der(0x30, &der(0x06, &[0x2a, 0x86, 0x48])),
            nom_der(emetteur, 0x0c),
            der(
                0x30,
                &[der(0x17, b"110101000000Z"), der(0x17, b"360101000000Z")].concat(),
            ),
            sujet,
            der(0x30, &[0u8; 140]),
        ]
        .concat();
        der(
            0x30,
            &[der(0x30, &tbs), der(0x30, &der(0x06, &[0x2a])), der(0x03, &[0; 64])].concat(),
        )
    }

    fn liste(genre: [u8; 16], entrees: &[Vec<u8>]) -> Vec<u8> {
        let taille_entree = entrees.first().map_or(16, |e| e.len() + 16);
        assert!(
            entrees.iter().all(|e| e.len() + 16 == taille_entree),
            "une liste : des entrées de même taille"
        );
        let taille = 28 + entrees.len() * taille_entree;
        let mut v = genre.to_vec();
        for n in [taille, 0, taille_entree] {
            v.extend(u32::try_from(n).unwrap().to_le_bytes());
        }
        for e in entrees {
            v.extend([0x77; 16]);
            v.extend(e);
        }
        v
    }

    /// Une liste X509 par certificat, comme les micrologiciels les écrivent.
    fn x509(noms: &[&str]) -> Vec<u8> {
        variable(
            &noms
                .iter()
                .map(|n| liste(GUID_X509, &[certificat("R", n, 0x0c)]))
                .collect::<Vec<_>>(),
        )
    }

    fn variable(listes: &[Vec<u8>]) -> Vec<u8> {
        [vec![0x27, 0, 0, 0], listes.concat()].concat()
    }

    const SHA256: [u8; 16] = [
        0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
    ];

    #[test]
    fn noms_des_certificats() {
        let c = certificat("Racine Inventee 2021", UEFI_CA_2023, 0x0c);
        assert_eq!(
            nom_du_sujet(&c).as_deref(),
            Some(UEFI_CA_2023),
            "le sujet, pas l'émetteur"
        );
        assert_eq!(
            nom_du_sujet(&certificat("R", "Clé Inventée", 0x1e)).as_deref(),
            Some("Clé Inventée"),
            "BMP"
        );
        assert_eq!(
            nom_du_sujet(&certificat("R", "Cle 1", 0x13)).as_deref(),
            Some("Cle 1"),
            "Printable"
        );
        // Long certificat (longueur sur deux octets) : la marche suit.
        let long = certificat(&"E".repeat(300), "Long", 0x0c);
        assert_eq!(nom_du_sujet(&long).as_deref(), Some("Long"));
    }

    #[test]
    fn bases_lues() {
        let db = variable(&[
            liste(GUID_X509, &[certificat("R", UEFI_CA_2011, 0x0c)]),
            liste(SHA256, &[vec![0xaa; 32], vec![0xbb; 32]]),
            liste(GUID_X509, &[certificat("R", UEFI_CA_2023, 0x0c)]),
        ]);
        let b = lire_base(&db).unwrap();
        assert_eq!(b.noms, vec![UEFI_CA_2011.to_string(), UEFI_CA_2023.to_string()]);
        assert_eq!(b.entrees, 4);
        assert_eq!(lire_base(&[0x27, 0, 0, 0]), Some(Base::default()), "base vide");
    }

    #[test]
    fn donnees_abimees_sans_panique() {
        let bonne = variable(&[liste(GUID_X509, &[certificat("R", UEFI_CA_2023, 0x0c)])]);
        assert!(lire_base(&bonne).is_some());
        // Chaque coupe de la variable : jamais de panique, jamais une base « complète » qui mentirait.
        for n in 0..bonne.len() {
            let coupe = &bonne[..n];
            if let Some(b) = lire_base(coupe) {
                assert!(n <= 4 && b.entrees == 0, "coupe {n} lue comme complète");
            }
        }
        // Tailles incohérentes.
        let mut v = bonne.clone();
        v[4 + 16..4 + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(lire_base(&v), None, "taille de liste au-delà de la variable");
        let mut v = bonne.clone();
        v[4 + 24..4 + 28].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(lire_base(&v), None, "entrée de taille nulle");
        let mut v = bonne.clone();
        v[4 + 20..4 + 24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(lire_base(&v), None, "en-tête énorme");
        let mut v = bonne;
        v[4 + 24..4 + 28].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(lire_base(&v), None, "entrées qui ne tombent pas juste");
        // Un certificat abîmé dans une liste bien formée : la liste se lit, le nom manque.
        let b = lire_base(&variable(&[liste(
            GUID_X509,
            &[vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff]],
        )]))
        .unwrap();
        assert!(b.noms.is_empty() && b.entrees == 1 && b.sans_nom == 1);
        for o in 0..=255u8 {
            let _ = nom_du_sujet(&[0x30, o, 0x30, o, 0xa0]);
        }
    }

    /// Un faux /sys/firmware/efi avec ses variables.
    fn machine(nom: &str, secure_boot: Option<u8>, db: Option<&[u8]>, dbx: Option<&[u8]>) -> crate::essais::Jetable {
        let d = crate::essais::Jetable::nouveau(nom);
        let vars = d.join("efivars");
        std::fs::create_dir_all(&vars).unwrap();
        if let Some(sb) = secure_boot {
            std::fs::write(
                vars.join("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
                [6, 0, 0, 0, sb],
            )
            .unwrap();
        }
        if let Some(db) = db {
            std::fs::write(vars.join(format!("db-{GUID_BASES}")), db).unwrap();
        }
        if let Some(dbx) = dbx {
            std::fs::write(vars.join(format!("dbx-{GUID_BASES}")), dbx).unwrap();
        }
        d
    }

    fn constat(d: &crate::essais::Jetable) -> Constat {
        let mut c = certificats_de_demarrage(d.as_ref(), &d.join("efivars"));
        assert_eq!(c.len(), 1);
        c.remove(0)
    }

    #[test]
    fn verdicts() {
        let dbx = variable(&[liste(SHA256, &[vec![1; 32], vec![2; 32], vec![3; 32]])]);
        let a_jour = x509(&[UEFI_CA_2011, UEFI_CA_2023]);
        let c = constat(&machine("uefi-a-jour", Some(1), Some(&a_jour), Some(&dbx)));
        assert!(
            c.verifie && c.probleme.is_none() && c.message.contains('3'),
            "{}",
            c.message
        );

        let vieille = x509(&[PCA_2011, UEFI_CA_2011]);
        let c = constat(&machine("uefi-vieille", Some(1), Some(&vieille), None));
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        assert!(
            c.message.contains(tr!("pas de dbx", "no dbx")),
            "dbx absente : rien de révoqué"
        );

        let windows = x509(&[PCA_2011, "Cle Maison"]);
        let c = constat(&machine("uefi-windows", Some(1), Some(&windows), None));
        assert_eq!(c.probleme, Some(Niveau::Info));

        let maison = x509(&["Cle Maison"]);
        let c = constat(&machine("uefi-maison", Some(1), Some(&maison), None));
        assert!(c.verifie && c.probleme.is_none());
    }

    #[test]
    fn sans_uefi_ou_sans_secure_boot() {
        let c = certificats_de_demarrage(Path::new("/introuvable-vanguard-efi"), Path::new("/introuvable"));
        assert!(c[0].probleme.is_none() && c[0].message.contains("UEFI"));
        let c = constat(&machine("uefi-eteint", Some(0), None, None));
        assert!(c.probleme.is_none() && c.message.contains("Secure Boot"));
        let c = constat(&machine("uefi-sans-variable", None, None, None));
        assert!(!c.verifie, "variable illisible : non vérifié");
    }

    #[test]
    fn db_illisible_ou_abimee_non_verifiee() {
        let c = constat(&machine("uefi-sans-db", Some(1), None, None));
        assert!(!c.verifie);
        let c = constat(&machine(
            "uefi-db-abimee",
            Some(1),
            Some(&[0x27, 0, 0, 0, 1, 2, 3]),
            None,
        ));
        assert!(!c.verifie, "{}", c.message);
    }

    #[test]
    fn certificat_sans_nom_lisible_non_verifie() {
        // Un CN en TeletexString (0x14), puis un corps qui n'est pas un certificat : aucun nom.
        for illisible in [certificat("R", UEFI_CA_2011, 0x14), vec![0x30, 0x03, 1, 2, 3]] {
            assert_eq!(nom_du_sujet(&illisible), None);
            let db = variable(&[liste(GUID_X509, &[illisible])]);
            let c = constat(&machine("uefi-sans-nom", Some(1), Some(&db), None));
            assert!(!c.verifie, "{}", c.message);
        }
        // Un CN illisible ne laisse jamais un autre CN, lu avant lui, à sa place.
        let cn = |texte: &[u8], genre: u8| {
            der(
                0x31,
                &der(0x30, &[der(0x06, &[0x55, 0x04, 0x03]), der(genre, texte)].concat()),
            )
        };
        let deux = certificat_de("R", der(0x30, &[cn(b"Cle Maison", 0x0c), cn(b"Autre", 0x14)].concat()));
        assert_eq!(nom_du_sujet(&deux), None);
        let utf8 = certificat_de(
            "R",
            der(0x30, &[cn(b"Cle Maison", 0x0c), cn(&[0xff, 0xfe], 0x0c)].concat()),
        );
        assert_eq!(nom_du_sujet(&utf8), None, "UTF-8 invalide");
        // « Microsoft UEFI CA 2023 » tranche, même à côté d'un certificat illisible.
        let db = variable(&[
            liste(GUID_X509, &[certificat("R", UEFI_CA_2023, 0x0c)]),
            liste(GUID_X509, &[certificat("R", "X", 0x14)]),
        ]);
        let c = constat(&machine("uefi-2023-et-sans-nom", Some(1), Some(&db), None));
        assert!(c.verifie && c.probleme.is_none(), "{}", c.message);
    }

    /// Les GUID d'empreintes de dbx, tels qu'écrits en mémoire (efivar -L : x509_sha256 3bd2a492-…, x509_sha384
    /// 7076876e-…).
    const X509_SHA256: [u8; 16] = [
        0x92, 0xa4, 0xd2, 0x3b, 0xc0, 0x96, 0x79, 0x40, 0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed,
    ];
    const X509_SHA384: [u8; 16] = [
        0x6e, 0x87, 0x76, 0x70, 0xc2, 0x80, 0xe6, 0x4e, 0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b,
    ];

    #[test]
    fn db_sans_certificat_non_verifiee() {
        let seulement_des_empreintes = variable(&[liste(SHA256, &[vec![0xaa; 32]])]);
        for (nom, db) in [
            ("uefi-db-empreintes", seulement_des_empreintes),
            ("uefi-db-vide", variable(&[])),
        ] {
            let c = constat(&machine(nom, Some(1), Some(&db), Some(&variable(&[]))));
            assert!(!c.verifie, "{nom} : {}", c.message);
        }
    }

    #[test]
    fn secure_boot_lu_dans_sa_seule_variable() {
        let d = crate::essais::Jetable::nouveau("uefi-sb-variable");
        let vars = d.join("efivars");
        std::fs::create_dir_all(&vars).unwrap();
        let globale = vars.join("SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c");
        // Une variable du même nom sous un autre GUID n'est pas celle de l'UEFI.
        std::fs::write(
            vars.join("SecureBoot-00000000-1111-2222-3333-444444444444"),
            [6, 0, 0, 0, 1],
        )
        .unwrap();
        assert_eq!(secure_boot_dans(&vars), None, "pas la variable de l'UEFI");
        for (octets, attendu) in [
            (&[6u8, 0, 0, 0, 1][..], Some(true)),
            (&[6, 0, 0, 0, 0][..], Some(false)),
            (&[][..], None),
            (&[6, 0, 0, 0][..], None),
            (&[6, 0, 0, 0, 2][..], None),
            (&[6, 0, 0, 0, 0, 1][..], None),
        ] {
            std::fs::write(&globale, octets).unwrap();
            assert_eq!(secure_boot_dans(&vars), attendu, "{octets:?}");
        }
    }

    #[test]
    fn certificat_revoque_par_dbx_pas_present() {
        use sha2::Digest as _;
        let c2023 = certificat("R", UEFI_CA_2023, 0x0c);
        let db = x509(&[UEFI_CA_2011, UEFI_CA_2023]);
        let (avec_entete, sans_entete) = {
            let (_, cert, _) = element(&c2023).unwrap();
            let (_, tbs, suite) = element(cert).unwrap();
            (cert[..cert.len() - suite.len()].to_vec(), tbs.to_vec())
        };
        let date = [0u8; 16];
        let revocations = [
            ("x509", variable(&[liste(GUID_X509, std::slice::from_ref(&c2023))])),
            (
                "x509-sha256",
                variable(&[liste(
                    X509_SHA256,
                    &[[sha2::Sha256::digest(&avec_entete).to_vec(), date.to_vec()].concat()],
                )]),
            ),
            (
                "x509-sha384",
                variable(&[liste(
                    X509_SHA384,
                    &[[sha2::Sha384::digest(&sans_entete).to_vec(), date.to_vec()].concat()],
                )]),
            ),
            (
                "sha256",
                variable(&[liste(SHA256, &[sha2::Sha256::digest(&c2023).to_vec()])]),
            ),
        ];
        for (nom, dbx) in revocations {
            let c = constat(&machine(&format!("uefi-revoque-{nom}"), Some(1), Some(&db), Some(&dbx)));
            assert_eq!(c.probleme, Some(Niveau::Moyen), "{nom} : {}", c.message);
        }
        // Une autre révocation ne le retire pas.
        let autre = variable(&[liste(SHA256, &[vec![7; 32]])]);
        let c = constat(&machine("uefi-revoque-autre", Some(1), Some(&db), Some(&autre)));
        assert!(c.verifie && c.probleme.is_none(), "{}", c.message);
        // dbx illisible ou abîmée : le certificat de 2023 pourrait y être révoqué, rien n'est dit présent.
        let abimee = [0x27, 0, 0, 0, 1, 2, 3];
        let c = constat(&machine("uefi-dbx-abimee", Some(1), Some(&db), Some(&abimee)));
        assert!(!c.verifie, "{}", c.message);
    }

    #[test]
    fn champs_du_certificat_de_leur_type() {
        // Sans numéro de série, la marche décalée lirait le nom suivant comme sujet.
        let tbs = [
            der(0xa0, &der(0x02, &[2])),
            der(0x30, &der(0x06, &[0x2a, 0x86, 0x48])),
            nom_der("R", 0x0c),
            der(
                0x30,
                &[der(0x17, b"110101000000Z"), der(0x17, b"360101000000Z")].concat(),
            ),
            nom_der("Cle Maison", 0x0c),
            nom_der(UEFI_CA_2023, 0x0c),
        ]
        .concat();
        let decale = der(0x30, &[der(0x30, &tbs), der(0x03, &[0; 8])].concat());
        assert_eq!(nom_du_sujet(&decale), None);
        // Un numéro de série d'un autre type.
        let mut c = certificat("R", UEFI_CA_2023, 0x0c);
        let i = c.windows(5).position(|w| w == [0x02, 0x03, 0x01, 0x02, 0x03]).unwrap();
        c[i] = 0x04;
        assert_eq!(nom_du_sujet(&c), None);
    }

    #[test]
    fn textes_fideles_au_code() {
        let c = constat(&machine("uefi-texte-2023", Some(1), Some(&x509(&[UEFI_CA_2023])), None));
        assert!(
            !c.message.contains(tr!("et cartes", "and cards")) && c.message.contains("option ROM"),
            "{}",
            c.message
        );
        let c = constat(&machine(
            "uefi-texte-windows",
            Some(1),
            Some(&x509(&[PCA_2011, WINDOWS_CA_2023])),
            None,
        ));
        assert!(
            c.verifie
                && c.message.contains(WINDOWS_CA_2023)
                && !c.message.contains(tr!("aucun certificat", "any 2011")),
            "{}",
            c.message
        );
        let c = constat(&machine("uefi-texte-pca", Some(1), Some(&x509(&[PCA_2011])), None));
        assert!(
            c.message
                .contains(tr!("expiré en octobre 2026", "expired in October 2026")),
            "{}",
            c.message
        );
    }
}
