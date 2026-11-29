//! Les certificats de démarrage de Microsoft de 2011 expirent en 2026 (Microsoft Corporation UEFI CA 2011 et KEK CA
//! 2011 en juin, Windows Production PCA 2011 en octobre). Le micrologiciel ne regarde pas la date : ce qui est déjà
//! signé démarre encore. Mais les nouveaux chargeurs (shim, qui ouvre Linux sous Secure Boot) et les nouvelles cartes
//! (pilotes de carte graphique, option ROM) ne sont plus signés que par les certificats de 2023 : sans « Microsoft
//! UEFI CA 2023 » dans la base db, une mise à jour de shim ou une carte neuve ne démarre plus.
//!
//! La règle lit db et dbx dans efivarfs, en lecture seule : une suite de listes EFI_SIGNATURE_LIST (UEFI 2.10,
//! §32.4.1), chacune avec son type (GUID), sa taille, la taille de ses entrées, puis les entrées (16 octets du
//! propriétaire, puis la signature : un certificat X.509 en DER pour le type X509). Le nom de chaque certificat est le
//! CN de son sujet, trouvé par une marche DER bornée. Toute taille incohérente : donnée abîmée, non vérifié.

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

/// Bornes : une base db tient en quelques dizaines de kilo-octets ; dbx en quelques centaines.
const TAILLE_MAX: u64 = 4 * 1024 * 1024;
const ENTREES_MAX: usize = 100_000;

pub(super) const UEFI_CA_2023: &str = "Microsoft UEFI CA 2023";
const WINDOWS_CA_2023: &str = "Windows UEFI CA 2023";
const UEFI_CA_2011: &str = "Microsoft Corporation UEFI CA 2011";
const PCA_2011: &str = "Microsoft Windows Production PCA 2011";

/// Une base de signatures lue : les noms des certificats X.509 et le nombre total d'entrées.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Base {
    pub noms: Vec<String>,
    pub entrees: usize,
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
            if genre == GUID_X509
                && let Some(nom) = entree.get(16..).and_then(nom_du_sujet)
            {
                base.noms.push(nom);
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
/// validité, sujet). `None` : pas un certificat lisible.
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
    // Série, algorithme, émetteur, validité.
    for _ in 0..4 {
        champs = element(champs)?.2;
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
                nom = match genre {
                    0x0c | 0x13 | 0x16 => std::str::from_utf8(texte).ok().map(str::to_string),
                    0x1e => {
                        let unites: Option<Vec<u16>> = texte
                            .chunks(2)
                            .map(|c| <[u8; 2]>::try_from(c).ok().map(u16::from_be_bytes))
                            .collect();
                        unites.and_then(|u| String::from_utf16(&u).ok())
                    }
                    _ => nom,
                };
            }
            attributs = apres;
        }
        sujet = suite;
    }
    nom
}

/// Une variable lue : son contenu, ou la raison d'un échec.
fn lire_variable(efivars: &Path, nom: &str) -> Result<Vec<u8>, Raison> {
    let chemin = efivars.join(format!("{nom}-{GUID_BASES}"));
    match crate::machine::temoins::lire_borne(&chemin, TAILLE_MAX) {
        Ok(lu) if lu.entier => Ok(lu.octets),
        Ok(_) => Err(Raison::Refuse(tr!("trop grosse", "too big").into())),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(Raison::Droits),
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
    let revoques = match lire_variable(efivars, "dbx").ok().as_deref().map(lire_base) {
        Some(Some(b)) => {
            let n = b.entrees;
            trf!("dbx : {n} révocations", "dbx: {n} revocations")
        }
        _ => tr!("dbx non lue", "dbx not read").to_string(),
    };
    let a = |n: &str| db.noms.iter().any(|x| x == n);
    if a(UEFI_CA_2023) {
        return ok(
            CAT,
            trf!(
                "La base db porte « Microsoft UEFI CA 2023 » : les chargeurs (shim) et cartes signés après 2026 démarrent ({revoques}).",
                "The db database holds “Microsoft UEFI CA 2023”: loaders (shim) and cards signed after 2026 boot ({revoques})."
            ),
        );
    }
    if a(UEFI_CA_2011) {
        return alerte(
            CAT,
            Niveau::Moyen,
            trf!(
                "La base db n'a que « Microsoft Corporation UEFI CA 2011 », expiré en juin 2026 : un shim ou une carte signés après ne démarreront plus sous Secure Boot ({revoques}).",
                "The db database only has “Microsoft Corporation UEFI CA 2011”, expired in June 2026: a shim or card signed later will no longer boot under Secure Boot ({revoques})."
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
                "La base db n'a que « Microsoft Windows Production PCA 2011 », qui expire en octobre 2026 : Windows Update ajoute « Windows UEFI CA 2023 » ; Linux démarre ici par d'autres clés ({revoques}).",
                "The db database only has “Microsoft Windows Production PCA 2011”, which expires in October 2026: Windows Update adds “Windows UEFI CA 2023”; Linux boots here with other keys ({revoques})."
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
    let nombre = db.noms.len();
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
        let tbs = [
            der(0xa0, &der(0x02, &[2])),
            der(0x02, &[0x01, 0x02, 0x03]),
            der(0x30, &der(0x06, &[0x2a, 0x86, 0x48])),
            nom_der(emetteur, 0x0c),
            der(
                0x30,
                &[der(0x17, b"110101000000Z"), der(0x17, b"360101000000Z")].concat(),
            ),
            nom_der(sujet, genre),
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
        assert!(b.noms.is_empty() && b.entrees == 1);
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
        assert!(c.message.contains(tr!("dbx non lue", "dbx not read")));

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
}
