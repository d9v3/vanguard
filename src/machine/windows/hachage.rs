//! L'empreinte d'un fichier (MD5, SHA-1, SHA-256, SHA-512) calculée par BCrypt, le chiffrement de Windows, sans
//! PowerShell : Get-FileHash passait par le délai de 60 s de `ps`, trop court pour une image disque.

// FFI de bcrypt : BCryptCreateHash, BCryptHashData…
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fmt::Write as _;

use super::poignees::{Algorithme, CalculBcrypt};

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        algo: *mut *mut c_void,
        nom: *const u16,
        fournisseur: *const u16,
        drapeaux: u32,
    ) -> i32;
    fn BCryptCreateHash(
        algo: *mut c_void,
        calcul: *mut *mut c_void,
        objet: *mut u8,
        taille_objet: u32,
        secret: *mut u8,
        taille_secret: u32,
        drapeaux: u32,
    ) -> i32;
    fn BCryptHashData(calcul: *mut c_void, donnees: *const u8, taille: u32, drapeaux: u32) -> i32;
    fn BCryptFinishHash(calcul: *mut c_void, sortie: *mut u8, taille: u32, drapeaux: u32) -> i32;
}

/// L'empreinte en hexadécimal minuscule ; `algo` est le nom de BCrypt (« MD5 », « SHA1 », « SHA256 », « SHA512 »)
/// et `taille` la longueur de l'empreinte en octets. `lire` passe le contenu du fichier, morceau par morceau, à la
/// fonction qu'elle reçoit (le lecteur sûr de `telechargement::Ouvert`, borné à la taille annoncée) : son erreur est
/// rendue telle quelle. `Ok(None)` si BCrypt refuse, pour passer au secours.
pub(crate) fn empreinte(
    algo: &str,
    taille: usize,
    lire: impl FnOnce(&mut dyn FnMut(&[u8]) -> std::io::Result<()>) -> std::io::Result<()>,
) -> std::io::Result<Option<String>> {
    let nom: Vec<u16> = algo.encode_utf16().chain([0]).collect();
    let (mut fournisseur, mut calcul) = (std::ptr::null_mut(), std::ptr::null_mut());
    let mut resultat = vec![0u8; taille];
    let mut refuse_par_bcrypt = false;
    // SAFETY: le nom est terminé par un zéro et vit pendant l'appel ; le fournisseur et le calcul (refus : code non
    // nul, vérifié avant tout usage) sont rendus une seule fois par leurs propriétaires, à la fin, même si `lire`
    // panique. BCrypt lit les octets d'un morceau, qui
    // les a (sa longueur, pas plus), et écrit `taille` octets dans `resultat`, qui les a (BCrypt refuse une taille
    // qui n'est pas celle de l'algorithme).
    unsafe {
        if BCryptOpenAlgorithmProvider(&raw mut fournisseur, nom.as_ptr(), std::ptr::null(), 0) != 0 {
            return Ok(None);
        }
        let Some(algorithme) = Algorithme::de(fournisseur) else {
            return Ok(None);
        };
        let cree = BCryptCreateHash(
            algorithme.brute(),
            &raw mut calcul,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            0,
            0,
        ) == 0;
        let calcul_tenu = CalculBcrypt::de(calcul);
        let lu = if cree {
            lire(&mut |morceau: &[u8]| {
                let accepte =
                    u32::try_from(morceau.len()).is_ok_and(|n| BCryptHashData(calcul, morceau.as_ptr(), n, 0) == 0);
                if accepte {
                    Ok(())
                } else {
                    refuse_par_bcrypt = true;
                    Err(std::io::Error::other("BCryptHashData"))
                }
            })
        } else {
            refuse_par_bcrypt = true;
            Ok(())
        };
        let fini = lu.is_ok()
            && !refuse_par_bcrypt
            && calcul_tenu.as_ref().is_some_and(|c| {
                u32::try_from(taille).is_ok_and(|t| BCryptFinishHash(c.brute(), resultat.as_mut_ptr(), t, 0) == 0)
            });
        // Le calcul, puis le fournisseur, rendus ici comme avant : avant de lire le résultat.
        drop(calcul_tenu);
        drop(algorithme);
        match lu {
            Err(e) if !refuse_par_bcrypt => Err(e),
            _ => Ok(fini.then(|| {
                resultat.iter().fold(String::new(), |mut t, o| {
                    let _ = write!(t, "{o:02x}");
                    t
                })
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// La vraie BCrypt (Wine ici, la VM ensuite) sur « abc », aux empreintes connues.
    #[test]
    fn empreintes_de_bcrypt() {
        let f = crate::essais::temporaire().join(format!("vanguard-hachage-{}.txt", std::process::id()));
        std::fs::write(&f, b"abc").unwrap();
        let calcul = |algo: &str, taille: usize| {
            let (mut fichier, m) = crate::socle::ouvrir_ordinaire(&f, 1 << 20)?;
            empreinte(algo, taille, |chaque| {
                crate::socle::parcourir_ordinaire(&mut fichier, m.len(), chaque)
            })
        };
        assert_eq!(
            calcul("MD5", 16).unwrap().as_deref(),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
        assert_eq!(
            calcul("SHA1", 20).unwrap().as_deref(),
            Some("a9993e364706816aba3e25717850c26c9cd0d89d")
        );
        assert_eq!(
            calcul("SHA256", 32).unwrap().as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(calcul("SHA512", 64).unwrap().map(|e| e.len()), Some(128));
        assert_eq!(calcul("SHA256", 20).unwrap(), None);
        // Une lecture qui échoue est rendue telle quelle, sans passer au secours.
        let e = empreinte("SHA256", 32, |_| Err(std::io::Error::other("changé"))).unwrap_err();
        assert_eq!(e.to_string(), "changé");
        let _ = std::fs::remove_file(&f);
        assert!(calcul("SHA256", 32).is_err());
    }
}
