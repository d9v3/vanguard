//! gzip (RFC 1952), lu par miniz_oxide : l'en-tête sauté (nom, commentaire, champ libre et son contrôle), puis le
//! flux deflate. Deux lectures : `degzip`, celle des fichiers de cet ordinateur (bases de pacman, mtree), qui ne
//! regarde pas la fin du membre ; `degzip_controle`, celle des fichiers téléchargés, qui vérifie en plus le CRC-32 et
//! la taille écrits à la fin de chaque membre : un téléchargement coupé ou abîmé ne passe pas pour un fichier entier ;
//! `degzip_en_flux`, la même, morceau par morceau, pour un gros fichier qu'on ne garde pas entier (EPSS).
//!
//! Lecteur pur (miniz_oxide seul, crate des lecteurs) : le banc de fuzzing le compile avec elle. Les deux lectures
//! sont donc compilées partout, sans servir partout.

// Ni débordement ni `as` : module lu par le banc de fuzzing, sur des données hostiles (../Cargo.toml, [workspace.lints.clippy]).
#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
// Ni `unsafe` : refusé sans recours, aucun `allow` intérieur ne le lève (garde : chaque_module_fuzze_refuse_unsafe).
#![forbid(unsafe_code)]

/// Les trois premiers octets d'un gzip (deflate, la seule méthode définie).
pub fn est_gzip(octets: &[u8]) -> bool {
    octets.starts_with(&[0x1f, 0x8b, 8])
}

/// Où commence le flux deflate d'un membre qui commence en `debut`. `None` : pas du gzip, ou en-tête coupé.
pub fn debut_du_flux(octets: &[u8], debut: usize) -> Option<usize> {
    const FHCRC: u8 = 2;
    const FEXTRA: u8 = 4;
    const FNAME: u8 = 8;
    const FCOMMENT: u8 = 16;
    let membre = octets.get(debut..)?;
    if !est_gzip(membre) {
        return None;
    }
    let drapeaux = *membre.get(3)?;
    let mut pos = 10usize;
    if drapeaux & FEXTRA != 0 {
        let n = u16::from_le_bytes(*membre.get(pos..)?.first_chunk::<2>()?);
        pos = pos.checked_add(2)?.checked_add(usize::from(n))?;
    }
    for champ in [FNAME, FCOMMENT] {
        if drapeaux & champ != 0 {
            let nul = membre.get(pos..)?.iter().position(|&o| o == 0)?;
            pos = pos.checked_add(nul)?.checked_add(1)?;
        }
    }
    if drapeaux & FHCRC != 0 {
        pos = pos.checked_add(2)?;
    }
    // L'en-tête entier doit être là : sinon le flux commencerait hors du fichier.
    if pos > membre.len() {
        return None;
    }
    debut.checked_add(pos)
}

#[cfg(any(target_os = "linux", test, feature = "essais"))] // bases de pacman, mtree
/// Le contenu d'un gzip : le premier membre, au plus `limite` octets. `None` si ce n'est pas du gzip, s'il est abîmé
/// ou s'il dépasse la limite. La fin du membre (CRC, taille) n'est pas lue : un fichier de cet ordinateur, que le
/// système de fichiers garde entier.
pub fn degzip(octets: &[u8], limite: usize) -> Option<Vec<u8>> {
    degzip_avant(octets, limite, std::time::Instant::now().checked_add(DELAI)?)
}

#[cfg(any(target_os = "linux", test, feature = "essais"))] // bases de pacman, mtree
/// `degzip`, lu avant `echeance`.
fn degzip_avant(octets: &[u8], limite: usize, echeance: std::time::Instant) -> Option<Vec<u8>> {
    let pos = debut_du_flux(octets, 0)?;
    inflater(octets.get(pos..)?, limite, echeance).map(|(contenu, _)| contenu)
}

/// Le temps d'une lecture entière. Une vraie base de 256 Mio se lit en moins d'une seconde ; des blocs deflate vides
/// coûtent ≈ 1,2 s de processeur par Mio compressé sans rien produire, et la seule borne de la sortie ne les arrête
/// pas.
const DELAI: std::time::Duration = std::time::Duration::from_secs(30);

/// Le plus de membres lus dans un gzip téléchargé. Un vrai fichier en a un ; un gzip par blocs (bgzip, pigz) en met un
/// tous les 64 Kio, donc 4096 pour 256 Mio en clair. Des membres vides d'une vingtaine d'octets, eux, se comptent par
/// millions dans 32 Mio : chacun coûte un en-tête, un CRC et un tour du décodeur sans rien produire.
const MEMBRES_MAX: usize = 4096;

/// Le membre suivant peut-il être lu ? Le premier toujours (un fichier court se lit même à l'échéance passée, comme
/// dans `deflate::inflater_avant`) ; les autres seulement avant `echeance` et sous `MEMBRES_MAX` : l'échéance
/// regardée dans un membre ne voit pas des milliers de membres qui finissent chacun au premier tour.
fn membre_suivant(lus: usize, echeance: std::time::Instant) -> bool {
    lus == 0 || (lus < MEMBRES_MAX && std::time::Instant::now() < echeance)
}

#[cfg(any(windows, target_os = "linux", test, fuzzing, feature = "essais"))] // logiciels pas à jour, bases de ClamAV
/// Le contenu d'un gzip téléchargé, au plus `limite` octets en tout : chaque membre (un serveur peut en mettre
/// plusieurs bout à bout) est décompressé, puis son CRC-32 et sa taille, écrits à sa fin, sont vérifiés. `None` : pas
/// du gzip, coupé, abîmé, plus grand que la limite (une « bombe » de quelques Kio qui en donnerait des Go s'arrête à
/// la limite), ou suivi d'autre chose qu'un membre.
pub fn degzip_controle(octets: &[u8], limite: usize) -> Option<Vec<u8>> {
    degzip_controle_avant(octets, limite, std::time::Instant::now().checked_add(DELAI)?)
}

#[cfg(any(windows, target_os = "linux", test, fuzzing, feature = "essais"))] // logiciels pas à jour, bases de ClamAV
/// `degzip_controle`, tous les membres lus avant `echeance`.
fn degzip_controle_avant(octets: &[u8], limite: usize, echeance: std::time::Instant) -> Option<Vec<u8>> {
    let mut contenu = Vec::new();
    let (mut debut, mut membres) = (0usize, 0usize);
    loop {
        if !membre_suivant(membres, echeance) {
            return None;
        }
        membres = membres.checked_add(1)?;
        let flux = debut_du_flux(octets, debut)?;
        // `inflater` rend au plus ce qu'on lui laisse : `contenu` ne dépasse jamais `limite`.
        let (membre, lus) = inflater(octets.get(flux..)?, limite.checked_sub(contenu.len())?, echeance)?;
        let fin = flux.checked_add(lus)?;
        let [c0, c1, c2, c3, t0, t1, t2, t3] = *octets.get(fin..)?.first_chunk::<8>()?;
        let (crc, taille) = (
            u32::from_le_bytes([c0, c1, c2, c3]),
            u32::from_le_bytes([t0, t1, t2, t3]),
        );
        // La taille est écrite modulo 2³² (RFC 1952, ISIZE) : les quatre octets de poids faible de la longueur.
        let [l0, l1, l2, l3, ..] = membre.len().to_le_bytes();
        if crc != super::crc32::crc32(&membre) || taille != u32::from_le_bytes([l0, l1, l2, l3]) {
            return None;
        }
        // Le premier membre (souvent le seul) est pris tel quel : pas de copie, pas deux fois sa taille en mémoire.
        if contenu.is_empty() {
            contenu = membre;
        } else {
            contenu.extend_from_slice(&membre);
        }
        debut = fin.checked_add(8)?;
        if debut == octets.len() {
            return Some(contenu);
        }
    }
}

/// Les octets compressés donnés d'un coup au décodeur en flux, et la taille de son tampon de sortie.
const TRANCHE: usize = 64 << 10;

/// Le contenu d'un gzip téléchargé, lu EN FLUX : chaque morceau décompressé (au plus 64 Kio) est passé à `rappel`
/// dès qu'il sort, sans que le tout soit jamais gardé en mémoire ; mêmes contrôles que `degzip_controle` (chaque
/// membre, son CRC-32 et sa taille, au plus `limite` octets en tout, rien après le dernier membre). `Some(total)` :
/// tout est entier et contrôlé. `None` : pas du gzip, coupé, abîmé, plus grand que la limite, trop lent, ou `rappel`
/// a dit stop (`false`). Les morceaux déjà passés à `rappel` avant un refus ne valent rien : celui qui les lit ne
/// garde son résultat que sur `Some`.
pub fn degzip_en_flux(octets: &[u8], limite: usize, rappel: &mut dyn FnMut(&[u8]) -> bool) -> Option<usize> {
    degzip_en_flux_avant(octets, limite, std::time::Instant::now().checked_add(DELAI)?, rappel)
}

/// `degzip_en_flux`, tous les membres lus avant `echeance`.
fn degzip_en_flux_avant(
    octets: &[u8],
    limite: usize,
    echeance: std::time::Instant,
    rappel: &mut dyn FnMut(&[u8]) -> bool,
) -> Option<usize> {
    use miniz_oxide::inflate::stream::{InflateState, inflate};
    use miniz_oxide::{DataFormat, MZFlush, MZStatus};
    let mut sortie = vec![0u8; TRANCHE];
    let (mut total, mut debut, mut membres) = (0usize, 0usize, 0usize);
    // L'état du décodeur garde lui-même la fenêtre de 32 Kio des renvois en arrière : la sortie se vide à chaque tour,
    // et la mémoire reste la même quelle que soit la taille du contenu. Créé une fois, remis à zéro à chaque membre.
    let mut etat = InflateState::new_boxed(DataFormat::Raw);
    loop {
        if !membre_suivant(membres, echeance) {
            return None;
        }
        membres = membres.checked_add(1)?;
        let mut pos = debut_du_flux(octets, debut)?;
        etat.reset(DataFormat::Raw);
        let (mut crc, mut taille) = (0u32, 0u32);
        loop {
            let bout = pos.saturating_add(TRANCHE).min(octets.len());
            let r = inflate(&mut etat, octets.get(pos..bout)?, &mut sortie, MZFlush::None);
            pos = pos.checked_add(r.bytes_consumed)?;
            let morceau = sortie.get(..r.bytes_written)?;
            // La borne regardée à chaque morceau : une bombe s'arrête à `limite`, sans aller plus loin.
            total = total.checked_add(morceau.len()).filter(|&t| t <= limite)?;
            crc = super::crc32::crc32_suite(crc, morceau);
            // ISIZE : la taille modulo 2³² (RFC 1952) ; les quatre octets de poids faible de la longueur.
            let [l0, l1, l2, l3, ..] = morceau.len().to_le_bytes();
            taille = taille.wrapping_add(u32::from_le_bytes([l0, l1, l2, l3]));
            if !morceau.is_empty() && !rappel(morceau) {
                return None;
            }
            match r.status {
                Ok(MZStatus::StreamEnd) => break,
                // Rien lu ni produit : le décodeur ne peut plus avancer (jamais de boucle sans fin).
                Ok(_) if r.bytes_consumed == 0 && r.bytes_written == 0 => return None,
                Ok(_) if std::time::Instant::now() >= echeance => return None,
                Ok(_) => {}
                // `Buf` : l'entrée s'épuise avant le bloc final (coupé) ; `Data` : un code deflate invalide.
                Err(_) => return None,
            }
        }
        let [c0, c1, c2, c3, t0, t1, t2, t3] = *octets.get(pos..)?.first_chunk::<8>()?;
        if u32::from_le_bytes([c0, c1, c2, c3]) != crc || u32::from_le_bytes([t0, t1, t2, t3]) != taille {
            return None;
        }
        debut = pos.checked_add(8)?;
        if debut == octets.len() {
            return Some(total);
        }
    }
}

/// Le flux deflate de `flux`, au plus `limite` octets, et le nombre d'octets qu'il occupe (pour trouver la fin du
/// membre, qui le suit) : la lecture commune (`deflate::inflater_avant`), entière et finie avant `echeance` seulement.
/// Une place de plus que la limite : un flux qui finit pile à la limite est entier, un qui la dépasse se voit.
fn inflater(flux: &[u8], limite: usize, echeance: std::time::Instant) -> Option<(Vec<u8>, usize)> {
    let lu = super::deflate::inflater_avant(flux, limite.saturating_add(1), Some(echeance));
    (lu.fin == super::deflate::Fin::Complet && lu.contenu.len() <= limite).then_some((lu.contenu, lu.lus))
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::super::crc32::crc32;
    use super::*;

    /// Un membre gzip fait à la main : en-tête de 10 octets (et ses champs facultatifs), flux deflate, CRC et taille.
    fn membre(contenu: &[u8], entete: &[u8]) -> Vec<u8> {
        let mut gz = entete.to_vec();
        gz.extend(miniz_oxide::deflate::compress_to_vec(contenu, 6));
        gz.extend(crc32(contenu).to_le_bytes());
        gz.extend(u32::try_from(contenu.len()).unwrap().to_le_bytes());
        gz
    }

    const SIMPLE: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];

    #[test]
    fn gzip_lu_sans_zcat() {
        let texte = b"#mtree\n./usr/bin/sudo time=1 sha256digest=00ff\n";
        let flux = miniz_oxide::deflate::compress_to_vec(texte, 6);
        // En-tête avec un nom de fichier (FNAME), comme gzip l'écrit ; la fin (CRC, taille) est ignorée.
        let mut gz = vec![0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3];
        gz.extend_from_slice(b".MTREE\0");
        gz.extend_from_slice(&flux);
        gz.extend_from_slice(&[0; 8]);
        assert_eq!(degzip(&gz, 1 << 20).as_deref(), Some(&texte[..]));
        // Champ libre (FEXTRA) et contrôle d'en-tête (FHCRC).
        let mut gz = vec![0x1f, 0x8b, 8, 4 | 2, 0, 0, 0, 0, 0, 3, 3, 0, 1, 2, 3, 0xaa, 0xbb];
        gz.extend_from_slice(&flux);
        assert_eq!(degzip(&gz, 1 << 20).as_deref(), Some(&texte[..]));
        assert!(degzip("#mtree pas compressé".as_bytes(), 1 << 20).is_none());
        assert!(degzip(&[0x1f, 0x8b, 8, 8, 0], 1 << 20).is_none());
        assert!(est_gzip(&gz) && !est_gzip(b"{\"total\": 1}"));
    }

    #[test]
    fn controle_du_crc_et_de_la_taille() {
        let texte = "{\"total\": 485, \"result\": []}\n".repeat(50);
        let bon = membre(texte.as_bytes(), &SIMPLE);
        assert_eq!(degzip_controle(&bon, 1 << 20).as_deref(), Some(texte.as_bytes()));
        // Tous les champs facultatifs de l'en-tête : nom, commentaire, champ libre, contrôle de l'en-tête.
        let mut entete = vec![0x1f, 0x8b, 8, 2 | 4 | 8 | 16, 0, 0, 0, 0, 0, 3, 2, 0, 0xab, 0xcd];
        entete.extend(b"full.json\0commentaire\0");
        entete.extend([0x12, 0x34]);
        assert_eq!(
            degzip_controle(&membre(texte.as_bytes(), &entete), 1 << 20).as_deref(),
            Some(texte.as_bytes())
        );
        // CRC faux, taille fausse : refusés.
        let mut crc_faux = bon.clone();
        let n = crc_faux.len();
        crc_faux[n - 8] ^= 1;
        assert_eq!(degzip_controle(&crc_faux, 1 << 20), None);
        let mut taille_fausse = bon.clone();
        taille_fausse[n - 1] ^= 1;
        assert_eq!(degzip_controle(&taille_fausse, 1 << 20), None);
        // Coupé, n'importe où : jamais lu comme entier.
        for coupe in [n - 1, n - 4, n - 8, n / 2, 11, 3] {
            assert_eq!(degzip_controle(&bon[..coupe], 1 << 20), None, "coupé à {coupe}");
        }
        // Deux membres bout à bout : les deux contenus, dans l'ordre.
        let mut deux = bon.clone();
        deux.extend(membre(b"suite\n", &SIMPLE));
        let attendu = [texte.as_bytes(), b"suite\n"].concat();
        assert_eq!(degzip_controle(&deux, 1 << 20), Some(attendu));
        // Autre chose qu'un membre après le premier : refusé (le reste ne serait pas lu).
        let mut suivi = bon.clone();
        suivi.extend(b"<html>");
        assert_eq!(degzip_controle(&suivi, 1 << 20), None);
        // Une page de portail Wi-Fi, du vide.
        assert_eq!(degzip_controle(b"<html>Connexion requise</html>", 1 << 20), None);
        assert_eq!(degzip_controle(&[], 1 << 20), None);
    }

    /// Une bombe : quelques Kio de gzip qui en donneraient 16 Mio. La limite l'arrête, sans tout décompresser.
    #[test]
    fn bombe_arretee_a_la_limite() {
        let gros = vec![0u8; 16 << 20];
        let bombe = membre(&gros, &SIMPLE);
        assert!(bombe.len() < 64 << 10, "{}", bombe.len());
        assert_eq!(degzip_controle(&bombe, 4 << 20), None);
        assert_eq!(degzip(&bombe, 4 << 20), None);
        assert_eq!(degzip_controle(&bombe, 16 << 20).map(|v| v.len()), Some(16 << 20));
        // Deux membres dont la somme dépasse la limite.
        let mut deux = membre(&gros[..1 << 20], &SIMPLE);
        deux.extend(membre(&gros[..1 << 20], &SIMPLE));
        assert_eq!(degzip_controle(&deux, (2 << 20) - 1), None);
        assert_eq!(degzip_controle(&deux, 2 << 20).map(|v| v.len()), Some(2 << 20));
    }

    /// Un membre de blocs deflate vides devant un vrai contenu : lu entier sans échéance proche, refusé par les deux
    /// lectures quand l'échéance passe avant sa fin.
    #[test]
    fn blocs_vides_arretes_a_l_echeance() {
        let contenu = vec![b'a'; 1 << 16];
        let mut gz = SIMPLE.to_vec();
        gz.extend(super::super::deflate::essais::vides_puis(256 << 10, &contenu));
        gz.extend(crc32(&contenu).to_le_bytes());
        gz.extend(u32::try_from(contenu.len()).unwrap().to_le_bytes());
        let loin = std::time::Instant::now() + std::time::Duration::from_secs(600);
        assert_eq!(degzip_avant(&gz, 1 << 20, loin).as_deref(), Some(&contenu[..]));
        assert_eq!(degzip_controle_avant(&gz, 1 << 20, loin).as_deref(), Some(&contenu[..]));
        let passee = std::time::Instant::now();
        assert_eq!(degzip_avant(&gz, 1 << 20, passee), None);
        assert_eq!(degzip_controle_avant(&gz, 1 << 20, passee), None);
        // Pile à la limite : entier ; un octet sous elle : refusé. Avec l'échéance lointaine, comme plus haut : sous
        // l'échéance de la production (30 s à l'horloge), une machine chargée faisait refuser le membre entier pour
        // le temps (21 nov. 2026, sous Wine), et le refus sous la limite pouvait passer pour cette mauvaise raison.
        assert_eq!(
            degzip_controle_avant(&gz, contenu.len(), loin).map(|c| c.len()),
            Some(contenu.len())
        );
        assert_eq!(degzip_avant(&gz, contenu.len() - 1, loin), None);
    }

    /// Lu en flux : les morceaux, mis bout à bout.
    fn en_flux(gz: &[u8], limite: usize) -> Option<Vec<u8>> {
        let mut tout = Vec::new();
        let n = degzip_en_flux(gz, limite, &mut |m| {
            assert!(m.len() <= TRANCHE);
            tout.extend_from_slice(m);
            true
        })?;
        assert_eq!(n, tout.len());
        Some(tout)
    }

    /// Le flux rend ce que rend la lecture entière, sur les mêmes cas : un membre, deux, abîmé, coupé, suivi.
    #[test]
    fn en_flux_comme_degzip_controle() {
        // Plus grand que plusieurs tranches, et peu compressible : plusieurs tours de la boucle.
        let texte: Vec<u8> = (0u32..300_000)
            .flat_map(|i| (i.wrapping_mul(2_654_435_761) >> 13).to_le_bytes())
            .collect();
        let bon = membre(&texte, &SIMPLE);
        assert_eq!(en_flux(&bon, 4 << 20).as_deref(), Some(&texte[..]));
        let mut deux = bon.clone();
        deux.extend(membre(b"suite\n", &SIMPLE));
        assert_eq!(en_flux(&deux, 4 << 20), degzip_controle(&deux, 4 << 20));
        let n = bon.len();
        for (i, x) in [(n - 8, 1u8), (n - 1, 1), (n / 2, 0x40), (20, 0xff)] {
            let mut abime = bon.clone();
            abime[i] ^= x;
            assert_eq!(en_flux(&abime, 4 << 20), None, "abîmé en {i}");
        }
        for coupe in [n - 1, n - 8, n / 2, 11, 3, 0] {
            assert_eq!(en_flux(&bon[..coupe], 4 << 20), None, "coupé à {coupe}");
        }
        let mut suivi = bon.clone();
        suivi.extend(b"<html>");
        assert_eq!(en_flux(&suivi, 4 << 20), None);
        assert_eq!(en_flux(b"<html>Connexion requise</html>", 4 << 20), None);
        // Le rappel qui dit stop arrête tout.
        assert_eq!(degzip_en_flux(&bon, 4 << 20, &mut |_| false), None);
    }

    /// La bombe, en flux : arrêtée à la limite, le rappel n'en voit jamais plus ; pile à la limite, entière. Plusieurs
    /// membres : la limite vaut pour la somme.
    #[test]
    fn en_flux_bombe_arretee() {
        let gros = vec![0u8; 16 << 20];
        let bombe = membre(&gros, &SIMPLE);
        let mut vus = 0usize;
        assert_eq!(
            degzip_en_flux(&bombe, 4 << 20, &mut |m| {
                vus += m.len();
                true
            }),
            None
        );
        assert!(vus <= 4 << 20, "{vus}");
        assert_eq!(en_flux(&bombe, 16 << 20).map(|v| v.len()), Some(16 << 20));
        let mut deux = membre(&gros[..1 << 20], &SIMPLE);
        deux.extend(membre(&gros[..1 << 20], &SIMPLE));
        assert_eq!(en_flux(&deux, (2 << 20) - 1), None);
        assert_eq!(en_flux(&deux, 2 << 20).map(|v| v.len()), Some(2 << 20));
    }

    /// Des blocs vides : lus avec une échéance lointaine, refusés quand elle est passée.
    #[test]
    fn en_flux_arrete_a_l_echeance() {
        let contenu = vec![b'a'; 1 << 16];
        let mut gz = SIMPLE.to_vec();
        gz.extend(super::super::deflate::essais::vides_puis(256 << 10, &contenu));
        gz.extend(crc32(&contenu).to_le_bytes());
        gz.extend(u32::try_from(contenu.len()).unwrap().to_le_bytes());
        let loin = std::time::Instant::now() + std::time::Duration::from_secs(600);
        assert_eq!(
            degzip_en_flux_avant(&gz, 1 << 20, loin, &mut |_| true),
            Some(contenu.len())
        );
        assert_eq!(
            degzip_en_flux_avant(&gz, 1 << 20, std::time::Instant::now(), &mut |_| true),
            None
        );
    }

    /// Des membres qui finissent chacun au premier tour du décodeur : l'échéance regardée dans un membre ne les voit
    /// pas. Elle est donc regardée avant chaque membre sauf le premier, et leur nombre borné, par les deux lectures.
    #[test]
    fn echeance_et_borne_par_membre() {
        let un = membre(b"ligne\n", &SIMPLE);
        let plusieurs = un.repeat(3);
        let loin = std::time::Instant::now() + std::time::Duration::from_secs(600);
        let passee = std::time::Instant::now();
        let lire = |gz: &[u8], echeance| {
            let flux = degzip_en_flux_avant(gz, 1 << 20, echeance, &mut |_| true);
            let entier = degzip_controle_avant(gz, 1 << 20, echeance);
            assert_eq!(flux, entier.as_ref().map(Vec::len), "les deux lectures restent égales");
            entier
        };
        assert_eq!(lire(&plusieurs, loin).as_deref(), Some(&b"ligne\n".repeat(3)[..]));
        // Échéance déjà passée : le premier membre se lit encore (un fichier court passe toujours), pas le suivant.
        assert_eq!(lire(&un, passee).as_deref(), Some(&b"ligne\n"[..]));
        assert_eq!(lire(&plusieurs, passee), None);
        // Pile à la borne : lu ; un membre de plus : refusé, même loin de l'échéance.
        let vide = membre(b"", &SIMPLE);
        assert_eq!(lire(&vide.repeat(MEMBRES_MAX), loin).as_deref(), Some(&b""[..]));
        assert_eq!(lire(&vide.repeat(MEMBRES_MAX + 1), loin), None);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 2000, failure_persistence: None, ..proptest::prelude::ProptestConfig::default() })]
        #[test]
        fn jamais_de_plantage(octets in proptest::collection::vec(proptest::num::u8::ANY, 0..400)) {
            let _ = degzip(&octets, 1 << 16);
            let _ = degzip_controle(&octets, 1 << 16);
            let mut gz = SIMPLE.to_vec();
            gz.extend(&octets);
            let _ = degzip(&gz, 1 << 16);
            let _ = degzip_controle(&gz, 1 << 16);
        }

        /// Un gzip valide se relit tel quel ; abîmé d'un octet, il est refusé ou relu à l'identique, jamais faux.
        #[test]
        fn relu_ou_refuse(contenu in proptest::collection::vec(proptest::num::u8::ANY, 0..2000), i in 0usize..4000, x in 1u8..=255) {
            let gz = membre(&contenu, &SIMPLE);
            let lu = degzip_controle(&gz, 1 << 16);
            proptest::prop_assert_eq!(lu.as_deref(), Some(&contenu[..]));
            let mut abime = gz.clone();
            let i = i % abime.len();
            abime[i] ^= x;
            if let Some(lu) = degzip_controle(&abime, 1 << 16) {
                proptest::prop_assert_eq!(lu, contenu.clone());
            }
            // En flux : le même verdict que la lecture entière.
            proptest::prop_assert_eq!(en_flux(&abime, 1 << 16), degzip_controle(&abime, 1 << 16));
            proptest::prop_assert_eq!(en_flux(&gz, 1 << 16), Some(contenu));
        }
    }
}
