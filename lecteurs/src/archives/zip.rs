//! Les fichiers d'une archive zip : seulement des fichiers stockés tels quels ou compressés (deflate), sans
//! chiffrement, comme tldr-pages et les exports d'OSV en publient. Le répertoire central est cherché depuis la fin,
//! puis chaque entrée lue à la position que donne son en-tête local. La fin de répertoire zip64 n'est lue que pour
//! les exports d'OSV (`fiches_avant`), et seulement exacte ; les champs zip64 d'une entrée ne le sont jamais.

// Ni débordement ni `as` : module lu par le banc de fuzzing, sur des données hostiles (../Cargo.toml, [workspace.lints.clippy]).
#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
// Ni `unsafe` : refusé sans recours, aucun `allow` intérieur ne le lève (garde : chaque_module_fuzze_refuse_unsafe).
#![forbid(unsafe_code)]

use super::Bornes;

/// Le temps de `lire` pour une archive entière. Une vraie archive de tldr-pages (3,4 Mio, 7 600 entrées) se lit en
/// 50 ms ; une archive fabriquée de blocs deflate vides coûte ≈ 1,2 s de processeur par Mio compressé, et figeait le
/// guide des commandes (90 s pour 2 Mio).
const DELAI_LECTURE: std::time::Duration = std::time::Duration::from_secs(3);

/// Le temps de `controler` (déploiement de la clé, sans personne qui attend un écran) : plus large, même raison.
const DELAI_CONTROLE: std::time::Duration = std::time::Duration::from_secs(30);

/// Les fichiers (nom, contenu). L'archive doit avoir la forme que `controler` exige (répertoire central entier, sans
/// entrée cachée, entrées qui ne se chevauchent pas, octets compressés plausibles pour leur taille), sinon la liste
/// est vide : chaque octet compressé n'est ainsi décompressé qu'une fois. Une entrée hors des bornes (au plus
/// `fichier` octets annoncés par entrée, `total` en tout) est sautée ; une entrée dont le contenu ne se lit pas à la
/// taille annoncée, ou plus de `DELAI_LECTURE` en tout, et la liste est vide : l'archive est jugée illisible. Le CRC
/// n'est pas recalculé.
pub fn lire(octets: &[u8], bornes: &Bornes) -> Vec<(String, Vec<u8>)> {
    let Some(echeance) = std::time::Instant::now().checked_add(DELAI_LECTURE) else {
        return Vec::new();
    };
    lire_avant(octets, bornes, echeance)
}

/// `lire`, avec son échéance.
pub fn lire_avant(octets: &[u8], bornes: &Bornes, echeance: std::time::Instant) -> Vec<(String, Vec<u8>)> {
    let Ok(entrees) = forme(octets, bornes, &Regles::ORDINAIRES) else {
        return Vec::new();
    };
    let mut fichiers = Vec::with_capacity(entrees.len());
    for (n, e) in entrees.iter().enumerate() {
        // Entre deux entrées aussi : mille petites entrées d'une tranche chacune ne regardent jamais l'échéance dans
        // le décodeur.
        if n > 0 && std::time::Instant::now() >= echeance {
            return Vec::new();
        }
        if e.hors_bornes {
            continue;
        }
        // Une entrée qui ne se lit pas à sa taille annoncée rend l'archive illisible, tout de suite : la sauter et
        // continuer laissait une archive faite d'entrées illisibles mais coûteuses aller jusqu'à l'échéance.
        match contenu(octets, e, echeance) {
            Ok(c) => fichiers.push((String::from_utf8_lossy(e.nom).into_owned(), c)),
            Err(_) => return Vec::new(),
        }
    }
    fichiers
}

/// Pourquoi le contenu d'une entrée n'est pas rendu.
enum Echec {
    Illisible,
    Delai,
}

/// Le contenu d'une entrée dont la forme a été contrôlée, à sa taille annoncée exactement (un octet de marge à la
/// décompression : un contenu plus long se voit à sa longueur).
fn contenu(octets: &[u8], e: &Entree, echeance: std::time::Instant) -> Result<Vec<u8>, Echec> {
    use super::deflate::Fin;
    let donnees = octets.get(e.donnees.clone()).ok_or(Echec::Illisible)?;
    if e.methode == 0 {
        return (donnees.len() == e.taille)
            .then(|| donnees.to_vec())
            .ok_or(Echec::Illisible);
    }
    let lu = super::deflate::inflater_avant(donnees, e.taille.saturating_add(1), Some(echeance));
    match lu.fin {
        Fin::Complet if lu.contenu.len() == e.taille => Ok(lu.contenu),
        Fin::Delai => Err(Echec::Delai),
        _ => Err(Echec::Illisible),
    }
}

/// Pourquoi une archive n'est pas intacte (`controler`) ; le numéro est celui de l'entrée dans le répertoire central.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defaut {
    /// Pas de fin de répertoire central : pas un zip, ou coupé.
    PasUnZip,
    /// Zip64, ou une archive sur plusieurs disques : ces champs ne disent alors plus rien, tldr-pages n'en fait pas.
    NonPrise,
    /// Trop d'entrées, ou une entrée (ou leur somme) annoncée plus grande que les bornes : refusée sans décompresser.
    Demesuree,
    /// Une entrée illisible : en-tête coupé, nom différent dans l'en-tête local, contenu de la mauvaise taille.
    Illisible(usize),
    /// Chiffrée, ou ni stockée ni compressée par deflate.
    Methode(usize),
    /// Lue, mais son CRC-32 n'est pas celui annoncé.
    Crc(usize),
    /// Pas lue entière dans le temps donné : des blocs deflate vides en nombre, qui ne produisent rien.
    Delai,
}

// Les deux langues dans une seule chaîne : le lecteur ne dépend pas de l'interface (il est aussi compilé seul par
// le banc de fuzzing), et une erreur de lecteur se journalise plus qu'elle ne s'affiche.
impl std::fmt::Display for Defaut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PasUnZip => f.write_str("pas une archive zip, ou coupée / not a zip archive, or truncated"),
            Self::NonPrise => f.write_str("zip64 ou multi-disques, non pris / zip64 or multi-disk, unsupported"),
            Self::Demesuree => f.write_str("archive au-delà des bornes / archive beyond the limits"),
            Self::Illisible(n) => write!(f, "entrée {n} illisible / entry {n} unreadable"),
            Self::Methode(n) => write!(
                f,
                "entrée {n} chiffrée ou méthode inconnue / entry {n} encrypted or unknown method"
            ),
            Self::Crc(n) => write!(f, "entrée {n} : CRC-32 faux / entry {n}: wrong CRC-32"),
            Self::Delai => f.write_str("délai de lecture dépassé / read deadline exceeded"),
        }
    }
}

impl std::error::Error for Defaut {}

/// Une entrée relue par `forme` (pour `lire` et `controler`), avant d'être décompressée.
struct Entree<'a> {
    nom: &'a [u8],
    methode: u16,
    crc: u32,
    taille: usize,
    local: usize,
    donnees: std::ops::Range<usize>,
    /// Plus grande que les bornes (`lire` seulement, qui la saute).
    hors_bornes: bool,
}

/// Le contrôle entier d'une archive, comme `zipfile.testzip()` de Python : chaque entrée du répertoire central relue
/// à son en-tête local (même nom), décompressée, à sa taille et à son CRC-32 annoncés. Une seule qui ne va pas, et
/// l'archive entière est refusée (`lire`, lui, la saute). Au plus `entrees` entrées, `fichier` octets annoncés par
/// entrée et `total` en tout, jugés avant de décompresser. Rend les noms des entrées, dans l'ordre.
///
/// Deux passes : la forme d'abord, puis le contenu. Le répertoire central doit finir juste où commence sa fin (pas
/// d'entrée cachée au-delà du nombre annoncé), et les entrées ne se chevauchent pas, comme le veut zipfile : chaque
/// octet compressé n'est donc décompressé qu'une fois, et une archive où mille entrées désignent les mêmes 36 Mo ne
/// coûte pas mille décompressions.
pub fn controler(octets: &[u8], bornes: &Bornes) -> Result<Vec<String>, Defaut> {
    let echeance = std::time::Instant::now()
        .checked_add(DELAI_CONTROLE)
        .ok_or(Defaut::Delai)?;
    let entrees = forme(octets, bornes, &Regles::STRICTES)?;
    // Seconde passe : le contenu, à sa taille et à son CRC.
    let mut noms = Vec::with_capacity(entrees.len());
    for (n, e) in entrees.iter().enumerate() {
        if n > 0 && std::time::Instant::now() >= echeance {
            return Err(Defaut::Delai);
        }
        let contenu = contenu(octets, e, echeance).map_err(|x| match x {
            Echec::Delai => Defaut::Delai,
            Echec::Illisible => Defaut::Illisible(n),
        })?;
        if super::crc32::crc32(&contenu) != e.crc {
            return Err(Defaut::Crc(n));
        }
        noms.push(String::from_utf8_lossy(e.nom).into_owned());
    }
    Ok(noms)
}

/// Ce que `forme` accepte d'une archive.
struct Regles {
    /// `controler` : une entrée hors des bornes refuse l'archive entière (sinon elle est sautée).
    stricte: bool,
    /// `fiches_avant` : une fin de répertoire zip64, tenue pour exacte (`fin_zip64`).
    zip64: bool,
    /// `fiches_avant` : une entrée plus grande que ce multiple de ses octets compressés est hors des bornes.
    rapport: Option<usize>,
    /// `fiches_avant` : regardée à chaque entrée du répertoire central, la boucle que l'archive commande.
    echeance: Option<std::time::Instant>,
}

impl Regles {
    const ORDINAIRES: Self = Self {
        stricte: false,
        zip64: false,
        rapport: None,
        echeance: None,
    };
    const STRICTES: Self = Self {
        stricte: true,
        ..Self::ORDINAIRES
    };
}

/// La fin du répertoire central : (début du répertoire, nombre d'entrées, taille du répertoire, position où il doit
/// finir). Plusieurs disques, ou un champ « voir zip64 » (tout à 1) sans `zip64` : `NonPrise`.
fn fin_centrale(octets: &[u8], zip64: bool) -> Result<(usize, usize, usize, usize), Defaut> {
    let fin = (0..octets.len().saturating_sub(21))
        .rev()
        .take(65_557)
        .find(|&i| u32_a(octets, i) == Some(0x0605_4b50))
        .ok_or(Defaut::PasUnZip)?;
    let queue = octets.get(fin..).ok_or(Defaut::PasUnZip)?;
    let champ16 = |d: usize| u16_a(queue, d).ok_or(Defaut::PasUnZip);
    let (disque, disque_central, ici, nombre) = (champ16(4)?, champ16(6)?, champ16(8)?, champ16(10)?);
    let (taille_centrale, debut) = (
        u32_a(queue, 12).ok_or(Defaut::PasUnZip)?,
        u32_a(queue, 16).ok_or(Defaut::PasUnZip)?,
    );
    if disque != 0 || disque_central != 0 || ici != nombre {
        return Err(Defaut::NonPrise);
    }
    if nombre == 0xFFFF || taille_centrale == 0xFFFF_FFFF || debut == 0xFFFF_FFFF {
        return if zip64 {
            fin_zip64(octets, fin, (nombre, taille_centrale, debut))
        } else {
            Err(Defaut::NonPrise)
        };
    }
    let (Ok(debut), Ok(taille_centrale)) = (usize::try_from(debut), usize::try_from(taille_centrale)) else {
        return Err(Defaut::Illisible(0));
    };
    Ok((debut, usize::from(nombre), taille_centrale, fin))
}

/// La fin de répertoire zip64 (APPNOTE 4.3.14 et 4.3.15), exacte ou refusée (`NonPrise`) : son localisateur juste
/// avant la fin ordinaire (un seul disque), elle-même de 56 octets sans champ libre juste avant le localisateur, et
/// chaque champ de la fin ordinaire égal au sien, ou à « voir zip64 ». Rend ce que rend `fin_centrale`, le
/// répertoire devant alors finir où commence la fin zip64.
fn fin_zip64(octets: &[u8], fin: usize, ordinaire: (u16, u32, u32)) -> Result<(usize, usize, usize, usize), Defaut> {
    let localisateur = fin.checked_sub(20).ok_or(Defaut::NonPrise)?;
    let l = octets.get(localisateur..fin).ok_or(Defaut::NonPrise)?;
    if u32_a(l, 0) != Some(0x0706_4b50) || u32_a(l, 4) != Some(0) || u32_a(l, 16) != Some(1) {
        return Err(Defaut::NonPrise);
    }
    let position = u64_a(l, 8)
        .and_then(|p| usize::try_from(p).ok())
        .ok_or(Defaut::NonPrise)?;
    if position.checked_add(56) != Some(localisateur) {
        return Err(Defaut::NonPrise);
    }
    let r = octets.get(position..localisateur).ok_or(Defaut::NonPrise)?;
    if u32_a(r, 0) != Some(0x0606_4b50) || u64_a(r, 4) != Some(44) || u32_a(r, 16) != Some(0) || u32_a(r, 20) != Some(0)
    {
        return Err(Defaut::NonPrise);
    }
    let (Some(ici), Some(nombre), Some(taille), Some(debut)) = (u64_a(r, 24), u64_a(r, 32), u64_a(r, 40), u64_a(r, 48))
    else {
        return Err(Defaut::NonPrise);
    };
    let (n16, taille32, debut32) = ordinaire;
    let egal16 = n16 == 0xFFFF || u64::from(n16) == nombre;
    let egal32 = |court: u32, long: u64| court == 0xFFFF_FFFF || u64::from(court) == long;
    if ici != nombre || !egal16 || !egal32(taille32, taille) || !egal32(debut32, debut) {
        return Err(Defaut::NonPrise);
    }
    let (Ok(debut), Ok(nombre), Ok(taille)) =
        (usize::try_from(debut), usize::try_from(nombre), usize::try_from(taille))
    else {
        return Err(Defaut::Demesuree);
    };
    Ok((debut, nombre, taille, position))
}

/// La première passe, commune à `lire`, `controler` et `fiches_avant` : la forme de chaque entrée, sans rien
/// décompresser, selon `regles`.
fn forme<'a>(octets: &'a [u8], bornes: &Bornes, regles: &Regles) -> Result<Vec<Entree<'a>>, Defaut> {
    let (debut, nombre, taille_centrale, fin) = fin_centrale(octets, regles.zip64)?;
    if nombre > bornes.entrees {
        return Err(Defaut::Demesuree);
    }
    // Un répertoire qui ne finit pas là où commence sa fin : des octets devant l'archive, ou des entrées cachées.
    if debut.checked_add(taille_centrale) != Some(fin) {
        return Err(Defaut::Illisible(0));
    }
    // Première passe : la forme de chaque entrée, sans rien décompresser.
    // Une entrée centrale tient en 46 octets au moins : un compte annoncé plus grand ne réserve pas pour rien.
    let mut entrees = Vec::with_capacity(nombre.min(taille_centrale / 46));
    let mut total: usize = 0;
    let mut i = debut;
    for n in 0..nombre {
        if regles.echeance.is_some_and(|e| std::time::Instant::now() >= e) {
            return Err(Defaut::Delai);
        }
        let e = octets.get(i..).unwrap_or_default();
        if u32_a(e, 0) != Some(0x0201_4b50) {
            return Err(Defaut::Illisible(n));
        }
        let (Some(drapeaux), Some(crc), Some((methode, compresse, taille, longueur_nom, autres, local))) =
            (u16_a(e, 8), u32_a(e, 16), entree_centrale(e))
        else {
            return Err(Defaut::Illisible(n));
        };
        let nom = e
            .get(46..)
            .and_then(|r| r.get(..longueur_nom))
            .ok_or(Defaut::Illisible(n))?;
        i = somme(&[i, 46, longueur_nom, autres]).ok_or(Defaut::Illisible(n))?;
        // Bit 0 : chiffrée ; bit 6 : chiffrement « fort ». Ni l'un ni l'autre ne se relit sans mot de passe.
        if drapeaux & 0x41 != 0 || !matches!(methode, 0 | 8) {
            return Err(Defaut::Methode(n));
        }
        // Une taille, une position ou des octets compressés « voir zip64 » : le champ zip64 de l'entrée n'est pas lu.
        if regles.zip64 && [compresse, taille, local].contains(&0xFFFF_FFFF) {
            return Err(Defaut::NonPrise);
        }
        // Hors des bornes : refusée par `controler` ; `lire` la saute sans la décompresser, et elle ne compte pas
        // dans le total de ce qui est rendu. Une bombe (bien plus grande que ses octets compressés) aussi, avec
        // `rapport` : son contenu n'est jamais produit.
        let total_avec = total.checked_add(taille).filter(|&t| t <= bornes.total);
        let bombe = regles.rapport.is_some_and(|r| taille > r.saturating_mul(compresse));
        let hors_bornes = taille > bornes.fichier || total_avec.is_none() || bombe;
        if hors_bornes && regles.stricte {
            return Err(Defaut::Demesuree);
        }
        if let (false, Some(t)) = (hors_bornes, total_avec) {
            total = t;
        }
        if !hors_bornes && methode == 8 && compresse > super::deflate::compresse_plausible(taille) {
            return Err(Defaut::Demesuree);
        }
        // Le nom de l'en-tête local doit être celui du répertoire central, comme le veut zipfile.
        let en_tete = octets.get(local..).unwrap_or_default();
        let longueur_locale = u16_a(en_tete, 26).map(usize::from);
        if longueur_locale != Some(longueur_nom) || en_tete.get(30..).and_then(|r| r.get(..longueur_nom)) != Some(nom) {
            return Err(Defaut::Illisible(n));
        }
        let donnees = donnees_locales(octets, local, compresse).ok_or(Defaut::Illisible(n))?;
        entrees.push(Entree {
            nom,
            methode,
            crc,
            taille,
            local,
            donnees,
            hors_bornes,
        });
    }
    if i != fin {
        return Err(Defaut::Illisible(nombre));
    }
    // Pas de chevauchement : rangées par position, chaque entrée (en-tête local et données) finit avant la suivante,
    // et la dernière avant le répertoire central.
    let mut ordre: Vec<(usize, &Entree)> = entrees.iter().enumerate().collect();
    ordre.sort_by_key(|(_, e)| e.local);
    let mut suite = ordre.iter().peekable();
    while let Some(&(k, e)) = suite.next() {
        let suivante = suite.peek().map_or(debut, |(_, s)| s.local);
        if e.donnees.end > suivante {
            return Err(Defaut::Illisible(k));
        }
    }
    Ok(entrees)
}

/// Ce que `fiches_avant` a fait des entrées d'une archive.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Parcourues {
    /// Lues entières, à leur CRC, et données au rappel.
    pub lues: usize,
    /// Sautées sans être décompressées : plus grandes que `fichier`, au-delà de `total`, ou plus grandes que
    /// `rapport` fois leurs octets compressés.
    pub hors_bornes: usize,
    /// Sautées parce que leur nom n'est pas celui d'un fichier à plat (`nom_a_plat`).
    pub ecartees: usize,
}

/// Ce que `fiches_avant` donne de chaque fiche : son nom, son contenu, et sa taille compressée.
pub(crate) type Rappel<'a> = dyn FnMut(&[u8], &[u8], usize) + 'a;

/// Les fiches d'un export (OSV : une fiche JSON par entrée), une à une : chaque entrée lue entière, à sa taille et à
/// son CRC-32, est donnée à `rappel` (nom, contenu, taille compressée) puis oubliée ; seule l'archive reste en mémoire, jamais tout son
/// contenu décompressé. La forme est celle que `controler` exige (sans entrée cachée ni chevauchement), la fin zip64
/// lue si elle est exacte. Au plus `bornes.entrees` entrées ; une entrée de plus de `bornes.fichier` octets, au-delà
/// de `bornes.total` en tout, ou plus grande que `rapport` fois ses octets compressés est sautée et comptée. Un nom
/// d'entrée n'est jamais un chemin : rien n'est écrit, et un nom qui ne désigne pas un fichier à plat est écarté et
/// compté. `echeance` est regardée à chaque entrée, de la forme comme du contenu ; dépassée, l'archive est refusée
/// (`Delai`), même si le rappel a déjà reçu des fiches.
pub fn fiches_avant(
    octets: &[u8],
    bornes: &Bornes,
    rapport: usize,
    echeance: std::time::Instant,
    rappel: &mut Rappel<'_>,
) -> Result<Parcourues, Defaut> {
    let regles = Regles {
        stricte: false,
        zip64: true,
        rapport: Some(rapport),
        echeance: Some(echeance),
    };
    let entrees = forme(octets, bornes, &regles)?;
    let mut p = Parcourues::default();
    for (n, e) in entrees.iter().enumerate() {
        if std::time::Instant::now() >= echeance {
            return Err(Defaut::Delai);
        }
        if e.hors_bornes {
            p.hors_bornes = p.hors_bornes.saturating_add(1);
            continue;
        }
        if !nom_a_plat(e.nom) {
            p.ecartees = p.ecartees.saturating_add(1);
            continue;
        }
        let c = contenu(octets, e, echeance).map_err(|x| match x {
            Echec::Delai => Defaut::Delai,
            Echec::Illisible => Defaut::Illisible(n),
        })?;
        if super::crc32::crc32(&c) != e.crc {
            return Err(Defaut::Crc(n));
        }
        rappel(e.nom, &c, e.donnees.len());
        p.lues = p.lues.saturating_add(1);
    }
    Ok(p)
}

/// Un nom d'entrée qui désigne un fichier à plat : ni vide, ni `.` ou `..`, sans séparateur (`/`, `\`), ni deux
/// points (lecteur Windows), ni caractère de contrôle. Comme OSV nomme ses fiches (`RUSTSEC-2020-0001.json`).
fn nom_a_plat(nom: &[u8]) -> bool {
    !nom.is_empty()
        && nom != b"."
        && nom != b".."
        && !nom
            .iter()
            .any(|&o| matches!(o, b'/' | b'\\' | b':') || o < 0x20 || o == 0x7f)
}

fn u16_a(octets: &[u8], i: usize) -> Option<u16> {
    octets.get(i..)?.first_chunk::<2>().map(|b| u16::from_le_bytes(*b))
}

fn u32_a(octets: &[u8], i: usize) -> Option<u32> {
    octets.get(i..)?.first_chunk::<4>().map(|b| u32::from_le_bytes(*b))
}

/// La somme de positions et de longueurs lues dans l'archive, `None` si elle déborde.
fn somme(termes: &[usize]) -> Option<usize> {
    termes.iter().try_fold(0usize, |s, &t| s.checked_add(t))
}

/// Une entrée du répertoire central, `e` commençant à sa signature : (méthode, taille compressée, taille, longueur
/// du nom, longueur des champs qui suivent le nom, position de l'en-tête local).
fn entree_centrale(e: &[u8]) -> Option<(u16, usize, usize, usize, usize, usize)> {
    Some((
        u16_a(e, 10)?,
        usize::try_from(u32_a(e, 20)?).ok()?,
        usize::try_from(u32_a(e, 24)?).ok()?,
        usize::from(u16_a(e, 28)?),
        usize::from(u16_a(e, 30)?).checked_add(usize::from(u16_a(e, 32)?))?,
        usize::try_from(u32_a(e, 42)?).ok()?,
    ))
}

/// Les données d'un fichier, après son en-tête local.
fn donnees_locales(octets: &[u8], local: usize, compresse: usize) -> Option<std::ops::Range<usize>> {
    let l = octets.get(local..)?;
    (u32_a(l, 0)? == 0x0403_4b50).then_some(())?;
    let depart = somme(&[local, 30, usize::from(u16_a(l, 26)?), usize::from(u16_a(l, 28)?)])?;
    let fin = depart.checked_add(compresse)?;
    (fin <= octets.len()).then_some(depart..fin)
}

// --- Parcours entrée par entrée, pour l'analyse des fichiers (`analyse/`) ---
//
// `lire` saute ce qu'il ne lit pas et `controler` refuse tout pour une seule entrée : deux lectures faites pour une
// archive qu'on attend intacte (tldr-pages). Un fichier à analyser peut être fabriqué pour tromper un lecteur : il
// faut voir chaque entrée, même celles qu'un extracteur lirait et que le répertoire central tait, et dire pour
// chacune pourquoi elle n'est pas lue. D'où `parcourir` (la forme, sans rien décompresser) puis `extraire` (une
// entrée, bornée). Format : APPNOTE.TXT de PKWARE (4.3.7 en-tête local, 4.3.12 répertoire central, 4.3.14 à 4.3.16
// fins de répertoire, zip64 compris, 4.5.3 champ zip64, 4.6.9 nom Unicode d'Info-ZIP).

/// D'où vient une entrée vue par `parcourir`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Du répertoire central, dans le nombre annoncé par sa fin.
    Centrale,
    /// Du répertoire central, au-delà du nombre annoncé : un lecteur qui se fie au nombre ne la voit pas.
    AuDelaDuNombre,
    /// Un en-tête local que le répertoire central ne désigne pas (ou pas de répertoire central du tout) : un
    /// extracteur qui lit les en-têtes à la suite (lecture en flux) la voit, un autre non.
    LocaleSeule,
}

/// Une entrée vue, avant décompression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vue {
    /// Le nom tel qu'écrit (UTF-8 si `utf8`, sinon une page de code que le format ne dit pas).
    pub nom: Vec<u8>,
    /// Le nom de l'en-tête local, s'il se lit (pour une entrée centrale).
    pub nom_local: Option<Vec<u8>>,
    /// Le nom du champ Unicode d'Info-ZIP (0x7075), que certains extracteurs préfèrent au nom écrit.
    pub nom_unicode: Option<Vec<u8>>,
    pub utf8: bool,
    pub drapeaux: u16,
    pub methode: u16,
    pub crc: u32,
    pub compresse: u64,
    pub taille: u64,
    /// Position de l'en-tête local dans `octets` (décalage des octets placés devant l'archive compris).
    pub local: usize,
    /// Les octets compressés, s'ils sont dans le fichier. Pour une entrée locale seule dont la taille n'est écrite
    /// qu'après les données (bit 3), jusqu'à la fin du fichier : `taille_inconnue`.
    pub donnees: Option<std::ops::Range<usize>>,
    pub taille_inconnue: bool,
    pub provenance: Provenance,
    /// L'en-tête local ne dit pas la même chose que le répertoire central (méthode, chiffrement ou tailles) : un
    /// extracteur qui lit en flux suit l'en-tête local. Cette lecture-là est ajoutée à part (`LocaleSeule`).
    pub local_different: bool,
}

/// Ce que `parcourir` a vu de l'archive.
#[allow(clippy::struct_excessive_bools)] // des constats, chacun pour lui-même
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Parcours {
    pub entrees: Vec<Vue>,
    /// La fin du répertoire central a été trouvée (sinon : coupée, ou pas une archive complète).
    pub fin_trouvee: bool,
    /// Le nombre d'entrées annoncé par la fin du répertoire central.
    pub annoncees: u64,
    /// Octets placés devant l'archive (programme auto-extractible, autre fichier collé devant).
    pub decalage: usize,
    pub zip64: bool,
    /// Archive sur plusieurs disques : les positions ne désignent pas ce fichier seul.
    pub multidisque: bool,
    /// Plus d'entrées que la borne : le reste n'est pas vu.
    pub limitees: bool,
    /// Le répertoire central annoncé ne se lit pas où il devrait (position hors du fichier, signature absente).
    pub central_illisible: bool,
    /// Où commence l'archive dans `octets` (le premier en-tête local trouvé ; 0 s'il n'y en a aucun).
    pub debut: usize,
}

fn u64_a(octets: &[u8], i: usize) -> Option<u64> {
    octets.get(i..i.checked_add(8)?).map(|b| {
        let mut m = [0u8; 8];
        m.copy_from_slice(b);
        u64::from_le_bytes(m)
    })
}

/// Le champ libre `id` d'une suite de champs (identifiant, longueur, données), s'il y est en entier.
fn champ_libre(champs: &[u8], id: u16) -> Option<&[u8]> {
    let mut reste = champs;
    while let Some(([c0, c1, n0, n1], suite)) = reste.split_first_chunk::<4>() {
        let (code, n) = (
            u16::from_le_bytes([*c0, *c1]),
            usize::from(u16::from_le_bytes([*n0, *n1])),
        );
        let donnees = suite.get(..n)?;
        if code == id {
            return Some(donnees);
        }
        reste = suite.get(n..)?;
    }
    None
}

/// Les entrées de l'archive `octets`, sans rien décompresser : le répertoire central entier (même au-delà du nombre
/// annoncé), puis chaque en-tête local qu'il ne désigne pas. Au plus `entrees_max` entrées.
pub fn parcourir(octets: &[u8], entrees_max: usize) -> Parcours {
    let mut p = Parcours::default();
    let fin = (0..octets.len().saturating_sub(21))
        .rev()
        .take(65_557)
        .find(|&i| u32_a(octets, i) == Some(0x0605_4b50));
    if let Some(fin) = fin {
        p.fin_trouvee = true;
        central(octets, fin, entrees_max, &mut p);
    }
    locales_seules(octets, entrees_max, &mut p);
    // Seuls les en-têtes locaux réellement trouvés comptent : une entrée centrale leurre qui désigne la position 0
    // effaçait sinon les octets placés devant l'archive.
    p.debut = p
        .entrees
        .iter()
        .filter(|e| e.nom_local.is_some())
        .map(|e| e.local)
        .min()
        .unwrap_or(0);
    p
}

/// Le répertoire central que désigne la fin trouvée en `fin` (APPNOTE 4.3.16, et 4.3.14-4.3.15 pour zip64).
fn central(octets: &[u8], fin: usize, entrees_max: usize, p: &mut Parcours) {
    let queue = octets.get(fin..).unwrap_or_default();
    let champ16 = |d: usize| u16_a(queue, d).unwrap_or(0);
    let (disque, disque_central) = (champ16(4), champ16(6));
    let mut annoncees = u64::from(champ16(10));
    let mut taille_centrale = u64::from(u32_a(queue, 12).unwrap_or(0));
    let mut debut = u64::from(u32_a(queue, 16).unwrap_or(0));
    // La fin du répertoire central est là où celui-ci finit : sans zip64, juste devant elle.
    let mut fin_du_central = fin;
    // Zip64 : le localisateur (20 octets) juste devant la fin, qui désigne la fin zip64 (4.3.14, 4.3.15).
    if let Some(localisateur) = fin.checked_sub(20)
        && u32_a(octets, localisateur) == Some(0x0706_4b50)
    {
        p.zip64 = true;
        if let Some(position) = octets
            .get(localisateur..)
            .and_then(|l| u64_a(l, 8))
            .and_then(|v| usize::try_from(v).ok())
            && let Some(z) = octets.get(position..)
            && u32_a(z, 0) == Some(0x0606_4b50)
        {
            annoncees = u64_a(z, 32).unwrap_or(annoncees);
            taille_centrale = u64_a(z, 40).unwrap_or(taille_centrale);
            debut = u64_a(z, 48).unwrap_or(debut);
            fin_du_central = position;
        }
    }
    p.annoncees = annoncees;
    p.multidisque = disque != 0 || disque_central != 0;
    // Des octets devant l'archive décalent toutes les positions écrites (un programme auto-extractible dont les
    // positions n'ont pas été corrigées) : le décalage est ce qui sépare le répertoire de sa position écrite.
    let attendu = u64::try_from(fin_du_central)
        .ok()
        .and_then(|f| f.checked_sub(taille_centrale));
    let decalage = attendu.and_then(|a| a.checked_sub(debut)).unwrap_or(0);
    let decalage = usize::try_from(decalage).unwrap_or(0);
    p.decalage = decalage;
    let Some(mut i) = usize::try_from(debut).ok().and_then(|d| d.checked_add(decalage)) else {
        p.central_illisible = true;
        return;
    };
    if u32_a(octets, i) != Some(0x0201_4b50) && annoncees > 0 {
        p.central_illisible = true;
    }
    let mut n = 0u64;
    while i < fin_du_central && u32_a(octets, i) == Some(0x0201_4b50) {
        if p.entrees.len() >= entrees_max {
            p.limitees = true;
            return;
        }
        // Même le dernier commentaire doit tenir avant la fin du répertoire (ordinaire ou zip64).
        let Some((vue, suivante)) =
            entree_vue(octets, i, decalage, n < annoncees).filter(|(_, suivante)| *suivante <= fin_du_central)
        else {
            p.central_illisible = true;
            return;
        };
        let autre_lecture = vue.local_different.then(|| entree_locale(octets, vue.local)).flatten();
        p.entrees.push(vue);
        if let Some(locale) = autre_lecture {
            // La position est déjà connue, donc locales_seules ne retrouvera pas cette seconde vue.
            if p.entrees.len() >= entrees_max {
                p.limitees = true;
                return;
            }
            p.entrees.push(locale);
        }
        i = suivante;
        // Un compteur d'entrées, borné par `entrees_max` : saturer ne peut pas arriver.
        n = n.saturating_add(1);
    }
    if n < annoncees {
        p.central_illisible = true;
    }
}

/// L'entrée centrale en `i` et la position de la suivante.
fn entree_vue(octets: &[u8], i: usize, decalage: usize, annoncee: bool) -> Option<(Vue, usize)> {
    let e = octets.get(i..)?;
    let drapeaux = u16_a(e, 8)?;
    let methode = u16_a(e, 10)?;
    let crc = u32_a(e, 16)?;
    let mut compresse = u64::from(u32_a(e, 20)?);
    let mut taille = u64::from(u32_a(e, 24)?);
    let longueur_nom = usize::from(u16_a(e, 28)?);
    let longueur_champs = usize::from(u16_a(e, 30)?);
    let longueur_commentaire = usize::from(u16_a(e, 32)?);
    let mut local = u64::from(u32_a(e, 42)?);
    let (nom, apres_nom) = e.get(46..)?.split_at_checked(longueur_nom)?;
    let nom = nom.to_vec();
    let champs = apres_nom.get(..longueur_champs)?;
    let suivante = somme(&[i, 46, longueur_nom, longueur_champs, longueur_commentaire])?;
    // Champ zip64 (4.5.3) : seulement les valeurs qui valent 0xFFFFFFFF, dans cet ordre, chacune sur 8 octets.
    if let Some(z) = champ_libre(champs, 0x0001) {
        let mut huitaines = z.as_chunks::<8>().0.iter();
        for valeur in [&mut taille, &mut compresse, &mut local] {
            if *valeur == 0xFFFF_FFFF
                && let Some(&v) = huitaines.next()
            {
                *valeur = u64::from_le_bytes(v);
            }
        }
    }
    let nom_unicode = champ_libre(champs, 0x7075)
        .filter(|u| u.first() == Some(&1))
        .and_then(|u| u.get(5..))
        .map(<[u8]>::to_vec);
    // Une position hors du fichier (zip64 démesuré) : ramenée à sa fin, où aucun en-tête ne se lit.
    let local = usize::try_from(local)
        .ok()
        .and_then(|l| l.checked_add(decalage))
        .map_or(octets.len(), |l| l.min(octets.len()));
    let (nom_local, donnees) = match donnees_entree(octets, local, compresse) {
        Some((n, d)) => (Some(n), Some(d)),
        None => (None, None),
    };
    // Ce que dit l'en-tête local (sauf avec le bit 3 : ses tailles sont alors écrites après les données).
    let local_different = nom_local.is_some() && {
        let l = octets.get(local..).unwrap_or_default();
        let drapeaux_locaux = u16_a(l, 6).unwrap_or(drapeaux);
        let methode_locale = u16_a(l, 8).unwrap_or(methode);
        let compresse_local = u32_a(l, 18).map_or(compresse, u64::from);
        methode_locale != methode
            || (drapeaux_locaux ^ drapeaux) & 0x41 != 0
            || (drapeaux_locaux & 0x0008 == 0 && compresse_local != 0xFFFF_FFFF && compresse_local != compresse)
    };
    Some((
        Vue {
            nom,
            nom_local,
            nom_unicode,
            utf8: drapeaux & 0x0800 != 0,
            drapeaux,
            methode,
            crc,
            compresse,
            taille,
            local,
            donnees,
            taille_inconnue: false,
            local_different,
            provenance: if annoncee {
                Provenance::Centrale
            } else {
                Provenance::AuDelaDuNombre
            },
        },
        suivante,
    ))
}

/// Le nom de l'en-tête local en `local` et la place des `compresse` octets qui le suivent, s'ils sont dans le
/// fichier.
fn donnees_entree(octets: &[u8], local: usize, compresse: u64) -> Option<(Vec<u8>, std::ops::Range<usize>)> {
    let l = octets.get(local..)?;
    (u32_a(l, 0)? == 0x0403_4b50).then_some(())?;
    let longueur_nom = usize::from(u16_a(l, 26)?);
    let depart = somme(&[local, 30, longueur_nom, usize::from(u16_a(l, 28)?)])?;
    let nom = l.get(30..)?.get(..longueur_nom)?.to_vec();
    let fin = depart.checked_add(usize::try_from(compresse).ok()?)?;
    (fin <= octets.len()).then_some((nom, depart..fin))
}

/// Les en-têtes locaux que le répertoire central ne désigne pas, ni ne contient dans les données d'une entrée qu'il
/// désigne (une archive stockée dans une autre a les siens : ils sont à elle).
fn locales_seules(octets: &[u8], entrees_max: usize, p: &mut Parcours) {
    // Les places connues, rangées et fusionnées : chaque signature trouvée s'y cherche par dichotomie, et un fichier
    // fait de signatures collées ne coûte pas une comparaison par entrée connue.
    let mut places: Vec<(usize, usize)> = p
        .entrees
        .iter()
        .map(|e| {
            let d = e.donnees.clone().unwrap_or(e.local..e.local);
            (e.local.min(d.start), d.end.max(e.local.saturating_add(1)))
        })
        .collect();
    places.sort_unstable();
    let mut fusion: Vec<(usize, usize)> = Vec::with_capacity(places.len());
    for (debut, fin) in places {
        match fusion.last_mut() {
            Some(der) if debut <= der.1 => der.1 = der.1.max(fin),
            _ => fusion.push((debut, fin)),
        }
    }
    let connue = |position: usize| {
        let k = fusion.partition_point(|&(debut, _)| debut <= position);
        k.checked_sub(1)
            .and_then(|k| fusion.get(k))
            .is_some_and(|&(_, fin)| position < fin)
    };
    let mut i = 0usize;
    while let Some(trouve) = octets
        .get(i..)
        .and_then(|reste| reste.windows(4).position(|f| f == b"PK\x03\x04"))
    {
        // `windows(4)` a trouvé la signature dans `octets[i..]` : position + 4 <= octets.len(), rien ne déborde.
        let Some((position, apres)) = i.checked_add(trouve).and_then(|p| Some((p, p.checked_add(4)?))) else {
            break;
        };
        i = apres;
        if connue(position) {
            continue;
        }
        let Some(vue) = entree_locale(octets, position) else {
            continue;
        };
        if p.entrees.len() >= entrees_max {
            p.limitees = true;
            return;
        }
        // Les données d'une entrée locale de taille connue sont à elle : on reprend la recherche après.
        if let Some(d) = vue.donnees.as_ref().filter(|_| !vue.taille_inconnue) {
            i = i.max(d.end);
        }
        p.entrees.push(vue);
    }
}

/// L'entrée d'un en-tête local seul (4.3.7) : sa taille compressée y est écrite, sauf avec le bit 3, où elle ne
/// l'est qu'après les données ; les données courent alors jusqu'à la fin du fichier, et seul un flux deflate dit où
/// il finit.
fn entree_locale(octets: &[u8], local: usize) -> Option<Vue> {
    let l = octets.get(local..)?;
    let drapeaux = u16_a(l, 6)?;
    let methode = u16_a(l, 8)?;
    let crc = u32_a(l, 14)?;
    let compresse = u64::from(u32_a(l, 18)?);
    let taille = u64::from(u32_a(l, 22)?);
    let longueur_nom = usize::from(u16_a(l, 26)?);
    let longueur_champs = usize::from(u16_a(l, 28)?);
    let nom = l.get(30..)?.get(..longueur_nom)?.to_vec();
    let depart = somme(&[local, 30, longueur_nom, longueur_champs])?;
    if depart > octets.len() {
        return None;
    }
    let taille_inconnue = drapeaux & 0x0008 != 0 && compresse == 0;
    let donnees = if taille_inconnue {
        Some(depart..octets.len())
    } else {
        let fin = depart.checked_add(usize::try_from(compresse).ok()?)?;
        (fin <= octets.len()).then_some(depart..fin)
    };
    Some(Vue {
        nom_local: Some(nom.clone()),
        nom,
        nom_unicode: None,
        utf8: drapeaux & 0x0800 != 0,
        drapeaux,
        methode,
        crc,
        compresse,
        taille,
        local,
        donnees,
        taille_inconnue,
        provenance: Provenance::LocaleSeule,
        local_different: false,
    })
}

/// Pourquoi une entrée n'est pas extraite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refus {
    /// Chiffrée (bit 0 ou 6, ou méthode 99 d'AES) : rien ne se lit sans le mot de passe.
    Chiffree,
    /// Une méthode que Vanguard ne décompresse pas (bzip2, LZMA, zstd, deflate64…).
    Methode(u16),
    /// Les données ne sont pas dans le fichier, ou leur fin ne se connaît pas.
    Illisible,
}

impl std::fmt::Display for Refus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Chiffree => f.write_str("entrée chiffrée / encrypted entry"),
            Self::Methode(m) => write!(
                f,
                "méthode de compression {m} non prise / compression method {m} unsupported"
            ),
            Self::Illisible => f.write_str("données hors du fichier / data outside the file"),
        }
    }
}

impl std::error::Error for Refus {}

/// Une entrée extraite : son contenu (entier ou non : `fin`), et si son CRC-32 est celui annoncé (`None` : contenu
/// pas entier, ou CRC écrit seulement après les données).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extrait {
    pub contenu: Vec<u8>,
    pub fin: super::deflate::Fin,
    pub crc_juste: Option<bool>,
    /// Les octets compressés qui suivent la fin du flux deflate, dans la place de l'entrée (une cachette).
    pub reste: std::ops::Range<usize>,
}

/// Le contenu de l'entrée `vue` de `octets`, au plus `limite` octets : stockée ou deflate seulement, le flux deflate
/// arrêté à `echeance` (`Fin::Delai`) : une seule entrée de blocs vides ne dépasse plus le délai de l'analyse.
pub fn extraire_avant(
    octets: &[u8],
    vue: &Vue,
    limite: usize,
    echeance: Option<std::time::Instant>,
) -> Result<Extrait, Refus> {
    use super::deflate::Fin;
    if vue.drapeaux & 0x41 != 0 || vue.methode == 99 {
        return Err(Refus::Chiffree);
    }
    let donnees = vue
        .donnees
        .clone()
        .and_then(|d| octets.get(d))
        .ok_or(Refus::Illisible)?;
    let debut = vue.donnees.as_ref().map_or(0, |d| d.start);
    let (contenu, fin, reste) = match vue.methode {
        0 if vue.taille_inconnue => return Err(Refus::Illisible),
        0 => match donnees.get(..limite) {
            Some(garde) if garde.len() < donnees.len() => (garde.to_vec(), Fin::Limite, 0..0),
            _ => (donnees.to_vec(), Fin::Complet, 0..0),
        },
        8 => {
            let lu = super::deflate::inflater_avant(donnees, limite, echeance);
            // Une entrée locale de taille inconnue court jusqu'à la fin du fichier : son « reste » est la suite.
            let reste = match (debut.checked_add(lu.lus), debut.checked_add(donnees.len())) {
                (Some(a), Some(b)) if lu.fin == Fin::Complet && !vue.taille_inconnue && lu.lus < donnees.len() => a..b,
                _ => 0..0,
            };
            (lu.contenu, lu.fin, reste)
        }
        autre => return Err(Refus::Methode(autre)),
    };
    let crc_connu = !(vue.provenance == Provenance::LocaleSeule && vue.drapeaux & 0x0008 != 0);
    let crc_juste = (fin == Fin::Complet && crc_connu).then(|| super::crc32::crc32(&contenu) == vue.crc);
    Ok(Extrait {
        contenu,
        fin,
        crc_juste,
        reste,
    })
}

#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    reason = "fabriques d'essai, ouvertes aussi aux essais de Vanguard (fonction « essais ») : y planter fait échouer l'essai"
)]
#[cfg(any(test, feature = "essais"))]
pub mod essais {
    //! Des archives zip fabriquées pour les tests d'ici et de la clé (`guide::tldr::cle`) : aucun zip tiers.

    /// Chaque défaut et chaque refus se dit dans les deux langues, le numéro d'entrée dedans.
    #[test]
    fn defaut_et_refus_se_disent() {
        use super::{Defaut, Refus};
        for d in [
            Defaut::PasUnZip,
            Defaut::NonPrise,
            Defaut::Demesuree,
            Defaut::Illisible(7),
            Defaut::Methode(7),
            Defaut::Crc(7),
            Defaut::Delai,
        ] {
            let texte = d.to_string();
            assert!(texte.contains(" / "), "{texte}");
            if matches!(d, Defaut::Illisible(_) | Defaut::Methode(_) | Defaut::Crc(_)) {
                assert_eq!(texte.matches('7').count(), 2, "{texte}");
            }
            let _: &dyn std::error::Error = &d;
        }
        for r in [Refus::Chiffree, Refus::Methode(12), Refus::Illisible] {
            let texte = r.to_string();
            assert!(texte.contains(" / "), "{texte}");
            let _: &dyn std::error::Error = &r;
        }
        assert!(Refus::Methode(12).to_string().contains("12"));
    }

    /// Un zip fabriqué ici : (nom, méthode, contenu), le CRC calculé par `crc32`, les tailles justes.
    pub fn archive_controlee(entrees: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let mut zip = Vec::new();
        let mut central = Vec::new();
        for (nom, methode, contenu) in entrees {
            let donnees = if *methode == 8 {
                miniz_oxide::deflate::compress_to_vec(contenu, 6)
            } else {
                contenu.to_vec()
            };
            let local = u32::try_from(zip.len()).unwrap();
            let (crc, compresse, taille) = (
                super::super::crc32::crc32(contenu),
                u32::try_from(donnees.len()).unwrap(),
                u32::try_from(contenu.len()).unwrap(),
            );
            let longueur = u16::try_from(nom.len()).unwrap();
            zip.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            zip.extend_from_slice(&[20, 0, 0, 0]);
            zip.extend_from_slice(&methode.to_le_bytes());
            zip.extend_from_slice(&[0; 4]);
            for v in [crc, compresse, taille] {
                zip.extend_from_slice(&v.to_le_bytes());
            }
            zip.extend_from_slice(&longueur.to_le_bytes());
            zip.extend_from_slice(&[0, 0]);
            zip.extend_from_slice(nom.as_bytes());
            zip.extend_from_slice(&donnees);
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
            central.extend_from_slice(&methode.to_le_bytes());
            central.extend_from_slice(&[0; 4]);
            for v in [crc, compresse, taille] {
                central.extend_from_slice(&v.to_le_bytes());
            }
            central.extend_from_slice(&longueur.to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&local.to_le_bytes());
            central.extend_from_slice(nom.as_bytes());
        }
        let debut = u32::try_from(zip.len()).unwrap();
        let nombre = u16::try_from(entrees.len()).unwrap();
        let taille = u32::try_from(central.len()).unwrap();
        zip.extend_from_slice(&central);
        zip.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        zip.extend_from_slice(&[0; 4]);
        zip.extend_from_slice(&nombre.to_le_bytes());
        zip.extend_from_slice(&nombre.to_le_bytes());
        zip.extend_from_slice(&taille.to_le_bytes());
        zip.extend_from_slice(&debut.to_le_bytes());
        zip.extend_from_slice(&[0, 0]);
        zip
    }
}

#[cfg(test)]
mod tests {
    use super::essais::archive_controlee;
    use super::*;

    /// Une archive zip faite à la main : (nom, données telles qu'écrites, méthode, taille annoncée) par entrée.
    fn archive(entrees: &[(&str, Vec<u8>, u16, u32)]) -> Vec<u8> {
        let (mut zip, mut central) = (Vec::new(), Vec::new());
        for (nom, donnees, methode, taille) in entrees {
            let local = u32::try_from(zip.len()).unwrap();
            let compresse = u32::try_from(donnees.len()).unwrap();
            let longueur = u16::try_from(nom.len()).unwrap();
            zip.extend(0x0403_4b50u32.to_le_bytes());
            zip.extend([20, 0, 0, 0]);
            zip.extend(methode.to_le_bytes());
            zip.extend([0u8; 8]);
            zip.extend(compresse.to_le_bytes());
            zip.extend(taille.to_le_bytes());
            zip.extend(longueur.to_le_bytes());
            zip.extend([0, 0]);
            zip.extend(nom.as_bytes());
            zip.extend(donnees);
            central.extend(0x0201_4b50u32.to_le_bytes());
            central.extend([20, 0, 20, 0, 0, 0]);
            central.extend(methode.to_le_bytes());
            central.extend([0u8; 8]);
            central.extend(compresse.to_le_bytes());
            central.extend(taille.to_le_bytes());
            central.extend(longueur.to_le_bytes());
            central.extend([0u8; 12]);
            central.extend(local.to_le_bytes());
            central.extend(nom.as_bytes());
        }
        let debut = u32::try_from(zip.len()).unwrap();
        let n = u16::try_from(entrees.len()).unwrap();
        let taille_centrale = u32::try_from(central.len()).unwrap();
        zip.extend(central);
        zip.extend(0x0605_4b50u32.to_le_bytes());
        zip.extend([0, 0, 0, 0]);
        zip.extend(n.to_le_bytes());
        zip.extend(n.to_le_bytes());
        zip.extend(taille_centrale.to_le_bytes());
        zip.extend(debut.to_le_bytes());
        zip.extend([0, 0]);
        zip
    }

    #[test]
    fn parcours_limite_par_la_seconde_lecture() {
        let mut zip = archive_controlee(&[("a", 0, b"abc")]);
        // Une seule vue suffit tant que les deux en-têtes s'accordent.
        assert!(!parcourir(&zip, 1).limitees);
        zip[8] = 8; // L'en-tête local annonce une autre méthode.
        let court = parcourir(&zip, 1);
        assert_eq!(court.entrees.len(), 1);
        assert!(court.entrees[0].local_different);
        assert!(court.limitees);
        let complet = parcourir(&zip, 2);
        assert!(!complet.limitees && !complet.central_illisible);
        assert_eq!(complet.entrees.len(), 2);
        assert_eq!(complet.entrees[0], court.entrees[0]);
        assert_eq!(complet.entrees[1].provenance, Provenance::LocaleSeule);
        assert_eq!(complet.entrees[1].methode, 8);
    }

    #[test]
    fn parcours_commentaire_du_dernier_en_tete() {
        let mut zip = archive_controlee(&[("a", 0, b"abc")]);
        let fin = zip.len() - 22;
        let debut = usize::try_from(u32_a(&zip, fin + 16).unwrap()).unwrap();
        // Un octet de commentaire juste avant la fin du répertoire.
        let taille = u32_a(&zip, fin + 12).unwrap() + 1;
        zip[fin + 12..fin + 16].copy_from_slice(&taille.to_le_bytes());
        zip.insert(fin, b'x');
        for longueur in [1u16, 2] {
            zip[debut + 32..debut + 34].copy_from_slice(&longueur.to_le_bytes());
            for archive in [&zip, &en_zip64(&zip, |_, _, _| {})] {
                let p = parcourir(archive, 2);
                assert_eq!(p.central_illisible, longueur == 2, "{p:?}");
                // L'en-tête local reste lisible même quand le central déborde.
                assert_eq!(p.entrees.len(), 1);
                let source = if longueur == 1 {
                    Provenance::Centrale
                } else {
                    Provenance::LocaleSeule
                };
                assert_eq!(p.entrees[0].provenance, source);
            }
        }
    }

    /// Relecture du lot correctifs-c6 : des octets devant l'archive, ses positions corrigées, et une entrée centrale
    /// leurre qui désigne la position 0 (où il n'y a pas d'en-tête local) : le début de l'archive reste celui du
    /// premier en-tête local trouvé, et « précédée de données » ne se perd pas.
    #[test]
    fn debut_ignore_un_en_tete_local_leurre() {
        let devant = b"#!/bin/sh\nexit 0\n".to_vec();
        let d = u32::try_from(devant.len()).unwrap();
        let z = archive(&[("scan.js", b"y".to_vec(), 0, 1)]);
        let fin = z.len() - 22;
        let central = usize::try_from(u32::from_le_bytes(z[fin + 16..fin + 20].try_into().unwrap())).unwrap();
        let mut vrai = z[central..fin].to_vec();
        vrai[42..46].copy_from_slice(&d.to_le_bytes());
        let mut leurre = z[central..fin].to_vec();
        leurre[46..53].copy_from_slice(b"leurre!");
        let mut o = devant;
        o.extend_from_slice(&z[..central]);
        let position = u32::try_from(o.len()).unwrap();
        o.extend_from_slice(&vrai);
        o.extend_from_slice(&leurre);
        let mut queue = z[fin..].to_vec();
        queue[8..12].copy_from_slice(&[2, 0, 2, 0]);
        queue[12..16].copy_from_slice(&u32::try_from(vrai.len() + leurre.len()).unwrap().to_le_bytes());
        queue[16..20].copy_from_slice(&position.to_le_bytes());
        o.extend_from_slice(&queue);
        let p = parcourir(&o, 10);
        assert_eq!(p.decalage, 0, "{p:?}");
        assert_eq!(
            p.entrees
                .iter()
                .map(|e| (e.local, e.nom_local.is_some()))
                .collect::<Vec<_>>(),
            [(usize::try_from(d).unwrap(), true), (0, false)],
            "{p:?}"
        );
        assert_eq!(p.debut, usize::try_from(d).unwrap(), "{p:?}");
    }

    #[test]
    fn stockees_et_compressees() {
        let texte = b"# exemple\n\n> Une page inventee.\n".repeat(20);
        let deflate = miniz_oxide::deflate::compress_to_vec(&texte, 6);
        let taille = u32::try_from(texte.len()).unwrap();
        let zip = archive(&[
            ("pages/common/a.md", b"stockee".to_vec(), 0, 7),
            ("pages/common/b.md", deflate, 8, taille),
            ("pages/common/c.md", b"xx".to_vec(), 0, 3),
        ]);
        let bornes = Bornes {
            entrees: 10,
            fichier: 1 << 16,
            total: 1 << 16,
        };
        // La taille fausse de c.md rend l'archive entière illisible ; sans elle, les deux autres se lisent.
        assert_eq!(lire(&zip, &bornes), []);
        let zip = archive(&[
            ("pages/common/a.md", b"stockee".to_vec(), 0, 7),
            (
                "pages/common/b.md",
                miniz_oxide::deflate::compress_to_vec(&texte, 6),
                8,
                taille,
            ),
        ]);
        let lus = lire(&zip, &bornes);
        assert_eq!(lus.len(), 2);
        assert_eq!(lus[0], ("pages/common/a.md".to_string(), b"stockee".to_vec()));
        assert_eq!(lus[1].1, texte);
    }

    /// Une entrée compressée qui ment sur sa taille (annoncée minuscule, décompressée bien plus grande) : écartée, et
    /// les bornes tiennent sur ce qui est rendu, pas sur ce qui est annoncé.
    #[test]
    fn taille_annoncee_fausse() {
        let gros = vec![b'a'; 60_000];
        let deflate = miniz_oxide::deflate::compress_to_vec(&gros, 6);
        let entrees: Vec<(String, Vec<u8>, u16, u32)> = (0..20)
            .map(|i| (format!("pages/common/{i}.md"), deflate.clone(), 8, 1))
            .collect();
        let entrees: Vec<(&str, Vec<u8>, u16, u32)> = entrees
            .iter()
            .map(|(n, d, m, t)| (n.as_str(), d.clone(), *m, *t))
            .collect();
        let bornes = Bornes {
            entrees: 100,
            fichier: 1 << 16,
            total: 1 << 17,
        };
        let lus = lire(&archive(&entrees), &bornes);
        assert!(lus.iter().map(|(_, c)| c.len()).sum::<usize>() <= bornes.total);
        assert!(lus.is_empty(), "{} entrées rendues", lus.len());
    }

    const BORNES_CONTROLE: Bornes = Bornes {
        entrees: 100,
        fichier: 1 << 16,
        total: 1 << 17,
    };

    /// Ce que `zipfile.testzip()` refusait, et un peu plus : l'archive entière est refusée pour une seule entrée.
    #[test]
    fn controle_entier() {
        let texte: &[u8] = b"# tar\n\n> Archiver.\n\n- Creer :\n\n`tar cf a.tar b`\n";
        let bonne = archive_controlee(&[
            ("pages/", 0, b""),
            ("pages/common/tar.md", 8, texte),
            ("pages/linux/ls.md", 0, b"# ls\n"),
        ]);
        assert_eq!(
            controler(&bonne, &BORNES_CONTROLE),
            Ok(vec![
                "pages/".to_string(),
                "pages/common/tar.md".to_string(),
                "pages/linux/ls.md".to_string()
            ])
        );
        // Un octet de données inversé dans la page stockée : elle se lit encore (`lire` la rend), seul le CRC le voit.
        let position = bonne.windows(5).position(|f| f == b"# ls\n").unwrap();
        let mut inversee = bonne.clone();
        inversee[position + 2] ^= 0x20;
        assert_eq!(lire(&inversee, &BORNES_CONTROLE).len(), 3);
        assert_eq!(controler(&inversee, &BORNES_CONTROLE), Err(Defaut::Crc(2)));
        // Le CRC changé dans le répertoire central.
        let central = bonne
            .windows(4)
            .position(|f| f == 0x0201_4b50u32.to_le_bytes())
            .unwrap();
        let mut crc = bonne.clone();
        crc[central + 16] ^= 1;
        assert_eq!(controler(&crc, &BORNES_CONTROLE), Err(Defaut::Crc(0)));
        // Chiffrée (bit 0), ou chiffrement fort (bit 6), dans le répertoire central.
        for bit in [1u8, 0x40] {
            let mut chiffree = bonne.clone();
            chiffree[central + 8] |= bit;
            assert_eq!(controler(&chiffree, &BORNES_CONTROLE), Err(Defaut::Methode(0)));
        }
        // Méthode 12 (bzip2) : inconnue, refusée.
        let bzip = archive_controlee(&[("pages/linux/ls.md", 12, b"# ls\n")]);
        assert_eq!(controler(&bzip, &BORNES_CONTROLE), Err(Defaut::Methode(0)));
        // Un autre nom dans l'en-tête local que dans le répertoire central.
        let mut nom = bonne.clone();
        let local = nom.windows(19).position(|f| f == b"pages/common/tar.md").unwrap();
        nom[local] = b'P';
        assert_eq!(controler(&nom, &BORNES_CONTROLE), Err(Defaut::Illisible(1)));
        // Tronquée, ou sans fin de répertoire central.
        assert!(controler(&bonne[..bonne.len() / 2], &BORNES_CONTROLE).is_err());
        assert_eq!(controler(b"pas un zip", &BORNES_CONTROLE), Err(Defaut::PasUnZip));
        assert_eq!(controler(&[], &BORNES_CONTROLE), Err(Defaut::PasUnZip));
    }

    /// Ce que zipfile refuse aussi : des entrées qui se chevauchent (deux noms sur les mêmes données, ou l'une dans
    /// les données de l'autre), un répertoire central qui cache des entrées au-delà du nombre annoncé.
    #[test]
    fn controle_chevauchements_et_entrees_cachees() {
        let bonne = archive_controlee(&[("pages/a.md", 0, b"# a\n"), ("pages/b.md", 0, b"# b\n")]);
        assert!(controler(&bonne, &BORNES_CONTROLE).is_ok());
        let central = bonne
            .windows(4)
            .position(|f| f == 0x0201_4b50u32.to_le_bytes())
            .unwrap();
        let second = central + 46 + "pages/a.md".len();
        // La seconde entrée désigne l'en-tête local de la première (même nom pour passer le contrôle du nom).
        let mut meme = bonne.clone();
        meme[second + 42..second + 46].copy_from_slice(&0u32.to_le_bytes());
        meme[second + 46 + 6] = b'a';
        assert!(controler(&meme, &BORNES_CONTROLE).is_err());
        // La fin annonce une entrée, le répertoire en a deux.
        let fin = bonne.len() - 22;
        let mut cachee = bonne.clone();
        cachee[fin + 8..fin + 12].copy_from_slice(&[1, 0, 1, 0]);
        assert!(controler(&cachee, &BORNES_CONTROLE).is_err());
        // Des octets devant l'archive : les positions ne disent plus rien.
        let mut devant = b"MZ".to_vec();
        devant.extend_from_slice(&bonne);
        assert!(controler(&devant, &BORNES_CONTROLE).is_err());
        // Mille entrées vides du même nom sur les mêmes données compressées : refusées avant toute décompression.
        let vides: Vec<(&str, u16, &[u8])> = (0..1000).map(|_| ("pages/a.md", 8, &b""[..])).collect();
        let mut multiple = archive_controlee(&vides);
        let premier = multiple
            .windows(4)
            .position(|f| f == 0x0201_4b50u32.to_le_bytes())
            .unwrap();
        let mut j = premier;
        while multiple.get(j..j + 4) == Some(&0x0201_4b50u32.to_le_bytes()[..]) {
            let longueur = usize::from(u16::from_le_bytes([multiple[j + 28], multiple[j + 29]]));
            let local = u32::from_le_bytes(multiple[premier + 42..premier + 46].try_into().unwrap());
            multiple[j + 42..j + 46].copy_from_slice(&local.to_le_bytes());
            j += 46 + longueur;
        }
        assert!(controler(&multiple, &BORNES_CONTROLE).is_err());
    }

    /// Les formes que le lecteur ne sait pas lire, et les bornes, jugées avant de décompresser.
    #[test]
    fn controle_formes_et_bornes() {
        let bonne = archive_controlee(&[("pages/linux/ls.md", 0, b"# ls\n")]);
        let fin = bonne.len() - 22;
        // Une archive sur plusieurs disques, ou des entrées sur un autre disque.
        let mut disques = bonne.clone();
        disques[fin + 4] = 1;
        assert_eq!(controler(&disques, &BORNES_CONTROLE), Err(Defaut::NonPrise));
        let mut ailleurs = bonne.clone();
        ailleurs[fin + 8] = 0;
        assert_eq!(controler(&ailleurs, &BORNES_CONTROLE), Err(Defaut::NonPrise));
        // Les marques de zip64.
        let mut zip64 = bonne.clone();
        zip64[fin + 16..fin + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(controler(&zip64, &BORNES_CONTROLE), Err(Defaut::NonPrise));
        // Plus d'entrées que la borne.
        let noms: Vec<String> = (0..3).map(|n| format!("pages/common/{n}.md")).collect();
        let trois: Vec<(&str, u16, &[u8])> = noms.iter().map(|n| (n.as_str(), 0, &b"x"[..])).collect();
        let bornes = Bornes {
            entrees: 2,
            ..BORNES_CONTROLE
        };
        assert_eq!(controler(&archive_controlee(&trois), &bornes), Err(Defaut::Demesuree));
        // Une entrée annoncée trop grosse, ou leur somme : refusées sans être décompressées.
        let gros = vec![b'a'; 200_000];
        let bombe = archive_controlee(&[("pages/common/a.md", 8, &gros)]);
        assert_eq!(controler(&bombe, &BORNES_CONTROLE), Err(Defaut::Demesuree));
        let moyen = vec![b'a'; 50_000];
        let somme = archive_controlee(&[
            ("pages/common/a.md", 8, &moyen),
            ("pages/common/b.md", 8, &moyen),
            ("pages/common/c.md", 8, &moyen),
        ]);
        assert_eq!(controler(&somme, &BORNES_CONTROLE), Err(Defaut::Demesuree));
        // Une entrée qui ment sur sa taille (annoncée 1, décompressée en 50 000) : illisible.
        let mut ment = archive_controlee(&[("pages/common/a.md", 8, &moyen)]);
        let central = ment.windows(4).position(|f| f == 0x0201_4b50u32.to_le_bytes()).unwrap();
        ment[central + 24..central + 28].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(controler(&ment, &BORNES_CONTROLE), Err(Defaut::Illisible(0)));
    }

    /// L'archive tldr piégée de la campagne d'attaque n° 3, refaite ici : une entrée locale de blocs deflate vides
    /// (qui ne produisent rien et coûtent chacun une table à reconstruire), que mille entrées centrales désignent.
    /// `lire` la décompressait mille fois (le guide figé 90 s pour 2 Mio) ; elle est refusée à sa forme, sans rien
    /// décompresser.
    #[test]
    fn lire_refuse_les_entrees_qui_partagent_leurs_donnees() {
        let donnees = crate::archives::deflate::essais::blocs_vides(64 << 10);
        let crc = super::super::crc32::crc32(b"x");
        let nom = b"pages/linux/a.md";
        let mut zip = Vec::new();
        zip.extend(0x0403_4b50u32.to_le_bytes());
        zip.extend([20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
        zip.extend(crc.to_le_bytes());
        zip.extend(u32::try_from(donnees.len()).unwrap().to_le_bytes());
        zip.extend(1u32.to_le_bytes());
        zip.extend(u16::try_from(nom.len()).unwrap().to_le_bytes());
        zip.extend([0, 0]);
        zip.extend(nom);
        zip.extend(&donnees);
        let debut = u32::try_from(zip.len()).unwrap();
        let mut central = Vec::new();
        for _ in 0..1000 {
            central.extend(0x0201_4b50u32.to_le_bytes());
            central.extend([20, 0, 20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
            central.extend(crc.to_le_bytes());
            central.extend(u32::try_from(donnees.len()).unwrap().to_le_bytes());
            central.extend(1u32.to_le_bytes());
            central.extend(u16::try_from(nom.len()).unwrap().to_le_bytes());
            central.extend([0u8; 16]);
            central.extend(nom);
        }
        let taille_centrale = u32::try_from(central.len()).unwrap();
        zip.extend(central);
        zip.extend(0x0605_4b50u32.to_le_bytes());
        zip.extend([0, 0, 0, 0, 0xE8, 0x03, 0xE8, 0x03]);
        zip.extend(taille_centrale.to_le_bytes());
        zip.extend(debut.to_le_bytes());
        zip.extend([0, 0]);
        let bornes = Bornes {
            entrees: 50_000,
            fichier: 256 << 10,
            total: 64 << 20,
        };
        let debut = std::time::Instant::now();
        assert_eq!(lire(&zip, &bornes), []);
        assert!(controler(&zip, &bornes).is_err());
        assert!(
            debut.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            debut.elapsed()
        );
    }

    /// Mille entrées centrales qui désignent la même entrée locale, plausible (une vraie page compressée) : `lire`
    /// les rendait toutes, une décompression chacune ; refusée à sa forme (chevauchement), sans rien décompresser.
    #[test]
    fn lire_refuse_le_chevauchement_d_entrees_plausibles() {
        let vides: Vec<(&str, u16, &[u8])> = (0..1000).map(|_| ("pages/a.md", 8, &b"# a\n\n> Page.\n"[..])).collect();
        let mut multiple = archive_controlee(&vides);
        let premier = multiple
            .windows(4)
            .position(|f| f == 0x0201_4b50u32.to_le_bytes())
            .unwrap();
        let local = u32::from_le_bytes(multiple[premier + 42..premier + 46].try_into().unwrap());
        let mut j = premier;
        while multiple.get(j..j + 4) == Some(&0x0201_4b50u32.to_le_bytes()[..]) {
            let longueur = usize::from(u16::from_le_bytes([multiple[j + 28], multiple[j + 29]]));
            multiple[j + 42..j + 46].copy_from_slice(&local.to_le_bytes());
            j += 46 + longueur;
        }
        let bornes = Bornes {
            entrees: 50_000,
            fichier: 256 << 10,
            total: 64 << 20,
        };
        assert_eq!(lire(&multiple, &bornes), []);
        assert!(controler(&multiple, &bornes).is_err());
        // La même archive sans le partage se lit : seules les données partagées la font refuser.
        assert_eq!(lire(&archive_controlee(&vides), &bornes).len(), 1000);
    }

    /// Des octets compressés bien plus nombreux que le contenu qu'ils annoncent : des blocs vides, refusés à la
    /// forme. Une vraie entrée deflate, même de données qui ne se compressent pas, passe.
    #[test]
    fn octets_compresses_plausibles() {
        let bornes = Bornes {
            entrees: 10,
            fichier: 1 << 20,
            total: 1 << 20,
        };
        let vides = crate::archives::deflate::essais::blocs_vides(64 << 10);
        let piegee = archive(&[("pages/linux/a.md", vides, 8, 1)]);
        assert_eq!(lire(&piegee, &bornes), []);
        assert_eq!(controler(&piegee, &bornes), Err(Defaut::Demesuree));
        let mut graine = 7u32;
        let hasard: Vec<u8> = (0..100_000)
            .map(|_| {
                graine = graine.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                graine.to_le_bytes()[2]
            })
            .collect();
        let vraie = archive_controlee(&[("pages/linux/b.md", 8, &hasard)]);
        assert_eq!(lire(&vraie, &bornes).len(), 1);
        assert!(controler(&vraie, &bornes).is_ok());
    }

    /// Des entrées distinctes, chacune de blocs vides dans la limite plausible : la forme passe, mais leur somme
    /// coûte cher. L'échéance arrête la lecture, qui rend une liste vide (archive illisible), jamais une liste
    /// partielle prise pour l'archive entière ; sans échéance proche, la même archive se lit.
    #[test]
    fn lire_s_arrete_a_l_echeance() {
        let noms: Vec<String> = (0..16).map(|n| format!("pages/linux/{n}.md")).collect();
        let vides = crate::archives::deflate::essais::blocs_vides(1000);
        let entrees: Vec<(&str, Vec<u8>, u16, u32)> = noms.iter().map(|n| (n.as_str(), vides.clone(), 8, 1)).collect();
        let zip = archive(&entrees);
        let bornes = Bornes {
            entrees: 100,
            fichier: 1 << 16,
            total: 1 << 20,
        };
        assert_eq!(lire(&zip, &bornes).len(), 16);
        assert_eq!(lire_avant(&zip, &bornes, std::time::Instant::now()), []);
    }

    /// Les bornes des exports d'OSV (`protection::osv`) : 300 000 entrées, 1 Mio par fiche, 512 Mio en tout.
    const FICHES: Bornes = Bornes {
        entrees: 300_000,
        fichier: 1 << 20,
        total: 512 << 20,
    };

    /// Ce qu'un rappel de `fiches_avant` a reçu : (nom, contenu) par fiche.
    type Recues = Vec<(String, Vec<u8>)>;

    /// L'instant dans `ms` millisecondes.
    fn plus_tard(ms: u64) -> std::time::Instant {
        std::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(ms))
            .unwrap()
    }

    /// `fiches_avant` sans échéance proche, rapport 100 : (fiches données au rappel, ce qui en a été fait).
    fn fiches(zip: &[u8]) -> Result<(Recues, Parcourues), Defaut> {
        let mut vues = Vec::new();
        let echeance = plus_tard(60_000);
        let p = fiches_avant(zip, &FICHES, 100, echeance, &mut |nom, c, _| {
            vues.push((String::from_utf8_lossy(nom).into_owned(), c.to_vec()));
        })?;
        Ok((vues, p))
    }

    /// `zip` (fait par `archive_controlee`) avec une fin de répertoire zip64 devant sa fin ordinaire, dont le nombre,
    /// la taille et la position du répertoire passent à « voir zip64 ». `retouche` change (fin zip64, localisateur,
    /// fin ordinaire) avant l'assemblage.
    fn en_zip64(zip: &[u8], retouche: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>, &mut Vec<u8>)) -> Vec<u8> {
        let (corps, fin) = zip.split_at(zip.len().checked_sub(22).unwrap());
        let n = u64::from(u16_a(fin, 10).unwrap());
        let (taille, debut) = (u64::from(u32_a(fin, 12).unwrap()), u64::from(u32_a(fin, 16).unwrap()));
        let mut r = Vec::new();
        r.extend(0x0606_4b50u32.to_le_bytes());
        r.extend(44u64.to_le_bytes());
        r.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for v in [n, n, taille, debut] {
            r.extend(v.to_le_bytes());
        }
        let mut l = Vec::new();
        l.extend(0x0706_4b50u32.to_le_bytes());
        l.extend(0u32.to_le_bytes());
        l.extend(u64::try_from(corps.len()).unwrap().to_le_bytes());
        l.extend(1u32.to_le_bytes());
        let mut f = fin.to_vec();
        f[8..20].copy_from_slice(&[0xFF; 12]);
        retouche(&mut r, &mut l, &mut f);
        [corps, &r, &l, &f].concat()
    }

    /// Une fiche après l'autre, à leur contenu, le nom gardé comme simple texte ; une fin zip64 exacte se lit pareil.
    #[test]
    fn fiches_lues_une_a_une() {
        let melange: Vec<u8> = (0..5000u32)
            .map(|i| u8::try_from(i.wrapping_mul(2_654_435_761) >> 24).unwrap())
            .collect();
        let zip = archive_controlee(&[
            ("RUSTSEC-2099-0001.json", 8, b"{\"id\":\"RUSTSEC-2099-0001\"}"),
            ("MAL-2099-1.json", 0, b"{\"id\":\"MAL-2099-1\"}"),
            ("GHSA-aaaa-bbbb-cccc.json", 8, &melange),
        ]);
        let (vues, p) = fiches(&zip).unwrap();
        assert_eq!(
            p,
            Parcourues {
                lues: 3,
                hors_bornes: 0,
                ecartees: 0
            }
        );
        assert_eq!(
            vues[1],
            ("MAL-2099-1.json".to_string(), b"{\"id\":\"MAL-2099-1\"}".to_vec())
        );
        assert_eq!(vues[2].1.len(), 5000);
        assert_eq!(fiches(&en_zip64(&zip, |_, _, _| ())).unwrap().0, vues);
        // Le lecteur de tldr-pages, lui, ne prend toujours pas de zip64.
        assert_eq!(lire(&en_zip64(&zip, |_, _, _| ()), &FICHES), []);
        assert_eq!(controler(&en_zip64(&zip, |_, _, _| ()), &FICHES), Err(Defaut::NonPrise));
    }

    /// Une bombe : 900 Kio de zéros (sous la borne d'une fiche) tenus dans moins d'un Kio, rapport ≈ 1000. Sautée et
    /// comptée sans être décompressée ; la fiche voisine se lit. Juste sous le rapport, elle se lit.
    #[test]
    fn fiches_bombe_sautee() {
        let zeros = vec![0u8; 900 * 1024];
        let zip = archive_controlee(&[("bombe.json", 8, &zeros), ("MAL-2099-2.json", 8, b"{}")]);
        let (vues, p) = fiches(&zip).unwrap();
        assert_eq!(
            p,
            Parcourues {
                lues: 1,
                hors_bornes: 1,
                ecartees: 0
            }
        );
        assert_eq!(vues.len(), 1);
        assert_eq!(vues[0].0, "MAL-2099-2.json");
        let compresse = miniz_oxide::deflate::compress_to_vec(&zeros, 6).len();
        let mut lues = 0;
        let echeance = plus_tard(60_000);
        let large = fiches_avant(
            &zip,
            &FICHES,
            zeros.len().div_ceil(compresse),
            echeance,
            &mut |_, _, _| {
                lues += 1;
            },
        );
        assert_eq!(large.unwrap().lues, 2);
        assert_eq!(lues, 2);
    }

    /// 300 001 entrées annoncées par la fin zip64 : refusée avant de lire une seule entrée. La borne vaut aussi
    /// pour une fin ordinaire.
    #[test]
    fn fiches_trop_nombreuses() {
        let vide = archive_controlee(&[]);
        let trop = en_zip64(&vide, |r, _, _| {
            r[24..40].copy_from_slice(&[300_001u64.to_le_bytes(), 300_001u64.to_le_bytes()].concat());
        });
        assert_eq!(fiches(&trop).err(), Some(Defaut::Demesuree));
        let quatre = archive_controlee(&[("a", 0, b"1"), ("b", 0, b"2"), ("c", 0, b"3"), ("d", 0, b"4")]);
        let bornes = Bornes { entrees: 3, ..FICHES };
        let echeance = plus_tard(60_000);
        assert_eq!(
            fiches_avant(&quatre, &bornes, 100, echeance, &mut |_, _, _| ()),
            Err(Defaut::Demesuree)
        );
        let bornes = Bornes { entrees: 4, ..FICHES };
        assert_eq!(
            fiches_avant(&quatre, &bornes, 100, echeance, &mut |_, _, _| ())
                .unwrap()
                .lues,
            4
        );
    }

    /// Une fiche de 1 Mio + 1 est sautée et comptée ; 1 Mio juste se lit. Le total aussi borne.
    #[test]
    fn fiches_au_mio() {
        let juste = vec![b'a'; 1 << 20];
        let plus = vec![b'a'; (1 << 20) + 1];
        let zip = archive_controlee(&[("juste.json", 0, &juste), ("plus.json", 0, &plus)]);
        let (vues, p) = fiches(&zip).unwrap();
        assert_eq!(
            p,
            Parcourues {
                lues: 1,
                hors_bornes: 1,
                ecartees: 0
            }
        );
        assert_eq!(vues[0].0, "juste.json");
        let bornes = Bornes {
            total: (1 << 20) - 1,
            ..FICHES
        };
        let echeance = plus_tard(60_000);
        let p = fiches_avant(&zip, &bornes, 100, echeance, &mut |_, _, _| ()).unwrap();
        assert_eq!(
            p,
            Parcourues {
                lues: 0,
                hors_bornes: 2,
                ecartees: 0
            }
        );
    }

    /// Chiffrée, CRC faux, entrée zip64 : refusée entière.
    #[test]
    fn fiches_chiffree_ou_fausse() {
        let zip = archive_controlee(&[("MAL-2099-3.json", 8, b"{\"id\":\"MAL-2099-3\"}")]);
        let central = zip.windows(4).position(|w| w == 0x0201_4b50u32.to_le_bytes()).unwrap();
        let mut chiffree = zip.clone();
        chiffree[central + 8] |= 1;
        chiffree[6] |= 1;
        assert_eq!(fiches(&chiffree).err(), Some(Defaut::Methode(0)));
        let mut crc = zip.clone();
        crc[central + 16] ^= 0xFF;
        crc[14] ^= 0xFF;
        assert_eq!(fiches(&crc).err(), Some(Defaut::Crc(0)));
        let mut large = zip.clone();
        large[central + 24..central + 28].copy_from_slice(&[0xFF; 4]);
        assert_eq!(fiches(&large).err(), Some(Defaut::NonPrise));
    }

    /// Une fin zip64 piégée : nombre qui ne s'accorde pas, localisateur qui désigne ailleurs, plusieurs disques,
    /// fin zip64 allongée d'un champ libre, répertoire qui ne finit pas où elle commence. Jamais lue.
    #[test]
    fn fiches_zip64_piege() {
        let zip = archive_controlee(&[("a.json", 8, b"{}"), ("b.json", 8, b"[]")]);
        let nombre = |r: &mut Vec<u8>, _: &mut Vec<u8>, _: &mut Vec<u8>| r[32..40].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(fiches(&en_zip64(&zip, nombre)).err(), Some(Defaut::NonPrise));
        let ici = |r: &mut Vec<u8>, _: &mut Vec<u8>, _: &mut Vec<u8>| r[24..32].copy_from_slice(&1u64.to_le_bytes());
        assert_eq!(fiches(&en_zip64(&zip, ici)).err(), Some(Defaut::NonPrise));
        let accord = |_: &mut Vec<u8>, _: &mut Vec<u8>, f: &mut Vec<u8>| f[8..12].copy_from_slice(&[3, 0, 3, 0]);
        assert_eq!(fiches(&en_zip64(&zip, accord)).err(), Some(Defaut::NonPrise));
        let ailleurs = |_: &mut Vec<u8>, l: &mut Vec<u8>, _: &mut Vec<u8>| l[8] = l[8].wrapping_sub(1);
        assert_eq!(fiches(&en_zip64(&zip, ailleurs)).err(), Some(Defaut::NonPrise));
        let disques = |_: &mut Vec<u8>, l: &mut Vec<u8>, _: &mut Vec<u8>| l[16] = 2;
        assert_eq!(fiches(&en_zip64(&zip, disques)).err(), Some(Defaut::NonPrise));
        let disque = |r: &mut Vec<u8>, _: &mut Vec<u8>, _: &mut Vec<u8>| r[16] = 1;
        assert_eq!(fiches(&en_zip64(&zip, disque)).err(), Some(Defaut::NonPrise));
        let signature = |r: &mut Vec<u8>, _: &mut Vec<u8>, _: &mut Vec<u8>| r[0] = 0;
        assert_eq!(fiches(&en_zip64(&zip, signature)).err(), Some(Defaut::NonPrise));
        let longue = |r: &mut Vec<u8>, l: &mut Vec<u8>, _: &mut Vec<u8>| {
            r.extend([0u8; 8]);
            r[4..12].copy_from_slice(&52u64.to_le_bytes());
            let _ = l;
        };
        assert_eq!(fiches(&en_zip64(&zip, longue)).err(), Some(Defaut::NonPrise));
        let debut = |r: &mut Vec<u8>, _: &mut Vec<u8>, _: &mut Vec<u8>| r[48] = r[48].wrapping_add(1);
        assert_eq!(fiches(&en_zip64(&zip, debut)).err(), Some(Defaut::Illisible(0)));
        let enorme =
            |r: &mut Vec<u8>, _: &mut Vec<u8>, _: &mut Vec<u8>| r[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(fiches(&en_zip64(&zip, enorme)).is_err());
    }

    /// Deux entrées centrales sur les mêmes octets, un répertoire qui en tait une, un nom central qui n'est pas le
    /// local : refusée entière, rien donné au rappel.
    #[test]
    fn fiches_chevauchees_ou_repertoire_menteur() {
        let zip = archive_controlee(&[("MAL-2099-4.json", 8, b"{\"id\":\"MAL-2099-4\"}")]);
        let central = zip.windows(4).position(|w| w == 0x0201_4b50u32.to_le_bytes()).unwrap();
        let fin = zip.len() - 22;
        let entree = zip[central..fin].to_vec();
        let mut double = zip[..fin].to_vec();
        double.extend(&entree);
        let mut eocd = zip[fin..].to_vec();
        eocd[8..12].copy_from_slice(&[2, 0, 2, 0]);
        let taille = u32::try_from(2 * entree.len()).unwrap();
        eocd[12..16].copy_from_slice(&taille.to_le_bytes());
        double.extend(&eocd);
        let mut vues = 0;
        let echeance = plus_tard(60_000);
        assert_eq!(
            fiches_avant(&double, &FICHES, 100, echeance, &mut |_, _, _| vues += 1),
            Err(Defaut::Illisible(0))
        );
        assert_eq!(vues, 0);
        // Le répertoire annonce une entrée, en contient deux : la seconde serait cachée.
        let mut cachee = double.clone();
        let n = cachee.len() - 22 + 8;
        cachee[n..n + 4].copy_from_slice(&[1, 0, 1, 0]);
        assert!(fiches(&cachee).is_err());
        // Le nom central qui n'est pas le local.
        let mut autre_nom = zip.clone();
        autre_nom[central + 46] = b'X';
        assert_eq!(fiches(&autre_nom).err(), Some(Defaut::Illisible(0)));
    }

    /// Un nom d'entrée n'est jamais un chemin : `../x`, un sous-dossier, un chemin absolu, un lecteur Windows sont
    /// écartés et comptés, jamais donnés au rappel ; rien n'est écrit nulle part (le lecteur n'a que des octets).
    #[test]
    fn fiches_noms_qui_sont_des_chemins() {
        let zip = archive_controlee(&[
            ("../x", 0, b"1"),
            ("osv/MAL-2099-5.json", 0, b"2"),
            ("/etc/x", 0, b"3"),
            ("C:x", 0, b"4"),
            ("..\\x", 0, b"5"),
            ("..", 0, b"6"),
            ("a\nb", 0, b"7"),
            ("MAL-2099-6.json", 0, b"8"),
        ]);
        let (vues, p) = fiches(&zip).unwrap();
        assert_eq!(
            p,
            Parcourues {
                lues: 1,
                hors_bornes: 0,
                ecartees: 7
            }
        );
        assert_eq!(vues, [("MAL-2099-6.json".to_string(), b"8".to_vec())]);
        for nom in [
            "RUSTSEC-2020-0001.json",
            "GHSA-xxxx-yyyy-zzzz.json",
            "MAL-2025-1.json",
            "a..b",
        ] {
            assert!(nom_a_plat(nom.as_bytes()), "{nom}");
        }
    }

    /// Les graines du banc de fuzzing (fuzz/graines/zip/osv*.zip), écrites par `zipfile` de Python : la fin ordinaire
    /// et la fin zip64 d'un autre programme que le nôtre se lisent pareil.
    #[test]
    fn graines_d_osv_se_lisent() {
        let ordinaire = fiches(include_bytes!("../../../fuzz/graines/zip/osv.zip")).unwrap();
        assert_eq!(
            ordinaire.1,
            Parcourues {
                lues: 2,
                hors_bornes: 0,
                ecartees: 0
            }
        );
        assert!(ordinaire.0[0].1.starts_with(b"{\"id\":\"MAL-2099-1\""));
        assert_eq!(
            fiches(include_bytes!("../../../fuzz/graines/zip/osv-zip64.zip")).unwrap(),
            ordinaire
        );
    }

    /// L'échéance est regardée à chaque entrée : beaucoup de petites entrées stockées (le décodeur deflate ne la
    /// regarde jamais pour elles) et un rappel qui prend 1 ms chacune s'arrêtent à `Delai` bien avant la fin, au lieu
    /// de 4 s. Déjà passée : refusée avant toute fiche.
    #[test]
    fn fiches_echeance_a_chaque_entree() {
        let noms: Vec<String> = (0..4000).map(|n| format!("MAL-2099-{n}.json")).collect();
        let entrees: Vec<(&str, u16, &[u8])> = noms.iter().map(|n| (n.as_str(), 0, &b"{}"[..])).collect();
        let zip = archive_controlee(&entrees);
        let mut vues = 0;
        let echeance = plus_tard(300);
        let r = fiches_avant(&zip, &FICHES, 100, echeance, &mut |_, _, _| {
            vues += 1;
            std::thread::sleep(std::time::Duration::from_millis(1));
        });
        assert_eq!(r, Err(Defaut::Delai));
        assert!(vues < 4000, "{vues}");
        let mut vues = 0;
        let r = fiches_avant(&zip, &FICHES, 100, std::time::Instant::now(), &mut |_, _, _| vues += 1);
        assert_eq!((r, vues), (Err(Defaut::Delai), 0));
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig { cases: 2000, failure_persistence: None, ..proptest::prelude::ProptestConfig::default() })]
        #[test]
        fn jamais_de_plantage(octets in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
            let bornes = Bornes { entrees: 100, fichier: 1 << 12, total: 1 << 14 };
            let _ = lire(&octets, &bornes);
            let _ = controler(&octets, &bornes);
            // Une fin de répertoire central en queue : le parcours des entrées est essayé, pas seulement la recherche.
            let mut avec_fin = octets.clone();
            avec_fin.extend(0x0605_4b50u32.to_le_bytes());
            avec_fin.extend([0, 0, 0, 0, 3, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            let _ = lire(&avec_fin, &bornes);
            let _ = controler(&avec_fin, &bornes);
            let echeance = std::time::Instant::now().checked_add(std::time::Duration::from_secs(5)).unwrap();
            for o in [&octets, &avec_fin] {
                let mut n = 0usize;
                if let Ok(p) = fiches_avant(o, &bornes, 100, echeance, &mut |nom, c, compresse| {
                    assert!(nom_a_plat(nom) && c.len() <= bornes.fichier);
                    assert!(c.len() <= compresse.saturating_mul(100));
                    n = n.saturating_add(1);
                }) {
                    assert_eq!(p.lues, n);
                }
            }
        }
    }
}
