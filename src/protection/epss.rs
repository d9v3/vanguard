//! Le lecteur de l'EPSS de FIRST (Exploit Prediction Scoring System) : la probabilité, prévue sur 30 jours, qu'une
//! CVE soit exploitée. Le fichier est un CSV compressé (gzip) d'environ 2,9 Mio, 12 Mio une fois décompressé :
//!
//! ```text
//! #model_version:v2026.06.15,score_date:2026-11-30T12:00:22Z
//! cve,epss,percentile
//! CVE-2024-3400,0.94321,0.99952
//! ```
//!
//! Lecteur PUR : ni réseau, ni fichier, ni programme lancé (le téléchargement et la garde sont dans
//! `classement_epss`). Le banc de fuzzing l'inclut par son chemin, avec `archives`.
//!
//! Lu EN FLUX : le contenu décompressé passe par morceaux de 64 Kio et n'est jamais gardé entier ; seules les CVE
//! demandées gardent leur score. Tout ce qui sort des bornes est refusé : une ligne fautive (CVE hors forme, score
//! hors de la forme stricte ou de [0, 1], virgule décimale, ligne trop longue) est écartée ET comptée, jamais lue
//! comme un score de 0 ; un en-tête absent, une `score_date` absente ou hors forme, trop de lignes ou une archive
//! abîmée rendent toute la liste illisible.

// Ni débordement ni `as` : module lu par le banc de fuzzing, sur des données hostiles (Cargo.toml, [lints.clippy]).
#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
// Ni `unsafe` : refusé sans recours, aucun `allow` intérieur ne le lève (garde : chaque_module_fuzze_refuse_unsafe).
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

/// Le fichier compressé : 2,9 Mio le 30 nov. 2026 ; plus de dix fois la marge.
pub(crate) const COMPRESSE_MAX: usize = 32 << 20;
/// Le fichier décompressé : 12 Mio le 30 nov. 2026. Au-delà, c'est une bombe (quelques Kio de gzip qui donneraient
/// des Go) : la lecture s'arrête là, sans aller plus loin.
pub(crate) const DECOMPRESSE_MAX: usize = 64 << 20;
/// Toutes les lignes, en-têtes compris : 414 465 le 30 nov. 2026 (toutes les CVE publiées). Au-delà, toute la liste
/// est illisible : un fichier gonflé ne fait pas travailler sans fin.
pub(crate) const LIGNES_MAX: u64 = 1_000_000;
/// Les octets d'une ligne, sans son retour à la ligne : 58 au plus le 30 nov. 2026, en-tête compris. Une ligne de
/// données plus longue est écartée et comptée sans être gardée ; un en-tête plus long rend la liste illisible.
pub(crate) const LIGNE_MAX: usize = 64;
/// Le seuil de l'EPSS au-delà duquel une faille sort de la ligne regroupée, nommée, au moins en Moyen (R4 de l'étude
/// du 30 nov. 2026) : 0,1, c'est 10 % de chances d'être exploitée dans les 30 jours. Le 30 nov. 2026, 15 150 CVE sur
/// 414 463 l'atteignaient (3,7 %) : la tête de la liste, celle que FIRST elle-même cite pour trier, sans noyer la
/// personne (3 sur les 45 sans correctif de cet ordinateur ce jour-là). L'EPSS ne fait que monter : sous le seuil,
/// rien ne baisse.
pub(crate) const SEUIL: f64 = 0.1;
/// La ligne des colonnes, seule acceptée.
const COLONNES: &[u8] = b"cve,epss,percentile";

/// Une CVE de la forme stricte du catalogue KEV (FM-1) : `CVE-AAAA-NNNN+`, l'année en quatre chiffres, quatre
/// chiffres ou plus à la fin, en chiffres ASCII ; rognée et mise en majuscules. Une autre forme ne compte jamais.
pub(crate) fn cve_stricte(texte: &str) -> Option<String> {
    let cve = texte.trim().to_ascii_uppercase();
    let (annee, numero) = cve.strip_prefix("CVE-")?.split_once('-')?;
    let chiffres = |t: &str| t.bytes().all(|o| o.is_ascii_digit());
    (annee.len() == 4 && numero.len() >= 4 && chiffres(annee) && chiffres(numero)).then_some(cve)
}

/// Pourquoi toute la liste est illisible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Illisible {
    /// Pas du gzip, coupé, abîmé (CRC ou taille faux), plus grand que `DECOMPRESSE_MAX` ou trop lent.
    Archive,
    /// Plus de `COMPRESSE_MAX` octets compressés (ou, pour `lire_csv` qui lit le clair, plus de `DECOMPRESSE_MAX`).
    TropGrande,
    /// Plus de `LIGNES_MAX` lignes.
    TropDeLignes,
    /// Pas de première ligne `#…` lisible, ou trop longue.
    Entete,
    /// L'en-tête n'a pas de `score_date`, ou en a deux.
    DateManquante,
    /// La `score_date` n'a pas la forme exacte (`date_de`), ou n'est pas une date.
    DateFausse,
    /// La deuxième ligne n'est pas `cve,epss,percentile`.
    Colonnes,
}

impl Illisible {
    /// Le nom court, pour les comptes de la veille (sans phrase : celle-ci est dite par `classement_epss`).
    pub(crate) fn raison(self) -> &'static str {
        match self {
            Self::Archive => "archive",
            Self::TropGrande => "trop-grande",
            Self::TropDeLignes => "trop-de-lignes",
            Self::Entete => "entete",
            Self::DateManquante => "date-manquante",
            Self::DateFausse => "date-illisible",
            Self::Colonnes => "colonnes",
        }
    }
}

/// La liste lue : la date des scores, les scores des CVE demandées qui y sont, et les comptes.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Liste {
    /// `score_date`, en secondes depuis 1970 (UTC) : la date à laquelle FIRST a calculé les scores.
    pub date: i64,
    /// Le score (dans [0, 1]) de chaque CVE demandée présente. Une CVE en double garde le plus haut : l'EPSS ne fait
    /// que monter.
    pub scores: HashMap<String, f64>,
    /// Les CVE distinctes lues (lignes valides, doublons ôtés) : ce que la garde compare au plancher.
    pub lignes: u64,
    /// Les lignes de données écartées (forme, score, longueur) : comptées, jamais lues comme un score de 0.
    pub refusees: u64,
    /// Les lignes valides dont la CVE était déjà lue.
    pub doublons: u64,
}

/// Le gzip téléchargé, lu en flux. Seules les CVE de `demandees` gardent leur score.
pub(crate) fn lire(gz: &[u8], demandees: &HashSet<String>) -> Result<Liste, Illisible> {
    if gz.len() > COMPRESSE_MAX {
        return Err(Illisible::TropGrande);
    }
    let mut lecteur = Lecteur::new(demandees);
    // Le rappel dit stop dès que la liste est illisible : le reste n'est pas décompressé.
    let fini = crate::archives::gzip::degzip_en_flux(gz, DECOMPRESSE_MAX, &mut |m| lecteur.pousser(m));
    match (fini, lecteur.erreur) {
        (_, Some(e)) => Err(e),
        (None, None) => Err(Illisible::Archive),
        (Some(_), None) => lecteur.fin(),
    }
}

/// Le CSV en clair (essais, banc de fuzzing) : la même lecture, sans l'archive.
#[cfg(any(test, fuzzing))]
pub(crate) fn lire_csv(csv: &[u8], demandees: &HashSet<String>) -> Result<Liste, Illisible> {
    if csv.len() > DECOMPRESSE_MAX {
        return Err(Illisible::TropGrande);
    }
    let mut lecteur = Lecteur::new(demandees);
    for morceau in csv.chunks(64 << 10) {
        if !lecteur.pousser(morceau) {
            break;
        }
    }
    match lecteur.erreur {
        Some(e) => Err(e),
        None => lecteur.fin(),
    }
}

/// Où en est la lecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Etape {
    Entete,
    Colonnes,
    Donnees,
}

/// La lecture en flux : les morceaux arrivent dans l'ordre, coupés n'importe où ; une ligne n'est gardée que jusqu'à
/// `LIGNE_MAX + 1` octets, le reste est sauté.
struct Lecteur<'a> {
    demandees: &'a HashSet<String>,
    etape: Etape,
    ligne: Vec<u8>,
    /// La ligne en cours a dépassé `LIGNE_MAX` : elle est sautée jusqu'à sa fin.
    trop_longue: bool,
    nombre: u64,
    date: Option<i64>,
    scores: HashMap<String, f64>,
    /// La clé numérique (`cle`) de chaque CVE valide, pour compter les distinctes sans garder 400 000 chaînes.
    vues: Vec<u64>,
    refusees: u64,
    erreur: Option<Illisible>,
}

impl<'a> Lecteur<'a> {
    fn new(demandees: &'a HashSet<String>) -> Self {
        Self {
            demandees,
            etape: Etape::Entete,
            ligne: Vec::with_capacity(LIGNE_MAX.saturating_add(1)),
            trop_longue: false,
            nombre: 0,
            date: None,
            scores: HashMap::new(),
            vues: Vec::new(),
            refusees: 0,
            erreur: None,
        }
    }

    /// Un morceau du CSV. `false` : la liste est illisible, inutile d'en lire plus.
    fn pousser(&mut self, morceau: &[u8]) -> bool {
        for bout in morceau.split_inclusive(|&o| o == b'\n') {
            let (texte, fin) = match bout.split_last() {
                Some((b'\n', avant)) => (avant, true),
                _ => (bout, false),
            };
            let place = LIGNE_MAX.saturating_add(1).saturating_sub(self.ligne.len());
            if texte.len() > place {
                self.trop_longue = true;
            } else {
                self.ligne.extend_from_slice(texte);
            }
            if fin {
                self.finir_ligne();
                if self.erreur.is_some() {
                    return false;
                }
            }
        }
        true
    }

    /// La fin du CSV : la dernière ligne (sans retour final), puis la liste, si elle a ses deux en-têtes.
    fn fin(mut self) -> Result<Liste, Illisible> {
        if !self.ligne.is_empty() || self.trop_longue {
            self.finir_ligne();
        }
        if let Some(e) = self.erreur {
            return Err(e);
        }
        let date = match (self.etape, self.date) {
            (Etape::Donnees, Some(d)) => d,
            (Etape::Entete, _) => return Err(Illisible::Entete),
            (Etape::Colonnes, _) => return Err(Illisible::Colonnes),
            (Etape::Donnees, None) => return Err(Illisible::DateManquante),
        };
        let valides = self.vues.len();
        self.vues.sort_unstable();
        self.vues.dedup();
        let distinctes = self.vues.len();
        Ok(Liste {
            date,
            scores: self.scores,
            lignes: u64::try_from(distinctes).unwrap_or(u64::MAX),
            refusees: self.refusees,
            doublons: u64::try_from(valides.saturating_sub(distinctes)).unwrap_or(u64::MAX),
        })
    }

    fn finir_ligne(&mut self) {
        let mut ligne = std::mem::take(&mut self.ligne);
        let trop_longue = std::mem::replace(&mut self.trop_longue, false);
        self.nombre = self.nombre.saturating_add(1);
        if self.nombre > LIGNES_MAX {
            self.erreur = Some(Illisible::TropDeLignes);
            return;
        }
        // Un fichier écrit sous Windows : un seul « \r » final toléré.
        if ligne.last() == Some(&b'\r') {
            ligne.pop();
        }
        let trop_longue = trop_longue || ligne.len() > LIGNE_MAX;
        match self.etape {
            // Un en-tête trop long n'est pas lu : toute la liste est illisible.
            Etape::Entete if trop_longue => self.erreur = Some(Illisible::Entete),
            Etape::Entete => match entete(&ligne) {
                Ok(date) => {
                    self.date = Some(date);
                    self.etape = Etape::Colonnes;
                }
                Err(e) => self.erreur = Some(e),
            },
            // Une ligne trop longue n'est gardée qu'en partie : son début seul ne fait pas la ligne des colonnes.
            Etape::Colonnes if !trop_longue && ligne == COLONNES => self.etape = Etape::Donnees,
            Etape::Colonnes => self.erreur = Some(Illisible::Colonnes),
            Etape::Donnees => match donnee(&ligne).filter(|_| !trop_longue) {
                Some((cle, cve, score)) => {
                    self.vues.push(cle);
                    if self.demandees.contains(&cve) {
                        let garde = self.scores.entry(cve).or_insert(score);
                        *garde = garde.max(score);
                    }
                }
                None => self.refusees = self.refusees.saturating_add(1),
            },
        }
        // Le tampon resservira : sa capacité reste celle d'une ligne.
        ligne.clear();
        self.ligne = ligne;
    }
}

/// La première ligne : `#cle:valeur,cle:valeur…`, dont `score_date` (une seule fois), obligatoire. Rend la date.
fn entete(ligne: &[u8]) -> Result<i64, Illisible> {
    let texte = std::str::from_utf8(ligne).map_err(|_| Illisible::Entete)?;
    let paires = texte.strip_prefix('#').ok_or(Illisible::Entete)?;
    let mut dates = paires
        .split(',')
        .filter_map(|p| p.split_once(':'))
        .filter(|(cle, _)| cle.trim() == "score_date")
        .map(|(_, valeur)| valeur.trim());
    let (Some(date), None) = (dates.next(), dates.next()) else {
        return Err(Illisible::DateManquante);
    };
    date_de(date).ok_or(Illisible::DateFausse)
}

/// `score_date` en secondes depuis 1970, de la forme EXACTE `2026-11-30T12:00:22Z` (aujourd'hui) ou
/// `2023-03-26T00:00:00+0000` (avant 2024) : chiffres ASCII, « T » et « Z » majuscules, toujours UTC, seconde sous 60,
/// année de 2021 (le premier fichier de FIRST) à 2100. Les autres formes que lisent les lecteurs de dates (minuscules,
/// espace, année signée ou à cinq chiffres, seconde intercalaire) sont refusées : la date mène l'anti-recul.
fn date_de(texte: &str) -> Option<i64> {
    let (jour_heure, zone) = (texte.get(..19)?, texte.get(19..)?);
    if !matches!(zone, "Z" | "+0000") {
        return None;
    }
    let forme = b"0000-00-00T00:00:00";
    let exacte = jour_heure
        .bytes()
        .zip(forme.iter())
        .all(|(o, &f)| if f == b'0' { o.is_ascii_digit() } else { o == f });
    if !exacte || jour_heure.len() != forme.len() {
        return None;
    }
    let nombre = |de: usize, a: usize| jour_heure.get(de..a)?.parse::<u32>().ok();
    let annee = i32::try_from(nombre(0, 4)?)
        .ok()
        .filter(|a| (2021..=2100).contains(a))?;
    let jour = chrono::NaiveDate::from_ymd_opt(annee, nombre(5, 7)?, nombre(8, 10)?)?;
    // `from_hms_opt` refuse la seconde 60, que `%S` accepte.
    let heure = chrono::NaiveTime::from_hms_opt(nombre(11, 13)?, nombre(14, 16)?, nombre(17, 19)?)?;
    Some(jour.and_time(heure).and_utc().timestamp())
}

/// Une ligne de données : exactement trois champs, une CVE stricte et deux scores finis dans [0, 1]. Rend la clé de
/// la CVE, la CVE et son EPSS ; `None` : la ligne est écartée (et comptée par l'appelant).
fn donnee(ligne: &[u8]) -> Option<(u64, String, f64)> {
    let texte = std::str::from_utf8(ligne).ok()?;
    let mut champs = texte.split(',');
    let (cve, epss, percentile) = (champs.next()?, champs.next()?, champs.next()?);
    // Un quatrième champ : « 0,5 » écrit avec une virgule décimale, ou une ligne d'un autre format.
    if champs.next().is_some() {
        return None;
    }
    // La forme exacte, sans la tolérance de `cve_stricte` (rognée, mise en majuscules) : FIRST l'écrit ainsi, et une
    // autre écriture ferait deux noms pour la même CVE.
    let cve = cve_stricte(cve).filter(|s| s == cve && !zero_de_tete(s))?;
    let epss = score(epss)?;
    score(percentile)?;
    Some((cle(&cve)?, cve, epss))
}

/// Un numéro de plus de quatre chiffres qui commence par 0 (`CVE-2099-00001`) : la même CVE que `CVE-2099-0001`,
/// écrite autrement. FIRST ne l'écrit jamais ainsi (vérifié sur le fichier du 30 nov. 2026).
fn zero_de_tete(cve: &str) -> bool {
    cve.rsplit_once('-')
        .is_some_and(|(_, numero)| numero.len() > 4 && numero.starts_with('0'))
}

/// Un score, de la forme stricte qu'écrit FIRST : des chiffres ASCII, puis un point et des chiffres, puis un exposant
/// négatif d'un ou deux chiffres (`2e-05`, vu dans les percentiles du 30 nov. 2026) ; chaque partie facultative après
/// les premiers chiffres. Ni signe, ni blanc, ni `.5`, ni `1.`, ni NaN, ni infini, et dans [0, 1] : sinon rien
/// (jamais 0 à la place).
fn score(texte: &str) -> Option<f64> {
    let chiffres = |t: &str| !t.is_empty() && t.bytes().all(|o| o.is_ascii_digit());
    let (mantisse, exposant) = texte.split_once('e').unwrap_or((texte, ""));
    let (entier, decimales) = mantisse.split_once('.').unwrap_or((mantisse, "0"));
    let exposant_juste = exposant.is_empty() || exposant.strip_prefix('-').is_some_and(|e| chiffres(e) && e.len() <= 2);
    if !(chiffres(entier) && chiffres(decimales) && exposant_juste) {
        return None;
    }
    let v: f64 = texte.parse().ok()?;
    (v.is_finite() && (0.0..=1.0).contains(&v)).then_some(v)
}

/// Une clé numérique unique d'une CVE stricte : l'année × 10¹¹ + le numéro. Un numéro de plus de 11 chiffres (7 au
/// plus le 30 nov. 2026) n'a pas de clé : la ligne est écartée.
fn cle(cve: &str) -> Option<u64> {
    let (annee, numero) = cve.strip_prefix("CVE-")?.split_once('-')?;
    let numero = numero.trim_start_matches('0');
    if numero.len() > 11 {
        return None;
    }
    let annee: u64 = annee.parse().ok()?;
    let numero: u64 = if numero.is_empty() { 0 } else { numero.parse().ok()? };
    annee.checked_mul(100_000_000_000)?.checked_add(numero)
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fmt::Write as _;

    pub(crate) const ENTETE: &str = "#model_version:v2026.06.15,score_date:2026-11-30T12:00:22Z\ncve,epss,percentile\n";

    /// Un ensemble de CVE.
    pub(crate) fn ensemble(cves: &[&str]) -> HashSet<String> {
        cves.iter().map(|c| (*c).to_string()).collect()
    }

    /// Un gzip d'un seul membre, comme celui de FIRST.
    pub(crate) fn gzip(contenu: &[u8]) -> Vec<u8> {
        let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        gz.extend(miniz_oxide::deflate::compress_to_vec(contenu, 1));
        gz.extend(crate::archives::crc32::crc32(contenu).to_le_bytes());
        gz.extend(u32::try_from(contenu.len()).unwrap().to_le_bytes());
        gz
    }

    /// Un CSV au format réel de `n` CVE inventées (`CVE-2099-1000000` et suivantes), scores bas et réguliers.
    pub(crate) fn csv_invente(date: &str, n: u32) -> Vec<u8> {
        let mut csv = format!("#model_version:v2026.06.15,score_date:{date}\ncve,epss,percentile\n");
        for i in 0..n {
            writeln!(
                csv,
                "CVE-2099-{},0.0{:04},0.{:05}",
                1_000_000 + i,
                i % 10_000,
                i % 100_000
            )
            .unwrap();
        }
        csv.into_bytes()
    }

    /// Un extrait au format réel (la forme du fichier du 30 nov. 2026 : exposant dans le percentile, percentile
    /// nul, CVE de 4 à 7 chiffres, désordre), avec des CVE et des scores inventés.
    #[test]
    fn extrait_au_format_reel() {
        let csv = format!(
            "{ENTETE}CVE-2099-0001,0.00043,0.12345\nCVE-2098-123456,0.94321,0.99952\nCVE-2099-1234567,0.1,0.95\n\
             CVE-2097-9999,0.00001,2e-05\nCVE-2096-4242,0.0,0.0\nCVE-2099-7777,1.0,1.0\n"
        );
        let demandees = ensemble(&[
            "CVE-2098-123456",
            "CVE-2099-1234567",
            "CVE-2097-9999",
            "CVE-2096-4242",
            "CVE-2000-1111",
        ]);
        for lu in [
            lire_csv(csv.as_bytes(), &demandees),
            lire(&gzip(csv.as_bytes()), &demandees),
        ] {
            let lu = lu.unwrap();
            assert_eq!(lu.date, 1_796_040_022, "2026-11-30T12:00:22Z");
            assert_eq!((lu.lignes, lu.refusees, lu.doublons), (6, 0, 0));
            assert_eq!(lu.scores.len(), 4, "seules les demandées présentes : {:?}", lu.scores);
            assert_eq!(lu.scores["CVE-2098-123456"], 0.94321);
            assert_eq!(lu.scores["CVE-2099-1234567"], 0.1);
            assert_eq!(lu.scores["CVE-2096-4242"], 0.0);
            assert!(!lu.scores.contains_key("CVE-2000-1111"));
        }
        // L'ancienne forme de la date (« +0000 », avant 2024) et un fichier écrit sous Windows (\r\n).
        let ancien = "#model_version:v2023.03.01,score_date:2023-03-26T00:00:00+0000\r\ncve,epss,percentile\r\n\
                      CVE-2099-0001,0.5,0.9\r\n";
        let lu = lire_csv(ancien.as_bytes(), &ensemble(&["CVE-2099-0001"])).unwrap();
        assert_eq!((lu.date, lu.scores["CVE-2099-0001"]), (1_679_788_800, 0.5));
        // Sans retour à la ligne final : la dernière ligne compte.
        let sans_fin = format!("{ENTETE}CVE-2099-0001,0.2,0.9");
        assert_eq!(
            lire_csv(sans_fin.as_bytes(), &ensemble(&["CVE-2099-0001"]))
                .unwrap()
                .scores
                .len(),
            1
        );
    }

    /// Coupé n'importe où entre deux morceaux, le CSV se lit pareil.
    #[test]
    fn morceaux_coupes_n_importe_ou() {
        let csv = csv_invente("2026-11-30T12:00:22Z", 50);
        let demandees = ensemble(&["CVE-2099-1000007", "CVE-2099-1000049"]);
        let entier = lire_csv(&csv, &demandees).unwrap();
        for coupe in 0..csv.len() {
            let mut l = Lecteur::new(&demandees);
            assert!(l.pousser(&csv[..coupe]) && l.pousser(&csv[coupe..]));
            assert_eq!(l.fin().unwrap(), entier, "coupé à {coupe}");
        }
    }

    /// Une bombe : un petit gzip qui donnerait plus de 64 Mio. Refusée, le lecteur ne gardant de chaque ligne que ses
    /// `LIGNE_MAX + 1` premiers octets ; plusieurs membres dont la somme dépasse : refusés aussi.
    #[test]
    fn bombe_gzip_refusee() {
        let mut contenu = ENTETE.as_bytes().to_vec();
        // Une seule ligne géante (sautée sans être gardée) : c'est la borne de l'archive qui arrête la lecture.
        contenu.resize(DECOMPRESSE_MAX + 1, b'x');
        let bombe = gzip(&contenu);
        assert!(bombe.len() < 1 << 20, "{}", bombe.len());
        assert_eq!(lire(&bombe, &HashSet::new()), Err(Illisible::Archive));
        let un_mio = gzip(&vec![b'x'; 1 << 20]);
        let mut membres = gzip(ENTETE.as_bytes());
        for _ in 0..65 {
            membres.extend(&un_mio);
        }
        assert!(membres.len() < 1 << 20);
        // Les lignes trop longues sont écartées en route ; c'est la borne de l'archive qui arrête tout.
        assert_eq!(lire(&membres, &HashSet::new()), Err(Illisible::Archive));
        // Plus de 32 Mio compressés : refusé avant toute lecture.
        assert_eq!(
            lire(&vec![0u8; COMPRESSE_MAX + 1], &HashSet::new()),
            Err(Illisible::TropGrande)
        );
        assert_eq!(
            lire_csv(&vec![b'\n'; DECOMPRESSE_MAX + 1], &HashSet::new()),
            Err(Illisible::TropGrande)
        );
        // Pas du gzip, coupé, abîmé.
        let bon = gzip(&csv_invente("2026-11-30T12:00:22Z", 10));
        assert!(lire(&bon, &HashSet::new()).is_ok());
        assert_eq!(lire(&bon[..bon.len() - 1], &HashSet::new()), Err(Illisible::Archive));
        assert_eq!(
            lire(b"<html>portail Wi-Fi</html>", &HashSet::new()),
            Err(Illisible::Archive)
        );
        let mut abime = bon.clone();
        let n = abime.len();
        abime[n - 6] ^= 1;
        assert_eq!(lire(&abime, &HashSet::new()), Err(Illisible::Archive));
    }

    /// L'en-tête est obligatoire, et la `score_date` aussi : sans eux, toute la liste est illisible.
    #[test]
    fn entete_et_date_obligatoires() {
        let lignes = "CVE-2099-0001,0.5,0.9\n";
        let cas = [
            (format!("cve,epss,percentile\n{lignes}"), Illisible::Entete),
            (format!("{lignes}{lignes}"), Illisible::Entete),
            (String::new(), Illisible::Entete),
            (
                format!("#model_version:v2026.06.15\ncve,epss,percentile\n{lignes}"),
                Illisible::DateManquante,
            ),
            (
                format!("#model_version:v1,score_date\ncve,epss,percentile\n{lignes}"),
                Illisible::DateManquante,
            ),
            (
                format!(
                    "#score_date:2026-11-30T12:00:22Z,score_date:2026-12-30T12:00:22Z\ncve,epss,percentile\n{lignes}"
                ),
                Illisible::DateManquante,
            ),
            (
                format!("#model_version:v1,score_date:hier\ncve,epss,percentile\n{lignes}"),
                Illisible::DateFausse,
            ),
            (
                format!("#model_version:v1,score_date:2026-13-45T00:00:00Z\ncve,epss,percentile\n{lignes}"),
                Illisible::DateFausse,
            ),
            (
                format!("#model_version:v1,score_date:2026-11-30T12:00:22Z\n{lignes}"),
                Illisible::Colonnes,
            ),
            (
                format!(
                    "#model_version:v1,score_date:2026-11-30T12:00:22Z\ncve,epss,percentile{}\n",
                    "x".repeat(60)
                ),
                Illisible::Colonnes,
            ),
            (
                format!("#model_version:v1,score_date:2026-11-30T12:00:22Z\ncve,percentile,epss\n{lignes}"),
                Illisible::Colonnes,
            ),
            (
                "#model_version:v1,score_date:2026-11-30T12:00:22Z\n".to_string(),
                Illisible::Colonnes,
            ),
            (
                format!(
                    "#model_version:{},score_date:2026-11-30T12:00:22Z\ncve,epss,percentile\n",
                    "v".repeat(30)
                ),
                Illisible::Entete,
            ),
            ("<html>portail Wi-Fi</html>".to_string(), Illisible::Entete),
        ];
        for (csv, attendu) in cas {
            assert_eq!(lire_csv(csv.as_bytes(), &HashSet::new()), Err(attendu), "{csv:?}");
            assert_eq!(lire(&gzip(csv.as_bytes()), &HashSet::new()), Err(attendu), "{csv:?}");
        }
        // Des dates que lisent les lecteurs de dates, mais hors de la forme exacte : refusées par le lecteur lui-même.
        for date in [
            "99999-11-30T12:00:22Z",
            "-0001-11-30T12:00:22Z",
            "+2026-11-30T12:00:22Z",
            "2026-11-30t12:00:22z",
            "2026-11-30t12:00:22Z",
            "2026-11-30 12:00:22Z",
            "2026-12-31T23:59:60Z",
            "2026-11-30T12:00:22+0100",
            "2026-11-30T12:00:22+00:00",
            "2026-11-30T12:00:22.5Z",
            "2026-11-30T12:00Z",
            "2020-11-30T12:00:22Z",
            "2101-01-01T00:00:00Z",
            "２026-11-30T12:00:22Z",
            "2026-02-30T12:00:22Z",
        ] {
            let csv = format!("#model_version:v1,score_date:{date}\ncve,epss,percentile\n{lignes}");
            assert_eq!(
                lire_csv(csv.as_bytes(), &HashSet::new()),
                Err(Illisible::DateFausse),
                "{date}"
            );
        }
        for (date, secondes) in [
            ("2021-01-01T00:00:00Z", 1_609_459_200),
            ("2100-12-31T23:59:59+0000", 4_133_980_799),
        ] {
            let csv = format!("#model_version:v1,score_date:{date}\ncve,epss,percentile\n{lignes}");
            assert_eq!(
                lire_csv(csv.as_bytes(), &HashSet::new()).map(|l| l.date),
                Ok(secondes),
                "{date}"
            );
        }
    }

    /// La ligne des colonnes suivie de déchets, coupée au bord d'un morceau ou d'un membre : jamais prise pour elle.
    #[test]
    fn colonnes_suivies_de_dechets_refusees() {
        let entete = "#model_version:v1,score_date:2026-11-30T12:00:22Z\n";
        let dechets = "y".repeat(99);
        // Par le lecteur : la ligne des colonnes dans un morceau, cent octets de plus dans le suivant.
        let vide = HashSet::new();
        let mut l = Lecteur::new(&vide);
        assert!(l.pousser(entete.as_bytes()) && l.pousser(b"cve,epss,percentile"));
        assert!(!l.pousser(format!("{dechets}\n").as_bytes()));
        assert_eq!(l.erreur, Some(Illisible::Colonnes));
        // En deux membres gzip : le premier finit pile après « percentile ».
        let mut gz = gzip(format!("{entete}cve,epss,percentile").as_bytes());
        gz.extend(gzip(format!("{dechets}\nCVE-2099-0001,0.5,0.9\n").as_bytes()));
        assert_eq!(lire(&gz, &vide), Err(Illisible::Colonnes));
        // La même coupure, sans déchets : lue.
        let mut gz = gzip(format!("{entete}cve,epss,percentile").as_bytes());
        gz.extend(gzip(b"\nCVE-2099-0001,0.5,0.9\n"));
        assert_eq!(lire(&gz, &vide).map(|l| l.lignes), Ok(1));
    }

    /// Un score hors de [0, 1], NaN, infini, à virgule, vide : la ligne est écartée ET comptée, jamais lue 0.
    #[test]
    fn scores_fautifs_ecartes_et_comptes() {
        let csv = format!(
            "{ENTETE}CVE-2099-0001,1.5,0.9\nCVE-2099-0002,NaN,0.9\nCVE-2099-0003,-0.1,0.9\nCVE-2099-0004,0,5,0.9\n\
             CVE-2099-0005,inf,0.9\nCVE-2099-0006,,0.9\nCVE-2099-0007,0.5,1.5\nCVE-2099-0008,0.5\n\
             CVE-2099-0009,0.5,NaN\nCVE-2099-0010,0.25,0.5\n"
        );
        let toutes: Vec<String> = (1..=10).map(|i| format!("CVE-2099-{i:04}")).collect();
        let demandees: HashSet<String> = toutes.iter().cloned().collect();
        let lu = lire_csv(csv.as_bytes(), &demandees).unwrap();
        assert_eq!((lu.lignes, lu.refusees), (1, 9));
        assert_eq!(lu.scores.len(), 1, "{:?}", lu.scores);
        assert_eq!(lu.scores["CVE-2099-0010"], 0.25);
        // Hors de la forme stricte, même si `f64` les lit : signe, zéro négatif, point seul d'un côté, blancs (ASCII
        // ou Unicode), exposant positif, majuscule ou trop long, chiffres non ASCII.
        let hors_forme = [
            "-0",
            "-0.0",
            "+0.5",
            ".5",
            "1.",
            " 0.5",
            "0.5 ",
            "\u{a0}0.5",
            "0.5\u{2003}",
            "5e-1x",
            "1e1",
            "1e+0",
            "1E-1",
            "1e-001",
            "1e",
            "1e-",
            "0x1",
            "٠.5",
            "0.5.1",
            "1_0",
            "infinity",
            "1.0e-05e-1",
        ];
        for epss in hors_forme {
            for ligne in [format!("CVE-2099-0001,{epss},0.5"), format!("CVE-2099-0001,0.5,{epss}")] {
                let lu = lire_csv(format!("{ENTETE}{ligne}\n").as_bytes(), &demandees).unwrap();
                assert_eq!((lu.lignes, lu.refusees, lu.scores.len()), (0, 1, 0), "{ligne:?}");
            }
        }
        // La forme stricte : entier, décimales, exposant négatif de un ou deux chiffres (celui des percentiles réels).
        for (texte, valeur) in [
            ("0", 0.0),
            ("1", 1.0),
            ("0.000", 0.0),
            ("0.5", 0.5),
            ("5e-1", 0.5),
            ("2e-05", 2e-5),
        ] {
            assert_eq!(score(texte), Some(valeur), "{texte}");
        }
        assert!(score("0").is_some_and(f64::is_sign_positive));
    }

    /// Une ligne de 65 octets est écartée et comptée ; une de 64 se lit. Une CVE hors forme aussi.
    #[test]
    fn ligne_trop_longue_et_cve_hors_forme() {
        let base = "CVE-2099-0001,0.5,0.";
        let de = |n: usize| format!("{base}{}", "1".repeat(n - base.len()));
        assert_eq!(de(64).len(), 64);
        let csv = format!("{ENTETE}{}\n{}\nCVE-2099-0002,0.5,0.9\n", de(65), de(64));
        let lu = lire_csv(csv.as_bytes(), &ensemble(&["CVE-2099-0001", "CVE-2099-0002"])).unwrap();
        assert_eq!((lu.lignes, lu.refusees), (2, 1));
        // Une ligne géante (plusieurs morceaux) : sautée sans être gardée, la suivante se lit.
        let geante = format!("{ENTETE}CVE-2099-0003,{}\nCVE-2099-0002,0.5,0.9\n", "9".repeat(200_000));
        let lu = lire(&gzip(geante.as_bytes()), &ensemble(&["CVE-2099-0002", "CVE-2099-0003"])).unwrap();
        assert_eq!((lu.lignes, lu.refusees, lu.scores.len()), (1, 1, 1));
        let hors_forme = [
            "CVE-99-0001",
            "CVE-2099-001",
            "CVE-2099-00a1",
            "CVE2099-0001",
            "XYZ-2099-0001",
            "CVE-2099-",
            "CVE-٢٠٩٩-0001",
            "CVE-2099-0001-1",
            "",
        ];
        let csv = hors_forme.iter().fold(String::new(), |mut csv, c| {
            writeln!(csv, "{c},0.5,0.9").unwrap();
            csv
        });
        let lu = lire_csv(format!("{ENTETE}{csv}").as_bytes(), &HashSet::new()).unwrap();
        assert_eq!((lu.lignes, lu.refusees), (0, hors_forme.len() as u64));
        // Dans la liste de FIRST, la forme exacte : ni minuscules, ni blancs, ni zéro de tête au-delà de 4 chiffres (la
        // même CVE écrite autrement), même si `cve_stricte` les reprend pour le catalogue KEV.
        let autrement = [
            "cve-2099-0001",
            "Cve-2099-0001",
            " CVE-2099-0001",
            "CVE-2099-0001\t",
            "CVE-2099-00001",
        ];
        let csv = autrement.iter().fold(String::new(), |mut csv, c| {
            writeln!(csv, "{c},0.5,0.9").unwrap();
            csv
        });
        let lu = lire_csv(format!("{ENTETE}{csv}").as_bytes(), &ensemble(&["CVE-2099-0001"])).unwrap();
        assert_eq!(
            (lu.lignes, lu.refusees, lu.scores.len()),
            (0, autrement.len() as u64, 0)
        );
        let lu = lire_csv(format!("{ENTETE}CVE-2099-10001,0.5,0.9\n").as_bytes(), &HashSet::new()).unwrap();
        assert_eq!((lu.lignes, lu.refusees), (1, 0));
        // La forme stricte, partagée avec le catalogue KEV : rognée, en majuscules.
        assert_eq!(cve_stricte(" cve-2024-3400 ").as_deref(), Some("CVE-2024-3400"));
        assert_eq!(cve_stricte("CVE-2024-340"), None);
    }

    /// 1 000 001 lignes : toute la liste est illisible ; 1 000 000 se lisent.
    #[test]
    fn trop_de_lignes() {
        let pile = csv_invente("2026-11-30T12:00:22Z", u32::try_from(LIGNES_MAX - 2).unwrap());
        let lu = lire_csv(&pile, &HashSet::new()).unwrap();
        assert_eq!(lu.lignes, LIGNES_MAX - 2);
        let mut une_de_trop = pile.clone();
        une_de_trop.extend(b"CVE-2098-0001,0.5,0.9\n");
        assert_eq!(lire_csv(&une_de_trop, &HashSet::new()), Err(Illisible::TropDeLignes));
        // Des lignes vides comptent aussi.
        let mut vides = ENTETE.as_bytes().to_vec();
        vides.extend(vec![b'\n'; usize::try_from(LIGNES_MAX).unwrap()]);
        assert_eq!(lire_csv(&vides, &HashSet::new()), Err(Illisible::TropDeLignes));
    }

    /// Une CVE en double : comptée une fois, et son score le plus haut gardé (jamais le plus bas), dans les deux
    /// ordres : le dernier lu ne gagne pas, le premier non plus.
    #[test]
    fn doublons_comptes_score_le_plus_haut() {
        for lignes in [
            "CVE-2099-0001,0.9,0.9\nCVE-2099-0001,0.0,0.1\nCVE-2099-0001,0.2,0.1\n",
            "CVE-2099-0001,0.0,0.1\nCVE-2099-0001,0.9,0.9\nCVE-2099-0001,0.2,0.1\n",
            "CVE-2099-0001,0.0,0.1\nCVE-2099-0001,0.2,0.1\nCVE-2099-0001,0.9,0.9\n",
        ] {
            let lu = lire_csv(format!("{ENTETE}{lignes}").as_bytes(), &ensemble(&["CVE-2099-0001"])).unwrap();
            assert_eq!((lu.lignes, lu.doublons), (1, 2), "{lignes}");
            assert_eq!(lu.scores["CVE-2099-0001"], 0.9, "{lignes}");
        }
    }

    /// Le vrai fichier de FIRST, donné à la main (`VANGUARD_EPSS_REEL=chemin`) : lu entier, sans refus. La veille de
    /// nuit lit, elle, la vraie copie chaque jour (`canaris::canaris_epss`).
    #[test]
    #[ignore = "vrai fichier de FIRST, à la main : VANGUARD_EPSS_REEL=chemin cargo test -- --ignored vrai_fichier"]
    fn vrai_fichier_si_donne() {
        let Some(chemin) = std::env::var_os("VANGUARD_EPSS_REEL") else {
            return crate::essais::saute("VANGUARD_EPSS_REEL non donné : le chemin du vrai fichier de FIRST");
        };
        let gz = std::fs::read(chemin).unwrap();
        let lu = lire(&gz, &ensemble(&["CVE-2024-3400"])).unwrap();
        // L'en-tête lu : une date de calcul de FIRST, dans la plage acceptée et pas dans le futur.
        let maintenant = chrono::Utc::now().timestamp();
        assert!(
            lu.date > 1_609_459_200 && lu.date <= maintenant,
            "score_date : {}",
            lu.date
        );
        // Au-dessus du plancher de la garde, sans une ligne écartée ni doublée.
        assert!(lu.lignes >= 200_000, "{} lignes", lu.lignes);
        assert_eq!((lu.refusees, lu.doublons), (0, 0));
        // Une CVE connue, exploitée (PAN-OS, KEV) : présente, avec un score dans [0, 1].
        let score = lu.scores.get("CVE-2024-3400").copied();
        assert!(
            score.is_some_and(|s| (0.0..=1.0).contains(&s)),
            "CVE-2024-3400 : {score:?}"
        );
    }
}
