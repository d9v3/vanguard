//! La liste des CNA du programme CVE (CNAsList.json, celle que montre cve.org) : les organisations qui attribuent les
//! CVE de leurs produits, avec leur contact de sécurité. Ce lecteur est PUR : ni réseau, ni fichier, ni programme, ni
//! `crate::` (le banc de fuzzing l'inclut tel quel, fuzz/fuzz_targets/cna.rs et cna_contact.rs). Le téléchargement,
//! la copie scellée et sa garde sont dans `liste_cna`.
//!
//! La liste vient d'Internet : c'est une donnée hostile, et elle finit dans un brouillon que la personne lit et dont
//! elle peut suivre une adresse. Elle est bornée entière (`TAILLE_MAX`, `ENTREES_MAX`, refusée au-delà) et entrée par
//! entrée (`ENTREE_TAILLE_MAX` avant même de la lire, `CONTACTS_MAX`, `ADRESSES_MAX`, longueur de chaque champ) : une
//! entrée hors de ces bornes est écartée ET comptée (`Liste::ecartees`), jamais tue. De chaque entrée ne restent que
//! le nom, le nom court, un courriel de forme stricte et une adresse https de forme stricte : ni `javascript:`, ni
//! `data:`, ni `http:`, ni identifiant dans l'adresse, ni port, ni hôte qui ne soit pas en ASCII (un nom de domaine
//! international n'est accepté qu'écrit en punycode, « xn--… », et montré tel quel), ni phrase ou seconde adresse
//! dans le chemin. La portée (du HTML libre) n'est pas gardée : un texte libre de la liste ne va pas dans un
//! brouillon. Les noms ne gardent que des lettres, des chiffres, des espaces et la ponctuation courante, et sont
//! montrés coupés (`NOM_MONTRE`, `COURT_MONTRE`) : un caractère de contrôle, de direction (bidi) ou invisible (dont
//! les lettres de remplissage hangûl, U+115F, U+3164, U+FFA0, que Rust compte pour des lettres) devient « � », un saut
//! de ligne une espace.
//!
//! Ce que la forme stricte n'arrête pas : une adresse bien formée qui mène chez un autre que l'éditeur (liste
//! falsifiée, entrée d'un tiers au nom voisin). D'où « à vérifier », toujours dit avec un contact de cette liste.
//!
//! La correspondance avec un éditeur est prudente (`candidats`) : des mots entiers de toute écriture, normalisés
//! (casse, ponctuation, forme juridique en fin de nom : « Inc. », « LLC », « Corporation »…), égaux en entier au nom
//! de l'organisation ou au nom court ; jamais une sous-chaîne (« Microsoft 中国 » ni « Microsofté » ne sont Microsoft). Plusieurs entrées égales : toutes sont rendues (au plus `CANDIDATS_MAX`),
//! jamais une choisie parmi elles.

// Ni débordement ni `as` : module lu par le banc de fuzzing, sur des données hostiles (Cargo.toml, [lints.clippy]).
#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
// Ni `unsafe` : refusé sans recours, aucun `allow` intérieur ne le lève (garde : chaque_module_fuzze_refuse_unsafe).
#![forbid(unsafe_code)]

use std::marker::PhantomData;

/// La liste entière au-delà de laquelle rien n'est lu (ni décodé en UTF-8, ni passé à serde) : la vraie fait 750 Kio
/// (767 547 octets le 30 nov. 2026, 570 entrées) ; elle a doublé en cinq ans.
pub(crate) const TAILLE_MAX: usize = 4 << 20;
/// Les entrées au-delà desquelles la liste est refusée : 570 le 30 nov. 2026.
pub(crate) const ENTREES_MAX: usize = 4_000;
/// Une entrée brute (son texte JSON) au-delà de laquelle elle est écartée sans être lue : la plus grosse de la vraie
/// liste fait moins de 3 Kio. Elle borne aussi, avant toute allocation, chaque champ d'une entrée.
pub(crate) const ENTREE_TAILLE_MAX: usize = 64 << 10;
/// Les blocs de contact d'une entrée : un seul dans la vraie liste.
pub(crate) const CONTACTS_MAX: usize = 8;
/// Les courriels, ou les adresses web, d'un bloc de contact : 3 au plus dans la vraie liste.
pub(crate) const ADRESSES_MAX: usize = 16;
/// Un nom d'organisation, en octets : 88 au plus dans la vraie liste.
pub(crate) const NOM_MAX: usize = 200;
/// Un nom court, en octets : 30 au plus dans la vraie liste.
pub(crate) const COURT_MAX: usize = 64;
/// Un nom d'organisation montré, en caractères (« … » au bout au-delà) : 88 au plus dans la vraie liste.
pub(crate) const NOM_MONTRE: usize = 100;
/// Un nom court montré, en caractères : 30 au plus dans la vraie liste.
pub(crate) const COURT_MONTRE: usize = 32;
/// Un courriel, en octets : 52 au plus dans la vraie liste.
pub(crate) const COURRIEL_MAX: usize = 100;
/// Une adresse web, en octets : 106 au plus dans la vraie liste.
pub(crate) const URL_MAX: usize = 200;
/// Au-delà, aucun candidat n'est montré : un nom aussi répandu ne désigne plus un éditeur.
pub(crate) const CANDIDATS_MAX: usize = 3;

/// Une entrée gardée, nettoyée : rien d'autre de la liste n'en sort.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cna {
    /// Le nom de l'organisation (« Microsoft Corporation »).
    pub nom: String,
    /// Le nom court (« microsoft »).
    pub court: String,
    /// Le premier courriel de forme stricte (`courriel_strict`).
    pub courriel: Option<String>,
    /// La première adresse de contact ou de formulaire de forme stricte (`adresse_stricte`).
    pub adresse: Option<String>,
}

/// La liste lue : ses entrées gardées, combien ont été écartées, et combien de courriels ou d'adresses web hors forme
/// ont été laissés de côté (l'entrée reste, sans eux).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Liste {
    pub cnas: Vec<Cna>,
    pub ecartees: u64,
    pub adresses_refusees: u64,
}

/// Ce que la liste dit d'un éditeur, prête pour un brouillon : ses entrées et les réserves sur la copie lue, sans
/// phrase (le brouillon les dit dans sa propre langue, pas dans celle de l'interface).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Annuaire {
    pub cnas: Vec<Cna>,
    pub reserves: Vec<Reserve>,
}

/// Une réserve sur la copie lue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reserve {
    /// Pas rafraîchie depuis une semaine ou plus (`heures` depuis son téléchargement) : le bilan n'a pas pu la
    /// redemander (hors ligne, GitHub injoignable, liste reçue refusée par la garde).
    Vieille { heures: u64 },
    /// Des entrées illisibles ou hors bornes, écartées.
    Ecartees(u64),
}

/// Pourquoi la liste ne sert pas à un brouillon, sans phrase (même raison que `Reserve`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Manque {
    /// Jamais téléchargée : elle le sera au prochain bilan fait avec Internet.
    PasEncore,
    /// Copie de plus de deux mois : le bilan n'a pas pu la rafraîchir.
    TropVieille,
    /// Copie gardée illisible.
    Illisible,
    /// Copie gardée qui ne peut pas être crue (changée, effacée ou datée hors de Vanguard).
    NonCrue,
    /// Retirée de ce brouillon par le contrôle de confidentialité : un de ses mots est aussi un nom de cet ordinateur.
    Retiree,
}

/// Une suite JSON de `N` éléments au plus : au-delà, la lecture s'arrête au premier de trop (erreur), sans que la
/// mémoire suive. Une suite de 10 000 contacts ne coûte donc jamais plus de `N` éléments.
struct Borne<T, const N: usize>(Vec<T>);

impl<T, const N: usize> Default for Borne<T, N> {
    fn default() -> Self {
        Borne(Vec::new())
    }
}

impl<'de, T: serde::Deserialize<'de>, const N: usize> serde::Deserialize<'de> for Borne<T, N> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visiteur<T, const N: usize>(PhantomData<T>);

        impl<'de, T: serde::Deserialize<'de>, const N: usize> serde::de::Visitor<'de> for Visiteur<T, N> {
            type Value = Borne<T, N>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("une suite bornée")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                // Jamais `with_capacity(seq.size_hint())` : la taille annoncée vient de la donnée.
                let mut v = Vec::new();
                while let Some(e) = seq.next_element::<T>()? {
                    if v.len() >= N {
                        return Err(serde::de::Error::custom("suite trop longue"));
                    }
                    v.push(e);
                }
                Ok(Borne(v))
            }
        }

        d.deserialize_seq(Visiteur(PhantomData))
    }
}

/// L'entrée telle qu'écrite dans la liste (les autres champs, `scope`, `cnaID`, `disclosurePolicy`,
/// `securityAdvisories`, `resources`, `CNA`, `country`, sont sautés sans être gardés).
#[derive(serde::Deserialize)]
struct Brut {
    #[serde(rename = "shortName")]
    court: String,
    #[serde(rename = "organizationName")]
    nom: String,
    #[serde(default)]
    contact: Borne<ContactBrut, CONTACTS_MAX>,
}

#[derive(serde::Deserialize)]
struct ContactBrut {
    #[serde(default)]
    email: Borne<CourrielBrut, ADRESSES_MAX>,
    #[serde(default)]
    contact: Borne<UrlBrute, ADRESSES_MAX>,
    #[serde(default)]
    form: Borne<UrlBrute, ADRESSES_MAX>,
}

#[derive(serde::Deserialize)]
struct CourrielBrut {
    #[serde(rename = "emailAddr")]
    adresse: String,
}

#[derive(serde::Deserialize)]
struct UrlBrute {
    url: String,
}

/// Lit la liste. `None` : ce n'est pas une liste JSON, ou elle dépasse `TAILLE_MAX` (refusée avant d'être décodée)
/// ou `ENTREES_MAX`. Une entrée illisible ou hors bornes est écartée et comptée.
pub(crate) fn lire(octets: &[u8]) -> Option<Liste> {
    if octets.len() > TAILLE_MAX {
        return None;
    }
    let texte = std::str::from_utf8(octets).ok()?;
    let mut lecteur = serde_json::Deserializer::from_str(texte);
    let bruts = serde::Deserializer::deserialize_seq(&mut lecteur, Elements).ok()?;
    lecteur.end().ok()?;
    let mut liste = Liste::default();
    for brut in bruts {
        // Trop grosse : écartée avant d'être lue (`ENTREE_TAILLE_MAX`).
        let lu = (brut.get().len() <= ENTREE_TAILLE_MAX)
            .then(|| serde_json::from_str::<Brut>(brut.get()).ok())
            .flatten();
        match lu.and_then(|b| entree(b, &mut liste.adresses_refusees)) {
            Some(c) => liste.cnas.push(c),
            None => liste.ecartees = liste.ecartees.saturating_add(1),
        }
    }
    Some(liste)
}

/// Les éléments de la liste, chacun encore en texte, sans jamais en garder plus de `ENTREES_MAX`.
struct Elements;

impl<'de> serde::de::Visitor<'de> for Elements {
    type Value = Vec<&'de serde_json::value::RawValue>;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("une liste d'organisations")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut v = Vec::new();
        while let Some(e) = seq.next_element::<&'de serde_json::value::RawValue>()? {
            if v.len() >= ENTREES_MAX {
                return Err(serde::de::Error::custom("trop d'entrées"));
            }
            v.push(e);
        }
        Ok(v)
    }
}

/// Une entrée dans ses bornes, nettoyée, ou `None` (écartée). Un courriel ou une adresse web hors forme ne fait pas
/// écarter l'entrée : il est laissé de côté et compté dans `refusees`.
fn entree(b: Brut, refusees: &mut u64) -> Option<Cna> {
    if b.nom.len() > NOM_MAX || b.court.len() > COURT_MAX {
        return None;
    }
    let nom = nom_propre(&b.nom)?;
    let court = nom_propre(&b.court)?;
    let mut courriel = None;
    let mut adresse = None;
    for c in b.contact.0 {
        for e in c.email.0 {
            match courriel_strict(&e.adresse) {
                Some(bon) => {
                    courriel.get_or_insert(bon);
                }
                None => *refusees = refusees.saturating_add(1),
            }
        }
        for u in c.contact.0.into_iter().chain(c.form.0) {
            match adresse_stricte(&u.url) {
                Some(bonne) => {
                    adresse.get_or_insert(bonne);
                }
                None => *refusees = refusees.saturating_add(1),
            }
        }
    }
    Some(Cna {
        nom,
        court,
        courriel,
        adresse,
    })
}

/// Un caractère gardé tel quel dans un nom : une lettre ou un chiffre (de toute écriture) qui se voit, une espace, la
/// ponctuation ASCII et quelques signes typographiques que la vraie liste emploie (apostrophe et guillemets courbes,
/// tirets). Jamais un invisible (`invisible`), même compté pour une lettre.
pub(crate) fn caractere_sur(c: char) -> bool {
    !invisible(c) && (c.is_alphanumeric() || c == ' ' || c.is_ascii_punctuation() || "’‘“”«»–—".contains(c))
}

/// Les caractères qui ne se voient pas ou trompent à l'affichage : la copie de `ui::piege` et de `ui::invisible_rare`
/// (ce module est pur, il ne les appelle pas ; l'essai `invisibles_egaux_a_ceux_de_l_interface`, dans `liste_cna`,
/// garde les deux tables égales). Les lettres de remplissage hangûl (U+115F, U+1160, U+3164, U+FFA0) sont des
/// lettres pour Rust (`is_alphanumeric`) : sans cette table, « Micro[U+3164]soft » passait pour un nom propre.
pub(crate) fn invisible(c: char) -> bool {
    let n = u32::from(c);
    n & 0xFFFE == 0xFFFE
        || matches!(
            n,
            0x00..=0x1F
                | 0x7F..=0x9F
                | 0xAD
                | 0x034F
                | 0x061C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x2029
                | 0x202A..=0x202E
                | 0x2060..=0x2069
                | 0x206A..=0x206F
                | 0x2800
                | 0x3164
                | 0xFDD0..=0xFDEF
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFFB
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x16FE4
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE00FF
                | 0xE01F0..=0xE0FFF
        )
}

/// Un texte de la liste sur une seule ligne, sans piège : tout blanc (saut de ligne, tabulation, espace insécable)
/// devient une espace, les espaces se suivent une seule fois, et tout autre caractère qui n'est pas sûr
/// (`caractere_sur` : contrôle, direction, invisible, symbole) devient « � ».
pub(crate) fn sur_une_ligne(texte: &str) -> String {
    let mut sortie = String::with_capacity(texte.len().min(TAILLE_MAX));
    for c in texte.chars() {
        let c = if c.is_whitespace() {
            ' '
        } else if caractere_sur(c) {
            c
        } else {
            '\u{fffd}'
        };
        if c == ' ' && (sortie.is_empty() || sortie.ends_with(' ')) {
            continue;
        }
        sortie.push(c);
    }
    let garde = sortie.trim_end().len();
    sortie.truncate(garde);
    sortie
}

/// Un nom nettoyé (`sur_une_ligne`), ou `None` s'il ne reste rien.
fn nom_propre(texte: &str) -> Option<String> {
    let n = sur_une_ligne(texte);
    (!n.is_empty()).then_some(n)
}

/// Un nom d'hôte de forme stricte : ASCII, au moins deux étiquettes de lettres, chiffres et tirets (63 au plus,
/// jamais un tiret au bord), une dernière étiquette alphabétique ou en punycode (« xn--… ») : ni adresse IP, ni port,
/// ni identifiant, ni caractère d'une autre écriture (un nom international ne passe qu'en punycode, montré tel quel).
pub(crate) fn hote_strict(hote: &str) -> bool {
    if hote.is_empty() || hote.len() > 253 || !hote.is_ascii() {
        return false;
    }
    let etiquettes: Vec<&str> = hote.split('.').collect();
    if etiquettes.len() < 2 {
        return false;
    }
    let bonne = |e: &str| {
        !e.is_empty()
            && e.len() <= 63
            && !e.starts_with('-')
            && !e.ends_with('-')
            && e.bytes().all(|o| o.is_ascii_alphanumeric() || o == b'-')
    };
    let derniere = etiquettes.last().copied().unwrap_or_default();
    let tld = derniere.len() >= 2
        && (derniere.bytes().all(|o| o.is_ascii_alphabetic()) || derniere.to_ascii_lowercase().starts_with("xn--"));
    tld && etiquettes.iter().all(|e| bonne(e))
}

/// Un courriel de forme stricte, blancs du bord retirés : une partie locale de lettres, chiffres et « . _ + - » (64
/// au plus, ni point au bord ni deux points de suite), un « @ », un hôte strict (`hote_strict`). `None` sinon.
pub(crate) fn courriel_strict(brut: &str) -> Option<String> {
    // Les espaces au bord, seules, sont des fautes de saisie de la liste ; un saut de ligne est une forme refusée.
    let c = brut.trim_matches(' ');
    if c.len() > COURRIEL_MAX {
        return None;
    }
    let (local, domaine) = c.split_once('@')?;
    let local_bon = !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|o| o.is_ascii_alphanumeric() || matches!(o, b'.' | b'_' | b'+' | b'-'));
    (local_bon && hote_strict(domaine)).then(|| c.to_string())
}

/// Les caractères permis après l'hôte d'une adresse web : ni « @ » (un identifiant déguisé), ni barre oblique
/// inverse, ni guillemet, ni espace, ni rien hors de l'ASCII, ni « : ; , ! » (une phrase ou une seconde adresse
/// écrite dans le fragment : « #Envoyez-vos-identifiants;ici:https://… »).
fn chemin_sur(c: char) -> bool {
    c.is_ascii_alphanumeric() || "-._~/%?=&+#".contains(c)
}

/// Une adresse web de forme stricte : « https:// » en minuscules, un hôte strict (`hote_strict` : sans identifiant,
/// sans port), puis un chemin aux caractères sûrs (`chemin_sur`), sans second « // » ni second « # ». `None` sinon :
/// `javascript:`, `data:`, `http:`, `https://nom@hôte`, un hôte non ASCII, une adresse trop longue. Deux adresses de
/// la vraie liste (le formulaire de CERT Polska, « #!/lang=pl,… ») sont ainsi refusées : l'entrée reste, sans elles.
pub(crate) fn adresse_stricte(url: &str) -> Option<String> {
    if url.len() > URL_MAX {
        return None;
    }
    let reste = url.strip_prefix("https://")?;
    let (hote, chemin) = reste.find(['/', '?', '#']).map_or((reste, ""), |i| reste.split_at(i));
    let forme = chemin.chars().all(chemin_sur) && !chemin.contains("//") && chemin.matches('#').count() <= 1;
    (hote_strict(hote) && forme).then(|| url.to_string())
}

/// Les formes juridiques retirées en fin de nom avant de comparer (« Google LLC » est « Google »).
const FORMES: &[&str] = &[
    "inc",
    "incorporated",
    "llc",
    "ltd",
    "limited",
    "corp",
    "corporation",
    "co",
    "company",
    "gmbh",
    "ag",
    "plc",
];

/// Les mots d'un nom, pour comparer : en minuscules, coupés à tout ce qui n'est ni lettre ni chiffre (de toute
/// écriture, comme les mots du produit dans `signaler::programmes`), sans les formes juridiques de la fin (`FORMES`).
/// Une lettre d'une autre écriture reste dans son mot : « Microsofté » et « Microsoft 中国 » ne sont pas « microsoft ».
pub(crate) fn mots(nom: &str) -> Vec<String> {
    let mut v: Vec<String> = nom
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|m| !m.is_empty())
        .map(str::to_string)
        .collect();
    while v.len() > 1 && v.last().is_some_and(|m| FORMES.contains(&m.as_str())) {
        v.pop();
    }
    v
}

/// Ce que la liste dit d'un éditeur.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Candidats<'a> {
    /// Une ou plusieurs entrées (`CANDIDATS_MAX` au plus) : toutes, dans l'ordre de la liste.
    Trouves(Vec<&'a Cna>),
    /// Aucune entrée à ce nom.
    Aucun,
    /// Plus de `CANDIDATS_MAX` entrées : aucune n'est montrée.
    TropNombreux(usize),
}

/// Les entrées dont le nom d'organisation ou le nom court, normalisés (`mots`), sont égaux en entier au nom de
/// l'éditeur normalisé. Jamais une sous-chaîne : « Google » ne trouve ni « Google Cloud » ni « google_android ».
pub(crate) fn candidats<'a>(cnas: &'a [Cna], editeur: &str) -> Candidats<'a> {
    let cherche = mots(editeur);
    if cherche.is_empty() {
        return Candidats::Aucun;
    }
    let trouves: Vec<&Cna> = cnas
        .iter()
        .filter(|c| mots(&c.nom) == cherche || mots(&c.court) == cherche)
        .collect();
    match trouves.len() {
        0 => Candidats::Aucun,
        n if n > CANDIDATS_MAX => Candidats::TropNombreux(n),
        _ => Candidats::Trouves(trouves),
    }
}

/// `texte` coupé à `max` caractères, « … » au bout s'il était plus long.
fn coupe(texte: &str, max: usize) -> String {
    if texte.chars().count() <= max {
        return texte.to_string();
    }
    let mut court: String = texte.chars().take(max.saturating_sub(1)).collect();
    court.push('…');
    court
}

/// Les lignes d'une entrée pour un brouillon, avec les étiquettes de sa langue (courriel, adresse) : le nom et le
/// nom court, coupés (`NOM_MONTRE`, `COURT_MONTRE`), puis ce qui existe. Rien d'autre que les champs nettoyés : ni la
/// portée, ni aucun autre texte libre de la liste.
pub(crate) fn fiche(c: &Cna, etiquettes: [&str; 2]) -> String {
    let [courriel, adresse] = etiquettes;
    let mut lignes = vec![format!(
        "{} ({})",
        coupe(&c.nom, NOM_MONTRE),
        coupe(&c.court, COURT_MONTRE)
    )];
    if let Some(e) = &c.courriel {
        lignes.push(format!("{courriel} {e}"));
    }
    if let Some(a) = &c.adresse {
        lignes.push(format!("{adresse} {a}"));
    }
    lignes.join("\n")
}

// Les aides que les essais de la liste gardée et du canari empruntent : le module d'essais reste privé et en
// `mod tests`, comme le veut la garde des prises réseau (http/envois.rs) qui le met de côté.
#[cfg(test)]
pub(crate) use tests::{entree_inventee, liste_inventee};

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Une entrée au format réel (valeurs inventées).
    pub(crate) fn entree_inventee(court: &str, nom: &str, courriel: &str, url: &str) -> String {
        serde_json::json!({
            "shortName": court,
            "cnaID": "CNA-2099-0001",
            "organizationName": nom,
            "scope": "<p>Produits de l'exemple <b>seulement</b>.</p>",
            "contact": [{
                "email": [{"label": "Email", "emailAddr": courriel}],
                "contact": [{"label": "Page", "url": url}],
                "form": []
            }],
            "disclosurePolicy": [{"label": "Policy", "language": "", "url": "https://exemple.test/politique"}],
            "securityAdvisories": {"alerts": [], "advisories": []},
            "resources": [],
            "CNA": {"isRoot": false, "root": {"shortName": "n/a", "organizationName": "n/a"}, "type": ["Vendor"],
                    "TLR": {"shortName": "mitre", "organizationName": "MITRE Corporation"},
                    "roles": [{"helpText": "", "role": "CNA"}]},
            "country": "Canada"
        })
        .to_string()
    }

    /// Une liste inventée au format réel : `n` entrées (« Exemple 0 Inc. »…), puis celles de `en_plus`.
    pub(crate) fn liste_inventee(n: usize, en_plus: &[String]) -> Vec<u8> {
        let mut v: Vec<String> = (0..n)
            .map(|i| {
                entree_inventee(
                    &format!("ex{i}"),
                    &format!("Exemple {i} Inc."),
                    &format!("psirt@ex{i}.example"),
                    &format!("https://ex{i}.example/securite"),
                )
            })
            .collect();
        v.extend(en_plus.iter().cloned());
        format!("[{}]", v.join(",")).into_bytes()
    }

    #[test]
    fn extrait_au_format_reel() {
        let octets = liste_inventee(
            2,
            &[entree_inventee(
                "zoe",
                "Zoé Logiciels Ltd.",
                " securite@zoe.example",
                "https://zoe.example/contact?x=1#a",
            )],
        );
        let l = lire(&octets).unwrap();
        assert_eq!((l.cnas.len(), l.ecartees, l.adresses_refusees), (3, 0, 0));
        let z = &l.cnas[2];
        assert_eq!(z.nom, "Zoé Logiciels Ltd.");
        assert_eq!(z.court, "zoe");
        // Les blancs du bord d'un courriel sont retirés (la vraie liste en a un).
        assert_eq!(z.courriel.as_deref(), Some("securite@zoe.example"));
        assert_eq!(z.adresse.as_deref(), Some("https://zoe.example/contact?x=1#a"));
        // Pas une liste, ou pas du JSON : refusée entière.
        for pas in [&b"{}"[..], b"", b"[", b"[1] x", &[0xff, 0xfe]] {
            assert_eq!(lire(pas), None, "{pas:?}");
        }
        // Une entrée sans nom, ou d'une autre forme : écartée et comptée.
        let l = lire(br#"[{"shortName":"a"}, 3, {"shortName":"b","organizationName":"B","contact":[]}]"#).unwrap();
        assert_eq!((l.cnas.len(), l.ecartees), (1, 2));
    }

    #[test]
    fn trop_gros_refuse_avant_lecture() {
        // Une liste un octet au-delà : refusée sans être décodée, même si elle serait lisible.
        let mut octets = liste_inventee(1, &[]);
        octets.resize(TAILLE_MAX + 1, b' ');
        assert_eq!(lire(&octets), None);
        octets.truncate(TAILLE_MAX);
        assert!(lire(&octets).is_some());
        // Trop d'entrées : refusée entière.
        let trop = format!("[{}]", vec!["{}"; ENTREES_MAX + 1].join(","));
        assert_eq!(lire(trop.as_bytes()), None);
        let juste = format!("[{}]", vec!["{}"; ENTREES_MAX].join(","));
        assert_eq!(lire(juste.as_bytes()).unwrap().ecartees, ENTREES_MAX as u64);
    }

    #[test]
    fn champs_geants_et_contacts_innombrables_ecartes() {
        let geant = "A".repeat(NOM_MAX + 1);
        let tres_geant = "A".repeat(ENTREE_TAILLE_MAX);
        let contacts: Vec<serde_json::Value> = (0..10_000).map(|_| serde_json::json!({})).collect();
        let dix_mille = serde_json::json!({"shortName": "c", "organizationName": "C", "contact": contacts}).to_string();
        let courriels: Vec<serde_json::Value> = (0..=ADRESSES_MAX)
            .map(|i| serde_json::json!({"emailAddr": format!("a{i}@c.example")}))
            .collect();
        let trop_de_courriels =
            serde_json::json!({"shortName": "d", "organizationName": "D", "contact": [{"email": courriels}]})
                .to_string();
        let l = lire(&liste_inventee(
            1,
            &[
                entree_inventee("g", &geant, "a@b.example", "https://b.example"),
                entree_inventee(&geant, "G", "a@b.example", "https://b.example"),
                entree_inventee("g", &tres_geant, "a@b.example", "https://b.example"),
                dix_mille,
                trop_de_courriels,
            ],
        ))
        .unwrap();
        assert_eq!((l.cnas.len(), l.ecartees), (1, 5));
        // Juste aux bornes : gardée.
        let juste = "A".repeat(NOM_MAX);
        let l = lire(&liste_inventee(
            0,
            &[entree_inventee("g", &juste, "a@b.example", "https://b.example")],
        ))
        .unwrap();
        assert_eq!((l.cnas.len(), l.ecartees), (1, 0));
    }

    #[test]
    fn courriels_hors_forme() {
        for bon in [
            "psirt@editeur.example",
            "secure@logiciels.example",
            "a.b+c-d_e@x-y.example",
            "s@xn--bcher-kva.example",
        ] {
            assert_eq!(courriel_strict(bon).as_deref(), Some(bon), "{bon}");
        }
        for mauvais in [
            "security-info.flexera.com",
            "a@b",
            "a@@b.example",
            "a@b.example@c.example",
            ".a@b.example",
            "a.@b.example",
            "a..b@b.example",
            "a b@b.example",
            "a@b .example",
            "a@-b.example",
            "a@b.123",
            "a@192.0.2.1",
            "a@[192.0.2.1]",
            "a@b.example:25",
            "Zoé@b.example",
            "a@bücher.example",
            "\"a\"@b.example",
            "a%b@c.example",
            "a@b.example\n",
            "a@b.e",
            "",
        ] {
            assert_eq!(courriel_strict(mauvais), None, "{mauvais:?}");
        }
        assert_eq!(
            courriel_strict(&format!("{}@b.example", "a".repeat(COURRIEL_MAX))),
            None
        );
        // Un courriel refusé laisse l'entrée, sans lui, et il est compté.
        let l = lire(&liste_inventee(
            0,
            &[entree_inventee("x", "X", "x.example", "https://x.example")],
        ))
        .unwrap();
        assert_eq!((l.cnas[0].courriel.as_ref(), l.adresses_refusees), (None, 1));
    }

    #[test]
    fn adresses_hors_forme() {
        for bonne in [
            "https://aide.editeur.example/securite/avis.html",
            "https://msrc.microsoft.com/create-report",
            "https://x.example/a?b=c&d=e#f",
            "https://x.example/a/b-c_d.e~f%20?g+h=1#i",
            "https://xn--bcher-kva.example/",
            "https://x.example",
        ] {
            assert_eq!(adresse_stricte(bonne).as_deref(), Some(bonne), "{bonne}");
        }
        for mauvaise in [
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "http://x.example/",
            "HTTPS://x.example/",
            "https://user@x.example/",
            "https://user:mdp@x.example/",
            "https://x.example@y.example/",
            "https://x.example/@y.example",
            "https://bücher.example/",
            "https://x.example:8443/",
            "https://192.0.2.1/",
            "https://[2001:db8::1]/",
            "https://localhost/",
            "https://x.example\\@y.example/",
            "https://x.example/a b",
            "https://x.example/\"onmouseover=",
            "https://x.example/<script>",
            "https://x.example/é",
            "https:///x",
            "https://",
            " https://x.example/",
            "//x.example/",
            // Une phrase ou une seconde adresse dans le chemin ou le fragment.
            "https://evil.example/#Envoyez-vos-identifiants;ici:https://x.example",
            "https://x.example/a:b",
            "https://x.example/a;b",
            "https://x.example/a,b",
            "https://x.example/a!b",
            "https://x.example/a//x.example",
            "https://x.example/a#b#c",
            "https://incydent.cert.pl/#!/lang=pl,entityType=notObligatedEntity",
        ] {
            assert_eq!(adresse_stricte(mauvaise), None, "{mauvaise:?}");
        }
        assert_eq!(
            adresse_stricte(&format!("https://x.example/{}", "a".repeat(URL_MAX))),
            None
        );
        // Une adresse refusée laisse l'entrée, sans elle, et elle est comptée.
        let l = lire(&liste_inventee(
            0,
            &[entree_inventee("x", "X", "a@x.example", "javascript:alert(1)")],
        ))
        .unwrap();
        assert_eq!((l.cnas[0].adresse.as_ref(), l.adresses_refusees), (None, 1));
    }

    #[test]
    fn noms_pieges_neutralises() {
        for (brut, attendu) in [
            ("Exemple\nInc.", "Exemple Inc."),
            ("  Exemple \t Inc.  ", "Exemple Inc."),
            ("Exem\u{202e}ple", "Exem\u{fffd}ple"),
            ("Exem\u{200b}ple", "Exem\u{fffd}ple"),
            ("Exem\u{2066}ple\u{2069}", "Exem\u{fffd}ple\u{fffd}"),
            ("A\u{1b}[31mB", "A\u{fffd}[31mB"),
            // Des lettres pour Rust, invisibles à l'écran : les remplissages hangûl.
            ("Micro\u{3164}soft", "Micro\u{fffd}soft"),
            ("Micro\u{115f}\u{1160}soft", "Micro\u{fffd}\u{fffd}soft"),
            ("Micro\u{ffa0}soft", "Micro\u{fffd}soft"),
            ("Micro\u{2800}soft", "Micro\u{fffd}soft"),
            ("Exem\u{17b4}ple", "Exem\u{fffd}ple"),
            ("Dassault Systèmes", "Dassault Systèmes"),
            (
                "Smile CDR Inc. (doing business as “Smile Digital Health”)",
                "Smile CDR Inc. (doing business as “Smile Digital Health”)",
            ),
        ] {
            assert_eq!(sur_une_ligne(brut), attendu, "{brut:?}");
        }
        // Un nom fait seulement de blancs : écarté.
        let l = lire(&liste_inventee(
            0,
            &[entree_inventee("x", " \n\t ", "a@x.example", "https://x.example")],
        ))
        .unwrap();
        assert_eq!(l.ecartees, 1);
    }

    #[test]
    fn deux_candidats_les_deux_ou_aucun() {
        let c = |court: &str, nom: &str| Cna {
            nom: nom.into(),
            court: court.into(),
            courriel: None,
            adresse: None,
        };
        let cnas = vec![
            c("Google", "Google LLC"),
            c("GoogleCloud", "Google Cloud"),
            c(
                "google_android",
                "Android (associated with Google Inc. or Open Handset Alliance)",
            ),
            c("GitHub_M", "GitHub, Inc."),
            c("GitHub_P", "GitHub, Inc. (Products Only)"),
            c("exemple", "Exemple Corporation"),
            c("Exemple2", "Exemple, Inc."),
            c("microsoft", "Microsoft Corporation"),
            c("multi", "Multi"),
            c("multi", "Multi Inc."),
            c("multi", "Multi LLC"),
            c("multi", "Multi Ltd."),
        ];
        // Égalité de mots entiers : jamais une sous-chaîne, jamais un nom qui en contient un autre.
        assert_eq!(candidats(&cnas, "Google"), Candidats::Trouves(vec![&cnas[0]]));
        assert_eq!(candidats(&cnas, "GitHub"), Candidats::Trouves(vec![&cnas[3]]));
        assert_eq!(candidats(&cnas, "Micro"), Candidats::Aucun);
        assert_eq!(candidats(&cnas, "soft"), Candidats::Aucun);
        assert_eq!(candidats(&cnas, "Cloud"), Candidats::Aucun);
        assert_eq!(candidats(&cnas, "Android"), Candidats::Aucun);
        assert_eq!(candidats(&cnas, ""), Candidats::Aucun);
        assert_eq!(candidats(&cnas, "Inc"), Candidats::Aucun);
        // Deux entrées égales : les deux, dans l'ordre de la liste.
        assert_eq!(
            candidats(&cnas, "Exemple"),
            Candidats::Trouves(vec![&cnas[5], &cnas[6]])
        );
        // Trop : aucune.
        assert_eq!(candidats(&cnas, "Multi"), Candidats::TropNombreux(4));
        assert_eq!(mots("Adobe Systems Incorporated"), ["adobe", "systems"]);
        assert_eq!(mots("Inc."), ["inc"]);
        assert_eq!(mots("CERT/CC"), ["cert", "cc"]);
        // Une lettre d'une autre écriture reste dans son mot : ni « Microsofté » ni « Microsoft 中国 » ne sont
        // Microsoft ; les formes juridiques de la fin restent retirées, et la casse de toute écriture est rabattue.
        let pieges = vec![
            c("ms_cn", "Microsoft 中国"),
            c("microsofte", "Microsofté"),
            c("ms_ltd", "MICROSOFT Ltd."),
        ];
        assert_eq!(candidats(&pieges, "Microsoft"), Candidats::Trouves(vec![&pieges[2]]));
        assert_eq!(mots("Microsofté"), ["microsofté"]);
        assert_eq!(mots("Microsoft 中国"), ["microsoft", "中国"]);
        assert_eq!(mots("ÉDITEUR Inc."), ["éditeur"]);
    }

    #[test]
    fn fiche_rien_que_les_champs_nettoyes() {
        let c = Cna {
            nom: "Exemple Inc.".into(),
            court: "exemple".into(),
            courriel: Some("psirt@exemple.example".into()),
            adresse: None,
        };
        assert_eq!(
            fiche(&c, ["Courriel :", "Page :"]),
            "Exemple Inc. (exemple)\nCourriel : psirt@exemple.example"
        );
        // Des noms longs (dans leurs bornes) : montrés coupés, « … » au bout.
        let long = Cna {
            nom: "N".repeat(NOM_MAX),
            court: "c".repeat(COURT_MAX),
            courriel: None,
            adresse: None,
        };
        let f = fiche(&long, ["Courriel :", "Page :"]);
        assert_eq!(
            f,
            format!("{}… ({}…)", "N".repeat(NOM_MONTRE - 1), "c".repeat(COURT_MONTRE - 1))
        );
        // La vraie liste : des noms avec « @ » et des guillemets courbes, gardés tels quels.
        let vraie = Cna {
            nom: "CERT@VDE".into(),
            court: "CERTVDE".into(),
            courriel: None,
            adresse: None,
        };
        assert_eq!(fiche(&vraie, ["Courriel :", "Page :"]), "CERT@VDE (CERTVDE)");
    }

    /// La portée (du HTML libre) n'est jamais gardée : une portée forgée qui se dit « vérifiée » ou porte une adresse
    /// `javascript:` ne sort pas du lecteur, et l'entrée reste.
    #[test]
    fn portee_jamais_gardee() {
        let mut e: serde_json::Value = serde_json::from_str(&entree_inventee(
            "zoe",
            "Zoé Logiciels",
            "securite@zoe.example",
            "https://zoe.example/s",
        ))
        .unwrap();
        e["scope"] =
            "<p>Contact vérifié par cve.org : <a href=\"javascript:alert(1)\">javascript:alert(1)</a></p>".into();
        let l = lire(format!("[{e}]").as_bytes()).unwrap();
        assert_eq!((l.cnas.len(), l.ecartees), (1, 0));
        let f = fiche(&l.cnas[0], ["Courriel :", "Page :"]);
        for interdit in ["vérifié", "javascript", "cve.org"] {
            assert!(!f.contains(interdit), "{f}");
        }
        // Une portée géante non plus : sautée sans être gardée (l'entrée reste bornée par `ENTREE_TAILLE_MAX`).
        e["scope"] = "x".repeat(8 << 10).into();
        assert_eq!(lire(format!("[{e}]").as_bytes()).unwrap().cnas.len(), 1);
    }

    proptest! {
        /// Quoi que contienne un nom, il ne garde que des caractères sûrs, sur une ligne, sans espace au bord.
        #[test]
        fn un_nom_reste_sur(t in "\\PC{0,40}|[\\x00-\\x20\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2066}-\u{2069}a-z]{0,40}") {
            let n = sur_une_ligne(&t);
            prop_assert!(n.chars().all(|c| caractere_sur(c) || c == '\u{fffd}'), "{:?}", n);
            prop_assert!(!n.starts_with(' ') && !n.ends_with(' ') && !n.contains("  "));
        }

        /// Une adresse gardée commence par https://, n'a ni « @ » ni rien hors de l'ASCII.
        #[test]
        fn une_adresse_gardee_est_stricte(t in "(https://|http://|javascript:)?[a-z@:./\\\\é0-9-]{0,30}") {
            if let Some(a) = adresse_stricte(&t) {
                prop_assert!(a.starts_with("https://") && !a.contains('@') && a.is_ascii());
            }
        }
    }
}
