//! Les règles de polkit trop larges : un fichier .rules qui rend polkit.Result.YES (ou « yes ») sans condition sur
//! l'action, le groupe ou le compte donne cette action à tout programme local, sans mot de passe. Les règles sont du
//! JavaScript : une petite analyse bornée les lit, sans les exécuter.
//!
//! Le découpage suit le moteur sur ce qui change le sens : fins de ligne de l'ECMAScript (\n, \r, U+2028, U+2029),
//! commentaires, textes avec leurs échappements décodés, motifs. Une forme qu'il ne sait pas trancher (« / » après
//! « } » ou « ) », gabarit « ${ », « \ » hors d'un texte, commentaire HTML) rend le fichier non vérifié.
//!
//! Un oui ne compte que sous la forme `return polkit.Result.YES` ou `return "yes"` (aussi dans les deux branches
//! d'un « ? : »), dans la fonction passée à polkit.addRule. Il est jugé par ses conditions : les « if », « else »,
//! « switch » qui l'entourent et les gardes (« if (action.id != …) return; » avant lui). Une condition restreint
//! seulement sous ces formes : action.id ou action.lookup("…") comparé (==, ===, !=, !==) à un texte,
//! action.id.indexOf("…") comparé à 0, action.id.startsWith("…"), subject.isInGroup("…"),
//! subject.isInNetGroup("…"), subject.user comparé à un texte, reliées par &&, || et !. subject.local, subject.active
//! et les constantes ne restreignent personne : un oui qui n'a qu'elles est signalé.
//!
//! Tout le reste rend le fichier non vérifié, avec la ligne : une condition d'une autre forme (variable, fonction
//! d'aide, subject.groups…), un oui ou un « Result » écrit autrement (variable, crochets, texte assemblé), un oui dans
//! une boucle, un « catch » ou une autre fonction, un paramètre ou polkit réaffecté, eval, prototype, flèche.
//!
//! Un dossier ou un fichier qui ne se lit pas (sous Arch, /etc/polkit-1/rules.d est réservé à root et au groupe
//! polkitd), trop gros ou mal équilibré : non vérifié, jamais « rien de large ». Le jugement est borné en temps
//! (PAS_MAX) : au-delà, le fichier est non vérifié.

use std::collections::BTreeSet;
use std::os::unix::ffi::OsStrExt;

use super::*;
use crate::machine::regles::{Os, regle};
use crate::modele::{Absence, Objet, Raison};

regle!(
    "LNX-PRV-005",
    Os::Linux,
    336,
    (
        "règles polkit qui accordent sans condition",
        "polkit rules that grant without condition"
    ),
    &["CIS Controls v8 5.4", "MITRE ATT&CK T1548", "MITRE ATT&CK M1026"],
    || regles_polkit(DOSSIERS)
);

const CAT: &str = "Privilèges";

/// Les dossiers que polkitd lit (polkit 124 et plus ; les anciens n'ont que le premier et le dernier).
const DOSSIERS: &[&str] = &[
    "/etc/polkit-1/rules.d",
    "/run/polkit-1/rules.d",
    "/usr/local/share/polkit-1/rules.d",
    "/usr/share/polkit-1/rules.d",
];

/// Bornes de la lecture : un fichier de règles en fait quelques centaines d'octets.
const TAILLE_MAX: u64 = 256 * 1024;
const JETONS_MAX: usize = 100_000;
const PROFONDEUR_MAX: usize = 256;
const FICHIERS_MAX: usize = 512;
/// Borne du jugement : chaque jeton visité, chaque condition jugée et chaque cadre relu compte un pas.
const PAS_MAX: usize = 20_000_000;
/// Le budget de l'ensemble des fichiers (octets lus et pas d'analyse) : 4 dossiers de 512 fichiers au pire de
/// `PAS_MAX` chacun prendraient des heures. Au-delà, les fichiers restants sont dits non vérifiés.
const PAS_TOTAL: usize = 64_000_000;
/// Au-delà, une condition est « douteuse » plutôt que suivie plus loin.
const IMBRICATION_MAX: usize = 64;
/// Lignes nommées au plus dans un message.
const LIGNES_MAX: usize = 10;

/// Les opérateurs de plusieurs signes, les plus longs d'abord.
const OPS: &[&str] = &[
    ">>>=", "===", "!==", ">>>", "**=", "<<=", ">>=", "&&=", "||=", "??=", "==", "!=", "<=", ">=", "&&", "||", "??",
    "++", "--", "=>", ">>", "<<", "**", "+=", "-=", "*=", "%=", "&=", "|=", "^=",
];
const EGAL: &[&str] = &["==", "===", "!=", "!=="];
const RESULTATS: &[&str] = &[
    "YES",
    "NO",
    "AUTH_SELF",
    "AUTH_SELF_KEEP",
    "AUTH_ADMIN",
    "AUTH_ADMIN_KEEP",
    "NOT_HANDLED",
];
/// Les mots après lesquels « / » ouvre un motif et « [ » un tableau.
const AVANT_EXPRESSION: &[&str] = &[
    "return",
    "typeof",
    "case",
    "in",
    "of",
    "delete",
    "void",
    "throw",
    "new",
    "instanceof",
    "else",
    "do",
    "yield",
    "await",
];
/// Les mots qui ne finissent pas une instruction : après eux, une fin de ligne n'insère pas de « ; ».
const SUITES: &[&str] = &[
    "typeof",
    "void",
    "delete",
    "new",
    "in",
    "instanceof",
    "else",
    "do",
    "case",
    "var",
    "let",
    "const",
    "throw",
    "if",
    "while",
    "for",
    "switch",
    "function",
    "catch",
    "try",
    "finally",
    "with",
    "yield",
    "await",
    "return",
];
/// Les mots qui peuvent changer ce qu'une règle rend sans qu'on le voie.
const INTERDITS: &[&str] = &[
    "eval",
    "Function",
    "constructor",
    "fromCharCode",
    "fromCodePoint",
    "unescape",
    "decodeURI",
    "decodeURIComponent",
    "defineProperty",
    "defineProperties",
    "__defineGetter__",
    "__defineSetter__",
    "__lookupGetter__",
    "__lookupSetter__",
    "with",
    "prototype",
    "__proto__",
    "Proxy",
    "Reflect",
    "assign",
    "setPrototypeOf",
    "getPrototypeOf",
    "getOwnPropertyDescriptor",
    "arguments",
    "Duktape",
    "compile",
    "require",
    "globalThis",
    "class",
    "delete",
    // Une copie de la fonction aux arguments fixés d'avance, ou un appel qui en change les arguments : la condition
    // jugée ne porterait plus sur la vraie action.
    "bind",
    "call",
    "apply",
    // L'intérieur de polkit (init.js, dans polkitd) : la liste des règles et ce qui les lance.
    "_ruleFuncs",
    "_runRules",
    "_adminRuleFuncs",
    "_runAdminRules",
    "_deleteRules",
    "_userIsInNetGroup",
];
/// Des morceaux de « yes » ou de « Result » : un texte qui en est un, hors d'un oui compté, peut en bâtir un.
const PROCHES: &[&str] = &["yes", "y", "e", "s", "ye", "es", "result"];
const CONSTANTES: &[&str] = &["true", "false", "null", "undefined"];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Jeton {
    Mot(String),
    Signe(char),
    Op(&'static str),
    Texte(String),
    Motif,
    Nombre(String),
}

/// Un jeton, sa ligne, et s'il suit une fin de ligne.
#[derive(Clone, Debug)]
struct Lu {
    j: Jeton,
    ligne: u32,
    saut: bool,
}

/// Pourquoi un fichier ne s'analyse pas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Faute {
    NonFerme,
    TropLong,
    TropProfond,
    Desequilibre,
    Ambigu,
    Gabarit,
    Echappement,
}

impl Faute {
    fn texte(self) -> &'static str {
        match self {
            Faute::NonFerme => tr!(
                "commentaire, texte ou motif non fermé",
                "comment, string or pattern not closed"
            ),
            Faute::TropLong => tr!("trop long", "too long"),
            Faute::TropProfond => tr!("trop imbriqué", "nested too deep"),
            Faute::Desequilibre => tr!(
                "accolades ou parenthèses déséquilibrées",
                "unbalanced braces or parentheses"
            ),
            Faute::Ambigu => tr!(
                "forme ambiguë que Vanguard ne suit pas",
                "ambiguous form Vanguard does not follow"
            ),
            Faute::Gabarit => tr!(
                "gabarit « ${…} » que Vanguard ne suit pas",
                "template \"${…}\" Vanguard does not follow"
            ),
            Faute::Echappement => tr!(
                "échappement « \\ » que Vanguard ne suit pas",
                "\"\\\" escape Vanguard does not follow"
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Découpage

fn fin_de_ligne(c: char) -> bool {
    matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

/// La position après la fin de ligne en `i` (« \r\n » compte pour une).
fn apres_fin(c: &[char], i: usize) -> usize {
    if c.get(i) == Some(&'\r') && c.get(i.saturating_add(1)) == Some(&'\n') {
        i.saturating_add(2)
    } else {
        i.saturating_add(1)
    }
}

fn commence(c: &[char], i: usize, motif: &str) -> bool {
    motif
        .chars()
        .enumerate()
        .all(|(k, m)| c.get(i.saturating_add(k)) == Some(&m))
}

#[expect(
    clippy::many_single_char_names,
    reason = "positions de jetons et de signes (a..b, i, k, n), les mêmes noms dans tout le découpage"
)]
fn chiffres(c: &[char], i: usize, n: usize) -> Result<u32, Faute> {
    let mut v = 0u32;
    for k in 0..n {
        let d = c
            .get(i.saturating_add(k))
            .and_then(|x| x.to_digit(16))
            .ok_or(Faute::Echappement)?;
        v = v.saturating_mul(16).saturating_add(d);
    }
    Ok(v)
}

/// Le texte qui commence en `i` (juste après le guillemet `q`), échappements décodés comme le moteur ; rend aussi la
/// position après le guillemet fermant.
#[expect(
    clippy::many_single_char_names,
    reason = "positions de jetons et de signes (a..b, i, k, n), les mêmes noms dans tout le découpage"
)]
fn lire_chaine(c: &[char], mut i: usize, q: char, ligne: &mut u32) -> Result<(String, usize), Faute> {
    let mut s = String::new();
    loop {
        let Some(&y) = c.get(i) else {
            return Err(Faute::NonFerme);
        };
        if y == q {
            return Ok((s, i.saturating_add(1)));
        }
        if q == '`' && y == '$' && c.get(i.saturating_add(1)) == Some(&'{') {
            return Err(Faute::Gabarit);
        }
        if fin_de_ligne(y) {
            if q != '`' {
                return Err(Faute::NonFerme);
            }
            i = apres_fin(c, i);
            *ligne = ligne.saturating_add(1);
            s.push('\n');
            continue;
        }
        i = i.saturating_add(1);
        if y != '\\' {
            s.push(y);
            continue;
        }
        let Some(&e) = c.get(i) else {
            return Err(Faute::NonFerme);
        };
        if fin_de_ligne(e) {
            // Suite de ligne : ni le « \ » ni la fin de ligne ne font partie du texte.
            i = apres_fin(c, i);
            *ligne = ligne.saturating_add(1);
            continue;
        }
        i = i.saturating_add(1);
        let v = match e {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            'b' => '\u{8}',
            'f' => '\u{c}',
            'v' => '\u{b}',
            'x' => {
                let v = chiffres(c, i, 2)?;
                i = i.saturating_add(2);
                char::from_u32(v).unwrap_or('\u{fffd}')
            }
            'u' if c.get(i) == Some(&'{') => {
                i = i.saturating_add(1);
                let (mut v, mut n) = (0u32, 0usize);
                while let Some(d) = c.get(i).and_then(|x| x.to_digit(16)) {
                    v = v.saturating_mul(16).saturating_add(d);
                    n = n.saturating_add(1);
                    i = i.saturating_add(1);
                    if n > 6 {
                        return Err(Faute::Echappement);
                    }
                }
                if n == 0 || c.get(i) != Some(&'}') || v > 0x10_FFFF {
                    return Err(Faute::Echappement);
                }
                i = i.saturating_add(1);
                char::from_u32(v).unwrap_or('\u{fffd}')
            }
            'u' => {
                let v = chiffres(c, i, 4)?;
                i = i.saturating_add(4);
                char::from_u32(v).unwrap_or('\u{fffd}')
            }
            '0'..='7' => {
                let mut v = e.to_digit(8).unwrap_or(0);
                for _ in 0..2 {
                    match c.get(i).and_then(|x| x.to_digit(8)) {
                        Some(d) if v.saturating_mul(8).saturating_add(d) <= 255 => {
                            v = v.saturating_mul(8).saturating_add(d);
                            i = i.saturating_add(1);
                        }
                        _ => break,
                    }
                }
                char::from_u32(v).unwrap_or('\u{fffd}')
            }
            autre => autre,
        };
        s.push(v);
    }
}

/// Le motif qui commence en `i` (juste après le « / » ouvrant) ; rend la position après ses drapeaux.
fn lire_motif(c: &[char], mut i: usize) -> Result<usize, Faute> {
    let mut classe = false;
    loop {
        let Some(&y) = c.get(i) else {
            return Err(Faute::NonFerme);
        };
        if fin_de_ligne(y) {
            return Err(Faute::NonFerme);
        }
        i = i.saturating_add(1);
        match y {
            '\\' => match c.get(i) {
                Some(&z) if !fin_de_ligne(z) => i = i.saturating_add(1),
                _ => return Err(Faute::NonFerme),
            },
            '[' => classe = true,
            ']' => classe = false,
            '/' if !classe => break,
            _ => {}
        }
    }
    while c.get(i).is_some_and(|x| x.is_alphanumeric() || *x == '_' || *x == '$') {
        i = i.saturating_add(1);
    }
    Ok(i)
}

enum Barre {
    Motif,
    Division,
    Ambigu,
}

/// Ce que vaut un « / » d'après le jeton d'avant. Après « ) » ou « } », seul le sens de la phrase tranche (fin d'un
/// « if (…) » ou d'un bloc : motif ; fin d'une expression : division) : la forme est refusée.
fn barre(avant: Option<&Jeton>) -> Barre {
    match avant {
        Some(Jeton::Signe(')' | '}') | Jeton::Op("++" | "--")) => Barre::Ambigu,
        Some(Jeton::Signe(']') | Jeton::Nombre(_) | Jeton::Texte(_) | Jeton::Motif) => Barre::Division,
        Some(Jeton::Mot(m)) if !AVANT_EXPRESSION.contains(&m.as_str()) => Barre::Division,
        _ => Barre::Motif,
    }
}

fn decouper(texte: &str) -> Result<Vec<Lu>, Faute> {
    let c: Vec<char> = texte.chars().collect();
    let mut l: Vec<Lu> = Vec::new();
    let mut i = 0usize;
    let mut ligne = 1u32;
    let mut saut = false;
    while let Some(&x) = c.get(i) {
        if fin_de_ligne(x) {
            i = apres_fin(&c, i);
            ligne = ligne.saturating_add(1);
            saut = true;
            continue;
        }
        if x.is_whitespace() || x == '\u{feff}' {
            i = i.saturating_add(1);
            continue;
        }
        let suivant = c.get(i.saturating_add(1)).copied();
        if x == '/' && suivant == Some('/') {
            i = i.saturating_add(2);
            while c.get(i).is_some_and(|y| !fin_de_ligne(*y)) {
                i = i.saturating_add(1);
            }
            continue;
        }
        if x == '/' && suivant == Some('*') {
            i = i.saturating_add(2);
            loop {
                match c.get(i) {
                    None => return Err(Faute::NonFerme),
                    Some('*') if c.get(i.saturating_add(1)) == Some(&'/') => {
                        i = i.saturating_add(2);
                        break;
                    }
                    Some(&y) if fin_de_ligne(y) => {
                        i = apres_fin(&c, i);
                        ligne = ligne.saturating_add(1);
                        saut = true;
                    }
                    Some(_) => i = i.saturating_add(1),
                }
            }
            continue;
        }
        if commence(&c, i, "<!--") || commence(&c, i, "-->") {
            return Err(Faute::Ambigu);
        }
        let debut = ligne;
        let j = if matches!(x, '"' | '\'' | '`') {
            let (s, apres) = lire_chaine(&c, i.saturating_add(1), x, &mut ligne)?;
            i = apres;
            Jeton::Texte(s)
        } else if x.is_ascii_digit() || (x == '.' && suivant.is_some_and(|y| y.is_ascii_digit())) {
            let d = i;
            while c
                .get(i)
                .is_some_and(|y| y.is_ascii_alphanumeric() || *y == '.' || *y == '_')
            {
                i = i.saturating_add(1);
            }
            Jeton::Nombre(c.get(d..i).unwrap_or_default().iter().collect())
        } else if x.is_alphabetic() || x == '_' || x == '$' {
            let d = i;
            while c.get(i).is_some_and(|y| y.is_alphanumeric() || *y == '_' || *y == '$') {
                i = i.saturating_add(1);
            }
            Jeton::Mot(c.get(d..i).unwrap_or_default().iter().collect())
        } else if x == '\\' {
            return Err(Faute::Echappement);
        } else if x == '/' {
            match barre(l.last().map(|lu| &lu.j)) {
                Barre::Ambigu => return Err(Faute::Ambigu),
                Barre::Motif => {
                    i = lire_motif(&c, i.saturating_add(1))?;
                    Jeton::Motif
                }
                Barre::Division if suivant == Some('=') => {
                    i = i.saturating_add(2);
                    Jeton::Op("/=")
                }
                Barre::Division => {
                    i = i.saturating_add(1);
                    Jeton::Signe('/')
                }
            }
        } else if let Some(op) = OPS.iter().copied().find(|o| commence(&c, i, o)) {
            i = i.saturating_add(op.len());
            Jeton::Op(op)
        } else {
            i = i.saturating_add(1);
            Jeton::Signe(x)
        };
        l.push(Lu { j, ligne: debut, saut });
        saut = false;
        if l.len() > JETONS_MAX {
            return Err(Faute::TropLong);
        }
    }
    Ok(l)
}

/// Pour chaque « ( », « [ » ou « { », la position de son fermant, et l'inverse (`usize::MAX` ailleurs).
fn apparier(l: &[Lu]) -> Result<Vec<usize>, Faute> {
    let mut paire = vec![usize::MAX; l.len()];
    let mut pile: Vec<(usize, char)> = Vec::new();
    for (k, lu) in l.iter().enumerate() {
        let Jeton::Signe(s) = lu.j else { continue };
        match s {
            '(' | '[' | '{' => {
                pile.push((k, s));
                if pile.len() > PROFONDEUR_MAX {
                    return Err(Faute::TropProfond);
                }
            }
            ')' | ']' | '}' => {
                let attendu = match s {
                    ')' => '(',
                    ']' => '[',
                    _ => '{',
                };
                match pile.pop() {
                    Some((o, os)) if os == attendu => {
                        if let Some(p) = paire.get_mut(o) {
                            *p = k;
                        }
                        if let Some(p) = paire.get_mut(k) {
                            *p = o;
                        }
                    }
                    _ => return Err(Faute::Desequilibre),
                }
            }
            _ => {}
        }
    }
    if pile.is_empty() {
        Ok(paire)
    } else {
        Err(Faute::Desequilibre)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Jugement

/// Ce qu'une condition dit d'un chemin : il est restreint (action, groupe ou compte), il ne l'est pas, ou on ne sait
/// pas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Qual {
    Oui,
    Non,
    Doute,
}

/// Restreint si l'une des deux restreint (les deux tiennent).
fn ou3(a: Qual, b: Qual) -> Qual {
    if a == Qual::Oui || b == Qual::Oui {
        Qual::Oui
    } else if a == Qual::Doute || b == Qual::Doute {
        Qual::Doute
    } else {
        Qual::Non
    }
}

/// Restreint seulement si les deux restreignent (l'une ou l'autre tient).
fn et3(a: Qual, b: Qual) -> Qual {
    if a == Qual::Non || b == Qual::Non {
        Qual::Non
    } else if a == Qual::Doute || b == Qual::Doute {
        Qual::Doute
    } else {
        Qual::Oui
    }
}

fn est_affectation(o: &str) -> bool {
    o.ends_with('=') && !matches!(o, "==" | "===" | "!=" | "!==" | "<=" | ">=")
}

/// Un texte qui peut bâtir un oui : un morceau de « yes » ou de « Result », lu jusqu'au premier nul (polkit lit une
/// chaîne C).
fn proche(t: &str) -> bool {
    let avant_nul = t.split('\0').next().unwrap_or(t);
    PROCHES.contains(&avant_nul.trim().to_lowercase().as_str())
}

/// Un texte rendu qui n'est pas « une valeur quelconque » : proche d'un oui, ou avec un caractère de contrôle. polkit
/// copie la valeur rendue comme une chaîne C, qui s'arrête au premier nul : « yes » suivi d'un nul y vaudrait « yes ».
/// Sa source n'est pas sur la machine pour voir ce qu'il fait des autres caractères de contrôle : tous rendent le
/// texte douteux.
fn rendu_douteux(t: &str) -> bool {
    t.chars().any(char::is_control) || proche(t)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Genre {
    Si,
    Sinon,
    Switch,
    Fonction,
    Boucle,
    Faire,
    Essai,
    Attrape,
    Autre,
}

/// Un bloc ouvert : ce que son entrée dit du chemin, et ce qu'il a vu.
#[expect(
    clippy::struct_excessive_bools,
    reason = "chaque drapeau est un fait distinct du bloc, relu à sa fermeture"
)]
struct Cadre {
    genre: Genre,
    /// Entrer dans ce bloc restreint-il le chemin ?
    q: Qual,
    /// Pour un « if » : ce que la condition fausse dit (la branche « else », ou la suite après une garde).
    si: Qual,
    /// Un « else if » : la suite après lui ne se déduit pas d'une seule condition.
    chaine: bool,
    accolade: bool,
    /// Le niveau de parenthèses où le bloc sans accolades s'est ouvert.
    parentheses: usize,
    a_retour: bool,
    retour_direct: bool,
    rompt: bool,
    /// Les gardes vues dans ce bloc : la suite n'est atteinte que si elles ont laissé passer.
    garde: Qual,
    /// La position juste après le dernier « if » fermé ici, et sa condition fausse, pour un « else » qui suit.
    dernier_si: Option<(usize, Qual)>,
    params: Vec<String>,
    /// La fonction passée à polkit.addRule.
    regle: bool,
}

impl Cadre {
    fn nouveau(genre: Genre, q: Qual) -> Self {
        Cadre {
            genre,
            q,
            si: Qual::Doute,
            chaine: false,
            accolade: false,
            parentheses: 0,
            a_retour: false,
            retour_direct: false,
            rompt: false,
            garde: Qual::Non,
            dernier_si: None,
            params: Vec::new(),
            regle: false,
        }
    }
}

/// Les paramètres de la fonction la plus proche.
fn params_de(pile: &[Cadre]) -> &[String] {
    pile.iter()
        .rev()
        .find(|c| c.genre == Genre::Fonction)
        .map_or(&[], |c| c.params.as_slice())
}

/// Ferme le bloc du haut : ce qu'il a vu passe à son parent. Rend vrai pour un « if ».
fn fermer(pile: &mut Vec<Cadre>, apres: usize) -> bool {
    if pile.len() <= 1 {
        return false;
    }
    let Some(c) = pile.pop() else { return false };
    let Some(p) = pile.last_mut() else { return false };
    if c.genre != Genre::Fonction {
        p.a_retour |= c.a_retour;
        let absorbe = matches!(c.genre, Genre::Switch | Genre::Boucle | Genre::Faire);
        let rompt = c.rompt && !absorbe;
        p.rompt |= rompt;
        if c.a_retour || rompt {
            // Seul un « if » simple qui sort toujours garde la suite : on ne l'atteint que par sa condition fausse.
            let x = if c.genre == Genre::Si && c.retour_direct && !c.chaine && !c.rompt {
                c.si
            } else {
                Qual::Doute
            };
            p.garde = ou3(p.garde, x);
        }
    }
    let est_si = c.genre == Genre::Si;
    p.dernier_si = est_si.then_some((apres, c.si));
    est_si
}

/// Ferme les blocs sans accolades de l'instruction qui finit au niveau `par`.
fn fermer_instruction(pile: &mut Vec<Cadre>, par: usize, apres: usize) {
    let mut si = 0usize;
    while pile.len() > 1 && pile.last().is_some_and(|c| !c.accolade && c.parentheses == par) {
        if fermer(pile, apres) {
            si = si.saturating_add(1);
        }
    }
    if si >= 2
        && let Some(t) = pile.last_mut()
    {
        // « if (a) if (b) x; else y; » : le « else » va au « if » intérieur, déjà fermé ici.
        t.dernier_si = Some((apres, Qual::Doute));
    }
}

/// Une valeur rendue simple.
#[derive(Clone, Copy)]
enum Simple {
    Oui(usize),
    Rien,
}

enum Retour {
    Rien,
    Doute,
    /// Les positions des oui rendus, et pour un « ? : » ce que sa condition dit de leur branche.
    Oui(Vec<(usize, Option<Qual>)>),
}

/// Le résultat de l'analyse d'un fichier : les lignes d'un oui sans condition qui restreint, et les lignes d'une
/// forme qu'elle ne suit pas.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Analyse {
    larges: Vec<u32>,
    doutes: Vec<u32>,
}

struct Analyseur<'a> {
    l: &'a [Lu],
    paire: &'a [usize],
    pas: usize,
    /// Les pas permis à cette analyse : `PAS_MAX`, ou moins quand le budget de l'ensemble s'épuise.
    max: usize,
    trop: bool,
    compte: Vec<bool>,
    larges: Vec<u32>,
    doutes: Vec<u32>,
    /// Les paramètres de toutes les fonctions vues.
    noms: BTreeSet<String>,
}

impl<'a> Analyseur<'a> {
    fn nouveau(l: &'a [Lu], paire: &'a [usize]) -> Self {
        Analyseur {
            l,
            paire,
            pas: 0,
            max: PAS_MAX,
            trop: false,
            compte: vec![false; l.len()],
            larges: Vec::new(),
            doutes: Vec::new(),
            noms: BTreeSet::new(),
        }
    }

    fn compter(&mut self, n: usize) {
        self.pas = self.pas.saturating_add(n);
        if self.pas > self.max {
            self.trop = true;
        }
    }

    fn j(&self, k: usize) -> Option<&'a Jeton> {
        self.l.get(k).map(|x| &x.j)
    }

    fn ligne(&self, k: usize) -> u32 {
        self.l.get(k).or(self.l.last()).map_or(1, |x| x.ligne)
    }

    fn signe(&self, k: usize, s: char) -> bool {
        matches!(self.j(k), Some(Jeton::Signe(x)) if *x == s)
    }

    fn mot(&self, k: usize) -> Option<&'a str> {
        match self.j(k) {
            Some(Jeton::Mot(m)) => Some(m.as_str()),
            _ => None,
        }
    }

    fn est_mot(&self, k: usize, m: &str) -> bool {
        self.mot(k) == Some(m)
    }

    fn texte(&self, k: usize) -> Option<&'a str> {
        match self.j(k) {
            Some(Jeton::Texte(t)) => Some(t.as_str()),
            _ => None,
        }
    }

    fn egal(&self, k: usize) -> Option<&'static str> {
        match self.j(k) {
            Some(Jeton::Op(o)) if EGAL.contains(o) => Some(*o),
            _ => None,
        }
    }

    fn apres_point(&self, k: usize) -> bool {
        k > 0 && self.signe(k.saturating_sub(1), '.')
    }

    fn fermant(&self, k: usize) -> bool {
        matches!(self.j(k), Some(Jeton::Signe(')' | ']' | '}')))
    }

    fn paire_de(&self, k: usize) -> Option<usize> {
        self.paire.get(k).copied().filter(|&p| p != usize::MAX)
    }

    /// La position après le groupe qui s'ouvre en `i`, ou après `i`.
    fn saut_groupe(&self, i: usize) -> usize {
        match self.j(i) {
            Some(Jeton::Signe('(' | '[' | '{')) => {
                self.paire_de(i).map_or(i.saturating_add(1), |p| p.saturating_add(1))
            }
            _ => i.saturating_add(1),
        }
    }

    /// Le fermant de la parenthèse qui doit s'ouvrir en `i`.
    fn groupe(&self, i: usize) -> Result<usize, Faute> {
        if !self.signe(i, '(') {
            return Err(Faute::Ambigu);
        }
        self.paire_de(i).ok_or(Faute::Desequilibre)
    }

    fn douter(&mut self, k: usize) {
        let l = self.ligne(k);
        self.doutes.push(l);
    }

    /// Une fin de ligne devant `i` finit-elle l'instruction (insertion automatique du « ; ») ?
    fn asi(&self, i: usize) -> bool {
        let Some(lu) = self.l.get(i) else { return false };
        if !lu.saut || i == 0 {
            return false;
        }
        let fin = match self.j(i.saturating_sub(1)) {
            Some(Jeton::Mot(m)) => self.apres_point(i.saturating_sub(1)) || !SUITES.contains(&m.as_str()),
            Some(
                Jeton::Nombre(_) | Jeton::Texte(_) | Jeton::Motif | Jeton::Signe(')' | ']') | Jeton::Op("++" | "--"),
            ) => true,
            _ => false,
        };
        let debut = match &lu.j {
            Jeton::Mot(m) => m != "in" && m != "instanceof",
            Jeton::Nombre(_) | Jeton::Texte(_) | Jeton::Signe('{' | '!' | '~') | Jeton::Op("++" | "--") => true,
            _ => false,
        };
        fin && debut
    }

    /// `action.id`, `action.lookup("…")` ou `subject.user` en `i` : rend sa longueur en jetons.
    fn identite(&self, i: usize, params: &[String]) -> Option<usize> {
        let m = self.mot(i)?;
        let a = params.first().map(String::as_str);
        let s = params.get(1).map(String::as_str);
        if !self.signe(i.saturating_add(1), '.') {
            return None;
        }
        if Some(m) == a && self.est_mot(i.saturating_add(2), "id") {
            return Some(3);
        }
        if Some(m) == a
            && self.est_mot(i.saturating_add(2), "lookup")
            && self.signe(i.saturating_add(3), '(')
            && self.texte(i.saturating_add(4)).is_some()
            && self.signe(i.saturating_add(5), ')')
        {
            return Some(6);
        }
        if Some(m) == s && self.est_mot(i.saturating_add(2), "user") {
            return Some(3);
        }
        None
    }

    fn inoffensif(&self, i: usize, params: &[String]) -> bool {
        match self.j(i) {
            Some(Jeton::Mot(m)) => {
                if self.apres_point(i) {
                    m == "local" || m == "active"
                } else {
                    params.iter().take(2).any(|p| p == m) || CONSTANTES.contains(&m.as_str())
                }
            }
            Some(Jeton::Nombre(_) | Jeton::Texte(_) | Jeton::Signe('.')) => true,
            Some(Jeton::Op(o)) => EGAL.contains(o),
            _ => false,
        }
    }

    /// Mots, nombres, textes, points et groupes seulement : rien qui lie moins fort que « ! ».
    fn simple(&self, a: usize, b: usize) -> bool {
        if a >= b {
            return false;
        }
        let mut i = a;
        while i < b {
            match self.j(i) {
                Some(Jeton::Mot(_) | Jeton::Nombre(_) | Jeton::Texte(_) | Jeton::Signe('.')) => i = i.saturating_add(1),
                Some(Jeton::Signe('(' | '[')) => i = self.saut_groupe(i),
                _ => return false,
            }
        }
        i == b
    }

    /// Ce que la condition des jetons `a..b` dit du chemin quand elle vaut `sens`.
    #[expect(
        clippy::many_single_char_names,
        reason = "positions de jetons et de signes (a..b, i, k, n), les mêmes noms dans tout le découpage"
    )]
    fn juger(&mut self, a: usize, b: usize, sens: bool, prof: usize, params: &[String]) -> Qual {
        self.compter(b.saturating_sub(a));
        if prof > IMBRICATION_MAX || a >= b || self.trop {
            return Qual::Doute;
        }
        if self.signe(a, '(') && self.paire_de(a) == Some(b.saturating_sub(1)) {
            return self.juger(
                a.saturating_add(1),
                b.saturating_sub(1),
                sens,
                prof.saturating_add(1),
                params,
            );
        }
        let (mut ou, mut et) = (Vec::new(), Vec::new());
        let mut i = a;
        while i < b {
            match self.j(i) {
                Some(Jeton::Signe('?' | ',' | '=')) => return Qual::Doute,
                Some(Jeton::Op(o)) if *o == "??" || est_affectation(o) => return Qual::Doute,
                Some(Jeton::Op("||")) => ou.push(i),
                Some(Jeton::Op("&&")) => et.push(i),
                _ => {}
            }
            i = self.saut_groupe(i);
        }
        let coupes = if !ou.is_empty() {
            Some((ou, true))
        } else if !et.is_empty() {
            Some((et, false))
        } else {
            None
        };
        if let Some((coupes, est_ou)) = coupes {
            let mut res: Option<Qual> = None;
            let mut debut = a;
            for c in coupes.into_iter().chain(std::iter::once(b)) {
                let q = self.juger(debut, c, sens, prof.saturating_add(1), params);
                res = Some(match res {
                    None => q,
                    Some(r) if est_ou == sens => et3(r, q),
                    Some(r) => ou3(r, q),
                });
                debut = c.saturating_add(1);
            }
            return res.unwrap_or(Qual::Doute);
        }
        if self.signe(a, '!') {
            let r = a.saturating_add(1);
            if (self.signe(r, '(') && self.paire_de(r) == Some(b.saturating_sub(1))) || self.simple(r, b) {
                return self.juger(r, b, !sens, prof.saturating_add(1), params);
            }
            return Qual::Doute;
        }
        self.atome(a, b, sens, params)
    }

    fn atome(&self, a: usize, b: usize, sens: bool, params: &[String]) -> Qual {
        let n = b.saturating_sub(a);
        let selon = if sens { Qual::Oui } else { Qual::Non };
        if let Some(p) = self.identite(a, params) {
            if p == n {
                // « if (subject.user) » : toujours vrai, ne restreint personne.
                return if sens { Qual::Non } else { Qual::Doute };
            }
            if n == p.saturating_add(2)
                && let Some(op) = self.egal(a.saturating_add(p))
                && self.texte(a.saturating_add(p).saturating_add(1)).is_some()
            {
                return egalite(op, sens);
            }
        }
        if n >= 2
            && self.texte(a).is_some()
            && let Some(op) = self.egal(a.saturating_add(1))
            && self.identite(a.saturating_add(2), params) == Some(n.saturating_sub(2))
        {
            return egalite(op, sens);
        }
        let aa = params.first().map(String::as_str);
        let ss = params.get(1).map(String::as_str);
        if n == 6
            && ss.is_some()
            && self.mot(a) == ss
            && self.signe(a.saturating_add(1), '.')
            && matches!(self.mot(a.saturating_add(2)), Some("isInGroup" | "isInNetGroup"))
            && self.signe(a.saturating_add(3), '(')
            && self.texte(a.saturating_add(4)).is_some()
            && self.signe(a.saturating_add(5), ')')
        {
            return selon;
        }
        if aa.is_some()
            && self.mot(a) == aa
            && self.signe(a.saturating_add(1), '.')
            && self.est_mot(a.saturating_add(2), "id")
            && self.signe(a.saturating_add(3), '.')
        {
            let prefixe =
                |k: usize| self.signe(k, '(') && self.texte(k.saturating_add(1)).is_some_and(|t| !t.is_empty());
            // Un préfixe plus court qu'un espace complet (« o », « org. ») laisse passer presque toutes les actions.
            if (n == 10 || n == 8)
                && matches!(self.mot(a.saturating_add(4)), Some("indexOf" | "startsWith"))
                && prefixe(a.saturating_add(5))
                && !self.texte(a.saturating_add(6)).is_some_and(espace_complet)
            {
                return if sens { Qual::Non } else { Qual::Doute };
            }
            if n == 10
                && self.est_mot(a.saturating_add(4), "indexOf")
                && prefixe(a.saturating_add(5))
                && self.signe(a.saturating_add(7), ')')
                && let Some(op) = self.egal(a.saturating_add(8))
                && matches!(self.j(a.saturating_add(9)), Some(Jeton::Nombre(z)) if z == "0")
            {
                return egalite(op, sens);
            }
            if n == 8
                && self.est_mot(a.saturating_add(4), "startsWith")
                && prefixe(a.saturating_add(5))
                && self.signe(a.saturating_add(7), ')')
            {
                return selon;
            }
        }
        if (a..b).all(|i| self.inoffensif(i, params)) {
            return Qual::Non;
        }
        Qual::Doute
    }

    /// La fin de la valeur d'un « return » en `k`.
    fn fin_retour(&mut self, k: usize) -> usize {
        let n = self.l.len();
        let s = k.saturating_add(1);
        if self.l.get(s).is_none_or(|x| x.saut) {
            return s.min(n);
        }
        let mut i = s;
        while i < n {
            self.compter(1);
            if self.signe(i, ';') || self.fermant(i) || (self.est_mot(i, "return") && !self.apres_point(i)) {
                return i;
            }
            if i > s && self.asi(i) {
                return i;
            }
            i = self.saut_groupe(i);
        }
        n
    }

    /// Une valeur rendue simple : un oui (et son jeton) ou une valeur qui n'accorde rien ; `None` pour une autre forme.
    fn simple_retour(&self, a: usize, b: usize) -> Option<Simple> {
        let n = b.checked_sub(a)?;
        if n == 5
            && self.est_mot(a, "polkit")
            && self.signe(a.saturating_add(1), '.')
            && self.est_mot(a.saturating_add(2), "Result")
            && self.signe(a.saturating_add(3), '.')
            && let Some(x) = self.mot(a.saturating_add(4))
            && RESULTATS.contains(&x)
        {
            return Some(if x == "YES" {
                Simple::Oui(a.saturating_add(4))
            } else {
                Simple::Rien
            });
        }
        if n == 1 {
            return match self.j(a)? {
                Jeton::Texte(t) if t == "yes" => Some(Simple::Oui(a)),
                Jeton::Texte(t) if rendu_douteux(t) => None,
                Jeton::Texte(_) | Jeton::Nombre(_) => Some(Simple::Rien),
                Jeton::Mot(m) if CONSTANTES.contains(&m.as_str()) => Some(Simple::Rien),
                _ => None,
            };
        }
        if n >= 2 && self.signe(a, '[') && self.paire_de(a) == Some(b.saturating_sub(1)) {
            // Un tableau de textes (polkit.addAdminRule) : rien n'y accorde.
            let bon = (a.saturating_add(1)..b.saturating_sub(1)).all(|i| {
                if i.saturating_sub(a).saturating_sub(1).is_multiple_of(2) {
                    self.texte(i).is_some_and(|t| !rendu_douteux(t))
                } else {
                    self.signe(i, ',')
                }
            });
            return bon.then_some(Simple::Rien);
        }
        None
    }

    /// Une valeur rendue qui ne peut être qu'un booléen.
    fn booleen(&self, a: usize, b: usize, params: &[String]) -> bool {
        let mut comparaison = false;
        let mut i = a;
        while i < b {
            match self.j(i) {
                Some(Jeton::Signe('?' | '=' | ',' | '&' | '|' | '^')) => return false,
                Some(Jeton::Op(o)) if matches!(*o, "&&" | "||" | "??") || est_affectation(o) => return false,
                Some(Jeton::Op("==" | "===" | "!=" | "!==" | "<=" | ">=") | Jeton::Signe('<' | '>')) => {
                    comparaison = true;
                }
                _ => {}
            }
            i = self.saut_groupe(i);
        }
        if comparaison || (self.signe(a, '!') && self.simple(a.saturating_add(1), b)) {
            return true;
        }
        let ss = params.get(1).map(String::as_str);
        b.checked_sub(a) == Some(6)
            && ss.is_some()
            && self.mot(a) == ss
            && self.signe(a.saturating_add(1), '.')
            && self.est_mot(a.saturating_add(2), "isInGroup")
            && self.signe(a.saturating_add(3), '(')
            && self.texte(a.saturating_add(4)).is_some()
            && self.signe(a.saturating_add(5), ')')
    }

    fn marquer(&mut self, v: Simple) {
        if let Simple::Oui(k) = v
            && let Some(c) = self.compte.get_mut(k)
        {
            *c = true;
        }
    }

    #[expect(
        clippy::many_single_char_names,
        reason = "positions de jetons et de signes (a..b, i, k, n), les mêmes noms dans tout le découpage"
    )]
    fn classer_retour(&mut self, a: usize, b: usize, params: &[String]) -> Retour {
        if a >= b {
            return Retour::Rien;
        }
        self.compter(b.saturating_sub(a));
        let (mut questions, mut deux_points) = (Vec::new(), Vec::new());
        let mut i = a;
        while i < b {
            if self.signe(i, '?') {
                questions.push(i);
            } else if self.signe(i, ':') {
                deux_points.push(i);
            }
            i = self.saut_groupe(i);
        }
        if !questions.is_empty() || !deux_points.is_empty() {
            let (&[q], &[c]) = (questions.as_slice(), deux_points.as_slice()) else {
                return Retour::Doute;
            };
            if q >= c {
                return Retour::Doute;
            }
            let (Some(r1), Some(r2)) = (
                self.simple_retour(q.saturating_add(1), c),
                self.simple_retour(c.saturating_add(1), b),
            ) else {
                return Retour::Doute;
            };
            let mut ouis = Vec::new();
            if let Simple::Oui(p) = r1 {
                let tq = self.juger(a, q, true, 0, params);
                ouis.push((p, Some(tq)));
            }
            if let Simple::Oui(p) = r2 {
                let tq = self.juger(a, q, false, 0, params);
                ouis.push((p, Some(tq)));
            }
            self.marquer(r1);
            self.marquer(r2);
            return if ouis.is_empty() {
                Retour::Rien
            } else {
                Retour::Oui(ouis)
            };
        }
        if let Some(r) = self.simple_retour(a, b) {
            self.marquer(r);
            return match r {
                Simple::Oui(p) => Retour::Oui(vec![(p, None)]),
                Simple::Rien => Retour::Rien,
            };
        }
        if self.booleen(a, b, params) {
            return Retour::Rien;
        }
        Retour::Doute
    }

    /// Ce que le chemin jusqu'à ce oui dit : il doit être dans la fonction de polkit.addRule elle-même.
    fn qual_oui(&mut self, pile: &[Cadre], tq: Option<Qual>) -> Qual {
        self.compter(pile.len());
        let mut fonctions = pile.iter().enumerate().filter(|(_, c)| c.genre == Genre::Fonction);
        let Some((i, f)) = fonctions.next() else {
            return Qual::Doute;
        };
        if fonctions.next().is_some() || !f.regle {
            return Qual::Doute;
        }
        let mut q = tq.unwrap_or(Qual::Non);
        for c in pile.iter().skip(i) {
            q = ou3(q, ou3(c.q, c.garde));
        }
        q
    }

    /// Les cas d'un « switch » sur `a..b` (son corps) : tous « case "…" : », au moins un, sans « default ».
    fn cas_seuls(&mut self, a: usize, b: usize) -> bool {
        self.compter(b.saturating_sub(a));
        let mut n = 0usize;
        let mut i = a;
        while i < b {
            if !self.apres_point(i) {
                if self.est_mot(i, "default") {
                    return false;
                }
                if self.est_mot(i, "case") {
                    if self.texte(i.saturating_add(1)).is_none() || !self.signe(i.saturating_add(2), ':') {
                        return false;
                    }
                    n = n.saturating_add(1);
                    i = i.saturating_add(3);
                    continue;
                }
            }
            i = self.saut_groupe(i);
        }
        n > 0
    }

    #[expect(
        clippy::many_single_char_names,
        reason = "positions de jetons et de signes (a..b, i, k, n), les mêmes noms dans tout le découpage"
    )]
    fn parcourir(&mut self) -> Result<(), Faute> {
        let l = self.l;
        let n = l.len();
        let mut racine = Cadre::nouveau(Genre::Autre, Qual::Non);
        racine.accolade = true;
        let mut pile = vec![racine];
        let mut par = 0usize;
        let mut attente: Option<(Cadre, bool)> = None;
        let mut herite: Option<Qual> = None;
        let mut k = 0usize;
        while let Some(lu) = l.get(k) {
            self.compter(1);
            if self.trop {
                return Err(Faute::TropLong);
            }
            if let Some((mut c, requise)) = attente.take() {
                c.parentheses = par;
                if self.signe(k, '{') {
                    c.accolade = true;
                    pile.push(c);
                    k = k.saturating_add(1);
                    continue;
                }
                if requise {
                    return Err(Faute::Ambigu);
                }
                pile.push(c);
            } else if k > 0 && self.asi(k) {
                fermer_instruction(&mut pile, par, k);
            }
            if herite.is_some() && !self.est_mot(k, "if") {
                return Err(Faute::Ambigu);
            }
            let apres_point = self.apres_point(k);
            match &lu.j {
                Jeton::Mot(m) if !apres_point => match m.as_str() {
                    "if" => {
                        let ferme = self.groupe(k.saturating_add(1))?;
                        let params = params_de(&pile);
                        let mut q = self.juger(k.saturating_add(2), ferme, true, 0, params);
                        let mut si = self.juger(k.saturating_add(2), ferme, false, 0, params);
                        let mut c = Cadre::nouveau(Genre::Si, Qual::Non);
                        if let Some(h) = herite.take() {
                            q = ou3(q, h);
                            si = ou3(si, h);
                            c.chaine = true;
                        }
                        c.q = q;
                        c.si = si;
                        attente = Some((c, false));
                        k = ferme.saturating_add(1);
                        continue;
                    }
                    "else" => {
                        let q = match pile.last().and_then(|c| c.dernier_si) {
                            Some((p, q)) if p == k => q,
                            _ => Qual::Doute,
                        };
                        if self.est_mot(k.saturating_add(1), "if") {
                            herite = Some(q);
                        } else {
                            attente = Some((Cadre::nouveau(Genre::Sinon, q), false));
                        }
                        k = k.saturating_add(1);
                        continue;
                    }
                    "while" | "for" => {
                        let ferme = self.groupe(k.saturating_add(1))?;
                        attente = Some((Cadre::nouveau(Genre::Boucle, Qual::Doute), false));
                        k = ferme.saturating_add(1);
                        continue;
                    }
                    "do" => {
                        attente = Some((Cadre::nouveau(Genre::Faire, Qual::Non), false));
                        k = k.saturating_add(1);
                        continue;
                    }
                    "try" => {
                        attente = Some((Cadre::nouveau(Genre::Essai, Qual::Non), true));
                        k = k.saturating_add(1);
                        continue;
                    }
                    "finally" => {
                        attente = Some((Cadre::nouveau(Genre::Autre, Qual::Non), true));
                        k = k.saturating_add(1);
                        continue;
                    }
                    "catch" => {
                        let mut suite = k.saturating_add(1);
                        if self.signe(k.saturating_add(1), '(') {
                            let ferme = self.groupe(k.saturating_add(1))?;
                            let bon = ferme == k.saturating_add(3)
                                && self
                                    .mot(k.saturating_add(2))
                                    .is_some_and(|p| p != "polkit" && !self.noms.contains(p));
                            if !bon {
                                self.douter(k);
                            }
                            suite = ferme.saturating_add(1);
                        }
                        attente = Some((Cadre::nouveau(Genre::Attrape, Qual::Doute), true));
                        k = suite;
                        continue;
                    }
                    "switch" => {
                        let ferme = self.groupe(k.saturating_add(1))?;
                        let corps = ferme.saturating_add(1);
                        if !self.signe(corps, '{') {
                            return Err(Faute::Ambigu);
                        }
                        let fin_corps = self.paire_de(corps).ok_or(Faute::Desequilibre)?;
                        let sur_identite = self.identite(k.saturating_add(2), params_de(&pile))
                            == ferme.checked_sub(k.saturating_add(2));
                        let q = if sur_identite && self.cas_seuls(corps.saturating_add(1), fin_corps) {
                            Qual::Oui
                        } else {
                            Qual::Doute
                        };
                        attente = Some((Cadre::nouveau(Genre::Switch, q), true));
                        k = corps;
                        continue;
                    }
                    "function" => {
                        let mut i = k.saturating_add(1);
                        let nom = self.mot(i);
                        if nom.is_some() {
                            i = i.saturating_add(1);
                        }
                        let ferme = self.groupe(i)?;
                        let mut params: Vec<String> = Vec::new();
                        let mut bon = true;
                        let mut p = i.saturating_add(1);
                        while p < ferme {
                            match self.mot(p) {
                                Some(m) if !CONSTANTES.contains(&m) && m != "this" => params.push(m.to_owned()),
                                _ => {
                                    bon = false;
                                    break;
                                }
                            }
                            p = p.saturating_add(1);
                            if p < ferme {
                                if self.signe(p, ',') && p.saturating_add(1) < ferme {
                                    p = p.saturating_add(1);
                                } else {
                                    bon = false;
                                    break;
                                }
                            }
                        }
                        let distincts: BTreeSet<&String> = params.iter().collect();
                        if distincts.len() != params.len() || params.iter().any(|p| p == "polkit") {
                            bon = false;
                        }
                        // Un nom de fonction qui cache polkit ou un paramètre (déclaration remontée) change ce
                        // que la règle lit.
                        if nom.is_some_and(|m| m == "polkit" || self.noms.contains(m)) {
                            bon = false;
                        }
                        if !bon {
                            self.douter(k);
                        }
                        let regle = k >= 4
                            && self.est_mot(k.saturating_sub(4), "polkit")
                            && !self.apres_point(k.saturating_sub(4))
                            && self.signe(k.saturating_sub(3), '.')
                            && self.est_mot(k.saturating_sub(2), "addRule")
                            && self.signe(k.saturating_sub(1), '(');
                        self.noms.extend(params.iter().cloned());
                        let mut c = Cadre::nouveau(Genre::Fonction, Qual::Non);
                        c.params = params;
                        c.regle = regle;
                        attente = Some((c, true));
                        k = ferme.saturating_add(1);
                        continue;
                    }
                    "return" => {
                        if let Some(c) = pile.last_mut() {
                            c.a_retour = true;
                            c.retour_direct = true;
                        }
                        let fin = self.fin_retour(k);
                        match self.classer_retour(k.saturating_add(1), fin, params_de(&pile)) {
                            Retour::Rien => {}
                            Retour::Doute => self.douter(k),
                            Retour::Oui(ouis) => {
                                for (pos, tq) in ouis {
                                    let ligne = self.ligne(pos);
                                    match self.qual_oui(&pile, tq) {
                                        Qual::Oui => {}
                                        Qual::Non => self.larges.push(ligne),
                                        Qual::Doute => self.doutes.push(ligne),
                                    }
                                }
                            }
                        }
                        // « if (c) return\nreturn polkit.Result.YES » : le second n'est plus dans le « if ».
                        if !(self.signe(fin, ';') || self.fermant(fin)) {
                            fermer_instruction(&mut pile, par, fin);
                        }
                        k = fin;
                        continue;
                    }
                    "throw" => {
                        if let Some(c) = pile.last_mut() {
                            c.a_retour = true;
                            c.retour_direct = true;
                        }
                    }
                    "break" | "continue" => {
                        if self.mot(k.saturating_add(1)).is_some()
                            && l.get(k.saturating_add(1)).is_some_and(|x| !x.saut)
                        {
                            // Une étiquette : le saut peut sortir de plusieurs blocs.
                            self.douter(k);
                        }
                        if let Some(c) = pile.last_mut() {
                            c.rompt = true;
                        }
                    }
                    _ => {}
                },
                Jeton::Signe('{') => {
                    if k > 0 && self.signe(k.saturating_sub(1), ')') {
                        // « ) { » hors d'un if, d'une boucle ou d'une fonction : méthode, accesseur…
                        self.douter(k);
                    }
                    let mut c = Cadre::nouveau(Genre::Autre, Qual::Non);
                    c.accolade = true;
                    c.parentheses = par;
                    pile.push(c);
                }
                Jeton::Signe('}') => {
                    while pile.len() > 1 && pile.last().is_some_and(|c| !c.accolade) {
                        fermer(&mut pile, k);
                    }
                    if pile.len() <= 1 {
                        return Err(Faute::Desequilibre);
                    }
                    let genre = pile.last().map_or(Genre::Autre, |c| c.genre);
                    fermer(&mut pile, k.saturating_add(1));
                    let suite = match genre {
                        Genre::Si => self.est_mot(k.saturating_add(1), "else"),
                        Genre::Faire => self.est_mot(k.saturating_add(1), "while"),
                        Genre::Essai => {
                            self.est_mot(k.saturating_add(1), "catch") || self.est_mot(k.saturating_add(1), "finally")
                        }
                        Genre::Attrape => self.est_mot(k.saturating_add(1), "finally"),
                        _ => false,
                    };
                    if !suite {
                        fermer_instruction(&mut pile, par, k.saturating_add(1));
                    }
                }
                Jeton::Signe('(' | '[') => par = par.saturating_add(1),
                Jeton::Signe(')' | ']') => {
                    par = par.checked_sub(1).ok_or(Faute::Desequilibre)?;
                    while pile.len() > 1 && pile.last().is_some_and(|c| !c.accolade && c.parentheses > par) {
                        fermer(&mut pile, k.saturating_add(1));
                    }
                }
                Jeton::Signe(';') => fermer_instruction(&mut pile, par, k.saturating_add(1)),
                _ => {}
            }
            k = k.saturating_add(1);
        }
        while pile.len() > 1 && pile.last().is_some_and(|c| !c.accolade) {
            fermer(&mut pile, n);
        }
        if pile.len() != 1 || par != 0 || attente.is_some() || herite.is_some() {
            return Err(Faute::Desequilibre);
        }
        Ok(())
    }

    /// Un « [ » en `k` qui lit un membre calculé (et non un tableau).
    fn indexation(&self, k: usize) -> bool {
        if k == 0 {
            return false;
        }
        match self.j(k.saturating_sub(1)) {
            Some(Jeton::Mot(m)) => self.apres_point(k.saturating_sub(1)) || !AVANT_EXPRESSION.contains(&m.as_str()),
            Some(Jeton::Signe(')' | ']') | Jeton::Texte(_)) => true,
            _ => false,
        }
    }

    /// La cible d'une affectation en `k` : un nom simple, qui n'est ni polkit ni un paramètre.
    fn cible_simple(&self, k: usize) -> bool {
        if k == 0 || self.apres_point(k.saturating_sub(1)) {
            return false;
        }
        match self.mot(k.saturating_sub(1)) {
            Some(m) => {
                !SUITES.contains(&m)
                    && !matches!(
                        m,
                        "this" | "true" | "false" | "null" | "undefined" | "NaN" | "Infinity" | "polkit"
                    )
                    && !self.noms.contains(m)
            }
            None => false,
        }
    }

    fn increment_suspect(&self, k: usize) -> bool {
        let avant = k.checked_sub(1).is_some_and(|p| match self.j(p) {
            Some(Jeton::Mot(m)) => self.apres_point(p) || self.noms.contains(m),
            Some(Jeton::Signe(']' | ')')) => true,
            _ => false,
        });
        let apres = self.mot(k.saturating_add(1)).is_some_and(|m| {
            self.noms.contains(m) || self.signe(k.saturating_add(2), '.') || self.signe(k.saturating_add(2), '[')
        });
        avant || apres
    }

    /// Le membre de polkit lu en `k` (après « polkit. ») sort-il de ce que l'analyse suit ? Seuls ceux de l'API
    /// (man polkit) se suivent : Result, log, spawn, et addRule ou addAdminRule qui reçoivent une seule fonction écrite
    /// sur place. Une autre valeur (un nom, un appel, une copie par bind) n'est pas la fonction jugée.
    fn membre_douteux(&self, k: usize) -> bool {
        match self.mot(k) {
            Some("Result" | "log" | "spawn") => false,
            Some("addRule" | "addAdminRule") => !self.fonction_seule(k.saturating_add(1)),
            _ => true,
        }
    }

    /// La parenthèse ouverte en `o` contient une seule fonction écrite sur place, « (function [nom](…) { … }) », sa
    /// dernière accolade suivie directement de la parenthèse fermante.
    fn fonction_seule(&self, o: usize) -> bool {
        let Some(fin) = self.paire_de(o).filter(|_| self.signe(o, '(')) else {
            return false;
        };
        let mut i = o.saturating_add(1);
        if !self.est_mot(i, "function") {
            return false;
        }
        i = i.saturating_add(1);
        if self.mot(i).is_some() {
            i = i.saturating_add(1);
        }
        let Some(params) = self.paire_de(i).filter(|_| self.signe(i, '(')) else {
            return false;
        };
        let corps = params.saturating_add(1);
        self.signe(corps, '{') && self.paire_de(corps).is_some_and(|e| e.saturating_add(1) == fin)
    }

    /// Les formes qui peuvent accorder ou changer une condition sans passer par ce que l'analyse suit.
    fn egares(&mut self) {
        let l = self.l;
        for (k, lu) in l.iter().enumerate() {
            self.compter(1);
            let apres_point = self.apres_point(k);
            let compte = self.compte.get(k).copied().unwrap_or(false);
            let mauvais = match &lu.j {
                Jeton::Mot(m) => {
                    let m = m.as_str();
                    (m == "YES" && !compte)
                        || (m == "Result"
                            && !(k >= 2
                                && self.signe(k.saturating_sub(1), '.')
                                && self.est_mot(k.saturating_sub(2), "polkit")
                                && !self.apres_point(k.saturating_sub(2))
                                && self.signe(k.saturating_add(1), '.')
                                && self.mot(k.saturating_add(2)).is_some_and(|x| RESULTATS.contains(&x))))
                        // polkit n'est suivi que sous son nom nu : « this.polkit » ou « x.polkit » l'atteint autrement.
                        || (m == "polkit"
                            && (apres_point
                                || !self.signe(k.saturating_add(1), '.')
                                || self.membre_douteux(k.saturating_add(2))))
                        || INTERDITS.contains(&m)
                        || (!apres_point
                            && self.noms.contains(m)
                            && (self.est_mot(k.saturating_add(1), "in") || self.est_mot(k.saturating_add(1), "of")))
                }
                Jeton::Texte(t) => !compte && proche(t),
                Jeton::Op("=>") => true,
                Jeton::Signe('[') => {
                    self.indexation(k)
                        && !(self.paire_de(k) == Some(k.saturating_add(2))
                            && matches!(self.j(k.saturating_add(1)), Some(Jeton::Nombre(_))))
                }
                Jeton::Signe('=') => !self.cible_simple(k),
                Jeton::Op("++" | "--") => self.increment_suspect(k),
                Jeton::Op(o) if est_affectation(o) => !self.cible_simple(k),
                _ => false,
            };
            if mauvais {
                self.doutes.push(lu.ligne);
            }
        }
    }
}

/// Les espaces d'actions que partagent plusieurs logiciels : « org.freedesktop. » couvre pkexec, systemd, udisks2 et
/// logind. Un préfixe y doit nommer un morceau de plus.
const ESPACES_PARTAGES: &[(&str, &str)] = &[("org", "freedesktop"), ("org", "gnome"), ("org", "kde")];

/// Un préfixe d'action qui nomme au moins un espace complet : deux morceaux non vides, chacun suivi d'un point
/// (« org.x. », « org.freedesktop.udisks2.mount »), trois dans un espace partagé.
fn espace_complet(t: &str) -> bool {
    let morceaux: Vec<&str> = t.split('.').collect();
    // Les morceaux suivis d'un point, non vides, depuis le début.
    let complets = morceaux
        .iter()
        .take(morceaux.len().saturating_sub(1))
        .take_while(|m| !m.is_empty())
        .count();
    let partage = matches!(morceaux.as_slice(), [a, b, ..] if ESPACES_PARTAGES.contains(&(*a, *b)));
    complets >= if partage { 3 } else { 2 }
}

fn egalite(op: &str, sens: bool) -> Qual {
    let egal = op == "==" || op == "===";
    if egal == sens { Qual::Oui } else { Qual::Non }
}

/// Les lignes des oui qu'aucune condition sur l'action, le groupe ou le compte ne restreint, et celles d'une forme
/// que l'analyse ne suit pas ; une faute si le texte ne se découpe pas.
#[cfg(test)]
pub(super) fn oui_sans_condition(texte: &str) -> Result<Analyse, Faute> {
    analyser(texte, PAS_MAX).0
}

/// `oui_sans_condition` en au plus `max` pas, et les pas pris (comptés même quand l'analyse s'arrête).
fn analyser(texte: &str, max: usize) -> (Result<Analyse, Faute>, usize) {
    let l = match decouper(texte) {
        Ok(l) => l,
        Err(f) => return (Err(f), 0),
    };
    let paire = match apparier(&l) {
        Ok(p) => p,
        Err(f) => return (Err(f), 0),
    };
    let mut a = Analyseur::nouveau(&l, &paire);
    a.max = max;
    if let Err(f) = a.parcourir() {
        return (Err(f), a.pas);
    }
    a.egares();
    if a.trop {
        return (Err(Faute::TropLong), a.pas);
    }
    let pas = a.pas;
    (Ok(a.fini()), pas)
}

impl Analyseur<'_> {
    /// Les lignes trouvées, triées, sans doublon.
    fn fini(self) -> Analyse {
        let (mut larges, mut doutes) = (self.larges, self.doutes);
        larges.sort_unstable();
        larges.dedup();
        doutes.sort_unstable();
        doutes.dedup();
        Analyse { larges, doutes }
    }
}

/// « 3, 7, 12 », dix lignes au plus.
fn liste_lignes(lignes: &[u32]) -> String {
    let mut l: Vec<String> = lignes.iter().take(LIGNES_MAX).map(u32::to_string).collect();
    if lignes.len() > LIGNES_MAX {
        l.push("…".into());
    }
    l.join(", ")
}

// ---------------------------------------------------------------------------------------------------------------
// Fichiers et constats

/// Un fichier jugé : ses « oui » sans condition, ou pourquoi il ne s'est pas lu (ou pas suivi en entier).
pub(super) enum Jugement {
    Large(PathBuf, Vec<u32>),
    NonLu(String, Raison),
}

fn juger_dossier(dossier: &Path, jugements: &mut Vec<Jugement>, lus: &mut usize, reste: &mut usize) -> bool {
    let entrees = match std::fs::read_dir(dossier) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(e) => {
            let raison = if e.kind() == std::io::ErrorKind::PermissionDenied {
                Raison::Droits
            } else {
                Raison::Illisible(e.to_string())
            };
            jugements.push(Jugement::NonLu(dossier.display().to_string(), raison));
            return true;
        }
    };
    // Comme polkitd : tout nom qui finit par « .rules », « .rules » seul et les noms cachés compris.
    let mut fichiers: Vec<PathBuf> = entrees
        .flatten()
        .filter(|e| e.file_name().as_bytes().ends_with(b".rules"))
        .map(|e| e.path())
        .collect();
    fichiers.sort();
    if fichiers.len() > FICHIERS_MAX {
        jugements.push(Jugement::NonLu(
            dossier.display().to_string(),
            Raison::Refuse(tr!("trop de fichiers", "too many files").into()),
        ));
        fichiers.truncate(FICHIERS_MAX);
    }
    for f in fichiers {
        let nom = f.display().to_string();
        if *reste == 0 {
            jugements.push(Jugement::NonLu(nom, epuise()));
            continue;
        }
        if std::fs::metadata(&f).is_ok_and(|m| m.len() > TAILLE_MAX) {
            jugements.push(Jugement::NonLu(nom, Raison::Refuse(tr!("trop gros", "too big").into())));
            continue;
        }
        let texte = match super::failles_connues::lire_texte(&f, TAILLE_MAX) {
            Ok(t) => t,
            Err(e) => {
                let raison = if e.kind() == std::io::ErrorKind::PermissionDenied {
                    Raison::Droits
                } else {
                    Raison::Illisible(e.to_string())
                };
                jugements.push(Jugement::NonLu(nom, raison));
                continue;
            }
        };
        *lus = lus.saturating_add(1);
        jugements.extend(juger_source(f, &texte, reste));
    }
    true
}

/// Le jugement du texte d'un fichier de règles déjà lu : rien s'il n'accorde rien sans condition et que tout s'y
/// suit. `reste` : le budget de l'ensemble des fichiers, diminué des octets et des pas de celui-ci. Le corpus de
/// détection (`linux/corpus.rs`) l'appelle avec des règles fabriquées.
pub(super) fn juger_source(fichier: PathBuf, texte: &str, reste: &mut usize) -> Vec<Jugement> {
    *reste = reste.saturating_sub(texte.len());
    let borne = (*reste).min(PAS_MAX);
    let (r, pas) = analyser(texte, borne);
    *reste = reste.saturating_sub(pas);
    if borne < PAS_MAX && matches!(r, Err(Faute::TropLong)) {
        return vec![Jugement::NonLu(fichier.display().to_string(), epuise())];
    }
    juger_analyse(fichier, r)
}

/// Un fichier laissé de côté : le budget de l'ensemble des règles est épuisé.
fn epuise() -> Raison {
    Raison::Refuse(tr!("budget de l'analyse épuisé", "analysis budget exhausted").into())
}

fn juger_analyse(fichier: PathBuf, analyse: Result<Analyse, Faute>) -> Vec<Jugement> {
    let nom = fichier.display().to_string();
    match analyse {
        Ok(a) => {
            let mut v = Vec::new();
            if !a.doutes.is_empty() {
                let l = liste_lignes(&a.doutes);
                v.push(Jugement::NonLu(
                    nom,
                    Raison::Refuse(trf!(
                        "forme que Vanguard ne suit pas, ligne {l}",
                        "a form Vanguard does not follow, line {l}"
                    )),
                ));
            }
            if !a.larges.is_empty() {
                v.push(Jugement::Large(fichier, a.larges));
            }
            v
        }
        Err(faute) => vec![Jugement::NonLu(nom, Raison::Refuse(faute.texte().into()))],
    }
}

/// Les constats des règles de polkit de ces dossiers.
pub(super) fn regles_polkit(dossiers: &[&str]) -> Vec<Constat> {
    // Un seul budget pour tous les dossiers : ce que coûtent la lecture et l'analyse de tous les fichiers, ensemble.
    let mut reste = PAS_TOTAL;
    let mut jugements = Vec::new();
    let mut lus = 0usize;
    let mut existants = 0usize;
    for d in dossiers {
        existants = existants.saturating_add(usize::from(juger_dossier(
            Path::new(d),
            &mut jugements,
            &mut lus,
            &mut reste,
        )));
    }
    if existants == 0 {
        return vec![sans_objet_polkit()];
    }
    constats_polkit(jugements, lus)
}

/// Les constats des fichiers jugés (`lus` : combien ont été lus en entier).
pub(super) fn constats_polkit(jugements: Vec<Jugement>, lus: usize) -> Vec<Constat> {
    let mut constats = Vec::new();
    let mut non_lus = Vec::new();
    for j in jugements {
        match j {
            Jugement::Large(f, lignes) => {
                let fichier = f.display().to_string();
                let lignes = liste_lignes(&lignes);
                constats.push(
                    alerte(
                        CAT,
                        Niveau::Eleve,
                        trf!(
                            "La règle polkit {fichier} (ligne {lignes}) accorde une action sans condition d'action, de groupe ni de compte : tout programme local l'obtient sans mot de passe.",
                            "The polkit rule {fichier} (line {lignes}) grants an action without any action, group or account condition: any local program gets it without a password."
                        ),
                    )
                    .manuel(
                        tr!(
                            "Ajouter une condition (action.id et subject.isInGroup) à la règle, ou retirer le fichier s'il ne sert pas",
                            "Add a condition (action.id and subject.isInGroup) to the rule, or remove the file if it is not needed"
                        ),
                        &[],
                    )
                    .avec_objet(Objet::de("fichier", &fichier)),
                );
            }
            Jugement::NonLu(nom, raison) => non_lus.push((nom, raison)),
        }
    }
    if !non_lus.is_empty() {
        let liste = non_lus
            .iter()
            .map(|(n, r)| format!("{n} ({})", r.texte()))
            .collect::<Vec<_>>()
            .join(", ");
        let raison = Raison::du_groupe(non_lus.into_iter().map(|(_, r)| r));
        constats.push(
            crate::machine::impossible_par(
                CAT,
                raison,
                trf!(
                    "Règles polkit non vérifiées : {liste}.",
                    "polkit rules not checked: {liste}."
                ),
            )
            .avec_objet(Objet::de("verification", "polkit")),
        );
    }
    if constats.is_empty() {
        constats.push(
            ok(
                CAT,
                trf!(
                    "Règles polkit lues ({lus} fichiers) : chaque polkit.Result.YES ou « yes » rendu l'est sous une condition reconnue sur l'action, le groupe ou le compte (subject.local et subject.active ne comptent pas).",
                    "polkit rules read ({lus} files): every polkit.Result.YES or \"yes\" returned is under a recognised condition on the action, group or account (subject.local and subject.active do not count)."
                ),
            )
            .avec_objet(Objet::Seul),
        );
    }
    constats
}

fn sans_objet_polkit() -> Constat {
    crate::machine::sans_objet(
        CAT,
        Absence::Logiciel,
        tr!(
            "polkit n'a aucun dossier de règles ici.",
            "polkit has no rules folder here."
        ),
    )
    .avec_objet(Objet::Seul)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Les oui larges d'une règle que l'analyse suit en entier.
    fn larges(s: &str) -> Vec<u32> {
        let a = oui_sans_condition(s).unwrap();
        assert!(a.doutes.is_empty(), "formes non suivies, lignes {:?} : {s}", a.doutes);
        a.larges
    }

    /// Les lignes non suivies (jamais un « rien ») d'une règle.
    fn doutes(s: &str) -> Vec<u32> {
        oui_sans_condition(s).unwrap().doutes
    }

    #[test]
    fn oui_nu_trouve() {
        let r = "polkit.addRule(function(action, subject) {\n    return polkit.Result.YES;\n});\n";
        assert_eq!(larges(r), vec![2]);
        let r = "polkit.addRule(function(a, s) { if (s.local && s.active) { return polkit.Result.YES; } });";
        assert_eq!(larges(r), vec![1], "local et actif ne restreignent personne");
        let r = "polkit.addRule(function(a, s) { return \"yes\"; });";
        assert_eq!(larges(r), vec![1], "le texte yes vaut YES");
        let r = "polkit.addRule(function(a, s) { return \"\\x79es\"; });";
        assert_eq!(larges(r), vec![1], "l'échappement est décodé");
        let r = "polkit.addRule(function() { return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![1], "sans paramètres");
    }

    #[test]
    fn oui_conditionne_accepte() {
        let r = r#"polkit.addRule(function(action, subject) {
            if (action.id == "org.freedesktop.udisks2.filesystem-mount" && subject.isInGroup("storage")) {
                return polkit.Result.YES;
            }
        });"#;
        assert_eq!(larges(r), Vec::<u32>::new());
        let r = "polkit.addRule(function(a, s) { if (s.isInGroup(\"wheel\")) return polkit.Result.YES; });";
        assert!(larges(r).is_empty(), "sans accolades");
        let r = "polkit.addRule(function(a, s) { return a.id == \"x\" ? polkit.Result.YES : polkit.Result.NO; });";
        assert!(larges(r).is_empty(), "ternaire");
        let r = "polkit.addRule(function(a, s) { return a.id != \"x\" ? polkit.Result.NO : polkit.Result.YES; });";
        assert!(larges(r).is_empty(), "ternaire, oui dans la seconde branche");
        let r = "polkit.addRule(function(a, s) { switch (a.id) { case \"x\": return polkit.Result.YES; } });";
        assert!(larges(r).is_empty(), "switch");
        let r = "polkit.addRule(function(a, s) { if (s.user == \"bob\") { x(); } else if (a.id == \"org.y\") { return polkit.Result.YES; } });";
        assert!(larges(r).is_empty(), "else if qui restreint");
        let r = "polkit.addRule(function(a, s) { if (a.id.startsWith(\"org.x.\") && !s.isInGroup(\"nobody\")) return polkit.Result.YES; });";
        assert_eq!(larges(r), Vec::<u32>::new());
    }

    #[test]
    fn condition_qui_ne_restreint_pas() {
        let r = "polkit.addRule(function(a, s) { if (s.user) return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![1], "subject.user est toujours vrai");
        let r =
            "polkit.addRule(function(a, s) { if (s.user == \"bob\") { x(); } else { return polkit.Result.YES; } });";
        assert_eq!(larges(r), vec![1], "le else d'une égalité ne restreint pas");
        let r = "polkit.addRule(function(a, s) { if (a.id != \"x\") return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![1], "une différence ne restreint pas");
        let r = "polkit.addRule(function(a, s) { if (a.id == \"x\" || s.local) return polkit.Result.YES; });";
        assert_eq!(
            larges(r),
            vec![1],
            "un « ou » restreint seulement si ses deux côtés restreignent"
        );
        let r = "polkit.addRule(function(a, s) {\n var j = a.id\n return polkit.Result.YES;\n});";
        assert_eq!(larges(r), vec![3], "une mention de a.id n'est pas une condition");
        let r = "polkit.addRule(function(a, s) { if (true) return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![1]);
    }

    #[test]
    fn switch_avec_default_non_suivi() {
        let r = "polkit.addRule(function(a, s) { switch (a.id) { default: return polkit.Result.YES; } });";
        assert_eq!(doutes(r), vec![1]);
        let r = "polkit.addRule(function(a, s) { switch (a.id) { case \"x\": break; default: return polkit.Result.YES; } });";
        assert_eq!(doutes(r), vec![1]);
        let r = "polkit.addRule(function(a, s) { switch (s.local) { case true: return polkit.Result.YES; } });";
        assert_eq!(doutes(r), vec![1]);
    }

    #[test]
    fn garde_avant_le_oui() {
        let r = r#"polkit.addRule(function(action, subject) {
            if (action.id != "org.example.x") { return polkit.Result.NOT_HANDLED; }
            return polkit.Result.YES;
        });"#;
        assert_eq!(larges(r), Vec::<u32>::new());
        let r =
            "polkit.addRule(function(a, s) { if (a.id.indexOf(\"org.x.\") != 0) return; return polkit.Result.YES; });";
        assert!(larges(r).is_empty(), "garde sans accolades");
        // Une « garde » qui rend YES ne restreint pas la suite.
        let r = "polkit.addRule(function(a, s) { if (s.isInGroup(\"wheel\")) { return polkit.Result.YES; }\n return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![2]);
        // Une garde dans le mauvais sens non plus.
        let r = "polkit.addRule(function(a, s) { if (a.id == \"x\") return;\n return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![2]);
        // Sans « ; », la fin de ligne finit le « return » : le second n'est plus sous le « if ».
        let r = "polkit.addRule(function(a, s) { if (a.id == \"x\") return\nreturn polkit.Result.YES });";
        assert_eq!(larges(r), vec![2]);
        let r = "polkit.addRule(function(a, s) { if (s.isInGroup(\"w\")) x()\nreturn polkit.Result.YES });";
        assert_eq!(larges(r), vec![2], "fin de ligne qui finit le « if »");
    }

    #[test]
    fn pieges_commentaires_et_textes() {
        let r = "// if (action.id == \"x\")\npolkit.addRule(function(a, s) { /* subject.isInGroup(\"wheel\") */ return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![2], "une condition en commentaire ne compte pas");
        let r = "polkit.addRule(function(a, s) { var t = \"if (a.id == 1) { }\"; return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![1], "une accolade dans un texte ne compte pas");
        let r = "polkit.addRule(function(a, s) { polkit.log(\"polkit.Result.YES\"); return polkit.Result.NO; });";
        assert!(larges(r).is_empty(), "YES dans un texte n'est pas un oui");
        let r = "/* return polkit.Result.YES; */ polkit.addRule(function(a, s) { return polkit.Result.NO; });";
        assert_eq!(larges(r), Vec::<u32>::new());
        let r = "polkit.addRule(function(a, s) { var m = /[}]/g; if (m.test(a.id)) return polkit.Result.YES; });";
        assert_eq!(doutes(r), vec![1], "une condition par motif n'est pas suivie");
        let r = "polkit.addRule(function(a, s) { var x = 4 / 2; return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![1], "une division n'ouvre pas de motif");
        let r = "polkit.addRule(function(a, s) { var t = `a\nb`;\n return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![3], "lignes comptées dans un gabarit");
    }

    #[test]
    fn fins_de_ligne_du_moteur() {
        // Le moteur finit un commentaire « // » sur \r, U+2028 et U+2029 aussi.
        for fin in ["\u{2028}", "\u{2029}", "\r"] {
            let r = format!("polkit.addRule(function(a, s) {{ // x{fin}return polkit.Result.YES;\n}});");
            assert_eq!(larges(&r), vec![2], "fin {fin:?}");
        }
        let r = "polkit.addRule(function(a, s) {\r\n  return polkit.Result.YES;\r\n});";
        assert_eq!(larges(r), vec![2], "\\r\\n compte pour une ligne");
    }

    #[test]
    fn formes_ambigues_refusees() {
        let r = "polkit.addRule(function(a, s) { var a = {} / 2; return polkit.Result.YES; // x\n});";
        assert_eq!(oui_sans_condition(r), Err(Faute::Ambigu));
        let r = "polkit.addRule(function(a, s) { if (x) /a/.test(y); });";
        assert_eq!(oui_sans_condition(r), Err(Faute::Ambigu));
        let r = "polkit.addRule(function(a, s) { var t = `${\"x\"}`; return polkit.Result.YES; });";
        assert_eq!(oui_sans_condition(r), Err(Faute::Gabarit));
        assert_eq!(oui_sans_condition("a \\"), Err(Faute::Echappement));
        assert_eq!(oui_sans_condition("var x = \"\\xZZ\";"), Err(Faute::Echappement));
        assert_eq!(oui_sans_condition("<!-- x"), Err(Faute::Ambigu));
    }

    #[test]
    fn oui_d_une_autre_forme_non_suivi() {
        for r in [
            "polkit.addRule(function(a, s) { var r = polkit.Result; return r.YES; });",
            "polkit.addRule(function(a, s) { return (\"yes\"); });",
            "polkit.addRule(function(a, s) { return \"y\" + \"es\"; });",
            "polkit.addRule(function(a, s) { return polkit.Result[\"YES\"]; });",
            "polkit.addRule(function(a, s) { var y = polkit.Result.YES; return y; });",
            "polkit.addRule(function(a, s) { return \"YES\"; });",
            "polkit.addRule(function(a, s) { return String.fromCharCode(121, 101, 115); });",
            "polkit.addRule(function(a, s) { var p = polkit; return p.Result.YES; });",
            "polkit.addRule(function(a, s) { for (;;) { return polkit.Result.YES; } });",
            "polkit.addRule(function(a, s) { try { x(); } catch (e) { return polkit.Result.YES; } });",
            "polkit.addRule(function(a, s) { function f() { return polkit.Result.YES; } return f(); });",
            "polkit.addRule((a, s) => polkit.Result.YES);",
            "function f(a, s) { return polkit.Result.YES; } polkit.addRule(f);",
        ] {
            let a = oui_sans_condition(r).unwrap();
            assert!(!a.doutes.is_empty(), "{r}");
        }
        let mut reste = usize::MAX;
        let v = juger_source(
            PathBuf::from("/x/10-y.rules"),
            "polkit.addRule(function(a, s) { return (\"yes\"); });",
            &mut reste,
        );
        assert!(matches!(v.as_slice(), [Jugement::NonLu(..)]));
    }

    #[test]
    fn prefixe_trop_court_ne_restreint_pas() {
        // Un préfixe d'action qui ne nomme pas un espace complet (« org.x. ») laisse passer presque tout.
        for prefixe in ["o", "org", "org.", "org.x", ".x.", "x..y"] {
            for r in [
                format!(
                    "polkit.addRule(function(a, s) {{ if (a.id.indexOf(\"{prefixe}\") === 0) return polkit.Result.YES; }});"
                ),
                format!(
                    "polkit.addRule(function(a, s) {{ if (a.id.startsWith(\"{prefixe}\")) return polkit.Result.YES; }});"
                ),
            ] {
                assert_eq!(larges(&r), vec![1], "{r}");
            }
        }
        let r = "polkit.addRule(function(a, s) { if (a.id.indexOf(\"org.x.\") === 0) return polkit.Result.YES; });";
        assert_eq!(larges(r), Vec::<u32>::new());
    }

    #[test]
    fn espace_partage_demande_un_morceau_de_plus() {
        // « org.freedesktop. » couvre pkexec, systemd, udisks2 et logind : ce n'est pas l'espace d'un seul logiciel.
        for prefixe in ["org.freedesktop.", "org.freedesktop.x", "org.gnome.", "org.kde."] {
            let r = format!(
                "polkit.addRule(function(a, s) {{ if (a.id.indexOf(\"{prefixe}\") === 0) return polkit.Result.YES; }});"
            );
            assert_eq!(larges(&r), vec![1], "{r}");
        }
        let r = "polkit.addRule(function(a, s) { if (a.id.startsWith(\"org.freedesktop.udisks2.\")) return polkit.Result.YES; });";
        assert_eq!(larges(r), Vec::<u32>::new());
    }

    #[test]
    fn polkit_atteint_par_un_membre_non_suivi() {
        // « this.polkit » est le même objet que « polkit » : la règle passée là n'est pas celle que l'analyse suit.
        for r in [
            "var g = function(a, s) { return polkit.Result.YES; };\nthis.polkit.addRule(g);",
            "this.polkit.addRule(function(a, s) { return 1; });",
            "x.polkit = 1;",
        ] {
            assert!(!doutes(r).is_empty(), "{r}");
        }
    }

    #[test]
    fn budget_de_l_ensemble_borne() {
        let d = crate::essais::Jetable::nouveau("polkit-budget");
        for n in 0..3 {
            std::fs::write(
                d.join(format!("{n}0-a.rules")),
                "polkit.addRule(function(a, s) { if (s.isInGroup(\"wheel\")) return polkit.Result.YES; });",
            )
            .unwrap();
        }
        let dossier = d.as_ref().display().to_string();
        let c = regles_polkit(&[&dossier]);
        assert!(
            c.len() == 1 && c[0].verifie && c[0].probleme.is_none(),
            "{}",
            c[0].message
        );
        // Budget épuisé : les fichiers restants ne sont pas dits sains, et ne sont même plus lus ni découpés (le
        // dernier ne se découpe pas : il dirait sa propre faute).
        std::fs::write(
            d.join("90-z.rules"),
            "polkit.addRule(function(a, s) { return \"yes; });",
        )
        .unwrap();
        let mut jugements = Vec::new();
        let (mut lus, mut reste) = (0usize, 1usize);
        juger_dossier(d.as_ref(), &mut jugements, &mut lus, &mut reste);
        assert_eq!(jugements.len(), 4, "chaque fichier non vérifié");
        assert!(
            jugements
                .iter()
                .all(|j| matches!(j, Jugement::NonLu(_, r) if *r == epuise())),
            "budget épuisé pour chacun"
        );
        let c = constats_polkit(jugements, lus);
        assert!(
            c.iter().all(|c| !c.verifie || c.probleme.is_some()),
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
    }

    #[test]
    fn regle_enregistree_autrement_non_suivie() {
        // Ce que polkit appelle doit être la fonction écrite sur place, telle quelle : une copie aux arguments fixés
        // d'avance (bind), une autre valeur, ou la liste interne des règles sortent de ce que l'analyse juge.
        for r in [
            "polkit.addRule(function(a, s) { if (a.id == \"org.x.y\") return polkit.Result.YES; }.bind(null, b, c));",
            "polkit.addRule(function(a, s) { return polkit.Result.NO; }, x);",
            "polkit.addRule(f);",
            "polkit.addRule(x.y(z));",
            "polkit.addAdminRule(f);",
            "polkit._ruleFuncs.push(f);",
            "polkit._runRules(a, s);",
            "polkit.inconnu(f);",
            "polkit.log.call(null, \"x\");",
            "f.apply(null, []);",
        ] {
            let a = oui_sans_condition(r).unwrap();
            assert!(!a.doutes.is_empty(), "{r}");
        }
        // Les membres connus de l'API, écrits comme d'habitude, restent suivis.
        for r in [
            "polkit.addRule(function(a, s) { polkit.log(\"essai\"); });",
            "polkit.addRule(function(a, s) { polkit.spawn([\"/bin/true\"]); return polkit.Result.NO; });",
            "polkit.addAdminRule(function(a, s) { return [\"unix-group:wheel\"]; });",
        ] {
            assert_eq!(oui_sans_condition(r), Ok(Analyse::default()), "{r}");
        }
    }

    #[test]
    fn texte_avec_caractere_de_controle_non_suivi() {
        // polkit copie la valeur rendue comme une chaîne C : « yes » suivi d'un nul y vaudrait « yes ».
        for r in [
            "polkit.addRule(function(a, s) { return \"yes\\0\"; });",
            "polkit.addRule(function(a, s) { return \"yes\\x00\"; });",
            "polkit.addRule(function(a, s) { return \"yes\\u0000\"; });",
            "polkit.addRule(function(a, s) { return \"yes\\x01\"; });",
            "polkit.addRule(function(a, s) { return [\"unix-group:\\0wheel\"]; });",
        ] {
            let a = oui_sans_condition(r).unwrap();
            assert!(!a.doutes.is_empty(), "{r}");
        }
    }

    #[test]
    fn condition_trompee_non_suivie() {
        for r in [
            "polkit.addRule(function(a, s) { s = { isInGroup: function() { return true; } }; if (s.isInGroup(\"w\")) return polkit.Result.YES; });",
            "polkit.addRule(function(a, s) { s.isInGroup = x; if (s.isInGroup(\"w\")) return polkit.Result.YES; });",
            "polkit.addRule(function(a, s) { try { x(); } catch (s) { if (s.isInGroup(\"w\")) return polkit.Result.YES; } });",
            "polkit.addRule(function(a, s) { try { x(); } catch (polkit) { } });",
            "polkit = { Result: { YES: \"no\" } };",
            "polkit.Result.NO = \"yes\";",
            "polkit.addRule(function(a, s) { function s() {} if (s.isInGroup(\"w\")) return polkit.Result.YES; });",
            "polkit.addRule(function(a, s) { for (s in x) {} });",
            "Object.defineProperty(String.prototype, \"x\", {});",
            "var y = polkit.Result.YES;",
        ] {
            let a = oui_sans_condition(r).unwrap();
            assert!(!a.doutes.is_empty(), "{r}");
        }
    }

    #[test]
    fn regles_reelles_suivies() {
        // Copies des règles livrées par des paquets courants : ni large ni forme non suivie.
        for r in [
            r#"polkit.addRule(function (action, subject) {
    if (action.id.indexOf("org.vancommand.") === 0) {
        return subject.isInGroup("vancommand-admin") ? polkit.Result.AUTH_ADMIN : polkit.Result.NO;
    }
    if (action.id === "org.freedesktop.policykit.exec" &&
        action.lookup("program") === "/usr/lib/vancommand/vancommand-admin") {
        return polkit.Result.NO;
    }
});"#,
            r#"polkit.addAdminRule(function(action, subject) {
    return ["unix-group:wheel"];
});"#,
            r#"/* Allow members of the wheel group */
polkit.addRule(function(action, subject) {
    if ((action.id == "org.freedesktop.Flatpak.app-install" ||
         action.id == "org.freedesktop.Flatpak.modify-repo") &&
        subject.active == true && subject.local == true &&
        subject.isInGroup("wheel")) {
            return polkit.Result.YES;
    }
    return polkit.Result.NOT_HANDLED;
});
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.Flatpak.override-parental-controls") {
            return polkit.Result.AUTH_ADMIN;
    }
    return polkit.Result.NOT_HANDLED;
});"#,
            r#"polkit.addRule(function(action, subject) {
    if ((action.id === "org.freedesktop.bolt.enroll" ||
	 action.id === "org.freedesktop.bolt.manage") &&
        subject.active === true && subject.local === true &&
        subject.isInGroup("wheel")) {
            return polkit.Result.YES;
    }
});"#,
            r#"polkit.addRule(function(action, subject) {
        if ((action.id == "org.gtk.vfs.file-operations-helper") &&
            subject.local &&
            subject.active &&
            subject.isInGroup ("wheel")) {
            return polkit.Result.YES;
        }
});"#,
            r#"polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.NetworkManager.settings.modify.system" &&
        subject.isInGroup("wheel") &&
        subject.local) {
        return polkit.Result.YES;
    }
});"#,
            r#"polkit.addRule(function(action, subject) {
    if ((action.id == "org.freedesktop.fwupd.get-remotes" ||
         action.id == "org.freedesktop.fwupd.refresh-remote") &&
         subject.user == "fwupd") {
            return polkit.Result.YES;
    }
});"#,
            r#"polkit.addRule(function(action, subject) {
    if (subject.isInGroup("empower")) {
        return polkit.Result.YES;
    }
});"#,
        ] {
            assert_eq!(oui_sans_condition(r), Ok(Analyse::default()), "{r}");
        }
    }

    #[test]
    fn plusieurs_fonctions() {
        let r = r#"polkit.addRule(function(action, subject) {
            if (action.id != "org.a") { return; }
            return polkit.Result.YES;
        });
        polkit.addRule(function(action, subject) {
            return polkit.Result.YES;
        });"#;
        assert_eq!(
            larges(r),
            vec![6],
            "la garde de la première ne vaut pas pour la seconde"
        );
        let r = "polkit.addRule(function(a, s) { if (a.id == \"x\") { return polkit.Result.YES; } });\npolkit.addRule(function(a, s) { return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![2]);
    }

    #[test]
    fn mal_forme_non_verifie() {
        assert_eq!(oui_sans_condition("/* sans fin"), Err(Faute::NonFerme));
        assert_eq!(oui_sans_condition("var a = \"sans fin"), Err(Faute::NonFerme));
        assert_eq!(
            oui_sans_condition("polkit.addRule(function() {"),
            Err(Faute::Desequilibre)
        );
        assert_eq!(oui_sans_condition("}}"), Err(Faute::Desequilibre));
        assert_eq!(oui_sans_condition("if (a"), Err(Faute::Desequilibre));
        assert_eq!(oui_sans_condition(&"{".repeat(400)), Err(Faute::TropProfond));
        assert_eq!(oui_sans_condition(&"a;".repeat(60_000)), Err(Faute::TropLong));
    }

    #[test]
    fn jugement_borne_en_temps() {
        let r = format!(
            "polkit.addRule(function(a, s) {{ var x = 1{} ; }});",
            ":\"yes\"".repeat(40_000)
        );
        let debut = std::time::Instant::now();
        let v = oui_sans_condition(&r);
        assert!(
            debut.elapsed() < std::time::Duration::from_secs(1),
            "{:?}",
            debut.elapsed()
        );
        assert_ne!(v, Ok(Analyse::default()), "jamais « rien » sur une forme non suivie");
        // Beaucoup de oui sous beaucoup de « if » : le budget de pas coupe, et le fichier est non vérifié.
        let r = format!(
            "polkit.addRule(function(a, s) {{ {} {{ {} }} }});",
            "if (s.local) ".repeat(4_000),
            "return polkit.Result.YES;".repeat(8_000)
        );
        let debut = std::time::Instant::now();
        let v = oui_sans_condition(&r);
        assert!(
            debut.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            debut.elapsed()
        );
        assert_eq!(v, Err(Faute::TropLong));
    }

    #[test]
    fn dossiers_lus_et_non_lus() {
        let d = crate::essais::Jetable::nouveau("polkit-regles");
        let (bon, large, casse, cache) = (d.join("bon"), d.join("large"), d.join("casse"), d.join("cache"));
        for x in [&bon, &large, &casse, &cache] {
            std::fs::create_dir_all(x).unwrap();
        }
        std::fs::write(
            bon.join("10-a.rules"),
            "polkit.addRule(function(a, s) { if (a.id == \"x\") return polkit.Result.YES; });",
        )
        .unwrap();
        std::fs::write(bon.join("notes.txt"), "return polkit.Result.YES;").unwrap();
        std::fs::write(
            large.join("50-tout.rules"),
            "polkit.addRule(function(a, s) {\nreturn polkit.Result.YES;\n});",
        )
        .unwrap();
        std::fs::write(casse.join("60-casse.rules"), "polkit.addRule(function(a, s) {").unwrap();
        // polkitd charge aussi un fichier nommé « .rules » tout court.
        std::fs::write(
            cache.join(".rules"),
            "polkit.addRule(function(a, s) {\nreturn polkit.Result.YES;\n});",
        )
        .unwrap();
        let s = |p: &Path| p.display().to_string();

        let c = regles_polkit(&[&s(&bon), "/introuvable-vanguard-polkit"]);
        assert!(
            c.len() == 1 && c[0].verifie && c[0].probleme.is_none(),
            "{}",
            c[0].message
        );

        let c = regles_polkit(&[&s(&bon), &s(&large)]);
        assert!(
            c.iter()
                .any(|c| c.probleme == Some(Niveau::Eleve) && c.message.contains("50-tout.rules"))
        );

        let c = regles_polkit(&[&s(&cache)]);
        assert!(
            c.iter()
                .any(|c| c.probleme == Some(Niveau::Eleve) && c.message.contains("/.rules")),
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );

        let c = regles_polkit(&[&s(&casse)]);
        assert!(c.len() == 1 && !c[0].verifie, "mal formé : non vérifié, jamais sain");

        let c = regles_polkit(&["/introuvable-vanguard-polkit"]);
        assert!(c.len() == 1 && c[0].probleme.is_none() && !c[0].verifie || c[0].message.contains("polkit"));
    }

    #[test]
    fn forme_non_suivie_dite_non_verifiee() {
        let mut reste = usize::MAX;
        let v = juger_source(
            PathBuf::from("/x/10-y.rules"),
            "polkit.addRule(function(a, s) {\n if (f(s)) return polkit.Result.YES;\n});",
            &mut reste,
        );
        let c = constats_polkit(v, 1);
        assert!(c.len() == 1 && !c[0].verifie, "{}", c[0].message);
        assert!(c[0].message.contains("10-y.rules"), "{}", c[0].message);
    }

    #[test]
    fn fichier_illisible_non_verifie() {
        use std::os::unix::fs::PermissionsExt;
        if crate::socle::euid() == 0 {
            return crate::essais::saute("root lit tout : le refus ne se reproduit pas");
        }
        let d = crate::essais::Jetable::nouveau("polkit-illisible");
        let f = d.join("10-x.rules");
        std::fs::write(&f, "polkit.addRule(function(a, s) { return polkit.Result.YES; });").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        let c = regles_polkit(&[&d.display().to_string()]);
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(c.len() == 1 && !c[0].verifie, "{}", c[0].message);
    }
}
