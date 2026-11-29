//! Les règles de polkit trop larges : un fichier .rules qui rend polkit.Result.YES (ou « yes ») sans condition sur
//! l'action, le groupe ou le compte donne cette action à tout programme local, sans mot de passe. Les règles sont du
//! JavaScript : une petite analyse bornée les lit, sans les exécuter. Elle saute les commentaires, les textes et les
//! motifs, suit les « if » et « switch » (avec ou sans accolades, « else » compris), les gardes (« if (action.id !=
//! …) return; » avant le YES) et les conditions de la même instruction (« ? : », « && »). Une condition compte quand
//! elle nomme action.id, action.lookup, subject.isInGroup, subject.isInNetGroup, subject.user ou subject.groups ;
//! subject.local et subject.active ne restreignent personne. Limites connues, dites au rapport : une condition
//! passée par une variable ou une fonction d'aide, et un YES rangé dans une variable, ne se suivent pas.
//!
//! Un dossier ou un fichier qui ne se lit pas (sous Arch, /etc/polkit-1/rules.d est réservé à root et au groupe
//! polkitd), trop gros ou mal équilibré : non vérifié, jamais « rien de large ».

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

/// Les propriétés qui font une condition sur l'action, le groupe ou le compte.
const MARQUES: &[&str] = &["id", "lookup", "isInGroup", "isInNetGroup", "user", "groups"];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Jeton {
    Mot(String),
    Signe(char),
    Texte(String),
    Motif,
    Nombre,
}

/// Pourquoi un fichier ne s'analyse pas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Faute {
    NonFerme,
    TropLong,
    TropProfond,
    Desequilibre,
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
        }
    }
}

/// Un motif (/…/) peut-il commencer après ce jeton ? Sinon, « / » est une division.
fn motif_possible(avant: Option<&Jeton>) -> bool {
    match avant {
        None => true,
        Some(Jeton::Signe(c)) => "(,=:[!&|?{};+-*%<>~^".contains(*c),
        Some(Jeton::Mot(m)) => matches!(
            m.as_str(),
            "return" | "typeof" | "case" | "in" | "of" | "delete" | "void" | "throw" | "new"
        ),
        Some(_) => false,
    }
}

/// Les jetons d'un fichier, chacun avec sa ligne.
fn decouper(source: &str) -> Result<Vec<(Jeton, u32)>, Faute> {
    let c: Vec<char> = source.chars().collect();
    let mut jetons: Vec<(Jeton, u32)> = Vec::new();
    let mut i = 0usize;
    let mut ligne = 1u32;
    while let Some(&ch) = c.get(i) {
        if jetons.len() > JETONS_MAX {
            return Err(Faute::TropLong);
        }
        let suivant = c.get(i.saturating_add(1)).copied();
        if ch == '\n' {
            ligne = ligne.saturating_add(1);
            i = i.saturating_add(1);
        } else if ch.is_whitespace() {
            i = i.saturating_add(1);
        } else if ch == '/' && suivant == Some('/') {
            while c.get(i).is_some_and(|&x| x != '\n') {
                i = i.saturating_add(1);
            }
        } else if ch == '/' && suivant == Some('*') {
            i = i.saturating_add(2);
            loop {
                match c.get(i) {
                    None => return Err(Faute::NonFerme),
                    Some('*') if c.get(i.saturating_add(1)) == Some(&'/') => {
                        i = i.saturating_add(2);
                        break;
                    }
                    Some('\n') => ligne = ligne.saturating_add(1),
                    Some(_) => {}
                }
                i = i.saturating_add(1);
            }
        } else if matches!(ch, '"' | '\'' | '`') {
            let debut = ligne;
            let mut texte = String::new();
            i = i.saturating_add(1);
            loop {
                match c.get(i) {
                    None => return Err(Faute::NonFerme),
                    Some('\\') => {
                        let Some(&x) = c.get(i.saturating_add(1)) else {
                            return Err(Faute::NonFerme);
                        };
                        if x == '\n' {
                            ligne = ligne.saturating_add(1);
                        }
                        texte.push(x);
                        i = i.saturating_add(2);
                        continue;
                    }
                    Some(&x) if x == ch => break,
                    Some('\n') if ch != '`' => return Err(Faute::NonFerme),
                    Some(&x) => {
                        if x == '\n' {
                            ligne = ligne.saturating_add(1);
                        }
                        texte.push(x);
                    }
                }
                i = i.saturating_add(1);
            }
            i = i.saturating_add(1);
            jetons.push((Jeton::Texte(texte), debut));
        } else if ch == '/' && motif_possible(jetons.last().map(|(j, _)| j)) {
            let mut classe = false;
            i = i.saturating_add(1);
            loop {
                match c.get(i) {
                    None | Some('\n') => return Err(Faute::NonFerme),
                    Some('\\') => {
                        i = i.saturating_add(2);
                        continue;
                    }
                    Some('[') => classe = true,
                    Some(']') => classe = false,
                    Some('/') if !classe => break,
                    Some(_) => {}
                }
                i = i.saturating_add(1);
            }
            i = i.saturating_add(1);
            while c.get(i).is_some_and(char::is_ascii_alphabetic) {
                i = i.saturating_add(1);
            }
            jetons.push((Jeton::Motif, ligne));
        } else if ch.is_alphabetic() || ch == '_' || ch == '$' {
            let debut = i;
            while c.get(i).is_some_and(|&x| x.is_alphanumeric() || x == '_' || x == '$') {
                i = i.saturating_add(1);
            }
            jetons.push((Jeton::Mot(c.get(debut..i).unwrap_or_default().iter().collect()), ligne));
        } else if ch.is_ascii_digit() {
            while c.get(i).is_some_and(|&x| x.is_ascii_alphanumeric() || x == '.') {
                i = i.saturating_add(1);
            }
            jetons.push((Jeton::Nombre, ligne));
        } else {
            jetons.push((Jeton::Signe(ch), ligne));
            i = i.saturating_add(1);
        }
    }
    Ok(jetons)
}

/// Ces jetons nomment-ils l'action, un groupe ou un compte (« .id », « .isInGroup »…) ?
fn marque(jetons: &[(Jeton, u32)]) -> bool {
    jetons
        .windows(2)
        .any(|w| matches!(w, [(Jeton::Signe('.'), _), (Jeton::Mot(m), _)] if MARQUES.contains(&m.as_str())))
}

/// Un « oui » de polkit commence-t-il à ce jeton : polkit.Result.YES, ou le texte « yes » rendu ?
fn oui_a(jetons: &[(Jeton, u32)], k: usize) -> bool {
    let mot = |i: usize, m: &str| matches!(jetons.get(i), Some((Jeton::Mot(x), _)) if x == m);
    let point = |i: usize| matches!(jetons.get(i), Some((Jeton::Signe('.'), _)));
    if mot(k, "polkit")
        && point(k.saturating_add(1))
        && mot(k.saturating_add(2), "Result")
        && point(k.saturating_add(3))
        && mot(k.saturating_add(4), "YES")
    {
        return true;
    }
    matches!(jetons.get(k), Some((Jeton::Texte(t), _)) if t == "yes")
        && k.checked_sub(1)
            .and_then(|p| jetons.get(p))
            .is_some_and(|(j, _)| matches!(j, Jeton::Mot(m) if m == "return") || matches!(j, Jeton::Signe('?' | ':')))
}

/// Un bloc ouvert : celui du fichier, d'une accolade, ou le corps sans accolade d'un « if ».
#[allow(clippy::struct_excessive_bools)] // l'état d'un bloc, un fait par champ
struct Cadre {
    /// Tout ce qui s'y passe est sous une condition qui compte.
    conditionne: bool,
    accolade: bool,
    /// Profondeur des parenthèses à l'ouverture (un corps sans accolade finit au « ; » de ce niveau).
    parentheses: usize,
    /// Corps d'un « if » ou d'un « switch » : sa condition compte-t-elle ?
    si: Option<bool>,
    a_retour: bool,
    a_oui: bool,
    /// Une garde l'a précédé (« if (condition) return; ») : la suite du bloc est conditionnée.
    garde_suite: bool,
    /// Le dernier « if » fermé dans ce bloc, pour un « else » qui suivrait.
    dernier_si: Option<bool>,
    debut_instruction: usize,
}

impl Cadre {
    fn nouveau(conditionne: bool, accolade: bool, parentheses: usize, si: Option<bool>, debut: usize) -> Cadre {
        Cadre {
            conditionne,
            accolade,
            parentheses,
            si,
            a_retour: false,
            a_oui: false,
            garde_suite: false,
            dernier_si: None,
            debut_instruction: debut,
        }
    }
}

fn fermer(pile: &mut Vec<Cadre>, apres: usize) {
    let Some(c) = pile.pop() else { return };
    if let Some(p) = pile.last_mut() {
        p.a_retour |= c.a_retour;
        p.a_oui |= c.a_oui;
        p.debut_instruction = apres;
        if let Some(q) = c.si {
            p.dernier_si = Some(q);
            if q && c.a_retour && !c.a_oui {
                p.garde_suite = true;
            }
        }
    }
}

/// Les lignes des « oui » sans condition d'un fichier de règles.
pub(super) fn oui_sans_condition(source: &str) -> Result<Vec<u32>, Faute> {
    let jetons = decouper(source)?;
    let mut pile = vec![Cadre::nouveau(false, true, 0, None, 0)];
    let mut parentheses = 0usize;
    // Le corps attendu après « if (…) » ou « else » : (sa condition compte, corps de « if »).
    let mut attente: Option<(bool, bool)> = None;
    let mut sinon_herite: Option<bool> = None;
    let mut trouves = Vec::new();
    let mut k = 0usize;
    while let Some((jeton, ligne)) = jetons.get(k) {
        if pile.len() > PROFONDEUR_MAX {
            return Err(Faute::TropProfond);
        }
        let conditionne_haut = pile.last().is_some_and(|c| c.conditionne);
        if let Some((qualifie, si)) = attente.take() {
            let conditionne = conditionne_haut || qualifie;
            let si = si.then_some(qualifie);
            if *jeton == Jeton::Signe('{') {
                pile.push(Cadre::nouveau(conditionne, true, parentheses, si, k.saturating_add(1)));
                k = k.saturating_add(1);
                continue;
            }
            pile.push(Cadre::nouveau(conditionne, false, parentheses, si, k));
        }
        match jeton {
            Jeton::Mot(m)
                if (m == "if" || m == "switch")
                    && jetons
                        .get(k.saturating_add(1))
                        .is_some_and(|j| j.0 == Jeton::Signe('(')) =>
            {
                let mut niveau = 0usize;
                let mut fin = None;
                for (i, (j, _)) in jetons.iter().enumerate().skip(k.saturating_add(1)) {
                    match j {
                        Jeton::Signe('(') => niveau = niveau.saturating_add(1),
                        Jeton::Signe(')') => {
                            niveau = niveau.checked_sub(1).ok_or(Faute::Desequilibre)?;
                            if niveau == 0 {
                                fin = Some(i);
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                let fin = fin.ok_or(Faute::Desequilibre)?;
                let qualifie = marque(jetons.get(k.saturating_add(2)..fin).unwrap_or_default())
                    || sinon_herite.take().unwrap_or(false);
                attente = Some((qualifie, true));
                k = fin.saturating_add(1);
                continue;
            }
            Jeton::Mot(m) if m == "else" => {
                let herite = pile.last().and_then(|c| c.dernier_si).unwrap_or(false);
                if jetons
                    .get(k.saturating_add(1))
                    .is_some_and(|j| matches!(&j.0, Jeton::Mot(x) if x == "if"))
                {
                    sinon_herite = Some(herite);
                } else {
                    attente = Some((herite, false));
                }
            }
            Jeton::Mot(m) if m == "return" => {
                if let Some(c) = pile.last_mut() {
                    c.a_retour = true;
                }
            }
            Jeton::Signe('{') => pile.push(Cadre::nouveau(
                conditionne_haut,
                true,
                parentheses,
                None,
                k.saturating_add(1),
            )),
            Jeton::Signe('}') => {
                while pile.last().is_some_and(|c| !c.accolade) {
                    fermer(&mut pile, k.saturating_add(1));
                }
                if pile.len() <= 1 {
                    return Err(Faute::Desequilibre);
                }
                fermer(&mut pile, k.saturating_add(1));
            }
            Jeton::Signe('(' | '[') => parentheses = parentheses.saturating_add(1),
            Jeton::Signe(')' | ']') => parentheses = parentheses.checked_sub(1).ok_or(Faute::Desequilibre)?,
            Jeton::Signe(';') => {
                if pile.last().is_some_and(|c| c.accolade) {
                    if let Some(c) = pile.last_mut() {
                        c.debut_instruction = k.saturating_add(1);
                    }
                } else {
                    while pile.last().is_some_and(|c| !c.accolade && c.parentheses == parentheses) {
                        fermer(&mut pile, k.saturating_add(1));
                    }
                }
            }
            _ => {}
        }
        if oui_a(&jetons, k) {
            let debut = pile.last().map_or(0, |c| c.debut_instruction).min(k);
            let sous_condition =
                pile.iter().any(|c| c.conditionne || c.garde_suite) || marque(jetons.get(debut..k).unwrap_or_default());
            if let Some(c) = pile.last_mut() {
                c.a_oui = true;
            }
            if !sous_condition {
                trouves.push(*ligne);
            }
        }
        k = k.saturating_add(1);
    }
    while pile.last().is_some_and(|c| !c.accolade) {
        fermer(&mut pile, k);
    }
    if pile.len() != 1 || parentheses != 0 || attente.is_some() {
        return Err(Faute::Desequilibre);
    }
    Ok(trouves)
}

/// Un fichier jugé : ses « oui » sans condition, ou pourquoi il ne s'est pas lu.
pub(super) enum Jugement {
    Large(PathBuf, Vec<u32>),
    NonLu(String, Raison),
}

fn juger_dossier(dossier: &Path, jugements: &mut Vec<Jugement>, lus: &mut usize) -> bool {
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
    let mut fichiers: Vec<PathBuf> = entrees
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "rules"))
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
        jugements.extend(juger_source(f, &texte));
    }
    true
}

/// Le jugement du texte d'un fichier de règles déjà lu : rien s'il n'accorde rien sans condition. Le corpus de
/// détection (`linux/corpus.rs`) l'appelle avec des règles fabriquées.
pub(super) fn juger_source(fichier: PathBuf, texte: &str) -> Option<Jugement> {
    match oui_sans_condition(texte) {
        Ok(lignes) if lignes.is_empty() => None,
        Ok(lignes) => Some(Jugement::Large(fichier, lignes)),
        Err(faute) => Some(Jugement::NonLu(
            fichier.display().to_string(),
            Raison::Refuse(faute.texte().into()),
        )),
    }
}

/// Les constats des règles de polkit de ces dossiers.
pub(super) fn regles_polkit(dossiers: &[&str]) -> Vec<Constat> {
    let mut jugements = Vec::new();
    let mut lus = 0usize;
    let mut existants = 0usize;
    for d in dossiers {
        existants = existants.saturating_add(usize::from(juger_dossier(Path::new(d), &mut jugements, &mut lus)));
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
                let lignes = lignes.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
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
                    "Règles polkit lues ({lus} fichiers) : aucune n'accorde d'action sans condition.",
                    "polkit rules read ({lus} files): none grants an action without condition."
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

    fn larges(s: &str) -> Vec<u32> {
        oui_sans_condition(s).unwrap()
    }

    #[test]
    fn oui_nu_trouve() {
        let r = "polkit.addRule(function(action, subject) {\n    return polkit.Result.YES;\n});\n";
        assert_eq!(larges(r), vec![2]);
        let r = "polkit.addRule(function(a, s) { if (s.local && s.active) { return polkit.Result.YES; } });";
        assert_eq!(larges(r), vec![1], "local et actif ne restreignent personne");
        let r = "polkit.addRule(function(a, s) { return \"yes\"; });";
        assert_eq!(larges(r), vec![1], "le texte yes vaut YES");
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
        let r = "polkit.addRule(function(a, s) { switch (a.id) { case \"x\": return polkit.Result.YES; } });";
        assert!(larges(r).is_empty(), "switch");
        let r =
            "polkit.addRule(function(a, s) { if (s.user == \"bob\") { x(); } else { return polkit.Result.YES; } });";
        assert!(larges(r).is_empty(), "else d'une condition qui compte");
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
        assert!(larges(r).is_empty(), "accolade dans un motif");
        let r = "polkit.addRule(function(a, s) { var x = 4 / 2; return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![1], "une division n'ouvre pas de motif");
        let r = "polkit.addRule(function(a, s) { var t = `a\n${\"b\"}`;\n return polkit.Result.YES; });";
        assert_eq!(larges(r), vec![3], "lignes comptées dans un gabarit");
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
        assert_eq!(oui_sans_condition("a \\"), Ok(vec![]));
    }

    #[test]
    fn dossiers_lus_et_non_lus() {
        let d = crate::essais::Jetable::nouveau("polkit-regles");
        let (bon, large, casse) = (d.join("bon"), d.join("large"), d.join("casse"));
        for x in [&bon, &large, &casse] {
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

        let c = regles_polkit(&[&s(&casse)]);
        assert!(c.len() == 1 && !c[0].verifie, "mal formé : non vérifié, jamais sain");

        let c = regles_polkit(&["/introuvable-vanguard-polkit"]);
        assert!(c.len() == 1 && c[0].probleme.is_none() && !c[0].verifie || c[0].message.contains("polkit"));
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
