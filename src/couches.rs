//! Pour les tests seulement : la garde des couches. Un module du bas (lecteurs de formats, socle, langue…) n'importe
//! jamais un module du haut. C'est la condition pour le sortir un jour dans une crate à part (1re crate « lecteurs
//! purs », van-socle, Vantools) : Cargo refuse un cycle entre crates, et le 4 déc. 2026, 63 des 82 modules de tête
//! formaient un seul cycle. Les liens qui montent aujourd'hui sont écrits ci-dessous, un par un ; la liste ne fait
//! que rapetisser : un lien nouveau arrête l'essai, et un lien écrit qui n'existe plus aussi, pour qu'on le retire.
//! Même cliquet pour les appels du reste de Vanguard vers les modules promis à Vantools.
//!
//! La lecture passe par l'arbre de `syn` et suit les modules comme rustc depuis src/main.rs (`mod x;`, `x/mod.rs`,
//! attribut `path`, direct ou par `cfg_attr` (chaque fichier possible est lu), modules en ligne) : un commentaire ou
//! une chaîne ne comptent pas, un élément que rustc retire hors essais non plus (`#[test]`, un `cfg` sûrement faux
//! sans `test` ni `kani`). Un lien est un chemin `crate::x`, `$crate::x` ou `super::…::x` qui remonte à la racine,
//! dans le code, un `use`, les jetons d'une macro ou d'un attribut ; dans src/main.rs, un chemin qui commence par un
//! module de tête aussi. `x` est un module de tête, une macro `#[macro_export]` (comptée pour son module), ou sinon
//! un nom posé à la racine (élément de main.rs, import de la racine) : le pseudo-module `racine`, qui est du haut.
//! Un `pub use` qui ferait passer un lien interdit par un module permis (blanchiment) est refusé à part.
//!
//! La crate des lecteurs purs (lecteurs/, vanguard-lecteurs : archives, PE, SQLite, masque, progression) est le bas
//! le plus bas : ses fichiers ne peuvent rien importer de Vanguard, Cargo l'impose (une dépendance de Vanguard ne
//! le voit pas, et un cycle entre crates est refusé) ; ils ne sont donc pas lus ici. Ce que src/main.rs en reprend
//! (`use vanguard_lecteurs::…`) compte pour le pseudo-module `lecteurs`, du bas. build.rs lit les quatre racines de
//! `SOURCES_DU_VOCABULAIRE` pour le vocabulaire, sans juger leur forme : les fichiers de lecteurs/src gardent ici des
//! règles de forme (`forme_des_lecteurs`, lue à l'arbre de `syn`, mots
//! comparés sans leur `r#`) : aucun attribut `path` (direct, par `cfg_attr`, dans les jetons d'une macro, vers quelque
//! fichier que ce soit), sauf la preuve de Kani de sqlite.rs vérifiée à l'arbre ; ni `include!`, ni `macro_use` ;
//! `include_str!` et `include_bytes!` dans un module `#[cfg(test)]` seulement (des données d'essai) ; aucun `unsafe`
//! dans les jetons d'une macro, définie ou appelée, ou d'un attribut, que le refus de l'unsafe de la crate ne juge pas.
//!
//! La crate de base (base/, van-base : adresses, chemins, empreintes, JSONC, nombres, fiche du système, fenêtre
//! unique) est du bas sous le même régime : Cargo l'empêche d'importer Vanguard, et ses fichiers suivent les mêmes
//! règles de forme, sans aucune exception (`forme_d_une_crate`). Elle n'a pas de pseudo-module à elle :
//! src/socle/mod.rs la reprend (`pub(crate) use van_base::{…};`), et ce qu'on y appelle par `crate::socle::…`
//! compte pour `socle`, déjà du bas.
//!
//! La crate des textes (texte/, van-texte : macros de texte, langue, niveaux de risque) est du bas sous le même
//! régime de forme. Ce que src/main.rs en reprend (`pub use van_texte::{tr, …}`) compte pour le pseudo-module
//! `texte`, du bas. Une exception à « rien de Vanguard » : `trp!` écrit `crate::ui::imprimer` sans `$`, que rustc lit
//! dans la crate qui l'appelle. Ce lien ne se voit pas depuis src/main.rs : il est écrit à part (`MONTANT_DE_TRP`),
//! et `seule_trp_nomme_l_appelant` refuse qu'une autre macro écrive `crate` sans `$` ou fasse taire clippy
//! (`crate_in_macro_def`) ; un chemin sans `crate` n'y est pas lu (son `raccourci :`).
//!
//! raccourci : un attribut engendré par une macro à métavariable (`#[$a]`, `#[$($t)*]`, appelée avec
//! `path = "…"`) ne se voit pas à l'arbre et n'est pas chassé ; une macro d'une dépendance qui lirait un fichier non
//! plus (la crate n'en prend qu'une, miniz_oxide, sans macro de ce genre). À fermer si lecteurs/src prend une macro
//! qui déclare un module, ou une dépendance à macros.
//!
//! raccourci : un lien se lit entre modules de tête, pas fichier par fichier, et une paire listée couvre chaque
//! nouvel endroit qui la répète ; un `cfg(test)` posé sur une instruction, un champ ou un bras compte comme du
//! programme (le sens prudent : un lien de trop, jamais un de moins). À affiner quand la 1re crate demandera une
//! garde fichier par fichier.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{ImplItem, Item, Meta, Token};

/// Le pseudo-module des noms posés à la racine (src/main.rs) : il est du haut.
const RACINE: &str = "racine";

/// Le pseudo-module des noms que src/main.rs reprend de la crate des lecteurs : il est du bas.
const LECTEURS: &str = "lecteurs";

/// Les sources des deux crates du bas, depuis la racine du dépôt : la base (base/, van-base) et les lecteurs.
const BASE_SRC: &str = "base/src";
const LECTEURS_SRC: &str = "lecteurs/src";
/// Les sources de la crate des textes (texte/, van-texte) : la seule crate qui porte des macros de texte, lue par
/// build.rs et outils/textes.py comme src/.
const TEXTE_SRC: &str = "texte/src";

/// Le pseudo-module des macros de texte que src/main.rs reprend de la crate des textes (`pub use van_texte::{tr, …}`) :
/// il est du bas.
const TEXTE: &str = "texte";

/// Les modules du bas : ils n'importent que d'autres modules du bas.
const BAS: [&str; 5] = [LECTEURS, TEXTE, "langue", "risk", "socle"];

/// Les liens qui montent du bas aujourd'hui (de, vers) : chacun est une dette à retirer, jamais à agrandir.
const MONTANTS: &[(&str, &str)] = &[
    // socle : la descente sans lien de la Console (ouvrir_console.rs : `machine::linux::garde::ouvrir`, poignées de
    // Windows), propre à Vanguard et laissée là exprès ; le profil de Windows lu par personnel.rs
    // (`machine::windows::environnement`).
    ("socle", "machine"),
];

/// La dette de `trp!` (texte/src/langue.rs), comme une ligne de MONTANTS (de, vers) : son corps écrit
/// `crate::ui::imprimer` sans `$`, que rustc lit dans la crate qui l'appelle ; van-texte dépend ainsi, par le nom, du
/// module `ui` de Vanguard. La lecture part de src/main.rs et ne voit pas ce lien : il est écrit ici, à part, et ne
/// fait que disparaître (le jour où `trp!` reçoit son écran autrement). `seule_trp_nomme_l_appelant` le tient.
const MONTANT_DE_TRP: (&str, &str) = (TEXTE, "ui");

/// Les modules promis à Vantools (dépannage, optimisation, nettoyage…), d'après l'étude de la famille du 19 nov.
const VANTOOLS: [&str; 11] = [
    "a_laisser",
    "copier",
    "depanner",
    "dns_rapide",
    "fiche",
    "gaming",
    "lenteur",
    "logiciels",
    "nettoyer",
    "optimiser",
    "ordinateurs",
];

/// Les appels d'aujourd'hui du reste de Vanguard vers ces modules (de, vers) : chacun passera par le canal de la
/// famille ou par van-socle ; la liste ne fait que rapetisser.
const VERS_VANTOOLS: &[(&str, &str)] = &[
    ("annulation", "optimiser"),
    ("changements", "optimiser"),
    ("corriger", "optimiser"),
    ("deploiement", "logiciels"),
    ("desinstaller", "gaming"),
    ("desinstaller", "optimiser"),
    ("diagnostic", "fiche"),
    ("entretien", "nettoyer"),
    ("machine", "copier"),
    ("machine", "dns_rapide"),
    ("machine", "gaming"),
    ("machine", "optimiser"),
    ("menu", "a_laisser"),
    ("menu", "copier"),
    ("menu", "depanner"),
    ("menu", "dns_rapide"),
    ("menu", "fiche"),
    ("menu", "gaming"),
    ("menu", "lenteur"),
    ("menu", "logiciels"),
    ("menu", "nettoyer"),
    ("menu", "optimiser"),
    ("menu", "ordinateurs"),
    ("mise_a_jour", "optimiser"),
    ("options_defense", "optimiser"),
    // src/main.rs : l'aiguillage des commandes (`vanguard optimiser`, `vanguard fiche`…).
    ("racine", "a_laisser"),
    ("racine", "copier"),
    ("racine", "depanner"),
    ("racine", "dns_rapide"),
    ("racine", "fiche"),
    ("racine", "gaming"),
    ("racine", "lenteur"),
    ("racine", "logiciels"),
    ("racine", "nettoyer"),
    ("racine", "optimiser"),
    ("racine", "ordinateurs"),
    ("protection", "copier"),
    ("protection", "depanner"),
    ("protection", "optimiser"),
    ("reparer", "nettoyer"),
    ("reseau", "dns_rapide"),
    ("reseau", "optimiser"),
    ("sauvegarde", "copier"),
    ("traces", "copier"),
    ("verifier_cle", "copier"),
];

/// Un lien d'un module de tête vers un autre, avec le premier fichier où il se voit.
type Liens = BTreeMap<(String, String), String>;

/// Un fichier de module à lire : son chemin de module depuis la racine, le fichier, et le dossier de ses `mod x;`.
type ALire = (Vec<String>, PathBuf, PathBuf);

/// Vrai si rustc retire `attributs` (et leur élément) du programme : `#[test]`, ou un `cfg` sûrement faux quand
/// `test` et `kani` le sont.
fn essai(attributs: &[syn::Attribute]) -> bool {
    attributs.iter().any(|a| match &a.meta {
        Meta::Path(p) => p.is_ident("test"),
        Meta::List(l) if l.path.is_ident("cfg") => l.parse_args::<Meta>().is_ok_and(|m| faux_hors_essais(&m)),
        _ => false,
    })
}

/// Vrai si le prédicat `m` d'un `cfg` est sûrement faux quand `test` et `kani` le sont : `test`, `kani`, un `all`
/// dont un membre l'est, un `any` dont tous les membres le sont. `not(…)` et le reste comptent comme vrais (le sens
/// prudent : l'élément reste lu).
fn faux_hors_essais(m: &Meta) -> bool {
    match m {
        Meta::Path(p) => p.is_ident("test") || p.is_ident("kani"),
        Meta::List(l) => {
            let Ok(membres) = l.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated) else {
                return false;
            };
            if l.path.is_ident("all") {
                membres.iter().any(faux_hors_essais)
            } else if l.path.is_ident("any") {
                membres.iter().all(faux_hors_essais)
            } else {
                false
            }
        }
        Meta::NameValue(_) => false,
    }
}

/// Les chemins d'un attribut `path` sur un module : (le direct, ceux posés par `cfg_attr(condition, path = …)`).
fn chemins_d_attribut(attributs: &[syn::Attribute]) -> (Option<String>, Vec<String>) {
    let valeur = |m: &Meta| match m {
        Meta::NameValue(nv) if nv.path.is_ident("path") => match &nv.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s), ..
            }) => Some(s.value()),
            _ => None,
        },
        _ => None,
    };
    let mut direct = None;
    let mut conditionnels = Vec::new();
    for a in attributs {
        match &a.meta {
            Meta::List(l) if l.path.is_ident("cfg_attr") => {
                let membres = l
                    .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    .unwrap_or_else(|e| panic!("cfg_attr illisible : {e}"));
                conditionnels.extend(membres.iter().skip(1).filter_map(valeur));
            }
            m => direct = direct.or_else(|| valeur(m)),
        }
    }
    (direct, conditionnels)
}

fn attributs_element(i: &Item) -> &[syn::Attribute] {
    match i {
        Item::Const(x) => &x.attrs,
        Item::Enum(x) => &x.attrs,
        Item::ExternCrate(x) => &x.attrs,
        Item::Fn(x) => &x.attrs,
        Item::ForeignMod(x) => &x.attrs,
        Item::Impl(x) => &x.attrs,
        Item::Macro(x) => &x.attrs,
        Item::Mod(x) => &x.attrs,
        Item::Static(x) => &x.attrs,
        Item::Struct(x) => &x.attrs,
        Item::Trait(x) => &x.attrs,
        Item::TraitAlias(x) => &x.attrs,
        Item::Type(x) => &x.attrs,
        Item::Union(x) => &x.attrs,
        Item::Use(x) => &x.attrs,
        _ => &[],
    }
}

fn attributs_impl(i: &ImplItem) -> &[syn::Attribute] {
    match i {
        ImplItem::Const(x) => &x.attrs,
        ImplItem::Fn(x) => &x.attrs,
        ImplItem::Type(x) => &x.attrs,
        ImplItem::Macro(x) => &x.attrs,
        _ => &[],
    }
}

/// Le lecteur d'un fichier : les liens de son module de tête, et les fichiers de ses sous-modules à lire ensuite.
struct Lecteur<'a> {
    noms_de_tete: &'a BTreeSet<String>,
    /// Le module de tête du fichier (`racine` pour src/main.rs).
    origine: String,
    fichier: String,
    module: Vec<String>,
    dossier: PathBuf,
    /// Le dossier du fichier, d'où part un attribut `path` hors d'un module en ligne (comme pour rustc).
    ici: PathBuf,
    /// La profondeur des modules en ligne où l'on est.
    en_ligne: usize,
    /// Les liens bruts : (module de tête d'origine, premier nom après la racine), résolus par `resoudre`.
    liens: Liens,
    /// Les mêmes, pour les seuls `pub use` (ré-exports).
    reexports: Liens,
    /// Dans un `pub use` en ce moment.
    public: bool,
    /// Les macros `#[macro_export]` définies ici : (nom, module de tête).
    macros: BTreeMap<String, String>,
    a_lire: Vec<ALire>,
    /// Les `use …::*` qui remontent à la racine : un lien qu'on ne sait pas nommer.
    etoiles: Vec<String>,
}

impl Lecteur<'_> {
    /// Le chemin `segments` vu depuis le module en cours : s'il remonte à la racine, le nom qui suit est un lien
    /// brut (module de tête, macro exportée ou nom de la racine, voir `resoudre`).
    fn vise(&mut self, segments: &[String]) {
        let mut module = self.module.clone();
        let mut i = 0usize;
        match segments.first().map(String::as_str) {
            Some("crate") => {
                module.clear();
                i = 1;
            }
            Some("super") => {
                while segments.get(i).is_some_and(|s| s == "super") {
                    if module.pop().is_none() {
                        return;
                    }
                    i += 1;
                }
            }
            Some("self") => i = 1,
            // À la racine même (src/main.rs), un module de tête se nomme sans `crate::`.
            Some(x) if self.module.is_empty() && self.noms_de_tete.contains(x) => {}
            _ => return,
        }
        if !module.is_empty() {
            return;
        }
        let Some(vers) = segments.get(i) else { return };
        if vers == "*" {
            self.etoiles.push(self.fichier.clone());
            return;
        }
        let cle = (self.origine.clone(), vers.clone());
        if self.public {
            self.reexports
                .entry(cle.clone())
                .or_insert_with(|| self.fichier.clone());
        }
        self.liens.entry(cle).or_insert_with(|| self.fichier.clone());
    }

    fn arbre(&mut self, prefixe: &mut Vec<String>, arbre: &syn::UseTree) {
        let feuille = |l: &mut Self, prefixe: &mut Vec<String>, nom: String| {
            prefixe.push(nom);
            l.vise(prefixe);
            prefixe.pop();
        };
        match arbre {
            syn::UseTree::Path(p) => {
                prefixe.push(p.ident.to_string());
                self.arbre(prefixe, &p.tree);
                prefixe.pop();
            }
            syn::UseTree::Name(n) => feuille(self, prefixe, n.ident.to_string()),
            syn::UseTree::Rename(r) => feuille(self, prefixe, r.ident.to_string()),
            syn::UseTree::Glob(_) => feuille(self, prefixe, "*".to_string()),
            syn::UseTree::Group(g) => {
                for t in &g.items {
                    self.arbre(prefixe, t);
                }
            }
        }
    }

    /// Les chemins écrits dans des jetons (macro, attribut, élément que syn garde tel quel) : `crate :: x`,
    /// `$crate :: x`, `super :: … :: x`, `crate :: {a, b}`, `crate :: *`, à toute profondeur.
    fn jetons(&mut self, flux: TokenStream) {
        let arbres: Vec<TokenTree> = flux.into_iter().collect();
        let mut i = 0usize;
        while let Some(t) = arbres.get(i) {
            match t {
                TokenTree::Group(g) => self.jetons(g.stream()),
                TokenTree::Ident(id) if matches!(id.to_string().as_str(), "crate" | "super" | "self") => {
                    let mut segments = vec![id.to_string()];
                    let mut j = i + 1;
                    while let (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b)), Some(TokenTree::Ident(s))) =
                        (arbres.get(j), arbres.get(j + 1), arbres.get(j + 2))
                    {
                        if a.as_char() != ':' || b.as_char() != ':' {
                            break;
                        }
                        segments.push(s.to_string());
                        j += 3;
                    }
                    let deux_points = matches!((arbres.get(j), arbres.get(j + 1)),
                        (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == ':' && b.as_char() == ':');
                    match arbres.get(j + 2) {
                        Some(TokenTree::Group(g)) if deux_points && g.delimiter() == proc_macro2::Delimiter::Brace => {
                            let flux: TokenStream = arbres[i..j + 3].iter().cloned().collect();
                            let arbre: syn::UseTree = syn::parse2(flux).unwrap_or_else(|e| {
                                panic!(
                                    "{} : groupe illisible après `{}` : {e}",
                                    self.fichier,
                                    segments.join("::")
                                )
                            });
                            self.arbre(&mut Vec::new(), &arbre);
                            i = j + 3;
                            continue;
                        }
                        Some(TokenTree::Punct(p)) if deux_points && p.as_char() == '*' => segments.push("*".into()),
                        _ => {}
                    }
                    self.vise(&segments);
                }
                _ => {}
            }
            i += 1;
        }
    }
}

impl<'ast> Visit<'ast> for Lecteur<'_> {
    fn visit_item(&mut self, i: &'ast Item) {
        if essai(attributs_element(i)) {
            return;
        }
        if let Item::Macro(m) = i
            && let Some(nom) = &m.ident
            && m.attrs.iter().any(|a| a.path().is_ident("macro_export"))
        {
            self.macros.insert(nom.to_string(), self.origine.clone());
        }
        visit::visit_item(self, i);
    }

    fn visit_impl_item(&mut self, i: &'ast ImplItem) {
        if !essai(attributs_impl(i)) {
            visit::visit_impl_item(self, i);
        }
    }

    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        let nom = m.ident.to_string();
        let (direct, conditionnels) = chemins_d_attribut(&m.attrs);
        // Comme rustc : hors d'un module en ligne, `path` part du dossier du fichier ; dedans, du dossier du module.
        let depart = if self.en_ligne == 0 {
            self.ici.clone()
        } else {
            self.dossier.clone()
        };
        if let Some((_, elements)) = &m.content {
            assert!(
                conditionnels.is_empty(),
                "{} : `cfg_attr(…, path)` sur un module en ligne",
                self.fichier
            );
            let avant = self.dossier.clone();
            self.dossier = direct.map_or_else(|| self.dossier.join(&nom), |p| depart.join(p));
            self.module.push(nom);
            self.en_ligne += 1;
            for e in elements {
                self.visit_item(e);
            }
            self.dossier = avant;
            self.en_ligne -= 1;
            self.module.pop();
            return;
        }
        let mut module = self.module.clone();
        module.push(nom.clone());
        // Un fichier tiré par `path` se lit comme un mod.rs : ses modules sont à côté de lui.
        let par_chemin = |p: &str| {
            let f = depart.join(p);
            let d = f.parent().map_or_else(PathBuf::new, Path::to_path_buf);
            (f, d)
        };
        let mut fichiers = Vec::new();
        if let Some(p) = direct {
            fichiers.push(par_chemin(&p));
        } else {
            // Un `cfg_attr(…, path)` peut choisir un autre fichier selon le système : chacun est lu, et celui
            // d'usage s'il existe.
            fichiers.extend(conditionnels.iter().map(|p| par_chemin(p)));
            let seul = self.dossier.join(format!("{nom}.rs"));
            let d = self.dossier.join(&nom);
            if seul.is_file() {
                fichiers.push((seul, d));
            } else if conditionnels.is_empty() || d.join("mod.rs").is_file() {
                fichiers.push((d.join("mod.rs"), d));
            }
        }
        for (fichier, dossier) in fichiers {
            self.a_lire.push((module.clone(), fichier, dossier));
        }
    }

    fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
        if u.leading_colon.is_none() {
            self.public = !matches!(u.vis, syn::Visibility::Inherited);
            self.arbre(&mut Vec::new(), &u.tree);
            self.public = false;
        }
    }

    fn visit_path(&mut self, p: &'ast syn::Path) {
        if p.leading_colon.is_none() {
            let segments: Vec<String> = p.segments.iter().map(|s| s.ident.to_string()).collect();
            self.vise(&segments);
        }
        visit::visit_path(self, p);
    }

    // syn passe ici les jetons des macros, des attributs et des éléments qu'il garde tels quels (`Verbatim`).
    fn visit_token_stream(&mut self, flux: &'ast TokenStream) {
        self.jetons(flux.clone());
    }
}

/// Les liens du fichier `texte` (module `module`, dans `dossier`), avec ses sous-modules à lire et ses `*` à la
/// racine.
fn lire<'a>(
    noms_de_tete: &'a BTreeSet<String>,
    texte: &str,
    fichier: &str,
    module: Vec<String>,
    ici: PathBuf,
    dossier: PathBuf,
) -> Lecteur<'a> {
    let arbre = syn::parse_file(texte).unwrap_or_else(|e| panic!("{fichier} : syn ne sait pas le lire : {e}"));
    let mut lecteur = Lecteur {
        noms_de_tete,
        origine: module.first().cloned().unwrap_or_else(|| RACINE.to_string()),
        fichier: fichier.to_string(),
        module,
        dossier,
        ici,
        en_ligne: 0,
        liens: Liens::new(),
        reexports: Liens::new(),
        public: false,
        macros: BTreeMap::new(),
        a_lire: Vec::new(),
        etoiles: Vec::new(),
    };
    lecteur.visit_file(&arbre);
    lecteur
}

/// Les modules de tête du programme : les `mod x;` de src/main.rs hors essais.
fn modules_de_tete(main: &str) -> BTreeSet<String> {
    let arbre = syn::parse_file(main).unwrap();
    arbre
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Mod(m) if !essai(&m.attrs) => Some(m.ident.to_string()),
            _ => None,
        })
        .collect()
}

/// Les liens bruts résolus : un module de tête reste lui-même, une macro exportée devient son module, un nom repris
/// de la crate des lecteurs devient `lecteurs`, tout autre nom de la racine devient `racine` ; un lien d'un module
/// vers lui-même tombe.
fn resoudre(
    bruts: &Liens,
    noms_de_tete: &BTreeSet<String>,
    macros: &BTreeMap<String, String>,
    lecteurs: &BTreeSet<String>,
) -> Liens {
    let mut liens = Liens::new();
    for ((de, nom), ou) in bruts {
        let vers = if noms_de_tete.contains(nom) {
            nom.clone()
        } else if lecteurs.contains(nom) {
            LECTEURS.to_string()
        } else {
            macros.get(nom).cloned().unwrap_or_else(|| RACINE.to_string())
        };
        if &vers != de {
            liens.entry((de.clone(), vers)).or_insert_with(|| ou.clone());
        }
    }
    liens
}

/// Les noms que src/main.rs reprend de la crate des lecteurs (`use vanguard_lecteurs::{a, b};`, renommés compris),
/// hors essais.
fn noms_des_lecteurs(main: &str) -> BTreeSet<String> {
    noms_repris(main, "vanguard_lecteurs")
}

/// Les noms qu'un fichier reprend de la crate `nom_de_crate` (`use <crate>::{a, b};` au premier niveau, renommés
/// compris), hors essais.
fn noms_repris(texte: &str, nom_de_crate: &str) -> BTreeSet<String> {
    fn feuilles(arbre: &syn::UseTree, noms: &mut BTreeSet<String>) {
        match arbre {
            syn::UseTree::Path(p) => feuilles(&p.tree, noms),
            syn::UseTree::Name(n) => {
                noms.insert(n.ident.to_string());
            }
            syn::UseTree::Rename(r) => {
                noms.insert(r.rename.to_string());
            }
            syn::UseTree::Glob(_) => panic!("`use <crate>::…::*` cache ce qu'il reprend"),
            syn::UseTree::Group(g) => g.items.iter().for_each(|t| feuilles(t, noms)),
        }
    }
    let mut noms = BTreeSet::new();
    for i in syn::parse_file(texte).unwrap().items {
        if let Item::Use(u) = i
            && !essai(&u.attrs)
            && let syn::UseTree::Path(p) = &u.tree
            && p.ident == nom_de_crate
        {
            feuilles(&p.tree, &mut noms);
        }
    }
    noms
}

/// Le programme lu : ses modules de tête, ses liens, ses ré-exports (`pub use`) et le nombre de fichiers lus.
struct Programme {
    noms_de_tete: BTreeSet<String>,
    /// Les noms repris de la crate des lecteurs (`noms_des_lecteurs`).
    lecteurs: BTreeSet<String>,
    liens: Liens,
    reexports: Liens,
    lus: usize,
    /// Les fichiers lus (« src/… ») qui nomment ed25519_dalek hors essais (`nomme_ed25519`).
    ed25519: BTreeSet<String>,
}

/// Le programme lu depuis src/main.rs ; une seule lecture pour tous les essais.
fn programme() -> &'static Programme {
    static LU: std::sync::OnceLock<Programme> = std::sync::OnceLock::new();
    LU.get_or_init(lire_le_programme)
}

/// « src/… » pour `fichier` sous `src`, ses composants joints par « / » comme les listes écrites : juste sous Windows
/// (Wine) comme sous Linux, où un « \\ » est un caractère d'un nom de fichier, pas un séparateur (B2-dch3-05).
fn nom_par_composants(src: &Path, fichier: &Path) -> String {
    let composants: Vec<String> = fichier
        .strip_prefix(src)
        .unwrap_or(fichier)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    format!("src/{}", composants.join("/"))
}

/// Sous Linux, un fichier nommé « plugins\\mod.rs » ne se confond pas avec plugins/mod.rs (B2-dch3-05).
#[cfg(unix)]
#[test]
fn un_nom_garde_son_antislash_sous_linux() {
    let src = Path::new("/d/src");
    assert_eq!(
        nom_par_composants(src, &src.join("plugins/mod.rs")),
        "src/plugins/mod.rs"
    );
    assert_eq!(
        nom_par_composants(src, &src.join("plugins\\mod.rs")),
        "src/plugins\\mod.rs"
    );
}

fn lire_le_programme() -> Programme {
    let src = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
    let main = std::fs::read_to_string(src.join("main.rs")).unwrap();
    let noms_de_tete = modules_de_tete(&main);
    let lecteurs = noms_des_lecteurs(&main);
    assert!(
        !noms_de_tete.contains(RACINE),
        "un module s'appelle « {RACINE} » : renommer le pseudo-module"
    );
    let (mut liens, mut reexports, mut macros) = (Liens::new(), Liens::new(), BTreeMap::new());
    let mut etoiles = Vec::new();
    let mut ed25519 = BTreeSet::new();
    let mut lus = 0usize;
    let mut a_lire: Vec<ALire> = vec![(Vec::new(), src.join("main.rs"), src.to_path_buf())];
    while let Some((module, fichier, dossier)) = a_lire.pop() {
        let texte = std::fs::read_to_string(&fichier).unwrap_or_else(|e| panic!("{} : {e}", fichier.display()));
        let nom = fichier.strip_prefix(src).unwrap_or(&fichier).display().to_string();
        if nomme_ed25519(&texte) {
            ed25519.insert(nom_par_composants(src, &fichier));
        }
        let lu = lire(
            &noms_de_tete,
            &texte,
            &nom,
            module,
            fichier.parent().unwrap().to_path_buf(),
            dossier,
        );
        for (cle, ou) in lu.liens {
            liens.entry(cle).or_insert(ou);
        }
        for (cle, ou) in lu.reexports {
            reexports.entry(cle).or_insert(ou);
        }
        macros.extend(lu.macros);
        etoiles.extend(lu.etoiles);
        a_lire.extend(lu.a_lire);
        lus += 1;
    }
    assert!(
        etoiles.is_empty(),
        "`use …::*` vers la racine, qui cache ses liens : {etoiles:?}"
    );
    // Les macros de texte reprises de leur crate comptent pour le pseudo-module `texte`, du bas, comme une macro
    // exportée compte pour son module.
    macros.extend(
        noms_repris(&main, "van_texte")
            .into_iter()
            .map(|nom| (nom, TEXTE.to_string())),
    );
    Programme {
        liens: resoudre(&liens, &noms_de_tete, &macros, &lecteurs),
        reexports: resoudre(&reexports, &noms_de_tete, &macros, &lecteurs),
        noms_de_tete,
        lecteurs,
        lus,
        ed25519,
    }
}

/// Les liens de `liens` que `garde` choisit, comparés à la liste `ecrits` : (nouveaux avec leur fichier, disparus).
fn comparer(liens: &Liens, garde: impl Fn(&str, &str) -> bool, ecrits: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
    let vus: BTreeMap<(&str, &str), &str> = liens
        .iter()
        .filter(|((de, vers), _)| garde(de, vers))
        .map(|((de, vers), ou)| ((de.as_str(), vers.as_str()), ou.as_str()))
        .collect();
    let ecrits: BTreeSet<(&str, &str)> = ecrits.iter().copied().collect();
    let nouveaux = vus
        .iter()
        .filter(|(l, _)| !ecrits.contains(*l))
        .map(|((de, vers), ou)| format!("(\"{de}\", \"{vers}\"), // vu dans {ou}"))
        .collect();
    let disparus = ecrits
        .iter()
        .filter(|l| !vus.contains_key(*l))
        .map(|(de, vers)| format!("(\"{de}\", \"{vers}\")"))
        .collect();
    (nouveaux, disparus)
}

#[test]
fn le_bas_n_importe_pas_le_haut() {
    let Programme {
        noms_de_tete,
        liens,
        lus,
        ..
    } = programme();
    let lus = *lus;
    // Les modules de tête au plus juste (70 comptés le 5 déc. 2026, après la sortie de la crate des lecteurs) : un
    // cliquet qui ne fait que baisser, d'autant qu'un module sort de src/ ; une lecture qui en perd un s'arrête ici.
    assert!(
        lus > 300 && noms_de_tete.len() >= 70 && liens.len() > 300,
        "trop peu lu : {lus} fichiers, {} modules de tête, {} liens",
        noms_de_tete.len(),
        liens.len()
    );
    for m in BAS.iter().filter(|m| ![LECTEURS, TEXTE].contains(*m)).chain(&VANTOOLS) {
        assert!(
            noms_de_tete.contains(*m),
            "{m} n'est plus un module de tête : mettre la liste à jour"
        );
    }
    let (nouveaux, disparus) = comparer(liens, |de, vers| BAS.contains(&de) && !BAS.contains(&vers), MONTANTS);
    assert!(
        nouveaux.is_empty() && disparus.is_empty(),
        "un module du bas ({BAS:?}) n'importe que le bas.\nLiens nouveaux (passer par le bas, ou déplacer le code) :\n{}\n\
         Liens écrits qui n'existent plus (les retirer de MONTANTS) :\n{}",
        nouveaux.join("\n"),
        disparus.join("\n"),
    );
}

/// Les mots et signes de `flux` à plat (les groupes ouverts entre leurs délimiteurs, un littéral pour un mot vide), les
/// mots sans leur `r#`. Les délimiteurs gardent chaque voisin dans son groupe : `$( crate::x )*` donne `$`, `(`,
/// `crate`, jamais `$`, `crate` (T2-gardes-macros-01).
fn jetons_a_plat(flux: TokenStream, sortie: &mut Vec<String>) {
    for t in flux {
        match t {
            TokenTree::Group(g) => {
                let (ouvre, ferme) = match g.delimiter() {
                    proc_macro2::Delimiter::Parenthesis => ("(", ")"),
                    proc_macro2::Delimiter::Brace => ("{", "}"),
                    proc_macro2::Delimiter::Bracket => ("[", "]"),
                    proc_macro2::Delimiter::None => ("", ""),
                };
                sortie.push(ouvre.to_string());
                jetons_a_plat(g.stream(), sortie);
                sortie.push(ferme.to_string());
            }
            TokenTree::Ident(id) => sortie.push(id.unraw().to_string()),
            TokenTree::Punct(p) => sortie.push(p.as_char().to_string()),
            TokenTree::Literal(_) => sortie.push(String::new()),
        }
    }
}

/// Pour chaque `crate` sans `$` de `corps` (le corps d'une macro) : suivi ou non de `::{vers}::imprimer(`, l'appel
/// même (`crate::ui::imprimer::autre` n'en est pas un).
fn crate_sans_dollar(corps: TokenStream, vers: &str) -> Vec<bool> {
    let mut mots = Vec::new();
    jetons_a_plat(corps, &mut mots);
    let suite = [":", ":", vers, ":", ":", "imprimer", "("];
    mots.iter()
        .enumerate()
        .filter(|(i, m)| *m == "crate" && i.checked_sub(1).and_then(|j| mots.get(j)).is_none_or(|d| d != "$"))
        .map(|(i, _)| mots.get(i + 1..i + 1 + suite.len()).is_some_and(|s| s == suite))
        .collect()
}

/// Les `macro_rules!` d'un fichier, à toute profondeur : leur nom, si un de leurs attributs nomme
/// `crate_in_macro_def`, leur corps.
#[derive(Default)]
struct Macros(Vec<(String, bool, TokenStream)>);

impl<'ast> Visit<'ast> for Macros {
    fn visit_item_macro(&mut self, m: &'ast syn::ItemMacro) {
        if m.mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident.unraw() == "macro_rules")
        {
            let taire = m
                .attrs
                .iter()
                .any(|a| matches!(&a.meta, Meta::List(l) if l.tokens.to_string().contains("crate_in_macro_def")));
            let nom = m.ident.as_ref().map_or_default(|n| n.unraw().to_string());
            self.0.push((nom, taire, m.mac.tokens.clone()));
        }
        visit::visit_item_macro(self, m);
    }
}

/// Les clés de manifeste qui font taire `crate_in_macro_def` (le lint, ses groupes, `warnings`) : un nom de `TAIRE`
/// suivi, après ses guillemets et tout blanc, de `=` (seul, au bout d'une clé pointée `clippy.all`, dans une table en
/// ligne), de `.` (clé pointée `suspicious.level`) ou de `]` sur une ligne d'en-tête (`[workspace.lints.clippy.all]`,
/// que cargo lit comme la forme en ligne ; T2-gardes-macros-02). `features = ["all"]` n'est pas un en-tête. Faux refus
/// prudent : une valeur `["all"]` en tête de ligne (tableau sur plusieurs lignes), une fonction nommée `all`.
///
/// raccourci : une clé entre guillemets écrite avec un échappement TOML (`\u` suivi du code d'une lettre) vaut le même
/// nom pour cargo, mais le texte n'en contient pas les lettres : elle n'est pas vue (seule la ligne clippy tombe, la
/// lecture des corps de macro reste). À refuser (une barre oblique inverse dans une clé) si une telle clé paraît.
fn cles_qui_taisent(manifeste: &str) -> Vec<String> {
    manifeste
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter(|l| {
            let en_tete = l.trim_start().starts_with('[');
            TAIRE.iter().any(|nom| {
                l.match_indices(nom).any(|(i, _)| {
                    let avant = l[..i].chars().next_back();
                    let apres =
                        l[i + nom.len()..].trim_start_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace());
                    !avant.is_some_and(|c| c.is_alphanumeric() || c == '_')
                        && (apres.starts_with(['=', '.']) || (en_tete && apres.starts_with(']')))
                })
            })
        })
        .map(|l| l.trim().to_string())
        .collect()
}

/// Ce qui fait taire `crate_in_macro_def` sans le nommer : son groupe, `clippy::all`, `warnings`.
const TAIRE: [&str; 4] = ["crate_in_macro_def", "suspicious", "all", "warnings"];

/// Le corps de `trp!` (texte/src/langue.rs), épinglé (T3-gardes-macros-01) : son `crate` sans `$` peut être relayé à
/// une macro d'aide (`$crate::relais!(crate::ui::imprimer(…))`) qui le recevrait en jeton et écrirait sans le mot
/// `crate` un autre module de l'appelant. Comparé jeton par jeton, la mise en page ne compte pas.
const CORPS_DE_TRP: &str = "($fr:literal, $en:literal $(, $arg:expr)* $(,)?) => {
    crate::ui::imprimer(&if $crate::langue::anglais() { format!($en $(, $arg)*) } else { format!($fr $(, $arg)*) })
};";

/// T1-gardes-01 : une macro exportée d'une crate du dépôt qui écrit `crate` sans `$` atteint la crate qui l'appelle,
/// hors de la vue de `le_bas_n_importe_pas_le_haut`. Dans chaque racine de RACINES_DU_PROGRAMME hors de src, le corps
/// de chaque `macro_rules!` est lu, à toute profondeur (module en ligne, corps de fonction ; T2-gardes-macros-03) :
/// hors de `trp`, aucun `crate` qui ne soit un `$crate`, quelle que soit la suite (`use crate as a;` compris), dans
/// une macro exportée ou non, `pub(crate)` compris : refusé par prudence, écrire `$crate`. Une seule `trp`, au corps
/// épinglé (`CORPS_DE_TRP`), dont chaque `crate` sans `$` est suivi de `::ui::imprimer`, et il y en a un, sinon la
/// dette est à retirer. Clippy refuse aussi `crate::` (`crate_in_macro_def`, groupe `suspicious`, `-D warnings` de
/// verifier.sh), et seule `trp!` le fait taire : le nom du lint paraît une seule fois en tout, dans un attribut de
/// `trp` ; aucun jeton n'y nomme `warnings`, `clippy::suspicious` ni `clippy::all` (G2 : `allow(warnings)` le tait
/// aussi), ni `clippy` hors d'un chemin `clippy::` (un `cfg(clippy)` montrerait à clippy une autre macro que celle
/// compilée) ; aucune clé de `TAIRE` dans le manifeste de l'espace de travail ni dans ceux des crates.
///
/// raccourci : un niveau de lint réglé hors des fichiers lus n'est pas vu : `rustflags` de .cargo/config.toml, la
/// variable RUSTFLAGS, un `-A` ajouté à la commande clippy de verifier.sh (fonction `clippy`) ; chacun tairait
/// crate_in_macro_def sans rien rougir ici (la lecture des corps de macro, elle, ne dépend pas de clippy). À lire ici
/// si l'un d'eux règle un jour un niveau de lint.
///
/// raccourci : un chemin sans `crate` (`ui::imprimer`, `self::`, `super::`) dans le corps d'une macro se lit lui aussi
/// dans le module de l'appel, et une `macro_rules!` engendrée par l'appel d'une autre macro n'est pas lue : ni l'un ni
/// l'autre ne rougit ici. À fermer par une lecture de chaque chemin des corps de macro quand une de ces crates
/// exportera une macro de plus que celles des textes et du masque.
#[test]
fn seule_trp_nomme_l_appelant() {
    let depot = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates: Vec<&str> = crate::essais::RACINES_DU_PROGRAMME
        .iter()
        .map(|(d, _)| *d)
        .filter(|d| *d != "src")
        .collect();
    assert!(
        crates.contains(&TEXTE_SRC),
        "texte/src n'est plus une racine : {crates:?}"
    );
    let (_, vers) = MONTANT_DE_TRP;
    let (mut mentions, mut ecarts, mut trp, mut lus) = (0, Vec::new(), Vec::new(), 0);
    let mut manifestes = vec!["Cargo.toml".to_string()];
    for dossier in &crates {
        let mut fichiers = Vec::new();
        fichiers_rs(&depot.join(dossier), &mut fichiers);
        lus += fichiers.len();
        manifestes.push(format!("{}/Cargo.toml", dossier.trim_end_matches("/src")));
        for f in &fichiers {
            let texte = std::fs::read_to_string(f).unwrap();
            let nom = f.strip_prefix(depot).unwrap().display().to_string();
            mentions += texte.matches("crate_in_macro_def").count();
            // Aux jetons : un commentaire ou une chaîne (une raison, un texte) ne comptent pas.
            let mut mots = Vec::new();
            jetons_a_plat(texte.parse().unwrap_or_else(|e| panic!("{nom} : {e:?}")), &mut mots);
            for (i, mot) in mots.iter().enumerate() {
                let groupe = matches!(mot.as_str(), "suspicious" | "all")
                    && i.checked_sub(3)
                        .and_then(|j| mots.get(j..i))
                        .is_some_and(|a| a == ["clippy", ":", ":"]);
                if mot == "warnings" || groupe {
                    ecarts.push(format!("{nom} : `{mot}` (fait taire crate_in_macro_def)"));
                }
                if mot == "clippy" && mots.get(i + 1..i + 3).is_none_or(|s| s != [":", ":"]) {
                    ecarts.push(format!(
                        "{nom} : `clippy` seul (un cfg(clippy) cache à clippy la macro compilée)"
                    ));
                }
            }
            let mut macros = Macros::default();
            macros.visit_file(&syn::parse_file(&texte).unwrap());
            for (macro_, taire, corps) in macros.0 {
                if macro_ == "trp" {
                    trp.push((nom.clone(), taire, corps));
                } else if !crate_sans_dollar(corps, vers).is_empty() {
                    ecarts.push(format!(
                        "{nom} : macro `{macro_}` : `crate` sans `$` (se lit dans la crate qui l'appelle)"
                    ));
                }
            }
        }
    }
    assert!(lus >= 22, "trop peu de fichiers lus dans {crates:?} : {lus}");
    for manifeste in &manifestes {
        let texte = std::fs::read_to_string(depot.join(manifeste)).unwrap();
        ecarts.extend(
            cles_qui_taisent(&texte)
                .into_iter()
                .map(|c| format!("{manifeste} : `{c}`")),
        );
    }
    let n = trp.len();
    let Ok([(ou, taire, corps)]) = <[_; 1]>::try_from(trp) else {
        panic!("{crates:?} : {n} macro(s) `trp`, une seule admise ; plus aucune : retirer MONTANT_DE_TRP et cet essai")
    };
    assert!(
        mentions == 1 && taire && ou.starts_with(TEXTE_SRC) && ecarts.is_empty(),
        "crate_in_macro_def nommé {mentions} fois dans {crates:?} (une seule admise, sur trp : {taire}, {ou}) ; \
         une autre macro exportée nommerait l'appelant sans que la garde des couches le voie :\n{}",
        ecarts.join("\n")
    );
    let attendu: TokenStream = CORPS_DE_TRP.parse().unwrap();
    assert_eq!(
        corps.to_string(),
        attendu.to_string(),
        "le corps de trp! (texte/src/langue.rs) a changé : CORPS_DE_TRP en est la copie épinglée, à reprendre après \
         relecture ; un `crate` passé à une autre macro y nommerait un module de l'appelant hors de MONTANT_DE_TRP"
    );
    let appelant = crate_sans_dollar(corps, vers);
    assert!(
        !appelant.is_empty() && appelant.iter().all(|b| *b),
        "trp! doit écrire `crate::{vers}::imprimer` sans `$`, et aucun autre `crate::` sans `$` ({appelant:?}) : un \
         autre nommerait un module de l'appelant hors de MONTANT_DE_TRP ; plus aucun, retirer la dette"
    );
    // Les macros d'un fichier, à toute profondeur : module en ligne, corps de fonction.
    let mut vues = Macros::default();
    vues.visit_file(
        &syn::parse_file("mod a { mod b { macro_rules! m { () => {} } } }\nfn f() { macro_rules! n { () => {} } }")
            .unwrap(),
    );
    assert_eq!(
        vues.0.iter().map(|(n, _, _)| n.as_str()).collect::<Vec<_>>(),
        ["m", "n"]
    );
    // Le corps de trp!, sur des corps inventés : `crate` en tête d'une répétition `$( … )*` n'est pas un `$crate`.
    let lire = |corps: &str| crate_sans_dollar(corps.parse().unwrap(), "ui");
    assert_eq!(lire("crate::ui::imprimer(&$a); $crate::x()"), [true]);
    assert_eq!(lire("crate::ui::imprimer::autre(&$a)"), [false]);
    assert_eq!(
        lire("crate::ui::imprimer(&$a); $(crate::journal::x(&$arg);)*"),
        [true, false]
    );
    // La lecture des manifestes, sur des textes inventés.
    for cle in [
        "all = \"allow\"",
        "\"crate_in_macro_def\" = \"allow\"",
        "clippy.all = \"allow\"",
        "clippy = { suspicious = \"allow\" }",
        "warnings='allow'",
        "[workspace.lints.clippy.suspicious]",
        "[workspace.lints.clippy.\"crate_in_macro_def\"]",
        "suspicious.level = \"allow\"",
        "[workspace.lints.rust.warnings]",
        "all\t= \"allow\"",
    ] {
        assert_eq!(cles_qui_taisent(cle), [cle], "{cle}");
    }
    for cle in [
        "features = [\"all\"]",
        "# all = \"allow\"",
        "tall = 1",
        "all_x = 1",
        "pedantic = \"warn\"",
        "[workspace.lints.clippy]",
        "x = [ \"all\" ]",
    ] {
        assert!(cles_qui_taisent(cle).is_empty(), "{cle}");
    }
}

#[test]
fn les_appels_vers_vantools_ne_grandissent_pas() {
    let liens = &programme().liens;
    let (nouveaux, disparus) = comparer(
        liens,
        |de, vers| !VANTOOLS.contains(&de) && VANTOOLS.contains(&vers),
        VERS_VANTOOLS,
    );
    assert!(
        nouveaux.is_empty() && disparus.is_empty(),
        "appels vers les modules promis à Vantools.\nNouveaux (à éviter : ils partiront dans un autre programme) :\n{}\n\
         Écrits qui n'existent plus (les retirer de VERS_VANTOOLS) :\n{}",
        nouveaux.join("\n"),
        disparus.join("\n"),
    );
}

/// La garde voit la crate des lecteurs : ce que src/main.rs en reprend existe dans lecteurs/src/lib.rs (un module
/// `pub mod` ou une macro `#[macro_export]` de ses fichiers), le reste de Vanguard s'en sert bien par ces noms, et
/// la crate ne dépend de rien du dépôt (lecteurs/Cargo.toml : aucune dépendance par chemin).
#[test]
fn la_crate_des_lecteurs_est_vue() {
    let Programme {
        noms_de_tete,
        lecteurs,
        liens,
        ..
    } = programme();
    let dossier = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/lecteurs"));
    let lib = std::fs::read_to_string(dossier.join("src/lib.rs")).unwrap();
    let mut offerts: BTreeSet<String> = syn::parse_file(&lib)
        .unwrap()
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Mod(m) if matches!(m.vis, syn::Visibility::Public(_)) => Some(m.ident.to_string()),
            _ => None,
        })
        .collect();
    // Les macros exportées, dans les fichiers de ces modules (`x.rs` ou `x/mod.rs`).
    for m in offerts.clone() {
        let seul = dossier.join(format!("src/{m}.rs"));
        let fichier = if seul.is_file() {
            seul
        } else {
            dossier.join(format!("src/{m}/mod.rs"))
        };
        let texte = std::fs::read_to_string(&fichier).unwrap_or_else(|e| panic!("{} : {e}", fichier.display()));
        for i in syn::parse_file(&texte).unwrap().items {
            if let Item::Macro(mac) = i
                && let Some(nom) = mac.ident
                && mac.attrs.iter().any(|a| a.path().is_ident("macro_export"))
            {
                offerts.insert(nom.to_string());
            }
        }
    }
    assert!(
        lecteurs.len() >= 5,
        "src/main.rs ne reprend presque rien des lecteurs : {lecteurs:?}"
    );
    let inconnus: Vec<&String> = lecteurs.difference(&offerts).collect();
    assert!(
        inconnus.is_empty(),
        "repris de vanguard_lecteurs sans y être : {inconnus:?}"
    );
    assert!(
        lecteurs.is_disjoint(noms_de_tete),
        "un nom repris des lecteurs est aussi un module de Vanguard"
    );
    let vers_lecteurs = liens.keys().filter(|(_, vers)| vers == LECTEURS).count();
    assert!(
        vers_lecteurs >= 5,
        "trop peu de modules liés aux lecteurs : {vers_lecteurs}"
    );
    let manifeste = std::fs::read_to_string(dossier.join("Cargo.toml")).unwrap();
    let par_chemin: Vec<&str> = manifeste.lines().filter(|l| l.contains("path =")).collect();
    assert!(
        par_chemin.is_empty(),
        "lecteurs/Cargo.toml : une dépendance par chemin (la crate ne dépend de rien du dépôt) : {par_chemin:?}"
    );
}

/// La garde voit la crate de base : src/socle/mod.rs reprend chacun de ses modules (`pub(crate) use van_base::{…};`)
/// et rien d'autre, sous des noms que le socle ne déclare pas lui-même ; les appels `crate::socle::…` comptent donc
/// pour `socle`, du bas. La crate ne dépend de rien du dépôt (base/Cargo.toml : aucune dépendance par chemin) ; elle
/// ne peut rien importer de Vanguard (Cargo refuse le cycle), et ne tire aucun de ses fichiers par un chemin
/// (`chaque_crate_garde_sa_forme`).
#[test]
fn la_crate_de_base_est_vue() {
    let racine = Path::new(env!("CARGO_MANIFEST_DIR"));
    let socle = std::fs::read_to_string(racine.join("src/socle/mod.rs")).unwrap();
    let repris = noms_repris(&socle, "van_base");
    let modules_du_socle: BTreeSet<String> = syn::parse_file(&socle)
        .unwrap()
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Mod(m) => Some(m.ident.to_string()),
            _ => None,
        })
        .collect();
    let lib = std::fs::read_to_string(racine.join(BASE_SRC).join("lib.rs")).unwrap();
    let offerts: BTreeSet<String> = syn::parse_file(&lib)
        .unwrap()
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Mod(m) if matches!(m.vis, syn::Visibility::Public(_)) => Some(m.ident.to_string()),
            _ => None,
        })
        .collect();
    assert!(
        repris.len() >= 7,
        "src/socle/mod.rs ne reprend presque rien de la base : {repris:?}"
    );
    assert_eq!(
        repris, offerts,
        "src/socle/mod.rs reprend exactement les modules publics de base/src/lib.rs"
    );
    assert!(
        repris.is_disjoint(&modules_du_socle),
        "un nom repris de la base est aussi un module du socle"
    );
    let manifeste = std::fs::read_to_string(racine.join("base/Cargo.toml")).unwrap();
    let par_chemin: Vec<&str> = manifeste.lines().filter(|l| l.contains("path =")).collect();
    assert!(
        par_chemin.is_empty(),
        "base/Cargo.toml : une dépendance par chemin (la crate ne dépend de rien du dépôt) : {par_chemin:?}"
    );
}

/// Les membres de l'espace de travail : les chaînes de `members = [ … ]` sous [workspace] du Cargo.toml de la racine,
/// lues dans le texte de cette table (les crochets jusqu'au premier `]`). Une table sans `members` est une erreur.
fn membres_de_l_espace(manifeste: &str) -> Vec<String> {
    let debut = manifeste
        .find("\n[workspace]\n")
        .unwrap_or_else(|| panic!("Cargo.toml : pas de table [workspace]"));
    let table = &manifeste[debut + 1..];
    let table = &table[..table[1..].find("\n[").map_or(table.len(), |i| i + 1)];
    let ligne = table
        .lines()
        .position(|l| l.split('=').next().is_some_and(|c| c.trim() == "members"))
        .unwrap_or_else(|| panic!("Cargo.toml : [workspace] sans `members`"));
    let suite: String = table.lines().skip(ligne).collect::<Vec<_>>().join("\n");
    let crochets = &suite[suite.find('[').unwrap() + 1..suite.find(']').unwrap()];
    crochets
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(|m| m.trim_matches('"').to_string())
        .collect()
}

/// Les membres dont les sources ne sont pas dans `racines` (« . » : src ; « x » : x/src), et les racines qui ne sont
/// celles d'aucun membre.
fn racines_hors_des_membres(membres: &[String], racines: &[&str]) -> Vec<String> {
    let attendues: BTreeSet<String> = membres
        .iter()
        .map(|m| {
            if m == "." {
                "src".to_string()
            } else {
                format!("{m}/src")
            }
        })
        .collect();
    let lues: BTreeSet<String> = racines.iter().map(|r| (*r).to_string()).collect();
    let mut ecarts: Vec<String> = attendues
        .difference(&lues)
        .map(|r| format!("{r} : membre de l'espace de travail que les essais ne lisent pas"))
        .collect();
    ecarts.extend(
        lues.difference(&attendues)
            .map(|r| format!("{r} : lu sans être un membre")),
    );
    ecarts
}

/// B1-demenagement-couverture : chaque crate membre de l'espace de travail a ses sources dans
/// `essais::RACINES_DU_PROGRAMME`, que reprennent les gardes générales qui lisent le code comme du texte (adresses
/// et prises réseau, commandes lancées, lectures de /proc, sceau, baisses, unsafe, hygiène, appels système ; les
/// essais qui cherchent un nom propre à Vanguard lisent src/ seul). Une crate de plus ajoutée aux membres sans y être
/// échapperait à toutes ces gardes sans bruit : elle arrête cet essai.
#[test]
fn chaque_crate_membre_est_lue() {
    let manifeste = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let membres = membres_de_l_espace(&manifeste);
    assert!(membres.len() >= 4, "membres lus : {membres:?}");
    let racines: Vec<&str> = crate::essais::RACINES_DU_PROGRAMME.iter().map(|(d, _)| *d).collect();
    let ecarts = racines_hors_des_membres(&membres, &racines);
    assert!(
        ecarts.is_empty(),
        "racines du programme (src/essais.rs) :\n{}",
        ecarts.join("\n")
    );
    // Les bornes, sur des listes inventées : une 3e crate oubliée, une racine en trop.
    let trois = "[package]\nname = \"x\"\n\n[workspace]\nresolver = \"3\"\nmembers = [\".\", \"base\", \"lecteurs\", \"texte\", \"voisin\"]\n\n[dependencies]\n";
    let membres = membres_de_l_espace(trois);
    assert_eq!(membres, [".", "base", "lecteurs", "texte", "voisin"]);
    assert_eq!(
        racines_hors_des_membres(&membres, &racines),
        ["voisin/src : membre de l'espace de travail que les essais ne lisent pas"]
    );
    let deux = [".".to_string(), "base".to_string()];
    assert_eq!(
        racines_hors_des_membres(&deux, &racines),
        [
            "lecteurs/src : lu sans être un membre",
            "texte/src : lu sans être un membre"
        ]
    );
    let sur_plusieurs_lignes = "[workspace]\nmembers = [\n  \".\",\n  \"base\",\n]\n";
    assert_eq!(membres_de_l_espace(&format!("\n{sur_plusieurs_lignes}")), [".", "base"]);
}

/// La liste écrite après `nom` dans `texte`, entre `ouvre` et le premier `ferme` qui suit : ses chaînes, sans leurs
/// guillemets (simples ou doubles).
fn liste_ecrite(texte: &str, nom: &str, ouvre: &str, ferme: char) -> Vec<String> {
    let reste = &texte[texte.find(nom).unwrap_or_else(|| panic!("{nom} introuvable"))..];
    let reste = &reste[reste.find(ouvre).unwrap_or_else(|| panic!("{nom} sans « {ouvre} »")) + ouvre.len()..];
    reste[..reste.find(ferme).unwrap_or_else(|| panic!("{nom} sans « {ferme} »"))]
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(|m| m.trim_matches(['"', '\'']).to_string())
        .collect()
}

/// T1-gardes-03 : build.rs (`SOURCES_DU_VOCABULAIRE`, le vocabulaire de la porte MCP) et outils/textes.py
/// (`RACINES`, la relecture des textes) tiennent chacun leur liste des racines du programme, comme les deux comptes
/// qui nourrissent un chiffre publié (T2-outils-listes-01) : l'unsafe du README (`unsafe()` de
/// outils/chiffres-readme.py ; compte_unsafe de verifier.sh lui est lié par outils/essais-chiffres-readme.sh) et les
/// modules refusés sans recours de la page des fonctions (`forbid` de outils/page-fonctions.py). Chacune est
/// exactement celle de `essais::RACINES_DU_PROGRAMME`, dans le même ordre : une racine oubliée là sortirait ses textes
/// de ces lectures, ou ses modules de ces chiffres, sans bruit.
///
/// raccourci : d'autres listes des quatre racines restent écrites à la main sans être liées ici ; aucune ne nourrit
/// un chiffre publié. Les `--sources` de verifier.sh et de compiler-version.sh (l'aide au message de
/// outils/vocabulaire-binaire.py), le compte des lignes de Rust de page-fonctions.py (un ordre de grandeur, avec
/// tests/), la date des sources de verifier-masque.sh (quel binaire inspecter) et `modules()`, `elements()` de
/// compte_unsafe (verifier.sh : la ligne du résumé « unsafe_code levé … refusé sans recours », jamais publiée,
/// comparée à rien) : une racine oubliée y serait sous-comptée sans bruit. Les préfixes de la flotte refusent, du
/// côté sûr : `est_fichier` (src/compte_rendu/flotte.rs), `est_lieu` (src/compte_rendu/champs.rs) et
/// outils/veille/references-flotte.sh ; une racine oubliée là ferait rejeter les comptes rendus qui la citent (une
/// panique qui s'y produit), des données perdues, aucune protection baissée. À lier toutes avant d'ajouter une racine,
/// ou dès qu'une des premières devient un contrôle.
#[test]
fn les_listes_des_racines_sont_les_memes() {
    let depot = Path::new(env!("CARGO_MANIFEST_DIR"));
    let attendues: Vec<&str> = crate::essais::RACINES_DU_PROGRAMME.iter().map(|(d, _)| *d).collect();
    for (fichier, nom, ouvre, ferme) in [
        ("build.rs", "const SOURCES_DU_VOCABULAIRE:", "= [", ']'),
        ("outils/textes.py", "\nRACINES = ", "(", ')'),
        ("outils/chiffres-readme.py", "def unsafe()", "for dossier in (", ')'),
        ("outils/page-fonctions.py", "forbid = sum(", "for dossier in (", ')'),
    ] {
        let texte = std::fs::read_to_string(depot.join(fichier)).unwrap();
        assert_eq!(
            liste_ecrite(&texte, nom, ouvre, ferme),
            attendues,
            "{fichier} : la liste des racines n'est plus celle de essais::RACINES_DU_PROGRAMME"
        );
    }
    // La lecture, sur des textes inventés : guillemets simples ou doubles, sur plusieurs lignes, virgule finale.
    assert_eq!(
        liste_ecrite("X: [&str; 2] = [\"a\",\n  \"b/c\",\n];", "X:", "= [", ']'),
        ["a", "b/c"]
    );
    assert_eq!(liste_ecrite("\nR = ('a', 'b')", "\nR = ", "(", ')'), ["a", "b"]);
}

// Les macros de texte que build.rs lit pour le vocabulaire de la porte MCP (comme outils/textes.py), sa liste même
// (une seule, B2-gardes-06). Elles n'ont qu'une crate, texte/src (van-texte) ; base/src et lecteurs/src n'en portent
// aucune (Cargo les leur rend d'ailleurs inaccessibles : elles ne dépendent pas de van-texte) ; une macro locale du
// même nom se verrait ici, appelée directement ou dans les jetons d'une autre macro, et sa définition (`macro_rules!`)
// aussi.
//
// raccourci : seuls les noms des macros de texte sont lus ; un texte bilingue écrit autrement dans base/src ou
// lecteurs/src (macro locale sous un autre nom, fonction qui choisit entre deux chaînes) ne se voit pas ; à revoir
// quand une de ces crates portera des textes.
use crate::porte_mcp::sources::MACROS_DE_TEXTE;

/// Les macros de texte appelées ou définies dans `texte` (le fichier `fichier`), « fichier : nom! » : à l'arbre, et
/// dans les jetons d'une macro ou d'un attribut (un mot de `MACROS_DE_TEXTE` suivi de `!`, où qu'il soit).
fn textes_d_un_fichier(fichier: &str, texte: &str) -> Vec<String> {
    struct Appels<'a>(&'a str, Vec<String>);
    impl Appels<'_> {
        fn jetons(&mut self, flux: TokenStream) {
            let arbres: Vec<TokenTree> = flux.into_iter().collect();
            for (i, t) in arbres.iter().enumerate() {
                match t {
                    TokenTree::Group(g) => self.jetons(g.stream()),
                    TokenTree::Ident(id)
                        if MACROS_DE_TEXTE.contains(&id.unraw().to_string().as_str())
                            && matches!(arbres.get(i + 1),
                                Some(TokenTree::Punct(p)) if p.as_char() == '!' && p.spacing() == proc_macro2::Spacing::Alone) =>
                    {
                        self.1.push(format!("{} : {}!", self.0, id.unraw()));
                    }
                    _ => {}
                }
            }
        }
    }
    impl<'ast> Visit<'ast> for Appels<'_> {
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            if let Some(nom) = m.path.segments.last().map(|s| s.ident.unraw().to_string())
                && MACROS_DE_TEXTE.contains(&nom.as_str())
            {
                self.1.push(format!("{} : {nom}!", self.0));
            }
            visit::visit_macro(self, m);
        }
        fn visit_item_macro(&mut self, m: &'ast syn::ItemMacro) {
            if m.mac.path.is_ident("macro_rules")
                && let Some(nom) = &m.ident
                && MACROS_DE_TEXTE.contains(&nom.unraw().to_string().as_str())
            {
                self.1.push(format!("{} : macro_rules! {}", self.0, nom.unraw()));
            }
            visit::visit_item_macro(self, m);
        }
        fn visit_token_stream(&mut self, flux: &'ast TokenStream) {
            self.jetons(flux.clone());
        }
    }
    let mut appels = Appels(fichier, Vec::new());
    appels.visit_file(&syn::parse_file(texte).unwrap_or_else(|e| panic!("{fichier} : illisible ({e:?})")));
    appels.1
}

/// Les macros de texte appelées ou définies dans les fichiers d'un dossier de crate (`textes_d_un_fichier`).
fn textes_hors_de_src(dossier: &str) -> Vec<String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join(dossier);
    let mut a_voir = vec![src];
    let mut vus = Vec::new();
    while let Some(d) = a_voir.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                a_voir.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let nom = p
                    .strip_prefix(env!("CARGO_MANIFEST_DIR"))
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                vus.extend(textes_d_un_fichier(&nom, &std::fs::read_to_string(&p).unwrap()));
            }
        }
    }
    vus
}

/// Les macros de texte n'ont qu'une crate, celle des textes : aucune autre crate du programme n'en porte ni n'en
/// définit (build.rs et outils/textes.py les lisent toutes, mais la porte MCP ne connaît que celles de texte/src).
#[test]
fn aucun_texte_hors_de_src() {
    let crates: Vec<&str> = crate::essais::RACINES_DU_PROGRAMME
        .iter()
        .map(|(d, _)| *d)
        .filter(|d| !["src", TEXTE_SRC].contains(d))
        .collect();
    assert_eq!(crates, [BASE_SRC, LECTEURS_SRC]);
    for dossier in crates {
        let vus = textes_hors_de_src(dossier);
        assert!(vus.is_empty(), "macros de texte hors de src/ : {vus:?}");
    }
    assert!(
        !textes_hors_de_src("src/menu").is_empty(),
        "la recherche des macros de texte ne voit plus rien"
    );
}

/// `textes_d_un_fichier` sur des sources inventées : un appel direct, un appel dans les jetons d'une autre macro ou
/// d'un attribut, et une définition locale du même nom sont vus ; un mot seul, un commentaire, une chaîne ou une
/// comparaison (`tr != x`) passent (B1-demenagement-couverture-08).
#[test]
fn textes_aux_bornes() {
    for (texte, attendu) in [
        ("fn f() { tr!(\"a\", \"b\"); }", "f.rs : tr!"),
        ("fn f() -> String { format!(\"{}\", tr!(\"a\", \"b\")) }", "f.rs : tr!"),
        ("fn f() { let v = vec![trf!(\"a {}\", \"b {}\", 1)]; }", "f.rs : trf!"),
        ("fn f() { a!(b!(trp!(\"a\", \"b\"))); }", "f.rs : trp!"),
        ("#[cfg_attr(unix, doc = tre!(\"a\", \"b\"))] fn f() {}", "f.rs : tre!"),
        (
            "macro_rules! tr { ($a:expr, $b:expr) => { $a }; }",
            "f.rs : macro_rules! tr",
        ),
        ("macro_rules! r#trw { () => {}; }", "f.rs : macro_rules! trw"),
    ] {
        let vus = textes_d_un_fichier("f.rs", texte);
        assert!(
            vus.iter().any(|v| v == attendu),
            "pas vu ({attendu}) : {texte} ; vus : {vus:?}"
        );
    }
    for sain in [
        "fn f() { let tr = 1; }",
        "// tr!(\"a\", \"b\")\nfn f() {}",
        "const S: &str = \"tr!(x)\";",
        "fn f(tr: u8) { assert!(tr != 1); }",
        "macro_rules! texte { () => {}; }",
    ] {
        assert_eq!(textes_d_un_fichier("f.rs", sain), Vec::<String>::new(), "{sain}");
    }
}

/// Les règles de forme de base/src sur des sources inventées : un module du programme tiré par un chemin (le seul
/// moyen pour la base de « voir » Vanguard), la forme exacte de la preuve de Kani (admise dans lecteurs/src seulement)
/// et les inclusions hors essais sont vus ; des données d'essai passent.
#[test]
fn forme_de_la_base_aux_bornes() {
    let kani = format!("#[cfg(kani)]\n#[path = \"{}\"]\nmod preuves;", SORTIE_KANI.1);
    for sain in [
        "#[cfg(test)]\nmod tests { const B: &[u8] = include_bytes!(\"x\"); }",
        "fn f() {}\n#[cfg(test)]\nmod tests;",
        "#[cfg(test)]\nmod tests { mod tests { } fn g() {} }",
        // B3-garde-01 : la coupe sur le vrai module (attributs ou doc entre les deux), un module d'essais en ligne.
        "fn f() {}\n/// Essais.\n#[cfg(test)]\n#[allow(dead_code)]\nmod tests {}",
        "#[cfg(any(test, feature = \"essais\"))]\npub mod essais {}\n#[cfg(test)]\nmod essais_bis;",
        "#[cfg(test)]\nmod essais;",
    ] {
        assert_eq!(
            forme_d_une_crate(BASE_SRC, "jsonc.rs", sain).0,
            Vec::<String>::new(),
            "{sain}"
        );
    }
    for (fichier, texte, attendu) in [
        (
            "adresses.rs",
            "#[path = \"../../src/ui.rs\"] mod ui;",
            "base/src/adresses.rs : attribut `path` = \"../../src/ui.rs\"",
        ),
        (
            "lib.rs",
            "#[path = \"../../src/socle/fichiers.rs\"] pub mod fichiers;",
            "base/src/lib.rs : attribut `path`",
        ),
        ("sqlite.rs", kani.as_str(), "base/src/sqlite.rs : attribut `path`"),
        (
            "lib.rs",
            "include!(\"../../src/socle/mod.rs\");",
            "base/src/lib.rs : `include`",
        ),
        (
            "hachage.rs",
            "const S: &str = include_str!(\"../../src/main.rs\");",
            "base/src/hachage.rs : `include_str`",
        ),
        (
            "lib.rs",
            "#[macro_use] extern crate x;",
            "base/src/lib.rs : `macro_use`",
        ),
        // B2-gardes-02 : un module d'essais de nom seulement, ou du code après le module d'essais.
        (
            "lib.rs",
            "pub mod tests;",
            "base/src/lib.rs : module `tests` hors de #[cfg(test)]",
        ),
        (
            "lib.rs",
            "mod a { mod attests; }",
            "base/src/lib.rs : module `attests` hors de #[cfg(test)]",
        ),
        (
            "systeme.rs",
            "mod tests { }\nfn f() {}",
            "base/src/systeme.rs : module `tests` hors de #[cfg(test)]",
        ),
        (
            "systeme.rs",
            "#[cfg(test)]\nmod petit {}\nfn f() { std::process::Command::new(\"x\"); }",
            "base/src/systeme.rs : élément après un module #[cfg(test)]",
        ),
        (
            "systeme.rs",
            "mod a { #[cfg(test)]\nmod t {} }\nfn f() {}",
            "base/src/systeme.rs : élément après un module #[cfg(test)]",
        ),
        // B3-garde-01 : une coupe du texte brut imitée sans module (chaîne sur deux lignes, commentaire de bloc), ou
        // par un module dans un corps de fonction ; un fichier essais.rs que la garde du sceau sauterait.
        (
            "systeme.rs",
            "const S: &str = \"\nmod tests\";\nfn f() { std::process::Command::new(\"x\"); }",
            "base/src/systeme.rs : coupe imitée (\"\\nmod tests\"",
        ),
        (
            "systeme.rs",
            "/* #[cfg(test)]\nmod x */\nfn f() { std::process::Command::new(\"x\"); }",
            "base/src/systeme.rs : coupe imitée (\"#[cfg(test)]\\nmod \"",
        ),
        (
            "systeme.rs",
            "fn f() {\n#[cfg(test)]\nmod t {}\nstd::process::Command::new(\"x\");\n}",
            "base/src/systeme.rs : coupe imitée (\"#[cfg(test)]\\nmod \"",
        ),
        (
            "systeme.rs",
            "// #[cfg(test)]\nmod x;\nfn f() { std::process::Command::new(\"x\"); }",
            "base/src/systeme.rs : coupe imitée (\"#[cfg(test)]\\nmod \"",
        ),
        (
            "lib.rs",
            "pub mod essais;",
            "base/src/lib.rs : module-fichier `essais` hors de #[cfg(test)]",
        ),
    ] {
        let (ecarts, kani_vu) = forme_d_une_crate(BASE_SRC, fichier, texte);
        assert!(
            ecarts.iter().any(|e| e.contains(attendu)),
            "pas vu ({attendu}) : {fichier} : {texte} ; écarts : {ecarts:?}"
        );
        assert_eq!(kani_vu, 0, "{fichier} : {texte}");
    }
}

/// DC-H3 (c) : les fichiers qui vérifient la signature des versions de Vanguard. Ils n'importent rien de Vanguard ni
/// de sa base, ni d'aucune autre crate que la bibliothèque standard et ed25519-dalek : une liste d'ADMIS, fermée
/// (`RACINES_SANS_SOCLE`), pour la racine de chaque `use` et le premier segment de chaque chemin à plusieurs
/// segments, dans l'arbre comme dans les jetons d'une macro ou d'un attribut ; aucune macro appelée hors de
/// `MACROS_SANS_SOCLE` (le corps d'une macro vit ailleurs, dans un fichier que la garde ne lit pas) ; aucun module
/// (donc aucun `path`), aucun `extern crate` (`extern crate x as alloc;` ferait de `x` une racine admise), aucune
/// inclusion ni `macro_use`. Un nom mis en portée par un fichier parent (`extern crate x as b;` à la racine, macro
/// textuelle) n'y entre donc pas sans rougir, par un chemin ou un appel de macro.
///
/// raccourci : un attribut ou une dérivation à un seul segment (`#[derive(D)]`, `#[attribut]`) n'est pas jugé ; un
/// `#[macro_use] extern crate` à la racine du programme (aucun aujourd'hui) pourrait y faire entrer une macro
/// procédurale ; à fermer par une liste d'attributs admis si une telle racine apparaît.
///
/// Limite (DC-H3) : seul le calcul Ed25519 est isolé ici ; les clés acceptées, la révocation et le plancher des
/// versions passent par le sceau et le socle, dans github.rs. Contre un socle changé, la protection prévue est le SHA
/// épinglé de DC-H3 (a) (lot 8), pas cette garde.
const SANS_SOCLE: [&str; 1] = ["src/mise_a_jour/signature.rs"];

/// Les racines admises, dans un fichier de `SANS_SOCLE`, d'un `use` et d'un chemin à plusieurs segments.
const RACINES_SANS_SOCLE: [&str; 4] = ["std", "core", "alloc", "ed25519_dalek"];

/// Dans un attribut seulement, en plus de `RACINES_SANS_SOCLE` : les lints de clippy (`clippy::as_conversions`).
const RACINES_D_ATTRIBUT_SANS_SOCLE: [&str; 1] = ["clippy"];

/// Les macros qu'un fichier de `SANS_SOCLE` peut appeler : aucune (signature.rs n'en appelle pas). Une macro de plus
/// se nomme ici, après lecture de son corps.
const MACROS_SANS_SOCLE: [&str; 0] = [];

/// Les fichiers du programme, hors de `SANS_SOCLE`, qui nomment ed25519-dalek hors essais, chacun avec sa raison :
/// un fichier de plus qui écrit le nom `ed25519_dalek` rougit (`la_signature_ne_passe_pas_par_le_socle`).
///
/// raccourci : la garde lit le nom `ed25519_dalek`, pas un type rendu par une fonction ni un ré-export depuis
/// plugins/mod.rs. Dans `SANS_SOCLE`, un `use` ou un alias (`type`) non privés sont refusés ; un champ, une valeur ou
/// une fonction publics qui portent ou rendent un type d'ed25519_dalek ne sont pas lus (B3-garde-02) ; à durcir si
/// une fonction de ces fichiers rend un type d'ed25519_dalek.
const AUTRES_VERIFICATEURS: [(&str, &str); 1] = [(
    "src/plugins/mod.rs",
    "la signature d'une extension par la clé de son auteur, pas celle des versions de Vanguard",
)];

/// Les mots qui feraient entrer dans un fichier de `SANS_SOCLE` du code d'ailleurs que la bibliothèque standard et
/// ses dépendances nommées (ed25519-dalek) : une ceinture de plus que la liste d'admis, au message plus clair.
fn mot_hors_de_sans_socle(nom: &str) -> bool {
    matches!(
        nom,
        "crate" | "super" | "mod" | "macro_use" | "include" | "include_str" | "include_bytes"
    ) || nom.starts_with("van_")
}

/// Les écarts d'un fichier de `SANS_SOCLE` (`fichier`, pour les messages), lus à l'arbre de `syn` et dans les jetons
/// opaques (macros, attributs), les mots comparés sans leur `r#`. La visibilité d'un élément (`pub(super) fn`)
/// n'importe rien ; celle d'un `use` ou d'un alias (`type`) le ré-exporte : refusée. Un chemin derrière un type (`<[u8; 64]>::try_from`) part de ce type, jugé à part ; derrière un
/// trait (`<T as a::B>::c`), le chemin du trait est jugé.
fn chemins_hors_de_sans_socle(fichier: &str, texte: &str) -> Vec<String> {
    struct Isole<'a> {
        fichier: &'a str,
        ecarts: Vec<String>,
        /// Dans un attribut : `clippy::` y est admis.
        attribut: bool,
        /// La position du `QSelf` du chemin qui suit (`visit_qself` puis `visit_path`, dans syn).
        qself: Option<usize>,
    }
    impl Isole<'_> {
        fn ecart(&mut self, quoi: &str) {
            self.ecarts.push(format!("{} : {quoi}", self.fichier));
        }
        fn mot(&mut self, nom: &str) {
            if mot_hors_de_sans_socle(nom) {
                self.ecart(&format!("`{nom}`"));
            }
        }
        fn racine(&mut self, nom: &str) {
            let admise =
                RACINES_SANS_SOCLE.contains(&nom) || (self.attribut && RACINES_D_ATTRIBUT_SANS_SOCLE.contains(&nom));
            if !admise {
                self.ecart(&format!("chemin hors des racines admises : `{nom}::`"));
            }
        }
        fn macro_appelee(&mut self, nom: &str) {
            if !MACROS_SANS_SOCLE.contains(&nom) {
                self.ecart(&format!("macro hors de MACROS_SANS_SOCLE : `{nom}!`"));
            }
        }
        fn racine_d_un_use(&mut self, arbre: &syn::UseTree) {
            match arbre {
                syn::UseTree::Path(p) => self.racine(&p.ident.unraw().to_string()),
                syn::UseTree::Name(n) => self.racine(&n.ident.unraw().to_string()),
                syn::UseTree::Rename(r) => self.racine(&r.ident.unraw().to_string()),
                syn::UseTree::Glob(_) => self.ecart("`use *` à la racine"),
                syn::UseTree::Group(g) => g.items.iter().for_each(|t| self.racine_d_un_use(t)),
            }
        }
        /// Les jetons : chaque mot, le premier segment de chaque chemin (un mot suivi de `::` sans `::` devant, ou
        /// un mot derrière un `::` de tête), et chaque appel de macro (un mot suivi de `!` seul).
        fn jetons(&mut self, flux: TokenStream) {
            let arbres: Vec<TokenTree> = flux.into_iter().collect();
            let deux_points = |i: usize| {
                matches!((arbres.get(i), arbres.get(i + 1)),
                    (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == ':' && b.as_char() == ':')
            };
            for (i, t) in arbres.iter().enumerate() {
                match t {
                    TokenTree::Group(g) => self.jetons(g.stream()),
                    TokenTree::Ident(id) => {
                        let nom = id.unraw().to_string();
                        self.mot(&nom);
                        let suivi_de_deux_points = deux_points(i + 1);
                        let premier = i < 2 || !deux_points(i - 2);
                        // Un `::` de tête (`cfg_attr(unix, ::b::x)`) : devant lui, ni mot, ni groupe, ni `>` qui en
                        // ferait la suite d'un chemin (`a::b`, `<T as X>::b`) (B2-dch3-03). raccourci : derrière tout
                        // `>` (fin de `<T as X>`, mais aussi flèche `->` ou comparaison) ou un groupe, le mot n'est
                        // pas jugé ; limite sans cas connu (il faudrait un attribut qui lise ces jetons comme un
                        // chemin), couverte par MACROS_SANS_SOCLE vide ; à juger si une macro y entre (B3-garde-03).
                        let derriere_un_deux_points_de_tete = i >= 2
                            && deux_points(i - 2)
                            && !matches!(
                                arbres.get(i.wrapping_sub(3)),
                                Some(TokenTree::Ident(_) | TokenTree::Group(_))
                            )
                            && !matches!(arbres.get(i.wrapping_sub(3)), Some(TokenTree::Punct(p)) if p.as_char() == '>');
                        if (suivi_de_deux_points && premier) || derriere_un_deux_points_de_tete {
                            self.racine(&nom);
                        }
                        if matches!(arbres.get(i + 1),
                            Some(TokenTree::Punct(p)) if p.as_char() == '!' && p.spacing() == proc_macro2::Spacing::Alone)
                        {
                            self.macro_appelee(&nom);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    impl<'ast> Visit<'ast> for Isole<'_> {
        fn visit_ident(&mut self, id: &'ast proc_macro2::Ident) {
            self.mot(&id.unraw().to_string());
        }
        fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
            self.ecart(&format!("module `{}`", m.ident));
            visit::visit_item_mod(self, m);
        }
        fn visit_item_use(&mut self, u: &'ast syn::ItemUse) {
            // Un ré-export ferait sortir un nom d'ed25519_dalek du fichier sans qu'il soit écrit ailleurs (B2-dch3-02).
            if !matches!(u.vis, syn::Visibility::Inherited) {
                self.ecart("use ré-exporté (pub)");
            }
            self.racine_d_un_use(&u.tree);
            visit::visit_item_use(self, u);
        }
        // Un alias public rend le même service qu'un `pub use` (B3-garde-02).
        fn visit_item_type(&mut self, t: &'ast syn::ItemType) {
            if !matches!(t.vis, syn::Visibility::Inherited) {
                self.ecart("alias ré-exporté (pub type)");
            }
            visit::visit_item_type(self, t);
        }
        // Un `extern crate x as std;` ferait d'une crate quelconque une racine admise (B2-dch3-01).
        fn visit_item_extern_crate(&mut self, e: &'ast syn::ItemExternCrate) {
            self.ecart(&format!("extern crate `{}`", e.ident.unraw()));
            visit::visit_item_extern_crate(self, e);
        }
        fn visit_attribute(&mut self, a: &'ast syn::Attribute) {
            let avant = std::mem::replace(&mut self.attribut, true);
            visit::visit_attribute(self, a);
            self.attribut = avant;
        }
        fn visit_qself(&mut self, q: &'ast syn::QSelf) {
            visit::visit_qself(self, q);
            self.qself = Some(q.position);
        }
        fn visit_path(&mut self, p: &'ast syn::Path) {
            // Derrière un QSelf, seul le chemin du trait (ses `position` premiers segments) part d'une racine.
            let longueur = self.qself.take().unwrap_or(p.segments.len());
            if let Some(premier) = p.segments.first()
                && (longueur >= 2 || (longueur >= 1 && p.leading_colon.is_some()))
            {
                self.racine(&premier.ident.unraw().to_string());
            }
            visit::visit_path(self, p);
        }
        fn visit_macro(&mut self, m: &'ast syn::Macro) {
            if let Some(nom) = m.path.segments.last() {
                self.macro_appelee(&nom.ident.unraw().to_string());
            }
            visit::visit_macro(self, m);
        }
        fn visit_vis_restricted(&mut self, _: &'ast syn::VisRestricted) {}
        fn visit_meta_list(&mut self, l: &'ast syn::MetaList) {
            self.visit_path(&l.path);
            self.jetons(l.tokens.clone());
        }
        fn visit_token_stream(&mut self, flux: &'ast TokenStream) {
            self.jetons(flux.clone());
        }
    }
    let arbre = syn::parse_file(texte).unwrap_or_else(|e| panic!("{fichier} : illisible ({e:?})"));
    let mut isole = Isole {
        fichier,
        ecarts: Vec::new(),
        attribut: false,
        qself: None,
    };
    isole.visit_file(&arbre);
    isole.ecarts
}

/// Vrai si `texte` appelle la méthode `verify_strict` hors essais, lu à l'arbre : un commentaire ou une chaîne qui
/// la nomment ne comptent pas.
fn appelle_verify_strict(texte: &str) -> bool {
    struct Appel(bool);
    impl<'ast> Visit<'ast> for Appel {
        fn visit_item(&mut self, i: &'ast Item) {
            if !essai(attributs_element(i)) {
                visit::visit_item(self, i);
            }
        }
        fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
            self.0 |= m.method == "verify_strict";
            visit::visit_expr_method_call(self, m);
        }
    }
    let mut appel = Appel(false);
    appel.visit_file(&syn::parse_file(texte).unwrap_or_else(|e| panic!("illisible ({e:?})")));
    appel.0
}

/// Vrai si `texte` nomme `ed25519_dalek` hors essais (`#[test]`, `cfg(test)`, comme `essai`), à l'arbre et dans les
/// jetons des macros et des attributs.
fn nomme_ed25519(texte: &str) -> bool {
    struct Cherche(bool);
    impl Cherche {
        fn jetons(&mut self, flux: TokenStream) {
            for t in flux {
                match t {
                    TokenTree::Group(g) => self.jetons(g.stream()),
                    TokenTree::Ident(id) => self.0 |= id.unraw() == "ed25519_dalek",
                    _ => {}
                }
            }
        }
    }
    impl<'ast> Visit<'ast> for Cherche {
        fn visit_item(&mut self, i: &'ast Item) {
            if !essai(attributs_element(i)) {
                visit::visit_item(self, i);
            }
        }
        fn visit_impl_item(&mut self, i: &'ast ImplItem) {
            if !essai(attributs_impl(i)) {
                visit::visit_impl_item(self, i);
            }
        }
        fn visit_ident(&mut self, id: &'ast proc_macro2::Ident) {
            self.0 |= id.unraw() == "ed25519_dalek";
        }
        fn visit_token_stream(&mut self, flux: &'ast TokenStream) {
            self.jetons(flux.clone());
        }
    }
    let mut cherche = Cherche(false);
    cherche.visit_file(&syn::parse_file(texte).unwrap_or_else(|e| panic!("illisible ({e:?})")));
    cherche.0
}

/// Les lignes d'un Cargo.toml qui nomment ed25519 (hors commentaires de ligne entière) : une alerte rapide, à la
/// lecture du texte, que la vérification des versions ne peut pas passer par une crate de la base ou des lecteurs.
///
/// raccourci : une lecture du texte, pas de cargo. Elle ne voit ni ed25519-dalek amené par une dépendance de
/// dépendance, ni une clé héritée de l'espace de travail (`signe = { workspace = true }`, le paquet nommé dans
/// [workspace.dependencies] de la racine), ni une autre bibliothèque qui sait vérifier Ed25519 (curve25519-dalek pris
/// directement, ring), ni les dépendances déjà partagées (sha2, dont les fonctions s'unissent à celles
/// d'ed25519-dalek). Le contrôle qui fait foi lit l'arbre résolu : outils/essais-signature.sh (garde_compilation,
/// cargo metadata) refuse tout chemin de dépendance de van-base ou de vanguard-lecteurs vers ed25519-dalek ou
/// curve25519-dalek. À retirer quand le socle aura son propre dépôt (lot 8), où cette lecture passera par cargo.
fn ed25519_dans_le_manifeste(texte: &str) -> Vec<String> {
    texte
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.to_ascii_lowercase().contains("ed25519"))
        .map(str::to_string)
        .collect()
}

/// DC-H3 (c) : la vérification de la signature des versions ne passe pas par le socle. Chaque fichier de `SANS_SOCLE`
/// appelle bien `verify_strict` et n'a aucun chemin hors de ses racines admises ; hors essais, seuls ces fichiers et
/// ceux de `AUTRES_VERIFICATEURS` nomment ed25519_dalek dans le programme (une vérification refaite ailleurs, qui écrit
/// ce nom, rougit ; raccourci : un type rendu ou ré-exporté hors de `SANS_SOCLE` ne se voit pas, voir
/// `AUTRES_VERIFICATEURS`) ; et aucun Cargo.toml de base/, lecteurs/ ni texte/ ne nomme ed25519 (alerte rapide, voir
/// `ed25519_dans_le_manifeste`). base/src, lecteurs/src et texte/src ne sont pas lus ici : l'arbre résolu leur refuse
/// ed25519-dalek (outils/essais-signature.sh), ils ne peuvent donc pas le nommer.
#[test]
fn la_signature_ne_passe_pas_par_le_socle() {
    let racine = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut ecarts = Vec::new();
    for fichier in SANS_SOCLE {
        let texte = std::fs::read_to_string(racine.join(fichier)).unwrap_or_else(|e| panic!("{fichier} : {e}"));
        assert!(
            appelle_verify_strict(&texte),
            "{fichier} ne vérifie plus rien (aucun appel de verify_strict hors essais) : mettre SANS_SOCLE à jour"
        );
        ecarts.extend(chemins_hors_de_sans_socle(fichier, &texte));
    }
    let attendus: BTreeSet<&str> = SANS_SOCLE
        .into_iter()
        .chain(AUTRES_VERIFICATEURS.iter().map(|(f, _)| *f))
        .collect();
    let nomment: BTreeSet<&str> = programme().ed25519.iter().map(String::as_str).collect();
    let ailleurs: Vec<&&str> = nomment.difference(&attendus).collect();
    assert!(
        ailleurs.is_empty(),
        "ed25519_dalek nommé hors essais ailleurs que dans SANS_SOCLE et AUTRES_VERIFICATEURS (la vérification des \
         versions repartirait à côté du socle) : {ailleurs:?}"
    );
    let disparus: Vec<&&str> = attendus.difference(&nomment).collect();
    assert!(
        disparus.is_empty(),
        "écrits qui ne nomment plus ed25519_dalek hors essais (les retirer de la liste) : {disparus:?}"
    );
    let mut manifestes = Vec::new();
    let mut a_voir = vec![racine.join("base"), racine.join("lecteurs"), racine.join(TEXTE)];
    while let Some(d) = a_voir.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() && p.file_name().is_some_and(|n| n != "target") {
                a_voir.push(p);
            } else if p.file_name().is_some_and(|n| n == "Cargo.toml") {
                manifestes.push(p);
            }
        }
    }
    assert!(
        manifestes.len() >= 3,
        "Cargo.toml de base/, lecteurs/ et texte/ introuvables : {manifestes:?}"
    );
    for m in &manifestes {
        for l in ed25519_dans_le_manifeste(&std::fs::read_to_string(m).unwrap()) {
            ecarts.push(format!("{} : {l}", m.strip_prefix(racine).unwrap().display()));
        }
    }
    assert!(
        ecarts.is_empty(),
        "la vérification des signatures passe par ailleurs (DC-H3) :\n{}",
        ecarts.join("\n")
    );
}

/// Les règles de `SANS_SOCLE` sur des sources inventées : chaque chemin vers le reste est vu, le code de signature
/// passe.
#[test]
fn sans_socle_aux_bornes() {
    let sain = "#![cfg_attr(target_os = \"linux\", warn(clippy::as_conversions))]\n\
        /// crate::socle dans un commentaire, \"super::x\" dans une chaîne\n\
        use ed25519_dalek::Verifier as _;\n\
        use std::{convert::TryFrom as _, hint as _};\n\
        pub(super) const D: &[u8] = b\"crate::x\";\n\
        pub(crate) fn v(c: &[u8; 32], s: &[u8]) -> bool {\n\
            let Ok(t) = <[u8; 64]>::try_from(s) else { return false };\n\
            ed25519_dalek::VerifyingKey::from_bytes(c).is_ok() && w(&t) && ::core::hint::black_box(true)\n\
        }\n\
        fn w(t: &[u8; 64]) -> bool { std::hint::black_box(<[u8; 64] as core::convert::AsRef<[u8]>>::as_ref(t).len() == 64) }";
    assert_eq!(chemins_hors_de_sans_socle("s.rs", sain), Vec::<String>::new());
    for (texte, attendu) in [
        ("use van_base::hachage;", "`van_base`"),
        ("use r#van_base::hachage as h;", "`van_base`"),
        ("fn f() { crate::socle::hachage::hexa(&[]); }", "`crate`"),
        ("use crate::socle;", "`crate`"),
        ("fn f() { super::github::x(); }", "`super`"),
        ("use super::*;", "`super`"),
        ("extern crate van_base;", "`van_base`"),
        ("macro_rules! m { () => { $crate::x() } }", "`crate`"),
        ("fn f() { m!(super::x); }", "`super`"),
        ("#[cfg_attr(unix, doc = van_base::X)] fn f() {}", "`van_base`"),
        ("#[path = \"../socle/x.rs\"] mod x;", "module `x`"),
        ("mod x { }", "module `x`"),
        ("m! { mod x; }", "`mod`"),
        ("include!(\"../socle/x.rs\");", "`include`"),
        ("const S: &str = include_str!(\"x\");", "`include_str`"),
        ("#[macro_use] extern crate x;", "`macro_use`"),
        // B2-dch3-01 : l'élément lui-même, pas seulement un mot qu'il porte.
        (
            "extern crate vanguard_lecteurs as alloc;",
            "extern crate `vanguard_lecteurs`",
        ),
        ("extern crate sha2 as core;", "extern crate `sha2`"),
        ("extern crate sha2;", "extern crate `sha2`"),
        // B3-garde-06 : `self`, dans un corps de fonction, sous un cfg.
        ("extern crate self as alloc;", "extern crate `self`"),
        ("fn f() { extern crate sha2 as std; }", "extern crate `sha2`"),
        ("#[cfg(unix)] extern crate sha2 as core;", "extern crate `sha2`"),
        // B2-dch3-02 : un nom d'ed25519_dalek rendu aux autres fichiers sous un autre nom.
        ("pub(super) use ed25519_dalek::VerifyingKey as Cle;", "use ré-exporté"),
        ("pub use std::hint;", "use ré-exporté"),
        // B3-garde-02 : un alias public, sous un autre mot que `use`.
        ("pub(super) type Cle = ed25519_dalek::VerifyingKey;", "alias ré-exporté"),
        ("pub type T = u8;", "alias ré-exporté"),
        // La liste d'admis (B1-dc-h3-1, -2) : la crate des lecteurs, le programme, un nom mis en portée par le
        // parent (`extern crate van_base as b;` à la racine), toute autre dépendance, et une macro quelconque.
        (
            "use vanguard_lecteurs::archives;",
            "racines admises : `vanguard_lecteurs::`",
        ),
        (
            "fn f() { vanguard_lecteurs::pe::x(); }",
            "racines admises : `vanguard_lecteurs::`",
        ),
        ("fn f() { vanguard::socle::x(); }", "racines admises : `vanguard::`"),
        ("fn f() { b::x(); }", "racines admises : `b::`"),
        ("fn f() { ::b::x(); }", "racines admises : `b::`"),
        // B2-dch3-03 : le même `::` de tête dans les jetons d'un attribut.
        ("#[cfg_attr(unix, ::b::x)] fn f() {}", "racines admises : `b::`"),
        ("#[cfg_attr(unix, derive(::b::D))] struct S;", "racines admises : `b::`"),
        ("use b::x;", "racines admises : `b::`"),
        ("use b;", "racines admises : `b::`"),
        ("fn f() -> sha2::Sha512 { todo() }", "racines admises : `sha2::`"),
        ("fn f(x: <T as b::Trait>::A) {}", "racines admises : `b::`"),
        ("#[doc = b::X] fn f() {}", "racines admises : `b::`"),
        ("#[doc = ::b::X] fn f() {}", "racines admises : `b::`"),
        ("#[allow(rustdoc::x)] fn f() {}", "racines admises : `rustdoc::`"),
        ("fn f() { let _ = (1, b::x()); }", "racines admises : `b::`"),
        ("fn f() { m!(); }", "macro hors de MACROS_SANS_SOCLE : `m!`"),
        (
            "fn f() { std::println!(); }",
            "macro hors de MACROS_SANS_SOCLE : `println!`",
        ),
        ("m! {}", "macro hors de MACROS_SANS_SOCLE : `m!`"),
        ("fn f() { g(m!(1)); }", "macro hors de MACROS_SANS_SOCLE : `m!`"),
        (
            "#[cfg_attr(unix, doc = m!())] fn f() {}",
            "macro hors de MACROS_SANS_SOCLE : `m!`",
        ),
        ("fn f() { a!(b::c()); }", "racines admises : `b::`"),
        ("fn f() { a!(clippy::x); }", "racines admises : `clippy::`"),
    ] {
        let ecarts = chemins_hors_de_sans_socle("s.rs", texte);
        assert!(
            ecarts.iter().any(|e| e.contains(attendu)),
            "pas vu ({attendu}) : {texte} ; écarts : {ecarts:?}"
        );
    }
    assert!(appelle_verify_strict(
        "fn f(k: K) -> bool { k.verify_strict(&[], &s).is_ok() }"
    ));
    for sans in [
        "// verify_strict\nfn f() {}",
        "const S: &str = \"verify_strict\";",
        "#[cfg(test)]\nmod essais { fn f(k: K) { k.verify_strict(&[], &s); } }",
        "fn verify_strict() {}",
    ] {
        assert!(!appelle_verify_strict(sans), "{sans}");
    }
    for nomme in [
        "fn f() { ed25519_dalek::VerifyingKey::from_bytes(&[0; 32]); }",
        "use ed25519_dalek::Verifier;",
        "fn f() { m!(ed25519_dalek::x); }",
        "#[doc = \"x\"] #[cfg_attr(unix, allow(ed25519_dalek))] fn f() {}",
    ] {
        assert!(nomme_ed25519(nomme), "{nomme}");
    }
    for sans in [
        "// ed25519_dalek\nfn f() {}",
        "const S: &str = \"ed25519_dalek::x\";",
        "#[cfg(test)]\nmod essais { use ed25519_dalek::Signer; }",
        "#[test]\nfn f() { ed25519_dalek::x(); }",
        "impl X {\n#[cfg(test)]\nfn f() { ed25519_dalek::x(); } }",
    ] {
        assert!(!nomme_ed25519(sans), "{sans}");
    }
    assert_eq!(
        ed25519_dans_le_manifeste("# ed25519-dalek, jamais ici\nsha2 = \"1\""),
        Vec::<String>::new()
    );
    for manifeste in [
        "ed25519-dalek = \"3\"",
        "signer = { package = \"ed25519-dalek\", version = \"3\" }",
        "[target.\"cfg(unix)\".dependencies.ED25519-dalek]",
        "x = \"1\" # ed25519 en fin de ligne : refusé aussi (le sens prudent)",
    ] {
        assert_eq!(ed25519_dans_le_manifeste(manifeste).len(), 1, "{manifeste}");
    }
}

/// La seule sortie de lecteurs/src admise par un attribut `path` : la preuve de Kani de sqlite.rs, `mod preuves;` au
/// premier niveau du fichier, sous `#[cfg(kani)]` (outils/preuves/, jamais compilée ailleurs), vérifiée à l'arbre.
const SORTIE_KANI: (&str, &str) = ("sqlite.rs", "../../outils/preuves/src/preuve_sqlite.rs");

/// Les macros qui tirent un fichier dans la compilation : `include!` (du code), `include_str!` et `include_bytes!`
/// (des données).
const INCLUSIONS: [&str; 3] = ["include", "include_str", "include_bytes"];

/// `#[cfg(<nom>)]` exactement, en attribut extérieur.
fn cfg_seul(a: &syn::Attribute, nom: &str) -> bool {
    matches!(a.style, syn::AttrStyle::Outer)
        && matches!(&a.meta, Meta::List(l) if l.path.is_ident("cfg") && l.tokens.to_string() == nom)
}

/// L'attribut `path` de la preuve de Kani, si `m` en a exactement la forme, à l'arbre et non au texte (passe 3 du lot
/// lecteurs, P2-reste-4 : un `#[cfg(kani)]` mis en commentaire passait la recherche dans le texte) : deux attributs
/// extérieurs, `#[cfg(kani)]` puis `#[path = "<SORTIE_KANI.1>"]`, sur `mod preuves;` privé, sans corps.
fn attribut_kani(m: &syn::ItemMod) -> Option<&syn::Attribute> {
    let [cfg, chemin] = m.attrs.as_slice() else {
        return None;
    };
    let Meta::NameValue(nv) = &chemin.meta else {
        return None;
    };
    let syn::Expr::Lit(syn::ExprLit {
        attrs,
        lit: syn::Lit::Str(valeur),
    }) = &nv.value
    else {
        return None;
    };
    (cfg_seul(cfg, "kani")
        && matches!(chemin.style, syn::AttrStyle::Outer)
        && nv.path.is_ident("path")
        && attrs.is_empty()
        && valeur.value() == SORTIE_KANI.1
        && m.ident == "preuves"
        && matches!(m.vis, syn::Visibility::Inherited)
        && m.unsafety.is_none()
        && m.content.is_none())
    .then_some(chemin)
}

/// La lecture d'un fichier de lecteurs/src, de base/src ou de texte/src pour `forme_d_une_crate`.
struct Forme<'a> {
    /// Son chemin depuis la racine du dépôt (« lecteurs/src/pe.rs »), pour les messages.
    fichier: &'a str,
    /// L'attribut `path` admis (la preuve de Kani), repéré au premier niveau de sqlite.rs.
    kani: Option<&'a syn::Attribute>,
    /// La profondeur dans des modules `#[cfg(test)]`.
    essai: usize,
    /// Un module `#[cfg(test)]` a été fermé : tout élément qui suit, hors essais, est un écart.
    apres_essai: bool,
    ecarts: Vec<String>,
    kani_vu: usize,
}

impl Forme<'_> {
    /// Un mot du fichier, sans son `r#` : une inclusion ou `macro_use` où qu'ils soient, `path` dans un attribut.
    fn mot(&mut self, nom: &str, attribut: bool) {
        let fichier = self.fichier;
        if INCLUSIONS.contains(&nom) {
            // Des données d'essai (`include_bytes!` d'une base SQLite inventée) n'entrent jamais au programme : admises
            // dans un module `#[cfg(test)]`, rustc le retire hors essais. `include!` (du code) nulle part.
            if nom == "include" || self.essai == 0 {
                self.ecarts.push(format!(
                    "{fichier} : `{nom}` (tire un fichier que rien ne lit ; données admises dans un \
                     module #[cfg(test)] seulement)"
                ));
            }
        } else if nom == "macro_use" {
            self.ecarts
                .push(format!("{fichier} : `macro_use` (répand des macros non suivies)"));
        } else if attribut && nom == "path" {
            self.ecarts.push(format!(
                "{fichier} : `path` dans un attribut (cfg_attr ou jetons d'une macro) : refusé"
            ));
        } else if nom == "unsafe" {
            // T1-gardes-02 : des jetons de macro ne sont jugés que là où on les développe. Le `forbid(unsafe_code)`
            // d'une crate ne voit pas une macro exportée qu'elle n'appelle pas elle-même, et rustc tait `unsafe_code`
            // dans le code venu de la macro d'une autre crate : un bloc `unsafe` dans `trp!` passait clippy et la
            // compilation des deux cibles le 6 déc. 2026, sans aucune levée. Le mot est refusé dans tous les jetons
            // opaques (corps d'une `macro_rules!`, appel de macro, attribut ; `r#` compris), donc aussi dans une
            // `macro_rules!` engendrée par un appel, `m! { macro_rules! x { … } }` (T2-gardes-macros-04) : ces crates
            // refusent l'unsafe, aucun jeton légitime n'y porte ce mot.
            // raccourci : une macro d'une dépendance appelée dans un corps, qui écrirait elle-même `unsafe`, n'est pas
            // lue ; à fermer si une de ces crates prend une dépendance à macros.
            self.ecarts.push(format!(
                "{fichier} : `unsafe` dans la macro ou l'attribut (jetons jugés seulement où on les développe ; rustc \
                 n'en dit rien dans une autre crate)"
            ));
        }
    }

    /// Les jetons opaques à l'arbre (liste d'un attribut, corps d'une macro) : `attribut` dit s'ils sont dans un
    /// attribut, ou dans un groupe `[…]` qui suit `#` ou `#!`.
    fn jetons(&mut self, flux: TokenStream, attribut: bool) {
        let mut precedent_diese = false;
        for t in flux {
            match &t {
                TokenTree::Group(g) => {
                    let dans_attribut =
                        attribut || (precedent_diese && g.delimiter() == proc_macro2::Delimiter::Bracket);
                    self.jetons(g.stream(), dans_attribut);
                }
                TokenTree::Ident(id) => self.mot(&id.unraw().to_string(), attribut),
                _ => {}
            }
            precedent_diese = matches!(&t, TokenTree::Punct(p) if p.as_char() == '#')
                || (precedent_diese && matches!(&t, TokenTree::Punct(p) if p.as_char() == '!'));
        }
    }
}

impl<'ast> Visit<'ast> for Forme<'ast> {
    // B2-gardes-02 : les gardes qui lisent le code comme du texte (commande.rs, inventaire.rs, raison.rs, envois.rs)
    // sautent un fichier ou un dossier en « tests » et s'arrêtent au premier `#[cfg(test)]\nmod` ou `\nmod tests` :
    // un module de ce nom hors essais, ou du code écrit après un module d'essais, compileraient sans être lus.
    fn visit_item(&mut self, i: &'ast Item) {
        let kani = matches!(i, Item::Mod(m) if self.kani.is_some_and(|k| m.attrs.iter().any(|a| std::ptr::eq(k, a))));
        if self.apres_essai && self.essai == 0 && !kani {
            self.ecarts.push(format!(
                "{} : élément après un module #[cfg(test)] (les gardes du texte s'arrêtent au premier module \
                 d'essais)",
                self.fichier
            ));
        }
        visit::visit_item(self, i);
    }

    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        let essai = usize::from(m.attrs.iter().any(|a| cfg_seul(a, "test")));
        self.essai += essai;
        let nom = m.ident.unraw().to_string();
        if nom.contains("tests") && self.essai == 0 {
            self.ecarts.push(format!(
                "{} : module `{nom}` hors de #[cfg(test)] (les gardes du texte sautent les noms en « tests »)",
                self.fichier
            ));
        }
        // B3-garde-01 : la garde du sceau (inventaire.rs) saute les fichiers essais.rs. Un module en ligne de ce nom
        // (`pub mod essais { … }` de pe.rs, zip.rs) reste dans son fichier, lu : seul le module-fichier est refusé.
        if nom == "essais" && m.content.is_none() && self.essai == 0 {
            self.ecarts.push(format!(
                "{} : module-fichier `essais` hors de #[cfg(test)] (la garde du sceau saute les fichiers essais.rs)",
                self.fichier
            ));
        }
        visit::visit_item_mod(self, m);
        self.essai -= essai;
        self.apres_essai |= essai == 1 && self.essai == 0;
    }

    fn visit_attribute(&mut self, a: &'ast syn::Attribute) {
        if a.path().segments.last().is_some_and(|s| s.ident.unraw() == "path") {
            if self.kani.is_some_and(|k| std::ptr::eq(k, a)) {
                self.kani_vu += 1;
            } else {
                let valeur = match &a.meta {
                    Meta::NameValue(syn::MetaNameValue {
                        value:
                            syn::Expr::Lit(syn::ExprLit {
                                lit: syn::Lit::Str(v), ..
                            }),
                        ..
                    }) => format!(" = {:?}", v.value()),
                    _ => String::new(),
                };
                self.ecarts.push(format!(
                    "{} : attribut `path`{valeur} (seule la preuve de Kani de sqlite.rs, sous \
                     #[cfg(kani)], est admise)",
                    self.fichier
                ));
            }
        }
        visit::visit_attribute(self, a);
    }

    fn visit_ident(&mut self, id: &'ast proc_macro2::Ident) {
        self.mot(&id.unraw().to_string(), false);
    }

    fn visit_meta_list(&mut self, l: &'ast syn::MetaList) {
        self.visit_path(&l.path);
        self.jetons(l.tokens.clone(), true);
    }

    fn visit_token_stream(&mut self, flux: &'ast TokenStream) {
        self.jetons(flux.clone(), false);
    }
}

/// Les écarts de forme d'un fichier de la crate des lecteurs (`fichier` : son chemin sous lecteurs/src), et le nombre
/// de fois où la sortie de Kani y est prise. build.rs lit ces fichiers pour le vocabulaire sans juger leur forme : sans
/// ces règles, un fichier des lecteurs pourrait tirer du code d'ailleurs sans qu'aucune lecture le voie. Lu à l'arbre
/// de `syn` (un commentaire ou une chaîne ne comptent pas), les mots comparés sans leur `r#`. Refusés, quel que soit le
/// fichier visé (.rs ou non, dans lecteurs/src ou non : P2-reste-1) : tout attribut `path` (direct, par `cfg_attr` ou
/// dans les jetons d'une macro), sauf `SORTIE_KANI` vérifiée à l'arbre ; `macro_use` ; `include!` partout,
/// `include_str!` et `include_bytes!` hors d'un module `#[cfg(test)]` (appelées ou renommées par un `use`) ; un module
/// dont le nom contient « tests » ou un module-fichier `essais` hors de `#[cfg(test)]`, tout élément après un module
/// `#[cfg(test)]` (sauf la preuve de Kani, sous `#[cfg(kani)]`), une coupe du texte brut imitée (`coupe_imitee`), et
/// le mot `unsafe` dans les jetons d'une macro ou d'un attribut (T1-gardes-02). `path` n'est lu que dans un attribut
/// (`let path = …` est du code). Limite dans l'en-tête de ce fichier (`raccourci :`).
fn forme_des_lecteurs(fichier: &str, texte: &str) -> (Vec<String>, usize) {
    forme_d_une_crate(LECTEURS_SRC, fichier, texte)
}

/// Les mêmes règles de forme pour un fichier de `dossier` (chaque racine de RACINES_DU_PROGRAMME hors de src) : seule
/// la sortie de Kani est admise, dans lecteurs/src/sqlite.rs ; aucune autre exception.
fn forme_d_une_crate(dossier: &str, fichier: &str, texte: &str) -> (Vec<String>, usize) {
    let chemin = format!("{dossier}/{fichier}");
    let arbre = syn::parse_file(texte).unwrap_or_else(|e| panic!("{chemin} : illisible ({e:?})"));
    let kani = if dossier == LECTEURS_SRC && fichier == SORTIE_KANI.0 {
        arbre.items.iter().find_map(|i| match i {
            Item::Mod(m) => attribut_kani(m),
            _ => None,
        })
    } else {
        None
    };
    let mut forme = Forme {
        fichier: &chemin,
        kani,
        essai: 0,
        apres_essai: false,
        ecarts: Vec::new(),
        kani_vu: 0,
    };
    forme.visit_file(&arbre);
    forme.ecarts.extend(coupe_imitee(&chemin, texte, &arbre));
    (forme.ecarts, forme.kani_vu)
}

/// B3-garde-01 : les gardes du texte (commande.rs, inventaire.rs, regles.rs…) coupent un fichier au premier
/// `#[cfg(test)]\nmod ` ou `\nmod tests` de son texte BRUT. Chaque coupe doit tomber sur le premier module
/// `#[cfg(test)]` de premier niveau de l'arbre : le texte d'avant, suivi d'un module témoin, se lit comme un fichier
/// qui a exactement les éléments d'avant ce module. Une coupe dans une chaîne ou un commentaire de bloc (texte d'avant
/// non fermé), dans un corps de fonction ou un module en ligne (accolade ouverte), ou devant un élément du programme
/// (un élément de moins) est un écart : le code qui suit compilerait sans être lu.
fn coupe_imitee(fichier: &str, texte: &str, arbre: &syn::File) -> Vec<String> {
    let avant_les_essais = arbre
        .items
        .iter()
        .position(|i| matches!(i, Item::Mod(m) if m.attrs.iter().any(|a| cfg_seul(a, "test"))))
        .unwrap_or(arbre.items.len());
    ["#[cfg(test)]\nmod ", "\nmod tests"]
        .into_iter()
        .filter_map(|motif| {
            let coupe = texte.find(motif)?;
            let temoin = format!("{}\nmod temoin_de_coupe {{}}", &texte[..coupe]);
            let juste = syn::parse_file(&temoin).is_ok_and(|f| f.items.len() == avant_les_essais + 1);
            (!juste).then(|| {
                format!(
                    "{fichier} : coupe imitée ({motif:?} ailleurs qu'au premier module #[cfg(test)] de premier \
                     niveau : chaîne, commentaire ou module imbriqué ; les gardes du texte s'y arrêtent)"
                )
            })
        })
        .collect()
}

/// Les fichiers `.rs` de `dossier` et de ses sous-dossiers.
fn fichiers_rs(dossier: &Path, liste: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dossier).unwrap() {
        let e = e.unwrap();
        let genre = e.file_type().unwrap();
        if genre.is_dir() {
            fichiers_rs(&e.path(), liste);
        } else if e.path().extension().is_some_and(|x| x == "rs") {
            liste.push(e.path());
        }
    }
}

/// Les écarts de forme de chaque fichier d'un dossier de crate (chaque racine de RACINES_DU_PROGRAMME hors de src), le
/// nombre de fichiers lus et celui des sorties de Kani prises.
fn forme_du_dossier(dossier: &str) -> (Vec<String>, usize, usize) {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join(dossier);
    let mut liste = Vec::new();
    fichiers_rs(&src, &mut liste);
    let (mut ecarts, mut kani) = (Vec::new(), 0);
    for f in &liste {
        let nom = f.strip_prefix(&src).unwrap().to_string_lossy().replace('\\', "/");
        let (e, k) = forme_d_une_crate(dossier, &nom, &std::fs::read_to_string(f).unwrap());
        ecarts.extend(e);
        kani += k;
    }
    (ecarts, liste.len(), kani)
}

/// Les règles de forme (`forme_d_une_crate`) sur chaque fichier de chaque crate de `RACINES_DU_PROGRAMME` hors de
/// src : une crate de plus y est jugée seule (B2-gardes-07). Seule lecteurs/src prend la sortie de Kani (sqlite.rs) ;
/// ailleurs, aucune exception : un fichier d'une crate ne tire aucun code du programme par un chemin.
#[test]
fn chaque_crate_garde_sa_forme() {
    let crates: Vec<&str> = crate::essais::RACINES_DU_PROGRAMME
        .iter()
        .map(|(d, _)| *d)
        .filter(|d| *d != "src")
        .collect();
    assert!(
        crates.contains(&LECTEURS_SRC),
        "lecteurs/src n'est plus une racine du programme : {crates:?}"
    );
    for dossier in crates {
        let (ecarts, lus, kani) = forme_du_dossier(dossier);
        // B3-garde-04 : lecteurs/src compte 11 fichiers, base/src 8, texte/src 3 ; un fichier de moins lu se voit.
        let plancher = match dossier {
            LECTEURS_SRC => 10,
            TEXTE_SRC => 3,
            _ => 8,
        };
        assert!(
            lus >= plancher,
            "trop peu de fichiers lus dans {dossier} : {lus} (au moins {plancher})"
        );
        assert!(
            ecarts.is_empty(),
            "règles de forme de {dossier} :\n{}",
            ecarts.join("\n")
        );
        if dossier == LECTEURS_SRC {
            assert_eq!(
                kani, 1,
                "la sortie de Kani de sqlite.rs n'est plus là : retirer SORTIE_KANI"
            );
        } else {
            assert_eq!(kani, 0, "une sortie de Kani prise dans {dossier}");
        }
    }
}

/// Les règles de forme sur des sources inventées : chaque défaut est vu, pour sa raison, le reste passe.
#[test]
fn forme_des_lecteurs_aux_bornes() {
    let kani = format!("#[cfg(kani)]\n#[path = \"{}\"]\nmod preuves;", SORTIE_KANI.1);
    for (fichier, texte) in [
        ("lib.rs", "fn f() { let path = \"../../src/main.rs\"; }"),
        (
            "lib.rs",
            "// include!(\"../x.rs\")\nconst A: &str = \"include!(macro_use)\";",
        ),
        (
            "sqlite.rs",
            "#[cfg(test)]\nmod tests { const B: &[u8] = include_bytes!(\"../../assets/x\"); }",
        ),
        (
            "lib.rs",
            "#[cfg(test)]\nmod tests { mod a { const S: &str = include_str!(\"x\"); } }",
        ),
        ("sqlite.rs", kani.as_str()),
        // `unsafe` dans une chaîne, un commentaire ou un autre nom n'est pas le mot ; une macro appelée, pas définie.
        ("lib.rs", "macro_rules! m { () => { \"unsafe\" }; }"),
        ("lib.rs", "// macro_rules! m { () => { unsafe{} }; }\nfn f() {}"),
        ("lib.rs", "macro_rules! m { () => { non_unsafe() }; }"),
        ("lib.rs", "fn f() { m!(1); }"),
    ] {
        assert_eq!(
            forme_des_lecteurs(fichier, texte).0,
            Vec::<String>::new(),
            "{fichier} : {texte}"
        );
    }
    assert_eq!(forme_des_lecteurs("sqlite.rs", &kani).1, 1);
    let commentee = format!("// #[cfg(kani)]\n#[path = \"{}\"]\nmod preuves;", SORTIE_KANI.1);
    let dans_un_commentaire = format!("/* {kani} */\n#[path = \"{}\"]\nmod autre;", SORTIE_KANI.1);
    let en_double = format!("{kani}\nm! {{ #[path = \"{}\"] mod p; }}", SORTIE_KANI.1);
    let imbriquee = format!("mod a {{ {kani} }}");
    let par_cfg_attr = format!("#[cfg_attr(kani, path = \"{}\")]\nmod preuves;", SORTIE_KANI.1);
    let cfg_elargi = format!("#[cfg(any(kani, unix))]\n#[path = \"{}\"]\nmod preuves;", SORTIE_KANI.1);
    let publique = format!("#[cfg(kani)]\n#[path = \"{}\"]\npub mod preuves;", SORTIE_KANI.1);
    let autre_nom = format!("#[cfg(kani)]\n#[path = \"{}\"]\nmod autre;", SORTIE_KANI.1);
    let autre_chemin = "#[cfg(kani)]\n#[path = \"../../outils/preuves/src/autre.rs\"]\nmod preuves;";
    let deux_chemins = format!(
        "#[cfg(kani)]\n#[path = \"{}\"]\n#[path = \"x.rs\"]\nmod preuves;",
        SORTIE_KANI.1
    );
    let path = "attribut `path`";
    let path_jetons = "`path` dans un attribut";
    let unsafe_ = "`unsafe` dans la macro";
    for (fichier, texte, attendu) in [
        // Tout `path`, même vers un fichier de lecteurs/src ou qui n'est pas en .rs (P2-reste-1), même `r#path`.
        ("archives/zip.rs", "#[path = \"../pe.rs\"] mod voisin;", path),
        ("lib.rs", "#[path = \"archives/./tar.rs\"] mod t;", path),
        ("lib.rs", "#[path = \"a.inc\"] mod a;", path),
        ("lib.rs", "#[path = \"../../src/main.rs\"] mod x;", path),
        ("lib.rs", "#[path = \"/etc/x.rs\"] mod x;", path),
        ("lib.rs", "#[r#path = \"../x.rs\"] mod x;", path),
        ("lib.rs", "mod a { #![path = \"../x\"] }", path),
        ("lib.rs", "#[cfg_attr(unix, path = \"../x.rs\")] mod x;", path_jetons),
        ("lib.rs", "#[cfg_attr(unix, r#path = \"x.rs\")] mod x;", path_jetons),
        (
            "lib.rs",
            "#[cfg_attr(a, cfg_attr(b, path = \"x.rs\"))] mod x;",
            path_jetons,
        ),
        ("lib.rs", "m! { #[path = \"x.rs\"] mod x; }", path_jetons),
        (
            "lib.rs",
            "macro_rules! m { () => { #[r#path = \"x.rs\"] mod x; } }",
            path_jetons,
        ),
        // Les inclusions, `r#` compris ; `include!` même dans les essais, les données hors d'eux.
        ("lib.rs", "include!(\"x.rs\");", "`include`"),
        ("lib.rs", "r#include!(\"x.rs\");", "`include`"),
        ("lib.rs", "fn f() { std::include!(\"x.rs\"); }", "`include`"),
        ("lib.rs", "use std::include as inclure;", "`include`"),
        ("lib.rs", "#[cfg(test)]\nmod tests { include!(\"x.rs\"); }", "`include`"),
        (
            "lib.rs",
            "const B: &[u8] = include_bytes!(\"../../assets/x\");",
            "`include_bytes`",
        ),
        ("lib.rs", "const B: &[u8] = r#include_bytes!(\"x\");", "`include_bytes`"),
        (
            "lib.rs",
            "#[doc = include_str!(\"../../README.md\")]\nfn f() {}",
            "`include_str`",
        ),
        ("lib.rs", "use std::include_str as lire;", "`include_str`"),
        (
            "lib.rs",
            "#[cfg(not(test))]\nmod m { const B: &[u8] = include_bytes!(\"x\"); }",
            "`include_bytes`",
        ),
        // Un cfg élargi, posé autrement ou intérieur n'est pas `#[cfg(test)]` : le module peut entrer au programme
        // (passe 4 du lot lecteurs, P3-garde-finale-1).
        (
            "lib.rs",
            "#[cfg(any(test, unix))]\nmod m { const B: &[u8] = include_bytes!(\"x\"); }",
            "`include_bytes`",
        ),
        (
            "lib.rs",
            "#[cfg(all(test, unix))]\nmod m { const S: &str = include_str!(\"x\"); }",
            "`include_str`",
        ),
        (
            "lib.rs",
            "#[cfg_attr(all(), cfg(test))]\nmod m { const B: &[u8] = include_bytes!(\"x\"); }",
            "`include_bytes`",
        ),
        (
            "lib.rs",
            "mod m { #![cfg(test)] const S: &str = include_str!(\"x\"); }",
            "`include_str`",
        ),
        (
            "lib.rs",
            "m! { #[cfg(test)] mod t { const S: &str = include_str!(\"x\"); } }",
            "`include_str`",
        ),
        ("lib.rs", "m! { include_str!(\"x\") }", "`include_str`"),
        // `unsafe` dans une `macro_rules!`, exportée ou non, à toute profondeur, `r#` compris (T1-gardes-02), ou
        // engendrée par l'appel d'une autre macro (T2-gardes-macros-04). Écrit `unsafe{` et `unsafe\nfn` : le compte
        // de l'unsafe de verifier.sh lit le texte, et syn lit le même arbre.
        ("lib.rs", "m! { macro_rules! x { () => { unsafe{} }; } }", unsafe_),
        (
            "lib.rs",
            "#[macro_export]\nmacro_rules! m { () => { unsafe{ f() } }; }",
            unsafe_,
        ),
        (
            "lib.rs",
            "macro_rules! m { ($e:expr) => { { g(unsafe{ $e }) } }; }",
            unsafe_,
        ),
        ("lib.rs", "macro_rules! m { () => { unsafe\nfn g() {} }; }", unsafe_),
        ("lib.rs", "macro_rules! m { () => { r#unsafe }; }", unsafe_),
        ("lib.rs", "mod a { macro_rules! m { () => { unsafe{} }; } }", unsafe_),
        ("lib.rs", "fn f() { macro_rules! m { () => { unsafe{} }; } }", unsafe_),
        (
            "lib.rs",
            "#[cfg(test)]\nmod tests { macro_rules! m { () => { unsafe{} }; } }",
            unsafe_,
        ),
        // `macro_use`, `r#` compris.
        ("lib.rs", "#[macro_use] extern crate x;", "`macro_use`"),
        ("lib.rs", "#[r#macro_use] extern crate x;", "`macro_use`"),
        ("lib.rs", "#[cfg_attr(unix, macro_use)] mod m;", "`macro_use`"),
        ("lib.rs", "#[cfg_attr(unix, r#macro_use)] mod m;", "`macro_use`"),
        // La preuve de Kani hors de sa forme exacte, vue à l'arbre (P2-reste-4).
        (
            "sqlite.rs",
            "#[path = \"../../outils/preuves/src/preuve_sqlite.rs\"] mod preuves;",
            path,
        ),
        ("sqlite.rs", commentee.as_str(), path),
        ("sqlite.rs", dans_un_commentaire.as_str(), path),
        ("sqlite.rs", en_double.as_str(), path_jetons),
        ("sqlite.rs", imbriquee.as_str(), path),
        ("sqlite.rs", par_cfg_attr.as_str(), path_jetons),
        ("pe.rs", kani.as_str(), path),
        // Ni cfg élargi, ni module public ou d'un autre nom, ni autre chemin, ni deux `path` (P3-garde-finale-1).
        ("sqlite.rs", cfg_elargi.as_str(), path),
        ("sqlite.rs", publique.as_str(), path),
        ("sqlite.rs", autre_nom.as_str(), path),
        ("sqlite.rs", autre_chemin, path),
        ("sqlite.rs", deux_chemins.as_str(), path),
    ] {
        let (ecarts, _) = forme_des_lecteurs(fichier, texte);
        assert!(
            ecarts.iter().any(|e| e.contains(attendu)),
            "pas vu ({attendu}) : {fichier} : {texte} ; écarts : {ecarts:?}"
        );
    }
    assert_eq!(forme_des_lecteurs("sqlite.rs", &en_double).1, 1);
    assert_eq!(forme_des_lecteurs("sqlite.rs", &commentee).1, 0);
}

/// Un `pub use` ne fait pas passer un lien interdit par un module permis : `socle` ré-exportant `machine` laisserait
/// `langue` monter par `crate::socle::…`, et `menu` ré-exportant `optimiser` ouvrirait Vantools à tous.
#[test]
fn aucun_reexport_ne_blanchit_un_lien() {
    let blanchis: Vec<String> = programme()
        .reexports
        .iter()
        .filter(|((de, vers), _)| {
            let (de, vers) = (de.as_str(), vers.as_str());
            (BAS.contains(&de) && !BAS.contains(&vers)) || (!VANTOOLS.contains(&de) && VANTOOLS.contains(&vers))
        })
        .map(|((de, vers), ou)| format!("{de} ré-exporte {vers} (vu dans {ou})"))
        .collect();
    assert!(blanchis.is_empty(), "ré-exports interdits :\n{}", blanchis.join("\n"));
}

/// La lecture elle-même, sur des sources inventées : chaque forme de chemin compte, les commentaires, les chaînes et
/// les essais non.
#[test]
fn lecture_des_liens() {
    let noms_de_tete: BTreeSet<String> = [
        "a",
        "haut",
        "bas",
        "loin",
        "dans_macro",
        "essai_seul",
        "autre",
        "profond",
        "chaine",
        "note",
        "pas_moi",
        "attribut",
        "groupe1",
        "groupe2",
        "windows_seul",
        "public",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let texte = r#"
        use crate::{haut, bas::x};
        use super::super::loin;
        use self::local::y;
        pub use crate::public::Z;
        fn f() {
            crate::m!();
            crate::Session::new();
            trf!("{}", crate::dans_macro::y());
            let _ = "crate::chaine";
            // crate::note
            ::pas_moi::z();
        }
        macro_rules! importe { () => { use $crate::{groupe1, groupe2::w}; }; }
        #[derive(clap::Args)]
        struct A { #[arg(value_parser = crate::attribut::P)] a: u8 }
        #[cfg(test)]
        fn g() { crate::essai_seul::z(); }
        #[cfg(all(test, unix))]
        mod t { use crate::autre; }
        #[cfg(any(test, kani))]
        fn k() { crate::autre::z(); }
        #[cfg(all(any(windows, test), unix))]
        fn w() { crate::windows_seul::z(); }
        struct S;
        impl S { #[test] fn h() { crate::autre::z(); } }
        mod en_ligne {
            fn i() { super::super::super::profond::x(); }
            #[path = "z.rs"]
            mod dedans;
        }
        #[path = "ailleurs"]
        mod en_ligne_deplace { mod n; }
        mod declare;
        #[path = "../x/y.rs"]
        mod chemin;
        #[cfg_attr(windows, path = "w.rs")]
        mod selon;
        #[cfg(test)]
        mod essais_a_part;
    "#;
    let lu = lire(
        &noms_de_tete,
        texte,
        "a/b.rs",
        vec!["a".into(), "b".into()],
        PathBuf::from("/ici"),
        PathBuf::from("/ici/b"),
    );
    let macros = BTreeMap::from([("m".to_string(), "dans_macro".to_string())]);
    let liens = resoudre(&lu.liens, &noms_de_tete, &macros, &BTreeSet::new());
    let vers: Vec<&str> = liens.keys().map(|(_, v)| v.as_str()).collect();
    assert_eq!(
        vers,
        [
            "attribut",
            "bas",
            "dans_macro",
            "groupe1",
            "groupe2",
            "haut",
            "loin",
            "profond",
            "public",
            RACINE,
            "windows_seul"
        ]
    );
    assert!(liens.keys().all(|(de, _)| de == "a"));
    let reexports: Vec<(String, String)> = resoudre(&lu.reexports, &noms_de_tete, &macros, &BTreeSet::new())
        .into_keys()
        .collect();
    assert_eq!(reexports, [("a".to_string(), "public".to_string())]);
    assert_eq!(lu.etoiles, Vec::<String>::new());
    let a_lire: Vec<(String, &Path, &Path)> = lu
        .a_lire
        .iter()
        .map(|(m, f, d)| (m.join("::"), f.as_path(), d.as_path()))
        .collect();
    assert_eq!(
        a_lire,
        [
            (
                "a::b::en_ligne::dedans".into(),
                Path::new("/ici/b/en_ligne/z.rs"),
                Path::new("/ici/b/en_ligne")
            ),
            (
                "a::b::en_ligne_deplace::n".into(),
                Path::new("/ici/ailleurs/n/mod.rs"),
                Path::new("/ici/ailleurs/n")
            ),
            (
                "a::b::declare".into(),
                Path::new("/ici/b/declare/mod.rs"),
                Path::new("/ici/b/declare")
            ),
            (
                "a::b::chemin".into(),
                Path::new("/ici/../x/y.rs"),
                Path::new("/ici/../x")
            ),
            ("a::b::selon".into(), Path::new("/ici/w.rs"), Path::new("/ici")),
        ]
    );
    // La racine : un module de tête nommé sans `crate::`, son `use x::*`, et une macro exportée notée.
    let lu = lire(
        &noms_de_tete,
        "use haut::*;\nfn f() { bas::x(); }\n#[macro_export]\nmacro_rules! m { () => {} }",
        "main.rs",
        Vec::new(),
        PathBuf::new(),
        PathBuf::new(),
    );
    let vers: Vec<(&str, &str)> = lu.liens.keys().map(|(d, v)| (d.as_str(), v.as_str())).collect();
    assert_eq!(vers, [(RACINE, "bas"), (RACINE, "haut")]);
    assert_eq!(lu.macros.get("m").map(String::as_str), Some(RACINE));
    let lu = lire(
        &noms_de_tete,
        "use super::super::*;",
        "a/b.rs",
        vec!["a".into(), "b".into()],
        PathBuf::new(),
        PathBuf::new(),
    );
    assert_eq!(lu.etoiles, ["a/b.rs"]);
    let lu = lire(
        &noms_de_tete,
        "m!(crate::*);",
        "a.rs",
        vec!["a".into()],
        PathBuf::new(),
        PathBuf::new(),
    );
    assert_eq!(lu.etoiles, ["a.rs"]);
}
