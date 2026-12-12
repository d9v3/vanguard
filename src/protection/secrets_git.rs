//! Secrets dans les projets git : Vanguard relit l'historique des dépôts git du dossier personnel (par `git log -p`)
//! et y cherche les mots de passe, clés d'API et jetons écrits un jour, avec ses propres règles. Un secret effacé d'un
//! fichier reste dans l'historique, lisible par quiconque a une copie du dépôt (GitHub, une sauvegarde, une clé USB).
//! Lecture seule ; aucun secret n'est affiché ni gardé : seuls le fichier, la ligne, le genre de secret et le commit
//! sont montrés. gitleaks (libre, licence MIT), s'il est installé, ajoute ses propres règles : ce qu'il trouve en plus
//! s'ajoute, sans doublon ; son rapport, qui nomme aussi les auteurs des commits, est lu puis effacé.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::protection::outil;
use crate::ui::*;

pub(crate) mod resultat;

/// Dossiers où un dépôt n'est pas cherché : copies de dépendances, environnements et caches, souvent énormes.
const SAUTES: &[&str] = &[
    "node_modules",
    "target",
    "vendor",
    "venv",
    "__pycache__",
    "Library",
    "AppData",
];

/// Jusqu'où descendre sous le dossier personnel (~/a/b/c/d), et combien de dépôts au plus : de quoi trouver les
/// projets sans parcourir tout le disque.
const PROFONDEUR: usize = 4;
pub(crate) const DEPOTS_MAX: usize = 200;

/// Les commits relus au plus par dépôt (`historique`, « --max-count ») : au-delà, les plus anciens ne le sont pas,
/// et c'est dit (jamais compté sain).
pub(crate) const COMMITS_MAX: usize = 2000;

/// Le temps de la recherche au plus, en secondes : passé ce temps, aucun dépôt de plus n'est commencé, et ceux qui
/// restent sont dits non relus. Un dépôt commencé peut encore prendre 420 s (git 120 s, gitleaks 300 s) : la fenêtre
/// attend 1800 s, assez pour rendre un résultat partiel plutôt qu'un délai dépassé.
pub(crate) const BUDGET_S: u64 = 1200;

/// Les dépôts git sous `racine`. Les dossiers cachés (réglages, caches) et les liens sont sautés ; un dépôt n'est pas
/// fouillé plus loin, ses sous-modules étant d'autres dépôts. La racine elle-même peut être un dépôt (fichiers de
/// configuration suivis par git) sans cacher ceux qui sont dessous.
pub(crate) fn depots(racine: &Path) -> Vec<PathBuf> {
    let mut trouves = Vec::new();
    let mut a_voir = vec![(racine.to_path_buf(), 0)];
    while let Some((dossier, profondeur)) = a_voir.pop() {
        if trouves.len() >= DEPOTS_MAX {
            break;
        }
        // « .git » est un dossier, ou un fichier pour un arbre de travail lié (git worktree).
        if dossier.join(".git").exists() {
            trouves.push(dossier.clone());
            if profondeur > 0 {
                continue;
            }
        }
        if profondeur >= PROFONDEUR {
            continue;
        }
        let Ok(entrees) = std::fs::read_dir(&dossier) else {
            continue;
        };
        for e in entrees.flatten() {
            let nom = e.file_name().to_string_lossy().into_owned();
            if nom.starts_with('.') || SAUTES.contains(&nom.as_str()) {
                continue;
            }
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                a_voir.push((e.path(), profondeur.saturating_add(1)));
            }
        }
    }
    trouves.sort();
    trouves
}

/// Les options du `git log -p -U0` de gitleaks : les siennes par défaut (« --full-history --all », plus
/// « --diff-filter=tuxdb » dans les versions récentes), et ce qui ferme la conversion de texte et la différence d'un
/// pilote, que la configuration du dépôt choisirait (`CONFIG_GARDEE` ne peut pas les nommer). gitleaks ne donne pas de
/// format à son `git log` : « --pretty=medium », le format de git par défaut, passe devant celui du dépôt
/// (`format.pretty`, qui peut demander la signature), en double de `CONFIG_GARDEE`. `--log-opts` remplace ses options
/// par défaut, coupé sur les espaces (lu dans ses sources, en 8.16 comme dans la dernière).
const OPTIONS_LOG: &str =
    "--log-opts=--full-history --all --diff-filter=tuxdb --no-textconv --no-ext-diff --pretty=medium";

/// Les arguments de gitleaks pour un dépôt : la commande « git » depuis la 8.19, « detect --source » avant (Debian 12
/// et Ubuntu 24.04 ont la 8.16), reconnue dans son aide. Le rapport en JSON, les secrets masqués, le code de retour à 0
/// même quand il trouve : tout autre code est un échec ou une lecture partielle, et son rapport ne compte pas
/// (`par_gitleaks`). `regles` : le fichier de règles de Vanguard (`ecrire_regles`), passé par `--config`.
pub(crate) fn arguments(aide: &str, depot: &Path, rapport: &Path, regles: &Path) -> Vec<OsString> {
    let recent = aide.lines().any(|l| l.trim_start().starts_with("git "));
    let mut a: Vec<OsString> = if recent {
        vec!["git".into()]
    } else {
        vec!["detect".into(), "--source".into(), depot.into()]
    };
    a.extend(
        [
            "--no-banner",
            "--redact",
            "--report-format",
            "json",
            "--log-level",
            "error",
            "--exit-code",
            "0",
            OPTIONS_LOG,
        ]
        .map(OsString::from),
    );
    a.extend([
        OsString::from("--config"),
        regles.into(),
        OsString::from("--report-path"),
        rapport.into(),
    ]);
    if recent {
        a.push(depot.into());
    }
    a
}

/// Une règle : le genre de secret, les débuts qui l'annoncent, les caractères de sa suite et la longueur de celle-ci.
/// Écrites pour Vanguard d'après la forme que chaque service donne à ses clés.
struct Regle {
    nom: (&'static str, &'static str),
    prefixes: &'static [&'static str],
    caractere: fn(char) -> bool,
    longueur: (usize, usize),
}

fn alphanumerique(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

fn majuscule_ou_chiffre(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit()
}

fn jeton(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Les secrets qui se reconnaissent à leur forme.
const REGLES: &[Regle] = &[
    Regle {
        nom: ("clé d'accès AWS", "AWS access key"),
        prefixes: &["AKIA", "ASIA"],
        caractere: majuscule_ou_chiffre,
        longueur: (16, 16),
    },
    Regle {
        nom: ("jeton GitHub", "GitHub token"),
        prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        caractere: alphanumerique,
        longueur: (36, 255),
    },
    Regle {
        nom: ("jeton GitHub", "GitHub token"),
        prefixes: &["github_pat_"],
        caractere: jeton,
        longueur: (50, 255),
    },
    Regle {
        nom: ("jeton GitLab", "GitLab token"),
        prefixes: &["glpat-"],
        caractere: jeton,
        longueur: (20, 255),
    },
    Regle {
        nom: ("jeton Slack", "Slack token"),
        prefixes: &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
        caractere: jeton,
        longueur: (10, 255),
    },
    Regle {
        nom: ("clé Stripe", "Stripe key"),
        prefixes: &["sk_live_", "rk_live_"],
        caractere: alphanumerique,
        longueur: (20, 255),
    },
    Regle {
        nom: ("clé d'API Google", "Google API key"),
        prefixes: &["AIza"],
        caractere: jeton,
        longueur: (35, 35),
    },
    Regle {
        nom: ("clé d'API Anthropic", "Anthropic API key"),
        prefixes: &["sk-ant-"],
        caractere: jeton,
        longueur: (32, 255),
    },
    Regle {
        nom: ("clé d'API OpenAI", "OpenAI API key"),
        prefixes: &["sk-proj-"],
        caractere: jeton,
        longueur: (32, 255),
    },
    Regle {
        nom: ("jeton npm", "npm token"),
        prefixes: &["npm_"],
        caractere: alphanumerique,
        longueur: (36, 36),
    },
    Regle {
        nom: ("jeton PyPI", "PyPI token"),
        prefixes: &["pypi-AgE"],
        caractere: jeton,
        longueur: (50, 255),
    },
];

/// Les noms qui annoncent un secret dans une affectation (« password = "…" »).
const NOMS_DE_SECRETS: &[&str] = &[
    "password",
    "passwd",
    "mot_de_passe",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "auth_token",
    "private_key",
];

/// Une valeur d'exemple, de documentation ou à remplacer : pas un vrai secret.
fn exemple(valeur: &str) -> bool {
    let v = valeur.to_ascii_lowercase();
    [
        "example",
        "exemple",
        "xxxx",
        "changeme",
        "password",
        "passwd",
        "motdepasse",
        "mot_de_passe",
        "your",
        "votre",
        "<",
        ">",
        "${",
        "{{",
        "%s",
        "****",
        "dummy",
        "fake",
        "placeholder",
        "sample",
        "redacted",
        "test",
    ]
    .iter()
    .any(|m| v.contains(m))
}

/// Une clé reconnue à sa forme : un préfixe en début de mot, suivi d'assez de caractères permis, et rien de permis
/// après (une suite plus longue serait un autre mot).
fn forme(ligne: &str) -> Option<&'static Regle> {
    REGLES.iter().find(|r| {
        r.prefixes.iter().any(|p| {
            ligne.match_indices(p).any(|(position, _)| {
                let en_debut = ligne[..position]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
                let suite = &ligne[position.saturating_add(p.len())..];
                // Les caractères permis sont tous ASCII : leur nombre est aussi leur longueur en octets.
                let n = suite.chars().take_while(|c| (r.caractere)(*c)).count();
                en_debut && (r.longueur.0..=r.longueur.1).contains(&n) && !exemple(&suite[..n])
            })
        })
    })
}

/// Une clé privée : son marqueur seul sur la ligne (un fichier .pem, id_rsa), ou suivi, dans un texte qui l'a mise
/// sur une ligne (JSON d'un compte de service), d'un « \n » puis du corps de la clé. Du code qui cite le marqueur
/// pour reconnaître les clés (« "-----BEGIN RSA PRIVATE KEY-----" => … ») n'en est pas une.
fn cle_privee(ligne: &str) -> bool {
    let l = ligne.trim();
    let Some(position) = l.find("-----BEGIN ") else {
        return false;
    };
    let Some(fin) = l[position..]
        .find("PRIVATE KEY-----")
        .map(|f| position.saturating_add(f).saturating_add("PRIVATE KEY-----".len()))
    else {
        return false;
    };
    let seule = position == 0 && fin == l.len();
    let corps = l[fin..].strip_prefix("\\n").is_some_and(|c| {
        c.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || "+/".contains(*c))
            .count()
            >= 40
    });
    seule || corps
}

/// Un mot de passe dans une adresse : « https://alice:motdepasse@serveur ».
fn mot_de_passe_dans_une_adresse(ligne: &str) -> bool {
    ligne.match_indices("://").any(|(i, _)| {
        let reste = &ligne[i.saturating_add("://".len())..];
        let fin = reste
            .find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(reste.len());
        let Some((identite, _)) = reste[..fin].rsplit_once('@') else {
            return false;
        };
        let Some((_, mot)) = identite.split_once(':') else {
            return false;
        };
        mot.len() >= 3 && !exemple(mot) && !mot.starts_with(['$', '{', '%'])
    })
}

/// Une valeur qui ressemble à un vrai secret : assez longue, d'un seul tenant, avec des lettres et des chiffres.
fn plausible(valeur: &str) -> bool {
    (8..=200).contains(&valeur.len())
        && !valeur.contains(char::is_whitespace)
        && valeur.chars().any(|c| c.is_ascii_alphabetic())
        && valeur.chars().any(|c| c.is_ascii_digit())
        && !exemple(valeur)
}

/// « password = "…" », « api_key: '…' » : un nom de secret, « = » ou « : », puis une valeur entre guillemets. Les
/// valeurs sans guillemets (variables, appels) sont laissées : trop de code ordinaire leur ressemble.
fn affectation(ligne: &str) -> bool {
    // En minuscules ASCII, les positions restent celles de la ligne d'origine.
    let bas = ligne.to_ascii_lowercase();
    NOMS_DE_SECRETS.iter().any(|nom| {
        bas.match_indices(nom).any(|(i, _)| {
            let reste = ligne[i.saturating_add(nom.len())..].trim_start_matches(['"', '\'', ' ', '\t']);
            let Some(reste) = reste.strip_prefix(['=', ':']) else {
                return false;
            };
            let reste = reste.trim_start_matches(['=', '>', ' ', '\t']);
            let Some(guillemet) = reste.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
                return false;
            };
            let valeur = &reste[1..];
            valeur.find(guillemet).is_some_and(|fin| plausible(&valeur[..fin]))
        })
    })
}

/// Le genre de secret d'une ligne ajoutée, dans la langue de l'interface ; `None` s'il n'y en a pas.
pub(crate) fn secret(ligne: &str) -> Option<&'static str> {
    let langue = |(fr, en): (&'static str, &'static str)| if crate::langue::anglais() { en } else { fr };
    if let Some(r) = forme(ligne) {
        return Some(langue(r.nom));
    }
    if cle_privee(ligne) {
        return Some(langue(("clé privée", "private key")));
    }
    if mot_de_passe_dans_une_adresse(ligne) {
        return Some(langue(("mot de passe dans une adresse", "password in an address")));
    }
    affectation(ligne).then(|| langue(("mot de passe ou clé dans le code", "password or key in the code")))
}

/// La ligne où commence la partie ajoutée d'un morceau de différence (« @@ -3,0 +4,2 @@ »).
fn debut_du_morceau(entete: &str) -> Option<u64> {
    let ajout = entete.split_whitespace().find(|m| m.starts_with('+'))?;
    ajout[1..].split(',').next()?.parse().ok()
}

/// Les secrets des lignes ajoutées par chaque commit, dans la sortie de `git log -p --unified=0 --format=%x1e%H`.
/// Un commit commence par le séparateur \x1e ; le nom d'un fichier se lit dans l'en-tête de sa différence (après
/// « diff --git », jusqu'au premier « @@ »), et seulement là : une ligne ajoutée qui commencerait par « ++ » donnerait
/// « +++ » elle aussi. Un même secret recopié d'un commit à l'autre n'est compté qu'une fois.
pub(crate) fn lire_historique(sortie: &str) -> Vec<Fuite> {
    let mut fuites: Vec<Fuite> = Vec::new();
    let (mut commit, mut fichier, mut ligne, mut entete) = (String::new(), String::new(), 0u64, false);
    for l in sortie.lines() {
        if let Some(c) = l.strip_prefix('\u{1e}') {
            commit = c.chars().take(7).collect();
            entete = false;
        } else if l.starts_with("diff --git ") {
            entete = true;
            fichier.clear();
        } else if entete && let Some(f) = l.strip_prefix("+++ ") {
            fichier = if f == "/dev/null" {
                String::new()
            } else {
                affichable(f.strip_prefix("b/").unwrap_or(f))
            };
        } else if l.starts_with("@@") {
            entete = false;
            ligne = debut_du_morceau(l).unwrap_or(0);
        } else if !entete && let Some(ajout) = l.strip_prefix('+') {
            if let Some(regle) = secret(ajout).filter(|_| !fichier.is_empty())
                && !fuites
                    .iter()
                    .any(|f| f.fichier == fichier && f.regle == regle && f.ligne == ligne)
            {
                fuites.push(Fuite {
                    regle: regle.to_string(),
                    fichier: fichier.clone(),
                    ligne,
                    commit: commit.clone(),
                });
            }
            ligne = ligne.saturating_add(1);
        }
    }
    fuites
}

/// La configuration qu'un dépôt ne choisit plus, pour `log -p` : chaque réglage qui y lancerait un programme ou irait
/// chercher sur le réseau (relevés dans « git help config » de git 2.56). Passée par l'environnement
/// (`GIT_CONFIG_COUNT`, depuis git 2.31) : elle passe avant la configuration du dépôt (et ses `include`), et le git que
/// lance gitleaks, ou celui qu'un git lance dans un sous-module, en hérite. Le git de Vanguard la reçoit aussi par
/// « -c » (`commande_historique`), que toute version de git lit ; gitleaks n'est lancé qu'avec un git qui lit
/// l'environnement (`garde_par_l_environnement`).
/// - `log.showSignature` : vérifier la signature d'un commit lance `gpg.program`, choisi par le dépôt.
/// - `format.pretty` : le format d'affichage par défaut, pour un `log` sans format (celui de gitleaks) ; le dépôt peut
///   y demander l'état de la signature (« %G? »), donc la vérifier. Un format intégré ne se redéfinit pas par un alias
///   `pretty.<nom>`.
/// - `gpg.*program` : vides, git refuse de vérifier au lieu de lancer le programme du dépôt, si un affichage demandait
///   encore la signature ; une configuration lue plus tard passe devant, d'où les quatre noms (`gpg.program` et
///   `gpg.openpgp.program` sont le même réglage).
/// - `core.fsmonitor` : le programme de surveillance des fichiers, lancé par un git qui lit l'index (pas `log`).
/// - `core.pager` : « cat » veut dire aucun pager pour git.
/// - `diff.submodule` : en « diff », git lance un second git (`git diff`) dans le sous-module, sans `--no-textconv`.
/// - `diff.external` : vide, git refuse au lieu de lancer ; `log` ne s'en sert pas, ce second `git diff` si.
/// - `protocol.*` : un clone partiel cherche les objets manquants chez son distant, par un transport que le dépôt
///   permet (« ext:: » lance une commande) ; chaque transport de git est fermé, et `GIT_NO_LAZY_FETCH` (documentée
///   depuis git 2.45) n'y va même pas.
///
/// Laissés : la conversion de texte (`diff.<pilote>.textconv`) et la différence d'un pilote (`diff.<pilote>.command`),
/// dont le dépôt choisit le nom : fermées par `--no-textconv` et `--no-ext-diff`, données aussi à gitleaks
/// (`arguments`). Les crochets (`core.hooksPath`, `hook.*`), la maintenance et les aides de connexion ne servent qu'à
/// un envoi, une récupération ou un commit : aucun n'a lieu. La configuration du système et celle du compte restent
/// lues : celles-là ne viennent pas du dépôt, et `safe.directory` (les dépôts d'un autre compte permis par la
/// personne) n'est lu que là.
const CONFIG_GARDEE: &[(&str, &str)] = &[
    ("log.showSignature", "false"),
    ("format.pretty", "medium"),
    ("gpg.program", ""),
    ("gpg.openpgp.program", ""),
    ("gpg.x509.program", ""),
    ("gpg.ssh.program", ""),
    ("core.fsmonitor", "false"),
    ("core.pager", "cat"),
    ("diff.external", ""),
    ("diff.submodule", "short"),
    ("protocol.allow", "never"),
    ("protocol.file.allow", "never"),
    ("protocol.git.allow", "never"),
    ("protocol.ssh.allow", "never"),
    ("protocol.http.allow", "never"),
    ("protocol.https.allow", "never"),
    ("protocol.ftp.allow", "never"),
    ("protocol.ftps.allow", "never"),
    ("protocol.ext.allow", "never"),
];

/// Les variables par lesquelles l'environnement désigne un autre dépôt que celui qu'on nomme, ou en change les
/// objets et les références (« git rev-parse --local-env-vars » de git 2.56, plus `GIT_NAMESPACE`). Lancé depuis un
/// crochet, un alias « ! » ou « git rebase -x », Vanguard en hérite, et « -C <dépôt> » ne passe pas devant `GIT_DIR` :
/// chaque dépôt relirait le même.
const VARIABLES_DU_DEPOT: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_GRAFT_FILE",
    "GIT_SHALLOW_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_NAMESPACE",
    "GIT_CONFIG",
];

/// git (ou gitleaks, qui lance git) prêt à relire un dépôt qu'il ne faut pas croire : `CONFIG_GARDEE` par
/// l'environnement, rien à aller chercher, aucune question ni pager. Les variables du compte qui passeraient
/// par-dessus sont retirées : `GIT_CONFIG_PARAMETERS` (lue après `GIT_CONFIG_COUNT`), `GIT_ALLOW_PROTOCOL` (passe
/// avant `protocol.*`), `GIT_EXTERNAL_DIFF`, et celles qui désigneraient un autre dépôt (`VARIABLES_DU_DEPOT`).
fn garder(c: &mut Command) -> &mut Command {
    for v in VARIABLES_DU_DEPOT {
        c.env_remove(v);
    }
    c.env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_ALLOW_PROTOCOL")
        .env_remove("GIT_EXTERNAL_DIFF")
        .env("GIT_CONFIG_COUNT", CONFIG_GARDEE.len().to_string())
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_PROTOCOL_FROM_USER", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat");
    for (n, (cle, valeur)) in CONFIG_GARDEE.iter().enumerate() {
        c.env(format!("GIT_CONFIG_KEY_{n}"), cle)
            .env(format!("GIT_CONFIG_VALUE_{n}"), valeur);
    }
    c
}

/// Vrai si ce git (la sortie de « git --version ») lit `CONFIG_GARDEE` passée par l'environnement : `GIT_CONFIG_COUNT`
/// date de git 2.31, et gitleaks ne peut rien recevoir d'autre. Une version qui ne se lit pas compte pour trop
/// ancienne : ce qui ne peut pas être gardé ne tourne pas.
fn garde_par_l_environnement(version: &str) -> bool {
    let Some(numero) = version.trim().strip_prefix("git version ") else {
        return false;
    };
    let mut parties = numero.split('.').map(|p| p.parse::<u32>().ok());
    match (parties.next().flatten(), parties.next().flatten()) {
        (Some(majeur), Some(mineur)) => (majeur, mineur) >= (2, 31),
        _ => false,
    }
}

/// L'historique d'un dépôt, relu par git sans rien qu'un dépôt piégé puisse faire exécuter (`garder`) : ni programme
/// de différence externe, ni conversion de texte, ni pager. Les 2 000 derniers commits de toutes les branches. `None`
/// si git ne l'a pas lu (dépôt d'un autre compte, abîmé, clone partiel dont il manque des objets) ; un dépôt sans
/// commit est sain. Le booléen dit si la borne est atteinte : les commits plus anciens n'ont pas été relus.
fn historique(git: &Path, depot: &Path) -> Option<(Vec<Fuite>, bool)> {
    let r = crate::commande::lancer(&mut commande_historique(git, depot), 120)?;
    if r.code == Some(0) {
        // Chaque commit commence par le séparateur \x1e (« --format=%x1e%H »).
        let commits = r.sortie.lines().filter(|l| l.starts_with('\u{1e}')).count();
        Some((lire_historique(&r.sortie), commits >= COMMITS_MAX))
    } else if r.erreurs.contains("does not have any commits") {
        Some((Vec::new(), false))
    } else {
        None
    }
}

/// Le `git log` de `historique`. `CONFIG_GARDEE` aussi par « -c » : un git plus ancien que 2.31 ignore
/// `GIT_CONFIG_COUNT` en silence, pas la ligne de commande, qu'il passe aussi aux git qu'il lance.
fn commande_historique(git: &Path, depot: &Path) -> Command {
    let mut c = Command::new(git);
    // En anglais, sur les trois systèmes : le message d'un dépôt sans commit est lu tel quel.
    garder(&mut c)
        .env("LC_ALL", "C.UTF-8")
        .env_remove("LANGUAGE")
        .arg("--no-pager");
    for (cle, valeur) in CONFIG_GARDEE {
        c.arg("-c").arg(format!("{cle}={valeur}"));
    }
    c.args(["-c", "core.quotePath=false", "-C"])
        .arg(depot)
        .args([
            "log",
            "--all",
            "-p",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--unified=0",
            "--format=%x1e%H",
        ])
        .arg(format!("--max-count={COMMITS_MAX}"));
    c
}

/// Un secret trouvé : son genre, le fichier et la ligne, le commit abrégé.
#[derive(Debug, PartialEq)]
pub(crate) struct Fuite {
    pub regle: String,
    pub fichier: String,
    pub ligne: u64,
    pub commit: String,
}

/// Le rapport de gitleaks ; `None` s'il ne se lit pas. Ni le secret, ni l'auteur, ni son adresse ne sont gardés.
pub(crate) fn lire_rapport(json: &str) -> Option<Vec<Fuite>> {
    let valeur: serde_json::Value = serde_json::from_str(json).ok()?;
    Some(
        valeur
            .as_array()?
            .iter()
            .map(|f| Fuite {
                regle: affichable(f["RuleID"].as_str().unwrap_or("?")),
                fichier: affichable(f["File"].as_str().unwrap_or("?")),
                ligne: f["StartLine"].as_u64().unwrap_or(0),
                commit: f["Commit"].as_str().unwrap_or("").chars().take(7).collect(),
            })
            .collect(),
    )
}

/// Ce qu'il advient d'un dépôt.
enum Issue {
    Sain,
    Fuites(Vec<Fuite>),
    Illisible,
}

/// gitleaks, en complément : le programme, son aide (pour sa version), le dossier de ses rapports.
struct Complement {
    gitleaks: PathBuf,
    aide: String,
    rapports: PathBuf,
}

/// Le fichier de règles de gitleaks écrit par Vanguard dans le dossier des rapports : ses règles par défaut, rien
/// d'autre.
const FICHIER_REGLES: &str = "regles-vanguard.toml";

/// Écrit `FICHIER_REGLES` dans `rapports` (un dossier neuf à Vanguard : jamais par-dessus un fichier déjà là) ; `false` : pas
/// écrit, gitleaks n'est pas lancé.
fn ecrire_regles(rapports: &Path) -> bool {
    use std::io::Write;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(rapports.join(FICHIER_REGLES))
        .and_then(|mut f| f.write_all(b"[extend]\nuseDefault = true\n"))
        .is_ok()
}

/// Pur : la sortie de « gitleaks version » dit-elle une version lue, plus ancienne que la 8.9 (avant `[extend]
/// useDefault`, que le fichier de règles de Vanguard demande) ? « 8.8.0 » ou « v8.8.2 » : oui, refusé sans essai (une
/// 8.8 lirait le fichier comme une configuration sans aucune règle, et rendrait « rien trouvé » partout). Illisible
/// (« version is set by build process » : le paquet de Debian 12 et d'Ubuntu 24.04, compilé sans le numéro, d'après
/// leur `debian/rules` ; non vu sur une vraie machine) ou plus récente : non, l'essai témoin (`temoin_trouve`) décide.
fn version_trop_ancienne(sortie: &str) -> bool {
    let Some(mot) = sortie.split_whitespace().find_map(|m| {
        let m = m.strip_prefix('v').unwrap_or(m);
        m.starts_with(|c: char| c.is_ascii_digit()).then_some(m)
    }) else {
        return false;
    };
    let mut nombres = mot.split(['.', '-', '+']).map(|n| n.parse::<u32>().ok());
    match (nombres.next().flatten(), nombres.next().flatten()) {
        (Some(majeure), Some(mineure)) => (majeure, mineure) < (8, 9),
        _ => false,
    }
}

/// Le contenu du projet témoin : deux faux jetons inventés, sans valeur, de formes que les règles par défaut de
/// gitleaks reconnaissent (jeton GitHub « ghp_ » et clé d'accès AWS « AKIA »), d'une entropie assez haute pour ses
/// seuils. Assemblés ici : aucun jeton entier n'est écrit dans les sources de Vanguard (aucune recherche de secrets ne
/// s'arrête sur son dépôt).
fn faux_jetons() -> String {
    let github: String = "Vq7Rk2Lm9Xw4Tz8Nb3Hc6Jd1Fs5Gp0YaUe".chars().cycle().take(36).collect();
    format!(
        "github_token = \"{}{github}\"\naws_access_key_id = {}QZ7XK2MW4RT6PN3J\n",
        "ghp_", "AKIA"
    )
}

/// Le projet git témoin, écrit dans le dossier des rapports (à Vanguard, effacé après) : un commit qui porte
/// `faux_jetons`. Fait par le git de Vanguard gardé (`garder`), sans crochet ni signature ni modèle du compte : rien
/// d'autre n'est lancé. `None` : pas écrit.
fn ecrire_temoin(git: &Path, rapports: &Path) -> Option<PathBuf> {
    let depot = rapports.join("temoin");
    std::fs::create_dir(&depot).ok()?;
    std::fs::write(depot.join("reglages.env"), faux_jetons()).ok()?;
    let git_ici = |args: &[&str]| {
        let mut c = Command::new(git);
        garder(&mut c)
            .arg("-C")
            .arg(&depot)
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.templateDir=",
                "-c",
                "user.name=Vanguard",
                "-c",
                "user.email=vanguard@example.invalid",
            ])
            .args(args);
        crate::commande::lancer(&mut c, 30).is_some_and(|r| r.code == Some(0))
    };
    (git_ici(&["init", "-q"])
        && git_ici(&["add", "reglages.env"])
        && git_ici(&["commit", "-q", "--no-verify", "-m", "temoin"]))
    .then_some(depot)
}

/// gitleaks, avec les règles de Vanguard (`--config`) et les mêmes options que pour un vrai projet (`par_gitleaks`),
/// trouve-t-il au moins un des faux jetons du projet témoin ? Seule cette preuve dit qu'il a bien chargé ses règles par défaut :
/// une version illisible ou une 8.9 à 8.15 jamais essayée ne suffit plus. `None` : le témoin n'a pas pu être écrit.
fn temoin_trouve(git: &Path, c: &Complement) -> Option<bool> {
    let depot = ecrire_temoin(git, &c.rapports)?;
    let trouve = par_gitleaks(c, &depot, &c.rapports.join("temoin.json")).is_some_and(|f| !f.is_empty());
    let _ = std::fs::remove_dir_all(&depot);
    Some(trouve)
}

/// gitleaks prêt à servir de complément (`Complement`), ou pourquoi pas, noté dans `r` : version lue plus ancienne
/// que la 8.9 (`gitleaks_trop_ancien`, sans essai) ; aucun faux jeton du projet témoin trouvé avec les règles de
/// Vanguard (`gitleaks_sans_temoin` : règles non comprises, option inconnue, échec) ; dossier ou règles non écrits
/// (`gitleaks_non_lance`) ; projet témoin non écrit (`gitleaks_temoin_non_ecrit`). Jamais lancé sans les règles de Vanguard, ni sans avoir trouvé le témoin.
fn preparer(gitleaks: PathBuf, git: &Path, r: &mut Recherche) -> Option<Complement> {
    let version = crate::commande::lancer(Command::new(&gitleaks).arg("version"), 10)
        .filter(|v| v.code == Some(0))
        .map_or_default(|v| v.sortie);
    if version_trop_ancienne(&version) {
        r.gitleaks_trop_ancien = true;
        return None;
    }
    let aide =
        crate::commande::lancer(Command::new(&gitleaks).arg("--help"), 10).map_or_default(|r| r.sortie + &r.erreurs);
    let Ok(rapports) = crate::protection::isoler::dossier_jetable() else {
        r.gitleaks_non_lance = true;
        return None;
    };
    let c = Complement {
        gitleaks,
        aide,
        rapports,
    };
    if !ecrire_regles(&c.rapports) {
        r.gitleaks_non_lance = true;
        return None;
    }
    match temoin_trouve(git, &c) {
        Some(true) => Some(c),
        Some(false) => {
            r.gitleaks_sans_temoin = true;
            None
        }
        None => {
            r.gitleaks_temoin_non_ecrit = true;
            None
        }
    }
}

/// Le dossier des rapports nomme les auteurs des commits : il est effacé quoi qu'il arrive, même si la recherche
/// s'interrompt.
impl Drop for Complement {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.rapports);
    }
}

/// Un dépôt relu par une seule des deux recherches : ce que l'autre aurait vu n'est pas conclu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Partiel {
    /// git n'a pas pu relire l'historique : les règles de Vanguard n'ont rien vu de ce dépôt.
    SansVanguard,
    /// gitleaks a échoué sur ce dépôt.
    SansGitleaks,
}

/// gitleaks prêt à relire `depot`, sans les réglages que le compte lui donnerait pour tous les dépôts : aucune
/// variable `GITLEAKS_*` (`GITLEAKS_CONFIG`, `GITLEAKS_CONFIG_TOML` : ses règles et ses exceptions, lues avant tout
/// fichier ; cmd/root.go de la 8.30), et lancé depuis le dossier des rapports, qui n'a que ceux de Vanguard : son
/// `.gitleaksignore` du dossier courant (`-i`, « . » par défaut) n'est plus celui d'où Vanguard est lancé. Même garde
/// que trivy (`conteneurs::trivy_propre`), avec celle de git (`garder`).
/// Ses règles viennent du fichier de Vanguard (`ecrire_regles`, par `--config`) : le `.gitleaks.toml` du dépôt relu,
/// qui pouvait les couper (`useDefault = false`, une liste d'exceptions), n'est plus lu.
/// raccourci : gitleaks lit encore le `.gitleaksignore` du dépôt relu (aucune option ne le coupe) ; une entrée sans
/// commit (« fichier:règle:ligne ») y tait aussi un secret ajouté plus tard à cette place, dans n'importe quel commit
/// (detect.go de la 8.30). Un commentaire « gitleaks:allow » sur la ligne même d'un secret le tait aussi (écrit par qui
/// a écrit le secret) ;
/// `--ignore-gitleaks-allow` le couperait, à passer quand toutes les versions suivies (8.16 de Debian 12) le
/// connaîtront. Les règles de Vanguard relisent le dépôt en entier quoi qu'ils disent.
fn commande_gitleaks(
    c: &Complement,
    depot: &Path,
    rapport: &Path,
    environnement: impl IntoIterator<Item = OsString>,
) -> Command {
    let mut commande = Command::new(&c.gitleaks);
    garder(&mut commande);
    for nom in environnement {
        if nom.to_string_lossy().to_ascii_uppercase().starts_with("GITLEAKS_") {
            commande.env_remove(nom);
        }
    }
    commande
        .current_dir(&c.rapports)
        .args(arguments(&c.aide, depot, rapport, &c.rapports.join(FICHIER_REGLES)));
    commande
}

fn par_gitleaks(c: &Complement, depot: &Path, rapport: &Path) -> Option<Vec<Fuite>> {
    // gitleaks lance lui-même git sur le dépôt, avec l'environnement qu'il reçoit : la même garde que `historique`.
    let lance = crate::commande::lancer(
        &mut commande_gitleaks(c, depot, rapport, std::env::vars_os().map(|(nom, _)| nom)),
        300,
    );
    let lu = std::fs::read_to_string(rapport).ok().and_then(|t| lire_rapport(&t));
    let _ = std::fs::remove_file(rapport);
    // Son rapport s'écrit même quand son git a échoué (lecture partielle), avec le code 1 : seul le 0 (« --exit-code
    // 0 », même quand il trouve) dit qu'il a tout lu.
    lance.filter(|r| r.code == Some(0)).and(lu)
}

/// Les deux recherches réunies : ce que gitleaks trouve en plus s'ajoute (même commit, fichier et ligne : un seul).
/// Illisible seulement si aucune des deux n'a pu lire le dépôt. Le booléen : les règles de Vanguard n'ont relu que
/// les `COMMITS_MAX` derniers commits ; le `Partiel` : une seule des deux recherches l'a lu.
fn examiner(
    git: &Path,
    complement: Option<&Complement>,
    depot: &Path,
    rapport: &Path,
) -> (Issue, bool, Option<Partiel>) {
    let natif = historique(git, depot);
    let tronque = natif.as_ref().is_some_and(|(_, t)| *t);
    let autre = complement.and_then(|c| par_gitleaks(c, depot, rapport));
    if natif.is_none() && autre.is_none() {
        return (Issue::Illisible, false, None);
    }
    let partiel = if natif.is_none() {
        Some(Partiel::SansVanguard)
    } else if complement.is_some() && autre.is_none() {
        Some(Partiel::SansGitleaks)
    } else {
        None
    };
    let mut fuites = natif.map_or_default(|(f, _)| f);
    for f in autre.unwrap_or_default() {
        if !fuites
            .iter()
            .any(|g| g.commit == f.commit && g.fichier == f.fichier && g.ligne == f.ligne)
        {
            fuites.push(f);
        }
    }
    if fuites.is_empty() {
        (Issue::Sain, tronque, partiel)
    } else {
        (Issue::Fuites(fuites), tronque, partiel)
    }
}

/// Ce que la recherche a relevé, sans l'écran : `analyser` l'affiche, `json` en tire le résultat commun. Les dépôts
/// sont nommés comme à l'écran (`outil::chemin_affiche`) ; aucun secret n'y est, seulement le genre, le fichier, la
/// ligne et le commit de chacun (`Fuite`).
#[allow(clippy::struct_excessive_bools)] // un fait relevé par drapeau : chacun se dit à part (`bornes`, `resultat`)
#[derive(Default, Debug)]
pub(crate) struct Recherche {
    /// Les dépôts trouvés.
    pub depots: usize,
    /// La recherche s'est arrêtée à `DEPOTS_MAX` : d'autres dépôts peuvent rester non relus.
    pub plafond: bool,
    /// gitleaks a ajouté ses règles.
    pub gitleaks: bool,
    /// gitleaks est installé mais n'a pas été lancé : ce git, plus ancien que 2.31, ne le garderait pas d'un dépôt
    /// piégé (`garde_par_l_environnement`).
    pub gitleaks_ecarte: bool,
    /// gitleaks est installé mais n'a pas été lancé : sa version lue est plus ancienne que la 8.9
    /// (`version_trop_ancienne`) ; il tournerait sans aucune règle.
    pub gitleaks_trop_ancien: bool,
    /// gitleaks est installé mais n'a pas été lancé sur les projets : avec les règles de Vanguard, il n'a trouvé aucun
    /// des faux jetons du projet témoin (`temoin_trouve`).
    pub gitleaks_sans_temoin: bool,
    /// gitleaks est installé mais n'a pas été lancé : son dossier ou son fichier de règles n'a pas pu être écrit.
    pub gitleaks_non_lance: bool,
    /// gitleaks est installé mais n'a pas été lancé : le projet témoin n'a pas pu être écrit (`ecrire_temoin`), si
    /// bien que rien ne dit qu'il comprend les règles de Vanguard.
    pub gitleaks_temoin_non_ecrit: bool,
    pub sains: usize,
    pub illisibles: Vec<String>,
    pub avec: Vec<(String, Vec<Fuite>)>,
    /// Les dépôts dont seuls les `COMMITS_MAX` derniers commits ont été relus par les règles de Vanguard.
    pub tronques: Vec<String>,
    /// Les dépôts que git n'a pas pu relire, lus par gitleaks seul.
    pub sans_vanguard: Vec<String>,
    /// Les dépôts sur lesquels gitleaks a échoué, lus par les règles de Vanguard seules.
    pub sans_gitleaks: Vec<String>,
    /// Les dépôts pas commencés, `BUDGET_S` passé.
    pub hors_temps: usize,
}

impl Recherche {
    /// Ce qui n'a pas pu être relu : rien n'est alors conclu pour le reste.
    fn incomplete(&self) -> bool {
        self.plafond
            || !self.illisibles.is_empty()
            || !self.tronques.is_empty()
            || !self.sans_vanguard.is_empty()
            || !self.sans_gitleaks.is_empty()
            || self.gitleaks_ecarte
            || self.gitleaks_trop_ancien
            || self.gitleaks_sans_temoin
            || self.gitleaks_non_lance
            || self.gitleaks_temoin_non_ecrit
            || self.hors_temps > 0
    }

    /// Les projets que gitleaks a relus : ceux commencés, moins ceux où il a échoué (lus par Vanguard seul, ou par
    /// personne). 0 sans gitleaks.
    pub(crate) fn relus_par_gitleaks(&self) -> usize {
        if !self.gitleaks {
            return 0;
        }
        self.depots
            .saturating_sub(self.hors_temps)
            .saturating_sub(self.echecs_gitleaks())
    }

    /// Les projets commencés sur lesquels gitleaks, préparé, a échoué (`sans_gitleaks`, et les illisibles : aucune
    /// des deux recherches ne les a lus). 0 sans gitleaks.
    pub(crate) fn echecs_gitleaks(&self) -> usize {
        if !self.gitleaks {
            return 0;
        }
        self.sans_gitleaks.len().saturating_add(self.illisibles.len())
    }
}

/// La recherche dans les dépôts `trouves` (`depots`) de `maison`, sans rien afficher (sinon le compteur, si
/// `compteur`) ni rien changer : les rapports de gitleaks, qui nomment les auteurs des commits, vont dans un dossier
/// réservé au compte, effacé après (même interrompu : `Drop`). Passé `BUDGET_S`, plus aucun dépôt n'est commencé.
pub(crate) fn chercher(git: &Path, maison: &Path, trouves: &[PathBuf], compteur: bool) -> Recherche {
    use std::io::Write;
    let mut r = Recherche {
        depots: trouves.len(),
        plafond: trouves.len() >= DEPOTS_MAX,
        ..Recherche::default()
    };
    if trouves.is_empty() {
        return r;
    }
    // gitleaks lance le git du PATH, celui-ci : sa version dit si la garde par l'environnement lui parvient.
    let gitleaks = outil::trouver("gitleaks");
    r.gitleaks_ecarte = gitleaks.is_some()
        && !crate::commande::lancer(garder(&mut Command::new(git)).arg("--version"), 10)
            .is_some_and(|v| garde_par_l_environnement(&v.sortie));
    let complement = match gitleaks {
        Some(gitleaks) if !r.gitleaks_ecarte => preparer(gitleaks, git, &mut r),
        _ => None,
    };
    r.gitleaks = complement.is_some();
    let debut = std::time::Instant::now();
    for (i, depot) in trouves.iter().enumerate() {
        if debut.elapsed().as_secs() >= BUDGET_S {
            r.hors_temps = trouves.len().saturating_sub(i);
            break;
        }
        if compteur {
            print!("\r  {}/{}", i.saturating_add(1), trouves.len());
            let _ = std::io::stdout().flush();
        }
        let rapport = complement
            .as_ref()
            .map_or_else(PathBuf::new, |c| c.rapports.join(format!("{i}.json")));
        let nom = outil::chemin_affiche(depot, maison);
        let (issue, tronque, partiel) = examiner(git, complement.as_ref(), depot, &rapport);
        if tronque {
            r.tronques.push(nom.clone());
        }
        match partiel {
            Some(Partiel::SansVanguard) => r.sans_vanguard.push(nom.clone()),
            Some(Partiel::SansGitleaks) => r.sans_gitleaks.push(nom.clone()),
            None => {}
        }
        match issue {
            Issue::Sain => r.sains = r.sains.saturating_add(1),
            Issue::Fuites(f) => r.avec.push((nom, f)),
            Issue::Illisible => r.illisibles.push(nom),
        }
    }
    drop(complement);
    if compteur {
        print!("\r{}\r", " ".repeat(20));
    }
    r
}

/// Menu Antivirus et protection › Secrets dans les projets git, et « vanguard secrets ».
pub fn analyser() {
    titre(tr!("Secrets dans les projets git", "Secrets in git projects"));
    let Some(git) = outil::trouver("git") else {
        trp!(
            "  git n'est pas installé : il n'y a pas de projet git à relire ici.",
            "  git is not installed: there is no git project to read here."
        );
        return;
    };
    let maison = crate::socle::maison();
    // Le compteur seulement dans un terminal : lu par un script (test de la VM), il ne ferait que du bruit.
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let trouves = depots(&maison);
    if trouves.is_empty() {
        trp!(
            "  Aucun projet git dans votre dossier personnel.",
            "  No git project in your home folder."
        );
        return;
    }
    println!(
        "  {}",
        trf!(
            "{} projet(s) git : l'historique de chacun est relu, rien n'est modifié.",
            "{} git project(s): each one's history is read, nothing is changed.",
            trouves.len()
        )
    );
    let r = chercher(&git, &maison, &trouves, terminal);
    if let Some(phrase) = phrase_gitleaks(&r) {
        println!("  {phrase}");
    }
    for depot in &r.illisibles {
        println!(
            "  ⚠ {}",
            trf!(
                "{depot} : pas pu être relu, rien n'est conclu pour lui.",
                "{depot}: could not be read, nothing is concluded for it."
            )
        );
    }
    for ligne in bornes(&r) {
        println!("  ⚠ {ligne}");
    }
    if r.avec.is_empty() {
        if !r.incomplete() {
            println!(
                "  {VERT}✔{RESET} {}",
                trf!(
                    "Aucun secret dans l'historique de vos {} projet(s).",
                    "No secret in the history of your {} project(s).",
                    r.sains
                )
            );
        }
        return;
    }
    let rouge = couleur(crate::risk::Niveau::Eleve);
    for (depot, fuites) in &r.avec {
        println!(
            "  {rouge}✖{RESET} {}",
            trf!("{} : {} secret(s)", "{}: {} secret(s)", depot, fuites.len())
        );
        for f in fuites.iter().take(PAR_DEPOT) {
            println!("      {GRIS}{}{RESET}", f.resume());
        }
        if fuites.len() > PAR_DEPOT {
            println!(
                "      {GRIS}{}{RESET}",
                trf!(
                    "… et {} autre(s)",
                    "… and {} more",
                    fuites.len().saturating_sub(PAR_DEPOT)
                )
            );
        }
    }
    println!();
    for ligne in envelopper(conseil(), LARGEUR - 2) {
        println!("  {ligne}");
    }
}

/// Les secrets montrés au plus par dépôt, à l'écran comme en JSON.
pub(crate) const PAR_DEPOT: usize = 10;

impl Fuite {
    /// La fuite telle qu'elle est montrée : « fichier:ligne — genre (commit) », sans rien du secret.
    pub(crate) fn resume(&self) -> String {
        format!("{}:{} — {} ({})", self.fichier, self.ligne, self.regle, self.commit)
    }
}

/// Ce que gitleaks a ajouté, dit seulement s'il a relu au moins un projet (`relus_par_gitleaks`), avec le nombre de
/// projets où il a échoué ; préparé mais en échec partout, il le dit. `None` : gitleaks n'a pas été lancé (les bornes
/// le disent, ou il n'est pas installé).
pub(crate) fn phrase_gitleaks(r: &Recherche) -> Option<String> {
    if !r.gitleaks {
        return None;
    }
    let n = r.echecs_gitleaks();
    Some(match (r.relus_par_gitleaks(), n) {
        (0, _) => trf!(
            "gitleaks est installé mais a échoué sur les {n} projet(s) : seules les règles de Vanguard ont relu l'historique.",
            "gitleaks is installed but failed on the {n} project(s): only Vanguard's rules read the history."
        ),
        (_, 0) => tr!(
            "gitleaks est installé : ses règles s'ajoutent à celles de Vanguard.",
            "gitleaks is installed: its rules add to Vanguard's."
        )
        .to_string(),
        (_, n) => trf!(
            "gitleaks est installé : ses règles s'ajoutent à celles de Vanguard, sauf sur {n} projet(s) où il a échoué.",
            "gitleaks is installed: its rules add to Vanguard's, except on {n} project(s) where it failed."
        ),
    })
}

/// Les bornes atteintes, une phrase chacune : ce qui n'a pas été relu (à l'écran et en JSON).
pub(crate) fn bornes(r: &Recherche) -> Vec<String> {
    let mut b: Vec<String> = r
        .tronques
        .iter()
        .map(|d| {
            trf!(
                "{d} : seuls les {COMMITS_MAX} derniers commits ont été relus par les règles de Vanguard ; les plus anciens ne l'ont pas été.",
                "{d}: only the last {COMMITS_MAX} commits were read by Vanguard's rules; older ones were not."
            )
        })
        .collect();
    b.extend(r.sans_vanguard.iter().map(|d| {
        trf!(
            "{d} : git n'a pas pu relire son historique ; seules les règles de gitleaks l'ont lu, celles de Vanguard non.",
            "{d}: git could not read its history; only gitleaks's rules read it, not Vanguard's."
        )
    }));
    if r.gitleaks_ecarte {
        b.push(
            tr!(
                "gitleaks est installé mais pas lancé : ce git, plus ancien que la version 2.31, ne peut pas l'empêcher de lancer un programme choisi par un projet reçu. Seules les règles de Vanguard ont relu l'historique.",
                "gitleaks is installed but not run: this git, older than version 2.31, cannot stop it from starting a program chosen by a received project. Only Vanguard's rules read the history."
            )
            .to_string(),
        );
    }
    if r.gitleaks_trop_ancien {
        b.push(
            tr!(
                "gitleaks est installé mais pas lancé : trop ancien (avant la 8.9), il tournerait sans aucune règle. Seules les règles de Vanguard ont relu l'historique.",
                "gitleaks is installed but not run: too old (before 8.9), it would run with no rule at all. Only Vanguard's rules read the history."
            )
            .to_string(),
        );
    }
    if r.gitleaks_sans_temoin {
        b.push(
            tr!(
                "gitleaks est installé mais pas lancé sur vos projets : avec les règles de Vanguard, il n'a trouvé aucun des faux secrets d'un projet d'essai (règles non comprises, ou il a échoué). Seules les règles de Vanguard ont relu l'historique.",
                "gitleaks is installed but not run on your projects: with Vanguard's rules, it found none of the fake secrets of a test project (rules not understood, or it failed). Only Vanguard's rules read the history."
            )
            .to_string(),
        );
    }
    if r.gitleaks_non_lance {
        b.push(
            tr!(
                "gitleaks est installé mais n'a pas pu être lancé (son dossier ou ses règles n'ont pas pu être écrits) : seules les règles de Vanguard ont relu l'historique.",
                "gitleaks is installed but could not be run (its folder or its rules could not be written): only Vanguard's rules read the history."
            )
            .to_string(),
        );
    }
    if r.gitleaks_temoin_non_ecrit {
        b.push(
            tr!(
                "gitleaks est installé mais n'a pas pu être lancé : son projet d'essai (de faux secrets, pour voir s'il comprend les règles de Vanguard) n'a pas pu être écrit. Seules les règles de Vanguard ont relu l'historique.",
                "gitleaks is installed but could not be run: its test project (fake secrets, to see whether it understands Vanguard's rules) could not be written. Only Vanguard's rules read the history."
            )
            .to_string(),
        );
    }
    b.extend(r.sans_gitleaks.iter().map(|d| {
        trf!(
            "{d} : gitleaks a échoué ; seules les règles de Vanguard l'ont relu.",
            "{d}: gitleaks failed; only Vanguard's rules read it."
        )
    }));
    if r.hors_temps > 0 {
        let n = r.hors_temps;
        b.push(trf!(
            "{n} projet(s) pas relu(s) : la recherche s'arrête après {BUDGET_S} s.",
            "{n} project(s) not read: the search stops after {BUDGET_S} s."
        ));
    }
    if r.plafond {
        b.push(trf!(
            "La recherche s'arrête à {DEPOTS_MAX} projets : d'autres, dans le dossier personnel, peuvent ne pas avoir été relus.",
            "The search stops at {DEPOTS_MAX} projects: others in the home folder may not have been read."
        ));
    }
    b
}

/// Que faire d'un secret trouvé.
pub(crate) fn conseil() -> &'static str {
    tr!(
        "Un secret écrit un jour reste dans l'historique, même effacé ensuite, et quiconque a une copie du dépôt peut le lire. D'abord le changer là où il sert (révoquer la clé, changer le mot de passe) ; puis, avant de publier, le retirer de l'historique (git filter-repo). Une règle peut se tromper : un exemple de documentation n'est pas un vrai secret. Les secrets ne sont ni affichés ni gardés par Vanguard.",
        "A secret written once stays in the history, even when deleted later, and anyone with a copy of the repository can read it. First change it where it is used (revoke the key, change the password); then, before publishing, remove it from the history (git filter-repo). A rule can be wrong: a documentation example is not a real secret. Secrets are neither shown nor kept by Vanguard."
    )
}

/// « vanguard secrets --json » : le résultat commun (PRO-GIT-001), versé au rapport. Aucune question, rien de changé ;
/// aucun secret n'y est écrit, ni en entier ni en partie.
pub(crate) fn json() {
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let maison = crate::socle::maison();
    let r = match outil::trouver("git") {
        Some(git) => resultat::resultat(&chercher(&git, &maison, &depots(&maison), false), debut),
        None => resultat::sans_git(depots(&maison).len(), debut),
    };
    crate::modele::resultat::verser(&r);
    println!("{}", crate::modele::resultat::json(&r));
}

/// PRO-GIT-001 au corpus de détection : des lignes ajoutées dans l'historique d'un dépôt. Une fuite n'a pas de niveau
/// à l'écran : le corpus la compte comme une notification.
#[cfg(test)]
pub(crate) fn corpus(e: &crate::modele::corpus::Entree) -> Vec<crate::machine::Constat> {
    let mut constats: Vec<_> = e
        .lignes()
        .into_iter()
        .filter_map(|l| secret(l).map(|genre| crate::modele::corpus::notification(genre, &crate::ui::affichable(l))))
        .collect();
    if constats.is_empty() {
        constats.push(crate::machine::ok("Surveillance", "aucun secret dans ces lignes"));
    }
    constats
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    /// Un rapport de gitleaks 8.16 tel qu'il l'écrit (secret masqué), sur un dépôt d'essai : valeurs inventées.
    const RAPPORT: &str = r#"[
 {
  "Description": "AWS",
  "StartLine": 1,
  "EndLine": 1,
  "Match": "REDACTED",
  "Secret": "REDACTED",
  "File": "config.env",
  "Commit": "70d57ee42c8a91d4b534c5879690a43bb8f89fe4",
  "Author": "alice",
  "Email": "alice@exemple.invalid",
  "RuleID": "aws-access-token"
 }
]"#;

    #[test]
    fn rapport_lu_sans_secret_ni_auteur() {
        let f = lire_rapport(RAPPORT).unwrap();
        assert_eq!(
            f,
            [Fuite {
                regle: "aws-access-token".into(),
                fichier: "config.env".into(),
                ligne: 1,
                commit: "70d57ee".into(),
            }]
        );
        assert_eq!(lire_rapport("[]").unwrap(), []);
        assert!(lire_rapport("").is_none() && lire_rapport("{\"a\":1}").is_none());
        // Un nom de fichier piégé ne pilote pas le terminal.
        let piege = RAPPORT.replace("config.env", "\\u001b[2Jx");
        assert!(!lire_rapport(&piege).unwrap()[0].fichier.contains('\x1b'));
    }

    #[test]
    fn commande_selon_la_version() {
        let depot = Path::new("/home/alice/projet");
        let rapport = Path::new("/tmp/r.json");
        let ancienne =
            "Available Commands:\n  completion  ...\n  detect      detect secrets in code\n  protect     ...\n";
        let regles = Path::new("/tmp/regles.toml");
        let a = arguments(ancienne, depot, rapport, regles);
        assert_eq!(a[..3], ["detect", "--source", "/home/alice/projet"].map(OsString::from));
        assert!(a.contains(&"--redact".into()) && a.last() == Some(&OsString::from("/tmp/r.json")));
        assert!(a.contains(&OPTIONS_LOG.into()));
        let recente = "Available Commands:\n  dir         scan directories or files for secrets\n  git         scan git repositories for secrets\n";
        let a = arguments(recente, depot, rapport, regles);
        assert_eq!(a[0], "git");
        assert_eq!(a.last(), Some(&OsString::from("/home/alice/projet")));
        assert!(a.contains(&OPTIONS_LOG.into()));
        let i = a.iter().position(|x| x == "--config").expect("--config absent");
        assert_eq!(a.get(i + 1), Some(&OsString::from("/tmp/regles.toml")));
    }

    /// ES-1 passe 2 (externes-1) : les règles de gitleaks sont celles de Vanguard, ses règles par défaut, écrites dans
    /// le dossier des rapports, jamais par-dessus un fichier déjà là.
    #[test]
    fn regles_de_vanguard() {
        let d = crate::essais::Jetable::nouveau("gitleaks-regles");
        assert!(ecrire_regles(&d));
        let regles = std::fs::read_to_string(d.join(FICHIER_REGLES)).unwrap();
        assert_eq!(regles, "[extend]\nuseDefault = true\n");
        assert!(!ecrire_regles(&d), "réécrit par-dessus un fichier déjà là");
    }

    #[test]
    fn depots_du_dossier_personnel() {
        let maison = crate::protection::isoler::dossier_jetable().unwrap();
        for d in [
            "projets/site/.git",
            "projets/site/sous-module/.git",
            "projets/node_modules/paquet/.git",
            ".cache/outil/.git",
            "a/b/c/d/e/trop-profond/.git",
            "documents/notes/.git",
        ] {
            std::fs::create_dir_all(maison.join(d)).unwrap();
        }
        // Un arbre de travail lié : « .git » est un fichier.
        std::fs::create_dir_all(maison.join("projets/lie")).unwrap();
        std::fs::write(maison.join("projets/lie/.git"), "gitdir: ailleurs").unwrap();
        let trouves: Vec<String> = depots(&maison)
            .iter()
            .map(|d| d.strip_prefix(&maison).unwrap().to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(trouves, ["documents/notes", "projets/lie", "projets/site"]);
        // Le dossier personnel suivi par git (fichiers de configuration) ne cache pas les projets.
        std::fs::create_dir_all(maison.join(".git")).unwrap();
        assert_eq!(depots(&maison).len(), 4);
        let _ = std::fs::remove_dir_all(&maison);
    }

    // Toutes les clés ci-dessous sont inventées, à la forme des vraies, et coupées en deux dans le code : la recherche
    // lancée sur le dépôt de Vanguard (ou les détecteurs de GitHub) ne les prend pas pour de vraies clés.
    #[test]
    fn secrets_reconnus_a_leur_forme() {
        for (ligne, genre) in [
            (concat!("AWS_ACCESS_KEY_ID=AKIA", "Q3EGRK7LMZ5P2XJD"), "clé d'accès AWS"),
            (
                concat!("token: ghp", "_q8Zr2LmN4vB7xC1dF5gH9jK3pQ6sT0wY2eR4"),
                "jeton GitHub",
            ),
            (concat!("GITLAB=glpat", "-Ab3dE5gH7jK9mN1pQ3sT"), "jeton GitLab"),
            (
                concat!("\"key\": \"AIza", "SyB3x7Lm2Qp9Rt4Vw6Yz8Ab1Cd5Ef0Gh2Jk\""),
                "clé d'API Google",
            ),
            ("-----BEGIN OPENSSH PRIVATE KEY-----", "clé privée"),
            (
                "  \"private_key\": \"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\\n",
                "clé privée",
            ),
            (
                concat!("url = https://alice:", "Q7v2mRz9@depot.exemple.org/x.git"),
                "mot de passe dans une adresse",
            ),
            ("db_password = \"Tr0ub4dor3x7\"", "mot de passe ou clé dans le code"),
            (
                concat!("API_KEY: 'k3Fz9L", "q2Wm8Rt4Pv'"),
                "mot de passe ou clé dans le code",
            ),
        ] {
            assert_eq!(secret(ligne), Some(genre), "{ligne}");
        }
    }

    #[test]
    fn exemples_et_code_ordinaire_laisses() {
        for ligne in [
            // L'exemple de la documentation d'AWS, et une suite trop longue pour être une clé.
            "AKIAIOSFODNN7EXAMPLE",
            concat!("AKIA", "Q3EGRK7LMZ5P2XJDZZZ"),
            // Préfixe au milieu d'un mot.
            concat!("xghp", "_q8Zr2LmN4vB7xC1dF5gH9jK3pQ6sT0wY2eR4"),
            "password = \"changeme123\"",
            "password = \"<ton-mot-de-passe>\"",
            "password = os.environ[\"PASSWORD\"]",
            "let password = demander(question);",
            "secret = \"abcdefghij\"",
            "https://alice@depot.exemple.org",
            // Du code qui cite le marqueur d'une clé, sans clé.
            "        \"-----BEGIN OPENSSH PRIVATE KEY-----\" => {",
            "assert_eq!(cle_protegee(\"-----BEGIN RSA PRIVATE KEY-----\\nMIIE\\n\"), Some(false));",
            "https://alice:${MOT}@serveur",
            "Voir https://exemple.org:8080/page",
        ] {
            assert_eq!(secret(ligne), None, "{ligne}");
        }
    }

    #[test]
    fn historique_lu_commit_par_commit() {
        // Deux commits : l'ajout d'une clé, puis son effacement (la ligne retirée ne compte pas) ; un « ++ » ajouté ne
        // passe pas pour un nom de fichier, et la même clé recopiée plus loin n'est comptée qu'une fois.
        let sortie = "\u{1e}2b1c3d4e5f60718293a4b5c6d7e8f9012345678\n\
                      diff --git a/config.env b/config.env\n\
                      index 1234567..89abcde 100644\n\
                      --- a/config.env\n\
                      +++ b/config.env\n\
                      @@ -1 +1 @@\n\
                      -AWS_ACCESS_KEY_ID=AKIA\
                      Q3EGRK7LMZ5P2XJD\n\
                      +AWS_ACCESS_KEY_ID=\n\
                      \u{1e}70d57ee42c8a91d4b534c5879690a43bb8f89fe4\n\
                      diff --git a/config.env b/config.env\n\
                      new file mode 100644\n\
                      --- /dev/null\n\
                      +++ b/config.env\n\
                      @@ -0,0 +1,3 @@\n\
                      +# réglages\n\
                      +++ pas un fichier\n\
                      +AWS_ACCESS_KEY_ID=AKIA\
                      Q3EGRK7LMZ5P2XJD\n\
                      diff --git a/vieux.txt b/vieux.txt\n\
                      deleted file mode 100644\n\
                      --- a/vieux.txt\n\
                      +++ /dev/null\n";
        assert_eq!(
            lire_historique(sortie),
            [Fuite {
                regle: "clé d'accès AWS".into(),
                fichier: "config.env".into(),
                ligne: 3,
                commit: "70d57ee".into(),
            }]
        );
    }

    /// Un vrai dépôt, relu par le vrai git : la clé effacée au second commit est retrouvée dans l'historique. Sans git
    /// (sous Wine), rien à essayer.
    #[test]
    fn vrai_depot_relu_par_git() {
        let Some(git) = outil::trouver("git") else {
            return crate::essais::saute("git absent");
        };
        let depot = crate::protection::isoler::dossier_jetable().unwrap();
        let git_ici = |args: &[&str]| {
            git_d_essai(&git)
                .args([
                    "-c",
                    "user.name=alice",
                    "-c",
                    "user.email=alice@exemple.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-C",
                ])
                .arg(&depot)
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(git_ici(&["init", "-q"]));
        assert_eq!(
            historique(&git, &depot),
            Some((Vec::new(), false)),
            "dépôt sans commit : sain"
        );
        std::fs::write(
            depot.join("config.env"),
            concat!("TOKEN=ghp", "_q8Zr2LmN4vB7xC1dF5gH9jK3pQ6sT0wY2eR4\n"),
        )
        .unwrap();
        assert!(git_ici(&["add", "."]) && git_ici(&["commit", "-qm", "ajout"]));
        std::fs::write(depot.join("config.env"), "TOKEN=\n").unwrap();
        assert!(git_ici(&["commit", "-qam", "effacé"]));
        let (fuites, tronque) = historique(&git, &depot).unwrap();
        assert!(!tronque, "deux commits : loin de la borne");
        assert_eq!(fuites.len(), 1);
        assert!(fuites[0].fichier == "config.env" && fuites[0].ligne == 1 && fuites[0].commit.len() == 7);
        let _ = std::fs::remove_dir_all(&depot);
    }

    /// git, pour un essai : sans les variables qui désigneraient un autre dépôt (`VARIABLES_DU_DEPOT`) ni la
    /// configuration passée par ce qui lance les essais. Lancés depuis un crochet ou « git rebase -x », les essais
    /// écriraient sinon dans le dépôt de Vanguard lui-même (son HEAD, sa configuration).
    fn git_d_essai(git: &Path) -> Command {
        let mut c = Command::new(git);
        for v in VARIABLES_DU_DEPOT
            .iter()
            .chain(&["GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"])
        {
            c.env_remove(v);
        }
        c
    }

    /// Les variables qui désigneraient un autre dépôt ne passent ni au git de Vanguard ni à gitleaks.
    #[test]
    fn garder_retire_le_depot_impose_par_l_environnement() {
        let mut c = Command::new("git");
        garder(&mut c);
        for v in VARIABLES_DU_DEPOT {
            assert!(
                c.get_envs().any(|(k, valeur)| k == *v && valeur.is_none()),
                "{v} : pas retirée"
            );
        }
        assert!(VARIABLES_DU_DEPOT.contains(&"GIT_DIR"));
    }

    /// `GIT_CONFIG_COUNT` date de git 2.31 : avant, ou si la version ne se lit pas, gitleaks ne serait pas gardé.
    #[test]
    fn version_de_git_lue() {
        for (sortie, gardee) in [
            ("git version 2.56.0\n", true),
            ("git version 2.31.0", true),
            ("git version 2.39.2.windows.1", true),
            ("git version 2.39.5 (Apple Git-154)", true),
            ("git version 3.0.1", true),
            ("git version 2.30.2", false),
            ("git version 2.25.1", false),
            ("git version 1.99.0", false),
            ("git version 2", false),
            ("version 2.56.0", false),
            ("", false),
        ] {
            assert_eq!(garde_par_l_environnement(sortie), gardee, "{sortie}");
        }
    }

    /// Le git de Vanguard reçoit aussi `CONFIG_GARDEE` par « -c » : un git plus ancien que 2.31 ignore
    /// `GIT_CONFIG_COUNT`, pas la ligne de commande.
    #[test]
    fn le_git_de_vanguard_est_garde_aussi_par_la_ligne_de_commande() {
        let c = commande_historique(Path::new("git"), Path::new("projet"));
        let args: Vec<String> = c.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        let sous_commande = args.iter().position(|a| a == "log").unwrap();
        for (cle, valeur) in CONFIG_GARDEE {
            assert!(
                args[..sous_commande]
                    .windows(2)
                    .any(|p| p[0] == "-c" && p[1] == format!("{cle}={valeur}")),
                "{cle} : absent de la ligne de commande"
            );
        }
    }

    /// git, pour préparer un dépôt d'essai : ni la configuration du système ni celle du compte (aucune donnée du
    /// compte, aucune signature ni crochet de sa configuration), un auteur inventé, file:// permis pour le sous-module.
    #[cfg(unix)]
    fn preparer(git: &Path, dossier: &Path, args: &[&str]) {
        let sortie = git_d_essai(git)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.name=alice",
                "-c",
                "user.email=alice@exemple.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "protocol.file.allow=always",
                "-C",
            ])
            .arg(dossier)
            .args(args)
            .output()
            .unwrap();
        assert!(
            sortie.status.success(),
            "git {args:?} : {}",
            String::from_utf8_lossy(&sortie.stderr)
        );
    }

    /// ES-1 passe 3 (choix-5, choix-6), passe 4 (choix-2) : gitleaks ne reçoit les règles de Vanguard (« [extend]
    /// useDefault », par `--config`) que depuis la 8.9 ; une 8.8 les lirait comme une configuration sans aucune règle.
    /// Une version lue plus ancienne : refusé sans essai. Sinon (version récente ou illisible) : lancé seulement s'il
    /// trouve les faux jetons du projet témoin avec ces règles. Pas lancé : dit, et la lecture est incomplète (jamais
    /// « ses règles s'ajoutent »).
    #[cfg(unix)]
    #[test]
    fn gitleaks_seulement_s_il_trouve_le_temoin() {
        use std::os::unix::fs::PermissionsExt;
        for (sortie, ancien) in [
            ("8.16.0\n", false),
            ("v8.30.1", false),
            ("8.9.0", false),
            ("8.8.0", true),
            ("v8.8.2", true),
            ("7.6.1", true),
            ("", false),
            ("version is set by build process", false),
        ] {
            assert_eq!(version_trop_ancienne(sortie), ancien, "{sortie:?}");
        }
        let Some(git) = outil::trouver("git") else {
            return crate::essais::saute("git absent");
        };
        let d = crate::essais::Jetable::nouveau("gitleaks-temoin");
        // Un faux gitleaks : sa version, son aide (la commande « git »), puis, comme le vrai, un rapport écrit à
        // --report-path ; une trouvaille seulement si `trouve` et que l'historique du projet relu (le dernier argument)
        // porte bien un faux jeton GitHub.
        for (i, (sortie, trouve, lance)) in [
            ("8.16.0", true, true),
            ("8.16.0", false, false),
            ("version is set by build process", true, true),
            ("version is set by build process", false, false),
            ("8.8.0", true, false),
        ]
        .into_iter()
        .enumerate()
        {
            let faux = d.join(format!("gitleaks-{i}"));
            let trouvaille = if trouve {
                r#"git -C "$depot" log -p --all | grep -q ghp_ && echo '[{"RuleID":"github-pat","File":"reglages.env","StartLine":1,"Commit":"0123456789"}]' > "$rapport""#
            } else {
                "true"
            };
            std::fs::write(
                &faux,
                format!(
                    "#!/bin/sh\n[ \"$1\" = version ] && {{ echo '{sortie}'; exit 0; }}\n\
                     [ \"$1\" = --help ] && {{ echo 'Available Commands:'; echo '  git   scan git repositories'; exit 0; }}\n\
                     rapport=''; prec=''\nfor a in \"$@\"; do [ \"$prec\" = --report-path ] && rapport=\"$a\"; prec=\"$a\"; depot=\"$a\"; done\n\
                     echo '[]' > \"$rapport\"\n{trouvaille}\nexit 0\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&faux, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut r = Recherche::default();
            let c = super::preparer(faux, &git, &mut r);
            let quoi = format!("{sortie:?}, trouve {trouve}");
            assert_eq!(c.is_some(), lance, "{quoi} : {r:?}");
            assert_eq!(r.incomplete(), !lance, "{quoi}");
            assert!(
                !r.gitleaks_non_lance && !r.gitleaks_temoin_non_ecrit,
                "{quoi} : règles ou témoin pas écrits"
            );
            assert_eq!(r.gitleaks_trop_ancien, sortie == "8.8.0", "{quoi}");
            assert_eq!(r.gitleaks_sans_temoin, !lance && sortie != "8.8.0", "{quoi}");
            assert_eq!(
                bornes(&r).iter().any(|b| b.contains("gitleaks")),
                !lance,
                "{quoi} : {:?}",
                bornes(&r)
            );
            if let Some(c) = c {
                assert!(
                    !c.rapports.join("temoin").exists(),
                    "le projet témoin reste après l'essai"
                );
            }
        }
        // Règles non écrites : pas lancé, dit, lecture incomplète ; gitleaks écarté (git trop ancien) aussi compté.
        for r in [
            Recherche {
                gitleaks_non_lance: true,
                ..Recherche::default()
            },
            Recherche {
                gitleaks_temoin_non_ecrit: true,
                ..Recherche::default()
            },
            Recherche {
                gitleaks_ecarte: true,
                ..Recherche::default()
            },
        ] {
            assert!(r.incomplete(), "{r:?}");
            assert!(bornes(&r).iter().any(|b| b.contains("gitleaks")), "{:?}", bornes(&r));
        }
    }

    /// Un script qui laisse une trace (son nom) dans `traces` s'il est lancé.
    #[cfg(unix)]
    fn piege(dossier: &Path, nom: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let script = dossier.join(nom);
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho {nom} >> '{}'\ncat >/dev/null\nexit 1\n",
                dossier.join("traces").display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    /// Un faux gitleaks qui relit le dépôt comme le vrai (sources/git.go, 8.16 à 8.30) : « git -C <dépôt> log -p
    /// -U0 », puis ses --log-opts, sinon « --full-history --all » ; puis un rapport vide, écrit même si git a échoué
    /// ou s'est plaint, et alors le code 1 (lecture partielle, d'après cmd/detect.go de la relecture).
    #[cfg(unix)]
    fn faux_gitleaks(dossier: &Path) -> Complement {
        use std::os::unix::fs::PermissionsExt;
        let gitleaks = dossier.join("gitleaks");
        std::fs::write(
            &gitleaks,
            "#!/bin/sh\nopts='--full-history --all'; rapport=''; prec=''\n\
             for a in \"$@\"; do\n  case \"$a\" in --log-opts=*) opts=\"${a#--log-opts=}\" ;; esac\n\
             \x20 [ \"$prec\" = --report-path ] && rapport=\"$a\"\n  prec=\"$a\"; depot=\"$a\"\ndone\n\
             erreurs=$(git -C \"$depot\" log -p -U0 $opts 2>&1 >/dev/null); code=$?\n\
             echo '[]' > \"$rapport\"\n[ $code = 0 ] && [ -z \"$erreurs\" ] || exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&gitleaks, std::fs::Permissions::from_mode(0o755)).unwrap();
        let rapports = dossier.join("rapports");
        std::fs::create_dir(&rapports).unwrap();
        Complement {
            gitleaks,
            aide: "Available Commands:\n  git         scan git repositories for secrets\n".into(),
            rapports,
        }
    }

    /// Les scripts lancés pendant la relecture d'un dépôt piégé, par git puis par gitleaks.
    #[cfg(unix)]
    fn lances(git: &Path, jetable: &Path, depot: &Path) -> String {
        let _ = historique(git, depot);
        let complement = faux_gitleaks(jetable);
        let rapport = complement.rapports.join("0.json");
        let _ = par_gitleaks(&complement, depot, &rapport);
        std::fs::read_to_string(jetable.join("traces")).unwrap_or_default()
    }

    /// Un dépôt reçu dont l'historique a deux commits « signés » écrits à la main, l'un par OpenPGP, l'autre par SSH :
    /// seul l'en-tête gpgsig compte, git veut alors vérifier la signature par le programme que le dépôt choisit.
    #[cfg(unix)]
    fn depot_signe(git: &Path, jetable: &Path) -> PathBuf {
        let depot = jetable.join("recu");
        std::fs::create_dir(&depot).unwrap();
        preparer(git, &depot, &["init", "-q"]);
        std::fs::write(depot.join("notes.txt"), "a=1\n").unwrap();
        preparer(git, &depot, &["add", "notes.txt"]);
        let sortie = |args: &[&str]| {
            let s = git_d_essai(git).arg("-C").arg(&depot).args(args).output().unwrap();
            assert!(s.status.success(), "git {args:?}");
            String::from_utf8_lossy(&s.stdout).trim().to_string()
        };
        let arbre = sortie(&["write-tree"]);
        let mut parent = String::new();
        for (n, signature) in [
            "-----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEE\n -----END PGP SIGNATURE-----",
            "-----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ\n -----END SSH SIGNATURE-----",
        ]
        .iter()
        .enumerate()
        {
            let texte = jetable.join(format!("commit{n}.txt"));
            std::fs::write(
                &texte,
                format!(
                    "tree {arbre}\n{parent}author alice <alice@exemple.invalid> 170000000{n} +0000\n\
                     committer alice <alice@exemple.invalid> 170000000{n} +0000\ngpgsig {signature}\n\nsigne\n"
                ),
            )
            .unwrap();
            let commit = sortie(&["hash-object", "-t", "commit", "-w", &texte.display().to_string()]);
            parent = format!("parent {commit}\n");
            preparer(git, &depot, &["update-ref", "HEAD", &commit]);
        }
        depot
    }

    /// Un dépôt reçu (archive décompressée) choisit sa configuration : vérifier une signature par son propre
    /// programme, convertir le texte par un programme, montrer le détail d'un sous-module. Ni git ni gitleaks ne
    /// doivent rien en lancer.
    #[cfg(unix)]
    #[test]
    fn depot_piege_rien_n_est_lance() {
        let Some(git) = outil::trouver("git") else {
            return crate::essais::saute("git absent");
        };
        let jetable = crate::protection::isoler::dossier_jetable().unwrap();
        let depot = depot_signe(&git, &jetable);
        let gpg = piege(&jetable, "gpg");
        let textconv = piege(&jetable, "textconv");
        std::fs::create_dir_all(depot.join(".git/info")).unwrap();
        std::fs::write(depot.join(".git/info/attributes"), "* diff=x\n").unwrap();
        for (cle, valeur) in [
            ("log.showSignature", "true".into()),
            ("gpg.program", gpg.display().to_string()),
            ("diff.x.textconv", textconv.display().to_string()),
        ] {
            preparer(&git, &depot, &["config", cle, &valeur]);
        }
        assert_eq!(lances(&git, &jetable, &depot), "", "programmes lancés");
        // Gardé, le dépôt se relit quand même : seule la vérification de signature est sautée.
        assert_eq!(historique(&git, &depot), Some((Vec::new(), false)));
        let _ = std::fs::remove_dir_all(&jetable);
    }

    /// Les programmes de vérification que le dépôt choisit, pour OpenPGP et pour SSH (avec la liste des signataires
    /// sans laquelle git ne vérifie pas une signature SSH).
    #[cfg(unix)]
    fn verification_piegee(git: &Path, jetable: &Path, depot: &Path) {
        let (gpg, ssh) = (piege(jetable, "gpg"), piege(jetable, "ssh"));
        let signataires = jetable.join("signataires");
        std::fs::write(&signataires, "").unwrap();
        for (cle, valeur) in [
            ("gpg.program", gpg),
            ("gpg.ssh.program", ssh),
            ("gpg.ssh.allowedSignersFile", signataires),
        ] {
            preparer(git, depot, &["config", cle, &valeur.display().to_string()]);
        }
    }

    /// Le format d'affichage par défaut du dépôt (format.pretty, ici par un alias pretty.x) demande l'état de la
    /// signature (%G?) : gitleaks ne donne pas de format à son « git log », git suivrait celui du dépôt et lancerait
    /// le programme de vérification.
    #[cfg(unix)]
    #[test]
    fn format_du_depot_ne_lance_rien() {
        let Some(git) = outil::trouver("git") else {
            return crate::essais::saute("git absent");
        };
        let jetable = crate::protection::isoler::dossier_jetable().unwrap();
        let depot = depot_signe(&git, &jetable);
        verification_piegee(&git, &jetable, &depot);
        preparer(&git, &depot, &["config", "pretty.x", "format:commit %H%n%G?"]);
        preparer(&git, &depot, &["config", "format.pretty", "x"]);
        assert_eq!(lances(&git, &jetable, &depot), "", "programmes lancés");
        assert_eq!(historique(&git, &depot), Some((Vec::new(), false)));
        let _ = std::fs::remove_dir_all(&jetable);
    }

    /// Même quand un affichage demande la signature (un chemin que git ajouterait un jour), les programmes de
    /// vérification sont vides par `garder` : git refuse au lieu de lancer celui du dépôt.
    #[cfg(unix)]
    #[test]
    fn signature_demandee_rien_n_est_lance() {
        let Some(git) = outil::trouver("git") else {
            return crate::essais::saute("git absent");
        };
        let jetable = crate::protection::isoler::dossier_jetable().unwrap();
        let depot = depot_signe(&git, &jetable);
        verification_piegee(&git, &jetable, &depot);
        let r = crate::commande::lancer(
            garder(&mut Command::new(&git))
                .arg("-C")
                .arg(&depot)
                .args(["log", "--all", "--format=%G?"]),
            60,
        )
        .unwrap();
        assert_eq!(r.code, Some(0), "{}", r.erreurs);
        let traces = std::fs::read_to_string(jetable.join("traces")).unwrap_or_default();
        assert_eq!(traces, "", "programmes lancés");
        let _ = std::fs::remove_dir_all(&jetable);
    }

    /// Posée dans le processus relancé par `gitleaks_sans_reglages_du_compte` : le faux gitleaks à appeler.
    #[cfg(target_os = "linux")]
    const RELANCE_GITLEAKS: &str = "VANGUARD_ESSAI_GITLEAKS_PROPRE";

    /// Même défaut que trivy (ES-1) : gitleaks lit `GITLEAKS_CONFIG` et `GITLEAKS_CONFIG_TOML` (des règles et des
    /// exceptions pour TOUS les dépôts relus), et le `.gitleaksignore` de son dossier courant (`-i`, « . » par défaut,
    /// cmd/root.go de la 8.30). Lancé avec ces variables et depuis un dossier qui a ce fichier, le faux gitleaks ne doit
    /// recevoir aucune `GITLEAKS_*`, ni tourner dans ce dossier.
    #[cfg(target_os = "linux")]
    #[test]
    fn gitleaks_sans_reglages_du_compte() {
        use std::os::unix::fs::PermissionsExt;
        if let Some(faux) = std::env::var_os(RELANCE_GITLEAKS) {
            let faux = PathBuf::from(faux);
            let rapports = crate::protection::isoler::dossier_jetable().unwrap();
            let depot = faux.parent().unwrap().to_path_buf();
            let complement = Complement {
                gitleaks: faux,
                aide: "Available Commands:\n  git         scan git repositories for secrets\n".into(),
                rapports,
            };
            let rapport = complement.rapports.join("0.json");
            println!("gitleaks:{:?}", par_gitleaks(&complement, &depot, &rapport));
            return;
        }
        let d = crate::essais::Jetable::nouveau("gitleaks-propre");
        let trace = d.join("trace.txt");
        let faux = d.join("gitleaks");
        std::fs::write(
            &faux,
            format!(
                "#!/bin/sh\n{{ echo \"cwd=$(pwd -P)\"; echo \"args=$*\"; env | grep '^GITLEAKS_' | sed 's/^/env=/'; }} >> '{}'\n\
                 prec=''\nfor a in \"$@\"; do\n  [ \"$prec\" = --report-path ] && echo '[]' > \"$a\"\n  prec=\"$a\"\ndone\n",
                trace.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&faux, std::fs::Permissions::from_mode(0o700)).unwrap();
        let piege = d.join("projet");
        std::fs::create_dir_all(&piege).unwrap();
        std::fs::write(piege.join(".gitleaksignore"), "inventee:fichier:regle:1\n").unwrap();
        let s = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "protection::secrets_git::tests::gitleaks_sans_reglages_du_compte",
                "--nocapture",
            ])
            .current_dir(&piege)
            .env(RELANCE_GITLEAKS, &faux)
            .env("GITLEAKS_CONFIG", piege.join("regles.toml"))
            .env("GITLEAKS_CONFIG_TOML", "title = \"inventee\"")
            .output()
            .unwrap();
        let sortie = String::from_utf8_lossy(&s.stdout);
        assert!(s.status.success() && sortie.contains("gitleaks:Some([])"), "{sortie}");
        let trace = std::fs::read_to_string(&trace).unwrap();
        assert!(
            !trace.contains("env="),
            "une variable GITLEAKS_ arrive à gitleaks : {trace}"
        );
        let cwd = trace.lines().find_map(|l| l.strip_prefix("cwd=")).unwrap_or_default();
        assert!(
            !cwd.is_empty() && Path::new(cwd) != piege.canonicalize().unwrap(),
            "dossier courant hérité (son .gitleaksignore lu) : {trace}"
        );
        // Les règles de Vanguard par --config : le .gitleaks.toml du dépôt relu ne l'est plus.
        let args = trace.lines().find_map(|l| l.strip_prefix("args=")).unwrap_or_default();
        assert!(
            args.contains(&format!("/{FICHIER_REGLES} --report-path ")) && args.contains("--config /"),
            "gitleaks sans --config vers les règles de Vanguard (le .gitleaks.toml du dépôt lu) : {trace}"
        );
    }

    /// Le vrai gitleaks écrit son rapport même quand son git a échoué, puis sort avec le code 1 : ce rapport vide ne
    /// dit pas que le dépôt est sain.
    #[cfg(unix)]
    #[test]
    fn gitleaks_en_echec_n_a_rien_lu() {
        use std::os::unix::fs::PermissionsExt;
        let jetable = crate::protection::isoler::dossier_jetable().unwrap();
        let gitleaks = jetable.join("gitleaks");
        std::fs::write(
            &gitleaks,
            "#!/bin/sh\nprec=''\nfor a in \"$@\"; do\n  [ \"$prec\" = --report-path ] && echo '[]' > \"$a\"\n  \
             prec=\"$a\"\ndone\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&gitleaks, std::fs::Permissions::from_mode(0o755)).unwrap();
        let rapports = jetable.join("rapports");
        std::fs::create_dir(&rapports).unwrap();
        let complement = Complement {
            gitleaks,
            aide: "Available Commands:\n  git         scan git repositories for secrets\n".into(),
            rapports,
        };
        let rapport = complement.rapports.join("0.json");
        assert_eq!(par_gitleaks(&complement, &jetable, &rapport), None);
        drop(complement);
        let _ = std::fs::remove_dir_all(&jetable);
    }

    /// Un sous-module montré « en détail » (diff.submodule=diff) : git lance un second git dans le sous-module, qui
    /// ne reçoit pas --no-textconv ; la conversion de texte du sous-module ne doit pas être lancée.
    #[cfg(unix)]
    #[test]
    fn sous_module_piege_rien_n_est_lance() {
        let Some(git) = outil::trouver("git") else {
            return crate::essais::saute("git absent");
        };
        let jetable = crate::protection::isoler::dossier_jetable().unwrap();
        let (source, depot) = (jetable.join("source"), jetable.join("recu"));
        for d in [&source, &depot] {
            std::fs::create_dir(d).unwrap();
            preparer(&git, d, &["init", "-q"]);
        }
        std::fs::write(source.join("s.txt"), "x1\n").unwrap();
        preparer(&git, &source, &["add", "s.txt"]);
        preparer(&git, &source, &["commit", "-qm", "un"]);
        preparer(
            &git,
            &depot,
            &["submodule", "add", "-q", &source.display().to_string(), "sm"],
        );
        preparer(&git, &depot, &["commit", "-qm", "ajout"]);
        std::fs::write(depot.join("sm/s.txt"), "x2\n").unwrap();
        preparer(&git, &depot.join("sm"), &["commit", "-qam", "deux"]);
        preparer(&git, &depot, &["commit", "-qam", "suivi"]);
        let textconv = piege(&jetable, "textconv");
        std::fs::create_dir_all(depot.join(".git/modules/sm/info")).unwrap();
        std::fs::write(depot.join(".git/modules/sm/info/attributes"), "* diff=x\n").unwrap();
        preparer(
            &git,
            &depot.join("sm"),
            &["config", "diff.x.textconv", &textconv.display().to_string()],
        );
        preparer(&git, &depot, &["config", "diff.submodule", "diff"]);
        assert_eq!(lances(&git, &jetable, &depot), "", "programmes lancés");
        let _ = std::fs::remove_dir_all(&jetable);
    }

    /// Un clone partiel va chercher les objets qui lui manquent chez son distant « promisor », par un transport que
    /// le dépôt choisit : « ext:: » lance une commande. Ni git ni gitleaks ne doivent aller les chercher.
    #[cfg(unix)]
    #[test]
    fn clone_partiel_rien_n_est_cherche() {
        let Some(git) = outil::trouver("git") else {
            return crate::essais::saute("git absent");
        };
        let jetable = crate::protection::isoler::dossier_jetable().unwrap();
        let (source, depot) = (jetable.join("source"), jetable.join("recu"));
        std::fs::create_dir(&source).unwrap();
        preparer(&git, &source, &["init", "-q"]);
        std::fs::write(source.join("f.txt"), "k=1\n").unwrap();
        preparer(&git, &source, &["add", "f.txt"]);
        preparer(&git, &source, &["commit", "-qm", "un"]);
        preparer(&git, &source, &["config", "uploadpack.allowFilter", "true"]);
        preparer(
            &git,
            &jetable,
            &[
                "clone",
                "-q",
                "--no-checkout",
                "--filter=blob:none",
                &format!("file://{}", source.display()),
                "recu",
            ],
        );
        // « % » échappe l'espace dans une adresse ext:: ; la commande laisse une trace.
        let traces = jetable.join("traces").display().to_string().replace(' ', "% ");
        let adresse = format!("ext::sh -c echo% ext% >>% {traces}");
        preparer(&git, &depot, &["config", "remote.origin.url", &adresse]);
        preparer(&git, &depot, &["config", "protocol.ext.allow", "always"]);
        assert_eq!(lances(&git, &jetable, &depot), "", "programmes lancés");
        // Ni git ni gitleaks n'ont pu le lire : il n'est pas compté sain.
        std::fs::create_dir(jetable.join("second")).unwrap();
        let complement = faux_gitleaks(&jetable.join("second"));
        let rapport = complement.rapports.join("0.json");
        assert!(matches!(
            examiner(&git, Some(&complement), &depot, &rapport).0,
            Issue::Illisible
        ));
        drop(complement);
        let _ = std::fs::remove_dir_all(&jetable);
    }
}
