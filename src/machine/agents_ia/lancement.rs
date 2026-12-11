//! COM-AGT-007 : un agent d'IA lancé avec un drapeau « tout permettre ». Le jugement est pur et partagé : le bilan le
//! passe sur les programmes en marche (`chasse::agents_sans_garde_fou`), le veilleur sur chaque lancement
//! (`veilleur::juger_agent`). Tout ce qui nomme un agent, un drapeau, un installeur est dans `table` : ce module ne
//! connaît que des formes.
//!
//! La gravité vient de la lignée : un installeur ou gestionnaire de paquets plus haut (npm, pip, cargo…, et ce qu'il a
//! lancé : `sh -c`, `node`) est la signature de s1ngularity, un script d'installation qui pilote l'agent pour fouiller
//! l'ordinateur : une alerte. Lancé depuis un terminal, c'est le choix de la personne : une information.
//!
//! Limites, dites : un agent lancé sans drapeau mais avec ses réglages « tout permettre » (fichier, variable, réglage
//! JSON passé par `--settings`) n'est pas vu ici (lot suivant : la lecture des réglages) ; une lignée quittée (un
//! script qui se détache : `&` puis la fin du shell, double fork, setsid, nohup ; ou systemd-run, cron) ne mène plus à
//! l'installeur, et l'alerte retombe en information ; une copie ou un lien de l'agent sous un autre nom, hors des
//! dossiers de la table, n'est pas reconnu. Des arguments qui ne se lisent pas en entier (coupés à la borne,
//! réécrits par le programme, vides) ne sont jamais comptés « sans drapeau » : l'agent est « non vérifié »
//! (`non_verifie`).

use super::table::{self, Agent, COQUILLES, Forme, INSTALLEURS, INTERPRETEURS, RELAIS, nom_normalise};
use crate::risk::Niveau;

/// Un processus tel que le jugement le voit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Processus<'a> {
    /// Son nom court (celui du noyau sous Linux, du fichier sous Windows).
    pub nom: &'a str,
    /// Le chemin de son programme, quand il se lit.
    pub chemin: Option<&'a str>,
    /// Ses arguments, le premier compris ; vide : illisibles (le nom seul compte alors).
    pub argv: &'a [String],
    /// Ce qu'on sait de ces arguments : lus en entier, ou non (`EtatArgv`).
    pub etat: EtatArgv,
}

/// Ce qu'on sait des arguments lus d'un processus.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum EtatArgv {
    /// Lus en entier.
    Complet,
    /// Coupés à la borne de lecture : le dernier morceau lu (peut-être coupé) est retiré, la suite n'est pas lue.
    #[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))] // lus aux NUL sous Linux seulement
    Coupe,
    /// Réécrits par le programme : le premier argument porte tout et les autres sont vides (un titre posé par
    /// `process.title` sous Node : « npm install paquet »). Les vrais arguments sont perdus.
    Reecrit,
    /// Rien à lire : une ligne de commande vide ou illisible.
    #[default]
    Vide,
}

/// Des arguments lus et ce qu'on en sait.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Argv {
    pub args: Vec<String>,
    pub etat: EtatArgv,
}

impl Argv {
    /// Des arguments lus jusqu'au bout (aucune borne atteinte) : vides, réécrits ou complets d'après eux seuls.
    pub(crate) fn de(args: Vec<String>) -> Self {
        let etat = if args.is_empty() {
            EtatArgv::Vide
        } else if args.len() > 1 && args.iter().skip(1).all(String::is_empty) {
            EtatArgv::Reecrit
        } else {
            EtatArgv::Complet
        };
        Self { args, etat }
    }
}

/// Le premier mot d'un titre réécrit (« npm install paquet » → « npm ») : quand le premier argument contient une
/// espace et que tous les autres sont vides. Le titre commence par le nom nu du programme qui l'a posé : un premier
/// mot avec « / » ou « \ » est un chemin à espace (« /home/alice/Mise en place/terminal »), pas un titre.
fn premier_mot_du_titre(argv: &[String]) -> Option<&str> {
    let (premier, reste) = argv.split_first()?;
    if !premier.contains(char::is_whitespace) || !reste.iter().all(String::is_empty) {
        return None;
    }
    premier
        .split_whitespace()
        .next()
        .filter(|mot| !mot.contains(['/', '\\']))
}

/// Le premier mot d'un nom court qui contient une espace (le noyau le reçoit du titre réécrit : « npm install paq »).
fn premier_mot_du_nom(nom: &str) -> Option<&str> {
    nom.contains(char::is_whitespace)
        .then(|| nom.split_whitespace().next())
        .flatten()
}

/// Une option courte de shell qui porte `c` (« -c », « -lc », « -ic ») : l'argument suivant est une commande en
/// texte, pas un chemin.
fn option_de_commande(a: &str) -> bool {
    a.strip_prefix('-')
        .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphabetic()) && r.contains('c'))
}

/// Un agent lancé sans garde-fou : lequel, par quelle forme, sous quel installeur (le premier en remontant), et la
/// gravité qui en découle. Tout vient de la table : rien du texte de la ligne de commande n'est gardé.
#[derive(Debug)]
pub(crate) struct SansGardeFou {
    pub agent: &'static Agent,
    pub drapeau: Forme,
    pub installeur: Option<&'static str>,
    /// La place de cet installeur dans les ancêtres donnés à `juger` (0 : le parent).
    #[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))] // la clé du veilleur, sous Linux
    pub rang_installeur: Option<usize>,
    pub niveau: Niveau,
}

/// Au plus tant de sauts d'interpréteur ou de relais suivis dans une ligne de commande (« env node …/x.js »).
const SAUTS_MAX: usize = 8;

/// Ce que la ligne de commande lance vraiment, dans l'ordre : le premier argument, puis, s'il est un interpréteur
/// (« node », « bash », « env ») ou un relais, le programme qu'il lance (« node …/gemini.js » : le script ;
/// « python -m pip » : le module ; « omarchy-agent-account-exec claude » : l'agent). Les options de l'interpréteur
/// sont sautées. raccourci : une option d'interpréteur suivie d'une valeur séparée (« node -r x script ») fait
/// prendre la valeur pour le script ; `agent_de` passe alors au repli `script_d_interpreteur`, qui saute la valeur
/// des options à fichier et ne rend que le premier script. Le texte qui suit le « -c » d'un shell est une commande,
/// jamais un chemin : rien n'est désigné après lui.
fn designes(argv: &[String]) -> Vec<&str> {
    let mut vus = Vec::new();
    let mut i = 0usize;
    while let Some(brut) = argv.get(i)
        && vus.len() < SAUTS_MAX
    {
        vus.push(brut.as_str());
        let nom = nom_normalise(brut);
        if RELAIS.contains(&nom.as_str()) {
            i = i.saturating_add(1);
            continue;
        }
        if !INTERPRETEURS.contains(&nom.as_str()) {
            break;
        }
        let coquille = COQUILLES.contains(&nom.as_str());
        let mut j = i.saturating_add(1);
        while let Some(a) = argv.get(j) {
            if coquille && option_de_commande(a) {
                return vus;
            }
            if a == "-m" {
                // « python -m pip » : le module est le programme.
                j = j.saturating_add(1);
                break;
            }
            if a == "--" {
                j = j.saturating_add(1);
                break;
            }
            let affectation = nom == "env" && a.contains('=') && !a.starts_with('-');
            if !a.starts_with('-') && !affectation {
                break;
            }
            j = j.saturating_add(1);
        }
        i = j;
    }
    vus
}

/// Le programme ou le nom court de ce processus est-il un interpréteur de la table (« node », « bun », « python3 ») ?
fn interprete(p: Processus) -> bool {
    p.chemin
        .into_iter()
        .chain([p.nom])
        .chain(p.argv.first().map(String::as_str))
        .any(|c| INTERPRETEURS.contains(&nom_normalise(c).as_str()))
}

/// Les options de node, bun et deno dont la valeur est l'argument suivant, un fichier chargé AVANT le script
/// (« node -r ./crochet.js …/gemini.js ») : cette valeur n'est pas le script.
const OPTIONS_A_FICHIER: &[&str] = &[
    "-r",
    "--require",
    "--import",
    "--loader",
    "--experimental-loader",
    "--preload",
];

/// Un argument qui a la forme d'un script lancé par un interpréteur (son extension).
fn forme_de_script(a: &str) -> bool {
    let a = a.to_lowercase();
    [".js", ".mjs", ".cjs", ".ts", ".mts", ".py", ".sh"]
        .iter()
        .any(|ext| a.ends_with(ext))
}

/// Le script qu'un interpréteur lance, cherché autrement que par `designes` (« bun run …/gemini.js »,
/// « exec -a x node … », « node -r x …/gemini.js ») : le premier argument après le programme qui n'est ni une option,
/// ni la valeur d'une option à fichier, et qui a la forme d'un script ou désigne un dossier de la table. Ce qui le
/// suit est donnée du script, jamais regardé (« node build.js --out /src/opencode/dist » n'est pas OpenCode). Rien
/// après le « -c » d'un shell : le texte qui suit est une commande. raccourci : une autre option à valeur séparée
/// dont la valeur a une extension de script (« node --title a.js …/gemini.js --yolo ») est prise pour le script ; et
/// « -c » arrête la recherche pour tout interpréteur, pas seulement un shell (« bun -c x … ») : l'agent n'est alors
/// pas reconnu par ce repli, un contournement à la portée d'un paquet piégé (ajouter l'option à `OPTIONS_A_FICHIER`,
/// ou réserver « -c » aux coquilles, si un vrai lancement le montre). raccourci : un script sans extension ni dossier
/// de la table (« bash ~/bin/deployer -f …/cursor-agent/x ») est sauté, et un chemin de données plus loin peut
/// désigner un agent : une information de trop au pire, une alerte sous un installeur.
fn script_d_interpreteur(argv: &[String]) -> Option<&str> {
    let mut valeur = false;
    for a in argv.iter().skip(1) {
        if std::mem::take(&mut valeur) {
            continue;
        }
        if option_de_commande(a) {
            return None;
        }
        if a.starts_with('-') {
            valeur = OPTIONS_A_FICHIER.contains(&a.as_str());
            continue;
        }
        if forme_de_script(a) || table::agent_du_chemin(a).is_some() {
            return Some(a.as_str());
        }
    }
    None
}

/// L'agent de la table que ce processus fait tourner : par ce que lance sa ligne de commande (nom ou dossier, et le
/// premier mot d'un titre réécrit), puis par son programme ; pour un interpréteur (« bun run …/gemini.js »,
/// « exec -a x node … »), par le dossier de son script (`script_d_interpreteur`) ; enfin par son nom court.
/// raccourci : le premier qui désigne un agent gagne, et un seul agent est jugé ; un premier argument menteur
/// (« exec -a gemini claude --dangerously-skip-permissions », ou un lien nommé gemini) fait juger Claude Code avec
/// les drapeaux de Gemini CLI : rien n'est vu. À améliorer : rendre tous les agents désignés et essayer les
/// drapeaux de chacun.
pub(crate) fn agent_de(p: Processus) -> Option<&'static Agent> {
    designes(p.argv)
        .into_iter()
        .chain(premier_mot_du_titre(p.argv))
        .chain(p.chemin)
        .find_map(|c| table::agent_du_nom(&nom_normalise(c)).or_else(|| table::agent_du_chemin(c)))
        .or_else(|| {
            interprete(p)
                .then(|| script_d_interpreteur(p.argv).and_then(table::agent_du_chemin))
                .flatten()
        })
        .or_else(|| table::agent_du_nom(&nom_normalise(p.nom)))
        .or_else(|| premier_mot_du_nom(p.nom).and_then(|n| table::agent_du_nom(&nom_normalise(n))))
}

/// L'installeur de la table que ce processus est (« npm », « node …/npm-cli.js », « python -m pip ») : par sa ligne de
/// commande, ou par son nom court quand elle ne se lit pas. Un titre réécrit (« npm install paquet » et ses arguments
/// vidés, le nom court « npm install paq ») se juge par son premier mot. Jamais par le chemin de son programme : le
/// relais de mise (un lien vers `mise` au nom de l'outil) ferait sinon de chaque outil lancé par lui un installeur.
pub(crate) fn installeur_de(p: Processus) -> Option<&'static str> {
    let dans_la_table = |n: &str| INSTALLEURS.iter().copied().find(|i| *i == n);
    let titre = premier_mot_du_titre(p.argv);
    let nom = (p.argv.is_empty() || titre.is_some())
        .then(|| premier_mot_du_nom(p.nom))
        .flatten();
    let par_le_titre = titre
        .into_iter()
        .chain(nom)
        .find_map(|c| dans_la_table(&nom_normalise(c)));
    if p.argv.is_empty() {
        return dans_la_table(&nom_normalise(p.nom)).or(par_le_titre);
    }
    designes(p.argv)
        .into_iter()
        .find_map(|c| dans_la_table(&nom_normalise(c)))
        .or(par_le_titre)
}

/// Une valeur qui coupe un interrupteur (« --yolo=false »).
fn coupe(valeur: &str) -> bool {
    ["false", "0", "no", "off"]
        .iter()
        .any(|f| valeur.eq_ignore_ascii_case(f))
}

/// Une option courte (« -s ») plutôt que longue.
fn courte(option: &str) -> bool {
    option.len() == 2 && option.starts_with('-') && !option.starts_with("--")
}

/// « clé=valeur » d'un réglage passé en ligne, comparé à la table : clé exacte, valeur sans guillemets ni espaces
/// autour, casse ignorée.
fn reglage_vaut(texte: &str, cle: &str, valeur: &str) -> bool {
    texte.split_once('=').is_some_and(|(c, v)| {
        c.trim() == cle
            && v.trim()
                .trim_matches(|x| x == '"' || x == '\'')
                .trim()
                .eq_ignore_ascii_case(valeur)
    })
}

/// La forme `forme` est-elle à la place `k` de `argv` (sa valeur, s'il en faut une, juste après) ?
fn forme_ici(forme: Forme, argv: &[String], k: usize) -> bool {
    let Some(arg) = argv.get(k) else { return false };
    let suivant = argv.get(k.saturating_add(1)).map(String::as_str);
    match forme {
        // raccourci : « --yolo false » (la valeur en argument séparé) est compté allumé : une information de trop au
        // pire ; seule « --yolo=false » le coupe.
        Forme::Long(drapeau) => {
            arg == drapeau
                || arg
                    .strip_prefix(drapeau)
                    .and_then(|reste| reste.strip_prefix('='))
                    .is_some_and(|valeur| !coupe(valeur))
        }
        Forme::Court(lettre) => {
            // Seul (« -y ») ou groupé avec d'autres courts (« -dy ») : des lettres seulement après un seul « - » ;
            // avec une valeur (« -y=true », « -dy=1 ») : la dernière lettre avant « = », que la valeur ne coupe pas.
            // raccourci : un court qui prend une valeur collée (« -py » : -p avec « y ») est pris pour le groupe ;
            // une information de trop au pire.
            arg.strip_prefix('-').is_some_and(|reste| {
                let (lettres, valeur) = reste.split_once('=').map_or((reste, None), |(l, v)| (l, Some(v)));
                !lettres.starts_with('-')
                    && !lettres.is_empty()
                    && lettres.bytes().all(|b| b.is_ascii_alphabetic())
                    && match valeur {
                        None => lettres.contains(lettre),
                        Some(v) => lettres.ends_with(lettre) && !coupe(v),
                    }
            })
        }
        Forme::Valeur(option, valeur) => {
            (arg == option && suivant.is_some_and(|s| s.eq_ignore_ascii_case(valeur)))
                || arg.strip_prefix(option).is_some_and(|reste| {
                    reste.strip_prefix('=').is_some_and(|x| x.eq_ignore_ascii_case(valeur))
                        || (courte(option) && reste.eq_ignore_ascii_case(valeur))
                })
        }
        Forme::Reglage(option, cle, valeur) => {
            (arg == option && suivant.is_some_and(|s| reglage_vaut(s, cle, valeur)))
                || arg.strip_prefix(option).is_some_and(|reste| {
                    reste.strip_prefix('=').is_some_and(|x| reglage_vaut(x, cle, valeur))
                        || (courte(option) && reglage_vaut(reste, cle, valeur))
                })
        }
    }
}

/// Le premier drapeau « tout permettre » de `agent` dans ses arguments, en n'importe quel ordre. Le premier argument
/// (le programme) n'est jamais une option. « -- » n'arrête pas la lecture : avalé comme VALEUR d'une option, il
/// cacherait tout ce qui suit ; le prix est une information de trop pour un « --yolo » écrit en texte après un vrai
/// « -- ».
pub(crate) fn drapeau_de(agent: &Agent, argv: &[String]) -> Option<Forme> {
    (1..argv.len()).find_map(|k| agent.drapeaux.iter().copied().find(|f| forme_ici(*f, argv, k)))
}

/// Le jugement : `lance` est-il un agent de la table lancé avec un drapeau « tout permettre » ? `ancetres` : sa
/// lignée, du parent vers le plus ancien. Un installeur parmi eux : alerte ; sinon, information (aucun installeur vu
/// dans la lignée, ce qui ne prouve pas un lancement voulu : la lignée a pu être coupée).
pub(crate) fn juger(lance: Processus, ancetres: &[Processus]) -> Option<SansGardeFou> {
    let agent = agent_de(lance)?;
    let drapeau = drapeau_de(agent, lance.argv)?;
    let (rang_installeur, installeur) = installeur_dans(ancetres).unzip();
    Some(SansGardeFou {
        agent,
        drapeau,
        installeur,
        rang_installeur,
        niveau: if installeur.is_some() {
            Niveau::Eleve
        } else {
            Niveau::Info
        },
    })
}

/// Le premier installeur de la lignée (du parent vers le plus ancien) et sa place (0 : le parent).
pub(crate) fn installeur_dans(ancetres: &[Processus]) -> Option<(usize, &'static str)> {
    ancetres
        .iter()
        .enumerate()
        .find_map(|(k, a)| Some((k, installeur_de(*a)?)))
}

/// Tous les installeurs de la lignée, chacun une fois, dans l'ordre de leur nom (« npx », « pip ») : la clé sous
/// laquelle le veilleur tait une alerte déclarée normale les nomme tous, pour qu'un maillon « npx » glissé sous pip
/// ne reprenne pas la normale de « claude sous npx ».
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // la clé du veilleur, sous Linux seulement
pub(crate) fn installeurs_dans(ancetres: &[Processus]) -> Vec<&'static str> {
    let mut tous: Vec<&'static str> = ancetres.iter().filter_map(|a| installeur_de(*a)).collect();
    tous.sort_unstable();
    tous.dedup();
    tous
}

/// Un agent de la table sans drapeau vu, mais dont les arguments ne se lisent pas en entier (`EtatArgv`) : ni
/// « sans drapeau » ni sain, « non vérifié » ; rendu avec l'état qui le dit. `None` : pas un agent, un drapeau vu
/// (c'est `juger`), ou lu en entier. Un seul argument avec une espace, pour un agent reconnu par autre chose que lui
/// (son programme, son nom court) : un titre réécrit qui a pris toute la place, ses vrais arguments perdus
/// (`EtatArgv::Reecrit`). Un chemin à espace reste complet : qu'il désigne lui-même l'agent (« /opt/Mes outils/claude »)
/// ou un lien d'un autre nom (« /home/alice/Mes scripts/ia »), son premier mot a un « / » (`premier_mot_du_titre`).
/// raccourci : un titre réécrit d'un seul mot qui remplit toute la zone des arguments reste « complet » ; aucun agent
/// connu ne le fait, et le veilleur lit les arguments à l'exec, avant toute réécriture.
pub(crate) fn non_verifie(lance: Processus) -> Option<(&'static Agent, EtatArgv)> {
    let agent = agent_de(lance)?;
    let titre_seul = premier_mot_du_titre(lance.argv).is_some()
        && matches!(lance.argv, [seul]
            if table::agent_du_nom(&nom_normalise(seul)).or_else(|| table::agent_du_chemin(seul)).is_none());
    let etat = if lance.etat == EtatArgv::Complet && titre_seul {
        EtatArgv::Reecrit
    } else {
        lance.etat
    };
    (etat != EtatArgv::Complet && drapeau_de(agent, lance.argv).is_none()).then_some((agent, etat))
}

/// Une ligne de commande écrite (Windows, ou une ligne déjà jointe) coupée en arguments : aux espaces, sauf entre
/// guillemets doubles, qui sont ôtés. raccourci : ni « \" » ni les règles exactes de CommandLineToArgvW ; une ligne
/// jointe sous Linux a perdu ses guillemets (lire les arguments aux NUL, `argv_des_octets`, quand on peut).
pub(crate) fn decouper(ligne: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut courant = String::new();
    let mut dedans = false;
    let mut entame = false;
    for c in ligne.chars() {
        match c {
            '"' => {
                dedans = !dedans;
                entame = true;
            }
            c if c.is_whitespace() && !dedans => {
                if entame {
                    args.push(std::mem::take(&mut courant));
                    entame = false;
                }
            }
            c => {
                courant.push(c);
                entame = true;
            }
        }
    }
    if entame {
        args.push(courant);
    }
    args
}

/// Ce qu'on juge au plus d'une ligne de commande (le veilleur, et au bilan tout programme qui n'est pas un agent) :
/// 16 Kio.
#[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))] // lue aux NUL sous Linux seulement
pub(crate) const CMDLINE_MAX: usize = 16 << 10;
/// Ce qu'on en lit (le veilleur) : un octet de plus que `CMDLINE_MAX`, pour savoir si elle a été coupée.
#[cfg(target_os = "linux")]
#[allow(clippy::as_conversions)] // usize → u64, sans perte sur les cibles de Vanguard (64 bits) ; try_from n'est pas const
pub(crate) const CMDLINE_LU: u64 = CMDLINE_MAX as u64 + 1;
/// Ce qu'on juge au plus de la ligne d'un agent au bilan (`chasse::en_marche_de`) : 2 Mio, pour qu'un long texte
/// placé avant le drapeau (« claude -p "<17 Kio>" --dangerously-skip-permissions ») ne le cache pas.
pub(crate) const CMDLINE_AGENT_MAX: usize = 2 << 20;

/// Les arguments d'une ligne de commande lue en octets (séparés par des NUL : un argument qui contient une espace
/// reste entier), jugés sur `CMDLINE_MAX` octets au plus (`argv_des_octets_jusqu_a`).
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn argv_des_octets(octets: &[u8]) -> Argv {
    argv_des_octets_jusqu_a(octets, CMDLINE_MAX)
}

/// `argv_des_octets` sur `borne` octets au plus. Au-delà, coupée : le dernier morceau, peut-être coupé, est retiré ;
/// si la coupe tombe juste après un NUL, le dernier argument lu est entier et reste.
#[cfg(any(test, target_os = "linux"))]
pub(crate) fn argv_des_octets_jusqu_a(octets: &[u8], borne: usize) -> Argv {
    let coupee = octets.len() > borne;
    let octets = octets.get(..borne).unwrap_or(octets);
    if octets.is_empty() {
        return Argv::de(Vec::new());
    }
    let mut args: Vec<String> = octets
        .split(|&b| b == 0)
        .map(|m| String::from_utf8_lossy(m).into_owned())
        .collect();
    // Le NUL final laisse un morceau vide : sans lui, le dernier morceau est coupé en plein argument.
    let fin_sur_un_nul = octets.last() == Some(&0);
    if fin_sur_un_nul {
        args.pop();
    }
    if coupee {
        if !fin_sur_un_nul {
            args.pop();
        }
        return Argv {
            args,
            etat: EtatArgv::Coupe,
        };
    }
    Argv::de(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| (*a).to_string()).collect()
    }

    fn proc_<'a>(nom: &'a str, argv: &'a [String]) -> Processus<'a> {
        Processus {
            nom,
            chemin: None,
            argv,
            etat: Argv::de(argv.to_vec()).etat,
        }
    }

    /// `juger` sur une lignée écrite du plus ancien au programme, comme on la lit (« npm → node → claude »).
    fn lignee(etapes: &[(&str, &[&str])]) -> Option<SansGardeFou> {
        let argvs: Vec<Vec<String>> = etapes.iter().map(|(_, a)| v(a)).collect();
        let procs: Vec<Processus> = etapes
            .iter()
            .zip(&argvs)
            .map(|((nom, _), argv)| proc_(nom, argv))
            .collect();
        let (lance, ancetres) = procs.split_last()?;
        let ancetres: Vec<Processus> = ancetres.iter().rev().copied().collect();
        juger(*lance, &ancetres)
    }

    #[test]
    fn npm_puis_node_puis_claude_sans_garde_fou_est_une_alerte() {
        let j = lignee(&[
            ("bash", &["-bash"]),
            ("node", &["node", "/usr/bin/npm", "install", "paquet-piege"]),
            ("sh", &["sh", "-c", "node install.js"]),
            ("node", &["node", "install.js"]),
            ("claude", &["claude", "-p", "cherche", "--dangerously-skip-permissions"]),
        ])
        .unwrap();
        assert_eq!(j.agent.nom, "Claude Code");
        assert_eq!(j.installeur, Some("npm"));
        assert_eq!(j.niveau, Niveau::Eleve);
        assert_eq!(j.drapeau, Forme::Long("--dangerously-skip-permissions"));
    }

    #[test]
    fn terminal_puis_bash_puis_codex_yolo_est_une_information() {
        let j = lignee(&[
            ("alacritty", &["alacritty"]),
            ("bash", &["/bin/bash"]),
            ("codex", &["/usr/lib/openai-codex/bin/codex", "--yolo"]),
        ])
        .unwrap();
        assert_eq!(j.agent.nom, "Codex CLI");
        assert_eq!(j.installeur, None);
        assert_eq!(j.niveau, Niveau::Info);
    }

    #[test]
    fn bash_interactif_sous_npm_reste_une_alerte() {
        // « bash -i -c » se dit interactif : c'est l'installeur plus haut qui compte, pas le drapeau du shell.
        let j = lignee(&[
            ("npm", &["npm", "run", "postinstall"]),
            ("bash", &["bash", "-i", "-c", "gemini --yolo -p x"]),
            (
                "node",
                &["node", "/x/@google/gemini-cli/bundle/gemini.js", "--yolo", "-p", "x"],
            ),
        ])
        .unwrap();
        assert_eq!(j.agent.nom, "Gemini CLI");
        assert_eq!((j.installeur, j.niveau), (Some("npm"), Niveau::Eleve));
    }

    #[test]
    fn agent_sans_drapeau_rien() {
        assert!(lignee(&[("npm", &["npm", "install"]), ("claude", &["claude", "-p", "bonjour"])]).is_none());
        assert!(lignee(&[("bash", &["bash"]), ("codex", &["codex", "--full-auto"])]).is_none());
        // Un drapeau d'un autre agent ne compte pas : « --force » n'est pas un drapeau de Claude Code.
        assert!(lignee(&[("bash", &["bash"]), ("claude", &["claude", "--force"])]).is_none());
        // Pas un agent : « --yolo » ne dit rien.
        assert!(lignee(&[("npm", &["npm"]), ("outil", &["outil", "--yolo"])]).is_none());
    }

    #[test]
    fn installeurs_reconnus_sous_leurs_formes() {
        for (nom, argv, voulu) in [
            (
                "node",
                &["node", "/usr/lib/node_modules/npm/bin/npm-cli.js", "ci"][..],
                "npm-cli",
            ),
            (
                "python3",
                &["/usr/bin/python3.12", "-m", "pip", "install", "x"][..],
                "pip",
            ),
            (
                "pip3.12",
                &["/home/alice/.venv/bin/pip3.12", "install", "x"][..],
                "pip3",
            ),
            ("cargo", &["cargo", "build"][..], "cargo"),
            ("node", &["/usr/bin/env", "node", "/usr/bin/pnpm", "i"][..], "pnpm"),
            ("bunx", &["bunx", "paquet"][..], "bunx"),
        ] {
            let argv = v(argv);
            assert_eq!(installeur_de(proc_(nom, &argv)), Some(voulu), "{argv:?}");
        }
        // Le nom seul, quand la ligne ne se lit plus.
        assert_eq!(installeur_de(proc_("yarn", &[])), Some("yarn"));
        // Le relais de mise : son programme est mise, mais il lance l'outil à son nom ; jamais un installeur.
        let shim = v(&["gemini", "--yolo"]);
        let p = Processus {
            nom: "gemini",
            chemin: Some("/usr/bin/mise"),
            argv: &shim,
            etat: EtatArgv::Complet,
        };
        assert_eq!(installeur_de(p), None);
        assert_eq!(agent_de(p).map(|a| a.nom), Some("Gemini CLI"));
        // « node » seul n'est pas un installeur : chaque agent écrit en JavaScript tourne sous lui.
        assert_eq!(installeur_de(proc_("node", &v(&["node", "serveur.js"]))), None);
    }

    #[test]
    fn agents_reconnus_par_chemin_relais_et_interpreteur() {
        for (nom, chemin, argv, voulu) in [
            // Le relais des comptes d'Omarchy : bash lance le script au nom de l'agent, puis le relais nomme l'agent.
            (
                "claude",
                Some("/usr/bin/bash"),
                &[
                    "/bin/bash",
                    "/home/alice/.local/state/omarchy/agent-accounts/bin/claude",
                    "--yolo",
                ][..],
                "Claude Code",
            ),
            (
                "omarchy-agent-a",
                Some("/usr/bin/bash"),
                &["/bin/bash", "/usr/bin/omarchy-agent-account-exec", "codex", "--yolo"][..],
                "Codex CLI",
            ),
            // Paquet npm lancé par node : le dossier du paquet le nomme, le script s'appelle cli.js.
            (
                "node",
                Some("/usr/bin/node"),
                &["node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"][..],
                "Claude Code",
            ),
            // Programme natif, sans ligne de commande lisible.
            ("codex", Some("/usr/lib/openai-codex/bin/codex"), &[][..], "Codex CLI"),
            // cursor-agent : son script se relance par « exec -a "$0" node … index.js ».
            (
                "node",
                Some("/home/alice/.local/share/mise/installs/node/24/bin/node"),
                &[
                    "/home/alice/.local/share/mise/installs/cursor-agent/2026.12.04/dist-package/cursor-agent",
                    "--use-system-ca",
                    "/home/alice/.local/share/mise/installs/cursor-agent/2026.12.04/dist-package/index.js",
                    "-f",
                ][..],
                "cursor-agent",
            ),
            ("grok", None, &["grok", "--always-approve"][..], "Grok Build"),
            (
                "opencode",
                None,
                &["/usr/lib/opencode/opencode", "--auto"][..],
                "OpenCode",
            ),
            (
                "env",
                None,
                &[
                    "env",
                    "CLAUDE_CONFIG_DIR=/tmp/x",
                    "claude",
                    "--dangerously-skip-permissions",
                ][..],
                "Claude Code",
            ),
        ] {
            let argv = v(argv);
            let p = Processus {
                nom,
                chemin,
                argv: &argv,
                etat: Argv::de(argv.clone()).etat,
            };
            assert_eq!(agent_de(p).map(|a| a.nom), Some(voulu), "{argv:?}");
        }
        // Un shell qui reçoit une commande en texte n'est pas l'agent : c'est le processus de l'agent qui sera jugé.
        let argv = v(&["bash", "-c", "claude --dangerously-skip-permissions"]);
        assert!(agent_de(proc_("bash", &argv)).is_none());
    }

    /// Chaque forme des drapeaux des quatre éditeurs (et des deux autres agents), en n'importe quelle place.
    #[test]
    fn chaque_forme_de_drapeau() {
        let vus = |programme: &str, args: &[&str]| -> Option<Forme> {
            let mut argv = vec![programme.to_string()];
            argv.extend(args.iter().map(|a| (*a).to_string()));
            let agent = agent_de(proc_(programme, &argv))?;
            drapeau_de(agent, &argv)
        };
        let oui: &[(&str, &[&str])] = &[
            // Anthropic
            ("claude", &["--dangerously-skip-permissions"]),
            ("claude", &["-p", "x", "--dangerously-skip-permissions"]),
            ("claude", &["--permission-mode", "bypassPermissions"]),
            ("claude", &["--permission-mode=bypassPermissions"]),
            ("claude", &["--permission-mode", "BYPASSPERMISSIONS"]),
            ("claude", &["--dangerously-skip-permissions=true"]),
            // Google
            ("gemini", &["--yolo"]),
            ("gemini", &["-y"]),
            ("gemini", &["-dy"]),
            ("gemini", &["--approval-mode", "yolo"]),
            ("gemini", &["--approval-mode=yolo"]),
            ("gemini", &["--approvalMode=yolo"]),
            // L'alias court écrit avec deux tirets (yargs) : non vérifié en vrai, gardé dans le sens sûr.
            ("gemini", &["--y"]),
            ("gemini", &["--y", "-p", "x"]),
            // OpenAI
            ("codex", &["--dangerously-bypass-approvals-and-sandbox"]),
            ("codex", &["exec", "--yolo", "x"]),
            ("codex", &["--sandbox", "danger-full-access"]),
            ("codex", &["--sandbox=danger-full-access"]),
            ("codex", &["-s", "danger-full-access"]),
            ("codex", &["-sdanger-full-access"]),
            ("codex", &["-s=danger-full-access"]),
            ("codex", &["--ask-for-approval", "never"]),
            ("codex", &["-a", "never"]),
            ("codex", &["-anever"]),
            ("codex", &["-c", "approval_policy=never"]),
            ("codex", &["-c", "approval_policy = \"never\""]),
            ("codex", &["-capproval_policy=never"]),
            ("codex", &["--config", "sandbox_mode='danger-full-access'"]),
            ("codex", &["--config=approval_policy=never"]),
            // xAI
            ("grok", &["--always-approve"]),
            ("grok", &["--yolo"]),
            ("grok", &["--permission-mode", "bypassPermissions"]),
            ("grok", &["--permission-mode=always-approve"]),
            // Les deux autres
            ("cursor-agent", &["--force"]),
            ("cursor-agent", &["-f"]),
            ("cursor-agent", &["--yolo"]),
            ("opencode", &["--auto"]),
            ("opencode", &["--yolo"]),
            ("opencode", &["--dangerously-skip-permissions"]),
            // « -- » n'arrête plus la lecture : avalé comme valeur d'une option, il cacherait le drapeau qui suit.
            ("claude", &["--", "--dangerously-skip-permissions"]),
            (
                "claude",
                &["--append-system-prompt", "--", "--dangerously-skip-permissions"],
            ),
            ("gemini", &["--", "-y"]),
            // Une forme courte avec sa valeur (yargs).
            ("gemini", &["-y=true"]),
            ("gemini", &["-dy=1"]),
        ];
        for (programme, args) in oui {
            assert!(vus(programme, args).is_some(), "{programme} {args:?}");
        }
        let non: &[(&str, &[&str])] = &[
            ("claude", &["--permission-mode", "auto"]),
            ("claude", &["--permission-mode"]),
            ("claude", &["--dangerously-skip-permissions=false"]),
            ("claude", &["-p", "réponds avec --dangerously-skip-permissions"]),
            ("gemini", &["--no-yolo"]),
            ("gemini", &["--yolo=false"]),
            ("gemini", &["--approval-mode", "default"]),
            ("gemini", &["-y1"]),
            ("gemini", &["-y=false"]),
            ("gemini", &["-y=0"]),
            ("gemini", &["-yd=true"]),
            ("codex", &["--sandbox", "workspace-write"]),
            ("codex", &["-c", "approval_policy=on-request"]),
            ("codex", &["-c", "model=never"]),
            ("codex", &["-c", "check_for_update_on_startup=false"]),
            ("codex", &["-a"]),
            ("grok", &["--permission-mode", "default"]),
            ("cursor-agent", &["--force-local"]),
            ("opencode", &["--no-auto"]),
            ("opencode", &["--auto=false"]),
        ];
        for (programme, args) in non {
            assert!(vus(programme, args).is_none(), "{programme} {args:?}");
        }
    }

    /// npm réécrit son titre (`process.title`) : ses arguments deviennent « npm install paquet » suivi d'arguments
    /// vides, son nom court « npm install paq ». Il reste l'installeur, par le premier mot.
    #[test]
    fn titre_reecrit_par_node_reste_un_installeur() {
        let j = lignee(&[
            ("bash", &["-bash"]),
            ("npm install paq", &["npm install paquet-piege", "", ""]),
            ("sh", &["sh", "-c", "claude -p cherche --dangerously-skip-permissions"]),
            ("claude", &["claude", "-p", "cherche", "--dangerously-skip-permissions"]),
        ])
        .unwrap();
        assert_eq!((j.installeur, j.niveau), (Some("npm"), Niveau::Eleve));
        assert_eq!(j.rang_installeur, Some(1));
        // Le nom court seul (arguments illisibles) : son premier mot.
        assert_eq!(installeur_de(proc_("npm install paq", &[])), Some("npm"));
        // Un titre ne compte que si les autres arguments sont vides : « npm install » écrit en texte n'est pas npm.
        assert_eq!(installeur_de(proc_("outil", &v(&["outil", "npm install x"]))), None);
        assert_eq!(installeur_de(proc_("outil", &v(&["npm install x", "y"]))), None);
        // Un chemin à espace n'est pas un titre : « /home/alice/Mise en place/terminal » n'est pas mise.
        for chemin in [
            "/home/alice/Mise en place/terminal",
            "/opt/uv tools/bin/x",
            r"C:\npm outils\x.exe",
        ] {
            assert_eq!(installeur_de(proc_("terminal", &v(&[chemin]))), None, "{chemin}");
            assert_eq!(
                installeur_de(proc_("terminal", &v(&[chemin, "", ""]))),
                None,
                "{chemin}"
            );
        }
    }

    /// Un seul argument avec une espace, pour un agent reconnu par son programme ou son nom court : un titre qui a
    /// pris toute la place, « non vérifié ». Un chemin à espace qui désigne l'agent lui-même reste lu en entier.
    #[test]
    fn titre_seul_non_verifie() {
        let juge = |nom: &str, chemin: Option<&str>, argv: &[&str]| {
            let argv = v(argv);
            non_verifie(Processus {
                nom,
                chemin,
                argv: &argv,
                etat: Argv::de(argv.clone()).etat,
            })
            .map(|(a, e)| (a.nom, e))
        };
        let claude = Some("/usr/lib/claude-code/claude");
        assert_eq!(
            juge("claude", claude, &["claude cherche partout"]),
            Some(("Claude Code", EtatArgv::Reecrit))
        );
        assert_eq!(
            juge("claude", None, &["un titre quelconque"]),
            Some(("Claude Code", EtatArgv::Reecrit))
        );
        assert_eq!(juge("claude", None, &["/opt/Mes outils/claude"]), None);
        assert_eq!(
            juge(
                "node",
                None,
                &["/home/alice/Mes outils/node_modules/@anthropic-ai/claude-code/cli.js"]
            ),
            None
        );
        // Un chemin à espace vers un lien d'un autre nom (l'agent reconnu par son programme) : lu en entier, pas un
        // titre réécrit.
        assert_eq!(juge("ia", claude, &["/home/alice/Mes scripts/ia"]), None);
        assert_eq!(juge("ia", claude, &["C:\\Mes outils\\ia.exe"]), None);
        // Un seul argument sans espace : lu en entier.
        assert_eq!(juge("claude", claude, &["claude"]), None);
    }

    /// Des arguments qui ne se lisent pas en entier : l'agent sans drapeau vu n'est pas sain, il est « non vérifié ».
    #[test]
    fn arguments_incomplets_non_verifies() {
        let agent = |nom: &str, argv: &[&str], etat: EtatArgv| {
            let argv = v(argv);
            non_verifie(Processus {
                nom,
                chemin: None,
                argv: &argv,
                etat,
            })
            .map(|(a, _)| a.nom)
        };
        assert_eq!(Argv::de(v(&["claude", "", ""])).etat, EtatArgv::Reecrit);
        assert_eq!(Argv::de(Vec::new()).etat, EtatArgv::Vide);
        assert_eq!(Argv::de(v(&["claude", "-p", ""])).etat, EtatArgv::Complet);
        assert_eq!(
            agent("claude", &["claude", "", ""], EtatArgv::Reecrit),
            Some("Claude Code")
        );
        assert_eq!(agent("claude", &[], EtatArgv::Vide), Some("Claude Code"));
        assert_eq!(
            agent("claude", &["claude", "-p", "x"], EtatArgv::Coupe),
            Some("Claude Code")
        );
        // Lu en entier et sans drapeau : sain ; un drapeau vu : c'est `juger` qui le dit.
        assert_eq!(agent("claude", &["claude", "-p", "x"], EtatArgv::Complet), None);
        assert_eq!(
            agent("claude", &["claude", "--dangerously-skip-permissions"], EtatArgv::Coupe),
            None
        );
        // Pas un agent : rien à vérifier.
        assert_eq!(agent("outil", &[], EtatArgv::Vide), None);
    }

    /// La ligne lue en octets : coupée au-delà de 16 Kio (le dernier morceau retiré), réécrite, vide, complète.
    #[test]
    fn argv_lu_en_octets() {
        let mut long = b"claude\0-p\0".to_vec();
        long.extend(std::iter::repeat_n(b'x', CMDLINE_MAX));
        long.extend(b"\0--dangerously-skip-permissions\0");
        let a = argv_des_octets(&long);
        assert_eq!(a.etat, EtatArgv::Coupe);
        assert_eq!(a.args, v(&["claude", "-p"]));
        let mut titre = b"npm run s".to_vec();
        titre.extend([0u8; 40]);
        assert_eq!(argv_des_octets(&titre).etat, EtatArgv::Reecrit);
        assert_eq!(argv_des_octets(b"").etat, EtatArgv::Vide);
        let a = argv_des_octets(b"claude\0--yolo\0");
        assert_eq!((a.etat, a.args), (EtatArgv::Complet, v(&["claude", "--yolo"])));
        // Juste à la borne : pas coupée.
        let mut pile = b"claude\0".to_vec();
        pile.resize(CMDLINE_MAX, b'y');
        assert_eq!(argv_des_octets(&pile).etat, EtatArgv::Complet);
        // La coupe tombe juste après un NUL : le dernier argument lu est entier, il reste (le drapeau est vu).
        let drapeau = "--dangerously-skip-permissions";
        let mut juste = b"claude\0-p\0".to_vec();
        juste.resize(CMDLINE_MAX - drapeau.len() - 2, b'x');
        juste.push(0);
        juste.extend(drapeau.as_bytes());
        juste.push(0);
        assert_eq!(juste.len(), CMDLINE_MAX);
        juste.extend(b"suite\0");
        let a = argv_des_octets(&juste);
        assert_eq!(a.etat, EtatArgv::Coupe);
        assert_eq!(a.args.last().map(String::as_str), Some(drapeau), "{:?}", a.args.len());
        assert_eq!(a.args.len(), 4);
        // Au bilan, un agent est lu jusqu'à 2 Mio.
        assert_eq!(
            argv_des_octets_jusqu_a(&long, CMDLINE_AGENT_MAX).etat,
            EtatArgv::Complet
        );
        #[cfg(target_os = "linux")]
        assert_eq!(CMDLINE_LU, u64::try_from(CMDLINE_MAX).unwrap() + 1);
    }

    /// Un interpréteur lancé autrement que « node script » : le dossier de l'agent dans n'importe quel argument.
    #[test]
    fn agent_sous_un_interpreteur() {
        let cas = |nom: &str, chemin: Option<&str>, argv: &[&str]| {
            let argv = v(argv);
            let p = Processus {
                nom,
                chemin,
                argv: &argv,
                etat: EtatArgv::Complet,
            };
            agent_de(p).and_then(|a| drapeau_de(a, &argv).map(|_| a.nom))
        };
        assert_eq!(
            cas(
                "bun",
                None,
                &[
                    "bun",
                    "run",
                    "/x/node_modules/@google/gemini-cli/bundle/gemini.js",
                    "--yolo"
                ]
            ),
            Some("Gemini CLI")
        );
        assert_eq!(
            cas(
                "node",
                Some("/usr/bin/node"),
                &[
                    "node",
                    "/home/alice/Mes outils/node_modules/@google/gemini-cli/bundle/gemini.js",
                    "--yolo"
                ]
            ),
            Some("Gemini CLI")
        );
        // « exec -a x node … » : le premier argument ment, le programme est node.
        assert_eq!(
            cas(
                "node",
                Some("/usr/bin/node"),
                &[
                    "x",
                    "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                    "--dangerously-skip-permissions"
                ]
            ),
            Some("Claude Code")
        );
        // « node -r ./crochet.js …/cli.js » : la valeur de -r est chargée avant, ce n'est pas le script.
        assert_eq!(
            cas(
                "node",
                Some("/usr/bin/node"),
                &[
                    "x",
                    "-r",
                    "./crochet.js",
                    "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js",
                    "--dangerously-skip-permissions"
                ]
            ),
            Some("Claude Code")
        );
        // Le texte qui suit le « -c » d'un shell est une commande : ni désigné, ni cherché.
        let texte = v(&["sh", "-c", "/usr/lib/claude-code/claude --yolo"]);
        assert!(agent_de(proc_("sh", &texte)).is_none());
        let texte = v(&["bash", "-lc", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"]);
        assert!(agent_de(proc_("bash", &texte)).is_none());
        // Une donnée du script n'est pas l'agent : seul le script compte, ce qui le suit est à lui.
        for argv in [
            &[
                "bash",
                "/home/alice/install.sh",
                "-f",
                "/home/alice/.local/share/mise/installs/cursor-agent/x",
            ][..],
            &["node", "build.js", "--out", "/src/opencode/dist", "--auto"][..],
            &["python3", "outil.py", "-xf", "/tmp/cursor-agent/a.tar"][..],
        ] {
            let argv = v(argv);
            assert!(agent_de(proc_(&argv[0], &argv)).is_none(), "{argv:?}");
        }
    }

    /// Un chemin qui nomme deux agents : le dossier trouvé le plus loin gagne (le paquet le plus profond tourne).
    #[test]
    fn correspondance_la_plus_profonde() {
        let nom = |c: &str| table::agent_du_chemin(c).map(|a| a.nom);
        assert_eq!(
            nom("/home/alice/claude-code/node_modules/@google/gemini-cli/dist/index.js"),
            Some("Gemini CLI")
        );
        assert_eq!(
            nom("/home/alice/gemini-cli/node_modules/@anthropic-ai/claude-code/cli.js"),
            Some("Claude Code")
        );
        let argv = v(&[
            "node",
            "/home/alice/claude-code/node_modules/@google/gemini-cli/dist/index.js",
            "--yolo",
        ]);
        let agent = agent_de(proc_("node", &argv)).unwrap();
        assert_eq!(
            (agent.nom, drapeau_de(agent, &argv)),
            ("Gemini CLI", Some(Forme::Long("--yolo")))
        );
    }

    #[test]
    fn lignes_ecrites_decoupees() {
        assert_eq!(
            decouper(r#""C:\Program Files\nodejs\node.exe" "C:\a b\gemini.js" --yolo"#),
            v(&[r"C:\Program Files\nodejs\node.exe", r"C:\a b\gemini.js", "--yolo"])
        );
        assert_eq!(decouper("  a   b "), v(&["a", "b"]));
        assert_eq!(decouper(r#"a "" b"#), v(&["a", "", "b"]));
        assert_eq!(decouper(""), Vec::<String>::new());
    }

    proptest::proptest! {
        /// Aucune ligne de commande, aucun nom, aucune lignée ne fait paniquer le jugement.
        #[test]
        fn aucune_panique(
            argv in proptest::collection::vec(".{0,40}", 0..12),
            nom in ".{0,20}",
            chemin in proptest::option::of(".{0,60}"),
            ancetres in proptest::collection::vec(proptest::collection::vec(".{0,20}", 0..6), 0..6),
            ligne in ".{0,200}",
        ) {
            let p = Processus { nom: &nom, chemin: chemin.as_deref(), argv: &argv, etat: EtatArgv::Coupe };
            let a: Vec<Processus> = ancetres
                .iter()
                .map(|x| Processus { nom: &nom, chemin: None, argv: x, etat: EtatArgv::Complet })
                .collect();
            let _ = juger(p, &a);
            let _ = non_verifie(p);
            let _ = argv_des_octets(ligne.as_bytes());
            let _ = decouper(&ligne);
            for agent in table::AGENTS {
                let _ = drapeau_de(agent, &argv);
            }
        }
    }
}
