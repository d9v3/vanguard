//! Les alertes déclarées normales hors du bilan : celles du veilleur, de la surveillance horaire et du blocage. Un
//! faux positif durable (un outil de développement lancé depuis /tmp, un appareil connu qui réapparaît) revenait
//! sans fin, et le seul remède était de couper la défense ; la fatigue d'alerte pousse à tout désactiver. Comme les
//! choix du bilan (`apprentissage`), un choix vaut 90 jours, se relit et s'oublie dans « Ce que Vanguard a appris ».
//!
//! Le choix porte sur la clé de l'alerte, jamais sur son texte traduit : l'objet précis (le programme et sa raison,
//! l'adresse et le port, l'appareil), si bien qu'accepter un programme ne fait pas taire son voisin. Le fichier est
//! scellé (`sceau::NORMALES`) : changé hors de Vanguard, accepté sans sceau ou illisible, il ne fait rien taire.

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::collections::BTreeMap;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::langue::Reponse;
use crate::ui::*;

/// Durée d'un choix : au-delà, l'alerte revient (la situation a pu changer).
const DUREE_JOURS: i64 = 90;
/// Les alertes récentes proposées : celles des 30 derniers jours, les plus récentes d'abord.
const JOURS_RECENTS: i64 = 30;
const RECENTES_MAX: usize = 9;

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
struct Normales {
    #[serde(default)]
    alertes: BTreeMap<String, Normale>,
}

/// Une alerte déclarée normale : telle qu'elle a été vue, et quand.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Normale {
    /// Le genre du tableau de bord (« veilleur », « botnet »), jamais traduit.
    genre: String,
    titre: String,
    texte: String,
    /// AAAA-MM-JJ.
    le: String,
}

/// Pourquoi la liste ne compte pas : rien n'est alors tu (les alertes reviennent, jamais l'inverse).
#[derive(Debug, PartialEq)]
enum Refus {
    /// Changée hors de Vanguard, ou acceptée sans sceau (sceaux effacés) : un programme du compte qui s'y ajoute
    /// ferait taire sa propre alerte.
    Falsifiee,
    Illisible,
}

fn charger() -> Result<Normales, Refus> {
    charger_de(&crate::socle::dossier_local())
}

/// La liste du dossier `dossier` : les essais qui la falsifient en ont un à eux, sans toucher celle des autres.
fn charger_de(dossier: &std::path::Path) -> Result<Normales, Refus> {
    use crate::sceau::Lecture;
    match crate::sceau::lire_dans(dossier, crate::sceau::NORMALES) {
        Lecture::Absent | Lecture::Inconnu => Ok(Normales::default()),
        Lecture::Intact(o) => serde_json::from_slice(&o).map_err(|_| Refus::Illisible),
        // Ce fichier n'existe que depuis les sceaux : accepté sans sceau, c'est que les sceaux ont été effacés.
        Lecture::Adopte(_) | Lecture::Falsifie(_) => Err(Refus::Falsifiee),
        Lecture::Illisible(_) => Err(Refus::Illisible),
    }
}

fn enregistrer_vers(dossier: &std::path::Path, n: &Normales) -> std::io::Result<()> {
    crate::sceau::ecrire_dans(
        dossier,
        crate::sceau::NORMALES,
        serde_json::to_string_pretty(n)
            .map_err(std::io::Error::other)?
            .as_bytes(),
    )
}

fn aujourd_hui() -> NaiveDate {
    chrono::Local::now().date_naive()
}

fn date(texte: &str) -> Option<NaiveDate> {
    NaiveDate::parse_from_str(texte, "%Y-%m-%d").ok()
}

/// Le choix vaut-il encore, ce jour-là ?
fn en_vigueur(n: &Normale, jour: NaiveDate) -> bool {
    date(&n.le).is_some_and(|le| jour.signed_duration_since(le).num_days() < DUREE_JOURS && le <= jour)
}

fn est_normale_dans(n: &Normales, cle: &str, jour: NaiveDate) -> bool {
    // Une clé qui ne se déclare pas normale ne se tait pas non plus si le fichier en a une (écrite à la main, ou par
    // une version d'avant) : la liste n'est pas la seule garde.
    !jamais_normale(cle) && n.alertes.get(cle).is_some_and(|x| en_vigueur(x, jour))
}

/// Une alerte d'agent d'IA du veilleur dont la cause est retirée de la clé des normales (`veilleur::juger_agent`) :
/// aujourd'hui la lignée non lue en entier (`…|lignee-non-lue`, `…|non-verifie|lignee-non-lue`). Sa clé ne nomme ni
/// installeur ni chemin : c'est une forme qu'un paquet piégé peut fabriquer sous n'importe quel installeur (allonger
/// la lignée, lancer en rafale). Elle ne se déclare jamais normale.
/// Aussi l'alerte d'un rançongiciel qui ne désigne pas un programme exact (`rancon_non_exacte`) : un choix posé sur
/// elle tairait le voisin (tous les scripts d'un interpréteur, un autre fichier au même chemin, un numéro repris).
fn jamais_normale(cle: &str) -> bool {
    cle.strip_prefix("veilleur|agent|")
        .is_some_and(|suite| suite.ends_with("|lignee-non-lue"))
        || rancon_non_exacte(cle).is_some()
}

/// Pourquoi une alerte (`jamais_normale`) n'est pas proposée.
fn pourquoi_jamais_normale(cle: &str) -> &'static str {
    rancon_non_exacte(cle).unwrap_or_else(|| {
        tr!(
            "Forme qu'un paquet piégé peut fabriquer sous n'importe quel installeur : ne se déclare pas normale.",
            "A shape a booby-trapped package can produce under any installer: it cannot be declared normal."
        )
    })
}

/// Le début de la clé d'une alerte du veilleur anti-rançongiciel ; ce qui suit est son objet (`objet_rancon_exact`,
/// `objet_rancon_non_lie`, ou une forme d'avant la 0.109 : un chemin seul, `pid:N`, `rafale`).
pub(crate) const RANCON: &str = "veilleur|rancongiciel|";

/// Le début de l'objet d'une alerte de rançongiciel qui ne désigne pas un programme exact : suivi de sa cause
/// (`NonLie::code`), d'un « | », puis de ce qui retrouve le processus (chemin du programme ou `pid:N`).
const NON_LIE: &str = "non-lie|";

/// Le début de l'objet d'une alerte de rançongiciel dont la racine est déclarée normale mais pas toute la lignée
/// (`veilleur::lignee_normale`) : suivi de l'objet de la racine. Une autre clé que celle de la racine, qui ne se
/// déclare jamais normale : sous la clé de la racine, le choix aurait tu l'alerte d'un enfant qui chiffre.
const LIGNEE: &str = "lignee|";

/// L'objet d'une alerte de rançongiciel pour une lignée mêlée sous une racine déclarée normale (`LIGNEE`).
#[cfg(target_os = "linux")]
pub(crate) fn objet_rancon_lignee(objet_racine: &str) -> String {
    format!("{LIGNEE}{objet_racine}")
}

/// L'objet est-il celui d'une lignée mêlée (`objet_rancon_lignee`) ?
#[cfg(target_os = "linux")]
pub(crate) fn objet_est_lignee(objet: &str) -> bool {
    objet.starts_with(LIGNEE)
}

/// Pourquoi l'alerte d'un rançongiciel ne désigne pas un programme exact : elle ne se déclare jamais normale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonLie {
    /// Le programme ne se lit pas (autre compte, parti, trop gros, pas haché à temps) : rien à quoi lier le choix.
    Illisible,
    /// Effacé ou remplacé sur le disque depuis son lancement (« (deleted) ») : un autre fichier au même chemin
    /// hériterait du choix.
    Efface,
    /// Un interpréteur dont le script ne se lit pas sans ambiguïté (code dans la ligne, module, entrée standard,
    /// script effacé, arguments trop longs) : l'interpréteur seul ferait taire tous ses scripts.
    Script,
    /// Un programme qui en fait tourner un autre (chargeur ld.so, wine, qemu, electron, busybox, lanceur, ou un script
    /// lanceur : ipython, npm, tsx, pytest) : il porterait le choix pour tout ce qu'il lance.
    Porteur,
    /// Du code chargé à côté du programme et de son script (une variable connue : LD_PRELOAD, PYTHONPATH, BASH_ENV,
    /// NODE_OPTIONS…, `veilleur::VARIABLES_DE_CHARGEMENT`), un traceur encore attaché (ptrace), ou un environnement
    /// illisible : la clé ne dirait pas ce qui tourne.
    Chargement,
    /// Vu autrement par lui que par Vanguard : un autre espace de montage (Flatpak, snap, conteneur compris), ou un
    /// fichier final servi par FUSE, dont le démon peut montrer un contenu à Vanguard et en faire tourner un autre.
    Vue,
}

impl NonLie {
    pub(crate) fn code(self) -> &'static str {
        match self {
            NonLie::Illisible => "illisible",
            NonLie::Efface => "efface",
            NonLie::Script => "script",
            NonLie::Porteur => "porteur",
            NonLie::Chargement => "chargement",
            NonLie::Vue => "vue",
        }
    }

    fn du_code(code: &str) -> Option<NonLie> {
        [
            NonLie::Illisible,
            NonLie::Efface,
            NonLie::Script,
            NonLie::Porteur,
            NonLie::Chargement,
            NonLie::Vue,
        ]
        .into_iter()
        .find(|n| n.code() == code)
    }

    fn pourquoi(self) -> &'static str {
        match self {
            NonLie::Illisible => tr!(
                "Programme illisible (autre compte, parti ou trop gros) : rien à quoi lier le choix, ne se déclare pas normale.",
                "Program unreadable (another account, gone or too large): nothing to tie the choice to, cannot be declared normal."
            ),
            NonLie::Efface => tr!(
                "Programme effacé ou remplacé depuis son lancement : un autre fichier au même chemin en profiterait, ne se déclare pas normale.",
                "Program deleted or replaced since it started: another file at the same path would benefit, cannot be declared normal."
            ),
            NonLie::Script => tr!(
                "Interpréteur dont le script ne se lit pas (code dans la ligne, module, script effacé) : tous ses scripts se tairaient, ne se déclare pas normale. Lancé par le chemin de son script (python3 /chemin/outil.py plutôt que python3 -m outil), il le pourra.",
                "Interpreter whose script cannot be read (inline code, module, deleted script): all its scripts would go quiet, cannot be declared normal. Started by its script's path (python3 /path/tool.py rather than python3 -m tool), it can be."
            ),
            NonLie::Porteur => tr!(
                "Programme qui en fait tourner d'autres (chargeur, wine, qemu, electron, ou un script lanceur : ipython, npm, tsx, pytest ; reconnus à leur nom) : tout ce qu'il lance se tairait, ne se déclare pas normale.",
                "Program that runs others (loader, wine, qemu, electron, or a launcher script: ipython, npm, tsx, pytest; recognized by name): everything it runs would go quiet, cannot be declared normal."
            ),
            NonLie::Chargement => tr!(
                "Du code peut se charger à côté du programme : une variable connue pour cela (LD_PRELOAD, LD_LIBRARY_PATH, PYTHONPATH, PYTHONHOME, NODE_OPTIONS, NODE_PATH, BASH_ENV, ENV, CLASSPATH, une fonction BASH_FUNC_… et d'autres), un débogueur attaché, ou un environnement illisible : la clé ne dirait pas ce qui tourne, ne se déclare pas normale. Lancé sans ces variables, il le pourra ; rien n'y fait pour un débogueur ou un environnement illisible.",
                "Code may be loaded next to the program: a variable known for this (LD_PRELOAD, LD_LIBRARY_PATH, PYTHONPATH, PYTHONHOME, NODE_OPTIONS, NODE_PATH, BASH_ENV, ENV, CLASSPATH, a BASH_FUNC_… function and others), an attached debugger, or an unreadable environment: the key would not say what runs, cannot be declared normal. Started without these variables, it can be; nothing helps for a debugger or an unreadable environment."
            ),
            NonLie::Vue => tr!(
                "Programme ou script vu autrement par lui que par Vanguard (autre espace de montage, dont tout programme Flatpak, snap ou en conteneur ; fichier final servi par FUSE) : ce que Vanguard lit n'est peut-être pas ce qui tourne, ne se déclare pas normale.",
                "Program or script seen differently by itself than by Vanguard (another mount namespace, including any Flatpak, snap or container program; final file served by FUSE): what Vanguard reads may not be what runs, cannot be declared normal."
            ),
        }
    }
}

/// Un chemin dans l'objet d'une clé de rançongiciel : « % » et « | » codés (`%25`, `%7C`), pour qu'un chemin choisi
/// par le programme (« /tmp/x|sha256:… ») ne se lise jamais comme un autre champ.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn coder_chemin(chemin: &str) -> String {
    chemin.replace('%', "%25").replace('|', "%7C")
}

/// `coder_chemin` à l'envers ; `None` : une autre suite après « % », ou un « | » laissé tel quel.
fn decoder_chemin(code: &str) -> Option<String> {
    let mut sortie = String::with_capacity(code.len());
    let mut reste = code;
    while let Some(i) = reste.find(['%', '|']) {
        sortie.push_str(reste.get(..i)?);
        let suite = reste.get(i..)?;
        let (c, r) = match suite.strip_prefix("%25") {
            Some(r) => ('%', r),
            None => ('|', suite.strip_prefix("%7C")?),
        };
        sortie.push(c);
        reste = r;
    }
    sortie.push_str(reste);
    Some(sortie)
}

/// L'objet exact d'un programme pris à chiffrer : son chemin et l'empreinte de ce qui tourne, et pour un
/// interpréteur, le script qu'il lit et son empreinte (« `<programme>|sha256:<hex>[|script:<script>|sha256:<hex>]` »).
/// Un choix « normal » posé sur lui ne vaut que pour ce contenu-là, à ce chemin-là.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn objet_rancon_exact(programme: &str, empreinte: &[u8; 32], script: Option<(&str, &[u8; 32])>) -> String {
    let hex = crate::protection::empreintes::hex;
    let programme = format!("{}|sha256:{}", coder_chemin(programme), hex(empreinte));
    match script {
        Some((s, e)) => format!("{programme}|script:{}|sha256:{}", coder_chemin(s), hex(e)),
        None => programme,
    }
}

/// L'objet d'une alerte de rançongiciel qui ne désigne pas un programme exact (`NonLie`) : `objet` (chemin du
/// programme ou `pid:N`) ne sert qu'à retrouver le processus pour le bloquer.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn objet_rancon_non_lie(cause: NonLie, objet: &str) -> String {
    format!("{NON_LIE}{}|{objet}", cause.code())
}

/// Une empreinte telle qu'elle s'écrit dans l'objet : « sha256: » et 64 chiffres hexadécimaux minuscules.
fn champ_empreinte(champ: &str) -> bool {
    champ
        .strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|o| o.is_ascii_digit() || (b'a'..=b'f').contains(&o)))
}

/// Un objet exact (`objet_rancon_exact`), ses chemins décodés et ses empreintes en hexadécimal.
#[derive(Debug, PartialEq, Eq)]
struct Exact {
    programme: String,
    empreinte: String,
    /// Le script et son empreinte, pour un interpréteur.
    script: Option<(String, String)>,
}

/// Les champs d'un objet exact ; `None` : pas cette forme (chaque chemin absolu, chaque empreinte entière).
fn exact(objet: &str) -> Option<Exact> {
    let champs: Vec<&str> = objet.split('|').collect();
    let hex = |e: &str| champ_empreinte(e).then(|| e.trim_start_matches("sha256:").to_string());
    let absolu = |c: &str| decoder_chemin(c).filter(|c| c.starts_with('/'));
    match champs.as_slice() {
        [p, e] => Some(Exact {
            programme: absolu(p)?,
            empreinte: hex(e)?,
            script: None,
        }),
        [p, e, s, es] => Some(Exact {
            programme: absolu(p)?,
            empreinte: hex(e)?,
            script: Some((absolu(s.strip_prefix("script:")?)?, hex(es)?)),
        }),
        _ => None,
    }
}

/// Le chemin du programme d'un objet exact (`objet_rancon_exact`), décodé ; `None` : pas cette forme.
fn programme_exact(objet: &str) -> Option<String> {
    exact(objet).map(|e| e.programme)
}

/// Ce que désigne l'objet d'une clé de rançongiciel pour retrouver le processus (`blocage::menaces::designer`) : le
/// chemin du programme, ou `pid:N` ; une forme d'avant la 0.109 telle quelle ; une lignée mêlée (`LIGNEE`) : celui
/// de sa racine.
pub(crate) fn objet_designe(objet: &str) -> String {
    // L'objet de la racine (une clé forgée peut répéter le préfixe : retiré en boucle, jamais par récursion).
    let objet = objet.trim_start_matches(LIGNEE);
    if let Some(p) = programme_exact(objet) {
        return p;
    }
    objet
        .strip_prefix(NON_LIE)
        .and_then(|r| r.split_once('|'))
        .filter(|(cause, _)| NonLie::du_code(cause).is_some())
        .map_or_else(|| objet.to_string(), |(_, o)| o.to_string())
}

/// L'alerte de rançongiciel ne se déclare pas normale, et pourquoi : tout objet qui n'est pas exact
/// (`objet_rancon_exact`). Une forme d'avant la 0.109 (le chemin seul : pour un script, celui de l'interpréteur),
/// `pid:N`, `rafale` ou un programme non lié. `None` : une clé exacte, ou pas une clé de rançongiciel.
fn rancon_non_exacte(cle: &str) -> Option<&'static str> {
    let objet = cle.strip_prefix(RANCON)?;
    if objet.starts_with(LIGNEE) {
        return Some(tr!(
            "Lignée mêlée sous un programme déclaré normal : un autre programme y tourne, elle a plus de 32 processus, ou un programme qui a écrit les fichiers en est sorti ou a disparu ; le choix ne vaut pas pour elle, ne se déclare pas normale.",
            "Mixed lineage under a program declared normal: another program runs in it, it has more than 32 processes, or a program that wrote the files left it or disappeared; the choice does not cover it, cannot be declared normal."
        ));
    }
    if programme_exact(objet).is_some() {
        return None;
    }
    let cause = objet
        .strip_prefix(NON_LIE)
        .and_then(|r| r.split_once('|'))
        .and_then(|(c, _)| NonLie::du_code(c));
    Some(cause.map_or_else(
        || {
            tr!(
                "Ne désigne pas un programme exact (aucun, un numéro de processus, ou une forme d'avant la 0.109 : le chemin seul, celui de l'interpréteur pour un script) : ne se déclare pas normale.",
                "Does not designate an exact program (none, a process number, or a form from before 0.109: the path alone, the interpreter's for a script): cannot be declared normal."
            )
        },
        NonLie::pourquoi,
    ))
}

/// Les alertes récentes proposées au choix, dans l'ordre de l'écran : toutes, sauf celles qui ne se déclarent pas
/// normales (`jamais_normale`), montrées sans numéro.
fn proposees(recentes: &[crate::reseau::tableau::Alerte]) -> Vec<&crate::reseau::tableau::Alerte> {
    recentes
        .iter()
        .filter(|a| a.cle.as_deref().is_some_and(|c| !jamais_normale(c)))
        .collect()
}

/// Cette alerte a-t-elle été déclarée normale ici, et le choix vaut-il encore ? Liste changée hors de Vanguard ou
/// illisible : non, rien n'est tu.
pub(crate) fn est_normale(cle: &str) -> bool {
    est_normale_de(&crate::socle::dossier_local(), cle)
}

fn est_normale_de(dossier: &std::path::Path, cle: &str) -> bool {
    charger_de(dossier).is_ok_and(|n| est_normale_dans(&n, cle, aujourd_hui()))
}

/// Les alertes déclarées normales, pour les traces d'incident : (clé, jour du choix, titre), ou pourquoi la liste
/// ne compte pas.
pub(crate) fn pour_traces() -> Result<Vec<(String, String, String)>, &'static str> {
    charger()
        .map(|n| n.alertes.into_iter().map(|(c, a)| (c, a.le, a.titre)).collect())
        .map_err(|r| raison(&r))
}

/// La clé d'une alerte du veilleur.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn cle_veilleur(cle: &str) -> String {
    format!("veilleur|{cle}")
}

/// La clé d'une menace du blocage.
pub(crate) fn cle_blocage(cle: &str) -> String {
    format!("blocage|{cle}")
}

/// La clé que pose la sortie de quarantaine d'un fichier : son contenu exact (empreinte) à ce chemin. Un autre
/// préfixe que `cle_blocage` : « c'est normal ici » (un douteux) ne la pose jamais, et elle seule tait un certain.
pub(crate) fn cle_remise(empreinte: &[u8; 32], chemin: &std::path::Path) -> String {
    format!(
        "quarantaine-remise|sha256:{}|fichier:{}",
        crate::protection::empreintes::hex(empreinte),
        chemin.display()
    )
}

/// Retient qu'une alerte est normale ici. `Err` : pourquoi rien n'a été retenu.
pub(crate) fn declarer(cle: &str, genre: &str, titre: &str, texte: &str) -> Result<(), crate::modele::Echec> {
    declarer_dans(&crate::socle::dossier_local(), cle, genre, titre, texte)
}

fn declarer_dans(
    dossier: &std::path::Path,
    cle: &str,
    genre: &str,
    titre: &str,
    texte: &str,
) -> Result<(), crate::modele::Echec> {
    sous_verrou(dossier, "normales/declarer", |n| {
        n.alertes.insert(
            cle.to_string(),
            Normale {
                genre: genre.to_string(),
                titre: titre.to_string(),
                texte: texte.to_string(),
                le: aujourd_hui().format("%Y-%m-%d").to_string(),
            },
        );
    })?;
    noter_au_journal(cle, Some(titre));
    Ok(())
}

/// Le verrou des changements de la liste, à côté d'elle : tenu de la relecture jusqu'à l'écriture. À part du verrou
/// des sceaux, qu'`ecrire_dans` prend lui-même (un `flock` ne se reprend pas dans le même processus).
pub(crate) const VERROU: &str = "normales.lock";

/// Le seul chemin d'écriture de la liste, avec sa remise à zéro (vérification 0.94) : sous `VERROU`, elle est
/// relue, `changer` la change telle qu'elle est maintenant, puis elle est écrite. Relue avant le verrou des sceaux,
/// deux Vanguard qui déclaraient en même temps (le blocage en direct, une sortie de quarantaine, le menu) écrivaient
/// chacun sa liste sans le choix de l'autre : une sortie de quarantaine oubliée, le fichier y retournait ; un choix
/// oublié dans le menu, réécrit par l'autre, taisait de nouveau son alerte. `Err` : rien n'a changé.
fn sous_verrou(
    dossier: &std::path::Path,
    ou: &'static str,
    changer: impl FnOnce(&mut Normales),
) -> Result<(), crate::modele::Echec> {
    use crate::modele::{Echec, Raison};
    let _verrou = verrou(dossier, ou)?;
    let mut n = charger_de(dossier).map_err(|r| match r {
        Refus::Falsifiee => Echec::new(ou, Raison::Falsifie).detail(raison(&r)),
        Refus::Illisible => Echec::new(ou, Raison::Illisible(raison(&r).to_string())),
    })?;
    changer(&mut n);
    enregistrer_vers(dossier, &n).map_err(|e| Echec::ecriture(ou, &e))
}

/// `VERROU` pris pour écrire la liste. Comme les sceaux : en administrateur dans le dossier d'un compte, rien n'y est
/// créé, pas même le verrou.
fn verrou(dossier: &std::path::Path, ou: &'static str) -> Result<crate::socle::Verrou, crate::modele::Echec> {
    use crate::modele::Echec;
    if !crate::socle::ecriture_sure(dossier) {
        return Err(Echec::ecriture(ou, &crate::sceau::dossier_d_un_autre()));
    }
    crate::socle::Verrou::prendre(dossier, VERROU, false, crate::socle::ATTENTE_ECRITURE)
        .map_err(|e| Echec::ecriture(ou, &e.erreur(VERROU)))
}

/// La liste remise à zéro (falsifiée ou illisible, à la demande), sous `VERROU` comme toute écriture : une
/// déclaration qui l'a relue juste avant n'écrit pas par-dessus (correction n° 2 de la 0.94, n3). Relue sous le
/// verrou : si elle se lit maintenant (un autre Vanguard l'a remise à zéro pendant la question, des déclarations ont
/// pu suivre), rien n'est écrit, `Ok(false)` (relecture 0.94, S-3). `Err` : rien écrit.
fn remettre_a_zero_dans(dossier: &std::path::Path) -> Result<bool, crate::modele::Echec> {
    let ou = "normales:remise-a-zero";
    let _verrou = verrou(dossier, ou)?;
    if charger_de(dossier).is_ok() {
        return Ok(false);
    }
    enregistrer_vers(dossier, &Normales::default()).map_err(|e| crate::modele::Echec::ecriture(ou, &e))?;
    Ok(true)
}

fn raison(r: &Refus) -> &'static str {
    match r {
        Refus::Falsifiee => tr!(
            "la liste des alertes normales a été changée hors de Vanguard",
            "the list of normal alerts was changed outside Vanguard"
        ),
        Refus::Illisible => tr!(
            "la liste des alertes normales ne se lit plus",
            "the list of normal alerts can no longer be read"
        ),
    }
}

/// Le genre que Vanguard donne aux alertes d'une clé : une alerte du journal ne se déclare normale que si son genre
/// est celui de sa clé. Le journal n'est pas scellé : une ligne ajoutée par un programme du compte (titre anodin,
/// genre « veilleur ») avec la clé d'un blocage aurait fait taire le blocage de ce programme pendant 90 jours.
fn genre_de_la_cle(cle: &str, genre: &str) -> bool {
    use crate::reseau::tableau::{Genre, nom_genre};
    // La confiance accordée à un fichier certain se tape dans le menu des gestes (P5), jamais d'ici : une ligne du
    // journal ne la propose pas.
    if cle.starts_with(crate::protection::blocage::choix::PREFIXE_CONFIANCE) {
        return false;
    }
    let attendus: &[Genre] = match cle.split_once('|').map(|(p, _)| p) {
        // Le veilleur note aussi, avec sa clé, la connexion fermée avec un serveur de botnet et les rafales de
        // chiffrement (« veilleur|rancongiciel|… ») : sans ce genre, un outil de chiffrement voulu ne pouvait jamais
        // être déclaré normal. Le garde-fou reste entier : une ligne forgée ne tait que la clé qu'elle nomme, jamais
        // un blocage.
        Some("veilleur") => &[Genre::Veilleur, Genre::Botnet, Genre::Rancongiciel],
        Some("blocage") => &[Genre::Blocage],
        Some("botnet") => &[Genre::Botnet],
        Some("site") => &[Genre::Telechargement],
        Some("appareil") => &[Genre::Appareil],
        Some("port") => &[Genre::Port],
        // Les alertes des journaux de Windows (`journaux_windows::regles::resultat::cle_normale`).
        Some("evenements") => &[Genre::Evenements],
        _ => &[],
    };
    attendus.iter().any(|g| nom_genre(*g) == genre)
}

/// Ce que désigne la clé d'une alerte, à montrer avant de la déclarer normale : le titre et le texte se lisent
/// dans un journal que tout programme du compte peut écrire, la clé dit ce qui sera vraiment tu. Une ligne par champ
/// pour une clé exacte de rançongiciel (`concerne_exacte`) ; sinon la clé, coupée à 160 caractères.
/// raccourci : une clé d'agent (`veilleur|agent|…`) passe par l'affichage indulgent, aussi dans la confirmation du prix :
/// deux clés qui ne diffèrent que par un sélecteur de variante, ou après le 160e caractère, s'y montrent pareilles (le
/// prix redit l'agent et ses installeurs). Sans gain pour un programme du compte, qui peut prendre le vrai nom ; à
/// passer par le filtre strict de `chemin_montre` si une clé d'agent devient un jour plus qu'un nom.
fn concerne(cle: &str) -> Vec<String> {
    const MAX: usize = 160;
    if let Some(lignes) = concerne_exacte(cle) {
        return lignes;
    }
    let montre = affichable(cle);
    let montre = match montre.char_indices().nth(MAX) {
        Some((i, _)) => format!("{}…", &montre[..i]),
        None => montre,
    };
    vec![trf!("Concerne : {montre}", "Concerns: {montre}")]
}

/// Un chemin montré entier jusqu'à `CHEMIN_MAX` caractères ; au-delà, coupé au milieu, sa fin (le nom du fichier)
/// gardée : deux scripts d'un même dossier, au nom court, ne se montrent jamais pareils.
/// raccourci : deux chemins de plus de 200 caractères qui ne diffèrent que dans le milieu coupé se montrent pareils,
/// seule l'empreinte les départage ; à montrer autrement si un vrai outil vit un jour si loin.
const CHEMIN_MAX: usize = 200;

/// Un chemin tel qu'il est montré avant de le déclarer normal, strict : tout caractère que l'affichage
/// (`ui::affichable`) retirerait ou changerait (sélecteur de variante, espace insécable ou fine, invisible), et le
/// sélecteur des émojis (U+FE0F), devient « � ». Indulgent, l'affichage montrait « sauvegarde<U+FE00>.py » comme
/// « sauvegarde.py » : la personne aurait déclaré normal un autre fichier que celui qu'elle croit lire.
/// Une espace ordinaire à la fin du chemin devient « � » elle aussi : le chemin finit sa ligne, et
/// « sauvegarde.py␠ » s'y montrait comme « sauvegarde.py » (relecture ES-1 passe 3, choix-1).
/// raccourci : une lettre d'une autre écriture qui a l'air latine (« а » cyrillique) reste telle quelle ; l'empreinte
/// seule la départage.
fn chemin_montre(chemin: &str) -> String {
    let fin = chemin.trim_end_matches(' ');
    let montre: String = fin
        .chars()
        .map(|c| {
            if c == '\u{FE0F}' || crate::ui::rendu(c) != Some(c) {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .chain(std::iter::repeat_n('\u{FFFD}', chemin.len().saturating_sub(fin.len())))
        .collect();
    let n = montre.chars().count();
    if n <= CHEMIN_MAX {
        return montre;
    }
    let debut: String = montre.chars().take(40).collect();
    let fin: String = montre
        .chars()
        .skip(n.saturating_sub(CHEMIN_MAX.saturating_sub(41)))
        .collect();
    format!("{debut}…{fin}")
}

/// Une clé exacte de rançongiciel, ligne par ligne : « Programme : » et « Script : », chacun le début de son empreinte
/// PUIS son chemin décodé (`chemin_montre`). Un champ par ligne : un sosie de « | » dans un chemin ne fabrique pas de
/// faux champ, et la coupe d'une longue ligne ne cache plus le script (relecture ES-1, passe 1). Le chemin en dernier :
/// un dossier nommé « x.py · sha256:… » ne fabrique plus une fausse fin de champ, et sa suite coupée se marque « ↳ »
/// (`lignes_concerne`).
fn concerne_exacte(cle: &str) -> Option<Vec<String>> {
    let e = exact(cle.strip_prefix(RANCON)?)?;
    let court = |h: &str| format!("sha256:{}…", h.get(..12).unwrap_or(h));
    let mut lignes = vec![
        tr!(
            "Concerne : veilleur | rancongiciel, programme exact",
            "Concerns: watcher | ransomware, exact program"
        )
        .to_string(),
        trf!(
            "Programme : {} · {}",
            "Program: {} · {}",
            court(&e.empreinte),
            chemin_montre(&e.programme)
        ),
    ];
    if let Some((script, h)) = &e.script {
        lignes.push(trf!(
            "Script : {} · {}",
            "Script: {} · {}",
            court(h),
            chemin_montre(script)
        ));
    }
    Some(lignes)
}

/// Les lignes de `concerne`, coupées à `largeur` colonnes, au milieu d'un chemin s'il le faut (`envelopper_exact`) ;
/// chaque suite d'une ligne coupée commence par « ↳ », pour qu'elle ne passe jamais pour un champ.
fn lignes_concerne(cle: &str, largeur: usize) -> Vec<String> {
    let mut lignes = Vec::new();
    for ligne in concerne(cle) {
        for (i, l) in envelopper_exact(&ligne, largeur.saturating_sub(2))
            .into_iter()
            .enumerate()
        {
            lignes.push(if i == 0 { l } else { format!("↳ {l}") });
        }
    }
    lignes
}

/// Les lignes de `concerne`, en gris sous une alerte (`lignes_concerne`) ; rien ne dépasse `LARGEUR`.
fn montrer_concerne(cle: &str) {
    for l in lignes_concerne(cle, LARGEUR.saturating_sub(5)) {
        println!("     {GRIS}{l}{RESET}");
    }
}

/// Les alertes récentes du journal qu'on peut déclarer normales : une par clé (la plus récente), pas déjà normales,
/// des 30 derniers jours, les plus récentes d'abord ; seulement celles dont le genre est celui de leur clé.
fn recentes(
    alertes: &[crate::reseau::tableau::Alerte],
    n: &Normales,
    jour: NaiveDate,
) -> Vec<crate::reseau::tableau::Alerte> {
    // Une date hors de chrono (impossible depuis l'horloge) : toutes les alertes passent pour récentes.
    let limite = jour
        .checked_sub_signed(chrono::Duration::days(JOURS_RECENTS))
        .map_or_default(|d| d.format("%Y-%m-%d").to_string());
    let mut vues = std::collections::HashSet::new();
    alertes
        .iter()
        .rev()
        .filter(|a| a.date >= limite)
        // Une alerte critique des journaux de Windows ne se tait jamais (le résultat l'ignore) : la proposer
        // tromperait.
        .filter(|a| {
            !(a.genre == crate::reseau::tableau::FAMILLE_EVENEMENTS && a.gravite == Some(crate::risk::Niveau::Critique))
        })
        .filter(|a| {
            a.cle
                .as_deref()
                .is_some_and(|c| genre_de_la_cle(c, &a.genre) && !est_normale_dans(n, c, jour))
        })
        .filter(|a| vues.insert(a.cle.clone()))
        .take(RECENTES_MAX)
        .cloned()
        .collect()
}

/// Dans « Ce que Vanguard a appris » : les alertes du veilleur, de la surveillance et du blocage déclarées normales
/// (à oublier), et les récentes (à déclarer normales).
pub(crate) fn section() {
    crate::ui::section(tr!("ALERTES DE LA SURVEILLANCE", "MONITORING ALERTS"));
    let n = match charger() {
        Ok(n) => n,
        Err(r) => {
            afficher_aligne(
                "  ✖ ",
                &trf!("{} : aucune alerte n'est tue.", "{}: no alert is silenced.", raison(&r)),
                4,
                "",
            );
            if demander(tr!(
                "  La remettre à zéro (les alertes reviennent toutes) ? [o/N] : ",
                "  Reset it (all alerts come back)? [y/N]: "
            ))
            .oui()
            {
                match remettre_a_zero_dans(&crate::socle::dossier_local()) {
                    Ok(true) => trp!("  {VERT}✔{RESET} Remise à zéro.", "  {VERT}✔{RESET} Reset."),
                    Ok(false) => trp!(
                        "  {VERT}✔{RESET} La liste se lit de nouveau (remise à zéro ailleurs entre-temps) : rien n'est effacé.",
                        "  {VERT}✔{RESET} The list reads again (reset elsewhere in the meantime): nothing is erased."
                    ),
                    Err(e) => trp!("  ✖ Impossible d'enregistrer ({e}).", "  ✖ Could not save ({e})."),
                }
            }
            return;
        }
    };
    let jour = aujourd_hui();
    let declarees: Vec<(String, Normale)> = n.alertes.clone().into_iter().collect();
    let recentes = recentes(&crate::reseau::tableau::alertes(), &n, jour);
    if declarees.is_empty() && recentes.is_empty() {
        afficher_aligne(
            "  ",
            tr!(
                "Rien pour l'instant : les alertes du veilleur, de la surveillance et du blocage se déclarent normales ici quand elles reviennent sans raison.",
                "Nothing yet: watcher, monitoring and blocking alerts are declared normal here when they keep coming back for no reason."
            ),
            2,
            GRIS,
        );
        return;
    }
    let mut i = 0usize;
    if !declarees.is_empty() {
        trp!("  Déclarées normales :\n", "  Declared normal:\n");
        for (cle, a) in &declarees {
            i = i.saturating_add(1);
            let etat = match date(&a.le).and_then(|le| le.checked_add_signed(chrono::Duration::days(DUREE_JOURS))) {
                _ if jamais_normale(cle) => tr!(
                    "sans effet : ne se déclare pas normale",
                    "no effect: cannot be declared normal"
                )
                .to_string(),
                Some(f) if f > jour => trf!("jusqu'au {}", "until {}", f.format(tr!("%d/%m/%Y", "%Y-%m-%d"))),
                _ => tr!("expiré : elle revient", "expired: it comes back").to_string(),
            };
            afficher_aligne(
                &format!("  {TOUCHE}{i:>2}{RESET} "),
                &format!(
                    "{} · {} : {}",
                    crate::reseau::tableau::libelle_genre(&a.genre),
                    affichable(&a.titre),
                    affichable(&a.texte)
                ),
                5,
                "",
            );
            montrer_concerne(cle);
            println!("     {GRIS}{etat}{RESET}");
        }
    }
    if !recentes.is_empty() {
        trp!("\n  Alertes récentes :\n", "\n  Recent alerts:\n");
        for a in &recentes {
            // Une alerte qui ne se déclare pas normale se lit, sans numéro à choisir.
            let jamais = a.cle.as_deref().is_some_and(jamais_normale);
            let marque = if jamais {
                format!("  {GRIS} ·{RESET} ")
            } else {
                i = i.saturating_add(1);
                format!("  {TOUCHE}{i:>2}{RESET} ")
            };
            afficher_aligne(
                &marque,
                &format!(
                    "{} · {} · {} : {}",
                    a.date.get(..16).unwrap_or(&a.date),
                    crate::reseau::tableau::libelle_genre(&a.genre),
                    a.titre,
                    a.texte
                ),
                5,
                "",
            );
            if let Some(cle) = &a.cle {
                montrer_concerne(cle);
                if jamais {
                    afficher_aligne(
                        &format!("     {}⚠{RESET} ", couleur(crate::risk::Niveau::Eleve)),
                        pourquoi_jamais_normale(cle),
                        7,
                        "",
                    );
                } else if let Some(p) = prix(cle) {
                    afficher_aligne(
                        &format!("     {}⚠{RESET} ", couleur(crate::risk::Niveau::Eleve)),
                        &p,
                        7,
                        "",
                    );
                }
            }
        }
    }
    // Rien de numéroté (des alertes qui ne se déclarent pas normales seulement) : rien à demander.
    if i == 0 {
        return;
    }
    let reponse = demander(tr!(
        "\n  Numéro(s) : une alerte normale s'oublie, une récente devient\n  normale pour 90 jours ; Entrée pour passer : ",
        "\n  Number(s): a normal alert is forgotten, a recent one becomes\n  normal for 90 days; Enter to skip: "
    ));
    let mut choix: Vec<usize> = reponse
        .split([' ', ','])
        .filter_map(|x| x.trim().parse::<usize>().ok())
        .filter(|x| (1..=i).contains(x))
        .collect();
    choix.sort_unstable();
    choix.dedup();
    if choix.is_empty() {
        return;
    }
    let proposees = proposees(&recentes);
    let mut faits = Vec::new();
    for c in &choix {
        // Un numéro 0 ne désigne rien (la liste commence à 1).
        let rang = c.checked_sub(1);
        if let Some((cle, _)) = rang.and_then(|r| declarees.get(r)) {
            faits.push((cle.clone(), None));
        } else if let Some(a) = rang
            .and_then(|r| r.checked_sub(declarees.len()))
            .and_then(|r| proposees.get(r))
            && let Some(cle) = &a.cle
        {
            faits.push((
                cle.clone(),
                Some(Normale {
                    genre: a.genre.clone(),
                    titre: a.titre.clone(),
                    texte: a.texte.clone(),
                    le: jour.format("%Y-%m-%d").to_string(),
                }),
            ));
        }
    }
    // Une clé exacte de rançongiciel se relit avant d'être déclarée : une alerte forgée dans le journal pouvait lier le
    // vrai chemin d'un script de la personne à l'empreinte d'une version piégée.
    let faits: Vec<_> = faits
        .into_iter()
        .filter(|(cle, choix)| {
            let Some(a) = choix else { return true };
            encore_la(cle, empreinte_au_chemin) || {
                // Nommée, avec ce qu'elle désigne : parmi plusieurs numéros, la refusée se reconnaît.
                afficher_aligne(
                    "  ✖ ",
                    &trf!(
                        "« {} » : le fichier à ce chemin n'est plus celui de l'alerte (ou ne se relit pas) : elle n'est pas déclarée normale.",
                        "“{}”: the file at this path is no longer the one in the alert (or cannot be read again): it is not declared normal.",
                        affichable(&a.titre)
                    ),
                    4,
                    "",
                );
                montrer_concerne(cle);
                false
            }
        })
        .collect();
    // Une alerte d'agent ou de rançongiciel ne se tait qu'après une confirmation à part, son prix redit : jamais par
    // un numéro tapé parmi d'autres.
    let faits = confirmes(faits, confirmer_le_prix);
    if faits.is_empty() {
        return;
    }
    // Les choix seuls, posés sur la liste relue sous le verrou : celle lue avant la question a pu changer depuis.
    match sous_verrou(&crate::socle::dossier_local(), "normales/section", |n| {
        appliquer(n, &faits);
    }) {
        Ok(()) => {
            for (cle, choix) in &faits {
                noter_au_journal(cle, choix.as_ref().map(|a| a.titre.as_str()));
            }
            afficher_aligne(
                &format!("  {VERT}✔{RESET} "),
                tr!(
                    "Retenu : une alerte normale n'est plus notée ni notifiée (celle du blocage : la menace n'est plus proposée ni bloquée, sauf une menace certaine), une alerte oubliée revient.",
                    "Saved: a normal alert is no longer logged or notified (a blocking one: the threat is no longer offered or blocked, unless it is certain), a forgotten one comes back."
                ),
                4,
                "",
            );
        }
        Err(e) => trp!("  ✖ Impossible d'enregistrer ({e}).", "  ✖ Could not save ({e})."),
    }
}

/// Une clé exacte de rançongiciel désigne-t-elle encore les fichiers à leur chemin : `relire` redonne pour le
/// programme et le script l'empreinte de la clé ? `true` aussi pour toute autre clé (rien à relire).
/// raccourci : la relecture prouve que ce fichier est à son chemin au moment du choix, pas qu'il est celui que la
/// personne connaît : un programme qui peut écrire son script peut y placer sa version le temps du choix, puis
/// remettre l'original (seuls 12 chiffres d'empreinte se montrent). À améliorer en montrant la date de changement du
/// fichier, ou une empreinte connue d'avant.
fn encore_la(cle: &str, relire: impl Fn(&str) -> Option<[u8; 32]>) -> bool {
    let Some(e) = cle.strip_prefix(RANCON).and_then(exact) else {
        return true;
    };
    let pareil =
        |chemin: &str, attendu: &str| relire(chemin).is_some_and(|h| crate::protection::empreintes::hex(&h) == attendu);
    pareil(&e.programme, &e.empreinte) && e.script.as_ref().is_none_or(|(s, h)| pareil(s, h))
}

/// L'empreinte du fichier à `chemin`, liens suivis, comme le veilleur la prend (64 Mio et 2 s au plus, jamais sur
/// FUSE) ; `None` : absent, trop gros, illisible. Hors de Linux, aucune clé exacte de rançongiciel n'existe : rien.
#[cfg(target_os = "linux")]
fn empreinte_au_chemin(chemin: &str) -> Option<[u8; 32]> {
    use crate::protection::sources::{DELAI_VEILLEUR, TAILLE_MAX_VEILLEUR, chemin_et_empreinte};
    match chemin_et_empreinte(std::path::PathBuf::from(chemin), TAILLE_MAX_VEILLEUR, DELAI_VEILLEUR)? {
        Ok((_, e)) => Some(e),
        Err(_) => None,
    }
}

#[cfg(not(target_os = "linux"))]
fn empreinte_au_chemin(_: &str) -> Option<[u8; 32]> {
    None
}

/// Le prix de déclarer normale une alerte d'agent d'IA du veilleur (`veilleur|agent|<agent>|<suite>`, voir
/// `veilleur::juger_agent`), ou une clé exacte de rançongiciel (plus de gel ni d'arrêt) : ce qui se taira avec elle,
/// dit là où la personne décide. `None` : une autre alerte, ou une qui ne se déclare pas normale (`jamais_normale`).
/// Le bilan ne lit pas cette liste : il montre encore l'agent s'il tourne pendant un bilan (`chasse::juger_agents`).
fn prix(cle: &str) -> Option<String> {
    if jamais_normale(cle) {
        return None;
    }
    if let Some(e) = cle.strip_prefix(RANCON).and_then(exact) {
        return Some(if e.script.is_some() {
            trf!(
                "Prix : ce programme exact et ce script, tant qu'ils restent inchangés, ne seront plus arrêtés pendant {DUREE_JOURS} jours, même s'ils chiffrent vos fichiers ; sous la protection active, ils sont seulement gelés un instant le temps de relire leur clé (un travail lancé d'un terminal y passe en arrière-plan). S'il lance un autre programme, la lignée est alertée comme un rançongiciel et, sous la protection active, gelée puis arrêtée et mise en quarantaine.",
                "Cost: this exact program and this script, as long as they stay unchanged, will no longer be stopped for {DUREE_JOURS} days, even if they encrypt your files; under active protection, they are only frozen for a moment while their key is read again (a job started from a terminal goes to the background). If it starts another program, the lineage is alerted as ransomware and, under active protection, frozen then stopped and quarantined."
            )
        } else {
            trf!(
                "Prix : ce programme exact, tant qu'il reste inchangé, ne sera plus arrêté pendant {DUREE_JOURS} jours, même s'il chiffre vos fichiers ; sous la protection active, il est seulement gelé un instant le temps de relire sa clé (un travail lancé d'un terminal y passe en arrière-plan). S'il lance un autre programme, la lignée est alertée comme un rançongiciel et, sous la protection active, gelée puis arrêtée et mise en quarantaine.",
                "Cost: this exact program, as long as it stays unchanged, will no longer be stopped for {DUREE_JOURS} days, even if it encrypts your files; under active protection, it is only frozen for a moment while its key is read again (a job started from a terminal goes to the background). If it starts another program, the lineage is alerted as ransomware and, under active protection, frozen then stopped and quarantined."
            )
        });
    }
    let (agent, suite) = cle.strip_prefix("veilleur|agent|")?.split_once('|')?;
    let agent = affichable(agent);
    let forme = match suite {
        "-" => tr!(
            "sans installeur vu dans sa lignée",
            "with no installer seen in its lineage"
        )
        .to_string(),
        "non-verifie" => tr!(
            "aux arguments non vérifiés, sans installeur vu",
            "with unchecked arguments, no installer seen"
        )
        .to_string(),
        autre => match autre.strip_suffix("|non-verifie") {
            Some(installeurs) => trf!(
                "aux arguments non vérifiés sous {}",
                "with unchecked arguments under {}",
                affichable(installeurs)
            ),
            None => trf!("sous {}", "under {}", affichable(autre)),
        },
    };
    Some(trf!(
        "Prix : tout lancement de {agent} {forme} se taira {DUREE_JOURS} jours, un paquet piégé qui passe par le même chemin aussi ; le bilan le montre encore s'il tourne pendant un bilan.",
        "Cost: every start of {agent} {forme} will be silent for {DUREE_JOURS} days, a booby-trapped package taking the same path too; the check still shows it if it runs during a check."
    ))
}

/// Les choix gardés : une alerte d'agent ou de rançongiciel à déclarer normale (`prix`) ne l'est que si
/// `confirmer(cle, prix)` le dit, une qui ne se déclare pas normale (`jamais_normale`) jamais ; un oubli, ou une autre
/// alerte, passe tel quel.
fn confirmes(
    faits: Vec<(String, Option<Normale>)>,
    mut confirmer: impl FnMut(&str, &str) -> bool,
) -> Vec<(String, Option<Normale>)> {
    faits
        .into_iter()
        .filter(|(cle, choix)| match (choix, prix(cle)) {
            (Some(_), _) if jamais_normale(cle) => false,
            (Some(_), Some(p)) => confirmer(cle, &p),
            _ => true,
        })
        .collect()
}

/// La confirmation à part du prix d'une alerte d'agent ou de rançongiciel : seule « Oui » la retient ; Échap, Entrée,
/// une fin de lecture ou une autre réponse : rien ne change pour elle. Elle montre ce que la clé désigne (`concerne` :
/// pour un rançongiciel, le programme et le script avec leur empreinte), puis le prix ; pas le titre de l'alerte, lu
/// dans un journal que tout programme du compte peut écrire.
fn confirmer_le_prix(cle: &str, prix: &str) -> bool {
    use crate::selection::{Ligne, choisir_sans_defaut};
    let oui = tr!("o", "y");
    // Ce que la clé désigne et le prix DANS le menu : imprimés avant, ils disparaîtraient quand le menu se dessine.
    let mut lignes = vec![Ligne::Texte(String::new())];
    lignes.extend(
        lignes_concerne(cle, LARGEUR - 2)
            .into_iter()
            .chain(envelopper(prix, LARGEUR - 2))
            .map(|l| Ligne::Texte(format!("  {l}"))),
    );
    lignes.extend([
        Ligne::Texte(String::new()),
        Ligne::choix(
            oui,
            tr!("Oui, la déclarer normale", "Yes, declare it normal"),
            tr!("ce prix accepté", "this cost accepted"),
        ),
        Ligne::choix("↵", tr!("Non", "No"), tr!("rien ne change", "nothing changes")),
        Ligne::Texte(String::new()),
    ]);
    let r = choisir_sans_defaut(
        &lignes,
        tr!(
            "\n  Déclarer normale ? o (oui) ou Entrée (non) : ",
            "\n  Declare it normal? y (yes) or Enter (no): "
        ),
        "↵",
        tr!("non", "no"),
    );
    // Échap ou ← disent « non » ici, pas « revenir » : la suite (« Non retenue », VOS CHOIX) s'affiche, et la pause
    // du menu doit rester pour la lire.
    crate::ui::noter_retour(false);
    let retenue = r.is_some_and(|r| r == oui || crate::langue::oui(&r));
    if !retenue {
        afficher_aligne(
            "  ",
            tr!("Non retenue : elle alerte toujours.", "Not saved: it still alerts."),
            2,
            GRIS,
        );
    }
    retenue
}

/// Les choix du menu sur la liste : `Some` la déclare normale, `None` l'oublie.
fn appliquer(n: &mut Normales, faits: &[(String, Option<Normale>)]) {
    for (cle, choix) in faits {
        match choix {
            Some(a) => {
                n.alertes.insert(cle.clone(), a.clone());
            }
            None => {
                n.alertes.remove(cle);
            }
        }
    }
}

/// Le choix va au journal des événements (`Some(titre)` : déclarée normale ; `None` : oubliée) : une alerte qui
/// cesse de sonner a sa raison datée, à côté des alertes qu'elle tait.
fn noter_au_journal(cle: &str, titre: Option<&str>) {
    use crate::modele::evenement::{Evenement, Genre, Source};
    let quoi = match titre {
        Some(t) => Genre::Normale { titre: t.to_string() },
        None => Genre::NormaleOubliee,
    };
    crate::modele::journal::noter(Evenement::nouveau(Source::Utilisateur, quoi).cle(Some(cle)));
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    fn normale(le: &str) -> Normale {
        Normale {
            genre: "veilleur".into(),
            titre: "Vanguard : programme suspect lancé".into(),
            texte: "« outil » (PID 4242) lancé depuis /tmp".into(),
            le: le.into(),
        }
    }

    /// Le prix d'une alerte d'agent du veilleur nomme l'agent et ses installeurs, les 90 jours et le paquet piégé ;
    /// une autre alerte n'en a pas. Sans confirmation, une alerte d'agent n'est pas retenue ; un oubli et une autre
    /// alerte passent tels quels.
    #[test]
    fn prix_d_une_alerte_d_agent() {
        let p = prix("veilleur|agent|Claude Code|npx+pip").unwrap();
        assert!(
            p.contains("Claude Code sous npx+pip") && p.contains("90 jours") && p.contains("paquet piégé"),
            "{p}"
        );
        assert!(p.contains("le bilan le montre encore"), "{p}");
        assert!(
            prix("veilleur|agent|Claude Code|npm|non-verifie")
                .unwrap()
                .contains("non vérifiés sous npm")
        );
        assert_eq!(prix("veilleur|dossier temporaire|/tmp/a"), None);
        assert_eq!(prix("blocage|agent|x|y"), None);
        let faits = || {
            vec![
                (
                    "veilleur|agent|Claude Code|npx".to_string(),
                    Some(normale("2026-12-01")),
                ),
                (
                    "veilleur|programme suspect|/tmp/a".to_string(),
                    Some(normale("2026-12-01")),
                ),
                ("veilleur|agent|Gemini CLI|npm".to_string(), None),
            ]
        };
        let mut vus = Vec::new();
        let gardes = confirmes(faits(), |_, p| {
            vus.push(p.to_string());
            false
        });
        assert_eq!(vus.len(), 1, "une seule confirmation : l'alerte d'agent à taire");
        let cles: Vec<&str> = gardes.iter().map(|(c, _)| c.as_str()).collect();
        assert_eq!(
            cles,
            ["veilleur|programme suspect|/tmp/a", "veilleur|agent|Gemini CLI|npm"]
        );
        assert_eq!(confirmes(faits(), |_, _| true).len(), 3);
    }

    /// Une alerte d'agent à la lignée non lue (ses deux formes) ne se déclare pas normale : visible parmi les
    /// récentes, même avec une normale posée à la main pour elle, mais sans numéro ni prix, et jamais retenue, même
    /// « confirmée » ; une normale posée à la main ne la tait pas. L'alerte d'agent sous npx, elle, reste proposée.
    #[test]
    fn lignee_non_lue_jamais_normale() {
        let lignee = "veilleur|agent|Claude Code|lignee-non-lue";
        let deux = "veilleur|agent|Claude Code|non-verifie|lignee-non-lue";
        let npx = "veilleur|agent|Claude Code|npx";
        let ligne = |cle: &str| crate::reseau::tableau::Alerte {
            gravite: None,
            date: "2026-12-10 10:00:00".into(),
            genre: "veilleur".into(),
            titre: "t".into(),
            texte: cle.into(),
            cle: Some(cle.into()),
        };
        let journal = vec![ligne(npx), ligne(lignee), ligne(deux)];
        let jour = NaiveDate::parse_from_str("2026-12-11", "%Y-%m-%d").unwrap();
        let mut n = Normales::default();
        n.alertes.insert(lignee.into(), normale("2026-12-10"));
        n.alertes.insert(deux.into(), normale("2026-12-10"));
        assert!(!est_normale_dans(&n, lignee, jour) && !est_normale_dans(&n, deux, jour));
        let r = recentes(&journal, &n, jour);
        assert_eq!(r.len(), 3, "visibles : {r:?}");
        let p: Vec<&str> = proposees(&r).iter().filter_map(|a| a.cle.as_deref()).collect();
        assert_eq!(p, [npx]);
        assert_eq!((prix(lignee), prix(deux)), (None, None));
        let faits = [lignee, deux, npx]
            .iter()
            .map(|c| ((*c).to_string(), Some(normale("2026-12-11"))))
            .collect();
        let gardes: Vec<String> = confirmes(faits, |_, _| true).into_iter().map(|(c, _)| c).collect();
        assert_eq!(gardes, [npx]);
    }

    /// Un choix vaut 90 jours, pour sa clé seulement ; daté du futur (horloge reculée, fichier retouché), il ne
    /// vaut rien.
    #[test]
    fn un_choix_vaut_90_jours_pour_sa_cle() {
        let mut n = Normales::default();
        n.alertes
            .insert(cle_veilleur("dossier temporaire|/tmp/outil"), normale("2026-10-01"));
        let jour = |t| NaiveDate::parse_from_str(t, "%Y-%m-%d").unwrap();
        let cle = cle_veilleur("dossier temporaire|/tmp/outil");
        assert!(est_normale_dans(&n, &cle, jour("2026-10-23")));
        assert!(!est_normale_dans(&n, &cle, jour("2026-12-30")));
        assert!(!est_normale_dans(
            &n,
            &cle_veilleur("dossier temporaire|/tmp/outil2"),
            jour("2026-10-23")
        ));
        n.alertes
            .insert(cle_blocage("connexion:203.0.113.7"), normale("2027-01-01"));
        assert!(!est_normale_dans(
            &n,
            &cle_blocage("connexion:203.0.113.7"),
            jour("2026-10-23")
        ));
    }

    /// Déclarée normale, puis la liste réécrite hors de Vanguard : plus rien n'est tu, et une nouvelle déclaration
    /// n'écrase pas la liste en silence. Dans un dossier à lui : falsifiée dans le dossier commun des essais, elle
    /// faisait échouer au hasard ceux qui tournaient en même temps (la quarantaine, sous Wine).
    #[test]
    fn liste_falsifiee_ne_tait_rien() {
        let d = crate::protection::isoler::dossier_jetable().unwrap();
        let cle = cle_blocage("connexion:198.51.100.77");
        declarer_dans(&d, &cle, "blocage", "Vanguard a bloqué une menace", "x").unwrap();
        assert!(est_normale_de(&d, &cle));
        let chemin = d.join(crate::sceau::NORMALES);
        let mut texte = std::fs::read_to_string(&chemin).unwrap();
        texte.push(' ');
        std::fs::write(&chemin, texte).unwrap();
        assert!(!est_normale_de(&d, &cle));
        assert!(declarer_dans(&d, &cle_blocage("autre"), "blocage", "t", "x").is_err());
        enregistrer_vers(&d, &Normales::default()).unwrap();
        assert!(!est_normale_de(&d, &cle));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Correction n° 2 de la 0.94, n3 : la remise à zéro prend `VERROU` comme toute écriture. Verrou impossible à
    /// prendre (un dossier à sa place) : rien n'est écrit, la liste falsifiée le reste et rien n'est tu.
    #[test]
    fn remise_a_zero_sous_le_verrou() {
        let d = crate::protection::isoler::dossier_jetable().unwrap();
        let cle = cle_blocage("connexion:198.51.100.78");
        declarer_dans(&d, &cle, "blocage", "t", "x").unwrap();
        let chemin = d.join(crate::sceau::NORMALES);
        let mut texte = std::fs::read_to_string(&chemin).unwrap();
        texte.push(' ');
        std::fs::write(&chemin, &texte).unwrap();
        std::fs::remove_file(d.join(VERROU)).unwrap();
        std::fs::create_dir(d.join(VERROU)).unwrap();
        assert!(remettre_a_zero_dans(&d).is_err());
        assert_eq!(
            std::fs::read_to_string(&chemin).unwrap(),
            texte,
            "écrite sans le verrou"
        );
        std::fs::remove_dir(d.join(VERROU)).unwrap();
        assert!(remettre_a_zero_dans(&d).unwrap());
        assert!(charger_de(&d).unwrap().alertes.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Relecture 0.94, S-3 : la question posée sur une liste falsifiée, un autre Vanguard la remet à zéro et une
    /// déclaration suit (une sortie de quarantaine) ; le « o » tardif relit sous le verrou et n'efface rien.
    #[test]
    fn remise_a_zero_tardive_n_efface_rien() {
        let d = crate::protection::isoler::dossier_jetable().unwrap();
        let cle = cle_blocage("connexion:198.51.100.79");
        declarer_dans(&d, &cle_blocage("connexion:198.51.100.80"), "blocage", "t", "x").unwrap();
        let chemin = d.join(crate::sceau::NORMALES);
        let mut texte = std::fs::read_to_string(&chemin).unwrap();
        texte.push(' ');
        std::fs::write(&chemin, &texte).unwrap();
        assert!(charger_de(&d).is_err());
        // L'autre Vanguard remet à zéro, puis une déclaration suit.
        assert!(remettre_a_zero_dans(&d).unwrap());
        declarer_dans(&d, &cle, "blocage", "t", "x").unwrap();
        // Le « o » tardif : rien écrit, la déclaration gardée.
        assert!(!remettre_a_zero_dans(&d).unwrap());
        assert!(est_normale_de(&d, &cle));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Deux Vanguard qui déclarent en même temps (le blocage en direct, une sortie de quarantaine) ne s'effacent pas :
    /// relue avant le verrou des sceaux, la liste de l'un était réécrite sans le choix de l'autre (vu sous Wine : la
    /// sortie de quarantaine oubliée, le fichier y serait retourné à la passe suivante). Sans compter sur le hasard
    /// d'une collision (8 fils × 10 la manquaient une fois sur deux, et dépassaient les 60 s du verrou sur un runner
    /// Windows lent) : l'essai tient le verrou comme un autre Vanguard, une déclaration doit l'attendre, et ce que
    /// l'autre écrit pendant ce temps reste.
    #[test]
    fn declarations_simultanees_toutes_gardees() {
        let d = crate::protection::isoler::dossier_jetable().unwrap();
        let (avant, pendant, apres) = (
            cle_blocage("essai:avant"),
            cle_blocage("essai:pendant"),
            cle_blocage("essai:apres"),
        );
        declarer_dans(&d, &avant, "blocage", "t", "x").unwrap();
        let autre = verrou(&d, "essai").unwrap();
        std::thread::scope(|s| {
            let declaration = s.spawn(|| declarer_dans(&d, &apres, "blocage", "t", "x"));
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(!declaration.is_finished(), "la déclaration n'a pas attendu le verrou");
            // L'autre Vanguard écrit, verrou tenu, ce qu'il a relu lui-même.
            let mut n = charger_de(&d).unwrap();
            n.alertes.insert(
                pendant.clone(),
                Normale {
                    genre: "blocage".into(),
                    titre: "t".into(),
                    texte: "x".into(),
                    le: aujourd_hui().format("%Y-%m-%d").to_string(),
                },
            );
            enregistrer_vers(&d, &n).unwrap();
            drop(autre);
            declaration.join().unwrap().unwrap();
        });
        let n = charger_de(&d).unwrap();
        for cle in [&avant, &pendant, &apres] {
            assert!(n.alertes.contains_key(cle), "déclaration perdue : {cle}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Le menu pose ses choix sur la liste relue au moment d'écrire, pas sur celle montrée avant la question : un
    /// choix déclaré ailleurs pendant qu'il attendait reste, celui qu'il oublie s'en va.
    #[test]
    fn choix_du_menu_poses_sur_la_liste_du_moment() {
        let d = crate::protection::isoler::dossier_jetable().unwrap();
        let (oubliee, venue) = (cle_blocage("essai:oubliee"), cle_blocage("essai:venue-entre-temps"));
        declarer_dans(&d, &oubliee, "blocage", "t", "x").unwrap();
        declarer_dans(&d, &venue, "blocage", "t", "x").unwrap();
        let faits = vec![
            (oubliee.clone(), None),
            (cle_veilleur("essai:choisie"), Some(normale("2026-11-11"))),
        ];
        sous_verrou(&d, "essai", |n| appliquer(n, &faits)).unwrap();
        let n = charger_de(&d).unwrap();
        assert!(!n.alertes.contains_key(&oubliee));
        assert!(n.alertes.contains_key(&venue));
        assert!(n.alertes.contains_key(&cle_veilleur("essai:choisie")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Les alertes récentes proposées : une par clé, sans celles qui n'en ont pas ni celles déjà normales.
    #[test]
    fn alertes_recentes_a_declarer() {
        let ligne = |date: &str, cle: Option<&str>| crate::reseau::tableau::Alerte {
            gravite: None,
            date: date.into(),
            genre: "veilleur".into(),
            titre: "t".into(),
            texte: date.into(),
            cle: cle.map(str::to_string),
        };
        let journal = vec![
            ligne("2026-08-01 10:00:00", Some("veilleur|vieille")),
            ligne("2026-10-20 10:00:00", Some("veilleur|a")),
            ligne("2026-10-21 10:00:00", None),
            ligne("2026-10-22 10:00:00", Some("veilleur|a")),
            ligne("2026-10-22 11:00:00", Some("veilleur|deja")),
        ];
        let mut n = Normales::default();
        n.alertes.insert("veilleur|deja".into(), normale("2026-10-22"));
        let jour = NaiveDate::parse_from_str("2026-10-23", "%Y-%m-%d").unwrap();
        let r = recentes(&journal, &n, jour);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].texte, "2026-10-22 10:00:00");
    }

    /// Une ligne ajoutée au journal par un programme du compte : genre « veilleur », titre anodin, mais la clé d'un
    /// blocage. Elle n'est pas proposée, sans quoi la déclarer normale ferait taire le blocage de ce programme.
    #[test]
    fn alerte_dont_le_genre_n_est_pas_celui_de_sa_cle_pas_proposee() {
        let ligne = |genre: &str, cle: &str| crate::reseau::tableau::Alerte {
            gravite: None,
            date: "2026-10-22 10:00:00".into(),
            genre: genre.into(),
            titre: "Mise à jour de Firefox".into(),
            texte: cle.into(),
            cle: Some(cle.into()),
        };
        let journal = vec![
            ligne("veilleur", "blocage|programme:/tmp/x"),
            ligne("autre", "veilleur|dossier temporaire|/tmp/y"),
            ligne("blocage", "blocage|connexion:203.0.113.7"),
            ligne("botnet", "veilleur|203.0.113.8:443"),
            // La confiance à un fichier certain se tape au menu des gestes, jamais depuis le journal.
            ligne("blocage", "blocage|confiance|abcdef"),
        ];
        let jour = NaiveDate::parse_from_str("2026-10-23", "%Y-%m-%d").unwrap();
        let r = recentes(&journal, &Normales::default(), jour);
        let cles: Vec<&str> = r.iter().filter_map(|a| a.cle.as_deref()).collect();
        assert_eq!(cles, ["veilleur|203.0.113.8:443", "blocage|connexion:203.0.113.7"]);
        assert_eq!(
            concerne("blocage|x\x1b[2Jy"),
            [format!("Concerne : {}", affichable("blocage|x\x1b[2Jy"))]
        );
        assert!(concerne(&"a".repeat(400))[0].ends_with('…'));
    }

    /// ES-1 A : la forme des clés de rançongiciel. Un chemin choisi par le programme (« | », « % ») ne fabrique jamais
    /// un autre champ ; seule une clé exacte se déclare normale ; chaque autre forme dit pourquoi ; le blocage retrouve
    /// le programme (ou le numéro) sous chaque forme, une clé d'avant la 0.109 comprise.
    #[test]
    fn cles_de_rancongiciel() {
        let (e, f) = ([0xab; 32], [0x01; 32]);
        let piege = "/tmp/a|sha256:0000|%7C";
        assert_eq!(decoder_chemin(&coder_chemin(piege)).as_deref(), Some(piege));
        assert_eq!(decoder_chemin("/tmp/a%41"), None);
        assert_eq!(decoder_chemin("/tmp/a|b"), None);
        let seul = objet_rancon_exact(piege, &e, None);
        let script = objet_rancon_exact("/usr/bin/python3.13", &e, Some(("/home/alice/chiffrer.py", &f)));
        assert_eq!(objet_designe(&seul), piege);
        assert_eq!(objet_designe(&script), "/usr/bin/python3.13");
        for o in [&seul, &script] {
            assert_eq!(rancon_non_exacte(&format!("{RANCON}{o}")), None, "{o}");
        }
        assert_eq!(seul.matches('|').count(), 1, "{seul}");
        let non_lies = [
            (
                objet_rancon_non_lie(NonLie::Efface, "/tmp/outil"),
                "/tmp/outil",
                NonLie::Efface.pourquoi(),
            ),
            (
                objet_rancon_non_lie(NonLie::Illisible, "pid:42"),
                "pid:42",
                NonLie::Illisible.pourquoi(),
            ),
            (
                objet_rancon_non_lie(NonLie::Script, "/usr/bin/bash"),
                "/usr/bin/bash",
                NonLie::Script.pourquoi(),
            ),
            (
                objet_rancon_non_lie(NonLie::Porteur, "/usr/lib/ld-linux-x86-64.so.2"),
                "/usr/lib/ld-linux-x86-64.so.2",
                NonLie::Porteur.pourquoi(),
            ),
        ];
        for (o, designe, pourquoi) in &non_lies {
            assert_eq!(objet_designe(o), *designe);
            assert_eq!(rancon_non_exacte(&format!("{RANCON}{o}")), Some(*pourquoi));
        }
        for vieille in [
            "/usr/bin/python3",
            "pid:42",
            "rafale",
            "non-lie|inconnue|/x",
            "/x|sha256:ab",
        ] {
            let cle = format!("{RANCON}{vieille}");
            assert!(jamais_normale(&cle), "{cle}");
            assert_eq!(objet_designe(vieille), vieille);
        }
        let jour = NaiveDate::parse_from_str("2026-12-11", "%Y-%m-%d").unwrap();
        let mut n = Normales::default();
        let (exacte, vieille) = (format!("{RANCON}{script}"), format!("{RANCON}/usr/bin/python3.13"));
        n.alertes.insert(exacte.clone(), normale("2026-12-10"));
        n.alertes.insert(vieille.clone(), normale("2026-12-10"));
        assert!(est_normale_dans(&n, &exacte, jour));
        assert!(
            !est_normale_dans(&n, &vieille, jour),
            "un vieux choix sur l'interpréteur tait encore"
        );
    }

    /// ES-1 A : à l'écran, une alerte de rançongiciel non exacte est montrée sans numéro, avec sa raison ; l'exacte est
    /// proposée.
    #[test]
    fn rancongiciel_non_exact_montre_sans_numero() {
        let ligne = |cle: String| crate::reseau::tableau::Alerte {
            gravite: None,
            date: "2026-12-10 10:00:00".into(),
            genre: "rancongiciel".into(),
            titre: "t".into(),
            texte: "x".into(),
            cle: Some(cle),
        };
        let exacte = format!("{RANCON}{}", objet_rancon_exact("/usr/bin/outil", &[7; 32], None));
        let script = format!("{RANCON}{}", objet_rancon_non_lie(NonLie::Script, "/usr/bin/bash"));
        let jour = NaiveDate::parse_from_str("2026-12-11", "%Y-%m-%d").unwrap();
        let r = recentes(
            &[ligne(exacte.clone()), ligne(script.clone())],
            &Normales::default(),
            jour,
        );
        assert_eq!(r.len(), 2);
        let p: Vec<&str> = proposees(&r).iter().filter_map(|a| a.cle.as_deref()).collect();
        assert_eq!(p, [exacte.as_str()]);
        assert_eq!(pourquoi_jamais_normale(&script), NonLie::Script.pourquoi());
        assert_eq!(
            concerne(&exacte),
            [
                "Concerne : veilleur | rancongiciel, programme exact",
                "Programme : sha256:070707070707… · /usr/bin/outil"
            ]
        );
        let faits = vec![(script, Some(normale("2026-12-11")))];
        assert_eq!(confirmes(faits, |_, _| true), []);
    }

    /// ES-1 passe 2 (cles-8, textes-01, textes-08) : une clé exacte se montre un champ par ligne, chemin entier ; un
    /// script de 120 caractères garde son nom et son empreinte, un programme de plus de 200 caractères est coupé au
    /// milieu, la fin gardée.
    #[test]
    fn rancongiciel_exact_montre_ligne_par_ligne() {
        let script = format!("/home/alice/{}/sauvegarde-chiffree.py", "d".repeat(85));
        assert_eq!(script.chars().count(), 120);
        let programme = format!("/opt/{}/chiffreur", "p".repeat(220));
        let cle = format!(
            "{RANCON}{}",
            objet_rancon_exact(&programme, &[1; 32], Some((&script, &[2; 32])))
        );
        let lignes = concerne(&cle);
        assert_eq!(lignes.len(), 3, "{lignes:?}");
        assert_eq!(lignes[2], format!("Script : sha256:020202020202… · {script}"));
        assert!(lignes[1].starts_with("Programme : sha256:010101010101… · /opt/ppp") && lignes[1].contains("…pppp"));
        assert!(lignes[1].ends_with("/chiffreur"), "{}", lignes[1]);
        // Un sosie de « | » dans un chemin reste dans sa ligne.
        let sosie = format!(
            "{RANCON}{}",
            objet_rancon_exact("/tmp/a\u{2502} script:/home/alice/x.py", &[3; 32], None)
        );
        assert_eq!(concerne(&sosie).len(), 2);
    }

    /// ES-1 passe 3 (choix-1) : un chemin montré avant de le déclarer normal ne cache rien : un sélecteur de variante,
    /// une espace insécable ou le sélecteur des émojis devient « � » ; « sauvegarde<U+FE00>.py » ne se montre plus
    /// comme « sauvegarde.py ».
    #[test]
    fn chemin_montre_strict() {
        let vrai = "/home/alice/sauvegarde.py";
        for piege in [
            "/home/alice/sauvegarde\u{FE00}.py",
            "/home/alice/sauvegarde\u{FE0F}.py",
            "/home/alice/sauve\u{00A0}garde.py",
            "/home/alice/sauvegarde\u{200B}.py",
            // ES-1 passe 4 (choix-1) : une espace ordinaire finale, le chemin étant le dernier champ de sa ligne.
            "/home/alice/sauvegarde.py ",
            "/home/alice/sauvegarde.py   ",
        ] {
            let montre = chemin_montre(piege);
            assert_ne!(montre, chemin_montre(vrai), "{piege:?} se montre comme le vrai");
            assert!(montre.contains('\u{FFFD}'), "{montre:?}");
            let cle = format!(
                "{RANCON}{}",
                objet_rancon_exact("/usr/bin/python3", &[1; 32], Some((piege, &[2; 32])))
            );
            assert!(
                lignes_concerne(&cle, LARGEUR - 5)
                    .iter()
                    .any(|l| l.contains('\u{FFFD}')),
                "{piege:?}"
            );
        }
        assert_eq!(
            chemin_montre("/home/alice/École/outil.py"),
            "/home/alice/École/outil.py"
        );
    }

    /// ES-1 passe 3 (choix-2) : un dossier nommé « sauvegarde.py · sha256:… » suivi d'espaces ne fabrique pas une
    /// fausse fin de champ : l'empreinte vient avant le chemin, et chaque suite d'un chemin coupé commence par « ↳ ».
    #[test]
    fn faux_champ_dans_un_chemin() {
        let faux = format!(
            "/home/alice/sauvegarde.py · sha256:9f2c41d07a3b…{}/x.py",
            " ".repeat(40)
        );
        let cle = format!(
            "{RANCON}{}",
            objet_rancon_exact("/usr/bin/python3", &[1; 32], Some((&faux, &[2; 32])))
        );
        let lignes = lignes_concerne(&cle, LARGEUR - 5);
        let debut = lignes
            .iter()
            .position(|l| l.starts_with("Script : "))
            .expect("pas de ligne Script");
        assert!(
            lignes[debut].starts_with("Script : sha256:020202020202… · /home/alice/sauvegarde.py"),
            "{lignes:#?}"
        );
        assert!(
            lignes.len() > debut + 1,
            "le chemin piégé tient sur une ligne : {lignes:#?}"
        );
        for l in &lignes[debut + 1..] {
            assert!(l.starts_with("↳ "), "suite de chemin sans marque : {l:?}");
        }
        assert!(
            lignes.iter().all(|l| crate::ui::largeur_affichee(l) <= LARGEUR - 5),
            "{lignes:#?}"
        );
    }

    /// ES-1 passe 2 (textes-02) : déclarer normale une clé exacte de rançongiciel a son prix (plus de gel ni d'arrêt),
    /// et passe par la confirmation à part.
    #[test]
    fn rancongiciel_exact_a_son_prix() {
        let seul = format!("{RANCON}{}", objet_rancon_exact("/usr/bin/outil", &[7; 32], None));
        let script = format!(
            "{RANCON}{}",
            objet_rancon_exact("/usr/bin/python3", &[7; 32], Some(("/home/alice/s.py", &[8; 32])))
        );
        for cle in [&seul, &script] {
            let p = prix(cle).expect("pas de prix");
            assert!(
                (p.contains("ne seront plus arrêtés") && p.contains("gelés un instant"))
                    || (p.contains("ne sera plus arrêté") && p.contains("gelé un instant")),
                "{p}"
            );
            // ES-1 passe 4 (choix-4) : une lignée mêlée est arrêtée et mise en quarantaine, pas « reste gelée ».
            assert!(
                p.contains("arrêtée et mise en quarantaine") && !p.contains("reste gelé"),
                "{p}"
            );
            let faits = vec![(cle.clone(), Some(normale("2026-12-11")))];
            assert_eq!(confirmes(faits.clone(), |_, _| false), [], "retenue sans confirmation");
            // La confirmation reçoit la clé, pour montrer le programme et le script, pas le titre du journal.
            assert_eq!(confirmes(faits, |c, _| c == cle.as_str()).len(), 1);
        }
    }

    /// ES-1 passe 2 (cles-6) : avant d'être déclarée, une clé exacte se relit à ses chemins ; une alerte forgée (le
    /// vrai chemin, une autre empreinte) ou un fichier parti est refusé.
    #[cfg(target_os = "linux")]
    #[test]
    fn rancongiciel_relu_avant_le_choix() {
        let d = crate::essais::Jetable::nouveau("normales-relu");
        let (p, s) = (d.join("outil"), d.join("voulu.py"));
        std::fs::write(&p, "programme").unwrap();
        std::fs::write(&s, "script").unwrap();
        let (p, s) = (p.canonicalize().unwrap(), s.canonicalize().unwrap());
        let h =
            |f: &std::path::Path| crate::protection::empreintes::sha256_de(std::fs::File::open(f).unwrap()).unwrap();
        let (hp, hs) = (h(&p), h(&s));
        let cle = |hs: &[u8; 32]| {
            format!(
                "{RANCON}{}",
                objet_rancon_exact(&p.to_string_lossy(), &hp, Some((&s.to_string_lossy(), hs)))
            )
        };
        assert!(encore_la(&cle(&hs), empreinte_au_chemin));
        assert!(
            !encore_la(&cle(&[0xab; 32]), empreinte_au_chemin),
            "alerte forgée retenue"
        );
        assert!(encore_la("veilleur|203.0.113.8:443", empreinte_au_chemin));
        std::fs::remove_file(&s).unwrap();
        assert!(!encore_la(&cle(&hs), empreinte_au_chemin), "script parti, choix retenu");
    }

    /// Un outil de chiffrement voulu, alerté par la veille des fichiers : son alerte (genre « rancongiciel », clé du
    /// veilleur) se propose ; la même clé sous le genre « blocage » reste écartée.
    #[test]
    fn alerte_rancongiciel_du_veilleur_proposee() {
        let ligne = |genre: &str| crate::reseau::tableau::Alerte {
            gravite: None,
            date: "2026-10-22 10:00:00".into(),
            genre: genre.into(),
            titre: "t".into(),
            texte: genre.into(),
            cle: Some("veilleur|rancongiciel|/home/user/outil".into()),
        };
        let jour = NaiveDate::parse_from_str("2026-10-23", "%Y-%m-%d").unwrap();
        let r = recentes(&[ligne("rancongiciel")], &Normales::default(), jour);
        assert_eq!(r.len(), 1);
        let r = recentes(&[ligne("blocage")], &Normales::default(), jour);
        assert_eq!(r.len(), 0);
    }

    /// Une alerte des journaux de Windows se propose, sous son genre seulement ; une critique jamais (le résultat ne
    /// la tait pas : la proposer tromperait).
    #[test]
    fn alerte_des_journaux_de_windows_proposee_sauf_critique() {
        use crate::risk::Niveau;
        let ligne = |genre: &str, cle: &str, gravite: Niveau| crate::reseau::tableau::Alerte {
            gravite: Some(gravite),
            date: "2026-10-22 10:00:00".into(),
            genre: genre.into(),
            titre: "EVT-SRV-001 : alerte".into(),
            texte: cle.into(),
            cle: Some(cle.into()),
        };
        let jour = NaiveDate::parse_from_str("2026-10-23", "%Y-%m-%d").unwrap();
        let journal = vec![
            ligne("evenements", "evenements|EVT-SRV-001|x|c:\\temp\\x.exe", Niveau::Eleve),
            ligne("evenements", "evenements|EVT-EFF-001|security|1", Niveau::Critique),
            ligne("veilleur", "evenements|EVT-ADM-001|alice", Niveau::Eleve),
        ];
        let r = recentes(&journal, &Normales::default(), jour);
        let cles: Vec<&str> = r.iter().filter_map(|a| a.cle.as_deref()).collect();
        assert_eq!(cles, ["evenements|EVT-SRV-001|x|c:\\temp\\x.exe"]);
    }
}
