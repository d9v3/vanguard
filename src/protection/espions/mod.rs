//! Logiciels espions : en ai-je un ? Les signes qu'un ordinateur est épié par quelqu'un de l'entourage : connexions
//! et noms demandés vers les serveurs et sites des logiciels espions connus (liste d'Échap, CC-BY 4.0), logiciels de
//! surveillance connus installés ou en marche, et ce que chaque système laisse voir des programmes qui lisent le
//! clavier (Linux : /dev/input). Lecture seule : rien n'est retiré ni
//! bloqué, car celui qui a posé le logiciel peut le voir disparaître ; l'écran le dit, avec qui appeler.
//!
//! Ce qui n'a pas pu être vérifié est dit et compté : le verdict n'est jamais « aucun logiciel espion », seulement
//! « aucun signe parmi ce qui a été vérifié ». Un logiciel de prise de contrôle à distance est renvoyé à « Mon
//! ordinateur est-il contrôlé ? ».

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

#[cfg(any(target_os = "linux", test))]
mod clavier;
mod connus;
mod echap;
pub(crate) mod resultat;
#[cfg(windows)]
mod windows;

use std::collections::BTreeSet;
use std::time::Duration;

use echap::{Genre, Indicateurs};
// Les canaris de la veille de nuit relisent la vraie liste par ce lecteur-ci.
#[cfg(test)]
pub(crate) use echap::{comptes as echap_comptes, demande as echap_demande};

use crate::machine::{Constat, alerte, impossible, ok};
use crate::protection::sortantes::ConnexionVue;
use crate::risk::Niveau;
use crate::ui::*;

const CAT: &str = "Logiciels espions";
/// Le bilan ne télécharge rien : il se sert de la copie d'Échap gardée par l'écran, si elle a moins d'une semaine.
const AGE_BILAN: Duration = Duration::from_hours(7 * 24);

/// Les navigateurs : un site de logiciel espion ouvert dans l'un d'eux peut être une simple visite (un article, une
/// recherche) ; le même serveur joint par un autre programme est bien plus grave.
const NAVIGATEURS: &[&str] = &[
    "firefox",
    "librewolf",
    "chrome",
    "chromium",
    "msedge",
    "brave",
    "vivaldi",
    "opera",
    "safari",
    "zen",
    "floorp",
    "epiphany",
];

/// Où une trouvaille est montrée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Section {
    /// Serveurs et sites de la liste d'Échap.
    Indicateurs,
    /// Logiciels de surveillance connus.
    Programmes,
    /// Ce qui est propre au système : lecteurs du clavier.
    Systeme,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Trouvaille {
    pub niveau: Niveau,
    pub section: Section,
    /// Ce qui a été trouvé (« Spyrix : logiciel vendu pour épier »).
    pub quoi: String,
    /// Où (« en cours : spyrix.exe (pid 12) ») ; une trouvaille vue à plusieurs endroits les garde tous.
    pub ou: Vec<String>,
    /// Ce qui a été trouvé, sans langue ni numéro de processus (« programme:Spyrix », « module:kl ») : l'objet du
    /// constat, qui le reconnaît d'un bilan à l'autre.
    pub objet: String,
}

/// Seule une liste complète permet d'annoncer qu'aucun indicateur ne correspond.
#[derive(Debug, Default, PartialEq, Eq)]
enum LectureEchap {
    #[default]
    Absente,
    Partielle,
    Complete,
}

/// Tout ce que le relevé a vu.
#[derive(Debug, Default)]
pub(super) struct Releve {
    pub trouvailles: Vec<Trouvaille>,
    /// Ce qui ressemble à de la surveillance mais est normal (compositeur, OBS) : montré, jamais caché.
    pub reconnus: Vec<String>,
    pub non_verifies: Vec<String>,
    /// Remarques sans alerte (groupe input, session X11).
    pub notes: Vec<String>,
    /// Logiciels de prise de contrôle à distance vus : renvoyés à `distance.rs`.
    pub a_distance: BTreeSet<String>,
    /// Vérifications faites : sans aucune, le bilan dit « impossible », jamais « rien trouvé ».
    pub verifies: usize,
    /// Noms de programmes comparés aux listes.
    pub programmes_vus: usize,
    /// Les connexions en cours, puis la mémoire DNS, ont été comparées à la liste d'Échap : sans elles, aucune ligne
    /// verte ne dit « rien ne correspond ».
    pub connexions_lues: bool,
    pub dns_lu: bool,
    echap: LectureEchap,
    /// Une liste vide ne suffit pas si des processus sont cachés ou si X11 permet une autre lecture.
    pub clavier_verifie: bool,
}

/// Un nom peut être emprunté. Il ne prouve ni l'identité d'un logiciel ni son utilisation.
pub(super) fn texte_genre(s: &connus::Surveillance) -> String {
    match s.genre {
        connus::Genre::Espion => trf!(
            "{} : nom associé à un logiciel vendu pour épier",
            "{}: name associated with software sold to spy on people",
            s.nom
        ),
        connus::Genre::Parental => trf!(
            "{} : nom associé à un contrôle parental. Vérifiez si son installation était prévue.",
            "{}: name associated with parental controls. Check whether the installation was intended.",
            s.nom
        ),
        connus::Genre::Employeur => trf!(
            "{} : nom associé à la surveillance des employés. Vérifiez si son installation était prévue.",
            "{}: name associated with employee monitoring. Check whether the installation was intended.",
            s.nom
        ),
    }
}

/// Un logiciel espion nommé par la liste d'Échap.
pub(super) fn texte_echap(entree: &str) -> String {
    trf!(
        "{entree} : nom associé à un logiciel espion de la liste d'Échap",
        "{entree}: name associated with spyware on Échap's list"
    )
}

impl Releve {
    /// Une trouvaille ; vue déjà ailleurs (même section, même texte), elle gagne un lieu et garde le niveau le plus
    /// haut.
    pub(super) fn signe(&mut self, section: Section, niveau: Niveau, objet: &str, quoi: &str, ou: String) {
        if let Some(t) = self
            .trouvailles
            .iter_mut()
            .find(|t| t.section == section && t.quoi == quoi)
        {
            t.niveau = t.niveau.max(niveau);
            if !t.ou.contains(&ou) {
                t.ou.push(ou);
            }
            return;
        }
        self.trouvailles.push(Trouvaille {
            niveau,
            section,
            quoi: quoi.to_string(),
            ou: vec![ou],
            objet: objet.to_string(),
        });
    }

    pub(super) fn non_verifie(&mut self, raison: impl Into<String>) {
        let raison = raison.into();
        if !self.non_verifies.contains(&raison) {
            self.non_verifies.push(raison);
        }
    }

    pub(super) fn renvoyer(&mut self, nom: &str) {
        self.a_distance.insert(affichable(nom));
    }

    /// Un nom de programme (installé, processus, service, démarrage) comparé aux logiciels de surveillance connus,
    /// puis aux noms de la liste d'Échap. `actif` : en marche ou lancé au démarrage, plus grave que seulement installé.
    pub(super) fn programme(&mut self, nom: &str, ou: String, actif: bool, ind: Option<&Indicateurs>) {
        self.programmes_vus = self.programmes_vus.saturating_add(1);
        if crate::protection::distance::controle_a_distance(nom) {
            self.renvoyer(nom);
            return;
        }
        if let Some(s) = connus::reconnu(nom) {
            let niveau = if s.genre == connus::Genre::Espion && actif {
                Niveau::Eleve
            } else {
                Niveau::Moyen
            };
            self.signe(
                Section::Programmes,
                niveau,
                &format!("programme:{}", s.nom),
                &texte_genre(s),
                ou,
            );
        } else if let Some(entree) = ind.and_then(|i| i.produit(nom)) {
            let niveau = if actif { Niveau::Eleve } else { Niveau::Moyen };
            self.signe(
                Section::Programmes,
                niveau,
                &format!("echap:{entree}"),
                &texte_echap(entree),
                ou,
            );
        }
    }
}

/// Le verdict : au moins un signe élevé, sinon moyen, sinon rien parmi ce qui a été vérifié (avec le nombre de
/// points non vérifiés, jamais « sain »).
pub(super) fn juger(r: &Releve) -> (Option<Niveau>, String) {
    let pire = r.trouvailles.iter().map(|t| t.niveau).max();
    let texte = match pire {
        Some(n) if n >= Niveau::Eleve => {
            tr!("Signes sérieux d'un logiciel espion.", "Serious signs of spyware.").to_string()
        }
        Some(_) => tr!(
            "À regarder : rien de sûr, mais ces points méritent un coup d'œil.",
            "Worth a look: nothing certain, but check these."
        )
        .to_string(),
        None if r.verifies == 0 => tr!(
            "Impossible de vérifier la présence de logiciels espions.",
            "Could not check for spyware."
        )
        .to_string(),
        None => trf!(
            "Aucun signe parmi ce qui a été vérifié ({} point(s) non vérifié(s)).",
            "No sign among what was checked ({} item(s) not checked).",
            r.non_verifies.len()
        ),
    };
    (pire, texte)
}

fn style_verdict(r: &Releve, pire: Option<Niveau>) -> &'static str {
    match pire {
        Some(n) => couleur(n.max(Niveau::Moyen)),
        None if r.verifies > 0 && r.non_verifies.is_empty() => VERT,
        None => GRIS,
    }
}

/// Le programme d'une connexion est-il un navigateur ?
fn navigateur(c: &ConnexionVue) -> bool {
    let exe = c.chemin.as_deref().and_then(|c| c.rsplit(['/', '\\']).next());
    [c.programme.as_deref(), exe].into_iter().flatten().any(|n| {
        let bas = n.to_lowercase();
        NAVIGATEURS
            .iter()
            .any(|nav| crate::protection::distance::contient_mot(&bas, nav))
    })
}

/// Les connexions en cours vers une adresse de la liste. Un navigateur peut n'avoir ouvert qu'une page (moyen) ; un
/// autre programme, ou un programme d'un autre compte qu'on ne voit pas, parle au serveur lui-même (élevé).
fn connexions_espions(r: &mut Releve, ind: &Indicateurs, connexions: &[ConnexionVue]) {
    for c in connexions
        .iter()
        .filter(|c| crate::socle::adresses::sur_internet(c.distante))
    {
        let Some((entree, genre)) = ind.ip(c.distante) else {
            continue;
        };
        let quoi = match genre {
            Genre::Serveur => trf!(
                "connexion à un serveur de {entree} (logiciel espion)",
                "connection to a server of {entree} (spyware)"
            ),
            Genre::Site => trf!(
                "connexion à un site de {entree} (logiciel espion)",
                "connection to a site of {entree} (spyware)"
            ),
        };
        let adresse = std::net::SocketAddr::new(c.distante.to_canonical(), c.port);
        let (niveau, programme) = match (&c.programme, navigateur(c)) {
            (None, _) => (
                Niveau::Eleve,
                tr!("programme d'un autre compte", "program of another account").to_string(),
            ),
            (Some(p), true) => (Niveau::Moyen, crate::machine::chasse::nom_montre(p)),
            (Some(p), false) => (Niveau::Eleve, crate::machine::chasse::nom_montre(p)),
        };
        let pid = c.pid.map_or_default(|p| format!(" (pid {p})"));
        let objet = match genre {
            Genre::Serveur => format!("connexion-serveur:{entree}"),
            Genre::Site => format!("connexion-site:{entree}"),
        };
        r.signe(
            Section::Indicateurs,
            niveau,
            &objet,
            &quoi,
            format!("{programme}{pid} → {adresse}"),
        );
    }
}

/// Les noms demandés récemment (mémoire DNS) qui sont sur la liste : une demande peut précéder une connexion ou rester sans suite.
fn memoire_espions(r: &mut Releve, ind: &Indicateurs, noms: &[String]) {
    for n in noms {
        let Some((entree, genre)) = ind.nom(n) else {
            continue;
        };
        let quoi = match genre {
            Genre::Serveur => trf!(
                "demande DNS pour un serveur de {entree} (logiciel espion). La connexion reste à confirmer.",
                "DNS request for a server associated with {entree} (spyware). A connection is unconfirmed."
            ),
            Genre::Site => trf!(
                "demande DNS pour le site de vente ou le tableau de bord de {entree}. La visite reste à confirmer.",
                "DNS request for the sales site or dashboard of {entree}. A visit is unconfirmed."
            ),
        };
        let objet = match genre {
            Genre::Serveur => format!("nom-serveur:{entree}"),
            Genre::Site => format!("nom-site:{entree}"),
        };
        r.signe(
            Section::Indicateurs,
            Niveau::Moyen,
            &objet,
            &quoi,
            trf!("nom demandé : {}", "name asked: {}", affichable(n)),
        );
    }
}

/// Linux : les processus (nom court et exécutable, lisibles pour tous les comptes) comparés aux logiciels connus ;
/// les lecteurs du clavier ; un module du noyau enregistreur ; le groupe « input » et X11.
#[cfg(target_os = "linux")]
fn relever_linux(r: &mut Releve, ind: Option<&Indicateurs>) {
    use crate::socle::processus;
    // /proc illisible : non vérifié. La boucle d'avant, vide, comptait la vérification comme faite.
    let visibles = if let Some(pids) = processus::pids() {
        for pid in pids {
            let Some(comm) = processus::nom_court(pid) else {
                continue;
            };
            let comm = affichable(&comm);
            // Le nom reconnu reste celui du système ; montré, il perd ses guillemets et parenthèses (9e passe).
            let montre = crate::machine::chasse::nom_montre(&comm);
            let ou = trf!("en cours : {montre} (pid {pid})", "running: {montre} (pid {pid})");
            r.programme(&comm, ou.clone(), true, ind);
            if let Some(exe) = processus::programme(pid)
                && let Some(nom) = exe.file_name().map(|n| n.to_string_lossy().into_owned())
                && nom != comm
            {
                r.programme(&nom, ou, true, ind);
            }
        }
        r.verifies = r.verifies.saturating_add(1);
        let caches = processus::autres_comptes_caches();
        if caches {
            r.non_verifie(tr!(
                "processus des autres comptes cachés (/proc monté avec hidepid)",
                "other accounts' processes hidden (/proc mounted with hidepid)"
            ));
        }
        !caches
    } else {
        r.non_verifie(tr!("processus illisibles (/proc)", "processes unreadable (/proc)"));
        false
    };
    let montages = crate::socle::lire_texte("/proc/self/mounts").unwrap_or_default();
    let (lecteurs, illisibles) = clavier::lecteurs();
    for l in &lecteurs {
        let claviers = l.claviers.join(", ");
        // L'exécutable est montré même pour un lecteur reconnu : un nom court emprunté se voit à côté de lui.
        let montre = crate::machine::chasse::nom_montre(&l.programme);
        let lecteur = match l.chemin.as_deref() {
            Some(c) => format!("{montre} (pid {}, {})", l.pid, affichable(c)),
            None => format!("{montre} (pid {})", l.pid),
        };
        let ou = trf!("{lecteur} tient : {claviers}", "{lecteur} holds: {claviers}");
        match clavier::juger(l, &montages) {
            None => r.reconnus.push(ou),
            Some((niveau, raison)) => {
                let quoi = trf!(
                    "{} lit le clavier — {raison}",
                    "{} reads the keyboard — {raison}",
                    montre
                );
                r.signe(Section::Systeme, niveau, &format!("clavier:{}", l.programme), &quoi, ou);
            }
        }
    }
    if illisibles > 0 {
        r.non_verifie(trf!(
            "Lecture du clavier incomplète pour {illisibles} processus (droits, lecture impossible ou limite atteinte)",
            "Keyboard access not fully checked for {illisibles} processes (permissions, read error or limit reached)"
        ));
    }
    match crate::socle::lire_texte("/proc/modules") {
        Ok(modules) => {
            if let Some(m) = clavier::module_espion(&modules) {
                r.signe(
                    Section::Systeme,
                    Niveau::Eleve,
                    &format!("module:{m}"),
                    &trf!(
                        "module du noyau enregistreur de frappes : {m}",
                        "kernel module that records keystrokes: {m}"
                    ),
                    "/proc/modules".into(),
                );
            }
        }
        Err(_) => r.non_verifie(tr!("modules du noyau illisibles", "kernel modules unreadable")),
    }
    match (
        crate::socle::lire_texte("/etc/group"),
        crate::socle::lire_texte("/proc/self/status"),
    ) {
        (Ok(group), Ok(status)) => {
            if clavier::dans_le_groupe_input(&group, &status) {
                r.notes.push(
                    tr!(
                        "votre compte est dans le groupe « input » : tout programme lancé par votre compte peut lire le clavier sans droits",
                        "your account is in the “input” group: any program started by your account can read the keyboard without rights"
                    )
                    .to_string(),
                );
            }
        }
        _ => r.non_verifie(tr!(
            "appartenance au groupe « input » illisible",
            "membership of the “input” group unreadable"
        )),
    }
    let variable = |v: &str| std::env::var_os(v).is_some_and(|x| !x.is_empty());
    let x11 = std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t == "x11")
        || (variable("DISPLAY") && !variable("WAYLAND_DISPLAY"));
    noter_clavier(r, illisibles, visibles, x11);
    if x11 {
        r.non_verifie(tr!(
            "sous X11, un programme lit les touches sans passer par /dev/input : non vérifiable",
            "on X11, a program reads keys without going through /dev/input: not checkable"
        ));
    }
}

/// Ce que le système laisse voir, sans réseau : partagé par l'écran et le bilan.
fn relever_systeme(r: &mut Releve, ind: Option<&Indicateurs>) {
    #[cfg(target_os = "linux")]
    relever_linux(r, ind);
    #[cfg(windows)]
    windows::relever(r, ind);
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = (r, ind);
}

/// L'âge d'une copie, tel qu'il est montré.
fn age_montre(age: Duration) -> String {
    match age.as_secs() / 86_400 {
        0 => tr!("copie de moins d'un jour", "copy less than a day old").to_string(),
        j => trf!("copie de {j} jour(s)", "copy {j} day(s) old"),
    }
}

fn comparer_dns(r: &mut Releve, ind: &Indicateurs, cache: &crate::protection::memoire_dns::Cache) {
    if let Some(raison) = cache.reserve() {
        r.non_verifie(raison);
    } else if cache.noms.is_empty() {
        r.non_verifie(tr!(
            "Mémoire DNS vide, aucun nom comparé.",
            "DNS cache empty, no names compared."
        ));
    } else {
        r.verifies = r.verifies.saturating_add(1);
        r.dns_lu = true;
    }
    memoire_espions(r, ind, &cache.noms);
}

/// Le relevé de l'écran : la liste d'Échap (téléchargée si besoin), les connexions et la mémoire DNS, puis le système.
/// Rend aussi l'âge de la copie d'Échap quand elle a servi.
fn relever_ecran() -> (Releve, Option<Duration>) {
    let mut r = Releve::default();
    let echap = echap::indicateurs(true, echap::AGE_ECRAN);
    let (ind, age) = match echap {
        Ok((ind, age)) => {
            if let Some(raison) = ind.reserve() {
                r.echap = LectureEchap::Partielle;
                r.non_verifie(raison);
            } else {
                r.echap = LectureEchap::Complete;
            }
            (Some(ind), Some(age))
        }
        Err(raison) => {
            r.non_verifie(trf!(
                "liste d'Échap non vérifiée : {raison}",
                "Échap list not checked: {raison}"
            ));
            (None, None)
        }
    };
    if let Some(ind) = &ind {
        match crate::protection::sortantes::connexions_vues() {
            Some(c) => {
                if let Some(raison) = c.reserve() {
                    r.non_verifie(raison);
                } else {
                    r.verifies = r.verifies.saturating_add(1);
                    r.connexions_lues = true;
                }
                connexions_espions(&mut r, ind, &c.lignes);
            }
            None => r.non_verifie(tr!("connexions illisibles", "connections unreadable")),
        }
        match crate::protection::memoire_dns::noms() {
            Ok(cache) => comparer_dns(&mut r, ind, &cache),
            Err(raison) => r.non_verifie(trf!(
                "mémoire DNS non vérifiée : {raison}",
                "DNS cache not checked: {raison}"
            )),
        }
    }
    relever_systeme(&mut r, ind.as_ref());
    (r, age)
}

/// La ligne « rien ne correspond » des serveurs et sites : seulement pour ce qui a vraiment été comparé à la liste.
fn rien_indicateurs(r: &Releve) -> Option<&'static str> {
    if r.echap != LectureEchap::Complete {
        return None;
    }
    match (r.connexions_lues, r.dns_lu) {
        (true, true) => Some(tr!(
            "Aucune connexion ni aucun nom demandé ne correspond à la liste.",
            "No connection or name asked matches the list."
        )),
        (true, false) => Some(tr!(
            "Aucune connexion en cours ne correspond à la liste.",
            "No current connection matches the list."
        )),
        (false, true) => Some(tr!(
            "Aucun nom demandé ne correspond à la liste.",
            "No name asked matches the list."
        )),
        _ => None,
    }
}

/// La ligne « rien » des logiciels de surveillance : (texte, coche verte). Sans la liste d'Échap, les noms n'ont été
/// comparés qu'aux logiciels que Vanguard connaît lui-même : une information, pas une coche.
fn rien_programmes(r: &Releve) -> Option<(String, bool)> {
    if r.programmes_vus == 0 || r.echap == LectureEchap::Partielle {
        return None;
    }
    Some(if r.echap == LectureEchap::Complete {
        (
            trf!(
                "Aucun logiciel de surveillance connu parmi {} noms vérifiés.",
                "No known monitoring software among {} names checked.",
                r.programmes_vus
            ),
            true,
        )
    } else {
        (
            trf!(
                "Aucun logiciel de surveillance connu parmi {} noms, comparés à la liste de Vanguard seulement.",
                "No known monitoring software among {} names, compared with Vanguard's own list only.",
                r.programmes_vus
            ),
            false,
        )
    })
}

/// Seule une lecture complète des processus visibles et des périphériques peut compter.
#[cfg(target_os = "linux")]
fn noter_clavier(r: &mut Releve, illisibles: usize, visibles: bool, x11: bool) {
    r.clavier_verifie = illisibles == 0 && visibles && !x11;
    if r.clavier_verifie {
        r.verifies = r.verifies.saturating_add(1);
    }
}

fn rien_clavier(r: &Releve) -> (&'static str, bool) {
    if r.clavier_verifie {
        (
            tr!(
                "Aucun lecteur inconnu détecté dans les fichiers ouverts.",
                "No unknown keyboard reader found among open files."
            ),
            true,
        )
    } else {
        (
            tr!(
                "Aucun lecteur inconnu parmi les programmes vérifiés. Lecture partielle.",
                "No unknown reader among the programs checked. Partial reading."
            ),
            false,
        )
    }
}

/// Les trouvailles d'une section, ou une ligne qui dit que rien n'y a été vu : (texte, coche verte ; sinon une
/// simple information, quand une partie n'a pas été lue).
fn afficher_section(r: &Releve, section: Section, titre: &str, rien: Option<(&str, bool)>) {
    let liste: Vec<&Trouvaille> = r.trouvailles.iter().filter(|t| t.section == section).collect();
    if liste.is_empty() && rien.is_none() {
        return;
    }
    crate::ui::section(titre);
    for t in &liste {
        let (signe, style) = match t.niveau {
            Niveau::Eleve | Niveau::Critique => ("✖", couleur(Niveau::Eleve)),
            _ => ("⚠", couleur(Niveau::Moyen)),
        };
        afficher_aligne(&format!("  {style}{signe}{RESET} "), &t.quoi, 4, "");
        for ou in t.ou.iter().take(5) {
            afficher_aligne("      ", ou, 6, GRIS);
        }
        if t.ou.len() > 5 {
            afficher_aligne(
                "      ",
                &trf!("… et {} autre(s)", "… and {} more", t.ou.len().saturating_sub(5)),
                6,
                GRIS,
            );
        }
    }
    if let (true, Some((rien, complet))) = (liste.is_empty(), rien) {
        let signe = if complet {
            format!("  {VERT}✔{RESET} ")
        } else {
            format!("  {}ℹ{RESET} ", couleur(Niveau::Info))
        };
        afficher_aligne(&signe, rien, 4, "");
    }
}

/// L'écran entier ; rend le niveau le plus grave trouvé.
fn ecran() -> Option<Niveau> {
    titre(tr!(
        "Logiciels espions : en ai-je un ?",
        "Spyware: is someone watching me?"
    ));
    for ligne in envelopper(
        tr!(
            "Les signes d'un logiciel espion sur cet ordinateur : serveurs et sites connus, logiciels de surveillance, programmes qui lisent le clavier. Lecture seule : rien n'est retiré ni bloqué.",
            "Signs of spyware on this computer: known servers and sites, monitoring software, programs reading the keyboard. Read-only: nothing is removed or blocked."
        ),
        LARGEUR - 2,
    ) {
        println!("  {ligne}");
    }
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let (r, age) = relever_ecran();
    crate::modele::resultat::verser(&resultat::resultat(&r, debut));
    afficher_section(
        &r,
        Section::Indicateurs,
        tr!("Serveurs et sites connus (Échap)", "Known servers and sites (Échap)"),
        rien_indicateurs(&r).map(|t| (t, true)),
    );
    let programmes_rien = rien_programmes(&r);
    afficher_section(
        &r,
        Section::Programmes,
        tr!("Logiciels de surveillance connus", "Known monitoring software"),
        programmes_rien.as_ref().map(|(t, complet)| (t.as_str(), *complet)),
    );
    let (titre_systeme, rien_systeme) = if cfg!(target_os = "linux") {
        (
            tr!("Qui lit le clavier ?", "Who reads the keyboard?"),
            Some(rien_clavier(&r)),
        )
    } else {
        (tr!("Ce que Windows ne montre pas", "What Windows does not show"), None)
    };
    afficher_section(&r, Section::Systeme, titre_systeme, rien_systeme);
    if !r.reconnus.is_empty() {
        crate::ui::section(tr!("Reconnus (normaux)", "Recognized (normal)"));
        for l in &r.reconnus {
            afficher_aligne(&format!("  {GRIS}·{RESET} "), l, 4, GRIS);
        }
    }
    if !r.a_distance.is_empty() {
        let noms: Vec<&String> = r.a_distance.iter().collect();
        println!();
        afficher_aligne(
            &format!("  {}ℹ{RESET} ", couleur(Niveau::Info)),
            &trf!(
                "Logiciel de prise de contrôle à distance vu ({}) : regardez « Mon ordinateur est-il contrôlé ? ».",
                "Remote control software seen ({}): see “Is my computer being controlled?”.",
                resume(&noms, 3, ", ")
            ),
            4,
            "",
        );
    }
    for n in &r.notes {
        afficher_aligne(&format!("  {}ℹ{RESET} ", couleur(Niveau::Info)), n, 4, "");
    }
    if !r.non_verifies.is_empty() {
        crate::ui::section(tr!("Non vérifié", "Not checked"));
        for n in &r.non_verifies {
            afficher_aligne(&format!("  {GRIS}?{RESET} "), n, 4, GRIS);
        }
    }
    let (pire, verdict) = juger(&r);
    println!();
    let style = style_verdict(&r, pire);
    afficher_aligne(&format!("  {style}{GRAS}"), &verdict, 2, "");
    if pire.is_some() {
        afficher_aligne(
            &format!("  {}! {RESET}", couleur(Niveau::Eleve)),
            tr!(
                "Si quelqu'un de votre entourage a pu l'installer, le retirer peut l'alerter : gardez des captures et demandez de l'aide avant (Échap : https://echap.eu.org).",
                "If someone close to you may have installed it, removing it can alert them: keep screenshots and ask for help first (Échap: https://echap.eu.org)."
            ),
            4,
            "",
        );
    }
    afficher_aligne(
        "  ",
        tr!(
            "Rien n'a été retiré ni bloqué. Un programme en cours se bloque dans « Blocage des menaces » ; « Après une infection » (Dépanner) guide la suite.",
            "Nothing was removed or blocked. A running program is blocked in “Threat blocking”; “After an infection” (Troubleshoot) guides what comes next."
        ),
        2,
        GRIS,
    );
    let mention = tr!("Indicateurs : Échap (CC-BY 4.0)", "Indicators: Échap (CC-BY 4.0)");
    let pied = age.map_or_else(|| mention.to_string(), |a| format!("{mention} · {}", age_montre(a)));
    afficher_aligne("  ", &pied, 2, DISCRET);
    pire
}

/// `vanguard logiciels-espions`, et le menu (qui demande Entrée ensuite, comme pour chaque outil).
pub fn afficher() {
    let _ = ecran();
}

/// `vanguard logiciels-espions --json` : le même relevé que l'écran, jugé en résultat et versé comme lui.
pub fn json() {
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let (r, _) = relever_ecran();
    let res = resultat::resultat(&r, debut);
    crate::modele::resultat::verser(&res);
    println!("{}", crate::modele::resultat::json(&res));
}

/// Les constats du bilan, sans réseau : la copie d'Échap seulement si elle a moins d'une semaine (pour les noms des
/// logiciels), puis ce que le système laisse voir.
pub(crate) fn constats() -> Vec<Constat> {
    let ind = echap::indicateurs(false, AGE_BILAN);
    constats_avec(ind.as_ref().map(|(i, _)| i), relever_systeme)
}

/// Le bilan, avec la liste lue (ou pourquoi elle ne l'est pas) et le relevé du système (`relever_systeme`, ou un
/// relevé inventé dans les tests).
fn constats_avec(ind: Result<&Indicateurs, &String>, systeme: fn(&mut Releve, Option<&Indicateurs>)) -> Vec<Constat> {
    let mut r = Releve::default();
    match &ind {
        Err(raison) => r.non_verifie(trf!(
            "liste d'Échap non vérifiée : {raison}",
            "Échap list not checked: {raison}"
        )),
        // Le bilan ne regarde ni les connexions ni la mémoire DNS (l'écran le fait) : les serveurs de la liste n'y
        // sont pas comparés, et un « aucun signe » sans le dire les compterait comme sains.
        Ok(_) => r.non_verifie(tr!(
            "connexions et mémoire DNS non comparées à la liste dans le bilan (vanguard logiciels-espions)",
            "connections and DNS cache not compared with the list in the audit (vanguard spyware)"
        )),
    }
    systeme(&mut r, ind.ok());
    let mut constats = constats_de(&r);
    if let Some(raison) = ind.ok().and_then(Indicateurs::reserve) {
        constats.push(impossible(CAT, &raison));
    }
    constats
}

/// Les constats d'un relevé : un par trouvaille ; sinon « aucun signe » avec les points non vérifiés ; sinon, rien
/// n'ayant pu être vérifié, impossible.
fn constats_de(r: &Releve) -> Vec<Constat> {
    if r.trouvailles.is_empty() {
        if r.verifies == 0 {
            let raison = if r.non_verifies.is_empty() {
                tr!("rien de lisible", "nothing readable").to_string()
            } else {
                r.non_verifies.join(" ; ")
            };
            return vec![impossible(CAT, &raison)];
        }
        return vec![ok(CAT, juger(r).1)];
    }
    r.trouvailles
        .iter()
        .map(|t| {
            let objet = t
                .objet
                .split_once(':')
                .map_or(crate::modele::Objet::NonMigre, |(genre, valeur)| {
                    crate::modele::Objet::de(genre, valeur)
                });
            alerte(CAT, t.niveau, format!("{} ({})", t.quoi, resume(&t.ou, 2, " ; "))).avec_objet(objet)
        })
        .collect()
}

/// PRO-ESP-001 au corpus de détection : `entree|nom|domaine` (une entrée inventée de la liste des logiciels espions,
/// complétée des entrées que la liste exige) et `demande|nom` (les noms demandés par l'ordinateur).
#[cfg(test)]
pub(crate) fn corpus(e: &crate::modele::corpus::Entree) -> Vec<Constat> {
    // `indicateurs_de` refuse une liste trop petite pour être celle d'Échap : elle est complétée d'entrées de
    // remplissage, au-delà du seuil.
    const REMPLISSAGE: usize = 30;
    let mut entrees: Vec<echap::Entree> = e
        .de("entree")
        .iter()
        .map(|c| echap::Entree {
            nom: c[0].into(),
            domaines: vec![c[1].into()],
            ..echap::Entree::default()
        })
        .collect();
    for i in 0..REMPLISSAGE {
        entrees.push(echap::Entree {
            nom: format!("Remplissage{i}"),
            domaines: (0..2).map(|j| format!("r{i}-{j}.example.net")).collect(),
            ..echap::Entree::default()
        });
    }
    let ind = echap::indicateurs_de(&entrees).expect("liste trop petite pour indicateurs_de : relever REMPLISSAGE");
    let noms: Vec<String> = e.de("demande").iter().map(|c| c[0].to_string()).collect();
    let mut r = Releve {
        verifies: 1,
        dns_lu: true,
        ..Releve::default()
    };
    memoire_espions(&mut r, &ind, &noms);
    constats_de(&r)
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn indicateurs() -> Indicateurs {
        let mut entrees = vec![echap::Entree {
            nom: "TheTruthSpy".into(),
            noms: vec!["ExactSpy".into()],
            sites: vec!["vendeur.example".into()],
            domaines: vec!["c2.example.com".into()],
            ips: vec!["203.0.113.7".into()],
            ..echap::Entree::default()
        }];
        for i in 0..30 {
            entrees.push(echap::Entree {
                nom: format!("Remplissage{i}"),
                domaines: (0..2).map(|j| format!("r{i}-{j}.example.net")).collect(),
                ..echap::Entree::default()
            });
        }
        echap::indicateurs_de(&entrees).unwrap()
    }

    fn connexion(programme: Option<&str>, ip: &str) -> ConnexionVue {
        ConnexionVue {
            pid: Some(4242),
            programme: programme.map(String::from),
            chemin: None,
            distante: ip.parse::<IpAddr>().unwrap(),
            port: 443,
        }
    }

    #[test]
    fn verdict_prudent() {
        let mut r = Releve::default();
        let (pire, texte) = juger(&r);
        assert_eq!(pire, None);
        assert!(texte.starts_with("Impossible"), "{texte}");
        assert_eq!(style_verdict(&r, pire), GRIS);
        r.verifies = 1;
        assert!(juger(&r).1.contains("0 point(s) non vérifié(s)"));
        assert_eq!(style_verdict(&r, None), VERT);
        r.non_verifie("liste d'Échap non vérifiée : hors ligne");
        r.non_verifie("liste d'Échap non vérifiée : hors ligne");
        assert!(juger(&r).1.contains("(1 point(s) non vérifié(s))"));
        assert_eq!(style_verdict(&r, None), GRIS);
        assert!(!juger(&r).1.to_lowercase().contains("aucun logiciel espion"));
        r.signe(
            Section::Programmes,
            Niveau::Moyen,
            "programme:Qustodio",
            "Qustodio",
            "installé".into(),
        );
        assert_eq!(juger(&r).0, Some(Niveau::Moyen));
        assert!(juger(&r).1.starts_with("À regarder"));
        assert_eq!(style_verdict(&r, juger(&r).0), couleur(Niveau::Moyen));
        r.signe(
            Section::Programmes,
            Niveau::Eleve,
            "programme:Qustodio",
            "Qustodio",
            "en cours".into(),
        );
        assert_eq!(r.trouvailles.len(), 1);
        assert_eq!(r.trouvailles[0].ou, ["installé", "en cours"]);
        assert_eq!(
            juger(&r),
            (Some(Niveau::Eleve), "Signes sérieux d'un logiciel espion.".into())
        );
    }

    #[test]
    fn alerte_dns_meme_sur_lecture_partielle() {
        let mut r = Releve {
            echap: LectureEchap::Complete,
            ..Releve::default()
        };
        let cache = crate::protection::memoire_dns::Cache {
            noms: vec!["www.vendeur.example".into()],
            incomplet: true,
        };
        comparer_dns(&mut r, &indicateurs(), &cache);
        assert_eq!(r.trouvailles.len(), 1);
        assert_eq!((r.dns_lu, r.verifies, r.non_verifies.len()), (false, 0, 1));
        assert_eq!(rien_indicateurs(&r), None);
        let mut vide = Releve::default();
        comparer_dns(
            &mut vide,
            &indicateurs(),
            &crate::protection::memoire_dns::Cache::default(),
        );
        assert_eq!((vide.dns_lu, vide.verifies, vide.non_verifies.len()), (false, 0, 1));
    }

    #[test]
    fn navigateur_moins_grave_qu_un_programme() {
        let ind = indicateurs();
        let mut r = Releve::default();
        connexions_espions(
            &mut r,
            &ind,
            &[
                connexion(Some("firefox"), "203.0.113.7"),
                connexion(Some("outil"), "::ffff:203.0.113.7"),
                connexion(None, "203.0.113.7"),
                connexion(Some("outil"), "198.51.100.1"),
                connexion(Some("outil"), "192.168.1.7"),
            ],
        );
        assert_eq!(r.trouvailles.len(), 1);
        let t = &r.trouvailles[0];
        assert_eq!(t.niveau, Niveau::Eleve);
        assert!(t.quoi.contains("TheTruthSpy"), "{}", t.quoi);
        assert_eq!(t.ou.len(), 3, "{:?}", t.ou);
        assert!(t.ou[2].starts_with("programme d'un autre compte"), "{:?}", t.ou);
        let mut seul = Releve::default();
        connexions_espions(&mut seul, &ind, &[connexion(Some("firefox"), "203.0.113.7")]);
        assert_eq!(seul.trouvailles[0].niveau, Niveau::Moyen);
        let mut dns = Releve::default();
        memoire_espions(
            &mut dns,
            &ind,
            &[
                "api.c2.example.com".into(),
                "www.vendeur.example".into(),
                "example.org".into(),
            ],
        );
        assert_eq!(dns.trouvailles.len(), 2);
        assert!(
            dns.trouvailles
                .iter()
                .all(|t| t.quoi.contains("demande DNS") && t.quoi.contains("reste à confirmer"))
        );
        assert!(!t.quoi.contains("demande DNS"));
        assert!(dns.trouvailles.iter().all(|t| t.niveau == Niveau::Moyen));
    }

    #[test]
    fn programmes_reconnus_ou_renvoyes() {
        let ind = indicateurs();
        let mut r = Releve::default();
        r.programme("AnyDesk", "installé : AnyDesk".into(), true, Some(&ind));
        r.programme("WiseMo Guest", "installé".into(), false, Some(&ind));
        assert_eq!(r.trouvailles, Vec::<Trouvaille>::new());
        assert!(r.a_distance.contains("AnyDesk"));
        r.programme("Spyrix Free Keylogger", "installé".into(), false, Some(&ind));
        r.programme("spyrix.exe", "en cours".into(), true, Some(&ind));
        r.programme("exactspy.exe", "en cours".into(), true, Some(&ind));
        r.programme("Teramind Agent", "service".into(), true, None);
        r.programme("Steam", "en cours".into(), true, Some(&ind));
        r.programme("OBS Studio", "en cours".into(), true, Some(&ind));
        let niveaux: Vec<(Niveau, &str)> = r.trouvailles.iter().map(|t| (t.niveau, t.quoi.as_str())).collect();
        assert_eq!(niveaux.len(), 3, "{niveaux:?}");
        assert_eq!(niveaux[0].0, Niveau::Eleve);
        assert!(niveaux[1].1.starts_with("TheTruthSpy"), "{niveaux:?}");
        assert_eq!(niveaux[2].0, Niveau::Moyen);
        assert!(niveaux.iter().all(|(_, t)| t.contains("nom associé")));
        assert_eq!(r.programmes_vus, 8);
        // Le bilan : une alerte par trouvaille.
        let c = constats_de(&r);
        assert_eq!(c.len(), 3);
        assert!(c.iter().all(|c| c.categorie == CAT && c.probleme.is_some()));
    }

    #[test]
    fn bilan_jamais_sain_sans_verification() {
        let mut r = Releve::default();
        r.non_verifie("liste d'Échap non vérifiée : aucune copie récente");
        let c = constats_de(&r);
        assert_eq!(c.len(), 1);
        assert!(!c[0].verifie);
        r.verifies = 1;
        let c = constats_de(&r);
        assert!(c[0].verifie && c[0].probleme.is_none());
        assert!(c[0].message.contains("1 point(s) non vérifié(s)"), "{}", c[0].message);
    }

    #[test]
    fn bilan_dit_les_serveurs_non_compares() {
        // Avant : avec la liste lue, le bilan disait « 0 point(s) non vérifié(s) » sans avoir regardé une seule
        // connexion ni la mémoire DNS.
        fn systeme(r: &mut Releve, _: Option<&Indicateurs>) {
            r.verifies += 1;
        }
        let ind = indicateurs();
        let c = constats_avec(Ok(&ind), systeme);
        assert_eq!(c.len(), 1);
        assert!(c[0].message.contains("1 point(s) non vérifié(s)"), "{}", c[0].message);
        let raison = "aucune copie récente".to_string();
        let c = constats_avec(Err(&raison), systeme);
        assert!(c[0].message.contains("1 point(s) non vérifié(s)"), "{}", c[0].message);
    }

    #[test]
    fn pas_de_coche_si_echap_partielle() {
        let r = Releve {
            echap: LectureEchap::Partielle,
            programmes_vus: 3,
            connexions_lues: true,
            dns_lu: true,
            ..Releve::default()
        };
        assert!(rien_indicateurs(&r).is_none());
        assert!(rien_programmes(&r).is_none());
    }

    #[test]
    fn rien_seulement_pour_ce_qui_a_ete_lu() {
        let mut r = Releve {
            echap: LectureEchap::Complete,
            ..Releve::default()
        };
        // Liste lue, mais ni connexions ni mémoire DNS (Linux sans root) : aucune ligne verte.
        assert_eq!(rien_indicateurs(&r), None);
        r.dns_lu = true;
        assert_eq!(
            rien_indicateurs(&r),
            Some("Aucun nom demandé ne correspond à la liste.")
        );
        r.connexions_lues = true;
        assert!(rien_indicateurs(&r).unwrap().starts_with("Aucune connexion ni"));
        r.dns_lu = false;
        assert_eq!(
            rien_indicateurs(&r),
            Some("Aucune connexion en cours ne correspond à la liste.")
        );
        r.echap = LectureEchap::Absente;
        assert_eq!(rien_indicateurs(&r), None);
        r.echap = LectureEchap::Complete;
        // Sans la liste d'Échap, les noms ne sont comparés qu'à ceux de Vanguard : pas de coche verte.
        assert_eq!(rien_programmes(&r), None);
        r.programmes_vus = 120;
        assert!(rien_programmes(&r).unwrap().1);
        r.echap = LectureEchap::Absente;
        let (texte, complet) = rien_programmes(&r).unwrap();
        assert!(!complet && texte.contains("liste de Vanguard seulement"), "{texte}");
        assert!(!rien_clavier(&r).1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn clavier_verifie_seulement_si_visible() {
        for (illisibles, visibles, x11, complet) in [
            (0, true, false, true),
            (1, true, false, false),
            (0, false, false, false),
            (0, true, true, false),
        ] {
            let mut r = Releve::default();
            noter_clavier(&mut r, illisibles, visibles, x11);
            assert_eq!(rien_clavier(&r).1, complet);
            assert_eq!(r.verifies, usize::from(complet));
        }
    }

    #[test]
    fn textes_dans_la_largeur() {
        // Les textes courts (titres, verdicts) tiennent sur une ligne ; les longs passent par afficher_aligne.
        for t in [
            "Logiciels espions : en ai-je un ?",
            "Serveurs et sites connus (Échap)",
            "Logiciels de surveillance connus",
            "Signes sérieux d'un logiciel espion.",
            "À regarder : rien de sûr, mais ces points méritent un coup d'œil.",
            "Indicateurs : Échap (CC-BY 4.0) · copie de 59 jour(s)",
        ] {
            assert!(largeur_affichee(t) + 2 <= LARGEUR, "{t}");
        }
    }

    /// T4 : une trouvaille se reconnaît à ce qui a été trouvé (produit, entrée de la liste), jamais à sa phrase ni au
    /// numéro du processus.
    #[test]
    fn cles_sans_langue() {
        let ind = indicateurs();
        let releve = || {
            let mut r = Releve::default();
            r.programme("spyrix.exe", "en cours".into(), true, Some(&ind));
            r.programme("exactspy.exe", "en cours".into(), true, Some(&ind));
            connexions_espions(&mut r, &ind, &[connexion(Some("outil"), "203.0.113.7")]);
            memoire_espions(&mut r, &ind, &["www.vendeur.example".into()]);
            constats_de(&r)
        };
        let cles = crate::machine::controler_regle("COM-ESP-001", releve);
        assert_eq!(cles.len(), 4, "{cles:?}");
        assert!(cles.iter().all(|c| c.starts_with("COM-ESP-001|")));
        assert!(
            cles.iter().any(|c| c == "COM-ESP-001|connexion-serveur:TheTruthSpy"),
            "{cles:?}"
        );
        assert!(cles.iter().any(|c| c == "COM-ESP-001|nom-site:TheTruthSpy"), "{cles:?}");
        assert!(cles.iter().any(|c| c == "COM-ESP-001|echap:TheTruthSpy"), "{cles:?}");
    }
}
