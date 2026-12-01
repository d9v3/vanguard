//! Les outils du groupe « Antivirus et protection » du menu : antivirus, YARA, fichiers-pièges, bac à sable, intégrité
//! des fichiers critiques, mots de passe fuités, connexions sortantes, logiciels de prise de contrôle à distance (faux
//! technicien), logiciels espions (`espions`), logiciels pas à jour sous Windows (`perimes`), liens, courriels
//! suspects et fichiers téléchargés, caméra et micro, bilan de confidentialité (`acces`), blocage des menaces, d'un
//! clic ou tout seul pour le certain (`blocage`), l'interrupteur de la protection en temps réel (`temps_reel`) ; et,
//! Vanguard indépendant de sa clé USB et, sous Linux, la protection de la clé (`cle`).

pub(crate) mod abuse_ch;
pub mod acces;
pub mod antivirus;
pub mod blocage;
pub mod camera;
pub(crate) mod classement_epss;
// Le moteur commun (AV4) s'en sert ; l'interface par empreinte reste prête pour le garde et le veilleur (AV5).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod clamav;
pub mod cle;
pub mod cles_connues;
pub(crate) mod cna;
pub mod conteneurs;
pub mod courriel_suspect;
pub mod distance;
pub(crate) mod empreintes;
pub mod environnement;
pub(crate) mod epss;
pub mod espions;
pub(crate) mod etat_antivirus;
pub mod fuites;
pub(crate) mod heuristiques;
pub mod integrite;
pub(crate) mod isolement;
pub mod isoler;
pub mod kev;
pub mod lien;
pub(crate) mod liste_cna;
pub mod manifeste;
pub mod memoire;
pub(crate) mod memoire_dns;
pub(crate) mod moteur;
pub(crate) mod moteur_yara;
pub(crate) mod motifs;
pub(crate) mod normales;
// Hors de Miri : YARA-X, son oracle, n'y compile pas (Cargo.toml). `cfg(test)` reste à part : clippy ne reconnaît
// un module d'essais (règles allégées de clippy.toml) qu'à cette forme exacte.
#[cfg(test)]
#[cfg(not(miri))]
mod oracle_yara;
pub(crate) mod osv;
pub(crate) mod outil;
pub mod perimes;
pub mod pieges;
pub(crate) mod preuve;
pub mod quarantaine;
pub(crate) mod regles_yara;
pub mod secrets_git;
pub mod sites_bloques;
pub mod sortantes;
pub(crate) mod sources;
pub mod telechargement;
pub(crate) mod temps_reel;
pub mod yara;
// Palier 1 Linux (inotify, /proc) ; le veilleur anti-rançongiciel Windows (ReadDirectoryChangesW, Toolhelp32) viendra
// après une mesure en VM (voir conception-rancongiciel.md).
#[cfg(target_os = "linux")]
pub(crate) mod rancongiciel;

/// L'allure d'un interrupteur de protection, sans langue : le champ « allure » de `vanguard protection --json`, que
/// la fenêtre lit au lieu de deviner l'état d'après ses mots traduits. Chaque source la donne dans le même `match`
/// que son texte, à partir du vrai état (jamais du texte), pour que les deux ne puissent pas diverger.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Allure {
    Allume,
    Eteint,
    /// Voulue, mais elle ne protège pas comme prévu : en pause, à l'arrêt, relâchée, entrées ouvertes, changée hors
    /// de Vanguard, réglages ou fichier illisibles. Une baisse, dite comme telle.
    Degrade,
    /// Un autre état, dit tel quel, sans jugement. Valeur admise du JSON, que la fenêtre comprend déjà ; aucun état
    /// ne la donne aujourd'hui (« un clic, avec votre accord » est le réglage par défaut du blocage, donc allumé).
    #[expect(dead_code, reason = "valeur admise du champ « allure », pour un état à venir")]
    Nuance,
    /// Pas une protection, et son état de repos est normal : hors du compte. N'y mettre rien qui protège.
    Facultatif,
}

impl Allure {
    /// Le mot écrit dans le JSON : fixe, jamais traduit.
    pub(crate) fn mot(self) -> &'static str {
        match self {
            Allure::Allume => "allume",
            Allure::Eteint => "eteint",
            Allure::Degrade => "degrade",
            Allure::Nuance => "nuance",
            Allure::Facultatif => "option",
        }
    }
}
