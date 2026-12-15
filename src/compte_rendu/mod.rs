//! Les comptes rendus pour Claude : un seul format, commun à l'autotest, au journal des erreurs et aux lenteurs, que
//! la veille de nuit (`outils/veille/`) lit pour choisir une correction à proposer.
//!
//! Une cause par ligne de travail : son genre, la règle, le contexte et l'emplacement dans le code, un code, combien
//! de fois, dans quelles versions et sur quelles familles de systèmes, d'où elle vient, quand, et la commande qui la
//! rejoue. Rien d'autre : jamais le détail d'une erreur, une commande tapée, un chemin ou un nom lu sur l'ordinateur.
//! Chaque champ texte est un type de `champs`, validé par son motif ou sa liste fermée à la construction comme à la
//! lecture ; le JSON refuse tout champ inconnu, et le Markdown se dérive du JSON seulement.
//!
//! Le schéma gardé par la veille (`outils/veille/schema-compte-rendu.json`, que l'IA ne peut pas changer) a les mêmes
//! clés et les mêmes listes : un essai les compare.

// Le programme sous Linux : ses parties Windows ne sont pas encore relues, et les essais en sont exemptés
// (y déborder fait échouer l'essai). L'en-tête vaut aussi pour les sous-modules.
#![cfg_attr(
    all(target_os = "linux", not(test)),
    warn(clippy::arithmetic_side_effects, clippy::as_conversions)
)]

pub(crate) mod champs;
// Le lot de schéma 2 (lot A3) : construit et relu seulement, rien ne l'envoie avant A4.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) mod envoi;
// La réception chez l'auteur (lot A8) : relève du relais relue et agrégée pour la veille de nuit. Seulement avec la
// feature `reception` : le programme publié n'a aucune relève à lire, il n'emporte pas ce code.
#[cfg(feature = "reception")]
pub(crate) mod flotte;
pub(crate) mod journal;
pub(crate) mod triage;

use serde::{Deserialize, Serialize};

use crate::modele::Echec;
use crate::ui::{tr, trf};

pub(crate) use champs::{
    Cle, Code, Contexte, Famille, Genre, Jour, Lieu, Provenance, Regle, Reproduction, Sha, Source, Version,
};

/// La version du format.
pub(crate) const SCHEMA: u16 = 1;
/// Au plus autant de causes dans un compte rendu (la veille n'en garde que 20 en file).
pub(crate) const CAUSES_MAX: usize = 1000;
/// Au plus autant de versions distinctes par cause.
pub(crate) const VERSIONS_MAX: usize = 50;

/// Le schéma exige des noms de champs. Serde sait aussi lire une structure par position
/// dans un tableau. Garder toutes les paires de l'objet, même les doublons à refuser.
struct Nomme<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Nomme<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Objet<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Objet<T> {
            type Value = Nomme<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("un objet à champs nommés")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, a: A) -> Result<Self::Value, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(a)).map(Nomme)
            }
        }

        d.deserialize_map(Objet(std::marker::PhantomData))
    }
}

fn causes_nommees<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Cause>, D::Error> {
    let causes = Vec::<Nomme<Cause>>::deserialize(d)?;
    Ok(causes.into_iter().map(|Nomme(c)| c).collect())
}

/// Un compte rendu.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompteRendu {
    pub schema: u16,
    pub source: Source,
    /// La version de Vanguard qui l'a écrit.
    pub version: Version,
    /// Le commit d'où vient le programme, quand il est connu (la veille le pose).
    /// Les champs dont la valeur peut être nulle restent obligatoires dans le schéma.
    #[serde(deserialize_with = "Option::deserialize")]
    pub base_git: Option<Sha>,
    #[serde(deserialize_with = "causes_nommees")]
    pub causes: Vec<Cause>,
}

/// Une cause : tout ce qui la décrit, en champs validés.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cause {
    /// L'empreinte de (genre, règle, contexte, emplacement sans la colonne, code) : la même cause garde la même clé
    /// d'une version, d'un ordinateur et d'une nuit à l'autre.
    pub cle: Cle,
    pub genre: Genre,
    #[serde(deserialize_with = "Option::deserialize")]
    pub regle: Option<Regle>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub contexte: Option<Contexte>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub lieu: Option<Lieu>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub code: Option<Code>,
    /// Combien de fois elle a été vue.
    pub compte: u32,
    /// Les versions distinctes où elle a été vue, triées.
    pub versions: Vec<Version>,
    /// Les familles de systèmes distinctes, triées. Un « ordinateur distinct » ne se voit pas : le journal ne porte
    /// aucun identifiant de machine, voulu ainsi (Loi 25) ; familles et versions en tiennent lieu.
    pub systemes: Vec<Famille>,
    pub provenance: Provenance,
    pub premiere: Jour,
    pub derniere: Jour,
    #[serde(deserialize_with = "Option::deserialize")]
    pub reproduction: Option<Reproduction>,
}

/// La clé d'une cause, d'après ses champs normalisés (jamais un texte de l'erreur).
pub(crate) fn cle_de(
    genre: Genre,
    regle: Option<&Regle>,
    contexte: Option<Contexte>,
    lieu: Option<&Lieu>,
    code: Option<&Code>,
) -> Cle {
    let parties = [
        genre.id(),
        regle.map_or("-", Regle::as_str),
        contexte.map_or("-", Contexte::id),
        lieu.map_or("-", Lieu::sans_colonne),
        code.map_or("-", Code::as_str),
    ];
    let h = blake3::hash(parties.join("\u{1f}").as_bytes());
    Cle::de_hachage(h.as_bytes())
}

impl Cause {
    /// Une cause vue une fois, sa clé calculée.
    #[allow(clippy::too_many_arguments)] // un argument par champ, chacun déjà validé
    pub(crate) fn nouvelle(
        genre: Genre,
        regle: Option<Regle>,
        contexte: Option<Contexte>,
        lieu: Option<Lieu>,
        code: Option<Code>,
        version: Version,
        famille: Famille,
        provenance: Provenance,
        jour: Jour,
    ) -> Cause {
        Cause {
            cle: cle_de(genre, regle.as_ref(), contexte, lieu.as_ref(), code.as_ref()),
            genre,
            regle,
            contexte,
            lieu,
            code,
            compte: 1,
            versions: vec![version],
            systemes: vec![famille],
            provenance,
            premiere: jour.clone(),
            derniere: jour,
            reproduction: None,
        }
    }

    /// Ajoute une autre vue de la même cause : compte, versions, familles et dates.
    pub(crate) fn fusionner(&mut self, autre: Cause) {
        self.compte = self.compte.saturating_add(autre.compte);
        // Le motif admet des zéros en tête. Deux écritures du même numéro ne
        // comptent qu'une fois, comme à la relecture du suivi.
        self.versions.extend(autre.versions);
        self.versions.sort_by_key(version_cle);
        self.versions.dedup_by_key(|v| version_cle(v));
        if self.versions.len() > VERSIONS_MAX {
            // Les plus récentes comptent : une cause qui revient dans une version récente.
            self.versions.drain(..self.versions.len().saturating_sub(VERSIONS_MAX));
        }
        for s in autre.systemes {
            if !self.systemes.contains(&s) {
                self.systemes.push(s);
            }
        }
        self.systemes.sort();
        if autre.premiere < self.premiere {
            self.premiere = autre.premiere;
        }
        if autre.derniere > self.derniere {
            self.derniere = autre.derniere;
        }
        // Une entrée de cet ordinateur, une seule fois, suffit à dire « vue ici ».
        if autre.provenance == Provenance::CetOrdinateur {
            self.provenance = Provenance::CetOrdinateur;
        }
        self.reproduction = self.reproduction.or(autre.reproduction);
    }
}

/// Une version en nombres, pour la trier (« 0.9.0 » avant « 0.10.0 »).
pub(crate) fn version_cle(v: &Version) -> (u16, u16, u16) {
    let mut p = v.as_str().split('.').map(|x| x.parse().unwrap_or(0));
    (p.next().unwrap_or(0), p.next().unwrap_or(0), p.next().unwrap_or(0))
}

impl CompteRendu {
    pub(crate) fn nouveau(source: Source) -> CompteRendu {
        CompteRendu {
            schema: SCHEMA,
            source,
            version: Version::du_programme(),
            base_git: None,
            causes: Vec::new(),
        }
    }

    /// Ajoute une cause, ou la fusionne avec celle qui a la même clé ; au-delà de `CAUSES_MAX`, ignorée.
    pub(crate) fn ajouter(&mut self, c: Cause) {
        if let Some(d) = self.causes.iter_mut().find(|d| d.cle == c.cle) {
            d.fusionner(c);
        } else if self.causes.len() < CAUSES_MAX {
            self.causes.push(c);
        }
    }

    /// Lit un compte rendu JSON : champs inconnus refusés, chaque champ par son motif, et les bornes du format.
    pub(crate) fn lire(json: &[u8]) -> Result<CompteRendu, Echec> {
        // Le message de serde n'est pas repris : il citerait un nom de champ venu du fichier.
        let Nomme(c): Nomme<CompteRendu> = serde_json::from_slice(json).map_err(|e| {
            refus(trf!(
                "compte rendu refusé : champ inconnu, hors motif ou JSON invalide (ligne {}, colonne {})",
                "report refused: unknown field, field out of pattern or invalid JSON (line {}, column {})",
                e.line(),
                e.column()
            ))
        })?;
        c.verifier()?;
        Ok(c)
    }

    /// Les bornes du format, au-delà de ce que serde vérifie : schéma, nombre de causes, et pour chacune ses listes,
    /// ses dates et sa clé recalculée.
    pub(crate) fn verifier(&self) -> Result<(), Echec> {
        let c = self;
        if c.schema != SCHEMA {
            return Err(refus(trf!(
                "compte rendu refusé : schéma {} inconnu (attendu {})",
                "report refused: unknown schema {} (expected {})",
                c.schema,
                SCHEMA
            )));
        }
        if c.causes.len() > CAUSES_MAX {
            return Err(refus(trf!(
                "compte rendu refusé : plus de {} causes",
                "report refused: more than {} causes",
                CAUSES_MAX
            )));
        }
        for cause in &c.causes {
            // Le suivi reprend ce contrôle avant de noter une cause au nombre de versions
            // et de systèmes. Même ordre strict qu'à l'écriture dans `Cause::fusionner`.
            let bornes = cause.compte >= 1
                && !cause.versions.is_empty()
                && cause.versions.len() <= VERSIONS_MAX
                && cause.versions.is_sorted_by(|a, b| version_cle(a) < version_cle(b))
                && !cause.systemes.is_empty()
                && cause.systemes.len() <= Famille::TOUS.len()
                && cause.systemes.is_sorted_by(|a, b| a < b)
                && cause.premiere <= cause.derniere;
            let cle = cle_de(
                cause.genre,
                cause.regle.as_ref(),
                cause.contexte,
                cause.lieu.as_ref(),
                cause.code.as_ref(),
            );
            if !bornes || cle != cause.cle {
                return Err(refus(trf!(
                    "compte rendu refusé : cause {} hors des bornes du format",
                    "report refused: cause {} outside the format's bounds",
                    cause.cle
                )));
            }
        }
        Ok(())
    }

    /// Le JSON, tel que la veille le lit.
    pub(crate) fn json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Le Markdown, dérivé du JSON seulement : un tableau par cause. Chaque valeur est un champ validé, sans
    /// caractère que le Markdown interprète (ni `|`, ni `<`, ni accent grave).
    pub(crate) fn markdown(&self) -> String {
        use std::fmt::Write as _;
        let mut m = trf!(
            "# Compte rendu pour Claude : {} (Vanguard {})\n\n{} cause(s).\n",
            "# Report for Claude: {} (Vanguard {})\n\n{} cause(s).\n",
            self.source.id(),
            self.version,
            self.causes.len()
        );
        if let Some(b) = &self.base_git {
            let _ = writeln!(m, "{}{b}", tr!("Commit : ", "Commit: "));
        }
        let vide = String::from("-");
        let liste = |v: Vec<&str>| if v.is_empty() { vide.clone() } else { v.join(", ") };
        for c in &self.causes {
            let lignes = [
                (tr!("genre", "kind"), c.genre.id().to_string()),
                (
                    tr!("règle", "rule"),
                    c.regle.as_ref().map_or_else(|| vide.clone(), ToString::to_string),
                ),
                (
                    tr!("contexte", "context"),
                    c.contexte.map_or_else(|| vide.clone(), |x| x.id().to_string()),
                ),
                (
                    tr!("emplacement", "location"),
                    c.lieu.as_ref().map_or_else(|| vide.clone(), ToString::to_string),
                ),
                (
                    tr!("code", "code"),
                    c.code.as_ref().map_or_else(|| vide.clone(), ToString::to_string),
                ),
                (tr!("vue", "seen"), trf!("{} fois", "{} time(s)", c.compte)),
                (
                    tr!("versions", "versions"),
                    liste(c.versions.iter().map(Version::as_str).collect()),
                ),
                (
                    tr!("systèmes", "systems"),
                    liste(c.systemes.iter().map(|s| s.id()).collect()),
                ),
                (tr!("provenance", "origin"), c.provenance.id().to_string()),
                (tr!("première", "first"), c.premiere.to_string()),
                (tr!("dernière", "last"), c.derniere.to_string()),
                (
                    tr!("rejouer", "replay"),
                    c.reproduction.map_or_else(|| vide.clone(), |r| r.id().to_string()),
                ),
            ];
            let _ = write!(m, "\n## {} {}\n\n| | |\n|---|---|\n", tr!("Cause", "Cause"), c.cle);
            for (nom, valeur) in lignes {
                let _ = writeln!(m, "| {nom} | {valeur} |");
            }
        }
        m
    }
}

/// `vanguard compte-rendu …` (caché, pour la veille de nuit).
#[derive(clap::Subcommand)]
pub(crate) enum Quoi {
    /// Le Markdown d'un compte rendu JSON (lu par ses motifs ; un champ inconnu ou hors motif est refusé).
    Markdown {
        /// Le compte rendu JSON.
        fichier: std::path::PathBuf,
    },
    /// Le triage du journal rapatrié (`outils/deployer.sh`) : la file des causes, en compte rendu JSON, et une ligne
    /// de comptes sur la sortie.
    Journal {
        /// Le journal de cet ordinateur (`retours/journal-cet-ordinateur.txt`).
        #[arg(long = "cet-ordinateur")]
        cet_ordinateur: Option<std::path::PathBuf>,
        /// Le journal rapporté par la clé (`retours/journal-cle.txt`).
        #[arg(long)]
        cle: Option<std::path::PathBuf>,
        /// Le suivi d'une nuit à l'autre (`veille/etat/causes.json`) ; sans lui, tout est lu et rien n'est gardé.
        #[arg(long)]
        etat: Option<std::path::PathBuf>,
        /// Les alertes déjà traitées par la veille (`veille/etat/alertes-traitees.txt`).
        #[arg(long)]
        traitees: Option<std::path::PathBuf>,
        /// Où écrire le compte rendu de la file.
        #[arg(long)]
        sortie: std::path::PathBuf,
    },
    /// La relève brute du relais relue lot par lot (`retours/envois`) : une ligne de comptes, rien d'écrit.
    #[cfg(feature = "reception")]
    Envois {
        /// Le dossier de la relève (`retours/envois`).
        #[arg(long)]
        dossier: std::path::PathBuf,
        /// Les références tirées de l'arbre (`outils/veille/references-flotte.sh`).
        #[arg(long)]
        references: std::path::PathBuf,
        /// Le jour de la nuit (AAAA-MM-JJ, UTC) ; aujourd'hui par défaut.
        #[arg(long)]
        aujourdhui: Option<String>,
    },
    /// La même lecture, agrégée par version dans `veille/etat/flotte` (une voix par source et par jour).
    #[cfg(feature = "reception")]
    Flotte {
        /// Le dossier de la relève (`retours/envois`).
        #[arg(long)]
        dossier: std::path::PathBuf,
        /// Les références tirées de l'arbre (`outils/veille/references-flotte.sh`).
        #[arg(long)]
        references: std::path::PathBuf,
        /// Le dossier de l'état (`veille/etat/flotte`).
        #[arg(long)]
        etat: std::path::PathBuf,
        /// Le jour de la nuit (AAAA-MM-JJ, UTC) ; aujourd'hui par défaut.
        #[arg(long)]
        aujourdhui: Option<String>,
        /// Où écrire les signaux de la nuit pour la veille (`flotte-signaux.json`) ; sans lui, aucun signal.
        #[arg(long)]
        signaux: Option<std::path::PathBuf>,
        /// Le dossier des tickets de l'auteur (`retours/tickets`).
        #[arg(long, requires = "signaux")]
        tickets: Option<std::path::PathBuf>,
        /// Les noms approuvés par l'auteur (`outils/veille/noms-connus.txt`).
        #[arg(long, requires = "signaux")]
        noms: Option<std::path::PathBuf>,
        /// L'arbre de la nuit, où les tickets cherchent la règle.
        #[arg(long, requires = "signaux")]
        arbre: Option<std::path::PathBuf>,
    },
}

/// Le contexte des échecs de lecture (`champs::CONTEXTES_ECHEC`).
const LIRE: &str = "compte-rendu/lire";

/// Un compte rendu refusé, dit par une phrase déjà traduite.
fn refus(phrase: String) -> Echec {
    Echec::refuse(LIRE, phrase)
}

/// Le plus gros compte rendu lu.
const LECTURE_MAX: u64 = 4 * 1024 * 1024;

/// Lance `vanguard compte-rendu …` : rend le code de sortie (0 lu, 1 refusé ou illisible).
pub(crate) fn executer(quoi: &Quoi) -> i32 {
    match quoi {
        Quoi::Markdown { fichier } => match lire_fichier(fichier).and_then(|o| CompteRendu::lire(&o)) {
            Ok(c) => {
                print!("{}", c.markdown());
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        Quoi::Journal {
            cet_ordinateur,
            cle,
            etat,
            traitees,
            sortie,
        } => {
            let demande = triage::Demande {
                cet_ordinateur: cet_ordinateur.as_deref(),
                cle: cle.as_deref(),
                etat: etat.as_deref(),
                traitees: traitees.as_deref(),
                sortie,
            };
            match triage::executer(&demande) {
                Ok(t) => {
                    println!("{}", t.ligne());
                    eprintln!("{}", triage::phrase(&t));
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        #[cfg(feature = "reception")]
        Quoi::Envois {
            dossier,
            references,
            aujourdhui,
        } => flotte_lancee(dossier, references, None, aujourdhui.as_deref(), None),
        #[cfg(feature = "reception")]
        Quoi::Flotte {
            dossier,
            references,
            etat,
            aujourdhui,
            signaux,
            tickets,
            noms,
            arbre,
        } => {
            let sortie = signaux.as_deref().map(|signaux| flotte::signaux::Sortie {
                signaux,
                tickets: tickets.as_deref(),
                noms: noms.as_deref(),
                arbre: arbre.as_deref(),
            });
            flotte_lancee(dossier, references, Some(etat), aujourdhui.as_deref(), sortie.as_ref())
        }
    }
}

/// `envois` (sans état, rien d'écrit) ou `flotte` : la ligne de comptes sur la sortie, la phrase sur l'erreur.
#[cfg(feature = "reception")]
fn flotte_lancee(
    dossier: &std::path::Path,
    references: &std::path::Path,
    etat: Option<&std::path::Path>,
    aujourdhui: Option<&str>,
    sortie: Option<&flotte::signaux::Sortie<'_>>,
) -> i32 {
    let fait = flotte::References::lire(references).and_then(|refs| {
        let demande = flotte::Demande {
            dossier,
            references: &refs,
            etat,
            aujourdhui: flotte::aujourdhui(aujourdhui)?,
            etat_max: flotte::ETAT_MAX,
        };
        let (mut c, analyse) = flotte::executer_analyse(&demande)?;
        // Une ligne illisible suffit pour rendre la flotte incomplète, même avec des lots valides.
        // La commande de simple comptage `envois` reste indépendante du calcul des signaux.
        let incomplet = etat.is_some() && (c.etat_retenu || c.illisibles > 0);
        if !incomplet && let (Some(s), Some(an)) = (sortie, &analyse) {
            flotte::signaux::produire(an, s, &mut c)?;
        }
        Ok((c, incomplet))
    });
    match fait {
        Ok((c, incomplet)) => {
            println!("{}", c.ligne());
            eprintln!("{}", flotte::phrase(&c));
            if !incomplet {
                return 0;
            }
            if c.etat_retenu {
                eprintln!("{}", tr!("État précédent conservé.", "Previous state preserved."));
            }
            eprintln!(
                "{}",
                trf!(
                    "Flotte incomplète. {} fichier(s) écarté(s), {} ligne(s) et {} état(s) illisibles. Aucun signal à utiliser.",
                    "Incomplete fleet. {} file(s) skipped, {} unreadable line(s) and {} unreadable state file(s). Do not use any signals.",
                    c.fichiers_ignores,
                    c.illisibles,
                    c.etats_illisibles
                )
            );
        }
        Err(e) => eprintln!("{e}"),
    }
    if let Some(s) = sortie
        && let Err(e) = ecarter_anciens_signaux(s.signaux)
    {
        eprintln!(
            "{}",
            trf!(
                "Impossible d'écarter la sortie précédente. Ne l'utilisez pas. ({e})",
                "Could not set aside the previous output. Do not use it. ({e})"
            )
        );
    }
    1
}

/// Un appel direct peut réutiliser le chemin de la veille. Après échec, ne déplacer qu'une
/// sortie de flotte reconnue, sans suivre de lien ni remplacer une sauvegarde existante.
/// Raccourci : un seul écrivain par chemin de sortie. Si la veille en lance plusieurs
/// au même endroit, verrouiller la commande entière, de la lecture au déplacement.
#[cfg(feature = "reception")]
fn ecarter_anciens_signaux(chemin: &std::path::Path) -> std::io::Result<()> {
    use serde::de::IgnoredAny;
    use std::io::ErrorKind;

    // Seule la forme du fichier de sortie nous intéresse. Passer par Value ferait
    // disparaître une clé répétée et pourrait faire déplacer un fichier ambigu.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Resume {
        #[serde(rename = "versions")]
        _versions: Vec<IgnoredAny>,
        #[serde(rename = "quota")]
        _quota: u64,
        // Avant l’ajout du compteur, la clé manquait. Si elle est présente, même null doit être refusé.
        #[serde(default, rename = "mesures_incoherentes")]
        _mesures_incoherentes: u64,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sortie {
        schema: u8,
        #[serde(rename = "jour")]
        _jour: Jour,
        #[serde(rename = "resume")]
        _resume: Nomme<Resume>,
        #[serde(rename = "signaux")]
        _signaux: Vec<IgnoredAny>,
    }

    let octets = match crate::socle::lire_ordinaire(chemin, LECTURE_MAX) {
        Ok(o) => o,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let Nomme(sortie): Nomme<Sortie> = serde_json::from_slice(&octets).map_err(|_| ErrorKind::InvalidData)?;
    if sortie.schema != 1 {
        return Err(ErrorKind::InvalidData.into());
    }
    let instant = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    let ancien = chemin.with_added_extension(format!("{instant}.precedent"));
    // Réserver un nom neuf puis déplacer le rapport d'un coup. Pas de suppression séparée
    // qui pourrait enlever un autre fichier arrivé entre la sauvegarde et le retrait.
    drop(std::fs::File::create_new(&ancien)?);
    let deplacement = std::fs::rename(chemin, &ancien);
    if deplacement.is_err() {
        let _ = std::fs::remove_file(ancien);
    }
    deplacement
}

/// Un fichier lu en entier, borné.
fn lire_fichier(chemin: &std::path::Path) -> Result<Vec<u8>, Echec> {
    use std::io::Read as _;
    let f = std::fs::File::open(chemin).map_err(|e| Echec::io(LIRE, &e))?;
    let mut o = Vec::new();
    f.take(LECTURE_MAX + 1)
        .read_to_end(&mut o)
        .map_err(|e| Echec::io(LIRE, &e))?;
    if u64::try_from(o.len()).unwrap_or(u64::MAX) > LECTURE_MAX {
        return Err(refus(trf!(
            "compte rendu refusé : plus de {} octets",
            "report refused: more than {} bytes",
            LECTURE_MAX
        )));
    }
    Ok(o)
}

#[cfg(test)]
mod tests;
