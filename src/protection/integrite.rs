//! Intégrité des fichiers critiques (comptes, sudo, SSH, PAM, cron, services, démarrage automatique, hosts) :
//! une référence d'empreintes BLAKE3, puis la liste de ce qui a été modifié, ajouté ou supprimé depuis.
//! Les fichiers illisibles sans droits root sont suivis par leur taille et leur date de modification.
//! « --temps-reel » surveille ces fichiers en direct ; « --accepter » prend l'état actuel comme référence
//! (après une mise à jour du système, qui modifie légitimement certains d'entre eux).

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::machine::Constat;
use crate::risk::Niveau;
use crate::ui::*;

mod resultat;
#[cfg(test)]
pub(crate) use resultat::corpus as corpus_examen;

/// Fichiers et dossiers suivis (un dossier : les fichiers qu'il contient directement).
fn cibles() -> Vec<PathBuf> {
    let maison = crate::socle::maison();
    #[cfg(target_os = "linux")]
    let systeme: &[&str] = &[
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/sudoers.d",
        "/etc/hosts",
        "/etc/ld.so.preload",
        "/etc/environment",
        "/etc/profile",
        "/etc/fstab",
        "/etc/crontab",
        "/etc/cron.d",
        "/etc/ssh/sshd_config",
        "/etc/ssh/sshd_config.d",
        "/etc/pam.d",
        "/etc/systemd/system",
        "/etc/xdg/autostart",
    ];
    #[cfg(target_os = "linux")]
    let utilisateur: &[&str] = &[
        ".bashrc",
        ".bash_profile",
        ".profile",
        ".zshrc",
        ".ssh/authorized_keys",
        ".config/autostart",
        ".config/systemd/user",
    ];
    // Profils PowerShell (relancés à chaque ouverture de PowerShell) et scripts des stratégies de groupe : des
    // endroits où un programme malveillant aime se faire relancer.
    #[cfg(windows)]
    let systeme: &[&str] = &[
        r"C:\Windows\System32\drivers\etc\hosts",
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp",
        r"C:\ProgramData\ssh\administrators_authorized_keys",
        r"C:\ProgramData\ssh\sshd_config",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\profile.ps1",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
        r"C:\Program Files\PowerShell\7\profile.ps1",
        r"C:\Windows\System32\GroupPolicy\Machine\Scripts\scripts.ini",
        r"C:\Windows\System32\GroupPolicy\User\Scripts\scripts.ini",
    ];
    #[cfg(windows)]
    let utilisateur: &[&str] = &[
        r".ssh\authorized_keys",
        r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup",
        r"Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
        r"Documents\WindowsPowerShell\profile.ps1",
        r"Documents\PowerShell\Microsoft.PowerShell_profile.ps1",
        r"Documents\PowerShell\profile.ps1",
    ];
    systeme
        .iter()
        .map(PathBuf::from)
        .chain(utilisateur.iter().map(|u| maison.join(u)))
        .collect()
}

/// Une absence à l'ouverture d'une cible facultative est normale. Une entrée déjà vue qui disparaît
/// pendant le parcours ne l'est pas. Garder le reste du dossier, sans déduire de suppression de ce trou.
fn relever(cibles: &[PathBuf]) -> Lecture {
    let mut lecture = Lecture::default();
    for c in cibles {
        match std::fs::metadata(c) {
            Ok(m) if m.is_dir() => match std::fs::read_dir(c) {
                Ok(entrees) => relever_dossier(c, entrees.map(|e| e.map(|e| e.path())), &mut lecture),
                Err(_) => lecture.1.push(c.display().to_string()),
            },
            Ok(m) if m.is_file() => relever_fichier(c, &mut lecture),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => lecture.1.push(c.display().to_string()),
        }
    }
    lecture.1.sort();
    lecture.1.dedup();
    lecture
}

fn relever_dossier(dossier: &Path, entrees: impl Iterator<Item = std::io::Result<PathBuf>>, lecture: &mut Lecture) {
    for entree in entrees {
        let Ok(p) = entree else {
            lecture.1.push(dossier.display().to_string());
            continue;
        };
        match std::fs::metadata(&p) {
            Ok(m) if m.is_file() => relever_fichier(&p, lecture),
            Ok(_) => {}
            Err(_) => lecture.1.push(p.display().to_string()),
        }
    }
}

fn relever_fichier(p: &Path, (etat, illisibles): &mut Lecture) {
    // Deux noms différents ne doivent pas devenir la même clé après remplacement des octets non UTF-8.
    let Some(nom) = p.to_str() else {
        illisibles.push(p.parent().unwrap_or(p).display().to_string());
        return;
    };
    if let Some(h) = empreinte(p) {
        etat.insert(nom.to_string(), h);
    } else {
        illisibles.push(nom.to_string());
    }
}

/// Empreinte d'un fichier : « `b3:<BLAKE3>` » s'il est lisible, sinon « `meta:<taille>:<date>` ».
fn empreinte(f: &Path) -> Option<String> {
    if let Ok(octets) = std::fs::read(f) {
        return Some(format!("b3:{}", blake3::hash(&octets).to_hex()));
    }
    let m = std::fs::metadata(f).ok()?;
    let date = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(format!("meta:{}:{date}", m.len()))
}

type Etat = BTreeMap<String, String>;

/// Les chemins non lus restent attachés aux empreintes de ce même passage.
type Lecture = (Etat, Vec<String>);

fn etat_actuel() -> Lecture {
    relever(&cibles())
}

/// La référence des empreintes, telle que Vanguard la retrouve.
enum Reference {
    Absente,
    Valable(Etat),
    /// Reprise lors d'une mise à jour connue depuis une version sans sceaux. Rien ne prouve qu'elle n'a
    /// pas été réécrite juste avant. Elle sert quand même à
    /// comparer, car un écart avec elle est un vrai changement : la refuser coupait la vérification et la
    /// surveillance de chaque poste mis à jour, jusqu'à un « --accepter » que personne ne lance. Son origine est dite
    /// (COM-ETA-001, et ici), et elle n'est jamais refaite sans accord.
    Adoptee(Etat),
    /// Là, mais elle ne peut pas servir : abîmée, ou changée hors de Vanguard (`sceau`). Un programme qui réécrit la
    /// référence rend son propre changement « de référence » : elle n'est alors ni crue, ni refaite sans accord.
    Douteuse(String),
}

fn reference() -> Reference {
    reference_lue(crate::sceau::lire(crate::sceau::INTEGRITE), || {
        crate::sceau::repris_dans(&crate::socle::dossier_local(), crate::sceau::INTEGRITE)
    })
}

/// `repris` : la référence, acceptée telle quelle, a-t-elle été reprise par une mise à jour connue
/// (`sceau::repris_dans`) ? Alors elle sert (dite adoptée) ; acceptée autrement (premier usage, sceaux refaits), elle a
/// pu être réécrite par qui a effacé les sceaux, avec le ~/.bashrc qu'il vient de changer : douteuse, elle ne sert à
/// rien juger (`sceau::juge`).
fn reference_lue(lu: crate::sceau::Lecture, repris: impl FnOnce() -> bool) -> Reference {
    use crate::sceau::Lecture;
    match lu {
        Lecture::Adopte(_) if !repris() => Reference::Douteuse(crate::sceau::Doute::Adopte.texte().to_string()),
        Lecture::Absent => Reference::Absente,
        Lecture::Intact(o) => serde_json::from_slice(&o).map_or_else(
            |_| Reference::Douteuse(tr!("elle ne se lit plus", "it can no longer be read").into()),
            Reference::Valable,
        ),
        Lecture::Adopte(o) => serde_json::from_slice(&o).map_or_else(
            |_| Reference::Douteuse(tr!("elle ne se lit plus", "it can no longer be read").into()),
            Reference::Adoptee,
        ),
        Lecture::Falsifie(_) => Reference::Douteuse(
            tr!(
                "elle a été changée ou supprimée hors de Vanguard",
                "it was changed or deleted outside Vanguard"
            )
            .into(),
        ),
        Lecture::Illisible(e) => Reference::Douteuse(e),
        // Les sceaux ont été refaits sans elle : peut-être supprimée pour que la prochaine soit prise sur des
        // fichiers déjà changés. Jamais « pas encore de référence ».
        Lecture::Inconnu => Reference::Douteuse(
            tr!(
                "elle manque alors que les sceaux de Vanguard ont été refaits : peut-être supprimée hors de Vanguard",
                "it is missing while Vanguard's seals were remade: perhaps deleted outside Vanguard"
            )
            .into(),
        ),
    }
}

/// Ne jamais perdre une empreinte connue à cause d'un refus de lecture, même avec --accepter.
/// Les fichiers déjà suivis par leurs métadonnées peuvent le rester.
fn peut_enregistrer(reference: &Reference, (etat, illisibles): &Lecture) -> bool {
    if etat.is_empty() || !illisibles.is_empty() {
        return false;
    }
    match reference {
        Reference::Valable(avant) | Reference::Adoptee(avant) => !etat
            .iter()
            .any(|(nom, h)| !h.starts_with("b3:") && avant.get(nom).is_some_and(|a| a.starts_with("b3:"))),
        Reference::Absente | Reference::Douteuse(_) => true,
    }
}

fn enregistrer(etat: &Etat) -> bool {
    serde_json::to_string_pretty(etat).is_ok_and(|t| crate::sceau::ecrire(crate::sceau::INTEGRITE, t).is_ok())
}

/// Le constat d'une référence qui ne peut pas servir : rien n'est comparé, et c'est dit, jamais « pas encore de
/// référence » (qui ne compte pas comme un problème).
fn douteuse(pourquoi: &str) -> Constat {
    Constat {
        verifie: false,
        ..crate::machine::alerte(
            CAT,
            Niveau::Moyen,
            trf!(
                "La référence des fichiers critiques ne peut pas servir ({}) : leur intégrité n'est pas vérifiée. Après examen, « vanguard integrite --accepter » la refait.",
                "The critical file reference cannot be used ({}): their integrity is not checked. After a look, “vanguard integrity --accept” remakes it.",
                pourquoi
            ),
        )
    }
}

/// Une perte d'accès est un écart en soi, sans prouver une modification du contenu.
/// Le retour à une lecture complète est signalé, mais ne prouve pas non plus une modification.
#[derive(Debug, Default, PartialEq)]
struct Ecarts {
    modifies: Vec<String>,
    ajoutes: Vec<String>,
    supprimes: Vec<String>,
    compares: usize,
    par_date: usize,
    pertes: Vec<String>,
    retours: Vec<String>,
}

impl Ecarts {
    fn vide(&self) -> bool {
        self.modifies.is_empty() && self.ajoutes.is_empty() && self.supprimes.is_empty() && self.pertes.is_empty()
    }

    fn total(&self) -> usize {
        self.modifies
            .len()
            .saturating_add(self.ajoutes.len())
            .saturating_add(self.supprimes.len())
            .saturating_add(self.pertes.len())
    }
}

fn comparer(reference: &Etat, actuel: &Etat, illisibles: &[String]) -> Ecarts {
    let mut e = Ecarts::default();
    for (f, h) in actuel {
        let contenu = h.starts_with("b3:");
        if !contenu {
            e.par_date = e.par_date.saturating_add(1);
        }
        let Some(r) = reference.get(f) else {
            e.ajoutes.push(f.clone());
            continue;
        };
        if contenu != r.starts_with("b3:") {
            if contenu {
                e.retours.push(f.clone());
            } else {
                e.pertes.push(f.clone());
            }
            continue;
        }
        if contenu {
            e.compares = e.compares.saturating_add(1);
        }
        if r != h {
            e.modifies.push(f.clone());
        }
    }
    // Une entrée connue ou un dossier contenant des entrées connues est devenu illisible.
    // Comparer les composantes du chemin pour ne pas confondre D et D2. Une alerte par
    // chemin en défaut, jamais une suppression par enfant qu'on ne peut plus voir.
    for p in illisibles {
        if reference.keys().any(|f| Path::new(f).starts_with(p)) {
            e.pertes.push(p.clone());
        }
    }
    e.pertes.sort_unstable();
    e.pertes.dedup();
    e.supprimes = reference
        .keys()
        .filter(|f| !actuel.contains_key(*f) && !illisibles.iter().any(|p| Path::new(f).starts_with(p)))
        .cloned()
        .collect();
    e
}

/// Les trois sorties annoncent les mêmes limites de comparaison.
fn reserves(e: &Ecarts, illisibles: &[String]) -> Vec<String> {
    let mut manques = Vec::new();
    if e.par_date > 0 {
        manques.push(trf!(
            "{} fichier(s) suivi(s) par taille et date seulement, contenu non vérifié.",
            "{} file(s) tracked by size and date only, content not verified.",
            e.par_date
        ));
    }
    // Une lecture impossible n'est pas un passage du contenu aux métadonnées.
    let transitions = e
        .pertes
        .iter()
        .filter(|p| !illisibles.contains(p))
        .count()
        .saturating_add(e.retours.len());
    if transitions > 0 {
        manques.push(trf!(
            "Méthode de lecture changée pour {} fichier(s). Contenu non comparable.",
            "Reading method changed for {} file(s). Content cannot be compared.",
            transitions
        ));
    }
    for p in illisibles {
        manques.push(trf!(
            "Lecture incomplète, suppression non vérifiée pour {}.",
            "Incomplete read, removal not verified for {}.",
            crate::modele::resultat::nom_sans_piege(p, 120)
        ));
    }
    if e.compares == 0 && e.vide() && manques.is_empty() {
        manques.push(tr!("Aucun contenu à comparer.", "No file content to compare.").into());
    }
    manques
}

/// Constat pour le bilan de la machine.
pub fn constat() -> Constat {
    constat_de(reference(), etat_actuel)
}

/// Le constat d'après la référence retrouvée ; l'état actuel n'est lu que s'il y a de quoi comparer.
fn constat_de(reference: Reference, actuel: impl FnOnce() -> Lecture) -> Constat {
    let (reference, adoptee) = match reference {
        Reference::Valable(r) => (r, false),
        Reference::Adoptee(r) => (r, true),
        Reference::Douteuse(pourquoi) => return douteuse(&pourquoi),
        Reference::Absente => {
            return crate::machine::impossible_par(
                CAT,
                crate::modele::Raison::Introuvable,
                tr!(
                    "Pas encore de référence pour les fichiers critiques : « vanguard integrite » la crée.",
                    "No reference yet for critical files: “vanguard integrity” creates it."
                ),
            );
        }
    };
    let (etat, illisibles) = actuel();
    let e = comparer(&reference, &etat, &illisibles);
    let manques = reserves(&e, &illisibles);
    let mut c = if !manques.is_empty() && e.vide() {
        crate::machine::impossible_par(
            CAT,
            crate::modele::Raison::NonPrecisee,
            trf!(
                "Comparaison incomplète. {} contenu(s) comparé(s).",
                "Incomplete check. Compared the contents of {} file(s).",
                e.compares
            ),
        )
    } else {
        juger(e.compares, &e)
    };
    if !manques.is_empty() {
        c.message.push(' ');
        c.message.push_str(&resume(&manques, 3, " "));
    }
    if adoptee {
        if e.vide() {
            c.verifie = false;
        }
        c.message += tr!(
            " Référence acceptée telle quelle, sans sceau d'avant (voir l'état de Vanguard).",
            " Reference accepted as it was, without an earlier seal (see Vanguard's state)."
        );
    }
    c
}

/// Catégorie du constat.
const CAT: &str = "Intégrité";

/// Le constat d'après les écarts avec une référence de `total` fichiers. Les chemins restent tels quels pour comparer ;
/// montrés, ils sont rendus inoffensifs : un fichier ajouté dans un dossier suivi porte le nom que son auteur a choisi.
fn juger(total: usize, e: &Ecarts) -> Constat {
    if e.vide() {
        return Constat {
            categorie: CAT,
            probleme: None,
            message: trf!(
                "{} fichiers critiques identiques à la référence.",
                "{} critical files identical to the reference.",
                total
            ),
            correctif: None,
            verifie: true,
            regle: "",
            objet: crate::modele::Objet::NonMigre,
            precision: crate::modele::Precision::Aucune,
        };
    }
    let exemples: Vec<String> = e
        .pertes
        .iter()
        .chain(&e.modifies)
        .chain(&e.ajoutes)
        .chain(&e.supprimes)
        .map(|f| affichable(f))
        .collect();
    Constat {
        categorie: CAT,
        probleme: Some(Niveau::Moyen),
        message: if e.pertes.is_empty() {
            trf!(
                "{} fichier(s) critique(s) changé(s) depuis la référence : {}. Normal après une mise à jour ; sinon, à examiner (« vanguard integrite »).",
                "{} critical file(s) changed since the reference: {}. Normal after an update; otherwise, worth a look (“vanguard integrity”).",
                e.total(),
                resume(&exemples, 3, ", ")
            )
        } else {
            trf!(
                "{} chemin(s) critique(s) modifié(s) ou devenu(s) illisible(s) depuis la référence : {}. Vérifiez les accès avec « vanguard integrite ».",
                "{} critical path(s) changed or became unreadable since the reference: {}. Check access with “vanguard integrity”.",
                e.total(),
                resume(&exemples, 3, ", ")
            )
        },
        correctif: None,
        verifie: true,
        regle: "",
        objet: crate::modele::Objet::NonMigre,
        precision: crate::modele::Precision::Aucune,
    }
}

/// Les changements déjà notifiés : chaque fichier avec l'état où il a été signalé (son empreinte, ou « - » s'il
/// manquait, ou une indication de perte ou de changement de lecture). Retenir le seul chemin
/// laissait un fichier déjà signalé une fois se faire rechanger (un ~/.bashrc
/// réécrit après un premier changement légitime) sans plus rien notifier. Une liste changée hors de Vanguard (un
/// programme qui y écrit d'avance le fichier qu'il vient de changer), adoptée sans sceau d'avant, abîmée ou
/// illisible ne vaut rien : tout est redit. La forme d'avant (une liste de chemins, sans état) est lue une fois sans
/// état connu : réécrite à la passe même, avec les états.
fn deja_signales(lu: crate::sceau::Lecture) -> BTreeMap<String, Option<String>> {
    let crate::sceau::Lecture::Intact(o) = lu else {
        return BTreeMap::new();
    };
    if let Ok(etats) = serde_json::from_slice::<BTreeMap<String, String>>(&o) {
        return etats.into_iter().map(|(f, h)| (f, Some(h))).collect();
    }
    serde_json::from_slice::<Vec<String>>(&o)
        .unwrap_or_default()
        .into_iter()
        .map(|f| (f, None))
        .collect()
}

/// L'état d'un fichier changé, tel que la surveillance le retient : son empreinte actuelle, ou « - » s'il manque.
fn etat_signale(actuel: &Etat, f: &str) -> String {
    actuel.get(f).cloned().unwrap_or_else(|| "-".to_string())
}

/// Les changements à notifier : ceux pas encore signalés, ou signalés dans un autre état (rechangés depuis).
fn a_notifier(
    e: &Ecarts,
    actuel: &Etat,
    illisibles: &[String],
    signales: &BTreeMap<String, Option<String>>,
) -> (Vec<String>, Etat) {
    let mut tous: Etat = e
        .modifies
        .iter()
        .chain(&e.ajoutes)
        .chain(&e.supprimes)
        .map(|f| (f.clone(), etat_signale(actuel, f)))
        .collect();
    // Une perte de lecture ne doit jamais se confondre avec une suppression ni avec
    // une modification déjà signalée sous la même empreinte.
    for f in e.pertes.iter().chain(&e.retours) {
        tous.insert(f.clone(), format!("methode:{}", etat_signale(actuel, f)));
    }
    for f in illisibles {
        tous.insert(f.clone(), "illisible".into());
    }
    let mut nouveaux: Vec<_> = tous
        .iter()
        .filter(|(f, h)| match signales.get(*f) {
            None => true,
            // L'ancien format ne signalait ni les transitions ni les erreurs de lecture.
            Some(None) => *h == "illisible" || h.starts_with("methode:"),
            Some(Some(avant)) => avant != *h,
        })
        .map(|(f, _)| f.clone())
        .collect();
    // Le résumé ne montre que trois noms, puis retient tous les états. Citer en premier
    // les pertes connues et ensuite les autres lectures incomplètes, avant les ajouts.
    nouveaux.sort_by_key(|f| {
        if e.pertes.binary_search(f).is_ok() {
            0
        } else if tous.get(f).is_some_and(|h| h == "illisible") {
            1
        } else {
            2
        }
    });
    (nouveaux, tous)
}

/// Changements pas encore signalés par la surveillance horaire (pour ne prévenir qu'une fois par changement).
pub fn changements_a_signaler() -> Option<String> {
    // Une référence douteuse ne sert pas à juger : le bilan la signale (COM-INT-001), et les sceaux qui la disent
    // changée hors de Vanguard, la surveillance (COM-ETA-001).
    let (Reference::Valable(reference) | Reference::Adoptee(reference)) = reference() else {
        return None;
    };
    signaler_dans(&crate::socle::dossier_local(), &reference, etat_actuel())
}

fn signaler_dans(dossier: &Path, reference: &Etat, (actuel, illisibles): Lecture) -> Option<String> {
    let e = comparer(reference, &actuel, &illisibles);
    let signales = deja_signales(crate::sceau::lire_dans(dossier, crate::sceau::INTEGRITE_SIGNALE));
    let (nouveaux, tous) = a_notifier(&e, &actuel, &illisibles, &signales);
    if let Ok(t) = serde_json::to_string(&tous) {
        let _ = crate::sceau::ecrire_dans(dossier, crate::sceau::INTEGRITE_SIGNALE, t.as_bytes());
    }
    let nouveaux: Vec<String> = nouveaux
        .iter()
        .map(|f| {
            let nom = affichable(f);
            match tous.get(f).map(String::as_str) {
                Some("illisible") => trf!("{nom} (lecture incomplète)", "{nom} (incomplete read)"),
                Some(h) if h.starts_with("methode:meta:") => {
                    trf!("{nom} (contenu illisible)", "{nom} (content unreadable)")
                }
                Some(h) if h.starts_with("methode:") => {
                    trf!("{nom} (lecture rétablie)", "{nom} (read access restored)")
                }
                _ => nom,
            }
        })
        .collect();
    (!nouveaux.is_empty()).then(|| resume(&nouveaux, 3, ", "))
}

fn afficher(e: &Ecarts) {
    for (liste, marque, libelle) in [
        (&e.pertes, couleur(Niveau::Moyen), tr!("illisible", "unreadable")),
        (&e.modifies, couleur(Niveau::Eleve), tr!("modifié", "modified")),
        (&e.ajoutes, couleur(Niveau::Moyen), tr!("ajouté", "added")),
        (&e.supprimes, couleur(Niveau::Moyen), tr!("supprimé", "removed")),
    ] {
        for f in liste {
            println!("  {marque}{}{RESET} {}", ajuster(libelle, 10), affichable(f));
        }
    }
}

/// « vanguard integrite » : crée la référence au premier passage, puis compare.
pub fn verifier(accepter: bool) {
    titre(tr!("Intégrité des fichiers critiques", "Critical file integrity"));
    verifier_releve(accepter, etat_actuel(), reference(), enregistrer);
}

fn verifier_releve(accepter: bool, lecture: Lecture, reference: Reference, ecrire: impl FnOnce(&Etat) -> bool) {
    let enregistrable = peut_enregistrer(&reference, &lecture);
    let (actuel, illisibles) = lecture;
    let adoptee = matches!(reference, Reference::Adoptee(_));
    match reference {
        Reference::Douteuse(pourquoi) if !accepter => trp!(
            "  ✖ La référence ne peut pas servir : rien n'est comparé ni remplacé.\n    {GRIS}{}{RESET}\n  {DISCRET}Après examen, « vanguard integrite --accepter » prend l'état\n  actuel comme référence.{RESET}",
            "  ✖ The reference cannot be used: nothing is compared or replaced.\n    {GRIS}{}{RESET}\n  {DISCRET}After a look, “vanguard integrity --accept” takes the current\n  state as the reference.{RESET}",
            affichable(&pourquoi)
        ),
        Reference::Valable(r) | Reference::Adoptee(r) if !accepter => {
            let e = comparer(&r, &actuel, &illisibles);
            let manques = reserves(&e, &illisibles);
            for manque in &manques {
                afficher_aligne("  ✖ ", manque, 4, "");
            }
            if e.vide() && manques.is_empty() && !adoptee {
                trp!(
                    "  {VERT}✔{RESET} {} fichiers identiques à la référence.",
                    "  {VERT}✔{RESET} {} files identical to the reference.",
                    e.compares
                );
            } else if !e.vide() {
                afficher(&e);
                if enregistrable {
                    trp!(
                        "\n  {DISCRET}Après une mise à jour du système, c'est normal : « vanguard integrite --accepter » prend cet état comme nouvelle référence.{RESET}",
                        "\n  {DISCRET}After a system update, this is normal: “vanguard integrity --accept” takes this state as the new reference.{RESET}"
                    );
                }
            }
            // Jamais refaite toute seule : identique à l'état actuel, une référence réécrite par un programme serait
            // ainsi blanchie.
            if adoptee {
                trp!(
                    "  {DISCRET}Référence acceptée telle quelle au passage à cette version, sans sceau\n  d'avant : après examen, « vanguard integrite --accepter » en refait une.{RESET}",
                    "  {DISCRET}Reference accepted as it was when moving to this version, without an\n  earlier seal: after a look, “vanguard integrity --accept” makes a new one.{RESET}"
                );
            }
        }
        _ if !enregistrable => {
            trp!(
                "  ✖ Relevé vide ou incomplet. Référence inchangée.\n    Vérifiez les accès puis relancez la commande.",
                "  ✖ Empty or incomplete reading. Reference unchanged.\n    Check access and run the command again."
            );
            for p in &illisibles {
                afficher_aligne("    ", &affichable(p), 4, "");
            }
        }
        _ => {
            if ecrire(&actuel) {
                trp!(
                    "  {VERT}✔{RESET} Référence enregistrée : {} fichiers critiques.",
                    "  {VERT}✔{RESET} Reference saved: {} critical files.",
                    actuel.len()
                );
                let illisibles = actuel.values().filter(|h| h.starts_with("meta:")).count();
                if illisibles > 0 {
                    trp!(
                        "  {DISCRET}{illisibles} fichier(s) illisible(s), suivi(s) par taille et date seulement.{RESET}",
                        "  {DISCRET}{illisibles} unreadable file(s) tracked by size and date only.{RESET}"
                    );
                }
            } else {
                trp!(
                    "  ✖ Référence impossible à enregistrer.",
                    "  ✖ Could not save the reference."
                );
            }
        }
    }
}

/// La comparaison de `--json` dans `dossier` : la référence lue sans rien écrire (`sceau::lire_sans_ecrire`), jamais
/// posée ni refaite ; l'état actuel n'est lu que s'il y a une référence.
fn examiner_dans(
    dossier: &Path,
    lire: impl FnOnce() -> Lecture,
    debut: (chrono::DateTime<chrono::Utc>, std::time::Instant),
) -> crate::modele::resultat::Resultat {
    let reference = reference_lue(crate::sceau::lire_sans_ecrire(dossier, crate::sceau::INTEGRITE), || {
        crate::sceau::repris_dans(dossier, crate::sceau::INTEGRITE)
    });
    resultat::resultat(reference, lire, debut)
}

/// `vanguard integrite --json` : la comparaison avec la référence, jugée en résultat et versée au rapport. Rien n'est
/// demandé ; sans référence, aucune n'est créée (elle se pose depuis le menu, où c'est montré).
pub fn json() {
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let r = examiner_dans(&crate::socle::dossier_local(), etat_actuel, debut);
    crate::modele::resultat::verser(&r);
    println!("{}", crate::modele::resultat::json(&r));
}

fn annonce_suivi(suivis: usize, demandes: usize, fichiers: usize) -> String {
    if suivis == 0 {
        tr!(
            "  ✖ Surveillance impossible. Aucun dossier suivi.",
            "  ✖ Cannot start monitoring. No folders watched."
        )
        .into()
    } else if suivis < demandes {
        trf!(
            "  ✖ Suivi partiel. {suivis} sur {demandes}. Ctrl-C pour arrêter.",
            "  ✖ Partial monitoring. {suivis} of {demandes}. Ctrl-C to stop."
        )
    } else {
        trf!(
            "  {VERT}●{RESET} {suivis} dossiers surveillés, {fichiers} fichiers de référence. Ctrl-C pour arrêter.",
            "  {VERT}●{RESET} {suivis} folders watched, {fichiers} reference files. Ctrl-C to stop."
        )
    }
}

/// Une erreur ou un débordement laisse un trou que le prochain événement ne répare pas.
fn evenement_fiable(e: notify::Result<notify::Event>) -> Option<notify::Event> {
    e.ok().filter(|e| !e.need_rescan())
}

/// « vanguard integrite --temps-reel » : surveille les fichiers critiques en direct jusqu'à Ctrl-C.
pub fn temps_reel() {
    use notify::{RecursiveMode, Watcher};
    titre(tr!("Intégrité en temps réel", "Real-time integrity"));
    let reference = match reference() {
        Reference::Valable(r) | Reference::Adoptee(r) => r,
        Reference::Absente => {
            trp!(
                "  Pas encore de référence : lancez d'abord « vanguard integrite ».",
                "  No reference yet: run “vanguard integrity” first."
            );
            return;
        }
        Reference::Douteuse(pourquoi) => {
            trp!(
                "  ✖ La référence ne peut pas servir : « vanguard integrite »\n    le détaille. {GRIS}({}){RESET}",
                "  ✖ The reference cannot be used: “vanguard integrity” details\n    it. {GRIS}({}){RESET}",
                affichable(&pourquoi)
            );
            return;
        }
    };
    let (envoi, reception) = std::sync::mpsc::channel();
    let Ok(mut veilleur) = notify::recommended_watcher(envoi) else {
        trp!(
            "  ✖ Surveillance en direct impossible ici.",
            "  ✖ Live watching not possible here."
        );
        return;
    };
    // On surveille les dossiers qui contiennent les cibles : un fichier remplacé (nouvelle copie) reste suivi.
    let cibles = cibles();
    let mut dossiers = Vec::new();
    let mut inconnus = 0usize;
    for c in &cibles {
        let dossier = match std::fs::metadata(c) {
            Ok(m) if m.is_dir() => c.as_path(),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                inconnus = inconnus.saturating_add(1);
                continue;
            }
            _ => c.parent().unwrap_or(c),
        };
        dossiers.push(dossier.to_path_buf());
    }
    dossiers.sort();
    dossiers.dedup();
    let suivis = dossiers
        .iter()
        .filter(|d| veilleur.watch(d, RecursiveMode::NonRecursive).is_ok())
        .count();
    println!(
        "{}",
        annonce_suivi(suivis, dossiers.len().saturating_add(inconnus), reference.len())
    );
    if suivis == 0 {
        return;
    }
    let concerne = |p: &Path| cibles.iter().any(|c| p == c || p.parent() == Some(c.as_path()));
    // Dernier état signalé par fichier : lire un fichier pour calculer son empreinte produit lui-même un
    // événement ; sans ce garde-fou, la surveillance se relançait sans fin (vu en test : 1 500 alertes en 4 s).
    let mut signale: std::collections::HashMap<String, Option<String>> = std::collections::HashMap::new();
    for evenement in reception {
        let Some(evenement) = evenement_fiable(evenement) else {
            break;
        };
        // Seules les vraies modifications comptent : création, écriture, renommage, suppression.
        if matches!(evenement.kind, notify::EventKind::Access(_) | notify::EventKind::Other) {
            continue;
        }
        for p in evenement.paths.iter().filter(|p| concerne(p)) {
            let Some(cle) = p.to_str().map(str::to_owned) else {
                trp!(
                    "  ✖ Nom illisible, fichier non vérifié.",
                    "  ✖ Unreadable name, file not checked."
                );
                continue;
            };
            let lecture = match std::fs::metadata(p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
                Ok(m) if m.is_file() => empreinte(p).map(Some),
                _ => None,
            };
            let Some(maintenant) = lecture else {
                trp!("  ✖ Non vérifié : {}", "  ✖ Not checked: {}", affichable(&cle));
                continue;
            };
            if signale.get(&cle) == Some(&maintenant) {
                continue;
            }
            let deja_vu = signale.insert(cle.clone(), maintenant.clone()).flatten().is_some();
            let etat = match (reference.get(&cle), &maintenant) {
                (Some(r), Some(h)) if r.starts_with("b3:") != h.starts_with("b3:") => {
                    trp!(
                        "  ✖ Contenu non comparable : {}",
                        "  ✖ Content cannot be compared: {}",
                        affichable(&cle)
                    );
                    continue;
                }
                (Some(r), Some(h)) if r == h => continue,
                (Some(_), Some(h)) if h.starts_with("meta:") => tr!("taille ou date modifiée", "size or date changed"),
                (Some(_), Some(_)) => tr!("modifié", "modified"),
                (None, Some(_)) if deja_vu => tr!("modifié", "modified"),
                (None, Some(_)) => tr!("ajouté", "added"),
                (Some(_), None) => tr!("supprimé", "removed"),
                (None, None) => continue,
            };
            let heure = chrono::Local::now().format("%H:%M:%S");
            let montre = affichable(&cle);
            println!(
                "  {}{heure}  {}{RESET} {montre}",
                couleur(Niveau::Eleve),
                ajuster(etat, 10)
            );
            crate::reseau::surveillance::notifier(
                &trf!("Vanguard : fichier critique {etat}", "Vanguard: critical file {etat}"),
                &montre,
            );
        }
    }
    trp!(
        "  ✖ Surveillance interrompue. Des changements ont pu passer inaperçus.\n    Relancez « vanguard integrite » puis la surveillance.",
        "  ✖ Monitoring stopped. Some changes may have been missed.\n    Run “vanguard integrity” again, then restart monitoring."
    );
}

/// COM-INT-001 au corpus de détection : `reference|fichier|empreinte` (la référence scellée) et
/// `actuel|fichier|empreinte` (ce qui se lit maintenant).
#[cfg(test)]
pub(crate) fn corpus(e: &crate::modele::corpus::Entree) -> Constat {
    let etat = |genre: &str| -> Etat {
        e.de(genre)
            .iter()
            .map(|c| (c[0].to_string(), c[1].to_string()))
            .collect()
    };
    constat_de(Reference::Valable(etat("reference")), || (etat("actuel"), vec![]))
}

/// SUR-FIC-001 au corpus de détection : la même référence et le même état que COM-INT-001, et
/// `signale|fichier|empreinte` (ce qui a déjà été notifié, et sous quel état).
#[cfg(test)]
pub(crate) fn corpus_signaler(e: &crate::modele::corpus::Entree) -> Vec<Constat> {
    let etat = |genre: &str| -> Etat {
        e.de(genre)
            .iter()
            .map(|c| (c[0].to_string(), c[1].to_string()))
            .collect()
    };
    let (reference, actuel) = (etat("reference"), etat("actuel"));
    let signales = e
        .de("signale")
        .iter()
        .map(|c| (c[0].to_string(), Some(c[1].to_string())))
        .collect();
    let (fichiers, _) = a_notifier(&comparer(&reference, &actuel, &[]), &actuel, &[], &signales);
    if fichiers.is_empty() {
        return vec![crate::machine::ok(CAT, "rien à signaler")];
    }
    vec![crate::modele::corpus::notification(
        "fichiers critiques modifiés",
        &fichiers.join(", "),
    )]
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecarts_avec_la_reference() {
        let reference: Etat = [
            ("/etc/hosts", "b3:aa"),
            ("/etc/passwd", "b3:bb"),
            ("/etc/shadow", "meta:10:1"),
        ]
        .into_iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let mut actuel = reference.clone();
        assert!(comparer(&reference, &actuel, &[]).vide());
        actuel.insert("/etc/passwd".into(), "b3:cc".into());
        actuel.insert("/etc/sudoers.d/x".into(), "b3:dd".into());
        actuel.remove("/etc/shadow");
        let e = comparer(&reference, &actuel, &[]);
        assert_eq!(e.modifies, ["/etc/passwd"]);
        assert_eq!(e.ajoutes, ["/etc/sudoers.d/x"]);
        assert_eq!(e.supprimes, ["/etc/shadow"]);
        assert_eq!(e.total(), 3);
        // Un fichier posé dans un dossier suivi (/etc/cron.d…) au nom piégé : comparé tel quel, montré inoffensif.
        actuel.insert(
            "/etc/cron.d/x\x1b]52;c;eA==\x07\x1b[2K\r\u{202e}".into(),
            "b3:ee".into(),
        );
        let e = comparer(&reference, &actuel, &[]);
        assert_eq!(e.ajoutes.len(), 2);
        let c = juger(reference.len(), &e);
        assert_eq!(c.probleme, Some(Niveau::Moyen));
        assert!(!crate::ui::contient_un_piege(&c.message), "{}", c.message);
        assert_eq!(juger(3, &Ecarts::default()).probleme, None);
    }

    /// Une référence réécrite à côté de Vanguard (pour rendre un changement « de référence »), abîmée ou supprimée ne
    /// passe jamais pour saine ni pour « pas encore de référence » : non vérifié, et c'est dit.
    #[test]
    fn reference_douteuse_jamais_saine() {
        let c = douteuse("elle a été changée ou supprimée hors de Vanguard");
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), false));
        assert!(
            c.message.contains("--accepter") || c.message.contains("--accept"),
            "{}",
            c.message
        );
        let etat: Etat = [("/etc/hosts".to_string(), "b3:aa".to_string())].into_iter().collect();
        assert!(enregistrer(&etat));
        assert!(matches!(reference(), Reference::Valable(r) if r == etat));
        std::fs::write(crate::socle::dossier_local().join(crate::sceau::INTEGRITE), "{}").unwrap();
        assert!(matches!(reference(), Reference::Douteuse(_)));
        assert!(!constat().verifie);
        assert_eq!(changements_a_signaler(), None);
        std::fs::remove_file(crate::socle::dossier_local().join(crate::sceau::INTEGRITE)).unwrap();
        assert!(matches!(reference(), Reference::Douteuse(_)));
        crate::sceau::effacer(crate::sceau::INTEGRITE).unwrap();
        assert!(matches!(reference(), Reference::Absente));
        // Acceptée telle quelle mais abîmée : douteuse.
        let lu = crate::sceau::Lecture::Adopte(b"pas du json".to_vec());
        assert!(matches!(reference_lue(lu, || true), Reference::Douteuse(_)));
        // Manquante alors que les sceaux ont été refaits : douteuse, jamais « pas encore de référence ».
        assert!(matches!(
            reference_lue(crate::sceau::Lecture::Inconnu, || true),
            Reference::Douteuse(_)
        ));
    }

    /// Montée depuis une version d'avant les sceaux (vu dans la VM, de la 0.85.0) : la référence, acceptée telle
    /// quelle, sert encore à comparer. La refuser coupait la vérification, la surveillance horaire et le temps réel
    /// jusqu'à un « --accepter » ; son origine reste dite, et un écart avec elle reste un écart.
    #[test]
    fn reference_adoptee_au_passage_de_version_compare_encore() {
        let etat: Etat = [
            ("/etc/hosts".to_string(), "b3:aa".to_string()),
            ("/etc/passwd".to_string(), "b3:bb".to_string()),
        ]
        .into_iter()
        .collect();
        let lu = crate::sceau::Lecture::Adopte(serde_json::to_vec(&etat).unwrap());
        assert!(matches!(reference_lue(lu, || true), Reference::Adoptee(ref r) if *r == etat));
        // S2c : acceptée telle quelle autrement (premier usage, sceaux refaits : réécrite par qui les a effacés), elle
        // ne sert pas.
        let lu = crate::sceau::Lecture::Adopte(serde_json::to_vec(&etat).unwrap());
        assert!(matches!(reference_lue(lu, || false), Reference::Douteuse(_)));
        let c = constat_de(Reference::Adoptee(etat.clone()), || (etat.clone(), vec![]));
        assert_eq!((c.probleme, c.verifie), (None, false), "{}", c.message);
        assert!(
            c.message.contains("identiques") || c.message.contains("identical"),
            "{}",
            c.message
        );
        assert!(
            c.message.contains("sceau") || c.message.contains("seal"),
            "{}",
            c.message
        );
        let mut change = etat.clone();
        change.insert("/etc/passwd".into(), "b3:cc".into());
        let c = constat_de(Reference::Adoptee(etat), || (change, vec![]));
        assert_eq!((c.probleme, c.verifie), (Some(Niveau::Moyen), true), "{}", c.message);
        assert!(c.message.contains("/etc/passwd"), "{}", c.message);
    }

    /// Un programme qui change ~/.bashrc et l'écrit d'avance dans la liste des changements déjà signalés : la liste,
    /// posée hors de Vanguard, ne tait rien.
    #[test]
    fn changements_signales_poses_a_cote_ne_taisent_rien() {
        use crate::sceau::Lecture;
        let liste = br#"{"/home/alice/.bashrc":"b3:aa"}"#.to_vec();
        let attendu: BTreeMap<String, Option<String>> =
            [("/home/alice/.bashrc".to_string(), Some("b3:aa".to_string()))].into();
        assert_eq!(deja_signales(Lecture::Intact(liste.clone())), attendu);
        assert!(deja_signales(Lecture::Falsifie(Some(liste.clone()))).is_empty());
        assert!(deja_signales(Lecture::Adopte(liste)).is_empty());
        assert!(deja_signales(Lecture::Absent).is_empty());
        assert!(deja_signales(Lecture::Inconnu).is_empty());
        // La forme d'avant : des chemins sans état.
        let ancienne = deja_signales(Lecture::Intact(br#"["/home/alice/.bashrc"]"#.to_vec()));
        assert_eq!(ancienne.get("/home/alice/.bashrc"), Some(&None));
    }

    /// Un ~/.bashrc déjà signalé une fois, puis rechangé par un autre programme : redit. Le même état : pas redit.
    #[test]
    fn un_fichier_rechange_se_renotifie() {
        let bashrc = "/home/alice/.bashrc".to_string();
        let reference: Etat = [(bashrc.clone(), "b3:00".to_string())].into();
        let premier: Etat = [(bashrc.clone(), "b3:aa".to_string())].into();
        let e = comparer(&reference, &premier, &[]);
        let (nouveaux, retenus) = a_notifier(&e, &premier, &[], &BTreeMap::new());
        assert_eq!(nouveaux, vec![bashrc.clone()]);
        let signales: BTreeMap<String, Option<String>> = retenus.into_iter().map(|(f, h)| (f, Some(h))).collect();
        assert_eq!(a_notifier(&e, &premier, &[], &signales).0, Vec::<String>::new());
        let second: Etat = [(bashrc.clone(), "b3:bb".to_string())].into();
        let e = comparer(&reference, &second, &[]);
        assert_eq!(a_notifier(&e, &second, &[], &signales).0, vec![bashrc.clone()]);
        // Supprimé ensuite : un autre état, redit aussi.
        let e = comparer(&reference, &Etat::new(), &[]);
        assert_eq!(a_notifier(&e, &Etat::new(), &[], &signales).0, vec![bashrc.clone()]);
        // La forme d'avant (sans état) ne renotifie pas à la mise à jour ; la passe la réécrit avec les états.
        let ancienne: BTreeMap<String, Option<String>> = [(bashrc, None)].into();
        assert_eq!(a_notifier(&e, &Etat::new(), &[], &ancienne).0, Vec::<String>::new());
    }

    #[test]
    fn contenu_devenu_illisible_alerte_sans_pretendre_le_comparer() {
        let avant = [("service".into(), "b3:aa".into())].into();
        let apres = [("service".into(), "meta:12:1".into())].into();
        let c = constat_de(Reference::Valable(avant), || (apres, vec![]));
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        assert!(
            c.message.contains("service") && c.message.contains("illisible"),
            "{}",
            c.message
        );
        assert!(!c.message.contains("identiques"));
    }

    #[test]
    fn perte_de_lecture_d_un_chemin_suivi() {
        let avant: Etat = [
            ("D/a".into(), "b3:aa".into()),
            ("D/b".into(), "meta:1:1".into()),
            ("D2/c".into(), "b3:cc".into()),
        ]
        .into();
        let actuel: Etat = [("D2/c".into(), "b3:cc".into())].into();
        let trous = vec!["D".into(), "inconnu".into()];
        let e = comparer(&avant, &actuel, &trous);
        assert_eq!(e.pertes, ["D"]);
        assert_eq!(e.compares, 1);
        assert_eq!(e.supprimes, Vec::<String>::new());
        assert_eq!(reserves(&e, &trous).len(), 2, "aucun changement de méthode");
        let c = constat_de(Reference::Valable(avant.clone()), || (actuel, trous));
        assert_eq!(c.probleme, Some(Niveau::Moyen));
        let e = comparer(&avant, &avant, &["D/ab".into(), "D2/c/suite".into()]);
        assert!(e.vide());
        let autre: Etat = [("D2/c".into(), "b3:cc".into())].into();
        assert!(comparer(&autre, &autre, &["D".into()]).vide());
    }

    #[cfg(unix)]
    #[test]
    fn perte_de_lecture_d_un_lien_casse() {
        let racine = crate::essais::Jetable::nouveau("integrite-lien");
        let dossier = racine.join("d");
        std::fs::create_dir(&dossier).unwrap();
        let cible = racine.join("cible");
        std::fs::write(&cible, b"avant").unwrap();
        let lien = dossier.join("lien");
        std::os::unix::fs::symlink(&cible, &lien).unwrap();
        let cibles = [dossier];
        let (avant, erreurs) = relever(&cibles);
        assert!(erreurs.is_empty() && avant.len() == 1);
        std::fs::remove_file(cible).unwrap();
        let (apres, trous) = relever(&cibles);
        assert_eq!(trous, [lien.display().to_string()]);
        let e = comparer(&avant, &apres, &trous);
        assert_eq!(e.pertes, trous);
        assert_eq!(e.supprimes, Vec::<String>::new());
        assert!(!peut_enregistrer(&Reference::Valable(avant), &(apres, trous)));
    }

    #[test]
    fn les_pertes_precedent_les_autres_changements() {
        let suivi = crate::essais::Jetable::nouveau("integrite-priorites");
        let avant: Etat = [("z-service".into(), "b3:ff".into()), ("y/cle".into(), "b3:cc".into())].into();
        let actuel: Etat = ["a", "b", "c", "z-service"]
            .into_iter()
            .map(|nom| {
                (
                    nom.to_string(),
                    if nom == "z-service" { "meta:12:1" } else { "b3:aa" }.into(),
                )
            })
            .collect();
        let passe = || signaler_dans(&suivi, &avant, (actuel.clone(), vec!["y".into(), "x-nouveau".into()]));
        let message = passe().expect("nouveaux écarts");
        assert!(
            message.starts_with("y (") && message.contains("z-service (") && message.contains("x-nouveau ("),
            "{message}"
        );
        assert_eq!(passe(), None);
    }

    #[test]
    fn suivi_de_chaque_transition_et_chaque_lecture_refusee() {
        let suivi = crate::essais::Jetable::nouveau("integrite-suivi");
        let avant: Etat = [("service".into(), "b3:aa".into())].into();
        let meta: Etat = [("service".into(), "meta:12:1".into())].into();
        let passe = |etat: &Etat, trous: &[&str]| {
            signaler_dans(
                &suivi,
                &avant,
                (etat.clone(), trous.iter().map(|p| (*p).to_string()).collect()),
            )
        };
        let ancienne = [(String::from("service"), None)].into();
        let e = comparer(&avant, &meta, &[]);
        assert_eq!(a_notifier(&e, &meta, &[], &ancienne).0, ["service"]);
        assert!(passe(&meta, &[]).expect("perte de lecture").contains("service"));
        assert_eq!(passe(&meta, &[]), None);
        assert!(passe(&meta, &["dossier"]).unwrap().contains("dossier"));
        assert_eq!(passe(&meta, &["dossier"]), None);
        let autre = passe(&meta, &["dossier", "deux"]).unwrap();
        assert!(autre.contains("deux") && !autre.contains("dossier") && !autre.contains("service"));
        // Un chemin illisible, sa suppression et sa réapparition sont des états différents.
        assert!(passe(&Etat::new(), &["service"]).is_some());
        assert_eq!(passe(&Etat::new(), &["service"]), None);
        assert!(passe(&Etat::new(), &[]).is_some());
        assert_eq!(passe(&Etat::new(), &[]), None);
        assert_eq!(passe(&avant, &[]), None);
        assert!(passe(&meta, &[]).is_some());
        // Même l'autre sens du changement de méthode est signalé, sans alerte de perte au bilan.
        assert!(signaler_dans(&suivi, &meta, (avant.clone(), vec![])).is_some());
        assert_eq!(signaler_dans(&suivi, &meta, (avant.clone(), vec![])), None);
        // Même état, même JSON après décodage, mais le sceau n'est plus valable.
        let fichier = suivi.join(crate::sceau::INTEGRITE_SIGNALE);
        let mut octets = std::fs::read(&fichier).unwrap();
        octets.push(b' ');
        std::fs::write(&fichier, octets).unwrap();
        assert!(signaler_dans(&suivi, &meta, (avant, vec![])).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn suivi_des_acces_perdus() {
        use std::os::unix::fs::PermissionsExt;
        let suivi = crate::essais::Jetable::nouveau("integrite-suivi-acces");
        let racine = crate::essais::Jetable::nouveau("integrite-cibles");
        let dossier = racine.join("services");
        std::fs::create_dir(&dossier).unwrap();
        let fichier = dossier.join("exemple.service");
        std::fs::write(&fichier, b"avant").unwrap();
        let cibles = [dossier.clone()];
        let (avant, erreurs) = relever(&cibles);
        assert!(erreurs.is_empty() && avant.len() == 1);
        let passe = || signaler_dans(&suivi, &avant, relever(&cibles));
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o300)).unwrap();
        if std::fs::read_dir(&dossier).is_ok() {
            return crate::essais::saute("le compte peut lire un dossier sans droit de lecture");
        }
        assert_eq!(relever(&cibles).1, [dossier.display().to_string()]);
        let c = constat_de(Reference::Valable(avant.clone()), || relever(&cibles));
        assert_eq!(c.probleme, Some(Niveau::Moyen), "{}", c.message);
        let message = passe().expect("perte de lecture du dossier");
        assert!(
            message.contains("services") && !message.contains("exemple.service"),
            "{message}"
        );
        assert_eq!(passe(), None);
        std::fs::set_permissions(&dossier, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(passe(), None);
        std::fs::set_permissions(&fichier, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&fichier).is_ok() {
            return crate::essais::saute("le compte peut lire un fichier sans droit de lecture");
        }
        assert!(relever(&cibles).0.values().any(|h| h.starts_with("meta:")));
        assert!(passe().expect("perte du contenu").contains("exemple.service"));
        assert_eq!(passe(), None);
    }

    #[test]
    fn empreinte_lisible() {
        let f = crate::essais::temporaire().join(format!("vanguard-integrite-{}", std::process::id()));
        std::fs::write(&f, b"abc").unwrap();
        let h = empreinte(&f).unwrap();
        // BLAKE3 de « abc ».
        assert_eq!(h, "b3:6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85");
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn bilan_sans_reference() {
        let c = constat_de(Reference::Absente, || panic!("aucune lecture"));
        assert!(!c.verifie);
    }

    #[test]
    fn bilan_sans_contenu() {
        let e: Etat = [("a".into(), "meta:1:2".into())].into();
        let c = constat_de(Reference::Valable(e.clone()), || (e, vec![]));
        assert!(!c.verifie);
        assert!(!c.message.contains("identiques"));
    }

    #[test]
    fn erreur_apres_une_entree_conserve_la_reference() {
        let dossier = crate::essais::Jetable::nouveau("integrite-partielle");
        let p = dossier.join("a");
        let q = dossier.join("b");
        std::fs::write(&p, b"abc").unwrap();
        std::fs::write(&q, b"abc").unwrap();
        let (avant, erreurs) = relever(&[dossier.to_path_buf()]);
        assert_eq!(erreurs, Vec::<String>::new());
        assert_eq!(avant.len(), 2);
        std::fs::write(&p, b"def").unwrap();
        let mut lecture = Lecture::default();
        relever_dossier(
            &dossier,
            [Ok(p.clone()), Err(std::io::ErrorKind::PermissionDenied.into())].into_iter(),
            &mut lecture,
        );
        let e = comparer(&avant, &lecture.0, &lecture.1);
        assert_eq!(e.modifies, [p.display().to_string()]);
        assert_eq!(e.pertes, [dossier.display().to_string()]);
        assert_eq!(e.supprimes, Vec::<String>::new());
        assert!(!peut_enregistrer(&Reference::Valable(avant.clone()), &lecture));
        assert!(!peut_enregistrer(&Reference::Absente, &lecture));
        verifier_releve(true, lecture.clone(), Reference::Valable(avant.clone()), |_| {
            panic!("ne rien remplacer")
        });
        verifier_releve(false, lecture.clone(), Reference::Absente, |_| panic!("ne rien créer"));
        let c = constat_de(Reference::Valable(avant), || lecture);
        assert_eq!(c.probleme, Some(Niveau::Moyen));
        assert!(c.message.contains("incomplète"));
    }

    #[test]
    fn empreinte_connue_conservee() {
        let avant: Etat = [("a".into(), "b3:aa".into())].into();
        let meta: Etat = [("a".into(), "meta:1:1".into())].into();
        let reference = Reference::Valable(avant.clone());
        assert!(!peut_enregistrer(&reference, &(meta.clone(), vec![])));
        assert!(!peut_enregistrer(&reference, &Lecture::default()));
        assert!(peut_enregistrer(&reference, &(avant, vec![])));
        assert!(peut_enregistrer(&Reference::Absente, &(meta.clone(), vec![])));
        let mut appel = false;
        verifier_releve(false, (meta, vec![]), Reference::Absente, |_| {
            appel = true;
            true
        });
        assert!(appel);
    }

    #[test]
    fn abonnements_et_interruption() {
        let verifier = || {
            assert!(annonce_suivi(0, 0, 3).contains('✖'));
            assert!(annonce_suivi(0, 2, 3).contains('✖'));
            assert!(annonce_suivi(1, 2, 3).contains('✖'));
            assert!(annonce_suivi(2, 2, 3).contains('●'));
        };
        verifier();
        crate::langue::en_anglais(verifier);
        let e = notify::Event::new(notify::EventKind::Any);
        assert!(evenement_fiable(Ok(e.clone())).is_some());
        assert!(evenement_fiable(Ok(e.set_flag(notify::event::Flag::Rescan))).is_none());
        assert!(evenement_fiable(Err(notify::Error::generic("essai"))).is_none());
    }
}
