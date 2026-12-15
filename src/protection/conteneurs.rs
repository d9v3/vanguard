//! Failles des images de conteneurs : trivy (libre, licence Apache 2.0), lancé s'il est installé, relit les paquets de
//! chaque image Docker (ou Podman) de cet ordinateur et dit ceux qui ont une faille connue, grave ou critique. Une image
//! ne se met pas à jour toute seule : un conteneur lancé il y a un an garde les failles de ce jour-là. Lecture seule ;
//! trivy télécharge sa base des failles (plusieurs dizaines de Mo) avant la première analyse.

// Sous Linux seulement : les parties Windows ne sont pas encore relues ; le lint y viendra avec elles.
#![cfg_attr(target_os = "linux", warn(clippy::arithmetic_side_effects, clippy::as_conversions))]

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::protection::outil::{self, Externe, Linux};
use crate::ui::*;

mod resultat;

/// Bornes de `--json` : un examen lancé par la fenêtre ou un script ne tourne pas une heure.
const IMAGES_MAX: usize = 30;
const BUDGET_S: u64 = 600;
const PAR_IMAGE_S: u64 = 300;

const TRIVY: Externe = Externe {
    nom: "trivy",
    presentation: (
        "trivy (libre, licence Apache 2.0) cherche les failles connues des images ; il n'est pas installé.",
        "trivy (open source, Apache 2.0 license) looks for known flaws in images; it is not installed.",
    ),
    linux: Linux::Arch,
    winget: "AquaSecurity.Trivy",
    site: "https://trivy.dev",
};

/// Les images d'un `image ls --format '{{.Repository}}:{{.Tag}}'`. Celles sans nom (« `<none>` », restes d'une
/// construction) sont sautées ; un nom qui commencerait par « - » aussi, qui passerait pour une option.
fn images(sortie: &str) -> (Vec<String>, usize) {
    let mut noms = Vec::new();
    let mut ecartees = 0usize;
    for ligne in sortie.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if ligne.contains("<none>")
            || ligne.starts_with('-')
            || ligne.contains(char::is_whitespace)
            || ligne.ends_with(':')
        {
            ecartees = ecartees.saturating_add(1);
        } else {
            noms.push(ligne.to_string());
        }
    }
    noms.sort();
    noms.dedup();
    (noms, ecartees)
}

/// Une faille connue d'un paquet de l'image.
#[derive(Debug, PartialEq)]
pub(crate) struct Faille {
    pub id: String,
    pub paquet: String,
    pub critique: bool,
    /// Une version du paquet la corrige : mettre l'image à jour suffit.
    pub corrigee: bool,
}

/// Un rapport incomplet ne donne jamais une image saine. Conserver les alertes déjà lisibles dans ce cas.
#[derive(Debug, Default)]
struct Rapport {
    failles: Vec<Faille>,
    partiel: bool,
}

fn faille(v: &serde_json::Value) -> Option<Faille> {
    let champ = |nom: &str| v.get(nom)?.as_str().filter(|s| !s.trim().is_empty());
    let critique = match champ("Severity")? {
        "CRITICAL" => true,
        "HIGH" => false,
        _ => return None,
    };
    Some(Faille {
        id: affichable(champ("VulnerabilityID")?),
        paquet: affichable(champ("PkgName")?),
        critique,
        corrigee: v
            .get("FixedVersion")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|f| !f.is_empty()),
    })
}

/// Trivy peut omettre Results (rapport v2 identifié) ou Vulnerabilities (cible sans faille).
/// Un champ présent mais de mauvais type n'est jamais une liste vide.
fn lire_rapport(json: &str) -> Option<Rapport> {
    let valeur: serde_json::Value = serde_json::from_str(json).ok()?;
    let objet = valeur.as_object()?;
    if objet.get("SchemaVersion").is_some_and(|v| v.as_u64() != Some(2)) {
        return None;
    }
    let mut rapport = Rapport::default();
    if objet
        .get("ArtifactName")
        .is_some_and(|v| v.as_str().is_none_or(|n| n.trim().is_empty()))
    {
        rapport.partiel = true;
    }
    let Some(resultats) = objet.get("Results") else {
        return (objet.get("SchemaVersion")?.as_u64()? == 2 && !objet.get("ArtifactName")?.as_str()?.trim().is_empty())
            .then_some(rapport);
    };
    for resultat in resultats.as_array()? {
        if resultat
            .get("Target")
            .and_then(serde_json::Value::as_str)
            .is_none_or(|n| n.trim().is_empty())
        {
            rapport.partiel = true;
        }
        let Some(liste) = resultat.get("Vulnerabilities") else {
            continue;
        };
        let Some(liste) = liste.as_array() else {
            rapport.partiel = true;
            continue;
        };
        for valeur in liste {
            if valeur.get("FixedVersion").is_some_and(|v| !v.is_string()) {
                rapport.partiel = true;
            }
            if let Some(f) = faille(valeur) {
                rapport.failles.push(f);
            } else {
                rapport.partiel = true;
            }
        }
    }
    (!rapport.partiel || !rapport.failles.is_empty()).then_some(rapport)
}

/// Les images de Docker par son API (/var/run/docker.sock), une par ligne comme la CLI les écrit ; `None` : Podman,
/// un démon désigné (jamais lu : `demon_designe`), ou le démon injoignable (la CLI dira).
#[cfg(target_os = "linux")]
fn images_par_l_api(source: &str) -> Option<String> {
    use crate::machine::linux::docker_api;
    if source != "docker" || !docker_api::hote_par_defaut() {
        return None;
    }
    docker_api::images_sur(Path::new(docker_api::PRISE))
        .ok()
        .map(|v| v.join("\n"))
}

#[cfg(not(target_os = "linux"))]
fn images_par_l_api(_: &str) -> Option<String> {
    None
}

/// Ce qui désigne le démon que la CLI de la personne lirait (`docker_api::demon_designe` : DOCKER_HOST…, ou le
/// config.json de la maison), pour Docker sous Linux. Ses images ne sont pas lues : la CLI de Vanguard suivait ce
/// contexte, et un faux démon du compte disait « aucune image », vérifié (V-3, relecture du sous-lot c2 de la 0.95).
#[cfg(target_os = "linux")]
fn demon_designe(source: &str) -> Option<&'static str> {
    (source == "docker")
        .then(crate::machine::linux::docker_api::demon_designe)
        .flatten()
}

#[cfg(not(target_os = "linux"))]
fn demon_designe(_: &str) -> Option<&'static str> {
    None
}

/// Le moteur de conteneurs de cet ordinateur : Docker, sinon Podman.
fn moteur() -> Option<(&'static str, PathBuf)> {
    ["docker", "podman"]
        .into_iter()
        .find_map(|nom| outil::trouver(nom).map(|chemin| (nom, chemin)))
}

/// Les images de Docker ou de Podman, une par ligne ; `None` : liste illisible.
fn lister(source: &str, moteur: &Path) -> Option<String> {
    // Docker : son API locale d'abord (lecture seule), sa CLI sur la même prise si l'API ne répond pas. Un démon
    // désigné n'arrive pas jusqu'ici (`demon_designe`).
    images_par_l_api(source).or_else(|| images_par_la_cli(source, moteur))
}

/// `image ls` par la CLI du moteur (`cli_des_images`).
fn images_par_la_cli(source: &str, moteur: &Path) -> Option<String> {
    crate::commande::lancer(
        cli_des_images(source, moteur).args(["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"]),
        30,
    )
    .filter(|r| r.code == Some(0))
    .map(|r| r.sortie)
}

/// La CLI qui liste les images : le moteur trouvé par le PATH (un outil que la personne installe elle-même, cherché
/// là exprès, comme le dit le CHANGELOG de la 0.95). Docker sous Linux : sur la prise par défaut et sans rien de la
/// maison (`-H`, et `--config` vers un dossier qui n'existe pas), comme `docker ps` du bilan. Sans eux, elle suivait le
/// contexte d'un config.json écrit par le compte (après `demon_designe`, ou à côté d'un DOCKER_CONFIG) jusqu'à un faux
/// démon, qui disait « aucune image », vérifié (V-3, relecture du sous-lot c2 de la 0.95). Podman, et Docker ailleurs
/// que sous Linux : inchangés.
#[cfg(target_os = "linux")]
fn cli_des_images(source: &str, moteur: &Path) -> Command {
    let mut commande = Command::new(moteur);
    if source == "docker" {
        let hote = format!("unix://{}", crate::machine::linux::docker_api::PRISE);
        commande.args(["--config", "/nonexistent/vanguard-docker", "-H", &hote]);
    }
    commande
}

#[cfg(not(target_os = "linux"))]
fn cli_des_images(_: &str, moteur: &Path) -> Command {
    Command::new(moteur)
}

/// Les options qui font parler trivy à sa base seulement, sur chaque `trivy image` : sans `--skip-version-check` ET
/// `--disable-telemetry`, trivy 0.77 envoie à check.trivy.dev, à chaque analyse, un identifiant tiré du nom et de
/// l'adresse MAC de l'ordinateur (`pkg/notification/notice.go` : un seul des deux ne suffit pas). `--config ""` et
/// `--ignorefile ""` : ni `trivy.yaml` ni `.trivyignore` d'un dossier (une chaîne vide coupe leur lecture) ; un
/// `.trivyignore` à côté effaçait en silence des failles de toutes les images. `--module-dir` vers le dossier neutre :
/// aucun module WASM de `~/.trivy/modules`, qui peut changer le résultat après l'analyse (`pkg/module`).
const OPTIONS_PROPRES: [&str; 6] = [
    "--skip-version-check",
    "--disable-telemetry",
    "--config",
    "",
    "--ignorefile",
    "",
];

/// trivy prêt à lancer, propre : depuis `neutre` (un dossier vide à Vanguard, `Neutre`), sans aucune variable `TRIVY_*`
/// de `environnement` (trivy lit chacune comme son option : `TRIVY_IGNOREFILE`, `TRIVY_IGNORE_POLICY`,
/// `TRIVY_DISABLE_TELEMETRY=false`…, posées par n'importe quel programme du compte). Les noms comparés en majuscules :
/// Windows ne distingue pas la casse des variables. Le modèle : `secrets_git::garder`.
/// raccourci : la base des failles et le cache d'analyse de trivy restent ceux du compte (`~/.cache/trivy`, par HOME
/// ou XDG_CACHE_HOME, hérités) : un programme du compte peut vider ou remplacer la base, et une image se lit alors
/// « aucune faille grave connue » ; en mode interactif, un cache d'analyse préparé aussi. À améliorer par un cache
/// propre à Vanguard (étude P7).
fn trivy_propre(trivy: &Path, neutre: &Path, environnement: impl IntoIterator<Item = std::ffi::OsString>) -> Command {
    let mut c = Command::new(trivy);
    c.current_dir(neutre);
    for nom in environnement {
        if nom.to_string_lossy().to_ascii_uppercase().starts_with("TRIVY_") {
            c.env_remove(nom);
        }
    }
    c
}

/// `trivy image` propre (`trivy_propre`, `OPTIONS_PROPRES`, ses modules dans `neutre`), suivi de `args`.
fn trivy_image(trivy: &Path, neutre: &Path, args: &[&str]) -> Command {
    let mut c = trivy_propre(trivy, neutre, std::env::vars_os().map(|(nom, _)| nom));
    c.arg("image")
        .args(OPTIONS_PROPRES)
        .arg("--module-dir")
        .arg(neutre)
        .args(args);
    c
}

/// Un dossier vide créé pour Vanguard seul (`isoler::dossier_jetable` : nom imprévisible, 0700), d'où trivy est lancé
/// et où il cherche ses modules ; retiré à la fin, même sur une sortie anticipée.
struct Neutre(PathBuf);

impl Neutre {
    fn nouveau() -> Option<Neutre> {
        crate::protection::isoler::dossier_jetable().ok().map(Neutre)
    }
}

impl Drop for Neutre {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Ce que dit l'aide de `trivy image` (`trivy_propre_possible`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Propre {
    /// Il connaît les deux options : il analyse.
    Oui,
    /// Trop ancien : son aide ne les nomme pas, ou il les refuse (« unknown flag »).
    Ancien,
    /// Pas lancé (programme qui ne s'exécute pas, délai dépassé) ou en échec pour une autre raison : rien sur sa
    /// version, rien à mettre à jour.
    PasLance,
}

/// Ce trivy connaît-il les deux options qui coupent sa requête (`OPTIONS_PROPRES`) ? Lu dans l'aide de `trivy image`
/// (sans requête : seule une analyse la fait). Une version plus ancienne refuserait l'option : elle n'est pas lancée,
/// et c'est dit (`TrivyAncien`), plutôt qu'une analyse qui échouerait sans raison ; un trivy qui ne répond pas l'est
/// autrement (`TrivyPasLance`) : « mettez-le à jour » y enverrait la personne au mauvais endroit.
fn trivy_propre_possible(trivy: &Path, neutre: &Path) -> Propre {
    match crate::commande::lancer(&mut trivy_image(trivy, neutre, &["--help"]), 30) {
        Some(r) if r.code == Some(0) && aide_propre(&r.sortie) => Propre::Oui,
        Some(r) if r.code == Some(0) || r.erreurs.contains("unknown flag") => Propre::Ancien,
        _ => Propre::PasLance,
    }
}

/// L'aide de `trivy image` nomme-t-elle les deux options ? Pur.
fn aide_propre(aide: &str) -> bool {
    ["--skip-version-check", "--disable-telemetry"]
        .iter()
        .all(|o| aide.split_whitespace().any(|m| m.trim_end_matches(',') == *o))
}

/// `hors_ligne` (pour `--json`) : rien ne se télécharge (ni la base Java, ni les dépendances en ligne), rien ne
/// s'écrit dans le cache de trivy. Toujours propre (`trivy_image`) : ni vérification de version ni télémétrie.
fn analyser_image(
    trivy: &Path,
    neutre: &Path,
    source: &str,
    image: &str,
    hors_ligne: bool,
    secondes: u64,
) -> Option<Rapport> {
    let mut args = Vec::new();
    if hors_ligne {
        args.extend(["--skip-java-db-update", "--offline-scan", "--cache-backend", "memory"]);
    }
    args.extend([
        "--quiet",
        "--skip-db-update",
        "--scanners",
        "vuln",
        "--severity",
        "HIGH,CRITICAL",
        "--format",
        "json",
        "--image-src",
        source,
        image,
    ]);
    let r = crate::commande::lancer(&mut trivy_image(trivy, neutre, &args), secondes)?;
    if r.code != Some(0) {
        return None;
    }
    lire_rapport(&r.sortie)
}

/// La date de la base des failles de trivy, sans rien télécharger ; `None` : pas de base, ou illisible. `trivy
/// version` ne prend que les options globales (`--skip-version-check` y serait refusé) et ne fait pas la requête de
/// version : `--config ""` seulement, depuis le dossier neutre et sans `TRIVY_*` (`TRIVY_CACHE_DIR` montrerait la
/// date d'une autre base que celle des analyses).
fn base_de(trivy: &Path, neutre: &Path) -> Option<chrono::DateTime<chrono::Utc>> {
    let r = crate::commande::lancer(
        trivy_propre(trivy, neutre, std::env::vars_os().map(|(nom, _)| nom))
            .args(["version", "--config", "", "--format", "json"]),
        30,
    )?;
    (r.code == Some(0))
        .then(|| resultat::date_de_la_base(&r.sortie))
        .flatten()
}

/// La base des failles téléchargée (ou mise à jour) par trivy, propre (`trivy_image`) ; `false` : pas téléchargée.
fn telecharger_base(trivy: &Path, neutre: &Path) -> bool {
    crate::commande::lancer(&mut trivy_image(trivy, neutre, &["--download-db-only", "--quiet"]), 600)
        .is_some_and(|r| r.code == Some(0))
}

/// Ce que voit l'examen de `--json`, sans rien proposer, installer ni télécharger.
fn relever() -> resultat::Releve {
    use resultat::{Portee, Releve};
    let Some((source, moteur)) = moteur() else {
        return Releve::SansMoteur;
    };
    if let Some(origine) = demon_designe(source) {
        return Releve::DemonDesigne(origine);
    }
    let Some(sortie) = lister(source, &moteur) else {
        return Releve::ListeIllisible(source);
    };
    let (images, ecartees) = images(&sortie);
    let portee = Portee { source, ecartees };
    if images.is_empty() {
        return Releve::SansImage(portee);
    }
    let total = images.len();
    let Some(trivy) = outil::trouver("trivy") else {
        return Releve::SansTrivy { portee, images: total };
    };
    let Some(neutre) = Neutre::nouveau() else {
        return Releve::SansDossierNeutre { portee, images: total };
    };
    match trivy_propre_possible(&trivy, &neutre.0) {
        Propre::Oui => {}
        Propre::Ancien => return Releve::TrivyAncien { portee, images: total },
        Propre::PasLance => return Releve::TrivyPasLance { portee, images: total },
    }
    let Some(base) = base_de(&trivy, &neutre.0) else {
        return Releve::SansBase { portee, images: total };
    };
    let depart = std::time::Instant::now();
    let mut analysees = Vec::new();
    for image in images.iter().take(IMAGES_MAX) {
        // Moins de 10 s de reste : l'image ne serait pas analysée à temps ; elle est comptée non analysée.
        let reste = BUDGET_S.saturating_sub(depart.elapsed().as_secs());
        if reste < 10 {
            break;
        }
        let rapport = analyser_image(&trivy, &neutre.0, source, image, true, reste.min(PAR_IMAGE_S));
        analysees.push((affichable(image), rapport));
    }
    Releve::Analyse {
        portee,
        images: total,
        base,
        analysees,
    }
}

/// `vanguard conteneurs --json` : les images analysées par trivy, s'il est là avec sa base des failles. Rien n'est
/// proposé, installé ni téléchargé. Après inventaire et lecture de la date de la base, au plus 30 images en 10 minutes.
pub fn json() {
    let debut = (chrono::Utc::now(), std::time::Instant::now());
    let r = resultat::resultat(&relever(), debut);
    crate::modele::resultat::verser(&r);
    println!("{}", crate::modele::resultat::json(&r));
}

/// Menu Antivirus et protection › Failles des images Docker, et « vanguard conteneurs ».
pub fn analyser() {
    titre(tr!("Failles des images de conteneurs", "Flaws in container images"));
    let Some((source, moteur)) = moteur() else {
        trp!(
            "  Ni Docker ni Podman sur cet ordinateur : rien à analyser.",
            "  Neither Docker nor Podman on this computer: nothing to scan."
        );
        return;
    };
    if let Some(origine) = demon_designe(source) {
        println!("  ✖ {}", resultat::demon_non_lu(origine));
        return;
    }
    let Some(sortie) = lister(source, &moteur) else {
        trp!(
            "  ✖ Liste des images de {source} illisible. Vérifiez le moteur et les droits d'accès.",
            "  ✖ Cannot read the {source} image list. Check the engine and access permissions."
        );
        return;
    };
    let (images, ecartees) = images(&sortie);
    trp!(
        "  Seul le moteur {source} a été examiné.",
        "  Only the {source} engine was checked."
    );
    let portee = resultat::Portee { source, ecartees };
    if ecartees > 0 {
        println!("  ⚠ {}", portee.omissions());
    }
    if images.is_empty() {
        if ecartees == 0 {
            trp!("  Aucune image dans {source}.", "  No images in {source}.");
        }
        return;
    }
    let Some(trivy) = outil::trouver("trivy").or_else(|| outil::proposer(&TRIVY)) else {
        return;
    };
    let Some(neutre) = Neutre::nouveau() else {
        trp!(
            "  ✖ Dossier de travail de trivy impossible à créer : rien n'est analysé.",
            "  ✖ trivy's working folder could not be created: nothing is scanned."
        );
        return;
    };
    match trivy_propre_possible(&trivy, &neutre.0) {
        Propre::Oui => {}
        Propre::Ancien => {
            println!("  ✖ {}", resultat::trivy_ancien());
            return;
        }
        Propre::PasLance => {
            println!("  ✖ {}", resultat::trivy_pas_lance());
            return;
        }
    }
    trp!(
        "  Base des failles de trivy : mise à jour (plusieurs dizaines de Mo la première fois ; sa base Java s'y ajoute à la première image qui contient du Java)…",
        "  trivy's flaw database: updating (several tens of MB the first time; its Java database is added at the first image that contains Java)…"
    );
    if !telecharger_base(&trivy, &neutre.0) {
        trp!(
            "  ✖ Base des failles impossible à télécharger (Internet ?) : rien n'est conclu.",
            "  ✖ Flaw database could not be downloaded (Internet?): nothing is concluded."
        );
        return;
    }
    let rouge = couleur(crate::risk::Niveau::Eleve);
    let mut a_mettre_a_jour = 0usize;
    for image in &images {
        let nom = affichable(image);
        let Some(rapport) = analyser_image(&trivy, &neutre.0, source, image, false, 600) else {
            println!(
                "  ⚠ {}",
                trf!(
                    "{nom} : pas pu être analysée, rien n'est conclu pour elle.",
                    "{nom}: could not be scanned, nothing is concluded for it."
                )
            );
            continue;
        };
        if rapport.partiel {
            trp!("  ⚠ Rapport incomplet pour {nom}.", "  ⚠ Incomplete report for {nom}.");
        }
        let failles = rapport.failles;
        if failles.is_empty() {
            println!(
                "  {VERT}✔{RESET} {}",
                trf!("{nom} : aucune faille grave connue", "{nom}: no known serious flaw")
            );
            continue;
        }
        a_mettre_a_jour = a_mettre_a_jour.saturating_add(1);
        let critiques = failles.iter().filter(|f| f.critique).count();
        let corrigees = failles.iter().filter(|f| f.corrigee).count();
        println!(
            "  {rouge}✖{RESET} {}",
            trf!(
                "{nom} : {critiques} critique(s), {} grave(s) ; {corrigees} corrigée(s) par une version plus récente",
                "{nom}: {critiques} critical, {} serious; {corrigees} fixed by a newer version",
                failles.len().saturating_sub(critiques)
            )
        );
        for f in failles.iter().filter(|f| f.critique).take(5) {
            println!("      {GRIS}{} ({}){RESET}", f.id, f.paquet);
        }
    }
    if a_mettre_a_jour > 0 {
        println!();
        for ligne in envelopper(
            tr!(
                "Une image ne se met pas à jour toute seule. Récupérez sa dernière version (docker pull <image>), puis recréez les conteneurs qui s'en servent ; une image que son auteur ne suit plus est à remplacer. Rien n'a été changé.",
                "An image does not update by itself. Fetch its latest version (docker pull <image>), then recreate the containers that use it; an image its author no longer maintains should be replaced. Nothing was changed."
            ),
            LARGEUR - 2,
        ) {
            println!("  {ligne}");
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

    #[test]
    fn liste_des_images() {
        let sortie = "nginx:1.21\n<none>:<none>\nredis:7\nnginx:1.21\n--piege:x\n\n";
        let (noms, ecartees) = images(sortie);
        assert_eq!(noms, ["nginx:1.21", "redis:7"]);
        assert_eq!(ecartees, 2);
        assert_eq!(images("<none>:<none>\n<none>:<none>"), (Vec::new(), 2));
        assert_eq!(images(""), (Vec::new(), 0));
    }

    /// La forme du rapport JSON de trivy (SchemaVersion 2), réduite à ce que Vanguard lit ; valeurs inventées.
    #[test]
    fn rapport_de_trivy() {
        let rapport = r#"{"SchemaVersion":2,"ArtifactName":"nginx:1.21","Results":[
            {"Target":"nginx:1.21 (debian 11.3)","Class":"os-pkgs","Vulnerabilities":[
                {"VulnerabilityID":"CVE-2022-1292","PkgName":"openssl","InstalledVersion":"1.1.1n","FixedVersion":"1.1.1o","Severity":"CRITICAL"},
                {"VulnerabilityID":"CVE-2023-0001","PkgName":"zlib","InstalledVersion":"1.2.11","FixedVersion":"","Severity":"HIGH"}]},
            {"Target":"app/package-lock.json","Class":"lang-pkgs"}]}"#;
        let f = lire_rapport(rapport).unwrap().failles;
        assert_eq!(f.len(), 2);
        assert!(f[0].critique && f[0].corrigee && f[0].paquet == "openssl");
        assert!(!f[1].critique && !f[1].corrigee);
        // Image sans faille : pas de « Results », ou des résultats sans failles.
        assert_eq!(
            lire_rapport(r#"{"SchemaVersion":2,"ArtifactName":"x"}"#)
                .unwrap()
                .failles,
            []
        );
        assert_eq!(lire_rapport(r#"{"Results":[{"Target":"x"}]}"#).unwrap().failles, []);
        assert!(lire_rapport("").is_none() && lire_rapport(r#"{"Results":3}"#).is_none());
    }

    /// Les variables `TRIVY_*` de l'environnement donné sont retirées (toute casse), les autres gardées ; un trivy dont
    /// l'aide ne nomme pas les deux options qui coupent sa requête n'est pas propre.
    #[test]
    fn trivy_sans_ses_variables_et_aide_lue() {
        use std::ffi::OsString;
        let c = trivy_propre(
            Path::new("/usr/bin/trivy"),
            Path::new("/neutre"),
            ["TRIVY_IGNOREFILE", "trivy_cache_dir", "HOME", "XTRIVY_A"].map(OsString::from),
        );
        // Triées : sous Windows, `get_envs` les rend dans l'ordre des noms sans tenir compte de la casse.
        let mut retirees: Vec<_> = c
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(n, _)| n.to_owned())
            .collect();
        retirees.sort();
        assert_eq!(retirees, ["TRIVY_IGNOREFILE", "trivy_cache_dir"].map(OsString::from));
        assert_eq!(c.get_current_dir(), Some(Path::new("/neutre")));
        assert!(aide_propre("  --disable-telemetry   x\n  --skip-version-check  y"));
        assert!(!aide_propre("  --skip-version-check  y"));
        assert!(!aide_propre("  --disable-telemetry-x  --skip-version-check"));
    }

    /// ES-1 passe 2 (externes-3) : trois issues à l'aide de trivy. Les deux options nommées : il analyse ; une aide
    /// sans elles ou « unknown flag » : trop ancien ; un trivy qui ne s'exécute pas ou échoue autrement : « pas pu être
    /// lancé », jamais « trop ancien, mettez-le à jour ».
    #[cfg(target_os = "linux")]
    #[test]
    fn trivy_trois_issues() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::essais::Jetable::nouveau("trivy-issues");
        let neutre = d.join("neutre");
        std::fs::create_dir(&neutre).unwrap();
        let cas = [
            (
                "echo '      --disable-telemetry  x'; echo '      --skip-version-check  y'",
                0o700,
                Propre::Oui,
            ),
            ("echo '      --quiet  x'", 0o700, Propre::Ancien),
            (
                "echo 'Error: unknown flag: --skip-version-check' >&2; exit 1",
                0o700,
                Propre::Ancien,
            ),
            ("echo 'panic: boom' >&2; exit 2", 0o700, Propre::PasLance),
            ("exit 0", 0o600, Propre::PasLance),
        ];
        for (i, (corps, mode, attendu)) in cas.into_iter().enumerate() {
            let faux = d.join(format!("trivy{i}"));
            std::fs::write(&faux, format!("#!/bin/sh\n{corps}\n")).unwrap();
            std::fs::set_permissions(&faux, std::fs::Permissions::from_mode(mode)).unwrap();
            // Un fichier tout juste écrit peut être encore ouvert par un fork d'un autre essai (ETXTBSY) : attendu.
            for _ in 0..50 {
                match std::process::Command::new(&faux).output() {
                    Err(e) if e.raw_os_error() == Some(libc::ETXTBSY) => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    _ => break,
                }
            }
            assert_eq!(trivy_propre_possible(&faux, &neutre), attendu, "{corps}");
        }
    }

    /// Posée dans le processus relancé par l'essai de trivy lancé propre : le faux trivy à appeler.
    #[cfg(target_os = "linux")]
    const RELANCE_TRIVY: &str = "VANGUARD_ESSAI_TRIVY_PROPRE";

    /// Un faux trivy (script) qui note, à chaque appel, son dossier courant, ses arguments (un vide se voit) et les
    /// variables `TRIVY_*` qu'il reçoit, puis répond comme trivy : l'aide de `image`, la base de `version`, un
    /// rapport sans faille sinon.
    #[cfg(target_os = "linux")]
    fn faux_trivy(dossier: &Path) -> (PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let trace = dossier.join("trace.txt");
        let programme = dossier.join("trivy");
        let script = format!(
            r#"#!/bin/sh
{{
  echo "---"
  echo "cwd=$(pwd -P)"
  for a in "$@"; do printf 'arg=[%s]\n' "$a"; done
  env | grep '^TRIVY_' | sed 's/^/env=/'
}} >> '{}'
case " $* " in
  *" --help "*) echo "      --disable-telemetry      disable sending anonymous usage data to Aqua"
                echo "      --skip-version-check     suppress notices about version updates"; exit 0 ;;
  " version "*) echo '{{"VulnerabilityDB":{{"UpdatedAt":"2026-12-01T00:00:00Z"}}}}'; exit 0 ;;
esac
echo '{{"SchemaVersion":2,"Results":[]}}'
"#,
            trace.display()
        );
        std::fs::write(&programme, script).unwrap();
        std::fs::set_permissions(&programme, std::fs::Permissions::from_mode(0o700)).unwrap();
        (programme, trace)
    }

    /// trivy lancé propre (ES-1, étude des scanners du 9 déc.) : trivy 0.77 n'arrête sa requête à check.trivy.dev
    /// (version et télémétrie, avec un identifiant de la machine) que si `--skip-version-check` ET
    /// `--disable-telemetry` sont donnés (`pkg/notification/notice.go`) ; il lit aussi `trivy.yaml` et `.trivyignore`
    /// du dossier courant, et toute variable `TRIVY_*` (un `.trivyignore` à côté efface des failles de toutes les
    /// images). Lancé avec des `TRIVY_*` et depuis un dossier qui a les deux fichiers, chaque appel de Vanguard au faux
    /// trivy doit avoir les deux options, `--config ""`, `--ignorefile ""`, son propre dossier de modules, un dossier
    /// courant à lui, et aucune `TRIVY_*`. `version` n'accepte que les options globales (et ne fait pas la requête) :
    /// `--config ""` seulement.
    #[cfg(target_os = "linux")]
    #[test]
    fn trivy_lance_propre() {
        if let Some(faux) = std::env::var_os(RELANCE_TRIVY) {
            let faux = PathBuf::from(faux);
            let neutre = Neutre::nouveau().unwrap();
            let propre = trivy_propre_possible(&faux, &neutre.0) == Propre::Oui;
            let hors_ligne = analyser_image(&faux, &neutre.0, "docker", "inventee:1", true, 30);
            let en_ligne = analyser_image(&faux, &neutre.0, "docker", "inventee:1", false, 30);
            let base = base_de(&faux, &neutre.0).is_some();
            let telechargee = telecharger_base(&faux, &neutre.0);
            // Les deux rapports doivent être complets, même quand la liste est vide.
            let lire = |r: Option<Rapport>| r.filter(|v| !v.partiel).map(|v| v.failles);
            println!(
                "analyses:{:?}|{:?}|base:{base:?}|propre:{propre}|telechargee:{telechargee}",
                lire(hors_ligne),
                lire(en_ligne)
            );
            return;
        }
        let d = crate::essais::Jetable::nouveau("trivy-propre");
        let (faux, trace) = faux_trivy(&d);
        let piege = d.join("projet");
        std::fs::create_dir_all(&piege).unwrap();
        std::fs::write(piege.join(".trivyignore"), "CVE-2022-1292\n").unwrap();
        std::fs::write(piege.join("trivy.yaml"), "severity: LOW\n").unwrap();
        let s = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "protection::conteneurs::tests::trivy_lance_propre",
                "--nocapture",
            ])
            .current_dir(&piege)
            .env(RELANCE_TRIVY, &faux)
            .env("TRIVY_IGNOREFILE", piege.join(".trivyignore"))
            .env("TRIVY_IGNORE_POLICY", piege.join("politique.rego"))
            .env("TRIVY_DISABLE_TELEMETRY", "false")
            .output()
            .unwrap();
        let sortie = String::from_utf8_lossy(&s.stdout);
        assert!(s.status.success() && sortie.contains("1 passed"), "{sortie}");
        assert!(
            sortie.contains("analyses:Some([])|Some([])|base:true|propre:true|telechargee:true"),
            "le faux trivy n'a pas répondu comme attendu : {sortie}"
        );
        let trace = std::fs::read_to_string(&trace).unwrap();
        let appels: Vec<&str> = trace.split("---\n").filter(|a| !a.is_empty()).collect();
        assert!(appels.len() >= 5, "{trace}");
        for appel in &appels {
            let args: Vec<&str> = appel.lines().filter_map(|l| l.strip_prefix("arg=")).collect();
            let suivi_de = |option: &str, valeur: &str| args.windows(2).any(|w| w[0] == option && w[1] == valeur);
            assert!(
                !appel.lines().any(|l| l.starts_with("env=")),
                "une variable TRIVY_ arrive à trivy : {appel}"
            );
            let cwd = appel.lines().find_map(|l| l.strip_prefix("cwd=")).unwrap_or_default();
            assert!(
                !cwd.is_empty()
                    && Path::new(cwd) != piege.canonicalize().unwrap()
                    && Path::new(cwd) != std::env::current_dir().unwrap().canonicalize().unwrap(),
                "dossier courant hérité : {appel}"
            );
            assert!(
                suivi_de("[--config]", "[]"),
                "trivy.yaml du dossier courant lu : {appel}"
            );
            if args.first() == Some(&"[version]") {
                continue;
            }
            assert_eq!(args.first(), Some(&"[image]"), "{appel}");
            for option in ["[--skip-version-check]", "[--disable-telemetry]"] {
                assert!(args.contains(&option), "{option} manque : {appel}");
            }
            if args.contains(&"[--help]") {
                continue;
            }
            assert!(suivi_de("[--ignorefile]", "[]"), ".trivyignore lu : {appel}");
            assert!(
                args.windows(2)
                    .any(|w| w[0] == "[--module-dir]" && w[1] != "[]" && !w[1].contains("/.trivy/")),
                "modules WASM du compte chargés : {appel}"
            );
        }
    }

    #[test]
    fn rapport_invalide_sans_verdict() {
        for json in [
            "null",
            "[]",
            "{}",
            r#"{"Results":[null]}"#,
            r#"{"Results":[{}]}"#,
            r#"{"SchemaVersion":3,"Results":[]}"#,
            r#"{"ArtifactName":false,"Results":[]}"#,
            r#"{"SchemaVersion":2}"#,
            r#"{"Results":[{"Target":"x","Vulnerabilities":false}]}"#,
            r#"{"Results":[{"Target":"x","Vulnerabilities":null}]}"#,
            r#"{"Results":[{"Target":"x","Vulnerabilities":[null]}]}"#,
            r#"{"Results":[{"Target":"x","Vulnerabilities":[{}]}]}"#,
            r#"{"Results":[{"Target":"x"},{"Target":"y","Vulnerabilities":{}}]}"#,
        ] {
            assert!(lire_rapport(json).is_none(), "{json}");
        }
    }

    /// Posée dans le processus relancé par l'essai V-3 : « releve » (`relever`) ou « cli » (`images_par_la_cli`).
    #[cfg(target_os = "linux")]
    const RELANCE_V3: &str = "VANGUARD_ESSAI_V3_RELANCE";

    /// V-3 (relecture du sous-lot c2 de la 0.95) : la porte de N-2, restée ouverte pour les images. Un contexte choisi
    /// dans ~/.docker/config.json (un fichier que le compte écrit) mène à un faux démon ; la CLI de Vanguard, lancée
    /// avec l'environnement du compte, suivait ce contexte : le faux démon disait « aucune image », et Vanguard
    /// « Aucune image sur cet ordinateur », vérifié. Le démon désigné est dit non vérifié, comme pour les ports ; la
    /// CLI de Vanguard ne suit pas le contexte.
    #[cfg(target_os = "linux")]
    #[test]
    fn contexte_de_la_maison_images_non_verifiees() {
        use crate::machine::linux::docker_api::essais::{FauxDemon, contexte_temoin};
        use std::process::Command;
        match std::env::var(RELANCE_V3).as_deref() {
            Ok("releve") => {
                println!("releve-v3:{:?}", relever());
                return;
            }
            Ok(_) => {
                let lu = moteur().map(|(source, chemin)| images_par_la_cli(source, &chemin));
                println!("cli-v3:{lu:?}");
                return;
            }
            Err(_) => {}
        }
        let Some(cli) = crate::commande::outil_systeme("docker") else {
            return crate::essais::saute("docker absent");
        };
        let maison = crate::essais::Jetable::nouveau("v3-docker-images");
        let demon = FauxDemon::nouveau("v3-docker");
        let reglages = contexte_temoin(&maison, &demon);
        std::fs::write(reglages.join("config.json"), br#"{"currentContext":"temoin"}"#).unwrap();
        let systeme = "/usr/bin:/bin".to_string();
        let lancer = |c: &mut Command, path: &str| {
            c.env_remove("DOCKER_HOST")
                .env_remove("DOCKER_CONTEXT")
                .env_remove("DOCKER_CONFIG")
                .env("HOME", &*maison)
                .env("PATH", path)
                .output()
                .unwrap()
        };
        // Témoin : la CLI de la personne suit ce contexte jusqu'au faux démon. Sans lui, « jamais joint » ne prouverait
        // rien.
        let avant = demon.connexions();
        let s = lancer(Command::new(&cli).args(["image", "ls"]), &systeme);
        assert!(
            demon.connexions() > avant,
            "contexte témoin pas suivi : {}",
            String::from_utf8_lossy(&s.stderr)
        );
        let relancer = |mode: &str| {
            let s = lancer(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "protection::conteneurs::tests::contexte_de_la_maison_images_non_verifiees",
                        "--nocapture",
                    ])
                    .env(RELANCE_V3, mode),
                &systeme,
            );
            let texte = String::from_utf8_lossy(&s.stdout).into_owned();
            assert!(s.status.success() && texte.contains("1 passed"), "{texte}");
            texte
        };
        let avant = demon.connexions();
        let texte = relancer("releve");
        let releve = texte
            .lines()
            .find_map(|l| l.strip_prefix("releve-v3:"))
            .unwrap_or_default();
        assert_eq!(
            releve,
            format!(
                "DemonDesigne({:?})",
                crate::machine::linux::docker_api::CONFIG_DE_LA_MAISON
            ),
            "{texte}"
        );
        assert_eq!(demon.connexions(), avant, "images lues sur le faux démon : {texte}");
        let texte = relancer("cli");
        assert!(texte.contains("cli-v3:Some("), "{texte}");
        assert_eq!(
            demon.connexions(),
            avant,
            "la CLI de Vanguard a suivi le contexte de la maison : {texte}"
        );
    }
}
