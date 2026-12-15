//! Ce que partagent les essais de la fenêtre.

/// Un essai qui n'a rien vérifié le dit, et verifier.sh le compte (`VANGUARD_TESTS_SAUTES`, comme `essais::saute`
/// du programme).
#[track_caller]
#[allow(
    clippy::expect_used,
    reason = "un saut demandé mais non compté doit faire échouer l'essai"
)]
pub fn sauter(raison: &str) {
    let ou = std::panic::Location::caller();
    let nom = std::thread::current().name().unwrap_or("?").to_string();
    eprintln!("essai SAUTÉ ({nom}) : {raison}");
    if let Some(fichier) = std::env::var_os("VANGUARD_TESTS_SAUTES") {
        use std::io::Write;
        let ligne = format!("{nom}\t{raison}\t{}:{}\n", ou.file(), ou.line());
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(fichier)
            .and_then(|mut f| f.write_all(ligne.as_bytes()))
            .expect("impossible de noter le saut dans VANGUARD_TESTS_SAUTES");
    }
}

/// Le dossier jetable d'un essai qui lance un faux `vanguard` : `essais-fenetre/<nom>-<pid>`, à côté du programme
/// d'essai, donc dans le vrai dossier de compilation. Le chemin est résolu (ni lien ni « .. ») : le garde du lanceur
/// refuse, à raison, un chemin dont un dossier est un lien, et `target` en est un quand la compilation se fait sur un
/// autre disque. Le garde n'est pas assoupli pour les essais : ce sont eux qui lui donnent un vrai chemin. Le dossier
/// n'est pas créé ici.
#[cfg(unix)]
// Un module d'essais : y planter est la façon d'échouer (la règle anti-panique vise le programme).
#[allow(clippy::expect_used)]
pub fn banc(nom: &str) -> std::path::PathBuf {
    let programme = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .expect("le chemin du programme d'essai");
    // …/debug/deps/vanguard_fenetre-… : le dossier du profil (debug), sinon celui du programme.
    let deps = programme.parent().expect("le dossier du programme d'essai");
    let profil = deps.parent().unwrap_or(deps);
    profil
        .join("essais-fenetre")
        .join(format!("{nom}-{}", std::process::id()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    // Seul le fils reçoit la variable d'essai. Les autres essais gardent leur propre registre.
    fn lancer(fichier: Option<&Path>) -> std::process::Output {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "essais::tests::un_saut_se_note_si_demande", "--nocapture"])
            .env("VANGUARD_ESSAI_REGISTRE_FILS", "1")
            .env_remove("VANGUARD_TESTS_SAUTES");
        if let Some(chemin) = fichier {
            c.env("VANGUARD_TESTS_SAUTES", chemin);
        }
        c.output().unwrap()
    }

    #[test]
    fn un_saut_se_note_si_demande() {
        if std::env::var_os("VANGUARD_ESSAI_REGISTRE_FILS").is_some() {
            super::sauter("témoin du registre");
            return;
        }
        let sans = lancer(None);
        assert!(sans.status.success());
        assert!(String::from_utf8_lossy(&sans.stderr).contains("témoin du registre"));
        let dossier = std::env::temp_dir().join(format!("registre-fenetre-{}", std::process::id()));
        std::fs::create_dir(&dossier).unwrap();
        let fichier = dossier.join("sauts");
        std::fs::write(&fichier, "avant\n").unwrap();
        assert!(lancer(Some(&fichier)).status.success());
        let s = std::fs::read_to_string(&fichier).unwrap();
        std::fs::remove_file(&fichier).unwrap();
        std::fs::remove_dir(&dossier).unwrap();
        assert!(
            s.starts_with("avant\nessais::tests::un_saut_se_note_si_demande\ttémoin du registre\t"),
            "{s}"
        );
        assert_eq!(s.lines().count(), 2);
    }

    fn doit_echouer(chemin: &Path) {
        let r = lancer(Some(chemin));
        assert_eq!(r.status.code(), Some(101), "{}", String::from_utf8_lossy(&r.stderr));
        assert!(String::from_utf8_lossy(&r.stderr).contains("VANGUARD_TESTS_SAUTES"));
    }

    #[test]
    fn le_refus_d_ouvrir_le_registre_fait_echouer_l_essai() {
        doit_echouer(&std::env::temp_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn le_refus_d_ecrire_dans_le_registre_fait_echouer_l_essai() {
        let plein = Path::new("/dev/full");
        assert!(std::fs::OpenOptions::new().append(true).open(plein).is_ok());
        doit_echouer(plein);
    }
}
