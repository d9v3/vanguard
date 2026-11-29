//! Les trois actions polkit de l'état tenu par root (`etat_root`), posées par la pose du garde et sa mise à jour,
//! retirées par son retrait. pkexec choisit l'action dont `exec.path` et `exec.argv1` correspondent à la commande :
//! une par baisse (`auth_admin` partout, jamais « keep »), dont la fenêtre dit laquelle et sa durée au plus, et la
//! remontée et le budget (`yes` : rien n'est demandé, le programme root n'y fait que remonter la protection ou
//! consommer le budget).

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::path::Path;

use crate::etat_root::{
    ACTION_DISCRET, ACTION_REMONTER, ACTION_TEMPS_REEL, ARGV_DISCRET, ARGV_REMONTER, ARGV_TEMPS_REEL,
    COUPURE_REPRISE_MAX, TOUJOURS_DISCRET_MAX,
};
use crate::modele::Echec;

/// Une action `auth_admin` (une baisse) : sa description et son message, en anglais puis en français.
fn baisse(id: &str, argv1: &str, programme: &str, textes: [&str; 4]) -> String {
    let [description, description_fr, message, message_fr] = textes;
    format!(
        r#"  <action id="{id}">
    <description>{description}</description>
    <description xml:lang="fr">{description_fr}</description>
    <message>{message}</message>
    <message xml:lang="fr">{message_fr}</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{programme}</annotate>
    <annotate key="org.freedesktop.policykit.exec.argv1">{argv1}</annotate>
  </action>
"#
    )
}

/// Le fichier .policy, tel qu'il est posé. Les durées viennent des échéances que root tient (`etat_root`).
pub(crate) fn texte() -> String {
    let programme = super::PROGRAMME;
    let jours = TOUJOURS_DISCRET_MAX / (24 * 3600);
    let heures = COUPURE_REPRISE_MAX / 3600;
    let discret = baisse(
        ACTION_DISCRET,
        ARGV_DISCRET,
        programme,
        [
            "Switch Vanguard to “Always quiet”",
            "Passer Vanguard en « Toujours discret »",
            &format!(
                "Vanguard asks for the administrator password to switch this account to “Always quiet” (the hourly pass waits up to 6 hours), for {jours} days at most"
            ),
            &format!(
                "Vanguard demande le mot de passe d'administrateur pour passer ce compte en « Toujours discret » (la passe horaire attend jusqu'à 6 heures), {jours} jours au plus"
            ),
        ],
    );
    let temps_reel = baisse(
        ACTION_TEMPS_REEL,
        ARGV_TEMPS_REEL,
        programme,
        [
            "Pause Vanguard's real-time protection",
            "Couper la protection en temps réel de Vanguard",
            &format!(
                "Vanguard asks for the administrator password to pause the real-time protection of this account, for {heures} hours at most"
            ),
            &format!(
                "Vanguard demande le mot de passe d'administrateur pour couper la protection en temps réel de ce compte, {heures} heures au plus"
            ),
        ],
    );
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD polkit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/software/polkit/policyconfig-1.dtd">
<!-- Posé par le garde de Vanguard ; retiré par son retrait. -->
<policyconfig>
  <vendor>Vanguard</vendor>
  <vendor_url>https://github.com/d9v3</vendor_url>
{discret}{temps_reel}  <action id="{ACTION_REMONTER}">
    <description>Raise a Vanguard protection setting</description>
    <description xml:lang="fr">Remonter un réglage de protection de Vanguard</description>
    <message>Vanguard raises a protection setting of this account</message>
    <message xml:lang="fr">Vanguard remonte un réglage de protection de ce compte</message>
    <defaults>
      <allow_any>yes</allow_any>
      <allow_inactive>yes</allow_inactive>
      <allow_active>yes</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{programme}</annotate>
    <annotate key="org.freedesktop.policykit.exec.argv1">{ARGV_REMONTER}</annotate>
  </action>
</policyconfig>
"#
    )
}

/// Pose le fichier dans `dossier` (le dossier des actions de polkit, à root seul ; s'il manque, polkit n'est pas
/// là : rien n'est posé, et l'état reste tenu par le compte, dit).
pub(crate) fn poser_dans(dossier: &Path, fichier: &Path, proprietaire: u32) -> Result<bool, Echec> {
    let Ok(m) = std::fs::symlink_metadata(dossier) else {
        return Ok(false);
    };
    if proprietaire == 0 {
        super::poser::dossier_root(dossier)?;
    } else if !m.is_dir() {
        return Ok(false);
    }
    super::poser::ecrire_root(fichier, texte().as_bytes(), 0o644)?;
    Ok(true)
}

/// Pose le vrai fichier (en root).
pub(crate) fn poser() -> Result<bool, Echec> {
    poser_dans(
        Path::new(crate::etat_root::DOSSIER_POLITIQUES),
        Path::new(crate::etat_root::POLITIQUE),
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    /// Le contenu des balises `nom` d'une action.
    fn action<'a>(t: &'a str, id: &str) -> &'a str {
        let debut = t.find(&format!("<action id=\"{id}\">")).expect("action");
        let fin = t[debut..].find("</action>").expect("fin");
        &t[debut..][..fin]
    }

    /// Chaque baisse a son action, qui demande le mot de passe d'administrateur partout, sans « keep », et dit
    /// laquelle et sa durée au plus ; la remontée ne demande rien ; chacune est liée au programme root et à son
    /// seul argv1.
    #[test]
    fn actions_et_accords() {
        let t = texte();
        assert!(!t.contains("auth_admin_keep"));
        assert!(!t.contains("auth_self"));
        for (id, argv1, mots) in [
            (
                ACTION_DISCRET,
                ARGV_DISCRET,
                [
                    "“Always quiet”",
                    "« Toujours discret »",
                    "7 days at most",
                    "7 jours au plus",
                ],
            ),
            (
                ACTION_TEMPS_REEL,
                ARGV_TEMPS_REEL,
                [
                    "pause the real-time protection",
                    "couper la protection en temps réel",
                    "24 hours at most",
                    "24 heures au plus",
                ],
            ),
        ] {
            let b = action(&t, id);
            for cle in ["allow_any", "allow_inactive", "allow_active"] {
                assert!(b.contains(&format!("<{cle}>auth_admin</{cle}>")), "{id} {cle}");
            }
            assert_eq!(b.matches("auth_admin").count(), 3, "{id}");
            assert!(b.contains(&format!(">{}</annotate>", super::super::PROGRAMME)));
            assert!(b.contains(&format!(
                "<annotate key=\"org.freedesktop.policykit.exec.argv1\">{argv1}</annotate>"
            )));
            assert_eq!(b.matches("exec.argv1").count(), 1, "{id}");
            // Le message, dans les deux langues, dit QUELLE baisse et sa durée au plus.
            let messages: String = b.lines().filter(|l| l.contains("<message")).collect();
            for mot in mots {
                assert!(messages.contains(mot), "{id} : {mot}");
            }
        }
        let r = action(&t, ACTION_REMONTER);
        assert_eq!(r.matches(">yes<").count(), 3);
        assert!(!r.contains("auth_"));
        assert!(r.contains(&format!(
            "<annotate key=\"org.freedesktop.policykit.exec.argv1\">{ARGV_REMONTER}</annotate>"
        )));
        assert!(r.contains(&format!(">{}</annotate>", super::super::PROGRAMME)));
        assert_eq!(t.matches("<action ").count(), 3);
        assert_eq!(t.matches("auth_admin").count(), 6);
        assert_eq!(t.matches(">yes<").count(), 3);
    }

    /// Valide contre la DTD de polkit quand elle est là (xmllint, hors ligne).
    #[test]
    fn valide_contre_la_dtd() {
        let dtd = Path::new("/usr/share/polkit-1/policyconfig-1.dtd");
        let xmllint = Path::new("/usr/bin/xmllint");
        if !dtd.is_file() || !xmllint.is_file() {
            return crate::essais::saute("xmllint ou la DTD de polkit absents");
        }
        let d = crate::essais::Jetable::nouveau("politique-dtd");
        let f = d.join("vanguard.policy");
        std::fs::write(&f, texte()).unwrap();
        let mut c = std::process::Command::new(xmllint);
        c.args(["--noout", "--nonet", "--dtdvalid"]).arg(dtd).arg(&f);
        let r = crate::commande::lancer(&mut c, 30).expect("xmllint");
        assert_eq!(r.code, Some(0), "{}", r.erreurs);
    }

    /// Posé dans un dossier jetable : 0644, le contenu exact ; sans dossier des actions, rien.
    #[test]
    fn pose_dans_un_dossier_jetable() {
        let d = crate::essais::Jetable::nouveau("politique-pose");
        let moi = std::fs::metadata(&*d).unwrap().uid();
        let f = d.join("actions").join("vanguard.policy");
        assert!(!poser_dans(&d.join("actions"), &f, moi).unwrap());
        assert!(!f.exists());
        std::fs::create_dir(d.join("actions")).unwrap();
        assert!(poser_dans(&d.join("actions"), &f, moi).unwrap());
        let m = std::fs::metadata(&f).unwrap();
        assert_eq!(m.mode() & 0o777, 0o644);
        assert_eq!(std::fs::read_to_string(&f).unwrap(), texte());
        // Reposé (mise à jour) : même contenu, mêmes droits.
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(poser_dans(&d.join("actions"), &f, moi).unwrap());
        assert_eq!(std::fs::metadata(&f).unwrap().mode() & 0o777, 0o644);
    }
}
