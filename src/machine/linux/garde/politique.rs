//! Les deux actions polkit de l'état tenu par root (`etat_root`), posées par la pose du garde et sa mise à jour,
//! retirées par son retrait. pkexec choisit l'action dont `exec.path` et `exec.argv1` correspondent à la commande :
//! la baisse (`auth_admin` partout, jamais « keep ») ou la remontée et le budget (`yes` : rien n'est demandé, le
//! programme root n'y fait que remonter la protection ou consommer le budget).

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::path::Path;

use crate::etat_root::{ACTION_BAISSER, ACTION_REMONTER, ARGV_BAISSER, ARGV_REMONTER};
use crate::modele::Echec;

/// Le fichier .policy, tel qu'il est posé.
pub(crate) fn texte() -> String {
    let programme = super::PROGRAMME;
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD polkit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/software/polkit/policyconfig-1.dtd">
<!-- Posé par le garde de Vanguard ; retiré par son retrait. -->
<policyconfig>
  <vendor>Vanguard</vendor>
  <vendor_url>https://github.com/d9v3</vendor_url>
  <action id="{ACTION_BAISSER}">
    <description>Lower a Vanguard protection setting</description>
    <description xml:lang="fr">Baisser un réglage de protection de Vanguard</description>
    <message>Vanguard asks for the administrator password to lower a protection setting of this account</message>
    <message xml:lang="fr">Vanguard demande le mot de passe d'administrateur pour baisser un réglage de protection de ce compte</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{programme}</annotate>
    <annotate key="org.freedesktop.policykit.exec.argv1">{ARGV_BAISSER}</annotate>
  </action>
  <action id="{ACTION_REMONTER}">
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

    /// La baisse demande le mot de passe d'administrateur partout, sans « keep » ; la remontée ne demande rien ;
    /// chacune est liée au programme root et à son seul argv1.
    #[test]
    fn actions_et_accords() {
        let t = texte();
        let b = action(&t, ACTION_BAISSER);
        for cle in ["allow_any", "allow_inactive", "allow_active"] {
            assert!(b.contains(&format!("<{cle}>auth_admin</{cle}>")), "{cle}");
        }
        assert!(!t.contains("auth_admin_keep"));
        assert!(!t.contains("auth_self"));
        assert_eq!(b.matches("auth_admin").count(), 3);
        assert!(b.contains(&format!(">{}</annotate>", super::super::PROGRAMME)));
        assert!(b.contains(&format!(
            "<annotate key=\"org.freedesktop.policykit.exec.argv1\">{ARGV_BAISSER}</annotate>"
        )));
        let r = action(&t, ACTION_REMONTER);
        assert_eq!(r.matches(">yes<").count(), 3);
        assert!(!r.contains("auth_"));
        assert!(r.contains(&format!(
            "<annotate key=\"org.freedesktop.policykit.exec.argv1\">{ARGV_REMONTER}</annotate>"
        )));
        assert!(r.contains(&format!(">{}</annotate>", super::super::PROGRAMME)));
        assert_eq!(t.matches("<action ").count(), 2);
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
