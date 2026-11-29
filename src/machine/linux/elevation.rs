//! Les logiciels locaux qui donnent des droits d'administrateur (udisks2, flatpak, OpenSSH), face à leurs failles
//! recoupées (`failles_connues::PAQUETS`). Sous Arch, la version du paquet est celle de l'éditeur : elle tranche.
//! Sous Debian et ses dérivées, une version plus ancienne que la correction peut porter un correctif reporté : le
//! constat y reste non vérifié. sudo et polkit ne sont pas jugés par leur version (voir `failles_connues::PAQUETS`).

use super::failles_connues::{FaillePaquet, PAQUETS, Verdict, juger, version_amont};
use super::*;
use crate::machine::regles::{Os, regle};
use crate::modele::{Objet, Raison};

regle!(
    "LNX-MAJ-007",
    Os::Linux,
    185,
    (
        "logiciels d'élévation locale aux failles connues",
        "local elevation software with known flaws"
    ),
    &["CIS Controls v8 7.3", "MITRE ATT&CK M1016", "MITRE ATT&CK M1051"],
    || logiciels_d_elevation(&installes())
);

const CAT: &str = "Failles connues";

/// La base de paquets lue : pacman (la version tranche ; avec les dossiers dont la fiche ne se lit pas), dpkg
/// (correctifs reportés possibles), ou aucune.
pub(super) enum Base {
    Pacman(Vec<(String, String)>, Vec<String>),
    Dpkg(Vec<(String, String)>),
    Aucune,
}

fn installes() -> Base {
    choisir(natif::paquets_pacman_et_rates(), natif::paquets_dpkg)
}

/// Une base pacman sans aucun dossier ne dit rien (un dossier /var/lib/pacman/local vide sur une Debian) : dpkg est lu
/// ensuite. Une base vide des deux côtés ne prouve pas l'absence : non vérifié.
fn choisir(pacman: Option<natif::PacmanLu>, dpkg: impl FnOnce() -> Option<Vec<(String, String)>>) -> Base {
    if let Some((p, rates)) = pacman
        && !(p.is_empty() && rates.is_empty())
    {
        return Base::Pacman(p, rates);
    }
    match dpkg() {
        Some(p) if !p.is_empty() => Base::Dpkg(p),
        _ => Base::Aucune,
    }
}

fn effet(f: &FaillePaquet) -> &'static str {
    if crate::langue::anglais() { f.effet.1 } else { f.effet.0 }
}

fn noms(f: &FaillePaquet) -> String {
    if f.cves.is_empty() {
        tr!("failles sans numéro CVE", "flaws without a CVE number").to_string()
    } else {
        f.cves.join(", ")
    }
}

/// Les constats : un par faille qui touche un paquet installé, un « non vérifié » quand la version ne tranche pas,
/// « sain » quand tout est tranché et rien ne touche.
pub(super) fn logiciels_d_elevation(base: &Base) -> Vec<Constat> {
    let (paquets, fiable, rates) = match base {
        Base::Pacman(p, r) => (p, true, r.as_slice()),
        Base::Dpkg(p) => (p, false, &[][..]),
        Base::Aucune => {
            return vec![crate::machine::impossible_par(
                CAT,
                Raison::Illisible(tr!("base des paquets", "package database").into()),
                tr!(
                    "Failles des logiciels d'élévation (udisks2, flatpak, OpenSSH) non vérifiées : ni la base de pacman ni celle de dpkg ne donne de paquet.",
                    "Flaws of elevation software (udisks2, flatpak, OpenSSH) not checked: neither the pacman nor the dpkg database gives any package."
                ),
            )];
        }
    };
    let mut constats = Vec::new();
    let mut douteux = Vec::new();
    let mut vus = std::collections::BTreeSet::new();
    let mut preversions = std::collections::BTreeSet::new();
    let mut illisibles = std::collections::BTreeSet::new();
    for f in PAQUETS {
        // Une fiche de pacman qui ne se lit pas : le paquet est peut-être là, rien ne le dit absent.
        for d in rates
            .iter()
            .filter(|d| f.paquets.iter().any(|p| d.starts_with(&format!("{p}-"))))
        {
            illisibles.insert(d.as_str());
        }
        for (nom, version) in paquets.iter().filter(|(n, _)| f.paquets.contains(&n.as_str())) {
            vus.insert(f.logiciel);
            let amont = version_amont(version);
            // Une préversion (« 1.18.4~rc1 ») vient avant la version nue pour dpkg, après pour la comparaison de
            // pacman : sa place face à la correction n'est pas tranchée.
            if amont.contains('~') {
                preversions.insert(format!("{nom} {amont}"));
                continue;
            }
            match juger(amont, f.plages, &[]) {
                Verdict::Touchee if fiable => {
                    let (logiciel, cves, effet, source) = (f.logiciel, noms(f), effet(f), f.source);
                    constats.push(
                        alerte(
                            CAT,
                            f.niveau,
                            trf!(
                                "{logiciel} {amont} (paquet {nom}) a des failles connues ({cves}) : {effet}. Source : {source}.",
                                "{logiciel} {amont} (package {nom}) has known flaws ({cves}): {effet}. Source: {source}."
                            ),
                        )
                        .manuel(
                            trf!(
                                "Mettre à jour {nom} (mise à jour du système)",
                                "Update {nom} (system update)"
                            ),
                            &[],
                        )
                        .avec_objet(Objet::de("paquet", &format!("{nom}:{}", f.cves.first().unwrap_or(&"sans-cve")))),
                    );
                }
                Verdict::Touchee | Verdict::Douteuse => douteux.push(format!("{nom} {amont} ({})", noms(f))),
                Verdict::Corrigee | Verdict::Anterieure => {}
            }
        }
    }
    douteux.dedup();
    if !douteux.is_empty() {
        let liste = douteux.join(", ");
        let raison = tr!(
            "paquets de distribution : un correctif reporté ne change pas la version",
            "distribution packages: a backported fix does not change the version"
        );
        constats.push(
            crate::machine::impossible_par(
                CAT,
                Raison::AuditCoupe(raison.into()),
                trf!(
                    "Failles des logiciels d'élévation non vérifiées ({raison}) : {liste}. Les mises à jour de la distribution les corrigent.",
                    "Flaws of elevation software not checked ({raison}): {liste}. The distribution's updates fix them."
                ),
            )
            .avec_objet(Objet::de("verification", "distribution")),
        );
    }
    if !illisibles.is_empty() {
        let liste = illisibles.into_iter().collect::<Vec<_>>().join(", ");
        constats.push(
            crate::machine::impossible_par(
                CAT,
                Raison::Illisible(tr!("fiche de paquet de pacman", "pacman package record").into()),
                trf!(
                    "Failles des logiciels d'élévation non vérifiées : la fiche de pacman ne se lit pas pour {liste}.",
                    "Flaws of elevation software not checked: the pacman record cannot be read for {liste}."
                ),
            )
            .avec_objet(Objet::de("verification", "fiche-pacman")),
        );
    }
    if !preversions.is_empty() {
        let liste = preversions.into_iter().collect::<Vec<_>>().join(", ");
        constats.push(
            crate::machine::impossible_par(
                CAT,
                Raison::AuditCoupe(tr!("préversion", "pre-release").into()),
                trf!(
                    "Failles des logiciels d'élévation non vérifiées : {liste} est une préversion (« ~ »), que Vanguard ne sait pas placer face à la correction.",
                    "Flaws of elevation software not checked: {liste} is a pre-release (“~”), which Vanguard cannot place against the fix."
                ),
            )
            .avec_objet(Objet::de("verification", "preversion")),
        );
    }
    if constats.is_empty() {
        let liste = if vus.is_empty() {
            tr!("aucun n'est installé", "none is installed").to_string()
        } else {
            vus.into_iter().collect::<Vec<_>>().join(", ")
        };
        constats.push(
            ok(
                CAT,
                trf!(
                    "Logiciels d'élévation sans faille connue de Vanguard ({liste}) ; ni sudo, ni polkit ne se jugent par leur version.",
                    "Elevation software without a flaw Vanguard knows ({liste}); neither sudo, nor polkit is judged by its version."
                ),
            )
            .avec_objet(Objet::Seul),
        );
    }
    constats
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base(p: &[(&str, &str)]) -> Vec<(String, String)> {
        p.iter().map(|(n, v)| ((*n).to_string(), (*v).to_string())).collect()
    }

    #[test]
    fn pacman_tranche() {
        let c = logiciels_d_elevation(&Base::Pacman(
            base(&[
                ("udisks2", "2.11.0-1"),
                ("flatpak", "1:1.18.4-1"),
                ("openssh", "10.2p1-2"),
                ("bash", "5.3-1"),
            ]),
            vec![],
        ));
        let udisks: Vec<_> = c.iter().filter(|c| c.message.contains("udisks2")).collect();
        assert_eq!(udisks.len(), 2, "CVE-2026-7867 et 26103/26104");
        assert!(udisks.iter().any(|c| c.probleme == Some(Niveau::Eleve)));
        assert!(
            !c.iter().any(|c| c.message.contains("flatpak")),
            "1:1.18.4 corrigé, époque retirée"
        );
        assert!(
            c.iter()
                .any(|c| c.message.contains("OpenSSH 10.2p1") && c.probleme == Some(Niveau::Moyen))
        );
        assert!(c.iter().all(|c| c.verifie));
    }

    #[test]
    fn pacman_a_jour_sain() {
        let c = logiciels_d_elevation(&Base::Pacman(
            base(&[
                ("udisks2", "2.11.2-1"),
                ("flatpak", "1:1.19.1-1"),
                ("openssh", "10.6p1-1"),
            ]),
            vec![],
        ));
        assert_eq!(c.len(), 1);
        assert!(c[0].verifie && c[0].probleme.is_none(), "{}", c[0].message);
    }

    #[test]
    fn dpkg_jamais_vulnerable_a_tort() {
        let c = logiciels_d_elevation(&Base::Dpkg(base(&[
            ("udisks2", "2.10.1-6+deb13u1"),
            ("openssh-server", "1:9.6p1-3ubuntu13.5"),
        ])));
        assert!(
            c.iter()
                .all(|c| !matches!(c.etat(), crate::modele::Etat::Probleme { .. }))
        );
        assert!(
            c.iter()
                .any(|c| !c.verifie && c.message.contains("openssh-server 9.6p1"))
        );
        assert!(
            !c.iter().any(|c| c.verifie),
            "jamais sain quand la version ne tranche pas"
        );
    }

    #[test]
    fn base_illisible_non_verifiee() {
        let c = logiciels_d_elevation(&Base::Aucune);
        assert!(c.len() == 1 && !c[0].verifie);
    }

    #[test]
    fn rien_d_installe_sain() {
        let c = logiciels_d_elevation(&Base::Pacman(base(&[("bash", "5.3-1")]), vec![]));
        assert!(c.len() == 1 && c[0].verifie && c[0].probleme.is_none());
    }

    #[test]
    fn preversion_non_tranchee() {
        for b in [
            Base::Dpkg(base(&[("flatpak", "1.18.4~rc1-1")])),
            Base::Pacman(base(&[("flatpak", "1:1.18.4~rc1-1")]), vec![]),
        ] {
            let c = logiciels_d_elevation(&b);
            assert!(
                !c.iter().any(|c| c.verifie) && c.iter().any(|c| c.message.contains("1.18.4~rc1")),
                "{:?}",
                c.iter().map(|c| &c.message).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn base_pacman_vide_puis_dpkg() {
        let dpkg = || Some(base(&[("flatpak", "1.10.0-1")]));
        assert!(matches!(choisir(Some((vec![], vec![])), dpkg), Base::Dpkg(_)));
        assert!(matches!(choisir(Some((vec![], vec![])), || None), Base::Aucune));
        assert!(
            matches!(choisir(None, || Some(vec![])), Base::Aucune),
            "vide : rien ne prouve l'absence"
        );
        assert!(matches!(
            choisir(Some((vec![], vec!["udisks2-2.11.0-1".into()])), dpkg),
            Base::Pacman(..)
        ));
    }

    #[test]
    fn fiche_pacman_illisible_non_verifiee() {
        let d = crate::essais::Jetable::nouveau("elevation-fiche");
        let local = d.join("var/lib/pacman/local");
        for (dossier, desc) in [
            ("udisks2-2.11.0-1", ""),
            ("bash-5.3-1", "%NAME%\nbash\n\n%VERSION%\n5.3-1\n"),
        ] {
            std::fs::create_dir_all(local.join(dossier)).unwrap();
            std::fs::write(local.join(dossier).join("desc"), desc).unwrap();
        }
        let (p, rates) = natif::paquets_pacman_et_rates_sous(&d).unwrap();
        assert_eq!(p, base(&[("bash", "5.3-1")]));
        let c = logiciels_d_elevation(&Base::Pacman(p, rates));
        assert!(
            c.len() == 1 && !c[0].verifie && c[0].message.contains("udisks2-2.11.0-1"),
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
    }
}
