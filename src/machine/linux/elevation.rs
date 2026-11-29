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

/// La base de paquets lue : pacman (la version tranche), dpkg (correctifs reportés possibles), ou aucune.
pub(super) enum Base {
    Pacman(Vec<(String, String)>),
    Dpkg(Vec<(String, String)>),
    Aucune,
}

fn installes() -> Base {
    if let Some(p) = natif::paquets_pacman() {
        return Base::Pacman(p);
    }
    natif::paquets_dpkg().map_or(Base::Aucune, Base::Dpkg)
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
    let (paquets, fiable) = match base {
        Base::Pacman(p) => (p, true),
        Base::Dpkg(p) => (p, false),
        Base::Aucune => {
            return vec![crate::machine::impossible_par(
                CAT,
                Raison::Illisible(tr!("base des paquets", "package database").into()),
                tr!(
                    "Failles des logiciels d'élévation (udisks2, flatpak, OpenSSH) non vérifiées : ni la base de pacman ni celle de dpkg ne se lit.",
                    "Flaws of elevation software (udisks2, flatpak, OpenSSH) not checked: neither the pacman nor the dpkg database can be read."
                ),
            )];
        }
    };
    let mut constats = Vec::new();
    let mut douteux = Vec::new();
    let mut vus = std::collections::BTreeSet::new();
    for f in PAQUETS {
        for (nom, version) in paquets.iter().filter(|(n, _)| f.paquets.contains(&n.as_str())) {
            vus.insert(f.logiciel);
            let amont = version_amont(version);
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
        let c = logiciels_d_elevation(&Base::Pacman(base(&[
            ("udisks2", "2.11.0-1"),
            ("flatpak", "1:1.18.4-1"),
            ("openssh", "10.2p1-2"),
            ("bash", "5.3-1"),
        ])));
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
        let c = logiciels_d_elevation(&Base::Pacman(base(&[
            ("udisks2", "2.11.2-1"),
            ("flatpak", "1:1.19.1-1"),
            ("openssh", "10.6p1-1"),
        ])));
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
        let c = logiciels_d_elevation(&Base::Pacman(base(&[("bash", "5.3-1")])));
        assert!(c.len() == 1 && c[0].verifie && c[0].probleme.is_none());
    }
}
