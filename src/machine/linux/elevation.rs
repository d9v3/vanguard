//! Les logiciels locaux qui donnent des droits d'administrateur (udisks2, flatpak, OpenSSH), face à leurs failles
//! recoupées (`failles_connues::PAQUETS`). Sous Arch, la version du paquet est celle de l'éditeur : elle tranche.
//! Sous Debian et ses dérivées, le numéro d'un paquet ne dit pas son code (correctif reporté, « +really ») : aucune
//! version n'y est dite saine, le constat reste non vérifié. La base lue est celle de la famille d'os-release : une
//! autre famille, ou aucune base, est non vérifiée, jamais « aucun installé ». sudo et polkit ne sont pas jugés par
//! leur version (voir `failles_connues::PAQUETS`).

use super::failles_connues::{FaillePaquet, PAQUETS, Verdict, juger, version_amont};
use super::natif::PaquetLu;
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
/// (aucune version saine), la base de la famille illisible ou vide (son nom), ou une famille dont la base n'est pas
/// lue ici.
pub(super) enum Base {
    Pacman(Vec<PaquetLu>, Vec<String>),
    Dpkg(Vec<PaquetLu>),
    Aucune(&'static str),
    HorsFamille,
}

fn installes() -> Base {
    choisir(
        super::famille(crate::socle::systeme::os_release()),
        natif::paquets_pacman_et_rates,
        natif::paquets_dpkg_pour_failles,
    )
}

/// La base se choisit par la famille d'os-release, jamais par la première trouvée : une base pacman restée sur une
/// Debian (ou l'inverse) jugerait des paquets qui ne tournent pas, et tairait ceux qui tournent. Une base vide ne
/// prouve pas l'absence : non vérifié.
fn choisir(
    famille: Option<Paquets>,
    pacman: impl FnOnce() -> Option<natif::PacmanLu>,
    dpkg: impl FnOnce() -> Option<Vec<PaquetLu>>,
) -> Base {
    match famille {
        Some(Paquets::Pacman) => match pacman() {
            Some((p, rates)) if !(p.is_empty() && rates.is_empty()) => Base::Pacman(p, rates),
            _ => Base::Aucune("pacman"),
        },
        Some(Paquets::Apt) => match dpkg() {
            Some(p) if !p.is_empty() => Base::Dpkg(p),
            _ => Base::Aucune("dpkg"),
        },
        Some(Paquets::Dnf | Paquets::Zypper) | None => Base::HorsFamille,
    }
}

/// Une version qui ne commence pas par un chiffre (vide, « git ») ne se place pas face à la correction.
fn numerique(amont: &str) -> bool {
    amont.starts_with(|c: char| c.is_ascii_digit())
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
        Base::Aucune(gestionnaire) => {
            return vec![crate::machine::impossible_par(
                CAT,
                Raison::Illisible(tr!("base des paquets", "package database").into()),
                trf!(
                    "Failles des logiciels d'élévation (udisks2, flatpak, OpenSSH) non vérifiées : la base de {gestionnaire} ne se lit pas en entier ou ne donne aucun paquet.",
                    "Flaws of elevation software (udisks2, flatpak, OpenSSH) not checked: the {gestionnaire} database cannot be read in full or gives no package."
                ),
            )];
        }
        Base::HorsFamille => {
            return vec![crate::machine::impossible_par(
                CAT,
                Raison::AuditCoupe(tr!("distribution sans base lue", "distribution without a read database").into()),
                tr!(
                    "Failles des logiciels d'élévation (udisks2, flatpak, OpenSSH) non vérifiées : Vanguard ne lit leurs versions que sous Arch et ses dérivées (pacman) et sous Debian et ses dérivées (dpkg).",
                    "Flaws of elevation software (udisks2, flatpak, OpenSSH) not checked: Vanguard reads their versions only under Arch and its derivatives (pacman) and under Debian and its derivatives (dpkg)."
                ),
            )];
        }
    };
    let mut constats = Vec::new();
    let mut douteux = Vec::new();
    let mut vus = std::collections::BTreeSet::new();
    let mut preversions = std::collections::BTreeSet::new();
    let mut illisibles = std::collections::BTreeSet::new();
    let mut variantes = std::collections::BTreeSet::new();
    let mut sans_numero = std::collections::BTreeSet::new();
    for f in PAQUETS {
        // Une fiche de pacman qui ne se lit pas : le paquet est peut-être là, rien ne le dit absent.
        for d in rates
            .iter()
            .filter(|d| f.paquets.iter().any(|p| d.starts_with(&format!("{p}-"))))
        {
            illisibles.insert(d.as_str());
        }
        for p in paquets {
            let (nom, amont) = (p.nom.as_str(), version_amont(&p.version));
            if !f.paquets.contains(&nom) {
                // Une variante (« openssh-hpn ») fournit le logiciel sous un autre nom : sa version n'est pas celle
                // de l'éditeur, la table ne la juge pas.
                if p.fournit.iter().any(|n| f.paquets.contains(&n.as_str())) {
                    variantes.insert(format!("{nom} {} ({})", p.version, f.logiciel));
                }
                continue;
            }
            vus.insert(f.logiciel);
            if !numerique(amont) {
                sans_numero.insert(format!("{nom} « {} »", p.version));
                continue;
            }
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
                // Sous dpkg, une version corrigée ou antérieure ne dit pas non plus le code : jamais saine.
                Verdict::Corrigee | Verdict::Anterieure if fiable => {}
                _ => douteux.push(format!("{nom} {amont} ({})", noms(f))),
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
                    "Failles des logiciels d'élévation non vérifiées ({raison}) : {liste}. Seuls les avis de sécurité de la distribution tranchent.",
                    "Flaws of elevation software not checked ({raison}): {liste}. Only the distribution's security notices settle it."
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
    if !variantes.is_empty() {
        let liste = variantes.into_iter().collect::<Vec<_>>().join(", ");
        constats.push(
            crate::machine::impossible_par(
                CAT,
                Raison::AuditCoupe(tr!("paquet variante", "variant package").into()),
                trf!(
                    "Failles des logiciels d'élévation non vérifiées : {liste} fournit le logiciel sous un autre nom ; sa version n'est pas celle de l'éditeur.",
                    "Flaws of elevation software not checked: {liste} provides the software under another name; its version is not the upstream one."
                ),
            )
            .avec_objet(Objet::de("verification", "variante")),
        );
    }
    if !sans_numero.is_empty() {
        let liste = sans_numero.into_iter().collect::<Vec<_>>().join(", ");
        constats.push(
            crate::machine::impossible_par(
                CAT,
                Raison::Illisible(tr!("version du paquet", "package version").into()),
                trf!(
                    "Failles des logiciels d'élévation non vérifiées : la version de {liste} ne commence pas par un chiffre.",
                    "Flaws of elevation software not checked: the version of {liste} does not start with a digit."
                ),
            )
            .avec_objet(Objet::de("verification", "version")),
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

    fn base(p: &[(&str, &str)]) -> Vec<PaquetLu> {
        p.iter()
            .map(|(n, v)| PaquetLu {
                nom: (*n).to_string(),
                version: (*v).to_string(),
                fournit: vec![],
            })
            .collect()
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
        for b in [Base::Aucune("pacman"), Base::Aucune("dpkg"), Base::HorsFamille] {
            let c = logiciels_d_elevation(&b);
            assert!(c.len() == 1 && !c[0].verifie, "{}", c[0].message);
        }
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

    /// La base se choisit par la famille d'os-release : une base de l'autre gestionnaire ne compte pas, une autre
    /// famille ou une base vide est non vérifiée, jamais « aucun installé ».
    #[test]
    fn base_selon_la_famille() {
        let pacman = || Some((base(&[("bash", "5.3-1")]), vec![]));
        let dpkg = || Some(base(&[("openssh-server", "1:9.6p1-3")]));
        assert!(matches!(choisir(Some(Paquets::Apt), pacman, dpkg), Base::Dpkg(_)));
        assert!(matches!(choisir(Some(Paquets::Pacman), pacman, dpkg), Base::Pacman(..)));
        for f in [Some(Paquets::Dnf), Some(Paquets::Zypper), None] {
            let b = choisir(f, pacman, dpkg);
            assert!(matches!(b, Base::HorsFamille));
            assert!(jamais_sain(&logiciels_d_elevation(&b)));
        }
        assert!(matches!(
            choisir(Some(Paquets::Pacman), || Some((vec![], vec![])), dpkg),
            Base::Aucune("pacman")
        ));
        assert!(matches!(
            choisir(Some(Paquets::Pacman), || None, dpkg),
            Base::Aucune("pacman")
        ));
        assert!(matches!(
            choisir(Some(Paquets::Apt), pacman, || Some(vec![])),
            Base::Aucune("dpkg")
        ));
        assert!(matches!(
            choisir(Some(Paquets::Apt), pacman, || None),
            Base::Aucune("dpkg")
        ));
        assert!(matches!(
            choisir(
                Some(Paquets::Pacman),
                || Some((vec![], vec!["udisks2-2.11.0-1".into()])),
                dpkg
            ),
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
        let (p, rates) = natif::paquets_pacman_et_rates_sous(&d, natif::DESC_MAX).unwrap();
        assert_eq!(p, base(&[("bash", "5.3-1")]));
        let c = logiciels_d_elevation(&Base::Pacman(p, rates));
        assert!(
            c.len() == 1 && !c[0].verifie && c[0].message.contains("udisks2-2.11.0-1"),
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
    }

    fn desc(local: &std::path::Path, dossier: &str, texte: &str) {
        std::fs::create_dir_all(local.join(dossier)).unwrap();
        std::fs::write(local.join(dossier).join("desc"), texte).unwrap();
    }

    fn jamais_sain(c: &[Constat]) -> bool {
        c.iter().all(|c| !(c.verifie && c.probleme.is_none()))
    }

    /// Une variante qui fournit (%PROVIDES%) ou remplace (%REPLACES%) un logiciel de la table sous un autre nom : vue,
    /// et jamais dite à jour par la version de la table.
    #[test]
    fn variante_par_provides_non_verifiee() {
        for (dossier, nom, version, champ, fourni) in [
            (
                "openssh-hpn-10.2p1-1",
                "openssh-hpn",
                "10.2p1-1",
                "PROVIDES",
                "openssh=10.2p1",
            ),
            ("flatpak-git-1.16.0-1", "flatpak-git", "1.16.0-1", "PROVIDES", "flatpak"),
            (
                "udisks2-git-2.10.5-1",
                "udisks2-git",
                "2.10.5-1",
                "PROVIDES",
                "udisks2=2.10.5",
            ),
            (
                "alice-ssh-10.7p1-1",
                "alice-ssh",
                "10.7p1-1",
                "PROVIDES",
                "openssh=10.7p1",
            ),
            ("alice-disques-3.0-1", "alice-disques", "3.0-1", "REPLACES", "udisks2<3"),
        ] {
            let d = crate::essais::Jetable::nouveau("elevation-variante");
            let local = d.join("var/lib/pacman/local");
            desc(
                &local,
                dossier,
                &format!("%NAME%\n{nom}\n\n%VERSION%\n{version}\n\n%{champ}%\n{fourni}\n"),
            );
            desc(&local, "bash-5.3-1", "%NAME%\nbash\n\n%VERSION%\n5.3-1\n");
            let (p, rates) = natif::paquets_pacman_et_rates_sous(&d, natif::DESC_MAX).unwrap();
            let c = logiciels_d_elevation(&Base::Pacman(p, rates));
            let messages: Vec<_> = c.iter().map(|c| &c.message).collect();
            assert!(jamais_sain(&c), "{nom} : {messages:?}");
            assert!(
                c.iter().any(|c| !c.verifie && c.message.contains(nom)),
                "{nom} : {messages:?}"
            );
        }
    }

    /// Sous dpkg, un champ Provides: fait aussi voir la variante.
    #[test]
    fn variante_dpkg_par_provides_non_verifiee() {
        let status = "Package: alice-sshd\nStatus: install ok installed\nVersion: 1:10.7p1-1\n\
            Provides: openssh-server (= 1:10.7p1), ssh-server\n\n\
            Package: bash\nStatus: install ok installed\nVersion: 5.2.37-2\n";
        let c = logiciels_d_elevation(&Base::Dpkg(natif::paquets_dpkg_pour_failles_selon(status)));
        assert!(
            jamais_sain(&c),
            "{:?}",
            c.iter().map(|c| &c.message).collect::<Vec<_>>()
        );
        assert!(c.iter().any(|c| !c.verifie && c.message.contains("alice-sshd")));
    }

    /// Sous dpkg, aucune version n'est dite saine : antérieure, corrigée ou au-delà, le numéro d'une distribution
    /// ne dit pas son code (correctif reporté, « +really »).
    #[test]
    fn dpkg_aucune_version_saine() {
        for (nom, version) in [
            ("udisks2", "2.9.0-1"),
            ("flatpak", "1:1.19.1-1"),
            ("openssh-server", "1:10.7p1-1"),
        ] {
            let c = logiciels_d_elevation(&Base::Dpkg(base(&[(nom, version)])));
            assert!(
                jamais_sain(&c) && c.iter().any(|c| c.message.contains(nom)),
                "{nom} {version} : {:?}",
                c.iter().map(|c| &c.message).collect::<Vec<_>>()
            );
        }
    }

    /// Un paquet dont dpkg a posé les fichiers sans finir (unpacked, half-configured…) est jugé.
    #[test]
    fn dpkg_etat_intermediaire_compte() {
        for etat in [
            "unpacked",
            "half-configured",
            "half-installed",
            "triggers-awaited",
            "triggers-pending",
        ] {
            let status = format!(
                "Package: openssh-server\nStatus: install ok {etat}\nVersion: 1:9.6p1-3\n\n\
                 Package: bash\nStatus: install ok installed\nVersion: 5.2.37-2\n"
            );
            let c = logiciels_d_elevation(&Base::Dpkg(natif::paquets_dpkg_pour_failles_selon(&status)));
            assert!(
                jamais_sain(&c) && c.iter().any(|c| c.message.contains("openssh-server")),
                "{etat} : {:?}",
                c.iter().map(|c| &c.message).collect::<Vec<_>>()
            );
        }
    }

    /// Une version vide ou qui ne commence pas par un chiffre ne se place pas face à la correction.
    #[test]
    fn version_non_numerique_non_verifiee() {
        for version in ["", "-1", "git-1", "abc"] {
            let c = logiciels_d_elevation(&Base::Pacman(base(&[("flatpak", version)]), vec![]));
            assert!(
                jamais_sain(&c) && c.iter().any(|c| !c.verifie && c.message.contains("chiffre")),
                "« {version} » : {:?}",
                c.iter().map(|c| &c.message).collect::<Vec<_>>()
            );
        }
    }

    /// Une fiche de pacman trop grosse n'est pas lue en entier : non vérifiée, jamais prise pour absente.
    #[test]
    fn fiche_pacman_trop_grosse_non_verifiee() {
        let d = crate::essais::Jetable::nouveau("elevation-fiche-grosse");
        let local = d.join("var/lib/pacman/local");
        let gros = "x".repeat(2 * 1024 * 1024);
        desc(
            &local,
            "openssh-10.2p1-1",
            &format!("%NAME%\nopenssh\n\n%VERSION%\n10.2p1-1\n\n%DESC%\n{gros}\n"),
        );
        let (p, rates) = natif::paquets_pacman_et_rates_sous(&d, natif::DESC_MAX).unwrap();
        assert!(p.is_empty() && rates == ["openssh-10.2p1-1"], "{rates:?}");
    }

    /// Un fichier status plus gros que sa borne n'est pas lu coupé : la base est illisible, non vérifiée.
    #[test]
    fn status_dpkg_trop_gros_illisible() {
        let d = crate::essais::Jetable::nouveau("elevation-status-gros");
        let status = d.join("var/lib/dpkg/status");
        std::fs::create_dir_all(status.parent().unwrap()).unwrap();
        std::fs::write(
            &status,
            "Package: openssh-server\nStatus: install ok installed\nVersion: 1:9.6p1-3\n\n\
             Package: bash\nStatus: install ok installed\nVersion: 5.2.37-2\n",
        )
        .unwrap();
        assert_eq!(
            natif::paquets_dpkg_pour_failles_sous(&d, 4096).map(|p| p.len()),
            Some(2)
        );
        assert_eq!(natif::paquets_dpkg_pour_failles_sous(&d, 60), None);
        let b = choisir(
            Some(Paquets::Apt),
            || None,
            || natif::paquets_dpkg_pour_failles_sous(&d, 60),
        );
        assert!(matches!(b, Base::Aucune("dpkg")));
    }

    /// Les états où dpkg ne garde que la configuration, ou rien, ne comptent pas.
    #[test]
    fn dpkg_retire_ne_compte_pas() {
        for etat in ["deinstall ok config-files", "purge ok not-installed"] {
            let status = format!("Package: openssh-server\nStatus: {etat}\nVersion: 1:9.6p1-3\n");
            assert!(natif::paquets_dpkg_pour_failles_selon(&status).is_empty(), "{etat}");
        }
    }
}
