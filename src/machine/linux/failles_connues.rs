//! Les failles exploitées dont Vanguard connaît les versions corrigées, en données : le noyau Linux (catalogue KEV de
//! la CISA) et les logiciels locaux qui donnent des droits d'administrateur (udisks2, flatpak, OpenSSH). Une entrée
//! n'entre ici que recoupée sur une source première (NVD, avis de l'éditeur ou de la distribution) : la source est
//! écrite à côté. Une même table sert au noyau (`failles_noyau`) et aux logiciels (`elevation`) ; une vieille faille
//! s'y ajoute comme une neuve.
//!
//! Une plage dit les versions touchées : son début compris, sa fin exclue (`Avant`, la première version corrigée de la
//! branche) ou comprise (`JusquA`, la dernière version touchée connue, quand la source ne nomme aucune correction dans
//! la branche). Une version plus récente que cette dernière, dans la même branche, n'est ni saine ni touchée : la
//! source ne le dit pas, et le constat reste non vérifié.

use std::cmp::Ordering;

use crate::risk::Niveau;
use crate::tr;

/// La fin d'une plage de versions touchées.
#[derive(Clone, Copy, Debug)]
pub(super) enum Fin {
    /// La première version corrigée : la fin est exclue.
    Avant(&'static str),
    /// La dernière version touchée que la source nomme : la fin est comprise, la suite de la branche inconnue.
    JusquA(&'static str),
}

/// Des versions touchées : de `debut` (compris) à `fin`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Plage {
    pub(super) debut: &'static str,
    pub(super) fin: Fin,
}

const fn avant(debut: &'static str, fin: &'static str) -> Plage {
    Plage {
        debut,
        fin: Fin::Avant(fin),
    }
}

const fn jusqu_a(debut: &'static str, fin: &'static str) -> Plage {
    Plage {
        debut,
        fin: Fin::JusquA(fin),
    }
}

/// Une faille exploitée du noyau.
pub(super) struct FailleNoyau {
    pub(super) cve: &'static str,
    /// Son surnom public, quand elle en a un.
    pub(super) surnom: Option<&'static str>,
    /// La partie du noyau en cause (français, anglais).
    pub(super) partie: (&'static str, &'static str),
    /// Le jour de son entrée au catalogue KEV de la CISA.
    pub(super) kev: &'static str,
    pub(super) plages: &'static [Plage],
    /// Les versions de développement touchées : (branche « x.y », dernier « -rcN » touché).
    pub(super) rc: &'static [(&'static str, u32)],
    /// Des versions où la source est muette alors que le code en cause y était : jamais dites saines.
    pub(super) doutes: &'static [Plage],
    /// Les modules par lesquels la faille s'atteint ; vide quand elle est dans le cœur du noyau.
    pub(super) modules: &'static [&'static str],
    /// Bloquer ces modules casserait des usages courants (chiffrement des disques, Wi-Fi) : jamais proposé.
    pub(super) bloquable: bool,
    pub(super) source: &'static str,
}

/// Les failles du noyau Linux au catalogue KEV de la CISA. Les plages sont celles de la NVD (API 2.0, configurations
/// « cpe:2.3:o:linux:linux_kernel »), relevées le 28 novembre 2026 ; les versions -rc aussi.
pub(super) static NOYAU: &[FailleNoyau] = &[
    FailleNoyau {
        cve: "CVE-2026-31431",
        surnom: Some("Copy Fail"),
        partie: (
            "chiffrement AEAD offert aux programmes (AF_ALG)",
            "AEAD encryption offered to programs (AF_ALG)",
        ),
        kev: "2026-05-01",
        plages: &[
            avant("4.14", "5.10.254"),
            avant("5.11", "5.15.204"),
            avant("5.16", "6.1.170"),
            avant("6.2", "6.6.137"),
            avant("6.7", "6.12.85"),
            avant("6.13", "6.18.22"),
            avant("6.19", "6.19.12"),
        ],
        rc: &[("7.0", 6)],
        doutes: &[],
        modules: &["algif_aead"],
        bloquable: true,
        source: "NVD CVE-2026-31431",
    },
    FailleNoyau {
        cve: "CVE-2026-46300",
        surnom: Some("Fragnesia"),
        partie: (
            "IPsec ESP (esp4, esp6, ESP sur TCP du noyau)",
            "IPsec ESP (esp4, esp6, ESP-in-TCP in the kernel)",
        ),
        kev: "2026-10-28",
        plages: &[
            jusqu_a("3.9", "5.10.257"),
            avant("5.11", "5.15.208"),
            avant("5.16", "6.1.174"),
            avant("6.2", "6.6.141"),
            avant("6.7", "6.12.91"),
            avant("6.13", "6.18.33"),
            avant("6.19", "7.0.10"),
        ],
        rc: &[("7.1", 4)],
        doutes: &[],
        modules: &["esp4", "esp6"],
        bloquable: true,
        source: "NVD CVE-2026-46300",
    },
    FailleNoyau {
        cve: "CVE-2026-53266",
        surnom: None,
        partie: (
            "pare-feu des ponts réseau (ebtables, ebt_snat)",
            "network bridge firewall (ebtables, ebt_snat)",
        ),
        kev: "2026-09-18",
        plages: &[
            avant("5.4.73", "5.5"),
            avant("5.8.17", "5.9"),
            avant("5.9.2", "5.10.259"),
            avant("5.11", "5.15.210"),
            avant("5.16", "6.1.176"),
            avant("6.2", "6.6.143"),
            avant("6.7", "6.12.94"),
            avant("6.13", "6.18.36"),
            avant("6.19", "7.0.13"),
        ],
        rc: &[("7.1", 6)],
        doutes: &[],
        modules: &["ebt_snat"],
        bloquable: true,
        source: "NVD CVE-2026-53266",
    },
    FailleNoyau {
        cve: "CVE-2026-53362",
        surnom: None,
        partie: (
            "envoi de paquets IPv6 (__ip6_append_data)",
            "IPv6 packet sending (__ip6_append_data)",
        ),
        kev: "2026-08-27",
        plages: &[
            avant("6.0", "6.1.177"),
            avant("6.2", "6.6.144"),
            avant("6.7", "6.12.95"),
            avant("6.13", "6.18.38"),
            avant("6.19", "7.1.3"),
        ],
        rc: &[],
        doutes: &[],
        modules: &[],
        bloquable: false,
        source: "NVD CVE-2026-53362",
    },
    FailleNoyau {
        cve: "CVE-2025-39682",
        surnom: None,
        partie: ("TLS du noyau (module tls)", "kernel TLS (tls module)"),
        kev: "2026-09-18",
        plages: &[
            avant("6.0", "6.1.149"),
            avant("6.2", "6.6.103"),
            avant("6.7", "6.12.44"),
            avant("6.13", "6.16.4"),
        ],
        rc: &[("6.17", 2)],
        doutes: &[],
        modules: &["tls"],
        bloquable: true,
        source: "NVD CVE-2025-39682",
    },
    FailleNoyau {
        cve: "CVE-2025-39964",
        surnom: None,
        partie: (
            "chiffrement offert aux programmes (af_alg_sendmsg)",
            "encryption offered to programs (af_alg_sendmsg)",
        ),
        kev: "2026-09-18",
        plages: &[
            avant("2.6.38", "5.10.245"),
            avant("5.11", "5.15.194"),
            avant("5.16", "6.1.154"),
            avant("6.2", "6.6.108"),
            avant("6.7", "6.12.49"),
            avant("6.13", "6.16.9"),
        ],
        rc: &[("6.17", 6)],
        doutes: &[],
        modules: &["af_alg"],
        // cryptsetup, iwd et ell s'en servent : le bloquer couperait le Wi-Fi ou l'ouverture des disques.
        bloquable: false,
        source: "NVD CVE-2025-39964",
    },
    FailleNoyau {
        cve: "CVE-2018-14634",
        surnom: Some("Mutagen Astronomy"),
        partie: (
            "pile des programmes lancés (create_elf_tables)",
            "stack of launched programs (create_elf_tables)",
        ),
        kev: "2026-01-26",
        plages: &[
            jusqu_a("2.6.0", "2.6.39.4"),
            jusqu_a("3.10", "3.10.102"),
            jusqu_a("4.14", "4.14.54"),
        ],
        rc: &[],
        // La NVD ne nomme ni les branches 3.0 à 3.9, ni la suite de 3.10.102, ni 3.11 à 4.12, où le code en cause
        // était encore : jamais dites saines (de 2.6.0 à 4.13 exclue). 4.13 n'y est pas : la table la tient pour
        // corrigée, la NVD ne la nommant pas parmi les touchées ; la date de la correction amont n'est pas
        // recoupée hors réseau.
        doutes: &[avant("2.6.0", "4.13")],
        modules: &[],
        bloquable: false,
        source: "NVD CVE-2018-14634",
    },
    FailleNoyau {
        cve: "CVE-2022-0492",
        surnom: None,
        partie: (
            "groupes de contrôle v1 (release_agent)",
            "control groups v1 (release_agent)",
        ),
        kev: "2026-06-02",
        plages: &[
            avant("2.6.24", "4.9.301"),
            avant("4.10", "4.14.266"),
            avant("4.15", "4.19.229"),
            avant("4.20", "5.4.177"),
            avant("5.5", "5.10.97"),
            avant("5.11", "5.15.20"),
            avant("5.16", "5.16.6"),
        ],
        rc: &[("5.17", 2)],
        doutes: &[],
        modules: &[],
        bloquable: false,
        source: "NVD CVE-2022-0492",
    },
    FailleNoyau {
        cve: "CVE-2022-0995",
        surnom: None,
        partie: (
            "files de notification (watch_queue)",
            "notification queues (watch_queue)",
        ),
        kev: "2026-08-26",
        plages: &[
            avant("5.8", "5.10.106"),
            avant("5.11", "5.15.29"),
            avant("5.16", "5.16.15"),
        ],
        rc: &[("5.17", 7)],
        doutes: &[],
        modules: &[],
        bloquable: false,
        // La NVD dit 5.16.5 : le correctif (« watch_queue: Fix filter limit check ») est dans le ChangeLog-5.16.15 de
        // kernel.org, absent des ChangeLog 5.16.5 à 5.16.14.
        source: "NVD CVE-2022-0995 ; kernel.org ChangeLog-5.16.15",
    },
];

/// Une faille d'un logiciel local qui donne des droits.
pub(super) struct FaillePaquet {
    /// Le logiciel, tel que montré.
    pub(super) logiciel: &'static str,
    /// Ses noms de paquet (Arch, Debian et dérivées).
    pub(super) paquets: &'static [&'static str],
    /// Les identifiants publics ; vide quand l'éditeur n'en a pas donné.
    pub(super) cves: &'static [&'static str],
    /// Ce qu'elle permet (français, anglais).
    pub(super) effet: (&'static str, &'static str),
    pub(super) plages: &'static [Plage],
    pub(super) niveau: Niveau,
    pub(super) source: &'static str,
}

/// Les logiciels d'élévation locale, recoupés le 28 novembre 2026. sudo n'y est pas : ses failles de 2026
/// (CVE-2026-35535, CVE-2026-82474, CVE-2026-96512) touchent jusqu'à 1.9.17p2, sa dernière version publiée, et ne se
/// corrigent que par les distributions, ce qu'une version ne dit pas. polkit n'y est pas non plus : aucune faille de
/// sa version n'a été recoupée (ses règles se jugent ailleurs, `polkit_regles`).
pub(super) static PAQUETS: &[FaillePaquet] = &[
    FaillePaquet {
        logiciel: "udisks2",
        paquets: &["udisks2"],
        cves: &["CVE-2026-7867"],
        effet: (
            "un compte local peut obtenir les droits d'administrateur",
            "a local account can gain administrator rights",
        ),
        plages: &[avant("2.10.0", "2.11.2")],
        niveau: Niveau::Eleve,
        source: "NVD CVE-2026-7867 ; GHSA-j42g-v9jw-6ph3",
    },
    FaillePaquet {
        logiciel: "udisks2",
        paquets: &["udisks2"],
        cves: &["CVE-2026-26103", "CVE-2026-26104"],
        effet: (
            "un compte local peut bloquer le service des disques ou lire ce qu'il ne devrait pas",
            "a local account can stop the disk service or read what it should not",
        ),
        plages: &[avant("2.10.90", "2.11.1")],
        niveau: Niveau::Moyen,
        source: "GHSA-c75h-phf8-ccjm ; GHSA-fcvx-497g-6xmw",
    },
    FaillePaquet {
        logiciel: "flatpak",
        paquets: &["flatpak"],
        cves: &["CVE-2026-34078", "CVE-2026-34079"],
        effet: (
            "une application peut sortir de son bac à sable",
            "an application can escape its sandbox",
        ),
        plages: &[avant("0", "1.16.4")],
        niveau: Niveau::Eleve,
        source: "NVD ; GHSA-cc2q-qc34-jprg ; GHSA-p29x-r292-46pp",
    },
    FaillePaquet {
        logiciel: "flatpak",
        paquets: &["flatpak"],
        cves: &["CVE-2026-92162"],
        effet: (
            "une application peut sortir de son bac à sable",
            "an application can escape its sandbox",
        ),
        plages: &[avant("0", "1.18.1")],
        niveau: Niveau::Eleve,
        source: "GHSA-v2gw-v9h5-9q4x ; flatpak NEWS 1.19.0",
    },
    FaillePaquet {
        logiciel: "flatpak",
        paquets: &["flatpak"],
        cves: &["CVE-2026-97023", "CVE-2026-97024"],
        effet: (
            "une application peut sortir de son bac à sable",
            "an application can escape its sandbox",
        ),
        plages: &[avant("0", "1.18.4"), avant("1.19.0", "1.19.1")],
        niveau: Niveau::Eleve,
        source: "GHSA-5p67-xh8x-rq54 ; GHSA-8xgq-v545-vgvf ; flatpak NEWS 1.19.1",
    },
    FaillePaquet {
        logiciel: "OpenSSH",
        paquets: &["openssh", "openssh-server", "openssh-client"],
        cves: &[],
        effet: (
            "chemins de sftp mal vérifiés, identifiants GSSAPI mal gardés, fuite par la compression",
            "sftp paths not checked, GSSAPI credentials badly kept, leak through compression",
        ),
        plages: &[avant("0", "10.6p1")],
        niveau: Niveau::Moyen,
        source: "openssh.com, notes de la version 10.6 (6 octobre 2026)",
    },
];

/// Lit un fichier texte de configuration ou de /proc, borné (`temoins::lire_borne` : jamais autre chose qu'un fichier
/// ordinaire). Trop gros ou pas en UTF-8 : une erreur, jamais un texte coupé.
pub(super) fn lire_texte(chemin: &std::path::Path, max: u64) -> std::io::Result<String> {
    let lu = crate::machine::temoins::lire_borne(chemin, max)?;
    if !lu.entier {
        return Err(std::io::Error::other(tr!("trop gros", "too big")));
    }
    String::from_utf8(lu.octets).map_err(|_| std::io::Error::other(tr!("pas du texte UTF-8", "not UTF-8 text")))
}

/// Une version de paquet sans son époque (« 1: ») ni sa révision (« -2 », « -3ubuntu1 ») : la version du logiciel
/// seule, comparable à celles de la source.
pub(super) fn version_amont(version: &str) -> &str {
    let sans_epoque = match version.split_once(':') {
        Some((e, reste)) if !e.is_empty() && e.bytes().all(|o| o.is_ascii_digit()) => reste,
        _ => version,
    };
    sans_epoque.rsplit_once('-').map_or(sans_epoque, |(v, _)| v)
}

/// Deux versions comparées comme pacman (segments de chiffres et de lettres).
pub(super) fn comparer(a: &str, b: &str) -> Ordering {
    super::maj::vercmp(a, b)
}

/// La branche « x.y » d'une version.
fn branche(version: &str) -> String {
    version.split('.').take(2).collect::<Vec<_>>().join(".")
}

/// La version `v` est-elle au-delà de toutes les plages touchées (plus récente que chaque fin) ? Seul ce cas se
/// croit sur le numéro d'un noyau de distribution : un trou entre deux plages peut avoir reçu le code en cause par
/// un report, comme les branches stables l'ont reçu.
pub(super) fn au_dela_des_plages(v: &str, plages: &[Plage]) -> bool {
    plages.iter().all(|p| match p.fin {
        Fin::Avant(f) => comparer(v, f) != Ordering::Less,
        Fin::JusquA(f) => comparer(v, f) == Ordering::Greater,
    })
}

/// Ce que la table dit d'une version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Dans une plage touchée.
    Touchee,
    /// Avant le début de la première plage : le code en cause n'y était pas encore (selon la source).
    Anterieure,
    /// Corrigée, ou dans une branche que la faille n'a jamais touchée.
    Corrigee,
    /// La source ne conclut pas pour cette version.
    Douteuse,
}

/// Un -rc de `branche_rc` que la liste rc de la faille ne nomme pas : la source ne dit pas quel -rc a reçu la
/// correction. C'est le cas de la branche où la correction est entrée dans la branche principale : la branche qui
/// suit la dernière fin des plages (une correction de branche stable y entre d'abord, pendant ses -rc), ou la branche
/// de cette fin quand elle est sa première version (« 5.17 »). Un -rc nommé dans une branche plus ancienne date la
/// correction, et une branche plus loin l'a reçue avec la version finale d'avant. Une branche qui ne se lit pas comme
/// « x.y » est douteuse.
pub(super) fn rc_sans_source(branche_rc: &str, plages: &[Plage], rc: &[(&str, u32)]) -> bool {
    if rc.iter().any(|(b, _)| comparer(b, branche_rc) == Ordering::Less) {
        return false;
    }
    let fins = plages.iter().map(|p| match p.fin {
        Fin::Avant(f) => (f, true),
        Fin::JusquA(f) => (f, false),
    });
    let Some((fin, corrigee)) = fins.max_by(|a, b| comparer(a.0, b.0)) else {
        return false;
    };
    let premiere_de_branche = corrigee
        && fin
            .split('.')
            .nth(2)
            .is_none_or(|z| z.trim_start_matches('0').is_empty());
    if premiere_de_branche {
        return branche(fin) == branche_rc;
    }
    let lire = |b: &str| -> Option<(u32, u32)> {
        let (x, y) = b.split_once('.')?;
        Some((x.parse().ok()?, y.parse().ok()?))
    };
    match (lire(&branche(fin)), lire(branche_rc)) {
        (Some((x, y)), Some(rc)) => {
            Some(rc) == y.checked_add(1).map(|y| (x, y)) || Some(rc) == x.checked_add(1).map(|x| (x, 0))
        }
        _ => true,
    }
}

/// La version `v` (déjà réduite à sa version amont) dans les plages d'une faille. Une version vide ou qui ne commence
/// pas par un chiffre ne se place pas face aux plages : douteuse, jamais antérieure ni corrigée.
pub(super) fn juger(v: &str, plages: &[Plage], doutes: &[Plage]) -> Verdict {
    if !v.starts_with(|c: char| c.is_ascii_digit()) {
        return Verdict::Douteuse;
    }
    let dedans = |p: &Plage| {
        comparer(v, p.debut) != Ordering::Less
            && match p.fin {
                Fin::Avant(f) => comparer(v, f) == Ordering::Less,
                Fin::JusquA(f) => comparer(v, f) != Ordering::Greater,
            }
    };
    if plages.iter().any(dedans) {
        return Verdict::Touchee;
    }
    // Après la dernière version touchée nommée, dans sa branche : rien ne dit que la suite est corrigée.
    let apres_jusqu_a = plages
        .iter()
        .any(|p| matches!(p.fin, Fin::JusquA(f) if branche(f) == branche(v) && comparer(v, f) == Ordering::Greater));
    if apres_jusqu_a || doutes.iter().any(dedans) {
        return Verdict::Douteuse;
    }
    let premier = plages.iter().map(|p| p.debut).min_by(|a, b| comparer(a, b));
    match premier {
        Some(d) if comparer(v, d) == Ordering::Less => Verdict::Anterieure,
        _ => Verdict::Corrigee,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_amont_sans_epoque_ni_revision() {
        assert_eq!(version_amont("1:1.16.1-1"), "1.16.1");
        assert_eq!(version_amont("1:9.6p1-3ubuntu13.5"), "9.6p1");
        assert_eq!(version_amont("2.10.1-6"), "2.10.1");
        assert_eq!(version_amont("10.2p1"), "10.2p1");
        // Un deux-points qui n'est pas une époque reste.
        assert_eq!(version_amont("a:1.0"), "a:1.0");
    }

    #[test]
    fn plages_de_copy_fail() {
        let f = &NOYAU[0];
        let j = |v| juger(v, f.plages, f.doutes);
        assert_eq!(j("6.12.84"), Verdict::Touchee);
        assert_eq!(j("6.12.85"), Verdict::Corrigee);
        assert_eq!(
            j("6.18.9"),
            Verdict::Touchee,
            "6.18.9 < 6.18.22, pas une comparaison de texte"
        );
        assert_eq!(j("6.18.22"), Verdict::Corrigee);
        assert_eq!(j("7.0.1"), Verdict::Corrigee);
        assert_eq!(j("4.9.300"), Verdict::Anterieure);
        assert_eq!(j("5.10.253"), Verdict::Touchee);
    }

    #[test]
    fn fin_comprise_puis_inconnue() {
        let f = NOYAU.iter().find(|f| f.cve == "CVE-2026-46300").unwrap();
        let j = |v| juger(v, f.plages, f.doutes);
        assert_eq!(j("5.10.257"), Verdict::Touchee, "fin comprise");
        assert_eq!(
            j("5.10.258"),
            Verdict::Douteuse,
            "après la dernière nommée, jamais sain"
        );
        assert_eq!(j("5.15.208"), Verdict::Corrigee);
    }

    #[test]
    fn doutes_jamais_sains() {
        let f = NOYAU.iter().find(|f| f.cve == "CVE-2018-14634").unwrap();
        let j = |v| juger(v, f.plages, f.doutes);
        assert_eq!(j("4.4.200"), Verdict::Douteuse, "branche que la NVD ne nomme pas");
        assert_eq!(j("3.10.50"), Verdict::Touchee);
        assert_eq!(j("4.14.54"), Verdict::Touchee);
        assert_eq!(j("4.14.55"), Verdict::Douteuse);
        assert_eq!(j("4.19.1"), Verdict::Corrigee);
    }

    #[test]
    fn table_bien_formee() {
        for f in NOYAU {
            assert!(
                f.cve.starts_with("CVE-") && !f.plages.is_empty() && f.kev.len() == 10,
                "{}",
                f.cve
            );
            for p in f.plages {
                let fin = match p.fin {
                    Fin::Avant(x) | Fin::JusquA(x) => x,
                };
                assert_eq!(comparer(p.debut, fin), Ordering::Less, "{} : {p:?}", f.cve);
            }
            assert!(f.modules.iter().all(|m| !m.contains('-') && !m.is_empty()), "{}", f.cve);
            assert!(!f.bloquable || !f.modules.is_empty(), "{}", f.cve);
        }
        for p in PAQUETS {
            assert!(
                !p.paquets.is_empty() && !p.plages.is_empty() && !p.source.is_empty(),
                "{}",
                p.logiciel
            );
        }
    }

    #[test]
    fn version_non_numerique_douteuse() {
        let f = PAQUETS.iter().find(|p| p.cves.contains(&"CVE-2026-34078")).unwrap();
        for v in ["", "abc", "-1", "~1.0", "git"] {
            assert_eq!(juger(v, f.plages, &[]), Verdict::Douteuse, "« {v} »");
        }
        assert_eq!(juger("1.16.4", f.plages, &[]), Verdict::Corrigee);
    }

    #[test]
    fn rc_sans_source_branche_de_la_correction() {
        let plages = &[avant("6.0", "6.1.10"), avant("6.2", "7.1.3")];
        assert!(rc_sans_source("7.2", plages, &[]));
        assert!(!rc_sans_source("7.3", plages, &[]));
        assert!(!rc_sans_source("7.2", plages, &[("6.2", 3)]), "-rc nommé plus tôt");
        assert!(rc_sans_source("8.0", &[avant("7.0", "7.19.4")], &[]));
        assert!(rc_sans_source("7.20", &[avant("7.0", "7.19.4")], &[]));
        assert!(
            rc_sans_source("5.17", &[avant("5.16", "5.17")], &[]),
            "corrigée en 5.17.0"
        );
        assert!(!rc_sans_source("5.18", &[avant("5.16", "5.17")], &[]));
        assert!(rc_sans_source("4.15", &[jusqu_a("4.14", "4.14.54")], &[]));
        assert!(rc_sans_source("x", plages, &[]), "branche illisible");
    }

    #[test]
    fn openssh_p1_compare() {
        let f = PAQUETS.iter().find(|p| p.logiciel == "OpenSSH").unwrap();
        assert_eq!(juger("10.2p1", f.plages, &[]), Verdict::Touchee);
        assert_eq!(juger("10.6p1", f.plages, &[]), Verdict::Corrigee);
        assert_eq!(juger("10.7p1", f.plages, &[]), Verdict::Corrigee);
        assert_eq!(juger("9.6p1", f.plages, &[]), Verdict::Touchee);
    }

    #[test]
    fn flatpak_branches() {
        let f = PAQUETS.iter().find(|p| p.cves.contains(&"CVE-2026-97023")).unwrap();
        assert_eq!(
            juger("1.16.6", f.plages, &[]),
            Verdict::Touchee,
            "1.16 n'a pas reçu la correction"
        );
        assert_eq!(juger("1.18.4", f.plages, &[]), Verdict::Corrigee);
        assert_eq!(juger("1.19.0", f.plages, &[]), Verdict::Touchee);
        assert_eq!(juger("1.19.1", f.plages, &[]), Verdict::Corrigee);
    }
}
