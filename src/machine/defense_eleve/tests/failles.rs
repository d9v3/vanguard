//! Essais du lot « failles du moment » : un module du noyau bloqué par un fichier de /etc/modprobe.d, puis défait.

use super::*;
use crate::machine::gestes_unix::ModuleNoyau;

const ESP4: &str = "/etc/modprobe.d/vanguard-esp4.conf";
const CONTENU_ESP4: &str = "# Vanguard : geste de defense / defense step. Defaire (Undo) le retire.\ninstall esp4 /bin/false\nblacklist esp4\n";

/// Un ordinateur où esp4 n'est ni chargé ni intégré, /etc/modprobe.d à root.
fn faux_modules(charges: &str) -> Faux {
    let mut a = Faux::nouveau();
    a.dossier("/etc/modprobe.d", 0o755, 0);
    a.poser("/proc/modules", charges.as_bytes(), 0o444);
    a.poser("/proc/sys/kernel/osrelease", b"6.12.1\n", 0o444);
    a.poser(
        INTEGRES,
        b"kernel/fs/ext4/ext4.ko\nkernel/net/ipv4/esp4_offload.ko\n",
        0o644,
    );
    a.poser(DEP, DEP_DE.as_bytes(), 0o644);
    a
}

const INTEGRES: &str = "/lib/modules/6.12.1/modules.builtin";
const DEP: &str = "/lib/modules/6.12.1/modules.dep";
/// Un modules.dep inventé où rien ne dépend d'esp4 ni d'algif_aead.
const DEP_DE: &str = "kernel/net/ipv4/esp4.ko.zst:\nkernel/net/ipv6/esp6.ko.zst:\nkernel/crypto/algif_aead.ko.zst: kernel/crypto/af_alg.ko.zst\nkernel/net/tls/tls.ko.zst:\nkernel/net/bridge/netfilter/ebt_snat.ko.zst: kernel/net/netfilter/x_tables.ko.zst\n";

const CHARGES: &str = "esp6 20480 0 - Live 0x0000000000000000\nnf_tables 376832 1 - Live 0x0000000000000000\n";

#[test]
fn module_bloque_puis_defait_exactement() {
    let mut a = faux_modules(CHARGES).repondre("o");
    let mut s = FauxServices::nouveau();
    let avant = a.fichiers.clone();
    let r = faire_avec(Defense::BloquerModule(ModuleNoyau::Esp4), &mut a, &mut s);
    assert!(r.reussi, "{}", r.raison);
    assert_eq!(a.questions.len(), 1);
    assert!(a.questions[0].contains(ESP4), "{}", a.questions[0]);
    assert_eq!(a.texte(ESP4), CONTENU_ESP4);
    assert_eq!(a.mode(ESP4), 0o644);
    assert_eq!(a.notes.len(), 1, "note d'avant écrite");
    // Défaire : le fichier part, rien d'autre ne change, la note est retirée.
    let mut a = a.repondre("o");
    let r = defaire(&mut a, &mut s);
    assert!(r.reussi, "{}", r.raison);
    assert!(!a.fichiers.contains_key(Path::new(ESP4)));
    assert!(a.notes.is_empty());
    // Seul reste le dossier des notes de Vanguard (/var/lib/vanguard), que tout geste crée.
    let nouveaux: Vec<_> = a
        .fichiers
        .keys()
        .filter(|p| !avant.contains_key(*p) && !p.starts_with("/var/lib/vanguard"))
        .collect();
    assert!(nouveaux.is_empty(), "{nouveaux:?}");
    for (p, f) in &avant {
        assert_eq!(a.fichiers[p].contenu, f.contenu, "{}", p.display());
    }
}

#[test]
fn jamais_sur_un_fichier_qui_existe() {
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser(ESP4, b"options esp4 x=1\n", 0o644);
    let avant = a.fichiers.clone();
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Esp4),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(!r.reussi);
    assert!(
        r.raison.contains("existe déjà") || r.raison.contains("already exists"),
        "{}",
        r.raison
    );
    rien_ecrit(&a, &avant);
    assert_eq!(a.texte(ESP4), "options esp4 x=1\n");
}

#[test]
fn deja_pose_rien_a_faire() {
    let mut a = faux_modules(CHARGES);
    a.poser(ESP4, CONTENU_ESP4.as_bytes(), 0o644);
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Esp4),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(r.reussi && a.questions.is_empty(), "{}", r.raison);
}

#[test]
fn module_charge_integre_ou_illisible_refuse() {
    // Chargé : le parent l'aurait vu, l'enfant le revoit lui-même.
    let mut a = faux_modules("esp4 24576 2 xfrm_user, Live 0x0\n").repondre("o");
    let avant = a.fichiers.clone();
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Esp4),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(
        !r.reussi && (r.raison.contains("chargé") || r.raison.contains("loaded")),
        "{}",
        r.raison
    );
    rien_ecrit(&a, &avant);
    // Un nom qui commence pareil n'est pas le module.
    let mut a = faux_modules("esp4_offload 16384 0 - Live 0x0\n").repondre("o");
    assert!(
        faire_avec(
            Defense::BloquerModule(ModuleNoyau::Esp4),
            &mut a,
            &mut FauxServices::nouveau()
        )
        .reussi
    );
    // Intégré : son dossier existe dans /sys/module.
    let mut a = faux_modules(CHARGES).repondre("o");
    a.dossier("/sys/module/esp4", 0o755, 0);
    let avant = a.fichiers.clone();
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Esp4),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(!r.reussi, "{}", r.raison);
    rien_ecrit(&a, &avant);
    // /proc/modules illisible : jamais « rien ne s'en sert » par défaut.
    let mut a = Faux::nouveau().repondre("o");
    a.dossier("/etc/modprobe.d", 0o755, 0);
    let avant = a.fichiers.clone();
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Esp4),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(!r.reussi, "{}", r.raison);
    rien_ecrit(&a, &avant);
}

fn refuse_sans_question(a: &mut Faux, m: ModuleNoyau) -> String {
    let avant = a.fichiers.clone();
    let r = faire_avec(Defense::BloquerModule(m), a, &mut FauxServices::nouveau());
    assert!(!r.reussi, "{}", r.raison);
    assert!(a.questions.is_empty(), "{:?}", a.questions);
    rien_ecrit(a, &avant);
    r.raison
}

#[test]
fn module_employe_ici_refuse() {
    // Un fichier de configuration de strongSwan : un VPN IPsec se sert d'esp4.
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser("/etc/swanctl/swanctl.conf", b"connections {}\n", 0o600);
    let raison = refuse_sans_question(&mut a, ModuleNoyau::Esp4);
    assert!(raison.contains("swanctl.conf"), "{raison}");
    // Un programme du système : iwd se sert d'algif_aead.
    let mut a = faux_modules(CHARGES).repondre("o");
    a.outils.push("iwctl");
    let raison = refuse_sans_question(&mut a, ModuleNoyau::AlgifAead);
    assert!(raison.contains("iwctl"), "{raison}");
}

#[test]
fn module_integre_d_apres_modules_builtin_refuse() {
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser(INTEGRES, b"kernel/net/ipv4/esp4.ko\n", 0o644);
    let raison = refuse_sans_question(&mut a, ModuleNoyau::Esp4);
    assert!(raison.contains("modules.builtin"), "{raison}");
    // Liste ou version illisible : on ne sait pas, donc rien n'est fait.
    let mut a = faux_modules(CHARGES).repondre("o");
    a.fichiers.remove(Path::new(INTEGRES));
    refuse_sans_question(&mut a, ModuleNoyau::Esp4);
    let mut a = faux_modules(CHARGES).repondre("o");
    a.fichiers.remove(Path::new("/proc/sys/kernel/osrelease"));
    refuse_sans_question(&mut a, ModuleNoyau::Esp4);
}

#[test]
fn question_dit_ce_qui_casse() {
    let mut a = faux_modules(CHARGES).repondre("o");
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Esp4),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(r.reussi, "{}", r.raison);
    assert!(a.questions[0].contains("IPsec"), "{}", a.questions[0]);
}

#[test]
fn dossier_absent_ou_ouvert_refuse() {
    let mut a = Faux::nouveau().repondre("o");
    a.poser("/proc/modules", CHARGES.as_bytes(), 0o444);
    let avant = a.fichiers.clone();
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Tls),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(!r.reussi, "{}", r.raison);
    rien_ecrit(&a, &avant);
    let mut a = faux_modules(CHARGES).repondre("o");
    a.dossier("/etc/modprobe.d", 0o777, 0);
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Tls),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(!r.reussi, "{}", r.raison);
    let mut a = faux_modules(CHARGES).repondre("o");
    a.dossier("/etc/modprobe.d", 0o755, 1000);
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Tls),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(!r.reussi, "{}", r.raison);
}

#[test]
fn pas_dit_oui_rien_ecrit() {
    let mut a = faux_modules(CHARGES).repondre("");
    let avant = a.fichiers.clone();
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::EbtSnat),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(!r.reussi);
    rien_ecrit(&a, &avant);
}

#[test]
fn defaire_refuse_un_fichier_change() {
    let mut a = faux_modules(CHARGES).repondre("o");
    let mut s = FauxServices::nouveau();
    assert!(faire_avec(Defense::BloquerModule(ModuleNoyau::Esp4), &mut a, &mut s).reussi);
    // Quelqu'un a changé le fichier depuis : Défaire ne le retire pas.
    a.fichiers.get_mut(Path::new(ESP4)).unwrap().contenu = b"install esp4 /bin/true\n".to_vec();
    let mut a = a.repondre("o");
    let questions = a.questions.len();
    let r = defaire(&mut a, &mut s);
    assert!(!r.reussi, "{}", r.raison);
    // Refusé au jugement, avant toute question (pas seulement par le contrôle de l'écriture, après le oui).
    assert!(
        r.raison.contains("a changé depuis le geste") || r.raison.contains("changed since the step"),
        "{}",
        r.raison
    );
    assert_eq!(a.questions.len(), questions, "{:?}", a.questions);
    assert_eq!(a.texte(ESP4), "install esp4 /bin/true\n");
    // Plus à root : refusé aussi.
    let mut b = faux_modules(CHARGES).repondre("o");
    assert!(faire_avec(Defense::BloquerModule(ModuleNoyau::Esp4), &mut b, &mut s).reussi);
    b.fichiers.get_mut(Path::new(ESP4)).unwrap().fiche.uid = 1000;
    let mut b = b.repondre("o");
    assert!(!defaire(&mut b, &mut s).reussi);
    assert!(b.fichiers.contains_key(Path::new(ESP4)));
}

/// Chaque module de la liste fermée a son fichier à lui, dans /etc/modprobe.d, au contenu qui le nomme seul.
#[test]
fn chaque_module_son_fichier() {
    for m in ModuleNoyau::TOUS {
        let p = module_noyau::fichier_module(m);
        assert_eq!(p.parent(), Some(Path::new("/etc/modprobe.d")));
        let c = String::from_utf8(module_noyau::contenu_module(m)).unwrap();
        assert!(c.is_ascii());
        assert!(c.contains(&format!("\ninstall {} /bin/false\nblacklist {}\n", m.mot(), m.mot())));
    }
}

// --- Campagne des failles du moment, groupe G1 (modules du noyau) : essais ajoutés par ses corrections. ---

/// Une autre commande install, ou un softdep (d'un fichier ou du noyau), pour le module : le blocage de Vanguard
/// n'aurait pas d'effet sûr, root refuse avant la question.
#[test]
fn g1_install_ou_softdep_anterieur_refuse() {
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser(
        "/etc/modprobe.d/00-crypto.conf",
        b"install algif_aead /sbin/modprobe --ignore-install algif_aead\n",
        0o644,
    );
    let r = refuse_sans_question(&mut a, ModuleNoyau::AlgifAead);
    assert!(r.contains("algif_aead"), "{r}");
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser("/usr/lib/modprobe.d/x.conf", b"softdep algif_aead pre: af_alg\n", 0o644);
    let r = refuse_sans_question(&mut a, ModuleNoyau::AlgifAead);
    assert!(r.contains("softdep"), "{r}");
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser(
        "/lib/modules/6.12.1/modules.softdep",
        b"softdep algif_aead pre: af_alg\n",
        0o644,
    );
    refuse_sans_question(&mut a, ModuleNoyau::AlgifAead);
    // Masqué par un fichier de même nom de /etc, le softdep ne compte plus : le geste se fait.
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser("/usr/lib/modprobe.d/x.conf", b"softdep esp4 pre: x\n", 0o644);
    a.poser("/etc/modprobe.d/x.conf", b"", 0o644);
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Esp4),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(r.reussi, "{}", r.raison);
}

/// Un dossier de modprobe.d illisible, un fichier illisible, ou le nom du fichier de Vanguard déjà pris plus loin
/// (le fichier posé le masquerait) : root refuse.
#[test]
fn g1_config_illisible_ou_masquee_refuse() {
    let mut a = faux_modules(CHARGES).repondre("o");
    a.illisibles.push(PathBuf::from("/run/modprobe.d"));
    refuse_sans_question(&mut a, ModuleNoyau::Esp4);
    let mut a = faux_modules(CHARGES).repondre("o");
    a.dossier("/usr/lib/modprobe.d/dossier.conf", 0o755, 0);
    refuse_sans_question(&mut a, ModuleNoyau::Esp4);
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser("/usr/lib/modprobe.d/vanguard-esp4.conf", b"options esp4 x=1\n", 0o644);
    refuse_sans_question(&mut a, ModuleNoyau::Esp4);
    // Un lien vers /dev/null masque sans rien dire : le geste se fait.
    let mut a = faux_modules(CHARGES).repondre("o");
    a.poser(
        "/usr/lib/modprobe.d/x.conf",
        b"install esp4 /sbin/modprobe --ignore-install esp4\n",
        0o644,
    );
    a.liens.insert("/etc/modprobe.d/x.conf".into(), "/dev/null".into());
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Esp4),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(r.reussi, "{}", r.raison);
}

/// La relecture d'après le geste (le fichier de Vanguard posé, intact) exige aussi qu'il soit le seul blocage : un
/// softdep ou une autre commande install pour le module n'est jamais « fait ».
#[test]
fn g1_relecture_exige_le_seul_blocage() {
    let mut a = faux_modules(CHARGES);
    a.poser(ESP4, CONTENU_ESP4.as_bytes(), 0o644);
    assert!(matches!(
        module_noyau::juger_module(ModuleNoyau::Esp4, &mut a),
        Ok(None)
    ));
    for (p, t) in [
        (
            "/usr/lib/modprobe.d/ipsec.conf",
            "install esp4 /sbin/modprobe --ignore-install esp4\n",
        ),
        ("/usr/lib/modprobe.d/ipsec.conf", "softdep esp4 pre: xfrm_algo\n"),
        ("/etc/modprobe.d/.cache.conf", "install esp4 /bin/false\n"),
    ] {
        let mut b = faux_modules(CHARGES);
        b.poser(ESP4, CONTENU_ESP4.as_bytes(), 0o644);
        b.poser(p, t.as_bytes(), 0o644);
        assert!(
            module_noyau::juger_module(ModuleNoyau::Esp4, &mut b).is_err(),
            "{p} : {t}"
        );
        let r = faire_avec(
            Defense::BloquerModule(ModuleNoyau::Esp4),
            &mut b,
            &mut FauxServices::nouveau(),
        );
        assert!(!r.reussi, "{}", r.raison);
    }
}

/// Ce qui dépend du module est nommé dans la question (borné) ; un dépendant chargé : refus.
#[test]
fn g1_dependants_nommes_ou_charges_refuses() {
    let mut a = faux_modules(CHARGES).repondre("o");
    let mut dep = String::from(DEP_DE);
    for i in 0..10 {
        let _ = writeln!(dep, "kernel/drivers/net/pilote{i}.ko.zst: kernel/net/tls/tls.ko.zst");
    }
    a.poser(DEP, dep.as_bytes(), 0o644);
    let r = faire_avec(
        Defense::BloquerModule(ModuleNoyau::Tls),
        &mut a,
        &mut FauxServices::nouveau(),
    );
    assert!(r.reussi, "{}", r.raison);
    let q = &a.questions[0];
    assert!(
        q.contains("pilote0") && q.contains("pilote7") && !q.contains("pilote8"),
        "{q}"
    );
    assert!(q.contains("et 2 autres") || q.contains("and 2 others"), "{q}");
    // Un dépendant chargé (tls absent de /proc/modules) : root refuse.
    let mut a = faux_modules("pilote3 16384 0 - Live 0x0\n").repondre("o");
    a.poser(DEP, dep.as_bytes(), 0o644);
    let r = refuse_sans_question(&mut a, ModuleNoyau::Tls);
    assert!(r.contains("pilote3"), "{r}");
    // modules.dep illisible : on ne sait pas, refus.
    let mut a = faux_modules(CHARGES).repondre("o");
    a.fichiers.remove(Path::new(DEP));
    refuse_sans_question(&mut a, ModuleNoyau::Esp4);
}
