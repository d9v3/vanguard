use super::*;
use std::cell::RefCell;
use std::path::PathBuf;

/// Sous les essais, l'état n'est tenu que par le compte (`etat_root::tenue`).
const ESSAIS: crate::etat_root::Tenue = crate::etat_root::Tenue::Compte(crate::etat_root::Sans::Essais);

thread_local! {
    /// Les notifications de ce fil (`avertir`), titre et corps, pour les essais.
    pub(super) static AVERTIS: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
}

fn avertis() -> usize {
    AVERTIS.with(|a| a.borrow().len())
}

/// Le corps de la dernière notification de ce fil.
fn dernier_corps() -> String {
    AVERTIS.with(|a| a.borrow().last().map_or_else(String::new, |(_, c)| c.clone()))
}

fn jetable(nom: &str) -> PathBuf {
    let d = crate::essais::temporaire().join(format!("vanguard-discret-{nom}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

const MUR: i64 = 1_800_000_000;
const BOOT: &str = "1f0e2d3c-0000-4000-8000-00000000abcd";
const H6: Duration = Duration::from_secs(21_600);

/// Des sondes au temps simulé : `charge(t)` dit l'observation à l'instant `t` ; dormir avance le temps.
struct Simulees {
    t: Duration,
    charge: Box<dyn FnMut(Duration) -> Observation>,
    /// L'heure et le compteur au début ; `None` : le compteur ne se lit pas.
    debut: Option<(i64, u64)>,
    /// Appelé à chaque sommeil (un programme qui efface l'état, par exemple).
    en_dormant: Box<dyn FnMut()>,
    /// Une veille de l'ordinateur : passé l'instant `.0` (horloge monotone), `.1` de veille, que l'heure et le compteur
    /// du démarrage comptent, et l'horloge monotone non (CLOCK_MONOTONIC sous Linux).
    veille: Option<(Duration, Duration)>,
    /// La veille déjà passée.
    endormi: Duration,
    /// Le budget tenu par root, simulé (`etat_root`) : `None`, pas de root (le comportement d'avant).
    racine: Option<std::rc::Rc<RefCell<Racine>>>,
}

/// Root simulé : son budget, « Toujours discret » tenu ou non, un refus, et les fins qui lui ont été dites.
#[derive(Default)]
struct Racine {
    budget: Fichier,
    toujours: bool,
    refuse: bool,
    commences: u32,
    finis: u32,
}

impl Simulees {
    fn new(charge: impl FnMut(Duration) -> Observation + 'static) -> Simulees {
        Simulees::a(MUR, charge)
    }

    /// Les mêmes, l'heure du début à `mur` (le compteur avancé d'autant).
    fn a(mur: i64, charge: impl FnMut(Duration) -> Observation + 'static) -> Simulees {
        Simulees {
            t: Duration::ZERO,
            charge: Box::new(charge),
            debut: Some((mur, 3_600_000 + u64::try_from(mur - MUR).unwrap_or(0) * 1000)),
            en_dormant: Box::new(|| {}),
            veille: None,
            endormi: Duration::ZERO,
            racine: None,
        }
    }
}

impl Sondes for Simulees {
    fn observer(&mut self) -> Observation {
        (self.charge)(self.t)
    }
    fn moment(&self) -> Option<Moment> {
        let (mur, ms) = self.debut?;
        let reel = self.t + self.endormi;
        let s = i64::try_from(reel.as_secs()).unwrap();
        Some(Moment {
            mur: mur + s,
            demarrage: BOOT.into(),
            ms: ms + u64::try_from(reel.as_millis()).unwrap(),
        })
    }
    /// Comme les vraies sondes : l'horloge monotone et le compteur du démarrage, le plus grand des deux.
    fn ecoule(&self) -> Duration {
        let debut = self.debut.map(|(mur, ms)| Moment {
            mur,
            demarrage: BOOT.into(),
            ms,
        });
        super::sondes::ecoule_reel(self.t, debut.as_ref(), self.moment().as_ref())
    }
    fn dormir(&mut self, d: Duration) {
        self.t += d;
        if let Some((apres, duree)) = self.veille
            && self.t >= apres
        {
            self.veille = None;
            self.endormi += duree;
        }
        // Une attente sans fin échoue au lieu de bloquer l'essai : rien n'attend plus de 6 heures, deux jours
        // simulés sont déjà une faute.
        assert!(
            self.t < Duration::from_hours(48),
            "attente sans fin : {:?} simulées",
            self.t
        );
        (self.en_dormant)();
    }
    /// Comme le programme root : son budget, sur ses horloges (sans elles, la limite) ; un refus : pas de réponse.
    fn racine_commencer(&mut self, tache: Tache, mode: Mode) -> AvisRoot {
        let Some(r) = self.racine.clone() else {
            return AvisRoot::Sans;
        };
        let mut r = r.borrow_mut();
        r.commences += 1;
        if r.refuse {
            return AvisRoot::SansReponse("refus".into());
        }
        let Some(m) = self.moment() else {
            return AvisRoot::Limite;
        };
        let toujours = mode == Mode::ToujoursDiscret && r.toujours;
        if racine_commencer(&mut r.budget, tache, toujours, &m) {
            AvisRoot::Compte
        } else {
            AvisRoot::Limite
        }
    }
    fn racine_tient(&mut self, tache: Tache, mode: Mode, m: Option<&Moment>) -> AvisRoot {
        let Some(r) = self.racine.clone() else {
            return AvisRoot::Sans;
        };
        let r = r.borrow();
        let mode = if mode == Mode::ToujoursDiscret && !r.toujours {
            Mode::Automatique
        } else {
            mode
        };
        if r.refuse {
            AvisRoot::SansReponse("refus".into())
        } else if racine_tient(&r.budget, tache, mode, m) {
            AvisRoot::Compte
        } else {
            AvisRoot::Limite
        }
    }
    fn racine_finir(&mut self, tache: Tache) {
        let Some(r) = self.racine.clone() else {
            return;
        };
        let mut r = r.borrow_mut();
        let m = self.moment();
        racine_finir(&mut r.budget, tache, m.as_ref(), m.as_ref().map_or(MUR, |m| m.mur));
        r.finis += 1;
    }
}

fn toujours(o: Observation) -> impl FnMut(Duration) -> Observation {
    move |_| o
}

fn attendre(d: &Path, mode: Mode, s: &mut Simulees) -> (Issue, u32) {
    let mut rappels = 0;
    let (issue, _) = attendre_dans(d, Tache::Passe, &mut || mode, s, &mut || rappels += 1);
    (issue, rappels)
}

fn cru(d: &Path) -> Fichier {
    match lire_dans(d) {
        Etat::Cru(f) => f,
        Etat::Vide => Fichier::default(),
        Etat::Douteux(e) => panic!("douteux : {e}"),
    }
}

/// Une charge qui ne finit jamais : la tâche tourne au bout de 6 heures, pas avant, pas beaucoup après.
#[test]
fn une_charge_sans_fin_ne_retient_pas_plus_de_6_heures() {
    let d = jetable("sans-fin");
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    let (issue, rappels) = attendre(&d, Mode::Automatique, &mut s);
    assert_eq!(issue, Issue::Limite);
    assert!(s.t >= H6 && s.t <= H6 + PAS_ATTENTE, "{:?}", s.t);
    // Au premier report, puis chaque heure : les contrôles légers ne s'arrêtent pas.
    assert_eq!(rappels, 6);
    let f = cru(&d);
    assert!(f.reports.is_empty(), "le report est retiré à la reprise");
    assert!(f.limites.contains("passe"), "la limite est marquée");
    let _ = std::fs::remove_dir_all(&d);
}

/// L'ordinateur en veille 5 heures pendant l'attente : la veille compte (CLOCK_BOOTTIME, pas CLOCK_MONOTONIC). Les
/// contrôles légers refont leur rappel au réveil (plus d'une heure a passé), et l'attente finit à 6 heures de temps
/// réel, pas à 6 heures d'éveil.
#[test]
fn la_veille_de_l_ordinateur_compte_dans_l_attente() {
    let dossier = jetable("veille");
    let mut sondes = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    sondes.veille = Some((Duration::from_mins(10), Duration::from_hours(5)));
    let (issue, rappels) = attendre(&dossier, Mode::Automatique, &mut sondes);
    assert_eq!(issue, Issue::Limite);
    assert!(sondes.t <= Duration::from_hours(1), "6 heures d'éveil : {:?}", sondes.t);
    // Au premier report, puis au réveil.
    assert_eq!(rappels, 2);
    // L'outil pur : la veille comptée sur un même démarrage, jamais sur un autre ; jamais moins que le monotone.
    let moment = |demarrage: &str, ms: u64| Moment {
        mur: MUR,
        demarrage: demarrage.into(),
        ms,
    };
    let dix = Duration::from_secs(10);
    let (debut, fin) = (moment(BOOT, 1_000), moment(BOOT, 7_201_000));
    assert_eq!(
        super::sondes::ecoule_reel(dix, Some(&debut), Some(&fin)),
        Duration::from_hours(2)
    );
    assert_eq!(
        super::sondes::ecoule_reel(dix, Some(&debut), Some(&moment("autre", 7_201_000))),
        dix
    );
    assert_eq!(super::sondes::ecoule_reel(dix, Some(&fin), Some(&debut)), dix);
    assert_eq!(super::sondes::ecoule_reel(dix, None, Some(&fin)), dix);
    let _ = std::fs::remove_dir_all(&dossier);
}

/// La faille d'avant : une charge sans fin (vraie ou faite exprès) relancée à chaque lancement retenait la passe 6
/// heures à chaque fois. Après une limite, sans vraie fin de charge vue, plus rien n'attend ; une fin de charge vue
/// ne rend pas le budget du jour pour autant.
#[test]
fn une_charge_sans_fin_relancee_ne_retient_plus() {
    let d = jetable("relancee");
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::PleinEcran)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    let fin = MUR + 21_600;
    let mut s = Simulees::a(fin + 60, toujours(Observation::Charge(Raison::PleinEcran)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s), (Issue::Limite, 0));
    assert_eq!(s.t, Duration::ZERO, "après une limite, rien n'attend");
    // Une vraie fin de charge ôte la marque…
    let mut s = Simulees::a(fin + 120, toujours(Observation::Libre));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Tourne);
    assert!(!cru(&d).limites.contains("passe"));
    // … mais les 6 heures du jour sont prises : la charge suivante n'attend pas.
    let mut s = Simulees::a(fin + 180, toujours(Observation::Charge(Raison::PleinEcran)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    assert_eq!(s.t, Duration::ZERO, "le budget de 24 heures est pris");
    // 24 heures après la fin de l'attente, le budget revient (après une fin de charge).
    let mut s = Simulees::a(fin + JOUR_S + 60, toujours(Observation::Libre));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Tourne);
    let mut s = Simulees::a(fin + JOUR_S + 120, toujours(Observation::Charge(Raison::PleinEcran)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    assert!(s.t >= H6, "{:?}", s.t);
    let _ = std::fs::remove_dir_all(&d);
}

/// La marque d'une limite tient au-delà des 24 heures du budget : une charge qui n'a jamais fini ne retient pas la
/// passe 6 heures de plus le lendemain (sans la marque, le budget revenu le permettrait).
#[test]
fn la_marque_tient_apres_le_budget_revenu() {
    let d = jetable("marque");
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::PleinEcran)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    let lendemain = MUR + 21_600 + JOUR_S + 60;
    let mut s = Simulees::a(lendemain, toujours(Observation::Charge(Raison::PleinEcran)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s), (Issue::Limite, 0));
    assert_eq!(
        s.t,
        Duration::ZERO,
        "sans fin de charge vue, rien n'attend, même 24 heures après"
    );
    assert!(cru(&d).limites.contains("passe"));
    let _ = std::fs::remove_dir_all(&d);
}

/// Le budget compte les attentes finies des 24 dernières heures : 5 heures déjà attendues, il n'en reste qu'une ; une
/// attente d'il y a 25 heures ne compte plus.
#[test]
fn le_budget_est_de_6_heures_sur_24_heures() {
    let d = jetable("budget");
    modifier_dans(&d, MUR, |f| {
        f.attentes.insert(
            "passe".into(),
            vec![Tranche {
                mur: MUR - 7 * 3600,
                s: 5 * 3600,
            }],
        );
    })
    .unwrap();
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::Charge)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    let reste = Duration::from_secs(3600);
    assert!(s.t >= reste && s.t <= reste + PAS_ATTENTE, "{:?}", s.t);

    let d2 = jetable("budget-vieux");
    modifier_dans(&d2, MUR, |f| {
        f.attentes.insert(
            "passe".into(),
            vec![Tranche {
                mur: MUR - 31 * 3600,
                s: 6 * 3600,
            }],
        );
    })
    .unwrap();
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::Charge)));
    assert_eq!(attendre(&d2, Mode::Automatique, &mut s).0, Issue::Limite);
    assert!(s.t >= H6, "{:?}", s.t);
    // Les autres tâches ont leur propre budget.
    let mut s = Simulees::a(MUR + 21_700, toujours(Observation::Charge(Raison::Charge)));
    let (issue, _) = attendre_dans(&d2, Tache::Entretien, &mut || Mode::Automatique, &mut s, &mut || {});
    assert_eq!(issue, Issue::Limite);
    assert!(s.t >= H6, "{:?}", s.t);
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

/// Sous une charge sans fin en Automatique, la passe horaire : la limite à 6 heures, puis une passe par heure qui
/// tourne sans attendre. La notification vient à la 3e (la limite et deux passes), dit ce qui s'est passé, puis au plus
/// une fois par 24 heures, pas toutes les 3 heures ; le bilan le dit. Une vraie fin de charge remet tout à zéro.
#[test]
fn trois_limites_de_suite_avertissent() {
    let d = jetable("de-suite");
    AVERTIS.with(|a| a.borrow_mut().clear());
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    let passe = |h: i64| {
        let mut s = Simulees::a(MUR + 21_600 + h * 3600, toujours(Observation::Charge(Raison::GameMode)));
        let issue = attendre(&d, Mode::Automatique, &mut s).0;
        assert_eq!(issue, Issue::Limite, "passe {h}");
        assert_eq!(s.t, Duration::ZERO, "passe {h} : sans attendre");
    };
    passe(1);
    assert_eq!(avertis(), 0, "la limite et une passe : pas encore");
    passe(2);
    assert_eq!(avertis(), 1);
    let corps = dernier_corps();
    assert!(
        corps.contains("la limite de 6 heures a été atteinte ; les 2 lancements suivants ont tourné sans attendre, la charge dure encore")
            || corps.contains("the 6-hour limit has been reached; the next 2 launches ran without waiting, the load still lasts"),
        "{corps}"
    );
    assert_eq!(cru(&d).de_suite.get("passe"), Some(&3));
    let c = constat_de(Ok(Mode::Automatique), &lire_dans(&d), &ESSAIS);
    assert_eq!(c.probleme, Some(Niveau::Info));
    assert!(c.message.contains("2 "), "{}", c.message);
    // Chaque heure de la journée qui suit : rien de plus (avant, toutes les 3 passes).
    for h in 3..=25 {
        passe(h);
        assert_eq!(avertis(), 1, "passe {h}");
    }
    // 24 heures après la première notification : redite, avec le compte du moment.
    passe(26);
    assert_eq!(avertis(), 2);
    assert!(dernier_corps().contains(" 26 "), "{}", dernier_corps());
    // Une vraie fin de charge remet le compte à zéro, et la prochaine série se dit de nouveau à la 3e.
    let mut s = Simulees::a(MUR + 21_600 + 27 * 3600, toujours(Observation::Libre));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Tourne);
    let f = cru(&d);
    assert!(f.de_suite.is_empty() && f.redit.is_empty(), "{f:?}");
    assert!(
        constat_de(Ok(Mode::Automatique), &lire_dans(&d), &ESSAIS)
            .probleme
            .is_none()
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// La notification des limites de suite dit, pour chaque tâche, ce qui a vraiment attendu : seule la passe parle des
/// contrôles légers ; l'entretien et les listes n'en font pas.
#[test]
fn chaque_tache_dit_ce_qui_a_attendu() {
    for (t, attendu) in [
        (Tache::Passe, ["contrôles légers", "light checks"]),
        (Tache::Entretien, ["examen du mois", "monthly review"]),
        (Tache::Listes, ["listes d'avant", "earlier lists"]),
    ] {
        AVERTIS.with(|a| a.borrow_mut().clear());
        signaler_de_suite(t, 3);
        let corps = dernier_corps();
        assert!(attendu.iter().any(|a| corps.contains(a)), "{t:?} : {corps}");
        assert!(corps.contains(t.nom()), "{t:?} : {corps}");
        if t != Tache::Passe {
            assert!(
                !corps.contains("contrôles légers") && !corps.contains("light checks"),
                "{t:?} ne fait pas de contrôles légers : {corps}"
            );
        }
    }
}

/// Un programme qui efface l'état à chaque instant (pour remettre le compte à zéro) ne prolonge rien : l'horloge
/// monotone du processus tient la limite.
#[test]
fn l_etat_efface_sans_cesse_ne_prolonge_pas_l_attente() {
    let d = jetable("efface");
    let chemin = d.clone();
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::PleinEcran)));
    s.en_dormant = Box::new(move || {
        let _ = std::fs::remove_file(chemin.join(crate::sceau::DISCRET));
    });
    let (issue, _) = attendre(&d, Mode::Automatique, &mut s);
    assert_eq!(issue, Issue::Limite);
    assert!(s.t <= H6 + PAS_ATTENTE, "{:?}", s.t);
    let _ = std::fs::remove_dir_all(&d);
}

/// Le mode est relu à chaque tour : un retour à Normal (ou à Automatique sans charge) pendant l'attente fait tourner
/// tout de suite.
#[test]
fn le_mode_est_relu_pendant_l_attente() {
    let d = jetable("relu");
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    let mut tours = 0_u32;
    let mut mode = || {
        tours += 1;
        if tours <= 3 { Mode::Automatique } else { Mode::Normal }
    };
    let (issue, _) = attendre_dans(&d, Tache::Passe, &mut mode, &mut s, &mut || {});
    assert_eq!(issue, Issue::FinCharge);
    assert!(s.t <= PAS_ATTENTE * 3, "{:?}", s.t);
    // Toujours discret puis Automatique sans charge.
    let mut s = Simulees::a(MUR + 3600, toujours(Observation::Libre));
    let mut tours = 0_u32;
    let mut mode = || {
        tours += 1;
        if tours <= 2 {
            Mode::ToujoursDiscret
        } else {
            Mode::Automatique
        }
    };
    let (issue, _) = attendre_dans(&d, Tache::Passe, &mut mode, &mut s, &mut || {});
    assert_eq!(issue, Issue::FinCharge);
    assert!(s.t <= PAS_ATTENTE * 2, "{:?}", s.t);
    assert!(cru(&d).reports.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

/// Un lancement d'avant a déjà attendu 5 heures (noté) : celui-ci n'attend que l'heure qui reste.
#[test]
fn un_report_d_un_lancement_d_avant_compte() {
    let d = jetable("avant");
    modifier_dans(&d, MUR, |f| {
        f.reports.insert(
            "passe".into(),
            Debut {
                mur: MUR - 5 * 3600,
                demarrage: BOOT.into(),
                ms: 3_600_000,
            },
        );
    })
    .unwrap();
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::Charge)));
    // Le compteur du démarrage a avancé de 5 h depuis le report, comme l'heure.
    s.debut = Some((MUR, 3_600_000 + 18_000_000));
    let (issue, _) = attendre(&d, Mode::Automatique, &mut s);
    assert_eq!(issue, Issue::Limite);
    let reste = Duration::from_secs(3600);
    assert!(s.t >= reste && s.t <= reste + PAS_ATTENTE, "{:?}", s.t);
    let _ = std::fs::remove_dir_all(&d);
}

/// L'heure remise en arrière (le report daté dans l'avenir), ou le compteur du démarrage plus vieux que l'heure ne
/// le dit : la tâche tourne tout de suite.
#[test]
fn une_heure_qui_ment_fait_tourner_tout_de_suite() {
    let m = Moment {
        mur: MUR,
        demarrage: BOOT.into(),
        ms: 30_000_000,
    };
    let etat = |mur, ms| {
        let mut f = Fichier {
            v: FORME,
            ..Fichier::default()
        };
        f.reports.insert(
            "passe".into(),
            Debut {
                mur,
                demarrage: BOOT.into(),
                ms,
            },
        );
        Etat::Cru(f)
    };
    let ici = Duration::ZERO;
    let a = Mode::Automatique;
    let p = Tache::Passe;
    // Daté dans l'avenir.
    assert_eq!(
        decider(&etat(MUR + 60, 29_000_000), p, a, Some(&m), ici),
        Decision::Limite
    );
    // L'heure dit 1 h, le compteur 7 h : le plus grand compte.
    assert_eq!(
        decider(&etat(MUR - 3600, 30_000_000 - 25_200_000), p, a, Some(&m), ici),
        Decision::Limite
    );
    // Compteur revenu en arrière dans le même démarrage.
    assert_eq!(
        decider(&etat(MUR - 60, 31_000_000), p, a, Some(&m), ici),
        Decision::Limite
    );
    // Tout s'accorde, 1 h : attendre encore.
    assert_eq!(
        decider(&etat(MUR - 3600, 30_000_000 - 3_600_000), p, a, Some(&m), ici),
        Decision::Reporter { nouveau: false }
    );
    // Un autre démarrage : l'heure seule.
    let autre = Moment {
        demarrage: "autre".into(),
        ..m.clone()
    };
    assert_eq!(
        decider(&etat(MUR - 3600, 99_000_000), p, a, Some(&autre), ici),
        Decision::Reporter { nouveau: false }
    );
    assert_eq!(
        decider(&etat(MUR - 21_600, 0), p, a, Some(&autre), ici),
        Decision::Limite
    );
    // Rien pour compter, un état douteux : tout de suite.
    assert_eq!(decider(&Etat::Vide, p, a, None, ici), Decision::Limite);
    assert_eq!(
        decider(&Etat::Douteux("x".into()), p, a, Some(&m), ici),
        Decision::Limite
    );
    assert_eq!(decider(&Etat::Vide, p, a, Some(&m), H6), Decision::Limite);
    assert_eq!(
        decider(&Etat::Vide, p, a, Some(&m), ici),
        Decision::Reporter { nouveau: true }
    );
    // Toujours discret, la baisse choisie : ni la marque ni le budget, seulement le report en cours.
    let mut marque = Fichier {
        v: FORME,
        ..Fichier::default()
    };
    marque.limites.insert("passe".into());
    marque.attentes.insert(
        "passe".into(),
        vec![Tranche {
            mur: MUR - 3600,
            s: 21_600,
        }],
    );
    let marque = Etat::Cru(marque);
    assert_eq!(decider(&marque, p, a, Some(&m), ici), Decision::Limite);
    assert_eq!(
        decider(&marque, p, Mode::ToujoursDiscret, Some(&m), ici),
        Decision::Reporter { nouveau: true }
    );
}

/// Un état changé hors de Vanguard (un report forgé « tout neuf ») ne fait pas attendre, et c'est dit : au journal et
/// par une notification ; l'état est refait, rien n'attend pendant 24 heures.
#[test]
fn un_etat_forge_ne_fait_pas_attendre_et_se_dit() {
    let d = jetable("forge");
    AVERTIS.with(|a| a.borrow_mut().clear());
    modifier_dans(&d, MUR, |_| {}).unwrap();
    std::fs::write(
        d.join(crate::sceau::DISCRET),
        format!(r#"{{"v":1,"reports":{{"passe":{{"mur":{MUR},"demarrage":"{BOOT}","ms":3600000}}}}}}"#),
    )
    .unwrap();
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    assert_eq!(s.t, Duration::ZERO);
    assert_eq!(avertis(), 1, "l'état douteux est notifié");
    let f = cru(&d);
    assert!(f.reports.is_empty());
    for t in Tache::TOUTES {
        assert!(f.limites.contains(t.cle()));
        assert_eq!(deja_attendu(&f, t, MUR), LIMITE_S);
    }
    // Même après une fin de charge, rien n'attend avant 24 heures.
    let mut s = Simulees::a(MUR + 60, toujours(Observation::Libre));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Tourne);
    let mut s = Simulees::a(MUR + 120, toujours(Observation::Charge(Raison::GameMode)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    assert_eq!(s.t, Duration::ZERO);
    let _ = std::fs::remove_dir_all(&d);
}

/// Le compteur du démarrage illisible : rien pour compter les 6 heures, la tâche tourne.
#[test]
fn sans_horloge_rien_n_attend() {
    let d = jetable("sans-horloge");
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    s.debut = None;
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    assert_eq!(s.t, Duration::ZERO);
    let _ = std::fs::remove_dir_all(&d);
}

/// La charge finit au bout d'une heure : la tâche tourne aussitôt, le report retiré et compté.
#[test]
fn la_fin_de_la_charge_fait_tourner() {
    let d = jetable("fin");
    let fin = Duration::from_secs(3600);
    let mut s = Simulees::new(move |t| {
        if t < fin {
            Observation::Charge(Raison::PleinEcran)
        } else {
            Observation::Libre
        }
    });
    let (issue, rappels) = attendre(&d, Mode::Automatique, &mut s);
    assert_eq!(issue, Issue::FinCharge);
    assert!(s.t >= fin && s.t <= fin + PAS_ATTENTE);
    assert_eq!(rappels, 1);
    let f = cru(&d);
    assert!(f.reports.is_empty());
    let pris = deja_attendu(&f, Tache::Passe, MUR + 3700);
    assert!((3600..=3600 + 30).contains(&pris), "{pris}");
    let _ = std::fs::remove_dir_all(&d);
}

/// Le processeur saturé moins de 2 minutes ne reporte rien ; plus longtemps, oui.
#[test]
fn la_charge_du_processeur_doit_durer_2_minutes() {
    let d = jetable("processeur");
    let mut p = sondes::Prolongee::default();
    let mut s = Simulees::new(move |t| p.observer(t < Duration::from_secs(90), t));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Tourne);
    assert_eq!(s.t, Duration::from_secs(90));
    let mut p = sondes::Prolongee::default();
    let mut s = Simulees::new(move |t| p.observer(t < Duration::from_secs(600), t));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::FinCharge);
    let _ = std::fs::remove_dir_all(&d);
}

/// Normal : rien n'attend, même sous une charge. Toujours discret : 6 heures, même sans charge.
#[test]
fn les_modes_normal_et_toujours_discret() {
    let d = jetable("modes");
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    assert_eq!(attendre(&d, Mode::Normal, &mut s), (Issue::Tourne, 0));
    assert_eq!(s.t, Duration::ZERO);
    let mut s = Simulees::new(toujours(Observation::Libre));
    assert_eq!(attendre(&d, Mode::ToujoursDiscret, &mut s).0, Issue::Limite);
    assert!(s.t >= H6 && s.t <= H6 + PAS_ATTENTE);
    // Toujours discret ne compte pas ses limites de suite (c'est la baisse choisie, déjà redite).
    assert!(cru(&d).de_suite.is_empty());
    let mut s = Simulees::a(MUR + 30_000, toujours(Observation::Libre));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s), (Issue::Tourne, 0));
    let _ = std::fs::remove_dir_all(&d);
}

/// Les attentes gardées par tâche ont un plafond ; les plus vieilles se fondent, comptées au moins autant.
#[test]
fn les_attentes_gardees_ont_un_plafond() {
    let mut f = Fichier {
        v: FORME,
        ..Fichier::default()
    };
    for i in 0..40 {
        ajouter_tranche(
            &mut f,
            Tache::Passe,
            Tranche {
                mur: MUR + i * 600,
                s: 60,
            },
            MUR + 24_000,
        );
    }
    let v = &f.attentes["passe"];
    assert_eq!(v.len(), TRANCHES_MAX);
    assert!(deja_attendu(&f, Tache::Passe, MUR + 24_000) >= 40 * 60);
    // Celles de plus de 24 heures partent.
    ajouter_tranche(
        &mut f,
        Tache::Passe,
        Tranche {
            mur: MUR + 200_000,
            s: 60,
        },
        MUR + 200_000,
    );
    assert_eq!(f.attentes["passe"].len(), 1);
}

/// Un réglage absent, inconnu ou mal écrit vaut Automatique, jamais Toujours discret ; et la baisse ne se tape que par
/// son nom entier.
#[test]
fn un_reglage_inconnu_vaut_automatique() {
    for v in [
        None,
        Some(""),
        Some("Toujours-Discret"),
        Some("toujours discret"),
        Some("oui"),
        Some("x"),
    ] {
        assert_eq!(Mode::lu(v), Mode::Automatique, "{v:?}");
    }
    assert_eq!(Mode::lu(Some("toujours-discret")), Mode::ToujoursDiscret);
    assert_eq!(Mode::lu(Some("normal")), Mode::Normal);
    for m in [Mode::Automatique, Mode::ToujoursDiscret, Mode::Normal] {
        assert_eq!(Mode::lu(Some(m.cle())), m);
        assert_eq!(Mode::depuis_mot(m.mot()), Some(m));
    }
    for mot in ["n'importe", "discret", "quiet", "toujours", "always"] {
        assert_eq!(Mode::depuis_mot(mot), None, "{mot}");
    }
    assert_eq!(Mode::depuis_mot("Always-Quiet"), Some(Mode::ToujoursDiscret));
}

/// La bulle de l'entretien qui n'a rien à faire faire : montrée à la fin de la charge, à 6 heures au plus, tout de
/// suite sans charge ou en Normal, et une seule fois.
#[test]
fn la_bulle_attend_la_fin_de_la_charge_6_heures_au_plus() {
    let essai = |charge: Box<dyn FnMut(Duration) -> Observation>, mode: Mode| {
        let mut s = Simulees {
            t: Duration::ZERO,
            charge,
            debut: Some((MUR, 0)),
            en_dormant: Box::new(|| {}),
            veille: None,
            endormi: Duration::ZERO,
            racine: None,
        };
        let mut montrees = Vec::new();
        montrer_info_avec("titre", "corps", &mut || mode, &mut s, &mut |t, _| {
            montrees.push(t.to_string());
        });
        (s.t, montrees.len())
    };
    let heure = Duration::from_secs(3600);
    let (t, n) = essai(
        Box::new(move |t| {
            if t < heure {
                Observation::Charge(Raison::PleinEcran)
            } else {
                Observation::Libre
            }
        }),
        Mode::Automatique,
    );
    assert_eq!(n, 1);
    assert!(t >= heure && t <= heure + PAS_ATTENTE, "{t:?}");
    let (t, n) = essai(
        Box::new(toujours(Observation::Charge(Raison::GameMode))),
        Mode::Automatique,
    );
    assert_eq!(n, 1);
    assert!(t >= H6 && t <= H6 + PAS_ATTENTE, "{t:?}");
    let (t, n) = essai(Box::new(toujours(Observation::Libre)), Mode::Automatique);
    assert_eq!((t, n), (Duration::ZERO, 1));
    let (t, n) = essai(Box::new(toujours(Observation::Charge(Raison::GameMode))), Mode::Normal);
    assert_eq!((t, n), (Duration::ZERO, 1));
}

/// Le bilan : toujours un constat ; une information en « Toujours discret », après 3 limites de suite, ou si le réglage
/// du compte ne se lit pas (jamais compté comme sain).
#[test]
fn le_constat_dit_la_baisse_et_ce_qui_ne_se_lit_pas() {
    let vide = Etat::Vide;
    assert_eq!(
        constat_de(Ok(Mode::ToujoursDiscret), &vide, &ESSAIS).probleme,
        Some(Niveau::Info)
    );
    assert!(constat_de(Ok(Mode::Automatique), &vide, &ESSAIS).probleme.is_none());
    assert!(constat_de(Ok(Mode::Normal), &vide, &ESSAIS).probleme.is_none());
    let refuse = constat_de(
        Err((crate::modele::Raison::Illisible("refusé".into()), "refusé".into())),
        &vide,
        &ESSAIS,
    );
    assert_eq!(refuse.probleme, Some(Niveau::Info));
    assert!(!refuse.verifie, "un réglage illisible n'est jamais vérifié");
    // Un état douteux : jamais « ok », en Automatique comme en Normal ; « Toujours discret » se dit d'abord.
    let douteux = Etat::Douteux("changé hors de Vanguard".into());
    for m in [Mode::Automatique, Mode::Normal] {
        let c = constat_de(Ok(m), &douteux, &ESSAIS);
        assert!(!c.verifie && c.probleme.is_some(), "{m:?} : {}", c.message);
    }
    // En « Toujours discret » aussi : l'état douteux est dit, pas compté vérifié.
    let c = constat_de(Ok(Mode::ToujoursDiscret), &douteux, &ESSAIS);
    assert!(!c.verifie && c.probleme.is_some(), "{}", c.message);
    assert!(c.message.contains(Mode::ToujoursDiscret.nom()), "{}", c.message);
    // Sous sudo ou pkexec, sans le dossier du compte : non vérifié, jamais le défaut d'un dossier vide.
    assert!(compte_introuvable(Droits::Appelant, false, false).is_some());
    assert!(compte_introuvable(Droits::Appelant, true, false).is_some());
    assert!(compte_introuvable(Droits::Appelant, true, true).is_none());
    assert!(compte_introuvable(Droits::Compte, false, false).is_none());
    // Sous sudo sans le dossier : le compte est connu, son dossier devrait se trouver : une raison notée au journal.
    let (code, _) = compte_introuvable(Droits::Appelant, true, false).unwrap_or_else(|| unreachable!());
    assert_eq!(code.code(), "illisible");
    assert!(!code.attendue(true));
    // En administrateur sans compte appelant connu (su, doas ; Windows élevé) : non vérifié, même un dossier là, avec
    // une raison typée attendue (l'état du lancement : ni Bug de l'essai Windows, ni ligne au journal des erreurs).
    for (appelant, existe) in [(false, false), (false, true), (true, true)] {
        let r = compte_introuvable(Droits::SansAppelant, appelant, existe);
        assert!(
            r.as_ref()
                .is_some_and(|(code, r)| *code == crate::modele::Raison::AutreCompte
                    && (r.contains("pas lu d'ici") || r.contains("not read from here"))),
            "{r:?}"
        );
        let c = constat_de(Err(r.unwrap_or_else(|| unreachable!())), &Etat::Vide, &ESSAIS);
        assert!(!c.verifie && c.probleme.is_some(), "{}", c.message);
        assert_eq!(
            c.precision,
            crate::modele::Precision::NonVerifie(crate::modele::Raison::AutreCompte)
        );
    }
    let mut f = Fichier {
        v: FORME,
        ..Fichier::default()
    };
    f.de_suite.insert("listes".into(), DE_SUITE_ALERTE);
    assert_eq!(
        constat_de(Ok(Mode::Automatique), &Etat::Cru(f), &ESSAIS).probleme,
        Some(Niveau::Info)
    );
}

/// « Toujours discret » est redit au premier lancement, puis une fois par jour ; quitté puis repris, il se redit tout
/// de suite.
#[test]
fn toujours_discret_se_redit_chaque_jour() {
    let d = jetable("rappel");
    let dits = std::cell::Cell::new(0);
    let mut compter = |_: &str, _: &str| dits.set(dits.get() + 1);
    rappel_dans(&d, Mode::ToujoursDiscret, MUR, &mut compter);
    rappel_dans(&d, Mode::ToujoursDiscret, MUR + 3600, &mut compter);
    rappel_dans(&d, Mode::ToujoursDiscret, MUR + JOUR_S - 1, &mut compter);
    assert_eq!(dits.get(), 1);
    rappel_dans(&d, Mode::ToujoursDiscret, MUR + JOUR_S, &mut compter);
    assert_eq!(dits.get(), 2);
    // L'heure reculée : redit.
    rappel_dans(&d, Mode::ToujoursDiscret, MUR, &mut compter);
    assert_eq!(dits.get(), 3);
    rappel_dans(&d, Mode::Automatique, MUR + 60, &mut compter);
    assert_eq!(cru(&d).rappel, None);
    rappel_dans(&d, Mode::ToujoursDiscret, MUR + 120, &mut compter);
    assert_eq!(dits.get(), 4);
    assert!(rappel_du(None, MUR));
    assert!(!rappel_du(Some(MUR), MUR + 10));
    let _ = std::fs::remove_dir_all(&d);
}

/// L'analyse lancée à la main : abaissée dans un fil à elle, qui se termine. Le fil appelant, et un fil qu'il crée
/// ensuite, gardent leur priorité (la faille d'avant : la passe d'après, dans le même service, restait en nice 19).
/// La classe du disque le prouve même quand l'essai tourne déjà en nice 19 (verifier.sh, sous `Nice=19`) : seule la
/// garde de l'analyse la met « au repos ». Le nice n'est comparé que s'il peut encore baisser.
#[cfg(target_os = "linux")]
#[test]
fn l_analyse_a_la_main_n_abaisse_pas_l_appelant() {
    std::thread::spawn(|| {
        let avant = priorite::du_fil();
        if avant.1 < 0 || avant.1 == priorite::DISQUE_AU_REPOS {
            return crate::essais::saute(
                "la classe du disque ne se lit pas, ou le processus d'essai est déjà au repos",
            );
        }
        let mut dedans = None;
        en_priorite_basse_si(true, || dedans = Some(priorite::du_fil()));
        let dedans = dedans.unwrap();
        assert_eq!(dedans.1, priorite::DISQUE_AU_REPOS, "l'analyse est abaissée (disque)");
        if avant.0 < priorite::NICE {
            assert_eq!(dedans.0, priorite::NICE, "l'analyse est abaissée (processeur)");
        }
        assert_eq!(priorite::du_fil(), avant, "le fil appelant garde sa priorité");
        let enfant = std::thread::spawn(priorite::du_fil).join().unwrap();
        assert_eq!(enfant, avant, "un fil créé ensuite aussi");
        // Sans charge en Automatique (`bas` faux) : l'analyse garde la priorité de l'appelant.
        let mut sans = None;
        en_priorite_basse_si(false, || sans = Some(priorite::du_fil()));
        assert_eq!(sans, Some(avant), "rien n'abaisse l'analyse sans raison");
        // Le fil refusé (limite de processus) : l'analyse tourne ici, sans abaisser l'appelant.
        let mut ici = None;
        crate::socle::fil::refuser_les_fils(|| en_priorite_basse_si(true, || ici = Some(priorite::du_fil())));
        assert_eq!(ici, Some(avant));
        assert_eq!(priorite::du_fil(), avant);
    })
    .join()
    .unwrap();
}

/// En Automatique, le travail lourd ne s'abaisse qu'après une charge vue ; « Toujours discret » toujours, « Normal »
/// jamais (et la sonde n'est pas lancée hors d'Automatique). Une attente sous charge le note pour le processus.
#[test]
fn seule_une_charge_vue_abaisse_en_automatique() {
    assert!(!doit_abaisser(Mode::Automatique, || false));
    assert!(doit_abaisser(Mode::Automatique, || true));
    assert!(doit_abaisser(Mode::ToujoursDiscret, || unreachable!()));
    assert!(!doit_abaisser(Mode::Normal, || unreachable!()));
    // Ce que rend l'attente, par cas (chacun dans son dossier) : seule une charge vue en Automatique compte.
    let vue = |nom: &str, mode: Mode, charge: Box<dyn FnMut(Duration) -> Observation>| {
        let d = jetable(nom);
        let mut s = Simulees::new(charge);
        let (_, vu) = attendre_dans(&d, Tache::Passe, &mut || mode, &mut s, &mut || {});
        let _ = std::fs::remove_dir_all(&d);
        vu
    };
    assert!(!vue(
        "vue-libre",
        Mode::Automatique,
        Box::new(toujours(Observation::Libre))
    ));
    assert!(!vue(
        "vue-toujours",
        Mode::ToujoursDiscret,
        Box::new(toujours(Observation::Libre))
    ));
    assert!(!vue(
        "vue-normal",
        Mode::Normal,
        Box::new(toujours(Observation::Charge(Raison::GameMode)))
    ));
    // À confirmer (le processeur saturé depuis moins de 2 minutes), puis libre : pas une charge.
    assert!(!vue(
        "vue-a-confirmer",
        Mode::Automatique,
        Box::new(|t| if t < Duration::from_secs(60) {
            Observation::AConfirmer
        } else {
            Observation::Libre
        })
    ));
    assert!(vue(
        "vue-charge",
        Mode::Automatique,
        Box::new(toujours(Observation::Charge(Raison::PleinEcran)))
    ));
}

/// Une panique de l'analyse revient à l'appelant, comme avant le fil.
#[test]
fn une_panique_de_l_analyse_revient_a_l_appelant() {
    let r = std::panic::catch_unwind(|| en_priorite_basse(|| panic!("essai")));
    assert!(r.is_err());
}

/// La garde du temps réel : la protection des fichiers, le veilleur, le garde root, le pare-feu et l'arrêt du malware
/// connu ne passent jamais par le mode discret. Seuls les fichiers connus l'appellent ; la passe horaire fait ses
/// contrôles légers pendant l'attente, et avant de s'abaisser ; rien d'autre que le mode discret n'abaisse tout le
/// processus ; seule la bulle de l'entretien passe par `notifier_info`.
#[test]
fn le_temps_reel_ne_passe_jamais_par_le_mode_discret() {
    fn lire_tout(chemin: &Path, sortie: &mut Vec<(PathBuf, String)>) {
        if chemin.is_dir() {
            let mut entrees: Vec<_> = std::fs::read_dir(chemin).unwrap().map(|e| e.unwrap().path()).collect();
            entrees.sort();
            for e in entrees {
                lire_tout(&e, sortie);
            }
        } else if chemin.extension().is_some_and(|x| x == "rs") {
            sortie.push((chemin.to_path_buf(), std::fs::read_to_string(chemin).unwrap()));
        }
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut tous = Vec::new();
    lire_tout(&src, &mut tous);
    assert!(tous.len() > 100);
    let relatif = |c: &Path| c.strip_prefix(&src).unwrap().to_string_lossy().replace('\\', "/");
    // Les seuls fichiers hors du module qui l'appellent.
    let permis = [
        "entretien.rs",
        "parametres.rs",
        "machine/regles_communes.rs",
        "modele/inventaire.rs",
        "machine/linux/garde/compte.rs",
        "protection/antivirus.rs",
        "reseau/surveillance.rs",
        "etat_root.rs",
        "machine/linux/garde/tenir.rs",
    ];
    for (chemin, texte) in &tous {
        let r = relatif(chemin);
        if r.starts_with("discret/") {
            continue;
        }
        if texte.contains("discret::") {
            assert!(permis.contains(&r.as_str()), "{r} passe par le mode discret");
        }
        assert!(!texte.contains("discret::basse("), "{r} abaisse tout le processus");
        if texte.contains("notifier_info(") {
            assert!(
                ["entretien.rs", "reseau/surveillance.rs"].contains(&r.as_str()),
                "{r} garde une bulle"
            );
        }
    }
    let mut fichiers = Vec::new();
    for p in [
        "protection/temps_reel.rs",
        "protection/blocage",
        "machine/linux/veilleur.rs",
        "machine/linux/veilleur_fichiers.rs",
        "machine/linux/garde",
    ] {
        assert!(src.join(p).exists(), "{p} introuvable");
        lire_tout(&src.join(p), &mut fichiers);
    }
    assert!(fichiers.len() > 15);
    for (chemin, texte) in &fichiers {
        if chemin.ends_with("garde/compte.rs") {
            // Côté compte : un seul appel, celui de la mise à jour des listes.
            assert_eq!(texte.matches("discret::").count(), 2, "{}", chemin.display());
            assert!(texte.contains("crate::discret::avant(crate::discret::Tache::Listes)"));
            continue;
        }
        if chemin.ends_with("garde/tenir.rs") {
            // Le programme root tient le budget : il le calcule (`racine_*`), il n'attend jamais.
            for (i, _) in texte.match_indices("discret::") {
                let suite = &texte[i + "discret::".len()..];
                assert!(
                    ["racine_", "Tache", "Mode::"].iter().any(|p| suite.starts_with(p)),
                    "{} attend : {}",
                    chemin.display(),
                    &suite[..suite.len().min(30)]
                );
            }
            continue;
        }
        assert!(
            !texte.contains("discret::"),
            "{} passe par le mode discret",
            chemin.display()
        );
    }
    // Comparé sans les blancs : rustfmt coupe l'appel sur plusieurs lignes.
    let surveillance: String = std::fs::read_to_string(src.join("reseau/surveillance.rs"))
        .unwrap()
        .split_whitespace()
        .collect();
    assert!(surveillance.contains("crate::discret::avant_ou(crate::discret::Tache::Passe,&mutcontroles_legers)"));
    let legers = surveillance.split("fncontroles_legers(){").nth(1).unwrap();
    let legers = &legers[..legers.find("fnlegers_recents").unwrap()];
    // Chaque contrôle léger que les textes nomment (fichiers critiques, téléchargements, botnets, sites dangereux,
    // extensions, arrêt du malware connu) : en retirer un des contrôles légers le fait échouer.
    for leger in [
        "crate::protection::integrite::changements_a_signaler()",
        "crate::protection::telechargement::nouveaux_a_signaler()",
        "crate::protection::sortantes::botnets_a_signaler()",
        "crate::protection::sortantes::sites_dangereux_a_signaler()",
        "crate::plugins::a_signaler()",
        "crate::protection::blocage::en_surveillance();",
    ] {
        assert!(legers.contains(leger), "{leger} n'est plus dans les contrôles légers");
    }
    // Dans la passe, les contrôles légers avant de s'abaisser.
    let passe = surveillance.split("fnpasse(").nth(1).unwrap();
    let legers_ici = passe.find("controles_legers();").unwrap();
    let bas = passe.find("crate::discret::abaisser();").unwrap();
    assert!(legers_ici < bas, "la passe s'abaisse avant ses contrôles légers");
    // Le travail lourd, dont les textes disent qu'il attend avec la passe (6 heures au plus) : l'audit de la machine et
    // le scan du réseau, avec leurs alertes (appareil inconnu, port ouvert, routeur usurpé, empoisonneur de noms). Jamais
    // dans les contrôles légers,
    // et dans la passe après l'abaissement ; s'il change de côté, les textes (`explication`, Paramètres, la limite de
    // suite, README, CHANGELOG) changent avec lui.
    let passe = &passe[..passe.find("fnalertes_du_scan(").unwrap()];
    for lourd in [
        "veiller_machine(",
        "veiller_passerelle(",
        "veiller_audit(",
        "alertes_du_scan(",
    ] {
        assert!(
            !legers.contains(lourd),
            "{lourd} dans les contrôles légers : les textes disent qu'il attend"
        );
        let ici = passe
            .find(lourd)
            .unwrap_or_else(|| panic!("{lourd} n'est plus dans la passe"));
        assert!(bas < ici, "{lourd} avant l'abaissement de la passe");
    }
}

/// Tout l'état du compte effacé, sceaux compris (un programme du compte le peut) : vide, et non douteux.
fn effacer_tout(d: &Path) {
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir_all(d).unwrap();
}

/// Root simulé partagé par plusieurs attentes.
fn racine() -> std::rc::Rc<RefCell<Racine>> {
    std::rc::Rc::new(RefCell::new(Racine::default()))
}

/// Le budget tenu par root survit à l'effacement de l'état du compte : après 6 heures d'attente, effacer discret.json
/// et ses sceaux ne rend pas 6 heures de plus le même jour ; sans root, le compte repartirait de zéro (la barrière d'avant).
#[test]
fn le_budget_de_root_survit_a_l_etat_efface() {
    let d = jetable("racine-efface");
    let r = racine();
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    s.racine = Some(r.clone());
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    assert!(s.t >= H6.saturating_sub(PAS_ATTENTE), "{:?}", s.t);
    assert_eq!(r.borrow().finis, 1, "la fin dite à root");
    // L'état du compte effacé, sceaux compris (un programme du compte), puis une nouvelle charge une heure plus tard.
    effacer_tout(&d);
    let apres = MUR + 7 * 3600;
    let mut s = Simulees::a(apres, toujours(Observation::Charge(Raison::GameMode)));
    s.racine = Some(r.clone());
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    assert_eq!(
        s.t,
        Duration::ZERO,
        "root a déjà compté les 6 heures du jour : rien n'attend"
    );
    // Sans root, le même effacement rend une attente (la limite connue d'avant).
    effacer_tout(&d);
    let mut s = Simulees::a(apres, toujours(Observation::Charge(Raison::GameMode)));
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::Limite);
    assert!(s.t > Duration::ZERO);
    let _ = std::fs::remove_dir_all(&d);
}

/// Root qui refuse (ou ne répond pas) : la tâche tourne tout de suite, jamais d'attente que root n'a pas comptée.
#[test]
fn un_refus_de_root_fait_tourner() {
    let d = jetable("racine-refus");
    let r = racine();
    r.borrow_mut().refuse = true;
    // Trois lancements de suite sous la charge, root refusant chaque fois : ce n'est pas une limite de 6 heures.
    for n in 1..=3 {
        let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
        s.racine = Some(r.clone());
        assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::RootSansReponse);
        assert_eq!(s.t, Duration::ZERO);
        assert_eq!(r.borrow().commences, n);
        // Ni marque « limite », ni limite de suite (donc jamais l'alerte de la 3e) : rien n'a attendu.
        let Etat::Cru(f) = lire_dans(&d) else {
            panic!("état du compte illisible")
        };
        assert!(f.limites.is_empty(), "{:?}", f.limites);
        assert!(f.de_suite.is_empty(), "{:?}", f.de_suite);
    }
    // Rien n'a été compté chez root : aucune fin à lui dire.
    assert_eq!(r.borrow().finis, 0);
    // Sans horloges lisibles, pareil.
    let r = racine();
    let mut s = Simulees::new(toujours(Observation::Charge(Raison::GameMode)));
    s.debut = None;
    s.racine = Some(r.clone());
    effacer_tout(&d);
    assert_ne!(attendre(&d, Mode::Automatique, &mut s).0, Issue::FinCharge);
    assert_eq!(r.borrow().budget.reports.len(), 0);
    let _ = std::fs::remove_dir_all(&d);
}

/// « Toujours discret » écrit par le compte sans que root le tienne : root garde la règle des 24 heures ; et chaque
/// issue (fin de charge, limite) dit la fin à root.
#[test]
fn root_tient_toujours_discret_et_chaque_fin() {
    let d = jetable("racine-toujours");
    let r = racine();
    let mut s = Simulees::new(toujours(Observation::Libre));
    s.racine = Some(r.clone());
    assert_eq!(attendre(&d, Mode::ToujoursDiscret, &mut s).0, Issue::Limite);
    assert_eq!(r.borrow().finis, 1);
    // Le lendemain, les 6 heures de la veille sorties des 24 heures ; root ne tient pas « Toujours discret » : après
    // 6 heures, la limite des 24 heures arrête un second report le même jour.
    let jour = MUR + 31 * 3600;
    effacer_tout(&d);
    let mut s = Simulees::a(jour, toujours(Observation::Libre));
    s.racine = Some(r.clone());
    assert_eq!(attendre(&d, Mode::ToujoursDiscret, &mut s).0, Issue::Limite);
    assert!(s.t >= H6.saturating_sub(PAS_ATTENTE), "{:?}", s.t);
    effacer_tout(&d);
    let mut s = Simulees::a(jour + 7 * 3600, toujours(Observation::Libre));
    s.racine = Some(r.clone());
    assert_eq!(attendre(&d, Mode::ToujoursDiscret, &mut s).0, Issue::Limite);
    assert_eq!(
        s.t,
        Duration::ZERO,
        "sans « Toujours discret » chez root, les 24 heures comptent"
    );
    // Tenu par root : seul le report en cours compte, une nouvelle attente de 6 heures.
    r.borrow_mut().toujours = true;
    effacer_tout(&d);
    let mut s = Simulees::a(jour + 14 * 3600, toujours(Observation::Libre));
    s.racine = Some(r.clone());
    assert_eq!(attendre(&d, Mode::ToujoursDiscret, &mut s).0, Issue::Limite);
    assert!(s.t >= H6.saturating_sub(PAS_ATTENTE), "{:?}", s.t);
    // Une fin de charge : la fin est dite aussi.
    let avant = r.borrow().finis;
    let mut charge = true;
    let mut s = Simulees::a(jour + 50 * 3600, move |t| {
        if t > Duration::from_secs(3600) {
            charge = false;
        }
        if charge {
            Observation::Charge(Raison::GameMode)
        } else {
            Observation::Libre
        }
    });
    s.racine = Some(r.clone());
    effacer_tout(&d);
    assert_eq!(attendre(&d, Mode::Automatique, &mut s).0, Issue::FinCharge);
    assert_eq!(r.borrow().finis, avant + 1);
    assert!(
        r.borrow().budget.reports.is_empty(),
        "plus aucun report ouvert chez root"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// Un report déjà noté n'est jamais écrasé (campagne 4c) : un second Vanguard qui note le sien après garde le début
/// du premier, donc son âge.
#[test]
fn un_report_note_n_est_jamais_ecrase() {
    let d = jetable("report-garde");
    let m1 = Moment {
        mur: MUR,
        demarrage: BOOT.into(),
        ms: 1_000_000,
    };
    let m2 = Moment {
        mur: MUR + 3600,
        demarrage: BOOT.into(),
        ms: 1_000_000 + 3_600_000,
    };
    noter_report_dans(&d, Tache::Passe, Mode::Automatique, &m1, Duration::ZERO).unwrap();
    noter_report_dans(&d, Tache::Passe, Mode::Automatique, &m2, Duration::ZERO).unwrap();
    assert_eq!(cru(&d).reports.get("passe").map(|r| r.mur), Some(MUR));
    // Chez root aussi.
    let mut b = Fichier::default();
    assert!(racine_commencer(&mut b, Tache::Passe, false, &m1));
    assert!(racine_commencer(&mut b, Tache::Passe, false, &m2));
    assert_eq!(b.reports.get("passe").map(|r| r.mur), Some(MUR));
    let _ = std::fs::remove_dir_all(&d);
}

/// « Toujours discret » que root tient encore sans le compte : dit au bilan, jamais « ok » ; un réglage illisible ou un
/// état root non vérifié, comme avant.
#[test]
fn le_constat_dit_la_baisse_en_reserve_chez_root() {
    use crate::etat_root::{FORME, Tenu, Tenue};
    let t0 = 1_800_000_000;
    let root = Tenue::Root(Tenu {
        v: FORME,
        toujours_discret: Some(t0),
        ..Tenu::default()
    });
    let tard = t0 + 3600;
    for m in [Mode::Automatique, Mode::Normal] {
        let c = constat_a(Ok(m), &Etat::Vide, &root, tard);
        assert_eq!(c.probleme, Some(Niveau::Info), "{m:?} : {}", c.message);
        assert!(c.verifie);
        assert!(
            c.message.contains("Root tient encore « Toujours discret »"),
            "{}",
            c.message
        );
    }
    // Juste accordé : le compte s'écrit peut-être encore, « ok » comme avant.
    let c = constat_a(Ok(Mode::Automatique), &Etat::Vide, &root, t0 + 10);
    assert!(c.probleme.is_none(), "{}", c.message);
    // Le compte le tient aussi : le constat d'avant (« Toujours discret » choisi), sans la phrase.
    let c = constat_a(Ok(Mode::ToujoursDiscret), &Etat::Vide, &root, tard);
    assert_eq!(c.probleme, Some(Niveau::Info));
    assert!(!c.message.contains("Root tient encore"), "{}", c.message);
    // Le réglage illisible, ou l'état de root qui ne se vérifie pas : comme avant.
    let err = || Err((crate::modele::Raison::Illisible("x".into()), "x".to_string()));
    let c = constat_a(err(), &Etat::Vide, &root, tard);
    assert!(!c.verifie && !c.message.contains("Root tient encore"), "{}", c.message);
    let nv = Tenue::NonVerifie("x".into());
    let c = constat_a(Ok(Mode::Automatique), &Etat::Vide, &nv, tard);
    assert!(!c.verifie && !c.message.contains("Root tient encore"), "{}", c.message);
}
