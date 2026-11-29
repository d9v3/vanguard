//! La priorité basse du travail lourd : le processeur et le disque laissés d'abord aux autres programmes. Sous Linux,
//! la politesse la plus grande (nice 19) et la classe « au repos » du disque (ioprio idle), fil par fil : sous Linux,
//! ces réglages sont ceux de chaque fil, et un fil né ensuite prend ceux du fil qui le crée (comme un programme lancé,
//! clamscan compris). Sous Windows, le mode « arrière-plan » du processus (processeur, disque et mémoire), sinon la
//! classe de priorité « inactive ».
//!
//! Un compte sans droits ne peut pas revenir en arrière : sous Linux, un fil passé bas le reste jusqu'à sa fin. D'où
//! deux usages seulement : tout le processus (`basse`), au moment du travail lourd planifié, quand rien de ce qui
//! protège ne vient plus après ; ou un fil à lui seul (`FilBas`), qui se termine avec l'analyse lancée à la main. Le
//! disque : les ordonnanceurs « kyber » et
//! « none » ignorent la classe « au repos » ; « bfq » et « mq-deadline » (depuis Linux 5.14) la suivent. Rien ne
//! promet donc un disque en priorité basse sans dire cette condition.

/// La politesse de Linux la plus grande : le processeur va d'abord à tous les autres.
#[cfg(target_os = "linux")]
pub(crate) const NICE: i32 = 19;

/// Tout le processus en priorité basse : chaque fil déjà là (ceux de tokio comme les autres), et ceux qui naîtront
/// d'eux. Rend combien de fils ont été changés (Linux), pour les essais et le banc ; un échec ne retient rien.
pub(crate) fn basse() -> usize {
    #[cfg(target_os = "linux")]
    {
        let Ok(fils) = std::fs::read_dir("/proc/self/task") else {
            return usize::from(fil_en_basse(0));
        };
        fils.filter_map(Result::ok)
            .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<libc::id_t>().ok()))
            .filter(|&tid| fil_en_basse(tid))
            .count()
    }
    #[cfg(windows)]
    {
        usize::from(processus_en_arriere_plan())
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        0
    }
}

/// Le fil appelant en priorité basse, tant que la garde vit : pour une analyse lancée à la main, dans un fil à elle
/// (`super::en_priorite_basse`) qui se termine avec elle. Sous Linux, le fil ne remonte pas (sans droits, rien ne le
/// permet) : il doit donc finir avec l'analyse, et les fils qu'il crée en héritent. Sous Windows, le mode arrière-plan
/// du fil, quitté au Drop (THREAD_MODE_BACKGROUND_END) : un fil sorti du mode arrière-plan ne garde rien.
pub(crate) struct FilBas {
    #[cfg(windows)]
    pris: bool,
    /// Ni Send ni Sync : la garde meurt dans le fil qu'elle a abaissé.
    _ce_fil: std::marker::PhantomData<*const ()>,
}

impl FilBas {
    pub(crate) fn prendre() -> FilBas {
        #[cfg(target_os = "linux")]
        {
            let _ = fil_en_basse(0);
            FilBas {
                _ce_fil: std::marker::PhantomData,
            }
        }
        #[cfg(windows)]
        {
            FilBas {
                pris: fil_en_arriere_plan(),
                _ce_fil: std::marker::PhantomData,
            }
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            FilBas {
                _ce_fil: std::marker::PhantomData,
            }
        }
    }
}

#[cfg(windows)]
impl Drop for FilBas {
    // FFI de Windows : SetThreadPriority n'a pas d'équivalent sûr.
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_END};
        if self.pris {
            // SAFETY: GetCurrentThread rend une pseudo-poignée du fil, toujours valable et sans rien à fermer ;
            // SetThreadPriority ne fait que régler sa priorité. La garde n'est pas Send (`_ce_fil`) : c'est bien le fil
            // qu'elle a mis en arrière-plan qui en sort.
            let _ = unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END) };
        }
    }
}

/// Un fil (`tid`, 0 : l'appelant) en nice 19 et en classe « au repos » du disque. Vrai si le processeur au moins a
/// été changé.
#[cfg(target_os = "linux")]
// FFI de libc : setpriority et l'appel système ioprio_set n'ont pas d'équivalent dans std.
#[allow(unsafe_code)]
fn fil_en_basse(tid: libc::id_t) -> bool {
    // Classe « au repos » (IOPRIO_CLASS_IDLE = 3), au rang 0 ; cible : un fil (IOPRIO_WHO_PROCESS = 1).
    const IOPRIO_WHO_PROCESS: libc::c_int = 1;
    const IOPRIO_IDLE: libc::c_int = 3 << 13;
    // SAFETY: setpriority ne prend que des entiers ; sur un fil disparu entre-temps, il rend -1 (ESRCH), sans
    // effet.
    let processeur = unsafe { libc::setpriority(libc::PRIO_PROCESS, tid, NICE) } == 0;
    let qui = libc::c_long::from(tid);
    // SAFETY: ioprio_set ne prend que trois entiers et ne touche aucune mémoire du processus ; refusé (noyau sans
    // ordonnanceur qui le suive), il rend -1, sans effet.
    let _ = unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            libc::c_long::from(IOPRIO_WHO_PROCESS),
            qui,
            libc::c_long::from(IOPRIO_IDLE),
        )
    };
    processeur
}

/// Le processus en mode arrière-plan (processeur, disque, mémoire) ; refusé, la classe « inactive ».
#[cfg(windows)]
// FFI de Windows : SetPriorityClass n'a pas d'équivalent sûr.
#[allow(unsafe_code)]
fn processus_en_arriere_plan() -> bool {
    use windows::Win32::System::Threading::{
        GetCurrentProcess, IDLE_PRIORITY_CLASS, PROCESS_MODE_BACKGROUND_BEGIN, SetPriorityClass,
    };
    // SAFETY: GetCurrentProcess rend une pseudo-poignée du processus, toujours valable et sans rien à fermer ;
    // SetPriorityClass ne fait que régler sa priorité.
    unsafe {
        let moi = GetCurrentProcess();
        SetPriorityClass(moi, PROCESS_MODE_BACKGROUND_BEGIN).is_ok()
            || SetPriorityClass(moi, IDLE_PRIORITY_CLASS).is_ok()
    }
}

/// Le fil appelant en mode arrière-plan.
#[cfg(windows)]
// FFI de Windows : SetThreadPriority n'a pas d'équivalent sûr.
#[allow(unsafe_code)]
fn fil_en_arriere_plan() -> bool {
    use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_MODE_BACKGROUND_BEGIN};
    // SAFETY: GetCurrentThread rend une pseudo-poignée du fil, toujours valable et sans rien à fermer ;
    // SetThreadPriority ne fait que régler sa priorité.
    unsafe { SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN).is_ok() }
}

/// La politesse (nice) et la classe du disque (3 : « au repos ») du fil appelant, relues pour les essais.
#[cfg(all(test, target_os = "linux"))]
// FFI de libc : std ne sait pas relire la priorité d'un fil (getpriority, ioprio_get).
#[allow(unsafe_code)]
pub(crate) fn du_fil() -> (i32, libc::c_long) {
    // SAFETY: getpriority et ioprio_get ne prennent que des entiers.
    let nice = unsafe {
        *libc::__errno_location() = 0;
        libc::getpriority(libc::PRIO_PROCESS, 0)
    };
    // SAFETY: idem.
    let io = unsafe { libc::syscall(libc::SYS_ioprio_get, libc::c_long::from(1), libc::c_long::from(0)) };
    (nice, io >> 13)
}

/// La classe « au repos » du disque, telle que `du_fil` la rend.
#[cfg(all(test, target_os = "linux"))]
pub(crate) const DISQUE_AU_REPOS: libc::c_long = 3;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    /// Dans un fil à part (la priorité ne revient pas en arrière) : le fil passe en nice 19 et en classe « au
    /// repos » du disque, et un fil qu'il crée ensuite en hérite.
    #[test]
    fn un_fil_passe_en_priorite_basse_et_ses_enfants_aussi() {
        std::thread::spawn(|| {
            let _bas = super::FilBas::prendre();
            assert_eq!(super::du_fil(), (super::NICE, super::DISQUE_AU_REPOS));
            let enfant = std::thread::spawn(super::du_fil).join().unwrap();
            assert_eq!(enfant, (super::NICE, super::DISQUE_AU_REPOS));
        })
        .join()
        .unwrap();
    }
}
