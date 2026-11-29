//! Les ressources que Windows confie à Vanguard (poignées, mémoire, tables, magasins…), chacune tenue par un
//! propriétaire qui la rend à sa chute : un `?` ou un retour anticipé posé plus tard ne la perd plus, une panique
//! non plus (règle FFI-MEM-WRAPPING du guide Rust sécurisé de l'ANSSI). Un seul module pour toutes les sortes :
//! chaque fonction de libération n'est déclarée qu'ici.
//!
//! Quand le crate `windows` sait rendre la sorte (`windows::core::Free`), son `Owned` fait le travail ; sinon un
//! `Drop` d'ici appelle la fonction de libération. Chaque constructeur est `unsafe` : prendre une valeur brute, c'est
//! promettre qu'elle vient de la bonne fonction et que personne d'autre ne la rendra. Une valeur nulle (ou
//! INVALID_HANDLE_VALUE pour une poignée du noyau) donne `None` : l'échec se lit à l'appelant, rien n'est rendu.
//! `into_raw` rend la valeur sans la libérer, quand Windows en devient le propriétaire.

// FFI de Windows : rendre ce que Windows a alloué pour Vanguard (CloseHandle, LocalFree, CloseServiceHandle…).
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::ManuallyDrop;

use windows::Win32::Foundation::{HANDLE, HLOCAL, HMODULE};
use windows::Win32::System::EventLog::{DeregisterEventSource, EVT_HANDLE};
use windows::Win32::System::Services::SC_HANDLE;
use windows::core::Owned;

// Les fonctions de libération que le crate `windows` ne donne pas avec les modules déjà choisis : les prendre de lui
// demanderait un module de plus pour chacune (NetManagement, RemoteDesktop, Security_Cryptography,
// DeviceAndDriverInstallation, IpHelper…, des dizaines de milliers de lignes de déclarations pour une fonction ; voir
// le rapport du lot FFI). Leurs formes sont celles des en-têtes du SDK, citées sur chacune.
#[link(name = "netapi32")]
unsafe extern "system" {
    /// lmapibuf.h : NET_API_STATUS NetApiBufferFree(LPVOID Buffer).
    fn NetApiBufferFree(tampon: *mut c_void) -> u32;
}
#[link(name = "wtsapi32")]
unsafe extern "system" {
    /// wtsapi32.h : VOID WTSFreeMemory(PVOID pMemory).
    fn WTSFreeMemory(memoire: *mut c_void);
    /// wtsapi32.h : BOOL WTSFreeMemoryExW(WTS_TYPE_CLASS, PVOID pMemory, ULONG NumberOfEntries).
    fn WTSFreeMemoryExW(genre: u32, memoire: *mut c_void, nombre: u32) -> i32;
}
#[link(name = "crypt32")]
unsafe extern "system" {
    /// wincrypt.h : BOOL CertCloseStore(HCERTSTORE, DWORD dwFlags).
    fn CertCloseStore(magasin: *mut c_void, drapeaux: u32) -> i32;
    /// wincrypt.h : BOOL CertFreeCertificateContext(PCCERT_CONTEXT).
    fn CertFreeCertificateContext(certificat: *const c_void) -> i32;
}
#[link(name = "setupapi")]
unsafe extern "system" {
    /// setupapi.h : BOOL SetupDiDestroyDeviceInfoList(HDEVINFO).
    fn SetupDiDestroyDeviceInfoList(liste: *mut c_void) -> i32;
}
#[link(name = "iphlpapi")]
unsafe extern "system" {
    /// netioapi.h : VOID FreeMibTable(PVOID Memory).
    fn FreeMibTable(table: *mut c_void);
    /// icmpapi.h : BOOL IcmpCloseHandle(HANDLE).
    fn IcmpCloseHandle(poignee: *mut c_void) -> i32;
}
#[link(name = "bcrypt")]
unsafe extern "system" {
    /// bcrypt.h : NTSTATUS BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE, ULONG dwFlags).
    fn BCryptCloseAlgorithmProvider(algo: *mut c_void, drapeaux: u32) -> i32;
    /// bcrypt.h : NTSTATUS BCryptDestroyHash(BCRYPT_HASH_HANDLE).
    fn BCryptDestroyHash(calcul: *mut c_void) -> i32;
}
#[link(name = "wintrust")]
unsafe extern "system" {
    /// mscat.h : BOOL CryptCATAdminReleaseContext(HCATADMIN, DWORD dwFlags).
    fn CryptCATAdminReleaseContext(admin: *mut c_void, drapeaux: u32) -> i32;
}

/// Une poignée du noyau (processus, fil, fichier, tube, instantané…), fermée par CloseHandle.
pub(crate) struct Poignee(Owned<HANDLE>);

impl Poignee {
    /// # Safety
    /// `brute` est une poignée du noyau ouverte pour Vanguard, que rien d'autre ne fermera.
    pub(crate) unsafe fn de(brute: *mut c_void) -> Option<Self> {
        let h = HANDLE(brute);
        // SAFETY: valide et à nous (promesse de l'appelant), jamais nulle ni INVALID_HANDLE_VALUE (vérifié).
        (!h.is_invalid()).then(|| Self(unsafe { Owned::new(h) }))
    }

    pub(crate) fn brute(&self) -> *mut c_void {
        self.0.0
    }

    /// La même poignée, pour les fonctions du crate `windows`.
    pub(crate) fn handle(&self) -> HANDLE {
        *self.0
    }
}

/// Une mémoire allouée par LocalAlloc pour Vanguard (un SID ou un descripteur en texte, un SID binaire…), rendue par
/// LocalFree.
pub(crate) struct Locale(Owned<HLOCAL>);

impl Locale {
    /// # Safety
    /// `brute` vient d'une fonction qui la donne à rendre par LocalFree, et rien d'autre ne la rendra.
    pub(crate) unsafe fn de(brute: *mut c_void) -> Option<Self> {
        let h = HLOCAL(brute);
        // SAFETY: à nous (promesse de l'appelant), non nulle (vérifié).
        (!h.is_invalid()).then(|| Self(unsafe { Owned::new(h) }))
    }

    pub(crate) fn brute(&self) -> *mut c_void {
        self.0.0
    }
}

/// Une bibliothèque chargée par LoadLibraryExW, déchargée par FreeLibrary.
pub(crate) struct Bibliotheque(Owned<HMODULE>);

impl Bibliotheque {
    /// # Safety
    /// `brute` vient de LoadLibraryExW, et rien d'autre ne la déchargera.
    pub(crate) unsafe fn de(brute: *mut c_void) -> Option<Self> {
        let h = HMODULE(brute);
        // SAFETY: à nous (promesse de l'appelant), non nulle (vérifié).
        (!h.is_invalid()).then(|| Self(unsafe { Owned::new(h) }))
    }

    pub(crate) fn brute(&self) -> *mut c_void {
        self.0.0
    }
}

/// Une poignée du gestionnaire de services (le gestionnaire ou un service), fermée par CloseServiceHandle.
pub(crate) struct Service(Owned<SC_HANDLE>);

impl Service {
    /// # Safety
    /// `h` vient d'OpenSCManagerW ou d'OpenServiceW, et rien d'autre ne la fermera.
    pub(crate) unsafe fn de(h: SC_HANDLE) -> Option<Self> {
        // SAFETY: à nous (promesse de l'appelant), non nulle (vérifié).
        (!h.is_invalid()).then(|| Self(unsafe { Owned::new(h) }))
    }

    pub(crate) fn sc(&self) -> SC_HANDLE {
        *self.0
    }
}

/// Une poignée de l'API des journaux (requête, événement, journal ouvert), fermée par EvtClose.
pub(crate) struct Evt(Owned<EVT_HANDLE>);

impl Evt {
    /// # Safety
    /// `h` vient d'une fonction Evt* qui la donne à fermer par EvtClose, et rien d'autre ne la fermera.
    pub(crate) unsafe fn de(h: EVT_HANDLE) -> Option<Self> {
        // SAFETY: à nous (promesse de l'appelant), non nulle (vérifié).
        (!h.is_invalid()).then(|| Self(unsafe { Owned::new(h) }))
    }

    pub(crate) fn evt(&self) -> EVT_HANDLE {
        *self.0
    }
}

/// Une valeur brute de Windows, nulle quand l'appel qui la donne a échoué.
pub(crate) trait Brute: Copy {
    fn nulle(self) -> bool;
}

impl<T> Brute for *mut T {
    fn nulle(self) -> bool {
        self.is_null()
    }
}

impl<T> Brute for *const T {
    fn nulle(self) -> bool {
        self.is_null()
    }
}

/// Une sorte de ressource que le crate `windows` ne sait pas rendre avec nos modules : sa valeur brute et la
/// fonction qui la rend. Un type sans valeur (`enum` vide) par sorte, pour que `Tenue` de l'une ne se confonde pas
/// avec celle d'une autre.
pub(crate) trait Sorte {
    type Brute: Brute;

    /// # Safety
    /// `brute` est non nulle, vient de la fonction qui la donne à rendre ainsi, et n'est rendue qu'une fois.
    unsafe fn rendre(brute: Self::Brute);
}

/// Le propriétaire d'une ressource de sorte `S` : la valeur brute, jamais nulle, rendue à sa chute.
pub(crate) struct Tenue<S: Sorte>(S::Brute);

impl<S: Sorte> Tenue<S> {
    /// # Safety
    /// `brute` vient de la fonction qui la donne à rendre ainsi, et rien d'autre ne la rendra.
    pub(crate) unsafe fn de(brute: S::Brute) -> Option<Self> {
        (!brute.nulle()).then_some(Self(brute))
    }

    pub(crate) fn brute(&self) -> S::Brute {
        self.0
    }
}

impl<S: Sorte> Drop for Tenue<S> {
    fn drop(&mut self) {
        // SAFETY: non nulle (vérifié à la création), à nous (promesse du constructeur), rendue ici seulement, une
        // fois.
        unsafe { S::rendre(self.0) };
    }
}

/// Un tampon alloué par netapi32 (NetUserEnum, NetUserGetInfo, NetShareEnum…), rendu par NetApiBufferFree.
pub(crate) type TamponNet = Tenue<SorteNet>;

/// La sorte de [`TamponNet`].
pub(crate) enum SorteNet {}

impl Sorte for SorteNet {
    type Brute = *mut c_void;

    unsafe fn rendre(brute: *mut c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { NetApiBufferFree(brute) };
    }
}

/// Une mémoire rendue par WTSQuerySessionInformationW, libérée par WTSFreeMemory.
pub(crate) type MemoireWts = Tenue<SorteWts>;

/// La sorte de [`MemoireWts`].
pub(crate) enum SorteWts {}

impl Sorte for SorteWts {
    type Brute = *mut c_void;

    unsafe fn rendre(brute: *mut c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { WTSFreeMemory(brute) };
    }
}

/// Un magasin de certificats ouvert par CertOpenStore, fermé par CertCloseStore (sans forcer : les certificats
/// encore tenus le gardent vivant).
pub(crate) type Magasin = Tenue<SorteMagasin>;

/// La sorte de [`Magasin`].
pub(crate) enum SorteMagasin {}

impl Sorte for SorteMagasin {
    type Brute = *mut c_void;

    unsafe fn rendre(brute: *mut c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { CertCloseStore(brute, 0) };
    }
}

/// Un certificat tenu (CertFindCertificateInStore, CertEnumCertificatesInStore…), rendu par
/// CertFreeCertificateContext.
pub(crate) type Certificat = Tenue<SorteCertificat>;

/// La sorte de [`Certificat`].
pub(crate) enum SorteCertificat {}

impl Sorte for SorteCertificat {
    type Brute = *const c_void;

    unsafe fn rendre(brute: *const c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { CertFreeCertificateContext(brute) };
    }
}

/// Une liste de périphériques de SetupDiGetClassDevsW, détruite par SetupDiDestroyDeviceInfoList.
pub(crate) type ListePeripheriques = Tenue<SortePeripheriques>;

/// La sorte de [`ListePeripheriques`].
pub(crate) enum SortePeripheriques {}

impl Sorte for SortePeripheriques {
    type Brute = *mut c_void;

    unsafe fn rendre(brute: *mut c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { SetupDiDestroyDeviceInfoList(brute) };
    }
}

/// Une table MIB_*_TABLE2 (GetIpForwardTable2, GetIpNetTable2), rendue par FreeMibTable.
pub(crate) type TableMib = Tenue<SorteMib>;

/// La sorte de [`TableMib`].
pub(crate) enum SorteMib {}

impl Sorte for SorteMib {
    type Brute = *mut c_void;

    unsafe fn rendre(brute: *mut c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { FreeMibTable(brute) };
    }
}

/// Un fournisseur d'algorithme de BCryptOpenAlgorithmProvider, fermé par BCryptCloseAlgorithmProvider.
pub(crate) type Algorithme = Tenue<SorteAlgorithme>;

/// La sorte de [`Algorithme`].
pub(crate) enum SorteAlgorithme {}

impl Sorte for SorteAlgorithme {
    type Brute = *mut c_void;

    unsafe fn rendre(brute: *mut c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { BCryptCloseAlgorithmProvider(brute, 0) };
    }
}

/// Un calcul d'empreinte de BCryptCreateHash, détruit par BCryptDestroyHash.
pub(crate) type CalculBcrypt = Tenue<SorteCalcul>;

/// La sorte de [`CalculBcrypt`].
pub(crate) enum SorteCalcul {}

impl Sorte for SorteCalcul {
    type Brute = *mut c_void;

    unsafe fn rendre(brute: *mut c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { BCryptDestroyHash(brute) };
    }
}

/// Un contexte des catalogues de CryptCATAdminAcquireContext2, relâché par CryptCATAdminReleaseContext.
pub(crate) type AdminCatalogues = Tenue<SorteCatalogues>;

/// La sorte de [`AdminCatalogues`].
pub(crate) enum SorteCatalogues {}

impl Sorte for SorteCatalogues {
    type Brute = *mut c_void;

    unsafe fn rendre(brute: *mut c_void) {
        // SAFETY: les conditions de `Sorte::rendre`, promises par l'appelant.
        unsafe { CryptCATAdminReleaseContext(brute, 0) };
    }
}

impl Certificat {
    /// Le certificat sans le rendre, quand une fonction de Windows le prend (CertDeleteCertificateFromStore le
    /// libère, qu'elle réussisse ou non).
    pub(crate) fn into_raw(self) -> *const c_void {
        ManuallyDrop::new(self).0
    }
}

/// Une source du journal d'événements de RegisterEventSourceW, rendue par DeregisterEventSource (pas par
/// CloseHandle : ce n'est pas une poignée du noyau, d'où ce type à part de `Poignee`).
pub(crate) struct SourceJournal(HANDLE);

impl SourceJournal {
    /// # Safety
    /// `h` vient de RegisterEventSourceW, et rien d'autre ne la rendra.
    pub(crate) unsafe fn de(h: HANDLE) -> Option<Self> {
        (!h.is_invalid()).then_some(Self(h))
    }

    pub(crate) fn handle(&self) -> HANDLE {
        self.0
    }
}

impl Drop for SourceJournal {
    fn drop(&mut self) {
        // SAFETY: valide (vérifiée à la création), à nous, rendue ici seulement, une fois.
        let _ = unsafe { DeregisterEventSource(self.0) };
    }
}

/// Une poignée d'IcmpCreateFile, fermée par IcmpCloseHandle ; `None` pour une poignée nulle ou
/// INVALID_HANDLE_VALUE, les deux formes de l'échec.
pub(crate) struct PoigneeIcmp(*mut c_void);

impl PoigneeIcmp {
    /// # Safety
    /// `brute` vient d'IcmpCreateFile, et rien d'autre ne la fermera.
    pub(crate) unsafe fn de(brute: *mut c_void) -> Option<Self> {
        const INVALIDE: isize = -1;
        (!brute.is_null() && brute as isize != INVALIDE).then_some(Self(brute))
    }

    pub(crate) fn brute(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for PoigneeIcmp {
    fn drop(&mut self) {
        // SAFETY: valide (vérifié à la création), à nous, fermée ici seulement, une fois.
        unsafe { IcmpCloseHandle(self.0) };
    }
}

/// La liste de processus de WTSEnumerateProcessesExW, rendue par WTSFreeMemoryExW avec sa classe et son nombre
/// d'entrées (la fonction rend aussi les SID que la liste porte).
pub(crate) struct ListeWts {
    tampon: *mut c_void,
    genre: u32,
    nombre: u32,
}

impl ListeWts {
    /// # Safety
    /// `tampon` vient de WTSEnumerateProcessesExW au niveau `genre`, avec `nombre` entrées, et rien d'autre ne le
    /// rendra.
    pub(crate) unsafe fn de(tampon: *mut c_void, genre: u32, nombre: u32) -> Option<Self> {
        (!tampon.is_null()).then_some(Self { tampon, genre, nombre })
    }

    pub(crate) fn brute(&self) -> *mut c_void {
        self.tampon
    }
}

impl Drop for ListeWts {
    fn drop(&mut self) {
        // SAFETY: non nul, à nous, avec la classe et le nombre que WTSEnumerateProcessesExW a donnés ; rendu ici
        // seulement, une fois.
        unsafe { WTSFreeMemoryExW(self.genre, self.tampon, self.nombre) };
    }
}

/// Le code Win32 d'une erreur du crate `windows` (HRESULT_FROM_WIN32 défait), comme `GetLastError` l'aurait dit
/// juste après l'appel ; un HRESULT d'une autre famille est rendu tel quel.
pub(crate) fn code_win32(e: &windows::core::Error) -> i32 {
    let h = e.code().0;
    if h.cast_unsigned() & 0xFFFF_0000 == 0x8007_0000 {
        h & 0xFFFF
    } else {
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Les propriétaires gardent la taille de la valeur brute : rien n'est ajouté entre Vanguard et Windows.
    #[test]
    fn meme_taille_que_la_valeur_brute() {
        assert_eq!(size_of::<Poignee>(), size_of::<*mut c_void>());
        assert_eq!(size_of::<Locale>(), size_of::<*mut c_void>());
        assert_eq!(size_of::<Service>(), size_of::<*mut c_void>());
        assert_eq!(size_of::<Evt>(), size_of::<isize>());
        assert_eq!(size_of::<TamponNet>(), size_of::<*mut c_void>());
    }

    /// Nulle ou INVALID_HANDLE_VALUE : pas de propriétaire, donc rien à rendre.
    #[test]
    fn nul_ou_invalide_refuse() {
        // SAFETY: des valeurs nulles ou invalides, refusées avant toute prise.
        unsafe {
            assert!(Poignee::de(std::ptr::null_mut()).is_none());
            assert!(Poignee::de(std::ptr::without_provenance_mut(usize::MAX)).is_none());
            assert!(Locale::de(std::ptr::null_mut()).is_none());
            assert!(TamponNet::de(std::ptr::null_mut()).is_none());
            assert!(PoigneeIcmp::de(std::ptr::without_provenance_mut(usize::MAX)).is_none());
            assert!(Service::de(SC_HANDLE::default()).is_none());
            assert!(Evt::de(EVT_HANDLE::default()).is_none());
        }
    }

    /// Le code Win32 sort du HRESULT comme GetLastError le donnait ; zéro reste zéro.
    #[test]
    fn code_win32_defait_le_hresult() {
        let e = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(1060));
        assert_eq!(code_win32(&e), 1060);
        let e = windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(0));
        assert_eq!(code_win32(&e), 0);
        let e = windows::core::Error::from_hresult(windows::core::HRESULT(0x8000_4005_u32.cast_signed()));
        assert_eq!(code_win32(&e), 0x8000_4005_u32.cast_signed());
    }

    /// Une vraie poignée (un événement du noyau, sous Wine ici) est prise puis rendue à la chute de son propriétaire.
    #[test]
    fn poignee_fermee_a_la_chute() {
        use windows::Win32::System::Threading::CreateEventW;
        // SAFETY: un événement anonyme, sans attributs, à nous seuls.
        let Ok(h) = (unsafe { CreateEventW(None, true, false, None) }) else {
            return crate::essais::saute("CreateEventW refusé");
        };
        // SAFETY: la poignée vient d'être ouverte pour nous ; seul le propriétaire la ferme.
        let p = unsafe { Poignee::de(h.0) };
        assert!(p.as_ref().is_some_and(|p| p.handle() == h));
        // Pas de seconde fermeture pour le prouver : les essais tournent en parallèle, la valeur peut déjà être
        // celle d'une poignée d'un autre essai. La fermeture elle-même est celle d'`Owned` (windows-core).
        drop(p);
    }
}
