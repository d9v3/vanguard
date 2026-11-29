//! Le journal d'événements de Windows (Application, source « Vanguard ») : une entrée par baisse faite par le
//! processus élevé, lisible dans l'Observateur d'événements même si Vanguard ou son dossier disparaît. Une baisse
//! laisse ainsi une trace hors de Vanguard : quelqu'un qui aurait poussé la personne à confirmer ne peut pas
//! l'effacer en retirant Vanguard.
//!
//! Au mieux : un journal qui refuse n'empêche ni ne défait le geste, déjà relu et noté (`choix_avant`).

// FFI de Windows (advapi32, par le crate `windows`) : RegisterEventSourceW, ReportEventW ; DeregisterEventSource
// par le propriétaire `poignees::SourceJournal`.
#![allow(unsafe_code)]

use windows::Win32::System::EventLog::{EVENTLOG_WARNING_TYPE, RegisterEventSourceW, ReportEventW};
use windows::core::PCWSTR;
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY};

use super::poignees::SourceJournal;

/// La source, sous Application.
const SOURCE: &str = "Vanguard";
const CLE_SOURCE: &str = r"SYSTEM\CurrentControlSet\Services\EventLog\Application\Vanguard";
/// Une baisse de protection voulue, à voir, sans être une erreur.
const AVERTISSEMENT: windows::Win32::System::EventLog::REPORT_EVENT_TYPE = EVENTLOG_WARNING_TYPE;
/// L'identifiant de l'entrée : EventCreate.exe porte les messages 1 à 1000 au texte « %1 », si bien que
/// l'Observateur d'événements montre le texte tel quel, sans fichier de messages propre à Vanguard.
const EVENEMENT: u32 = 1;
/// Le plus long texte écrit : ReportEventW refuse au-delà de 31 839 caractères.
const TEXTE_MAX: usize = 4000;

fn large(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Inscrit la source si elle manque (fichier de messages : EventCreate.exe de Windows, sous System32). Une valeur
/// déjà là n'est pas réécrite.
fn inscrire() {
    let Ok((cle, _)) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .create_subkey_with_flags(CLE_SOURCE, KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY)
    else {
        return;
    };
    if cle.get_raw_value("EventMessageFile").is_err() {
        let _ = cle.set_raw_value(
            "EventMessageFile",
            &winreg::RegValue {
                bytes: large(r"%SystemRoot%\System32\EventCreate.exe")
                    .iter()
                    .flat_map(|u| u.to_le_bytes())
                    .collect::<Vec<u8>>()
                    .into(),
                vtype: winreg::enums::REG_EXPAND_SZ,
            },
        );
    }
    if cle.get_raw_value("TypesSupported").is_err() {
        let _ = cle.set_value("TypesSupported", &7u32);
    }
}

/// Écrit une entrée d'avertissement ; faux si Windows l'a refusée.
pub(crate) fn avertir(texte: &str) -> bool {
    inscrire();
    let texte: String = texte.chars().filter(|c| !c.is_control()).take(TEXTE_MAX).collect();
    let (source, texte) = (large(SOURCE), large(&texte));
    let textes = [PCWSTR(texte.as_ptr())];
    // SAFETY: `source` est une chaîne large terminée par un zéro, vivante pendant l'appel ; un serveur nul désigne cet
    // ordinateur.
    let Ok(brute) = (unsafe { RegisterEventSourceW(PCWSTR::null(), PCWSTR(source.as_ptr())) }) else {
        return false;
    };
    // SAFETY: la source vient de RegisterEventSourceW ; seul son propriétaire la rendra.
    let Some(journal) = (unsafe { SourceJournal::de(brute) }) else {
        return false;
    };
    // SAFETY: la source est ouverte ; `textes` tient un pointeur vers `texte`, chaîne large terminée par un zéro,
    // tous deux vivants pendant l'appel ; aucun SID ni donnée brute. La source est rendue juste après, à la chute de
    // son propriétaire.
    unsafe {
        ReportEventW(
            journal.handle(),
            AVERTISSEMENT,
            0,
            EVENEMENT,
            None,
            0,
            Some(&textes),
            None,
        )
    }
    .is_ok()
}
