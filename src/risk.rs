//! Les niveaux de risque et les services des ports, repris de la crate des textes (texte/, van-texte) sous leur
//! ancien nom : les appels `crate::risk::…` du programme n'ont pas changé.

pub use van_texte::risk::{
    InfoPort, Niveau, PORTS_COURANTS, PORTS_DECOUVERTE, PORTS_HTTP, PORTS_UDP, identifier, inconnu, info_port,
    info_udp, note,
};
