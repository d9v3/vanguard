//! Les demandes HTTPS de Vanguard, faites par reqwest au lieu de curl : rien à installer (curl manque sur des
//! distributions minimales et sur de vieux Windows), le même comportement partout, et une clé d'API qui ne passe
//! jamais par la ligne de commande d'un autre programme, que la liste des processus montrerait.
//!
//! Les hôtes joignables forment une liste fermée (`HOTES`), la même que celle du modèle de menace.
//!
//! Chaque demande tourne sur son propre fil, avec son propre moteur tokio : elle s'appelle de la même façon depuis un
//! code ordinaire ou depuis la surveillance, déjà asynchrone (reqwest refuse qu'un moteur en bloque un autre).

#![warn(clippy::arithmetic_side_effects, clippy::as_conversions)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Les seuls hôtes d'Internet que Vanguard joint en HTTPS : une adresse de départ ou une redirection vers un autre est
/// refusée avant toute connexion, même construite par `format!`. La même liste est écrite dans MODELE-DE-MENACE.md
/// (« Ce qui sort de l'ordinateur »), avec ce qui part vers chacun ; le test `envois` vérifie qu'elles ne divergent pas.
pub(crate) const HOTES: &[&str] = &[
    // Fuites de mots de passe et d'adresses courriel.
    "api.pwnedpasswords.com",
    "api.xposedornot.com",
    "haveibeenpwned.com",
    // Listes de menaces.
    "feodotracker.abuse.ch",
    "mb-api.abuse.ch",
    "threatfox-api.abuse.ch",
    "urlhaus-api.abuse.ch",
    "raw.githubusercontent.com",
    "www.cisa.gov",
    "www.loldrivers.io",
    // Dernières versions des logiciels et failles connues.
    "armmf.adobe.com",
    "aur.archlinux.org",
    "clients.config.office.net",
    "codeload.github.com",
    "edgeupdates.microsoft.com",
    "endoflife.date",
    // Probabilités d'exploitation des failles (EPSS de FIRST), liste entière.
    "epss.empiricalsecurity.com",
    // Paquets malveillants et failles des bibliothèques (exports d'OSV, protection::osv), jamais l'API d'OSV.
    "storage.googleapis.com",
    "formulae.brew.sh",
    "product-details.mozilla.org",
    "res.public.onecdn.static.microsoft",
    "security.archlinux.org",
    "slack.com",
    "versionhistory.googleapis.com",
    "versions.brave.com",
    // Mise à jour de Vanguard et pages tldr : GitHub renvoie ses téléchargements vers ses serveurs de fichiers.
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    // Âge d'un domaine (voir `RDAP`).
    "rdap.org",
    // Débit de la connexion, adresse publique, HTTPS intercepté.
    "1.1.1.1",
    "speed.cloudflare.com",
];

/// rdap.org renvoie chaque domaine vers le registre de son extension (Verisign pour .com, l'ACEI pour .ca…), une
/// liste qui change sans Vanguard : depuis lui seul, et pour un seul saut, une redirection peut mener à un hôte hors
/// de `HOTES` (en HTTPS, sur le port habituel, sans nom de compte). Ce qui part est le même nom de domaine, déjà donné
/// à rdap.org.
const RDAP: &str = "rdap.org";

/// Le saut de rdap.org vers un registre : le premier, en HTTPS, sur le port habituel, sans nom de compte, et jamais
/// vers un hôte de `HOTES` : un registre n'est pas un serveur de Vanguard, et ce saut garde TLS 1.2 en repli (la
/// demande part de rdap.org, une exception de `TLS12_PERMIS`), que GitHub ou le relais ne doivent jamais recevoir.
fn vers_un_registre(depart: Option<&str>, sauts: usize, adresse: &reqwest::Url) -> bool {
    depart == Some(RDAP)
        && sauts == 1
        && adresse.scheme() == "https"
        && adresse.port().is_none()
        && adresse.username().is_empty()
        && adresse.password().is_none()
        // Un nom de registre, jamais une adresse IP (écrite entre crochets en IPv6), ni un hôte de la liste, ni aucun
        // hôte de nos domaines : ce saut garde TLS 1.2 en repli, qui ne doit jamais mener à nos serveurs.
        && adresse.host_str().is_some_and(|h| {
            let nom = nom_dns(h);
            !h.starts_with('[')
                && nom.parse::<std::net::IpAddr>().is_err()
                && !HOTES.contains(&nom.as_str())
                && !de_nos_domaines(&nom)
        })
}

/// Le nom tel que le DNS le lit : points finaux retirés (« slack.com. » est « slack.com »), en minuscules. Toute
/// comparaison à `HOTES` ou à nos domaines passe par lui, sinon une variante d'écriture passerait pour un autre hôte.
fn nom_dns(hote: &str) -> String {
    hote.trim_end_matches('.').to_ascii_lowercase()
}

/// Les domaines de nos serveurs (publication, mises à jour) ; celui du relais s'y ajoute quand il sera posé.
const NOS_DOMAINES: [&str; 2] = ["github.com", "githubusercontent.com"];

/// Vrai pour un hôte égal à l'un de nos domaines ou placé sous lui (« api.github.com »), points finaux retirés : le
/// DNS lit « github.com. » comme « github.com », la comparaison doit faire de même.
fn de_nos_domaines(hote: &str) -> bool {
    let hote = nom_dns(hote);
    let relais = crate::envoi::RELAIS
        .and_then(|r| reqwest::Url::parse(r).ok())
        .and_then(|u| u.host_str().map(str::to_string));
    NOS_DOMAINES
        .iter()
        .copied()
        .chain(relais.as_deref())
        .any(|d| hote == d || hote.strip_suffix(d).is_some_and(|tete| tete.ends_with('.')))
}

/// Les hôtes de `HOTES` qui servent les fichiers de n'importe qui (GitHub) : seuls les dépôts lus par Vanguard y sont
/// permis, pour que l'hôte seul ne laisse pas passer une demande vers le dépôt d'un autre.
const CHEMINS: &[(&str, &[&str])] = &[
    (
        "github.com",
        &["/d9v3/vanguard-update/releases/", "/tldr-pages/tldr/releases/"],
    ),
    // Échap ; puis le seul fichier de la liste des CNA (protection::liste_cna), pas le reste du dépôt de cve.org.
    (
        "raw.githubusercontent.com",
        &[
            "/AssoEchap/stalkerware-indicators/",
            "/CVEProject/cve-website/dev/src/assets/data/CNAsList.json",
        ],
    ),
    ("codeload.github.com", &["/mozilla/foundation-security-advisories/"]),
    // Les exports d'OSV (protection::osv) : trois archives entières, la liste des fiches de npm, et une fiche `MAL-`
    // de npm par son identifiant (`*` : des chiffres et des tirets seulement). Rien d'autre de ce serveur de fichiers
    // de Google, qui sert les seaux de n'importe qui.
    (
        "storage.googleapis.com",
        &[
            "/osv-vulnerabilities/crates.io/all.zip",
            "/osv-vulnerabilities/PyPI/all.zip",
            "/osv-vulnerabilities/VSCode/all.zip",
            "/osv-vulnerabilities/npm/modified_id.csv",
            "/osv-vulnerabilities/npm/MAL-*.json",
        ],
    ),
];

/// Le chemin est-il permis sur cet hôte ? Toujours, sauf sur un hôte de `CHEMINS`, où il doit commencer par un
/// dossier de la liste (qui finit par « / ») ou être égal à un fichier de la liste (« CNAsList.json » ne laisse pas
/// passer « CNAsList.json.x »), ou à un motif de la liste : son `*` tient la place d'au moins un chiffre ou tiret, rien
/// d'autre (ni lettre, ni « / », ni « % »). Le chemin est déjà ramené à sa forme simple (« .. » et « %2e » résolus)
/// par la lecture de l'adresse.
fn chemin_permis(hote: &str, chemin: &str) -> bool {
    CHEMINS.iter().find(|(h, _)| *h == hote).is_none_or(|(_, permis)| {
        permis.iter().any(|p| {
            if let Some((avant, apres)) = p.split_once('*') {
                chemin
                    .strip_prefix(avant)
                    .and_then(|reste| reste.strip_suffix(apres))
                    .is_some_and(|milieu| !milieu.is_empty() && milieu.bytes().all(|o| o.is_ascii_digit() || o == b'-'))
            } else if p.ends_with('/') {
                chemin.starts_with(p)
            } else {
                chemin == *p
            }
        })
    })
}

/// L'adresse est-elle permise ? HTTPS vers un hôte de `HOTES` (et un chemin de `CHEMINS`), sur le port habituel et
/// sans nom de compte ; en clair, seulement vers cette machine, dans les tests.
fn permise(adresse: &reqwest::Url) -> bool {
    if !adresse.username().is_empty() || adresse.password().is_some() {
        return false;
    }
    match adresse.scheme() {
        // Une adresse IPv6 s'écrit entre crochets dans l'adresse, sans eux dans `HOTES`.
        "https" => {
            adresse.port().is_none()
                && adresse
                    .host_str()
                    .map(|h| h.trim_start_matches('[').trim_end_matches(']'))
                    .is_some_and(|h| HOTES.contains(&h) && chemin_permis(h, adresse.path()))
                // Sur un hôte aux chemins comptés, rien après le chemin : un « ?nom=… » y porterait ce qu'il veut.
                && (adresse.query().is_none() && adresse.fragment().is_none()
                    || adresse.host_str().is_none_or(|h| CHEMINS.iter().all(|(c, _)| *c != h)))
        }
        // Le petit serveur local des tests ; jamais dans le programme livré.
        "http" => cfg!(test) && adresse.host_str() == Some("127.0.0.1"),
        _ => false,
    }
}

/// `adresse` lue, si elle est permise (voir `permise`).
fn lire_permise(adresse: &str) -> Option<reqwest::Url> {
    reqwest::Url::parse(adresse).ok().filter(permise)
}

/// Le nom donné aux services : certains refusent une demande sans nom (Have I Been Pwned l'exige).
const AGENT: &str = "vanguard";

/// Une demande : GET sans corps, POST avec.
pub(crate) struct Demande<'a> {
    pub adresse: &'a str,
    pub entetes: Vec<(&'a str, String)>,
    pub corps: Option<Vec<u8>>,
    pub delai: Duration,
    /// Au-delà, la réponse est abandonnée (`None`) : une archive ne doit pas remplir le disque.
    pub taille_max: u64,
    /// Jamais de redirection vers un autre hôte, même sans en-tête : l'adresse porte un secret (la clé d'abuse.ch dans
    /// le chemin de ses exports). Toujours le cas avec un en-tête autre que « Accept ».
    pub meme_hote: bool,
}

impl<'a> Demande<'a> {
    pub(crate) fn get(adresse: &'a str, delai: Duration) -> Self {
        Demande {
            adresse,
            entetes: Vec::new(),
            corps: None,
            delai,
            taille_max: 64 << 20,
            meme_hote: false,
        }
    }
}

/// Une réponse reçue en entier, quel que soit son code (404 compte pour Have I Been Pwned).
pub(crate) struct Reponse {
    pub code: u16,
    pub corps: Vec<u8>,
}

impl Reponse {
    pub(crate) fn texte(&self) -> String {
        String::from_utf8_lossy(&self.corps).into_owned()
    }
}

/// Fait tourner `travail` sur un fil à part, avec un moteur tokio à lui. `None` : le moteur n'a pas démarré, ou le
/// système a refusé le fil (dit par `socle::fil`).
fn a_part<T: Send + 'static>(travail: impl Future<Output = T> + Send + 'static) -> Option<T> {
    crate::socle::fil::lancer("http", move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
            .map(|moteur| {
                let resultat = moteur.block_on(travail);
                // Sans attendre une résolution DNS encore bloquée dans un fil du moteur : le délai reste le délai.
                moteur.shutdown_background();
                resultat
            })
    })
    .ok()?
    .join()
    .ok()
    .flatten()
}

/// Le chiffrement de TLS : celui de `pq` (ring et X25519MLKEM768 en tête), installé une fois pour tout le programme
/// comme fournisseur par défaut de rustls. Chaque client le reçoit déjà par `pq::config_client` ; l'installer aussi
/// par défaut garantit qu'aucun chemin de rustls (reqwest est pris sans fournisseur) ne parte sans lui.
fn fournisseur() {
    static FAIT: std::sync::Once = std::sync::Once::new();
    FAIT.call_once(|| {
        // Déjà installé (par un autre appel) : rien à faire, l'erreur le dit seulement.
        let _ = pq::fournisseur().install_default();
    });
}

/// Les seules demandes où TLS 1.2 reste permis, en repli derrière TLS 1.3 : des sites tiers qui ne parlent que lui,
/// mesurés le 27 nov. 2026 (essai `http::pq::tests::poignee_reelle`). Partout ailleurs, et toujours vers les
/// serveurs de Vanguard (GitHub, le relais), TLS 1.3 seul. Sous TLS 1.2, l'échange de clés reste classique
/// (X25519) : pas de protection post-quantique pour ces demandes-là. Un serveur qui parle TLS 1.3 ne peut pas être
/// ramené à TLS 1.2 par quelqu'un sur le chemin : TLS 1.3 le détecte (RFC 8446 §4.1.3) et rustls coupe.
pub(crate) const TLS12_PERMIS: &[(&str, &str)] = &[
    (
        "feodotracker.abuse.ch",
        "liste publique des serveurs de commande de logiciels malveillants (abuse.ch) : TLS 1.2 seul, rien de secret \
         n'y part",
    ),
    (
        RDAP,
        "âge d'un domaine : rdap.org, et le registre vers lequel il renvoie, quel qu'il soit hors de `HOTES` (8 \
         registres sur 377 ne parlaient que TLS 1.2 le 27 nov. 2026 : .is, .ua, .nyc, .amsterdam, .dubai…) ; un \
         registre qui parle TLS 1.3 y reste ; ce qui part est le nom de domaine, déjà public",
    ),
];

/// TLS 1.2 est-il permis, en repli, pour une demande qui part vers `hote` ?
fn tls12_permis(hote: Option<&str>) -> bool {
    TLS12_PERMIS.iter().any(|(h, _)| Some(*h) == hote)
}

/// Le seul hôte vers lequel `certificat_presente` garde TLS 1.2 en repli : celui de l'audit du HTTPS intercepté
/// (`audit::dns_tls`, une adresse de Cloudflare). Lié à l'hôte pour qu'un autre appel, vers GitHub par exemple, reste
/// en TLS 1.3 seul.
pub(crate) const AUDIT_TLS12: &str = "1.1.1.1";

/// TLS 1.2 est-il permis, en repli, pour la lecture du certificat de `hote` (`certificat_presente`) ?
fn tls12_pour_le_certificat(hote: Option<&str>) -> bool {
    hote == Some(AUDIT_TLS12)
}

/// La décision de `client` pour une redirection vers `url`, après `precedentes` adresses (la demande de départ
/// comprise ; `depart` est son hôte). Hors de la fermeture de reqwest pour être essayée cas par cas.
fn redirection_refusee(
    depart: Option<&str>,
    precedentes: usize,
    url: &reqwest::Url,
    tls12: bool,
    meme_hote: bool,
) -> bool {
    let autre_hote = depart != url.host_str();
    let registre = vers_un_registre(depart, precedentes, url);
    let hors_liste = !permise(url) && !registre;
    let hors_exception = tls12 && autre_hote && !registre && !tls12_permis(url.host_str());
    precedentes >= 10 || url.scheme() != "https" || hors_liste || hors_exception || (meme_hote && autre_hote)
}

/// Une redirection ne quitte jamais HTTPS : sinon quelqu'un sur le chemin pourrait répondre à la place du service (le
/// registre d'un domaine, une liste d'abuse.ch). Dix au plus. Avec `meme_hote`, jamais vers un autre hôte : reqwest n'y
/// retire que les en-têtes d'authentification qu'il connaît, une clé d'API (« Auth-Key », « hibp-api-key ») suivrait.
/// Avec `tls12` (une demande de `TLS12_PERMIS`, ou le certificat de `AUDIT_TLS12`), TLS 1.2 est permis en repli pour
/// toute la chaîne : une redirection ne mène alors qu'à un autre hôte de `TLS12_PERMIS` ou au registre de rdap.org
/// (jamais un hôte de `HOTES`), pour que l'exception ne suive pas la demande ailleurs (`redirection_refusee`).
fn client(delai: Duration, meme_hote: bool, certificat: bool, tls12: bool) -> Result<reqwest::Client, Panne> {
    fournisseur();
    let redirections = reqwest::redirect::Policy::custom(move |essai| {
        let depart = essai.previous().first().and_then(|u| u.host_str());
        if redirection_refusee(depart, essai.previous().len(), essai.url(), tls12, meme_hote) {
            essai.stop()
        } else {
            essai.follow()
        }
    });
    reqwest::Client::builder()
        .tls_backend_preconfigured(autorites(pq::config_client(tls12))?)
        .user_agent(AGENT)
        .redirect(redirections)
        .connect_timeout(delai.min(Duration::from_secs(15)))
        .timeout(delai)
        // Le certificat présenté par le serveur, gardé avec la réponse (audit du HTTPS intercepté).
        .tls_info(certificat)
        .build()
        .map_err(|_| Panne::Autre)
}

/// La configuration TLS commune, ou la panne qui dit pourquoi elle manque : une configuration impossible (aucune
/// autorité dans le magasin du système, seule cause atteignable aujourd'hui) devient `Panne::Autorites`, jamais « pas
/// de réponse ». Toujours appelée sur `pq::config_client` même, à l'endroit où le client est bâti
/// (`envois::chaque_client_http_prend_la_configuration_commune`).
fn autorites(config: Result<rustls::ClientConfig, rustls::Error>) -> Result<rustls::ClientConfig, Panne> {
    config.map_err(|_| Panne::Autorites)
}

/// Pourquoi une demande n'a pas eu de réponse, pour le dire (`envoyer_ou_panne`) : seule une erreur de la poignée TLS
/// est reconnue, par son type, sans lire son texte (il contient l'adresse, et avec elle une clé d'API). Un diagnostic
/// seulement : rien ne réessaie avec moins (ni TLS 1.2, ni l'échange classique seul), ce qui serait une baisse qu'un
/// intermédiaire pourrait provoquer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Panne {
    /// Le serveur, ou ce qui répond à sa place, a refusé la poignée TLS : une alerte, ou une version ou un échange de
    /// clés que Vanguard n'accepte pas (un intercepteur limité à TLS 1.2, par exemple).
    Poignee,
    /// Le certificat présenté a été refusé par le vérificateur du système.
    Certificat,
    /// Une réponse plus grosse que `taille_max` : le serveur a répondu (pas une panne du réseau).
    TropGrosse,
    /// Aucune autorité de certification lue dans le magasin du système (`pq::verificateur`) : rien ne serait cru,
    /// donc rien ne part. raccourci : seules les mises à jour disent cette cause (`cause`) ; `envoyer`, le cache des
    /// listes et l'audit du HTTPS intercepté la rangent encore avec « pas de réponse » (jamais sain) ; à porter jusqu'à
    /// `crate::cache` (un `Echec` à elle) quand un ordinateur sans magasin sera rencontré.
    Autorites,
    /// Tout le reste : adresse hors de `HOTES`, hors ligne, délai, connexion coupée.
    Autre,
}

impl Panne {
    /// La cause, dite dans la langue de l'interface, quand elle est connue.
    pub(crate) fn cause(self) -> Option<&'static str> {
        match self {
            Panne::Poignee => Some(crate::tr!(
                "connexion HTTPS refusée pendant la poignée TLS : le réseau, ou un logiciel qui inspecte le HTTPS, impose peut-être TLS 1.2 ou refuse l'échange de clés post-quantique ; Vanguard ne baisse pas sa sécurité pour passer",
                "HTTPS connection refused during the TLS handshake: the network, or software that inspects HTTPS, may require TLS 1.2 or refuse post-quantum key exchange; Vanguard does not lower its security to get through"
            )),
            Panne::Certificat => Some(crate::tr!(
                "certificat du serveur refusé par le système : un logiciel intercepte peut-être le HTTPS (voir l'audit du HTTPS intercepté)",
                "server certificate refused by the system: software may be intercepting HTTPS (see the intercepted HTTPS audit)"
            )),
            Panne::Autorites => Some(crate::tr!(
                "aucune autorité de certification lue dans le magasin du système : sans elles, Vanguard ne croit aucun site, et rien n'a été téléchargé",
                "no certificate authority read from the system store: without them, Vanguard trusts no site, and nothing was downloaded"
            )),
            Panne::TropGrosse | Panne::Autre => None,
        }
    }
}

/// La panne qu'une erreur de reqwest décrit : la première erreur de rustls de sa chaîne des causes, trouvée par son
/// type. tokio-rustls la range dans une `io::Error`, que hyper range dans une autre ; `source()` d'une `io::Error`
/// saute l'erreur qu'elle porte : celle-ci est lue par `get_ref`, à chaque niveau.
fn panne_de(erreur: &(dyn std::error::Error + 'static)) -> Panne {
    match erreur_rustls(erreur) {
        Some(rustls::Error::InvalidCertificate(_)) => Panne::Certificat,
        Some(rustls::Error::AlertReceived(_) | rustls::Error::PeerIncompatible(_)) => Panne::Poignee,
        _ => Panne::Autre,
    }
}

/// La première erreur de rustls de la chaîne des causes de `erreur` (voir `panne_de`).
fn erreur_rustls<'a>(erreur: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    let mut cause = Some(erreur);
    while let Some(e) = cause {
        if let Some(r) = e.downcast_ref::<rustls::Error>() {
            return Some(r);
        }
        let portee = e.downcast_ref::<std::io::Error>().and_then(std::io::Error::get_ref);
        cause = match portee {
            Some(portee) => Some(portee),
            None => e.source(),
        };
    }
    None
}

/// Envoie la demande et reçoit la réponse entière. `None` : adresse hors de `HOTES`, pas de réponse (hors ligne, délai
/// dépassé, certificat refusé, aucune autorité dans le magasin du système) ou réponse trop grosse.
pub(crate) fn envoyer(demande: Demande) -> Option<Reponse> {
    envoyer_ou_panne(demande).ok()
}

/// Le client d'une demande vers `adresse` : TLS 1.2 en repli seulement vers un hôte de `TLS12_PERMIS`, TLS 1.3 seul
/// partout ailleurs. Une fonction à part pour qu'un essai fasse partir ce client-là (`pq::tests`).
fn client_de_la_demande(adresse: &reqwest::Url, delai: Duration, meme_hote: bool) -> Result<reqwest::Client, Panne> {
    client(delai, meme_hote, false, tls12_permis(adresse.host_str()))
}

/// `envoyer`, avec la panne quand il n'y a pas de réponse, pour la dire (mises à jour).
pub(crate) fn envoyer_ou_panne(demande: Demande) -> Result<Reponse, Panne> {
    let Demande {
        adresse,
        entetes,
        corps,
        delai,
        taille_max,
        meme_hote,
    } = demande;
    // HTTPS seulement, vers un hôte de la liste, dès l'adresse de départ ; en clair, seulement vers cette machine (les
    // tests).
    let adresse = lire_permise(adresse).ok_or(Panne::Autre)?;
    let entetes: Vec<(String, String)> = entetes.into_iter().map(|(n, v)| (n.to_string(), v)).collect();
    a_part(async move {
        // Un en-tête peut porter un secret (une clé d'API), que reqwest garderait sur un autre hôte ; « Accept » n'en
        // porte jamais, et rdap.org doit pouvoir renvoyer au registre une demande qui le porte.
        let secret = entetes.iter().any(|(n, _)| !n.eq_ignore_ascii_case("accept"));
        let client = client_de_la_demande(&adresse, delai, meme_hote || secret)?;
        let mut requete = match corps {
            Some(corps) => client.post(adresse).body(corps),
            None => client.get(adresse),
        };
        for (nom, valeur) in &entetes {
            requete = requete.header(nom.as_str(), valeur.as_str());
        }
        // L'erreur de reqwest n'est lue que par son type (`panne_de`), jamais par son texte ni gardée : son texte
        // contient l'adresse, et avec elle la clé d'abuse.ch quand elle est dans le chemin.
        let mut reponse = requete.send().await.map_err(|e| panne_de(&e))?;
        let code = reponse.status().as_u16();
        if reponse.content_length().is_some_and(|t| t > taille_max) {
            return Err(Panne::TropGrosse);
        }
        // La place d'un coup quand la taille est annoncée (bornée), au lieu de doublements successifs.
        let annoncee = reponse.content_length().unwrap_or(0).min(taille_max);
        let mut recu = Vec::with_capacity(usize::try_from(annoncee).unwrap_or(0));
        // Après la poignée, une erreur (même une alerte TLS) ne dit rien d'une poignée refusée : sans cause.
        while let Some(morceau) = reponse.chunk().await.map_err(|_| Panne::Autre)? {
            recu.extend_from_slice(&morceau);
            if u64::try_from(recu.len()).unwrap_or(u64::MAX) > taille_max {
                return Err(Panne::TropGrosse);
            }
        }
        Ok(Reponse { code, corps: recu })
    })
    .unwrap_or(Err(Panne::Autre))
}

/// Un POST de JSON dont seul le code de réponse compte (les lots de l'amélioration, `envoi`) : le corps de la
/// réponse n'est jamais lu, la connexion tombe avec elle. Un relais piraté ne peut donc rien faire faire au
/// programme : ni texte à afficher, ni réponse sans fin qui le retiendrait (le délai court jusqu'aux en-têtes
/// seulement), ni redirection suivie (une redirection porterait le lot ailleurs que vers l'hôte de `HOTES`).
/// `None` : adresse hors de `HOTES`, pas de réponse dans les délais.
pub(crate) fn poster_sans_lire(adresse: &str, corps: Vec<u8>, connexion: Duration, delai: Duration) -> Option<u16> {
    let adresse = lire_permise(adresse)?;
    a_part(async move {
        let reponse = client_du_relais(connexion, delai)?
            .post(adresse)
            .header("content-type", "application/json")
            .body(corps)
            .send()
            .await
            .ok()?;
        Some(reponse.status().as_u16())
    })
    .flatten()
}

/// Le client de `poster_sans_lire`, vers le relais de Vanguard : TLS 1.3 seul, jamais d'exception, aucune redirection
/// suivie. Une fonction à part pour qu'un essai fasse partir ce client-là (`pq::tests`).
fn client_du_relais(connexion: Duration, delai: Duration) -> Option<reqwest::Client> {
    fournisseur();
    reqwest::Client::builder()
        .tls_backend_preconfigured(pq::config_client(false).ok()?)
        .user_agent(AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connexion.min(delai))
        .timeout(delai)
        .build()
        .ok()
}

/// GET dont seule une réponse 200 compte (comme « curl -f ») : son texte.
pub(crate) fn texte(adresse: &str, delai: Duration) -> Option<String> {
    envoyer(Demande::get(adresse, delai))
        .filter(|r| r.code == 200)
        .map(|r| r.texte())
}

/// Pourquoi un site n'a pas rendu son certificat.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refus {
    /// La connexion a été refusée à cause du certificat présenté (autorité inconnue du système, nom qui ne
    /// correspond pas, certificat expiré) : le texte de l'erreur, tel que le vérificateur l'a dit.
    Certificat(String),
    /// Pas de réponse : hors ligne, délai, adresse qui n'est pas en HTTPS ou hors de `HOTES`, ou réponse sans
    /// certificat.
    Reseau,
}

// Le texte du vérificateur (rustls), tel quel : il ne porte que le nom du site et la cause.
impl std::fmt::Display for Refus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refus::Certificat(raison) => write!(
                f,
                "{}{raison}",
                crate::tr!("certificat refusé : ", "certificate refused: ")
            ),
            Refus::Reseau => f.write_str(crate::tr!(
                "pas de réponse HTTPS avec un certificat",
                "no HTTPS answer with a certificate"
            )),
        }
    }
}

impl std::error::Error for Refus {}

/// Ce qu'un site HTTPS a présenté : le certificat de feuille (DER), tel que reçu, et le code de la réponse.
pub(crate) struct Presente {
    pub code: u16,
    pub certificat: Vec<u8>,
}

/// Le refus du certificat dans la chaîne des causes d'une erreur de reqwest, reconnu par son type (comme `panne_de`),
/// jamais par son texte : seul le texte de l'erreur de rustls est rendu, qui ne porte que la cause (celui de reqwest
/// porterait l'adresse).
fn cause_certificat(erreur: &(dyn std::error::Error + 'static)) -> Option<String> {
    erreur_rustls(erreur)
        .filter(|e| matches!(e, rustls::Error::InvalidCertificate(_)))
        .map(ToString::to_string)
}

/// Demande `adresse` (HTTPS seulement, sans suivre de redirection vers un autre hôte : le certificat jugé est celui
/// du site demandé) et rend le certificat que le serveur a présenté, accepté par le vérificateur du système, avec
/// le code de sa réponse ; le corps n'est pas lu. `Err(Refus::Certificat)` : le système l'a refusé.
pub(crate) fn certificat_presente(adresse: &str, delai: Duration) -> Result<Presente, Refus> {
    let Some(adresse) = lire_permise(adresse).filter(|a| a.scheme() == "https") else {
        return Err(Refus::Reseau);
    };
    a_part(async move {
        // TLS 1.2 permis en repli vers l'hôte de l'audit seulement : l'audit doit voir le certificat de ce qui
        // répond, même d'un logiciel qui intercepte le HTTPS sans parler TLS 1.3 (sinon l'interception passerait pour
        // « pas de réponse »). Rien de secret ne part : une demande sans en-tête ni corps, dont le corps de la réponse
        // n'est pas lu.
        let tls12 = tls12_pour_le_certificat(adresse.host_str());
        let client = client(delai, true, true, tls12).ok()?;
        let reponse = match client.get(adresse).send().await {
            Ok(r) => r,
            Err(e) => return Some(Err(cause_certificat(&e).map_or(Refus::Reseau, Refus::Certificat))),
        };
        let code = reponse.status().as_u16();
        let certificat = reponse
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|t| t.peer_certificate().map(<[u8]>::to_vec));
        let Some(certificat) = certificat else {
            return Some(Err(Refus::Reseau));
        };
        Some(Ok(Presente { code, certificat }))
    })
    .flatten()
    .unwrap_or(Err(Refus::Reseau))
}

/// Pour la mesure du débit : reçoit `adresse` en comptant les octets au fil de l'eau dans `octets`, jusqu'à la fin de
/// la réponse, `fin` ou `arret`. `false` : rien n'est arrivé.
pub(crate) fn recevoir_en_comptant(adresse: &str, fin: Instant, octets: &AtomicU64, arret: &AtomicBool) -> bool {
    let reste = fin.saturating_duration_since(Instant::now());
    let Some(adresse) = lire_permise(adresse) else {
        return false;
    };
    if reste.is_zero() {
        return false;
    }
    std::thread::scope(|s| {
        crate::socle::fil::dans(s, "debit", || {
            let moteur = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            let resultat = moteur.block_on(async {
                let mut reponse = client(reste, false, false, false)
                    .ok()?
                    .get(adresse.clone())
                    .send()
                    .await
                    .ok()?;
                let mut recus = 0u64;
                while Instant::now() < fin && !arret.load(Ordering::Relaxed) {
                    let Ok(Some(morceau)) = reponse.chunk().await else {
                        break;
                    };
                    let n = u64::try_from(morceau.len()).unwrap_or(u64::MAX);
                    recus = recus.saturating_add(n);
                    octets.fetch_add(n, Ordering::Relaxed);
                }
                Some(recus > 0)
            });
            moteur.shutdown_background();
            resultat
        })
        .ok()
        .and_then(|fil| fil.join().ok().flatten())
        .unwrap_or(false)
    })
}

mod pq;
pub(crate) use pq::{Offres, offre_de_vanguard};
// Les essais du bilan (machine::post_quantique) bâtissent des offres inventées.
#[cfg(test)]
pub(crate) use pq::Offre;

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod envois;

#[allow(
    clippy::arithmetic_side_effects,
    clippy::as_conversions,
    reason = "essais : y déborder fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// Un petit serveur HTTP local (sans Internet, comme le veut la vérification hors ligne) : il répond `reponse` à
    /// la première demande et rend ce qu'il a reçu.
    pub(super) fn serveur(reponse: &'static [u8]) -> (String, std::thread::JoinHandle<String>) {
        let ecoute = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let adresse = format!("http://{}/", ecoute.local_addr().unwrap());
        let fil = std::thread::Builder::new().spawn(move || {
            let (mut prise, _) = ecoute.accept().unwrap();
            prise.set_read_timeout(Some(crate::essais::LECTURE_SERVEUR)).unwrap();
            let mut recu = vec![0u8; 65_536];
            let n = prise.read(&mut recu).unwrap_or(0);
            let _ = prise.write_all(reponse);
            String::from_utf8_lossy(&recu[..n]).into_owned()
        });
        (adresse, fil.unwrap())
    }

    /// Une alerte TLS en réponse à la poignée est reconnue par son type (`Panne::Poignee`) et dite ; une connexion
    /// fermée sans rien, ou une autre erreur, reste `Autre`, sans cause inventée.
    #[test]
    fn panne_de_la_poignee_reconnue() {
        let panne_vers = |adresse: String| {
            let adresse = adresse.replacen("http://", "https://", 1);
            a_part(async move {
                let client = client(Duration::from_secs(5), false, false, false).ok()?;
                Some(client.get(adresse).send().await.map(|_| ()).map_err(|e| panne_de(&e)))
            })
            .flatten()
        };
        // Alerte fatale « protocol_version » (70) en TLS 1.2 : la réponse d'un intercepteur qui refuse TLS 1.3.
        let (adresse, fil) = serveur(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]);
        assert_eq!(panne_vers(adresse), Some(Err(Panne::Poignee)));
        let _ = fil.join();
        let (adresse, fil) = serveur(b"");
        assert_eq!(panne_vers(adresse), Some(Err(Panne::Autre)));
        let _ = fil.join();
        let porte = |e: rustls::Error| std::io::Error::new(std::io::ErrorKind::InvalidData, e);
        let certificat = porte(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ));
        assert_eq!(panne_de(&certificat), Panne::Certificat);
        let version = porte(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::SupportedVersionsExtensionRequired,
        ));
        assert_eq!(panne_de(&version), Panne::Poignee);
        assert_eq!(panne_de(&porte(rustls::Error::DecryptError)), Panne::Autre);
        // La lecture du certificat de l'audit : le refus du certificat par son type, avec le seul texte de rustls ;
        // une alerte dont le nom parle de certificat n'est pas un certificat refusé.
        assert_eq!(
            cause_certificat(&certificat).as_deref(),
            Some("invalid peer certificate: UnknownIssuer")
        );
        let alerte = porte(rustls::Error::AlertReceived(
            rustls::AlertDescription::CertificateRequired,
        ));
        assert_eq!(cause_certificat(&alerte), None);
        assert_eq!(panne_de(&alerte), Panne::Poignee);
        let delai = std::io::Error::new(std::io::ErrorKind::TimedOut, "délai inventé");
        assert_eq!(panne_de(&delai), Panne::Autre);
        assert!(Panne::Poignee.cause().is_some_and(|c| c.contains("TLS 1.2")));
        assert!(Panne::Certificat.cause().is_some_and(|c| c.contains("certificat")));
        assert!(
            Panne::Autorites
                .cause()
                .is_some_and(|c| c.contains("magasin du système"))
        );
        assert_eq!(Panne::Autre.cause(), None);
        // Une configuration TLS ratée (magasin sans autorité) : la panne le dit, pas « pas de réponse ».
        let ratee = Err(rustls::Error::General("aucune autorité".to_string()));
        assert_eq!(autorites(ratee).err(), Some(Panne::Autorites));
        assert!(autorites(pq::config_client(false)).is_ok());
    }

    #[test]
    fn reponse_entiere_avec_son_code() {
        let (adresse, fil) = serveur(b"HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\nConnection: close\r\n\r\nabsent");
        let mut demande = Demande::get(&adresse, Duration::from_secs(5));
        demande.entetes.push(("Auth-Key", "a1B2c3".into()));
        demande.corps = Some(b"{\"query\":\"x\"}".to_vec());
        let r = envoyer(demande).unwrap();
        assert_eq!((r.code, r.texte().as_str()), (404, "absen"));
        let recu = fil.join().unwrap();
        assert!(recu.starts_with("POST / HTTP/1.1"), "{recu}");
        assert!(recu.to_lowercase().contains("auth-key: a1b2c3"));
        assert!(recu.to_lowercase().contains("user-agent: vanguard"));
        // « curl -f » : seule une réponse 200 donne un texte.
        let (adresse, _) = serveur(b"HTTP/1.1 500 Erreur\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(texte(&adresse, Duration::from_secs(5)), None);
        let (adresse, _) = serveur(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        assert_eq!(texte(&adresse, Duration::from_secs(5)).as_deref(), Some("ok"));
    }

    #[test]
    fn trop_gros_ou_injoignable() {
        let (adresse, _) = serveur(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n0123456789");
        let mut demande = Demande::get(&adresse, Duration::from_secs(5));
        demande.taille_max = 4;
        assert!(envoyer(demande).is_none());
        // Personne n'écoute : pas de réponse, sans attendre le délai entier.
        let libre = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let debut = Instant::now();
        assert!(envoyer(Demande::get(&format!("http://{libre}/"), Duration::from_secs(20))).is_none());
        assert!(debut.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn reception_comptee() {
        let (adresse, _) = serveur(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nabcdef");
        let octets = AtomicU64::new(0);
        let fin = Instant::now() + Duration::from_secs(5);
        assert!(recevoir_en_comptant(&adresse, fin, &octets, &AtomicBool::new(false)));
        assert_eq!(octets.load(Ordering::Relaxed), 6);
    }

    /// Appelée depuis un moteur tokio déjà en marche (la surveillance) : pas de panique.
    #[test]
    fn depuis_un_code_asynchrone() {
        let (adresse, _) = serveur(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        let moteur = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let t = moteur.block_on(async move { texte(&adresse, Duration::from_secs(5)) });
        assert_eq!(t.as_deref(), Some("ok"));
    }
}
