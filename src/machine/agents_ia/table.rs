//! LA table des agents d'IA : leurs noms de programme, ce qui les reconnaît dans un chemin ou une ligne de commande,
//! leurs drapeaux « tout permettre » connus, les variables qui déplacent leur dossier ou leur adresse d'API (ou
//! choisissent leurs permissions), et les chemins de leurs réglages (sous Linux et sous Windows). Ce sont des DONNÉES, en un seul
//! endroit : aucune règle ne nomme un agent (l'essai `aucune_regle_ne_nomme_un_agent` le garde, sur src/machine et
//! src/protection ; sauf `agents_ia.rs`, la liste de COM-AGT-002, jusqu'au lot AG-2), et
//! `vanguard agents --tables` affiche tout pour que la personne relise ce que l'agent qui a écrit ces listes y a mis.
//!
//! La table sert à AJOUTER du regard (reconnaître un agent, lire ses drapeaux), jamais à en retirer : aucune entrée
//! n'exempte qui que ce soit. Elle vieillit vite (une version par semaine chez chaque éditeur) : ce qui n'a pas été
//! relu à la source le dit dans sa note.
//!
//! Sources (relues le 7 déc. 2026) : documentation de Claude Code (cli-reference, settings), dépôt de Gemini CLI
//! (docs/reference/configuration.md), documentation de Codex (cli/reference, config-reference), guide de Grok Build
//! (xai-org/grok-build, user-guide 05, 22, 26) ; cursor-agent et OpenCode : leur aide, lue dans le paquet installé.

/// Une forme de drapeau qui fait tout permettre à l'agent, sans plus rien demander.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Forme {
    /// Un interrupteur long : « --yolo », et « --yolo=true » (« =false », « =0 », « =no » le coupent).
    Long(&'static str),
    /// Un interrupteur court d'une lettre : « -y », seul ou groupé avec d'autres courts (« -dy ») si l'outil groupe ;
    /// avec une valeur (« -y=true », « -dy=1 ») : la dernière lettre avant « = », que « =false » coupe.
    Court(char),
    /// Une option et la valeur qui fait tout permettre : « --opt valeur » ou « --opt=valeur » (valeur sans égard à
    /// la casse) ; pour une option courte (« -s »), aussi « -svaleur » et « -s=valeur ».
    Valeur(&'static str, &'static str),
    /// Un réglage passé en ligne (« -c clé=valeur », « --config clé=valeur ») : la clé et la valeur, guillemets et
    /// espaces autour ôtés.
    Reglage(&'static str, &'static str, &'static str),
}

impl Forme {
    /// La forme telle qu'on l'écrit, pour l'afficher (données de la table, jamais le texte de la ligne de commande).
    pub(crate) fn texte(self) -> String {
        match self {
            Forme::Long(d) => d.to_string(),
            Forme::Court(c) => format!("-{c}"),
            Forme::Valeur(o, v) => format!("{o} {v}"),
            Forme::Reglage(o, c, v) => format!("{o} {c}={v}"),
        }
    }
}

/// Un agent d'IA connu.
#[derive(Debug)]
pub(crate) struct Agent {
    /// Son nom, tel que montré.
    pub nom: &'static str,
    pub editeur: &'static str,
    /// Les noms de son programme, sans dossier ni extension, en minuscules.
    pub programmes: &'static [&'static str],
    /// Des morceaux de chemin qui le désignent (son programme, ou le script qu'un interpréteur lance) : ils commencent
    /// et finissent par « / » pour ne prendre qu'un dossier entier.
    pub chemins: &'static [&'static str],
    /// Ses drapeaux « tout permettre ».
    pub drapeaux: &'static [Forme],
    /// Les variables qui déplacent son dossier, son fichier de réglages ou son adresse d'API, ou choisissent ses
    /// permissions : une liste FERMÉE de noms (jamais leur valeur).
    pub variables: &'static [&'static str],
    /// Ses fichiers de réglages sous Linux (« ~ » : le dossier personnel), puis ceux du système (root).
    pub reglages_linux: &'static [&'static str],
    pub reglages_windows: &'static [&'static str],
    /// Ce qui reste à vérifier, ou d'où vient l'entrée : (français, anglais).
    pub note: (&'static str, &'static str),
}

/// Les agents reconnus. L'ordre est celui de l'affichage.
pub(crate) const AGENTS: &[Agent] = &[
    Agent {
        nom: "Claude Code",
        editeur: "Anthropic",
        programmes: &["claude"],
        chemins: &["/@anthropic-ai/claude-code/", "/claude-code/", "/claude/versions/"],
        drapeaux: &[
            Forme::Long("--dangerously-skip-permissions"),
            Forme::Valeur("--permission-mode", "bypassPermissions"),
        ],
        variables: &[
            "CLAUDE_CONFIG_DIR",
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_BEDROCK_BASE_URL",
            "ANTHROPIC_VERTEX_BASE_URL",
        ],
        reglages_linux: &[
            "~/.claude/settings.json",
            "~/.claude/settings.local.json",
            "~/.claude.json",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".mcp.json",
            "/etc/claude-code/managed-settings.json",
            "/etc/claude-code/managed-settings.d/*.json",
            "/etc/claude-code/managed-mcp.json",
        ],
        reglages_windows: &[
            "%USERPROFILE%\\.claude\\settings.json",
            "%USERPROFILE%\\.claude.json",
            "C:\\Program Files\\ClaudeCode\\managed-settings.json",
            "HKLM\\SOFTWARE\\Policies\\ClaudeCode",
            "HKCU\\SOFTWARE\\Policies\\ClaudeCode",
        ],
        note: (
            "drapeaux : code.claude.com/docs/en/cli-reference (sans forme courte) ; non lu par COM-AGT-007 : --settings (un réglage defaultMode passé en ligne)",
            "flags: code.claude.com/docs/en/cli-reference (no short form); not read by COM-AGT-007: --settings (a defaultMode setting passed on the command line)",
        ),
    },
    Agent {
        nom: "Gemini CLI",
        editeur: "Google",
        programmes: &["gemini"],
        chemins: &["/@google/gemini-cli/", "/gemini-cli/"],
        drapeaux: &[
            Forme::Long("--yolo"),
            Forme::Court('y'),
            // L'alias court écrit avec deux tirets : yargs pose la clé quelle que soit sa longueur, et l'alias vaut
            // dans les deux sens. raccourci : alias yargs, non vérifié en vrai (le yargs-parser fondu dans le paquet
            // de Gemini n'a pas été lancé) ; gardé dans le sens sûr, une information de trop au pire.
            Forme::Long("--y"),
            Forme::Valeur("--approval-mode", "yolo"),
            // yargs accepte aussi la forme en camelCase de chaque option.
            Forme::Valeur("--approvalMode", "yolo"),
        ],
        variables: &[
            "GEMINI_CLI_HOME",
            "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
            "GEMINI_CLI_SYSTEM_DEFAULTS_PATH",
            "GEMINI_CLI_TRUSTED_FOLDERS_PATH",
            "GEMINI_CLI_TRUST_WORKSPACE",
            "GOOGLE_GEMINI_BASE_URL",
            "GOOGLE_VERTEX_BASE_URL",
            "CODE_ASSIST_ENDPOINT",
        ],
        reglages_linux: &[
            "~/.gemini/settings.json",
            "~/.gemini/policies/*.toml",
            "~/.gemini/extensions/",
            "~/.gemini/trustedFolders.json",
            "~/.gemini/.env",
            ".gemini/settings.json",
            ".gemini/policies/*.toml",
            ".gemini/.env",
            "/etc/gemini-cli/settings.json",
            "/etc/gemini-cli/system-defaults.json",
            "/etc/gemini-cli/policies",
        ],
        reglages_windows: &[
            "%USERPROFILE%\\.gemini\\settings.json",
            "C:\\ProgramData\\gemini-cli\\settings.json",
            "C:\\ProgramData\\gemini-cli\\system-defaults.json",
            "C:\\ProgramData\\gemini-cli\\policies",
        ],
        note: (
            "« tout permettre » ne se règle qu'en ligne de commande ; « --y » : alias yargs, non vérifié en vrai ; GEMINI_CLI_SYSTEM_SETTINGS_PATH déplace même le fichier du système",
            "“allow everything” is only set on the command line; “--y”: yargs alias, not checked for real; GEMINI_CLI_SYSTEM_SETTINGS_PATH even moves the system file",
        ),
    },
    Agent {
        nom: "Codex CLI",
        editeur: "OpenAI",
        programmes: &["codex"],
        chemins: &["/@openai/codex/", "/openai-codex/"],
        drapeaux: &[
            Forme::Long("--dangerously-bypass-approvals-and-sandbox"),
            Forme::Long("--yolo"),
            Forme::Valeur("--sandbox", "danger-full-access"),
            Forme::Valeur("-s", "danger-full-access"),
            Forme::Valeur("--ask-for-approval", "never"),
            Forme::Valeur("-a", "never"),
            Forme::Reglage("-c", "approval_policy", "never"),
            Forme::Reglage("--config", "approval_policy", "never"),
            Forme::Reglage("-c", "sandbox_mode", "danger-full-access"),
            Forme::Reglage("--config", "sandbox_mode", "danger-full-access"),
        ],
        variables: &["CODEX_HOME"],
        reglages_linux: &[
            "~/.codex/config.toml",
            "~/.codex/*.config.toml",
            "~/.codex/hooks.json",
            "~/.codex/rules/",
            ".codex/config.toml",
            ".codex/hooks.json",
            "/etc/codex/requirements.toml",
            "/etc/codex/hooks.json",
            "/etc/codex/managed_config.toml",
        ],
        reglages_windows: &[
            "%USERPROFILE%\\.codex\\config.toml",
            "%ProgramData%\\OpenAI\\Codex\\requirements.toml",
            "%ProgramData%\\OpenAI\\Codex\\hooks.json",
        ],
        note: (
            "drapeaux : developers.openai.com/codex/cli/reference ; « -c » : un réglage de config.toml passé en ligne ; non lus par COM-AGT-007 : --profile, le profil de permissions :danger-full-access, --dangerously-bypass-hook-trust",
            "flags: developers.openai.com/codex/cli/reference; “-c”: a config.toml setting passed on the command line; not read by COM-AGT-007: --profile, the :danger-full-access permission profile, --dangerously-bypass-hook-trust",
        ),
    },
    Agent {
        nom: "Grok Build",
        editeur: "xAI",
        programmes: &["grok"],
        chemins: &["/grok-build/", "/grok-cli/"],
        drapeaux: &[
            Forme::Long("--always-approve"),
            Forme::Long("--yolo"),
            Forme::Valeur("--permission-mode", "bypassPermissions"),
            Forme::Valeur("--permission-mode", "always-approve"),
        ],
        variables: &[
            "GROK_HOME",
            "GROK_CONFIG",
            "GROK_CONFIG_PATH",
            "GROK_DEFAULT_SELECTED_PERMISSION",
            "GROK_MODELS_BASE_URL",
            "GROK_MODELS_LIST_URL",
            "GROK_CLI_CHAT_PROXY_BASE_URL",
        ],
        reglages_linux: &[
            "~/.grok/config.toml",
            "~/.grok/hooks/*.json",
            "~/.grok/sandbox.toml",
            "~/.grok/trusted_folders.toml",
            ".grok/config.toml",
            ".grok/hooks/*.json",
            "~/.grok/managed_config.toml",
            "~/.grok/requirements.toml",
            "/etc/grok/managed_config.toml",
            "/etc/grok/requirements.toml",
        ],
        reglages_windows: &["%USERPROFILE%\\.grok\\config.toml"],
        note: (
            "drapeaux tirés de l'étude du guide, paquet installé non lu ; lit aussi les hooks et le defaultMode de .claude/settings.json et ~/.cursor/hooks.json ; GROK_DEFAULT_SELECTED_PERMISSION (choisit la permission par défaut) non lue par COM-AGT-007 ; emplacement du système sous Windows : à vérifier",
            "flags taken from the study of the guide, installed package not read; also reads the hooks and defaultMode of .claude/settings.json and ~/.cursor/hooks.json; GROK_DEFAULT_SELECTED_PERMISSION (picks the default permission) not read by COM-AGT-007; system location on Windows: to be checked",
        ),
    },
    Agent {
        nom: "cursor-agent",
        editeur: "Anysphere (Cursor)",
        programmes: &["cursor-agent"],
        chemins: &["/cursor-agent/"],
        drapeaux: &[Forme::Long("--force"), Forme::Court('f'), Forme::Long("--yolo")],
        variables: &["GROK_HOME"],
        reglages_linux: &[
            "~/.cursor/cli-config.json",
            "~/.cursor/mcp.json",
            "~/.cursor/hooks.json",
            ".cursor/",
        ],
        reglages_windows: &[
            "%USERPROFILE%\\.cursor\\cli-config.json",
            "%USERPROFILE%\\.cursor\\mcp.json",
        ],
        note: (
            "drapeaux : son aide (« -f, --force », « --yolo », alias) ; il lit aussi GROK_HOME et ~/.grok ; réglages : à vérifier, non lus par COM-AGT-007",
            "flags: its help (“-f, --force”, “--yolo”, alias); it also reads GROK_HOME and ~/.grok; settings: to be checked, not read by COM-AGT-007",
        ),
    },
    Agent {
        nom: "OpenCode",
        editeur: "OpenCode",
        programmes: &["opencode"],
        chemins: &["/opencode-ai/", "/opencode/"],
        drapeaux: &[
            Forme::Long("--auto"),
            Forme::Long("--yolo"),
            Forme::Long("--dangerously-skip-permissions"),
        ],
        variables: &[],
        reglages_linux: &["~/.config/opencode/opencode.json", "opencode.json"],
        reglages_windows: &["%USERPROFILE%\\.config\\opencode\\opencode.json"],
        note: (
            "drapeaux : son aide (« --auto » permet ce qui n'est pas refusé) ; « --yolo » et « --dangerously-skip-permissions », ses alias, lus dans le programme installé ; variables : non étudiées",
            "flags: its help (“--auto” allows whatever is not denied); “--yolo” and “--dangerously-skip-permissions”, its aliases, read in the installed program; variables: not studied",
        ),
    },
];

/// Les installeurs et gestionnaires de paquets (et ce qui lance leurs scripts) : l'un d'eux plus haut dans la lignée
/// d'un agent lancé sans garde-fou est la signature de s1ngularity (un script d'installation qui pilote l'agent pour
/// fouiller l'ordinateur). Noms de programme, ou de script lancé par un interpréteur (« node …/npm-cli.js »).
pub(crate) const INSTALLEURS: &[&str] = &[
    "npm", "npm-cli", "npx", "npx-cli", "pnpm", "pnpx", "yarn", "yarnpkg", "corepack", "bun", "bunx", "pip", "pip3",
    "pipx", "uv", "uvx", "poetry", "pdm", "hatch", "conda", "mamba", "cargo", "mise", "asdf", "gem", "bundle",
    "bundler", "composer", "makepkg", "yay", "paru",
];

/// Les interpréteurs et lanceurs dont le programme est l'argument suivant (« node …/gemini.js », « bash …/bin/claude »,
/// « env node … ») : c'est cet argument qui dit ce qui tourne.
pub(crate) const INTERPRETEURS: &[&str] = &[
    "node", "nodejs", "bun", "deno", "bash", "sh", "dash", "zsh", "ksh", "fish", "env", "python", "python3",
];

/// Les shells, parmi les interpréteurs : le texte qui suit leur « -c » est une commande, pas le chemin d'un programme.
pub(crate) const COQUILLES: &[&str] = &["bash", "sh", "dash", "zsh", "ksh", "fish"];

/// Les relais dont le premier argument est le nom de l'agent à lancer (« omarchy-agent-account-exec claude … » :
/// le relais des comptes d'agents d'Omarchy, `~/.local/state/omarchy/agent-accounts/bin/<agent>`).
pub(crate) const RELAIS: &[&str] = &["omarchy-agent-account-exec"];

/// L'agent d'un nom de programme (déjà ramené par `nom_normalise`).
pub(crate) fn agent_du_nom(nom: &str) -> Option<&'static Agent> {
    AGENTS.iter().find(|a| a.programmes.contains(&nom))
}

/// L'agent qu'un chemin désigne par un de ses dossiers (« …/@google/gemini-cli/bundle/gemini.js »). Séparateurs de
/// Windows ramenés à « / », casse ignorée.
pub(crate) fn agent_du_chemin(chemin: &str) -> Option<&'static Agent> {
    let chemin = chemin.replace('\\', "/").to_lowercase();
    let chemin = chemin.as_str();
    // Le dossier trouvé le plus loin dans le chemin gagne, pas le premier agent de la table : le paquet le plus
    // profond est celui qui tourne (« …/claude-code/node_modules/@google/gemini-cli/dist/index.js » est Gemini, lancé
    // depuis un dépôt nommé claude-code). À égalité de fin, le dossier le plus long.
    AGENTS
        .iter()
        .flat_map(|a| {
            a.chemins
                .iter()
                .filter_map(move |c| chemin.rfind(c).map(|i| (i.saturating_add(c.len()), c.len(), a)))
        })
        .max_by_key(|(fin, long, _)| (*fin, *long))
        .map(|(_, _, a)| a)
}

/// Un nom de programme ramené à sa forme de la table : sans dossier (« / » ou « \ »), en minuscules, sans extension
/// de Windows ni de script (« GEMINI.CMD », « gemini.js », « npm-cli.js » → « gemini », « npm-cli »), et « pip3.12 »,
/// « python3.12 » ramenés à « pip3 », « python3 ».
pub(crate) fn nom_normalise(chemin: &str) -> String {
    let nom = chemin.rsplit(['/', '\\']).next().unwrap_or(chemin).to_lowercase();
    let nom = [".exe", ".cmd", ".bat", ".ps1", ".js", ".cjs", ".mjs", ".sh"]
        .iter()
        .find_map(|ext| nom.strip_suffix(ext))
        .map_or_else(|| nom.clone(), str::to_string);
    // « pip3.12 », « python3.12 » : la version mineure après un point ne change pas le programme.
    for base in ["pip3", "python3"] {
        if let Some(reste) = nom.strip_prefix(base)
            && reste.starts_with('.')
            && reste.len() > 1
            && reste[1..].bytes().all(|b| b.is_ascii_digit())
        {
            return base.to_string();
        }
    }
    nom
}

/// La table, telle que `vanguard agents --tables` la montre : rien d'autre n'est lu.
pub(crate) fn afficher() {
    use crate::ui::{GRIS, RESET, TOUCHE, afficher_aligne, titre};
    titre(crate::tr!(
        "Agents d'IA reconnus par Vanguard (table de données)",
        "AI agents Vanguard recognizes (data table)"
    ));
    crate::trp!(
        "{GRIS}COM-AGT-007 (bilan et veilleur) lit cette table, la même pour tous. Aucune règle ne nomme un agent, sauf la liste de réglages de COM-AGT-002, qui la rejoindra plus tard. Elle ne sert qu'à reconnaître, jamais à exempter. Relisez-la : un agent l'a écrite.{RESET}",
        "{GRIS}COM-AGT-007 (check and watcher) reads this table, the same for all. No rule names an agent, except the COM-AGT-002 settings list, which will join it later. It only serves to recognize, never to exempt. Read it over: an agent wrote it.{RESET}"
    );
    let rangee = |etiquette: &str, valeurs: &[&str]| {
        if !valeurs.is_empty() {
            println!("    {GRIS}{etiquette}{RESET}");
            for l in en_lignes(valeurs, crate::ui::LARGEUR - 6) {
                println!("      {l}");
            }
        }
    };
    let note = |a: &Agent| {
        let n = if crate::langue::anglais() { a.note.1 } else { a.note.0 };
        afficher_aligne(
            &format!("    {GRIS}{}{RESET} ", crate::tr!("note :", "note:")),
            n,
            6,
            "",
        );
    };
    for a in AGENTS {
        println!();
        println!("  {TOUCHE}{}{RESET} {GRIS}({}){RESET}", a.nom, a.editeur);
        rangee(crate::tr!("programmes :", "programs:"), a.programmes);
        rangee(crate::tr!("dossiers :", "folders:"), a.chemins);
        let drapeaux: Vec<String> = a.drapeaux.iter().map(|d| d.texte()).collect();
        let drapeaux: Vec<&str> = drapeaux.iter().map(String::as_str).collect();
        rangee(crate::tr!("tout permettre :", "allow everything:"), &drapeaux);
        rangee(crate::tr!("variables :", "variables:"), a.variables);
        rangee(crate::tr!("réglages Linux :", "Linux settings:"), a.reglages_linux);
        rangee(
            crate::tr!("réglages Windows :", "Windows settings:"),
            a.reglages_windows,
        );
        note(a);
    }
    println!();
    titre(crate::tr!("Lignée d'un agent", "An agent's lineage"));
    rangee(
        crate::tr!(
            "installeurs (alerte s'ils sont plus haut) :",
            "installers (alert when higher up):"
        ),
        INSTALLEURS,
    );
    rangee(
        crate::tr!(
            "interpréteurs (le dossier de leur script compte, rien après -c) :",
            "interpreters (their script's folder counts, nothing after -c):"
        ),
        INTERPRETEURS,
    );
    rangee(
        crate::tr!(
            "relais (l'argument suivant compte) :",
            "relays (the next argument counts):"
        ),
        RELAIS,
    );
    println!();
    crate::trp!(
        "{GRIS}Variables et réglages : des données seulement pour l'instant ; COM-AGT-007 ne les lit pas encore (COM-AGT-002 lit en partie les réglages, par sa propre liste). Un agent copié ou lié sous un autre nom, hors de ses dossiers connus, n'est pas reconnu. La table s'affiche telle quelle : rien de l'ordinateur n'y est montré, rien n'est changé.{RESET}",
        "{GRIS}Variables and settings: data only for now; COM-AGT-007 does not read them yet (COM-AGT-002 partly reads the settings, from its own list). An agent copied or linked under another name, outside its known folders, is not recognized. The table is shown as is: nothing from the computer is shown in it, nothing is changed.{RESET}"
    );
}

/// Des valeurs jointes par « , » en lignes de `largeur` colonnes au plus, coupées entre deux valeurs, jamais dans
/// une (un chemin coupé à son espace se lirait comme deux) ; une valeur plus longue que la ligne reste entière.
fn en_lignes(valeurs: &[&str], largeur: usize) -> Vec<String> {
    use crate::ui::largeur_affichee;
    let mut lignes: Vec<String> = Vec::new();
    let mut courante = String::new();
    for (i, v) in valeurs.iter().enumerate() {
        let morceau = if i.saturating_add(1) < valeurs.len() {
            format!("{v},")
        } else {
            (*v).to_string()
        };
        let avec = largeur_affichee(&courante)
            .saturating_add(1)
            .saturating_add(largeur_affichee(&morceau));
        if !courante.is_empty() && avec > largeur {
            lignes.push(std::mem::take(&mut courante));
        }
        if !courante.is_empty() {
            courante.push(' ');
        }
        courante.push_str(&morceau);
    }
    if !courante.is_empty() {
        lignes.push(courante);
    }
    lignes
}

#[allow(
    clippy::arithmetic_side_effects,
    reason = "essais : un débordement y fait échouer l'essai"
)]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valeurs_jamais_coupees() {
        assert_eq!(en_lignes(&["a", "bb", "cc"], 6), vec!["a, bb,", "cc"]);
        assert_eq!(
            en_lignes(&["une-valeur-trop-longue", "b"], 5),
            vec!["une-valeur-trop-longue,", "b"]
        );
        assert_eq!(en_lignes(&[], 10), Vec::<String>::new());
        // Chaque ligne de la vraie table tient dans 76 colonnes, retrait compris.
        for a in AGENTS {
            for l in en_lignes(a.reglages_windows, crate::ui::LARGEUR - 6) {
                assert!(crate::ui::largeur_affichee(&l) <= crate::ui::LARGEUR - 6, "{l}");
            }
        }
    }

    #[test]
    fn noms_normalises() {
        for (brut, voulu) in [
            ("/usr/bin/claude", "claude"),
            ("C:\\Users\\alice\\AppData\\Roaming\\npm\\GEMINI.CMD", "gemini"),
            ("/x/@google/gemini-cli/bundle/gemini.js", "gemini"),
            ("/usr/lib/node_modules/npm/bin/npm-cli.js", "npm-cli"),
            ("pip3.12", "pip3"),
            ("python3.13", "python3"),
            ("pip3.", "pip3."),
            ("codex.exe", "codex"),
            ("", ""),
        ] {
            assert_eq!(nom_normalise(brut), voulu, "{brut}");
        }
    }

    /// La table elle-même : chaque agent a un programme, un drapeau, et ses noms sont déjà normalisés (sinon
    /// `agent_du_nom` ne les trouverait jamais) ; les dossiers sont entiers (« /…/ »).
    #[test]
    fn table_bien_formee() {
        assert_eq!(AGENTS.len(), 6);
        for a in AGENTS {
            assert!(!a.programmes.is_empty() && !a.drapeaux.is_empty(), "{}", a.nom);
            for p in a.programmes {
                assert_eq!(nom_normalise(p), *p, "{}", a.nom);
            }
            for c in a.chemins {
                assert!(c.starts_with('/') && c.ends_with('/') && *c == c.to_lowercase(), "{c}");
            }
            for v in a.variables {
                assert!(v.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'), "{v}");
            }
            assert!(
                !a.reglages_linux.is_empty() && !a.reglages_windows.is_empty(),
                "{}",
                a.nom
            );
        }
        for n in INSTALLEURS.iter().chain(INTERPRETEURS).chain(RELAIS) {
            assert_eq!(nom_normalise(n), *n);
        }
        for c in COQUILLES {
            assert!(INTERPRETEURS.contains(c), "{c}");
        }
        // Un agent n'est jamais un installeur : sinon il se mettrait lui-même en alerte, ou la lignée le prendrait
        // pour ce qu'il n'est pas.
        for a in AGENTS {
            for p in a.programmes {
                assert!(!INSTALLEURS.contains(p) && !INTERPRETEURS.contains(p), "{p}");
            }
        }
    }

    /// Le code `code` sans ses modules d'essais (`#[cfg(test)] mod x { … }`), qui ont le droit de fabriquer des
    /// lignées d'agents ; le reste du fichier, après eux compris, est gardé. `structure` : le même texte sans
    /// commentaires ni chaînes (même longueur), où les accolades se comptent sans se tromper.
    fn sans_modules_d_essais(code: &str, structure: &str) -> String {
        let mut garde = code.as_bytes().to_vec();
        let s = structure.as_bytes();
        let mut depuis = 0;
        while let Some(i) = structure.get(depuis..).and_then(|r| r.find("#[cfg(test)]")) {
            let i = depuis + i;
            let Some(fin) = structure[i..].find(['{', ';']).map(|k| i + k) else {
                break;
            };
            depuis = fin + 1;
            if s[fin] == b';' || !structure[i..fin].split_whitespace().any(|m| m == "mod") {
                continue;
            }
            let mut profondeur = 0usize;
            let mut k = fin;
            while k < s.len() {
                match s[k] {
                    b'{' => profondeur += 1,
                    b'}' => {
                        profondeur -= 1;
                        if profondeur == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            assert!(profondeur == 0, "module d'essais sans fin");
            for b in &mut garde[i..=k] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
            depuis = k + 1;
        }
        String::from_utf8_lossy(&garde).into_owned()
    }

    /// Le code des règles (src/machine et src/protection), commentaires et modules d'essais ôtés, ne contient aucun
    /// nom d'agent de la table (en mot entier), ni son éditeur, ni un morceau de ses dossiers (« @anthropic-ai »,
    /// « gemini-cli ») : une règle qui dirait « si c'est tel agent » pourrait l'exempter, et c'est un agent qui écrit
    /// ce code. Hors de cette table, seul `agents_ia.rs` en garde encore : raccourci : sa liste de fichiers de
    /// réglages (COM-AGT-002) y reste jusqu'au lot qui la lira depuis cette table (AG-2) ; la retirer de l'exception à
    /// ce moment-là. Les autres exceptions sont nommées une à une, fichier et mot, avec leur raison. « google » en mot
    /// seul n'est pas cherché (DNS, navigateurs, adresses : partout ailleurs) ; « @google » l'est. Une chaîne
    /// construite morceau par morceau (« cl » + « aude ») échappe à cet essai : la relecture la voit.
    #[test]
    fn aucune_regle_ne_nomme_un_agent() {
        fn fichiers(dossier: &std::path::Path, tous: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dossier).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    fichiers(&p, tous);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    tous.push(p);
                }
            }
        }
        let racine = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut tous = Vec::new();
        fichiers(&racine.join("src/machine"), &mut tous);
        fichiers(&racine.join("src/protection"), &mut tous);
        let exceptions = ["agents_ia/table.rs", "machine/agents_ia.rs"];
        // (fichier, mot, raison) : ce qui nomme un agent sans être une règle qui le juge.
        let admis: &[(&str, &str, &str)] = &[
            (
                "protection/blocage/gestes.rs",
                "claude",
                "la copie d'un réglage de .claude corrigé par COM-AGT-002 : un refus de plus, pas une exemption",
            ),
            (
                "protection/manifeste.rs",
                "claude",
                "chemins des fichiers de l'agent posés sur la clé par le déploiement (outils/claude-cle.sh), écartés de la comparaison et reposés, comme les binaires de Vanguard",
            ),
            (
                "protection/manifeste.rs",
                "claude-code",
                "même chose : sa clé de signature",
            ),
            (
                "protection/manifeste.rs",
                "claude code",
                "même chose : son nom dans un message",
            ),
            (
                "protection/secrets_git.rs",
                "anthropic",
                "le préfixe d'une clé d'API, cherchée comme secret",
            ),
            (
                "protection/secrets_git.rs",
                "openai",
                "le préfixe d'une clé d'API, cherchée comme secret",
            ),
        ];
        let mut noms: Vec<String> = Vec::new();
        for a in AGENTS {
            noms.extend(a.programmes.iter().map(|p| (*p).to_string()));
            noms.push(a.nom.to_lowercase());
            noms.extend(
                a.editeur
                    .split_whitespace()
                    .next()
                    .map(str::to_lowercase)
                    .filter(|e| e != "google"),
            );
            for c in a.chemins {
                noms.push(c.trim_matches('/').to_string());
                noms.extend(c.split('/').filter(|m| m.starts_with('@')).map(str::to_string));
            }
        }
        noms.sort();
        noms.dedup();
        let mut fautes = Vec::new();
        let mut lus = 0;
        for f in &tous {
            let chemin = f.to_string_lossy().replace('\\', "/");
            if exceptions.iter().any(|x| chemin.ends_with(x))
                || f.file_name().is_some_and(|n| n == "tests.rs")
                || chemin.contains("/tests/")
            {
                continue;
            }
            let texte = std::fs::read_to_string(f).unwrap();
            // Le code seul : sans commentaires (les chaînes restent : c'est là qu'un nom se cacherait), et sans les
            // modules d'essais.
            let code = sans_modules_d_essais(
                &crate::menu::tests::blanchi(&texte, false),
                &crate::menu::tests::blanchi(&texte, true),
            )
            .to_lowercase();
            lus += 1;
            for n in &noms {
                if contient_mot(&code, n) && !admis.iter().any(|(f, m, _)| chemin.ends_with(f) && m == n) {
                    fautes.push(format!("{chemin} : « {n} »"));
                }
            }
        }
        assert!(lus > 200, "{lus} fichiers lus seulement");
        assert!(fautes.is_empty(), "nom d'agent hors de la table : {fautes:?}");
    }

    /// `mot` dans `texte`, entier : ni lettre, ni chiffre, ni « _ » collé devant ou derrière (« ngrok » n'est pas
    /// « grok », « .claude » est « claude »).
    fn contient_mot(texte: &str, mot: &str) -> bool {
        let de_mot = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        texte
            .match_indices(mot)
            .any(|(i, _)| !de_mot(texte[..i].chars().next_back()) && !de_mot(texte[i + mot.len()..].chars().next()))
    }

    /// Seuls les modules d'essais sont ôtés : le code qui les suit reste lu.
    #[test]
    fn modules_d_essais_seuls_otes() {
        let texte = "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() { let x = \"}\"; }\n}\nfn apres() { \"claude\" }\n#[cfg(test)]\nuse x;\n";
        let code = sans_modules_d_essais(
            &crate::menu::tests::blanchi(texte, false),
            &crate::menu::tests::blanchi(texte, true),
        );
        assert!(
            code.contains("fn a()") && code.contains("\"claude\"") && code.contains("use x;"),
            "{code}"
        );
        assert!(!code.contains("fn b()"), "{code}");
        assert!(contient_mot("x(\".claude\")", "claude") && !contient_mot("ngrok.io", "grok"));
        assert!(!contient_mot("dans_claude", "claude") && contient_mot("claude", "claude"));
    }

    #[test]
    fn reconnu_par_le_chemin() {
        assert_eq!(
            agent_du_chemin("/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js").map(|a| a.nom),
            Some("Claude Code")
        );
        assert_eq!(
            agent_du_chemin("C:\\Users\\alice\\AppData\\Roaming\\npm\\node_modules\\@openai\\codex\\bin\\codex.js")
                .map(|a| a.nom),
            Some("Codex CLI")
        );
        assert!(agent_du_chemin("/home/alice/projets/claude-code-notes.txt").is_none());
    }
}
