#!/usr/bin/env python3
"""Avis de licence des bibliothèques compilées dans Vanguard et dans sa fenêtre (vanguard-fenetre), Linux et Windows.

Les licences MIT, Apache-2.0, BSD et ISC des dépendances demandent de joindre leur texte à l'exécutable distribué :
ce script rassemble ces textes dans LICENCES-TIERCES.txt, copié sur la clé par deployer.sh.

Ne garde que ce qui finit dans le binaire : les dépendances normales (pas celles des tests ni des scripts de
compilation, comme winresource). Lancer depuis la racine du dépôt :
    python3 -I outils/licences-tierces.py
    python3 -I outils/licences-tierces.py --verifier  # échoue si le fichier committé n'est plus à jour (verifier.sh)
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

# Chaque programme livré, avec ses cibles : Vanguard (Cargo.toml de la racine) et la fenêtre, crate à part.
PROGRAMMES = [
    (Path("Cargo.toml"), ["x86_64-unknown-linux-musl", "x86_64-pc-windows-gnu"]),
    (Path("fenetre/Cargo.toml"), ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-gnu"]),
]
SORTIE = Path("LICENCES-TIERCES.txt")
FICHIERS_LICENCE = re.compile(r"^(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)", re.IGNORECASE)
# Textes types : ceux du dépôt seulement. Ceux du système (/usr/share/licenses/spdx d'Arch) manquaient à la CI
# (Ubuntu), qui écrivait un autre fichier que l'ordinateur de l'auteur : --verifier y échouait (7 déc.). Une licence
# sans texte ici est dite (« Sans texte de licence trouvé ») : copier son texte SPDX dans outils/licences-types/.
TYPES = [Path("outils/licences-types")]
# Données intégrées au programme qui ne sont pas des bibliothèques Rust : (nom, licence, source, texte de la licence).
DONNEES = [
    (
        "Règles YARA de ReversingLabs / ReversingLabs YARA rules (assets/yara/reversinglabs.yara)",
        "MIT",
        "https://github.com/reversinglabs/reversinglabs-yara-rules",
        Path("assets/yara/LICENSE-reversinglabs.txt"),
    ),
    (
        "Police Inter / Inter typeface (fenetre/polices/, dans la fenêtre / in the window)",
        "OFL-1.1",
        "https://github.com/rsms/inter",
        Path("fenetre/polices/OFL-Inter.txt"),
    ),
    (
        "Police JetBrains Mono / JetBrains Mono typeface (fenetre/polices/, dans la fenêtre / in the window)",
        "OFL-1.1",
        "https://github.com/JetBrains/JetBrainsMono",
        Path("fenetre/polices/OFL-JetBrainsMono.txt"),
    ),
]

# Listes téléchargées par Vanguard au moment de s'en servir, jamais intégrées ni redistribuées : une ligne chacune,
# pour la mention de leur source, sans texte de licence (nom, licence, source).
LISTES_TELECHARGEES = [
    (
        "Indicateurs de logiciels espions d'Échap / Échap stalkerware indicators (ioc.yaml)",
        "CC-BY-4.0",
        "https://github.com/AssoEchap/stalkerware-indicators",
    ),
    (
        "Dernières versions de logiciels d'endoflife.date / endoflife.date software versions",
        "MIT",
        "https://github.com/endoflife-date/endoflife.date",
    ),
    (
        "Formules de Homebrew / Homebrew formulae (formula.json : versions de 7-Zip et PuTTY / 7-Zip and PuTTY "
        "versions)",
        "BSD-2-Clause",
        "https://github.com/Homebrew/homebrew-core",
    ),
    (
        "Avis de sécurité de Mozilla / Mozilla security advisories (lus, non redistribués / read, not redistributed)",
        "MPL-2.0",
        "https://github.com/mozilla/foundation-security-advisories",
    ),
    (
        "Catalogue des failles exploitées de la CISA / CISA Known Exploited Vulnerabilities",
        "CC0-1.0",
        "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    ),
    (
        "Probabilités d'exploitation EPSS de FIRST (données EPSS de FIRST) / FIRST's EPSS exploitation probabilities "
        "(EPSS data from FIRST)",
        "libre, attribution demandée / free to use, attribution requested",
        "https://www.first.org/epss",
    ),
    (
        "Liste des CNA du programme CVE (CNAsList.json : contacts de sécurité des éditeurs ; © The MITRE "
        "Corporation ; CVE® est une marque de MITRE) / CVE Program CNA list (CNAsList.json: vendors' security "
        "contacts; © The MITRE Corporation; CVE® is a trademark of MITRE)",
        "selon les conditions d'usage du programme CVE (voir l'adresse) / under the CVE Program terms of use (see "
        "the address)",
        "https://www.cve.org/Legal/TermsOfUse",
    ),
    (
        "Fiches RUSTSEC de la base RustSec, par les exports d'OSV / RustSec advisory database RUSTSEC records, through "
        "the OSV exports",
        "CC0-1.0",
        "https://github.com/rustsec/advisory-db",
    ),
    (
        "Fiches GHSA de la base des avis de GitHub, par les exports d'OSV / GitHub Advisory Database GHSA records, "
        "through the OSV exports",
        "CC-BY-4.0",
        "https://github.com/github/advisory-database",
    ),
    (
        "Fiches PYSEC de la base des avis de PyPI, par les exports d'OSV / PyPI advisory database PYSEC records, "
        "through the OSV exports",
        "CC-BY-4.0",
        "https://github.com/pypa/advisory-database",
    ),
    (
        "Fiches MAL- des paquets malveillants de l'OpenSSF, par les exports d'OSV / OpenSSF Malicious Packages MAL- "
        "records, through the OSV exports",
        "Apache-2.0",
        "https://github.com/ossf/malicious-packages",
    ),
    (
        "Versions publiées par les éditeurs (Mozilla, Google, Microsoft, Adobe, Brave, Slack), des faits / Versions "
        "published by the publishers, facts",
        "sans licence / no licence",
        "leurs sites / their sites",
    ),
]


def paquets_embarques(manifeste, cible):
    """Paquets atteignables depuis le programme par des dépendances normales, pour une cible donnée.

    `cargo tree` plutôt que le graphe de `cargo metadata` : seul le premier applique le vrai choix des fonctions
    (features) par cible ; le second compte des dépendances optionnelles jamais compilées (un presse-papiers retiré,
    par exemple)."""
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--locked", "--manifest-path", str(manifeste)]
        )
    )
    par_nom = {(p["name"], p["version"]): p for p in meta["packages"]}
    # Sans couleur : la CI met CARGO_TERM_COLOR=always, et cargo tree en glisse les codes dans ses lignes.
    arbre = subprocess.check_output(
        [
            "cargo",
            "tree",
            "--locked",
            "--manifest-path",
            str(manifeste),
            "--target",
            cible,
            "-e",
            "normal",
            "--prefix",
            "none",
            "--format",
            "{p}",
        ],
        text=True,
        env={**os.environ, "CARGO_TERM_COLOR": "never"},
    )
    # Les membres de l'espace de travail (vanguard, ses crates de base, base/, des lecteurs, lecteurs/, et des textes,
    # texte/) ne sont pas des tiers.
    maison = set(meta["workspace_members"])
    vus = {}
    for ligne in arbre.splitlines():
        champs = ligne.split()
        if len(champs) < 2 or not champs[1].startswith("v"):
            continue
        cle = (champs[0], champs[1][1:])
        paquet = par_nom.get(cle)
        if paquet is None:
            raise SystemExit(f"cargo tree nomme un paquet absent de cargo metadata : {ligne}")
        if paquet["id"] not in maison:
            vus[cle] = paquet
    return list(vus.values())


def textes_licence(paquet):
    dossier = Path(paquet["manifest_path"]).parent
    fichiers = sorted(f for f in dossier.iterdir() if f.is_file() and FICHIERS_LICENCE.match(f.name))
    if fichiers:
        return [(f.name, f.read_text(encoding="utf-8", errors="replace").strip()) for f in fichiers]
    # Paquet publié sans fichier de licence : texte type de chaque licence nommée dans son Cargo.toml.
    ids = re.findall(r"[A-Za-z0-9.\-]+", paquet.get("license") or "")
    textes = []
    for i in dict.fromkeys(ids):
        f = next((d / f"{i}.txt" for d in TYPES if (d / f"{i}.txt").is_file()), None)
        if f:
            textes.append((f"{i} (texte type)", f.read_text(encoding="utf-8").strip()))
    return textes


def main():
    embarques = {}
    for manifeste, cibles in PROGRAMMES:
        for cible in cibles:
            for p in paquets_embarques(manifeste, cible):
                embarques[(p["name"], p["version"])] = p

    blocs = [
        "Vanguard et sa fenêtre incluent les bibliothèques libres suivantes. Voici leurs avis de droit d'auteur et de "
        "licence.\n"
        "Vanguard and its window include the following open source libraries. Their copyright and license notices "
        "follow.\n"
        f"\n{len(embarques)} bibliothèques / libraries, et à la fin {len(DONNEES)} jeu(x) de données / then "
        f"{len(DONNEES)} data set(s)."
        "\n\nListes téléchargées à l'usage, non intégrées / Lists downloaded when used, not embedded :\n"
        + "\n".join(f"- {nom} — {licence} — {source}" for nom, licence, source in LISTES_TELECHARGEES)
    ]
    sans_texte = []
    for (nom, version), p in sorted(embarques.items()):
        textes = textes_licence(p)
        if not textes:
            sans_texte.append(f"{nom} {version}")
        entete = f"{nom} {version} — {p.get('license') or '?'}"
        if p.get("repository"):
            entete += f"\n{p['repository']}"
        corps = "\n\n".join(f"--- {fichier} ---\n\n{texte}" for fichier, texte in textes)
        blocs.append(f"{'=' * 80}\n{entete}\n{'=' * 80}\n\n{corps}")

    for nom, licence, source, fichier in DONNEES:
        texte = fichier.read_text(encoding="utf-8").strip()
        blocs.append(f"{'=' * 80}\n{nom} — {licence}\n{source}\n{'=' * 80}\n\n--- {fichier.name} ---\n\n{texte}")

    texte = "\n\n\n".join(blocs) + "\n"
    if "--verifier" in sys.argv[1:]:
        # Un fichier généré mais committé devient faux en silence quand une dépendance change (0.108.0 : resté à
        # pin-project-lite 0.2.17) : verifier.sh le compare ici à ce que ce script écrirait.
        if not SORTIE.is_file() or SORTIE.read_text(encoding="utf-8") != texte:
            print(f"{SORTIE} différent de ce que ce script écrit (Cargo.lock, textes de licence) : relancer, committer")
            sys.exit(1)
        return
    SORTIE.write_text(texte, encoding="utf-8")
    print(f"{SORTIE} : {len(embarques)} bibliothèques")
    if sans_texte:
        print("Sans texte de licence trouvé :", ", ".join(sans_texte))


if __name__ == "__main__":
    main()
