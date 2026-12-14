#!/usr/bin/env bash
# Sans périphérique ni image de Windows. Seulement les fonctions du script et des fichiers jetables.
set -euo pipefail
cd "$(dirname "$0")/.."
source outils/cle-secours.sh
banc=$(mktemp -d)
trap 'rm -r -- "$banc"' EXIT
REFERENCES_VTOYEFI=$banc/refs
lsblk() { echo fictive; }
avertir() { echo "$*" >>"$banc/alertes"; }
(
  lsblk() { echo ""; }
  if controler_vtoyefi disque 1 abc; then erreur "série absente acceptée"; fi
  if (ecrire fictive "$banc") >"$banc/sortie" 2>&1; then erreur "écriture acceptée"; fi
  grep -q 'numéro de série' "$banc/sortie"
)
touch "$banc/refs"
if controler_vtoyefi disque 1 abc; then erreur "première relève annoncée malgré l’échec"; fi
rm "$banc/refs"
controler_vtoyefi disque 1 abc
ref=$banc/refs/fictive
[[ $(cat "$ref") == '1 abc' ]]
# shellcheck disable=SC2329 # doublure appelée dans ecrire_reference
if (mv() { return 1; }; noter_vtoyefi disque 2 xyz); then erreur "renommage raté ignoré"; fi
[[ $(cat "$ref") == '1 abc' ]]
controler_vtoyefi disque 1 abc
if controler_vtoyefi disque 2 xyz; then erreur "changement ignoré"; fi
# shellcheck disable=SC2329 # simule une écriture annoncée mais non faite
if (mv() { return 0; }; noter_vtoyefi disque 2 xyz); then erreur "relecture omise"; fi
[[ $(cat "$ref") == '1 abc' ]]
: >"$ref"
if controler_vtoyefi disque 2 xyz; then erreur "référence vide remplacée"; fi
[[ ! -s $ref ]]
grep -q -- '--accepter-vtoyefi' "$banc/alertes"
point_cle() { echo simulé; }
disque_de() { echo disque; }
vtoyefi_de() { echo '? absente'; }
accepter_vtoyefi
[[ $(cat "$ref") == "$SANS_VTOYEFI" ]]
controler_vtoyefi disque '?' absente
echo "✔ Écriture et comparaison de la référence"
