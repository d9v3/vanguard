#!/usr/bin/env bash
# Sans périphérique ni image de Windows. Seulement les fonctions du script et des fichiers jetables.
set -euo pipefail
cd "$(dirname "$0")/.."
source outils/cle-secours.sh
banc=$(mktemp -d)
trap 'rm -r -- "$banc"' EXIT
ETAT=$banc/etat
mkdir -p "$banc/efi/boot" "$banc/windows-test" "$banc/sources"
touch "$banc/efi/boot/bootx64.efi" "$banc/windows-test/pret"
fichier_windows() { echo fictive; }
empreinte_windows() { echo test; }
fichiers_iso() { printf '0\tefi/boot/bootx64.efi\n7\tsources/install.wim\n'; }
wimlib-imagex() {
  echo trace-wim >&2
  if [[ $1 == split ]]; then
    echo un >"$3"
    echo deux >"${3%/*}/install2.swm"
    return
  fi
  [[ $1 == verify && $3 == "--ref=${2%/*}/install*.swm" && -s $2 && -s ${2%/*}/install2.swm ]]
}
for dossier in "$banc/windows-test" "$banc/sources"; do echo un >"$dossier/install.swm"; done
if (preparer_windows "$banc"); then erreur "cache incomplet accepté"; fi
if verifier_windows "$banc" fictive; then erreur "copie incomplète acceptée"; fi
for dossier in "$banc/windows-test" "$banc/sources"; do echo deux >"$dossier/install2.swm"; done
[[ $(preparer_windows "$banc") == "$banc/windows-test" ]]
verifier_windows "$banc" fictive "$banc/windows-test"
grep -q trace-wim "$ETAT/wimlib.log"
(
  unset -f wimlib-imagex
  # Masquer l’outil même lorsqu’il est installé sur la machine.
  # shellcheck disable=SC2329 # appelée dans les fonctions importées
  command() { if [[ $* == "-v wimlib-imagex" ]]; then return 1; fi; builtin command "$@"; }
  if verifier_windows "$banc" fictive >"$banc/sortie"; then erreur "outil absent accepté"; fi
  grep -q '✖ WIN11 : wimlib absent' "$banc/sortie"
  if (preparer_windows "$banc") 2>"$banc/message"; then erreur "cache sans outil accepté"; fi
  grep -q 'wimlib absent' "$banc/message"
)
# Ancien marqueur sans aucun morceau : réextraire et vérifier le résultat.
7z() { touch "${3#-o}/install.wim"; }
rm "$banc/windows-test/install.swm" "$banc/windows-test/install2.swm"
[[ $(preparer_windows "$banc") == "$banc/windows-test" ]]
[[ -s $banc/windows-test/install2.swm ]]
echo "✔ Morceaux en cache et sur la copie"
(
  wimlib-imagex() { head -c 1100000 /dev/zero; echo fin; return 1; }
  if verifier_morceaux "$banc/windows-test"; then erreur "échec masqué par le journal"; fi
  (($(stat -c %s "$ETAT/wimlib.log") <= 1048576)) || erreur "journal sans limite"
  grep -aq fin "$ETAT/wimlib.log"
)
rm "$banc/windows-test/install.swm" "$banc/windows-test/install2.swm"
if (preparer_windows "$banc"); then erreur "ancien cache accumulé"; fi
echo "✔ Limites du cache et du journal"
