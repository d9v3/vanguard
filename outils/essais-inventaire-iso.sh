#!/usr/bin/env bash
# Sans périphérique ni image de Windows. Seulement les fonctions du script et des fichiers jetables.
set -euo pipefail
cd "$(dirname "$0")/.."
source outils/cle-secours.sh
banc=$(mktemp -d)
trap 'rm -r -- "$banc"' EXIT
mkdir -p "$banc/efi/boot" "$banc/windows-test"
touch "$banc/efi/boot/bootx64.efi" "$banc/windows-test/pret"
fichier_windows() { echo fictive; }
empreinte_windows() { echo test; }
fichiers_iso() {
  if [[ $mode != vide ]]; then printf '0\tefi/boot/bootx64.efi\n'; fi
  [[ $mode != partiel ]]
}
for mode in partiel vide; do
  if verifier_windows "$banc" fictive; then erreur "inventaire $mode accepté au contrôle"; fi
  if (preparer_windows "$banc"); then erreur "inventaire $mode accepté en cache"; fi
done
mode=complet
a_install_wim $'1\tsources/install.wim\n0\tboot' || erreur "install.wim non reconnu"
if a_install_wim $'1\tsources/install.wim.old'; then erreur "extension incorrecte"; fi
verifier_windows "$banc" fictive
[[ $(preparer_windows "$banc") == "$banc/windows-test" ]]
echo "✔ Inventaires ISO partiel, vide et complet"
