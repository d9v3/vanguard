#!/usr/bin/env bash
# Seulement des dossiers et des commandes fictives, y compris pour l'inventaire.
set -euo pipefail
cd "$(dirname "$0")/.."
banc=$(mktemp -d)
trap 'rm -r -- "$banc"' EXIT
export XDG_DATA_HOME=$banc/local
mkdir "$banc/a" "$banc/b" "$banc/b/donnees"
echo premier >"$banc/a/.cache"
echo dernier >"$banc/b/donnees/test"
lsblk() {
  case $2 in
    NAME,TYPE,MAJ:MIN)
      echo '/dev/fausse disk 8:0'
      [[ $cas != directe && $cas != vierge ]] || return 0
      echo '/dev/fausse1 part 8:1'
      echo '/dev/fausse2 part 8:2'
      [[ $cas != partiel ]] ;;
    SERIAL) if [[ $cas == remplacee || -e $banc/change ]]; then echo AUTRE; else echo TEST; fi ;;
    SIZE) echo 123 ;;
    RM,TRAN) echo '1 usb' ;;
  esac
}
findmnt() {
  echo lecture >>"$banc/lectures"
  [[ $cas != vierge || $* != *fausse* ]] || return 1
  if [[ $3 == MAJ:MIN ]]; then
    if [[ $cas == locale ]]; then echo 8:2; else echo 9:0; fi
    return; fi
  case "${*: -1}" in
    */a) if [[ $cas == directe ]]; then echo "$banc/a / 8:0"; else echo "$banc/a / 8:1"; fi ;;
    */fausse1) echo "$banc/a / 8:1" ;;
    */fausse2 | */b) [[ $cas != absent ]] && echo "$banc/b / 8:2" ;;
    */fausse) echo "$banc/a / 8:0" ;;
    *) echo "$banc / 9:0" ;;
  esac
}
df() { echo Disponible; if [[ $cas == plein ]]; then echo 0; else echo 99999999; fi; }
cmp() { if [[ $1 == -n ]]; then [[ $cas == vierge ]]; else command cmp "$@"; fi; }
cp() {
  echo copie >>"$banc/copies"
  if [[ $cas == tardive ]]; then touch "$banc/change"; fi
  if [[ $* == *"$banc/b/"* ]]; then
    [[ $cas != erreur ]] || return 1
    [[ $cas != omission ]] || return 0
  fi
  command cp "$@"
}
udisksctl() { echo demontage >>"$banc/actions"; [[ $cas != refuse ]]; }
udisks() { echo mutation >>"$banc/actions"; }
# Les deux appelants doivent arrêter avant la première mutation.
for script in "$@"; do
  if [[ $script == secours ]]; then
    # shellcheck disable=SC2016
    sed -n '/^  \[\[ \$reponse == EFFACER/,/^  pkexec /{ /^  pkexec /!p; }' outils/cle-secours.sh >"$banc/extrait"
  else
    # shellcheck disable=SC2016
    sed -n '/^\[\[ \$reponse == EFFACER/,/^# Table GPT/{ /^udisks() /!p; }' outils/preparer-cle.sh >"$banc/extrait"
  fi
  [[ -s $banc/extrait ]]
  for cas in plein vierge tardive refuse erreur omission absent partiel remplacee locale directe normal; do
    : >"$banc/actions"
    : >"$banc/lectures"
    : >"$banc/copies"
    rm -f -- "$banc/change"
    export XDG_DATA_HOME=$banc/$script-$cas
    code=0
    export cas banc
    export -f df cmp lsblk findmnt cp udisksctl udisks
    # shellcheck disable=SC2016
    bash -euo pipefail -c '
      source outils/sauvegarde-cle.sh
      erreur() { echo "$*" >&2; exit 1; }
      verifier_identite() { [[ $(identite_support "$1") == "$2 $3" ]] || exit 1; }
      essai() {
        serie=TEST octets=123
        disque=/dev/fausse DISQUE=/dev/fausse reponse=EFFACER identite="TEST 123"
        # shellcheck disable=SC1091
        source "$banc/extrait"
        [[ $cas == vierge ]] || cmp "$banc/a/.cache" "$sauvegarde/${supports[0]##*/}/.cache"
        if [[ $cas == normal ]]; then cmp "$banc/b/donnees/test" "$ancienne/test"; fi
        echo suite >>"$banc/actions"
      }
      essai' >"$banc/log" 2>&1 || code=$?
    if [[ $cas == absent || $cas == plein || $cas == partiel || $cas == remplacee ]]; then
      [[ ! -s $banc/copies ]] || { echo "copie prématurée $cas"; exit 1; }
    fi
    if [[ $cas == partiel || $cas == remplacee ]]; then [[ ! -s $banc/lectures ]]; fi
    if [[ $cas == refuse ]]; then
      ((code != 0)) && [[ $(cat "$banc/actions") == demontage ]] || exit 1
    elif [[ $cas == vierge || $cas == normal || $cas == directe ]]; then
      if ((code != 0)) || ! grep -q suite "$banc/actions"; then cat "$banc/log"; exit 1; fi
    elif ((code == 0)) || [[ -s $banc/actions ]]; then
      cat "$banc/log"
      echo "$script $cas : suite atteinte ou action prématurée"
      exit 1
    fi
    if ((code != 0)) && [[ $cas != refuse ]]; then
      if compgen -G "$XDG_DATA_HOME/vanguard/sauvegarde-cle-*" >/dev/null; then echo "copie partielle $cas"; exit 1; fi
    fi
    echo "$script $cas : OK"
  done
done
