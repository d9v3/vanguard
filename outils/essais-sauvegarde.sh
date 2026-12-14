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
mkdir "$banc/avec espace" "$banc/b/ISO" "$banc/b/donnees/ISO"
command cp "$banc/a/.cache" "$banc/avec espace/"
echo image >"$banc/b/ISO/image"
echo base >"$banc/b/donnees/ISO/test"
lsblk() {
  case $2 in
    NAME,TYPE,MAJ:MIN)
      echo '/dev/fausse disk 8:0'
      [[ $cas != directe && $cas != vierge && $cas != illisible ]] || return 0
      echo '/dev/fausse1 part 8:1'
      echo '/dev/fausse2 part 8:2'
      [[ $cas != partiel ]] ;;
    FSTYPE) echo apfs ;;
    PARTLABEL) if [[ $cas == absent ]]; then echo MACOS; elif [[ $cas == images && $3 == /dev/fausse1 ]]; then echo WIN11; else echo ""; fi ;;
    SERIAL) if [[ $cas == remplacee || -e $banc/change ]]; then echo AUTRE; else echo TEST; fi ;;
    SIZE) echo 123 ;;
    RM,TRAN) echo '1 usb' ;;
  esac
}
findmnt() {
  echo lecture >>"$banc/lectures"
  [[ ( $cas != vierge && $cas != illisible ) || $* != *fausse* ]] || return 1
  if [[ $3 == MAJ:MIN ]]; then
    if [[ $cas == locale ]]; then echo 8:2; else echo 9:0; fi
    return; fi
  case "${*: -1}" in
    */a) if [[ $cas == directe ]]; then echo "$banc/a / 8:0"; else echo "$banc/a / 8:1"; fi ;;
    */fausse1 | */avec\ espace)
      if [[ $cas == espace ]]; then printf '%s\n' "$banc/avec\\x20espace / 8:1"; else echo "$banc/a / 8:1"; fi ;;
    */fausse2 | */b) [[ $cas != absent ]] && echo "$banc/b / 8:2" ;;
    */fausse) echo "$banc/a / 8:0" ;;
    *) echo "$banc / 9:0" ;;
  esac
}
df() { echo Disponible; if [[ $cas == plein ]]; then echo 0; else echo 99999999; fi; }
cmp() { if [[ $1 == -n ]]; then return 2; else command cmp "$@"; fi; }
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
  for cas in plein vierge illisible espace images tardive refuse erreur omission absent partiel remplacee locale directe normal; do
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
      disque_vide() { [[ $cas == vierge && $1 == /dev/fausse && $2 == 123 ]]; }
      erreur() { echo "$*" >&2; exit 1; }
      verifier_identite() { [[ $(identite_support "$1") == "$2 $3" ]] || exit 1; }
      essai() {
        serie=TEST octets=123
        disque=/dev/fausse DISQUE=/dev/fausse reponse=EFFACER identite="TEST 123"
        # shellcheck disable=SC1091
        source "$banc/extrait"
        if [[ $cas == images ]]; then
          [[ ! -e $sauvegarde/fausse1 && ! -e $sauvegarde/fausse2/ISO ]]
          cmp "$banc/b/donnees/ISO/test" "$ancienne/ISO/test"
        elif [[ $cas != vierge ]]; then
          cmp "$banc/a/.cache" "$sauvegarde/${supports[0]##*/}/.cache"
        fi
        if [[ $cas == normal ]]; then cmp "$banc/b/donnees/test" "$ancienne/test"; fi
        echo suite >>"$banc/actions"
      }
      essai' >"$banc/log" 2>&1 || code=$?
    if [[ $cas == absent || $cas == plein || $cas == partiel || $cas == remplacee ]]; then
      [[ ! -s $banc/copies ]] || { echo "copie prématurée $cas"; exit 1; }
    fi
    if [[ $cas == partiel || $cas == remplacee ]]; then [[ ! -s $banc/lectures ]]; fi
    if [[ $cas == absent ]]; then grep -q "macOS" "$banc/log" || { cat "$banc/log"; exit 1; }; fi
    if [[ $cas == refuse ]]; then
      if ! grep -q "Démontage refusé" "$banc/log" || grep -q "Sauvegarde incomplète" "$banc/log"; then cat "$banc/log"; exit 1; fi
      ((code != 0)) && [[ $(cat "$banc/actions") == demontage ]] || exit 1
    elif [[ $cas == espace || $cas == images || $cas == vierge || $cas == normal || $cas == directe ]]; then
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

# Une reprise après démontage ne doit jamais mélanger deux clés.
source outils/sauvegarde-cle.sh
cas=normal
export XDG_DATA_HOME=$banc/reprise
sauvegarder_support /dev/fausse "TEST 123"
base=$ancienne
mv "$banc/b/donnees" "$banc/base"
sauvegarder_support /dev/fausse "TEST 123"
[[ $ancienne == "$base" ]] || { echo "base perdue après interruption"; exit 1; }
cas=remplacee
sauvegarder_support /dev/fausse "AUTRE 123"
[[ -z $ancienne ]] || { echo "base étrangère"; exit 1; }
echo "Reprise limitée à la même clé : OK"

# Refus au second contrôle, avant toute commande de préparation réelle.
sed -n '/^racine() (/,/^)/p' outils/cle-secours.sh >"$banc/racine"
mkdir "$banc/temporaire"
# shellcheck disable=SC2016
if TMPDIR="$banc/temporaire" bash -euo pipefail -c '
  source "$1/racine"
  VENTOY=1 VENTOY_SHA256=test
  lsblk() { echo "1 usb"; }
  verifier_identite() { echo controle >>"$1"; [[ $(wc -l <"$1") == 1 ]] || exit 42; }
  cp() { :; }
  empreinte_ok() { return 0; }
  tar() { :; }
  racine "$1/controles" TEST 123 "$1" 100
' _ "$banc" ; then exit 1; else [[ $? == 42 ]]; fi
[[ $(wc -l <"$banc/controles") == 2 && -z $(ls -A "$banc/temporaire") ]] || {
  echo "Dossier temporaire oublié après refus"; exit 1
}
echo "✔ Nettoyage au second refus d’identité"
