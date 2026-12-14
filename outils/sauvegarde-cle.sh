#!/usr/bin/env bash
# Bibliothèque des deux préparations. Les appelants travaillent sous set -euo pipefail.
identite_support() {
  local serie taille transport
  transport=$(lsblk -dnro RM,TRAN "$1") || return 1
  serie=$(lsblk -dnro SERIAL "$1") || return 1
  taille=$(lsblk -bdnro SIZE "$1") || return 1
  [[ $transport == '1 usb' && $serie =~ ^[^[:space:]]+$ && $taille =~ ^[1-9][0-9]*$ ]] || return 1
  printf '%s %s\n' "$serie" "$taille"
}

montage_entier() {
  local vue point racine numero reste
  vue=$(findmnt -rn -o TARGET,FSROOT,MAJ:MIN -S "$1") || return 1
  read -r point racine numero reste <<<"$vue"
  # Refuser aussi les chemins échappés, montages multiples et vues partielles.
  [[ $point == /* && $point != / && $point != *\\* && $racine == / && $numero == "$2" &&
    -z $reste && $vue != *$'\n'* && -d $point ]] || return 1
  [[ $(findmnt -Rrn -o TARGET,FSROOT,MAJ:MIN -T "$point" || echo erreur) == "$vue" ]] || return 1
  echo "$point"
}

sauvegarder_support() {
  local i disque=$1 identite=$2 liste part type numero reste point cible parent destination
  local -a noms numeros points
  [[ $disque =~ ^/dev/[a-zA-Z0-9]+$ && -n $identite && $(identite_support "$disque") == "$identite" ]] || return 1
  liste=$(lsblk -rnpo NAME,TYPE,MAJ:MIN "$disque") || return 1
  noms=()
  while read -r part type numero reste; do
    [[ $numero =~ ^[0-9]+:[0-9]+$ && -z $reste ]] || return 1
    if ((${#noms[@]} == 0)); then
      [[ $part == "$disque" && $type == disk ]] || return 1
    else
      [[ $part == "$disque"* && ${part#"$disque"} =~ ^p?[0-9]+$ && $type == part ]] || return 1
    fi
    noms+=("$part")
    numeros+=("$numero")
  done <<<"$liste"
  # Sans partition, seule une clé directement montée est vérifiable.
  supports=("${noms[@]:1}")
  if ((${#supports[@]} == 0)); then
    supports=("$disque")
  else
    numeros=("${numeros[@]:1}")
  fi
  parent="${XDG_DATA_HOME:-$HOME/.local/share}/vanguard"
  # Ne pas créer la sauvegarde sur un des volumes à effacer.
  cible=$parent
  [[ $cible == /* ]] || return 1
  while [[ ! -e $cible ]]; do
    [[ ! -L $cible ]] || return 1
    cible=$(dirname -- "$cible") || return 1
  done
  destination=$(findmnt -rn -o MAJ:MIN -T "$cible") || return 1
  [[ $destination =~ ^[0-9]+:[0-9]+$ ]] || return 1
  for numero in "${numeros[@]}"; do
    [[ $destination != "$numero" ]] || return 1
  done
  mkdir -p -- "$parent" || return 1
  local besoin=0 taille libre base=
  ancienne=
  for i in "${!supports[@]}"; do
    part=${supports[i]}
    if ! point=$(montage_entier "$part" "${numeros[i]}"); then
      # Une simple absence de signature ne prouve pas que la clé est vide.
      if [[ $part == "$disque" ]] && cmp -n "${identite##* }" -- "$disque" /dev/zero; then
        supports=()
        [[ $(identite_support "$disque") == "$identite" ]] || return 1
        echo "Clé entièrement vide, rien à sauvegarder."
        return 0
      fi
      echo "Monter $part avec udisksctl mount -b $part puis relancer." >&2
      echo "Si la préparation a laissé un volume sans format, vérifier la sauvegarde précédente avant toute reprise." >&2
      echo "Uniquement sur un volume confirmé vide, créer un volume exFAT dans Disques, le monter puis relancer." >&2
      return 1
    fi
    points[i]=$point
    taille=$(du -sb -- "$point") || return 1
    taille=${taille%%[[:space:]]*}
    [[ $taille =~ ^[0-9]{1,18}$ ]] && ((taille <= 9223372036854775807 - besoin)) || return 1
    besoin=$((besoin + taille))
    if [[ -d $point/donnees && ! -L $point/donnees ]]; then
      [[ -z $base ]] || return 1
      base=${part##*/}/donnees
    fi
  done
  # Estimation avant copie. Les allocations et quotas peuvent encore faire échouer cp.
  libre=$(df -B1 --output=avail -- "$parent") || return 1
  libre=${libre##*$'\n'}
  if [[ ! $libre =~ ^[[:space:]]*[0-9]+$ ]] || ((libre < besoin)); then
    echo "Place disponible insuffisante ou inconnue pour la sauvegarde." >&2
    return 1
  fi
  sauvegarde=$(mktemp -d "$parent/sauvegarde-cle-XXXXXXXX") || return 1
  (
    trap '[[ $sauvegarde == "$parent"/sauvegarde-cle-???????? ]] && rm -r -- "$sauvegarde"' EXIT
    trap 'exit 1' HUP INT TERM
    for i in "${!supports[@]}"; do
      part=${supports[i]}
      cible=$sauvegarde/${part##*/}
      [[ $(montage_entier "$part" "${numeros[i]}") == "${points[i]}" ]] || exit 1
      mkdir -- "$cible" || exit 1
      cp -r -- "${points[i]}/." "$cible/" || exit 1
    done
    sync -f "$sauvegarde" || exit 1
    for i in "${!supports[@]}"; do
      part=${supports[i]}
      [[ $(montage_entier "$part" "${numeros[i]}") == "${points[i]}" ]] || exit 1
      diff -qr --no-dereference -- "${points[i]}" "$sauvegarde/${part##*/}" || exit 1
    done
    [[ $(lsblk -rnpo NAME,TYPE,MAJ:MIN "$disque" || echo erreur) == "$liste" &&
      $(identite_support "$disque") == "$identite" ]] || exit 1
    trap - EXIT
  ) || return 1
  # Une ancienne base pourrait provenir d’une autre clé. Ne jamais la choisir par date.
  # shellcheck disable=SC2034 # résultat lu par les deux appelants
  if [[ -n $base ]]; then ancienne=$sauvegarde/$base; fi
  echo "Sauvegarde vérifiée : $sauvegarde"
  # raccourci : pas de verrou physique, garder la clé branchée et sans écriture pendant la préparation.
  for part in "${supports[@]}"; do
    [[ $(identite_support "$disque") == "$identite" ]] || return 1
    udisksctl unmount -b "$part" >/dev/null || return 1
  done
  [[ $(identite_support "$disque") == "$identite" ]]
}
