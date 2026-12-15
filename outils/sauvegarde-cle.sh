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
  # Décoder seulement l’espace de findmnt, jamais un échappement arbitraire.
  point=${point//\\x20/ }
  [[ $point == /* && $point != / && $point != *\\* && $racine == / && $numero == "$2" &&
    -z $reste && $vue != *$'\n'* && -d $point ]] || return 1
  [[ $(findmnt -Rrn -o TARGET,FSROOT,MAJ:MIN -T "$point" || echo erreur) == "$vue" ]] || return 1
  echo "$point"
}

# Pas d’accès direct au périphérique sous le compte normal. UDisks doit
# autoriser la lecture sans interaction. Aucun octet manquant n’est un zéro.
disque_vide() {
  /usr/bin/python3 -I - "${1##*/}" "$2" <<'PYTHON'
import os
import sys
from gi.repository import Gio, GLib

bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
options = {"auth.no_user_interaction": GLib.Variant("b", True),
           "flags": GLib.Variant("i", os.O_EXCL)}
try:
    result, fds = bus.call_with_unix_fd_list_sync(
        "org.freedesktop.UDisks2", "/org/freedesktop/UDisks2/block_devices/" + sys.argv[1],
        "org.freedesktop.UDisks2.Block", "OpenDevice", GLib.Variant("(sa{sv})", ("r", options)),
        GLib.VariantType.new("(h)"), Gio.DBusCallFlags.NONE, 30000)
    with os.fdopen(fds.get(result.unpack()[0]), "rb") as disque:
        reste = int(sys.argv[2])
        while reste:
            n = min(reste, 1024 * 1024)
            if disque.read(n) != bytes(n):
                sys.exit(1)
            reste -= n
        if disque.read(1):
            sys.exit(1)
except (GLib.Error, OSError):
    sys.exit(1)
PYTHON
}

# Seules les copies terminées portent le témoin, écrit après relecture.
reprendre_base() {
  local dossier chemin derniere=
  # raccourci : les copies antérieures sans identité restent à examiner à la main.
  ancienne=
  for dossier in "$1"/sauvegarde-cle-????????-??????-?????????-????????; do
    [[ -f $dossier/identite && ! -L $dossier && ! -L $dossier/identite ]] || continue
    printf '%s\n' "$2" | cmp -s - "$dossier/identite" || {
      [[ $? == 1 ]] || return 1
      continue
    }
    [[ $dossier > $derniere ]] || continue
    for chemin in "$dossier"/*/donnees; do
      [[ -d $chemin && ! -L $chemin && ! -L ${chemin%/*} ]] || continue
      derniere=$dossier
      ancienne=$chemin
    done
  done
  if [[ -n $ancienne ]]; then echo "Reprise de la base de cette clé depuis $ancienne"; fi
}

# Exclure seulement ISO/ à la racine, jamais donnees/ISO ni les fichiers cachés.
entrees_support() {
  find "$1" -mindepth 1 -maxdepth 1 ! \( -type d -name ISO \) -print0 | LC_ALL=C sort -z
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
  local besoin=0 taille libre base="" etiquette date_copie entree
  local -a images=()
  ancienne=
  for i in "${!supports[@]}"; do
    part=${supports[i]}
    if ! point=$(montage_entier "$part" "${numeros[i]}"); then
      # Une simple absence de signature ne prouve pas que la clé est vide.
      if [[ $part == "$disque" ]] && disque_vide "$disque" "${identite##* }"; then
        supports=()
        [[ $(identite_support "$disque") == "$identite" ]] || return 1
        echo "Clé entièrement vide, rien à sauvegarder."
        reprendre_base "$parent" "$identite" || return 1
        return 0
      fi
      local format
      format=$(lsblk -dnro FSTYPE "$part") || return 1
      etiquette=$(lsblk -dnro PARTLABEL "$part") || return 1
      if [[ $etiquette == MACOS || $format == apfs || $format == hfsplus ]]; then
        echo "$part non montée. Sur macOS, copier et vérifier ses données sur un autre disque." >&2
        echo "Après vérification seulement, reformater cette partition en exFAT, la monter sous Linux et relancer." >&2
      elif [[ -n $format ]]; then
        echo "Monter $part avec udisksctl mount -b $part puis relancer. Si déjà monté, garder un seul montage entier." >&2
      else
        echo "Contenu de $part non vérifié. Vérifier la sauvegarde précédente dans $parent." >&2
        echo "Seulement si le volume est confirmé vide, créer un volume exFAT dans Disques, le monter puis relancer." >&2
      fi
      return 1
    fi
    points[i]=$point
    [[ ! -L $point/donnees && ( ! -e $point/donnees || -d $point/donnees ) ]] || return 1
    etiquette=$(lsblk -dnro PARTLABEL "$part") || return 1
    case "$etiquette" in
      VTOYEFI | WIN11 | MACOS)
        [[ ! -e $point/donnees && ! -L $point/donnees ]] || return 1
        echo "$part ($etiquette) exclue de la sauvegarde des données."
        images[i]=1
        continue ;;
    esac
    taille=$(entrees_support "$point" | du -scb --files0-from=- | tail -1) || return 1
    taille=${taille%%[[:space:]]*}
    [[ $taille =~ ^[0-9]{1,18}$ ]] && ((taille <= 9223372036854775807 - besoin)) || return 1
    besoin=$((besoin + taille))
    if [[ -d $point/donnees && ! -L $point/donnees ]]; then
      [[ -z $base ]] || return 1
      base=${part##*/}/donnees
    fi
  done
  # Estimation avant copie. Les allocations et quotas peuvent encore faire échouer cp.
  echo "Sauvegarde hors images et ISO/ à la racine, $besoin octets estimés avant copie."
  libre=$(df -B1 --output=avail -- "$parent") || return 1
  libre=${libre##*$'\n'}
  if [[ ! $libre =~ ^[[:space:]]*[0-9]+$ ]] || ((libre < besoin)); then
    echo "Place disponible insuffisante ou inconnue pour la sauvegarde." >&2
    return 1
  fi
  if [[ -z $base ]]; then reprendre_base "$parent" "$identite" || return 1; fi
  date_copie=$(date -u +%Y%m%d-%H%M%S-%N) || return 1
  sauvegarde=$(mktemp -d "$parent/sauvegarde-cle-$date_copie-XXXXXXXX") || return 1
  (
    trap '[[ $sauvegarde == "$parent/sauvegarde-cle-$date_copie-"???????? ]] && rm -r -- "$sauvegarde"' EXIT
    trap 'exit 1' HUP INT TERM
    for i in "${!supports[@]}"; do
      [[ -z ${images[i]:-} ]] || continue
      part=${supports[i]}
      cible=$sauvegarde/${part##*/}
      [[ $(montage_entier "$part" "${numeros[i]}") == "${points[i]}" ]] || exit 1
      mkdir -- "$cible" || exit 1
      entrees_support "${points[i]}" >"$sauvegarde/liste-$i" || exit 1
      while IFS= read -r -d '' entree; do
        cp -r -- "$entree" "$cible/" || exit 1
      done <"$sauvegarde/liste-$i"
    done
    sync -f "$sauvegarde" || exit 1
    for i in "${!supports[@]}"; do
      [[ -z ${images[i]:-} ]] || continue
      part=${supports[i]}
      [[ $(montage_entier "$part" "${numeros[i]}") == "${points[i]}" ]] || exit 1
      entrees_support "${points[i]}" | cmp -s - "$sauvegarde/liste-$i" || exit 1
      while IFS= read -r -d '' entree; do
        diff -qr --no-dereference -- "$entree" "$sauvegarde/${part##*/}/${entree##*/}" || exit 1
      done <"$sauvegarde/liste-$i"
      rm -- "$sauvegarde/liste-$i" || exit 1
    done
    [[ $(lsblk -rnpo NAME,TYPE,MAJ:MIN "$disque" || echo erreur) == "$liste" &&
      $(identite_support "$disque") == "$identite" ]] || exit 1
    printf '%s\n' "$identite" >"$sauvegarde/identite" || exit 1
    sync -f "$sauvegarde" || exit 1
    trap - EXIT
  ) || return 1
  # shellcheck disable=SC2034 # résultat lu par les deux appelants
  if [[ -n $base ]]; then ancienne=$sauvegarde/$base; fi
  echo "Sauvegarde vérifiée : $sauvegarde"
  # raccourci : pas de verrou physique, garder la clé branchée et sans écriture pendant la préparation.
  for part in "${supports[@]}"; do
    [[ $(identite_support "$disque") == "$identite" ]] || return 1
    udisksctl unmount -b "$part" >/dev/null || {
      echo "Démontage refusé pour $part après sauvegarde vérifiée. Fermer les fichiers ouverts, remonter les volumes déjà démontés puis relancer." >&2
      return 1
    }
  done
  [[ $(identite_support "$disque") == "$identite" ]]
}
