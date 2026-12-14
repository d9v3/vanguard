#!/usr/bin/env bash
# Prépare une clé USB VANGUARD : EFFACE la clé, puis la découpe en deux partitions exFAT (table GPT).
#   VANGUARD      programmes, guides, base, code source. Attribut GPT « lecture seule » (bit 60) : Windows la monte
#                 en lecture seule, la clé ne peut pas être modifiée sur l'ordinateur d'un autre. Linux ignore cet
#                 attribut : sur ce PC, elle reste modifiable et deployer.sh la met à jour comme avant.
#   VANGUARDLOG   64 Mio, modifiable partout : journal-erreurs.txt (voir src/journal.rs), rapatrié par deployer.sh.
# Le programme seul (Vanguard, sa base, ses rapports, le journal), ni images ni démarrage : sans root, sans
# Internet. La clé de secours, qui démarre aussi les ordinateurs, se fait avec outils/cle-secours.sh --ecrire (les
# images : outils/images-cle.sh), sauf sur un ordinateur dont le réglage local la coupe (CLE_SECOURS=non).
# Sans sudo : udisks autorise l'utilisateur connecté à modifier une clé amovible.
#   outils/preparer-cle.sh /dev/sdX
# Le contenu actuel de la clé est d'abord sauvegardé dans ~/.local/share/vanguard/sauvegarde-cle-<identifiant>/,
# puis sa base (donnees/) est remise sur la nouvelle partition.
set -euo pipefail
cd "$(dirname "$0")/.."

DISQUE=${1:?usage : outils/preparer-cle.sh /dev/sdX}
NOM=$(basename "$DISQUE")
OBJET=/org/freedesktop/UDisks2/block_devices/$NOM
DONNEES_GPT=ebd0a0a2-b9e5-4433-87c0-68b6b72699c7
LECTURE_SEULE=$((1 << 60))
JOURNAL_OCTETS=$((64 * 1024 * 1024))
MIO=$((1024 * 1024))

source outils/sauvegarde-cle.sh
identite=$(identite_support "$DISQUE") || { echo "Clé amovible non identifiable."; exit 1; }
echo "Monter chaque volume avant la préparation. Sans base sur la clé, reprise de la dernière base vérifiée de même série et taille."
lsblk -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINTS "$DISQUE"
read -rp "Tout le contenu de $DISQUE va être effacé. Taper EFFACER pour continuer : " reponse
[[ $reponse == EFFACER ]] || exit 1

udisks() { busctl call --timeout=120 org.freedesktop.UDisks2 "$@"; }

sauvegarder_support "$DISQUE" "$identite" || { echo "Sauvegarde incomplète ou clé changée. Aucun effacement."; exit 1; }
verifier_support() {
  [[ $(identite_support "$DISQUE") == "$identite" ]] || { echo "Clé changée. Arrêt."; exit 1; }
}
# Retirer les anciennes signatures uniquement après relecture de toutes les copies.
for volume in "${supports[@]}"; do
  [[ $volume != "$DISQUE" ]] || continue
  part=${volume##*/}
  # udiskie peut remonter la partition entre deux commandes : on réessaie.
  for essai in {1..5}; do
    udisksctl unmount -b "/dev/$part" >/dev/null 2>&1 || true
    verifier_support
    udisks "/org/freedesktop/UDisks2/block_devices/$part" org.freedesktop.UDisks2.Block Format 'sa{sv}' empty 0 \
      >/dev/null 2>&1 && break
    ((essai < 5)) || { echo "Impossible d'effacer /dev/$part (toujours utilisée ?) : abandon."; exit 1; }
    sleep 1
  done
done

# Table GPT neuve (les anciennes signatures sont effacées).
verifier_support
udisks "$OBJET" org.freedesktop.UDisks2.Block Format 'sa{sv}' gpt 0
TAILLE=$(busctl get-property org.freedesktop.UDisks2 "$OBJET" org.freedesktop.UDisks2.Block Size | awk '{print $2}')
# 1 Mio au début (alignement), 1 Mio à la fin (copie de la table GPT), 64 Mio pour le journal.
TAILLE_VANGUARD=$(((TAILLE - 2 * MIO - JOURNAL_OCTETS) / MIO * MIO))
# Nom du volume exFAT : 11 caractères au plus (d'où VANGUARDLOG).
creer() { # offset taille nom
  verifier_support >&2
  udisks "$OBJET" org.freedesktop.UDisks2.PartitionTable CreatePartitionAndFormat 'ttssa{sv}sa{sv}' \
    "$1" "$2" "$DONNEES_GPT" "$3" 0 exfat 1 label s "$3" | awk -F'"' '{print $2}'
}
P1=$(creer "$MIO" "$TAILLE_VANGUARD" VANGUARD)
P2=$(creer $((MIO + TAILLE_VANGUARD)) 0 VANGUARDLOG)
busctl call org.freedesktop.UDisks2 "$P1" org.freedesktop.UDisks2.Partition SetFlags 'ta{sv}' "$LECTURE_SEULE" 0
udevadm settle

# Le bureau monte souvent les nouvelles partitions tout seul : on prend le point de montage, ou on monte.
monter() {
  local point
  for _ in {1..10}; do
    point=$(findmnt -nro TARGET -S "$1" | head -1 || true)
    [[ -n $point ]] && echo "$point" && return
    udisksctl mount -b "$1" >/dev/null 2>&1 || sleep 1
  done
  return 1
}
CLE=$(monter "/dev/$(basename "$P1")")
JOURNAL=$(monter "/dev/$(basename "$P2")")
touch "$CLE/vanguard.cle" "$JOURNAL/vanguard-journal.cle"
if [[ -n $ancienne ]]; then
  cp -r -- "$ancienne" "$CLE/"
  echo "Base remise sur la clé : $ancienne"
else
  echo "Aucune base retrouvée pour cette clé. Vérifier les sauvegardes antérieures sans identité."
fi
# Une clé neuve, que l'auteur vient d'effacer : son jeton est tiré et cet ordinateur l'adopte (sans cela, deployer.sh
# refuse un volume au jeton inconnu).
outils/deployer.sh --accepter-cle "$CLE"
lsblk -o NAME,SIZE,FSTYPE,LABEL,PARTLABEL,MOUNTPOINTS "$DISQUE"
echo "Attribut lecture seule (Windows) : $(udisksctl info -b "/dev/$(basename "$P1")" | awk '/Flags:/{print $2}')"
