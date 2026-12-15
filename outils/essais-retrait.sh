#!/usr/bin/env bash
# La fin de la publication, sans compte, réseau, signature ni dépôt réel.
set -euo pipefail
cd "$(dirname "$0")/.."
banc=$(mktemp -d)
trap 'rm -r -- "$banc"' EXIT
DOSSIER=$banc
TAG=v2.0.0 PRECEDENTE=v1.0.0 PUBLIEE_SIGNEE=1
DEPOT_CODE=x/code DEPOT_VERSIONS=x/versions
sed -n '/^pages_stables() {/,/^# La page « dernière »/p' outils/publier-version.sh >"$banc/fonctions"
# shellcheck disable=SC1091
source "$banc/fonctions"
retirer_etiquette_precedente() { echo etiquette >>"$banc/actions"; }
gh() {
  echo "$*" >>"$banc/appels"
  case "$1 $2" in
    'release view')
      if [[ -e $banc/autre || ( -e $banc/apres && -s $banc/actions && $4 == "$DEPOT_VERSIONS" ) ]]; then
        echo v9.0.0
      else
        echo "$TAG"
      fi ;;
    'api -X') echo "$3 $4" >>"$banc/actions"
      if [[ -e $banc/changement ]]; then echo '[]' >"$banc/code"; fi ;;
    'api repos/x/code/'*) cat "$banc/code" ;;
    'api repos/x/versions/'*) cat "$banc/versions" ;;
    *) exit 1 ;;
  esac
}
communs=(vanguard-windows-x86_64.exe vanguard-linux-x86_64 vanguard-fenetre-linux-x86_64
  vanguard-fenetre-windows-x86_64.exe SHA256SUMS.txt)
for depot in code versions; do
  if [[ $depot == code ]]; then
    id=11 autres=(vanguard.cdx.json)
  else
    id=22 autres=(derniere.txt derniere.txt.sig historique.txt historique.txt.sig)
  fi
  jq -n --argjson id "$id" '[{id:$id,tag_name:"v1.0.0",assets:[{name:"a",digest:"abc"},{name:"b",digest:"def"}],draft:false,prerelease:false}]' >"$banc/$depot"
  for f in "${communs[@]}" "${autres[@]}"; do
    echo "$f" >"$banc/$f"
    somme=$(sha256sum <"$banc/$f")
    echo "$f sha256:${somme%% *}"
  done | jq -Rn --slurpfile avant "$banc/$depot" '[{id:33,tag_name:"v2.0.0",draft:false,prerelease:false,
    assets:[inputs | split(" ") | {name:.[0],digest:.[1]}]}] + $avant[0]' >"$banc/$depot.apres"
done
AVANT_CODE=$(page_precedente "$DEPOT_CODE")
AVANT_VERSIONS=$(page_precedente "$DEPOT_VERSIONS")
export DOSSIER PRECEDENTE PUBLIEE_SIGNEE AVANT_CODE AVANT_VERSIONS
for depot in code versions; do
  cp "$banc/$depot.apres" "$banc/$depot"
done
for depot in code versions; do
  for filtre in '.[0].draft=true' '.[1].prerelease=true' '.[1].id=99' '.[1].assets[0].digest="autre"' '.[0].assets=[]' \
    '.[0].assets[0].digest="autre"' '.[0].tag_name="v3.0.0"' '.+[.[1]]'; do
    jq "$filtre" "$banc/$depot.apres" >"$banc/$depot"
    if retirer_pages_precedentes || [[ -s $banc/actions ]]; then echo "Retrait indu : $depot $filtre"; exit 1; fi
  done
  cp "$banc/$depot.apres" "$banc/$depot"
done
touch "$banc/autre"
if retirer_pages_precedentes || [[ -s $banc/actions ]]; then echo "Dernière page différente ignorée"; exit 1; fi
rm "$banc/autre"
touch "$banc/apres"
if retirer_pages_precedentes; then echo "Changement de dernière page ignoré"; exit 1; fi
[[ $(cat "$banc/actions") == 'DELETE repos/x/versions/releases/22' ]]
rm "$banc/apres"
: >"$banc/actions"
(
  export PREMIERE=1 PRECEDENTE="" AVANT_CODE="" AVANT_VERSIONS=""
  if retirer_pages_precedentes; then echo "Anciennes pages ignorées"; exit 1; fi
  for depot in code versions; do jq '.[0:1]' "$banc/$depot.apres" >"$banc/$depot"; done
  retirer_pages_precedentes || { echo "Première publication traitée comme une erreur"; exit 1; }
  [[ ! -s $banc/actions ]]
)
for depot in code versions; do cp "$banc/$depot.apres" "$banc/$depot"; done
touch "$banc/changement"
if retirer_pages_precedentes; then echo "Recontrôle ignoré"; exit 1; fi
[[ $(cat "$banc/actions") == 'DELETE repos/x/versions/releases/22' ]]
[[ $(tail -1 "$banc/appels") == 'api repos/x/code/releases?per_page=3' ]]
rm "$banc/changement"
: >"$banc/actions"
for depot in code versions; do
  jq '.[1].updated_at="demain" | .[1].assets[0].download_count=42 | .[1].assets |= reverse | reverse' \
    "$banc/$depot.apres" >"$banc/$depot"
done
retirer_pages_precedentes || { echo "Retrait bloqué par les compteurs ou l’ordre"; exit 1; }
diff -u <(printf '%s\n' 'DELETE repos/x/versions/releases/22' 'DELETE repos/x/code/releases/11' etiquette) "$banc/actions"
echo "18 refus, première publication, recontrôle et retrait ciblé vérifiés"
