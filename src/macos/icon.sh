#!/bin/bash
# Preserve the existing PNG images byte-for-byte. The 16/32/64/256 px entries
# cover the menu, Finder and Dock. No extra image tools or runtime assets.
set -euo pipefail
src=${1:?input ICO}
dest=${2:?output ICNS}
export LC_ALL=C
read -r reserved type count <<< "$(od -An -tu2 -N 6 "$src")"
[[ $reserved -eq 0 && $type -eq 1 && $count -le 64 ]] || exit 1
types=()
offsets=()
sizes=()
total=8
for ((i=0; i<count; ++i)); do
    read -r -a entry <<< "$(od -An -tu1 -j $((6+16*i)) -N 16 "$src")"
    [[ ${entry[0]} == "${entry[1]}" ]] || continue
    case ${entry[0]} in
        16) key=icp4 ;;
        32) key=icp5 ;;
        64) key=icp6 ;;
        0)  key=ic08 ;; # ICO encodes 256 as zero
        *) continue ;;
    esac
    size=$((entry[8] + 256*entry[9] + 65536*entry[10] + 16777216*entry[11]))
    offset=$((entry[12] + 256*entry[13] + 65536*entry[14] + 16777216*entry[15]))
    [[ $(od -An -tx1 -j "$offset" -N 8 "$src" | tr -d '[:space:]') == 89504e470d0a1a0a ]] || exit 1
    types+=("$key")
    offsets+=("$offset")
    sizes+=("$size")
    total=$((total+8+size))
done
[[ ${#types[@]} -eq 4 ]] || exit 1
# ICNS chunk lengths include the header and are big-endian.
length32() {
    printf '%b' "$(printf '\\%03o\\%03o\\%03o\\%03o' "$(($1>>24))" "$((($1>>16)&255))" "$((($1>>8)&255))" "$(($1&255))")"
}
{
    printf 'icns'
    length32 "$total"
    for i in "${!types[@]}"; do
        printf '%s' "${types[i]}"
        length32 "$((8+sizes[i]))"
        dd if="$src" bs=1 skip="${offsets[i]}" count="${sizes[i]}" 2>/dev/null
    done
} > "$dest"
[[ $(wc -c < "$dest") -eq $total ]]
