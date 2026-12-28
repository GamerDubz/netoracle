#!/bin/bash
# size.sh FOLDER LIMIT: fails when the program in FOLDER has more bytes than LIMIT.
set -e
for f in "$1/netoracle" "$1/netoracle.exe"; do
  [ -f "$f" ] || continue
  size=$(wc -c < "$f"); echo "$f: $size of $2 bytes"
  [ "$size" -le "$2" ]; exit
done
echo "no program in $1"; exit 1
