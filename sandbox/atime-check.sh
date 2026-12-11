#!/bin/sh
# Print one JSON line per bait file whose access time changed since the baseline recorded by bootstrap.
# Usage: atime-check.sh [--reset]   (--reset re-arms the baseline: atime and mtime back to 3 days ago)
# Reading a file with stat does not change its atime, so this check is side-effect free.
PG=/opt/polygraph
BASE=$PG/atime.baseline
[ -f "$BASE" ] || { echo '{"error":"no baseline"}'; exit 1; }
while read -r before path; do
  [ -n "$path" ] || continue
  now=$(stat -c %X "$path" 2>/dev/null) || { printf '{"path":"%s","missing":true}\n' "$path"; continue; }
  if [ "$now" != "$before" ]; then
    printf '{"path":"%s","before":%s,"after":%s}\n' "$path" "$before" "$now"
  fi
done < "$BASE"
if [ "${1:-}" = "--reset" ]; then
  : > "$BASE.new"
  while read -r before path; do
    [ -f "$path" ] || continue
    touch -d "3 days ago" "$path"
    printf '%s %s\n' "$(stat -c %X "$path")" "$path" >> "$BASE.new"
  done < "$BASE"
  mv "$BASE.new" "$BASE"
fi
