#!/bin/sh
# Root-only allowlist control for the fake internet.
#   allow.sh add <host>...   resolve these names for real and let the suspect connect to them
#   allow.sh clear           allow nothing; drop every existing iptables exemption
#   allow.sh list
# The DNS sink re-reads allow-hosts.txt on every query and forgets its exemption cache when the file changes.
set -eu
[ "$(id -u)" = 0 ] || { echo "allow.sh must run as root" >&2; exit 1; }
F=/opt/polygraph/allow-hosts.txt
case "${1:-}" in
  add) shift; for h in "$@"; do printf '%s\n' "$h" >> $F; done ;;
  clear)
    : > $F
    iptables -w -t nat -F POLYGRAPH_ALLOW 2>/dev/null || true
    iptables -w -F POLYGRAPH_FALLOW 2>/dev/null || true
    ;;
  list) cat $F ;;
  *) echo "usage: allow.sh add <host>... | clear | list" >&2; exit 2 ;;
esac
chmod 644 $F
