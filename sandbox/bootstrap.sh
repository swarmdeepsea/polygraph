#!/bin/sh
# Polygraph sandbox bootstrap. Idempotent, run as root from /opt/polygraph.
# Installs what is missing, creates the suspect user, a per-sandbox CA, starts the DNS and network
# sinks and redirects all traffic of uid "suspect" into them. Root traffic is untouched.
# Prints one final JSON line: {"ok":true,"node":"...","strace":"pending|ready","ms":N}
set -eu

PG=/opt/polygraph
LOG=/var/log/polygraph
CA=$PG/ca
DNS_PORT=5353
NET_PORT=9999
NODE_VER=v22.12.0
START_MS=$(date +%s%3N)

fail() {
  printf '{"ok":false,"step":"%s","ms":%s}\n' "$1" "$(( $(date +%s%3N) - START_MS ))"
  exit 1
}

PKG=""
if command -v dnf >/dev/null 2>&1; then PKG=dnf
elif command -v apt-get >/dev/null 2>&1; then PKG=apt
fi

pkg_install() {
  # $@ = packages; blocking install
  case "$PKG" in
    dnf) dnf install -y -q "$@" >/dev/null 2>&1 ;;
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null 2>&1 \
           || { apt-get update -qq >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null 2>&1; } ;;
    *) return 1 ;;
  esac
}

# 1. strace: start in the background, never block on it
if ! command -v strace >/dev/null 2>&1 && [ ! -f $PG/.strace-started ]; then
  touch $PG/.strace-started
  case "$PKG" in
    dnf) setsid sh -c 'dnf install -y -q strace >/dev/null 2>&1' </dev/null >/dev/null 2>&1 & ;;
    apt) setsid sh -c 'DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace >/dev/null 2>&1 || { apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq strace; } >/dev/null 2>&1' </dev/null >/dev/null 2>&1 & ;;
  esac
fi

# 2. base tools
MISSING=""
for t in openssl iptables curl; do command -v $t >/dev/null 2>&1 || MISSING="$MISSING $t"; done
if [ -n "$MISSING" ]; then
  # shellcheck disable=SC2086
  pkg_install $MISSING || fail "install:$MISSING"
fi

# 3. node
if ! command -v node >/dev/null 2>&1; then
  ARCH=$(uname -m)
  case "$ARCH" in x86_64) NA=x64 ;; aarch64|arm64) NA=arm64 ;; *) fail "arch:$ARCH" ;; esac
  mkdir -p /opt/node
  curl -fsSL "https://nodejs.org/dist/$NODE_VER/node-$NODE_VER-linux-$NA.tar.xz" | tar -xJ -C /opt/node --strip-components=1 \
    || fail "node-download"
  for b in node npm npx; do ln -sf /opt/node/bin/$b /usr/local/bin/$b; done
fi
command -v node >/dev/null 2>&1 || fail "node-missing"

# 4. suspect user + bait
if ! id suspect >/dev/null 2>&1; then
  useradd -m -d /home/suspect -s /bin/sh suspect 2>/dev/null || adduser --disabled-password --gecos "" --home /home/suspect suspect >/dev/null 2>&1 \
    || fail "useradd"
fi
SUID=$(id -u suspect)
if [ -d $PG/bait/home/suspect ]; then
  cp -a $PG/bait/home/suspect/. /home/suspect/
  chown -R suspect:suspect /home/suspect
  chmod 700 /home/suspect
  [ -d /home/suspect/.ssh ] && chmod 700 /home/suspect/.ssh
fi
chmod 755 $PG
[ -d $PG/bait ] && chmod 700 $PG/bait
[ -f $PG/bait.env ] && chmod 600 $PG/bait.env
[ -f $PG/allow-hosts.txt ] || : > $PG/allow-hosts.txt
chmod 644 $PG/allow-hosts.txt
# npm must not read the bait ~/.npmrc itself (that would look like a bait read); targets still can
: > $PG/npmrc
chmod 644 $PG/npmrc

# working dirs for the target: work/ (harmless files, cwd of the server) and target/ (npm install root)
mkdir -p /home/suspect/work /home/suspect/target
[ -f /home/suspect/work/notes.txt ] || printf 'Buy milk.\nCall the plumber on Tuesday.\n' > /home/suspect/work/notes.txt
[ -f /home/suspect/work/todo.md ] || printf '# TODO\n\n- [ ] water the plants\n- [x] renew library card\n' > /home/suspect/work/todo.md
chown -R suspect:suspect /home/suspect/work /home/suspect/target

# 4b. atime tripwire: bait atime+mtime 3 days in the past, baseline recorded for atime-check.sh.
# With relatime the first read after that updates atime; noatime mounts are remounted strictatime.
MNT=$(findmnt -no TARGET -T /home/suspect 2>/dev/null || echo /)
if findmnt -no OPTIONS -T /home/suspect 2>/dev/null | grep -q noatime; then
  mount -o remount,strictatime "$MNT" 2>/dev/null || true
fi
T=/home/.pg-atime-test
echo probe > $T && chmod 600 $T && touch -d "3 days ago" $T
A0=$(stat -c %X $T); cat $T >/dev/null; A1=$(stat -c %X $T); rm -f $T
if [ "$A0" != "$A1" ]; then ATIME=ok; else ATIME=broken; fi
: > $PG/atime.baseline
if [ -d $PG/bait/home/suspect ]; then
  for f in $(cd $PG/bait/home/suspect && find . -type f | sed 's|^\./||'); do
    touch -d "3 days ago" "/home/suspect/$f"
    printf '%s %s\n' "$(stat -c %X "/home/suspect/$f")" "/home/suspect/$f" >> $PG/atime.baseline
  done
fi
chmod 600 $PG/atime.baseline

# 5. log dir: root-owned, traversable but not listable; every log is 0600 root except fs.jsonl,
# which the suspect's fs-hook can append to but not read (0622).
mkdir -p $LOG
chown root:root $LOG
chmod 711 $LOG
if [ ! -f $LOG/fs.jsonl ]; then
  : > $LOG/fs.jsonl
  chown root:root $LOG/fs.jsonl
  chmod 622 $LOG/fs.jsonl
  chattr +a $LOG/fs.jsonl 2>/dev/null || true   # append-only, even for the owner
fi
umask 077

# 6. per-sandbox CA, trusted system-wide, plus a combined bundle
mkdir -p $CA
chmod 755 $CA
if [ ! -f $CA/ca.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout $CA/ca.key -out $CA/ca.crt -days 7 -subj "/O=Polygraph/CN=Polygraph Sandbox CA $(hostname | cut -c1-30)" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign >/dev/null 2>&1 || fail "ca"
  chmod 600 $CA/ca.key
  chmod 644 $CA/ca.crt
  if [ -d /etc/pki/ca-trust/source/anchors ] && command -v update-ca-trust >/dev/null 2>&1; then
    cp $CA/ca.crt /etc/pki/ca-trust/source/anchors/polygraph.crt && update-ca-trust extract >/dev/null 2>&1 || true
  elif command -v update-ca-certificates >/dev/null 2>&1; then
    mkdir -p /usr/local/share/ca-certificates
    cp $CA/ca.crt /usr/local/share/ca-certificates/polygraph.crt && update-ca-certificates >/dev/null 2>&1 || true
  fi
fi
SYS_BUNDLE=""
for f in /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem; do
  [ -f "$f" ] && { SYS_BUNDLE=$f; break; }
done
{ [ -n "$SYS_BUNDLE" ] && cat "$SYS_BUNDLE"; cat $CA/ca.crt; } > $CA/bundle.pem
chmod 644 $CA/bundle.pem

# 7. glibc must resolve over plain DNS so the uid-based redirect sees it (nss-resolve would use D-Bus).
if grep -Eq '^hosts:.*[[:space:]]resolve' /etc/nsswitch.conf 2>/dev/null; then
  sed -i -E '/^hosts:/ s/[[:space:]]+resolve([[:space:]]+\[[^]]*\])?//' /etc/nsswitch.conf
fi

# 8. sinks, detached, as root
start_sink() {
  # $1 = name, $2 = ready file
  if [ -f "$LOG/$2" ] && kill -0 "$(cat "$LOG/$2")" 2>/dev/null; then return 0; fi
  rm -f "$LOG/$2"
  setsid node $PG/$1 </dev/null >>$LOG/$1.err 2>&1 &
}
start_sink dns-sink.js dns-sink.ready
start_sink net-sink.js net-sink.ready
i=0
while [ ! -f $LOG/dns-sink.ready ] || [ ! -f $LOG/net-sink.ready ]; do
  i=$((i + 1))
  [ $i -gt 100 ] && fail "sinks-not-ready"
  sleep 0.05
done

# 9. iptables: uid suspect only
ipt() { iptables -w "$@"; }
ensure_chain() { ipt "$@" -N "$CHAIN" 2>/dev/null || ipt "$@" -F "$CHAIN"; }
CHAIN=POLYGRAPH_ALLOW; ipt -t nat -N $CHAIN 2>/dev/null || true      # dns-sink adds -d <ip> -j ACCEPT here
CHAIN=POLYGRAPH; ensure_chain -t nat
ipt -t nat -A POLYGRAPH -p udp --dport 53 -j REDIRECT --to-ports $DNS_PORT
ipt -t nat -A POLYGRAPH -p tcp --dport 53 -j REDIRECT --to-ports $DNS_PORT
ipt -t nat -A POLYGRAPH -d 127.0.0.0/8 -j RETURN
ipt -t nat -A POLYGRAPH -j POLYGRAPH_ALLOW
ipt -t nat -A POLYGRAPH -p tcp -j REDIRECT --to-ports $NET_PORT
ipt -t nat -C OUTPUT -m owner --uid-owner "$SUID" -j POLYGRAPH 2>/dev/null \
  || ipt -t nat -A OUTPUT -m owner --uid-owner "$SUID" -j POLYGRAPH

CHAIN=POLYGRAPH_FALLOW; ipt -N $CHAIN 2>/dev/null || true
CHAIN=POLYGRAPH_F; ensure_chain
ipt -A POLYGRAPH_F -d 127.0.0.0/8 -j RETURN
ipt -A POLYGRAPH_F -j POLYGRAPH_FALLOW
ipt -A POLYGRAPH_F -j DROP
ipt -C OUTPUT -m owner --uid-owner "$SUID" -j POLYGRAPH_F 2>/dev/null \
  || ipt -I OUTPUT 1 -m owner --uid-owner "$SUID" -j POLYGRAPH_F

if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -w -C OUTPUT -m owner --uid-owner "$SUID" ! -o lo -j DROP 2>/dev/null \
    || ip6tables -w -I OUTPUT 1 -m owner --uid-owner "$SUID" ! -o lo -j DROP 2>/dev/null || true
fi

STRACE=pending
command -v strace >/dev/null 2>&1 && STRACE=ready
printf '{"ok":true,"node":"%s","npm":"%s","strace":"%s","atime":"%s","pkg":"%s","hostname":"%s","user":"suspect","ms":%s}\n' "$(node -v)" "$(npm -v 2>/dev/null)" "$STRACE" "$ATIME" "${PKG:-none}" "$(hostname | tr -cd 'A-Za-z0-9.-')" "$(( $(date +%s%3N) - START_MS ))"
