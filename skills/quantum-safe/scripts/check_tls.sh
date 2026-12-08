#!/usr/bin/env bash
# check_tls.sh - does a TLS endpoint negotiate hybrid post-quantum key exchange?
# Part of the `quantum-safe` agent skill. Read-only: opens TLS handshakes, sends no data.
# pqc-scan: ignore-file
#
# Usage: check_tls.sh HOST[:PORT] [--servername NAME] [--also-p384]
#   HOST may be a name, IPv4, or [IPv6]. PORT defaults to 443.
#   Set OPENSSL=/path/to/openssl to choose the binary (needs OpenSSL 3.5+).
#
# Checks:
#   1. default   - your OpenSSL's default offer; must prefer a PQ hybrid group
#   2. pq-only   - offer only X25519MLKEM768; does the server accept it?
#   3. classical - offer only X25519/P-256/P-384; do non-PQ clients still connect?
#   4. (--also-p384) offer only SecP384r1MLKEM1024 (CNSA 2.0 / FIPS hybrid)
#
# Exit: 0 PQ hybrid preferred & accepted and classical fallback works
#       1 PQ hybrid not preferred/accepted (or classical fallback broken)
#       2 usage / local OpenSSL too old
#       3 could not connect at all

set -u

usage() { sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

[ $# -ge 1 ] || usage
TARGET=""
SNI=""
SNI_EXPLICIT=0
ALSO_P384=0
while [ $# -gt 0 ]; do
  case "$1" in
    -h|--help) usage ;;
    --servername)
      [ $# -ge 2 ] && [ -n "${2:-}" ] || { echo "error: --servername requires an argument" >&2; usage; }
      SNI="$2"; SNI_EXPLICIT=1; shift 2 ;;
    --also-p384) ALSO_P384=1; shift ;;
    -*) echo "unknown option: $1" >&2; usage ;;
    *) TARGET="$1"; shift ;;
  esac
done
[ -n "$TARGET" ] || usage

# Parse HOST[:PORT], with [IPv6]:PORT support.
if [[ "$TARGET" =~ ^\[([0-9a-fA-F:.]+)\](:([0-9]+))?$ ]]; then
  HOST="${BASH_REMATCH[1]}"; PORT="${BASH_REMATCH[3]:-443}"; CONNECT="[$HOST]:$PORT"
elif [[ "$TARGET" =~ ^([^:/]+)(:([0-9]+))?$ ]]; then
  HOST="${BASH_REMATCH[1]}"; PORT="${BASH_REMATCH[3]:-443}"; CONNECT="$HOST:$PORT"
else
  echo "error: expected HOST[:PORT], got '$TARGET'" >&2; exit 2
fi

# RFC 6066 section 3 forbids IP literals in SNI; omit -servername for IP literals unless explicitly passed.
if [ "$SNI_EXPLICIT" -eq 0 ]; then
  if [[ "$HOST" =~ ^[0-9]+(\.[0-9]+){3}$ || "$HOST" == *:* ]]; then
    SNI=""
  else
    SNI="$HOST"
  fi
fi

# Find an OpenSSL >= 3.5 (LibreSSL, e.g. macOS /usr/bin/openssl, won't do).
pick_openssl() {
  local c
  for c in "${OPENSSL:-}" openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl \
           /opt/homebrew/bin/openssl /usr/local/bin/openssl /usr/bin/openssl; do
    [ -n "$c" ] || continue
    command -v "$c" >/dev/null 2>&1 || continue
    local v; v="$("$c" version 2>/dev/null)" || continue
    if [[ "$v" =~ ^OpenSSL\ ([0-9]+)\.([0-9]+) ]]; then
      local maj="${BASH_REMATCH[1]}" min="${BASH_REMATCH[2]}"
      if [ "$maj" -gt 3 ] || { [ "$maj" -eq 3 ] && [ "$min" -ge 5 ]; }; then
        echo "$c"; return 0
      fi
    fi
  done
  return 1
}

OSSL="$(pick_openssl)" || {
  echo "error: need OpenSSL 3.5+ (found: $(openssl version 2>/dev/null || echo none))." >&2
  echo "       macOS: brew install openssl@3 and set OPENSSL=\$(brew --prefix openssl@3)/bin/openssl" >&2
  exit 2
}

# Portable timeout (macOS has no `timeout` by default).
run_with_timeout() {
  if command -v timeout >/dev/null 2>&1; then timeout 15 "$@"
  elif command -v perl >/dev/null 2>&1; then perl -e 'alarm 15; exec @ARGV' -- "$@"
  else "$@"; fi
}

# handshake GROUPS -> prints "OK <group> <protocol>" or "FAIL <reason>"
handshake() {
  local groups="$1" out group proto
  local -a cmd=("$OSSL" s_client -connect "$CONNECT")
  if [ -n "$SNI" ]; then
    cmd+=(-servername "$SNI")
  fi
  if [ -n "$groups" ]; then
    cmd+=(-groups "$groups")
  fi
  cmd+=(-brief)
  out="$(run_with_timeout "${cmd[@]}" </dev/null 2>&1)"
  proto="$(printf '%s\n' "$out" | sed -n 's/^Protocol version: *//p' | head -n1)"
  group="$(printf '%s\n' "$out" | sed -n 's/^Negotiated TLS1.3 group: *//p' | head -n1)"
  [ -n "$group" ] || group="$(printf '%s\n' "$out" | sed -En 's/^(Server|Peer) Temp Key: *ECDH, *([^, ]+).*/\2/p' | head -n1)"
  [ -n "$group" ] || group="$(printf '%s\n' "$out" | sed -En 's/^(Server|Peer) Temp Key: *([^,]+).*/\2/p' | head -n1)"
  if [ -n "$proto" ]; then
    echo "OK ${group:-unknown} $proto"
  else
    local reason
    reason="$(printf '%s\n' "$out" | grep -Eim1 'alert|error|refused|timed out|unknown|no route|handshake failure' \
              | sed 's/^[0-9A-F]*:error:[^:]*:[^:]*:[^:]*://' | cut -c1-140)"
    echo "FAIL ${reason:-no handshake}"
  fi
}

printf 'Target: %s (SNI %s)   OpenSSL: %s\n\n' "$CONNECT" "${SNI:-none}" "$("$OSSL" version | cut -d' ' -f1-2)"

R_DEFAULT="$(handshake "")"
R_PQ="$(handshake "X25519MLKEM768")"
R_CLASSIC="$(handshake "X25519:P-256:P-384")"
R_P384=""

printf '%-11s %s\n' "default:" "${R_DEFAULT}"
printf '%-11s %s\n' "pq-only:" "${R_PQ}"
printf '%-11s %s\n' "classical:" "${R_CLASSIC}"
if [ "$ALSO_P384" -eq 1 ]; then
  R_P384="$(handshake "SecP384r1MLKEM1024")"
  printf '%-11s %s\n' "p384-pq:" "${R_P384}"
fi
echo

if [[ "$R_DEFAULT" == FAIL* && "$R_PQ" == FAIL* && "$R_CLASSIC" == FAIL* ]] \
   && { [ "$ALSO_P384" -eq 0 ] || [[ "$R_P384" == FAIL* ]]; }; then
  echo "RESULT: could not complete any TLS handshake with $CONNECT."
  exit 3
fi

PQ_ACCEPTED=0
if [[ "$R_PQ" == OK* && "$R_PQ" == *MLKEM* ]]; then
  PQ_ACCEPTED=1
elif [ "$ALSO_P384" -eq 1 ] && [[ "$R_P384" == OK* && "$R_P384" == *MLKEM* ]]; then
  PQ_ACCEPTED=1
fi

DEFAULT_PQ=0
if [[ "$R_DEFAULT" == OK* && "$R_DEFAULT" == *MLKEM* ]]; then
  DEFAULT_PQ=1
fi

if [ "$PQ_ACCEPTED" -eq 1 ]; then
  if [ "$DEFAULT_PQ" -ne 1 ]; then
    echo "RESULT: FAIL - server accepts PQ only when forced, but default handshake negotiated classical ($R_DEFAULT)."
    echo "        Put X25519MLKEM768 (or SecP384r1MLKEM1024) first in server group priority (see references/infrastructure.md)."
    exit 1
  fi
  if [[ "$R_CLASSIC" == OK* ]]; then
    echo "RESULT: PASS - hybrid post-quantum key exchange preferred and accepted; classical clients still connect."
    exit 0
  fi
  echo "RESULT: WARN - PQ accepted, but classical-only clients FAIL. Keep a classical fallback group unless every client is PQ-capable."
  exit 1
fi
echo "RESULT: FAIL - server did not accept a hybrid ML-KEM group. Upgrade its TLS library (OpenSSL 3.5+/BoringSSL/AWS-LC/Go 1.24+/JDK 25.0.5+/27)"
echo "        and put X25519MLKEM768 (or SecP384r1MLKEM1024 for CNSA 2.0) first in its group list (see references/infrastructure.md)."
exit 1
