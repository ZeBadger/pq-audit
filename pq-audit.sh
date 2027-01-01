#!/usr/bin/env bash
#
# pq-audit: a read-only audit of how ready a Linux server is for the move
# away from classical public-key cryptography (RSA, elliptic curves) to
# hybrid post-quantum key exchange (ML-KEM).
#
# It changes nothing: no installs, no config edits, no restarts. It reads
# configuration (on the host and inside Docker containers), runs TLS and SSH
# handshakes against this host's own services, and, unless --no-net, looks up
# DNS records. It never prints private keys, pre-shared keys or passwords.
#
# Run `pq-audit.sh --help` for options.

VERSION="2.2.0"
set -uo pipefail
umask 077

usage() { cat <<'EOF'
pq-audit 2.2.0 - read-only post-quantum readiness audit for Linux servers

Usage: sudo ./pq-audit.sh [options]

Finds what runs on the host and in its Docker containers (nginx/OpenResty,
Apache httpd, MariaDB/MySQL, PHP, WireGuard, OpenSSH, certbot) and checks:
  1 libs   crypto libraries: can they do hybrid ML-KEM key exchange?
  2 ssh    OpenSSH key exchange (live test), host keys, CA keys, login keys
           (authorized_keys and private), host keys saved in known_hosts
  3 vpn    WireGuard pre-shared keys, OpenVPN hybrid TLS and tls-crypt, IPsec
           proposals, others
  4 web    nginx and Apache TLS settings: protocols, group list, the "colon trap"
  5 certs  certificate key types, CA chain, expiry, certbot renewal settings
  6 tls    live handshakes per site: hybrid?, downgrade, static RSA, old
           Diffie-Hellman, TLS 1.0/1.1
  7 db     MariaDB/MySQL exposure and TLS
  8 app    application code: disabled TLS checks, JWT algorithms, weak RSA keys
  9 dns    DKIM key sizes and DNSSEC algorithms

Severity: RISK = fix first, WARN = plan it, OK = fine. "Not checked" lines
say what pq-audit couldn't look at (and why), so a missing service and an
uninspected one never look the same.
Tags: [KEX] key exchange - protects traffic that could be recorded now and
            decrypted later, so it matters today
      [SIG] signatures and identity (certificates, host and login keys) -
            matter at the time of an attack
      [CFG] general configuration

Options:
  --probe HOST[:PORT]  also probe this TLS endpoint (repeatable)
  --sites N            probe at most N sites found in nginx/Apache (default 20, 0 = none)
  --web LIST           nginx/OpenResty to audit: host, none, or container names
  --apache LIST        Apache httpd to audit: host, none, or container names
  --db LIST            databases to audit: host, none, or container names
  --php LIST           PHP runtimes to audit: host, none, or container names
  --wg LIST            WireGuard: host, none, or container names
  --no-docker          don't look inside Docker containers
  --cert-dir DIR       also scan DIR for certificates (repeatable)
  --app-dir DIR        also scan DIR for application code (repeatable)
  --domains LIST       domains for DKIM/DNSSEC (default: derived from site names)
  --selectors LIST     DKIM selectors to try (default: common ones)
  --only LIST          run only these sections, e.g. --only ssh,tls
                       (names: libs ssh vpn web certs tls db app dns)
  --skip LIST          skip these sections
  --no-net             no network: skip live handshakes and DNS lookups
  --report FILE        also write a plain-text report to FILE
  --json FILE          also write the findings as JSON to FILE
  -q, --quiet          print only the summary
  --ascii | --unicode  symbols and boxes (default: from the locale)
  --color | --no-color colours (default: on for a terminal; honours NO_COLOR)
  -h, --help           this help
  --version            print the version

Database queries are optional. Set DB_USER and MYSQL_PWD in the environment
(never on the command line). As root on the host, socket login is tried.

Side effects: none, apart from what any client leaves behind. The SSH test
makes two connections to 127.0.0.1 that stop before logging in (sshd logs
them), and the TLS tests make a few handshakes per site. Temporary files go
in a private directory under $TMPDIR (or /tmp) and are removed on exit.

Run as root for the full picture (sshd -T, nginx -T, WireGuard, Docker).
Exit status: 0 nothing above OK, 1 warnings, 2 risks, 64 bad usage.
EOF
}

# ---------------------------------------------------------------------------
# options
# ---------------------------------------------------------------------------
PROBES=(); EXTRA_CERT_DIRS=(); APP_DIRS=()
DOMAINS=""; SELECTORS="default,google,selector1,selector2,k1,k2,mail,dkim,s1,s2,smtp"
MAX_SITES=20; REPORT=""; JSON=""; NO_NET=0; NO_DOCKER=0; QUIET=0
COLOR=auto; CHARSET=auto
WEB_SEL=""; APACHE_SEL=""; DB_SEL=""; PHP_SEL=""; WG_SEL=""; ONLY=""; SKIP=""

die_usage() { printf 'pq-audit: %s\n' "$1" >&2; printf "Try 'pq-audit.sh --help'.\n" >&2; exit 64; }
need() { [ $# -ge 2 ] && [ -n "$2" ] || die_usage "$1 needs a value"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --probe)     need "$@"; PROBES+=("$2"); shift 2 ;;
    --sites)     need "$@"; MAX_SITES="$2"; shift 2 ;;
    --web)       need "$@"; WEB_SEL="$2"; shift 2 ;;
    --apache)    need "$@"; APACHE_SEL="$2"; shift 2 ;;
    --db)        need "$@"; DB_SEL="$2"; shift 2 ;;
    --php)       need "$@"; PHP_SEL="$2"; shift 2 ;;
    --wg)        need "$@"; WG_SEL="$2"; shift 2 ;;
    --no-docker) NO_DOCKER=1; shift ;;
    --cert-dir)  need "$@"; EXTRA_CERT_DIRS+=("$2"); shift 2 ;;
    --app-dir)   need "$@"; APP_DIRS+=("$2"); shift 2 ;;
    --domains)   need "$@"; DOMAINS="$2"; shift 2 ;;
    --selectors) need "$@"; SELECTORS="$2"; shift 2 ;;
    --only)      need "$@"; ONLY=",$2,"; shift 2 ;;
    --skip)      need "$@"; SKIP=",$2,"; shift 2 ;;
    --no-net)    NO_NET=1; shift ;;
    --report)    need "$@"; REPORT="$2"; shift 2 ;;
    --json)      need "$@"; JSON="$2"; shift 2 ;;
    -q|--quiet)  QUIET=1; shift ;;
    --ascii)     CHARSET=ascii; shift ;;
    --unicode)   CHARSET=unicode; shift ;;
    --color|--colour)       COLOR=always; shift ;;
    --no-color|--no-colour) COLOR=never; shift ;;
    -h|--help)   usage; exit 0 ;;
    --version)   printf 'pq-audit %s\n' "$VERSION"; exit 0 ;;
    *) die_usage "unknown option: $1" ;;
  esac
done
case "$MAX_SITES" in ''|*[!0-9]*) die_usage "--sites needs a number" ;; esac
SECTIONS="libs ssh vpn web certs tls db app dns"
check_sections() { # OPTION ",LIST,"
  local s
  IFS=',' read -r -a _secs <<< "$2"
  for s in ${_secs[@]+"${_secs[@]}"}; do
    [ -z "$s" ] && continue
    [[ " $SECTIONS " == *" $s "* ]] || die_usage "$1: unknown section '$s' (sections: ${SECTIONS// /, })"
  done
}
[ -n "$ONLY" ] && check_sections --only "$ONLY"
[ -n "$SKIP" ] && check_sections --skip "$SKIP"
[ "${BASH_VERSINFO[0]}" -ge 4 ] || { echo "pq-audit needs bash 4 or later" >&2; exit 64; }

if [ -n "$REPORT" ]; then : > "$REPORT" 2>/dev/null || die_usage "cannot write $REPORT"; fi
if [ -n "$JSON" ];   then : > "$JSON"   2>/dev/null || die_usage "cannot write $JSON"; fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/pq-audit.XXXXXX") || { echo "pq-audit: cannot create a temporary directory" >&2; exit 1; }
cleanup() { rm -rf "$TMP"; [ "${SPIN:-0}" = 1 ] && printf '\r\033[K'; }
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---------------------------------------------------------------------------
# presentation
# ---------------------------------------------------------------------------
if [ "$CHARSET" = auto ]; then
  case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) CHARSET=unicode ;; *) CHARSET=ascii ;; esac
fi
if [ "$CHARSET" = unicode ]; then
  case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
    *[Uu][Tt][Ff]-8*|*[Uu][Tt][Ff]8*) : ;;
    *) for l in C.UTF-8 C.utf8 en_US.UTF-8; do
         if locale -a 2>/dev/null | grep -cix "$l" >/dev/null; then export LC_ALL="$l"; break; fi
       done ;;
  esac
fi
if [ "$COLOR" = auto ]; then
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then COLOR=always; else COLOR=never; fi
fi

if [ "$CHARSET" = unicode ]; then
  S_OK="✔"; S_WARN="▲"; S_RISK="✖"; S_INFO="·"; S_SKIP="–"
  B_TL="╭"; B_TR="╮"; B_BL="╰"; B_BR="╯"; B_H="─"; B_V="│"; B_ML="├"; B_MR="┤"; B_HEAVY="━"
  BAR_FULL="█"; BAR_EMPTY="░"; SPF=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏); MID="·"; TIMES="×"
else
  S_OK="+"; S_WARN="!"; S_RISK="X"; S_INFO="-"; S_SKIP="-"
  B_TL="+"; B_TR="+"; B_BL="+"; B_BR="+"; B_H="-"; B_V="|"; B_ML="+"; B_MR="+"; B_HEAVY="="
  BAR_FULL="#"; BAR_EMPTY="."; SPF=('|' '/' '-' '\'); MID="-"; TIMES="x"
fi
if [ "$COLOR" = always ]; then
  C_B=$'\033[1m'; C_DIM=$'\033[2m'; C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_RISK=$'\033[31m'
  C_ACC=$'\033[36m'; C_RST=$'\033[0m'
else
  C_B=""; C_DIM=""; C_OK=""; C_WARN=""; C_RISK=""; C_ACC=""; C_RST=""
fi
W=$(tput cols 2>/dev/null || echo 80); case "$W" in ''|*[!0-9]*) W=80 ;; esac
[ "$W" -gt 96 ] && W=96; [ "$W" -lt 60 ] && W=60
SPIN=0; [ -t 1 ] && [ "$QUIET" = 0 ] && SPIN=1

rep() { local s="" i; for ((i=0; i<$2; i++)); do s+="$1"; done; printf '%s' "$s"; }
# _p COLOURED PLAIN: print to the terminal (unless quiet) and to the report
_p() {
  [ "$QUIET" = 1 ] || printf '%s\n' "$1"
  [ -n "$REPORT" ] && printf '%s\n' "$2" >> "$REPORT"
  return 0
}
# _s: summary output, printed even when quiet
_s() { printf '%s\n' "$1"; [ -n "$REPORT" ] && printf '%s\n' "$2" >> "$REPORT"; return 0; }

box_top()    { local t=" $1 "; local f=$(( W - 3 - ${#t} )); [ $f -lt 0 ] && f=0
               _s "${C_ACC}${B_TL}${B_H}${C_RST}${C_B}${t}${C_RST}${C_ACC}$(rep "$B_H" $f)${B_TR}${C_RST}" "${B_TL}${B_H}${t}$(rep "$B_H" $f)${B_TR}"; }
box_sep()    { _s "${C_ACC}${B_ML}$(rep "$B_H" $((W-2)))${B_MR}${C_RST}" "${B_ML}$(rep "$B_H" $((W-2)))${B_MR}"; }
box_bottom() { _s "${C_ACC}${B_BL}$(rep "$B_H" $((W-2)))${B_BR}${C_RST}" "${B_BL}$(rep "$B_H" $((W-2)))${B_BR}"; }
# box_row COLOURED PLAIN: pads using the plain text's length
box_row() {
  local plain="$2" col="$1" pad
  if [ ${#plain} -gt $((W-4)) ]; then plain="${plain:0:$((W-5))}~"; col="$plain"; fi
  pad=$(( W - 4 - ${#plain} ))
  _s "${C_ACC}${B_V}${C_RST} ${col}$(rep ' ' $pad) ${C_ACC}${B_V}${C_RST}" "${B_V} ${plain}$(rep ' ' $pad) ${B_V}"
}

# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------
TOTAL=9; CUR_SEC=0
declare -a F_SEC=() F_SEV=() F_TAG=() F_MSG=() A_SEV=() A_TAG=() A_MSG=()
declare -A SEC_TITLE=() SEC_OK=() SEC_WARN=() SEC_RISK=() SEC_RAN=() SEC_NC=()
declare -a NC_SEC=() NC_MSG=()

finding() { # SEV TAG MESSAGE [ACTION]
  local sev=$1 tag=$2 msg=$3 act=${4:-} sym col
  F_SEC+=("$CUR_SEC"); F_SEV+=("$sev"); F_TAG+=("$tag"); F_MSG+=("$msg")
  case $sev in
    OK)   sym=$S_OK;   col=$C_OK;   SEC_OK[$CUR_SEC]=$(( ${SEC_OK[$CUR_SEC]:-0} + 1 )) ;;
    WARN) sym=$S_WARN; col=$C_WARN; SEC_WARN[$CUR_SEC]=$(( ${SEC_WARN[$CUR_SEC]:-0} + 1 )) ;;
    RISK) sym=$S_RISK; col=$C_RISK; SEC_RISK[$CUR_SEC]=$(( ${SEC_RISK[$CUR_SEC]:-0} + 1 )) ;;
  esac
  _p "  ${col}${sym}${C_RST} ${C_DIM}[${tag}]${C_RST} ${msg}" "  ${sym} [${tag}] ${msg}"
  if [ -n "$act" ]; then A_SEV+=("$sev"); A_TAG+=("$tag"); A_MSG+=("$act"); fi
  return 0
}
ok()   { finding OK "$@"; }
warn() { finding WARN "$@"; }
risk() { finding RISK "$@"; }
info()   { _p "  ${C_DIM}${S_INFO}${C_RST} $*" "  ${S_INFO} $*"; }
# notchecked MESSAGE: something pq-audit could not inspect (not a pass, not a fail)
notchecked() {
  NC_SEC+=("$CUR_SEC"); NC_MSG+=("$*"); SEC_NC[$CUR_SEC]=$(( ${SEC_NC[$CUR_SEC]:-0} + 1 ))
  _p "  ${C_WARN}${S_SKIP}${C_RST} ${C_DIM}not checked:${C_RST} $*" "  ${S_SKIP} not checked: $*"
}
detail() { _p "        ${C_DIM}$*${C_RST}" "        $*"; }
sub()    { _p "    ${C_B}$*${C_RST}" "    $*"; }

section() { # NUM KEY TITLE
  CUR_SEC=$1; SEC_TITLE[$1]=$3; SEC_RAN[$1]=1
  local head="[$1/$TOTAL] $3" f
  f=$(( W - ${#head} - 4 )); [ $f -lt 2 ] && f=2
  _p "" ""
  _p "${C_ACC}${B_HEAVY}${B_HEAVY}${C_RST} ${C_B}${head}${C_RST} ${C_ACC}$(rep "$B_HEAVY" $f)${C_RST}" "${B_HEAVY}${B_HEAVY} ${head} $(rep "$B_HEAVY" $f)"
}
want() { # KEY: should this section run?
  [ -n "$ONLY" ] && [[ "$ONLY" != *",$1,"* ]] && return 1
  [[ "$SKIP" == *",$1,"* ]] && return 1
  return 0
}

# capture OUTFILE LABEL CMD...: run CMD with a spinner on a terminal
capture() {
  local out=$1 label=$2 pid i=0 rc; shift 2
  if [ "$SPIN" = 1 ]; then
    [ ${#label} -gt $((W-8)) ] && label="${label:0:$((W-9))}~"
    ( "$@" ) >"$out" 2>&1 </dev/null &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
      printf '\r  %s%s%s %s' "$C_ACC" "${SPF[i % ${#SPF[@]}]}" "$C_RST" "$label"
      i=$((i+1)); sleep 0.08
    done
    wait "$pid"; rc=$?
    printf '\r\033[K'
  else
    ( "$@" ) >"$out" 2>&1 </dev/null; rc=$?
  fi
  # some tools (OpenSSH's debug output) end lines with \r\n: a stray \r in a
  # message sends the terminal cursor back to the start of the line
  if grep -q $'\r' "$out" 2>/dev/null; then tr -d '\r' < "$out" > "$out.cr" && mv "$out.cr" "$out"; fi
  return $rc
}

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }
# Note: with pipefail, "cmd | grep -q" can fail at random: grep -q stops at the
# first match and cmd dies of SIGPIPE. Use "grep -c ... >/dev/null" in pipes.
tmo()  { local t=$1; shift; if have timeout; then timeout "$t" "$@" </dev/null; else "$@" </dev/null; fi; }
IS_ROOT=0; [ "$(id -u)" -eq 0 ] && IS_ROOT=1
ver_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" = "$2" ]; }   # ver_ge A B: A >= B
join_by() { local d=$1 out="" x; shift; for x in "$@"; do out+="${out:+$d}$x"; done; printf '%s' "$out"; }
uniq_lines() { awk 'NF && !seen[$0]++'; }

DOCKER=0; CONTAINERS=()
if [ "$NO_DOCKER" = 0 ] && have docker && tmo 10 docker ps >/dev/null 2>&1; then
  DOCKER=1
  mapfile -t CONTAINERS < <(tmo 10 docker ps --format '{{.Names}}|{{.Image}}' 2>/dev/null)
fi
# where: "host" or a container name
cx()   { local t=$1; shift; if [ "$t" = host ]; then tmo 60 "$@"; else tmo 60 docker exec "$t" "$@"; fi; }
cxsh() { cx "$1" sh -c "$2"; }
where_label() { [ "$1" = host ] && printf 'host' || printf 'container %s' "$1"; }

match_containers() { # REGEX
  local c lc
  for c in ${CONTAINERS[@]+"${CONTAINERS[@]}"}; do
    lc=${c,,}
    [[ $lc =~ $1 ]] && printf '%s\n' "${c%%|*}"
  done
}
# containers that are running one of these programs, found through the
# process list: each process's cgroup names the container it lives in, so
# this works whatever the container or its image is called
declare -A CID_NAME=()
if [ "$DOCKER" = 1 ]; then
  while read -r _id _name; do CID_NAME[$_id]=$_name; done < <(tmo 10 docker ps --no-trunc --format '{{.ID}} {{.Names}}' 2>/dev/null)
fi
containers_running() { # PROGRAM...
  [ "$DOCKER" = 1 ] || return 0
  local n pid id
  for n in "$@"; do
    # a name starting with ^ is a pattern (php-fpm8.4, php-fpm...), otherwise exact
    for pid in $(if [ "${n:0:1}" = '^' ]; then pgrep "$n"; else pgrep -x "$n"; fi 2>/dev/null); do
      id=$(grep -oE '[0-9a-f]{64}' "/proc/$pid/cgroup" 2>/dev/null | head -1)
      [ -n "$id" ] && [ -n "${CID_NAME[$id]:-}" ] && printf '%s\n' "${CID_NAME[$id]}"
    done
  done
}
# pick_targets SELECTION REGEX HOSTTEST [PROGRAM...]: prints targets, one per line
pick_targets() {
  local sel=$1 re=$2 hosttest=$3 t; shift 3
  if [ -n "$sel" ]; then
    IFS=',' read -r -a _ts <<< "$sel"
    for t in "${_ts[@]}"; do [ "$t" = none ] || [ -z "$t" ] || printf '%s\n' "$t"; done
    return
  fi
  if $hosttest; then echo host; fi
  [ "$DOCKER" = 1 ] && match_containers "$re"
  [ $# -gt 0 ] && containers_running "$@"
  return 0
}
# a process of this host, not of a container whose processes we can also see
host_proc() { # NAME...
  local n pid
  for n in "$@"; do
    for pid in $(pgrep -x "$n" 2>/dev/null); do
      grep -qE 'docker|containerd|kubepods|libpod|/lxc/|lxc\.payload' "/proc/$pid/cgroup" 2>/dev/null || return 0
    done
  done
  return 1
}
host_has_nginx() { { have nginx || have openresty; } && host_proc nginx openresty; }
host_has_db()    { host_proc mariadbd mysqld; }
host_has_apache() { { have apache2ctl || have apachectl || have httpd; } && host_proc apache2 httpd; }
# the Apache control program in a target, if any
APACHE_BIN_SH='for b in apache2ctl apachectl httpd; do command -v $b >/dev/null 2>&1 && { echo $b; exit 0; }; done; exit 1'
host_has_php()   { have php; }
host_has_wg()    { have wg && [ -n "$(tmo 5 wg show interfaces 2>/dev/null)" ]; }

container_mounts() { # NAME: lines "source|destination"
  tmo 10 docker inspect -f '{{range .Mounts}}{{.Source}}|{{.Destination}}{{"\n"}}{{end}}' "$1" 2>/dev/null | awk 'NF'
}
container_ip() { tmo 10 docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$1" 2>/dev/null | awk '{print $1}'; }

# Grade a key. Sets G_SEV (OK/WARN/RISK/INFO) and G_LABEL.
grade_key() { # FAMILY BITS   (FAMILY: RSA EC ED25519 ED448 DSA SK-ECDSA SK-ED25519 MLDSA ...)
  local fam=${1^^} bits=${2:-0}
  case "$bits" in ''|*[!0-9]*) bits=0 ;; esac
  case "$fam" in
    *MLDSA*|*ML-DSA*|*SLH-DSA*)
          local lvl; lvl=$(grep -oE '(ML-?DSA-?)[0-9]+' <<<"$fam" | grep -oE '[0-9]+$' | head -1)
          case "$fam" in
            *SLH-DSA*) G_LABEL="SLH-DSA (post-quantum)" ;;
            *25519*)   G_LABEL="ML-DSA-${lvl:-?} + Ed25519 (hybrid post-quantum)" ;;
            *P384*)    G_LABEL="ML-DSA-${lvl:-?} + ECDSA P-384 (hybrid post-quantum)" ;;
            *)         G_LABEL="ML-DSA-${lvl:-?} (post-quantum)" ;;
          esac
          G_SEV=OK
          # the pre-10.6 experimental names (…@openssh.com) are gone from OpenSSH 10.6
          case "$fam" in *@OPENSSH.COM*) G_LABEL="$G_LABEL, experimental pre-10.6 type"; G_SEV=WARN ;; esac ;;
    RSA*) G_LABEL="RSA-$bits"
          if   [ "$bits" -lt 2048 ]; then G_SEV=RISK
          elif [ "$bits" -lt 3072 ]; then G_SEV=WARN
          else G_SEV=OK; fi ;;
    EC*|ID-ECPUBLICKEY|ECDSA)
          case "$bits" in
            256) G_LABEL="ECDSA P-256"; G_SEV=WARN ;;
            384) G_LABEL="ECDSA P-384"; G_SEV=OK ;;
            521) G_LABEL="ECDSA P-521"; G_SEV=OK ;;
            *)   G_LABEL="EC-$bits"; G_SEV=WARN ;;
          esac ;;
    ED25519) G_LABEL="Ed25519"; G_SEV=WARN ;;
    ED448)   G_LABEL="Ed448"; G_SEV=OK ;;
    DSA*)    G_LABEL="DSA-$bits"; G_SEV=RISK ;;
    SK-ECDSA*|ECDSA-SK) G_LABEL="ECDSA P-256 security key"; G_SEV=WARN ;;
    SK-ED25519*|ED25519-SK) G_LABEL="Ed25519 security key"; G_SEV=WARN ;;
    *) G_LABEL="${1:-unknown} ${bits}"; G_SEV=WARN ;;
  esac
}

# Parse one PEM certificate. Sets CI_FAM CI_BITS CI_SIG CI_DAYS CI_CN CI_ISS CI_FP
cert_info() {
  local f=$1 txt end
  CI_FAM=""; CI_BITS=""; CI_SIG=""; CI_DAYS=""; CI_CN=""; CI_ISS=""; CI_FP=""
  txt=$(tmo 10 openssl x509 -in "$f" -noout -text 2>/dev/null) || return 1
  [ -n "$txt" ] || return 1
  CI_FAM=$(sed -n 's/^ *Public Key Algorithm: *//p' <<<"$txt" | head -1)
  case "$CI_FAM" in rsaEncryption|RSA*) CI_FAM=RSA ;; id-ecPublicKey) CI_FAM=EC ;; ED25519) CI_FAM=ED25519 ;; ED448) CI_FAM=ED448 ;; esac
  CI_BITS=$(sed -n 's/^ *Public-Key: *(\([0-9]*\) bit.*/\1/p' <<<"$txt" | head -1)
  [ "$CI_FAM" = ED25519 ] && CI_BITS=256
  CI_SIG=$(sed -n 's/^ *Signature Algorithm: *//p' <<<"$txt" | head -1)
  CI_CN=$(tmo 10 openssl x509 -in "$f" -noout -subject -nameopt RFC2253 2>/dev/null | sed -n 's/.*CN=\([^,]*\).*/\1/p')
  CI_ISS=$(tmo 10 openssl x509 -in "$f" -noout -issuer -nameopt RFC2253 2>/dev/null | sed -n 's/.*CN=\([^,]*\).*/\1/p')
  CI_FP=$(tmo 10 openssl x509 -in "$f" -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//')
  end=$(tmo 10 openssl x509 -in "$f" -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
  if [ -n "$end" ] && end=$(date -d "$end" +%s 2>/dev/null); then CI_DAYS=$(( (end - $(date +%s)) / 86400 )); fi
  return 0
}
split_pem() { # FILE PREFIX: writes PREFIX1.pem PREFIX2.pem ... ; prints the count
  awk -v p="$2" '/-----BEGIN CERTIFICATE-----/{n++; f=p n ".pem"} n && f {print > f} /-----END CERTIFICATE-----/{close(f); f=""} END{print n+0}' "$1"
}

# group names -> canonical
canon_group() {
  local g=${1#\*}; g=${g#\?}; g=${g#-}
  case "${g,,}" in
    x25519mlkem768) echo X25519MLKEM768 ;; secp256r1mlkem768) echo SecP256r1MLKEM768 ;;
    secp384r1mlkem1024) echo SecP384r1MLKEM1024 ;; mlkem512|mlkem768|mlkem1024) echo "${g^^}" ;;
    x25519) echo X25519 ;; x448) echo X448 ;;
    prime256v1|secp256r1|p-256) echo P-256 ;; secp384r1|p-384) echo P-384 ;; secp521r1|p-521) echo P-521 ;;
    *) echo "$g" ;;
  esac
}
is_pq_group() { case "$1" in *MLKEM*) return 0 ;; *) return 1 ;; esac; }
# group from s_client output: "Negotiated TLS1.3 group: X" or "Peer Temp Key: ECDH, prime256v1, 256 bits"
neg_group() {
  local g; g=$(sed -n 's/^Negotiated TLS1\.3 group: *//p' "$1" | head -1)
  if [ -z "$g" ]; then
    g=$(sed -n 's/^\(Peer\|Server\) Temp Key: *//p' "$1" | head -1)
    case "$g" in ECDH,*|DH,*) g=$(cut -d, -f2 <<<"$g" | tr -d ' ') ;; *) g=${g%%,*} ;; esac
  fi
  [ -n "$g" ] && canon_group "$g"
}

# ---------------------------------------------------------------------------
# discovery
# ---------------------------------------------------------------------------
mapfile -t WEB_T < <(pick_targets "$WEB_SEL" '(^|[/|_-])(nginx|openresty|swag)|nginx-proxy-manager|jc21' host_has_nginx nginx openresty | uniq_lines)
mapfile -t APACHE_T < <(pick_targets "$APACHE_SEL" '(^|[/|_:-])(httpd|apache)|wordpress|php|nextcloud|drupal|joomla' host_has_apache apache2 httpd | uniq_lines |
  while read -r t; do [ "$t" = host ] && { echo host; continue; }; [ -n "$APACHE_SEL" ] && { echo "$t"; continue; }
    cx "$t" sh -c "$APACHE_BIN_SH" >/dev/null 2>&1 && echo "$t"; done)
mapfile -t DB_T  < <( { pick_targets "$DB_SEL"  'mariadb|mysql|percona' host_has_db | grep -viE 'exporter|admin|backup'
                         [ -z "$DB_SEL" ] && containers_running mariadbd mysqld; } | uniq_lines)
mapfile -t PHP_T < <(pick_targets "$PHP_SEL" '(^|[/|_-])php|wordpress' host_has_php '^php(-fpm)?[0-9.]*$' | grep -viE 'phpmyadmin' | uniq_lines)
mapfile -t WG_T  < <(pick_targets "$WG_SEL"  'wg-easy|wireguard|wgdashboard|wg-portal' host_has_wg | uniq_lines)

HOST_OSSL=""; HOST_OSSL_V=""; HOST_HYBRID=0
if have openssl; then
  HOST_OSSL=$(openssl version 2>/dev/null)
  HOST_OSSL_V=$(sed -n 's/^OpenSSL \([0-9][0-9.]*\).*/\1/p' <<<"$HOST_OSSL")
  openssl list -tls-groups -tls1_3 2>/dev/null | tr ':' '\n' | grep -cx X25519MLKEM768 >/dev/null && HOST_HYBRID=1
fi

declare -A LIB_HYBRID=()   # per web target: 1 = library can do hybrid, 0 = no, "" = unknown
declare -A LIB_VER=()      # per web target: OpenSSL version, if known
declare -A APACHE_SSL=()   # per Apache target: 1 = mod_ssl loaded, 0 = not
SITES=()                   # "target|port|name|cert|key"

# ---------------------------------------------------------------------------
# banner
# ---------------------------------------------------------------------------
HOSTNAME_S=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo unknown)
OS_S="Linux"; [ -r /etc/os-release ] && OS_S=$(. /etc/os-release; printf '%s' "${PRETTY_NAME:-Linux}")
NOW_S=$(date -u '+%Y-%m-%d %H:%M UTC')
fmt_list() { [ $# -eq 0 ] && { printf -- '-'; return; }; local o="" x; for x in "$@"; do [ "$x" = host ] && o+="host, " || o+="$x, "; done; printf '%s' "${o%, }"; }

if [ "$QUIET" = 0 ] || [ -n "$REPORT" ]; then
  _ban() { local p="$1"; local pad=$(( W - 4 - ${#p} )); [ $pad -lt 0 ] && pad=0
           _p "${C_ACC}${B_V}${C_RST} $2$(rep ' ' $pad) ${C_ACC}${B_V}${C_RST}" "${B_V} ${p}$(rep ' ' $pad) ${B_V}"; }
  _p "${C_ACC}${B_TL}$(rep "$B_H" $((W-2)))${B_TR}${C_RST}" "${B_TL}$(rep "$B_H" $((W-2)))${B_TR}"
  t1="pq-audit $VERSION  $MID  post-quantum readiness audit  $MID  read-only"
  _ban "$t1" "${C_B}pq-audit $VERSION${C_RST}  $MID  post-quantum readiness audit  $MID  ${C_DIM}read-only${C_RST}"
  t2="host  $HOSTNAME_S  $MID  $OS_S"; _ban "$t2" "$t2"
  t3="user  $(id -un)$( [ $IS_ROOT = 1 ] || printf ' (not root: partial)')  $MID  docker: $( [ $DOCKER = 1 ] && printf '%s containers' "${#CONTAINERS[@]}" || printf 'no')  $MID  $NOW_S"
  _ban "$t3" "$t3"
  _p "${C_ACC}${B_ML}$(rep "$B_H" $((W-2)))${B_MR}${C_RST}" "${B_ML}$(rep "$B_H" $((W-2)))${B_MR}"
  t4="found  nginx: $(fmt_list ${WEB_T[@]+"${WEB_T[@]}"})  $MID  apache: $(fmt_list ${APACHE_T[@]+"${APACHE_T[@]}"})  $MID  db: $(fmt_list ${DB_T[@]+"${DB_T[@]}"})"; _ban "$t4" "$t4"
  t5="       php: $(fmt_list ${PHP_T[@]+"${PHP_T[@]}"})  $MID  wireguard: $(fmt_list ${WG_T[@]+"${WG_T[@]}"})"; _ban "$t5" "$t5"
  t6="key    $S_OK ok   $S_WARN warn   $S_RISK risk   $S_INFO info      [KEX] [SIG] [CFG]: see --help"
  _ban "$t6" "key    ${C_OK}$S_OK${C_RST} ok   ${C_WARN}$S_WARN${C_RST} warn   ${C_RISK}$S_RISK${C_RST} risk   ${C_DIM}$S_INFO${C_RST} info      ${C_DIM}[KEX] [SIG] [CFG]: see --help${C_RST}"
  _p "${C_ACC}${B_BL}$(rep "$B_H" $((W-2)))${B_BR}${C_RST}" "${B_BL}$(rep "$B_H" $((W-2)))${B_BR}"
fi

# ---------------------------------------------------------------------------
# 1. crypto libraries
# ---------------------------------------------------------------------------
lib_grade() { # WHAT VERSIONSTRING -> finding
  local what=$1 v=$2 n
  n=$(sed -n 's/.*OpenSSL[ /]\([0-9][0-9.]*\).*/\1/p' <<<"$v" | head -1)
  if [ -n "$n" ]; then
    if ver_ge "$n" 3.5; then ok KEX "$what uses OpenSSL $n: hybrid ML-KEM key exchange available"; return 0
    else warn KEX "$what uses OpenSSL $n: no ML-KEM, so its TLS is classical only" \
              "Move $what to a build on OpenSSL 3.5 or later (newer OS release or image)"; return 1; fi
  fi
  case "$v" in
    *BoringSSL*|*AWS-LC*) info "$what uses ${v%% *}: recent versions support X25519MLKEM768; the live test (section 6) decides"; return 2 ;;
    *LibreSSL*) info "$what uses LibreSSL: check its ML-KEM support; the live test (section 6) decides"; return 2 ;;
    *) info "$what: TLS library not identified (${v:-nothing reported})"; return 2 ;;
  esac
}

sec_libs() {
  section 1 libs "Crypto libraries"
  if [ -z "$HOST_OSSL" ]; then
    warn CFG "no openssl command on the host: live TLS and certificate checks can't run" "Install the openssl command-line tool to audit TLS"
  elif [ "$HOST_HYBRID" = 1 ]; then
    ok KEX "host: OpenSSL ${HOST_OSSL_V:-$HOST_OSSL} offers X25519MLKEM768 (hybrid post-quantum)"
  else
    lib_grade "host OpenSSL" "$HOST_OSSL" || true
  fi
  if have curl; then
    local cv; cv=$(curl -V 2>/dev/null | head -1)
    lib_grade "host curl" "$(grep -oE '(OpenSSL|BoringSSL|LibreSSL|AWS-LC|GnuTLS|wolfSSL|mbedTLS)/[0-9.]+' <<<"$cv" | head -1 | tr / ' ')" || true
  fi
  local t v rc
  for t in ${WEB_T[@]+"${WEB_T[@]}"}; do
    v=$(cx "$t" sh -c 'for b in nginx openresty; do command -v $b >/dev/null 2>&1 && { $b -V 2>&1; break; }; done' 2>/dev/null)
    if [ -z "$v" ]; then info "web ($(where_label "$t")): nginx -V gave nothing"; LIB_HYBRID[$t]=""; continue; fi
    local built running
    built=$(sed -n 's/.*built with \([A-Za-z-]*SSL[^ ]* [0-9][0-9.a-z]*\).*/\1/p' <<<"$v" | head -1)
    running=$(sed -n 's/.*running with \([A-Za-z-]*SSL[^ ]* [0-9][0-9.a-z]*\).*/\1/p' <<<"$v" | head -1)
    LIB_VER[$t]=$(sed -n 's/.*OpenSSL \([0-9][0-9.]*\).*/\1/p' <<<"${running:-$built}" | head -1)
    lib_grade "nginx ($(where_label "$t"))" "${running:-$built}"; rc=$?
    case $rc in 0) LIB_HYBRID[$t]=1 ;; 1) LIB_HYBRID[$t]=0 ;; *) LIB_HYBRID[$t]="" ;; esac
  done
  for t in ${APACHE_T[@]+"${APACHE_T[@]}"}; do
    local ab mods
    ab=$(cx "$t" sh -c "$APACHE_BIN_SH" 2>/dev/null)
    [ -n "$ab" ] || { info "Apache ($(where_label "$t")): no apachectl/httpd found"; continue; }
    mods=$(cx "$t" sh -c "$ab -M 2>/dev/null")
    if ! grep -q 'ssl_module' <<<"$mods"; then
      APACHE_SSL[$t]=0
      info "Apache ($(where_label "$t")): mod_ssl isn't loaded, so it serves plain HTTP; if it's reachable from outside, TLS is handled by whatever sits in front (audit that host)"
      continue
    fi
    APACHE_SSL[$t]=1
    if [ "$t" = host ]; then v=$HOST_OSSL; else v=$(cx "$t" openssl version 2>/dev/null); fi
    if [ -z "$v" ]; then
      v=$(cx "$t" sh -c 'for m in /usr/lib/apache2/modules/mod_ssl.so /usr/lib64/httpd/modules/mod_ssl.so /usr/local/apache2/modules/mod_ssl.so; do [ -f $m ] && { ldd $m 2>/dev/null | grep -o "libssl.so[.0-9]*" | head -1; break; }; done' 2>/dev/null)
      [ -n "$v" ] && v="linked to $v"
    fi
    LIB_VER[$t]=$(sed -n 's/.*OpenSSL \([0-9][0-9.]*\).*/\1/p' <<<"$v" | head -1)
    lib_grade "Apache mod_ssl ($(where_label "$t"))" "$v"; rc=$?
    case $rc in 0) LIB_HYBRID[$t]=1 ;; 1) LIB_HYBRID[$t]=0 ;; *) LIB_HYBRID[$t]="" ;; esac
  done
  for t in ${PHP_T[@]+"${PHP_T[@]}"}; do
    v=$(cx "$t" php -r 'echo function_exists("curl_version") ? curl_version()["ssl_version"] : (defined("OPENSSL_VERSION_TEXT") ? OPENSSL_VERSION_TEXT : "none");' 2>/dev/null)
    [ -n "$v" ] || { info "PHP ($(where_label "$t")): couldn't run php"; continue; }
    lib_grade "PHP outbound HTTPS ($(where_label "$t"))" "$(tr / ' ' <<<"$v")" || true
  done
}

# ---------------------------------------------------------------------------
# 2. SSH
# ---------------------------------------------------------------------------
sshkey_type() { # ssh-keygen -l line -> "FAMILY BITS"
  local bits typ
  bits=$(awk '{print $1}' <<<"$1"); typ=$(awk '{print $NF}' <<<"$1" | tr -d '()')
  case "$typ" in
    RSA) echo "RSA $bits" ;; ECDSA) echo "EC $bits" ;; ED25519) echo "ED25519 256" ;;
    ECDSA-SK) echo "SK-ECDSA 256" ;; ED25519-SK) echo "SK-ED25519 256" ;; DSA) echo "DSA $bits" ;;
    *) echo "$typ $bits" ;;
  esac
}
# key type name (ssh-rsa, ssh-mldsa44-ed25519, ...) -> "FAMILY BITS", for keys
# this host's ssh-keygen is too old to read (bits unknown for RSA/ECDSA there)
sshkey_type_name() {
  case "$1" in
    ssh-rsa) echo "RSA 0" ;; ssh-dss) echo "DSA 0" ;; ssh-ed25519) echo "ED25519 256" ;;
    ecdsa-sha2-nistp*) echo "EC ${1#ecdsa-sha2-nistp}" ;;
    sk-ecdsa*) echo "SK-ECDSA 256" ;; sk-ssh-ed25519*) echo "SK-ED25519 256" ;;
    *) echo "${1#ssh-} 0" ;;
  esac
}
# an authorized_keys line (options and comment allowed) -> "TYPE BASE64"
ak_key() { grep -oE '(ssh-(rsa|ed25519|dss)|ssh-(ml|slh)dsa[a-z0-9@.-]*|ecdsa-sha2-nistp(256|384|521)|sk-[a-z0-9@.-]+) AAAA[A-Za-z0-9+/=]+' <<<"$1" | head -1; }
# "TYPE BASE64" or a .pub file -> "FAMILY BITS"
sshkey_family() { # -k KEYTEXT | -f FILE
  local line typ
  if [ "$1" = -f ]; then line=$(ssh-keygen -lf "$2" 2>/dev/null); typ=$(awk '{print $1; exit}' "$2" 2>/dev/null)
  else line=$(ssh-keygen -lf - <<<"$2" 2>/dev/null); typ=${2%% *}; fi
  if [ -n "$line" ]; then sshkey_type "$line"; elif [ -n "$typ" ]; then sshkey_type_name "$typ"; else return 1; fi
}
# hostkey_advice "STRONG KEYS" "WEAK KEYS": what to do about weak host keys,
# depending on whether the server already has a strong one
hostkey_advice() {
  if [ -n "$1" ]; then
    printf 'Retire the weak host keys (%s): remove their HostKey lines from sshd_config or sshd_config.d and restart sshd, keeping %s. Check first that your clients already know the stronger key, or they will see a host key change' "$2" "$1"
  else
    printf 'Add an ECDSA P-384 host key (ssh-keygen -t ecdsa -b 384), or with OpenSSH 10.6+ an ssh-mldsa44-ed25519 one alongside it; retire the weak ones (%s) once clients know the new key' "$2"
  fi
}
worst() { # list of severities -> worst
  local w=OK s; for s in "$@"; do case $s in RISK) w=RISK ;; WARN) [ $w = OK ] && w=WARN ;; esac; done; echo $w
}

# ssh_dh_grade KEXLIST SMALLEST_MODULUS: finite-field Diffie-Hellman in an SSH
# key exchange list. Sets DH_SEV ("" = nothing to report) and DH_WHAT.
ssh_dh_grade() {
  local k what=(); DH_SEV=""; DH_WHAT=""
  for k in ${1//,/ }; do
    case "$k" in
      diffie-hellman-group1-sha1) DH_SEV=RISK; what+=("$k (1024-bit)") ;;
      diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1) DH_SEV=RISK; what+=("$k (SHA-1)") ;;
      diffie-hellman-group14-sha256) [ -n "$DH_SEV" ] || DH_SEV=WARN; what+=("$k (2048-bit)") ;;
      diffie-hellman-group-exchange-sha256)
        # sshd picks a prime from its moduli file, so the smallest one counts
        if [ "${2:-0}" -gt 0 ] && [ "$2" -lt 2047 ]; then DH_SEV=RISK; what+=("$k (moduli from $(( $2 + 1 )) bits)")
        elif [ "${2:-0}" -gt 0 ] && [ "$2" -lt 3071 ]; then [ -n "$DH_SEV" ] || DH_SEV=WARN; what+=("$k (moduli from $(( $2 + 1 )) bits)"); fi ;;
    esac
  done
  DH_WHAT=$(join_by ', ' ${what[@]+"${what[@]}"})
}
# known_hosts_scan FILE: which host keys a client has saved. Sets
#   KH_HOSTS  named hosts          KH_WEAK  named hosts saved only by weak keys
#   KH_LIST   a few of those       KH_HASHED / KH_HWEAK  hashed lines / weak ones
#   KH_CA     "@cert-authority" keys, as "FAMILY BITS" lines
# A hashed line can't be matched to the other lines of the same host.
known_hosts_scan() {
  local line mark names typ blob h fam; declare -A strong=() seen=()
  KH_HOSTS=0; KH_WEAK=0; KH_LIST=""; KH_HASHED=0; KH_HWEAK=0; KH_CA=""
  local order=() list=()
  while IFS= read -r line || [ -n "$line" ]; do
    mark=""
    case "$line" in ''|'#'*|@revoked*) continue ;; @*) mark=${line%%[[:space:]]*}; line=${line#"$mark"} ;; esac
    read -r names typ blob _ <<<"$line"
    case "$typ" in ssh-rsa) fam=$(sshkey_family -k "$typ $blob") || continue ;; ssh-*|ecdsa-*|sk-*) fam=$(sshkey_type_name "$typ") ;; *) continue ;; esac
    if [ "$mark" = @cert-authority ]; then KH_CA+="$fam"$'\n'; continue; fi
    grade_key ${fam}
    if [[ $names == '|'* ]]; then KH_HASHED=$((KH_HASHED+1)); [ "$G_SEV" = OK ] || KH_HWEAK=$((KH_HWEAK+1)); continue; fi
    h=${names%%,*}
    [ -n "${seen[$h]:-}" ] || { seen[$h]=1; order+=("$h"); }
    [ "$G_SEV" = OK ] && strong[$h]=1
  done < "$1"
  KH_HOSTS=${#order[@]}
  for h in ${order[@]+"${order[@]}"}; do
    [ -n "${strong[$h]:-}" ] && continue
    # the strong key may be on a hashed line: ssh-keygen can look a name up there
    if [ $KH_HASHED -gt $KH_HWEAK ]; then
      while read -r _ typ blob _; do
        case "$typ" in ssh-rsa) fam=$(sshkey_family -k "$typ $blob") || continue ;; ssh-*|ecdsa-*|sk-*) fam=$(sshkey_type_name "$typ") ;; *) continue ;; esac
        grade_key ${fam}; [ "$G_SEV" = OK ] && strong[$h]=1
      done < <(tmo 5 ssh-keygen -F "$h" -f "$1" 2>/dev/null | grep -v '^[#@]')
    fi
    [ -n "${strong[$h]:-}" ] || list+=("$h")
  done
  KH_WEAK=${#list[@]}
  KH_LIST=$(join_by ', ' ${list[@]+"${list[@]:0:5}"}); [ $KH_WEAK -gt 5 ] && KH_LIST+=", and $((KH_WEAK-5)) more"
  return 0
}
# private_keys DIR: files in DIR that hold an SSH private key. Only the first
# line is read, and never printed.
private_keys() {
  local f l
  for f in "$1"/*; do
    [ -f "$f" ] && [ -r "$f" ] || continue
    case "$f" in *.pub) continue ;; esac
    l=""; IFS= read -r -n 64 l < "$f" 2>/dev/null
    case "$l" in "-----BEGIN "*"PRIVATE KEY-----"*) printf '%s\n' "$f" ;; esac
  done
}
# report_keys SOURCE ACTION "FAMILY BITS"...: one finding for a set of keys
report_keys() {
  local src=$1 act=$2 k l w s=() parts=(); shift 2
  declare -A cnt=()
  for k in "$@"; do grade_key ${k}; cnt[$G_LABEL]=$(( ${cnt[$G_LABEL]:-0} + 1 )); s+=("$G_SEV"); done
  [ ${#s[@]} -gt 0 ] || return 0
  for l in "${!cnt[@]}"; do parts+=("${cnt[$l]}$TIMES $l"); done
  w=$(worst "${s[@]}")
  if [ "$w" = OK ]; then ok SIG "$src: $(join_by ', ' "${parts[@]}")"
  else finding "$w" SIG "$src: $(join_by ', ' "${parts[@]}")" "$act"; fi
}

sec_ssh() {
  section 2 ssh "SSH"
  local sshd; sshd=$(command -v sshd 2>/dev/null || { [ -x /usr/sbin/sshd ] && echo /usr/sbin/sshd; })
  if have ssh; then
    info "client: $(ssh -V 2>&1)"
    if ssh -Q key 2>/dev/null | grep -c '^ssh-mldsa44-ed25519$' >/dev/null; then
      info "this OpenSSH can use hybrid post-quantum keys (ssh-mldsa44-ed25519): add them, keeping a P-384 key for older clients"
    else
      info "this OpenSSH has no post-quantum keys: ssh-mldsa44-ed25519 needs 10.6+; until then P-384 / RSA-3072+ is the best stopgap"
    fi
  fi
  if [ -z "$sshd" ]; then info "no OpenSSH server installed"; ssh_accounts; return; fi
  if ! pgrep -x sshd >/dev/null 2>&1 && ! pgrep -f 'sshd:' >/dev/null 2>&1 && ! systemctl is-active --quiet ssh.socket 2>/dev/null; then
    info "sshd is installed but not running"
  fi
  local T="" kex pq cl port
  [ $IS_ROOT = 1 ] && T=$(tmo 10 "$sshd" -T 2>/dev/null)
  if [ -z "$T" ]; then
    notchecked "sshd's effective settings (sshd -T needs root)"
  else
    kex=$(awk '/^kexalgorithms /{print $2; exit}' <<<"$T")
    pq=$(tr ',' '\n' <<<"$kex" | grep -E 'mlkem|sntrup' | paste -sd, -)
    cl=$(tr ',' '\n' <<<"$kex" | grep -vE 'mlkem|sntrup|^ext-info|^kex-strict' | paste -sd, -)
    if [ -n "$pq" ]; then
      ok KEX "sshd offers post-quantum key exchange: $pq"
      if [ -n "$cl" ]; then info "classical fallbacks still allowed for older clients: $cl"
      else info "classical key exchange disabled: clients without PQ support can't connect"; fi
    else
      risk KEX "sshd offers only classical key exchange ($kex)" \
           "Upgrade OpenSSH (9.0+ has sntrup761x25519, 9.9+ mlkem768x25519, 10.0+ prefers it by default) and keep them in KexAlgorithms"
    fi
    port=$(awk '/^port /{print $2; exit}' <<<"$T")
    local mf; mf=$(awk '/^modulifile /{print $2; exit}' <<<"$T"); mf=${mf:-/etc/ssh/moduli}
    ssh_dh_grade "$kex" "$(awk '!/^#/ && $5 {if (!m || $5+0 < m) m = $5+0} END{print m+0}' "$mf" 2>/dev/null)"
    [ -n "$DH_SEV" ] && finding "$DH_SEV" KEX "sshd still allows old Diffie-Hellman: $DH_WHAT" \
      "Take the old Diffie-Hellman methods out of sshd KexAlgorithms ($DH_WHAT); for group-exchange-sha256, removing primes under 3072 bits from the moduli file also works"
  fi

  # live: what does a modern client get? does a classical-only client get in?
  if [ "$NO_NET" = 0 ] && have ssh; then
    port=${port:-22}
    local o1="$TMP/ssh1" o2="$TMP/ssh2" common got
    common=(-v -p "$port" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no
            -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes
            -o IdentityFile=/dev/null -o PreferredAuthentications=publickey -o LogLevel=DEBUG1)
    capture "$o1" "SSH handshake with 127.0.0.1:$port" tmo 15 ssh "${common[@]}" "$(id -un)@127.0.0.1" true
    got=$(sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' "$o1" | head -1)
    if [ -z "$got" ]; then
      info "live test: no SSH answer on 127.0.0.1:$port"
    elif [[ $got == *mlkem* || $got == *sntrup* ]]; then
      ok KEX "live: this host's own ssh client negotiates $got"
    else
      if ssh -Q kex 2>/dev/null | grep -cE 'mlkem|sntrup' >/dev/null; then
        risk KEX "live: negotiated classical $got although the client supports post-quantum" \
             "Add mlkem768x25519-sha256 and sntrup761x25519-sha512 to sshd KexAlgorithms"
      else
        info "live: negotiated $got (this host's ssh client has no PQ key exchange to offer)"
      fi
    fi
    local clist; clist=$(ssh -Q kex 2>/dev/null | grep -vE 'mlkem|sntrup|gss' | paste -sd, -)
    if [ -n "$got" ] && [ -n "$clist" ]; then
      capture "$o2" "SSH handshake as a classical-only client" tmo 15 ssh "${common[@]}" -o "KexAlgorithms=$clist" "$(id -un)@127.0.0.1" true
      got=$(sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' "$o2" | head -1)
      if [ -n "$got" ]; then info "a classical-only client still gets in (using $got): fine for old clients, they just aren't protected"
      elif grep -qi 'no matching key exchange' "$o2"; then info "classical-only clients are refused (post-quantum only)"; fi
    fi
  fi

  # host keys
  local hk f line ft sevs=() labels=() strong=() weak=()
  hk=$( { [ -n "$T" ] && awk '/^hostkey /{print $2 ".pub"}' <<<"$T"; } || true)
  [ -z "$hk" ] && hk=$(ls /etc/ssh/ssh_host_*_key.pub 2>/dev/null)
  for f in $hk; do
    [ -r "$f" ] || continue
    ft=$(sshkey_family -f "$f") || continue; grade_key ${ft}
    sevs+=("$G_SEV"); labels+=("$G_LABEL$( [ "$G_SEV" = OK ] || printf ' (weak)')")
    if [ "$G_SEV" = OK ]; then strong+=("$G_LABEL"); else weak+=("$G_LABEL"); fi
  done
  if [ ${#sevs[@]} -gt 0 ]; then
    local w; w=$(worst "${sevs[@]}")
    case $w in
      OK) ok SIG "host keys: $(join_by ', ' "${labels[@]}")" ;;
      *)  finding "$w" SIG "host keys: $(join_by ', ' "${labels[@]}")" \
            "$(hostkey_advice "$(join_by ', ' ${strong[@]+"${strong[@]}"})" "$(join_by ', ' "${weak[@]}")")" ;;
    esac
  fi

  # certificate authorities: whoever holds a CA's private key can sign logins
  # or host certificates, so the CA key matters more than any single key
  local ca x cas=() CA_ACT="Move the SSH certificate authority to an ECDSA P-384 key (or ssh-mldsa44-ed25519 once every machine runs OpenSSH 10.6+): trust the new CA key beside the old one, sign again, then drop the old one"
  ca=$(awk '/^trustedusercakeys /{print $2; exit}' <<<"$T")
  if [ -n "$ca" ] && [ "$ca" != none ]; then
    if [ -r "$ca" ]; then
      while IFS= read -r line; do x=$(ak_key "$line"); [ -n "$x" ] && x=$(sshkey_family -k "$x") && cas+=("$x"); done < "$ca"
      report_keys "CA keys trusted to sign logins ($ca)" "$CA_ACT" ${cas[@]+"${cas[@]}"}
    else notchecked "the CA keys in TrustedUserCAKeys $ca (not readable)"; fi
  fi
  for f in $(awk '/^hostcertificate /{print $2}' <<<"$T"); do
    x=$(tmo 10 ssh-keygen -Lf "$f" 2>/dev/null | sed -n 's/^ *Signing CA: \([^ ]*\) .*/\1/p' | head -1)
    x=$(ssh_ca_family "$x" "$(tmo 10 ssh-keygen -Lf "$f" 2>/dev/null | sed -n 's/^ *Signing CA:.*(using \([^)]*\)).*/\1/p' | head -1)")
    if [ -n "$x" ]; then report_keys "host certificate $f signed by a CA key" "$CA_ACT" "$x"
    else notchecked "the CA key type behind host certificate $f"; fi
  done
  ssh_accounts
}
# "Signing CA" type and signature algorithm from ssh-keygen -L -> "FAMILY BITS".
# The size of an RSA CA isn't shown there, so RSA gives nothing.
ssh_ca_family() {
  case "$1:$2" in ECDSA:ecdsa-sha2-nistp*) echo "EC ${2#ecdsa-sha2-nistp}" ;; ED25519:*) echo "ED25519 256" ;; *MLDSA*:*) echo "$1 0" ;; esac
}

# per account: authorized_keys, private keys and saved host keys. Key types
# only, never the keys themselves.
ssh_accounts() {
  local ft line f
  local home user ak n=0 f2 pk
  declare -A did=()
  while IFS=: read -r user _ _ _ _ home _; do
    # accounts that share a home directory (often /) are looked at once
    [ -n "$home" ] && [ -z "${did[$home]:-}" ] || continue; did[$home]=1
    for ak in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [ -r "$ak" ] && [ -s "$ak" ] || continue
      declare -A cnt=(); local s=() k lbl ca_keys=()
      while IFS= read -r line; do
        k=$(ak_key "$line")
        [ -n "$k" ] || continue
        ft=$(sshkey_family -k "$k") || continue
        # an option before the key makes it a CA: it signs logins for this account
        if [[ ",${line%%"$k"*}" =~ [,[:space:]]cert-authority[,[:space:]] ]]; then ca_keys+=("$ft"); continue; fi
        grade_key ${ft}; lbl="$G_LABEL"; cnt[$lbl]=$(( ${cnt[$lbl]:-0} + 1 )); s+=("$G_SEV")
      done < <(grep -vE '^[[:space:]]*(#|$)' "$ak")
      report_keys "$user: CA keys trusted for logins ($ak)" "Move the SSH certificate authority to an ECDSA P-384 key (or ssh-mldsa44-ed25519 once every machine runs OpenSSH 10.6+): trust the new CA key beside the old one, sign again, then drop the old one" ${ca_keys[@]+"${ca_keys[@]}"}
      [ ${#ca_keys[@]} -gt 0 ] && n=$((n+1))
      [ ${#s[@]} -gt 0 ] || { unset cnt; continue; }
      [ ${#ca_keys[@]} -gt 0 ] || n=$((n+1))
      local parts=() l
      for l in "${!cnt[@]}"; do parts+=("${cnt[$l]}$TIMES $l"); done
      local w; w=$(worst "${s[@]}")
      case $w in
        OK) ok SIG "$user: $(join_by ', ' "${parts[@]}")  ($ak)" ;;
        *)  finding "$w" SIG "$user: $(join_by ', ' "${parts[@]}")  ($ak)" \
              "Replace RSA-2048 / 256-bit login keys with ECDSA P-384 (ssh-keygen -t ecdsa -b 384) or RSA-3072+; with OpenSSH 10.6+ at both ends, ssh-mldsa44-ed25519 is post-quantum" ;;
      esac
      unset cnt
    done

    # private keys this account logs in to other machines with
    local pks=() odd=0
    while IFS= read -r pk; do
      [ -n "$pk" ] || continue
      if f2=$(tmo 5 ssh-keygen -lf "$pk" 2>/dev/null) && [ -n "$f2" ]; then pks+=("$(sshkey_type "$f2")"); else odd=$((odd+1)); fi
    done < <(private_keys "$home/.ssh")
    report_keys "$user: private keys in $home/.ssh" \
      "Replace the RSA-2048 / 256-bit private keys in $home/.ssh with an ECDSA P-384 key (ssh-keygen -t ecdsa -b 384): add the new public key on the servers they open, test it, then remove the old one from both ends" ${pks[@]+"${pks[@]}"}
    [ $odd -gt 0 ] && notchecked "$odd private key(s) in $home/.ssh (ssh-keygen can't tell the type: an old format with a passphrase, or not an SSH key)"

    # host keys this account has saved for other servers
    for f2 in "$home/.ssh/known_hosts" "$home/.ssh/known_hosts2"; do
      [ -r "$f2" ] && [ -s "$f2" ] && report_known_hosts "$user" "$f2"
    done
  done < <(getent passwd 2>/dev/null || cat /etc/passwd)
  if [ $n -eq 0 ]; then
    if [ $IS_ROOT = 1 ]; then info "no authorized_keys files"; else notchecked "other accounts' authorized_keys, private keys and known_hosts (run as root)"; fi
  elif [ $IS_ROOT = 0 ]; then notchecked "other accounts' authorized_keys, private keys and known_hosts (run as root)"; fi
  [ -r /etc/ssh/ssh_known_hosts ] && [ -s /etc/ssh/ssh_known_hosts ] && report_known_hosts "all accounts" /etc/ssh/ssh_known_hosts
  return 0
}
report_known_hosts() { # WHO FILE
  local act="Save the stronger host key of these servers: connect once with ssh -o HostKeyAlgorithms=ecdsa-sha2-nistp384,rsa-sha2-512 HOST and check the fingerprint against the server's own (ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub there). Do it before a server retires its old keys, or ssh will report a changed host key"
  known_hosts_scan "$2"
  if [ $KH_WEAK -gt 0 ]; then
    warn SIG "$1: $KH_WEAK of $KH_HOSTS servers in $2 are known only by a weak host key: $KH_LIST" "$act"
  elif [ $KH_HOSTS -gt 0 ]; then ok SIG "$1: all $KH_HOSTS servers in $2 are known by a strong host key"; fi
  if [ $KH_HASHED -gt 0 ] && [ $KH_HWEAK -eq $KH_HASHED ]; then
    warn SIG "$1: all $KH_HASHED saved host keys with hashed names in $2 are weak" "$act"
  elif [ $KH_HWEAK -gt 0 ]; then
    notchecked "which servers $1 knows only by a weak key: $KH_HWEAK of $KH_HASHED hashed entries in $2 are weak, and hashing hides which belong together (ssh-keygen -F HOST -f FILE shows one server's)"
  fi
  if [ -n "$KH_CA" ]; then
    local cas=(); mapfile -t cas < <(printf '%s' "$KH_CA")
    report_keys "$1: CA keys trusted to sign host keys ($2)" "Move the SSH certificate authority to an ECDSA P-384 key (or ssh-mldsa44-ed25519 once every machine runs OpenSSH 10.6+): trust the new CA key beside the old one, sign again, then drop the old one" "${cas[@]}"
  fi
}

# ---------------------------------------------------------------------------
# 3. VPN
# ---------------------------------------------------------------------------
# ovpn_versions "openvpn --version output": sets OV (2.7.0) and OV_LIB (OpenSSL 3.5.1)
ovpn_versions() {
  OV=$(sed -n 's/^OpenVPN \([0-9][0-9.]*\).*/\1/p' <<<"$1" | head -1)
  OV_LIB=$(sed -n 's/^library versions: *\([^,]*\).*/\1/p' <<<"$1" | head -1 | sed 's/ [0-9]* [A-Z][a-z][a-z] [0-9]*$//')
}
# ovpn_grade CONF OPENVPN_VERSION LIBRARY: LIBRARY is "OpenSSL 3.5.1", "mbed TLS 3.6.0", ...
# Two separate protections: hybrid ML-KEM in the TLS handshake (OpenVPN 2.7+
# with OpenSSL 3.5+), and tls-crypt, a pre-shared symmetric key around the
# control channel, which keeps recorded traffic safe while that key stays secret.
ovpn_grade() {
  local c=$1 ov=$2 lib=$3 groups first cap=0 hyb=0 libv
  libv=$(sed -n 's/^OpenSSL \([0-9][0-9.]*\).*/\1/p' <<<"$lib")
  [ -n "$ov" ] && ver_ge "$ov" 2.7 && [ -n "$libv" ] && ver_ge "$libv" 3.5 && cap=1
  local what="OpenVPN ${ov:-?} with ${lib:-an unknown library}"
  groups=$(awk 'tolower($1)=="tls-groups"{print $2; exit}' "$c" 2>/dev/null)
  if [ -n "$groups" ]; then
    first=$(canon_group "${groups%%:*}")
    if [[ ${groups,,} == *mlkem* ]]; then
      if [ $cap = 0 ]; then
        warn KEX "OpenVPN $c: tls-groups asks for ML-KEM, but $what can't negotiate it" \
             "Upgrade to OpenVPN 2.7+ built with OpenSSL 3.5+ at both ends so tls-groups X25519MLKEM768 takes effect"
      elif is_pq_group "$first"; then hyb=1; ok KEX "OpenVPN $c: hybrid ML-KEM first in tls-groups ($groups)"
      else hyb=1; warn KEX "OpenVPN $c: tls-groups '$groups' lists a classical group before the hybrid" "List X25519MLKEM768 first in OpenVPN tls-groups ($c)"; fi
    elif [ $cap = 1 ]; then
      risk KEX "OpenVPN $c: tls-groups '$groups' has no hybrid group, which shuts out ML-KEM" "Put X25519MLKEM768 first in OpenVPN tls-groups ($c), e.g. tls-groups X25519MLKEM768:X25519"
    else
      warn KEX "OpenVPN $c: classical key exchange only ($what; tls-groups '$groups')" "Upgrade to OpenVPN 2.7+ with OpenSSL 3.5+ and use tls-groups X25519MLKEM768:X25519"
    fi
  elif [ $cap = 1 ]; then
    notchecked "whether OpenVPN $c negotiates a hybrid: no tls-groups set, so the build's default list applies (the connection log shows the group; tls-groups X25519MLKEM768:X25519 makes it certain)"
  else
    warn KEX "OpenVPN $c: classical key exchange only ($what)" "Upgrade to OpenVPN 2.7+ with OpenSSL 3.5+ at both ends for hybrid ML-KEM, and use tls-groups X25519MLKEM768:X25519"
  fi
  if grep -qE '^[[:space:]]*(tls-crypt|tls-crypt-v2)\b' "$c" 2>/dev/null; then
    ok KEX "OpenVPN $c uses tls-crypt (a symmetric outer layer: safe while its pre-shared key stays secret)"
  elif [ $hyb = 1 ]; then
    info "OpenVPN $c has no tls-crypt: optional with the hybrid in place, but it also hides the handshake"
  else
    warn KEX "OpenVPN $c has no tls-crypt: its handshake and data keys rest on classical TLS" "Add tls-crypt (or tls-crypt-v2) to OpenVPN: a symmetric layer recorded traffic can't be stripped from"
  fi
  return 0
}

# ike_grade PROPOSALS: IKE/ESP proposals (strongSwan or Libreswan spelling).
# Sets IKE_SEV and IKE_WHAT. DH groups 22-24 use FIPS 186-type parameters,
# which NIST no longer allows at all; groups 1, 2 and 5 are simply too small.
ike_grade() {
  local p=${1,,} t bad=() old=() cl=0 pq=0
  for t in $(tr ',;+!-' '     ' <<<"$p"); do
    case "$t" in
      *mlkem*) pq=1 ;;
      modp1024s160|modp2048s224|modp2048s256|dh22|dh23|dh24) bad+=("$t"); cl=1 ;;
      modp768|modp1024|modp1536|dh1|dh2|dh5) bad+=("$t"); cl=1 ;;
      modp2048|dh14) old+=("$t"); cl=1 ;;
      modp[0-9]*|ecp[0-9]*|x25519|x448|curve25519|curve448|dh[0-9]*) cl=1 ;;
    esac
  done
  IKE_WHAT=""
  if [ ${#bad[@]} -gt 0 ]; then IKE_SEV=RISK; IKE_WHAT="old Diffie-Hellman groups ($(printf '%s\n' "${bad[@]}" | sort -u | paste -sd' ' -))"
  elif [ $pq = 1 ]; then IKE_SEV=OK; IKE_WHAT="ML-KEM offered"
  elif [ $cl = 1 ]; then IKE_SEV=RISK; IKE_WHAT="classical key exchange only"; [ ${#old[@]} -gt 0 ] && IKE_WHAT+=", with 2048-bit ${old[0]}"
  else IKE_SEV=""; fi
}
# the proposal lines of ipsec.conf (ike=, esp=) and swanctl (proposals = )
ike_proposals() {
  sed -nE 's/#.*//; s/^[[:space:]]*(ike|esp|phase2alg|proposals|esp_proposals)[[:space:]]*=[[:space:]]*"?([^"]*[^"[:space:]])"?[[:space:]]*$/\2/p' "$1" 2>/dev/null
}

sec_vpn() {
  section 3 vpn "VPN"
  local t i n none found=0
  for t in ${WG_T[@]+"${WG_T[@]}"}; do
    local ifs; ifs=$(cx "$t" wg show interfaces 2>/dev/null)
    if [ -z "$ifs" ]; then
      if [ $IS_ROOT = 1 ]; then info "WireGuard ($(where_label "$t")): no interfaces"; else notchecked "WireGuard ($(where_label "$t")): wg show needs root"; fi
      continue
    fi
    for i in $ifs; do
      found=1
      n=$(cx "$t" wg show "$i" peers 2>/dev/null | grep -c .)
      # field 2 is the key itself or "(none)": only ever count, never print it
      none=$(cx "$t" wg show "$i" preshared-keys 2>/dev/null | awk '$2=="(none)"{c++} END{print c+0}')
      if [ "${n:-0}" -eq 0 ]; then info "WireGuard $i ($(where_label "$t")): no peers"
      elif [ "$none" -gt 0 ]; then
        risk KEX "WireGuard $i ($(where_label "$t")): $none of $n peers have no PresharedKey, so they rely on Curve25519 alone" \
             "Give every WireGuard peer a PresharedKey (wg genpsk; same value at both ends): it's symmetric, so a curve break doesn't expose the tunnel"
      else ok KEX "WireGuard $i ($(where_label "$t")): all $n peers have a PresharedKey"; fi
    done
  done
  if have tailscale; then found=1; info "Tailscale found: its WireGuard tunnels use Curve25519 key exchange without a pre-shared key; check the vendor's post-quantum plans"; fi
  local ovpn; ovpn=$(ls /etc/openvpn/*.conf /etc/openvpn/server/*.conf /etc/openvpn/client/*.conf /etc/openvpn/*.ovpn 2>/dev/null)
  if [ -n "$ovpn" ]; then
    found=1
    local c
    OV=""; OV_LIB=""
    have openvpn && ovpn_versions "$(tmo 10 openvpn --version 2>/dev/null)"
    for c in $ovpn; do ovpn_grade "$c" "$OV" "$OV_LIB"; done
  fi
  local oc
  for oc in $(containers_running openvpn | uniq_lines); do
    found=1; notchecked "OpenVPN in container $oc: run pq-audit inside it to see its settings"
  done
  if have swanctl || have ipsec; then
    found=1
    local f pr seen=0
    for f in /etc/ipsec.conf /etc/ipsec.d/*.conf /etc/swanctl/swanctl.conf /etc/swanctl/conf.d/*.conf; do
      [ -f "$f" ] || continue
      [ -r "$f" ] || { notchecked "IPsec proposals in $f (run as root)"; seen=1; continue; }
      while IFS= read -r pr; do
        ike_grade "$pr"; [ -n "$IKE_SEV" ] || continue; seen=1
        if [ "$IKE_SEV" = OK ]; then ok KEX "IPsec $f: $IKE_WHAT ($pr)"
        else finding "$IKE_SEV" KEX "IPsec $f: $IKE_WHAT ($pr)" \
          "Use ML-KEM in the IPsec proposals at both ends ($f): strongSwan 6+ e.g. aes256gcm16-prfsha384-x25519-ke1_mlkem768. Remove groups 1, 2, 5 and 22-24 now"; fi
      done < <(ike_proposals "$f" | uniq_lines)
    done
    [ $seen = 0 ] && notchecked "IPsec key exchange: no proposals set in ipsec.conf or swanctl, so the software's defaults apply (swanctl --list-sas shows what was negotiated)"
  fi
  [ $found = 0 ] && info "no VPN found (WireGuard, OpenVPN, strongSwan, Tailscale)"
  return 0
}

# ---------------------------------------------------------------------------
# 4. web server configuration
# ---------------------------------------------------------------------------
nginx_sites() { # nginx -T text on stdin -> "port|names|cert|key"
  awk '
  function flush() { if (ssl && names != "") print (port==""?"443":port) "|" names "|" cert "|" key }
  {
    l = $0; sub(/#.*/, "", l)
    if (!insrv && l ~ /(^|[ \t;{}])server[ \t]*\{/) { insrv = 1; depth = 0; ssl = 0; names = ""; port = ""; cert = ""; key = "" }
    if (insrv) {
      if (match(l, /listen[ \t]+[^;]*/)) {
        s = substr(l, RSTART, RLENGTH)
        if (s ~ /[ \t](ssl|quic)([ \t]|$)/) {
          ssl = 1; n = split(s, a, /[ \t]+/)
          for (i = 2; i <= n; i++) if (a[i] != "") { p = a[i]; sub(/.*:/, "", p); if (p ~ /^[0-9]+$/ && port == "") port = p; break }
        }
      }
      if (match(l, /server_name[ \t]+[^;]*/)) { s = substr(l, RSTART + 11, RLENGTH - 11); gsub(/^[ \t]+|[ \t]+$/, "", s); names = names (names == "" ? "" : " ") s }
      if (match(l, /ssl_certificate[ \t]+[^;]*/))     { s = substr(l, RSTART, RLENGTH); sub(/ssl_certificate[ \t]+/, "", s); gsub(/["\047]/, "", s); if (cert == "") cert = s }
      if (match(l, /ssl_certificate_key[ \t]+[^;]*/)) { s = substr(l, RSTART, RLENGTH); sub(/ssl_certificate_key[ \t]+/, "", s); gsub(/["\047]/, "", s); if (key == "") key = s }
      t = l; o = gsub(/\{/, "", t); t = l; c = gsub(/\}/, "", t); depth += o - c
      if (depth <= 0) { flush(); insrv = 0 }
    }
  }'
}
analyse_groups() { # TARGET VALUE
  local t=$1 v=$2 tiers first g cg pq=0 classical=0 first_classical=0 first_pq=0
  v=${v%;}
  if [ "$v" = auto ]; then info "ssl_ecdh_curve auto: library default"; return; fi
  IFS='/' read -r -a tiers <<< "$v"
  local ti=0 tier
  for tier in "${tiers[@]}"; do
    ti=$((ti+1))
    IFS=':' read -r -a gs <<< "$tier"
    for g in "${gs[@]}"; do
      cg=$(canon_group "$g")
      if is_pq_group "$cg"; then pq=1; [ $ti = 1 ] && first_pq=1
      else classical=1; [ $ti = 1 ] && first_classical=1; fi
    done
  done
  if [ $pq = 0 ]; then
    risk KEX "$(where_label "$t"): group list '$v' has no hybrid group, which overrides the library's post-quantum default" \
         "Put the hybrid first in its own tier ($(where_label "$t")): nginx ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1; Apache SSLOpenSSLConfCmd Groups X25519MLKEM768/X25519:prime256v1:secp384r1"
  elif [ $first_pq = 1 ] && [ $first_classical = 1 ]; then
    warn KEX "$(where_label "$t"): '$v' puts the hybrid and classical groups in one tier (colon only): a client that sends only an X25519 key share quietly gets classical X25519" \
         "Separate the tiers with '/' ($(where_label "$t")): X25519MLKEM768/X25519:prime256v1:secp384r1"
  elif [ $first_pq = 0 ]; then
    warn KEX "$(where_label "$t"): '$v' prefers a classical group over the hybrid" \
         "List X25519MLKEM768 first, in its own tier ($(where_label "$t"))"
  else
    ok KEX "$(where_label "$t"): group list '$v' puts the hybrid in its own first tier"
  fi
  [ $classical = 0 ] && warn CFG "$(where_label "$t"): no classical group at all, so clients without ML-KEM can't connect" \
         "Add a classical tier after the hybrid, e.g. /X25519:prime256v1"
  return 0
}

apache_sites() { # Apache config on stdin -> "port|names|cert|key" for each TLS virtual host
  awk '
  function flush() { if (ssl && names != "") print port "|" names "|" cert "|" key }
  function val(s) { sub(/^[^ \t]+[ \t]+/, "", s); gsub(/["\047]/, "", s); sub(/[ \t]+$/, "", s); return s }
  {
    l = $0; sub(/^[ \t]+/, "", l); if (l ~ /^#/) next
    ll = tolower(l)
    if (ll ~ /^<virtualhost[ \t]/) {
      invh = 1; ssl = 0; names = ""; cert = ""; key = ""; port = ""
      s = l; sub(/^<[^ \t]+[ \t]+/, "", s); sub(/>.*/, "", s); n = split(s, a, /[ \t]+/)
      for (i = 1; i <= n; i++) if (a[i] ~ /:[0-9]+$/) { p = a[i]; sub(/.*:/, "", p); port = p; break }
      if (port == "") port = "443"
      next
    }
    if (!invh) next
    if (ll ~ /^<\/virtualhost>/) { flush(); invh = 0; next }
    if (ll ~ /^sslengine[ \t]+on/) ssl = 1
    if (ll ~ /^servername[ \t]/) { s = val(l); sub(/[ \t].*/, "", s); sub(/^[a-z]+:\/\//, "", s); sub(/:[0-9]+$/, "", s); names = names (names == "" ? "" : " ") s }
    if (ll ~ /^serveralias[ \t]/) { s = val(l); names = names (names == "" ? "" : " ") s }
    if (ll ~ /^sslcertificatefile[ \t]/) cert = val(l)
    if (ll ~ /^sslcertificatekeyfile[ \t]/) key = val(l)
  }'
}
# Apache SSLProtocol semantics -> the protocols left, e.g. "TLSv1.2 TLSv1.3"
apache_proto_eval() {
  local tok sign name p list; declare -A on=()
  for tok in $1; do
    sign=+; name=$tok
    case "$tok" in +*) name=${tok#+} ;; -*) sign=-; name=${tok#-} ;; esac
    case "${name,,}" in all) list="TLSv1 TLSv1.1 TLSv1.2 TLSv1.3" ;; *) list=$name ;; esac
    for p in $list; do if [ $sign = - ]; then unset "on[$p]"; else on[$p]=1; fi; done
  done
  for p in SSLv2 SSLv3 TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; do [ -n "${on[$p]:-}" ] && printf '%s ' "$p"; done
}
# report_protocols TARGET SERVER DIRECTIVE SETS (one resulting protocol set per line)
report_protocols() {
  local t=$1 srv=$2 dir=$3 sets=$4 line no13="" old=0
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    [[ " $line " == *" TLSv1.3 "* ]] || no13="${line% }"
    for p in $line; do case "$p" in TLSv1|TLSv1.1|SSLv3|SSLv2) old=1 ;; esac; done
  done <<<"$sets"
  if [ -n "$no13" ]; then
    risk KEX "$srv: one $dir setting leaves out TLS 1.3 ($no13), so no hybrid key exchange there" "Add TLSv1.3 to $dir ($srv, $(where_label "$t"))"
  else
    ok KEX "$srv: TLS 1.3 enabled (hybrid key exchange needs it)"
  fi
  if [ $old = 1 ]; then
    if [ -n "${LIB_VER[$t]:-}" ] && ver_ge "${LIB_VER[$t]}" 3.0; then
      info "$dir still allows TLS 1.0/1.1; OpenSSL ${LIB_VER[$t]} normally refuses them anyway (section 6 shows what's really accepted)"
    else
      warn CFG "$srv: $dir still allows TLS 1.0/1.1 or SSL" "Allow only TLS 1.2 and 1.3 in $dir ($srv, $(where_label "$t"))"
    fi
  else
    info "$dir: $(paste -sd'|' <<<"$sets" | sed 's/ *|/ | /g; s/ *$//')"
  fi
}
report_groups() { # TARGET SERVER GROUPLINES
  local t=$1 srv=$2 groups=$3 g
  if [ -z "$groups" ]; then
    case "${LIB_HYBRID[$t]:-}" in
      1) ok KEX "$srv: no group override, so it uses the library default, which starts with the hybrid" ;;
      0) info "$srv: no group override, and the library has no hybrid (see section 1)" ;;
      *) info "$srv: no group override; the live test (section 6) shows what's negotiated" ;;
    esac
  else
    while IFS= read -r g; do analyse_groups "$t" "$g"; done <<<"$groups"
  fi
}
add_sites() { # TARGET < "port|names|cert|key" lines ; prints the count
  local t=$1 n=0 names nm port cert key
  while IFS='|' read -r port names cert key; do
    for nm in $names; do
      case "$nm" in _|localhost|*'*'*|'~'*|*'$'*|'"'*|"''") continue ;; esac
      SITES+=("$t|$port|$nm|$cert|$key"); n=$((n+1))
    done
  done
  echo $n
}

# Read the nginx and Apache configurations once (whichever section needs them
# first) and collect the TLS site names. WEB_CONF / APACHE_CONF map target -> file.
declare -A WEB_CONF=() APACHE_CONF=()
CONF_LOADED=0
load_web_confs() {
  [ "$CONF_LOADED" = 1 ] && return 0
  CONF_LOADED=1
  local t idx=0 conf
  for t in ${WEB_T[@]+"${WEB_T[@]}"}; do
    idx=$((idx+1)); conf="$TMP/nginx_$idx.conf"
    capture "$conf" "reading nginx configuration ($(where_label "$t"))" cx "$t" sh -c 'for b in nginx openresty; do command -v $b >/dev/null 2>&1 && { $b -T 2>/dev/null; exit; }; done'
    WEB_CONF[$t]=$conf
    add_sites "$t" < <(nginx_sites < "$conf" | uniq_lines) > "$conf.count"
  done
  for t in ${APACHE_T[@]+"${APACHE_T[@]}"}; do
    idx=$((idx+1)); conf="$TMP/apache_$idx.conf"
    capture "$conf" "reading Apache configuration ($(where_label "$t"))" cx "$t" sh -c "b=\$($APACHE_BIN_SH) || exit 1
      [ -r /etc/apache2/envvars ] && . /etc/apache2/envvars
      \$b -M 2>/dev/null | grep -c ssl_module >/dev/null || { echo '# no mod_ssl'; exit 0; }
      \$b -t -D DUMP_INCLUDES 2>/dev/null | sed -n 's/^ *([^)]*) *//p' | while read -r f; do echo \"# file: \$f\"; cat \"\$f\"; echo; done"
    APACHE_CONF[$t]=$conf
    add_sites "$t" < <(apache_sites < "$conf" | uniq_lines) > "$conf.count"
  done
}

sec_web() {
  section 4 web "Web server configuration"
  if [ ${#WEB_T[@]} -eq 0 ] && [ ${#APACHE_T[@]} -eq 0 ]; then
    info "no nginx, OpenResty or Apache found (use --web / --apache, or --probe for other servers)"
    for b in caddy haproxy traefik lighttpd; do host_proc "$b" && info "$b is running on the host: not audited in detail here; check its live handshake with --probe"; done
    return
  fi
  load_web_confs
  local t conf n
  for t in ${WEB_T[@]+"${WEB_T[@]}"}; do
    conf=${WEB_CONF[$t]}
    sub "nginx on $(where_label "$t")"
    if ! grep -q 'server' "$conf" 2>/dev/null; then
      warn CFG "couldn't read the nginx configuration ($(where_label "$t"))$( [ $IS_ROOT = 1 ] || printf ': run as root')"
      continue
    fi
    if ! sed 's/#.*//' "$conf" | grep -cE '(^|[[:space:];])listen[[:space:]][^;]*[[:space:]](ssl|quic)([[:space:];]|$)' >/dev/null; then
      info "no TLS listeners: plain HTTP only, nothing to check here (if it's reachable from outside, TLS is handled in front of it)"
      continue
    fi
    local protos
    protos=$(grep -E '^[[:space:]]*ssl_protocols[[:space:]]' "$conf" | sed 's/#.*//; s/^[[:space:]]*ssl_protocols[[:space:]]*//; s/;.*//' | uniq_lines)
    if [ -z "$protos" ]; then info "no ssl_protocols line: nginx's default (TLS 1.2 and 1.3 in current versions)"
    else report_protocols "$t" nginx ssl_protocols "$protos"; fi
    report_groups "$t" nginx "$( { grep -E '^[[:space:]]*ssl_ecdh_curve[[:space:]]' "$conf" | sed 's/#.*//; s/^[[:space:]]*ssl_ecdh_curve[[:space:]]*//; s/[[:space:]]*;.*//'
                grep -E '^[[:space:]]*ssl_conf_command[[:space:]]+(Groups|Curves)[[:space:]]' "$conf" | sed 's/#.*//; s/^[[:space:]]*ssl_conf_command[[:space:]]*[A-Za-z]*[[:space:]]*//; s/[[:space:]]*;.*//'; } | uniq_lines)"
    grep -qE '^[[:space:]]*ssl_prefer_server_ciphers[[:space:]]+on' "$conf" || info "ssl_prefer_server_ciphers is off: TLS 1.2 clients pick their own order (no effect on TLS 1.3)"
    n=$(cat "$conf.count" 2>/dev/null || echo 0)
    info "$n TLS site name(s) found in the configuration"
  done
  for t in ${APACHE_T[@]+"${APACHE_T[@]}"}; do
    conf=${APACHE_CONF[$t]}
    sub "Apache on $(where_label "$t")"
    if [ "${APACHE_SSL[$t]:-}" = 0 ] || grep -c '^# no mod_ssl' "$conf" >/dev/null 2>&1; then info "mod_ssl isn't loaded: plain HTTP only, nothing to check here"; continue; fi
    if ! grep -qi 'servername\|virtualhost\|listen' "$conf" 2>/dev/null; then
      warn CFG "couldn't read the Apache configuration ($(where_label "$t"))$( [ $IS_ROOT = 1 ] || printf ': run as root')"
      continue
    fi
    if ! grep -qiE '^[[:space:]]*SSLEngine[[:space:]]+on' "$conf"; then
      info "no virtual host has SSLEngine on: plain HTTP only"; continue
    fi
    local lines sets=""
    lines=$(grep -iE '^[[:space:]]*SSLProtocol[[:space:]]' "$conf" | sed -E 's/#.*//; s/^[[:space:]]*[Ss][Ss][Ll][Pp][Rr][Oo][Tt][Oo][Cc][Oo][Ll][[:space:]]+//' | uniq_lines)
    if [ -z "$lines" ]; then sets=$(apache_proto_eval "all -SSLv3"); info "no SSLProtocol line: Apache's default is 'all -SSLv3'"
    else while IFS= read -r l; do sets+="$(apache_proto_eval "$l")"$'\n'; done <<<"$lines"; fi
    report_protocols "$t" Apache SSLProtocol "$sets"
    report_groups "$t" Apache "$(grep -iE '^[[:space:]]*SSLOpenSSLConfCmd[[:space:]]+(Groups|Curves)[[:space:]]' "$conf" | sed -E 's/#.*//; s/^[[:space:]]*[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+//; s/["'"'"']//g; s/[[:space:]]+$//' | uniq_lines)"
    grep -qiE '^[[:space:]]*SSLHonorCipherOrder[[:space:]]+on' "$conf" || info "SSLHonorCipherOrder is off: TLS 1.2 clients pick their own order (no effect on TLS 1.3)"
    n=$(cat "$conf.count" 2>/dev/null || echo 0)
    info "$n TLS site name(s) found in the configuration"
  done
  return 0
}

# ---------------------------------------------------------------------------
# 5. certificates
# ---------------------------------------------------------------------------
declare -A SEEN_FP=() CERT_OK_GROUP=()
CERT_SHOWN=0; CERT_MAX_SHOW=15; CERT_N=0
CERTBOT_DIRS=()

grade_cert_file() { # FILE ORIGIN
  local f=$1 origin=$2 n pre="$TMP/chain_${RANDOM}${RANDOM}_" k
  n=$(split_pem "$f" "$pre")
  [ "${n:-0}" -ge 1 ] || return 0
  cert_info "${pre}1.pem" || return 0
  [ -n "$CI_FP" ] && { [ -n "${SEEN_FP[$CI_FP]:-}" ] && { rm -f "$pre"*.pem; return 0; }; SEEN_FP[$CI_FP]=1; }
  CERT_N=$((CERT_N+1))
  grade_key "$CI_FAM" "$CI_BITS"
  local sev=$G_SEV label=$G_LABEL notes=() act="" leaf_cn=$CI_CN tag=SIG
  [ "$sev" != OK ] && act="Re-issue certificates as ECDSA P-384 (certbot: --key-type ecdsa --elliptic-curve secp384r1) or RSA-3072+"
  case "$CI_SIG" in *[Ss][Hh][Aa]1*|*[Mm][Dd]5*) sev=RISK; notes+=("signed with $CI_SIG"); act="Replace certificates signed with SHA-1/MD5" ;; esac
  if [ -n "$CI_DAYS" ]; then
    if [ "$CI_DAYS" -lt 0 ]; then sev=RISK; tag=CFG; notes+=("EXPIRED $(( -CI_DAYS )) days ago"); act="Renew or remove expired certificates (an unused old copy can simply be deleted)"
    elif [ "$CI_DAYS" -lt 14 ]; then [ "$sev" = OK ] && sev=WARN; notes+=("expires in $CI_DAYS days: is renewal working?"); fi
  fi
  for ((k=2; k<=n; k++)); do
    cert_info "${pre}$k.pem" || continue
    if [ "$CI_FAM" = EC ] && [ "$CI_BITS" = 256 ]; then
      [ "$sev" = OK ] && sev=WARN
      notes+=("chain has a P-256 CA key ($CI_CN)")
      act="Check the CA's plans for P-256 CA keys (a P-384 chain avoids the reported 2027 browser distrust)"
    fi
  done
  rm -f "$pre"*.pem
  if [ "$sev" = OK ]; then CERT_OK_GROUP[$label]=$(( ${CERT_OK_GROUP[$label]:-0} + 1 )); return 0; fi
  if [ $CERT_SHOWN -lt $CERT_MAX_SHOW ]; then
    finding "$sev" "$tag" "$label  ${leaf_cn:-?}$( [ ${#notes[@]} -gt 0 ] && printf '  (%s)' "$(join_by '; ' "${notes[@]}")")  $MID $origin" "$act"
  else
    F_SEC+=("$CUR_SEC"); F_SEV+=("$sev"); F_TAG+=("$tag"); F_MSG+=("$label ${leaf_cn:-?} $origin")
    case $sev in WARN) SEC_WARN[$CUR_SEC]=$(( ${SEC_WARN[$CUR_SEC]:-0}+1 )) ;; RISK) SEC_RISK[$CUR_SEC]=$(( ${SEC_RISK[$CUR_SEC]:-0}+1 )) ;; esac
    [ -n "$act" ] && { A_SEV+=("$sev"); A_TAG+=("$tag"); A_MSG+=("$act"); }
  fi
  CERT_SHOWN=$((CERT_SHOWN+1))
}

certbot_settings() {
  local d conf kt curve size name cli_kt="" cli_curve="" cli_size="" eff
  declare -A grp=() names=()
  for d in ${CERTBOT_DIRS[@]+"${CERTBOT_DIRS[@]}"}; do
    [ -d "$d/renewal" ] || continue
    cli_kt=""; cli_curve=""; cli_size=""; local implicit=0
    if [ -r "$d/cli.ini" ]; then
      cli_kt=$(sed -n 's/^[[:space:]]*key-type[[:space:]]*=[[:space:]]*//p' "$d/cli.ini" | tail -1)
      cli_curve=$(sed -n 's/^[[:space:]]*elliptic-curve[[:space:]]*=[[:space:]]*//p' "$d/cli.ini" | tail -1)
      cli_size=$(sed -n 's/^[[:space:]]*rsa-key-size[[:space:]]*=[[:space:]]*//p' "$d/cli.ini" | tail -1)
    fi
    for conf in "$d"/renewal/*.conf; do
      [ -r "$conf" ] || continue
      name=$(basename "$conf" .conf)
      kt=$(sed -n 's/^[[:space:]]*key_type[[:space:]]*=[[:space:]]*//p' "$conf" | tail -1)
      curve=$(sed -n 's/^[[:space:]]*elliptic_curve[[:space:]]*=[[:space:]]*//p' "$conf" | tail -1)
      size=$(sed -n 's/^[[:space:]]*rsa_key_size[[:space:]]*=[[:space:]]*//p' "$conf" | tail -1)
      { [ -z "$kt" ] || { [ "$kt" = ecdsa ] && [ -z "$curve" ]; } || { [ "$kt" = rsa ] && [ -z "$size" ]; }; } && implicit=$((implicit+1))
      kt=${kt:-${cli_kt:-ecdsa}}
      if [ "$kt" = rsa ]; then eff="RSA-${size:-${cli_size:-2048}}"
      else eff=$(canon_group "${curve:-${cli_curve:-secp256r1}}"); eff="ECDSA $eff"; fi
      grp[$eff]=$(( ${grp[$eff]:-0} + 1 )); names[$eff]="${names[$eff]:-}${names[$eff]:+, }$name"
    done
    local e
    for e in "${!grp[@]}"; do
      case "$e" in
        "ECDSA P-384"|"ECDSA P-521"|RSA-3072|RSA-4096|RSA-8192) ok SIG "certbot ($d): ${grp[$e]} certificate(s) renew as $e" ;;
        *) local nl=${names[$e]}; [ ${#nl} -gt 120 ] && nl="${nl:0:117}..."
           warn SIG "certbot ($d): ${grp[$e]} certificate(s) renew as $e: $nl" \
             "Re-issue with: certbot renew --cert-name NAME --key-type ecdsa --elliptic-curve secp384r1 --force-renewal" ;;
      esac
    done
    local def
    if [ "${cli_kt:-ecdsa}" = rsa ]; then def="RSA-${cli_size:-2048}"; else def="ECDSA $(canon_group "${cli_curve:-secp256r1}")"; fi
    case "$def" in
      "ECDSA P-384"|"ECDSA P-521"|RSA-3072|RSA-4096|RSA-8192) ok SIG "certbot ($d): new certificates default to $def$( [ -r "$d/cli.ini" ] && printf ' (cli.ini)')" ;;
      *) if [ "$implicit" -gt 0 ] || [ -n "$cli_kt$cli_curve$cli_size" ]; then
           warn SIG "certbot ($d): new certificates default to $def" \
             "Set the certbot default in $d/cli.ini: key-type = ecdsa and elliptic-curve = secp384r1"
         else
           info "certbot ($d): no cli.ini, so a request without key options would get $def (existing certificates all set their own)"
         fi ;;
    esac
    unset grp names; declare -A grp=() names=()
  done
}

sec_certs() {
  section 5 certs "Certificates"
  if ! have openssl; then notchecked "certificates (no openssl command)"; return; fi
  load_web_confs
  local s t port nm cert key f idx=0 seenpath=""
  declare -A done_path=()
  # 1) files the web servers use
  for s in ${SITES[@]+"${SITES[@]}"}; do
    IFS='|' read -r t port nm cert key <<<"$s"
    [ -n "$cert" ] && [[ "$cert" != *'$'* ]] || continue
    [ -n "${done_path[$t:$cert]:-}" ] && continue; done_path[$t:$cert]=1
    idx=$((idx+1)); f="$TMP/cert_$idx.pem"
    cx "$t" cat "$cert" > "$f" 2>/dev/null || continue
    grade_cert_file "$f" "$(where_label "$t")"
    # private key permissions
    if [ -n "$key" ] && [[ "$key" != *'$'* ]]; then
      local perm; perm=$(cx "$t" stat -L -c '%a' "$key" 2>/dev/null)
      if [ -n "$perm" ] && [ "${perm: -1}" != 0 ]; then
        risk CFG "private key $key ($(where_label "$t")) is readable by every user (mode $perm)" "chmod 600 $key ($(where_label "$t"))"
      fi
    fi
  done
  # 2) certbot / Let's Encrypt directories on the host and mounted into containers
  [ -d /etc/letsencrypt ] && CERTBOT_DIRS+=(/etc/letsencrypt)
  if [ "$DOCKER" = 1 ]; then
    local c src dst
    for c in "${CONTAINERS[@]}"; do
      while IFS='|' read -r src dst; do
        [ "$dst" = /etc/letsencrypt ] && [ -d "$src" ] && CERTBOT_DIRS+=("$src")
      done < <(container_mounts "${c%%|*}")
    done
  fi
  mapfile -t CERTBOT_DIRS < <(printf '%s\n' ${CERTBOT_DIRS[@]+"${CERTBOT_DIRS[@]}"} | uniq_lines)
  local d
  for d in ${CERTBOT_DIRS[@]+"${CERTBOT_DIRS[@]}"}; do
    for f in "$d"/live/*/fullchain.pem; do [ -r "$f" ] && grade_cert_file "$f" "$(dirname "$f")"; done
  done
  # 3) extra directories
  for d in ${EXTRA_CERT_DIRS[@]+"${EXTRA_CERT_DIRS[@]}"}; do
    [ -d "$d" ] || { info "--cert-dir $d: not a directory"; continue; }
    while IFS= read -r f; do
      head -c 64 "$f" 2>/dev/null | grep -c 'BEGIN CERTIFICATE' >/dev/null && grade_cert_file "$f" "$d"
    done < <(find -L "$d" -type f \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' \) ! -name '*key*' 2>/dev/null | head -2000)
  done
  # aggregated good ones
  local l
  for l in "${!CERT_OK_GROUP[@]}"; do ok SIG "${CERT_OK_GROUP[$l]} certificate(s) with $l keys, valid, clean chain"; done
  [ $CERT_SHOWN -gt $CERT_MAX_SHOW ] && info "$((CERT_SHOWN - CERT_MAX_SHOW)) more certificate finding(s) not shown (counted in the summary)"
  [ $CERT_N -eq 0 ] && info "no certificates found (add --cert-dir DIR)"
  [ $CERT_N -gt 0 ] && info "$CERT_N distinct certificate(s) checked"
  certbot_settings
  return 0
}

# ---------------------------------------------------------------------------
# 6. live TLS handshakes
# ---------------------------------------------------------------------------
# s_client output -> size of the finite-field Diffie-Hellman key, if one was used
dhe_bits() { sed -n 's/^\(Peer\|Server\) Temp Key: DH, \([0-9]*\) bits.*/\2/p' "$1" | head -1; }
probe_site() { # ADDR SNI LABEL
  local addr=$1 sni=$2 label=$3 o="$TMP/p_$RANDOM" grp="" res=() sev=OK acts=() cl ka have13=0 certsrc=""
  capture "$o.1" "TLS 1.3 handshake with $label" tmo 10 openssl s_client -connect "$addr" -servername "$sni" -tls1_3 -showcerts
  grep -q 'Cipher is TLS_' "$o.1" && have13=1
  if [ $have13 = 1 ]; then
    certsrc="$o.1"
    grp=$(neg_group "$o.1")
    if [ "$HOST_HYBRID" = 1 ]; then
      if is_pq_group "$grp"; then res+=("hybrid $grp")
      else sev=RISK; res+=("CLASSICAL $grp"); acts+=("Enable X25519MLKEM768 on $label (needs OpenSSL 3.5+ under the server; check its group list)"); fi
      # the colon trap: a client that supports the hybrid but sends only an X25519 key share
      capture "$o.3" "downgrade test on $label" tmo 10 openssl s_client -connect "$addr" -servername "$sni" -tls1_3 -groups '*X25519:X25519MLKEM768'
      local g2; g2=$(neg_group "$o.3")
      if [ -n "$g2" ]; then
        if is_pq_group "$g2"; then res+=("X25519-first client moved to hybrid")
        elif is_pq_group "$grp"; then
          [ $sev = OK ] && sev=WARN; res+=("X25519-first client stays CLASSICAL")
          acts+=("Fix the colon trap on $label: separate tiers with '/' (ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1)")
        fi
      fi
    else
      res+=("group $grp (this host's openssl can't test hybrids)")
    fi
    # what a client without ML-KEM gets
    capture "$o.4" "classical client test on $label" tmo 10 openssl s_client -connect "$addr" -servername "$sni" -tls1_3 -groups 'X25519:P-256:P-384'
    cl=$(neg_group "$o.4")
    [ -n "$cl" ] && res+=("non-PQ clients get $cl") || res+=("non-PQ clients refused")
  else
    capture "$o.2" "TLS 1.2 handshake with $label" tmo 10 openssl s_client -connect "$addr" -servername "$sni" -tls1_2 -showcerts
    if grep -q 'Cipher is [A-Z]' "$o.2" && ! grep -q 'Cipher is (NONE)' "$o.2"; then
      local g12; g12=$(neg_group "$o.2")
      certsrc="$o.2"; sev=RISK; res+=("NO TLS 1.3: classical TLS 1.2${g12:+ ($g12)}")
      acts+=("Enable TLS 1.3 on $label: hybrid key exchange needs it")
    fi
  fi
  # static-RSA key exchange (TLS 1.2): the session key is encrypted straight to the server key
  capture "$o.5" "static-RSA test on $label" tmo 10 openssl s_client -connect "$addr" -servername "$sni" -tls1_2 -cipher 'kRSA:@SECLEVEL=0'
  ka=$(sed -n 's/.*Cipher is \([^ ]*\).*/\1/p' "$o.5" | head -1)
  if [ -n "$ka" ] && [ "$ka" != "(NONE)" ]; then
    sev=RISK; res+=("STATIC-RSA $ka accepted"); acts+=("Disable static-RSA cipher suites on $label (allow ECDHE suites only)")
  elif [ -n "$certsrc" ]; then res+=("no static RSA"); fi
  # finite-field Diffie-Hellman (TLS 1.2 DHE suites)
  capture "$o.7" "Diffie-Hellman test on $label" tmo 10 openssl s_client -connect "$addr" -servername "$sni" -tls1_2 -cipher 'DHE:@SECLEVEL=0'
  local dh; dh=$(dhe_bits "$o.7")
  if [ -n "$dh" ]; then
    res+=("DHE $dh-bit accepted")
    if [ "$dh" -lt 2048 ]; then sev=RISK; elif [ "$dh" -lt 3072 ] && [ $sev = OK ]; then sev=WARN; fi
    [ "$dh" -lt 3072 ] && acts+=("Turn off DHE cipher suites on $label (allow ECDHE suites only): $dh-bit finite-field Diffie-Hellman")
  fi
  # TLS 1.0/1.1
  capture "$o.6" "TLS 1.0/1.1 test on $label" tmo 10 openssl s_client -connect "$addr" -servername "$sni" -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' -showcerts
  ka=$(sed -n 's/.*Cipher is \([^ ]*\).*/\1/p' "$o.6" | head -1)
  if [ -n "$ka" ] && [ "$ka" != "(NONE)" ]; then
    [ $sev = OK ] && sev=WARN; res+=("TLS 1.1 accepted"); acts+=("Turn off TLS 1.0/1.1 on $label")
    if [ -z "$certsrc" ]; then certsrc="$o.6"; sev=RISK; res=("NO TLS 1.2 or 1.3: classical TLS 1.0/1.1 only" "${res[@]}"); acts+=("Enable TLS 1.3 on $label: hybrid key exchange needs it"); fi
  fi
  if [ -z "$certsrc" ]; then info "$label ($addr): no TLS answer"; rm -f "$o".*; return; fi
  # leaf certificate
  local n pre="$TMP/lc_$RANDOM"
  n=$(split_pem "$certsrc" "$pre")
  if [ "${n:-0}" -ge 1 ] && cert_info "${pre}1.pem"; then grade_key "$CI_FAM" "$CI_BITS"; res+=("cert $G_LABEL")
    [ "$G_SEV" = RISK ] && sev=RISK
  fi
  rm -f "$pre"*.pem "$o".*
  local a msg; msg="$label: $(join_by " $MID " "${res[@]}")"
  if [ ${#acts[@]} -eq 0 ]; then finding "$sev" KEX "$msg"
  else finding "$sev" KEX "$msg" "${acts[0]}"; for a in "${acts[@]:1}"; do A_SEV+=("$sev"); A_TAG+=(KEX); A_MSG+=("$a"); done; fi
}

sec_tls() {
  section 6 tls "Live TLS handshakes"
  if [ "$NO_NET" = 1 ]; then notchecked "live handshakes (--no-net)"; return; fi
  if ! have openssl; then notchecked "live handshakes (no openssl command)"; return; fi
  load_web_confs
  [ "$HOST_HYBRID" = 1 ] || notchecked "whether sites negotiate a hybrid: this host's openssl has no ML-KEM; run from a host with OpenSSL 3.5+ or use --probe from one"
  local s t port nm cert key addr ip count=0
  declare -A done_n=() addr_for=()
  for s in ${SITES[@]+"${SITES[@]}"}; do
    [ $count -ge "$MAX_SITES" ] && break
    IFS='|' read -r t port nm cert key <<<"$s"
    [ -n "${done_n[$nm:$port]:-}" ] && continue; done_n[$nm:$port]=1
    if [ -z "${addr_for[$t:$port]:-}" ]; then
      if [ "$t" = host ] || { have ss && ss -ltnH 2>/dev/null | awk '{print $4}' | grep -cE "[:.]$port\$" >/dev/null; }; then addr_for[$t:$port]="127.0.0.1:$port"
      else ip=$(container_ip "$t"); addr_for[$t:$port]="${ip:-127.0.0.1}:$port"; fi
    fi
    addr=${addr_for[$t:$port]}
    probe_site "$addr" "$nm" "$nm$( [ "$port" = 443 ] || printf ':%s' "$port")"
    count=$((count+1))
  done
  local total_sites=${#SITES[@]}
  [ "$total_sites" -gt "$count" ] && notchecked "$((total_sites - count)) of $total_sites site name(s) (limit --sites $MAX_SITES; raise it to test more)"
  local p h pt
  for p in ${PROBES[@]+"${PROBES[@]}"}; do
    h=${p%:*}; pt=${p##*:}; [ "$h" = "$p" ] && pt=443
    probe_site "$h:$pt" "$h" "$h$( [ "$pt" = 443 ] || printf ':%s' "$pt")"
    count=$((count+1))
  done
  if [ $count -eq 0 ]; then
    if have ss && ss -ltnH 2>/dev/null | awk '{print $4}' | grep -cE '[:.]443$' >/dev/null; then probe_site 127.0.0.1:443 localhost "127.0.0.1:443 (default site)"
    else info "nothing to probe: no nginx sites found; use --probe HOST[:PORT]"; fi
  fi
  return 0
}

# ---------------------------------------------------------------------------
# 7. database
# ---------------------------------------------------------------------------
db_query() { # TARGET SQL
  local t=$1 q=$2 cli
  if [ "$t" = host ]; then
    cli=$(command -v mariadb || command -v mysql) || return 1
    if [ -n "${DB_USER:-}" ]; then tmo 15 "$cli" -u "$DB_USER" -N -B -e "$q" 2>/dev/null; else tmo 15 "$cli" -N -B -e "$q" 2>/dev/null; fi
  else
    cli=$(cx "$t" sh -c 'command -v mariadb || command -v mysql' 2>/dev/null) || return 1
    [ -n "$cli" ] || return 1
    if [ -n "${DB_USER:-}" ]; then tmo 15 docker exec -e MYSQL_PWD "$t" "$cli" -u "$DB_USER" -N -B -e "$q" 2>/dev/null
    else tmo 15 docker exec "$t" "$cli" -N -B -e "$q" 2>/dev/null; fi
  fi
}
sec_db() {
  section 7 db "Database"
  if [ ${#DB_T[@]} -eq 0 ]; then info "no MariaDB/MySQL found (use --db)"; return; fi
  local t exposed vars
  for t in "${DB_T[@]}"; do
    sub "database on $(where_label "$t")"
    exposed=0
    if [ "$t" = host ]; then
      local ls; ls=$(ss -ltnpH 2>/dev/null | grep -E 'mariadbd|mysqld' | awk '{print $4}')
      [ -z "$ls" ] && ls=$(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -E ':(330[0-9]|33060)$')
      if [ -z "$ls" ]; then ok CFG "no TCP listener: socket only"
      elif grep -qvE '^(127\.|\[::1\]|::1)' <<<"$ls"; then
        exposed=1
        local sock_listen=""
        if have systemctl && systemctl is-active --quiet mariadb.socket 2>/dev/null; then
          sock_listen=$(systemctl show mariadb.socket -p Listen 2>/dev/null | grep -oE '(\[::\]|0\.0\.0\.0)?:?[0-9]+ \(Stream\)' | grep -E '^(\[::\]:|0\.0\.0\.0:)?3306' | head -1)
        fi
        if [ -n "$sock_listen" ]; then
          warn CFG "listening on the network: $(paste -sd' ' <<<"$ls"), opened by systemd's mariadb.socket (ListenStream=3306), which overrides bind-address in my.cnf" \
            "Limit mariadb.socket to localhost: a drop-in /etc/systemd/system/mariadb.socket.d/local.conf with [Socket] ListenStream= (blank), ListenStream=/run/mysqld/mysqld.sock, ListenStream=@mariadb, ListenStream=127.0.0.1:3306"
        else
          warn CFG "listening on the network: $(paste -sd' ' <<<"$ls")" "Set bind-address = 127.0.0.1 (MySQL 8 listens on every address by default, and on 33060 too: mysqlx-bind-address) unless remote clients need it"
        fi
        local wide; wide=$(db_query host "SELECT CONCAT(User,'@',Host) FROM mysql.user WHERE Host NOT IN ('localhost','127.0.0.1','::1')" 2>/dev/null | paste -sd' ' -)
        [ -n "$wide" ] && info "accounts allowed from other hosts: $wide"
      else ok CFG "listening on localhost only: $(paste -sd' ' <<<"$ls")"; fi
    else
      local ports; ports=$(tmo 10 docker inspect -f '{{range $p, $b := .NetworkSettings.Ports}}{{if $b}}{{range $b}}{{$p}}={{.HostIp}}:{{.HostPort}} {{end}}{{end}}{{end}}' "$t" 2>/dev/null)
      if [ -z "${ports// /}" ]; then ok CFG "no ports published: reachable only on Docker's internal network"
      elif grep -qE '=(0\.0\.0\.0|::|\[::\]|):' <<<"$ports"; then exposed=1; warn CFG "published on all host addresses: $ports" "Don't publish the database port, or publish it on 127.0.0.1 only"
      else ok CFG "published on localhost only: $ports"; fi
    fi
    vars=$( { db_query "$t" "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('have_ssl','tls_version','require_secure_transport','version','version_comment','version_ssl_library')"
              db_query "$t" "SHOW GLOBAL STATUS WHERE Variable_name IN ('Tls_library_version','Ssl_server_not_after','Current_tls_ca')"; } 2>/dev/null)
    if [ -z "$vars" ]; then
      info "couldn't log in to query TLS settings (set DB_USER and MYSQL_PWD in the environment to include them)"
      continue
    fi
    local have_ssl tlsv rst ver lib
    have_ssl=$(awk '$1=="have_ssl"{print $2}' <<<"$vars"); tlsv=$(awk '$1=="tls_version"{print $2}' <<<"$vars")
    rst=$(awk '$1=="require_secure_transport"{print $2}' <<<"$vars"); ver=$(awk '$1=="version"{print $2}' <<<"$vars")
    lib=$(awk '$1=="version_ssl_library" || $1=="Tls_library_version"{$1=""; print substr($0,2)}' <<<"$vars" | head -1)
    local product notafter; product=MySQL
    grep -qi mariadb <<<"$vars" && product=MariaDB
    notafter=$(awk '$1=="Ssl_server_not_after"{$1=""; print substr($0,2)}' <<<"$vars")
    # MySQL 8.4 has no have_ssl: a loaded server certificate means TLS is available
    if [ -z "$have_ssl" ]; then [ -n "$notafter" ] && have_ssl=YES || have_ssl=NO; fi
    info "$product $ver$( [ -n "$lib" ] && printf ', TLS library %s' "$lib")"
    if [ "${have_ssl:-}" != YES ]; then
      [ $exposed = 1 ] && risk CFG "TLS is off and the database is reachable over the network: queries and passwords cross it in plain text" "Enable TLS in the database (ssl_cert, ssl_key) and require it"
      [ $exposed = 0 ] && info "TLS is off: fine while traffic stays on this host or Docker's internal network"
    else
      ok CFG "TLS available ($tlsv)"
      [ $exposed = 1 ] && [ "${rst^^}" != ON ] && warn CFG "require_secure_transport is OFF: network clients may still connect without TLS" "Set require_secure_transport = ON once every client uses TLS"
    fi
  done
}

# ---------------------------------------------------------------------------
# 8. application code
# ---------------------------------------------------------------------------
scan_code() { # TARGET DIR LABEL
  local t=$1 d=$2 lbl=$3 out
  local inc=(--include='*.php' --include='*.js' --include='*.ts' --include='*.py' --include='*.json' --include='*.yml' --include='*.yaml' --include='*.env' --include='.env')
  local ex=(--exclude-dir=vendor --exclude-dir=node_modules --exclude-dir=.git --exclude-dir=cache)
  # disabled certificate verification
  out=$(cx "$t" grep -rInE "${ex[@]}" --include='*.php' --include='*.py' --include='*.js' \
        "CURLOPT_SSL_VERIFYPEER['\"]?[[:space:]]*(,|=>)[[:space:]]*(false|0)|CURLOPT_SSL_VERIFYHOST['\"]?[[:space:]]*(,|=>)[[:space:]]*(false|0)|['\"]verify_peer(_name)?['\"][[:space:]]*=>[[:space:]]*false|verify[[:space:]]*=[[:space:]]*False|rejectUnauthorized[[:space:]]*:[[:space:]]*false" "$d" 2>/dev/null | head -8)
  if [ -n "$out" ]; then
    warn CFG "$lbl: code turns off TLS certificate checks (open to interception, whatever the key exchange)" "Re-enable certificate verification in the application code listed under section 8"
    while IFS= read -r l; do detail "${l:0:$((W-10))}"; done <<<"$out"
  fi
  # JWT algorithms
  out=$(cx "$t" grep -rIlE "${ex[@]}" "${inc[@]}" "['\"](RS|PS|ES)(256|384|512)['\"]|['\"]EdDSA['\"]" "$d" 2>/dev/null | head -6)
  [ -n "$out" ] && { info "$lbl: public-key JWT algorithms (RS/PS/ES/EdDSA) referenced: classical signatures; HS256-style shared secrets are not affected"; while IFS= read -r l; do detail "$l"; done <<<"$out"; }
  # weak generated RSA keys
  out=$(cx "$t" grep -rInE "${ex[@]}" --include='*.php' "private_key_bits['\"]?[[:space:]]*=>[[:space:]]*(512|768|1024)\b" "$d" 2>/dev/null | head -5)
  [ -n "$out" ] && { warn SIG "$lbl: code generates RSA keys of 1024 bits or less" "Raise private_key_bits to 3072+ (or use EC P-384) in the code listed under section 8"; while IFS= read -r l; do detail "$l"; done <<<"$out"; }
  return 0
}
sec_app() {
  section 8 app "Application code"
  local t d src dst found=0
  declare -A done_dir=()
  for d in ${APP_DIRS[@]+"${APP_DIRS[@]}"}; do
    [ -d "$d" ] || { info "--app-dir $d: not a directory"; continue; }
    done_dir[$d]=1; found=1
    scan_code host "$d" "$d"
  done
  if [ ${#APP_DIRS[@]} -eq 0 ] && [ -d /var/www ]; then done_dir[/var/www]=1; found=1; scan_code host /var/www /var/www; fi
  for t in ${PHP_T[@]+"${PHP_T[@]}"}; do
    [ "$t" = host ] && continue
    # prefer the host copy of the code (faster, GNU grep), else search inside the container
    local hostdirs=()
    while IFS='|' read -r src dst; do
      case "$dst" in /var/www*|/app|/app/*|/srv*|/usr/share/nginx/html*) [ -d "$src" ] && hostdirs+=("$src") ;; esac
    done < <(container_mounts "$t")
    if [ ${#hostdirs[@]} -gt 0 ]; then
      for d in "${hostdirs[@]}"; do
        [ -n "${done_dir[$d]:-}" ] && continue; done_dir[$d]=1; found=1
        scan_code host "$d" "$d (mounted in $t)"
      done
    elif cx "$t" test -d /var/www 2>/dev/null; then
      found=1; scan_code "$t" /var/www "container $t:/var/www"
    fi
  done
  [ $found = 0 ] && info "no application code found (use --app-dir DIR)"
  [ $found = 1 ] && [ "${SEC_WARN[8]:-0}" = 0 ] && [ "${SEC_RISK[8]:-0}" = 0 ] && ok CFG "no disabled TLS checks or weak key generation found in the code scanned"
  return 0
}

# ---------------------------------------------------------------------------
# 9. DNS and mail
# ---------------------------------------------------------------------------
base_domain() { # crude registrable-domain guess
  local h=$1 n; n=$(awk -F. '{print NF}' <<<"$h")
  case "$h" in
    *.co.uk|*.org.uk|*.ac.uk|*.gov.uk|*.me.uk|*.com.au|*.net.au|*.org.au|*.co.nz|*.co.jp|*.com.br|*.co.za|*.com.cn)
      [ "$n" -ge 3 ] && awk -F. '{print $(NF-2)"."$(NF-1)"."$NF}' <<<"$h" ;;
    *) [ "$n" -ge 2 ] && awk -F. '{print $(NF-1)"."$NF}' <<<"$h" ;;
  esac
}
sec_dns() {
  section 9 dns "DNS and mail"
  if [ "$NO_NET" = 1 ]; then notchecked "DKIM and DNSSEC (--no-net)"; return; fi
  if ! have dig; then notchecked "DKIM and DNSSEC (dig not installed: dnsutils / bind-utils)"; return; fi
  local doms=() s src=""
  if [ -n "$DOMAINS" ]; then IFS=',' read -r -a doms <<< "$DOMAINS"
  else
    load_web_confs
    mapfile -t doms < <(for s in ${SITES[@]+"${SITES[@]}"}; do base_domain "$(cut -d'|' -f3 <<<"$s")"; done | uniq_lines | head -15)
    [ ${#doms[@]} -gt 0 ] && src="the web server's site names"
    if [ ${#doms[@]} -eq 0 ]; then
      # no web sites: use the names this machine is known by
      mapfile -t doms < <( {
          hostname -f 2>/dev/null; hostname -d 2>/dev/null
          [ -r /etc/mailname ] && cat /etc/mailname
          have postconf && postconf -h mydomain myhostname 2>/dev/null
          local d; for d in ${CERTBOT_DIRS[@]+"${CERTBOT_DIRS[@]}"} /etc/letsencrypt; do ls "$d/live" 2>/dev/null; done
        } | grep -E '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' | grep -viE '\.(local|lan|internal|localdomain|home\.arpa)$|^localhost' |
          while read -r h; do base_domain "${h%-0[0-9][0-9][0-9]}"; done | uniq_lines | head -15)
      [ ${#doms[@]} -gt 0 ] && src="this machine's host name, mail and certificate settings"
    fi
    [ -n "$src" ] && info "domains from $src (use --domains to choose): $(join_by ' ' "${doms[@]}")"
  fi
  [ ${#doms[@]} -gt 0 ] || { info "no domains found on this machine: give some with --domains example.com,example.org"; return; }
  local sels=() d sel rec p k len bytes anyk dnskey algs
  IFS=',' read -r -a sels <<< "$SELECTORS"
  for d in "${doms[@]}"; do
    anyk=0
    for sel in "${sels[@]}"; do
      rec=$(tmo 8 dig +short +time=3 +tries=1 TXT "$sel._domainkey.$d" 2>/dev/null | grep '^"' | sed 's/" "//g; s/"//g' | tr -d ' \n')
      [[ "$rec" == *p=* ]] || continue
      anyk=1
      k=$(sed -n 's/.*k=\([^;]*\).*/\1/p' <<<"$rec"); k=${k:-rsa}
      p=$(sed -n 's/.*p=\([^;]*\).*/\1/p' <<<"$rec")
      if [ -z "$p" ]; then info "DKIM $sel._domainkey.$d: revoked (empty p=)"; continue; fi
      len=${#p}; bytes=$(( len * 3 / 4 ))
      if [ "${k,,}" = ed25519 ]; then info "DKIM $sel._domainkey.$d: Ed25519"
      elif [ $bytes -lt 200 ]; then risk SIG "DKIM $sel._domainkey.$d: RSA-1024 or smaller: weak even before this news; mail could be forged" "Replace the 1024-bit DKIM key for $d (selector $sel) with RSA-2048 or larger"
      elif [ $bytes -lt 330 ]; then info "DKIM $sel._domainkey.$d: RSA-2048 (the most many mail providers allow)"
      else ok SIG "DKIM $sel._domainkey.$d: RSA-$( [ $bytes -lt 460 ] && echo 3072 || echo 4096)"; fi
    done
    [ $anyk = 0 ] && info "$d: no DKIM key at the selectors tried ($SELECTORS)"
    dnskey=$(tmo 8 dig +short +time=3 +tries=1 DNSKEY "$d" 2>/dev/null)
    if [ -n "$dnskey" ]; then
      algs=$(awk '{print $3}' <<<"$dnskey" | sort -u | while read -r a; do
        case $a in 5|7) echo "RSA/SHA-1($a)" ;; 8) echo "RSA/SHA-256" ;; 10) echo "RSA/SHA-512" ;; 13) echo "ECDSA P-256" ;; 14) echo "ECDSA P-384" ;; 15) echo "Ed25519" ;; 16) echo "Ed448" ;; *) echo "alg $a" ;; esac
      done | paste -sd, -)
      case "$algs" in *SHA-1*) warn SIG "DNSSEC for $d signs with $algs" "Roll DNSSEC for $d to algorithm 13/14 or 8" ;; *) info "DNSSEC for $d: $algs (signatures; no post-quantum DNSSEC algorithm is standardised yet)" ;; esac
    fi
  done
  return 0
}

# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------
# tests/run.sh sources the script with PQ_AUDIT_TEST=1 to call the functions
# above on sample input; it stops here, before any section runs
if [ "${PQ_AUDIT_TEST:-0}" = 1 ]; then return 0 2>/dev/null || exit 0; fi
want libs  && sec_libs
want ssh   && sec_ssh
want vpn   && sec_vpn
want web   && sec_web
want certs && sec_certs
want tls   && sec_tls
want db    && sec_db
want app   && sec_app
want dns   && sec_dns

# ---------------------------------------------------------------------------
# what this run could not look inside
# ---------------------------------------------------------------------------
CUR_SEC=0
OUTSIDE=()
if [ "$NO_DOCKER" = 0 ] && [ "$DOCKER" = 0 ] && have docker; then
  OUTSIDE+=("Docker containers: docker ps failed (run as root or in the docker group)")
fi
if have podman; then
  n_pod=$(tmo 10 podman ps -q 2>/dev/null | grep -c .)
  [ "${n_pod:-0}" -gt 0 ] && OUTSIDE+=("$n_pod running Podman container(s): pq-audit reads Docker only; run it inside them")
fi
if have pct && [ $IS_ROOT = 1 ]; then
  n_lxc=$(tmo 15 pct list 2>/dev/null | awk 'NR>1 && $2=="running"' | grep -c .)
  [ "${n_lxc:-0}" -gt 0 ] && OUTSIDE+=("$n_lxc running Proxmox container(s): each is its own system; run pq-audit inside them")
elif have lxc-ls; then
  n_lxc=$(tmo 15 lxc-ls --running 2>/dev/null | wc -w)
  [ "${n_lxc:-0}" -gt 0 ] && OUTSIDE+=("$n_lxc running LXC container(s): each is its own system; run pq-audit inside them")
fi
if [ ${#OUTSIDE[@]} -gt 0 ]; then
  _p "" ""
  _p "${C_B}Not inspected by this run${C_RST}" "Not inspected by this run"
  for m in "${OUTSIDE[@]}"; do notchecked "$m"; done
fi

# ---------------------------------------------------------------------------
# summary
# ---------------------------------------------------------------------------
T_OK=0; T_WARN=0; T_RISK=0; K_RISK=0; K_WARN=0; S_RISKN=0; S_WARNN=0; G_RISKN=0; G_WARNN=0
for i in "${!F_SEV[@]}"; do
  case "${F_SEV[$i]}" in OK) T_OK=$((T_OK+1)) ;; WARN) T_WARN=$((T_WARN+1)) ;; RISK) T_RISK=$((T_RISK+1)) ;; esac
  case "${F_TAG[$i]}:${F_SEV[$i]}" in
    KEX:RISK) K_RISK=$((K_RISK+1)) ;; KEX:WARN) K_WARN=$((K_WARN+1)) ;;
    SIG:RISK) S_RISKN=$((S_RISKN+1)) ;; SIG:WARN) S_WARNN=$((S_WARNN+1)) ;;
    CFG:RISK) G_RISKN=$((G_RISKN+1)) ;; CFG:WARN) G_WARNN=$((G_WARNN+1)) ;;
  esac
done

_s "" ""
box_top "Summary  $MID  $HOSTNAME_S"
hdrp=$(printf '%-26s %4s %5s %5s %8s  %s' "Section" "OK" "WARN" "RISK" "NOT CHKD" "")
box_row "${C_DIM}${hdrp}${C_RST}" "$hdrp"
for n in $(seq 1 $TOTAL); do
  [ -n "${SEC_RAN[$n]:-}" ] || continue
  o=${SEC_OK[$n]:-0}; w=${SEC_WARN[$n]:-0}; r=${SEC_RISK[$n]:-0}; u=${SEC_NC[$n]:-0}
  if [ "$r" -gt 0 ]; then sym=$S_RISK; col=$C_RISK; elif [ "$w" -gt 0 ]; then sym=$S_WARN; col=$C_WARN; elif [ "$o" -gt 0 ]; then sym=$S_OK; col=$C_OK; else sym=$S_SKIP; col=$C_DIM; fi
  name="$n ${SEC_TITLE[$n]}"
  name=${name:0:26}
  plain=$(printf '%-26s %4s %5s %5s %8s  %s' "$name" "$o" "$w" "$r" "$u" "$sym")
  colr=$(printf '%-26s %s%4s%s %s%5s%s %s%5s%s %s%8s%s  %s%s%s' "$name" "$C_OK" "$o" "$C_RST" "$( [ "$w" -gt 0 ] && printf '%s' "$C_WARN")" "$w" "$C_RST" "$( [ "$r" -gt 0 ] && printf '%s' "$C_RISK")" "$r" "$C_RST" "$C_DIM" "$u" "$C_RST" "$col" "$sym" "$C_RST")
  box_row "$colr" "$plain"
done
if [ ${SEC_NC[0]:-0} -gt 0 ]; then
  plain=$(printf '%-26s %4s %5s %5s %8s' "outside the sections" "" "" "" "${SEC_NC[0]}")
  box_row "${C_DIM}${plain}${C_RST}" "$plain"
fi
box_sep
verdict() { # LABEL RISKS WARNS GOODTEXT WARNTEXT RISKTEXT
  local p c
  if [ "$2" -gt 0 ]; then p="$S_RISK $1: $6 ($2)"; c="${C_RISK}$S_RISK${C_RST} ${C_B}$1${C_RST}: $6 ($2)"
  elif [ "$3" -gt 0 ]; then p="$S_WARN $1: $5 ($3)"; c="${C_WARN}$S_WARN${C_RST} ${C_B}$1${C_RST}: $5 ($3)"
  else p="$S_OK $1: $4"; c="${C_OK}$S_OK${C_RST} ${C_B}$1${C_RST}: $4"; fi
  box_row "$c" "$p"
}
verdict "Key exchange " "$K_RISK" "$K_WARN" "post-quantum hybrid wherever tested" "hybrid, with gaps to close" "classical paths found: fix first"
verdict "Signatures   " "$S_RISKN" "$S_WARNN" "strongest classical keys in use" "smaller classical keys to upgrade" "weak keys to replace"
verdict "Configuration" "$G_RISKN" "$G_WARNN" "nothing found" "items to tidy" "problems to fix"
box_sep
# the score covers only what was graded: with nothing graded there is no score,
# and what couldn't be looked at is counted beside it, never as a pass
T_NC=${#NC_MSG[@]}
den=$(( T_OK + T_WARN + 3 * T_RISK )); score=""; [ $den -gt 0 ] && score=$(( 100 * T_OK / den ))
if [ -n "$score" ]; then
  BW=$(( W - 30 )); [ $BW -gt 40 ] && BW=40
  filled=$(( score * BW / 100 ))
  if [ $score -ge 80 ]; then bc=$C_OK; elif [ $score -ge 50 ]; then bc=$C_WARN; else bc=$C_RISK; fi
  bar_p="Readiness $(rep "$BAR_FULL" $filled)$(rep "$BAR_EMPTY" $((BW-filled))) $(printf '%3d%%' $score)"
  bar_c="${C_B}Readiness${C_RST} ${bc}$(rep "$BAR_FULL" $filled)${C_RST}${C_DIM}$(rep "$BAR_EMPTY" $((BW-filled)))${C_RST} ${C_B}$(printf '%3d%%' $score)${C_RST}"
  box_row "$bar_c" "$bar_p"
else
  box_row "${C_B}Readiness${C_RST} ${C_DIM}no score: nothing was graded${C_RST}" "Readiness no score: nothing was graded"
fi
cnt_p="$T_OK ok   $T_WARN warn   $T_RISK risk   $T_NC not checked"
box_row "${C_OK}$T_OK ok${C_RST}   ${C_WARN}$T_WARN warn${C_RST}   ${C_RISK}$T_RISK risk${C_RST}   ${C_DIM}$T_NC not checked${C_RST}" "$cnt_p"
box_bottom

# actions: risks first, de-duplicated
if [ ${#A_MSG[@]} -gt 0 ]; then
  _s "" ""
  _s "${C_B}What to do, most important first${C_RST}" "What to do, most important first"
  declare -A seen_a=(); n=0; shown=0
  for sev in RISK WARN; do
    for i in "${!A_MSG[@]}"; do
      [ "${A_SEV[$i]}" = "$sev" ] || continue
      key="${A_MSG[$i]}"; [ -n "${seen_a[$key]:-}" ] && continue; seen_a[$key]=1
      n=$((n+1))
      if [ $shown -lt 25 ]; then
        if [ "$sev" = RISK ]; then sym=$S_RISK; col=$C_RISK; else sym=$S_WARN; col=$C_WARN; fi
        _s "  ${col}${sym}${C_RST} $(printf '%2d.' $n) ${C_DIM}[${A_TAG[$i]}]${C_RST} ${A_MSG[$i]}" "  ${sym} $(printf '%2d.' $n) [${A_TAG[$i]}] ${A_MSG[$i]}"
        shown=$((shown+1))
      fi
    done
  done
  [ $n -gt $shown ] && _s "  ${C_DIM}... and $((n-shown)) more$( [ -n "$REPORT" ] && printf ' (all in %s)' "$REPORT")${C_RST}" "  ... and $((n-shown)) more"
fi
_s "" ""
_s "${C_DIM}Key exchange first: it protects traffic that can be recorded today. Signatures matter at the${C_RST}" "Key exchange first: it protects traffic that can be recorded today. Signatures matter at the"
_s "${C_DIM}time of an attack: OpenSSH 10.6+ has post-quantum keys (ssh-mldsa44-ed25519); certificates${C_RST}" "time of an attack: OpenSSH 10.6+ has post-quantum keys (ssh-mldsa44-ed25519); certificates"
_s "${C_DIM}and DKIM have none to use yet, so the strongest classical keys are the right choice there.${C_RST}" "and DKIM have none to use yet, so the strongest classical keys are the right choice there."
_s "${C_DIM}NIST's dates (30 Dec 2026): P-256, Ed25519 and X25519 on their own are deprecated now and not${C_RST}" "NIST's dates (30 Dec 2026): P-256, Ed25519 and X25519 on their own are deprecated now and not"
_s "${C_DIM}allowed after 2027; RSA and P-384 are deprecated after 2028 and planned to end after 2032.${C_RST}" "allowed after 2027; RSA and P-384 are deprecated after 2028 and planned to end after 2032."
_s "${C_DIM}pq-audit changed nothing on this system.${C_RST}" "pq-audit changed nothing on this system."
[ -n "$REPORT" ] && printf '%sreport: %s%s\n' "$C_DIM" "$REPORT" "$C_RST"

# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
json_esc() { local s=$1; s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}; s=${s//$'\n'/\\n}; s=${s//$'\r'/}; printf '%s' "$s"; }
if [ -n "$JSON" ]; then
  {
    printf '{\n  "tool": "pq-audit", "version": "%s", "host": "%s", "time": "%s",\n' "$VERSION" "$(json_esc "$HOSTNAME_S")" "$NOW_S"
    printf '  "totals": {"ok": %d, "warn": %d, "risk": %d, "not_checked": %d, "score": %s},\n' "$T_OK" "$T_WARN" "$T_RISK" "$T_NC" "${score:-null}"
    printf '  "not_checked": ['
    for i in "${!NC_MSG[@]}"; do
      printf '%s\n    {"section": %d, "message": "%s"}' "$( [ "$i" -gt 0 ] && printf ',')" "${NC_SEC[$i]}" "$(json_esc "${NC_MSG[$i]}")"
    done
    [ ${#NC_MSG[@]} -gt 0 ] && printf '\n  '
    printf '],\n'
    printf '  "findings": [\n'
    for i in "${!F_SEV[@]}"; do
      printf '    {"section": %d, "section_name": "%s", "severity": "%s", "tag": "%s", "message": "%s"}%s\n' \
        "${F_SEC[$i]}" "$(json_esc "${SEC_TITLE[${F_SEC[$i]}]:-}")" "${F_SEV[$i]}" "${F_TAG[$i]}" "$(json_esc "${F_MSG[$i]}")" \
        "$( [ "$i" -lt $(( ${#F_SEV[@]} - 1 )) ] && printf ',')"
    done
    printf '  ],\n  "actions": [\n'
    declare -A seen_j=(); first=1
    for i in "${!A_MSG[@]}"; do
      [ -n "${seen_j[${A_MSG[$i]}]:-}" ] && continue; seen_j[${A_MSG[$i]}]=1
      [ $first = 1 ] || printf ',\n'; first=0
      printf '    {"severity": "%s", "tag": "%s", "action": "%s"}' "${A_SEV[$i]}" "${A_TAG[$i]}" "$(json_esc "${A_MSG[$i]}")"
    done
    printf '\n  ]\n}\n'
  } > "$JSON"
fi

if [ "$T_RISK" -gt 0 ]; then exit 2; elif [ "$T_WARN" -gt 0 ]; then exit 1; else exit 0; fi
