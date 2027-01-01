#!/usr/bin/env bash
#
# Offline tests for pq-audit: sample config lines and command lines with known
# answers. Needs nothing but bash, coreutils and python3 (for the JSON check);
# no network, no root, no Docker. Run from anywhere: tests/run.sh

HERE=$(cd "$(dirname "$0")" && pwd)
SCRIPT="$HERE/../pq-audit.sh"
PASS=0; FAIL=0
WORK=$(mktemp -d "${TMPDIR:-/tmp}/pq-audit-test.XXXXXX")

check() { # NAME EXPECTED ACTUAL
  if [ "$2" = "$3" ]; then PASS=$((PASS+1)); printf '  ok    %s\n' "$1"
  else FAIL=$((FAIL+1)); printf '  FAIL  %s\n        expected: %s\n        got:      %s\n' "$1" "$2" "$3"; fi
}
contains() { # NAME NEEDLE HAYSTACK
  if [[ "$3" == *"$2"* ]]; then PASS=$((PASS+1)); printf '  ok    %s\n' "$1"
  else FAIL=$((FAIL+1)); printf '  FAIL  %s\n        expected to contain: %s\n        got: %s\n' "$1" "$2" "$3"; fi
}

echo "command line"
out=$(bash "$SCRIPT" --only shh 2>&1); rc=$?
check "--only with a misspelt section is refused" 64 "$rc"
contains "  ...and names the bad section" "unknown section 'shh'" "$out"
bash "$SCRIPT" --skip ssh,foo >/dev/null 2>&1; check "--skip with an unknown section is refused" 64 "$?"
out=$(bash "$SCRIPT" --skip libs,ssh,vpn,web,certs,tls,db,app,dns --no-net --no-docker --no-color --ascii \
        --json "$WORK/empty.json" 2>&1); rc=$?
check "skipping every section exits 0" 0 "$rc"
contains "  ...and gives no score" "no score: nothing was graded" "$out"
check "  ...JSON parses, with score null" "None" \
  "$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["totals"]["score"])' "$WORK/empty.json" 2>&1)"

# load the functions without running any section
set -- --no-docker --no-net --no-color --ascii -q
PQ_AUDIT_TEST=1 source "$SCRIPT"
set +u
reset() { F_SEV=(); F_MSG=(); NC_MSG=(); NC_SEC=(); }
sevs() { join_by ' ' ${F_SEV[@]+"${F_SEV[@]}"}; }

echo "key grading"
g() { grade_key $1; printf '%s|%s' "$G_SEV" "$G_LABEL"; }
check "RSA-2048 is WARN"              "WARN|RSA-2048"     "$(g 'RSA 2048')"
check "RSA-1024 is RISK"              "RISK|RSA-1024"     "$(g 'RSA 1024')"
check "RSA-4096 is OK"                "OK|RSA-4096"       "$(g 'RSA 4096')"
check "ECDSA P-384 is OK"             "OK|ECDSA P-384"    "$(g 'EC 384')"
check "Ed25519 is WARN"               "WARN|Ed25519"      "$(g 'ED25519 256')"
check "ML-DSA-44 + Ed25519 is OK"     "OK|ML-DSA-44 + Ed25519 (hybrid post-quantum)" "$(g 'mldsa44-ed25519 0')"
check "ssh-keygen style ML-DSA name"  "OK|ML-DSA-44 + Ed25519 (hybrid post-quantum)" "$(g 'ML-DSA-44-ED25519 0')"
check "experimental @openssh.com name is WARN" "WARN" "$(g 'mldsa44-ed25519@openssh.com 0' | cut -d'|' -f1)"

echo "authorized_keys lines"
FAKE="AAAAE2Zha2Uta2V5LWZvci10ZXN0aW5n"
check "ML-DSA key with options and comment" "ssh-mldsa44-ed25519 $FAKE" \
  "$(ak_key "from=\"10.0.0.0/8\",no-pty ssh-mldsa44-ed25519 $FAKE me@laptop")"
check "ECDSA P-384 key"   "ecdsa-sha2-nistp384 $FAKE" "$(ak_key "ecdsa-sha2-nistp384 $FAKE x")"
check "comment-only line" "" "$(ak_key "# ssh-rsa is not used here")"
check "unreadable ML-DSA key falls back to its type name" "mldsa44-ed25519 0" "$(sshkey_family -k "ssh-mldsa44-ed25519 $FAKE")"
check "type names map to families" "EC 384" "$(sshkey_type_name ecdsa-sha2-nistp384)"

check "ML-DSA-87 + P-384 is OK" "OK|ML-DSA-87 + ECDSA P-384 (hybrid post-quantum)" "$(g 'mldsa87-p384 0')"
check "ML-DSA-87 key line" "ssh-mldsa87-p384 $FAKE" "$(ak_key "ssh-mldsa87-p384 $FAKE x")"

echo "old Diffie-Hellman in SSH"
d() { ssh_dh_grade "$1" "$2"; printf '%s|%s' "$DH_SEV" "$DH_WHAT"; }
check "current defaults: nothing to report" "|" "$(d mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp384 2047)"
check "group16 and group18 are fine" "|" "$(d diffie-hellman-group16-sha512,diffie-hellman-group18-sha512 2047)"
check "group14-sha256 is WARN" "WARN|diffie-hellman-group14-sha256 (2048-bit)" "$(d diffie-hellman-group14-sha256 0)"
check "group1 is RISK even after a WARN" RISK "$(d diffie-hellman-group14-sha256,diffie-hellman-group1-sha1 0 | cut -d'|' -f1)"
check "a WARN doesn't hide an earlier RISK" RISK "$(d diffie-hellman-group1-sha1,diffie-hellman-group14-sha256 0 | cut -d'|' -f1)"
check "group exchange with 2048-bit moduli" "WARN|diffie-hellman-group-exchange-sha256 (moduli from 2048 bits)" "$(d diffie-hellman-group-exchange-sha256 2047)"
check "group exchange with 3072-bit moduli" "|" "$(d diffie-hellman-group-exchange-sha256 3071)"

echo "saved host keys"
K="$WORK/known_hosts"; E="AAAAE2VjZHNh"
k() { known_hosts_scan "$K"; printf '%s/%s %s/%s [%s]' $KH_WEAK $KH_HOSTS $KH_HWEAK $KH_HASHED "$KH_LIST"; }
printf '%s\n' "# comment" "a.example,10.0.0.1 ssh-ed25519 $E" "a.example ecdsa-sha2-nistp384 $E" "b.example ecdsa-sha2-nistp256 $E" \
  "b.example ssh-ed25519 $E" "@revoked c.example ssh-ed25519 $E" "@cert-authority *.example ssh-ed25519 $E comment" > "$K"
check "only the host without a strong key is listed" "1/2 0/0 [b.example]" "$(k)"
known_hosts_scan "$K"; check "  ...and the CA is kept apart" "ED25519 256" "${KH_CA%$'\n'}"
printf '%s\n' "|1|aaa=|bbb= ssh-ed25519 $E" "|1|ccc=|ddd= ecdsa-sha2-nistp384 $E" > "$K"
reset; report_known_hosts me "$K" >/dev/null; check "hashed names, mixed: not checked, no grade" "|1" "$(sevs)|${#NC_MSG[@]}"
printf '|1|aaa=|bbb= ssh-ed25519 %s' "$E" > "$K"
reset; report_known_hosts me "$K" >/dev/null; check "hashed names, all weak (no final newline)" "WARN" "$(sevs)"

if command -v ssh-keygen >/dev/null; then
  ssh-keygen -q -t ecdsa -b 384 -N '' -f "$WORK/hk3"; ssh-keygen -q -t ed25519 -N '' -f "$WORK/hk2"
  echo "a.example $(cut -d' ' -f1,2 "$WORK/hk3.pub")" > "$K"; ssh-keygen -q -H -f "$K" >/dev/null 2>&1
  printf '%s\n' "a.example $(cut -d' ' -f1,2 "$WORK/hk2.pub")" "b.example $(cut -d' ' -f1,2 "$WORK/hk2.pub")" >> "$K"
  check "a strong key under a hashed name counts" "1/2 0/1 [b.example]" "$(k)"
fi

echo "private login keys"
mkdir -p "$WORK/ssh"; printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nx\n' > "$WORK/ssh/id_test"
printf 'ssh-ed25519 %s\n' "$E" > "$WORK/ssh/id_test.pub"; echo "Host *" > "$WORK/ssh/config"
check "only the private key is found" "$WORK/ssh/id_test" "$(private_keys "$WORK/ssh")"
if command -v ssh-keygen >/dev/null; then
  mkdir -p "$WORK/home/.ssh"; ssh-keygen -q -t ecdsa -b 384 -N secret -f "$WORK/home/.ssh/a"; ssh-keygen -q -t ed25519 -N '' -f "$WORK/home/.ssh/b"
  rm "$WORK/home/.ssh/"*.pub
  printf 'cert-authority,no-pty %s\n' "$(ssh-keygen -yf "$WORK/home/.ssh/b")" > "$WORK/home/.ssh/authorized_keys"
  getent() { echo "me:x:1000:1000::$WORK/home:/bin/sh"; }
  reset; ssh_accounts >/dev/null; unset -f getent; out=$(printf "%s\n" "${F_MSG[@]}")
  contains "a locked P-384 key is recognised" "1$TIMES ECDSA P-384" "$out"
  contains "  ...and the Ed25519 one beside it" "1$TIMES Ed25519" "$out"
  contains "a cert-authority line is reported as a CA" "me: CA keys trusted for logins" "$out"
fi
check "CA type from a host certificate" "EC 384" "$(ssh_ca_family ECDSA ecdsa-sha2-nistp384)"
check "an RSA CA's size isn't guessed" "" "$(ssh_ca_family RSA rsa-sha2-512)"

echo "IPsec"
i() { ike_grade "$1"; printf '%s|%s' "$IKE_SEV" "$IKE_WHAT"; }
check "hybrid proposal" "OK|ML-KEM offered" "$(i aes256gcm16-prfsha384-x25519-ke1_mlkem768)"
check "classical only" "RISK|classical key exchange only" "$(i aes256-sha256-ecp384)"
check "group 24 is refused even beside ML-KEM" "RISK|old Diffie-Hellman groups (modp2048s256)" "$(i aes256-sha256-modp2048s256,aes256gcm16-x25519-ke1_mlkem768)"
check "Libreswan spelling" "RISK|old Diffie-Hellman groups (dh23)" "$(i 'aes256-sha2;dh23')"
check "no key exchange named" "|" "$(i aes256-sha256)"
printf '%s\n' "conn x" "  ike=aes256-sha256-modp1024!  # old" "  proposals = aes256-x25519" "  leftid=a" > "$WORK/ipsec.conf"
check "proposals read from a file" "aes256-sha256-modp1024! aes256-x25519" "$(ike_proposals "$WORK/ipsec.conf" | paste -sd' ' -)"

echo "TLS Diffie-Hellman"
echo "Peer Temp Key: DH, 2048 bits" > "$WORK/tls"; check "DHE size" 2048 "$(dhe_bits "$WORK/tls")"
echo "Peer Temp Key: ECDH, prime256v1, 256 bits" > "$WORK/tls"; check "ECDHE isn't DHE" "" "$(dhe_bits "$WORK/tls")"

echo "host key advice"
contains "strong key present: retire the weak ones" "Retire the weak host keys (ECDSA P-256, Ed25519)" \
  "$(hostkey_advice "ECDSA P-384, RSA-3072" "ECDSA P-256, Ed25519")"
contains "  ...keeping the strong ones" "keeping ECDSA P-384, RSA-3072" \
  "$(hostkey_advice "ECDSA P-384, RSA-3072" "ECDSA P-256, Ed25519")"
contains "no strong key: add one first" "Add an ECDSA P-384 host key" "$(hostkey_advice "" "RSA-2048, Ed25519")"

echo "web server group lists"
reset; analyse_groups host "X25519MLKEM768/X25519:prime256v1:secp384r1" >/dev/null; check "hybrid in its own first tier" "OK" "$(sevs)"
reset; analyse_groups host "X25519MLKEM768:X25519:prime256v1" >/dev/null;           check "colon trap" "WARN" "$(sevs)"
reset; analyse_groups host "X25519:prime256v1:secp384r1" >/dev/null;               check "no hybrid group" "RISK" "$(sevs)"
reset; analyse_groups host "X25519/X25519MLKEM768" >/dev/null;                     check "classical first" "WARN" "$(sevs)"
reset; analyse_groups host "X25519MLKEM768" >/dev/null;                            check "hybrid only: no classical fallback" "OK WARN" "$(sevs)"
check "group names" "X25519MLKEM768 P-256 P-384" "$(canon_group x25519mlkem768) $(canon_group secp256r1) $(canon_group '*secp384r1')"

echo "OpenVPN"
ovpn_versions "OpenVPN 2.6.12 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [PKCS11] [MH/PKTINFO] [AEAD] [DCO]
library versions: OpenSSL 3.0.15 3 Sep 2024, LZO 2.10"
check "version line parsed" "2.6.12|OpenSSL 3.0.15" "$OV|$OV_LIB"
conf() { printf '%s\n' "$@" > "$WORK/t.conf"; }
conf "dev tun" "tls-crypt ta.key"
reset; ovpn_grade "$WORK/t.conf" 2.6.12 "OpenSSL 3.0.15" >/dev/null; check "2.6 with tls-crypt: classical, wrapped" "WARN OK" "$(sevs)"
conf "dev tun" "tls-groups X25519MLKEM768:X25519"
reset; ovpn_grade "$WORK/t.conf" 2.7.0 "OpenSSL 3.5.1" >/dev/null;  check "2.7 + OpenSSL 3.5, hybrid first" "OK" "$(sevs)"
conf "tls-groups X25519:prime256v1" "tls-crypt-v2 c.key"
reset; ovpn_grade "$WORK/t.conf" 2.7.0 "OpenSSL 3.5.1" >/dev/null;  check "2.7, group list shuts out ML-KEM" "RISK OK" "$(sevs)"
conf "tls-groups X25519MLKEM768:X25519"
reset; ovpn_grade "$WORK/t.conf" 2.6.12 "OpenSSL 3.5.1" >/dev/null; check "asks for ML-KEM on 2.6" "WARN WARN" "$(sevs)"
conf "dev tun"
reset; ovpn_grade "$WORK/t.conf" 2.7.0 "mbed TLS 3.6.0" >/dev/null; check "2.7 with mbed TLS" "WARN WARN" "$(sevs)"
conf "dev tun" "tls-crypt ta.key"
reset; ovpn_grade "$WORK/t.conf" 2.7.0 "OpenSSL 3.5.1" >/dev/null
check "2.7 + 3.5, no tls-groups: graded OK for tls-crypt" "OK" "$(sevs)"
check "  ...and the hybrid marked not checked" "1" "${#NC_MSG[@]}"

rm -rf "$WORK"
echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
