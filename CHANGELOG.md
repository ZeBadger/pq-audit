# Changelog

The latest version of pq-audit is always
[`pq-audit.sh` on the main branch](https://github.com/ZeBadger/pq-audit/blob/main/pq-audit.sh).
`./pq-audit.sh --version` shows which one you have.

## 2.2.0 (January 2027)

Follows NIST's accelerated timetable of 30 December 2026.

- **Saved host keys**: finds servers that an account knows only by a weak host
  key (`known_hosts`). Those connections report "REMOTE HOST IDENTIFICATION HAS
  CHANGED" once the server retires its P-256 and Ed25519 keys.
- **Private login keys**: the type of every private key in each user's `~/.ssh`.
- **Old Diffie-Hellman**: groups 1 and 14 and small group-exchange primes in
  SSH, DHE under 3072 bits in TLS, and IKE groups 1, 2, 5 and 22-24 in IPsec.
- **IPsec proposals**: strongSwan and Libreswan settings graded as ML-KEM,
  classical only, or not allowed any more.
- **SSH certificate authorities**: keys trusted to sign logins, host keys and
  host certificates.
- Recognises `ssh-mldsa87-p384` (ML-DSA-87 with ECDSA P-384), in development in
  OpenSSH.
- NIST's 2027, 2028 and 2032 dates in the report and the README.

More is checked, so a server can score lower than it did with 2.1.0.

## 2.1.0 (December 2026)

- Post-quantum SSH keys (`ssh-mldsa44-ed25519`, OpenSSH 10.6).
- "Not checked" lines: what couldn't be inspected, and why.
- OpenVPN 2.7 hybrid ML-KEM, graded apart from `tls-crypt`.
- Misspelt section names are refused. Offline tests.

## 2.0.0 (December 2026)

- First public version.
