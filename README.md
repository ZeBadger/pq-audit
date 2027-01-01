# pq-audit: post-quantum cryptography audit for Linux servers

**A read-only post-quantum readiness audit for Linux servers: SSH, TLS,
certificates, VPN, databases and DNS.**

**Latest version: 2.2.0 (January 2027)**, updated for
[NIST's accelerated timetable](#nists-dates-2027-2028-and-2032) of 30 December
2026. See [what's new](#whats-new).

One Bash script. It works out what runs on a server, on the host and inside its
Docker containers, and checks the cryptography of each part against the
post-quantum era. While it runs it shows a live report. It finishes with a
summary, a readiness score and a to-do list, most important first.

It changes nothing on the system it audits.

```bash
curl -fsSLO https://raw.githubusercontent.com/ZeBadger/pq-audit/main/pq-audit.sh
less pq-audit.sh            # read it first: you're about to run it as root
chmod +x pq-audit.sh
sudo ./pq-audit.sh
```

It doesn't ask for root itself: run it with `sudo` (or as root) for the full
audit. See [Usage](#usage) for what it can and can't see without root.

---

## Why

Large quantum computers, and possibly better classical attacks, threaten the
RSA and elliptic-curve cryptography most servers use today. The two halves of
that risk need different answers.

| | What it protects | When it matters | What to do |
|---|---|---|---|
| **[KEX] Key exchange** | The keys that encrypt each connection | **Now.** Traffic recorded today can be decrypted later ("harvest now, decrypt later") | Use **hybrid** post-quantum key exchange: `X25519MLKEM768` for TLS, `mlkem768x25519-sha256` / `sntrup761x25519` for SSH |
| **[SIG] Signatures** | Identity: certificates, host keys, login keys | Only at the moment of an attack | SSH: hybrid `ssh-mldsa44-ed25519` keys where both ends run OpenSSH 10.6+. Certificates and DKIM: the strongest classical keys (ECDSA P-384, RSA-3072+) until post-quantum ones are offered |

### NIST's dates: 2027, 2028 and 2032

On 30 December 2026 NIST
[brought forward the end of RSA and elliptic curves](https://csrc.nist.gov/News/2026/accelerating-cryptographic-algorithm-transition).
For classical cryptography used on its own:

| | Deprecated | No longer allowed |
|---|---|---|
| Diffie-Hellman with FIPS 186-type parameters (such as IKE groups 22-24) | | **now** |
| Curves under 384 bits: P-256, Ed25519, X25519 | **now** | after 2027 |
| RSA, P-384 and larger curves | after 2028 | after 2032 (planned) |

pq-audit answers the practical question behind those dates: **which of my
servers still use P-256, Ed25519, RSA-2048 or old Diffie-Hellman, and where?**

Hybrid key exchange is already in OpenSSL 3.5+ and OpenSSH 9.0+. On most
current servers it's a configuration change, not a project. pq-audit tells you
where you already have it, where you don't, and what's in the way.

Findings are graded **RISK** (fix first), **WARN** (plan it) or **OK**, and
tagged **[KEX]**, **[SIG]** or **[CFG]** (general configuration).

## What's new

**2.2.0 (January 2027)** finds weak host keys saved in `known_hosts`, weak
private login keys, old Diffie-Hellman in SSH, TLS and IPsec, and weak SSH
certificate authorities. It also knows NIST's new dates.

Older versions are in the [changelog](CHANGELOG.md).

## What it checks

pq-audit finds the software on its own. You don't have to tell it about
containers or config paths. It looks on the host and inside running Docker
containers, both by container and image name and by the processes actually
running, so containers with unhelpful names are found too.

| # | Section | What it looks at |
|---|---|---|
| 1 | **Crypto libraries** | OpenSSL version on the host and inside each container. Can nginx, Apache (mod_ssl), PHP and curl actually do hybrid ML-KEM? |
| 2 | **SSH** | The key exchanges sshd offers (from `sshd -T`). A **live test**: does a modern client really get ML-KEM, and what does a classical-only client get? Old Diffie-Hellman methods (groups 1 and 14, group exchange with small primes). Host key types and sizes. SSH certificate authorities. For every user: key types in `authorized_keys`, private keys in `~/.ssh`, and **servers saved in `known_hosts` only by a weak key**, which would report a changed host key once that server retires it |
| 3 | **VPN** | WireGuard pre-shared keys (they protect a tunnel even if Curve25519 falls). OpenVPN: hybrid ML-KEM in `tls-groups` (2.7+ with OpenSSL 3.5+) and `tls-crypt`, graded separately. IPsec proposals (`ipsec.conf`, swanctl): ML-KEM, classical only, or Diffie-Hellman groups that must go (1, 2, 5, 22-24). A note on Tailscale |
| 4 | **Web servers** | **nginx / OpenResty** (`nginx -T`) and **Apache httpd** (every included file). Allowed TLS versions, including Apache's `+`/`-` `SSLProtocol` rules. Group lists (`ssl_ecdh_curve`, `ssl_conf_command Groups`, `SSLOpenSSLConfCmd Groups`), including the **colon trap** (below). Collects every TLS site name |
| 5 | **Certificates** | Key type and size, signature algorithm, CA chain and expiry for site certificates and certbot / Let's Encrypt folders. certbot's renewal settings: will renewals keep the key type you chose? |
| 6 | **Live TLS handshakes** | For each site found (or `--probe` target): Is the hybrid negotiated? Is an X25519-only client steered to the hybrid? What does a non-post-quantum client get? Is static-RSA key exchange (no forward secrecy) accepted? Finite-field Diffie-Hellman (DHE) under 3072 bits? TLS 1.0/1.1? Which certificate is served? |
| 7 | **Databases** | MariaDB and MySQL (5.7, 8.0, 8.4). Is it listening on the network, including Debian's `mariadb.socket` that overrides `bind-address`, MySQL's port 33060, and Docker published ports? Is TLS available? Which accounts may log in from other hosts? |
| 8 | **Application code** | Scans web roots (PHP, JavaScript, Python …) for TLS certificate checks turned off (`CURLOPT_SSL_VERIFYPEER => false`, `verify_peer`, …), public-key JWT algorithms (RS/PS/ES/EdDSA, which are classical signatures) and code that generates RSA keys of 1024 bits or less |
| 9 | **DNS and mail** | DKIM key sizes at common selectors and DNSSEC signing algorithms for your domains (taken from the site names found, or `--domains`) |

### The colon trap

OpenSSL's group list uses `:` between groups and `/` between preference
**tiers**. With `X25519MLKEM768:X25519`, a client that sends only an X25519
key share gets plain X25519. The server accepts what's offered rather than
asking for the hybrid. With `X25519MLKEM768/X25519`, the server asks that
client to retry with the hybrid. pq-audit checks the configuration for this
and confirms it with a live handshake.

## What the report looks like

```
╭──────────────────────────────────────────────────────────────────────────────╮
│ pq-audit 2.2.0  ·  post-quantum readiness audit  ·  read-only                │
│ host  web1.example.org  ·  Debian GNU/Linux 13 (trixie)                      │
│ user  root  ·  docker: 6 containers  ·  2026-12-07 23:28 UTC                 │
├──────────────────────────────────────────────────────────────────────────────┤
│ found  nginx: nginx  ·  apache: phpmyadmin  ·  db: mariadb                   │
│        php: php  ·  wireguard: -                                             │
│ key    ✔ ok   ▲ warn   ✖ risk   · info      [KEX] [SIG] [CFG]: see --help    │
╰──────────────────────────────────────────────────────────────────────────────╯

━━ [2/9] SSH ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ✔ [KEX] sshd offers post-quantum key exchange: mlkem768x25519-sha256,sntrup761x25519-sha512
  ✔ [KEX] live: this host's own ssh client negotiates mlkem768x25519-sha256
  · a classical-only client still gets in (using ecdh-sha2-nistp384): fine for old clients, they just aren't protected
  ▲ [SIG] host keys: RSA-3072, ECDSA P-256 (weak), Ed25519 (weak)

━━ [6/9] Live TLS handshakes ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ✔ [KEX] example.org: hybrid X25519MLKEM768 · X25519-first client moved to hybrid · non-PQ clients get P-384 · no static RSA · cert ECDSA P-384
  ✖ [KEX] legacy.example.org: NO TLS 1.3: classical TLS 1.2 (P-256) · STATIC-RSA AES128-GCM-SHA256 accepted · TLS 1.1 accepted · cert RSA-2048

╭─ Summary  ·  web1.example.org ───────────────────────────────────────────────╮
│ Section                      OK  WARN  RISK NOT CHKD                         │
│ 1 Crypto libraries            4     0     0        0  ✔                      │
│ 2 SSH                         3     1     0        0  ▲                      │
│ 6 Live TLS handshakes         1     0     1        1  ✖                      │
├──────────────────────────────────────────────────────────────────────────────┤
│ ✖ Key exchange : classical paths found: fix first (1)                        │
│ ▲ Signatures   : smaller classical keys to upgrade (1)                       │
│ ✔ Configuration: nothing found                                               │
├──────────────────────────────────────────────────────────────────────────────┤
│ Readiness ████████████████████████████░░░░░░░░░░░░  70%                      │
│ 8 ok   1 warn   1 risk   1 not checked                                       │
╰──────────────────────────────────────────────────────────────────────────────╯

What to do, most important first
  ✖  1. [KEX] Enable TLS 1.3 on legacy.example.org: hybrid key exchange needs it
  ✖  2. [KEX] Disable static-RSA cipher suites on legacy.example.org (allow ECDHE suites only)
  ✖  3. [KEX] Turn off TLS 1.0/1.1 on legacy.example.org
  ▲  4. [SIG] Retire the weak host keys (ECDSA P-256, Ed25519): remove their HostKey lines from sshd_config or sshd_config.d and restart sshd, keeping RSA-3072. Check first that your clients already know the stronger key, or they will see a host key change

pq-audit changed nothing on this system.
```

### Score and "not checked"

The readiness score is worked out from what was graded: OK findings against
warnings, with each risk counting three times. It says nothing about what
wasn't looked at, so the report lists that separately: a **not checked** line
says what couldn't be inspected and why (not root, `--no-net`, a site beyond
`--sites`, Podman or LXC containers, an OpenVPN setting only its log can
confirm). The summary counts them per section, and the JSON lists them under
`not_checked`. A missing service is reported as missing; an uninspected one as
not checked. If nothing was graded, there is no score.

In a terminal the report is in colour, and a spinner shows what's being read
or probed. It uses plain ASCII instead of box-drawing characters when the
locale isn't UTF-8.

## Usage

```
sudo ./pq-audit.sh [options]
```

Run it as root for the full picture: `sshd -T`, `nginx -T`, WireGuard and
Docker all need it. Without root it still runs and says what it couldn't see.

| Option | |
|---|---|
| `--probe HOST[:PORT]` | Also probe this TLS endpoint (repeatable). Works for any server, including Caddy, HAProxy, Traefik, mail servers and remote hosts |
| `--sites N` | Probe at most N of the site names found (default 20, `0` = none) |
| `--web LIST`, `--apache LIST`, `--db LIST`, `--php LIST`, `--wg LIST` | Choose what to audit instead of auto-detecting: `host`, `none`, or container names |
| `--no-docker` | Don't look inside Docker containers |
| `--cert-dir DIR` | Also scan DIR for certificates (repeatable) |
| `--app-dir DIR` | Also scan DIR for application code (repeatable) |
| `--domains LIST` | Domains for the DKIM/DNSSEC checks |
| `--selectors LIST` | DKIM selectors to try (default: common ones such as `default`, `google`, `selector1`) |
| `--only LIST` / `--skip LIST` | Run or skip sections: `libs ssh vpn web certs tls db app dns` |
| `--no-net` | No network at all: skip live handshakes and DNS lookups |
| `--report FILE` | Also write a plain-text report |
| `--json FILE` | Also write the findings as JSON, for scripts and dashboards |
| `-q`, `--quiet` | Print only the summary |
| `--ascii` / `--unicode`, `--color` / `--no-color` | Output style (`NO_COLOR` is honoured) |

Examples:

```bash
sudo ./pq-audit.sh                                  # everything, auto-detected
sudo ./pq-audit.sh --only ssh,tls                   # just SSH and the live TLS tests
sudo ./pq-audit.sh --probe mail.example.org:993     # also test an IMAPS server
sudo ./pq-audit.sh -q --json /root/pq.json          # summary on screen, details as JSON
./pq-audit.sh --no-net --report pq.txt              # offline, as a normal user
```

### Database checks

Without a login, pq-audit still checks whether the database is reachable from
the network. To include TLS and account checks it needs to log in. As root on
the host it tries the local socket. Otherwise set `DB_USER` and `MYSQL_PWD` in
the environment, never on the command line:

```bash
read -rs MYSQL_PWD; export MYSQL_PWD DB_USER=root
sudo -E ./pq-audit.sh --only db
```

### Exit status

| Code | Meaning |
|---|---|
| `0` | Nothing worse than OK |
| `1` | Warnings |
| `2` | Risks |
| `64` | Bad usage, including an unknown section name in `--only` / `--skip` |

That makes it easy to run from cron or CI and alert on a non-zero result.

## Requirements

- Linux and Bash 4.3+.
- `openssl`: the more recent, the better. A client without ML-KEM can still
  test most things, and the report says when a result is limited by the
  client.
- Optional, used when present: `ssh`, `ss`, `docker`, `curl`, `dig`
  (`dnsutils` / `bind-utils`) for the DNS section, `timeout`, `wg`,
  `systemctl`, `postconf`.

Nothing is installed and nothing needs to be.

## Is it safe to run?

It's built to be:

- **Read-only.** It reads configuration (`sshd -T`, `nginx -T`, Apache's
  include list, certbot's renewal files), certificates and public keys. To
  find private SSH keys it reads the first line of the files in `~/.ssh` and
  asks `ssh-keygen -l` for their type. It never prints private keys or
  passwords, and it doesn't read `/etc/shadow`.
- **Visible side effects only.** The SSH test makes two connections to
  `127.0.0.1` that stop before logging in, so sshd logs them. The TLS test
  makes a few handshakes per site. DNS lookups go to your normal resolver.
  `--no-net` turns all of that off.
- **Cleans up.** Temporary files go in a private directory under `$TMPDIR`
  (or `/tmp`) and are removed on exit.

As with any script you run as root, read it first. It's one file.

## Limits

- It audits what it can see from one machine. A reverse proxy, CDN or load
  balancer in front of your sites is a separate system: run pq-audit there, or
  `--probe` your public hostnames.
- Only Docker containers are inspected (not Podman or LXC from the inside).
  Running Podman and LXC/Proxmox containers are listed as not checked: run
  pq-audit inside them.
- Caddy, HAProxy, Traefik, lighttpd and mail servers are noted if running, but
  only tested through `--probe`.
- Post-quantum signatures exist for SSH only: OpenSSH 10.6 (October 2026)
  added the hybrid `ssh-mldsa44-ed25519` (and `ssh-mldsa87-p384` is in
  development). Both ends need 10.6+, so keep a
  classical key alongside it. Web PKI, DKIM and DNSSEC have none yet; there the
  advice is the strongest classical option available today.
- OpenSSH's default on Debian and Ubuntu is to hash the names in `known_hosts`.
  Hashing hides which entries belong to the same server, so a mix of strong and
  weak entries is listed as not checked.
- IPsec is read from the configuration files only, and hasn't been tried against
  a live strongSwan or Libreswan server.
- The MySQL 8.x paths follow MySQL's documented behaviour. They've been tested
  less than the MariaDB ones; reports are welcome.

## Contributing

Issues and pull requests are welcome, especially:

- output from distributions and setups it hasn't seen;
- false positives;
- other web servers to audit in depth.

Please run `bash -n pq-audit.sh`, `tests/run.sh` and
[ShellCheck](https://www.shellcheck.net/) before sending changes. The tests are
offline: sample config lines and command lines with known answers, no root,
network or Docker needed. They also run in GitHub Actions on request.

## Licence

[MIT](LICENSE)
