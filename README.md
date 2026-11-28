<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# SSL-INSPECTOR v4.0.4

```
 ____   ____   _             ___  _   _  ____   ____   _____   ____  _____   ___   ____
/ ___| / ___| | |           |_ _|| \ | |/ ___| |  _ \ | ____| / ___||_   _| / _ \ |  _ \
\___ \ \___ \ | |     _____  | | |  \| |\___ \ | |_) ||  _|  | |      | |  | | | || |_) |
 ___) | ___) || |___ |_____| | | | |\  | ___) ||  __/ | |___ | |___   | |  | |_| ||  _ <
|____/ |____/ |_____|       |___||_| \_||____/ |_|    |_____| \____|  |_|   \___/ |_| \_\
```

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-orange)
![Role](https://img.shields.io/badge/Cyber%20Security%20Expert%20%26%20Bug%20Hunter-red)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Facebook](https://img.shields.io/badge/Facebook-DARK%20IBRAHIM-blue?logo=facebook)](https://www.facebook.com/profile.php?id=61580661413217)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech
Facebook  : https://www.facebook.com/profile.php?id=61580661413217
```

</div>

**SSL-INSPECTOR** is a professional SSL/TLS certificate checker for security researchers and bug hunters:
one command gives you the certificate details, protocol and cipher support, classic TLS vulnerability probes,
HSTS status and an A+ to F grade. It needs **no external API** - only the Python standard library and
the `cryptography` package.

## Features

| Area | What it checks |
|------|----------------|
| Certificate | SNI-aware fetch, subject CN, SANs, issuer, validity dates, serial, SHA-256 fingerprint |
| Expiry | Days remaining; `<= 30` days = WARN, `<= 7` days (or expired) = CRITICAL |
| Key strength | RSA `< 2048` = CRITICAL, EC `< 224` = CRITICAL (DSA `< 2048` too) |
| Signature | MD5 / SHA-1 signatures = CRITICAL |
| Trust | Self-signed detection, hostname match, system CA validation |
| Chain | leaf -> intermediate -> root (from the handshake, or via AIA `CA Issuers`) |
| Revocation | OCSP and CRL URLs from certificate extensions |
| Protocols | SSL 2.0, SSL 3.0, TLS 1.0 / 1.1 / 1.2 / 1.3 (legacy protocols are flagged) |
| Ciphers | Full suite enumeration; flags NULL, EXPORT, RC4, DES, 3DES and anonymous suites |
| HSTS | `Strict-Transport-Security` presence, max-age, includeSubDomains, preload + other security headers |
| Vulnerabilities | Heartbleed, POODLE, FREAK, Logjam, ROBOT, DROWN (non-destructive detection probes) |
| Grading | A+ to F, SSL Labs inspired |
| Output | Colour console, JSON, self-contained HTML report |
| Exit codes | `0` all OK - `1` warnings - `2` critical - `3` usage error |

Protocol and cipher detection uses hand-built ClientHello messages, so legacy protocols are tested
correctly even when your local OpenSSL has them disabled.

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/ssl-inspector.git
cd ssl-inspector
pip install -r requirements.txt
```

Requires Python 3.9 or newer. Works on Linux (Kali, Arch, Debian), macOS, Windows and Termux.

## Usage

```bash
# Single domain (port 443)
python ssl_inspector.py example.com

# host:port, several targets at once
python ssl_inspector.py example.com:8443 mail.example.org

# Targets from a file (one per line, '#' comments allowed)
python ssl_inspector.py -f domains.txt

# JSON and HTML reports
python ssl_inspector.py -f domains.txt --json results.json --html report.html

# JSON to stdout for piping (console report is suppressed)
python ssl_inspector.py example.com -j - | jq '.results[0].grade'

# Faster scan: skip vulnerability probes and full cipher enumeration
python ssl_inspector.py example.com --no-vulns --no-ciphers

# CI usage: fail the build on critical findings
python ssl_inspector.py example.com -q --json out.json || echo "exit code: $?"
```

| Option | Description |
|--------|-------------|
| `TARGET ...` | Domain, `host:port`, `[ipv6]:port` or URL |
| `-f, --file FILE` | File with one target per line |
| `-p, --port PORT` | Default port (443) |
| `-t, --timeout SEC` | Socket timeout (8) |
| `-T, --threads N` | Targets scanned in parallel (4) |
| `-j, --json FILE` | Write JSON (`-` for stdout) |
| `--html FILE` | Write HTML report |
| `--no-vulns` | Skip vulnerability probes |
| `--no-ciphers` | Do not enumerate every cipher (faster) |
| `--no-color`, `-q` | Plain output / no console report |

### Sample output

> 📸 *Screenshot placeholder: `docs/screenshot-console.png`*
>
> 📸 *Screenshot placeholder: `docs/screenshot-html-report.png`*

## Grading legend

Score = 30% protocol support + 30% key strength + 40% cipher strength, then capped by findings.

| Grade | Meaning |
|-------|---------|
| **A+** | Excellent: strong TLS, strong HSTS (>= 180 days), no issues |
| **A** | Strong TLS configuration, HSTS present but weak |
| **A-** | Strong TLS configuration, HSTS missing |
| **B** | Legacy TLS 1.0/1.1, 3DES, no forward secrecy or weak DH parameters |
| **C** | SSLv3, RC4, SHA-1 certificate, weak key, or no TLS 1.2 |
| **D / E** | Low overall score |
| **F** | Expired / self-signed / untrusted / mismatched certificate, SSLv2, NULL/EXPORT/DES/anonymous ciphers, or a confirmed vulnerability |

## Project structure

```
ssl-inspector/
├── ssl_inspector.py          # CLI entry point
├── logo.jpg                  # DARK IBRAHIM banner / logo
├── modules/
│   ├── __init__.py           # version, branding, finding helpers
│   ├── cert_fetcher.py       # TLS fetch, trust check, chain building
│   ├── cert_parser.py        # X.509 parsing and validation
│   ├── ciphers.py            # cipher suite catalogue
│   ├── tls_raw.py            # raw ClientHello / record helpers
│   ├── protocol_scanner.py   # TLS version and cipher probing
│   ├── vuln_checker.py       # Heartbleed, POODLE, FREAK, Logjam, ROBOT, DROWN
│   ├── header_checker.py     # HSTS and security headers
│   ├── grader.py             # A+ to F scoring engine
│   └── reporter.py           # console, JSON, HTML output
├── requirements.txt
├── LICENSE
└── README.md
```

## Limitations

- Vulnerability probes are **detection heuristics**; ROBOT in particular compares server reactions and can
  report `INCONCLUSIVE` behind load balancers. Confirm important findings with a second tool.
- TLS 1.3 detection offers x25519 only; servers that require another group are still detected through their
  HelloRetryRequest.
- STARTTLS protocols (SMTP, IMAP, ...) are not supported - direct TLS ports only.

## License and disclaimer

Released under the [MIT License](LICENSE).

**Only scan systems that you own or are explicitly authorised to test.** The author accepts no liability
for misuse. The vulnerability probes are non-destructive, but unauthorised scanning may still be illegal.

---

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech) - [Facebook](https://www.facebook.com/profile.php?id=61580661413217)

</div>
