# Security policy

Snareline is security tooling, so we treat vulnerabilities in it with priority.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through GitHub:
**Security → Report a vulnerability** on this repository
(<https://github.com/shah2017/snareline/security/advisories/new>).

Please include:

- affected version or commit
- a description of the issue and its impact
- steps or a proof of concept to reproduce it

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 3 business days |
| Initial assessment and severity | within 7 days |
| Fix or mitigation for critical/high issues | within 30 days |
| Public advisory | after a fix is released, crediting the reporter unless they prefer otherwise |

## Scope

In scope:

- bypasses of ledger integrity verification (undetected modification, insertion, deletion, truncation)
- signature forgery or key exposure caused by Snareline
- injection into the HTML report, terminal output or webhook receivers via ledger content
- detection bypasses for the encodings Snareline claims to support
- denial of service of an agent through Snareline (for example, super-linear processing of untrusted input)
- unsafe file handling (overwrites, symlink following, permission issues)

Out of scope (documented limitations, see [docs/threat-model.md](docs/threat-model.md)):

- attacks that never touch a decoy
- exfiltration of decoys under strong encryption
- an attacker who already holds the signing key
- rollback of both a ledger and its head when heads are not anchored externally

## Supported versions

Security fixes are released for the latest minor version.
