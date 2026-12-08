<p align="center">
  <img src="docs/images/banner.png" alt="quantum-safe: the agent skill that migrates any codebase to post-quantum cryptography without breaking it" width="100%">
</p>

<p align="center">
  <a href="https://github.com/DrCintas/quantum-safe/actions/workflows/test.yml"><img src="https://github.com/DrCintas/quantum-safe/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2dd4bf" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/Agent%20Skill-SKILL.md-38bdf8" alt="Agent Skill">
  <img src="https://img.shields.io/badge/FIPS-203%20%C2%B7%20204%20%C2%B7%20205-a78bfa" alt="FIPS 203, 204, 205">
  <img src="https://img.shields.io/badge/scanner-stdlib%20only-94a3b8" alt="stdlib-only scanner">
</p>

# quantum-safe

An agent skill that makes a codebase **quantum-safe without breaking it**. Point Claude Code (or any agent that supports [Agent Skills](https://agentskills.io)) at an existing app or a new project and say *"make this quantum-safe"*.

It works the way a careful security engineer would:

1. **Inventory:** a bundled scanner finds RSA, ECDH/X25519/DH, ECDSA/EdDSA/DSA, legacy ciphers and hashes, TLS/SSH settings that block post-quantum key exchange, crypto dependencies, and key material in the repo (never printing secrets).
2. **Prioritize** by how long the data must stay secret ("harvest now, decrypt later" comes first).
3. **Migrate** key exchange to hybrid **ML-KEM** (`X25519MLKEM768`), data at rest to AES-256 with PQ/KMS-wrapped keys, signatures to **ML-DSA** / **SLH-DSA**, all behind one crypto-agile module with algorithm IDs.
4. **Verify:** tests after every change, backward-compatibility tests for old data, live TLS handshake checks, size-limit checks.
5. **Report:** writes `QUANTUM_SAFE.md` (what changed with `file:line`, what's still classical and why, what lives outside the repo, key-rotation steps) and adds rules to `CLAUDE.md`/`AGENTS.md` so future changes stay quantum-safe.

<p align="center"><img src="docs/images/workflow.png" alt="Workflow: inventory, prioritize, migrate, verify, report" width="100%"></p>

Facts current as of **December 2026**: FIPS 203/204/205, SP 800-227 (final), NIST IR 8547 (final, Oct 27, 2026) & NIST Dec 3 accelerated-timeline notice, EO 14412 / OMB M-26-15, RFC 10024 hybrids, RFC 9964 (JOSE/COSE ML-DSA), RFC 10073 (Composite ML-DSA X.509), RFC 9980 (OpenPGP PQC), NSA PP-26-4956 (Dec 2, 2026), Anthropic + OpenAI Dec 5 joint disclosure, Anthropic Nov 30 lattice papers & CIRG assessment, Google Quantum AI (Mar 2026) & Chrome's March 15, 2027 ECDSA P-256 CA distrust / Merkle Tree Certificates, OpenSSL 3.5+/4.1, Go 1.24–1.27, JDK 25.0.5+/27, .NET 10/11, Node 24.5+, pyca/cryptography 48–51+, libsodium 1.0.22+ / PHP 8.6, OpenSSH 10.6p2.

## Install

**Claude Code (plugin):**
```
/plugin marketplace add DrCintas/quantum-safe
/plugin install quantum-safe@quantum-safe
```

**Claude Code (manual):** copy the skill folder into your personal or project skills directory:
```bash
git clone https://github.com/DrCintas/quantum-safe
cp -r quantum-safe/skills/quantum-safe ~/.claude/skills/          # all your projects
# or: cp -r quantum-safe/skills/quantum-safe .claude/skills/      # this project only
```

**Claude apps (claude.ai / desktop):** zip `skills/quantum-safe` and upload it under Settings → Capabilities → Skills.

**Other agents:** any agent that loads `SKILL.md` skills can use `skills/quantum-safe/` as is.

## Use

In your project:

> Make this app quantum-safe.

> Run a post-quantum crypto inventory and tell me what's most at risk. Don't change anything yet.

> Set up this new project quantum-safe from the start.

> We need CNSA 2.0. Migrate what you can and list what's blocked.

The skill asks before large or risky changes, never touches live keys or secrets, never pushes or deploys, and never edits cloud resources unless you tell it to.

## Use the scanner on its own

Python 3.9+, standard library only. It reports findings and never modifies your files; the skill makes the fixes:

```bash
python3 skills/quantum-safe/scripts/pqc_scan.py /path/to/repo                 # markdown report
python3 skills/quantum-safe/scripts/pqc_scan.py . --format json > pqc.json    # machine-readable
python3 skills/quantum-safe/scripts/pqc_scan.py . --fail-on high              # CI gate (exit 1)
```

<p align="center"><img src="docs/images/scan.png" alt="pqc_scan.py output on a sample Node.js app" width="100%"></p>

<sub>Real output on a small sample Node.js app (TLS 1.0 enabled, RSA-OAEP note keys, ECDH sharing, an <code>alg: none</code> JWT bug). Its scrypt password hashing and HMAC-SHA-256 webhooks are correctly <i>not</i> flagged. Key files are reported by PEM label only, never printed.</sub>

Accepted exceptions go in `.pqcignore` (`path`, `glob` or `path:line`, one per line, `# reason`).

Check whether a server negotiates post-quantum TLS (needs OpenSSL 3.5+ locally):

```bash
bash skills/quantum-safe/scripts/check_tls.sh example.com
```

<p align="center"><img src="docs/images/tls.png" alt="check_tls.sh against a PQ-ready server and a classical-only server" width="100%"></p>

<sub>Real output: a public server that negotiates hybrid <code>X25519MLKEM768</code>, and a local classical-only server. Exit codes: <code>0</code> pass (PQ preferred + classical fallback works), <code>1</code> fail/warn, <code>2</code> usage or OpenSSL &lt; 3.5, <code>3</code> connection failed.</sub>

## Design principles

- **Never write crypto.** Standard libraries and mature, audited libraries only. liboqs/oqs-provider are flagged as prototype-only, as their own README says.
- **Hybrid key exchange first.** Classical + ML-KEM, so security never drops below today's level.
- **Never break the app or its data.** Readers accept old and new formats; writers switch; old algorithms are removed last.
- **Don't churn what isn't broken.** Password hashing, HMAC-SHA-256, SHA-256 inside protocols, non-security hashes, and AES-128 aren't quantum emergencies. The skill says so instead of rewriting them.
- **Honest output.** Anything that can't be post-quantum yet gets a `TODO(pqc)` at the exact line and a row in `QUANTUM_SAFE.md`. No "quantum-proof" claims.

## Repository layout

```
skills/quantum-safe/
  SKILL.md                     workflow and non-negotiable rules
  references/                  loaded on demand: algorithms, inventory, crypto module, data at rest,
                               tokens/certs/signing, infrastructure, testing, report template,
                               CLAUDE.md rules, stacks/{go,python,node,java,dotnet,rust,other}.md
  scripts/pqc_scan.py          crypto inventory scanner
  scripts/pqc_rules.py         scanner rule tables and dependency catalogs
  scripts/check_tls.sh         post-quantum TLS handshake check
tests/                         scanner regression tests + package checks
.claude-plugin/                Claude Code plugin + marketplace manifests
```

## Development

```bash
python3 -m unittest discover -s tests -v
```

Library support for post-quantum algorithms changes monthly. Contributions that update version facts should cite the release notes or docs they come from.

## Disclaimer

This skill helps engineers and agents do a careful migration; it is not a certification, an audit, or a guarantee. Have a qualified cryptographer review designs that protect high-value or long-lived secrets, especially anything the report marks `SECURITY-REVIEW(pqc)`.

## Author

Created and maintained by **Dr. Alvaro Cintas** ([@DrCintas](https://github.com/DrCintas) on GitHub, @dr_cintas on social). Issues and pull requests welcome.

## License

[MIT](LICENSE) © Dr. Alvaro Cintas (@dr_cintas)
