# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately**, through GitHub Security Advisories:
<https://github.com/juaanmgg/supasafe/security/advisories/new> (on the repository, **Security →
Report a vulnerability**). Do not open a public issue or pull request for a security problem.

Please include:

- the supasafe version (`supasafe --version`) and your Node.js version and operating system;
- what you did and what happened, ideally with a small project folder that reproduces it;
- the impact you expect (for example, a secret shown in full).

**Never include real secrets in a report.** Use fake values such as `sk-ant-FAKE-TEST-0000…` in
your reproduction.

We aim to acknowledge reports within 7 days and will keep you updated until the issue is fixed
and disclosed. Fixes are published as a new release together with a GitHub Security Advisory,
crediting you unless you prefer otherwise.

### What counts as a vulnerability

Anything that breaks the guarantees below, for example:

- a secret printed in full, or less masked than documented, in the terminal, JSON, SARIF or a
  fix prompt;
- supasafe making any network request, or sending any data anywhere;
- supasafe reading files outside the folder you scan, or writing anywhere;
- supasafe running code from the scanned project (scripts, hooks, binaries) instead of only
  reading it.

Missed detections and false positives are not vulnerabilities: please report them as regular
issues, without real secrets.

## Supported versions

supasafe is in early development (0.x). Only the **latest release** receives security fixes;
please upgrade before reporting.

| Version    | Supported |
| ---------- | --------- |
| latest 0.x | Yes       |
| older 0.x  | No        |

## Our commitment: nothing leaves your computer

- supasafe **makes no network requests** and has **no telemetry**. It does not send your code,
  file names, findings or any statistics anywhere.
- It only reads the folder you point it at. To tell versioned `.env` files from local ones it runs
  `git ls-files` on your machine, which only reads the local git index.
- It never runs code from the project it scans: it does not install, build or execute anything.
- Secrets are masked in every output. If you see one that is not, please report it as above.

If a future version adds an online feature (for example checking dependencies against OSV.dev),
it will be **off by default**, only run with an explicit flag such as `--online`, and only send
package names and versions, never code or paths. Any such change will be documented here and in
the README before it ships.
