# Security Policy

## Reporting a vulnerability in PkgSentry

PkgSentry reads untrusted archives, so bugs in its extraction or parsing code matter. Examples:

- an archive that writes files outside the temporary directory;
- an archive that makes PkgSentry run code from the package;
- input that crashes or hangs the scanner.

Please report these **privately** through GitHub's
[private vulnerability reporting](https://github.com/huzaifa-sigkill/pkgsentry/security/advisories/new)
rather than in a public issue. Include steps to reproduce and, if possible, a minimal archive.
You can expect a first reply within 7 days.

## Found malware on PyPI or npm?

That is not a PkgSentry vulnerability. Report it to the registry so it can be removed:

- PyPI: email `security@pypi.org` or use "Report project as malware" on the project page
- npm: use "Report malware" on the package page at npmjs.com

## Supported versions

Only the latest release receives fixes.
