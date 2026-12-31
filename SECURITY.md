# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** using GitHub's private
vulnerability reporting on this repository (Security tab → "Report a
vulnerability"). Do not open a public issue, pull request or discussion for an
undisclosed vulnerability.

Include, when possible:

- affected version or commit
- a description of the issue and its security impact
- steps to reproduce or a proof of concept
- suggested mitigation, if you have one

You will receive an acknowledgement within 72 hours. We will keep you
informed of the triage outcome and coordinate a fix and disclosure timeline
with you. Credit in the release notes is given unless you prefer otherwise.

## Stored notifier secrets

The program can keep notifier credentials that an operator types on `/config` in `secrets.json` on its data
volume. Only the service's own user can read the file (mode `0600`), and it is not encrypted. The page accepts a
credential only over HTTPS or on localhost.

- **Protected:** a stored value is not shown on a page, returned by `/api/state`, written to `settings.json` or
  the state document, or logged. It is bound to the destination it was entered for, so a stolen web session or
  an edited `settings.json` cannot send it to another server. A failed request logs the scheme and the host of a
  stored URL, not its path or query.
- **Not protected against:** root, the service's own user and code running as either; a leaked backup or copy of
  the data volume; a stolen session that replaces a credential, removes a notifier or adds one of its own; a
  compromised provider.

`${NAME_FILE}` keeps a credential off the data volume. `ADVISORY_RADAR_WEB_SECRETS=0` turns the store off. See
[docs/deployment.md](docs/deployment.md#stored-notifier-secrets).

## Supported versions

Security fixes are applied to the latest release on `main`; older releases are
not patched retroactively.
