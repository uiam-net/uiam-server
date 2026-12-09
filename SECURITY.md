# Security Policy

## Supported versions

We release security fixes for the latest released version and the `main` branch.

| Version | Supported |
|---|---|
| latest release | ✅ |
| older releases | ❌ (please upgrade) |

## Reporting a vulnerability

**Do NOT open a public issue for security reports.**

Report vulnerabilities privately:

- Email: **security@uiam.net**

Please include:

- A description of the vulnerability and its impact
- Affected version / commit, and deployment shape if relevant
- Reproduction steps or a proof of concept
- Any known mitigations

### What to expect

1. **Acknowledgement** within 2 business days.
2. **Triage** — we will confirm the issue and assign a severity
   (critical / high / medium / low).
3. **Fix & coordinated disclosure** — we develop and verify a fix, then publish a
   release together with the advisory. We will credit reporters by default;
   tell us if you prefer to stay anonymous.
4. We ask reporters to give us a reasonable window (typically 90 days) before
   public disclosure.

## Scope notes

- Deployments are expected to keep secrets (database credentials, Redis password,
  crypto master keys) outside the repository — everything is injected via
  environment variables. Reports about placeholder values in local-dev compose
  files (`localdev`) are out of scope.
- Reports must demonstrate impact against a deployment you own or have
  permission to test. Do not test against third-party deployments.
