# Security policy

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub Security Advisories:

**https://github.com/wardedhq/warded/security/advisories/new**

Do not open a public issue, pull request or discussion for a security problem.

Please include:

- the affected commit and specification version (`spec` value),
- a description of the issue and its impact,
- steps to reproduce or a proof of concept.

Never include real private keys or personal data in a report; use test
identities such as those of `testvectors/README.md`.

We aim to acknowledge reports within 7 days and to agree on a disclosure
timeline with you. We are happy to credit reporters in the advisory unless you
prefer to stay anonymous.

## Supported versions

Warded is pre-release. Only the `main` branch and the current `spec` value
receive security fixes.

## Scope

In scope (`spec/`, `protocol/`, `interop/`, `testvectors/`):

- any input for which a conforming verifier returns `VALID` when the
  specification requires `INVALID` or `INDETERMINATE` (forged or misbound
  consent; from M2, authority that was not granted or a missed
  revocation);
- any input on which the Go and TypeScript verifiers disagree;
- a crash, hang or unbounded resource use of a verifier on any input.

The WhatsApp gateway moved to
[wardedhq/warded-mcp](https://github.com/wardedhq/warded-mcp); report gateway
vulnerabilities there
(https://github.com/wardedhq/warded-mcp/security/advisories/new).

Out of scope:

- limitations the specifications state explicitly (for example that a
  verifier cannot detect withheld negotiation events, RFC-0005 §17, or
  that delegated consents stay retroactively revocable, ADR-0005);
- vulnerabilities in third-party tools used only for development; please
  report those upstream.
