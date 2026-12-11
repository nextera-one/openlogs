# OpenLogs static project website

Canonical destination: `https://openlogs.openat.nextera.one/`.

```sh
npm run site:test
npm run site:build
python3 -m http.server 8080 --directory build/website
```

The website commands require Node.js 22 or newer and no dependency installation.
They leave SDK code, package exports, and application behavior unchanged. The
build renders repository Markdown to complete HTML using a vendored Marked copy
with its MIT notice. Core content works without JavaScript; no application runtime scripts,
analytics, registration, or third-party browser requests are included.

| Route | Content |
| --- | --- |
| `/` | Project facts and verification boundaries |
| `/spec/` | Current root README reference |
| `/packages/` | Workspace versions and separate ecosystem scope |
| `/sdk/` | TypeScript SDK README |
| `/cli/` | CLI README |
| `/nestjs/` | NestJS README |
| `/verification/` | Verification layers and policy interpretation |
| `/history/` | Source history and release scope |
| `/license/` | Apache software terms and renderer notice |
| `/opp.json` | OPP 0.3 project record |

Legacy homepage anchors are retained for about, features, schema, demo, install,
use-cases, ecosystem, and FAQ. The old simulated terminal is represented by
written examples based on current SDK record types. No upload/verifier service
is introduced. Serve the build as a static root with directory indexes and
normal slash redirects that preserve query strings; configure DNS/TLS separately.

The root package does not declare a unified version or release date, so the OPP
record omits them. The active TypeScript package manifests declare 2.2.0; other
language integrations are outside root npm workspace validation. License coverage
is declared as software Apache-2.0 based on the repository README, package
manifests, and LICENSE. The OPP specification has separate terms. The destination was independently verified on 5 December 2026;
its deployment status is published.

Validate the project record using the current OPP checkout:

```sh
node ../opp/scripts/validate-project.mjs --require-version 0.3 website/opp.json
```

Website CI checks the static content. It does not run sibling ecosystem tests or
publish packages. Domain retirement remains a separate migration step.

## Appearance controls

All current pages use the shared self-hosted Openat controller: light by default, explicit dark mode, and a local reading preference. The appearance choice stays on this origin; no tracking or external request is added. Core documentation remains readable without JavaScript. Mutable stylesheet/controller links carry content hashes.
