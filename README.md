# mpp-servers

Stateless remote [MCP](https://modelcontextprotocol.io) servers and micro-APIs that charge per call with the **Machine Payments Protocol (MPP, HTTP 402)**.

Each service is a small, stateless HTTP server that exposes the same capabilities twice:

- **REST** endpoints that answer `HTTP 402 Payment Required` with an MPP payment challenge until the caller pays;
- a **Streamable HTTP MCP** endpoint at `/mcp` whose paid tools use the same MPP flow.

Payments are machine-to-machine: no accounts, no API keys, no subscriptions. Paid calls settle in **USDC.e on Tempo mainnet** (chain ID 4217) through the official [`mppx`](https://www.npmjs.com/package/mppx) middleware. Invalid input is rejected (`400` on REST, `isError` on MCP) **without charging**. Discovery is free through `GET /openapi.json` (OpenAPI 3.1 with `x-payment-info`) and `GET /health`.

The services run on Cloudflare Workers, but nothing in the protocol depends on that: clients only need the HTTPS URL and an MPP-capable wallet.

## Catalog

| Service | What it does | Paid endpoints (USDC.e per call) | MCP tools (`/mcp`) | Links |
| --- | --- | --- | --- | --- |
| [`eu-vat-verify`](./eu-vat-verify) | Live EU VAT number verification against the European Commission VIES registry (validity, registered name and address); free IBAN mod-97 validation | `GET /v1/vat` — $0.005<br>free: `GET /v1/iban` | `vat_verify` ($0.005), `iban_validate` (free) | [Worker](https://eu-vat-verify.kiguary.workers.dev) · [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.workers.kiguary.eu-vat-verify%2Feu-vat-verify) · [MPPScan](https://mppscan.com/server/cf126c39b33aa96a0d7a447f4d3ee10f589e9cd05f866304e3caa5ac19e05ce7) |
| [`lei-verify`](./lei-verify) | Global LEI (GLEIF) verification by LEI or SWIFT BIC, including direct and ultimate parent hierarchy; name search; free offline LEI checksum validation | `GET /v1/lei` — $0.005<br>`GET /v1/search` — $0.005<br>free: `GET /v1/validate` | `lei_lookup` ($0.005), `lei_search` ($0.005), `lei_validate` (free) | [Worker](https://lei-verify.kiguary.workers.dev) · [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.workers.kiguary.lei-verify%2Flei-verify) · [MPPScan](https://mppscan.com/server/04160a262726574dc4186d6af1bc570d0891868e3141e4c7b392fdb2d2591d3c) |
| [`vuln-risk`](./vuln-risk) | Real-world exploitation risk for a CVE or package version, combining OSV, FIRST EPSS and the CISA KEV catalog | `GET /v1/cve/{id}` — $0.002<br>`GET /v1/package` — $0.003<br>`POST /v1/batch` (up to 50) — $0.02 | `check_cve` ($0.002), `check_package` ($0.003), `check_batch` ($0.02), `list_ecosystems` (free) | [Worker](https://vuln-risk.kiguary.workers.dev) · [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.workers.kiguary.vuln-risk%2Fvuln-risk) · [MPPScan](https://mppscan.com/server/b242734f58da92ad73f650e9184dd93dd5e0868c3cb19c3b4735d6d2eb8b0ec5) |
| [`pkg-trust`](./pkg-trust) | Deterministic 0–100 trust score for software packages: SPDX license, OpenSSF Scorecard, dependency graph, OSV malware, maintenance and typosquatting risk | `GET /v1/package` — $0.003<br>`POST /v1/batch` (1–25) — $0.02 | `check_package_trust` ($0.003), `check_batch_trust` ($0.02), `list_ecosystems` (free) | [Worker](https://pkg-trust.kiguary.workers.dev) · [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.workers.kiguary.pkg-trust%2Fpkg-trust) · [MPPScan](https://mppscan.com/server/54b233acf7abc32778cf8900c85919c50cb4dda51f190205d8f42d4ae08f350b) |
| [`sanctions-screen`](./sanctions-screen) | Name screening against the official OFAC SDN, EU consolidated financial sanctions (FSF) and UK Sanctions List, with aliases and fuzzy matching | `GET /v1/screen` — $0.01<br>`GET /v1/entity/{id}` — $0.005<br>`POST /v1/batch` (1–10) — $0.04 | `screen_name` ($0.01), `get_sanctioned_entity` ($0.005), `screen_batch` ($0.04), `list_sanctions_sources` (free) | [Worker](https://sanctions-screen.kiguary.workers.dev) · [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.workers.kiguary.sanctions-screen%2Fsanctions-screen) · [MPPScan](https://mppscan.com/server/f4d3f9f7674c260f9647bd5e675ed5996694899618087a33992de77987f30056) |
| [`eu-tenders`](./eu-tenders) | Search EU public procurement notices on TED (Tenders Electronic Daily) with simple filters (country, keyword, CPV, date range) and fetch full notice details | `GET /v1/search` — $0.005<br>`GET /v1/notice/{id}` — $0.005 | `search_eu_tenders` ($0.005), `get_eu_tender_notice` ($0.005), `list_eu_countries_and_cpv` (free) | [Worker](https://eu-tenders.kiguary.workers.dev) · [MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.workers.kiguary.eu-tenders%2Feu-tenders) · [MPPScan](https://mppscan.com/server/2cbd05a3ae535c30eaa060bc6f052eeb8e79163c3de45ec427c1cdb476dabb7d) |
| [`company-enrich`](./company-enrich) | B2B company enrichment from the public website, Cloudflare DNS-over-HTTPS and optional GLEIF LEI matching (pending production deploy) | `GET /v1/company` — $0.008<br>`GET /v1/email-infra` — $0.003<br>`POST /v1/batch` — $0.05<br>free: `GET /v1/signals` | `enrich_company` ($0.008), `check_email_infra` ($0.003), `enrich_companies_batch` ($0.05), `list_enrichment_signals` (free) | Worker URL reserved: `https://company-enrich.kiguary.workers.dev` (not deployed yet) |

Every service also serves these free routes: `GET /health`, `GET /openapi.json` and `GET /.well-known/mcp-registry-auth`.

## Repository layout

```
mpp-servers/
├── eu-vat-verify/       # one self-contained Worker project per service
├── lei-verify/
├── vuln-risk/
├── pkg-trust/
├── sanctions-screen/
├── eu-tenders/
├── company-enrich/
├── .github/workflows/ci.yml
└── LICENSE
```

Each service directory contains `src/`, `test/`, `scripts/`, `package.json`, `wrangler.jsonc`, `server.json` (Official MCP Registry manifest) and its own `README.md` with endpoint details. Services that use D1 also ship `migrations/`.

## Try a paid endpoint

```bash
# Unpaid request: HTTP 402 with the MPP payment challenge in WWW-Authenticate
curl -i "https://eu-vat-verify.kiguary.workers.dev/v1/vat?vat=PT500100144"

# Free discovery document
curl "https://eu-vat-verify.kiguary.workers.dev/openapi.json"

# MCP endpoint (Streamable HTTP)
curl -i -X POST "https://eu-vat-verify.kiguary.workers.dev/mcp" \
  -H "content-type: application/json" \
  -H "accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Any MPP client (for example the `mppx` CLI or SDK) can complete the 402 challenge and retry the request with payment.

## Local development and tests

Requires Node.js 22 or newer.

```bash
cd vuln-risk
npm ci

npx tsc --noEmit     # typecheck
npm test             # Vitest running inside workerd/Miniflare (@cloudflare/vitest-plugin)
npm run test:mcp     # official MCP Inspector CLI against a local wrangler dev server
npm run dev          # local dev server (where the script exists; otherwise: npx wrangler dev --local)
```

- `npm test` runs the Workers runtime tests: HTTP 402 challenge headers, request validation, D1 cache behaviour and upstream error handling, with external APIs mocked. It uses dummy payment bindings defined in `vitest.config.mts` and never needs real secrets or real payments.
- `npm run test:mcp` starts `wrangler dev --local`, then uses `@modelcontextprotocol/inspector --cli` to check the Streamable HTTP handshake, `tools/list` and tool schemas. Paid tools are only exercised up to the expected `402` challenge, so no USDC is spent.

Some services need a local D1 database before running `wrangler dev` (not needed for `npm test`):

```bash
npm run d1:migrate:local     # apply migrations to the local D1 database
npm run seed:kev:local       # vuln-risk: load the CISA KEV catalog locally
npm run seed:sanctions:local # sanctions-screen: load OFAC, EU and UK lists locally
```

### Configuration

Payment secrets are **not** stored in this repository. For local development create a `.dev.vars` file (git-ignored) in the service directory:

```
MPP_SECRET_KEY=<random local secret>
MPP_RECIPIENT=<Tempo wallet address that receives payments>
```

In production both values are set as Worker secrets.

## Continuous integration

[`.github/workflows/ci.yml`](./.github/workflows/ci.yml) runs on every push and pull request, with one job per service: `npm ci`, `npx tsc --noEmit` and `npm test`.

## License

[MIT](./LICENSE) © 2026 Holdingbiz OÜ. Data returned by each service remains subject to the licence of its upstream source (see each service README).

Contact: [info@holdingbiz.com](mailto:info@holdingbiz.com)
