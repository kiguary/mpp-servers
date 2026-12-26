# eu-vat-verify — Worker Cloudflare (Free) + MCP + REST + paywall mppx (Tempo mainnet)

**Estado (20/12/2026):** Publicado em produção (v0.4.0, `kiguary.workers.dev`, plano Free, 0 €/mês), listado no **Official MCP Registry** e registado no **MPPScan**.

## Endpoints em produção
- **MCP (Streamable HTTP):** `https://eu-vat-verify.kiguary.workers.dev/mcp`
- **REST pago (HTTP 402, 0,005 USD):** `https://eu-vat-verify.kiguary.workers.dev/v1/vat?vat=PT500100144`
- **REST grátis:** `https://eu-vat-verify.kiguary.workers.dev/v1/iban?iban=PT50000201231234567890154`
- **OpenAPI 3.1 (MPP discovery):** `https://eu-vat-verify.kiguary.workers.dev/openapi.json`
- **MCP Registry HTTP Auth:** `https://eu-vat-verify.kiguary.workers.dev/.well-known/mcp-registry-auth`
- **Healthcheck:** `https://eu-vat-verify.kiguary.workers.dev/health`

## Arquitetura & Custos (0 €/mês)
- **Stateless:** `createLegacyMcpHandler` (MCP) + handlers Fetch nativos (REST/discovery), sem Durable Objects.
- **Anti-replay:** `Store.d1(env.DB)` na D1 gratuita `eu-vat-verify-mpp` (`8267a51c-a914-4e39-82f0-ace82671c094`, região ENAM).
- **Pagamento:** Tempo mainnet (`chainId 4217`), USDC.e (`0x20c000000000000000000000b9537d11c60e8b50`), `0,005 USD`/chamada para `0x340f81910395f37868cDe03F4917768BC3B30c57`.

## Listagens ativas
- **Official MCP Registry:** `dev.workers.kiguary.eu-vat-verify/eu-vat-verify` (`https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.workers.kiguary.eu-vat-verify%2Feu-vat-verify`)
- **MPPScan:** `https://mppscan.com/server/cf126c39b33aa96a0d7a447f4d3ee10f589e9cd05f866304e3caa5ac19e05ce7`

## Testes
- Local: `npx tsc -p . --noEmit`, `npx wrangler dev --port 8799 --local` + `npx tsx test/smoke.mts`.
- Produção: `BASE_URL=https://eu-vat-verify.kiguary.workers.dev npx tsx test/smoke.mts`.
- Ficheiros ignorados pelo git: `.dev.vars`, `.mcp-registry-ed25519.key` (chave privada Ed25519 `chmod 600` usada pelo `mcp-publisher login http`).
