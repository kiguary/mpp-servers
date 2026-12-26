# Global LEI Verify (`lei-verify`)

Servidor **MCP remoto** (Streamable HTTP em `/mcp`) + **REST HTTP 402** (`/v1/lei`, `/v1/search`, `/v1/validate`) em Cloudflare Workers (plano Free, 0 €/mês) com pagamentos máquina-a-máquina **MPP** (`mppx`, Tempo mainnet `chainId 4217`, USDC.e, 0,005 USD/chamada).

## Produção (Ativo)

- **Base URL:** https://lei-verify.kiguary.workers.dev
- **Endpoint MCP:** https://lei-verify.kiguary.workers.dev/mcp
- **OpenAPI 3.1:** https://lei-verify.kiguary.workers.dev/openapi.json
- **Healthcheck:** https://lei-verify.kiguary.workers.dev/health
- **MCP Registry Auth:** https://lei-verify.kiguary.workers.dev/.well-known/mcp-registry-auth
- **Official MCP Registry:** https://registry.modelcontextprotocol.io/v0.1/servers?search=dev.workers.kiguary.lei-verify%2Flei-verify (`dev.workers.kiguary.lei-verify/lei-verify` v0.1.0, `status: active`)
- **MPPScan:** https://mppscan.com/server/04160a262726574dc4186d6af1bc570d0891868e3141e4c7b392fdb2d2591d3c (4/4 endpoints registados)
- **D1 Database (Free):** `lei-verify-mpp` (`d07dc9fe-4502-4c16-825f-913c08feaaa0`)

## Endpoints e Ferramentas

| Rota REST | Tool MCP | Preço | Descrição |
| --- | --- | --- | --- |
| `GET /v1/validate?lei=...` | `lei_validate` | **Grátis** | Validação offline ISO 17442 (20 chars + checksum mod-97-10) |
| `GET /v1/lei?lei=...` ou `?bic=...` (`&includeParents=true`) | `lei_lookup` | **0,005 USD** | Consulta em tempo real no registo oficial GLEIF (nome legal, estado, jurisdição, moradas, BICs, empresa-mãe direta e final) |
| `GET /v1/search?q=...&country=...&limit=...` | `lei_search` | **0,005 USD** | Pesquisa global por nome nas 2,8M+ entidades legais da GLEIF |
| `GET /openapi.json` | — | **Grátis** | Especificação OpenAPI 3.1.0 com `x-payment-info` (MPPScan) |
| `GET /.well-known/mcp-registry-auth` | — | **Grátis** | Prova de domínio Ed25519 (Official MCP Registry) |
| `GET /health` | — | **Grátis** | Estado do serviço e metadados de preço |

## Desenvolvimento Local

```bash
npm install
npm run typecheck
npm run dry-run
npm run dev
# noutro terminal:
npm run smoke
```
