# vuln-risk

Micro-API REST e servidor MCP remoto em **Cloudflare Workers (plano Free, 0 €/mês)** com paywall **MPP (HTTP 402, Tempo mainnet USDC.e)** que junta **OSV**, **FIRST EPSS** e **CISA KEV** (em cache no D1 via cron diário) numa única resposta determinística (`risk_level`, `verdict`, `fixed_versions`) para agentes de código e segurança.

## Endpoints

### Grátis
- `GET /health` — estado do serviço, versão/contagem do catálogo CISA KEV em D1 e preços
- `GET /openapi.json` — especificação OpenAPI 3.1 com `x-payment-info`
- `GET /.well-known/mcp-registry-auth` — chave pública Ed25519 para o Official MCP Registry
- `GET /v1/ecosystems` — ecossistemas OSV suportados + estatísticas do catálogo KEV em D1

### Pagos (HTTP 402 MPP — Tempo USDC.e)
- `GET /v1/cve/{id}` — **$0.002** — consulta OSV + EPSS + CISA KEV para um CVE, GHSA ou ID OSV
- `GET /v1/package?ecosystem=npm&name=lodash&version=4.17.20` — **$0.003** — verifica um pacote e versão
- `POST /v1/batch` — **$0.02** — analisa 1 a 50 pacotes de lockfile numa só chamada (`{ "packages": [{ "ecosystem": "npm", "name": "lodash", "version": "4.17.20" }] }`)

### MCP Remoto (`/mcp`, Streamable HTTP)
- `list_ecosystems` (grátis)
- `check_cve` ($0.002)
- `check_package` ($0.003)
- `check_batch` ($0.02)

Inputs inválidos devolvem HTTP `400` (ou `isError: true` em MCP) **sem cobrar**.

## Desenvolvimento e testes locais

```bash
npm install
npm run d1:migrate:local
npm run seed:kev:local
npm run typecheck
npm run dry-run
npm run test:logic
npm run dev   # noutro terminal: npm run smoke
```

## Arquitetura Free-tier (0 €/mês)
- O catálogo CISA KEV (~1,8k entradas, ~1,5 MB) **nunca** é descarregado nem parseado por pedido HTTP.
- Um Cron Trigger diário (`0 6 * * *`) atualiza a tabela D1 `kev_entries` em lotes de 100 linhas (e salta a escrita se `catalogVersion` não mudou).
- Cada pedido faz apenas `SELECT ... WHERE cve_id IN (...)` sobre D1, mantendo o tempo de CPU bem abaixo dos 10 ms do plano Free.

## Checklist de produção (apenas após aprovação explícita do André)
1. Criar base D1 gratuita `vuln-risk-mpp` e atualizar `database_id` em `wrangler.jsonc`.
2. Aplicar migração remota (`wrangler d1 migrations apply vuln-risk-mpp --remote`).
3. Fazer deploy do Worker + Cron Trigger (`wrangler deploy`).
4. Popular CISA KEV inicial no D1 remoto e configurar secrets (`MPP_SECRET_KEY`, `MPP_RECIPIENT`).
5. Submeter `server.json` no Official MCP Registry (`dev.workers.kiguary.vuln-risk/vuln-risk`) e registar no MPPScan.
