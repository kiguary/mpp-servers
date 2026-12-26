# eu-tenders

Pesquisa estruturada de concursos e contratos públicos da União Europeia (TED — Tenders Electronic Daily, dados abertos do Serviço das Publicações da UE, sem chave) como API REST + servidor MCP remoto, pago por chamada via MPP (HTTP 402, Tempo mainnet USDC.e).

Os filtros simples (`country`, `keyword`, `cpv`, `days`, `limit`, `page`) são traduzidos automaticamente para a sintaxe expert da TED, difícil de escrever sem erros para agentes.

> Estado: **apenas local**. Nada foi publicado, nenhuma base D1 remota foi criada, nenhum secret remoto foi definido e nada foi submetido em diretórios.

## Endpoints

### Grátis
- `GET /health` — estado do serviço e preços
- `GET /openapi.json` — OpenAPI 3.1 (`servers: https://eu-tenders.kiguary.workers.dev`, `info.contact.email: info@holdingbiz.com`, `x-payment-info`)
- `GET /.well-known/mcp-registry-auth` — chave pública Ed25519 do Official MCP Registry
- `GET /v1/countries` — mapa ISO-2 -> ISO-3 dos 27 Estados-Membros + EEE (IS, LI, NO) e códigos CPV mais comuns por setor

### Pagos (HTTP 402 MPP — Tempo USDC.e)
- `GET /v1/search?country=&keyword=&cpv=&days=&limit=&page=` — **$0.005** — aceita ISO-2 (`PT`) ou ISO-3 (`PRT`), vários países/CPV separados por vírgula; `days` por defeito 30 (`all` remove o filtro); `limit` 1–50 (defeito 10). Devolve `total_count`, `page`, `limit`, `has_more`, `ted_query` e `results[]` (`publication_number`, `title`, `buyer_name`, `buyer_country`, `publication_date`, `deadline_date`, `cpv_codes`, `estimated_value`, `currency`, `value_type`, `notice_type`, `form_type`, `ted_url`), do mais recente para o mais antigo.
- `GET /v1/notice/{id}` — **$0.005** — detalhes de um anúncio pelo publication-number (ex.: `831857-2026`): descrição, lotes, procedimento, prazos, contactos do comprador, documentos, adjudicatários. Inexistente -> 404.

### MCP remoto (`/mcp`, Streamable HTTP)
- `list_eu_countries_and_cpv` (grátis)
- `search_eu_tenders` ($0.005)
- `get_eu_tender_notice` ($0.005)

Inputs inválidos devolvem HTTP `400` (ou `isError: true` em MCP) **sem cobrar**. Erros da TED: HTTP 500/404/400 -> 502; timeout -> 504; 429 -> 503.

## Tradução para a query TED (validada contra api.ted.europa.eu)

| Filtro | Query TED |
|---|---|
| `country=PT` | `buyer-country = PRT` (ISO-2 é rejeitado pela TED) |
| `country=PT,ES` | `buyer-country IN (PRT ESP)` |
| `keyword=software` | `FT ~ "software"` (aspas e operadores removidos) |
| `cpv=72000000` | `classification-cpv = 72000000` (8 dígitos, hierárquico) |
| `days=30` | `publication-date >= today(-30)` |
| ordenação | `SORT BY publication-date DESC` |

Campos TED usados: `publication-number`, `notice-title`, `buyer-name`, `buyer-country`, `publication-date`, `deadline-receipt-tender-date-lot` (fallback `deadline-receipt-request-date-lot`), `classification-cpv`, `estimated-value-proc`/`estimated-value-cur-proc` (fallback soma de `estimated-value-lot`, depois `total-value` em adjudicações, indicado em `value_type`), `notice-type`, `form-type`, `official-language`. Títulos/nomes multilingues: inglês primeiro, depois a língua oficial do anúncio.

O lookup de anúncio usa `publication-number = "..."` na pesquisa, porque `GET /v3/notices/{id}` exige autorização.

## Desenvolvimento e testes locais

```bash
npm install
npm run d1:migrate:local
npm run typecheck
npm test          # Vitest em workerd/Miniflare, TED simulada
npm run test:mcp  # MCP Inspector CLI contra wrangler dev --local (porta livre dinâmica)
npm run test:logic # integração real leve com api.ted.europa.eu
npm run dry-run
```

## Arquitetura Free-tier (0 €/mês)
- Stateless: cada pedido faz 1 POST à API pública da TED; sem cron.
- D1 (Free) apenas para o store anti-replay do mppx (`mppx_store`).

## Checklist de produção (apenas após aprovação explícita do André)
1. Criar base D1 gratuita `eu-tenders-mpp` e substituir o `database_id` placeholder em `wrangler.jsonc`.
2. Aplicar migração remota e fazer deploy do Worker.
3. Configurar secrets `MPP_SECRET_KEY` e `MPP_RECIPIENT` (carteira Tempo do André).
4. Submeter `server.json` no Official MCP Registry (`dev.workers.kiguary.eu-tenders/eu-tenders` v0.1.0) e registar no MPPScan.
