# sanctions-screen

Micro-API REST e servidor MCP remoto em **Cloudflare Workers (plano Free, 0 €/mês)** com paywall **MPP (HTTP 402, Tempo mainnet USDC.e)** para triagem de sanções (KYB/compliance) contra três listas oficiais com licença comercial limpa, guardadas no D1 com índice FTS5:

| Fonte | Lista | Licença |
| --- | --- | --- |
| OFAC | Specially Designated Nationals (SDN.CSV + ALT.CSV para aliases) | Obra do governo dos EUA, domínio público |
| EU | Consolidated Financial Sanctions List (FSF CSV 1.1) | CC BY 4.0 |
| UK | UK Sanctions List (CSV, FCDO) | Open Government Licence v3.0 |

A lista da ONU e o OpenSanctions **não** são usados (restrições de uso não comercial).

## Endpoints

### Grátis
- `GET /health` — estado, contagens por fonte (OFAC/EU/UK), `last_synced_at`, progresso da sincronização e preços
- `GET /openapi.json` — OpenAPI 3.1 com `info.contact.email: info@holdingbiz.com` e `x-payment-info`
- `GET /.well-known/mcp-registry-auth` — chave pública Ed25519 para o Official MCP Registry
- `GET /v1/lists` — metadados, licenças, contagens e datas das 3 listas

### Pagos (HTTP 402 MPP — Tempo USDC.e)
- `GET /v1/screen?name=&country=&type=&source=&threshold=` — **$0.01** — `matched`, `risk_level` (critical|high|medium|none), `verdict` (block|review|clear), `match_count`, `matches` (score 0–1, fonte, programas, aliases)
- `GET /v1/entity/{id}` — **$0.005** — detalhe completo (ids `OFAC:306`, `EU:13`, `UK:AFG0001`)
- `POST /v1/batch` — **$0.04** — 1 a 10 nomes (`{ "names": ["...", { "name": "...", "country": "CU" }] }`)

### MCP remoto (`/mcp`, Streamable HTTP)
- `list_sanctions_sources` (grátis)
- `screen_name` ($0.01)
- `get_sanctioned_entity` ($0.005)
- `screen_batch` ($0.04)

Inputs inválidos devolvem HTTP `400` (ou `isError: true` em MCP) **sem cobrar**. Resultado de apoio à triagem; não é uma determinação legal de compliance.

## Pesquisa
1. Candidatos via FTS5 (`sanctions_fts`, tokenizer `unicode61 remove_diacritics 2`, tokens da query em OR, top 25 por bm25, com filtros `source`/`type` no JOIN).
2. Ranking por similaridade: máximo entre Jaro-Winkler, Jaro-Winkler com tokens ordenados e similaridade de tokens, sobre o nome principal e os aliases; penalização de aliases curtos contidos na query (ex.: alias "MARIA").
3. `threshold` por omissão 0.85. Score ≥ 0.97 → critical/block; ≥ 0.90 → high/block; ≥ threshold → medium/review; caso contrário none/clear.

## Sincronização (cron) no plano Free
- O plano Free dá **10 ms de CPU por Cron Trigger** e 50 queries D1 por invocação, por isso os CSVs (OFAC ~5,9 MB, UE ~35 MB, UK ~50 MB) nunca são lidos numa só execução.
- O D1 Free limita a conta a **100 000 `rowsWritten`/dia** (partilhado com outras bases). A sincronização é **diff-only**: entidades inalteradas geram **zero** escritas em `sanctions_entities` / `sanctions_fts`.
- **1 único Cron Trigger** `* * * * *`: cada execução faz UM passo — pedido HTTP `Range` de até 1 MiB, parsing CSV incremental (`src/csv.ts`) e progresso em `sanctions_meta` (`sync_job`).
- Para cada entidade do bloco calcula-se um hash FNV-1a de `entity_type|primary_name|normalized_name|aliases_json|countries_json|programs_json|remarks`. Só IDs novos ou alterados fazem `INSERT`/`UPDATE` + refresh FTS5 (apaga a linha antiga e insere a nova). Linhas de produção com `content_hash IS NULL` são comparadas recalculando o hash a partir das colunas existentes, **sem reescrever** se o conteúdo for igual.
- IDs vistos em cada bloco ficam em `sanctions_meta` (1 linha por bloco, ~50–80 escritas por fonte). No fim: `SELECT id … WHERE source = ?`, apagam-se só os IDs em falta, e limpam-se as chaves temporárias.
- Grupos UK com milhares de linhas (> 2 MB) que atravessam blocos são guardados em `sync_acc` e continuados no passo seguinte.
- OFAC: primeiro lê `ALT.CSV` para blobs compactos em `sanctions_meta`, depois `SDN.CSV` já com aliases, para o hash incluir os a.k.a. oficiais.
- Se o ETag/Last-Modified/tamanho do ficheiro não mudou, a fonte é saltada (0 trabalho de parsing).
- **Calendário UTC:** OFAC só arranca à **segunda** (`getUTCDay() === 1`), EU à **quarta** (`=== 3`), UK à **sexta** (`=== 5`). Um `sync_job` já em curso continua até acabar, mesmo depois da meia-noite.
- **Tecto diário** `MAX_DAILY_D1_WRITES` (omissão **30 000**, configurável por env): conta-se ~4 `rowsWritten` por upsert/delete de entidade (FTS5) + 1 por escrita meta, chave `daily_writes_YYYY-MM-DD`. Se o bloco seguinte ultrapassar o tecto, o cron pausa sem erro e retoma no dia UTC seguinte, deixando ≥70 000 escritas para o resto da conta.
- Uma actualização típica que altere ~50 entidades escreve ~250 linhas D1, em vez de reconstruir as ~34 000 entidades.

### Migração D1
Aplicar `migrations/0002_diff_sync.sql` (`ALTER TABLE sanctions_entities ADD COLUMN content_hash TEXT`) na base de produção `sanctions-screen-mpp` **antes** de fazer deploy do Worker novo. A migração é compatível com as 34 122 entidades já carregadas por `0001_init.sql`.

## Desenvolvimento e testes locais
```bash
npm install
npm run d1:migrate:local
npm run seed:sanctions:local        # descarrega OFAC + UE + UK reais e popula a D1 LOCAL
npm run typecheck
npm test                            # Vitest + @cloudflare/vitest-plugin (workerd), fetch simulado
npm run test:mcp                    # MCP Inspector CLI contra wrangler dev --local (porta livre)
npm run dry-run
```

## Checklist de produção (apenas após aprovação explícita do André)
1. Criar base D1 gratuita `sanctions-screen-mpp` e substituir o `database_id` placeholder em `wrangler.jsonc`.
2. Aplicar migrações remotas (`0001_init.sql` e `0002_diff_sync.sql`) **antes** do deploy do Worker + Cron Trigger.
3. Carga inicial (seed remoto a partir de SQL gerado localmente, ou deixar o cron incremental carregar) e configurar secrets (`MPP_SECRET_KEY`, `MPP_RECIPIENT`).
4. Submeter `server.json` no Official MCP Registry (`dev.workers.kiguary.sanctions-screen/sanctions-screen`) e registar no MPPScan.
