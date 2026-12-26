# pkg-trust — score de confiança de pacotes de software (MPP + MCP remoto)

Worker Cloudflare (plano Free, 0 €/mês) que dá a agentes de código um **score determinístico de confiança (0–100)** de um pacote numa só chamada: licença SPDX, **OpenSSF Scorecard**, grafo de dependências diretas/transitivas, malware conhecido (OSV), vulnerabilidades, manutenção/downloads e risco de **typosquatting** contra pacotes populares de npm/PyPI.

Pagamento por chamada via **MPP** (HTTP 402, middleware oficial `mppx`, rede Tempo, USDC.e mainnet). Também disponível como servidor MCP remoto em `/mcp` (Streamable HTTP).

> Estado: **apenas local**. Nada foi publicado, nenhuma D1 remota foi criada, nenhum secret remoto foi definido e não houve submissão a diretórios.

## Endpoints

### Grátis
- `GET /health` — estado do serviço e preços
- `GET /openapi.json` — OpenAPI 3.1 (`info.contact.email: info@holdingbiz.com`, `x-payment-info`)
- `GET /.well-known/mcp-registry-auth` — chave pública Ed25519 para o MCP Registry
- `GET /v1/ecosystems` — `npm`, `pypi`, `cargo`, `go`, `maven`, `nuget`

### Pagos (HTTP 402 MPP — Tempo USDC.e)
- `GET /v1/package?ecosystem=npm&name=express&version=4.21.2` — **$0.003** (`version` opcional: usa a versão default)
- `POST /v1/batch` — **$0.02** — 1 a 25 pacotes: `{ "packages": [{ "ecosystem": "npm", "name": "express", "version": "4.21.2" }] }` → resumo agregado + detalhe por pacote

### MCP remoto (`/mcp`)
- `list_ecosystems` (grátis)
- `check_package_trust` ($0.003)
- `check_batch_trust` ($0.02)

Inputs inválidos devolvem HTTP `400` (ou `isError: true` em MCP) **sem cobrar**.

## Resposta
`trust_score` (0–100), `trust_level` (`high` ≥ 75 | `medium` ≥ 50 | `low` ≥ 25 | `critical`), `verdict` (`allow` ≥ 75 | `review` ≥ 40 | `block`), `licenses`, `license_category`, `scorecard` (overall, fonte, checks chave), `malware_detected` + `malware_advisories`, `vulnerabilities`, `typosquat_warning` + `similar_to`, `dependency_count`, `maintenance` (first/last published, deprecated, yanked, monthly_downloads, stars), `score_breakdown` e `reasons`.

### Regras de scoring (determinísticas)
- Base 70.
- Malware (OSV `MAL-*`, alias `MAL-*`, CWE-506 ou resumo com "malicious") → score 0, `critical`, `block` (mesmo que a versão já tenha sido removida do registo/deps.dev).
- OpenSSF Scorecard: ≥ 8 → +15; ≥ 6 → +10; ≥ 4 → +3; ≥ 2 → −10; < 2 → −20; indisponível → −5. `Dangerous-Workflow` = 0 → −10; `Maintained` = 0 → −5.
- Licença: permissiva +5; copyleft fraco +2; copyleft forte 0; outra −3; desconhecida −8.
- Downloads mensais (npm/PyPI): ≥ 1M +8; ≥ 100k +5; ≥ 10k +2; ≥ 1k −3; < 1k −8. Sem downloads: estrelas GitHub ≥ 1000 +5; ≥ 100 +2; < 100 −2.
- Idade: < 30 dias −15; < 180 dias −6; ≥ 2 anos +3. Sem releases há > 3 anos −10; > 2 anos −5.
- Deprecado −25; yanked (PyPI) −20; vulnerabilidade crítica −15, alta −8, outras −3; > 200 dependências −3.
- Typosquatting (Levenshtein ≤ 2 contra ~180 nomes npm / ~160 PyPI populares) só é sinalizado se o pacote tiver < 10 000 downloads/mês (ou popularidade desconhecida) ou < 1 ano: distância 1 → −40; distância 2 → −30; nunca `allow`.
- Deprecado nunca `allow`. OSV indisponível → −5.

## Fontes (gratuitas, sem chave, licença comercial permissiva)
- deps.dev v3 (CC-BY 4.0): pacote/versões, versão (licenças, deprecação, projeto), `:dependencies`, projeto + Scorecard
- OpenSSF Scorecard API (CDLA-Permissive-2.0): fallback quando o deps.dev não traz scorecard
- npm: `registry.npmjs.org/{name}/{version}` (documento de versão, pequeno) e `api.npmjs.org/downloads/point/last-month/{name}`
- PyPI: `pypi.org/pypi/{name}/json` (datas, yanked, licença) e `pypistats.org/api/packages/{name}/recent` (downloads mensais)
- OSV.dev: `/v1/query` (individual) e `/v1/querybatch` (lote)

## Limites do plano Free
- 50 subrequests externos por pedido: orçamento interno de 12 (individual) e 46 (lote). No lote a ordem é: resolver versões omitidas → metadados da versão → registo para versões desconhecidas → OSV → dependências → Scorecard → downloads → registo → datas. Se o orçamento esgotar, os sinais de menor prioridade ficam `null` e é registado em `upstream_errors`.
- Concorrência máxima de 5 (limite de 6 ligações simultâneas).
- D1 usado apenas como store anti-replay do mppx (`mppx_store`, criado pelo próprio mppx). Sem cron.

## Desenvolvimento e testes locais
```bash
npm ci
npm run d1:migrate:local
npm run typecheck     # tsc --noEmit
npm test              # Vitest + @cloudflare/vitest-plugin (workerd), APIs externas simuladas
npm run test:mcp      # MCP Inspector CLI contra wrangler dev --local (porta livre), sem pagamentos
npm run test:logic    # lógica real contra as APIs públicas (sem paywall, sem USDC)
npm run dry-run       # wrangler deploy --dry-run (não publica)
```

## Checklist de produção (apenas após aprovação explícita do André)
1. Criar base D1 gratuita `pkg-trust-mpp` e substituir o `database_id` placeholder em `wrangler.jsonc`.
2. Aplicar migração remota.
3. Deploy do Worker (`wrangler deploy`) e secrets `MPP_SECRET_KEY`, `MPP_RECIPIENT` (carteira Tempo do André).
4. Submeter `server.json` no Official MCP Registry (`dev.workers.kiguary.pkg-trust/pkg-trust`) e registar no MPPScan.
