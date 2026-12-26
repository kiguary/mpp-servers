# company-enrich — enriquecimento B2B a partir de fontes públicas (MPP + MCP remoto)

Worker Cloudflare (plano Free, 0 €/mês) que, a partir de um domínio, URL ou email, recolhe factos **publicados no próprio website**, DNS público (Cloudflare DoH) e o registo LEI da GLEIF (CC0). Não usa bases privadas de contactos nem datasets não comerciais.

Pagamento por chamada via **MPP** (HTTP 402, middleware oficial `mppx`, rede Tempo, USDC.e mainnet). Também disponível como servidor MCP remoto em `/mcp` (Streamable HTTP).

> Estado: **apenas local / pendente de deploy de produção**. Nada foi publicado, nenhuma D1 remota foi criada, nenhum secret remoto foi definido e não houve submissão a diretórios.

## Endpoints

### Grátis
- `GET /health` — estado do serviço e preços
- `GET /openapi.json` — OpenAPI 3.1 (`servers: https://company-enrich.kiguary.workers.dev`, `info.contact.email: info@holdingbiz.com`, `x-payment-info`)
- `GET /.well-known/mcp-registry-auth` — chave pública Ed25519 (placeholder até publicação no MCP Registry)
- `GET /v1/signals` — fornecedores de email, assinaturas SaaS TXT/SPF, fingerprints de tech stack e DNS

### Pagos (HTTP 402 MPP — Tempo USDC.e)
- `GET /v1/company?domain=&include_lei=true` — **$0.008** — website + DNS + LEI opcional
- `GET /v1/email-infra?domain=` — **$0.003** — auditoria DNS/email/SaaS TXT
- `POST /v1/batch` — **$0.05** — `{ "domains": [...], "mode": "email-infra" | "full" }` até 20 (email-infra) ou 10 (full)

### MCP remoto (`/mcp`)
- `list_enrichment_signals` (grátis)
- `enrich_company` ($0.008)
- `check_email_infra` ($0.003)
- `enrich_companies_batch` ($0.05)

Inputs inválidos (IP, localhost, TLD interno, esquema não HTTP, hostname ilegal) devolvem HTTP `400` **sem cobrar**. Redirects para hosts privados são recusados e não são seguidos.

## O que é extraído
- Normalização: `stripe.com`, `www.stripe.com`, `https://www.stripe.com/pricing?utm=1`, `sales@stripe.com`, punycode, ponto final.
- Website: HTMLRewriter em streaming com tecto de **512 KB**; JSON-LD (`Organization`/`@graph`), OpenGraph/Twitter, redes sociais, páginas-chave, `mailto:` genéricos e `tel:`, tech stack por headers e HTML.
- Descoberta: `/llms.txt`, `/robots.txt` (sitemaps + GPTBot/ClaudeBot/PerplexityBot/Google-Extended), `/sitemap.xml`, `/.well-known/security.txt`.
- DNS: MX, TXT, NS, A, AAAA, CAA, DMARC, MTA-STS, BIMI; score/grau de segurança de email; stack SaaS por TXT/SPF.
- GLEIF: `filter[entity.legalName]` **sem vírgulas** (a API alarga o filtro se houver vírgula) e matching estrito de tokens; em ambiguidade devolve `lei_record: null` em vez de um falso positivo.

## Fontes (gratuitas, sem chave, uso comercial permitido)
- Website público da própria empresa
- Cloudflare DNS-over-HTTPS JSON (`https://cloudflare-dns.com/dns-query`)
- GLEIF API v1 (CC0)

## Limites do plano Free
- 50 subrequests externos por pedido: orçamento interno de 24 (individual) e **45** (lote). No lote o modo `email-infra` consulta só MX+TXT por domínio; o modo `full` acrescenta a homepage.
- HTML limitado a 512 KB; timeout ~4 s na homepage e ~2,5 s nas sondas.
- D1 usado apenas como store anti-replay do mppx (`mppx_store`). Sem cron.

## Desenvolvimento e testes locais
```bash
npm ci
npm run d1:migrate:local
npm run typecheck
npm test              # Vitest + workerd, fetch externo simulado
npm run test:mcp      # MCP Inspector CLI contra wrangler dev --local
npm run dry-run
```

## Checklist de produção (apenas após aprovação explícita)
1. Criar base D1 gratuita `company-enrich-mpp` e substituir o `database_id` placeholder em `wrangler.jsonc`.
2. Aplicar migração remota e fazer deploy do Worker.
3. Configurar secrets `MPP_SECRET_KEY` e `MPP_RECIPIENT`.
4. Publicar a chave Ed25519 em `/.well-known/mcp-registry-auth`, submeter `server.json` no Official MCP Registry e registar no MPPScan.
