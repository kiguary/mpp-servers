import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { Store } from "mppx/server";
import { HTML_BYTE_CAP } from "../src/budget";
import { lookupEmailInfra, parseDmarc, parseSpf, detectSaas } from "../src/dns";
import { enrichBatch, enrichCompany, enrichEmailInfra } from "../src/enrich";
import { gleifLegalNameUrl, namesMatchStrict } from "../src/gleif";
import { parseJsonLdBlocks } from "../src/html";
import { normalizeDomainInput, resolveSafeRedirect } from "../src/normalize";
import { SubrequestBudget } from "../src/budget";
import migrationSql from "../migrations/0001_init.sql?raw";
import { call, decodeChallenge, mcp, TEST_RECIPIENT } from "./helpers";

const DB = (env as unknown as { DB: D1Database }).DB;

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;
let handler: Handler | null = null;
const seen: string[] = [];

beforeAll(async () => {
  await applyD1Migrations(DB, [{ name: "0001_init.sql", queries: splitSql(migrationSql) }]);
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    seen.push(url);
    if (handler) return handler(url, init);
    throw new Error("fetch externo não simulado no teste: " + url);
  });
});
beforeEach(() => {
  handler = null;
  seen.length = 0;
});
afterEach(() => {
  vi.mocked(globalThis.fetch).mockClear();
});

function splitSql(sql: string): string[] {
  return sql
    .split("\n")
    .filter((l) => !l.trim().startsWith("--"))
    .join("\n")
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean);
}

const jsonRes = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

const htmlRes = (html: string, status = 200, headers: Record<string, string> = {}) =>
  new Response(html, { status, headers: { "content-type": "text/html; charset=utf-8", ...headers } });

const textRes = (text: string, status = 200, type = "text/plain") =>
  new Response(text, { status, headers: { "content-type": type } });

function doh(answers: { type: number; data: string }[]) {
  return jsonRes({ Status: 0, Answer: answers.map((a) => ({ name: "x.", type: a.type, TTL: 60, data: a.data })) });
}

const ACME_HTML = `<!doctype html>
<html lang="en">
<head>
  <title>Acme Robotics</title>
  <meta name="description" content="Industrial robots for factories">
  <meta property="og:site_name" content="Acme Robotics">
  <meta property="og:title" content="Acme Robotics — Home">
  <meta property="og:description" content="Build faster with Acme">
  <meta property="og:image" content="https://acme.example/og.png">
  <meta name="twitter:site" content="@acme">
  <link rel="canonical" href="https://acme.example/">
  <link rel="icon" href="/favicon.ico">
  <link rel="alternate" type="application/rss+xml" href="/feed.xml">
  <script type="application/ld+json">
  {"@context":"https://schema.org","@graph":[
    {"@type":"Organization","name":"Acme Robotics","legalName":"Acme Robotics, Inc.","url":"https://acme.example",
     "logo":"https://acme.example/logo.png","sameAs":["https://www.linkedin.com/company/acme-robotics","https://github.com/acme"],
     "foundingDate":"2014","vatID":"US123","leiCode":null,
     "contactPoint":{"@type":"ContactPoint","email":"info@acme.example","contactType":"sales"}}
  ]}
  </script>
  <script type="application/ld+json">{ this is not json </script>
  <script src="https://js.stripe.com/v3/"></script>
  <script src="/_next/static/chunks/main.js"></script>
</head>
<body>
  <a href="https://www.linkedin.com/company/acme-robotics">LinkedIn</a>
  <a href="https://twitter.com/acme">X</a>
  <a href="https://github.com/acme">GitHub</a>
  <a href="/about">About</a>
  <a href="/pricing">Pricing</a>
  <a href="/careers">Careers</a>
  <a href="/contact">Contact</a>
  <a href="/blog">Blog</a>
  <a href="/docs">Docs</a>
  <a href="/privacy">Privacy</a>
  <a href="/terms">Terms</a>
  <a href="mailto:sales@acme.example">Sales</a>
  <a href="mailto:jane.doe@acme.example">Jane</a>
  <a href="tel:+1-555-0100">Call</a>
</body>
</html>`;

function acmeSiteHandler(opts: { huge?: boolean; apexFail?: boolean; redirectTo?: string } = {}): Handler {
  return (url) => {
    const u = new URL(url);
    if (u.hostname === "cloudflare-dns.com") {
      const name = u.searchParams.get("name") ?? "";
      const type = (u.searchParams.get("type") ?? "").toUpperCase();
      if (type === "MX") return doh([{ type: 15, data: "10 aspmx.l.google.com." }]);
      if (type === "TXT" && name.startsWith("_dmarc.")) return doh([{ type: 16, data: '"v=DMARC1; p=reject; rua=mailto:dmarc@acme.example; pct=100"' }]);
      if (type === "TXT" && name.startsWith("_mta-sts.")) return doh([{ type: 16, data: '"v=STSv1; id=20260101"' }]);
      if (type === "TXT" && name.startsWith("default._bimi.")) return doh([{ type: 16, data: '"v=BIMI1; l=https://acme.example/logo.svg"' }]);
      if (type === "TXT") {
        return doh([
          { type: 16, data: '"v=spf1 include:_spf.google.com include:sendgrid.net -all"' },
          { type: 16, data: '"google-site-verification=abc"' },
          { type: 16, data: '"stripe-verification=xyz"' },
          { type: 16, data: '"anthropic-domain-verification=zzz"' },
        ]);
      }
      if (type === "NS") return doh([{ type: 2, data: "ada.ns.cloudflare.com." }]);
      if (type === "A") return doh([{ type: 1, data: "1.2.3.4" }]);
      if (type === "AAAA") return doh([{ type: 28, data: "2606:4700::1" }]);
      if (type === "CAA") return doh([{ type: 257, data: '0 issue "letsencrypt.org"' }]);
      return doh([]);
    }
    if (u.hostname === "api.gleif.org") {
      const decoded = decodeURIComponent(url);
      if (decoded.includes("Accent") || decoded.includes("Nope")) {
        return jsonRes({
          data: [{ attributes: { lei: "549300EXGSL3RJS5DW95", entity: { legalName: { name: "ACCENT STRIPE, INC." }, status: "ACTIVE", jurisdiction: "US-NY", headquartersAddress: { city: "NYC", country: "US" } } } }],
        });
      }
      return jsonRes({
        data: [
          {
            attributes: {
              lei: "549300ACME0000000001",
              entity: {
                legalName: { name: "ACME ROBOTICS, INC." },
                status: "ACTIVE",
                jurisdiction: "US-DE",
                headquartersAddress: { city: "Wilmington", country: "US" },
              },
            },
          },
        ],
      });
    }

    if (opts.redirectTo && (u.pathname === "/" || u.pathname === "")) {
      return new Response(null, { status: 302, headers: { location: opts.redirectTo } });
    }
    if (opts.apexFail && u.hostname === "acme.example") {
      throw new TypeError("fetch failed");
    }

    if (u.pathname === "/llms.txt") return textRes("# Acme Robotics\nPublic docs for agents.", 200, "text/plain");
    if (u.pathname === "/robots.txt") {
      return textRes("User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /\nSitemap: https://acme.example/sitemap.xml\n", 200);
    }
    if (u.pathname === "/sitemap.xml") return textRes("<urlset></urlset>", 200, "application/xml");
    if (u.pathname === "/.well-known/security.txt") return textRes("Contact: mailto:security@acme.example\n", 200);

    if (u.pathname === "/" || u.pathname === "") {
      const body = opts.huge ? ACME_HTML + "<!--" + "x".repeat(HTML_BYTE_CAP + 50_000) + "-->" : ACME_HTML;
      return htmlRes(body, 200, {
        server: "cloudflare",
        "cf-ray": "abc123",
        "x-vercel-id": "iad1::1",
      });
    }
    return textRes("not found", 404);
  };
}

async function expect402(path: string, amount: string, init?: RequestInit) {
  const res = await call(path, init);
  expect(res.status).toBe(402);
  const { header, request } = decodeChallenge(res.headers.get("www-authenticate"));
  expect(header).toMatch(/^Payment /);
  expect(header).toContain('method="tempo"');
  expect(header).toContain('intent="charge"');
  expect(request.amount).toBe(amount);
  expect(String(request.recipient).toLowerCase()).toBe(TEST_RECIPIENT);
  expect(seen).toEqual([]);
}

describe("normalização e SSRF", () => {
  it("aceita domínio, www, URL e email", () => {
    expect(normalizeDomainInput("stripe.com")).toMatchObject({ ok: true, value: { domain: "stripe.com", source: "domain" } });
    expect(normalizeDomainInput("WWW.Stripe.com.")).toMatchObject({ ok: true, value: { domain: "stripe.com" } });
    expect(normalizeDomainInput("https://www.stripe.com/pricing?utm=1")).toMatchObject({ ok: true, value: { domain: "stripe.com", source: "url" } });
    expect(normalizeDomainInput("sales@stripe.com")).toMatchObject({ ok: true, value: { domain: "stripe.com", source: "email" } });
  });

  it("converte IDN para punycode", () => {
    const r = normalizeDomainInput("exämple.com");
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.domain).toBe("xn--exmple-cua.com");
  });

  it("rejeita IPs, localhost, sufixos internos e esquemas", () => {
    for (const bad of ["127.0.0.1", "8.8.8.8", "::1", "[::1]", "localhost", "foo.local", "svc.internal", "x.localhost", "1.0.0.127.in-addr.arpa", "printer.home.arpa", "intranet", "ftp://stripe.com", "file:///etc/passwd"]) {
      const r = normalizeDomainInput(bad);
      expect(r.ok, bad).toBe(false);
    }
  });

  it("não segue redirect para host privado", () => {
    expect(resolveSafeRedirect("https://acme.example/", "http://127.0.0.1/").ok).toBe(false);
    expect(resolveSafeRedirect("https://acme.example/", "http://localhost/admin").ok).toBe(false);
    expect(resolveSafeRedirect("https://acme.example/", "https://www.acme.example/").ok).toBe(true);
  });
});

describe("rotas gratuitas", () => {
  it("GET /health -> 200", async () => {
    const res = await call("/health");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ok).toBe(true);
    expect(j.name).toBe("company-enrich");
    expect(j.paymentsConfigured).toBe(true);
    expect(j.testnet).toBe(false);
    expect(seen).toEqual([]);
  });

  it("GET /openapi.json -> 3.1, contacto, servers e x-payment-info", async () => {
    const res = await call("/openapi.json");
    const j: any = await res.json();
    expect(j.openapi).toBe("3.1.0");
    expect(j.info.contact.email).toBe("info@holdingbiz.com");
    expect(j.servers).toEqual([{ url: "https://company-enrich.kiguary.workers.dev" }]);
    expect(j.paths["/v1/company"].get["x-payment-info"].price).toBe("0.008");
    expect(j.paths["/v1/email-infra"].get["x-payment-info"].price).toBe("0.003");
    expect(j.paths["/v1/batch"].post["x-payment-info"].price).toBe("0.05");
    expect(j.paths["/v1/company"].get["x-payment-info"].offers[0].amount).toBe("8000");
    expect(j.paths["/v1/email-infra"].get["x-payment-info"].offers[0].amount).toBe("3000");
    expect(j.paths["/v1/batch"].post["x-payment-info"].offers[0].amount).toBe("50000");
    expect(j.paths["/v1/signals"].get.security).toEqual([]);
  });

  it("GET /.well-known/mcp-registry-auth -> 200", async () => {
    const res = await call("/.well-known/mcp-registry-auth");
    expect(res.status).toBe(200);
    expect((await res.text()).trim()).toMatch(/^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
  });

  it("GET /v1/signals lista catálogos", async () => {
    const res = await call("/v1/signals");
    const j: any = await res.json();
    expect(j.email_providers.length).toBeGreaterThan(8);
    expect(j.saas_txt_signatures.length).toBeGreaterThan(30);
    expect(j.tech_stack_signatures.length).toBeGreaterThan(10);
    expect(j.dns_providers.length).toBeGreaterThan(8);
    expect(seen).toEqual([]);
  });
});

describe("HTTP 402 MPP", () => {
  it("GET /v1/company -> 402 (8000)", () => expect402("/v1/company?domain=stripe.com", "8000"));
  it("GET /v1/email-infra -> 402 (3000)", () => expect402("/v1/email-infra?domain=stripe.com", "3000"));
  it("POST /v1/batch -> 402 (50000)", () =>
    expect402("/v1/batch", "50000", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ domains: ["stripe.com"], mode: "email-infra" }),
    }));
  it("probes sem parâmetros -> 402", async () => {
    await expect402("/v1/company", "8000");
    await expect402("/v1/email-infra", "3000");
    await expect402("/v1/batch", "50000", { method: "POST" });
  });
});

describe("validação 400 sem cobrar", () => {
  for (const p of [
    "/v1/company?domain=127.0.0.1",
    "/v1/company?domain=localhost",
    "/v1/company?domain=foo.local",
    "/v1/email-infra?domain=intranet",
    "/v1/company?domain=ftp://stripe.com",
    "/v1/company?domain=",
  ]) {
    it(`GET ${p} -> 400`, async () => {
      const res = await call(p);
      expect(res.status).toBe(400);
      expect(res.headers.get("www-authenticate")).toBeNull();
      expect(seen).toEqual([]);
    });
  }

  it("POST /v1/batch com domínio inválido -> 400", async () => {
    const res = await call("/v1/batch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ domains: ["ok.com", "127.0.0.1"] }),
    });
    expect(res.status).toBe(400);
    expect(seen).toEqual([]);
  });

  it("POST /v1/batch full com 11 domínios -> 400", async () => {
    const domains = Array.from({ length: 11 }, (_, i) => `d${i}.example`);
    const res = await call("/v1/batch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ domains, mode: "full" }),
    });
    expect(res.status).toBe(400);
  });
});

describe("MCP", () => {
  it("tools/list devolve as 4 tools", async () => {
    const { body } = await mcp("tools/list");
    expect(body.result.tools.map((t: any) => t.name).sort()).toEqual([
      "check_email_infra",
      "enrich_companies_batch",
      "enrich_company",
      "list_enrichment_signals",
    ]);
  });

  it("list_enrichment_signals é grátis", async () => {
    const { body } = await mcp("tools/call", { name: "list_enrichment_signals", arguments: {} });
    const p = JSON.parse(body.result.content[0].text);
    expect(p.ok).toBe(true);
  });

  it("enrich_company sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "enrich_company", arguments: { domain: "stripe.com" } });
    expect(body.error.code).toBe(-32042);
    expect(seen).toEqual([]);
  });

  it("domínio inválido em MCP -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "check_email_infra", arguments: { domain: "127.0.0.1" } });
    expect(body.result?.isError).toBe(true);
    expect(seen).toEqual([]);
  });
});

describe("D1 mppx_store", () => {
  it("migração e store Store.d1", async () => {
    await expect402("/v1/email-infra?domain=stripe.com", "3000");
    const store = Store.d1(DB) as any;
    await store.put("company-enrich-test", { ok: true });
    expect(await store.get("company-enrich-test")).toEqual({ ok: true });
    const t = await DB.prepare("SELECT name FROM sqlite_master WHERE type='table'").all<{ name: string }>();
    expect(t.results.map((r) => r.name)).toContain("mppx_store");
  });
});

describe("HTML / JSON-LD / DNS / GLEIF (fetch simulado)", () => {
  it("extrai JSON-LD @graph, OG, sociais, páginas, mailto público e tech stack", async () => {
    handler = acmeSiteHandler();
    const n = normalizeDomainInput("https://www.acme.example/pricing");
    expect(n.ok).toBe(true);
    if (!n.ok) return;
    const r = await enrichCompany(n.value, true);
    expect(r.company_name).toBe("Acme Robotics, Inc.");
    expect(r.identity?.json_ld[0].legalName).toBe("Acme Robotics, Inc.");
    expect(r.identity?.open_graph["og:site_name"]).toBe("Acme Robotics");
    expect(r.identity?.social.linkedin).toContain("linkedin.com/company/acme-robotics");
    expect(r.identity?.social.github).toContain("github.com/acme");
    expect(r.identity?.pages.pricing).toContain("/pricing");
    expect(r.identity?.emails).toEqual(["sales@acme.example"]);
    expect(r.identity?.phones[0]).toContain("555");
    expect(r.tech_stack.some((t) => t.id === "cloudflare")).toBe(true);
    expect(r.tech_stack.some((t) => t.id === "stripe" || t.id === "nextjs" || t.id === "vercel")).toBe(true);
    expect(r.discovery?.llms_txt.present).toBe(true);
    expect(r.discovery?.robots_txt.ai_crawlers.GPTBot).toBe("disallow");
    expect(r.discovery?.sitemap_xml.present).toBe(true);
    expect(r.discovery?.security_txt.present).toBe(true);
    expect(r.email_infra.email_provider?.id).toBe("google_workspace");
    expect(r.email_infra.spf.policy).toBe("strict");
    expect(r.email_infra.dmarc.policy).toBe("reject");
    expect(r.email_infra.saas_stack.some((s) => s.id === "stripe")).toBe(true);
    expect(r.email_infra.saas_stack.some((s) => s.id === "sendgrid")).toBe(true);
    expect(r.lei_record?.legal_name).toBe("ACME ROBOTICS, INC.");
    expect(r.lei_record?.match_confidence).toBe("high");
    expect(r.subrequests).toBeLessThanOrEqual(24);
  });

  it("JSON-LD malformado não rebenta o parser", () => {
    expect(parseJsonLdBlocks(["{nope", '{"@type":"Organization","name":"Ok"}'])).toEqual([
      expect.objectContaining({ name: "Ok" }),
    ]);
  });

  it("tecto de 512 KB: HTML enorme é truncado", async () => {
    handler = acmeSiteHandler({ huge: true });
    const n = normalizeDomainInput("acme.example");
    if (!n.ok) throw new Error("norm");
    const r = await enrichCompany(n.value, false);
    expect(r.html_truncated).toBe(true);
    expect(r.html_bytes_read).toBeLessThanOrEqual(HTML_BYTE_CAP);
    expect(r.identity?.title).toBe("Acme Robotics");
  });

  it("fallback www quando o apex falha", async () => {
    handler = acmeSiteHandler({ apexFail: true });
    const n = normalizeDomainInput("acme.example");
    if (!n.ok) throw new Error("norm");
    const r = await enrichCompany(n.value, false);
    expect(r.website.reachable).toBe(true);
    expect(seen.some((u) => u.startsWith("https://www.acme.example/"))).toBe(true);
  });

  it("redirect para localhost não é seguido", async () => {
    handler = acmeSiteHandler({ redirectTo: "http://127.0.0.1/secret" });
    const n = normalizeDomainInput("acme.example");
    if (!n.ok) throw new Error("norm");
    const r = await enrichCompany(n.value, false);
    expect(seen.some((u) => u.includes("127.0.0.1"))).toBe(false);
    expect(r.website.reachable).toBe(false);
  });

  it("email-infra deteta Google Workspace, SPF e DMARC", async () => {
    handler = acmeSiteHandler();
    const n = normalizeDomainInput("sales@acme.example");
    if (!n.ok) throw new Error("norm");
    const r = await enrichEmailInfra(n.value);
    expect(r.accepts_email).toBe(true);
    expect(r.email_security_grade).toMatch(/^[A-F]$/);
    expect(r.email_security_score).toBeGreaterThan(70);
    expect(r.dns_provider?.id).toBe("cloudflare");
    expect(r.subrequests).toBe(9);
  });

  it("GLEIF rejeita falso positivo Accent Stripe", async () => {
    expect(namesMatchStrict("Stripe Inc", "ACCENT STRIPE, INC.", "stripe.com").match).toBe(false);
    expect(namesMatchStrict("Acme Robotics Inc", "ACME ROBOTICS, INC.", "acme.example").match).toBe(true);
    expect(gleifLegalNameUrl("Acme Robotics, Inc.")).toContain("filter%5Bentity.legalName%5D=");
    expect(gleifLegalNameUrl("Acme Robotics, Inc.")).not.toContain("%2C");
  });

  it("GLEIF ambíguo devolve null", async () => {
    handler = (url) => {
      if (url.includes("cloudflare-dns.com")) return doh([]);
      if (url.includes("api.gleif.org")) {
        return jsonRes({
          data: [
            { attributes: { lei: "1", entity: { legalName: { name: "STRIPE" }, status: "ACTIVE", jurisdiction: "BE", headquartersAddress: { city: "Hoeilaart", country: "BE" } } } },
            { attributes: { lei: "2", entity: { legalName: { name: "STRIPE, LLC" }, status: "ACTIVE", jurisdiction: "US-DE", headquartersAddress: { city: "SF", country: "US" } } } },
          ],
        });
      }
      return htmlRes("<html><head><title>Stripe</title></head><body></body></html>");
    };
    const n = normalizeDomainInput("stripe.com");
    if (!n.ok) throw new Error("norm");
    const r = await enrichCompany(n.value, true);
    expect(r.lei_record).toBeNull();
  });

  it("degradação: homepage 500, DNS timeout, GLEIF 500", async () => {
    handler = (url) => {
      if (url.includes("cloudflare-dns.com")) throw new DOMException("The operation was aborted", "TimeoutError");
      if (url.includes("api.gleif.org")) return jsonRes({ error: "nope" }, 500);
      return htmlRes("fail", 500);
    };
    const n = normalizeDomainInput("acme.example");
    if (!n.ok) throw new Error("norm");
    const r = await enrichCompany(n.value, true);
    expect(r.ok).toBe(true);
    expect(r.website.reachable).toBe(false);
    expect(r.email_infra.accepts_email).toBe(false);
    expect(r.lei_record).toBeNull();
  });
});

describe("batch e orçamento de subrequests", () => {
  it("lote email-infra de 20 domínios fica <= 45 subrequests", async () => {
    handler = acmeSiteHandler();
    const domains = Array.from({ length: 20 }, (_, i) => {
      const n = normalizeDomainInput(`d${i}.example`);
      if (!n.ok) throw new Error("norm");
      return n.value;
    });
    const r = await enrichBatch(domains, "email-infra");
    expect(r.results).toHaveLength(20);
    expect(r.subrequests).toBeLessThanOrEqual(45);
    expect(seen.length).toBeLessThanOrEqual(45);
  });

  it("lote full de 10 domínios fica <= 45 subrequests", async () => {
    handler = acmeSiteHandler();
    const domains = Array.from({ length: 10 }, (_, i) => {
      const n = normalizeDomainInput(`d${i}.example`);
      if (!n.ok) throw new Error("norm");
      return n.value;
    });
    const r = await enrichBatch(domains, "full");
    expect(r.subrequests).toBeLessThanOrEqual(45);
    expect(seen.length).toBeLessThanOrEqual(45);
  });
});

describe("utilitários DNS", () => {
  it("parse SPF/DMARC e SaaS", () => {
    expect(parseSpf(["v=spf1 include:_spf.google.com ~all"]).policy).toBe("softfail");
    expect(parseDmarc(["v=DMARC1; p=quarantine; rua=mailto:a@b.c"]).policy).toBe("quarantine");
    expect(detectSaas(["hubspot-domain-verification=1"], []).some((s) => s.id === "hubspot")).toBe(true);
  });

  it("orçamento impede fetch extra", async () => {
    handler = acmeSiteHandler();
    const budget = new SubrequestBudget(1);
    const r = await lookupEmailInfra("acme.example", budget, "full");
    expect(r.truncated).toBe(true);
    expect(budget.used).toBe(1);
  });
});
