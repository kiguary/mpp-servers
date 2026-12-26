import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { Store } from "mppx/server";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { buildSearch, getNotice, mapNoticeSummary, normalizeNoticeId, searchTenders, TED_SEARCH_URL } from "../src/lib";
import migrationSql from "../migrations/0001_init.sql?raw";
import { call, decodeChallenge, mcp, TEST_RECIPIENT } from "./helpers";

const DB = (env as unknown as { DB: D1Database }).DB;

// APIs externas simuladas com vi.spyOn(globalThis, "fetch"): qualquer fetch não simulado falha,
// garantindo que nenhum teste toca a rede real nem gasta USDC.
let tedHandler: ((body: any, init?: RequestInit) => Response | Promise<Response>) | null = null;
const tedCalls: any[] = [];

beforeAll(async () => {
  await applyD1Migrations(DB, [{ name: "0001_init.sql", queries: splitSql(migrationSql) }]);
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url === TED_SEARCH_URL && tedHandler) {
      const body = JSON.parse(String(init?.body ?? "{}"));
      tedCalls.push({ body, method: init?.method });
      return tedHandler(body, init);
    }
    throw new Error("fetch externo não simulado no teste: " + url);
  });
});
beforeEach(() => {
  tedHandler = null;
  tedCalls.length = 0;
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

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

// Amostra fiel à resposta real da TED (831857-2026), reduzida.
const NOTICE_PT = {
  "publication-number": "831857-2026",
  "notice-title": {
    eng: "Portugal – Miscellaneous equipment – CI/501/2026: Fornecimento e Instalação de Sistema Automatizado",
    por: "Portugal – Equipamento diverso – CI/501/2026: Fornecimento e Instalação de Sistema Automatizado",
  },
  "buyer-name": { por: ["Unidade Local de Saúde de Santo António, EPE"] },
  "buyer-country": ["PRT"],
  "publication-date": "2026-12-01+01:00",
  "deadline-receipt-tender-date-lot": ["2026-12-29Z"],
  "classification-cpv": ["39300000", "39300000"],
  "estimated-value-proc": "397321",
  "estimated-value-cur-proc": "EUR",
  "total-value": 397321,
  "total-value-cur": ["EUR"],
  "notice-type": "cn-standard",
  "form-type": "competition",
  "official-language": ["POR"],
  links: { html: { ENG: "https://ted.europa.eu/en/notice/-/detail/831857-2026" } },
};
const NOTICE_AWARD = {
  "publication-number": "831956-2026",
  "notice-title": { por: "Portugal – Reagentes de laboratório – Aquisição de reagentes" },
  "buyer-name": { por: ["Instituto Nacional de Medicina Legal e Ciências Forenses, IP"] },
  "buyer-country": ["PRT"],
  "publication-date": "2026-12-01+01:00",
  "classification-cpv": ["33696500"],
  "total-value": 633223.64,
  "total-value-cur": ["EUR"],
  "notice-type": "can-standard",
  "form-type": "result",
  "official-language": ["POR"],
};

async function paidSearch(s: ReturnType<typeof buildSearch> extends infer _ ? any : never) {
  return searchTenders(s);
}

describe("rotas gratuitas", () => {
  it("GET /health -> 200", async () => {
    const res = await call("/health");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ok).toBe(true);
    expect(j.name).toBe("eu-tenders");
    expect(j.paymentsConfigured).toBe(true);
    expect(j.testnet).toBe(false);
  });

  it("GET /openapi.json -> 3.1, contacto, servers e x-payment-info", async () => {
    const res = await call("/openapi.json");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.openapi).toBe("3.1.0");
    expect(j.info.contact.email).toBe("info@holdingbiz.com");
    expect(j.servers).toEqual([{ url: "https://eu-tenders.kiguary.workers.dev" }]);
    for (const p of ["/v1/search", "/v1/notice/{id}"]) {
      const pay = j.paths[p].get["x-payment-info"];
      expect(pay.protocols).toContain("mpp");
      expect(pay.price).toBe("0.005");
      expect(pay.offers[0]).toMatchObject({ amount: "5000", method: "tempo", intent: "charge" });
    }
    expect(j.paths["/v1/countries"].get.security).toEqual([]);
  });

  it("GET /.well-known/mcp-registry-auth -> 200", async () => {
    const res = await call("/.well-known/mcp-registry-auth");
    expect(res.status).toBe(200);
    expect((await res.text()).trim()).toMatch(/^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
  });

  it("GET /v1/countries -> ISO-2/ISO-3 (EU27 + EEE) e CPV por setor", async () => {
    const res = await call("/v1/countries");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.iso2_to_iso3.PT).toBe("PRT");
    expect(j.iso2_to_iso3.GR).toBe("GRC");
    expect(j.iso2_to_iso3.NO).toBe("NOR");
    expect(Object.keys(j.iso2_to_iso3)).toHaveLength(30);
    expect(j.countries.filter((c: any) => c.group === "EU")).toHaveLength(27);
    expect(j.cpv_by_sector.some((s: any) => s.codes.some((c: any) => c.code === "72000000"))).toBe(true);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("rota desconhecida -> 404", async () => {
    expect((await call("/nao-existe")).status).toBe(404);
  });
});

async function expect402(path: string, init?: RequestInit) {
  const res = await call(path, init);
  expect(res.status).toBe(402);
  const { header, request } = decodeChallenge(res.headers.get("www-authenticate"));
  expect(header).toMatch(/^Payment /);
  expect(header).toContain('method="tempo"');
  expect(header).toContain('intent="charge"');
  expect(request.amount).toBe("5000");
  expect(String(request.recipient).toLowerCase()).toBe(TEST_RECIPIENT);
  expect(res.headers.get("access-control-expose-headers")).toContain("WWW-Authenticate");
  expect(tedCalls).toEqual([]);
}

describe("HTTP 402 MPP", () => {
  it("GET /v1/search com filtros -> 402 (0.005 USD)", () => expect402("/v1/search?country=PT&days=30&limit=3"));
  it("GET /v1/search (probe) -> 402", () => expect402("/v1/search"));
  it("GET /v1/notice/{id} -> 402 (0.005 USD)", () => expect402("/v1/notice/831857-2026"));
  it("GET /v1/notice (probe) -> 402", () => expect402("/v1/notice"));
});

describe("validação de inputs (400 sem cobrar)", () => {
  const bad = [
    "/v1/search?country=XX",
    "/v1/search?country=GB",
    "/v1/search?cpv=72",
    "/v1/search?cpv=72*",
    "/v1/search?days=0",
    "/v1/search?days=abc",
    "/v1/search?limit=51",
    "/v1/search?limit=0",
    "/v1/search?page=-1",
    "/v1/search?limit=50&page=301",
    "/v1/search?keyword=%22%22",
    "/v1/notice/abc",
    "/v1/notice/831857-26",
    "/v1/notice/831857-1800",
  ];
  for (const p of bad) {
    it(`GET ${p} -> 400 sem desafio`, async () => {
      const res = await call(p);
      expect(res.status).toBe(400);
      expect(res.headers.get("www-authenticate")).toBeNull();
      expect(tedCalls).toEqual([]);
    });
  }

  it("MCP search_eu_tenders com país inválido -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "search_eu_tenders", arguments: { country: "XX" } });
    expect(body.result?.isError).toBe(true);
    expect(body.error?.code).not.toBe(-32042);
    expect(tedCalls).toEqual([]);
  });

  it("MCP search_eu_tenders com limit inválido -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "search_eu_tenders", arguments: { limit: 500 } });
    expect(body.result?.isError).toBe(true);
    expect(tedCalls).toEqual([]);
  });

  it("MCP get_eu_tender_notice inválido -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "get_eu_tender_notice", arguments: { publication_number: "abc" } });
    expect(body.result?.isError).toBe(true);
    expect(tedCalls).toEqual([]);
  });

  it("MCP search_eu_tenders com tipo errado -> erro de validação Zod", async () => {
    const { body } = await mcp("tools/call", { name: "search_eu_tenders", arguments: { country: { a: 1 } } });
    expect(body.error || body.result?.isError).toBeTruthy();
    expect(tedCalls).toEqual([]);
  });
});

describe("construção da query TED", () => {
  const q = (p: any) => {
    const r = buildSearch(p);
    if (!r.ok) throw new Error(r.error);
    return r.value.query;
  };
  it("ISO-2 -> ISO-3 e dias por defeito 30", () => {
    expect(q({ country: "PT" })).toBe("buyer-country = PRT AND publication-date >= today(-30) SORT BY publication-date DESC");
  });
  it("ISO-3 aceite diretamente", () => {
    expect(q({ country: "esp", days: 7 })).toBe("buyer-country = ESP AND publication-date >= today(-7) SORT BY publication-date DESC");
  });
  it("vários países -> IN (...)", () => {
    expect(q({ country: "PT,ES" })).toContain("buyer-country IN (PRT ESP)");
  });
  it("keyword, cpv e days", () => {
    expect(q({ country: "PT", keyword: "software", cpv: "72000000", days: "30", limit: "3" })).toBe(
      'buyer-country = PRT AND FT ~ "software" AND classification-cpv = 72000000 AND publication-date >= today(-30) SORT BY publication-date DESC',
    );
  });
  it("vários CPV -> IN e dígito de controlo removido", () => {
    expect(q({ cpv: "72212000-1,48000000" })).toContain("classification-cpv IN (72212000 48000000)");
  });
  it("keyword é sanitizada (sem aspas/injeção)", () => {
    const query = q({ keyword: 'software" OR buyer-country = ESP "' });
    expect(query).toBe('FT ~ "software OR buyer-country ESP" AND publication-date >= today(-30) SORT BY publication-date DESC');
  });
  it("days=all remove o filtro temporal", () => {
    expect(q({ country: "DE", days: "all" })).toBe("buyer-country = DEU SORT BY publication-date DESC");
  });
  it("sem filtros -> últimos 30 dias", () => {
    expect(q({})).toBe("publication-date >= today(-30) SORT BY publication-date DESC");
  });
  it("Grécia: GR e EL -> GRC", () => {
    expect(q({ country: "GR" })).toContain("buyer-country = GRC");
    expect(q({ country: "EL" })).toContain("buyer-country = GRC");
  });
  it("normalizeNoticeId", () => {
    expect(normalizeNoticeId("831857-2026")).toBe("831857-2026");
    expect(normalizeNoticeId("0831857-2026")).toBe("831857-2026");
    expect(normalizeNoticeId("831857-2026/xml")).toBeNull();
  });
});

describe("MCP", () => {
  it("tools/list devolve as 3 tools com inputSchema", async () => {
    const { body } = await mcp("tools/list");
    const names = body.result.tools.map((t: any) => t.name).sort();
    expect(names).toEqual(["get_eu_tender_notice", "list_eu_countries_and_cpv", "search_eu_tenders"]);
    for (const t of body.result.tools) expect(t.inputSchema.type).toBe("object");
  });
  it("list_eu_countries_and_cpv (grátis) funciona", async () => {
    const { body } = await mcp("tools/call", { name: "list_eu_countries_and_cpv", arguments: {} });
    const p = JSON.parse(body.result.content[0].text);
    expect(p.ok).toBe(true);
    expect(p.iso2_to_iso3.PT).toBe("PRT");
  });
  it("search_eu_tenders válido sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "search_eu_tenders", arguments: { country: "PT", days: 30, limit: 3 } });
    expect(body.error?.code).toBe(-32042);
    const ch = body.error.data?.challenges ?? [];
    expect(ch.length).toBeGreaterThan(0);
    expect(ch.every((c: any) => c.method === "tempo" && c.intent === "charge")).toBe(true);
    expect(tedCalls).toEqual([]);
  });
  it("get_eu_tender_notice válido sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "get_eu_tender_notice", arguments: { publication_number: "831857-2026" } });
    expect(body.error?.code).toBe(-32042);
    expect(tedCalls).toEqual([]);
  });
});

describe("D1 local (Miniflare) — store anti-replay mppx", () => {
  it("migração 0001 cria mppx_store", async () => {
    const row = await DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='mppx_store'").first<{ name: string }>();
    expect(row?.name).toBe("mppx_store");
  });
  it("Store.d1 persiste/lê/apaga valores", async () => {
    const store = Store.d1(DB);
    await store.put("vitest:key", { hello: "world" });
    expect(await store.get("vitest:key")).toEqual({ hello: "world" });
    await store.delete("vitest:key");
    expect(await store.get("vitest:key")).toBeNull();
  });
});

describe("TED simulado (fetch mock)", () => {
  const built = (p: any) => {
    const r = buildSearch(p);
    if (!r.ok) throw new Error(r.error);
    return r.value;
  };

  it("searchTenders envia POST com a query traduzida e mapeia campos reais", async () => {
    tedHandler = () => jsonResponse({ notices: [NOTICE_PT, NOTICE_AWARD], totalNoticeCount: 1444, timedOut: false });
    const out = await paidSearch(built({ country: "PT", days: 30, limit: 3 }));
    expect(tedCalls[0].method).toBe("POST");
    expect(tedCalls[0].body).toMatchObject({ query: "buyer-country = PRT AND publication-date >= today(-30) SORT BY publication-date DESC", limit: 3, page: 1 });
    expect(tedCalls[0].body.fields).toContain("deadline-receipt-tender-date-lot");
    expect(out.total_count).toBe(1444);
    expect(out.results[0]).toEqual({
      publication_number: "831857-2026",
      title: "Portugal – Miscellaneous equipment – CI/501/2026: Fornecimento e Instalação de Sistema Automatizado",
      buyer_name: "Unidade Local de Saúde de Santo António, EPE",
      buyer_country: "PRT",
      publication_date: "2026-12-01",
      deadline_date: "2026-12-29",
      cpv_codes: ["39300000"],
      estimated_value: 397321,
      currency: "EUR",
      value_type: "estimated",
      notice_type: "cn-standard",
      form_type: "competition",
      ted_url: "https://ted.europa.eu/en/notice/-/detail/831857-2026",
    });
    // Adjudicação sem valor estimado -> usa total-value
    expect(out.results[1]).toMatchObject({ estimated_value: 633223.64, currency: "EUR", value_type: "total", deadline_date: null });
    expect(out.results[1].ted_url).toBe("https://ted.europa.eu/en/notice/-/detail/831956-2026");
  });

  it("soma estimated-value-lot quando não há estimated-value-proc", () => {
    const m = mapNoticeSummary({ ...NOTICE_AWARD, "total-value": undefined, "estimated-value-lot": ["625000", "4875"], "estimated-value-cur-lot": ["EUR"] });
    expect(m).toMatchObject({ estimated_value: 629875, currency: "EUR", value_type: "estimated" });
  });

  it("getNotice consulta publication-number e devolve detalhe", async () => {
    tedHandler = () =>
      jsonResponse({
        notices: [{ ...NOTICE_PT, "description-proc": { por: "Fornecimento e instalação" }, "procedure-type": "open", "buyer-email": ["compras@example.pt"], "winner-name": {} }],
        totalNoticeCount: 1,
      });
    const r = await getNotice("831857-2026");
    expect(tedCalls[0].body.query).toBe('publication-number = "831857-2026"');
    expect(r.found).toBe(true);
    if (r.found) {
      expect(r.notice).toMatchObject({ publication_number: "831857-2026", description: "Fornecimento e instalação", procedure_type: "open", buyer_email: ["compras@example.pt"] });
    }
  });

  it("getNotice inexistente -> found: false", async () => {
    tedHandler = () => jsonResponse({ notices: [], totalNoticeCount: 0 });
    expect(await getNotice("99999999-2026")).toMatchObject({ ok: false, found: false });
  });

  it("TED HTTP 500 -> erro 502 controlado", async () => {
    tedHandler = () => new Response("boom", { status: 500 });
    await expect(searchTenders(built({ country: "PT" }))).rejects.toMatchObject({ name: "TedError", status: 502, upstream_status: 500 });
  });

  it("TED HTTP 404 -> erro 502 controlado", async () => {
    tedHandler = () => new Response("missing", { status: 404 });
    await expect(getNotice("831857-2026")).rejects.toMatchObject({ name: "TedError", status: 502, upstream_status: 404 });
  });

  it("TED HTTP 400 (query rejeitada) -> 502 com mensagem", async () => {
    tedHandler = () => jsonResponse({ message: "Syntax error" }, 400);
    await expect(searchTenders(built({}))).rejects.toMatchObject({ status: 502, message: expect.stringContaining("Syntax error") });
  });

  it("timeout/abort da TED -> 504", async () => {
    tedHandler = () => {
      throw new DOMException("The operation was aborted", "AbortError");
    };
    await expect(searchTenders(built({ country: "PT" }))).rejects.toMatchObject({ name: "TedError", status: 504 });
  });

  it("TED timedOut:true -> 504", async () => {
    tedHandler = () => jsonResponse({ notices: [], totalNoticeCount: 0, timedOut: true });
    await expect(searchTenders(built({}))).rejects.toMatchObject({ status: 504 });
  });

  it("falha de rede -> 502", async () => {
    tedHandler = () => {
      throw new TypeError("network down");
    };
    await expect(searchTenders(built({}))).rejects.toMatchObject({ status: 502 });
  });
});
