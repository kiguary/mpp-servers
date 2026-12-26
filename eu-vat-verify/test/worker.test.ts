import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { Store } from "mppx/server";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { viesCheck } from "../src/lib";
import { call, decodeChallenge, mcp, TEST_RECIPIENT } from "./helpers";

const DB = (env as unknown as { DB: D1Database }).DB;
const VIES = "https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number";

// Nota: @cloudflare/vitest-plugin (sucessor de @cloudflare/vitest-pool-workers) já não exporta
// `fetchMock` de "cloudflare:test"; as APIs externas são simuladas com vi.spyOn(globalThis, "fetch").
// Qualquer fetch não simulado falha, garantindo que nenhum teste toca a rede real.
beforeAll(async () => {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
    throw new Error("fetch externo não simulado no teste: " + String(input instanceof Request ? input.url : input));
  });
});
afterEach(() => {
  vi.mocked(globalThis.fetch).mockClear();
});

function mockVies(status: number, body: unknown) {
  vi.mocked(globalThis.fetch).mockImplementation(async (input) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url !== VIES) throw new Error("URL inesperado: " + url);
    return new Response(typeof body === "string" ? body : JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json" },
    });
  });
}

describe("rotas gratuitas", () => {
  it("GET /health -> 200", async () => {
    const res = await call("/health");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ok).toBe(true);
    expect(j.name).toBe("eu-vat-verify");
    expect(j.paymentsConfigured).toBe(true);
  });

  it("GET /openapi.json -> 200 com contacto e x-payment-info", async () => {
    const res = await call("/openapi.json");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.openapi).toBe("3.1.0");
    expect(j.info.contact.email).toBe("info@holdingbiz.com");
    const pay = j.paths["/v1/vat"].get["x-payment-info"];
    expect(pay.protocols).toContain("mpp");
    expect(pay.price).toBe("0.005");
    expect(pay.offers[0].method).toBe("tempo");
    expect(pay.offers[0].amount).toBe("5000");
  });

  it("GET /.well-known/mcp-registry-auth -> 200", async () => {
    const res = await call("/.well-known/mcp-registry-auth");
    expect(res.status).toBe(200);
    expect((await res.text()).trim()).toMatch(/^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
  });

  it("GET /v1/iban (grátis) valida mod-97", async () => {
    const ok: any = await (await call("/v1/iban?iban=PT50%200002%200123%201234567890154")).json();
    expect(ok.valid).toBe(true);
    const bad: any = await (await call("/v1/iban?iban=PT50000201231234567890155")).json();
    expect(bad.valid).toBe(false);
  });

  it("GET /v1/iban sem parâmetro -> 400", async () => {
    expect((await call("/v1/iban")).status).toBe(400);
  });

  it("rota desconhecida -> 404", async () => {
    expect((await call("/nao-existe")).status).toBe(404);
  });
});

describe("HTTP 402 MPP em /v1/vat", () => {
  for (const q of ["?vat=PT500100144", "?countryCode=PT&vatNumber=500100144", ""]) {
    it(`GET /v1/vat${q || " (probe sem parâmetros)"} -> 402 com WWW-Authenticate: Payment`, async () => {
      const res = await call("/v1/vat" + q);
      expect(res.status).toBe(402);
      const { header, request } = decodeChallenge(res.headers.get("www-authenticate"));
      expect(header).toMatch(/^Payment /);
      expect(header).toContain('method="tempo"');
      expect(header).toContain('intent="charge"');
      expect(request.amount).toBe("5000");
      expect(String(request.recipient).toLowerCase()).toBe(TEST_RECIPIENT);
      expect(res.headers.get("access-control-expose-headers")).toContain("WWW-Authenticate");
      // Sem pagamento não há chamada ao VIES.
      expect(globalThis.fetch).not.toHaveBeenCalled();
    });
  }
});

describe("validação de inputs (400 sem cobrar)", () => {
  for (const q of ["?vat=US123456789", "?vat=PT", "?vat=12345", "?vat=" + "P".repeat(40)]) {
    it(`GET /v1/vat${q} -> 400 sem desafio de pagamento`, async () => {
      const res = await call("/v1/vat" + q);
      expect(res.status).toBe(400);
      expect(res.headers.get("www-authenticate")).toBeNull();
      expect(globalThis.fetch).not.toHaveBeenCalled();
    });
  }

  it("MCP vat_verify com país fora da UE -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "vat_verify", arguments: { vat: "US123456789" } });
    expect(body.result?.isError).toBe(true);
    expect(body.error).toBeUndefined();
  });

  it("MCP vat_verify com argumento de tipo errado -> erro de validação Zod", async () => {
    const { body } = await mcp("tools/call", { name: "vat_verify", arguments: { vat: 12345 } });
    const isErr = body.error !== undefined || body.result?.isError === true;
    expect(isErr).toBe(true);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });

  it("MCP vat_verify sem argumentos -> erro de validação Zod", async () => {
    const { body } = await mcp("tools/call", { name: "vat_verify", arguments: {} });
    expect(body.error !== undefined || body.result?.isError === true).toBe(true);
  });
});

describe("MCP", () => {
  it("tools/list devolve iban_validate e vat_verify com inputSchema", async () => {
    const { status, body } = await mcp("tools/list");
    expect(status).toBe(200);
    const tools = body.result.tools;
    expect(tools.map((t: any) => t.name).sort()).toEqual(["iban_validate", "vat_verify"]);
    for (const t of tools) expect(t.inputSchema.type).toBe("object");
  });

  it("iban_validate (grátis) funciona", async () => {
    const { body } = await mcp("tools/call", { name: "iban_validate", arguments: { iban: "PT50000201231234567890154" } });
    expect(JSON.parse(body.result.content[0].text).valid).toBe(true);
  });

  it("vat_verify válido sem pagamento -> erro -32042 (pagamento exigido)", async () => {
    const { body } = await mcp("tools/call", { name: "vat_verify", arguments: { vat: "PT500100144" } });
    expect(body.error.code).toBe(-32042);
    expect(globalThis.fetch).not.toHaveBeenCalled();
  });
});

describe("D1 local (Miniflare) — store anti-replay mppx", () => {
  it("Store.d1 cria mppx_store e persiste/lê valores", async () => {
    const store = Store.d1(DB);
    await store.put("vitest:key", { hello: "world" });
    expect(await store.get("vitest:key")).toEqual({ hello: "world" });
    const row = await DB.prepare("SELECT key, value FROM mppx_store WHERE key = ?").bind("vitest:key").first<{ key: string; value: string }>();
    expect(row?.key).toBe("vitest:key");
    await store.delete("vitest:key");
    expect(await store.get("vitest:key")).toBeNull();
  });

  it("applyD1Migrations aplica migrações no D1 local", async () => {
    await applyD1Migrations(DB, [
      { name: "0001_test", queries: ["CREATE TABLE IF NOT EXISTS vitest_probe (id INTEGER PRIMARY KEY, v TEXT)"] },
    ]);
    await DB.prepare("INSERT INTO vitest_probe (v) VALUES (?)").bind("ok").run();
    const row = await DB.prepare("SELECT v FROM vitest_probe").first<{ v: string }>();
    expect(row?.v).toBe("ok");
    const applied = await DB.prepare("SELECT name FROM d1_migrations").all<{ name: string }>();
    expect(applied.results.map((r) => r.name)).toContain("0001_test");
  });
});

describe("VIES simulado (fetch mock)", () => {
  it("resposta válida do VIES é normalizada", async () => {
    mockVies(200, { valid: true, name: "EDP", address: "Lisboa", requestDate: "2026-12-26T00:00:00Z" });
    const r = await viesCheck("PT", "500100144");
    expect(r).toMatchObject({ ok: true, valid: true, name: "EDP", address: "Lisboa", source: "EU VIES" });
    const init = vi.mocked(globalThis.fetch).mock.calls[0][1] as RequestInit;
    expect(init.method).toBe("POST");
    expect(JSON.parse(String(init.body))).toEqual({ countryCode: "PT", vatNumber: "500100144" });
  });

  it("campos '---' do VIES passam a null", async () => {
    mockVies(200, { valid: false, name: "---", address: "---" });
    expect(await viesCheck("PT", "500100144")).toMatchObject({ ok: true, valid: false, name: null, address: null });
  });

  it("HTTP 500 do VIES -> { ok: false } limpo", async () => {
    mockVies(500, "internal error");
    expect(await viesCheck("DE", "811907980")).toMatchObject({ ok: false, error: "HTTP 500" });
  });

  it("erro aplicacional do VIES (errorWrappers) -> { ok: false }", async () => {
    mockVies(200, { errorWrappers: [{ error: "MS_UNAVAILABLE" }] });
    expect(await viesCheck("FR", "12345678901")).toMatchObject({ ok: false, error: "MS_UNAVAILABLE" });
  });

  it("timeout/falha de rede do VIES rejeita com erro (sem bloquear)", async () => {
    vi.mocked(globalThis.fetch).mockRejectedValue(new DOMException("The operation was aborted", "AbortError"));
    await expect(viesCheck("PT", "500100144")).rejects.toThrow(/aborted/);
  });
});
