import assert from "node:assert/strict";

const BASE = process.env.BASE_URL ?? "http://127.0.0.1:8799";

async function mcp(method: string, params: unknown = {}, id = 1) {
  const r = await fetch(BASE + "/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await r.text();
  const dataLine = text.split("\n").find((l) => l.startsWith("data: "));
  return { status: r.status, body: JSON.parse(dataLine ? dataLine.slice(6) : text) };
}

// 1. /health
const health = await (await fetch(BASE + "/health")).json();
assert.equal(health.ok, true);
assert.equal(health.openapi, "/openapi.json");
console.log("OK /health:", health.name, health.version, "paymentsConfigured:", health.paymentsConfigured);

// 2. /.well-known/mcp-registry-auth
const authRes = await fetch(BASE + "/.well-known/mcp-registry-auth", { redirect: "manual" });
assert.equal(authRes.status, 200);
const authBody = (await authRes.text()).trim();
assert.match(authBody, /^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
console.log("OK /.well-known/mcp-registry-auth:", authBody);

// 3. /openapi.json
const oapiRes = await fetch(BASE + "/openapi.json");
assert.equal(oapiRes.status, 200);
const oapi: any = await oapiRes.json();
assert.equal(oapi.openapi, "3.1.0");
assert.ok(oapi.paths["/v1/vat"].get["x-payment-info"].offers[0].amount === "5000");
console.log("OK /openapi.json: offers =", JSON.stringify(oapi.paths["/v1/vat"].get["x-payment-info"].offers));

// 4. /v1/iban (free)
const ibanRes = await (await fetch(BASE + "/v1/iban?iban=PT50000201231234567890154")).json();
assert.equal(ibanRes.valid, true);
console.log("OK /v1/iban:", ibanRes);

// 5. /v1/vat non-EU (400, not charged)
const vatBad = await fetch(BASE + "/v1/vat?vat=US123456789");
assert.equal(vatBad.status, 400);
console.log("OK /v1/vat non-EU -> 400");

// 6. /v1/vat valid EU -> HTTP 402 with WWW-Authenticate: Payment
const vat402 = await fetch(BASE + "/v1/vat?vat=PT500100144");
assert.equal(vat402.status, 402);
const wwwAuth = vat402.headers.get("www-authenticate") ?? "";
assert.match(wwwAuth, /^Payment /i);
console.log("OK /v1/vat EU -> 402, WWW-Authenticate starts with:", wwwAuth.slice(0, 70));

// 7. /mcp tools/list
const list = await mcp("tools/list");
const names = list.body.result.tools.map((t: any) => t.name).sort();
assert.deepEqual(names, ["iban_validate", "vat_verify"]);
console.log("OK /mcp tools/list:", names);

// 8. /mcp iban_validate (free)
const mcpIban = await mcp("tools/call", { name: "iban_validate", arguments: { iban: "PT50000201231234567890154" } }, 2);
assert.equal(JSON.parse(mcpIban.body.result.content[0].text).valid, true);
console.log("OK /mcp iban_validate");

// 9. /mcp vat_verify -> -32042 challenge
const mcpVat = await mcp("tools/call", { name: "vat_verify", arguments: { vat: "PT500100144" } }, 3);
assert.equal(mcpVat.body.error.code, -32042);
console.log("OK /mcp vat_verify -> -32042 challenge");
