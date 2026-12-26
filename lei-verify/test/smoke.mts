import assert from "node:assert/strict";
import { gleifLookupByBic, gleifLookupByLei, gleifSearch, validateLei } from "../src/lib.ts";

const BASE = process.env.BASE_URL ?? "http://127.0.0.1:8798";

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

// 0. Direct upstream GLEIF + offline checksum verification
assert.equal(validateLei("5493001KJTIIGC8Y1R12").valid, true);
assert.equal(validateLei("TO822O0VT80V06K0FH57").valid, true);
assert.equal(validateLei("5493001KJTIIGC8Y1R99").valid, false);
console.log("OK offline ISO 17442 checksum validation");

const liveLei = await gleifLookupByLei("5493001KJTIIGC8Y1R12", true);
assert.equal(liveLei.found, true);
assert.equal(liveLei.entity?.legalName, "Bloomberg Finance L.P.");
assert.equal(liveLei.ultimateParent?.lei, "549300RMUDWPHCUQNE66");
console.log("OK live GLEIF LEI + ultimateParent:", liveLei.entity?.legalName, "->", liveLei.ultimateParent?.legalName);

const liveBic = await gleifLookupByBic("CGDIPTPLXXX");
assert.equal(liveBic.found, true);
assert.equal(liveBic.entity?.lei, "TO822O0VT80V06K0FH57");
console.log("OK live GLEIF BIC lookup:", liveBic.entity?.lei, liveBic.entity?.legalName);

const liveSearch = await gleifSearch("Jeronimo Martins", "PT", 3);
assert.ok(liveSearch.count >= 1);
console.log("OK live GLEIF search (PT):", liveSearch.count, "results, top:", liveSearch.results[0]?.legalName);

// 1. /health
const health: any = await (await fetch(BASE + "/health")).json();
assert.equal(health.ok, true);
assert.equal(health.openapi, "/openapi.json");
assert.equal(health.paymentsConfigured, true);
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
assert.equal(oapi.paths["/v1/lei"].get["x-payment-info"].offers[0].amount, "5000");
assert.equal(oapi.paths["/v1/search"].get["x-payment-info"].offers[0].amount, "5000");
console.log("OK /openapi.json: 2 paid endpoints with x-payment-info (5000 = $0.005)");

// 4. /v1/validate (free)
const valRes: any = await (await fetch(BASE + "/v1/validate?lei=TO822O0VT80V06K0FH57")).json();
assert.equal(valRes.valid, true);
console.log("OK /v1/validate (free):", valRes);

// 5. /v1/lei invalid checksum -> 400 (not charged)
const leiBad = await fetch(BASE + "/v1/lei?lei=5493001KJTIIGC8Y1R99");
assert.equal(leiBad.status, 400);
console.log("OK /v1/lei invalid checksum -> 400");

// 6. /v1/lei valid -> HTTP 402 with WWW-Authenticate: Payment
const lei402 = await fetch(BASE + "/v1/lei?lei=5493001KJTIIGC8Y1R12");
assert.equal(lei402.status, 402);
const wwwAuth1 = lei402.headers.get("www-authenticate") ?? "";
assert.match(wwwAuth1, /^Payment /i);
console.log("OK /v1/lei valid -> 402, WWW-Authenticate:", wwwAuth1.slice(0, 70));

// 7. /v1/lei bare probe (MPPScan style) -> HTTP 402
const leiProbe = await fetch(BASE + "/v1/lei");
assert.equal(leiProbe.status, 402);
console.log("OK /v1/lei bare probe -> 402");

// 8. /v1/search invalid query -> 400, valid query -> 402
const searchBad = await fetch(BASE + "/v1/search?q=a");
assert.equal(searchBad.status, 400);
const search402 = await fetch(BASE + "/v1/search?q=Jeronimo+Martins&country=PT");
assert.equal(search402.status, 402);
assert.match(search402.headers.get("www-authenticate") ?? "", /^Payment /i);
console.log("OK /v1/search invalid -> 400, valid -> 402");

// 9. /mcp tools/list
const list = await mcp("tools/list");
const names = list.body.result.tools.map((t: any) => t.name).sort();
assert.deepEqual(names, ["lei_lookup", "lei_search", "lei_validate"]);
console.log("OK /mcp tools/list:", names);

// 10. /mcp lei_validate (free)
const mcpVal = await mcp("tools/call", { name: "lei_validate", arguments: { lei: "5493001KJTIIGC8Y1R12" } }, 2);
assert.equal(JSON.parse(mcpVal.body.result.content[0].text).valid, true);
console.log("OK /mcp lei_validate");

// 11. /mcp lei_lookup invalid -> isError without charging
const mcpBad = await mcp("tools/call", { name: "lei_lookup", arguments: { lei: "INVALID123" } }, 3);
assert.equal(mcpBad.body.result.isError, true);
console.log("OK /mcp lei_lookup invalid -> isError (not charged)");

// 12. /mcp lei_lookup valid -> -32042 challenge
const mcpLei = await mcp("tools/call", { name: "lei_lookup", arguments: { lei: "5493001KJTIIGC8Y1R12" } }, 4);
assert.equal(mcpLei.body.error.code, -32042);
console.log("OK /mcp lei_lookup -> -32042 challenge");

// 13. /mcp lei_search valid -> -32042 challenge
const mcpSearch = await mcp("tools/call", { name: "lei_search", arguments: { query: "Jeronimo Martins", country: "PT" } }, 5);
assert.equal(mcpSearch.body.error.code, -32042);
console.log("OK /mcp lei_search -> -32042 challenge");
