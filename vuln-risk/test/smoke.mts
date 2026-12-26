import assert from "node:assert/strict";

const BASE = process.env.BASE_URL ?? "http://127.0.0.1:8797";

async function mcp(method: string, params: Record<string, unknown> = {}, id = 1) {
  const res = await fetch(BASE + "/mcp", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await res.text();
  let body: any;
  if (res.headers.get("content-type")?.includes("text/event-stream")) {
    const dataLine = text
      .split("\n")
      .filter((l) => l.startsWith("data:"))
      .map((l) => l.slice(5).trim())
      .find(Boolean);
    body = JSON.parse(dataLine ?? "{}");
  } else {
    body = JSON.parse(text);
  }
  return { status: res.status, body };
}

// 1. GET /health -> 200 with KEV stats
const healthRes = await fetch(BASE + "/health");
assert.equal(healthRes.status, 200);
const health = await healthRes.json();
assert.equal(health.ok, true);
assert.equal(health.name, "vuln-risk");
assert.equal(health.paymentsConfigured, true);
assert.ok(health.kev_count > 1000, `Expected kev_count > 1000, got ${health.kev_count}`);
assert.ok(health.kev_catalog_version, "Expected kev_catalog_version");
console.log("OK /health -> 200, kev_count:", health.kev_count, "version:", health.kev_catalog_version);

// 2. GET /openapi.json -> 200, check contact email, servers, x-payment-info
const oaRes = await fetch(BASE + "/openapi.json");
assert.equal(oaRes.status, 200);
const oa = await oaRes.json();
assert.equal(oa.openapi, "3.1.0");
assert.equal(oa.info?.contact?.email, "info@holdingbiz.com");
assert.equal(oa.servers?.[0]?.url, "https://vuln-risk.kiguary.workers.dev");
assert.equal(oa.paths?.["/v1/cve/{id}"]?.get?.["x-payment-info"]?.price, "0.002");
assert.equal(oa.paths?.["/v1/package"]?.get?.["x-payment-info"]?.price, "0.003");
assert.equal(oa.paths?.["/v1/batch"]?.post?.["x-payment-info"]?.price, "0.02");
console.log("OK /openapi.json -> 200, email & x-payment-info validated");

// 3. GET /.well-known/mcp-registry-auth -> 200
const regRes = await fetch(BASE + "/.well-known/mcp-registry-auth");
assert.equal(regRes.status, 200);
const regText = (await regRes.text()).trim();
assert.match(regText, /^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
console.log("OK /.well-known/mcp-registry-auth -> 200:", regText);

// 4. GET /v1/ecosystems -> 200
const ecoRes = await fetch(BASE + "/v1/ecosystems");
assert.equal(ecoRes.status, 200);
const eco = await ecoRes.json();
assert.equal(eco.ok, true);
assert.ok(eco.ecosystems.includes("npm"));
assert.ok(eco.ecosystems.includes("PyPI"));
assert.ok(eco.kev_count > 1000);
console.log("OK /v1/ecosystems -> 200, count:", eco.ecosystems.length);

// 5. GET /v1/cve/INVALID -> 400 (not charged), GET /v1/cve/CVE-2021-44228 -> 402
const cveBad = await fetch(BASE + "/v1/cve/INVALID-ID");
assert.equal(cveBad.status, 400);
const cve402 = await fetch(BASE + "/v1/cve/CVE-2021-44228");
assert.equal(cve402.status, 402);
const wwwCve = cve402.headers.get("www-authenticate") ?? "";
assert.match(wwwCve, /^Payment /i);
const cveBare = await fetch(BASE + "/v1/cve");
assert.equal(cveBare.status, 402);
console.log("OK /v1/cve invalid -> 400, valid & bare -> 402, WWW-Authenticate:", wwwCve.slice(0, 65));

// 6. GET /v1/package invalid -> 400, valid & bare -> 402
const pkgBad = await fetch(BASE + "/v1/package?ecosystem=unknown-eco&name=lodash");
assert.equal(pkgBad.status, 400);
const pkg402 = await fetch(BASE + "/v1/package?ecosystem=npm&name=lodash&version=4.17.20");
assert.equal(pkg402.status, 402);
const wwwPkg = pkg402.headers.get("www-authenticate") ?? "";
assert.match(wwwPkg, /^Payment /i);
const pkgBare = await fetch(BASE + "/v1/package");
assert.equal(pkgBare.status, 402);
console.log("OK /v1/package invalid -> 400, valid & bare -> 402");

// 7. POST /v1/batch invalid -> 400, valid & bare -> 402
const batchBad = await fetch(BASE + "/v1/batch", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ packages: [] }),
});
assert.equal(batchBad.status, 400);
const batch402 = await fetch(BASE + "/v1/batch", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }],
  }),
});
assert.equal(batch402.status, 402);
const wwwBatch = batch402.headers.get("www-authenticate") ?? "";
assert.match(wwwBatch, /^Payment /i);
const batchBare = await fetch(BASE + "/v1/batch", { method: "POST" });
assert.equal(batchBare.status, 402);
console.log("OK /v1/batch invalid -> 400, valid & bare -> 402");

// 8. MCP /mcp tools/list
const list = await mcp("tools/list");
const names = list.body.result.tools.map((t: any) => t.name).sort();
assert.deepEqual(names, ["check_batch", "check_cve", "check_package", "list_ecosystems"]);
console.log("OK /mcp tools/list:", names);

// 9. MCP list_ecosystems (free)
const mcpEco = await mcp("tools/call", { name: "list_ecosystems", arguments: {} }, 2);
const ecoParsed = JSON.parse(mcpEco.body.result.content[0].text);
assert.equal(ecoParsed.ok, true);
assert.ok(ecoParsed.kev_count > 1000);
console.log("OK /mcp list_ecosystems (free)");

// 10. MCP check_cve invalid -> isError without charging
const mcpBad = await mcp("tools/call", { name: "check_cve", arguments: { id: "BAD-123" } }, 3);
assert.equal(mcpBad.body.result.isError, true);
console.log("OK /mcp check_cve invalid -> isError (not charged)");

// 11. MCP check_cve valid -> -32042 challenge
const mcpCve = await mcp("tools/call", { name: "check_cve", arguments: { id: "CVE-2021-44228" } }, 4);
assert.equal(mcpCve.body.error.code, -32042);
console.log("OK /mcp check_cve -> -32042 challenge");

// 12. MCP check_package valid -> -32042 challenge
const mcpPkg = await mcp(
  "tools/call",
  { name: "check_package", arguments: { ecosystem: "npm", name: "lodash", version: "4.17.20" } },
  5,
);
assert.equal(mcpPkg.body.error.code, -32042);
console.log("OK /mcp check_package -> -32042 challenge");

// 13. MCP check_batch valid -> -32042 challenge
const mcpBatch = await mcp(
  "tools/call",
  {
    name: "check_batch",
    arguments: { packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.20" }] },
  },
  6,
);
assert.equal(mcpBatch.body.error.code, -32042);
console.log("OK /mcp check_batch -> -32042 challenge");
