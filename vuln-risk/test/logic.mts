import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { checkBatch, checkCve, checkPackage, getKevStats } from "../src/lib.ts";

// Locate local Wrangler D1 sqlite file
const d1Dir = path.resolve(".wrangler/state/v3/d1/miniflare-D1DatabaseObject");
const sqliteFile = fs
  .readdirSync(d1Dir)
  .find((f) => f.endsWith(".sqlite") && !f.startsWith("metadata"));
assert.ok(sqliteFile, "Local Wrangler D1 sqlite file not found. Run d1:migrate:local and seed:kev:local first.");

const sqlite = new DatabaseSync(path.join(d1Dir, sqliteFile));

// Minimal D1Database shim over node:sqlite for direct logic verification
const dbShim = {
  prepare(sql: string) {
    let params: unknown[] = [];
    const stmt = {
      bind(...args: unknown[]) {
        params = args;
        return stmt;
      },
      async first<T = unknown>() {
        const s = sqlite.prepare(sql);
        return (s.get(...(params as any[])) as T) ?? null;
      },
      async all<T = unknown>() {
        const s = sqlite.prepare(sql);
        return { results: s.all(...(params as any[])) as T[] };
      },
      async run() {
        const s = sqlite.prepare(sql);
        s.run(...(params as any[]));
        return { success: true };
      },
    };
    return stmt;
  },
} as unknown as D1Database;

// 1. Verify KEV stats in local D1
const stats = await getKevStats(dbShim);
assert.ok(stats.kev_count > 1000, `Expected >1000 KEV entries, got ${stats.kev_count}`);
console.log("1. KEV D1 stats:", stats);

// 2. Verify Log4Shell (CVE-2021-44228)
const log4j = await checkCve("CVE-2021-44228", dbShim);
assert.equal(log4j.ok, true);
assert.equal(log4j.found, true);
assert.equal(log4j.kev, true);
assert.equal(log4j.risk_level, "critical");
assert.equal(log4j.verdict, "block");
assert.equal(log4j.kev_details?.known_ransomware_campaign_use, "Known");
assert.ok((log4j.epss?.epss ?? 0) > 0.9, "Expected Log4Shell EPSS > 0.9");
console.log("2. CVE-2021-44228 (Log4Shell):", {
  id: log4j.id,
  kev: log4j.kev,
  ransomware: log4j.kev_details?.known_ransomware_campaign_use,
  epss: log4j.epss?.epss,
  cvss_score: log4j.cvss_score,
  risk_level: log4j.risk_level,
  verdict: log4j.verdict,
});

// 3. Verify npm lodash@4.17.20
const lodash = await checkPackage("npm", "lodash", "4.17.20", dbShim);
assert.equal(lodash.ok, true);
assert.equal(lodash.vulnerable, true);
assert.ok(lodash.vulnerability_count >= 1);
assert.ok(lodash.fixed_versions.includes("4.17.21"), `Expected 4.17.21 in ${lodash.fixed_versions}`);
console.log("3. npm lodash@4.17.20:", {
  vulnerable: lodash.vulnerable,
  vulnerability_count: lodash.vulnerability_count,
  risk_level: lodash.risk_level,
  verdict: lodash.verdict,
  max_epss: lodash.max_epss,
  fixed_versions: lodash.fixed_versions,
});

// 4. Verify batch (lodash@4.17.20 + log4j-core@2.14.1 + clean package)
const batch = await checkBatch(
  [
    { ecosystem: "npm", name: "lodash", version: "4.17.20" },
    { ecosystem: "Maven", name: "org.apache.logging.log4j:log4j-core", version: "2.14.1" },
    { ecosystem: "npm", name: "zod", version: "4.6.7" },
  ],
  dbShim,
);
assert.equal(batch.ok, true);
assert.equal(batch.summary.total_packages, 3);
assert.equal(batch.summary.vulnerable_packages, 2);
assert.equal(batch.summary.clean_packages, 1);
assert.ok(batch.summary.kev_matches >= 1, "Expected >=1 KEV match from log4j-core@2.14.1");
assert.equal(batch.summary.highest_risk_level, "critical");
assert.equal(batch.summary.overall_verdict, "block");
console.log("4. Batch summary:", batch.summary);
sqlite.close();
