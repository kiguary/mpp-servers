import assert from "node:assert/strict";
import { checkBatchTrust, checkPackageTrust, type PackageInput } from "../src/lib.ts";

// Teste real de lógica contra as APIs públicas (deps.dev, Scorecard, npm, PyPI, pypistats, OSV).
// Não passa pelo paywall nem gasta USDC: chama diretamente a biblioteca.
function brief(r: any) {
  return {
    package: `${r.package.ecosystem}:${r.package.name}@${r.package.version}${r.package.version_inferred ? " (default)" : ""}`,
    found: r.found,
    trust_score: r.trust_score,
    trust_level: r.trust_level,
    verdict: r.verdict,
    licenses: r.licenses,
    scorecard: r.scorecard.overall,
    scorecard_source: r.scorecard.source,
    malware_detected: r.malware_detected,
    malware_advisories: r.malware_advisories,
    vulnerabilities: r.vulnerabilities.count,
    typosquat_warning: r.typosquat_warning,
    similar_to: r.similar_to,
    dependency_count: r.dependency_count,
    monthly_downloads: r.maintenance.monthly_downloads,
    deprecated: r.maintenance.deprecated,
    subrequests: r.subrequests,
    upstream_errors: r.upstream_errors,
    reasons: r.reasons,
  };
}

const express = await checkPackageTrust({ ecosystem: "npm", name: "express", version: "4.21.2" });
console.log("1. npm express@4.21.2:", JSON.stringify(brief(express), null, 1));
assert.equal(express.found, true);
assert.ok(express.licenses.includes("MIT"));
assert.equal(express.malware_detected, false);
assert.ok(express.trust_score >= 75, `express score ${express.trust_score}`);
assert.equal(express.verdict, "allow");
assert.ok((express.dependency_count?.total ?? 0) > 10);

const latest = await checkPackageTrust({ ecosystem: "npm", name: "express" });
console.log("2. npm express (versão omitida -> default):", JSON.stringify(brief(latest), null, 1));
assert.equal(latest.package.version_inferred, true);
assert.ok(latest.package.version);

const evil = await checkPackageTrust({ ecosystem: "npm", name: "eslint-scope", version: "3.7.2" });
console.log("3. npm eslint-scope@3.7.2 (advisory de pacote malicioso):", JSON.stringify(brief(evil), null, 1));
assert.equal(evil.malware_detected, true);
assert.equal(evil.trust_score, 0);
assert.equal(evil.verdict, "block");

const typo = await checkPackageTrust({ ecosystem: "npm", name: "expresss" });
console.log("4. npm expresss (typosquat de express):", JSON.stringify(brief(typo), null, 1));
assert.equal(typo.typosquat_warning, true);
assert.equal(typo.similar_to, "express");
assert.notEqual(typo.verdict, "allow");

const req = await checkPackageTrust({ ecosystem: "pypi", name: "Requests" });
console.log("5. pypi Requests (default):", JSON.stringify(brief(req), null, 1));
assert.equal(req.found, true);
assert.equal(req.package.name, "requests");

const batchInputs: PackageInput[] = [
  { ecosystem: "npm", name: "express", version: "4.21.2" },
  { ecosystem: "npm", name: "eslint-scope", version: "3.7.2" },
  { ecosystem: "pypi", name: "requests" },
  { ecosystem: "cargo", name: "serde" },
  { ecosystem: "go", name: "github.com/gin-gonic/gin", version: "v1.9.1" },
  { ecosystem: "maven", name: "org.apache.commons:commons-lang3" },
  { ecosystem: "nuget", name: "newtonsoft.json" },
];
const batch = await checkBatchTrust(batchInputs);
console.log("6. batch (7 pacotes, 6 ecossistemas):", JSON.stringify(batch.summary, null, 1), "subrequests:", batch.subrequests);
for (const r of batch.results) console.log("   -", JSON.stringify({ p: `${r.package.ecosystem}:${r.package.name}@${r.package.version}`, found: r.found, score: r.trust_score, level: r.trust_level, verdict: r.verdict, licenses: r.licenses, scorecard: r.scorecard.overall, malware: r.malware_detected }));
assert.equal(batch.summary.total, 7);
assert.ok(batch.summary.malware_detected >= 1);
assert.equal(batch.summary.overall_verdict, "block");
assert.ok(batch.subrequests <= 46);
assert.ok(batch.results.filter((r) => r.found).length >= 6, "esperava >= 6 pacotes encontrados");
console.log("LOGIC OK");
