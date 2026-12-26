import fs from "node:fs";
import { execFileSync } from "node:child_process";

const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

function sqlStr(v) {
  return "'" + String(v ?? "").replace(/'/g, "''") + "'";
}

async function main() {
  console.log("Fetching CISA KEV catalog...");
  const res = await fetch(CISA_KEV_URL, {
    headers: { "user-agent": "vuln-risk-local-seed/0.1.0" },
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} fetching CISA KEV`);
  const data = await res.json();
  const vulns = data.vulnerabilities ?? [];
  const now = new Date().toISOString();

  const lines = [];
  for (const v of vulns) {
    if (!v.cveID) continue;
    lines.push(
      `INSERT OR REPLACE INTO kev_entries (cve_id, vendor_project, product, vulnerability_name, date_added, due_date, known_ransomware_campaign_use, short_description, required_action, updated_at) VALUES (${sqlStr(v.cveID.trim().toUpperCase())}, ${sqlStr(v.vendorProject)}, ${sqlStr(v.product)}, ${sqlStr(v.vulnerabilityName)}, ${sqlStr(v.dateAdded)}, ${sqlStr(v.dueDate)}, ${sqlStr(v.knownRansomwareCampaignUse || "Unknown")}, ${sqlStr(v.shortDescription)}, ${sqlStr(v.requiredAction)}, ${sqlStr(now)});`,
    );
  }
  lines.push(
    `INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('catalog_version', ${sqlStr(data.catalogVersion || "unknown")});`,
  );
  lines.push(
    `INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('date_released', ${sqlStr(data.dateReleased || "")});`,
  );
  lines.push(
    `INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('count', ${sqlStr(String(vulns.length))});`,
  );
  lines.push(
    `INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('last_synced_at', ${sqlStr(now)});`,
  );
  lines.push(
    `INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('last_checked_at', ${sqlStr(now)});`,
  );

  const tmpFile = "/tmp/vuln-risk-kev-seed.sql";
  fs.writeFileSync(tmpFile, lines.join("\n") + "\n", "utf8");
  console.log(`Wrote ${vulns.length} KEV rows to ${tmpFile} (version ${data.catalogVersion}). Applying to local D1...`);

  execFileSync(
    "npx",
    ["wrangler", "d1", "execute", "vuln-risk-mpp", "--local", "--file", tmpFile],
    { stdio: "inherit" },
  );
  fs.unlinkSync(tmpFile);
  console.log("Local D1 seeded successfully!");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
