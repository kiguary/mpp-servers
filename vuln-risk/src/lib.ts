export const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const OSV_API_BASE = "https://api.osv.dev/v1";
export const EPSS_API_BASE = "https://api.first.org/data/v1/epss";

export const SUPPORTED_ECOSYSTEMS = [
  "npm",
  "PyPI",
  "Go",
  "crates.io",
  "Maven",
  "NuGet",
  "Packagist",
  "RubyGems",
  "Pub",
  "Hex",
  "GitHub Actions",
  "SwiftURL",
  "CRAN",
  "Bioconductor",
  "Hackage",
  "Debian",
  "Ubuntu",
  "Alpine",
  "AlmaLinux",
  "Rocky Linux",
  "Linux",
  "Android",
  "Bitnami",
  "Chainguard",
  "Wolfi",
] as const;

const ECOSYSTEM_LOOKUP = new Map<string, string>(
  SUPPORTED_ECOSYSTEMS.map((eco) => [eco.toLowerCase(), eco]),
);

export type RiskLevel = "critical" | "high" | "medium" | "low" | "none";
export type Verdict = "block" | "review" | "allow";

export interface PackageInput {
  ecosystem: string;
  name: string;
  version?: string;
}

export interface KevEntry {
  cve_id: string;
  vendor_project: string;
  product: string;
  vulnerability_name: string;
  date_added: string;
  due_date: string;
  known_ransomware_campaign_use: string;
  short_description: string;
  required_action: string;
  updated_at: string;
}

export interface KevStats {
  kev_count: number;
  kev_catalog_version: string | null;
  kev_date_released: string | null;
  kev_last_synced_at: string | null;
}

export interface EpssInfo {
  cve: string;
  epss: number;
  percentile: number;
  date: string;
}

interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}

interface OsvRange {
  type?: string;
  repo?: string;
  events?: OsvEvent[];
}

interface OsvAffected {
  package?: { ecosystem?: string; name?: string; purl?: string };
  ranges?: OsvRange[];
  versions?: string[];
}

interface OsvSeverity {
  type?: string;
  score?: string;
}

interface OsvReference {
  type?: string;
  url?: string;
}

export interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  modified?: string;
  published?: string;
  severity?: OsvSeverity[];
  affected?: OsvAffected[];
  references?: OsvReference[];
  database_specific?: {
    severity?: string;
    cwe_ids?: string[];
    [k: string]: unknown;
  };
}

export interface EnrichedVuln {
  id: string;
  cve_ids: string[];
  aliases: string[];
  summary: string | null;
  published: string | null;
  modified: string | null;
  osv_severity: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  epss: EpssInfo | null;
  kev: boolean;
  kev_details: {
    vendor_project: string;
    product: string;
    vulnerability_name: string;
    date_added: string;
    due_date: string;
    known_ransomware_campaign_use: string;
    required_action: string;
  } | null;
  fixed_versions: string[];
  risk_level: RiskLevel;
  verdict: Verdict;
  reasons: string[];
  references: string[];
}

const RISK_ORDER: Record<RiskLevel, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const VERDICT_ORDER: Record<Verdict, number> = {
  allow: 0,
  review: 1,
  block: 2,
};

export function maxRisk(a: RiskLevel, b: RiskLevel): RiskLevel {
  return RISK_ORDER[a] >= RISK_ORDER[b] ? a : b;
}

export function maxVerdict(a: Verdict, b: Verdict): Verdict {
  return VERDICT_ORDER[a] >= VERDICT_ORDER[b] ? a : b;
}

export function normalizeEcosystem(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 40) return null;
  return ECOSYSTEM_LOOKUP.get(trimmed.toLowerCase()) ?? null;
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const GHSA_RE = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;
const OSV_OTHER_RE =
  /^(PYSEC|GO|RUSTSEC|OSV|DSA|DLA|USN|RHSA|ALSA|MAL|BIT|GSD|HSEC|PUB-A|ASB-A|A|CURL-CVE)-[A-Za-z0-9._-]{2,48}$/i;

export function normalizeVulnId(raw: string): string | null {
  const s = raw.trim();
  if (s.length < 6 || s.length > 64) return null;
  if (CVE_RE.test(s)) return s.toUpperCase();
  if (GHSA_RE.test(s)) return "GHSA-" + s.slice(5).toLowerCase();
  if (OSV_OTHER_RE.test(s)) {
    const idx = s.indexOf("-");
    return s.slice(0, idx).toUpperCase() + s.slice(idx);
  }
  return null;
}

async function fetchJson<T>(
  url: string,
  init?: RequestInit,
  timeoutMs = 8000,
): Promise<{ status: number; ok: boolean; data: T | null }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      ...init,
      signal: controller.signal,
      headers: {
        accept: "application/json",
        "user-agent": "vuln-risk-mpp/0.1.0 (+https://vuln-risk.kiguary.workers.dev)",
        ...(init?.headers ?? {}),
      },
    });
    if (!res.ok) return { status: res.status, ok: false, data: null };
    const data = (await res.json()) as T;
    return { status: res.status, ok: true, data };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Exact CVSS v3.0 / v3.1 Base Score calculator from a vector string.
 * Returns null if the string is not a valid CVSS:3.x vector.
 */
export function calculateCvssV3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const parts = vector.split("/").slice(1);
  const m: Record<string, string> = {};
  for (const p of parts) {
    const [k, v] = p.split(":");
    if (k && v) m[k] = v;
  }
  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const prUnchanged: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
  const prChanged: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaMap: Record<string, number> = { H: 0.56, L: 0.22, N: 0 };

  const scope = m.S;
  if (scope !== "U" && scope !== "C") return null;
  const av = avMap[m.AV];
  const ac = acMap[m.AC];
  const pr = scope === "C" ? prChanged[m.PR] : prUnchanged[m.PR];
  const ui = uiMap[m.UI];
  const c = ciaMap[m.C];
  const i = ciaMap[m.I];
  const a = ciaMap[m.A];
  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined)) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    scope === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  const raw =
    scope === "U"
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);
  // CVSS v3.1 Roundup: round up to 1 decimal place
  return Math.ceil(Math.round(raw * 100000) / 10000) / 10;
}

export function extractSeverity(vuln: OsvVuln): {
  osv_severity: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
} {
  let cvssVector: string | null = null;
  let cvssScore: number | null = null;

  for (const sev of vuln.severity ?? []) {
    if (!sev.score) continue;
    const num = Number(sev.score);
    if (Number.isFinite(num) && num >= 0 && num <= 10) {
      if (cvssScore === null || num > cvssScore) cvssScore = num;
    } else if (sev.score.startsWith("CVSS:3.")) {
      const calc = calculateCvssV3BaseScore(sev.score);
      if (calc !== null && (cvssScore === null || calc > cvssScore)) {
        cvssScore = calc;
        cvssVector = sev.score;
      } else if (!cvssVector) {
        cvssVector = sev.score;
      }
    } else if (!cvssVector && sev.score.startsWith("CVSS:")) {
      cvssVector = sev.score;
    }
  }

  let osvSeverity: string | null =
    typeof vuln.database_specific?.severity === "string"
      ? vuln.database_specific.severity.toUpperCase()
      : null;

  if (!osvSeverity && cvssScore !== null) {
    if (cvssScore >= 9.0) osvSeverity = "CRITICAL";
    else if (cvssScore >= 7.0) osvSeverity = "HIGH";
    else if (cvssScore >= 4.0) osvSeverity = "MODERATE";
    else if (cvssScore > 0) osvSeverity = "LOW";
  }

  return { osv_severity: osvSeverity, cvss_score: cvssScore, cvss_vector: cvssVector };
}

export function extractCveIds(vuln: OsvVuln): string[] {
  const out = new Set<string>();
  if (CVE_RE.test(vuln.id)) out.add(vuln.id.toUpperCase());
  for (const alias of vuln.aliases ?? []) {
    if (CVE_RE.test(alias)) out.add(alias.toUpperCase());
  }
  return Array.from(out);
}

export function extractFixedVersions(
  vuln: OsvVuln,
  packageName?: string,
  ecosystem?: string,
): string[] {
  const collectFrom = (items: OsvAffected[]) => {
    const fixed = new Set<string>();
    for (const aff of items) {
      for (const range of aff.ranges ?? []) {
        for (const ev of range.events ?? []) {
          if (ev.fixed && ev.fixed !== "0") {
            fixed.add(ev.fixed);
          }
        }
      }
    }
    return Array.from(fixed).slice(0, 20);
  };

  const affected = vuln.affected ?? [];
  if (packageName) {
    const pkgLower = packageName.toLowerCase();
    const ecoLower = ecosystem?.toLowerCase();
    const matched = affected.filter((a) => {
      const nameMatch = a.package?.name?.toLowerCase() === pkgLower;
      const ecoMatch = !ecoLower || a.package?.ecosystem?.toLowerCase() === ecoLower;
      return nameMatch && ecoMatch;
    });
    const matchedFixed = collectFrom(matched);
    if (matchedFixed.length > 0) return matchedFixed;
  }
  return collectFrom(affected);
}

export function computeVulnRisk(params: {
  kev: KevEntry | null;
  epss: EpssInfo | null;
  osvSeverity: string | null;
  cvssScore: number | null;
}): { risk_level: RiskLevel; verdict: Verdict; reasons: string[] } {
  const { kev, epss, osvSeverity, cvssScore } = params;
  const reasons: string[] = [];

  if (kev) {
    reasons.push(
      `Listed in CISA KEV (added ${kev.date_added || "unknown"}, actively exploited in the wild)`,
    );
    if (kev.known_ransomware_campaign_use === "Known") {
      reasons.push("Known ransomware campaign use reported by CISA");
    }
    if (epss) {
      reasons.push(
        `EPSS exploitation probability ${(epss.epss * 100).toFixed(2)}% (percentile ${(epss.percentile * 100).toFixed(1)}%)`,
      );
    }
    return { risk_level: "critical", verdict: "block", reasons };
  }

  const epssVal = epss?.epss ?? null;
  const sev = osvSeverity?.toUpperCase() ?? null;

  if (epssVal !== null) {
    reasons.push(
      `EPSS exploitation probability ${(epssVal * 100).toFixed(2)}% (percentile ${((epss?.percentile ?? 0) * 100).toFixed(1)}%)`,
    );
  }
  if (cvssScore !== null) {
    reasons.push(`CVSS base score ${cvssScore.toFixed(1)}`);
  } else if (sev) {
    reasons.push(`OSV severity ${sev}`);
  }

  if (epssVal !== null && epssVal >= 0.5) {
    reasons.push("EPSS >= 50% indicates very high likelihood of active exploitation");
    return { risk_level: "critical", verdict: "block", reasons };
  }

  if (
    (epssVal !== null && epssVal >= 0.1) ||
    sev === "CRITICAL" ||
    (cvssScore !== null && cvssScore >= 9.0)
  ) {
    const shouldBlock =
      (epssVal !== null && epssVal >= 0.25) ||
      ((sev === "CRITICAL" || (cvssScore !== null && cvssScore >= 9.0)) &&
        (epssVal === null || epssVal >= 0.05));
    return {
      risk_level: "high",
      verdict: shouldBlock ? "block" : "review",
      reasons,
    };
  }

  if (
    (epssVal !== null && epssVal >= 0.01) ||
    sev === "HIGH" ||
    (cvssScore !== null && cvssScore >= 7.0)
  ) {
    return { risk_level: "medium", verdict: "review", reasons };
  }

  if (reasons.length === 0) {
    reasons.push("Present in OSV advisory database with low or unscored exploitation signals");
  }
  const allowLow =
    (sev === "LOW" || (cvssScore !== null && cvssScore < 4.0)) &&
    (epssVal === null || epssVal < 0.005);
  return {
    risk_level: "low",
    verdict: allowLow ? "allow" : "review",
    reasons,
  };
}

export async function fetchEpssBatch(cves: string[]): Promise<Map<string, EpssInfo>> {
  const unique = Array.from(new Set(cves.map((c) => c.toUpperCase()).filter((c) => CVE_RE.test(c))));
  const map = new Map<string, EpssInfo>();
  if (unique.length === 0) return map;

  // FIRST EPSS supports comma-separated CVEs; keep chunks <= 80 to stay well under URL length limits
  const chunks: string[][] = [];
  for (let i = 0; i < unique.length; i += 80) {
    chunks.push(unique.slice(i, i + 80));
  }

  await Promise.all(
    chunks.map(async (chunk) => {
      const url = `${EPSS_API_BASE}?cve=${encodeURIComponent(chunk.join(","))}`;
      const res = await fetchJson<{
        data?: Array<{ cve: string; epss: string; percentile: string; date: string }>;
      }>(url, undefined, 8000);
      if (!res.ok || !res.data?.data) return;
      for (const row of res.data.data) {
        const epssNum = Number(row.epss);
        const pctNum = Number(row.percentile);
        if (row.cve && Number.isFinite(epssNum)) {
          map.set(row.cve.toUpperCase(), {
            cve: row.cve.toUpperCase(),
            epss: epssNum,
            percentile: Number.isFinite(pctNum) ? pctNum : 0,
            date: row.date ?? "",
          });
        }
      }
    }),
  );

  return map;
}

export async function lookupKevBatch(
  db: D1Database | undefined,
  cves: string[],
): Promise<Map<string, KevEntry>> {
  const map = new Map<string, KevEntry>();
  if (!db) return map;
  const unique = Array.from(new Set(cves.map((c) => c.toUpperCase()).filter((c) => CVE_RE.test(c))));
  if (unique.length === 0) return map;

  try {
    // D1 SQLite max bind parameters per query is 100; chunk by 80
    for (let i = 0; i < unique.length; i += 80) {
      const chunk = unique.slice(i, i + 80);
      const placeholders = chunk.map(() => "?").join(", ");
      const sql = `SELECT cve_id, vendor_project, product, vulnerability_name, date_added, due_date, known_ransomware_campaign_use, short_description, required_action, updated_at FROM kev_entries WHERE cve_id IN (${placeholders})`;
      const { results } = await db.prepare(sql).bind(...chunk).all<KevEntry>();
      for (const row of results ?? []) {
        map.set(row.cve_id.toUpperCase(), row);
      }
    }
  } catch {
    // Graceful degradation if D1 table isn't initialized yet
  }
  return map;
}

export async function getKevStats(db: D1Database | undefined): Promise<KevStats> {
  const empty: KevStats = {
    kev_count: 0,
    kev_catalog_version: null,
    kev_date_released: null,
    kev_last_synced_at: null,
  };
  if (!db) return empty;
  try {
    const [countRes, metaRes] = await Promise.all([
      db.prepare("SELECT COUNT(*) AS cnt FROM kev_entries").first<{ cnt: number }>(),
      db.prepare("SELECT key, value FROM kev_meta").all<{ key: string; value: string }>(),
    ]);
    const meta = new Map((metaRes.results ?? []).map((r) => [r.key, r.value]));
    return {
      kev_count: Number(countRes?.cnt ?? 0),
      kev_catalog_version: meta.get("catalog_version") ?? null,
      kev_date_released: meta.get("date_released") ?? null,
      kev_last_synced_at: meta.get("last_synced_at") ?? null,
    };
  } catch {
    return empty;
  }
}

export async function syncCisaKev(
  db: D1Database,
  force = false,
): Promise<{
  ok: boolean;
  skipped: boolean;
  catalog_version: string | null;
  count: number;
  synced_at: string;
}> {
  const now = new Date().toISOString();
  const res = await fetchJson<{
    catalogVersion?: string;
    dateReleased?: string;
    count?: number;
    vulnerabilities?: Array<{
      cveID?: string;
      vendorProject?: string;
      product?: string;
      vulnerabilityName?: string;
      dateAdded?: string;
      dueDate?: string;
      knownRansomwareCampaignUse?: string;
      shortDescription?: string;
      requiredAction?: string;
    }>;
  }>(CISA_KEV_URL, undefined, 15000);

  if (!res.ok || !res.data || !Array.isArray(res.data.vulnerabilities)) {
    throw new Error(`Failed to fetch CISA KEV feed (HTTP ${res.status})`);
  }

  const catalogVersion = res.data.catalogVersion ?? "unknown";
  const dateReleased = res.data.dateReleased ?? "";
  const vulns = res.data.vulnerabilities;

  if (!force) {
    try {
      const existing = await db
        .prepare("SELECT value FROM kev_meta WHERE key = 'catalog_version'")
        .first<{ value: string }>();
      if (existing?.value === catalogVersion) {
        await db
          .prepare("INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('last_checked_at', ?)")
          .bind(now)
          .run();
        return {
          ok: true,
          skipped: true,
          catalog_version: catalogVersion,
          count: vulns.length,
          synced_at: now,
        };
      }
    } catch {
      // Proceed to sync
    }
  }

  const upsertSql =
    "INSERT OR REPLACE INTO kev_entries (cve_id, vendor_project, product, vulnerability_name, date_added, due_date, known_ransomware_campaign_use, short_description, required_action, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";

  const CHUNK_SIZE = 100;
  for (let i = 0; i < vulns.length; i += CHUNK_SIZE) {
    const chunk = vulns.slice(i, i + CHUNK_SIZE);
    const stmts = chunk
      .filter((v) => typeof v.cveID === "string" && v.cveID.trim().length > 0)
      .map((v) =>
        db
          .prepare(upsertSql)
          .bind(
            v.cveID!.trim().toUpperCase(),
            v.vendorProject ?? "",
            v.product ?? "",
            v.vulnerabilityName ?? "",
            v.dateAdded ?? "",
            v.dueDate ?? "",
            v.knownRansomwareCampaignUse ?? "Unknown",
            v.shortDescription ?? "",
            v.requiredAction ?? "",
            now,
          ),
      );
    if (stmts.length > 0) {
      await db.batch(stmts);
    }
  }

  await db.batch([
    db.prepare("INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('catalog_version', ?)").bind(catalogVersion),
    db.prepare("INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('date_released', ?)").bind(dateReleased),
    db.prepare("INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('count', ?)").bind(String(vulns.length)),
    db.prepare("INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('last_synced_at', ?)").bind(now),
    db.prepare("INSERT OR REPLACE INTO kev_meta (key, value) VALUES ('last_checked_at', ?)").bind(now),
  ]);

  return {
    ok: true,
    skipped: false,
    catalog_version: catalogVersion,
    count: vulns.length,
    synced_at: now,
  };
}

function enrichVuln(
  vuln: OsvVuln,
  epssMap: Map<string, EpssInfo>,
  kevMap: Map<string, KevEntry>,
  pkgName?: string,
  ecosystem?: string,
): EnrichedVuln {
  const cveIds = extractCveIds(vuln);
  let bestEpss: EpssInfo | null = null;
  let matchedKev: KevEntry | null = null;

  for (const cve of cveIds) {
    const e = epssMap.get(cve);
    if (e && (!bestEpss || e.epss > bestEpss.epss)) bestEpss = e;
    const k = kevMap.get(cve);
    if (k && !matchedKev) matchedKev = k;
  }

  const { osv_severity, cvss_score, cvss_vector } = extractSeverity(vuln);
  const { risk_level, verdict, reasons } = computeVulnRisk({
    kev: matchedKev,
    epss: bestEpss,
    osvSeverity: osv_severity,
    cvssScore: cvss_score,
  });

  const fixedVersions = extractFixedVersions(vuln, pkgName, ecosystem);
  const summary =
    vuln.summary?.trim() ||
    (vuln.details ? vuln.details.trim().split("\n")[0].slice(0, 240) : null);

  return {
    id: vuln.id,
    cve_ids: cveIds,
    aliases: vuln.aliases ?? [],
    summary,
    published: vuln.published ?? null,
    modified: vuln.modified ?? null,
    osv_severity,
    cvss_score,
    cvss_vector,
    epss: bestEpss,
    kev: Boolean(matchedKev),
    kev_details: matchedKev
      ? {
          vendor_project: matchedKev.vendor_project,
          product: matchedKev.product,
          vulnerability_name: matchedKev.vulnerability_name,
          date_added: matchedKev.date_added,
          due_date: matchedKev.due_date,
          known_ransomware_campaign_use: matchedKev.known_ransomware_campaign_use,
          required_action: matchedKev.required_action,
        }
      : null,
    fixed_versions: fixedVersions,
    risk_level,
    verdict,
    reasons,
    references: (vuln.references ?? [])
      .map((r) => r.url)
      .filter((u): u is string => typeof u === "string")
      .slice(0, 6),
  };
}

function sortEnrichedVulns(vulns: EnrichedVuln[]): EnrichedVuln[] {
  return [...vulns].sort((a, b) => {
    const rDiff = RISK_ORDER[b.risk_level] - RISK_ORDER[a.risk_level];
    if (rDiff !== 0) return rDiff;
    const eDiff = (b.epss?.epss ?? -1) - (a.epss?.epss ?? -1);
    if (eDiff !== 0) return eDiff;
    return (b.cvss_score ?? -1) - (a.cvss_score ?? -1);
  });
}

export async function checkCve(normalizedId: string, db: D1Database | undefined) {
  const checkedAt = new Date().toISOString();
  const isCve = CVE_RE.test(normalizedId);

  const [osvRes, directEpss, directKev] = await Promise.all([
    fetchJson<OsvVuln>(`${OSV_API_BASE}/vulns/${encodeURIComponent(normalizedId)}`),
    isCve ? fetchEpssBatch([normalizedId]) : Promise.resolve(new Map<string, EpssInfo>()),
    isCve ? lookupKevBatch(db, [normalizedId]) : Promise.resolve(new Map<string, KevEntry>()),
  ]);

  if (!osvRes.ok || !osvRes.data) {
    // Even if not found in OSV, check if it exists in EPSS or KEV (e.g. non-OSS CVEs)
    const epss = directEpss.get(normalizedId) ?? null;
    const kev = directKev.get(normalizedId) ?? null;
    if (!epss && !kev) {
      return {
        ok: true,
        found: false,
        id: normalizedId,
        risk_level: "none" as RiskLevel,
        verdict: "allow" as Verdict,
        kev: false,
        epss: null,
        fixed_versions: [] as string[],
        reasons: ["Vulnerability ID not found in OSV, EPSS, or CISA KEV"],
        checked_at: checkedAt,
        sources: ["osv.dev", "first.org/epss", "cisa.gov/kev"],
      };
    }
    const { risk_level, verdict, reasons } = computeVulnRisk({
      kev,
      epss,
      osvSeverity: null,
      cvssScore: null,
    });
    return {
      ok: true,
      found: true,
      id: normalizedId,
      cve_ids: isCve ? [normalizedId] : [],
      aliases: [],
      summary: kev?.vulnerability_name ?? null,
      published: null,
      modified: null,
      osv_severity: null,
      cvss_score: null,
      cvss_vector: null,
      epss,
      kev: Boolean(kev),
      kev_details: kev
        ? {
            vendor_project: kev.vendor_project,
            product: kev.product,
            vulnerability_name: kev.vulnerability_name,
            date_added: kev.date_added,
            due_date: kev.due_date,
            known_ransomware_campaign_use: kev.known_ransomware_campaign_use,
            required_action: kev.required_action,
          }
        : null,
      fixed_versions: [] as string[],
      risk_level,
      verdict,
      reasons,
      references: [],
      checked_at: checkedAt,
      sources: ["osv.dev", "first.org/epss", "cisa.gov/kev"],
    };
  }

  const vuln = osvRes.data;
  const cveIds = extractCveIds(vuln);
  const missingCves = cveIds.filter((c) => !directEpss.has(c) && !directKev.has(c));

  let epssMap = directEpss;
  let kevMap = directKev;

  if (missingCves.length > 0) {
    const [extraEpss, extraKev] = await Promise.all([
      fetchEpssBatch(missingCves),
      lookupKevBatch(db, missingCves),
    ]);
    epssMap = new Map([...directEpss, ...extraEpss]);
    kevMap = new Map([...directKev, ...extraKev]);
  }

  const enriched = enrichVuln(vuln, epssMap, kevMap);
  return {
    ok: true,
    found: true,
    ...enriched,
    checked_at: checkedAt,
    sources: ["osv.dev", "first.org/epss", "cisa.gov/kev"],
  };
}

export async function checkPackage(
  ecosystem: string,
  name: string,
  version: string | undefined,
  db: D1Database | undefined,
) {
  const checkedAt = new Date().toISOString();
  const payload: Record<string, unknown> = {
    package: { name, ecosystem },
  };
  if (version) payload.version = version;

  const osvRes = await fetchJson<{ vulns?: OsvVuln[] }>(`${OSV_API_BASE}/query`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!osvRes.ok) {
    throw new Error(`OSV query failed with HTTP ${osvRes.status}`);
  }

  const rawVulns = osvRes.data?.vulns ?? [];
  if (rawVulns.length === 0) {
    return {
      ok: true,
      package: { ecosystem, name, version: version ?? null },
      vulnerable: false,
      vulnerability_count: 0,
      kev_count: 0,
      max_epss: null,
      risk_level: "none" as RiskLevel,
      verdict: "allow" as Verdict,
      fixed_versions: [] as string[],
      vulnerabilities: [] as EnrichedVuln[],
      checked_at: checkedAt,
      sources: ["osv.dev", "first.org/epss", "cisa.gov/kev"],
    };
  }

  const allCves = Array.from(new Set(rawVulns.flatMap((v) => extractCveIds(v))));
  const [epssMap, kevMap] = await Promise.all([
    fetchEpssBatch(allCves),
    lookupKevBatch(db, allCves),
  ]);

  const enriched = sortEnrichedVulns(
    rawVulns.map((v) => enrichVuln(v, epssMap, kevMap, name, ecosystem)),
  );

  let riskLevel: RiskLevel = "none";
  let verdict: Verdict = "allow";
  let kevCount = 0;
  let maxEpss: number | null = null;
  const fixedSet = new Set<string>();

  for (const v of enriched) {
    riskLevel = maxRisk(riskLevel, v.risk_level);
    verdict = maxVerdict(verdict, v.verdict);
    if (v.kev) kevCount++;
    if (v.epss && (maxEpss === null || v.epss.epss > maxEpss)) maxEpss = v.epss.epss;
    for (const fv of v.fixed_versions) fixedSet.add(fv);
  }

  return {
    ok: true,
    package: { ecosystem, name, version: version ?? null },
    vulnerable: true,
    vulnerability_count: enriched.length,
    kev_count: kevCount,
    max_epss: maxEpss,
    risk_level: riskLevel,
    verdict,
    fixed_versions: Array.from(fixedSet).slice(0, 20),
    vulnerabilities: enriched,
    checked_at: checkedAt,
    sources: ["osv.dev", "first.org/epss", "cisa.gov/kev"],
  };
}

export async function checkBatch(packages: PackageInput[], db: D1Database | undefined) {
  const checkedAt = new Date().toISOString();
  const queries = packages.map((p) => {
    const q: Record<string, unknown> = { package: { name: p.name, ecosystem: p.ecosystem } };
    if (p.version) q.version = p.version;
    return q;
  });

  const batchRes = await fetchJson<{
    results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
  }>(`${OSV_API_BASE}/querybatch`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ queries }),
  });

  if (!batchRes.ok || !batchRes.data?.results) {
    throw new Error(`OSV querybatch failed with HTTP ${batchRes.status}`);
  }

  const batchResults = batchRes.data.results;
  const affectedIndices: number[] = [];
  const uniqueVulnIds = new Set<string>();

  for (let i = 0; i < packages.length; i++) {
    const vulns = batchResults[i]?.vulns ?? [];
    if (vulns.length > 0) {
      affectedIndices.push(i);
      for (const v of vulns) uniqueVulnIds.add(v.id);
    }
  }

  // Resolve full OSV vuln objects (for CVE aliases, severity, fixed versions) while staying
  // well within Cloudflare Workers Free's 50-subrequest limit (cap at 30 detail subrequests).
  const MAX_DETAIL_SUBREQUESTS = 30;
  const pkgVulnsByIndex = new Map<number, OsvVuln[]>();
  const vulnById = new Map<string, OsvVuln>();
  let detailsTruncated = false;

  if (affectedIndices.length > 0) {
    if (affectedIndices.length <= uniqueVulnIds.size) {
      // Fewer subrequests to query each affected package directly via /v1/query
      const toFetch = affectedIndices.slice(0, MAX_DETAIL_SUBREQUESTS);
      if (affectedIndices.length > MAX_DETAIL_SUBREQUESTS) detailsTruncated = true;
      for (let i = 0; i < toFetch.length; i += 8) {
        const slice = toFetch.slice(i, i + 8);
        await Promise.all(
          slice.map(async (idx) => {
            const p = packages[idx];
            const payload: Record<string, unknown> = {
              package: { name: p.name, ecosystem: p.ecosystem },
            };
            if (p.version) payload.version = p.version;
            const res = await fetchJson<{ vulns?: OsvVuln[] }>(`${OSV_API_BASE}/query`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(payload),
            });
            if (res.ok && res.data?.vulns) {
              pkgVulnsByIndex.set(idx, res.data.vulns);
            }
          }),
        );
      }
    } else {
      // Fewer subrequests to fetch each unique vuln ID via /v1/vulns/{id}
      const idList = Array.from(uniqueVulnIds);
      const toFetch = idList.slice(0, MAX_DETAIL_SUBREQUESTS);
      if (idList.length > MAX_DETAIL_SUBREQUESTS) detailsTruncated = true;
      for (let i = 0; i < toFetch.length; i += 8) {
        const slice = toFetch.slice(i, i + 8);
        await Promise.all(
          slice.map(async (id) => {
            const res = await fetchJson<OsvVuln>(
              `${OSV_API_BASE}/vulns/${encodeURIComponent(id)}`,
            );
            if (res.ok && res.data) {
              vulnById.set(id, res.data);
            }
          }),
        );
      }
    }
  }

  // Collect all CVE IDs across all resolved vulns for a single EPSS batch + single D1 KEV query
  const allCves = new Set<string>();
  for (const list of pkgVulnsByIndex.values()) {
    for (const v of list) {
      for (const cve of extractCveIds(v)) allCves.add(cve);
    }
  }
  for (const v of vulnById.values()) {
    for (const cve of extractCveIds(v)) allCves.add(cve);
  }
  for (const id of uniqueVulnIds) {
    if (CVE_RE.test(id)) allCves.add(id.toUpperCase());
  }

  const cveArray = Array.from(allCves);
  const [epssMap, kevMap] = await Promise.all([
    fetchEpssBatch(cveArray),
    lookupKevBatch(db, cveArray),
  ]);

  let overallRisk: RiskLevel = "none";
  let overallVerdict: Verdict = "allow";
  let vulnerablePackages = 0;
  let totalVulnerabilities = 0;
  let kevMatches = 0;
  const countsByRisk: Record<RiskLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    none: 0,
  };

  const results = packages.map((pkg, idx) => {
    const stubVulns = batchResults[idx]?.vulns ?? [];
    if (stubVulns.length === 0) {
      countsByRisk.none++;
      return {
        package: { ecosystem: pkg.ecosystem, name: pkg.name, version: pkg.version ?? null },
        vulnerable: false,
        vulnerability_count: 0,
        kev_count: 0,
        max_epss: null as number | null,
        risk_level: "none" as RiskLevel,
        verdict: "allow" as Verdict,
        fixed_versions: [] as string[],
        vulnerabilities: [] as EnrichedVuln[],
      };
    }

    const fullList: OsvVuln[] =
      pkgVulnsByIndex.get(idx) ??
      stubVulns.map((s) => vulnById.get(s.id) ?? ({ id: s.id, modified: s.modified } as OsvVuln));

    const enriched = sortEnrichedVulns(
      fullList.map((v) => enrichVuln(v, epssMap, kevMap, pkg.name, pkg.ecosystem)),
    );

    let pkgRisk: RiskLevel = "none";
    let pkgVerdict: Verdict = "allow";
    let pkgKev = 0;
    let pkgMaxEpss: number | null = null;
    const fixedSet = new Set<string>();

    for (const v of enriched) {
      pkgRisk = maxRisk(pkgRisk, v.risk_level);
      pkgVerdict = maxVerdict(pkgVerdict, v.verdict);
      if (v.kev) pkgKev++;
      if (v.epss && (pkgMaxEpss === null || v.epss.epss > pkgMaxEpss)) {
        pkgMaxEpss = v.epss.epss;
      }
      for (const fv of v.fixed_versions) fixedSet.add(fv);
    }

    vulnerablePackages++;
    totalVulnerabilities += enriched.length;
    kevMatches += pkgKev;
    overallRisk = maxRisk(overallRisk, pkgRisk);
    overallVerdict = maxVerdict(overallVerdict, pkgVerdict);
    countsByRisk[pkgRisk]++;

    return {
      package: { ecosystem: pkg.ecosystem, name: pkg.name, version: pkg.version ?? null },
      vulnerable: true,
      vulnerability_count: enriched.length,
      kev_count: pkgKev,
      max_epss: pkgMaxEpss,
      risk_level: pkgRisk,
      verdict: pkgVerdict,
      fixed_versions: Array.from(fixedSet).slice(0, 20),
      vulnerabilities: enriched,
    };
  });

  return {
    ok: true,
    summary: {
      total_packages: packages.length,
      vulnerable_packages: vulnerablePackages,
      clean_packages: packages.length - vulnerablePackages,
      total_vulnerabilities: totalVulnerabilities,
      kev_matches: kevMatches,
      highest_risk_level: overallRisk,
      overall_verdict: overallVerdict,
      counts_by_risk: countsByRisk,
      details_truncated: detailsTruncated,
    },
    results,
    checked_at: checkedAt,
    sources: ["osv.dev", "first.org/epss", "cisa.gov/kev"],
  };
}
