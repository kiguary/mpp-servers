import { FETCH_TIMEOUT_MS, USER_AGENT, type SubrequestBudget } from "./budget";
import { domainBrand } from "./normalize";

export const GLEIF_BASE = "https://api.gleif.org/api/v1";

export type LeiRecord = {
  lei: string;
  legal_name: string;
  status: string | null;
  jurisdiction: string | null;
  headquarters_city: string | null;
  headquarters_country: string | null;
  match_confidence: "high" | "medium";
};

const LEGAL_SUFFIXES = new Set([
  "inc",
  "incorporated",
  "llc",
  "ltd",
  "limited",
  "gmbh",
  "sa",
  "sas",
  "bv",
  "nv",
  "ag",
  "plc",
  "corp",
  "corporation",
  "co",
  "company",
  "spa",
  "srl",
  "oy",
  "ab",
  "as",
  "asa",
  "lda",
  "limitada",
  "pty",
  "pte",
  "kg",
  "ug",
  "sarl",
  "sl",
  "kft",
  "zrt",
  "kk",
  "lp",
  "llp",
  "plc",
  "ou",
  "oyj",
  "aps",
  "sarl",
  "bvba",
  "sprl",
  "pvt",
  "private",
]);

const STOP = new Set(["the", "and", "of", "for"]);

export function normalizeLegalName(raw: string): string {
  return raw
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/&/g, " and ")
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .replace(/\s+/g, " ");
}

export function distinctiveTokens(raw: string): string[] {
  return normalizeLegalName(raw)
    .split(" ")
    .filter((t) => t && !LEGAL_SUFFIXES.has(t) && !STOP.has(t));
}

/** GLEIF ignores or wildly broadens `filter[entity.legalName]` when the value contains commas. */
export function gleifQueryName(raw: string): string {
  return raw.replace(/,/g, " ").replace(/\s+/g, " ").trim().slice(0, 120);
}

export function gleifLegalNameUrl(legalName: string, pageSize = 5): string {
  // Encode brackets so intermediaries cannot drop the filter.
  return `${GLEIF_BASE}/lei-records?filter%5Bentity.legalName%5D=${encodeURIComponent(gleifQueryName(legalName))}&page%5Bsize%5D=${pageSize}`;
}

export function namesMatchStrict(queryName: string, candidateName: string, domain: string): { match: boolean; confidence: "high" | "medium" | null } {
  const qTokens = distinctiveTokens(queryName);
  const cTokens = distinctiveTokens(candidateName);
  if (qTokens.length === 0 || cTokens.length === 0) return { match: false, confidence: null };

  const qNorm = qTokens.join(" ");
  const cNorm = cTokens.join(" ");
  if (qNorm === cNorm) return { match: true, confidence: "high" };

  const brand = domainBrand(domain).toLowerCase();
  const qSet = new Set(qTokens);
  const cSet = new Set(cTokens);

  // Candidate may only add legal suffixes (already stripped). Extra distinctive tokens are a false positive.
  const extraCandidate = cTokens.filter((t) => !qSet.has(t));
  const extraQuery = qTokens.filter((t) => !cSet.has(t));
  if (extraCandidate.length === 0 && extraQuery.length === 0) return { match: true, confidence: "high" };

  // Brand-only query ("Cloudflare") may match "CLOUDFLARE, INC." after suffix stripping.
  if (qTokens.length === 1 && qTokens[0] === brand && cTokens.length === 1 && cTokens[0] === brand) {
    return { match: true, confidence: "medium" };
  }

  // Query "Stripe Inc" vs candidate "STRIPE LLC": same distinctive brand token only.
  if (qTokens.length === 1 && cTokens.length === 1 && qTokens[0] === cTokens[0] && qTokens[0] === brand) {
    return { match: true, confidence: "medium" };
  }

  return { match: false, confidence: null };
}

function mapLei(item: any, confidence: "high" | "medium"): LeiRecord | null {
  const attr = item?.attributes ?? {};
  const ent = attr.entity ?? {};
  const lei = attr.lei ?? item?.id;
  const legal = ent.legalName?.name;
  if (!lei || !legal) return null;
  return {
    lei,
    legal_name: legal,
    status: ent.status ?? attr.registration?.status ?? null,
    jurisdiction: ent.jurisdiction ?? null,
    headquarters_city: ent.headquartersAddress?.city ?? ent.legalAddress?.city ?? null,
    headquarters_country: ent.headquartersAddress?.country ?? ent.legalAddress?.country ?? null,
    match_confidence: confidence,
  };
}

export async function lookupLei(opts: {
  domain: string;
  names: string[];
  budget: SubrequestBudget;
}): Promise<{ record: LeiRecord | null; queried: string | null; error: string | null }> {
  const queries = [...new Set(opts.names.map((n) => gleifQueryName(n)).filter((n) => distinctiveTokens(n).length > 0))].slice(0, 2);
  if (queries.length === 0) {
    const brand = domainBrand(opts.domain);
    if (brand.length >= 3) queries.push(brand);
  }

  let lastError: string | null = null;
  for (const q of queries) {
    if (!opts.budget.tryTake()) return { record: null, queried: q, error: "subrequest_budget_exhausted" };
    const url = gleifLegalNameUrl(q, 5);
    try {
      const res = await fetch(url, {
        headers: { Accept: "application/vnd.api+json", "User-Agent": USER_AGENT },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (!res.ok) {
        lastError = `gleif_http_${res.status}`;
        continue;
      }
      const body: any = await res.json();
      const items: any[] = Array.isArray(body?.data) ? body.data : [];
      const accepted: LeiRecord[] = [];
      for (const item of items) {
        const legal = item?.attributes?.entity?.legalName?.name;
        if (typeof legal !== "string") continue;
        const m = namesMatchStrict(q, legal, opts.domain);
        if (!m.match || !m.confidence) continue;
        // Extra guard: candidate distinctive tokens must be compatible with the domain brand or the query.
        const cTokens = distinctiveTokens(legal);
        const brand = domainBrand(opts.domain).toLowerCase();
        const qTokens = distinctiveTokens(q);
        const brandOk = cTokens.includes(brand) || qTokens.some((t) => cTokens.includes(t));
        if (!brandOk) continue;
        const mapped = mapLei(item, m.confidence);
        if (mapped) accepted.push(mapped);
      }
      if (accepted.length === 1) return { record: accepted[0], queried: q, error: null };
      if (accepted.length > 1) {
        const high = accepted.filter((a) => a.match_confidence === "high");
        if (high.length === 1) return { record: high[0], queried: q, error: null };
        // Ambiguous: refuse to guess (zero false positives).
        return { record: null, queried: q, error: null };
      }
    } catch (e) {
      lastError = e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError") ? "timeout" : "fetch_error";
    }
  }
  return { record: null, queried: queries[0] ?? null, error: lastError };
}
