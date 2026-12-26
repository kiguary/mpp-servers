export interface LeiValidationResult {
  lei: string;
  valid: boolean;
  reason: string;
  louPrefix?: string;
}

export interface GleifAddress {
  lines: string[];
  city: string | null;
  region: string | null;
  country: string | null;
  postalCode: string | null;
}

export interface GleifParentSummary {
  lei: string;
  legalName: string | null;
  jurisdiction: string | null;
  status: string | null;
  registrationStatus: string | null;
}

export interface GleifEntityRecord {
  lei: string;
  legalName: string | null;
  otherNames: string[];
  status: string | null;
  registrationStatus: string | null;
  conformityFlag: string | null;
  jurisdiction: string | null;
  category: string | null;
  legalFormId: string | null;
  registeredAt: string | null;
  registeredAs: string | null;
  legalAddress: GleifAddress | null;
  headquartersAddress: GleifAddress | null;
  bic: string[];
  mic: string[];
  initialRegistrationDate: string | null;
  lastUpdateDate: string | null;
  nextRenewalDate: string | null;
  managingLou: string | null;
}

export interface GleifLookupResult {
  ok: true;
  found: boolean;
  queryType: "lei" | "bic";
  query: string;
  entity: GleifEntityRecord | null;
  directParent?: GleifParentSummary | null;
  ultimateParent?: GleifParentSummary | null;
  goldenCopyPublishDate: string | null;
  checkedAt: string;
  source: string;
}

export interface GleifSearchResult {
  ok: true;
  query: string;
  country: string | null;
  total: number;
  count: number;
  results: Array<{
    lei: string;
    legalName: string | null;
    status: string | null;
    registrationStatus: string | null;
    jurisdiction: string | null;
    city: string | null;
    country: string | null;
    bic: string[];
  }>;
  goldenCopyPublishDate: string | null;
  checkedAt: string;
  source: string;
}

const GLEIF_BASE = "https://api.gleif.org/api/v1";
const GLEIF_HEADERS = {
  Accept: "application/vnd.api+json",
  "User-Agent": "lei-verify/0.1.0 (+https://lei-verify.kiguary.workers.dev)",
};

export function normalizeLei(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

/**
 * Offline ISO 17442 LEI validation (20 chars + ISO 7064 mod-97-10 checksum === 1).
 */
export function validateLei(raw: string): LeiValidationResult {
  const lei = normalizeLei(raw);
  if (lei.length !== 20) {
    return { lei, valid: false, reason: `Comprimento inválido (${lei.length}; esperado 20 caracteres ISO 17442)` };
  }
  if (!/^[A-Z0-9]{18}[0-9]{2}$/.test(lei)) {
    return { lei, valid: false, reason: "Formato inválido (18 alfanuméricos + 2 dígitos de controlo)" };
  }
  let rem = 0;
  for (let i = 0; i < lei.length; i++) {
    const code = lei.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      rem = (rem * 10 + (code - 48)) % 97;
    } else {
      const val = code - 55; // A=10 .. Z=35
      rem = (rem * 100 + val) % 97;
    }
  }
  if (rem !== 1) {
    return { lei, valid: false, reason: "Checksum ISO 7064 mod-97-10 inválido", louPrefix: lei.slice(0, 4) };
  }
  return { lei, valid: true, reason: "OK", louPrefix: lei.slice(0, 4) };
}

/**
 * Normalizes an 8- or 11-char SWIFT BIC (ISO 9362) to 11-char format (appending XXX when 8 chars).
 */
export function normalizeBic(raw: string): string | null {
  const bic = raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (!/^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$/.test(bic)) return null;
  return bic.length === 8 ? bic + "XXX" : bic;
}

function mapAddress(addr: any): GleifAddress | null {
  if (!addr || typeof addr !== "object") return null;
  return {
    lines: Array.isArray(addr.addressLines) ? addr.addressLines.filter((x: unknown) => typeof x === "string") : [],
    city: typeof addr.city === "string" ? addr.city : null,
    region: typeof addr.region === "string" ? addr.region : null,
    country: typeof addr.country === "string" ? addr.country : null,
    postalCode: typeof addr.postalCode === "string" ? addr.postalCode : null,
  };
}

function mapRecord(item: any): GleifEntityRecord {
  const attr = item?.attributes ?? {};
  const ent = attr.entity ?? {};
  const reg = attr.registration ?? {};
  const otherNames = Array.isArray(ent.otherNames)
    ? ent.otherNames.map((n: any) => n?.name).filter((x: unknown): x is string => typeof x === "string")
    : [];
  return {
    lei: attr.lei ?? item?.id ?? "",
    legalName: ent.legalName?.name ?? null,
    otherNames,
    status: ent.status ?? null,
    registrationStatus: reg.status ?? null,
    conformityFlag: attr.conformityFlag ?? null,
    jurisdiction: ent.jurisdiction ?? null,
    category: ent.category ?? null,
    legalFormId: ent.legalForm?.id ?? null,
    registeredAt: ent.registeredAt?.id ?? null,
    registeredAs: ent.registeredAs ?? null,
    legalAddress: mapAddress(ent.legalAddress),
    headquartersAddress: mapAddress(ent.headquartersAddress),
    bic: Array.isArray(attr.bic) ? attr.bic : [],
    mic: Array.isArray(attr.mic) ? attr.mic : [],
    initialRegistrationDate: reg.initialRegistrationDate ?? null,
    lastUpdateDate: reg.lastUpdateDate ?? null,
    nextRenewalDate: reg.nextRenewalDate ?? null,
    managingLou: reg.managingLou ?? null,
  };
}

function mapParent(item: any): GleifParentSummary | null {
  if (!item?.attributes) return null;
  const attr = item.attributes;
  return {
    lei: attr.lei ?? item.id ?? "",
    legalName: attr.entity?.legalName?.name ?? null,
    jurisdiction: attr.entity?.jurisdiction ?? null,
    status: attr.entity?.status ?? null,
    registrationStatus: attr.registration?.status ?? null,
  };
}

async function fetchParent(lei: string, rel: "direct-parent" | "ultimate-parent"): Promise<GleifParentSummary | null> {
  const res = await fetch(`${GLEIF_BASE}/lei-records/${encodeURIComponent(lei)}/${rel}`, {
    headers: GLEIF_HEADERS,
  });
  if (!res.ok) return null;
  const body: any = await res.json();
  return mapParent(body?.data);
}

export async function gleifLookupByLei(lei: string, includeParents = false): Promise<GleifLookupResult> {
  const checkedAt = new Date().toISOString();
  const res = await fetch(`${GLEIF_BASE}/lei-records/${encodeURIComponent(lei)}`, {
    headers: GLEIF_HEADERS,
  });
  if (res.status === 404) {
    return {
      ok: true,
      found: false,
      queryType: "lei",
      query: lei,
      entity: null,
      goldenCopyPublishDate: null,
      checkedAt,
      source: "GLEIF API v1",
    };
  }
  if (!res.ok) {
    throw new Error(`GLEIF upstream error: HTTP ${res.status}`);
  }
  const body: any = await res.json();
  const entity = mapRecord(body.data);
  const result: GleifLookupResult = {
    ok: true,
    found: true,
    queryType: "lei",
    query: lei,
    entity,
    goldenCopyPublishDate: body?.meta?.goldenCopy?.publishDate ?? null,
    checkedAt,
    source: "GLEIF API v1",
  };
  if (includeParents) {
    const [directParent, ultimateParent] = await Promise.all([
      fetchParent(entity.lei, "direct-parent"),
      fetchParent(entity.lei, "ultimate-parent"),
    ]);
    result.directParent = directParent;
    result.ultimateParent = ultimateParent;
  }
  return result;
}

export async function gleifLookupByBic(bic11: string, includeParents = false): Promise<GleifLookupResult> {
  const checkedAt = new Date().toISOString();
  const url = `${GLEIF_BASE}/lei-records?filter%5Bbic%5D=${encodeURIComponent(bic11)}&page%5Bsize%5D=3`;
  const res = await fetch(url, { headers: GLEIF_HEADERS });
  if (!res.ok) {
    throw new Error(`GLEIF upstream error: HTTP ${res.status}`);
  }
  const body: any = await res.json();
  const first = Array.isArray(body?.data) ? body.data[0] : null;
  if (!first) {
    return {
      ok: true,
      found: false,
      queryType: "bic",
      query: bic11,
      entity: null,
      goldenCopyPublishDate: body?.meta?.goldenCopy?.publishDate ?? null,
      checkedAt,
      source: "GLEIF API v1",
    };
  }
  const entity = mapRecord(first);
  const result: GleifLookupResult = {
    ok: true,
    found: true,
    queryType: "bic",
    query: bic11,
    entity,
    goldenCopyPublishDate: body?.meta?.goldenCopy?.publishDate ?? null,
    checkedAt,
    source: "GLEIF API v1",
  };
  if (includeParents) {
    const [directParent, ultimateParent] = await Promise.all([
      fetchParent(entity.lei, "direct-parent"),
      fetchParent(entity.lei, "ultimate-parent"),
    ]);
    result.directParent = directParent;
    result.ultimateParent = ultimateParent;
  }
  return result;
}

export async function gleifSearch(query: string, country?: string, limit = 5): Promise<GleifSearchResult> {
  const checkedAt = new Date().toISOString();
  const clampedLimit = Math.max(1, Math.min(10, Math.floor(limit)));
  const params = new URLSearchParams();
  params.set("filter[fulltext]", query.trim());
  params.set("page[size]", String(clampedLimit));
  const cc = country?.trim().toUpperCase();
  if (cc && /^[A-Z]{2}$/.test(cc)) {
    params.set("filter[entity.legalAddress.country]", cc);
  }
  const res = await fetch(`${GLEIF_BASE}/lei-records?${params.toString()}`, { headers: GLEIF_HEADERS });
  if (!res.ok) {
    throw new Error(`GLEIF upstream error: HTTP ${res.status}`);
  }
  const body: any = await res.json();
  const items: any[] = Array.isArray(body?.data) ? body.data : [];
  return {
    ok: true,
    query: query.trim(),
    country: cc && /^[A-Z]{2}$/.test(cc) ? cc : null,
    total: body?.meta?.pagination?.total ?? items.length,
    count: items.length,
    results: items.map((item) => {
      const rec = mapRecord(item);
      return {
        lei: rec.lei,
        legalName: rec.legalName,
        status: rec.status,
        registrationStatus: rec.registrationStatus,
        jurisdiction: rec.jurisdiction,
        city: rec.legalAddress?.city ?? null,
        country: rec.legalAddress?.country ?? null,
        bic: rec.bic.slice(0, 5),
      };
    }),
    goldenCopyPublishDate: body?.meta?.goldenCopy?.publishDate ?? null,
    checkedAt,
    source: "GLEIF API v1",
  };
}
