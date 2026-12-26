// eu-tenders: integração com a API oficial de pesquisa do TED (Tenders Electronic Daily, UE).
// Schema validado com pedidos POST reais contra https://api.ted.europa.eu/v3/notices/search (26 dez 2026):
// - POST JSON { query, fields, limit, page } -> { notices[], totalNoticeCount, iterationNextToken, timedOut }
// - buyer-country usa ISO-3 (ISO-2 "PT" -> 400 QUERY_UNSUPPORTED_FIELD_VALUE)
// - classification-cpv exige 8 dígitos e é hierárquico (72000000 inclui 72212000, 72267100, ...)
// - FT ~ "texto" faz pesquisa de texto livre; publication-date >= today(-N) filtra por dias
// - SORT BY publication-date DESC ordena do mais recente; sem ordenação o TED devolve do mais antigo
// - publication-number = "831857-2026" devolve exatamente 1 anúncio (o endpoint GET /v3/notices/{id} exige autorização)
// - limit máximo 250; janela page*limit máxima 15000

export const TED_SEARCH_URL = "https://api.ted.europa.eu/v3/notices/search";
export const TED_NOTICE_URL = "https://ted.europa.eu/en/notice/-/detail/";

export type CountryGroup = "EU" | "EEA";
export interface CountryInfo {
  iso2: string;
  iso3: string;
  name: string;
  group: CountryGroup;
}

// 27 Estados-Membros + 3 países EEE (Islândia, Listenstaine, Noruega). Códigos ISO-3 aceites pela TED.
export const COUNTRIES: CountryInfo[] = [
  { iso2: "AT", iso3: "AUT", name: "Austria", group: "EU" },
  { iso2: "BE", iso3: "BEL", name: "Belgium", group: "EU" },
  { iso2: "BG", iso3: "BGR", name: "Bulgaria", group: "EU" },
  { iso2: "HR", iso3: "HRV", name: "Croatia", group: "EU" },
  { iso2: "CY", iso3: "CYP", name: "Cyprus", group: "EU" },
  { iso2: "CZ", iso3: "CZE", name: "Czechia", group: "EU" },
  { iso2: "DK", iso3: "DNK", name: "Denmark", group: "EU" },
  { iso2: "EE", iso3: "EST", name: "Estonia", group: "EU" },
  { iso2: "FI", iso3: "FIN", name: "Finland", group: "EU" },
  { iso2: "FR", iso3: "FRA", name: "France", group: "EU" },
  { iso2: "DE", iso3: "DEU", name: "Germany", group: "EU" },
  { iso2: "GR", iso3: "GRC", name: "Greece", group: "EU" },
  { iso2: "HU", iso3: "HUN", name: "Hungary", group: "EU" },
  { iso2: "IE", iso3: "IRL", name: "Ireland", group: "EU" },
  { iso2: "IT", iso3: "ITA", name: "Italy", group: "EU" },
  { iso2: "LV", iso3: "LVA", name: "Latvia", group: "EU" },
  { iso2: "LT", iso3: "LTU", name: "Lithuania", group: "EU" },
  { iso2: "LU", iso3: "LUX", name: "Luxembourg", group: "EU" },
  { iso2: "MT", iso3: "MLT", name: "Malta", group: "EU" },
  { iso2: "NL", iso3: "NLD", name: "Netherlands", group: "EU" },
  { iso2: "PL", iso3: "POL", name: "Poland", group: "EU" },
  { iso2: "PT", iso3: "PRT", name: "Portugal", group: "EU" },
  { iso2: "RO", iso3: "ROU", name: "Romania", group: "EU" },
  { iso2: "SK", iso3: "SVK", name: "Slovakia", group: "EU" },
  { iso2: "SI", iso3: "SVN", name: "Slovenia", group: "EU" },
  { iso2: "ES", iso3: "ESP", name: "Spain", group: "EU" },
  { iso2: "SE", iso3: "SWE", name: "Sweden", group: "EU" },
  { iso2: "IS", iso3: "ISL", name: "Iceland", group: "EEA" },
  { iso2: "LI", iso3: "LIE", name: "Liechtenstein", group: "EEA" },
  { iso2: "NO", iso3: "NOR", name: "Norway", group: "EEA" },
];

const COUNTRY_LOOKUP = new Map<string, CountryInfo>();
for (const c of COUNTRIES) {
  COUNTRY_LOOKUP.set(c.iso2, c);
  COUNTRY_LOOKUP.set(c.iso3, c);
}
// Alias comum: a Grécia usa "EL" em contextos da UE.
COUNTRY_LOOKUP.set("EL", COUNTRY_LOOKUP.get("GR")!);

export function normalizeCountry(raw: string): CountryInfo | null {
  return COUNTRY_LOOKUP.get(raw.trim().toUpperCase()) ?? null;
}

// Códigos CPV (divisões/grupos) mais comuns por setor. A pesquisa CPV da TED é hierárquica.
export const COMMON_CPV: { sector: string; codes: { code: string; label: string }[] }[] = [
  {
    sector: "IT & software",
    codes: [
      { code: "72000000", label: "IT services: consulting, software development, Internet and support" },
      { code: "72200000", label: "Software programming and consultancy services" },
      { code: "72212000", label: "Programming services of application software" },
      { code: "72260000", label: "Software-related services" },
      { code: "72500000", label: "Computer-related services" },
      { code: "72600000", label: "Computer support and consultancy services" },
      { code: "48000000", label: "Software package and information systems" },
      { code: "30200000", label: "Computer equipment and supplies" },
      { code: "32400000", label: "Networks" },
      { code: "50300000", label: "Repair, maintenance of PCs, office equipment and telecoms" },
    ],
  },
  {
    sector: "Telecoms",
    codes: [
      { code: "64000000", label: "Postal and telecommunications services" },
      { code: "64200000", label: "Telecommunications services" },
      { code: "32000000", label: "Radio, television, communication, telecommunication equipment" },
    ],
  },
  {
    sector: "Business, consulting & marketing",
    codes: [
      { code: "79000000", label: "Business services: law, marketing, consulting, recruitment, printing and security" },
      { code: "79400000", label: "Business and management consultancy and related services" },
      { code: "79340000", label: "Advertising and marketing services" },
      { code: "79800000", label: "Printing and related services" },
      { code: "79710000", label: "Security services" },
      { code: "66000000", label: "Financial and insurance services" },
      { code: "75000000", label: "Administration, defence and social security services" },
    ],
  },
  {
    sector: "Construction & architecture",
    codes: [
      { code: "45000000", label: "Construction work" },
      { code: "45200000", label: "Works for complete or part construction and civil engineering work" },
      { code: "71000000", label: "Architectural, construction, engineering and inspection services" },
      { code: "71300000", label: "Engineering services" },
      { code: "71200000", label: "Architectural and related services" },
    ],
  },
  {
    sector: "Health & medical",
    codes: [
      { code: "33000000", label: "Medical equipments, pharmaceuticals and personal care products" },
      { code: "33100000", label: "Medical equipments" },
      { code: "33600000", label: "Pharmaceutical products" },
      { code: "85000000", label: "Health and social work services" },
    ],
  },
  {
    sector: "Energy, environment & cleaning",
    codes: [
      { code: "09000000", label: "Petroleum products, fuel, electricity and other sources of energy" },
      { code: "09300000", label: "Electricity, heating, solar and nuclear energy" },
      { code: "31000000", label: "Electrical machinery, apparatus, equipment and consumables" },
      { code: "90000000", label: "Sewage, refuse, cleaning and environmental services" },
      { code: "90500000", label: "Refuse and waste related services" },
      { code: "90900000", label: "Cleaning and sanitation services" },
    ],
  },
  {
    sector: "Transport & vehicles",
    codes: [
      { code: "34000000", label: "Transport equipment and auxiliary products to transportation" },
      { code: "34100000", label: "Motor vehicles" },
      { code: "60000000", label: "Transport services (excl. waste transport)" },
      { code: "63000000", label: "Supporting and auxiliary transport services; travel agencies services" },
    ],
  },
  {
    sector: "Education, research & training",
    codes: [
      { code: "73000000", label: "Research and development services and related consultancy services" },
      { code: "80000000", label: "Education and training services" },
      { code: "80500000", label: "Training services" },
    ],
  },
  {
    sector: "Office, furniture & supplies",
    codes: [
      { code: "30000000", label: "Office and computing machinery, equipment and supplies except furniture" },
      { code: "39000000", label: "Furniture, furnishings, domestic appliances and cleaning products" },
      { code: "22000000", label: "Printed matter and related products" },
    ],
  },
  {
    sector: "Food, agriculture & hospitality",
    codes: [
      { code: "15000000", label: "Food, beverages, tobacco and related products" },
      { code: "03000000", label: "Agricultural, farming, fishing, forestry and related products" },
      { code: "55000000", label: "Hotel, restaurant and retail trade services" },
    ],
  },
];

export const SEARCH_FIELDS = [
  "publication-number",
  "notice-title",
  "buyer-name",
  "buyer-country",
  "publication-date",
  "deadline-receipt-tender-date-lot",
  "deadline-receipt-request-date-lot",
  "classification-cpv",
  "estimated-value-proc",
  "estimated-value-cur-proc",
  "estimated-value-lot",
  "estimated-value-cur-lot",
  "total-value",
  "total-value-cur",
  "notice-type",
  "form-type",
  "official-language",
];

export const NOTICE_FIELDS = [
  ...SEARCH_FIELDS,
  "title-proc",
  "description-proc",
  "description-lot",
  "procedure-type",
  "contract-nature",
  "deadline-receipt-tender-time-lot",
  "place-of-performance-country-lot",
  "buyer-email",
  "buyer-internet-address",
  "buyer-city",
  "document-url-lot",
  "submission-url-lot",
  "winner-name",
];

export const DEFAULT_DAYS = 30;
export const MAX_DAYS = 3650;
export const DEFAULT_LIMIT = 10;
export const MAX_LIMIT = 50;
export const TED_MAX_WINDOW = 15000;

export interface SearchParams {
  country?: string | number | null;
  keyword?: string | null;
  cpv?: string | number | null;
  days?: string | number | null;
  limit?: string | number | null;
  page?: string | number | null;
}

export interface NormalizedSearch {
  countries: CountryInfo[];
  keyword: string | null;
  cpv_codes: string[];
  days: number | null;
  limit: number;
  page: number;
  query: string;
}

export type Validation<T> = { ok: true; value: T } | { ok: false; error: string };

const blank = (v: unknown) => v === undefined || v === null || String(v).trim() === "";

/** Remove caracteres que podem partir/alterar a query expert (aspas, barras, operadores). */
export function sanitizeKeyword(raw: string): string {
  return raw
    .replace(/["\\()~^:*?!=<>{}\[\]]/g, " ")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function parseIntStrict(v: string | number): number | null {
  const s = String(v).trim();
  if (!/^\d{1,6}$/.test(s)) return null;
  return Number(s);
}

export function buildSearch(params: SearchParams): Validation<NormalizedSearch> {
  const countries: CountryInfo[] = [];
  if (!blank(params.country)) {
    const parts = String(params.country)
      .split(/[,;\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 10) return { ok: false, error: "Too many countries (max 10; not charged)." };
    for (const p of parts) {
      const c = normalizeCountry(p);
      if (!c) {
        return {
          ok: false,
          error: `Unknown country '${p.slice(0, 20)}' (use ISO-2 like PT or ISO-3 like PRT; see GET /v1/countries; not charged).`,
        };
      }
      if (!countries.some((x) => x.iso3 === c.iso3)) countries.push(c);
    }
  }

  let keyword: string | null = null;
  if (!blank(params.keyword)) {
    const raw = String(params.keyword);
    if (raw.length > 200) return { ok: false, error: "Keyword too long (max 200 chars; not charged)." };
    keyword = sanitizeKeyword(raw);
    if (!keyword) return { ok: false, error: "Keyword is empty after removing unsupported characters (not charged)." };
    if (keyword.length < 2) return { ok: false, error: "Keyword too short (min 2 chars; not charged)." };
  }

  const cpv_codes: string[] = [];
  if (!blank(params.cpv)) {
    const parts = String(params.cpv)
      .split(/[,;\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 10) return { ok: false, error: "Too many CPV codes (max 10; not charged)." };
    for (const p of parts) {
      const code = p.replace(/-\d$/, ""); // aceita o dígito de controlo opcional (72212000-1)
      if (!/^\d{8}$/.test(code)) {
        return {
          ok: false,
          error: `Invalid CPV code '${p.slice(0, 20)}' (expected 8 digits, e.g. 72000000; see GET /v1/countries; not charged).`,
        };
      }
      if (!cpv_codes.includes(code)) cpv_codes.push(code);
    }
  }

  let days: number | null = DEFAULT_DAYS;
  if (!blank(params.days)) {
    if (String(params.days).trim().toLowerCase() === "all") {
      days = null;
    } else {
      const d = parseIntStrict(params.days as string | number);
      if (d === null || d < 1 || d > MAX_DAYS) {
        return { ok: false, error: `Invalid 'days' (integer 1-${MAX_DAYS} or 'all'; not charged).` };
      }
      days = d;
    }
  }

  let limit = DEFAULT_LIMIT;
  if (!blank(params.limit)) {
    const l = parseIntStrict(params.limit as string | number);
    if (l === null || l < 1 || l > MAX_LIMIT) {
      return { ok: false, error: `Invalid 'limit' (integer 1-${MAX_LIMIT}; not charged).` };
    }
    limit = l;
  }

  let page = 1;
  if (!blank(params.page)) {
    const p = parseIntStrict(params.page as string | number);
    if (p === null || p < 1) return { ok: false, error: "Invalid 'page' (integer >= 1; not charged)." };
    page = p;
  }
  if (page * limit > TED_MAX_WINDOW) {
    return { ok: false, error: `Pagination window too deep (page*limit must be <= ${TED_MAX_WINDOW}; not charged).` };
  }

  const clauses: string[] = [];
  if (countries.length === 1) clauses.push(`buyer-country = ${countries[0].iso3}`);
  else if (countries.length > 1) clauses.push(`buyer-country IN (${countries.map((c) => c.iso3).join(" ")})`);
  if (keyword) clauses.push(`FT ~ "${keyword}"`);
  if (cpv_codes.length === 1) clauses.push(`classification-cpv = ${cpv_codes[0]}`);
  else if (cpv_codes.length > 1) clauses.push(`classification-cpv IN (${cpv_codes.join(" ")})`);
  if (days !== null) clauses.push(`publication-date >= today(-${days})`);
  const query =
    (clauses.length ? clauses.join(" AND ") : "publication-date >= today(-30)") + " SORT BY publication-date DESC";

  return { ok: true, value: { countries, keyword, cpv_codes, days, limit, page, query } };
}

const NOTICE_ID_RE = /^(\d{1,8})-(\d{4})$/;
export function normalizeNoticeId(raw: string): string | null {
  let s = String(raw ?? "").trim();
  try {
    s = decodeURIComponent(s).trim();
  } catch {}
  const m = NOTICE_ID_RE.exec(s);
  if (!m) return null;
  const year = Number(m[2]);
  if (year < 1993 || year > 2100) return null;
  return `${Number(m[1])}-${m[2]}`;
}

// ---------- Normalização da resposta TED ----------

type LangMap = Record<string, unknown>;

function langPref(official: unknown): string[] {
  // Inglês primeiro (língua comum dos agentes/SDR); depois a língua oficial do anúncio; depois qualquer disponível.
  const prefs: string[] = ["eng"];
  for (const l of toArray(official)) if (typeof l === "string" && !prefs.includes(l.toLowerCase())) prefs.push(l.toLowerCase());
  return prefs;
}

function pickLang(v: unknown, prefs: string[]): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v === "string") return v.trim() || null;
  if (typeof v === "number") return String(v);
  if (Array.isArray(v)) {
    const parts = v.map((x) => pickLang(x, prefs)).filter((x): x is string => !!x);
    const uniq = parts.filter((x, i) => parts.indexOf(x) === i);
    return uniq.length ? uniq.join("; ") : null;
  }
  if (typeof v === "object") {
    const m = v as LangMap;
    for (const p of prefs) {
      if (m[p] !== undefined) {
        const r = pickLang(m[p], prefs);
        if (r) return r;
      }
    }
    for (const k of Object.keys(m)) {
      const r = pickLang(m[k], prefs);
      if (r) return r;
    }
  }
  return null;
}

function pickLangList(v: unknown, prefs: string[]): string[] {
  if (v === null || v === undefined) return [];
  if (typeof v === "string") return v.trim() ? [v.trim()] : [];
  if (Array.isArray(v)) return v.flatMap((x) => pickLangList(x, prefs));
  if (typeof v === "object") {
    const m = v as LangMap;
    for (const p of prefs) if (m[p] !== undefined) return pickLangList(m[p], prefs);
    for (const k of Object.keys(m)) {
      const r = pickLangList(m[k], prefs);
      if (r.length) return r;
    }
  }
  return [];
}

function toArray(v: unknown): unknown[] {
  if (v === null || v === undefined) return [];
  return Array.isArray(v) ? v : [v];
}

function uniqStrings(v: unknown): string[] {
  const out: string[] = [];
  for (const x of toArray(v)) {
    if (typeof x === "string" || typeof x === "number") {
      const s = String(x).trim();
      if (s && !out.includes(s)) out.push(s);
    }
  }
  return out;
}

/** "2026-12-01+01:00" | "2026-12-29Z" -> "2026-12-01" */
export function cleanDate(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const m = /^(\d{4}-\d{2}-\d{2})/.exec(v.trim());
  return m ? m[1] : null;
}

function earliestDate(v: unknown): string | null {
  const ds = toArray(v)
    .map(cleanDate)
    .filter((x): x is string => !!x)
    .sort();
  return ds[0] ?? null;
}

function toNumber(v: unknown): number | null {
  if (typeof v === "number") return Number.isFinite(v) ? v : null;
  if (typeof v === "string" && v.trim() !== "") {
    const n = Number(v.replace(/\s/g, ""));
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

const round2 = (n: number) => Math.round(n * 100) / 100;

export interface TenderSummary {
  publication_number: string;
  title: string | null;
  buyer_name: string | null;
  buyer_country: string | null;
  publication_date: string | null;
  deadline_date: string | null;
  cpv_codes: string[];
  estimated_value: number | null;
  currency: string | null;
  value_type: "estimated" | "total" | null;
  notice_type: string | null;
  form_type: string | null;
  ted_url: string;
}

export function mapNoticeSummary(n: Record<string, any>): TenderSummary {
  const prefs = langPref(n["official-language"]);
  const pub = String(n["publication-number"] ?? "");
  let estimated = toNumber(n["estimated-value-proc"]);
  let currency = uniqStrings(n["estimated-value-cur-proc"])[0] ?? null;
  let valueType: TenderSummary["value_type"] = estimated !== null ? "estimated" : null;
  if (estimated === null) {
    const lots = toArray(n["estimated-value-lot"])
      .map(toNumber)
      .filter((x): x is number => x !== null);
    if (lots.length) {
      estimated = round2(lots.reduce((a, b) => a + b, 0));
      currency = currency ?? uniqStrings(n["estimated-value-cur-lot"])[0] ?? null;
      valueType = "estimated";
    }
  }
  if (estimated === null) {
    // Anúncios de adjudicação (can-*) normalmente só têm o valor total atribuído.
    const total = toNumber(n["total-value"]);
    if (total !== null) {
      estimated = total;
      currency = uniqStrings(n["total-value-cur"])[0] ?? currency;
      valueType = "total";
    }
  }
  if (estimated !== null && !currency) {
    currency = uniqStrings(n["estimated-value-cur-lot"])[0] ?? uniqStrings(n["total-value-cur"])[0] ?? null;
  }
  const deadline =
    earliestDate(n["deadline-receipt-tender-date-lot"]) ?? earliestDate(n["deadline-receipt-request-date-lot"]);
  const html = n?.links?.html?.ENG;
  return {
    publication_number: pub,
    title: pickLang(n["notice-title"], prefs),
    buyer_name: pickLang(n["buyer-name"], prefs),
    buyer_country: uniqStrings(n["buyer-country"])[0] ?? null,
    publication_date: cleanDate(n["publication-date"]),
    deadline_date: deadline,
    cpv_codes: uniqStrings(n["classification-cpv"]),
    estimated_value: estimated,
    currency,
    value_type: valueType,
    notice_type: typeof n["notice-type"] === "string" ? n["notice-type"] : null,
    form_type: typeof n["form-type"] === "string" ? n["form-type"] : null,
    ted_url: typeof html === "string" ? html : TED_NOTICE_URL + pub,
  };
}

export function mapNoticeDetail(n: Record<string, any>) {
  const prefs = langPref(n["official-language"]);
  const base = mapNoticeSummary(n);
  const winners = pickLangList(n["winner-name"], prefs);
  return {
    ...base,
    procedure_title: pickLang(n["title-proc"], prefs),
    description: pickLang(n["description-proc"], prefs),
    lot_descriptions: pickLangList(n["description-lot"], prefs).slice(0, 50),
    procedure_type: typeof n["procedure-type"] === "string" ? n["procedure-type"] : null,
    contract_nature: uniqStrings(n["contract-nature"]),
    official_language: uniqStrings(n["official-language"]),
    deadline_time: uniqStrings(n["deadline-receipt-tender-time-lot"])[0] ?? null,
    place_of_performance_countries: uniqStrings(n["place-of-performance-country-lot"]),
    buyer_city: pickLang(n["buyer-city"], prefs),
    buyer_email: uniqStrings(n["buyer-email"]),
    buyer_website: uniqStrings(n["buyer-internet-address"]),
    document_urls: uniqStrings(n["document-url-lot"]),
    submission_urls: uniqStrings(n["submission-url-lot"]),
    winner_names: winners.filter((v, i) => winners.indexOf(v) === i).slice(0, 50),
    total_value: toNumber(n["total-value"]),
    total_value_currency: uniqStrings(n["total-value-cur"])[0] ?? null,
    estimated_value_lots: toArray(n["estimated-value-lot"]).map(toNumber),
    pdf_url:
      typeof n?.links?.pdf?.ENG === "string"
        ? n.links.pdf.ENG
        : `https://ted.europa.eu/en/notice/${base.publication_number}/pdf`,
    xml_url:
      typeof n?.links?.xml?.MUL === "string"
        ? n.links.xml.MUL
        : `https://ted.europa.eu/en/notice/${base.publication_number}/xml`,
  };
}

// ---------- Cliente TED ----------

export class TedError extends Error {
  status: number; // HTTP status a devolver ao cliente
  upstream_status: number | null;
  constructor(message: string, status: number, upstream: number | null) {
    super(message);
    this.name = "TedError";
    this.status = status;
    this.upstream_status = upstream;
  }
}

export interface TedSearchResponse {
  notices?: Record<string, any>[];
  totalNoticeCount?: number;
  timedOut?: boolean;
  message?: string;
}

export async function tedSearch(
  body: { query: string; fields: string[]; limit: number; page: number },
  timeoutMs = 10000,
): Promise<TedSearchResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let res: Response;
    try {
      res = await fetch(TED_SEARCH_URL, {
        method: "POST",
        signal: controller.signal,
        headers: {
          "content-type": "application/json",
          accept: "application/json",
          "user-agent": "eu-tenders-mpp/0.1.0 (+https://eu-tenders.kiguary.workers.dev)",
        },
        body: JSON.stringify(body),
      });
    } catch (e: any) {
      if (e?.name === "AbortError" || controller.signal.aborted) {
        throw new TedError("TED API timeout (upstream did not respond in time).", 504, null);
      }
      throw new TedError("TED API network error.", 502, null);
    }
    if (res.status === 404) throw new TedError("TED API endpoint not found (HTTP 404).", 502, 404);
    if (res.status === 429) throw new TedError("TED API rate limit (HTTP 429). Try again later.", 503, 429);
    if (res.status === 400) {
      let msg = "";
      try {
        msg = String(((await res.json()) as any)?.message ?? "");
      } catch {}
      throw new TedError("TED API rejected the query (HTTP 400)" + (msg ? ": " + msg.slice(0, 200) : "."), 502, 400);
    }
    if (!res.ok) throw new TedError(`TED API error (HTTP ${res.status}).`, 502, res.status);
    let data: TedSearchResponse;
    try {
      data = (await res.json()) as TedSearchResponse;
    } catch (e: any) {
      if (e?.name === "AbortError" || controller.signal.aborted) {
        throw new TedError("TED API timeout (upstream did not respond in time).", 504, null);
      }
      throw new TedError("TED API returned invalid JSON.", 502, res.status);
    }
    if (data?.timedOut) throw new TedError("TED API search timed out upstream.", 504, res.status);
    return data;
  } finally {
    clearTimeout(timer);
  }
}

const SOURCE = "TED - Tenders Electronic Daily (api.ted.europa.eu), Publications Office of the European Union";

export async function searchTenders(s: NormalizedSearch) {
  const data = await tedSearch({ query: s.query, fields: SEARCH_FIELDS, limit: s.limit, page: s.page });
  const notices = Array.isArray(data.notices) ? data.notices : [];
  const total = typeof data.totalNoticeCount === "number" ? data.totalNoticeCount : notices.length;
  return {
    ok: true,
    total_count: total,
    page: s.page,
    limit: s.limit,
    has_more: s.page * s.limit < total && (s.page + 1) * s.limit <= TED_MAX_WINDOW,
    filters: {
      country: s.countries.map((c) => c.iso3),
      keyword: s.keyword,
      cpv: s.cpv_codes,
      days: s.days,
    },
    ted_query: s.query,
    results: notices.map(mapNoticeSummary),
    source: SOURCE,
    checked_at: new Date().toISOString(),
  };
}

export async function getNotice(id: string) {
  const data = await tedSearch({
    query: `publication-number = "${id}"`,
    fields: NOTICE_FIELDS,
    limit: 1,
    page: 1,
  });
  const notices = Array.isArray(data.notices) ? data.notices : [];
  const hit = notices.find((n) => String(n["publication-number"]) === id);
  if (!hit) {
    return { ok: false as const, found: false as const, publication_number: id, error: "Notice not found on TED." };
  }
  return {
    ok: true as const,
    found: true as const,
    notice: mapNoticeDetail(hit),
    source: SOURCE,
    checked_at: new Date().toISOString(),
  };
}

export function countriesPayload() {
  const iso2_to_iso3: Record<string, string> = {};
  for (const c of COUNTRIES) iso2_to_iso3[c.iso2] = c.iso3;
  return {
    ok: true,
    note: "TED buyer-country uses ISO-3 codes. /v1/search accepts ISO-2 or ISO-3 (comma-separated for multiple countries). CPV search is hierarchical: 72000000 also matches 72212000, 72267100, etc.",
    iso2_to_iso3,
    countries: COUNTRIES,
    cpv_by_sector: COMMON_CPV,
    search_parameters: {
      country: "ISO-2 or ISO-3, comma-separated (optional)",
      keyword: "free text, e.g. software (optional)",
      cpv: "8-digit CPV code(s), comma-separated (optional)",
      days: `publication window in days, default ${DEFAULT_DAYS}, 1-${MAX_DAYS}, or 'all'`,
      limit: `results per page, default ${DEFAULT_LIMIT}, 1-${MAX_LIMIT}`,
      page: "page number, default 1",
    },
  };
}
