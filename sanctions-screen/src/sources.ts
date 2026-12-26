import { normalizeName } from "./normalize";

export type Source = "OFAC" | "EU" | "UK";
export type EntityType = "individual" | "entity" | "vessel" | "aircraft" | "unknown";

export type SanctionEntity = {
  id: string;
  source: Source;
  source_ref: string;
  entity_type: EntityType;
  primary_name: string;
  normalized_name: string;
  aliases: string[];
  countries: string[];
  programs: string[];
  remarks: string;
};

export type OfacAlt = { source_ref: string; alias: string; alias_norm: string };

export const SOURCE_FEEDS: Record<Source, { url: string; delimiter: "," | ";"; label: string; license: string; publisher: string; homepage: string }> = {
  OFAC: {
    url: "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV",
    delimiter: ",",
    label: "OFAC Specially Designated Nationals (SDN) List",
    license: "US Government work, public domain",
    publisher: "US Department of the Treasury, Office of Foreign Assets Control",
    homepage: "https://sanctionslist.ofac.treas.gov/Home/SdnList",
  },
  EU: {
    url: "https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw",
    delimiter: ";",
    label: "EU Consolidated Financial Sanctions List (FSF)",
    license: "CC BY 4.0",
    publisher: "European Commission, DG FISMA",
    homepage: "https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions?locale=en",
  },
  UK: {
    url: "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv",
    delimiter: ",",
    label: "UK Sanctions List",
    license: "Open Government Licence v3.0",
    publisher: "UK Foreign, Commonwealth & Development Office (FCDO)",
    homepage: "https://www.gov.uk/government/publications/the-uk-sanctions-list",
  },
};

export const OFAC_ALT_URL = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ALT.CSV";

const clean = (v: string | undefined) => {
  const s = (v ?? "").trim();
  return s === "-0-" ? "" : s;
};

function uniq(values: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const v of values) {
    const t = v.trim();
    if (!t) continue;
    const k = normalizeName(t) || t.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(t);
  }
  return out;
}

function truncate(s: string, n = 600): string {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function finish(e: Omit<SanctionEntity, "normalized_name" | "id">): SanctionEntity {
  const aliases = uniq(e.aliases).filter((a) => normalizeName(a) !== normalizeName(e.primary_name));
  return {
    ...e,
    id: e.source + ":" + e.source_ref,
    normalized_name: normalizeName(e.primary_name),
    aliases,
    countries: uniq(e.countries),
    programs: uniq(e.programs),
    remarks: truncate(e.remarks.trim()),
  };
}

// ---------------------------------------------------------------- OFAC SDN.CSV
// Sem cabeçalho: ent_num, SDN_Name, SDN_Type, Program, Title, Call_Sign, Vess_type, Tonnage, GRT, Vess_flag, Vess_owner, Remarks
export function mapOfacRow(f: string[]): SanctionEntity | null {
  if (f.length < 12) return null;
  const ref = clean(f[0]);
  const name = clean(f[1]);
  if (!/^\d+$/.test(ref) || !name) return null;
  const t = clean(f[2]).toLowerCase();
  const entity_type: EntityType = t === "individual" ? "individual" : t === "vessel" ? "vessel" : t === "aircraft" ? "aircraft" : "entity";
  const programs = clean(f[3]).split(/\]\s*\[/).map((p) => p.replace(/[\[\]]/g, "").trim()).filter(Boolean);
  const remarks = clean(f[11]);
  const aliases: string[] = [];
  for (const m of remarks.matchAll(/\b(?:a\.k\.a\.|f\.k\.a\.|n\.k\.a\.)\s+'([^']+)'/gi)) aliases.push(m[1]);
  const countries: string[] = [];
  const nat = /nationality\s+([^;]+)/i.exec(remarks);
  if (nat) countries.push(...nat[1].split(/,| and /));
  const flag = clean(f[9]);
  if (flag) countries.push(flag);
  return finish({ source: "OFAC", source_ref: ref, entity_type, primary_name: name, aliases, countries, programs, remarks });
}

// ALT.CSV: ent_num, alt_num, alt_type, alt_name, alt_remarks
export function mapOfacAltRow(f: string[]): OfacAlt | null {
  if (f.length < 4) return null;
  const ref = clean(f[0]);
  const alias = clean(f[3]);
  if (!/^\d+$/.test(ref) || !alias) return null;
  return { source_ref: ref, alias, alias_norm: normalizeName(alias) };
}

// ---------------------------------------------------------------- EU FSF CSV (';', cabeçalho, várias linhas por entidade)
export type EuHeader = Record<string, number>;
export function euHeader(fields: string[]): EuHeader | null {
  const h: EuHeader = {};
  fields.forEach((name, i) => (h[name.replace(/^\uFEFF/, "").trim()] = i));
  return "Entity_LogicalId" in h && "NameAlias_WholeName" in h ? h : null;
}

export type EuAcc = {
  ref: string;
  subject: string;
  names: string[];
  countries: string[];
  programs: string[];
  remarks: string[];
  start: number;
};

export function euAccumulate(acc: EuAcc | null, f: string[], h: EuHeader, start: number): EuAcc | null {
  const g = (k: string) => (f[h[k]] ?? "").trim();
  const ref = g("Entity_LogicalId");
  if (!ref) return acc;
  if (!acc || acc.ref !== ref) {
    acc = { ref, subject: g("Entity_SubjectType"), names: [], countries: [], programs: [], remarks: [], start };
  }
  let whole = g("NameAlias_WholeName");
  if (!whole) whole = [g("NameAlias_FirstName"), g("NameAlias_MiddleName"), g("NameAlias_LastName")].filter(Boolean).join(" ");
  if (whole) acc.names.push(whole);
  for (const k of ["Citizenship_CountryDescription", "Address_CountryDescription", "BirthDate_CountryDescription"]) {
    const c = g(k);
    if (c && !/^(unknown|stateless)$/i.test(c)) acc.countries.push(c);
  }
  const prog = g("Entity_Regulation_Programme");
  if (prog) acc.programs.push(prog);
  const rem = g("Entity_Remark");
  if (rem && !acc.remarks.includes(rem)) acc.remarks.push(rem);
  return acc;
}

export function euFlush(acc: EuAcc | null): SanctionEntity | null {
  if (!acc || !acc.names.length) return null;
  const [primary, ...aliases] = acc.names;
  const entity_type: EntityType = acc.subject === "P" ? "individual" : acc.subject === "E" ? "entity" : "unknown";
  return finish({
    source: "EU",
    source_ref: acc.ref,
    entity_type,
    primary_name: primary,
    aliases,
    countries: acc.countries,
    programs: acc.programs,
    remarks: acc.remarks.join(" "),
  });
}

// ---------------------------------------------------------------- UK Sanctions List CSV (1 linha "Report Date", cabeçalho, várias linhas por Unique ID)
export type UkHeader = Record<string, number>;
export function ukHeader(fields: string[]): UkHeader | null {
  const h: UkHeader = {};
  fields.forEach((name, i) => (h[name.replace(/^\uFEFF/, "").trim()] = i));
  return "Unique ID" in h && "Name 6" in h ? h : null;
}

export type UkAcc = {
  ref: string;
  designation: string;
  primary: string[];
  aliases: string[];
  countries: string[];
  programs: string[];
  remarks: string[];
  start: number;
};

export function ukName(f: string[], h: UkHeader): string {
  const g = (k: string) => (f[h[k]] ?? "").trim();
  return [g("Name 1"), g("Name 2"), g("Name 3"), g("Name 4"), g("Name 5"), g("Name 6")].filter(Boolean).join(" ");
}

export function ukAccumulate(acc: UkAcc | null, f: string[], h: UkHeader, start: number): UkAcc | null {
  const g = (k: string) => (f[h[k]] ?? "").trim();
  const ref = g("Unique ID");
  if (!ref) return acc;
  if (!acc || acc.ref !== ref) {
    acc = { ref, designation: g("Designation Type"), primary: [], aliases: [], countries: [], programs: [], remarks: [], start };
  }
  const name = ukName(f, h);
  const type = g("Name type").toLowerCase();
  const nonLatin = g("Name non-latin script");
  if (name) {
    if (type.startsWith("primary")) acc.primary.push(name);
    else acc.aliases.push(name);
  }
  if (nonLatin) acc.aliases.push(nonLatin);
  for (const k of ["Nationality(/ies)", "Address Country", "Country of birth"]) {
    const c = g(k);
    if (c) acc.countries.push(...c.split(/\||;/));
  }
  const regime = g("Regime Name");
  if (regime) acc.programs.push(regime);
  const info = g("Other Information");
  if (info && !acc.remarks.length) acc.remarks.push(info);
  return acc;
}

export function ukFlush(acc: UkAcc | null): SanctionEntity | null {
  if (!acc) return null;
  const names = [...acc.primary, ...acc.aliases];
  if (!names.length) return null;
  const primary = names[0];
  const d = acc.designation.toLowerCase();
  const entity_type: EntityType = d === "individual" ? "individual" : d === "entity" ? "entity" : d === "ship" ? "vessel" : d === "aircraft" ? "aircraft" : "unknown";
  return finish({
    source: "UK",
    source_ref: acc.ref,
    entity_type,
    primary_name: primary,
    aliases: names.slice(1),
    countries: acc.countries,
    programs: acc.programs,
    remarks: acc.remarks.join(" "),
  });
}

export function namesNormJson(e: SanctionEntity): string {
  return JSON.stringify([e.normalized_name, ...e.aliases.map(normalizeName)].filter(Boolean));
}
