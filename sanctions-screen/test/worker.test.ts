import { env } from "cloudflare:workers";
import { applyD1Migrations, createExecutionContext, createScheduledController, waitOnExecutionContext } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { syncStep, syncSteps, CHUNK_BYTES, MAX_DAILY_D1_WRITES } from "../src/ingest";
import { screenName, getEntity } from "../src/screen";
import { CsvStreamParser, parseCsvStream } from "../src/csv";
import { normalizeName, nameSimilarity } from "../src/normalize";
import migrationSql from "../migrations/0001_init.sql?raw";
import migrationDiffSql from "../migrations/0002_diff_sync.sql?raw";
import { call, decodeChallenge, mcp, TEST_RECIPIENT } from "./helpers";

const MONDAY = "2026-12-21T08:00:00.000Z";
const TUESDAY = "2026-12-22T08:00:00.000Z";
const WEDNESDAY = "2026-12-23T08:00:00.000Z";
const THURSDAY = "2026-12-24T08:00:00.000Z";
const FRIDAY = "2026-12-25T08:00:00.000Z";
const SATURDAY = "2026-12-26T08:00:00.000Z";

const DB = (env as unknown as { DB: D1Database }).DB;

// ---------------------------------------------------------------- fixtures realistas (formatos oficiais)
const OFAC_SDN = [
  `306,"BANCO NACIONAL DE CUBA",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"a.k.a. 'BNC'."`,
  '2674,"ABBAS, Abu","individual","SDGT","Director of PALESTINE LIBERATION FRONT",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"DOB 10 Dec 1948; nationality Palestinian."',
  '4238,"MAR AZUL","vessel","CUBA",-0- ,"CL2192","Tug",-0- ,"212","Cuba","Samir de Navegacion S.A.",-0- ',
  '15432,"EP-GOL","aircraft","SDGT",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Aircraft Model IL-76TD."',
  '9639,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA] [RUSSIA-EO14024",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ',
  "\x1a",
  "",
].join("\r\n");
const OFAC_ALT = ['306,220,"aka","NATIONAL BANK OF CUBA",-0- ', '2674,1,"aka","ABBAS, Muhammed",-0- ', "\x1a", ""].join("\r\n");

const EU_HEAD = "fileGenerationDate;Entity_LogicalId;Entity_EU_ReferenceNumber;Entity_UnitedNationId;Entity_DesignationDate;Entity_DesignationDetails;Entity_Remark;Entity_SubjectType;Entity_SubjectType_ClassificationCode;Entity_Regulation_Type;Entity_Regulation_OrganisationType;Entity_Regulation_PublicationDate;Entity_Regulation_EntryIntoForceDate;Entity_Regulation_NumberTitle;Entity_Regulation_Programme;Entity_Regulation_PublicationUrl;NameAlias_LastName;NameAlias_FirstName;NameAlias_MiddleName;NameAlias_WholeName;NameAlias_NameLanguage;NameAlias_Gender;NameAlias_Title;NameAlias_Function;NameAlias_LogicalId;Citizenship_CountryDescription;Address_CountryDescription";
function euRow(id: string, subject: string, whole: string, last: string, first: string, country: string, prog: string) {
  const f = new Array(27).fill("");
  f[0] = "16/12/2026"; f[1] = id; f[6] = ""; f[7] = subject; f[14] = prog;
  f[16] = last; f[17] = first; f[19] = whole; f[25] = country;
  return f.join(";");
}
const EU_CSV = "\uFEFF" + [
  EU_HEAD,
  euRow("13", "P", "Saddam Hussein Al-Tikriti", "Hussein Al-Tikriti", "Saddam", "", "IRQ"),
  euRow("13", "P", "Abu Ali", "", "", "", "IRQ"),
  euRow("23", "P", "Uday Saddam Hussein Al-Tikriti", "Hussein Al-Tikriti", "Uday", "Iraq", "IRQ"),
  euRow("23", "P", "Oudaï Saddam Hussein Al-Tikriti", "", "", "Iraq", "IRQ"),
  euRow("900", "E", "Garantex Europe OU", "", "", "", "UKR"),
  "",
].join("\r\n");

const UK_HEAD = "Last Updated,Unique ID,OFSI Group ID,UN Reference Number,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5,Name type,Alias strength,Title,Name non-latin script,Non-latin script type,Non-latin script language,Regime Name,Designation Type,Designation source,Sanctions Imposed,Other Information,UK Statement of Reasons,Address Line 1,Address Line 2,Address Line 3,Address Line 4,Address Line 5,Address Line 6,Address Postal Code,Address Country,Phone number,Website,Email address,Date Designated,D.O.B,Nationality(/ies)";
function ukRow(id: string, n6: string, n1: string, n2: string, nameType: string, regime: string, dtype: string, nat: string, nonLatin = "") {
  const f = new Array(36).fill("");
  f[0] = "04/08/2026"; f[1] = id; f[4] = n6; f[5] = n1; f[6] = n2; f[10] = nameType; f[13] = nonLatin;
  f[16] = regime; f[17] = dtype; f[20] = "Some, quoted; info"; f[35] = nat;
  return f.map((v) => (/[",]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v)).join(",");
}
const UK_CSV = "Report Date: 23-Dec-2026\n" + [
  UK_HEAD,
  ukRow("AFG0001", "HAJI KHAIRULLAH HAJI SATTAR MONEY EXCHANGE", "", "", "Primary Name", "The Afghanistan (Sanctions) (EU Exit) Regulations 2020", "Entity", "", "حاجی خيرالله"),
  ukRow("AFG0006", "AKHUND", "MOHAMMAD", "HASSAN", "Primary Name", "The Afghanistan (Sanctions) (EU Exit) Regulations 2020", "Individual", "Afghanistan"),
  ukRow("AFG0006", "AKHUND", "MOHAMMAD", "HASSAN", "Primary Name", "The Afghanistan (Sanctions) (EU Exit) Regulations 2020", "Individual", "Afghanistan"),
  ukRow("AFG0006", "AKHUNDZADA", "MOHAMMAD", "HASSAN", "Alias", "The Afghanistan (Sanctions) (EU Exit) Regulations 2020", "Individual", "Afghanistan"),
  ukRow("DPR0075", "Petrel 8", "", "", "Primary name", "The Democratic People's Republic of Korea (Sanctions) (EU Exit) Regulations 2019", "Ship", ""),
  ukRow("DPR0075", "Jal Vahini", "", "", "Alias", "The Democratic People's Republic of Korea (Sanctions) (EU Exit) Regulations 2019", "Ship", ""),
  "",
].join("\n");

const FILES: Record<string, string> = { sdn: OFAC_SDN, alt: OFAC_ALT, eu: EU_CSV, uk: UK_CSV };
const seen: string[] = [];
const rangeLog: string[] = [];
let fixtureGen = 1;

function fileFor(url: string): string | null {
  if (url.includes("SDN.CSV")) return FILES.sdn;
  if (url.includes("ALT.CSV")) return FILES.alt;
  if (url.includes("csvFullSanctionsList")) return FILES.eu;
  if (url.includes("UK-Sanctions-List.csv")) return FILES.uk;
  return null;
}

function rangeResponse(body: string, range: string | null): Response {
  const bytes = new TextEncoder().encode(body);
  const headers: Record<string, string> = { etag: '"fixture-' + fixtureGen + "-" + bytes.length + '"', "accept-ranges": "bytes", "last-modified": "Fri, 18 Dec 2026 16:32:31 GMT" };
  if (!range) return new Response(bytes, { status: 200, headers: { ...headers, "content-length": String(bytes.length) } });
  const m = /bytes=(\d+)-(\d+)/.exec(range)!;
  const start = Number(m[1]);
  const end = Math.min(Number(m[2]), bytes.length - 1);
  if (start >= bytes.length) return new Response(null, { status: 416 });
  const slice = bytes.subarray(start, end + 1);
  return new Response(slice, { status: 206, headers: { ...headers, "content-range": `bytes ${start}-${end}/${bytes.length}`, "content-length": String(slice.length) } });
}

beforeAll(async () => {
  await applyD1Migrations(DB, [
    { name: "0001_init.sql", queries: splitSql(migrationSql) },
    { name: "0002_diff_sync.sql", queries: splitSql(migrationDiffSql) },
  ]);
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    seen.push(url);
    const body = fileFor(url);
    if (body === null) throw new Error("fetch externo não simulado no teste: " + url);
    const h = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    rangeLog.push(h.get("range") ?? "none");
    return rangeResponse(body, h.get("range"));
  });
});
beforeEach(() => { seen.length = 0; rangeLog.length = 0; });
afterEach(() => { vi.mocked(globalThis.fetch).mockClear(); });

function splitSql(sql: string): string[] {
  return sql.split("\n").filter((l) => !l.trim().startsWith("--")).join("\n").split(";").map((s) => s.trim()).filter(Boolean);
}

async function expect402(path: string, amount: string, init?: RequestInit) {
  const res = await call(path, init);
  expect(res.status).toBe(402);
  const { header, request } = decodeChallenge(res.headers.get("www-authenticate"));
  expect(header).toMatch(/^Payment /);
  expect(header).toContain('method="tempo"');
  expect(header).toContain('intent="charge"');
  expect(request.amount).toBe(amount);
  expect(String(request.recipient).toLowerCase()).toBe(TEST_RECIPIENT);
  expect(seen).toEqual([]);
}

async function loadAll() {
  const steps = [];
  for (const day of [MONDAY, WEDNESDAY, FRIDAY]) {
    steps.push(...await syncSteps(DB, 200, day));
  }
  return steps;
}

async function snapshotEntities() {
  const rows = await DB.prepare(
    "SELECT id, source, source_ref, entity_type, primary_name, normalized_name, aliases_json, countries_json, programs_json, remarks, updated_at, names_norm_json, content_hash FROM sanctions_entities ORDER BY id",
  ).all<Record<string, unknown>>();
  const fts = await DB.prepare("SELECT entity_id, source, name_text FROM sanctions_fts ORDER BY entity_id").all<Record<string, unknown>>();
  return { entities: rows.results ?? [], fts: fts.results ?? [] };
}

async function forceRecheck(day: string) {
  fixtureGen++;
  await DB.prepare("UPDATE sanctions_meta SET value = '2000-01-01T00:00:00.000Z' WHERE key LIKE 'checked_%'").run();
  return syncSteps(DB, 200, day);
}

describe("parser CSV em streaming", () => {
  it("respeita aspas, delimitadores e newlines dentro de campos, em blocos pequenos", async () => {
    const text = 'a,"b,c","d""e","multi\nline"\r\n1,2,3,4\n';
    const bytes = new TextEncoder().encode(text);
    const stream = new ReadableStream<Uint8Array>({
      start(c) { for (let i = 0; i < bytes.length; i += 3) c.enqueue(bytes.subarray(i, i + 3)); c.close(); },
    });
    const recs: string[][] = [];
    await parseCsvStream(stream, ",", (r) => { for (const x of r) recs.push(x.fields); });
    expect(recs).toEqual([["a", "b,c", 'd"e', "multi\nline"], ["1", "2", "3", "4"]]);
  });

  it("regista offsets de bytes corretos", () => {
    const p = new CsvStreamParser(",", 100);
    const recs = p.push(new TextEncoder().encode("x,y\nz,w\n"));
    expect(recs.map((r) => [r.start, r.end])).toEqual([[100, 104], [104, 108]]);
  });
});

describe("normalização e similaridade", () => {
  it("remove diacríticos e pontuação", () => {
    expect(normalizeName("Oudaï  Saddam-Hussein")).toBe("oudai saddam hussein");
  });
  it("nome igual com ordem diferente tem score alto", () => {
    expect(nameSimilarity(normalizeName("Abu Abbas"), normalizeName("ABBAS, Abu"))).toBeGreaterThan(0.9);
  });
});

describe("migração D1 + FTS5 + ingestão incremental (cron)", () => {
  it("FTS5 existe e a sincronização carrega OFAC, UE e UK a partir de fixtures com Range", async () => {
    const fts = await DB.prepare("SELECT name FROM sqlite_master WHERE name = 'sanctions_fts'").first();
    expect(fts).toBeTruthy();
    const steps = await loadAll();
    expect(steps[steps.length - 1].action).toBe("idle");
    expect(steps.some((s) => s.action === "synced" && s.source === "OFAC")).toBe(true);
    expect(steps.some((s) => s.action === "synced" && s.source === "EU")).toBe(true);
    expect(steps.some((s) => s.action === "synced" && s.source === "UK")).toBe(true);
    const counts = await DB.prepare("SELECT source, COUNT(*) AS n FROM sanctions_entities GROUP BY source").all<{ source: string; n: number }>();
    const map = Object.fromEntries(counts.results.map((r) => [r.source, r.n]));
    expect(map).toEqual({ OFAC: 5, EU: 3, UK: 3 });
    const ftsCount = await DB.prepare("SELECT COUNT(*) AS n FROM sanctions_fts").first<{ n: number }>();
    expect(ftsCount?.n).toBe(11);
    expect(rangeLog.every((r) => r.startsWith("bytes="))).toBe(true);
  });

  it("OFAC: tipos, programas e aliases do ALT.CSV", async () => {
    const bnc = await DB.prepare("SELECT * FROM sanctions_entities WHERE id = 'OFAC:306'").first<any>();
    expect(bnc.entity_type).toBe("entity");
    expect(JSON.parse(bnc.programs_json)).toEqual(["CUBA"]);
    const aliases = JSON.parse(bnc.aliases_json);
    expect(aliases).toContain("NATIONAL BANK OF CUBA");
    expect(aliases).toContain("BNC");
    const vessel = await DB.prepare("SELECT entity_type, countries_json FROM sanctions_entities WHERE id = 'OFAC:4238'").first<any>();
    expect(vessel.entity_type).toBe("vessel");
    expect(JSON.parse(vessel.countries_json)).toContain("Cuba");
    const multi = await DB.prepare("SELECT programs_json FROM sanctions_entities WHERE id = 'OFAC:9639'").first<any>();
    expect(JSON.parse(multi.programs_json)).toEqual(["CUBA", "RUSSIA-EO14024"]);
  });

  it("UE e UK: agrupa várias linhas por entidade, nomes e tipos", async () => {
    const eu = await DB.prepare("SELECT * FROM sanctions_entities WHERE id = 'EU:23'").first<any>();
    expect(eu.primary_name).toBe("Uday Saddam Hussein Al-Tikriti");
    expect(JSON.parse(eu.aliases_json)).toContain("Oudaï Saddam Hussein Al-Tikriti");
    expect(eu.entity_type).toBe("individual");
    expect((await DB.prepare("SELECT entity_type FROM sanctions_entities WHERE id = 'EU:900'").first<any>()).entity_type).toBe("entity");
    const uk = await DB.prepare("SELECT * FROM sanctions_entities WHERE id = 'UK:AFG0006'").first<any>();
    expect(uk.primary_name).toBe("MOHAMMAD HASSAN AKHUND");
    expect(JSON.parse(uk.aliases_json)).toContain("MOHAMMAD HASSAN AKHUNDZADA");
    expect(JSON.parse(uk.countries_json)).toContain("Afghanistan");
    const ship = await DB.prepare("SELECT entity_type, aliases_json FROM sanctions_entities WHERE id = 'UK:DPR0075'").first<any>();
    expect(ship.entity_type).toBe("vessel");
    expect(JSON.parse(ship.aliases_json)).toContain("Jal Vahini");
  });

  it("segunda passagem sem alterações salta o download completo (fingerprint)", async () => {
    await DB.prepare("UPDATE sanctions_meta SET value = '2000-01-01T00:00:00.000Z' WHERE key LIKE 'checked_%'").run();
    const mon = await syncSteps(DB, 10, MONDAY);
    const wed = await syncSteps(DB, 10, WEDNESDAY);
    const fri = await syncSteps(DB, 10, FRIDAY);
    expect(mon.some((s) => s.action === "skipped_unchanged" && s.source === "OFAC")).toBe(true);
    expect(wed.some((s) => s.action === "skipped_unchanged" && s.source === "EU")).toBe(true);
    expect(fri.some((s) => s.action === "skipped_unchanged" && s.source === "UK")).toBe(true);
    expect(mon[mon.length - 1].action).toBe("idle");
  });

  it("scheduled() executa um passo sem erro", async () => {
    const ctx = createExecutionContext();
    await worker.scheduled(createScheduledController({ cron: "*/10 * * * *" }), env as any, ctx);
    await waitOnExecutionContext(ctx);
  });

  it("CHUNK_BYTES mantém cada bloco pequeno", () => {
    expect(CHUNK_BYTES).toBeLessThanOrEqual(1024 * 1024);
    expect(MAX_DAILY_D1_WRITES).toBe(30_000);
  });

  it("content_hash existe após a migração 0002", async () => {
    const cols = await DB.prepare("PRAGMA table_info(sanctions_entities)").all<{ name: string }>();
    expect(cols.results.map((c) => c.name)).toContain("content_hash");
  });
});

describe("diff-only sync, calendário semanal e tecto diário D1", () => {
  it("re-sincronizar um feed idêntico escreve 0 linhas de entidade/FTS", async () => {
    await DB.prepare("UPDATE sanctions_entities SET content_hash = NULL").run();
    const before = await snapshotEntities();
    expect(before.entities.length).toBe(11);
    const steps = await forceRecheck(MONDAY);
    expect(steps.some((s) => s.action === "synced" && s.source === "OFAC")).toBe(true);
    const after = await snapshotEntities();
    const ofacBefore = before.entities.filter((r) => r.source === "OFAC");
    const ofacAfter = after.entities.filter((r) => r.source === "OFAC");
    expect(ofacAfter).toEqual(ofacBefore);
    expect(after.fts.filter((r) => r.source === "OFAC")).toEqual(before.fts.filter((r) => r.source === "OFAC"));
    expect(ofacAfter.every((r) => r.content_hash === null)).toBe(true);
  });

  it("1 adicionada, 1 modificada e 1 removida actualiza só essas 3 entidades e o FTS5", async () => {
    const before = await snapshotEntities();
    const untouched = before.entities.find((r) => r.id === "OFAC:4238")!;
    FILES.sdn = [
      `306,"BANCO NACIONAL DE CUBA",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"a.k.a. 'BNC'."`,
      '2674,"ABBAS, Abu","individual","SDGT","Director of PALESTINE LIBERATION FRONT",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"DOB 10 Dec 1948; nationality Palestinian."',
      '4238,"MAR AZUL","vessel","CUBA",-0- ,"CL2192","Tug",-0- ,"212","Cuba","Samir de Navegacion S.A.",-0- ',
      '15432,"EP-GOL RENAMED","aircraft","SDGT",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Aircraft Model IL-76TD."',
      '7777,"NUEVA ENTIDAD TEST","individual","CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Added for diff test."',
      "\x1a",
      "",
    ].join("\r\n");
    const steps = await forceRecheck(MONDAY);
    expect(steps.some((s) => s.action === "synced" && s.source === "OFAC")).toBe(true);

    const gone = await DB.prepare("SELECT id FROM sanctions_entities WHERE id = 'OFAC:9639'").first();
    expect(gone).toBeNull();
    const goneFts = await DB.prepare("SELECT entity_id FROM sanctions_fts WHERE entity_id = 'OFAC:9639'").first();
    expect(goneFts).toBeNull();

    const modified = await DB.prepare("SELECT primary_name, content_hash FROM sanctions_entities WHERE id = 'OFAC:15432'").first<{ primary_name: string; content_hash: string | null }>();
    expect(modified?.primary_name).toBe("EP-GOL RENAMED");
    expect(modified?.content_hash).toBeTruthy();

    const added = await DB.prepare("SELECT primary_name FROM sanctions_entities WHERE id = 'OFAC:7777'").first<{ primary_name: string }>();
    expect(added?.primary_name).toBe("NUEVA ENTIDAD TEST");

    const still = await DB.prepare("SELECT updated_at, primary_name FROM sanctions_entities WHERE id = 'OFAC:4238'").first<{ updated_at: string; primary_name: string }>();
    expect(still?.updated_at).toBe(untouched.updated_at);
    expect(still?.primary_name).toBe(untouched.primary_name);

    const renamed = await screenName(DB, { name: "EP-GOL RENAMED" });
    expect(renamed.matches.some((m) => m.id === "OFAC:15432")).toBe(true);
    const addedHit = await screenName(DB, { name: "NUEVA ENTIDAD TEST" });
    expect(addedHit.matches.some((m) => m.id === "OFAC:7777")).toBe(true);
    const removedHit = await screenName(DB, { name: "AEROCARIBBEAN AIRLINES" });
    expect(removedHit.matches.some((m) => m.id === "OFAC:9639")).toBe(false);
    const oldName = await screenName(DB, { name: "EP-GOL" });
    expect(oldName.matches.some((m) => m.id === "OFAC:15432" && m.matched_name === "EP-GOL")).toBe(false);

    FILES.sdn = OFAC_SDN;
    await forceRecheck(MONDAY);
    expect((await DB.prepare("SELECT id FROM sanctions_entities WHERE id = 'OFAC:9639'").first())?.id).toBe("OFAC:9639");
    expect(await DB.prepare("SELECT id FROM sanctions_entities WHERE id = 'OFAC:7777'").first()).toBeNull();
  });

  it("o calendário arranca OFAC à segunda, EU à quarta, UK à sexta e fica idle nos outros dias", async () => {
    await DB.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_job'").run();
    await DB.prepare("UPDATE sanctions_meta SET value = '2000-01-01T00:00:00.000Z' WHERE key LIKE 'checked_%'").run();
    seen.length = 0;
    expect((await syncStep(DB, TUESDAY)).action).toBe("idle");
    expect((await syncStep(DB, THURSDAY)).action).toBe("idle");
    expect((await syncStep(DB, SATURDAY)).action).toBe("idle");
    expect(seen).toEqual([]);

    const mon = await syncStep(DB, MONDAY);
    expect(mon.source).toBe("OFAC");
    expect(["started", "skipped_unchanged"]).toContain(mon.action);
    if (mon.action === "started") {
      const finished = await syncSteps(DB, 200, MONDAY);
      expect(finished.some((s) => s.action === "synced" && s.source === "OFAC") || finished[finished.length - 1].action === "idle").toBe(true);
    }

    await DB.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_job'").run();
    await DB.prepare("UPDATE sanctions_meta SET value = '2000-01-01T00:00:00.000Z' WHERE key = 'checked_EU'").run();
    const wed = await syncStep(DB, WEDNESDAY);
    expect(wed.source).toBe("EU");
    expect(["started", "skipped_unchanged"]).toContain(wed.action);
    if (wed.action === "started") await syncSteps(DB, 200, WEDNESDAY);

    await DB.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_job'").run();
    await DB.prepare("UPDATE sanctions_meta SET value = '2000-01-01T00:00:00.000Z' WHERE key = 'checked_UK'").run();
    const fri = await syncStep(DB, FRIDAY);
    expect(fri.source).toBe("UK");
    expect(["started", "skipped_unchanged"]).toContain(fri.action);
    if (fri.action === "started") await syncSteps(DB, 200, FRIDAY);
  });

  it("ao atingir MAX_DAILY_D1_WRITES pausa sem erro e retoma no dia UTC seguinte", async () => {
    FILES.sdn = [
      `306,"BANCO NACIONAL DE CUBA",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"a.k.a. 'BNC'."`,
      '2674,"ABBAS, Abu","individual","SDGT","Director of PALESTINE LIBERATION FRONT",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"DOB 10 Dec 1948; nationality Palestinian."',
      '4238,"MAR AZUL","vessel","CUBA",-0- ,"CL2192","Tug",-0- ,"212","Cuba","Samir de Navegacion S.A.",-0- ',
      '15432,"EP-GOL BUDGET","aircraft","SDGT",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Aircraft Model IL-76TD."',
      '9639,"AEROCARIBBEAN AIRLINES BUDGET",-0- ,"CUBA] [RUSSIA-EO14024",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ',
      '8888,"BUDGET CAP ENTITY","entity","CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Budget resume test."',
      "\x1a",
      "",
    ].join("\r\n");
    fixtureGen++;
    await DB.prepare("DELETE FROM sanctions_meta WHERE key = 'sync_job'").run();
    await DB.prepare("UPDATE sanctions_meta SET value = '2000-01-01T00:00:00.000Z' WHERE key = 'checked_OFAC'").run();
    await DB.prepare("DELETE FROM sanctions_meta WHERE key LIKE 'daily_writes_%'").run();

    const opts = { maxDailyWrites: 12 };
    const mondaySteps = await syncSteps(DB, 80, MONDAY, opts);
    expect(mondaySteps.some((s) => s.action === "paused_budget")).toBe(true);
    expect(mondaySteps.every((s) => s.action !== "error")).toBe(true);
    const job = await DB.prepare("SELECT value FROM sanctions_meta WHERE key = 'sync_job'").first<{ value: string }>();
    expect(job?.value).toBeTruthy();
    const daily = await DB.prepare("SELECT value FROM sanctions_meta WHERE key = 'daily_writes_2026-12-21'").first<{ value: string }>();
    expect(Number(daily?.value ?? "0")).toBeLessThanOrEqual(12);

    const tuesdayResume = await syncSteps(DB, 80, TUESDAY, opts);
    expect(tuesdayResume.every((s) => s.action !== "error")).toBe(true);
    const wedResume = await syncSteps(DB, 80, "2026-12-23T08:00:00.000Z", opts);
    const thuResume = await syncSteps(DB, 80, THURSDAY, opts);
    const friResume = await syncSteps(DB, 80, FRIDAY, opts);
    const all = [...tuesdayResume, ...wedResume, ...thuResume, ...friResume];
    const done = await DB.prepare("SELECT value FROM sanctions_meta WHERE key = 'sync_job'").first();
    if (done) {
      const sat = await syncSteps(DB, 80, SATURDAY, opts);
      all.push(...sat);
    }
    expect(all.every((s) => s.action !== "error")).toBe(true);
    const added = await DB.prepare("SELECT primary_name FROM sanctions_entities WHERE id = 'OFAC:8888'").first<{ primary_name: string }>();
    expect(added?.primary_name).toBe("BUDGET CAP ENTITY");
    const leftover = await DB.prepare("SELECT value FROM sanctions_meta WHERE key = 'sync_job'").first();
    expect(leftover).toBeNull();

    FILES.sdn = OFAC_SDN;
    fixtureGen++;
    await DB.prepare("UPDATE sanctions_meta SET value = '2000-01-01T00:00:00.000Z' WHERE key = 'checked_OFAC'").run();
    await syncSteps(DB, 200, MONDAY);
  });
});

describe("screening (FTS5 + similaridade)", () => {
  it("correspondência exata -> critical/block", async () => {
    const r = await screenName(DB, { name: "Banco Nacional de Cuba" });
    expect(r.matched).toBe(true);
    expect(r.risk_level).toBe("critical");
    expect(r.verdict).toBe("block");
    expect(r.matches[0].id).toBe("OFAC:306");
    expect(r.matches[0].score).toBe(1);
  });
  it("alias -> match", async () => {
    const r = await screenName(DB, { name: "National Bank of Cuba" });
    expect(r.matches.some((m) => m.id === "OFAC:306")).toBe(true);
  });
  it("fuzzy com ordem invertida e pequena gralha", async () => {
    const r = await screenName(DB, { name: "Abu Abas" });
    expect(r.matches.some((m) => m.id === "OFAC:2674")).toBe(true);
    const u = await screenName(DB, { name: "Oudai Saddam Hussein Al-Tikriti" });
    expect(u.matches.some((m) => m.id === "EU:23")).toBe(true);
  });
  it("nome limpo -> clear", async () => {
    const r = await screenName(DB, { name: "Padaria Central de Leiria Lda" });
    expect(r.matched).toBe(false);
    expect(r.risk_level).toBe("none");
    expect(r.verdict).toBe("clear");
  });
  it("filtros source e type", async () => {
    const r = await screenName(DB, { name: "Banco Nacional de Cuba", source: "UK" });
    expect(r.matched).toBe(false);
    const v = await screenName(DB, { name: "Petrel 8", type: "vessel" });
    expect(v.matches[0]?.id).toBe("UK:DPR0075");
  });
  it("getEntity encontra e devolve found=false para inexistente", async () => {
    expect((await getEntity(DB, "EU:13") as any).found).toBe(true);
    expect((await getEntity(DB, "EU:999999") as any).found).toBe(false);
  });
});

describe("rotas gratuitas", () => {
  it("GET /health -> 200 com contagens por fonte", async () => {
    const res = await call("/health");
    expect(res.status).toBe(200);
    const j: any = await res.json();
    expect(j.ok).toBe(true);
    expect(j.name).toBe("sanctions-screen");
    expect(j.counts).toMatchObject({ OFAC: 5, EU: 3, UK: 3, total: 11 });
    expect(j.last_synced_at).toBeTruthy();
    expect(j.paymentsConfigured).toBe(true);
    expect(j.testnet).toBe(false);
  });
  it("GET /openapi.json -> 3.1 com contacto e x-payment-info", async () => {
    const j: any = await (await call("/openapi.json")).json();
    expect(j.openapi).toBe("3.1.0");
    expect(j.info.contact.email).toBe("info@holdingbiz.com");
    expect(j.servers[0].url).toBe("https://sanctions-screen.kiguary.workers.dev");
    expect(j.paths["/v1/screen"].get["x-payment-info"].price).toBe("0.01");
    expect(j.paths["/v1/entity/{id}"].get["x-payment-info"].price).toBe("0.005");
    expect(j.paths["/v1/batch"].post["x-payment-info"].price).toBe("0.04");
    for (const p of [j.paths["/v1/screen"].get, j.paths["/v1/entity/{id}"].get, j.paths["/v1/batch"].post]) {
      expect(p["x-payment-info"].protocols).toContain("mpp");
      expect(p["x-payment-info"].offers[0].method).toBe("tempo");
    }
  });
  it("GET /.well-known/mcp-registry-auth -> 200", async () => {
    const res = await call("/.well-known/mcp-registry-auth");
    expect(res.status).toBe(200);
    expect((await res.text()).trim()).toMatch(/^v=MCPv1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
  });
  it("GET /v1/lists -> 3 listas com licenças", async () => {
    const j: any = await (await call("/v1/lists")).json();
    expect(j.lists.map((l: any) => l.source)).toEqual(["OFAC", "EU", "UK"]);
    expect(j.lists[1].license).toBe("CC BY 4.0");
    expect(j.lists[2].license).toContain("Open Government Licence");
    expect(JSON.stringify(j.lists)).not.toContain("OpenSanctions");
  });
});

describe("HTTP 402 MPP", () => {
  it("GET /v1/screen?name= -> 402 (0.01 USD)", () => expect402("/v1/screen?name=Banco%20Nacional%20de%20Cuba", "10000"));
  it("GET /v1/screen (probe) -> 402", () => expect402("/v1/screen", "10000"));
  it("GET /v1/entity/{id} -> 402 (0.005 USD)", () => expect402("/v1/entity/OFAC:306", "5000"));
  it("GET /v1/entity (probe) -> 402", () => expect402("/v1/entity", "5000"));
  it("POST /v1/batch -> 402 (0.04 USD)", () =>
    expect402("/v1/batch", "40000", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ names: ["Abu Abbas"] }) }));
  it("POST /v1/batch (probe sem corpo) -> 402", () => expect402("/v1/batch", "40000", { method: "POST" }));
});

describe("validação de inputs (400 sem cobrar)", () => {
  const bad = [
    "/v1/screen?name=",
    "/v1/screen?name=a",
    "/v1/screen?country=CU",
    "/v1/screen?name=Abu%20Abbas&source=UN",
    "/v1/screen?name=Abu%20Abbas&type=robot",
    "/v1/screen?name=Abu%20Abbas&threshold=0.1",
    "/v1/screen?name=Abu%20Abbas&threshold=abc",
    "/v1/screen?name=" + "a".repeat(201),
    "/v1/entity/UN:123",
    "/v1/entity/OFAC:abc",
  ];
  for (const p of bad) {
    it(`GET ${p.slice(0, 60)} -> 400 sem desafio`, async () => {
      const res = await call(p);
      expect(res.status).toBe(400);
      expect(res.headers.get("www-authenticate")).toBeNull();
    });
  }
  const post = (body: string) => call("/v1/batch", { method: "POST", headers: { "content-type": "application/json" }, body });
  it("POST /v1/batch names vazio -> 400", async () => expect((await post(JSON.stringify({ names: [] }))).status).toBe(400));
  it("POST /v1/batch JSON inválido -> 400", async () => expect((await post("{nope")).status).toBe(400));
  it("POST /v1/batch com mais de 10 nomes -> 400", async () => {
    expect((await post(JSON.stringify({ names: Array.from({ length: 11 }, (_, i) => "name " + i) }))).status).toBe(400);
  });
  it("POST /v1/batch com source inválido -> 400", async () => {
    expect((await post(JSON.stringify({ names: [{ name: "Abu Abbas", source: "UN" }] }))).status).toBe(400);
  });
});

describe("MCP /mcp", () => {
  it("tools/list devolve as 4 tools", async () => {
    const { body } = await mcp("tools/list");
    const names = body.result.tools.map((t: any) => t.name).sort();
    expect(names).toEqual(["get_sanctioned_entity", "list_sanctions_sources", "screen_batch", "screen_name"]);
  });
  it("list_sanctions_sources é grátis", async () => {
    const { body } = await mcp("tools/call", { name: "list_sanctions_sources", arguments: {} });
    const payload = JSON.parse(body.result.content[0].text);
    expect(payload.ok).toBe(true);
    expect(payload.lists.length).toBe(3);
  });
  it("screen_name sem pagamento -> -32042", async () => {
    const { body } = await mcp("tools/call", { name: "screen_name", arguments: { name: "Abu Abbas" } });
    expect(body.error?.code).toBe(-32042);
  });
  it("screen_name inválido -> isError sem cobrar", async () => {
    const { body } = await mcp("tools/call", { name: "screen_name", arguments: { name: "x" } });
    expect(body.result?.isError).toBe(true);
    expect(body.error).toBeUndefined();
  });
  it("get_sanctioned_entity id inválido -> isError", async () => {
    const { body } = await mcp("tools/call", { name: "get_sanctioned_entity", arguments: { id: "UN:1" } });
    expect(body.result?.isError).toBe(true);
  });
});
