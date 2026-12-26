// Teste real leve de lógica contra api.ted.europa.eu (sem pagamentos, sem deploy).
import assert from "node:assert/strict";
import { buildSearch, getNotice, searchTenders } from "../src/lib.ts";

let failures = 0;
async function step(name: string, fn: () => Promise<void>) {
  try {
    await fn();
    console.log("PASS " + name);
  } catch (e: any) {
    failures++;
    console.error("FAIL " + name + " :: " + (e?.stack ?? e));
  }
}

let firstId = "";
await step("pesquisa real country=PT&days=30&limit=3", async () => {
  const b = buildSearch({ country: "PT", days: "30", limit: "3" });
  assert.ok(b.ok);
  if (!b.ok) return;
  console.log("  ted_query:", b.value.query);
  const t0 = Date.now();
  const out = await searchTenders(b.value);
  console.log(`  ${Date.now() - t0} ms, total_count=${out.total_count}, devolvidos=${out.results.length}`);
  assert.equal(out.ok, true);
  assert.ok(out.total_count > 0, "esperava concursos em PT nos últimos 30 dias");
  assert.equal(out.results.length, 3);
  for (const r of out.results) {
    assert.match(r.publication_number, /^\d+-\d{4}$/);
    assert.equal(r.buyer_country, "PRT");
    assert.ok(r.title && r.title.length > 5, "título em falta");
    assert.ok(r.buyer_name, "buyer_name em falta");
    assert.match(r.publication_date ?? "", /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(r.ted_url.startsWith("https://ted.europa.eu/"));
    console.log("  -", r.publication_number, "|", r.publication_date, "|", r.notice_type, "| prazo", r.deadline_date, "|", r.estimated_value, r.currency, r.value_type, "|", (r.title ?? "").slice(0, 90));
  }
  const dates = out.results.map((r) => r.publication_date ?? "");
  assert.deepEqual(dates, [...dates].sort().reverse(), "resultados não estão do mais recente para o mais antigo");
  firstId = out.results[0].publication_number;
});

await step("lookup real do publication_number devolvido", async () => {
  assert.ok(firstId);
  const t0 = Date.now();
  const r = await getNotice(firstId);
  console.log(`  ${Date.now() - t0} ms`);
  assert.equal(r.found, true);
  if (!r.found) return;
  assert.equal(r.notice.publication_number, firstId);
  console.log("  ", JSON.stringify({
    publication_number: r.notice.publication_number,
    buyer_name: r.notice.buyer_name,
    procedure_type: r.notice.procedure_type,
    contract_nature: r.notice.contract_nature,
    deadline_date: r.notice.deadline_date,
    deadline_time: r.notice.deadline_time,
    cpv_codes: r.notice.cpv_codes,
    estimated_value: r.notice.estimated_value,
    currency: r.notice.currency,
    buyer_email: r.notice.buyer_email,
    document_urls: r.notice.document_urls.slice(0, 2),
    description: (r.notice.description ?? "").slice(0, 140),
    ted_url: r.notice.ted_url,
  }));
});

await step("pesquisa real com keyword + cpv (ES, software, 72000000, 30 dias)", async () => {
  const b = buildSearch({ country: "ES", keyword: "software", cpv: "72000000", days: 30, limit: 2 });
  assert.ok(b.ok);
  if (!b.ok) return;
  console.log("  ted_query:", b.value.query);
  const out = await searchTenders(b.value);
  console.log(`  total_count=${out.total_count}, devolvidos=${out.results.length}`);
  for (const r of out.results) console.log("  -", r.publication_number, r.buyer_country, r.cpv_codes.join(","), "|", (r.title ?? "").slice(0, 90));
  assert.ok(out.results.every((r) => r.buyer_country === "ESP"));
});

await step("publication_number inexistente -> found:false", async () => {
  const r = await getNotice("99999999-2026");
  assert.equal(r.found, false);
});

console.log(failures ? `${failures} falha(s)` : "test:logic 4/4 OK");
process.exit(failures ? 1 : 0);
