import { CONCURRENCY, FETCH_TIMEOUT_MS, USER_AGENT, mapPool, type SubrequestBudget } from "./budget";
import { DNS_PROVIDERS, EMAIL_PROVIDERS, SAAS_TXT_SIGNATURES } from "./signals";

export const DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";

export type DohAnswer = { name: string; type: number; data: string };
export type DohResult = { ok: boolean; status: number; answers: string[]; error?: string };

export type EmailInfraReport = {
  domain: string;
  accepts_email: boolean;
  mx: { priority: number; host: string }[];
  email_provider: { id: string; name: string } | null;
  email_providers: { id: string; name: string }[];
  dns_provider: { id: string; name: string } | null;
  nameservers: string[];
  a: string[];
  aaaa: string[];
  caa: string[];
  txt: string[];
  spf: {
    present: boolean;
    record: string | null;
    policy: "strict" | "softfail" | "neutral" | "unsafe" | "unknown" | null;
    includes: string[];
  };
  dmarc: {
    present: boolean;
    record: string | null;
    policy: "reject" | "quarantine" | "none" | null;
    rua_present: boolean;
    pct: number | null;
  };
  mta_sts: { present: boolean; record: string | null };
  bimi: { present: boolean; record: string | null };
  caa_present: boolean;
  saas_stack: { id: string; name: string; evidence: string }[];
  email_security_score: number;
  email_security_grade: "A" | "B" | "C" | "D" | "F";
  findings: string[];
  truncated: boolean;
};

const TYPE_NUM: Record<string, number> = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

function stripTxt(data: string): string {
  let s = data.trim();
  if (s.startsWith('"') && s.endsWith('"')) s = s.slice(1, -1);
  return s.replace(/"\s+"/g, "").replace(/\\"/g, '"');
}

function mxHost(data: string): { priority: number; host: string } | null {
  const m = /^(\d+)\s+(\S+)$/.exec(data.trim());
  if (!m) return { priority: 0, host: data.trim().replace(/\.$/, "").toLowerCase() };
  return { priority: Number(m[1]), host: m[2].replace(/\.$/, "").toLowerCase() };
}

export async function dohQuery(name: string, type: string, budget: SubrequestBudget, timeoutMs = FETCH_TIMEOUT_MS): Promise<DohResult> {
  if (!budget.tryTake()) return { ok: false, status: 0, answers: [], error: "subrequest_budget_exhausted" };
  const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  try {
    const res = await fetch(url, {
      headers: { accept: "application/dns-json", "user-agent": USER_AGENT },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return { ok: false, status: res.status, answers: [], error: `doh_http_${res.status}` };
    const body = (await res.json()) as { Status?: number; Answer?: DohAnswer[] };
    const want = TYPE_NUM[type.toUpperCase()];
    const answers = (body.Answer ?? [])
      .filter((a) => (want ? a.type === want || a.type === 5 : true))
      .map((a) => (type.toUpperCase() === "TXT" ? stripTxt(a.data) : a.data));
    return { ok: (body.Status ?? 0) === 0 || answers.length > 0, status: body.Status ?? 0, answers };
  } catch (e) {
    const msg = e instanceof Error ? e.name : "error";
    return { ok: false, status: 0, answers: [], error: msg === "TimeoutError" || msg === "AbortError" ? "timeout" : "fetch_error" };
  }
}

function detectEmailProviders(mxHosts: string[]): { id: string; name: string }[] {
  const found: { id: string; name: string }[] = [];
  for (const p of EMAIL_PROVIDERS) {
    if (mxHosts.some((h) => p.mx_includes.some((sig) => h.includes(sig)))) found.push({ id: p.id, name: p.name });
  }
  return found;
}

function detectDnsProvider(ns: string[]): { id: string; name: string } | null {
  const hosts = ns.map((n) => n.replace(/\.$/, "").toLowerCase());
  for (const p of DNS_PROVIDERS) {
    if (hosts.some((h) => p.ns_includes.some((sig) => h.includes(sig)))) return { id: p.id, name: p.name };
  }
  return null;
}

export function parseSpf(txt: string[]): EmailInfraReport["spf"] {
  const record = txt.find((t) => /^v=spf1\b/i.test(t)) ?? null;
  if (!record) return { present: false, record: null, policy: null, includes: [] };
  const includes = [...record.matchAll(/\binclude:([^\s]+)/gi)].map((m) => m[1].toLowerCase());
  let policy: EmailInfraReport["spf"]["policy"] = "unknown";
  if (/(?:^|\s)-all\b/i.test(record)) policy = "strict";
  else if (/(?:^|\s)~all\b/i.test(record)) policy = "softfail";
  else if (/(?:^|\s)\?all\b/i.test(record)) policy = "neutral";
  else if (/(?:^|\s)\+all\b/i.test(record) || /(?:^|\s)all\b/i.test(record)) policy = "unsafe";
  return { present: true, record, policy, includes };
}

export function parseDmarc(txt: string[]): EmailInfraReport["dmarc"] {
  const record = txt.find((t) => /^v=DMARC1\b/i.test(t)) ?? null;
  if (!record) return { present: false, record: null, policy: null, rua_present: false, pct: null };
  const p = /(?:^|;)\s*p\s*=\s*(none|quarantine|reject)/i.exec(record);
  const pctM = /(?:^|;)\s*pct\s*=\s*(\d{1,3})/i.exec(record);
  const policy = (p?.[1]?.toLowerCase() as "none" | "quarantine" | "reject" | undefined) ?? null;
  return {
    present: true,
    record,
    policy,
    rua_present: /(?:^|;)\s*rua\s*=/i.test(record),
    pct: pctM ? Math.max(0, Math.min(100, Number(pctM[1]))) : 100,
  };
}

export function detectSaas(txt: string[], spfIncludes: string[]): EmailInfraReport["saas_stack"] {
  const blob = txt.join("\n").toLowerCase();
  const includes = spfIncludes.map((s) => s.toLowerCase());
  const out: EmailInfraReport["saas_stack"] = [];
  const seen = new Set<string>();
  for (const sig of SAAS_TXT_SIGNATURES) {
    const txtHit = (sig.txt_includes ?? []).find((n) => blob.includes(n.toLowerCase()));
    const spfHit = (sig.spf_includes ?? []).find((n) => includes.some((i) => i.includes(n.toLowerCase())) || blob.includes("include:" + n.toLowerCase()));
    if (txtHit || spfHit) {
      if (seen.has(sig.id)) continue;
      seen.add(sig.id);
      out.push({ id: sig.id, name: sig.name, evidence: txtHit ? `txt:${txtHit}` : `spf:${spfHit}` });
    }
  }
  return out;
}

export function scoreEmailSecurity(r: Omit<EmailInfraReport, "email_security_score" | "email_security_grade" | "findings">): {
  score: number;
  grade: EmailInfraReport["email_security_grade"];
  findings: string[];
} {
  let score = 0;
  const findings: string[] = [];
  if (r.accepts_email) {
    score += 15;
  } else {
    findings.push("No MX records: the domain does not appear to accept email.");
  }
  if (r.spf.present) {
    score += 15;
    if (r.spf.policy === "strict") score += 15;
    else if (r.spf.policy === "softfail") {
      score += 8;
      findings.push("SPF uses ~all (softfail) rather than -all.");
    } else if (r.spf.policy === "neutral") {
      score += 3;
      findings.push("SPF uses ?all (neutral).");
    } else if (r.spf.policy === "unsafe") {
      findings.push("SPF uses +all or bare all, which authorizes any sender.");
    } else {
      findings.push("SPF record is present but the all-mechanism policy is unclear.");
    }
  } else {
    findings.push("No SPF record published.");
  }
  if (r.dmarc.present) {
    score += 15;
    if (r.dmarc.policy === "reject") score += 20;
    else if (r.dmarc.policy === "quarantine") {
      score += 12;
      findings.push("DMARC policy is quarantine, not reject.");
    } else if (r.dmarc.policy === "none") {
      score += 4;
      findings.push("DMARC policy is none (monitor only).");
    }
    if (r.dmarc.rua_present) score += 5;
    else findings.push("DMARC has no rua aggregate reporting address.");
    if (r.dmarc.pct != null && r.dmarc.pct < 100) findings.push(`DMARC pct=${r.dmarc.pct} applies the policy to only part of the mail.`);
  } else {
    findings.push("No DMARC record at _dmarc." + r.domain + ".");
  }
  if (r.mta_sts.present) score += 8;
  else findings.push("No MTA-STS TXT record at _mta-sts." + r.domain + ".");
  if (r.bimi.present) score += 4;
  if (r.caa_present) score += 3;
  else findings.push("No CAA records: any public CA may issue certificates.");
  score = Math.max(0, Math.min(100, score));
  const grade: EmailInfraReport["email_security_grade"] = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { score, grade, findings };
}

export type DnsQueryPlan = "full" | "batch";

export async function lookupEmailInfra(domain: string, budget: SubrequestBudget, plan: DnsQueryPlan = "full"): Promise<EmailInfraReport> {
  const queries: { key: string; name: string; type: string }[] =
    plan === "full"
      ? [
          { key: "mx", name: domain, type: "MX" },
          { key: "txt", name: domain, type: "TXT" },
          { key: "ns", name: domain, type: "NS" },
          { key: "a", name: domain, type: "A" },
          { key: "aaaa", name: domain, type: "AAAA" },
          { key: "caa", name: domain, type: "CAA" },
          { key: "dmarc", name: `_dmarc.${domain}`, type: "TXT" },
          { key: "mta", name: `_mta-sts.${domain}`, type: "TXT" },
          { key: "bimi", name: `default._bimi.${domain}`, type: "TXT" },
        ]
      : [
          { key: "mx", name: domain, type: "MX" },
          { key: "txt", name: domain, type: "TXT" },
        ];

  const results = await mapPool(queries, CONCURRENCY, async (q) => ({ key: q.key, result: await dohQuery(q.name, q.type, budget) }));
  const byKey = Object.fromEntries(results.map((r) => [r.key, r.result])) as Record<string, DohResult>;
  const truncated = results.some((r) => r.result.error === "subrequest_budget_exhausted") || plan === "batch";

  const mx = (byKey.mx?.answers ?? []).map(mxHost).filter((x): x is { priority: number; host: string } => !!x);
  mx.sort((a, b) => a.priority - b.priority);
  const txt = byKey.txt?.answers ?? [];
  const ns = (byKey.ns?.answers ?? []).map((n) => n.replace(/\.$/, "").toLowerCase());
  const spf = parseSpf(txt);
  const dmarc = parseDmarc(byKey.dmarc?.answers ?? []);
  const mtaRecord = (byKey.mta?.answers ?? []).find((t) => /v=STSv1/i.test(t) || t.length > 0) ?? null;
  const bimiRecord = (byKey.bimi?.answers ?? []).find((t) => /v=BIMI1/i.test(t) || t.length > 0) ?? null;
  const providers = detectEmailProviders(mx.map((m) => m.host));

  const base: Omit<EmailInfraReport, "email_security_score" | "email_security_grade" | "findings"> = {
    domain,
    accepts_email: mx.length > 0,
    mx,
    email_provider: providers[0] ?? null,
    email_providers: providers,
    dns_provider: detectDnsProvider(ns),
    nameservers: ns,
    a: byKey.a?.answers ?? [],
    aaaa: byKey.aaaa?.answers ?? [],
    caa: byKey.caa?.answers ?? [],
    txt,
    spf,
    dmarc,
    mta_sts: { present: !!mtaRecord, record: mtaRecord },
    bimi: { present: !!bimiRecord, record: bimiRecord },
    caa_present: (byKey.caa?.answers ?? []).length > 0,
    saas_stack: detectSaas(txt, spf.includes),
    truncated,
  };
  const scored = scoreEmailSecurity(base);
  if (plan === "batch") {
    scored.findings.push("Batch mode queries MX and TXT only to stay within the Workers Free subrequest budget.");
  }
  return { ...base, email_security_score: scored.score, email_security_grade: scored.grade, findings: scored.findings };
}
