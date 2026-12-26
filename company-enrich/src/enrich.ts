import { BATCH_SUBREQUEST_BUDGET, SINGLE_SUBREQUEST_BUDGET, SubrequestBudget } from "./budget";
import { lookupEmailInfra, type EmailInfraReport } from "./dns";
import { companyNameFromIntel } from "./html";
import { lookupLei, type LeiRecord } from "./gleif";
import { domainBrand, type NormalizedDomain } from "./normalize";
import { collectWebsiteIntel, type WebsiteIntel } from "./website";

export const MAX_BATCH_EMAIL = 20;
export const MAX_BATCH_FULL = 10;

export type CompanyReport = {
  ok: true;
  domain: string;
  input: string;
  input_source: NormalizedDomain["source"];
  company_name: string | null;
  website: {
    requested_url: string;
    final_url: string | null;
    http_status: number | null;
    redirect_count: number;
    https_enforced: boolean;
    reachable: boolean;
    error: string | null;
  };
  identity: WebsiteIntel["html"] extends infer H ? (H extends null ? null : Omit<NonNullable<H>, "tech_stack" | "truncated" | "bytes_read">) | null : never;
  tech_stack: { id: string; name: string; evidence: string }[];
  html_truncated: boolean;
  html_bytes_read: number;
  discovery: WebsiteIntel["discovery"] | null;
  email_infra: EmailInfraReport;
  lei_record: LeiRecord | null;
  lei_query: string | null;
  upstream_errors: string[];
  subrequests: number;
  checked_at: string;
};

export async function enrichEmailInfra(normalized: NormalizedDomain): Promise<EmailInfraReport & { ok: true; subrequests: number; checked_at: string }> {
  const budget = new SubrequestBudget(SINGLE_SUBREQUEST_BUDGET);
  const email = await lookupEmailInfra(normalized.domain, budget, "full");
  return { ok: true, ...email, subrequests: budget.used, checked_at: new Date().toISOString() };
}

export async function enrichCompany(normalized: NormalizedDomain, includeLei: boolean): Promise<CompanyReport> {
  const budget = new SubrequestBudget(SINGLE_SUBREQUEST_BUDGET);
  const upstream_errors: string[] = [];

  const [website, email] = await Promise.all([
    collectWebsiteIntel(normalized.domain, budget, { discovery: true, parseHtml: true }),
    lookupEmailInfra(normalized.domain, budget, "full"),
  ]);

  if (website.error) upstream_errors.push("website:" + website.error);
  if (!website.reachable) upstream_errors.push("website:unreachable");

  const html = website.html;
  const company_name = companyNameFromIntel(html, normalized.domain);
  let lei_record: LeiRecord | null = null;
  let lei_query: string | null = null;
  if (includeLei) {
    const names = [
      html?.json_ld.find((o) => o.legalName)?.legalName,
      html?.json_ld.find((o) => o.name)?.name,
      html?.open_graph["og:site_name"],
      company_name,
      domainBrand(normalized.domain),
    ].filter((x): x is string => !!x);
    const lei = await lookupLei({ domain: normalized.domain, names, budget });
    lei_record = lei.record;
    lei_query = lei.queried;
    if (lei.error) upstream_errors.push("gleif:" + lei.error);
  }

  const identity = html
    ? {
        json_ld: html.json_ld,
        title: html.title,
        description: html.description,
        canonical: html.canonical,
        lang: html.lang,
        favicon: html.favicon,
        feeds: html.feeds,
        open_graph: html.open_graph,
        twitter: html.twitter,
        social: html.social,
        pages: html.pages,
        emails: html.emails,
        phones: html.phones,
        generator: html.generator,
      }
    : null;

  return {
    ok: true,
    domain: normalized.domain,
    input: normalized.input,
    input_source: normalized.source,
    company_name,
    website: {
      requested_url: website.requested_url,
      final_url: website.final_url,
      http_status: website.http_status,
      redirect_count: website.redirect_count,
      https_enforced: website.https_enforced,
      reachable: website.reachable,
      error: website.error,
    },
    identity,
    tech_stack: html?.tech_stack ?? [],
    html_truncated: html?.truncated ?? false,
    html_bytes_read: html?.bytes_read ?? 0,
    discovery: website.discovery,
    email_infra: email,
    lei_record,
    lei_query,
    upstream_errors,
    subrequests: budget.used,
    checked_at: new Date().toISOString(),
  };
}

export type BatchMode = "email-infra" | "full";

export async function enrichBatch(domains: NormalizedDomain[], mode: BatchMode) {
  const budget = new SubrequestBudget(BATCH_SUBREQUEST_BUDGET);
  const results: unknown[] = [];
  for (const item of domains) {
    if (budget.remaining <= 0) {
      results.push({ ok: false, domain: item.domain, error: "subrequest_budget_exhausted", skipped: true });
      continue;
    }
    if (mode === "email-infra") {
      const email = await lookupEmailInfra(item.domain, budget, "batch");
      results.push({ ok: true, domain: item.domain, input: item.input, email_infra: email });
    } else {
      const website = await collectWebsiteIntel(item.domain, budget, { discovery: false, parseHtml: true });
      const email = await lookupEmailInfra(item.domain, budget, "batch");
      results.push({
        ok: true,
        domain: item.domain,
        input: item.input,
        company_name: companyNameFromIntel(website.html, item.domain),
        website: {
          final_url: website.final_url,
          http_status: website.http_status,
          https_enforced: website.https_enforced,
          reachable: website.reachable,
        },
        social: website.html?.social ?? {},
        tech_stack: website.html?.tech_stack ?? [],
        email_infra: email,
        lei_record: null,
      });
    }
  }
  return {
    ok: true,
    mode,
    count: domains.length,
    results,
    subrequests: budget.used,
    subrequest_budget: BATCH_SUBREQUEST_BUDGET,
    checked_at: new Date().toISOString(),
  };
}
