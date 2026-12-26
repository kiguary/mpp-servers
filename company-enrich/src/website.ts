import {
  FETCH_TIMEOUT_MS,
  HTML_BYTE_CAP,
  MAX_REDIRECTS,
  PROBE_TIMEOUT_MS,
  TEXT_BYTE_CAP,
  USER_AGENT,
  drain,
  readCappedBytes,
  type SubrequestBudget,
} from "./budget";
import { extractHtmlIntel, type HtmlIntel } from "./html";
import { isBlockedHostname, isValidDnsHostname, resolveSafeRedirect } from "./normalize";
import { AI_CRAWLERS } from "./signals";

export type WebsiteIntel = {
  requested_url: string;
  final_url: string | null;
  http_status: number | null;
  redirect_count: number;
  https_enforced: boolean;
  reachable: boolean;
  html: HtmlIntel | null;
  discovery: DiscoveryIntel;
  error: string | null;
};

export type DiscoveryIntel = {
  llms_txt: { present: boolean; url: string | null; title: string | null; snippet: string | null };
  robots_txt: {
    present: boolean;
    sitemaps: string[];
    ai_crawlers: Record<string, "allow" | "disallow" | "unspecified">;
  };
  sitemap_xml: { present: boolean; url: string | null };
  security_txt: { present: boolean; url: string | null };
};

const EMPTY_DISCOVERY: DiscoveryIntel = {
  llms_txt: { present: false, url: null, title: null, snippet: null },
  robots_txt: {
    present: false,
    sitemaps: [],
    ai_crawlers: { GPTBot: "unspecified", ClaudeBot: "unspecified", PerplexityBot: "unspecified", "Google-Extended": "unspecified" },
  },
  sitemap_xml: { present: false, url: null },
  security_txt: { present: false, url: null },
};

function hostAllowed(url: string): boolean {
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const host = u.hostname.toLowerCase();
    if (isBlockedHostname(host)) return false;
    const bare = host.startsWith("www.") ? host.slice(4) : host;
    return isValidDnsHostname(bare) || isValidDnsHostname(host);
  } catch {
    return false;
  }
}

async function fetchManual(url: string, budget: SubrequestBudget, timeoutMs: number, method: "GET" | "HEAD" = "GET"): Promise<Response | null> {
  if (!hostAllowed(url)) return null;
  if (!budget.tryTake()) return null;
  try {
    return await fetch(url, {
      method,
      redirect: "manual",
      headers: { "user-agent": USER_AGENT, accept: method === "HEAD" ? "*/*" : "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8" },
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch {
    return null;
  }
}

export async function fetchFollowingSafeRedirects(
  startUrl: string,
  budget: SubrequestBudget,
  timeoutMs: number,
): Promise<{ response: Response | null; finalUrl: string | null; redirectCount: number; error: string | null; httpsEnforced: boolean }> {
  let current = startUrl;
  let redirectCount = 0;
  let sawHttp = startUrl.startsWith("http://");
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const res = await fetchManual(current, budget, timeoutMs, "GET");
    if (!res) return { response: null, finalUrl: current, redirectCount, error: "fetch_failed_or_blocked", httpsEnforced: false };
    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      await drain(res);
      const next = resolveSafeRedirect(current, loc);
      if (!next.ok) return { response: null, finalUrl: current, redirectCount, error: next.error, httpsEnforced: false };
      if (!hostAllowed(next.url)) {
        return { response: null, finalUrl: current, redirectCount, error: "Redirect to a private or blocked host was blocked.", httpsEnforced: false };
      }
      redirectCount++;
      current = next.url;
      if (current.startsWith("http://")) sawHttp = true;
      continue;
    }
    const httpsEnforced = current.startsWith("https://") && !sawHttp;
    return { response: res, finalUrl: current, redirectCount, error: null, httpsEnforced };
  }
  return { response: null, finalUrl: current, redirectCount, error: "too_many_redirects", httpsEnforced: false };
}

async function fetchHomepage(domain: string, budget: SubrequestBudget): Promise<{
  response: Response | null;
  requested: string;
  finalUrl: string | null;
  redirectCount: number;
  httpsEnforced: boolean;
  error: string | null;
}> {
  const apex = `https://${domain}/`;
  const first = await fetchFollowingSafeRedirects(apex, budget, FETCH_TIMEOUT_MS);
  if (first.response && first.response.status < 500) {
    return { response: first.response, requested: apex, finalUrl: first.finalUrl, redirectCount: first.redirectCount, httpsEnforced: first.httpsEnforced, error: first.error };
  }
  if (first.response) await drain(first.response);
  const www = `https://www.${domain}/`;
  const second = await fetchFollowingSafeRedirects(www, budget, FETCH_TIMEOUT_MS);
  return {
    response: second.response,
    requested: second.response ? www : apex,
    finalUrl: second.finalUrl ?? first.finalUrl,
    redirectCount: first.redirectCount + second.redirectCount,
    httpsEnforced: second.httpsEnforced || first.httpsEnforced,
    error: second.response ? second.error : first.error ?? second.error,
  };
}

export function parseRobotsTxt(text: string): DiscoveryIntel["robots_txt"] {
  const sitemaps: string[] = [];
  const groups: { agents: string[]; allows: string[]; disallows: string[] }[] = [];
  let current: { agents: string[]; allows: string[]; disallows: string[] } | null = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    if (!line) continue;
    const idx = line.indexOf(":");
    if (idx < 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (key === "sitemap" && value) {
      if (sitemaps.length < 10 && !sitemaps.includes(value)) sitemaps.push(value);
      continue;
    }
    if (key === "user-agent") {
      if (!current || current.allows.length || current.disallows.length) {
        current = { agents: [value], allows: [], disallows: [] };
        groups.push(current);
      } else {
        current.agents.push(value);
      }
      continue;
    }
    if (!current) continue;
    if (key === "allow") current.allows.push(value);
    if (key === "disallow") current.disallows.push(value);
  }

  const ai: Record<string, "allow" | "disallow" | "unspecified"> = {};
  for (const bot of AI_CRAWLERS) {
    const specific = groups.filter((g) => g.agents.some((a) => a.toLowerCase() === bot.toLowerCase()));
    const star = groups.filter((g) => g.agents.some((a) => a === "*"));
    const chosen = specific.length ? specific : star;
    if (!chosen.length) {
      ai[bot] = "unspecified";
      continue;
    }
    const disallowAll = chosen.some((g) => g.disallows.some((d) => d === "/" || d === "/*"));
    const allowAll = chosen.some((g) => g.allows.some((d) => d === "/" || d === "/*") || (g.disallows.length === 0 && g.allows.length === 0));
    ai[bot] = disallowAll && !allowAll ? "disallow" : "allow";
  }
  return { present: true, sitemaps, ai_crawlers: ai };
}

async function probeText(url: string, budget: SubrequestBudget): Promise<{ status: number; contentType: string; text: string } | null> {
  const res = await fetchManual(url, budget, PROBE_TIMEOUT_MS, "GET");
  if (!res) return null;
  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get("location");
    await drain(res);
    const next = resolveSafeRedirect(url, loc);
    if (!next.ok || !hostAllowed(next.url)) return { status: res.status, contentType: "", text: "" };
    const followed = await fetchManual(next.url, budget, PROBE_TIMEOUT_MS, "GET");
    if (!followed) return null;
    const ct = followed.headers.get("content-type") ?? "";
    const { bytes } = await readCappedBytes(followed.body, TEXT_BYTE_CAP);
    return { status: followed.status, contentType: ct, text: new TextDecoder().decode(bytes) };
  }
  const ct = res.headers.get("content-type") ?? "";
  const { bytes } = await readCappedBytes(res.body, TEXT_BYTE_CAP);
  return { status: res.status, contentType: ct, text: new TextDecoder().decode(bytes) };
}

export async function probeDiscovery(origin: string, budget: SubrequestBudget, enabled: boolean): Promise<DiscoveryIntel> {
  if (!enabled) return EMPTY_DISCOVERY;
  const discovery: DiscoveryIntel = structuredClone(EMPTY_DISCOVERY);

  const [llms, robots, security] = await Promise.all([
    probeText(origin + "/llms.txt", budget),
    probeText(origin + "/robots.txt", budget),
    probeText(origin + "/.well-known/security.txt", budget),
  ]);

  if (llms && llms.status === 200 && /text\/(plain|markdown)|application\/octet-stream/i.test(llms.contentType || "text/plain")) {
    const snippet = llms.text.trim().slice(0, 300);
    const titleLine = llms.text.split(/\r?\n/).find((l) => l.trim()) ?? "";
    discovery.llms_txt = {
      present: true,
      url: origin + "/llms.txt",
      title: titleLine.replace(/^#\s*/, "").slice(0, 120) || null,
      snippet,
    };
  }

  if (robots && robots.status === 200) {
    discovery.robots_txt = parseRobotsTxt(robots.text);
  }

  if (discovery.robots_txt.sitemaps.length > 0) {
    discovery.sitemap_xml = { present: true, url: discovery.robots_txt.sitemaps[0] };
  } else {
    const sitemap = await probeText(origin + "/sitemap.xml", budget);
    if (sitemap && sitemap.status === 200) {
      discovery.sitemap_xml = { present: true, url: origin + "/sitemap.xml" };
    }
  }

  if (security && security.status === 200 && security.text.trim().length > 0) {
    discovery.security_txt = { present: true, url: origin + "/.well-known/security.txt" };
  }
  return discovery;
}

export async function collectWebsiteIntel(domain: string, budget: SubrequestBudget, opts: { discovery: boolean; parseHtml: boolean }): Promise<WebsiteIntel> {
  const home = await fetchHomepage(domain, budget);
  const origin = (() => {
    try {
      return home.finalUrl ? new URL(home.finalUrl).origin : `https://${domain}`;
    } catch {
      return `https://${domain}`;
    }
  })();

  let html: HtmlIntel | null = null;
  if (home.response && opts.parseHtml) {
    const ct = home.response.headers.get("content-type") ?? "";
    if (!ct || /html|xml|text\/plain/i.test(ct) || home.response.status === 200) {
      html = await extractHtmlIntel(home.response, home.finalUrl ?? home.requested);
    } else {
      await drain(home.response);
    }
  } else if (home.response) {
    await drain(home.response);
  }

  const discovery = await probeDiscovery(origin, budget, opts.discovery);
  return {
    requested_url: home.requested,
    final_url: home.finalUrl,
    http_status: home.response?.status ?? null,
    redirect_count: home.redirectCount,
    https_enforced: home.httpsEnforced,
    reachable: !!home.response && home.response.status > 0 && home.response.status < 500,
    html,
    discovery,
    error: home.error,
  };
}

export { HTML_BYTE_CAP };
