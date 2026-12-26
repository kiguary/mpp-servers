import { HTML_BYTE_CAP, cappedStream } from "./budget";
import { PUBLIC_MAILBOXES, TECH_STACK_SIGNATURES } from "./signals";

export type JsonLdOrg = {
  type: string[];
  name: string | null;
  legalName: string | null;
  description: string | null;
  url: string | null;
  logo: string | null;
  sameAs: string[];
  foundingDate: string | null;
  numberOfEmployees: string | number | null;
  address: unknown;
  vatID: string | null;
  taxID: string | null;
  leiCode: string | null;
  contactPoint: unknown;
};

export type HtmlIntel = {
  json_ld: JsonLdOrg[];
  title: string | null;
  description: string | null;
  canonical: string | null;
  lang: string | null;
  favicon: string | null;
  feeds: string[];
  open_graph: Record<string, string>;
  twitter: Record<string, string>;
  social: Record<string, string>;
  pages: Record<string, string>;
  emails: string[];
  phones: string[];
  tech_stack: { id: string; name: string; evidence: string }[];
  generator: string | null;
  truncated: boolean;
  bytes_read: number;
};

const ORG_TYPES = new Set(["organization", "corporation", "localbusiness", "website", "onlinebusiness", "professionalservice"]);
const SOCIAL_HOSTS: { key: string; test: (host: string, path: string) => boolean }[] = [
  { key: "linkedin", test: (h, p) => h.includes("linkedin.com") && p.includes("/company/") },
  { key: "x", test: (h) => h === "x.com" || h.endsWith(".x.com") || h === "twitter.com" || h.endsWith(".twitter.com") },
  { key: "github", test: (h) => h === "github.com" || h.endsWith(".github.com") },
  { key: "youtube", test: (h) => h.includes("youtube.com") || h === "youtu.be" },
  { key: "instagram", test: (h) => h.includes("instagram.com") },
  { key: "facebook", test: (h) => h.includes("facebook.com") || h === "fb.com" },
  { key: "crunchbase", test: (h) => h.includes("crunchbase.com") },
];

const PAGE_HINTS: { key: string; re: RegExp }[] = [
  { key: "about", re: /\/(about|about-us|company|who-we-are)(\/|$)/i },
  { key: "pricing", re: /\/(pricing|plans|price)(\/|$)/i },
  { key: "careers", re: /\/(careers|jobs|join-us|work-with-us)(\/|$)/i },
  { key: "contact", re: /\/(contact|contact-us|get-in-touch)(\/|$)/i },
  { key: "blog", re: /\/(blog|news|insights)(\/|$)/i },
  { key: "docs", re: /\/(docs|documentation|developers|developer)(\/|$)/i },
  { key: "privacy", re: /\/(privacy|privacy-policy)(\/|$)/i },
  { key: "terms", re: /\/(terms|terms-of-service|tos|legal)(\/|$)/i },
  { key: "status", re: /\/(status|uptime)(\/|$)/i },
];

function asArray<T>(v: T | T[] | undefined | null): T[] {
  if (v == null) return [];
  return Array.isArray(v) ? v : [v];
}

function str(v: unknown): string | null {
  if (typeof v === "string" && v.trim()) return v.trim();
  if (typeof v === "number") return String(v);
  if (v && typeof v === "object" && "url" in (v as any) && typeof (v as any).url === "string") return (v as any).url;
  if (v && typeof v === "object" && "@id" in (v as any) && typeof (v as any)["@id"] === "string") return (v as any)["@id"];
  return null;
}

function typesOf(node: any): string[] {
  return asArray(node?.["@type"]).map((t) => String(t).replace(/^https?:\/\/schema\.org\//i, ""));
}

function walkJsonLd(node: unknown, out: any[]): void {
  if (!node) return;
  if (Array.isArray(node)) {
    for (const item of node) walkJsonLd(item, out);
    return;
  }
  if (typeof node !== "object") return;
  const obj = node as Record<string, unknown>;
  out.push(obj);
  if (obj["@graph"]) walkJsonLd(obj["@graph"], out);
  for (const key of ["publisher", "author", "sourceOrganization", "parentOrganization", "brand", "provider"]) {
    if (obj[key]) walkJsonLd(obj[key], out);
  }
}

export function parseJsonLdBlocks(blocks: string[]): JsonLdOrg[] {
  const orgs: JsonLdOrg[] = [];
  for (const raw of blocks) {
    const text = raw.trim();
    if (!text) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      continue;
    }
    const nodes: any[] = [];
    walkJsonLd(parsed, nodes);
    for (const node of nodes) {
      const types = typesOf(node);
      const lower = types.map((t) => t.toLowerCase());
      const isOrg = lower.some((t) => ORG_TYPES.has(t) || t.endsWith("business") || t.endsWith("organization"));
      const isContact = lower.includes("contactpoint");
      if (!isOrg && !isContact) continue;
      orgs.push({
        type: types,
        name: str(node.name),
        legalName: str(node.legalName),
        description: str(node.description),
        url: str(node.url),
        logo: str(node.logo),
        sameAs: asArray(node.sameAs).map(str).filter((x): x is string => !!x).slice(0, 20),
        foundingDate: str(node.foundingDate),
        numberOfEmployees: typeof node.numberOfEmployees === "number" ? node.numberOfEmployees : str(node.numberOfEmployees),
        address: node.address ?? null,
        vatID: str(node.vatID),
        taxID: str(node.taxID),
        leiCode: str(node.leiCode),
        contactPoint: node.contactPoint ?? (isContact ? node : null),
      });
    }
  }
  return orgs.slice(0, 12);
}

function absUrl(href: string, base: string): string | null {
  try {
    return new URL(href, base).toString();
  } catch {
    return null;
  }
}

function hostOf(url: string): { host: string; path: string } | null {
  try {
    const u = new URL(url);
    return { host: u.hostname.toLowerCase(), path: u.pathname.toLowerCase() };
  } catch {
    return null;
  }
}

function isPublicMailbox(email: string, domain: string): boolean {
  const [local, host] = email.toLowerCase().split("@");
  if (!local || !host) return false;
  if (!(host === domain || host.endsWith("." + domain))) return false;
  return PUBLIC_MAILBOXES.includes(local);
}

export function detectTechFromHeaders(headers: Headers): { id: string; name: string; evidence: string }[] {
  const found: { id: string; name: string; evidence: string }[] = [];
  const server = (headers.get("server") ?? "").toLowerCase();
  const powered = (headers.get("x-powered-by") ?? "").toLowerCase();
  const via = (headers.get("via") ?? "").toLowerCase();
  const generator = (headers.get("x-generator") ?? "").toLowerCase();
  const add = (id: string, name: string, evidence: string) => {
    if (!found.some((f) => f.id === id)) found.push({ id, name, evidence });
  };
  if (headers.get("cf-ray") || headers.get("cf-cache-status") || server.includes("cloudflare")) add("cloudflare", "Cloudflare", "header:cf-ray");
  if (headers.get("x-vercel-id") || headers.get("x-vercel-cache")) add("vercel", "Vercel", "header:x-vercel-id");
  if (headers.get("x-nf-request-id")) add("netlify", "Netlify", "header:x-nf-request-id");
  if (headers.get("x-amz-cf-id") || headers.get("x-amz-cf-pop")) add("aws_cloudfront", "AWS CloudFront", "header:x-amz-cf-id");
  if ((headers.get("x-served-by") ?? "").toLowerCase().includes("cache") || headers.get("fastly-debug-digest") || via.includes("varnish")) {
    if (via.includes("varnish") || headers.get("x-served-by")) add("fastly", "Fastly", "header:via/x-served-by");
  }
  if (headers.get("x-shopify-stage") || headers.get("x-shopid")) add("shopify", "Shopify", "header:x-shopify-stage");
  if (headers.get("x-github-request-id")) add("github_pages", "GitHub Pages", "header:x-github-request-id");
  if (via.includes("vegur")) add("heroku", "Heroku", "header:via");
  if (headers.get("x-akamai-transformed")) add("akamai", "Akamai", "header:x-akamai-transformed");
  if (server.includes("nginx")) add("nginx", "nginx", "header:server");
  if (server.includes("apache")) add("apache", "Apache", "header:server");
  if (server.includes("litespeed")) add("litespeed", "LiteSpeed", "header:server");
  if (powered.includes("php")) add("php", "PHP", "header:x-powered-by");
  if (powered.includes("next")) add("nextjs", "Next.js", "header:x-powered-by");
  if (powered.includes("express")) add("express", "Express", "header:x-powered-by");
  if (generator.includes("wordpress") || powered.includes("wordpress")) add("wordpress", "WordPress", "header:x-generator");
  if (generator.includes("webflow")) add("webflow", "Webflow", "header:x-generator");
  if (generator.includes("wix")) add("wix", "Wix", "header:x-generator");
  if (generator.includes("drupal")) add("drupal", "Drupal", "header:x-generator");
  if (headers.get("x-nextjs-cache") || headers.get("x-nextjs-matched-path")) add("nextjs", "Next.js", "header:x-nextjs-cache");
  return found;
}

function detectTechFromHtml(blob: string, existing: { id: string; name: string; evidence: string }[]) {
  const lower = blob.toLowerCase();
  for (const sig of TECH_STACK_SIGNATURES) {
    if (existing.some((e) => e.id === sig.id)) continue;
    const hit = (sig.html ?? []).find((h) => lower.includes(h.toLowerCase()));
    if (hit) existing.push({ id: sig.id, name: sig.name, evidence: "html:" + hit });
  }
}

export async function extractHtmlIntel(response: Response, pageUrl: string): Promise<HtmlIntel> {
  const intel: HtmlIntel = {
    json_ld: [],
    title: null,
    description: null,
    canonical: null,
    lang: null,
    favicon: null,
    feeds: [],
    open_graph: {},
    twitter: {},
    social: {},
    pages: {},
    emails: [],
    phones: [],
    tech_stack: detectTechFromHeaders(response.headers),
    generator: response.headers.get("x-generator"),
    truncated: false,
    bytes_read: 0,
  };

  const jsonLdBlocks: string[] = [];
  let jsonLdBuf = "";
  let inJsonLd = false;
  let titleBuf = "";
  const htmlHints: string[] = [];
  const { stream, state } = cappedStream(response.body, HTML_BYTE_CAP);
  if (!stream) return intel;

  const headers = new Headers(response.headers);
  headers.delete("content-length");
  headers.delete("content-encoding");
  const capped = new Response(stream, { status: 200, headers });

  const rewriter = new HTMLRewriter()
    .on("html", {
      element(el) {
        const lang = el.getAttribute("lang");
        if (lang) intel.lang = lang.slice(0, 32);
      },
    })
    .on("title", {
      text(t) {
        titleBuf += t.text;
        if (t.lastInTextNode) intel.title = titleBuf.trim().slice(0, 300) || intel.title;
      },
    })
    .on("meta", {
      element(el) {
        const name = (el.getAttribute("name") ?? "").toLowerCase();
        const prop = (el.getAttribute("property") ?? "").toLowerCase();
        const content = (el.getAttribute("content") ?? "").trim();
        if (!content) return;
        if (name === "description" && !intel.description) intel.description = content.slice(0, 500);
        if (name === "generator") {
          intel.generator = content.slice(0, 120);
          htmlHints.push(content);
        }
        if (prop.startsWith("og:")) intel.open_graph[prop] = content.slice(0, 500);
        if (name.startsWith("twitter:") || prop.startsWith("twitter:")) intel.twitter[name || prop] = content.slice(0, 300);
        if (name === "application-name" && !intel.open_graph["og:site_name"]) intel.open_graph["og:site_name"] = content.slice(0, 200);
      },
    })
    .on("link", {
      element(el) {
        const rel = (el.getAttribute("rel") ?? "").toLowerCase();
        const href = el.getAttribute("href");
        if (!href) return;
        const abs = absUrl(href, pageUrl);
        if (!abs) return;
        if (rel.split(/\s+/).includes("canonical") && !intel.canonical) intel.canonical = abs;
        if (rel.includes("icon") && !intel.favicon) intel.favicon = abs;
        const type = (el.getAttribute("type") ?? "").toLowerCase();
        if (rel.split(/\s+/).includes("alternate") && (type.includes("rss") || type.includes("atom") || type.includes("xml"))) {
          if (intel.feeds.length < 5 && !intel.feeds.includes(abs)) intel.feeds.push(abs);
        }
        htmlHints.push(href);
      },
    })
    .on("script", {
      element(el) {
        const src = el.getAttribute("src");
        if (src) htmlHints.push(src);
        const type = (el.getAttribute("type") ?? "").toLowerCase();
        inJsonLd = type === "application/ld+json";
        if (inJsonLd) jsonLdBuf = "";
      },
      text(t) {
        if (!inJsonLd) return;
        jsonLdBuf += t.text;
        if (t.lastInTextNode) {
          if (jsonLdBuf.trim()) jsonLdBlocks.push(jsonLdBuf.slice(0, 50_000));
          jsonLdBuf = "";
          inJsonLd = false;
        }
      },
    })
    .on("a", {
      element(el) {
        const href = el.getAttribute("href");
        if (!href) return;
        if (href.toLowerCase().startsWith("mailto:")) {
          const email = href.slice(7).split("?")[0].trim().toLowerCase();
          if (email && intel.emails.length < 8 && !intel.emails.includes(email)) intel.emails.push(email);
          return;
        }
        if (href.toLowerCase().startsWith("tel:")) {
          const tel = href.slice(4).trim();
          if (tel && intel.phones.length < 5 && !intel.phones.includes(tel)) intel.phones.push(tel.slice(0, 40));
          return;
        }
        const abs = absUrl(href, pageUrl);
        if (!abs) return;
        const hp = hostOf(abs);
        if (!hp) return;
        for (const s of SOCIAL_HOSTS) {
          if (!intel.social[s.key] && s.test(hp.host, hp.path)) intel.social[s.key] = abs;
        }
        try {
          const pageHost = new URL(pageUrl).hostname.replace(/^www\./, "");
          if (hp.host === pageHost || hp.host === "www." + pageHost || hp.host.endsWith("." + pageHost)) {
            for (const hint of PAGE_HINTS) {
              if (!intel.pages[hint.key] && hint.re.test(hp.path)) intel.pages[hint.key] = abs;
            }
          }
        } catch {
          /* ignore */
        }
      },
    });

  try {
    await rewriter.transform(capped).arrayBuffer();
  } catch {
    /* malformed HTML still yields partial intel */
  }

  intel.bytes_read = state.bytes;
  intel.truncated = state.truncated;
  intel.json_ld = parseJsonLdBlocks(jsonLdBlocks);
  if (!intel.description && intel.open_graph["og:description"]) intel.description = intel.open_graph["og:description"];
  if (!intel.title && intel.open_graph["og:title"]) intel.title = intel.open_graph["og:title"];

  const domain = (() => {
    try {
      return new URL(pageUrl).hostname.replace(/^www\./, "");
    } catch {
      return "";
    }
  })();
  intel.emails = intel.emails.filter((e) => isPublicMailbox(e, domain));

  for (const org of intel.json_ld) {
    for (const link of org.sameAs) {
      const hp = hostOf(link);
      if (!hp) continue;
      for (const s of SOCIAL_HOSTS) {
        if (!intel.social[s.key] && s.test(hp.host, hp.path)) intel.social[s.key] = link;
      }
    }
  }

  detectTechFromHtml(htmlHints.join("\n") + "\n" + (intel.generator ?? ""), intel.tech_stack);
  return intel;
}

export function companyNameFromIntel(intel: HtmlIntel | null, domain: string): string | null {
  if (!intel) return null;
  const org = intel.json_ld.find((o) => o.legalName || o.name);
  return org?.legalName || org?.name || intel.open_graph["og:site_name"] || intel.title || domain;
}
