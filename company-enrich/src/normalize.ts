/** Input normalization and SSRF guards. Invalid input is rejected before any charge. */

export const MAX_INPUT_LENGTH = 2048;

const BLOCKED_SUFFIXES = [".local", ".internal", ".localhost", ".arpa", ".home.arpa", ".lan", ".corp", ".home"];
const BLOCKED_EXACT = new Set(["localhost", "localhost.localdomain", "local", "internal", "broadcasthost"]);

const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const EMAIL_RE = /^[^\s@]+@([^\s@]+)$/;

export type NormalizedDomain = {
  domain: string;
  input: string;
  source: "domain" | "url" | "email";
};

export type NormalizeResult = { ok: true; value: NormalizedDomain } | { ok: false; error: string };

export function isIpv4Literal(host: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return false;
  return m.slice(1).every((p) => {
    const n = Number(p);
    return n >= 0 && n <= 255 && String(n) === p;
  });
}

export function isIpv6Literal(host: string): boolean {
  const h = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (!h.includes(":")) return false;
  return /^[0-9a-f:]+$/i.test(h) && h.split(":").length >= 3;
}

export function isPrivateOrReservedIp(host: string): boolean {
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (isIpv4Literal(bare)) {
    const [a, b] = bare.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127 || a === 255) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return true; // any IPv4 literal is blocked for SSRF
  }
  if (isIpv6Literal(bare) || bare.includes(":")) return true;
  return false;
}

export function isBlockedHostname(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!host) return true;
  if (BLOCKED_EXACT.has(host)) return true;
  if (isPrivateOrReservedIp(host) || isIpv4Literal(host) || isIpv6Literal(host) || host.includes(":")) return true;
  if (!host.includes(".")) return true; // single-label
  for (const suffix of BLOCKED_SUFFIXES) {
    if (host === suffix.slice(1) || host.endsWith(suffix)) return true;
  }
  if (host.endsWith(".onion") || host.endsWith(".exit")) return true;
  return false;
}

export function isValidDnsHostname(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!host || host.length > 253) return false;
  if (isBlockedHostname(host)) return false;
  const labels = host.split(".");
  if (labels.length < 2) return false;
  if (labels.some((l) => !HOST_LABEL.test(l))) return false;
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,63}$/.test(tld) && !/^xn--[a-z0-9-]{2,59}$/.test(tld)) return false;
  return true;
}

function stripWww(host: string): string {
  return host.startsWith("www.") && host.split(".").length > 2 ? host.slice(4) : host;
}

function hostnameFromUrl(raw: string): { host: string; scheme: string } | { error: string } {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { error: "Invalid URL (not charged)." };
  }
  const scheme = url.protocol.replace(":", "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    return { error: `Unsupported URL scheme '${scheme}' (only http/https; not charged).` };
  }
  if (url.username || url.password) {
    return { error: "URLs with credentials are not allowed (not charged)." };
  }
  return { host: url.hostname, scheme };
}

function decodeHost(host: string): string | null {
  try {
    const cleaned = host.trim().toLowerCase().replace(/\.$/, "");
    if (!cleaned) return null;
    // URL parser converts IDN to punycode.
    const u = new URL("https://" + cleaned);
    return u.hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return null;
  }
}

/**
 * Accepts a bare domain, www host, full URL, or email address and returns a canonical DNS hostname.
 */
export function normalizeDomainInput(raw: string | null | undefined): NormalizeResult {
  const input = (raw ?? "").trim();
  if (!input) return { ok: false, error: "Missing domain (not charged). Pass a domain, URL or email address." };
  if (input.length > MAX_INPUT_LENGTH) return { ok: false, error: "Input is too long (not charged)." };

  let source: NormalizedDomain["source"] = "domain";
  let hostCandidate = input;

  const mailto = /^mailto:/i.test(input);
  const looksLikeEmail = mailto || (!input.includes("/") && !input.includes("://") && input.includes("@"));
  if (looksLikeEmail) {
    const email = mailto ? input.slice(input.indexOf(":") + 1) : input;
    const m = EMAIL_RE.exec(email.trim());
    if (!m) return { ok: false, error: "Invalid email address (not charged)." };
    hostCandidate = m[1];
    source = "email";
  } else if (/^[a-z][a-z0-9+.-]*:/i.test(input) || input.includes("://") || input.startsWith("//")) {
    const withScheme = input.startsWith("//") ? "https:" + input : input;
    const parsed = hostnameFromUrl(withScheme);
    if ("error" in parsed) return { ok: false, error: parsed.error };
    hostCandidate = parsed.host;
    source = "url";
  } else if (input.includes("/") || input.includes("?") || input.includes("#")) {
    const parsed = hostnameFromUrl("https://" + input.replace(/^\/+/, ""));
    if ("error" in parsed) return { ok: false, error: parsed.error };
    hostCandidate = parsed.host;
    source = "url";
  }

  if (hostCandidate.includes("%") || hostCandidate.includes(" ") || hostCandidate.includes("\\")) {
    return { ok: false, error: "Invalid hostname (not charged)." };
  }

  const decoded = decodeHost(hostCandidate);
  if (!decoded) return { ok: false, error: "Invalid hostname (not charged)." };

  if (isBlockedHostname(decoded) || isIpv4Literal(decoded) || isIpv6Literal(decoded)) {
    return { ok: false, error: `Host '${decoded}' is not a public DNS name (SSRF protection; not charged).` };
  }

  const domain = stripWww(decoded);
  if (!isValidDnsHostname(domain)) {
    return { ok: false, error: `Invalid DNS hostname '${domain.slice(0, 80)}' (not charged).` };
  }
  return { ok: true, value: { domain, input, source } };
}

/** Validate a redirect Location (absolute or relative) against the current URL. */
export function resolveSafeRedirect(currentUrl: string, location: string | null): { ok: true; url: string } | { ok: false; error: string } {
  if (!location || !location.trim()) return { ok: false, error: "Redirect without Location." };
  let next: URL;
  try {
    next = new URL(location, currentUrl);
  } catch {
    return { ok: false, error: "Invalid redirect Location." };
  }
  const scheme = next.protocol.replace(":", "").toLowerCase();
  if (scheme !== "http" && scheme !== "https") {
    return { ok: false, error: "Redirect to a non-HTTP(S) scheme was blocked." };
  }
  const host = next.hostname.toLowerCase().replace(/\.$/, "");
  if (isBlockedHostname(host) || !isValidDnsHostname(stripWww(host) === host ? host : host) && !isValidDnsHostname(host)) {
    // www.example.com is valid even after strip rules; check the raw host labels.
    if (isBlockedHostname(host) || isIpv4Literal(host) || isIpv6Literal(host) || !host.includes(".")) {
      return { ok: false, error: "Redirect to a private or blocked host was blocked." };
    }
    const labels = host.split(".");
    if (labels.some((l) => !HOST_LABEL.test(l))) {
      return { ok: false, error: "Redirect to an invalid hostname was blocked." };
    }
  }
  if (isBlockedHostname(host)) return { ok: false, error: "Redirect to a private or blocked host was blocked." };
  return { ok: true, url: next.toString() };
}

export function parseIncludeLei(raw: string | null | undefined, defaultValue = true): boolean {
  if (raw == null || raw === "") return defaultValue;
  const v = raw.trim().toLowerCase();
  if (["0", "false", "no", "off"].includes(v)) return false;
  if (["1", "true", "yes", "on"].includes(v)) return true;
  return defaultValue;
}

export function domainBrand(domain: string): string {
  const labels = domain.split(".").filter(Boolean);
  if (labels.length === 0) return domain;
  // Handle common second-level public suffixes lightly (co.uk, com.au, com.br).
  const sld = new Set(["co", "com", "org", "net", "gov", "ac", "edu"]);
  if (labels.length >= 3 && sld.has(labels[labels.length - 2]) && labels[labels.length - 1].length === 2) {
    return labels[labels.length - 3];
  }
  return labels[labels.length - 2] ?? labels[0];
}
