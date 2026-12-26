
export const TEST_RECIPIENT = "0x000000000000000000000000000000000000dead";

export async function call(path: string, init?: RequestInit): Promise<Response> {
  return workerFetch(new Request("https://example.com" + path, init));
}

async function workerFetch(req: Request): Promise<Response> {
  const { exports } = await import("cloudflare:workers");
  return (exports as unknown as { default: { fetch(r: Request): Promise<Response> } }).default.fetch(req);
}

export async function mcp(method: string, params: Record<string, unknown> = {}, id = 1) {
  const res = await call("/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await res.text();
  let body: any;
  if ((res.headers.get("content-type") ?? "").includes("text/event-stream")) {
    const line = text.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).find(Boolean);
    body = JSON.parse(line ?? "{}");
  } else {
    body = JSON.parse(text || "{}");
  }
  return { status: res.status, body };
}

/** Descodifica o parâmetro `request` (base64url JSON) do desafio `WWW-Authenticate: Payment ...`. */
export function decodeChallenge(header: string | null) {
  const h = header ?? "";
  const m = /(?:^|[,\s])request="([^"]+)"/.exec(h);
  if (!m) throw new Error("challenge sem parâmetro request: " + h);
  const b64 = m[1].replace(/-/g, "+").replace(/_/g, "/");
  const json = JSON.parse(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)));
  return { header: h, request: json as Record<string, any> };
}
