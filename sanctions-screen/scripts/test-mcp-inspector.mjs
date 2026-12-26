#!/usr/bin/env node
// Validação do protocolo MCP com o MCP Inspector oficial em modo CLI, contra `wrangler dev --local`.
// Não faz pagamentos: a tool paga é chamada SEM pagamento e deve devolver o desafio MPP (-32042).
import { spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const CONFIG = {
  "name": "sanctions-screen",
  "expectedTools": [
    "get_sanctioned_entity",
    "list_sanctions_sources",
    "screen_batch",
    "screen_name"
  ],
  "freeTool": {
    "name": "list_sanctions_sources",
    "args": [],
    "expect": (p) => p.ok === true && Array.isArray(p.lists) && p.lists.length === 3 && p.lists.map((l) => l.source).join(",") === "OFAC,EU,UK"
  },
  "paidTools": [
    { "name": "screen_name", "args": [["name", "Banco Nacional de Cuba"]] },
    { "name": "get_sanctioned_entity", "args": [["id", "OFAC:306"]] },
    { "name": "screen_batch", "args": [["names", "[\"Abu Abbas\",\"Banco Nacional de Cuba\"]"]] }
  ]
};

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const WRANGLER = path.join(ROOT, "node_modules", ".bin", "wrangler");
const INSPECTOR = path.join(ROOT, "node_modules", ".bin", "mcp-inspector");
const results = [];
let failures = 0;

function pass(msg) { results.push("PASS " + msg); console.log("PASS " + msg); }
function fail(msg) { failures++; results.push("FAIL " + msg); console.error("FAIL " + msg); }
function check(cond, msg, detail) { cond ? pass(msg) : fail(msg + (detail ? " :: " + String(detail).slice(0, 600) : "")); }

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHealth(base, child, timeoutMs = 60000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (child.exitCode !== null) throw new Error("wrangler dev terminou antes de ficar pronto (exit " + child.exitCode + ")");
    try {
      const r = await fetch(base + "/health", { signal: AbortSignal.timeout(2000) });
      if (r.status === 200) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error("timeout à espera de " + base + "/health");
}

function runInspector(args, env) {
  return new Promise((resolve) => {
    const child = spawn(INSPECTOR, ["--cli", ...args], { cwd: ROOT, env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), 60000);
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => { clearTimeout(timer); resolve({ code, stdout, stderr }); });
  });
}

function parseJson(text) {
  const t = text.trim();
  try { return JSON.parse(t); } catch {}
  const i = t.indexOf("{");
  if (i >= 0) { try { return JSON.parse(t.slice(i)); } catch {} }
  return null;
}

function validInputSchema(schema) {
  if (!schema || typeof schema !== "object" || Array.isArray(schema)) return false;
  if (schema.type !== "object") return false;
  if (schema.properties !== undefined && (typeof schema.properties !== "object" || schema.properties === null)) return false;
  if (schema.required !== undefined && !Array.isArray(schema.required)) return false;
  for (const k of schema.required ?? []) if (!(schema.properties ?? {})[k]) return false;
  return true;
}

async function stopDev(child) {
  if (!child || child.exitCode !== null) return;
  const exited = new Promise((r) => child.once("exit", r));
  try { process.kill(-child.pid, "SIGTERM"); } catch { try { child.kill("SIGTERM"); } catch {} }
  const timeout = new Promise((r) => setTimeout(r, 8000, "timeout"));
  if ((await Promise.race([exited, timeout])) === "timeout") {
    try { process.kill(-child.pid, "SIGKILL"); } catch {}
    await Promise.race([exited, new Promise((r) => setTimeout(r, 3000))]);
  }
}

let dev = null;
let devLog = "";
const catalogDir = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-inspector-"));
try {
  const port = process.env.MCP_TEST_PORT ? Number(process.env.MCP_TEST_PORT) : await freePort();
  const base = `http://127.0.0.1:${port}`;
  const mcpUrl = base + "/mcp";
  console.log(`[${CONFIG.name}] a arrancar wrangler dev --local em ${base}`);
  dev = spawn(WRANGLER, ["dev", "--local", "--port", String(port), "--ip", "127.0.0.1"], {
    cwd: ROOT,
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, WRANGLER_SEND_METRICS: "false", CI: "1" },
  });
  dev.stdout.on("data", (d) => (devLog += d));
  dev.stderr.on("data", (d) => (devLog += d));
  await waitForHealth(base, dev);
  pass("wrangler dev --local pronto (" + base + ")");

  const env = { ...process.env, MCP_CATALOG_PATH: path.join(catalogDir, "mcp.json") };
  const target = [mcpUrl, "--transport", "http"];

  // 1. Handshake Streamable HTTP + tools/list
  const list = await runInspector([...target, "--method", "tools/list"], env);
  const listJson = parseJson(list.stdout);
  check(list.code === 0 && Array.isArray(listJson?.tools), "handshake Streamable HTTP + tools/list (exit " + list.code + ")", list.stderr || list.stdout);
  const tools = listJson?.tools ?? [];
  const names = tools.map((t) => t.name).sort();
  check(JSON.stringify(names) === JSON.stringify([...CONFIG.expectedTools].sort()), "tools esperadas: " + CONFIG.expectedTools.join(", "), "obtidas: " + names.join(", "));
  for (const t of tools) check(validInputSchema(t.inputSchema), `inputSchema JSON válido em ${t.name}`, JSON.stringify(t.inputSchema));

  // 2. Tool gratuita
  const freeArgs = CONFIG.freeTool.args.flatMap(([k, v]) => ["--tool-arg", `${k}=${v}`]);
  const free = await runInspector([...target, "--method", "tools/call", "--tool-name", CONFIG.freeTool.name, ...freeArgs], env);
  const freeJson = parseJson(free.stdout);
  let freePayload = null;
  try { freePayload = JSON.parse(freeJson?.content?.[0]?.text ?? "null"); } catch {}
  check(free.code === 0 && freeJson && freeJson.isError !== true && freePayload && CONFIG.freeTool.expect(freePayload),
    `tool gratuita ${CONFIG.freeTool.name} responde sem erro`, free.stderr || free.stdout);

  // 3. Tool paga sem pagamento -> desafio MPP -32042
  for (const paid of CONFIG.paidTools) {
    const args = paid.args.flatMap(([k, v]) => ["--tool-arg", `${k}=${v}`]);
    const res = await runInspector([...target, "--method", "tools/call", "--tool-name", paid.name, ...args], env);
    const errJson = parseJson(res.stderr) ?? parseJson(res.stdout);
    const err = errJson?.error ?? errJson;
    const challenges = err?.jsonRpcData?.challenges ?? [];
    check(res.code !== 0 && err?.jsonRpcCode === -32042, `tool paga ${paid.name} sem pagamento -> -32042 Payment Required (exit ${res.code})`, res.stderr || res.stdout);
    check(challenges.length > 0 && challenges.every((c) => c.method === "tempo" && c.intent === "charge"),
      `desafio MPP de ${paid.name} usa method=tempo intent=charge`, JSON.stringify(challenges).slice(0, 300));
  }
} catch (e) {
  fail("erro inesperado: " + (e?.stack ?? e));
  if (devLog) console.error(devLog.slice(-2000));
} finally {
  await stopDev(dev);
  fs.rmSync(catalogDir, { recursive: true, force: true });
  const stillUp = dev && dev.exitCode === null && dev.signalCode === null;
  if (stillUp) fail("wrangler dev continua ativo depois do finally");
  else pass("wrangler dev encerrado");
}

console.log(`[${CONFIG.name}] ${results.length - failures}/${results.length} verificações OK`);
process.exit(failures ? 1 : 0);
