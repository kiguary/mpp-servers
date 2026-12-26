// pkg-trust — recolha de dados e scoring determinístico de confiança de pacotes.
// Fontes gratuitas, sem chave, com licença comercial permissiva:
//  - deps.dev v3 (CC-BY 4.0): pacote/versões, metadados da versão (licenças SPDX, deprecação), grafo de dependências,
//    projeto GitHub + OpenSSF Scorecard
//  - OpenSSF Scorecard API (CDLA-Permissive-2.0): fallback quando o deps.dev não traz scorecard
//  - npm downloads (api.npmjs.org) / PyPI JSON + pypistats.org: popularidade e manutenção
//  - OSV.dev: malware (MAL-*, "Malicious", CWE-506) e vulnerabilidades
//
// Limites do plano Workers Free respeitados: <= 50 subrequests por pedido (orçamento interno),
// <= 6 ligações simultâneas (concorrência 5) e parsing mínimo (npm usa o endpoint de versão, não o packument completo).

export const SUPPORTED_ECOSYSTEMS = ["npm", "pypi", "cargo", "go", "maven", "nuget"] as const;
export type Ecosystem = (typeof SUPPORTED_ECOSYSTEMS)[number];

const ECOSYSTEM_ALIASES: Record<string, Ecosystem> = {
  npm: "npm",
  pypi: "pypi",
  python: "pypi",
  cargo: "cargo",
  crates: "cargo",
  "crates.io": "cargo",
  rust: "cargo",
  go: "go",
  golang: "go",
  maven: "maven",
  nuget: "nuget",
};

const OSV_ECOSYSTEM: Record<Ecosystem, string> = {
  npm: "npm",
  pypi: "PyPI",
  cargo: "crates.io",
  go: "Go",
  maven: "Maven",
  nuget: "NuGet",
};

export const DEPSDEV_BASE = "https://api.deps.dev/v3";
export const SCORECARD_BASE = "https://api.securityscorecards.dev/projects";
export const OSV_BASE = "https://api.osv.dev/v1";

const FETCH_TIMEOUT_MS = 8000;
const USER_AGENT = "pkg-trust/0.1.0 (+https://pkg-trust.kiguary.workers.dev)";
const CONCURRENCY = 5;
/** Orçamento de subrequests externos por pedido (limite Free: 50). */
export const SINGLE_SUBREQUEST_BUDGET = 12;
export const BATCH_SUBREQUEST_BUDGET = 46;

export type TrustLevel = "high" | "medium" | "low" | "critical";
export type Verdict = "allow" | "review" | "block";

export interface PackageInput {
  ecosystem: Ecosystem;
  name: string;
  version?: string;
}

export function normalizeEcosystem(raw: string): Ecosystem | null {
  const s = raw.trim().toLowerCase();
  if (!s || s.length > 40) return null;
  return ECOSYSTEM_ALIASES[s] ?? null;
}

const NAME_RE = /^[A-Za-z0-9@][A-Za-z0-9@._:/+~!-]*$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._:+~!-]*$/;

/** Normaliza e valida o nome do pacote para o ecossistema. Devolve null se inválido. */
export function normalizePackageName(eco: Ecosystem, raw: string): string | null {
  let name = raw.trim();
  if (!name || name.length > 214) return null;
  if (!NAME_RE.test(name) || name.includes("..") || name.includes("//")) return null;
  if (eco === "npm") {
    name = name.toLowerCase();
    if (name.startsWith("@")) {
      if (!/^@[a-z0-9._~-]+\/[a-z0-9._~-]+$/.test(name)) return null;
    } else if (name.includes("/") || name.includes("@")) return null;
  } else if (eco === "pypi") {
    if (/[/:@]/.test(name)) return null;
    name = name.toLowerCase().replace(/[-_.]+/g, "-");
  } else if (eco === "maven") {
    if (!/^[A-Za-z0-9._-]+:[A-Za-z0-9._-]+$/.test(name)) return null;
  } else if (eco === "nuget" || eco === "cargo") {
    if (/[/:@]/.test(name)) return null;
    name = name.toLowerCase();
  } else if (eco === "go") {
    if (name.includes(":") || name.includes("@") || name.startsWith("/") || name.endsWith("/")) return null;
  }
  return name;
}

/** undefined = omitida; null = inválida. */
export function normalizeVersion(raw: string | undefined | null): string | null | undefined {
  if (raw === undefined || raw === null) return undefined;
  const v = raw.trim();
  if (!v) return undefined;
  if (v.length > 120 || !VERSION_RE.test(v) || v.includes("..")) return null;
  return v;
}

// ---------------------------------------------------------------------------
// Pacotes populares embutidos (referência para deteção de typosquatting)
// ---------------------------------------------------------------------------

export const POPULAR_NPM: readonly string[] = [
  "lodash", "chalk", "react", "react-dom", "express", "commander", "debug", "request", "async", "moment",
  "axios", "prop-types", "tslib", "fs-extra", "bluebird", "underscore", "vue", "mkdirp", "glob", "yargs",
  "webpack", "typescript", "uuid", "minimist", "classnames", "rxjs", "jquery", "colors", "inquirer", "body-parser",
  "dotenv", "eslint", "semver", "rimraf", "next", "redux", "core-js", "mongoose", "jest", "prettier",
  "ejs", "vite", "tailwindcss", "socket.io", "nodemon", "mocha", "webpack-cli", "cors", "jsonwebtoken", "dayjs",
  "ora", "chokidar", "handlebars", "node-fetch", "postcss", "sass", "ts-node", "shelljs", "bcrypt", "bcryptjs",
  "cheerio", "puppeteer", "eslint-scope", "minimatch", "readable-stream", "through2", "cookie-parser", "multer", "passport", "redis",
  "mongoose", "mysql", "mysql2", "sequelize", "knex", "winston", "morgan", "helmet", "compression", "cross-env",
  "concurrently", "husky", "lint-staged", "zod", "styled-components", "react-router", "react-router-dom", "immutable", "ramda", "date-fns",
  "luxon", "aws-sdk", "firebase", "electron", "rollup", "esbuild", "gulp", "chai", "sinon", "supertest",
  "nodemailer", "sharp", "three", "bootstrap", "svelte", "graphql", "prisma", "typeorm", "vitest", "playwright",
  "cypress", "storybook", "lerna", "cross-spawn", "execa", "globby", "fast-glob", "micromatch", "picomatch", "ansi-styles",
  "supports-color", "strip-ansi", "camelcase", "find-up", "p-limit", "got", "superagent", "form-data", "mime-types", "iconv-lite",
  "deepmerge", "validator", "joi", "yup", "immer", "zustand", "mobx", "formik", "react-hook-form", "express-session",
  "http-proxy-middleware", "npm-run-all", "terser", "css-loader", "style-loader", "babel-loader", "ts-loader", "webpack-dev-server", "html-webpack-plugin", "eslint-plugin-react",
  "@types/node", "@types/react", "@types/react-dom", "@types/lodash", "@types/express", "@types/jest", "@types/mocha", "@types/cors",
  "@babel/core", "@babel/preset-env", "@babel/runtime", "@babel/parser", "@babel/cli", "@babel/preset-react", "@babel/preset-typescript",
  "@typescript-eslint/parser", "@typescript-eslint/eslint-plugin", "@vitejs/plugin-react", "@angular/core", "@nestjs/core", "@nestjs/common",
  "@reduxjs/toolkit", "@testing-library/react", "@emotion/react", "@emotion/styled", "@mui/material", "@prisma/client", "@octokit/rest", "@modelcontextprotocol/sdk",
];

export const POPULAR_PYPI: readonly string[] = [
  "boto3", "botocore", "urllib3", "requests", "setuptools", "certifi", "idna", "charset-normalizer", "typing-extensions", "s3transfer",
  "python-dateutil", "packaging", "pyyaml", "awscli", "numpy", "aiobotocore", "cryptography", "cffi", "pycparser", "attrs",
  "jmespath", "pyasn1", "click", "jinja2", "markupsafe", "werkzeug", "flask", "django", "fastapi", "starlette",
  "uvicorn", "pydantic", "pydantic-core", "sqlalchemy", "pandas", "scipy", "matplotlib", "pillow", "scikit-learn", "tensorflow",
  "torch", "keras", "transformers", "openai", "anthropic", "httpx", "httpcore", "aiohttp", "yarl", "multidict",
  "oauthlib", "pyjwt", "google-auth", "protobuf", "grpcio", "cachetools", "pytz", "tzdata", "colorama", "tqdm",
  "rich", "pygments", "pytest", "pluggy", "coverage", "black", "mypy", "ruff", "flake8", "isort",
  "pylint", "docutils", "sphinx", "beautifulsoup4", "lxml", "selenium", "playwright", "scrapy", "twisted", "paramiko",
  "bcrypt", "pynacl", "pyopenssl", "psutil", "filelock", "platformdirs", "tomli", "virtualenv", "importlib-metadata", "zipp",
  "jsonschema", "decorator", "traitlets", "jupyter", "ipython", "notebook", "tornado", "psycopg2", "psycopg2-binary", "pymongo",
  "redis", "celery", "kombu", "gunicorn", "greenlet", "alembic", "asyncpg", "pymysql", "kubernetes", "docker",
  "ansible", "pyarrow", "fsspec", "openpyxl", "xlsxwriter", "python-dotenv", "python-multipart", "email-validator", "anyio", "sniffio",
  "websockets", "uvloop", "pyparsing", "chardet", "pexpect", "prompt-toolkit", "tabulate", "arrow", "tenacity", "sentry-sdk",
  "loguru", "orjson", "ujson", "simplejson", "msgpack", "cloudpickle", "joblib", "networkx", "sympy", "statsmodels",
  "seaborn", "plotly", "dash", "streamlit", "gradio", "langchain", "langchain-core", "tiktoken", "huggingface-hub", "tokenizers",
  "safetensors", "datasets", "opencv-python", "nltk", "spacy", "gensim", "xgboost", "lightgbm", "wheel", "pip",
];

const POPULAR_SETS: Partial<Record<Ecosystem, Set<string>>> = {
  npm: new Set(POPULAR_NPM),
  pypi: new Set(POPULAR_PYPI),
};

/** Distância de Levenshtein com corte antecipado. */
export function levenshtein(a: string, b: string, max = 3): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let rowMin = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a.charCodeAt(i - 1) === b.charCodeAt(j - 1) ? 0 : 1;
      const v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
      cur.push(v);
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}

function unscoped(name: string): string {
  return name.startsWith("@") && name.includes("/") ? name.slice(name.indexOf("/") + 1) : name;
}

export interface TyposquatResult {
  checked: boolean;
  similar_to: string | null;
  distance: number | null;
  is_popular: boolean;
}

/** Pacote popular mais próximo a distância 1..2. Nomes populares exatos nunca são suspeitos. */
export function findTyposquatCandidate(eco: Ecosystem, name: string): TyposquatResult {
  const set = POPULAR_SETS[eco];
  if (!set) return { checked: false, similar_to: null, distance: null, is_popular: false };
  if (set.has(name)) return { checked: true, similar_to: null, distance: 0, is_popular: true };
  const base = unscoped(name);
  let best: string | null = null;
  let bestD = 3;
  for (const p of set) {
    const pb = unscoped(p);
    // Nomes muito curtos geram falsos positivos.
    if (Math.min(base.length, pb.length) < 4) continue;
    const d = Math.min(levenshtein(name, p, 2), levenshtein(base, pb, 2));
    if (d > 0 && d <= 2 && d < bestD) {
      best = p;
      bestD = d;
      if (d === 1) break;
    }
  }
  return { checked: true, similar_to: best, distance: best ? bestD : null, is_popular: false };
}

// ---------------------------------------------------------------------------
// HTTP + orçamento de subrequests
// ---------------------------------------------------------------------------

export class SubrequestBudget {
  used = 0;
  readonly limit: number;
  constructor(limit: number) {
    this.limit = limit;
  }
  take(): boolean {
    if (this.used >= this.limit) return false;
    this.used++;
    return true;
  }
}

type JsonResult<T> = { status: number; data: T | null; error?: string; skipped?: boolean };

async function fetchJson<T>(budget: SubrequestBudget, url: string, init?: RequestInit): Promise<JsonResult<T>> {
  if (!budget.take()) return { status: -1, data: null, skipped: true, error: "subrequest budget exhausted" };
  try {
    const res = await fetch(url, {
      ...init,
      headers: { accept: "application/json", "user-agent": USER_AGENT, ...(init?.headers ?? {}) },
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });
    if (!res.ok) {
      try {
        await res.body?.cancel();
      } catch {}
      return { status: res.status, data: null };
    }
    return { status: res.status, data: (await res.json()) as T };
  } catch (e) {
    return { status: 0, data: null, error: e instanceof Error ? e.name + ": " + e.message : String(e) };
  }
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T, i: number) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  });
  await Promise.all(workers);
  return results;
}

// ---------------------------------------------------------------------------
// Tipos das fontes
// ---------------------------------------------------------------------------

interface DepsDevVersion {
  versionKey: { system: string; name: string; version: string };
  publishedAt?: string;
  isDefault?: boolean;
  isDeprecated?: boolean;
  deprecatedReason?: string;
  licenses?: string[];
  links?: { label: string; url: string }[];
  relatedProjects?: { projectKey: { id: string }; relationType?: string }[];
}

interface DepsDevPackage {
  versions?: { versionKey: { version: string }; publishedAt?: string; isDefault?: boolean; isDeprecated?: boolean }[];
}

interface DepsDevDependencies {
  nodes?: { relation: "SELF" | "DIRECT" | "INDIRECT" }[];
}

interface ScorecardCheck {
  name: string;
  score: number;
}
interface ScorecardPayload {
  date?: string;
  score?: number;
  overallScore?: number;
  checks?: ScorecardCheck[];
}
interface DepsDevProject {
  starsCount?: number;
  forksCount?: number;
  scorecard?: ScorecardPayload;
}

export interface OsvVulnLite {
  id: string;
  summary?: string;
  aliases?: string[];
  database_specific?: { severity?: string; cwe_ids?: string[] };
}

interface NpmVersionDoc {
  name?: string;
  version?: string;
  license?: string | { type?: string };
  licenses?: ({ type?: string } | string)[];
  deprecated?: string | boolean;
  repository?: string | { url?: string };
  homepage?: string;
}

// ---------------------------------------------------------------------------
// Estado por pacote
// ---------------------------------------------------------------------------

interface Work {
  input: PackageInput;
  version: string | null;
  inferred: boolean;
  notFound: boolean;
  pkg: DepsDevPackage | null;
  ver: DepsDevVersion | null;
  deps: { direct: number; transitive: number; total: number } | null;
  projectId: string | null;
  project: DepsDevProject | null;
  scorecardFallback: ScorecardPayload | null;
  npmDoc: NpmVersionDoc | null;
  pypi: { created: string | null; last: string | null; yanked: boolean | null; license: string | null } | null;
  downloads: number | null;
  osv: { ok: boolean; vulns: OsvVulnLite[] } | null;
  errors: string[];
}

const enc = encodeURIComponent;
function npmPath(name: string): string {
  return name.startsWith("@") ? "@" + enc(name.slice(1)) : enc(name);
}

function pkgUrl(w: Work): string {
  return `${DEPSDEV_BASE}/systems/${w.input.ecosystem}/packages/${enc(w.input.name)}`;
}

function githubFromUrl(url: string | undefined): string | null {
  if (!url) return null;
  const m = /github\.com[/:]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[/#?].*)?$/.exec(url);
  return m ? `github.com/${m[1]}/${m[2]}`.toLowerCase() : null;
}

function pickGithubProject(w: Work): string | null {
  const { ecosystem: eco, name } = w.input;
  if (eco === "go") {
    const m = /^(github\.com\/[^/]+\/[^/]+)/.exec(name);
    if (m) return m[1].toLowerCase();
  }
  const rel = w.ver?.relatedProjects ?? [];
  const order = ["SOURCE_REPO", "ISSUE_TRACKER"];
  const sorted = [...rel].sort(
    (a, b) => (order.indexOf(a.relationType ?? "") + 1 || 9) - (order.indexOf(b.relationType ?? "") + 1 || 9),
  );
  for (const r of sorted) {
    const id = r.projectKey?.id ?? "";
    if (/^github\.com\/[^/]+\/[^/]+$/.test(id)) return id.toLowerCase();
  }
  for (const l of w.ver?.links ?? []) {
    if (l.label === "SOURCE_REPO" || l.label === "HOMEPAGE") {
      const g = githubFromUrl(l.url);
      if (g) return g;
    }
  }
  if (w.npmDoc) {
    const repo = typeof w.npmDoc.repository === "string" ? w.npmDoc.repository : w.npmDoc.repository?.url;
    return githubFromUrl(repo) ?? githubFromUrl(w.npmDoc.homepage);
  }
  return null;
}

function newWork(input: PackageInput): Work {
  return {
    input,
    version: input.version ?? null,
    inferred: !input.version,
    notFound: false,
    pkg: null,
    ver: null,
    deps: null,
    projectId: null,
    project: null,
    scorecardFallback: null,
    npmDoc: null,
    pypi: null,
    downloads: null,
    osv: null,
    errors: [],
  };
}

async function loadPackage(w: Work, b: SubrequestBudget) {
  const r = await fetchJson<DepsDevPackage>(b, pkgUrl(w));
  if (r.status === 404) {
    w.notFound = true;
    return;
  }
  if (!r.data) {
    w.errors.push(`deps.dev package lookup failed (${r.skipped ? "skipped" : r.status || r.error})`);
    if (w.inferred) w.notFound = true;
    return;
  }
  w.pkg = r.data;
  if (w.inferred) {
    const versions = r.data.versions ?? [];
    if (!versions.length) {
      w.notFound = true;
      return;
    }
    const def = versions.find((v) => v.isDefault);
    w.version =
      def?.versionKey.version ??
      [...versions].sort((a, b2) => String(b2.publishedAt ?? "").localeCompare(String(a.publishedAt ?? "")))[0].versionKey.version;
  }
}

async function loadVersion(w: Work, b: SubrequestBudget) {
  if (w.notFound || !w.version) return;
  const r = await fetchJson<DepsDevVersion>(b, `${pkgUrl(w)}/versions/${enc(w.version)}`);
  if (r.status === 404) {
    w.notFound = true;
    return;
  }
  if (!r.data) {
    w.errors.push(`deps.dev version lookup failed (${r.skipped ? "skipped" : r.status || r.error})`);
    return;
  }
  w.ver = r.data;
}

async function loadDeps(w: Work, b: SubrequestBudget) {
  if (w.notFound || !w.version) return;
  const r = await fetchJson<DepsDevDependencies>(b, `${pkgUrl(w)}/versions/${enc(w.version)}:dependencies`);
  if (r.data?.nodes) {
    const nodes = r.data.nodes.filter((n) => n.relation !== "SELF");
    w.deps = {
      direct: nodes.filter((n) => n.relation === "DIRECT").length,
      transitive: nodes.filter((n) => n.relation === "INDIRECT").length,
      total: nodes.length,
    };
  } else if (r.status !== 404) {
    w.errors.push(`deps.dev dependencies unavailable (${r.skipped ? "skipped: subrequest budget" : r.status || r.error})`);
  }
}

async function loadRegistry(w: Work, b: SubrequestBudget) {
  // Também corre quando o deps.dev não conhece a versão: pacotes maliciosos removidos continuam no OSV
  // e por vezes no registo, e o registo permite confirmar a existência.
  if (!w.version) return;
  if (w.notFound && w.input.ecosystem !== "npm" && w.input.ecosystem !== "pypi") return;
  const eco = w.input.ecosystem;
  if (eco === "npm") {
    const r = await fetchJson<NpmVersionDoc>(b, `https://registry.npmjs.org/${npmPath(w.input.name)}/${enc(w.version)}`);
    if (r.data && typeof r.data === "object" && (r.data.version || r.data.name)) w.npmDoc = r.data;
    else if (r.status !== 404) w.errors.push(`registry.npmjs.org unavailable (${r.skipped ? "skipped: subrequest budget" : r.status || r.error})`);
  } else if (eco === "pypi") {
    const r = await fetchJson<any>(b, `https://pypi.org/pypi/${enc(w.input.name)}/json`);
    if (!r.data) {
      if (r.status !== 404) w.errors.push(`pypi.org unavailable (${r.skipped ? "skipped: subrequest budget" : r.status || r.error})`);
      return;
    }
    const releases: Record<string, { upload_time_iso_8601?: string; yanked?: boolean }[]> = r.data.releases ?? {};
    const all: string[] = [];
    for (const files of Object.values(releases)) for (const f of files ?? []) if (f.upload_time_iso_8601) all.push(f.upload_time_iso_8601);
    all.sort();
    const files = releases[w.version];
    const info = r.data.info ?? {};
    const lic =
      (typeof info.license_expression === "string" && info.license_expression) ||
      (typeof info.license === "string" && info.license.length > 0 && info.license.length <= 60 ? info.license : null) ||
      null;
    w.pypi = {
      created: all[0] ?? null,
      last: all[all.length - 1] ?? null,
      yanked: files && files.length ? files.every((f) => f.yanked) : null,
      license: lic,
    };
  }
}

async function loadDownloads(w: Work, b: SubrequestBudget) {
  if (w.notFound) return;
  const eco = w.input.ecosystem;
  if (eco === "npm") {
    const r = await fetchJson<{ downloads?: number }>(b, `https://api.npmjs.org/downloads/point/last-month/${npmPath(w.input.name)}`);
    if (typeof r.data?.downloads === "number") w.downloads = r.data.downloads;
  } else if (eco === "pypi") {
    const r = await fetchJson<{ data?: { last_month?: number } }>(b, `https://pypistats.org/api/packages/${enc(w.input.name)}/recent`);
    if (typeof r.data?.data?.last_month === "number") w.downloads = r.data.data.last_month;
  }
}

async function loadProject(w: Work, b: SubrequestBudget) {
  if (w.notFound) return;
  w.projectId = pickGithubProject(w);
  if (!w.projectId) return;
  const pr = await fetchJson<DepsDevProject>(b, `${DEPSDEV_BASE}/projects/${enc(w.projectId)}`);
  if (pr.data) w.project = pr.data;
  const sc = pr.data?.scorecard;
  const hasScore = !!sc && ((sc.checks?.length ?? 0) > 0 || typeof sc.overallScore === "number");
  if (!hasScore) {
    const fb = await fetchJson<ScorecardPayload>(b, `${SCORECARD_BASE}/${w.projectId.split("/").map(enc).join("/")}`);
    if (fb.data && (typeof fb.data.score === "number" || (fb.data.checks?.length ?? 0) > 0)) w.scorecardFallback = fb.data;
  }
}

async function loadOsvSingle(w: Work, b: SubrequestBudget) {
  if (!w.version || w.osv) return;
  const r = await fetchJson<{ vulns?: OsvVulnLite[] }>(b, `${OSV_BASE}/query`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ package: { name: w.input.name, ecosystem: OSV_ECOSYSTEM[w.input.ecosystem] }, version: w.version }),
  });
  w.osv = r.data ? { ok: true, vulns: r.data.vulns ?? [] } : { ok: false, vulns: [] };
  if (!r.data) w.errors.push(`OSV query failed (${r.skipped ? "skipped: subrequest budget" : r.status || r.error})`);
}

/** OSV querybatch (1 subrequest) devolve só ids; depois detalha com /query quando há advisories. */
async function loadOsvBatch(works: Work[], b: SubrequestBudget) {
  const targets = works.filter((w) => w.version);
  if (!targets.length) return;
  const r = await fetchJson<{ results?: { vulns?: OsvVulnLite[] }[] }>(b, `${OSV_BASE}/querybatch`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      queries: targets.map((w) => ({ package: { name: w.input.name, ecosystem: OSV_ECOSYSTEM[w.input.ecosystem] }, version: w.version })),
    }),
  });
  if (!r.data) {
    for (const w of targets) {
      w.osv = { ok: false, vulns: [] };
      w.errors.push(`OSV querybatch failed (${r.skipped ? "skipped: subrequest budget" : r.status || r.error})`);
    }
    return;
  }
  const needDetails: Work[] = [];
  targets.forEach((w, i) => {
    const vulns = r.data?.results?.[i]?.vulns ?? [];
    w.osv = { ok: true, vulns };
    if (vulns.some((v) => !/^MAL-/i.test(v.id))) needDetails.push(w);
  });
  await mapLimit(needDetails, CONCURRENCY, (w) => {
    w.osv = null;
    return loadOsvSingle(w, b);
  });
  // Se o detalhe não coube no orçamento, mantém os ids do querybatch (MAL-* continua detetável).
  needDetails.forEach((w, i) => {
    if (!w.osv || !w.osv.ok) {
      const idx = targets.indexOf(w);
      const ids = r.data?.results?.[idx]?.vulns ?? [];
      if (!w.osv) w.osv = { ok: true, vulns: ids };
      void i;
    }
  });
}

// ---------------------------------------------------------------------------
// Scoring determinístico
// ---------------------------------------------------------------------------

const KEY_CHECKS = [
  "Maintained",
  "Code-Review",
  "Branch-Protection",
  "Dangerous-Workflow",
  "Token-Permissions",
  "Vulnerabilities",
  "Signed-Releases",
  "Security-Policy",
  "Binary-Artifacts",
];

const PERMISSIVE = new Set([
  "MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Unlicense", "CC0-1.0", "MPL-2.0", "Zlib",
  "BSL-1.0", "Python-2.0", "PSF-2.0", "MIT-0", "BlueOak-1.0.0", "WTFPL", "Artistic-2.0", "PostgreSQL", "NCSA", "X11", "BSD-3-Clause-Clear",
]);
const WEAK_COPYLEFT = new Set([
  "LGPL-2.0", "LGPL-2.1", "LGPL-3.0", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
  "LGPL-2.0-only", "LGPL-2.0-or-later", "EPL-1.0", "EPL-2.0", "CDDL-1.0", "CDDL-1.1",
]);
const STRONG_COPYLEFT = /^(A?GPL-[23]\.0)(-(only|or-later))?$/;

export type LicenseCategory = "permissive" | "weak_copyleft" | "strong_copyleft" | "other" | "unknown";

function classifySingle(id: string): LicenseCategory {
  const s = id.trim().replace(/^\(|\)$/g, "");
  if (!s || /^non-standard$/i.test(s) || /^unknown$/i.test(s) || /^unlicensed$/i.test(s)) return "unknown";
  if (PERMISSIVE.has(s)) return "permissive";
  if (WEAK_COPYLEFT.has(s)) return "weak_copyleft";
  if (STRONG_COPYLEFT.test(s)) return "strong_copyleft";
  return "other";
}

export function classifyLicenses(licenses: string[]): LicenseCategory {
  if (!licenses.length) return "unknown";
  const rank: Record<LicenseCategory, number> = { permissive: 0, weak_copyleft: 1, other: 2, strong_copyleft: 3, unknown: 4 };
  let best: LicenseCategory | null = null;
  for (const expr of licenses) {
    const orParts = expr.replace(/[()]/g, " ").split(/\s+OR\s+/i);
    let cat: LicenseCategory = "unknown";
    for (const part of orParts) {
      const andCats = part.split(/\s+AND\s+/i).map((p) => classifySingle(p.replace(/\s+WITH\s+.*$/i, "")));
      const worst = andCats.reduce((a, c) => (rank[c] > rank[a] ? c : a), "permissive" as LicenseCategory);
      if (rank[worst] < rank[cat]) cat = worst;
    }
    if (best === null || rank[cat] > rank[best]) best = cat;
  }
  return best ?? "unknown";
}

function daysBetween(iso: string | null | undefined, now: number): number | null {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.floor((now - t) / 86_400_000));
}

function isMalware(v: OsvVulnLite): boolean {
  if (/^MAL-/i.test(v.id)) return true;
  if ((v.aliases ?? []).some((a) => /^MAL-/i.test(a))) return true;
  if ((v.database_specific?.cwe_ids ?? []).includes("CWE-506")) return true;
  return /malicious/i.test(v.summary ?? "");
}

function severityOf(v: OsvVulnLite): string | null {
  const s = v.database_specific?.severity;
  if (!s) return null;
  return s.toUpperCase() === "MODERATE" ? "MEDIUM" : s.toUpperCase();
}

export interface TrustReport {
  ok: true;
  found: boolean;
  package: { ecosystem: Ecosystem; name: string; version: string | null; requested_version: string | null; version_inferred: boolean };
  trust_score: number;
  trust_level: TrustLevel;
  verdict: Verdict;
  licenses: string[];
  license_category: LicenseCategory;
  scorecard: {
    overall: number | null;
    date: string | null;
    source: "deps.dev" | "securityscorecards.dev" | null;
    project: string | null;
    checks: Record<string, number>;
  };
  malware_detected: boolean;
  malware_advisories: string[];
  vulnerabilities: { count: number; critical: number; high: number; ids: string[] };
  typosquat_warning: boolean;
  similar_to: string | null;
  typosquat: { checked: boolean; distance: number | null };
  dependency_count: { direct: number; transitive: number; total: number } | null;
  maintenance: {
    first_published: string | null;
    last_published: string | null;
    version_published: string | null;
    package_age_days: number | null;
    days_since_last_publish: number | null;
    deprecated: boolean;
    deprecated_reason: string | null;
    yanked: boolean;
    monthly_downloads: number | null;
    version_count: number | null;
    stars: number | null;
  };
  score_breakdown: { factor: string; points: number; detail: string }[];
  reasons: string[];
  upstream_errors: string[];
  checked_at: string;
  sources: string[];
}

function npmLicense(doc: NpmVersionDoc | null): string | null {
  if (!doc) return null;
  if (typeof doc.license === "string") return doc.license;
  if (doc.license && typeof doc.license === "object" && doc.license.type) return doc.license.type;
  if (Array.isArray(doc.licenses) && doc.licenses.length) {
    const parts = doc.licenses.map((l) => (typeof l === "string" ? l : l?.type)).filter((x): x is string => !!x);
    if (parts.length) return parts.join(" OR ");
  }
  return null;
}

function scoreWork(w: Work, now: number): TrustReport {
  const eco = w.input.ecosystem;
  const v = w.ver;
  const breakdown: { factor: string; points: number; detail: string }[] = [];
  const reasons: string[] = [];
  const add = (factor: string, points: number, detail: string) => {
    breakdown.push({ factor, points, detail });
    reasons.push(detail);
  };

  let licenses = (v?.licenses ?? []).filter((l) => l && !/^non-standard$/i.test(l));
  if (!licenses.length) {
    const alt = eco === "npm" ? npmLicense(w.npmDoc) : eco === "pypi" ? w.pypi?.license ?? null : null;
    if (alt && !/^unknown$/i.test(alt)) licenses = [alt];
  }
  const licenseCategory = classifyLicenses(licenses);

  const scDeps = w.project?.scorecard;
  const scFromDeps = !!scDeps && ((scDeps.checks?.length ?? 0) > 0 || typeof scDeps.overallScore === "number");
  const sc = scFromDeps ? scDeps! : w.scorecardFallback;
  const scSource: TrustReport["scorecard"]["source"] = sc ? (scFromDeps ? "deps.dev" : "securityscorecards.dev") : null;
  const checks: Record<string, number> = {};
  for (const c of sc?.checks ?? []) if (KEY_CHECKS.includes(c.name)) checks[c.name] = c.score;
  let overall: number | null = typeof sc?.overallScore === "number" ? sc.overallScore : typeof sc?.score === "number" ? sc.score : null;
  if (overall === null && sc?.checks?.length) {
    const valid = sc.checks.filter((c) => c.score >= 0);
    if (valid.length) overall = Math.round((valid.reduce((a, c) => a + c.score, 0) / valid.length) * 10) / 10;
  }

  const vulns = w.osv?.vulns ?? [];
  const malware = vulns.filter(isMalware);
  const nonMalware = vulns.filter((x) => !isMalware(x));
  const critical = nonMalware.filter((x) => severityOf(x) === "CRITICAL").length;
  const high = nonMalware.filter((x) => severityOf(x) === "HIGH").length;

  const deprecated = !!(v?.isDeprecated || w.npmDoc?.deprecated);
  const deprecatedReason =
    v?.deprecatedReason || (typeof w.npmDoc?.deprecated === "string" ? w.npmDoc.deprecated : null) || null;
  const yanked = !!w.pypi?.yanked;

  const pkgDates = (w.pkg?.versions ?? []).map((x) => x.publishedAt).filter((d): d is string => !!d).sort();
  const firstPublished = pkgDates[0] ?? w.pypi?.created ?? null;
  const lastPublished = pkgDates[pkgDates.length - 1] ?? w.pypi?.last ?? null;
  const ageDays = daysBetween(firstPublished, now);
  const sinceLast = daysBetween(lastPublished, now);
  const downloads = w.downloads;

  const typo = findTyposquatCandidate(eco, w.input.name);
  const lowPopularity = downloads !== null ? downloads < 10_000 : true;
  const recent = ageDays !== null ? ageDays < 365 : false;
  // Encontrado se os metadados da versão chegaram ou, quando o orçamento de subrequests do lote
  // não chegou para os metadados, se a lista de versões do pacote contém a versão pedida.
  const listedVersion =
    !!w.version && !w.notFound && (w.pkg?.versions ?? []).some((x) => x.versionKey.version === w.version);
  const inRegistry = !!w.npmDoc || !!w.pypi;
  const found = (!w.notFound && (!!v || listedVersion)) || inRegistry;
  if (found && !v) w.errors.push("deps.dev version metadata not loaded (subrequest budget); license/scorecard may be missing");
  const typosquatWarning = found && !!typo.similar_to && (lowPopularity || recent);

  const stars = typeof w.project?.starsCount === "number" ? w.project.starsCount : null;

  const base: Omit<TrustReport, "trust_score" | "trust_level" | "verdict"> = {
    ok: true,
    found,
    package: {
      ecosystem: eco,
      name: w.input.name,
      version: w.version,
      requested_version: w.input.version ?? null,
      version_inferred: w.inferred,
    },
    licenses,
    license_category: licenseCategory,
    scorecard: { overall, date: sc?.date ?? null, source: scSource, project: w.projectId, checks },
    malware_detected: malware.length > 0,
    malware_advisories: malware.map((m) => m.id),
    vulnerabilities: { count: nonMalware.length, critical, high, ids: nonMalware.map((x) => x.id).slice(0, 25) },
    typosquat_warning: typosquatWarning,
    similar_to: typosquatWarning ? typo.similar_to : null,
    typosquat: { checked: typo.checked, distance: typo.distance },
    dependency_count: w.deps,
    maintenance: {
      first_published: firstPublished,
      last_published: lastPublished,
      version_published: v?.publishedAt ?? null,
      package_age_days: ageDays,
      days_since_last_publish: sinceLast,
      deprecated,
      deprecated_reason: deprecatedReason,
      yanked,
      monthly_downloads: downloads,
      version_count: w.pkg?.versions?.length ?? null,
      stars,
    },
    score_breakdown: breakdown,
    reasons,
    upstream_errors: w.errors,
    checked_at: new Date(now).toISOString(),
    sources: [
      "deps.dev (CC-BY 4.0)",
      "api.securityscorecards.dev (CDLA-Permissive-2.0)",
      "osv.dev",
      ...(eco === "npm" ? ["registry.npmjs.org", "api.npmjs.org/downloads"] : []),
      ...(eco === "pypi" ? ["pypi.org", "pypistats.org"] : []),
    ],
  };

  if (malware.length > 0) {
    add("malware", -100, `MALWARE: known malicious-package advisory(ies) for this version (${malware.map((m) => m.id).join(", ")}).`);
    if (!found) reasons.push("Version is no longer available in deps.dev/registry (typical of removed malicious releases).");
    return { ...base, trust_score: 0, trust_level: "critical", verdict: "block" };
  }

  if (!found) {
    const upstreamFailed = !w.notFound;
    reasons.push(
      upstreamFailed
        ? "Package metadata could not be retrieved from deps.dev (upstream error); trust cannot be established."
        : "Package or version not found in deps.dev; trust cannot be established.",
    );
    return { ...base, trust_score: 0, trust_level: "critical", verdict: "block" };
  }

  breakdown.push({ factor: "base", points: 70, detail: "Base score 70" });

  if (overall === null) add("scorecard", -5, "No OpenSSF Scorecard available for the source repository.");
  else if (overall >= 8) add("scorecard", 15, `OpenSSF Scorecard ${overall}/10 (strong).`);
  else if (overall >= 6) add("scorecard", 10, `OpenSSF Scorecard ${overall}/10 (good).`);
  else if (overall >= 4) add("scorecard", 3, `OpenSSF Scorecard ${overall}/10 (moderate).`);
  else if (overall >= 2) add("scorecard", -10, `OpenSSF Scorecard ${overall}/10 (weak).`);
  else add("scorecard", -20, `OpenSSF Scorecard ${overall}/10 (very weak).`);

  if (checks["Dangerous-Workflow"] === 0) add("scorecard_dangerous_workflow", -10, "Scorecard: dangerous workflow detected.");
  if (checks["Maintained"] === 0) add("scorecard_maintained", -5, "Scorecard: project appears unmaintained.");

  if (licenseCategory === "permissive") add("license", 5, `Permissive license: ${licenses.join(", ")}.`);
  else if (licenseCategory === "weak_copyleft") add("license", 2, `Weak copyleft license: ${licenses.join(", ")}.`);
  else if (licenseCategory === "strong_copyleft") reasons.push(`Strong copyleft license: ${licenses.join(", ")} (check compatibility).`);
  else if (licenseCategory === "other") add("license", -3, `Uncommon or non-standard license: ${licenses.join(", ")}.`);
  else add("license", -8, "No license declared (license unknown).");

  if (downloads !== null) {
    const fmt = downloads.toLocaleString("en-US");
    if (downloads >= 1_000_000) add("popularity", 8, `${fmt} downloads last month (very popular).`);
    else if (downloads >= 100_000) add("popularity", 5, `${fmt} downloads last month (popular).`);
    else if (downloads >= 10_000) add("popularity", 2, `${fmt} downloads last month.`);
    else if (downloads >= 1_000) add("popularity", -3, `Only ${fmt} downloads last month (low adoption).`);
    else add("popularity", -8, `Only ${fmt} downloads last month (very low adoption).`);
  } else if (stars !== null) {
    if (stars >= 1000) add("popularity", 5, `${stars} GitHub stars.`);
    else if (stars >= 100) add("popularity", 2, `${stars} GitHub stars.`);
    else add("popularity", -2, `Only ${stars} GitHub stars.`);
  }

  if (ageDays !== null) {
    if (ageDays < 30) add("age", -15, `Package first published ${ageDays} days ago (very new).`);
    else if (ageDays < 180) add("age", -6, `Package first published ${ageDays} days ago (new).`);
    else if (ageDays >= 730) add("age", 3, `Established package (${Math.floor(ageDays / 365)} years since first release).`);
  }

  if (sinceLast !== null) {
    if (sinceLast > 1095) add("activity", -10, `No releases in ${Math.floor(sinceLast / 365)} years (possibly abandoned).`);
    else if (sinceLast > 730) add("activity", -5, "No releases in over 2 years.");
  }

  if (deprecated) add("deprecated", -25, `Version is deprecated${deprecatedReason ? ": " + deprecatedReason : ""}.`);
  if (yanked) add("yanked", -20, "Release was yanked from PyPI.");

  if (critical > 0) add("vulnerabilities", -15, `${critical} critical vulnerability advisory(ies) affect this version.`);
  else if (high > 0) add("vulnerabilities", -8, `${high} high-severity vulnerability advisory(ies) affect this version.`);
  else if (nonMalware.length > 0) add("vulnerabilities", -3, `${nonMalware.length} vulnerability advisory(ies) affect this version.`);

  if (w.deps && w.deps.total > 200) add("dependencies", -3, `Large dependency graph (${w.deps.total} packages).`);

  if (typosquatWarning) {
    add(
      "typosquat",
      typo.distance === 1 ? -40 : -30,
      `Name is ${typo.distance} edit(s) away from popular package '${typo.similar_to}' and has low adoption or is recent (possible typosquatting).`,
    );
  } else if (typo.similar_to) {
    reasons.push(`Name is similar to popular package '${typo.similar_to}', but adoption is high and the package is established; not flagged.`);
  }

  if (!w.osv || !w.osv.ok) add("osv_unavailable", -5, "OSV malware/vulnerability check unavailable; treat with caution.");

  let score = breakdown.reduce((a, b) => a + b.points, 0);
  score = Math.max(0, Math.min(100, Math.round(score)));

  const level: TrustLevel = score >= 75 ? "high" : score >= 50 ? "medium" : score >= 25 ? "low" : "critical";
  let verdict: Verdict = score >= 75 ? "allow" : score >= 40 ? "review" : "block";
  if ((typosquatWarning || deprecated) && verdict === "allow") verdict = "review";

  return { ...base, trust_score: score, trust_level: level, verdict };
}

function canonical(input: PackageInput): PackageInput {
  const name = normalizePackageName(input.ecosystem, input.name) ?? input.name;
  return { ...input, name };
}

export async function checkPackageTrust(rawInput: PackageInput): Promise<TrustReport & { subrequests: number }> {
  const input = canonical(rawInput);
  const now = Date.now();
  const b = new SubrequestBudget(SINGLE_SUBREQUEST_BUDGET);
  const w = newWork(input);
  await loadPackage(w, b);
  if (!w.notFound) await loadVersion(w, b);
  if (!w.notFound) {
    await Promise.all([loadRegistry(w, b), loadDownloads(w, b), loadDeps(w, b), loadOsvSingle(w, b), loadProject(w, b)]);
  } else {
    await Promise.all([loadRegistry(w, b), loadDownloads(w, b), loadOsvSingle(w, b)]);
  }
  return { ...scoreWork(w, now), subrequests: b.used };
}

export interface BatchTrustResult {
  ok: true;
  summary: {
    total: number;
    found: number;
    not_found: number;
    average_trust_score: number | null;
    lowest_trust_score: number | null;
    malware_detected: number;
    typosquat_warnings: number;
    counts_by_level: Record<TrustLevel, number>;
    counts_by_verdict: Record<Verdict, number>;
    overall_verdict: Verdict;
    blocked: { ecosystem: Ecosystem; name: string; version: string | null }[];
  };
  results: TrustReport[];
  subrequests: number;
  checked_at: string;
  sources: string[];
}

export async function checkBatchTrust(rawInputs: PackageInput[]): Promise<BatchTrustResult> {
  const inputs = rawInputs.map(canonical);
  const now = Date.now();
  const b = new SubrequestBudget(BATCH_SUBREQUEST_BUDGET);
  const works = inputs.map(newWork);

  // Fase 1: lista de versões apenas quando a versão foi omitida (resolver default) — poupa subrequests.
  await mapLimit(works, CONCURRENCY, (w) => (w.inferred ? loadPackage(w, b) : Promise.resolve()));
  // Fase 2: metadados da versão (licenças, deprecação, projeto).
  await mapLimit(works, CONCURRENCY, (w) => loadVersion(w, b));
  // Fase 2b: versões desconhecidas no deps.dev (ex.: malware removido) — confirmar no registo npm/PyPI.
  await mapLimit(works, CONCURRENCY, (w) => (w.notFound ? loadRegistry(w, b) : Promise.resolve()));
  // Fase 3: OSV (malware/vulnerabilidades), incluindo versões removidas dos registos.
  await loadOsvBatch(works, b);
  // Fase 4: enriquecimento por prioridade, dentro do orçamento restante.
  await mapLimit(works, CONCURRENCY, (w) => loadDeps(w, b));
  await mapLimit(works, CONCURRENCY, (w) => loadProject(w, b));
  await mapLimit(works, CONCURRENCY, (w) => loadDownloads(w, b));
  await mapLimit(works, CONCURRENCY, (w) => loadRegistry(w, b));
  // Fase 5: datas de manutenção (lista de versões) para pacotes com versão explícita, se sobrar orçamento.
  await mapLimit(works, CONCURRENCY, (w) => (!w.inferred && !w.pkg && !w.notFound ? loadPackage(w, b) : Promise.resolve()));

  const results = works.map((w) => scoreWork(w, now));

  const counts_by_level: Record<TrustLevel, number> = { high: 0, medium: 0, low: 0, critical: 0 };
  const counts_by_verdict: Record<Verdict, number> = { allow: 0, review: 0, block: 0 };
  let sum = 0;
  let lowest: number | null = null;
  let found = 0;
  let malware = 0;
  let typo = 0;
  const blocked: BatchTrustResult["summary"]["blocked"] = [];
  for (const r of results) {
    counts_by_level[r.trust_level]++;
    counts_by_verdict[r.verdict]++;
    sum += r.trust_score;
    lowest = lowest === null ? r.trust_score : Math.min(lowest, r.trust_score);
    if (r.found) found++;
    if (r.malware_detected) malware++;
    if (r.typosquat_warning) typo++;
    if (r.verdict === "block") blocked.push({ ecosystem: r.package.ecosystem, name: r.package.name, version: r.package.version });
  }
  const overall: Verdict = counts_by_verdict.block > 0 ? "block" : counts_by_verdict.review > 0 ? "review" : "allow";
  return {
    ok: true,
    summary: {
      total: results.length,
      found,
      not_found: results.length - found,
      average_trust_score: results.length ? Math.round((sum / results.length) * 10) / 10 : null,
      lowest_trust_score: lowest,
      malware_detected: malware,
      typosquat_warnings: typo,
      counts_by_level,
      counts_by_verdict,
      overall_verdict: overall,
      blocked,
    },
    results,
    subrequests: b.used,
    checked_at: new Date(now).toISOString(),
    sources: [
      "deps.dev (CC-BY 4.0)",
      "api.securityscorecards.dev (CDLA-Permissive-2.0)",
      "osv.dev",
      "registry.npmjs.org",
      "api.npmjs.org/downloads",
      "pypi.org",
      "pypistats.org",
    ],
  };
}
