// Normalização de nomes partilhada pela ingestão e pela pesquisa.
export function normalizeName(input: string): string {
  return input
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/&/g, " and ")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim()
    .replace(/\s+/g, " ");
}

export function tokensOf(normalized: string): string[] {
  return normalized ? normalized.split(" ").filter(Boolean) : [];
}

const STOP = new Set(["the", "of", "and", "de", "la", "le", "el", "al", "bin", "ibn", "da", "do", "van", "von", "y", "e"]);

/** Tokens úteis para a query FTS (sem stopwords se sobrarem outros). */
export function searchTokens(normalized: string): string[] {
  const all = [...new Set(tokensOf(normalized))].filter((t) => t.length >= 2 || /^\d+$/.test(t));
  const filtered = all.filter((t) => !STOP.has(t));
  return (filtered.length ? filtered : all).slice(0, 8);
}

export function jaroWinkler(a: string, b: string): number {
  if (a === b) return 1;
  const la = a.length, lb = b.length;
  if (!la || !lb) return 0;
  const range = Math.max(0, Math.floor(Math.max(la, lb) / 2) - 1);
  const ma = new Array<boolean>(la).fill(false);
  const mb = new Array<boolean>(lb).fill(false);
  let m = 0;
  for (let i = 0; i < la; i++) {
    const lo = Math.max(0, i - range), hi = Math.min(i + range + 1, lb);
    for (let j = lo; j < hi; j++) {
      if (mb[j] || a[i] !== b[j]) continue;
      ma[i] = true; mb[j] = true; m++;
      break;
    }
  }
  if (!m) return 0;
  let t = 0, k = 0;
  for (let i = 0; i < la; i++) {
    if (!ma[i]) continue;
    while (!mb[k]) k++;
    if (a[i] !== b[k]) t++;
    k++;
  }
  t /= 2;
  const jaro = (m / la + m / lb + (m - t) / m) / 3;
  let p = 0;
  while (p < 4 && p < la && p < lb && a[p] === b[p]) p++;
  return jaro + p * 0.1 * (1 - jaro);
}

/** Similaridade de tokens: média entre Jaccard e cobertura dos tokens da query (com tolerância fuzzy por token). */
export function tokenSimilarity(q: string[], c: string[]): number {
  if (!q.length || !c.length) return 0;
  const cs = new Set(c);
  let matched = 0;
  for (const t of q) {
    if (cs.has(t)) { matched += 1; continue; }
    let best = 0;
    for (const u of c) {
      if (Math.abs(u.length - t.length) > 2) continue;
      const s = jaroWinkler(t, u);
      if (s > best) best = s;
    }
    if (best >= 0.9) matched += 0.85;
  }
  const coverage = matched / q.length;
  const union = new Set([...q, ...c]).size;
  const inter = q.filter((t) => cs.has(t)).length;
  const jaccard = inter / union;
  return 0.5 * coverage + 0.5 * Math.max(jaccard, coverage * (q.length / Math.max(q.length, c.length)));
}

export function nameSimilarity(qn: string, cn: string): number {
  if (!qn || !cn) return 0;
  if (qn === cn) return 1;
  const qt = tokensOf(qn), ct = tokensOf(cn);
  const jw = jaroWinkler(qn, cn);
  const jwSorted = jaroWinkler([...qt].sort().join(" "), [...ct].sort().join(" "));
  const tok = tokenSimilarity(qt, ct);
  let score = Math.max(jw, jwSorted, tok);
  // Penaliza candidatos curtos contidos na query (ex.: alias "MARIA" vs "Maria Silva Santos"):
  // o Jaro-Winkler sozinho dá ~0.85 só por prefixo comum.
  const coverage = queryCoverage(qt, ct);
  if (coverage < 0.75) score = Math.min(score, Math.max(tok, coverage));
  return Math.min(1, score);
}

/** Fração dos tokens da query cobertos por tokens do candidato (exato ou fuzzy >= 0.9). */
export function queryCoverage(q: string[], c: string[]): number {
  if (!q.length || !c.length) return 0;
  const cs = new Set(c);
  let matched = 0;
  for (const t of q) {
    if (cs.has(t)) { matched += 1; continue; }
    let best = 0;
    for (const u of c) {
      if (Math.abs(u.length - t.length) > 2) continue;
      const v = jaroWinkler(t, u);
      if (v > best) best = v;
    }
    if (best >= 0.9) matched += 0.85;
  }
  return matched / q.length;
}
