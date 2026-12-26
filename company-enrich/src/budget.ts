/** Shared outbound fetch budget. Workers Free allows 50 subrequests; we stay at or below 45. */

export const SINGLE_SUBREQUEST_BUDGET = 24;
export const BATCH_SUBREQUEST_BUDGET = 45;
export const MAX_REDIRECTS = 4;
export const HTML_BYTE_CAP = 512 * 1024;
export const TEXT_BYTE_CAP = 32 * 1024;
export const FETCH_TIMEOUT_MS = 4000;
export const PROBE_TIMEOUT_MS = 2500;
export const USER_AGENT = "company-enrich/0.1.0 (+https://company-enrich.kiguary.workers.dev)";
export const CONCURRENCY = 5;

export class SubrequestBudget {
  used = 0;
  constructor(readonly limit: number) {}

  get remaining(): number {
    return Math.max(0, this.limit - this.used);
  }

  tryTake(n = 1): boolean {
    if (this.used + n > this.limit) return false;
    this.used += n;
    return true;
  }
}

export async function mapPool<T, R>(items: T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i], i);
    }
  }
  const n = Math.max(1, Math.min(limit, items.length || 1));
  await Promise.all(Array.from({ length: items.length === 0 ? 0 : n }, () => worker()));
  return out;
}

export function timeoutSignal(ms: number): AbortSignal {
  return AbortSignal.timeout(ms);
}

export async function readCappedBytes(body: ReadableStream<Uint8Array> | null, cap: number): Promise<{ bytes: Uint8Array; truncated: boolean }> {
  if (!body) return { bytes: new Uint8Array(), truncated: false };
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (total < cap) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remaining = cap - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        truncated = true;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
    if (!truncated) {
      const peek = await reader.read();
      if (!peek.done) truncated = true;
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
      /* ignore */
    }
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    bytes.set(c, offset);
    offset += c.byteLength;
  }
  return { bytes, truncated };
}

export function cappedStream(body: ReadableStream<Uint8Array> | null, cap: number): { stream: ReadableStream<Uint8Array> | null; state: { truncated: boolean; bytes: number } } {
  const state = { truncated: false, bytes: 0 };
  if (!body) return { stream: null, state };
  const reader = body.getReader();
  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (state.bytes >= cap) {
        state.truncated = true;
        try {
          await reader.cancel();
        } catch {
          /* ignore */
        }
        controller.close();
        return;
      }
      const { done, value } = await reader.read();
      if (done) {
        controller.close();
        return;
      }
      if (!value) return;
      const remaining = cap - state.bytes;
      if (value.byteLength > remaining) {
        controller.enqueue(value.subarray(0, remaining));
        state.bytes = cap;
        state.truncated = true;
        try {
          await reader.cancel();
        } catch {
          /* ignore */
        }
        controller.close();
        return;
      }
      state.bytes += value.byteLength;
      controller.enqueue(value);
    },
    cancel() {
      return reader.cancel();
    },
  });
  return { stream, state };
}

export async function drain(response: Response): Promise<void> {
  try {
    if (response.body) await response.arrayBuffer();
  } catch {
    /* ignore */
  }
}
