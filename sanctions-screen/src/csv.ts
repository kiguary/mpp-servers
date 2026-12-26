// Parser CSV incremental byte a byte. Nunca materializa o ficheiro inteiro:
// recebe blocos (Uint8Array) e emite registos completos com o offset de bytes onde começam.
export type CsvRecord = { fields: string[]; start: number; end: number };

const QUOTE = 0x22, CR = 0x0d, LF = 0x0a;

export class CsvStreamParser {
  private delim: number;
  private field: number[] = [];
  private fields: string[] = [];
  private inQuotes = false;
  private quotePending = false; // vimos uma aspa dentro de campo citado; decidir no próximo byte
  private fieldStarted = false;
  private recordStart: number;
  private pos: number; // offset absoluto do próximo byte
  private pendingCR = false;
  private readonly decoder = new TextDecoder("utf-8", { fatal: false });

  constructor(delimiter: "," | ";", startOffset = 0) {
    this.delim = delimiter.charCodeAt(0);
    this.pos = startOffset;
    this.recordStart = startOffset;
  }

  private decodeField(): string {
    return this.decoder.decode(new Uint8Array(this.field));
  }

  private endField() {
    this.fields.push(this.decodeField());
    this.field = [];
    this.fieldStarted = false;
  }

  private endRecord(out: CsvRecord[]) {
    this.endField();
    const fields = this.fields;
    this.fields = [];
    // ignora linhas totalmente vazias
    if (!(fields.length === 1 && fields[0] === "")) out.push({ fields, start: this.recordStart, end: this.pos });
  }

  /** Processa um bloco; devolve registos completos. */
  push(chunk: Uint8Array): CsvRecord[] {
    const out: CsvRecord[] = [];
    for (let i = 0; i < chunk.length; i++) {
      const b = chunk[i];
      const abs = this.pos;
      this.pos++;
      if (this.pendingCR) {
        this.pendingCR = false;
        if (b === LF) { this.recordStart = this.pos; continue; }
      }
      if (this.inQuotes) {
        if (this.quotePending) {
          this.quotePending = false;
          if (b === QUOTE) { this.field.push(QUOTE); continue; }
          this.inQuotes = false;
          // cai para o processamento normal deste byte
        } else if (b === QUOTE) {
          this.quotePending = true;
          continue;
        } else {
          this.field.push(b);
          continue;
        }
      }
      if (b === QUOTE && !this.fieldStarted) {
        this.inQuotes = true;
        this.fieldStarted = true;
      } else if (b === this.delim) {
        this.endField();
      } else if (b === LF || b === CR) {
        this.endRecord(out);
        this.recordStart = this.pos;
        if (b === CR) this.pendingCR = true;
      } else {
        this.field.push(b);
        this.fieldStarted = true;
      }
    }
    return out;
  }

  /** Termina o stream (EOF): emite o último registo se não acabou em newline. */
  finish(): CsvRecord[] {
    const out: CsvRecord[] = [];
    if (this.quotePending) { this.quotePending = false; this.inQuotes = false; }
    if (this.field.length || this.fields.length || this.fieldStarted) this.endRecord(out);
    return out;
  }

  /** Offset absoluto já consumido. */
  get offset(): number { return this.pos; }
}

/** Lê um ReadableStream em blocos e chama onRecords; usado para fixtures/streams completos. */
export async function parseCsvStream(
  stream: ReadableStream<Uint8Array>,
  delimiter: "," | ";",
  onRecords: (records: CsvRecord[]) => Promise<void> | void,
): Promise<number> {
  const parser = new CsvStreamParser(delimiter, 0);
  const reader = stream.getReader();
  let count = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    const recs = parser.push(value);
    count += recs.length;
    if (recs.length) await onRecords(recs);
  }
  const tail = parser.finish();
  count += tail.length;
  if (tail.length) await onRecords(tail);
  return count;
}
