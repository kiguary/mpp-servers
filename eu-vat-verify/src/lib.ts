export const EU = ["AT","BE","BG","CY","CZ","DE","DK","EE","EL","ES","FI","FR","HR","HU","IE","IT","LT","LU","LV","MT","NL","PL","PT","RO","SE","SI","SK","XI"];

export function normalizeVat(input: string, cc?: string) {
  let s = input.toUpperCase().replace(/[^A-Z0-9]/g, "");
  let country = cc?.toUpperCase();
  if (!country && /^[A-Z]{2}/.test(s)) { country = s.slice(0, 2); s = s.slice(2); }
  else if (country && s.startsWith(country)) s = s.slice(2);
  if (country === "GR") country = "EL";
  return { country, number: s };
}

export function validateIban(raw: string) {
  const iban = raw.toUpperCase().replace(/\s+/g, "");
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$/.test(iban)) return { iban, valid: false, reason: "formato inválido" };
  const r = iban.slice(4) + iban.slice(0, 4);
  let rem = 0;
  for (const ch of r) {
    const v = ch >= "A" ? (ch.charCodeAt(0) - 55).toString() : ch;
    for (const d of v) rem = (rem * 10 + Number(d)) % 97;
  }
  return { iban, country: iban.slice(0, 2), valid: rem === 1, reason: rem === 1 ? "ok" : "checksum mod-97 falhou" };
}

export async function viesCheck(country: string, number: string) {
  const res = await fetch("https://ec.europa.eu/taxation_customs/vies/rest-api/check-vat-number", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ countryCode: country, vatNumber: number }),
  });
  const j: any = await res.json().catch(() => ({}));
  if (!res.ok || j.errorWrappers) return { ok: false, error: j.errorWrappers?.[0]?.error ?? "HTTP " + res.status };
  const clean = (v: string) => (v && v !== "---" ? v : null);
  return { ok: true, valid: !!j.valid, country, vatNumber: number, name: clean(j.name), address: clean(j.address), checkedAt: j.requestDate, source: "EU VIES" };
}

