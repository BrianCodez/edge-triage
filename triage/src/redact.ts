// Redaction for anything stored in the verdict log or sent to the model.
// Card-number-shaped values (13 to 19 digits, optionally separated by spaces
// or dashes, passing the Luhn check) become [card]. Authorization headers and
// cookies never reach triage: WAF redacts them before logging.

const CARD_CANDIDATE = /\b\d(?:[ -]?\d){12,18}\b/g;

export function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

export function redact(text: string): string {
  return text.replace(CARD_CANDIDATE, (match) => (luhnValid(match.replace(/[ -]/g, "")) ? "[card]" : match));
}

/** Redact, then cap the length so one huge request cannot bloat a record. */
export function clean(text: string, max: number): string {
  const r = redact(text);
  return r.length > max ? `${r.slice(0, max)}…` : r;
}
