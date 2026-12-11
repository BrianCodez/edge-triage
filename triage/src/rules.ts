// Fixed rules. They settle the clear cases without a model, so they are
// cheap, predictable and unit-tested. Each returns a reason when it matches.
import type { TriageRequest } from "./request";

export type RuleMatch = { rule: string; reason: string };

const SCANNER_UA =
  /\b(sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|feroxbuster|wpscan|acunetix|nessus|openvas|w3af|whatweb|ffuf|hydra|zmeu|jorgee)\b/i;

/** Known scanner and attack-tool user agents. */
export function scannerUserAgent(req: TriageRequest): RuleMatch | undefined {
  const m = req.userAgent.match(SCANNER_UA);
  return m ? { rule: "scanner-user-agent", reason: `scanner user agent: ${m[1].toLowerCase()}` } : undefined;
}

/**
 * Percent-decode until the text stops changing (at most `max` passes) and
 * report how many passes it took. Double encoding (%252e%252e%252f) is the
 * classic way past a filter that decodes once.
 */
export function decodeRepeatedly(text: string, max = 4): { decoded: string; passes: number } {
  let current = text;
  let passes = 0;
  for (; passes < max; passes++) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      next = current.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
    }
    if (next === current) break;
    current = next;
  }
  return { decoded: current, passes };
}

const TRAVERSAL = [
  /(^|[\\/])\.\.([\\/]|$)/, // ../ or ..\ as a path segment
  /\/etc\/(passwd|shadow|hosts)\b/i,
  /\b(win|boot)\.ini\b/i,
  /\0/, // null byte
];

/** Path traversal in the path or query, including encoded and double-encoded forms. */
export function pathTraversal(req: TriageRequest): RuleMatch | undefined {
  for (const part of [req.uri, req.args]) {
    const { decoded, passes } = decodeRepeatedly(part);
    if (TRAVERSAL.some((re) => re.test(decoded))) {
      const how = passes > 1 ? " (multiply encoded)" : passes === 1 ? " (encoded)" : "";
      return { rule: "path-traversal", reason: `path traversal${how}` };
    }
  }
  return undefined;
}

/** More requests from one source in one minute than a person would send. */
export function burst(countThisMinute: number, perMinute: number): RuleMatch | undefined {
  return countThisMinute > perMinute
    ? { rule: "burst", reason: `burst: ${countThisMinute} requests from one source this minute (limit ${perMinute})` }
    : undefined;
}

// Signals make a request suspicious without settling it. In M3 a suspicious
// request that no rule settles is recorded as "watch"; from M4 the model
// judges it.
const KNOWN_ROUTES = [/^\/$/, /^\/health$/, /^\/api\/(items|orders)(\/\d+)?$/, /^\/api\/login$/];
const SENSITIVE_PATH = /(\/\.(env|git|aws|ssh|htaccess|htpasswd)\b|wp-(admin|login)|phpmyadmin|server-status|\/admin\b|\/backup|\.(bak|sql|old|swp)$|config\.(php|json|yml))/i;
const TOOL_UA = /^(curl|wget|python-requests|python-urllib|go-http-client|java\/|libwww-perl|okhttp|apache-httpclient|httpie)/i;
const INJECTION = /(<script|\bunion\s+select\b|'\s*or\s*'?1'?\s*=\s*'?1|\$\{jndi:|;\s*(cat|ls|id|whoami)\b|\b(sleep|benchmark)\s*\()/i;
const NORMAL_METHODS = new Set(["GET", "POST", "HEAD", "OPTIONS"]);

export function signals(req: TriageRequest): string[] {
  const path = decodeRepeatedly(req.uri).decoded;
  const query = decodeRepeatedly(req.args).decoded;
  const found: string[] = [];
  if (!KNOWN_ROUTES.some((re) => re.test(path))) found.push("unknown-path");
  if (SENSITIVE_PATH.test(path)) found.push("sensitive-path");
  if (!NORMAL_METHODS.has(req.method.toUpperCase())) found.push("unusual-method");
  if (req.userAgent === "") found.push("no-user-agent");
  else if (TOOL_UA.test(req.userAgent)) found.push("tool-user-agent");
  if (INJECTION.test(`${path}?${query}`)) found.push("injection-pattern");
  return found;
}
