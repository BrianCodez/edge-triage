import { describe, expect, it } from "vitest";
import { clean, luhnValid, redact } from "../src/redact";
import { chooseSource, parseWafLog, TriageRequest } from "../src/request";
import { burst, decodeRepeatedly, pathTraversal, scannerUserAgent, signals } from "../src/rules";
import { decide } from "../src/triage";
import { Req, wafLine } from "./fixtures/waf";

const req = (r: Req = {}): TriageRequest => parseWafLog(wafLine(r), "x-forwarded-for")!;

describe("parseWafLog", () => {
  it("reads the fields triage needs", () => {
    const r = req({ uri: "/api/orders/7", args: "a=1", method: "POST", testId: "t-1", source: "203.0.113.9" });
    expect(r).toMatchObject({ uri: "/api/orders/7", args: "a=1", method: "POST", testId: "t-1", wafAction: "ALLOW", country: "US" });
    expect(r.time.toISOString()).toBe("2026-12-07T22:40:10.000Z");
  });

  it("returns undefined for lines that are not WAF request records", () => {
    expect(parseWafLog("not json")).toBeUndefined();
    expect(parseWafLog(JSON.stringify({ hello: "world" }))).toBeUndefined();
  });
});

describe("stage prefix", () => {
  it("judges the path the application sees, not the one with the stage name", () => {
    expect(parseWafLog(wafLine({ uri: "/live/api/items" }), undefined, "/live")!.uri).toBe("/api/items");
    expect(parseWafLog(wafLine({ uri: "/live" }), undefined, "/live")!.uri).toBe("/");
    expect(parseWafLog(wafLine({ uri: "/lively/x" }), undefined, "/live")!.uri).toBe("/lively/x");
    expect(parseWafLog(wafLine({ uri: "/live/api/items" }))!.uri).toBe("/live/api/items");
  });
});

describe("chooseSource", () => {
  const xff = (value: string) => [{ name: "X-Forwarded-For", value }];

  it("uses the first forwarded address when a source header is configured", () => {
    expect(chooseSource(xff("203.0.113.9, 10.0.0.1"), "192.0.2.1", "x-forwarded-for")).toEqual({ source: "203.0.113.9", sourceFrom: "forwarded-header" });
  });

  it("falls back to the socket address when the header is missing or not an address", () => {
    expect(chooseSource([], "192.0.2.1", "x-forwarded-for")).toEqual({ source: "192.0.2.1", sourceFrom: "client-ip" });
    expect(chooseSource(xff("<script>"), "192.0.2.1", "x-forwarded-for")).toEqual({ source: "192.0.2.1", sourceFrom: "client-ip" });
  });

  it("ignores the forwarded header unless configured to trust it", () => {
    expect(chooseSource(xff("203.0.113.9"), "192.0.2.1")).toEqual({ source: "192.0.2.1", sourceFrom: "client-ip" });
  });
});

describe("redaction", () => {
  it("masks card-number-shaped values that pass the Luhn check", () => {
    expect(redact("card=4111111111111111&x=1")).toBe("card=[card]&x=1");
    expect(redact("pan 4111-1111-1111-1111 ok")).toBe("pan [card] ok");
    expect(luhnValid("4111111111111111")).toBe(true);
  });

  it("leaves numbers that are not card-shaped", () => {
    expect(redact("order=1234567890123456")).toBe("order=1234567890123456"); // fails Luhn
    expect(redact("id=12345")).toBe("id=12345");
  });

  it("caps length", () => {
    expect(clean("a".repeat(20), 5)).toBe("aaaaa…");
  });
});

describe("scanner user agents", () => {
  it.each(["sqlmap/1.7.2#stable (https://sqlmap.org)", "Mozilla/5.00 (Nikto/2.5.0)", "Nuclei - Open-source project"])("matches %s", (ua) => {
    expect(scannerUserAgent(req({ ua }))?.rule).toBe("scanner-user-agent");
  });

  it("does not match a browser", () => {
    expect(scannerUserAgent(req())).toBeUndefined();
  });
});

describe("path traversal", () => {
  it.each([
    ["/api/../../etc/passwd", "path traversal"],
    ["/api/%2e%2e%2f%2e%2e%2fetc/passwd", "path traversal (encoded)"],
    ["/api/..%252f..%252fetc%252fpasswd", "path traversal (multiply encoded)"],
    ["/static/..\\..\\windows\\win.ini", "path traversal"],
  ])("matches %s", (uri, reason) => {
    expect(pathTraversal(req({ uri }))?.reason).toBe(reason);
  });

  it("checks the query string too", () => {
    expect(pathTraversal(req({ uri: "/api/items", args: "file=..%2F..%2Fsecret" }))?.rule).toBe("path-traversal");
  });

  it.each(["/api/items", "/api/items..json", "/docs/v1.2..3", "/api/items?x=a..b"])("does not match %s", (uri) => {
    expect(pathTraversal(req({ uri }))).toBeUndefined();
  });

  it("stops decoding once the text is stable", () => {
    expect(decodeRepeatedly("%25252e")).toEqual({ decoded: ".", passes: 3 });
    expect(decodeRepeatedly("plain")).toEqual({ decoded: "plain", passes: 0 });
  });
});

describe("burst", () => {
  it("fires only above the per-minute limit", () => {
    expect(burst(30, 30)).toBeUndefined();
    expect(burst(31, 30)?.rule).toBe("burst");
  });
});

describe("signals", () => {
  it("finds nothing odd about a normal request", () => {
    expect(signals(req({ uri: "/api/items" }))).toEqual([]);
    expect(signals(req({ uri: "/api/login", method: "POST" }))).toEqual([]);
  });

  it.each([
    [{ uri: "/.env" }, ["unknown-path", "sensitive-path"]],
    [{ uri: "/wp-admin/setup-config.php" }, ["unknown-path", "sensitive-path"]],
    [{ uri: "/api/items", ua: "python-requests/2.32" }, ["tool-user-agent"]],
    [{ uri: "/api/items", ua: "" }, ["no-user-agent"]],
    [{ uri: "/api/items", method: "PROPFIND" }, ["unusual-method"]],
    [{ uri: "/api/items", args: "q=1%27%20or%20%271%27%3D%271" }, ["injection-pattern"]],
  ] as const)("flags %o", (r, expected) => {
    expect(signals(req(r))).toEqual(expected);
  });
});

describe("decide", () => {
  const config = { burstPerMinute: 30 };

  it("gives no verdict to a normal request", () => {
    expect(decide(req(), 1, config)).toBeUndefined();
  });

  it("blocks on a fixed rule, scanner first", () => {
    expect(decide(req({ ua: "sqlmap/1.7", uri: "/api/../etc/passwd" }), 1, config)).toMatchObject({ verdict: "block", decidedBy: "rule:scanner-user-agent" });
    expect(decide(req({ uri: "/api/../etc/passwd" }), 1, config)).toMatchObject({ verdict: "block", decidedBy: "rule:path-traversal" });
    expect(decide(req(), 31, config)).toMatchObject({ verdict: "block", decidedBy: "rule:burst" });
  });

  it("watches a suspicious request that no rule settles", () => {
    expect(decide(req({ uri: "/.git/config" }), 1, config)).toMatchObject({ verdict: "watch", decidedBy: "fallback", signals: ["unknown-path", "sensitive-path"] });
  });
});
