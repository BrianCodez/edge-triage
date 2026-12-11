// One request as triage sees it, parsed from an AWS WAF log record.
import { isIP } from "node:net";

export type TriageRequest = {
  /** When WAF saw the request. */
  time: Date;
  requestId: string;
  /** The source triage judges and may block. */
  source: string;
  /** Where `source` came from: the forwarded header (test harness) or the socket address. */
  sourceFrom: "forwarded-header" | "client-ip";
  country: string;
  method: string;
  uri: string;
  args: string;
  userAgent: string;
  /** Set by the traffic and smoke scripts so a run can find its own verdicts. */
  testId?: string;
  wafAction: string;
  labels: string[];
};

type WafHeader = { name: string; value: string };

type WafLogRecord = {
  timestamp: number;
  action: string;
  httpRequest: {
    clientIp: string;
    country?: string;
    headers?: WafHeader[];
    uri: string;
    args?: string;
    httpMethod: string;
    requestId?: string;
  };
  labels?: { name: string }[];
};

const header = (headers: WafHeader[], name: string) =>
  headers.find((h) => h.name.toLowerCase() === name.toLowerCase())?.value;

/**
 * Choose the source address. With a source header configured (the test
 * harness sends documentation-range addresses in X-Forwarded-For so one
 * machine can play many sources), the first valid address in it wins;
 * otherwise the socket address. A forwarded header can be forged by anyone
 * talking to the API directly, so real deployments trust it only behind a CDN.
 */
export function chooseSource(headers: WafHeader[], clientIp: string, sourceHeader?: string): Pick<TriageRequest, "source" | "sourceFrom"> {
  if (sourceHeader) {
    const first = header(headers, sourceHeader)?.split(",")[0]?.trim();
    if (first && isIP(first)) return { source: first, sourceFrom: "forwarded-header" };
  }
  return { source: clientIp, sourceFrom: "client-ip" };
}

/**
 * WAF on an API Gateway stage logs the path with the stage name in front
 * (/live/api/items). Rules judge the path the application sees, so the prefix
 * is removed. Found by the first live run: every normal request looked like
 * an unknown path.
 */
export function stripPrefix(uri: string, prefix?: string): string {
  if (!prefix) return uri;
  if (uri === prefix) return "/";
  return uri.startsWith(`${prefix}/`) ? uri.slice(prefix.length) : uri;
}

/** Parse one WAF log line. Returns undefined for anything that is not a WAF request record. */
export function parseWafLog(message: string, sourceHeader?: string, pathPrefix?: string): TriageRequest | undefined {
  let record: WafLogRecord;
  try {
    record = JSON.parse(message);
  } catch {
    return undefined;
  }
  const http = record?.httpRequest;
  if (!http || typeof http.uri !== "string" || typeof http.clientIp !== "string") return undefined;
  const headers = Array.isArray(http.headers) ? http.headers : [];
  return {
    time: new Date(record.timestamp),
    requestId: http.requestId ?? "",
    ...chooseSource(headers, http.clientIp, sourceHeader),
    country: http.country ?? "",
    method: http.httpMethod ?? "",
    uri: stripPrefix(http.uri, pathPrefix),
    args: http.args ?? "",
    userAgent: header(headers, "user-agent") ?? "",
    testId: header(headers, "x-edge-triage-test-id"),
    wafAction: record.action ?? "",
    labels: (record.labels ?? []).map((l) => l.name),
  };
}
