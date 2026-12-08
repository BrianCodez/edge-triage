// Synthetic WAF log records. Addresses come from the documentation ranges
// (RFC 5737); nothing here is real traffic.
import { gzipSync } from "node:zlib";
import type { CloudWatchLogsEvent } from "aws-lambda";

export type Req = {
  uri?: string;
  args?: string;
  method?: string;
  ua?: string;
  source?: string;
  clientIp?: string;
  testId?: string;
  time?: number;
  action?: string;
};

export function wafRecord(r: Req = {}) {
  const headers = [
    { name: "Host", value: "api.example.test" },
    ...(r.ua === undefined ? [{ name: "User-Agent", value: "Mozilla/5.0 (X11; Linux x86_64)" }] : r.ua === "" ? [] : [{ name: "User-Agent", value: r.ua }]),
    ...(r.source ? [{ name: "X-Forwarded-For", value: `${r.source}, 10.0.0.1` }] : []),
    ...(r.testId ? [{ name: "x-edge-triage-test-id", value: r.testId }] : []),
    { name: "authorization", value: "REDACTED" },
  ];
  return {
    timestamp: r.time ?? Date.parse("2026-12-07T22:40:10Z"),
    formatVersion: 1,
    webaclId: "arn:aws:wafv2:us-east-1:000000000000:regional/webacl/edge-triage-dev-acl/00000000",
    terminatingRuleId: "Default_Action",
    action: r.action ?? "ALLOW",
    httpSourceName: "APIGW",
    httpRequest: {
      clientIp: r.clientIp ?? "192.0.2.1",
      country: "US",
      headers,
      uri: r.uri ?? "/api/items",
      args: r.args ?? "",
      httpVersion: "HTTP/1.1",
      httpMethod: r.method ?? "GET",
      requestId: `req-${Math.random().toString(36).slice(2, 10)}`,
    },
    labels: [],
  };
}

export const wafLine = (r: Req = {}) => JSON.stringify(wafRecord(r));

export function logsEvent(lines: string[], messageType = "DATA_MESSAGE"): CloudWatchLogsEvent {
  const payload = {
    messageType,
    owner: "000000000000",
    logGroup: "aws-waf-logs-edge-triage-dev",
    logStream: "us-east-1_edge-triage-dev-acl_0",
    subscriptionFilters: ["edge-triage-dev-triage"],
    logEvents: lines.map((message, i) => ({ id: `evt-${i}-${message.length}`, timestamp: 0, message })),
  };
  return { awslogs: { data: gzipSync(Buffer.from(JSON.stringify(payload))).toString("base64") } };
}
