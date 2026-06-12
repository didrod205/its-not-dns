// Public, browser-safe API: the verdict engine and renderers work on Findings
// from anywhere (tests inject them; a playground could too). The probes and
// CLI are node-only and not exported here.

export type {
  Target,
  ResolverAnswer,
  DnsFindings,
  TcpAttempt,
  TlsFindings,
  HttpHop,
  HttpFindings,
  Findings,
  Culprit,
  CheckLine,
  Verdict,
  Diagnosis,
} from "./types.js";

export { parseTarget, isIpLiteral } from "./target.js";
export { findHostsOverrides, isLoopback } from "./hosts.js";
export type { HostsEntry } from "./hosts.js";
export { analyze, decideCulprit, buildLines, resolversDisagree } from "./analyze.js";
export { renderMarkdown, renderJSON } from "./render/markdown.js";
