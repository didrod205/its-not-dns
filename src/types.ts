// Data model. Probes (node-only) fill a Findings object; the pure verdict
// engine and renderers consume it. Everything here is browser-safe.

export interface Target {
  /** Hostname to investigate, lowercased, no trailing dot. */
  host: string;
  port: number;
  /** Scheme implied by the input (https default). */
  scheme: "http" | "https";
  /** Path+query to request (default "/"). */
  path: string;
}

/** One resolver's answer for a record type. */
export interface ResolverAnswer {
  /** "system" | "1.1.1.1" | "8.8.8.8" | custom ip */
  resolver: string;
  /** Sorted addresses; empty = no records. */
  addresses: string[];
  /** Error code when the query failed outright (NXDOMAIN, TIMEOUT, REFUSED…). */
  error?: string;
  ms?: number;
}

export interface DnsFindings {
  /** What getaddrinfo (the OS path apps actually use) said. */
  lookup?: { addresses: string[]; error?: string; ms?: number };
  /** /etc/hosts lines matching the host, if any. */
  hostsOverride?: { ip: string; line: number }[];
  /** Per-resolver A answers. */
  a: ResolverAnswer[];
  /** Per-resolver AAAA answers. */
  aaaa: ResolverAnswer[];
  /** CNAME chain from the host (empty if none). */
  cnameChain: string[];
  /** TTL of the first A record from the system resolver, when known. */
  ttl?: number;
}

export interface TcpAttempt {
  ip: string;
  ok: boolean;
  ms?: number;
  error?: string;
}

export interface TlsFindings {
  ok: boolean;
  error?: string;
  /** Days until expiry (negative = already expired). */
  daysToExpiry?: number;
  validFrom?: string;
  validTo?: string;
  issuer?: string;
  selfSigned?: boolean;
  /** Does the cert cover the host (CN/SAN match)? */
  hostCovered?: boolean;
  subjectAltNames?: string[];
  ms?: number;
}

export interface HttpHop {
  url: string;
  status: number;
  location?: string;
}

export interface HttpFindings {
  ok: boolean;
  error?: string;
  hops: HttpHop[];
  finalStatus?: number;
  redirectLoop?: boolean;
  tooManyRedirects?: boolean;
  server?: string;
  ttfbMs?: number;
}

/** Everything the probes gathered. Optional sections = probe skipped/failed. */
export interface Findings {
  target: Target;
  dns: DnsFindings;
  tcp: TcpAttempt[];
  tls?: TlsFindings;
  http?: HttpFindings;
}

export type Culprit =
  | "hosts-override"
  | "nxdomain"
  | "no-records"
  | "resolver-disagreement"
  | "lookup-vs-dns"
  | "ipv6-only-mismatch"
  | "all-ips-dead"
  | "some-ips-dead"
  | "cert-expired"
  | "cert-not-yet-valid"
  | "cert-host-mismatch"
  | "cert-self-signed"
  | "tls-failed"
  | "redirect-loop"
  | "http-5xx"
  | "http-4xx"
  | "slow-ttfb"
  | "none";

export interface CheckLine {
  /** Which verse this line belongs to: 1 = DNS, 2 = "no way it's DNS" (everything else). */
  verse: 1 | 2;
  ok: boolean | "warn";
  text: string;
  detail?: string;
}

export interface Verdict {
  /** True when the answer to the haiku is yes. */
  wasDns: boolean;
  culprit: Culprit;
  /** The verdict sentence, e.g. "It was DNS." or "It wasn't DNS. It was the certificate." */
  line: string;
  explanation: string;
  fix?: string;
}

export interface Diagnosis {
  findings: Findings;
  lines: CheckLine[];
  verdict: Verdict;
}
