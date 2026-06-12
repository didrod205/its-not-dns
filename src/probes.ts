// Node-only probes. Each is time-boxed and failure-tolerant: a failed check is
// itself a finding, never a crash. The only network traffic is to the target
// and to the DNS resolvers being compared — there is no service of ours.

import { promises as dns, Resolver } from "node:dns";
import { lookup } from "node:dns/promises";
import { connect as tcpConnect } from "node:net";
import { connect as tlsConnect, type PeerCertificate } from "node:tls";
import { readFileSync } from "node:fs";
import type { Target, Findings, DnsFindings, ResolverAnswer, TcpAttempt, TlsFindings, HttpFindings, HttpHop } from "./types.js";
import { findHostsOverrides } from "./hosts.js";
import { isIpLiteral } from "./target.js";

const now = () => Date.now();

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`${label} timed out after ${ms} ms`)), ms);
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e) => {
        clearTimeout(t);
        reject(e);
      },
    );
  });
}

const errCode = (e: unknown): string => {
  const any = e as { code?: string; message?: string };
  return any.code ?? (any.message ?? "ERROR").slice(0, 60);
};

async function queryResolver(label: string, servers: string[] | null, host: string, type: "A" | "AAAA", timeout: number): Promise<ResolverAnswer> {
  const started = now();
  try {
    let addresses: string[];
    if (servers === null) {
      addresses = type === "A" ? await withTimeout(dns.resolve4(host), timeout, "query") : await withTimeout(dns.resolve6(host), timeout, "query");
    } else {
      const r = new Resolver({ timeout, tries: 1 });
      r.setServers(servers);
      const q = type === "A" ? r.resolve4.bind(r) : r.resolve6.bind(r);
      addresses = await withTimeout(
        new Promise<string[]>((res, rej) => q(host, (err, addrs) => (err ? rej(err) : res(addrs)))),
        timeout + 500,
        "query",
      );
    }
    return { resolver: label, addresses: [...addresses].sort(), ms: now() - started };
  } catch (e) {
    const code = errCode(e);
    // "no records of this type" is an empty answer, not an error
    if (code === "ENODATA") return { resolver: label, addresses: [], ms: now() - started };
    return { resolver: label, addresses: [], error: code === "ENOTFOUND" ? "ENOTFOUND" : code, ms: now() - started };
  }
}

export async function probeDns(target: Target, extraResolver: string | undefined, timeout: number): Promise<DnsFindings> {
  const host = target.host;
  const findings: DnsFindings = { a: [], aaaa: [], cnameChain: [] };

  if (isIpLiteral(host)) return findings; // verse 1 is skipped for IPs

  // hosts file
  try {
    const content = readFileSync(process.platform === "win32" ? "C:\\Windows\\System32\\drivers\\etc\\hosts" : "/etc/hosts", "utf8");
    const overrides = findHostsOverrides(content, host);
    if (overrides.length > 0) findings.hostsOverride = overrides;
  } catch {
    // unreadable hosts file → nothing to report
  }

  // getaddrinfo — the path real apps take
  try {
    const started = now();
    const res = await withTimeout(lookup(host, { all: true }), timeout, "getaddrinfo");
    findings.lookup = { addresses: res.map((r) => r.address).sort(), ms: now() - started };
  } catch (e) {
    findings.lookup = { addresses: [], error: errCode(e) };
  }

  const resolvers: Array<[string, string[] | null]> = [
    ["system", null],
    ["1.1.1.1", ["1.1.1.1"]],
    ["8.8.8.8", ["8.8.8.8"]],
  ];
  if (extraResolver) resolvers.push([extraResolver, [extraResolver]]);

  findings.a = await Promise.all(resolvers.map(([label, servers]) => queryResolver(label, servers, host, "A", timeout)));
  findings.aaaa = await Promise.all(
    resolvers.slice(0, 1).concat([resolvers[1]!]).map(([label, servers]) => queryResolver(label, servers, host, "AAAA", timeout)),
  );

  // CNAME chain (best effort, max 5 hops)
  try {
    let cur = host;
    for (let i = 0; i < 5; i++) {
      const cnames = await withTimeout(dns.resolveCname(cur), timeout, "cname");
      if (cnames.length === 0) break;
      findings.cnameChain.push(cnames[0]!);
      cur = cnames[0]!;
    }
  } catch {
    // ENODATA / ENOTFOUND ends the chain — fine
  }

  try {
    const any = await withTimeout(dns.resolveAny(host).catch(() => []), timeout, "any");
    const a = (any as Array<{ type?: string; ttl?: number }>).find((r) => r.type === "A" && typeof r.ttl === "number");
    if (a?.ttl !== undefined) findings.ttl = a.ttl;
  } catch {
    // many resolvers refuse ANY — fine
  }

  return findings;
}

export async function probeTcp(ips: string[], port: number, timeout: number): Promise<TcpAttempt[]> {
  const attempt = (ip: string): Promise<TcpAttempt> =>
    new Promise((resolve) => {
      const started = now();
      const sock = tcpConnect({ host: ip, port, family: ip.includes(":") ? 6 : 4 });
      const done = (ok: boolean, error?: string) => {
        sock.destroy();
        resolve(ok ? { ip, ok, ms: now() - started } : { ip, ok, error });
      };
      sock.setTimeout(timeout, () => done(false, `timeout after ${timeout} ms`));
      sock.once("connect", () => done(true));
      sock.once("error", (e) => done(false, errCode(e)));
    });
  return Promise.all(ips.slice(0, 4).map(attempt));
}

/** Node types these as string | string[] depending on the cert — take the first. */
function first(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

function coversHost(cert: PeerCertificate, host: string): boolean {
  const names: string[] = [];
  const cn = first(cert.subject?.CN);
  if (cn) names.push(cn);
  if (cert.subjectaltname) {
    for (const part of cert.subjectaltname.split(",")) {
      const m = part.trim().match(/^DNS:(.+)$/i);
      if (m) names.push(m[1]!);
    }
  }
  return names.some((n) => {
    const name = n.toLowerCase();
    if (name === host) return true;
    if (name.startsWith("*.")) {
      const suffix = name.slice(1); // ".example.com"
      return host.endsWith(suffix) && host.slice(0, -suffix.length).split(".").length === 1 && host.length > suffix.length;
    }
    return false;
  });
}

export async function probeTls(target: Target, ip: string | undefined, timeout: number): Promise<TlsFindings> {
  return new Promise((resolve) => {
    const started = now();
    const sock = tlsConnect({
      host: ip ?? target.host,
      servername: target.host,
      port: target.port,
      rejectUnauthorized: false, // we do the judging, not the socket
      timeout,
    });
    const finish = (out: TlsFindings) => {
      sock.destroy();
      resolve(out);
    };
    sock.setTimeout(timeout, () => finish({ ok: false, error: `timeout after ${timeout} ms` }));
    sock.once("error", (e) => finish({ ok: false, error: errCode(e) }));
    sock.once("secureConnect", () => {
      const cert = sock.getPeerCertificate(true);
      if (!cert || Object.keys(cert).length === 0) {
        return finish({ ok: false, error: "no certificate presented" });
      }
      const validTo = new Date(cert.valid_to);
      const validFrom = new Date(cert.valid_from);
      const days = Math.floor((validTo.getTime() - Date.now()) / 86400000);
      const notYetValid = validFrom.getTime() > Date.now();
      const issuerCert = cert.issuerCertificate;
      const authErr = String(sock.authorizationError ?? "");
      const selfSigned =
        authErr.includes("SELF_SIGNED") ||
        (issuerCert && cert.fingerprint === issuerCert.fingerprint) ||
        undefined;
      const hostCovered = coversHost(cert, target.host);
      const sans = (cert.subjectaltname ?? "")
        .split(",")
        .map((s) => s.trim().replace(/^DNS:/i, ""))
        .filter(Boolean);
      const expired = days < 0;
      const authorized = sock.authorized;
      const ok = authorized && !expired && hostCovered && !notYetValid;
      finish({
        ok,
        error: ok
          ? undefined
          : expired
            ? "CERT_EXPIRED"
            : notYetValid
              ? "CERT_NOT_YET_VALID"
              : !hostCovered
                ? "HOSTNAME_MISMATCH"
                : authErr || "untrusted",
        daysToExpiry: days,
        validFrom: cert.valid_from,
        validTo: cert.valid_to,
        issuer: first(cert.issuer?.O) ?? first(cert.issuer?.CN),
        selfSigned: selfSigned === undefined ? undefined : Boolean(selfSigned),
        hostCovered,
        subjectAltNames: sans.slice(0, 8),
        ms: now() - started,
      });
    });
  });
}

export async function probeHttp(target: Target, timeout: number): Promise<HttpFindings> {
  const hops: HttpHop[] = [];
  const seen = new Set<string>();
  let url = `${target.scheme}://${target.host}${target.port === (target.scheme === "https" ? 443 : 80) ? "" : `:${target.port}`}${target.path}`;
  const started = now();
  let server: string | undefined;

  for (let i = 0; i < 10; i++) {
    if (seen.has(url)) return { ok: false, hops, redirectLoop: true, server, ttfbMs: now() - started };
    seen.add(url);
    let res: Response;
    try {
      res = await fetch(url, {
        redirect: "manual",
        signal: AbortSignal.timeout(timeout),
        headers: { "user-agent": "its-not-dns (+https://github.com/didrod205/its-not-dns)" },
      });
    } catch (e) {
      const cause = (e as { cause?: { code?: string } }).cause;
      return { ok: false, hops, error: cause?.code ?? errCode(e), server, ttfbMs: now() - started };
    }
    server = res.headers.get("server") ?? server;
    const location = res.headers.get("location") ?? undefined;
    hops.push({ url, status: res.status, location });
    res.body?.cancel().catch(() => {});
    if (res.status >= 300 && res.status < 400 && location) {
      url = new URL(location, url).toString();
      continue;
    }
    return { ok: res.status < 400, hops, finalStatus: res.status, server, ttfbMs: now() - started };
  }
  return { ok: false, hops, tooManyRedirects: true, server, ttfbMs: now() - started };
}

export interface ProbeOptions {
  timeout: number;
  resolver?: string;
  skipHttp?: boolean;
}

/** Run the whole blame chain against a target. */
export async function probeAll(target: Target, opts: ProbeOptions): Promise<Findings> {
  const dnsFindings = await probeDns(target, opts.resolver, opts.timeout);

  // Addresses to connect to: prefer what apps would use (lookup), else resolver answers.
  let ips: string[] = [];
  if (isIpLiteral(target.host)) ips = [target.host];
  else if (dnsFindings.lookup && dnsFindings.lookup.addresses.length > 0) ips = dnsFindings.lookup.addresses;
  else ips = [...new Set(dnsFindings.a.filter((x) => !x.error).flatMap((x) => x.addresses))];

  const tcp = ips.length > 0 ? await probeTcp(ips, target.port, opts.timeout) : [];

  let tls: TlsFindings | undefined;
  const aliveIp = tcp.find((t) => t.ok)?.ip;
  if (target.scheme === "https" && aliveIp) {
    tls = await probeTls(target, aliveIp, opts.timeout);
  }

  let http: HttpFindings | undefined;
  if (!opts.skipHttp && aliveIp) {
    http = await probeHttp(target, Math.max(opts.timeout, 5000));
  }

  return { target, dns: dnsFindings, tcp, tls, http };
}
