// The verdict engine. Pure: takes Findings, produces the three-verse check
// lines and THE verdict. Priority order mirrors how often each layer is
// actually the culprit when someone says "the site is down for me".

import type { Findings, Diagnosis, CheckLine, Verdict, Culprit, ResolverAnswer } from "./types.js";
import { isLoopback } from "./hosts.js";

const eq = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

/** Do any two successful resolver answers disagree about the address set? */
export function resolversDisagree(answers: ResolverAnswer[]): { a: ResolverAnswer; b: ResolverAnswer } | null {
  const ok = answers.filter((x) => !x.error);
  for (let i = 1; i < ok.length; i++) {
    if (!eq(ok[0]!.addresses, ok[i]!.addresses)) return { a: ok[0]!, b: ok[i]! };
  }
  return null;
}

function verdictOf(culprit: Culprit, f: Findings): Verdict {
  const host = f.target.host;
  const mk = (wasDns: boolean, line: string, explanation: string, fix?: string): Verdict => ({
    wasDns,
    culprit,
    line,
    explanation,
    fix,
  });

  switch (culprit) {
    case "hosts-override": {
      const o = f.dns.hostsOverride![0]!;
      return mk(
        true,
        "It was DNS. (Well — your hosts file.)",
        `/etc/hosts line ${o.line} pins ${host} to ${o.ip}, shadowing real DNS for every app on this machine.`,
        `Remove or comment line ${o.line} in /etc/hosts.`,
      );
    }
    case "nxdomain":
      return mk(
        true,
        "It was DNS.",
        `${host} does not exist (NXDOMAIN) according to the resolvers that answered. Expired domain, typo, or a deleted record.`,
        "Check the spelling, then the domain's registrar/zone.",
      );
    case "no-records":
      return mk(
        true,
        "It was DNS.",
        `${host} exists but has no A/AAAA records — there is literally no address to connect to.`,
        "Add an A/AAAA (or fix the CNAME target).",
      );
    case "resolver-disagreement":
      return mk(
        true,
        "It was DNS.",
        "Your resolvers are telling different stories — classic split-horizon, stale cache, or mid-propagation change.",
        "Flush your DNS cache / drop off the VPN and re-run; if it persists, wait out the TTL.",
      );
    case "lookup-vs-dns":
      return mk(
        true,
        "It was DNS. (Your OS, specifically.)",
        "Raw DNS answers fine, but getaddrinfo — the path your apps actually use — returns something else. Local cache, mDNS, or resolver config.",
        "Flush the system DNS cache (macOS: `sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder`).",
      );
    case "ipv6-only-mismatch":
      return mk(
        true,
        "It was DNS. (The AAAA kind.)",
        "Only IPv6 records resolve here (or only v4 connects). Apps preferring the broken family will fail while curl works.",
        "Fix the AAAA record or the v6 route — or stop publishing AAAA you don't serve.",
      );
    case "all-ips-dead":
      return mk(
        false,
        "It wasn't DNS. The server is down.",
        "DNS answered fine — but nothing is listening on any resolved address. That's an outage (or a firewall), not name resolution.",
        `Check the service/process on ${f.target.host}:${f.target.port}, then the firewall path.`,
      );
    case "some-ips-dead": {
      const dead = f.tcp.filter((t) => !t.ok).map((t) => t.ip).join(", ");
      return mk(
        false,
        "It wasn't DNS. (But DNS is serving corpses.)",
        `Some resolved addresses don't answer (${dead}). Users land on a dead IP at random — "works sometimes" incarnate.`,
        "Pull the dead addresses out of the record set (or fix those hosts).",
      );
    }
    case "cert-expired":
      return mk(
        false,
        "It wasn't DNS. It was the certificate.",
        `The TLS certificate expired ${Math.abs(f.tls!.daysToExpiry!)} day(s) ago (${f.tls!.validTo}).`,
        "Renew the cert / check the auto-renewal job that silently died.",
      );
    case "cert-not-yet-valid":
      return mk(
        false,
        "It wasn't DNS. It was the certificate. (From the future.)",
        `The cert isn't valid until ${f.tls!.validFrom} — clock skew or a misissued cert.`,
        "Check the server clock and the issuance.",
      );
    case "cert-host-mismatch":
      return mk(
        false,
        "It wasn't DNS. It was the certificate.",
        `The cert doesn't cover ${host} (SANs: ${(f.tls!.subjectAltNames ?? []).slice(0, 4).join(", ") || "none"}).`,
        "Reissue with the right names, or fix which vhost serves this name.",
      );
    case "cert-self-signed":
      return mk(
        false,
        "It wasn't DNS. It was the certificate. (It vouches for itself.)",
        "The chain ends in a self-signed cert your clients won't trust.",
        "Serve the full chain from a real CA (or pin it internally on purpose).",
      );
    case "tls-failed":
      return mk(
        false,
        "It wasn't DNS. The TLS handshake failed.",
        `TCP connects, but TLS dies: ${f.tls?.error ?? "handshake error"}. Wrong port, protocol mismatch, or a middlebox.`,
        `Confirm ${f.target.port} actually speaks TLS (try --port 80 / http://).`,
      );
    case "redirect-loop":
      return mk(
        false,
        "It wasn't DNS. It's a redirect loop.",
        `The server keeps redirecting in a circle (${f.http!.hops.length} hops) — usually proxy/CDN https-detection gone wrong.`,
        "Check X-Forwarded-Proto handling between CDN/proxy and origin.",
      );
    case "http-5xx":
      return mk(
        false,
        "It wasn't DNS. The app is on fire.",
        `Connection, TLS, and routing all fine — the application answers ${f.http!.finalStatus}.`,
        "Read the app/server logs; this one's honest work.",
      );
    case "http-4xx":
      return mk(
        false,
        `It wasn't DNS. The server says ${f.http!.finalStatus}.`,
        "Transport is healthy; the request itself is refused (auth/path/vhost).",
        undefined,
      );
    case "slow-ttfb":
      return mk(
        false,
        "It wasn't DNS. It's just… slow.",
        `Everything works, but first byte took ${f.http!.ttfbMs} ms — backend latency, not resolution.`,
        "Profile the backend; DNS is innocent today.",
      );
    case "none":
      return mk(
        false,
        "It wasn't DNS. Everything checks out from here.",
        "Resolution, connectivity, TLS, and HTTP all pass on this machine. If it's broken for someone else — run this from THEIR machine. (It'll be DNS.)",
        undefined,
      );
  }
}

/** Pick the culprit by walking the blame chain in priority order. */
export function decideCulprit(f: Findings, slowMs = 2000): Culprit {
  const dns = f.dns;

  if (dns.hostsOverride && dns.hostsOverride.length > 0) {
    const surprising = dns.hostsOverride.some((o) => !isLoopback(o.ip)) || f.target.host !== "localhost";
    if (surprising) return "hosts-override";
  }

  const aOk = dns.a.filter((x) => !x.error);
  const allNx = dns.a.length > 0 && dns.a.every((x) => x.error === "ENOTFOUND" || x.error === "NXDOMAIN");
  if (allNx) return "nxdomain";

  const anyAddresses = aOk.some((x) => x.addresses.length > 0) || dns.aaaa.some((x) => !x.error && x.addresses.length > 0);
  if (dns.a.length > 0 && !anyAddresses) return "no-records";

  if (resolversDisagree(dns.a)) return "resolver-disagreement";

  if (dns.lookup && !dns.lookup.error && aOk.length > 0) {
    const sysSet = new Set(aOk.flatMap((x) => x.addresses).concat(dns.aaaa.filter((x) => !x.error).flatMap((x) => x.addresses)));
    const lookupMiss = dns.lookup.addresses.length > 0 && dns.lookup.addresses.every((ip) => !sysSet.has(ip));
    if (lookupMiss && (!dns.hostsOverride || dns.hostsOverride.length === 0)) return "lookup-vs-dns";
  }
  if (dns.lookup?.error && anyAddresses) return "lookup-vs-dns";

  const v4 = aOk.some((x) => x.addresses.length > 0);
  const v6 = dns.aaaa.some((x) => !x.error && x.addresses.length > 0);
  if (!v4 && v6 && f.tcp.length > 0 && f.tcp.every((t) => !t.ok)) return "ipv6-only-mismatch";

  if (f.tcp.length > 0) {
    const dead = f.tcp.filter((t) => !t.ok);
    if (dead.length === f.tcp.length) return "all-ips-dead";
    if (dead.length > 0) return "some-ips-dead";
  }

  if (f.tls) {
    if (!f.tls.ok) {
      if (f.tls.daysToExpiry !== undefined && f.tls.daysToExpiry < 0) return "cert-expired";
      if (f.tls.error === "CERT_NOT_YET_VALID") return "cert-not-yet-valid";
      if (f.tls.hostCovered === false) return "cert-host-mismatch";
      if (f.tls.selfSigned) return "cert-self-signed";
      return "tls-failed";
    }
    if (f.tls.daysToExpiry !== undefined && f.tls.daysToExpiry < 0) return "cert-expired";
  }

  if (f.http) {
    if (f.http.redirectLoop || f.http.tooManyRedirects) return "redirect-loop";
    if (f.http.finalStatus !== undefined && f.http.finalStatus >= 500) return "http-5xx";
    if (f.http.finalStatus !== undefined && f.http.finalStatus >= 400) return "http-4xx";
    if (f.http.ttfbMs !== undefined && f.http.ttfbMs > slowMs) return "slow-ttfb";
  }

  return "none";
}

function fmtMs(ms?: number): string {
  return ms === undefined ? "" : ` (${ms} ms)`;
}

/** Build the three-verse check lines (what the console prints under each verse). */
export function buildLines(f: Findings): CheckLine[] {
  const L: CheckLine[] = [];
  const dns = f.dns;

  // Verse 1 — It's not DNS.
  if (dns.hostsOverride && dns.hostsOverride.length > 0) {
    const o = dns.hostsOverride[0]!;
    L.push({ verse: 1, ok: false, text: `/etc/hosts overrides ${f.target.host} → ${o.ip}`, detail: `line ${o.line}` });
  } else {
    L.push({ verse: 1, ok: true, text: "no /etc/hosts override" });
  }
  for (const ans of dns.a) {
    if (ans.error) {
      L.push({ verse: 1, ok: false, text: `A @${ans.resolver}: ${ans.error}` });
    } else {
      L.push({
        verse: 1,
        ok: ans.addresses.length > 0,
        text: `A @${ans.resolver}: ${ans.addresses.join(", ") || "no records"}${fmtMs(ans.ms)}`,
      });
    }
  }
  const aaaaOk = dns.aaaa.filter((x) => !x.error && x.addresses.length > 0);
  if (aaaaOk.length > 0) {
    L.push({ verse: 1, ok: true, text: `AAAA: ${aaaaOk[0]!.addresses.slice(0, 2).join(", ")}${aaaaOk[0]!.addresses.length > 2 ? "…" : ""}` });
  }
  if (dns.cnameChain.length > 0) {
    L.push({ verse: 1, ok: true, text: `CNAME chain: ${[f.target.host, ...dns.cnameChain].join(" → ")}` });
  }
  if (dns.lookup) {
    L.push({
      verse: 1,
      ok: !dns.lookup.error,
      text: dns.lookup.error
        ? `getaddrinfo (what your apps use): ${dns.lookup.error}`
        : `getaddrinfo: ${dns.lookup.addresses.slice(0, 3).join(", ")}${fmtMs(dns.lookup.ms)}`,
    });
  }
  const disagreement = resolversDisagree(dns.a);
  if (disagreement) {
    L.push({
      verse: 1,
      ok: false,
      text: `resolvers disagree: @${disagreement.a.resolver} ≠ @${disagreement.b.resolver}`,
    });
  }

  // Verse 2 — There's no way it's DNS. (TCP/TLS/HTTP)
  for (const t of f.tcp) {
    L.push({ verse: 2, ok: t.ok, text: t.ok ? `tcp ${t.ip}:${f.target.port}${fmtMs(t.ms)}` : `tcp ${t.ip}:${f.target.port} — ${t.error}` });
  }
  if (f.tls) {
    if (f.tls.ok) {
      const exp = f.tls.daysToExpiry !== undefined ? `, expires in ${f.tls.daysToExpiry}d` : "";
      L.push({ verse: 2, ok: f.tls.daysToExpiry !== undefined && f.tls.daysToExpiry < 14 ? "warn" : true, text: `tls ok (${f.tls.issuer ?? "unknown CA"}${exp})${fmtMs(f.tls.ms)}` });
    } else {
      L.push({ verse: 2, ok: false, text: `tls: ${f.tls.error ?? "failed"}` });
    }
  }
  if (f.http) {
    if (f.http.error) {
      L.push({ verse: 2, ok: false, text: `http: ${f.http.error}` });
    } else {
      for (const hop of f.http.hops.slice(0, 6)) {
        const arrow = hop.location ? ` → ${hop.location}` : "";
        L.push({ verse: 2, ok: hop.status < 400, text: `http ${hop.status} ${hop.url}${arrow}` });
      }
      if (f.http.ttfbMs !== undefined) {
        L.push({ verse: 2, ok: f.http.ttfbMs > 2000 ? "warn" : true, text: `first byte in ${f.http.ttfbMs} ms` });
      }
    }
  }

  return L;
}

export function analyze(f: Findings, slowMs = 2000): Diagnosis {
  const culprit = decideCulprit(f, slowMs);
  return { findings: f, lines: buildLines(f), verdict: verdictOf(culprit, f) };
}
