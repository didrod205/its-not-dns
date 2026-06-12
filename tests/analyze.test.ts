import { describe, it, expect } from "vitest";
import { analyze, decideCulprit, resolversDisagree } from "../src/analyze.js";
import type { Findings, ResolverAnswer } from "../src/types.js";

// Synthetic findings — the verdict engine is pure, so every culprit is testable
// without a network.

const T = { host: "api.example.com", port: 443, scheme: "https" as const, path: "/" };

const ans = (resolver: string, addresses: string[], error?: string): ResolverAnswer =>
  error ? { resolver, addresses: [], error } : { resolver, addresses };

const HEALTHY: Findings = {
  target: T,
  dns: {
    lookup: { addresses: ["93.184.216.34"] },
    a: [ans("system", ["93.184.216.34"]), ans("1.1.1.1", ["93.184.216.34"]), ans("8.8.8.8", ["93.184.216.34"])],
    aaaa: [ans("system", [])],
    cnameChain: [],
  },
  tcp: [{ ip: "93.184.216.34", ok: true, ms: 20 }],
  tls: { ok: true, daysToExpiry: 80, issuer: "Let's Encrypt", hostCovered: true },
  http: { ok: true, hops: [{ url: "https://api.example.com/", status: 200 }], finalStatus: 200, ttfbMs: 150 },
};

const mod = (over: Partial<Findings>): Findings => ({ ...HEALTHY, ...over });

describe("decideCulprit — the blame chain, in priority order", () => {
  it("healthy → none", () => {
    expect(decideCulprit(HEALTHY)).toBe("none");
  });

  it("hosts override beats everything", () => {
    const f = mod({ dns: { ...HEALTHY.dns, hostsOverride: [{ ip: "10.0.0.50", line: 4 }] } });
    expect(decideCulprit(f)).toBe("hosts-override");
    expect(analyze(f).verdict.wasDns).toBe(true);
    expect(analyze(f).verdict.line).toContain("hosts file");
  });

  it("NXDOMAIN everywhere → nxdomain (It was DNS.)", () => {
    const f = mod({
      dns: { ...HEALTHY.dns, lookup: { addresses: [], error: "ENOTFOUND" }, a: [ans("system", [], "ENOTFOUND"), ans("1.1.1.1", [], "ENOTFOUND")], aaaa: [] },
      tcp: [],
      tls: undefined,
      http: undefined,
    });
    expect(decideCulprit(f)).toBe("nxdomain");
    expect(analyze(f).verdict.line).toBe("It was DNS.");
  });

  it("domain exists but zero records → no-records", () => {
    const f = mod({
      dns: { ...HEALTHY.dns, lookup: { addresses: [], error: "ENOTFOUND" }, a: [ans("system", []), ans("1.1.1.1", [])], aaaa: [ans("system", [])] },
      tcp: [],
      tls: undefined,
      http: undefined,
    });
    expect(decideCulprit(f)).toBe("no-records");
  });

  it("resolvers disagreeing → resolver-disagreement", () => {
    const f = mod({
      dns: { ...HEALTHY.dns, a: [ans("system", ["10.0.0.1"]), ans("1.1.1.1", ["93.184.216.34"])] },
    });
    expect(decideCulprit(f)).toBe("resolver-disagreement");
    expect(analyze(f).verdict.wasDns).toBe(true);
  });

  it("getaddrinfo missing while DNS answers → lookup-vs-dns", () => {
    const f = mod({
      dns: { ...HEALTHY.dns, lookup: { addresses: [], error: "EAI_AGAIN" } },
    });
    expect(decideCulprit(f)).toBe("lookup-vs-dns");
    expect(analyze(f).verdict.line).toContain("Your OS");
  });

  it("all IPs dead → all-ips-dead (NOT dns)", () => {
    const f = mod({ tcp: [{ ip: "93.184.216.34", ok: false, error: "ETIMEDOUT" }], tls: undefined, http: undefined });
    const v = analyze(f).verdict;
    expect(v.culprit).toBe("all-ips-dead");
    expect(v.wasDns).toBe(false);
    expect(v.line).toContain("server is down");
  });

  it("some IPs dead → some-ips-dead with the corpse list", () => {
    const f = mod({
      tcp: [
        { ip: "93.184.216.34", ok: true, ms: 12 },
        { ip: "93.184.216.35", ok: false, error: "ETIMEDOUT" },
      ],
    });
    const v = analyze(f).verdict;
    expect(v.culprit).toBe("some-ips-dead");
    expect(v.explanation).toContain("93.184.216.35");
  });

  it("expired cert → cert-expired, with day math in the explanation", () => {
    const f = mod({ tls: { ok: false, error: "CERT_EXPIRED", daysToExpiry: -41, validTo: "Apr 12 2015", hostCovered: true } });
    const v = analyze(f).verdict;
    expect(v.culprit).toBe("cert-expired");
    expect(v.explanation).toContain("41 day");
  });

  it("hostname mismatch → cert-host-mismatch listing SANs", () => {
    const f = mod({
      tls: { ok: false, error: "HOSTNAME_MISMATCH", daysToExpiry: 70, hostCovered: false, subjectAltNames: ["*.badssl.com", "badssl.com"] },
    });
    const v = analyze(f).verdict;
    expect(v.culprit).toBe("cert-host-mismatch");
    expect(v.explanation).toContain("*.badssl.com");
  });

  it("self-signed → cert-self-signed", () => {
    const f = mod({ tls: { ok: false, error: "DEPTH_ZERO_SELF_SIGNED_CERT", selfSigned: true, hostCovered: true, daysToExpiry: 100 } });
    expect(decideCulprit(f)).toBe("cert-self-signed");
  });

  it("redirect loop → redirect-loop", () => {
    const f = mod({
      http: { ok: false, hops: [{ url: "a", status: 301, location: "b" }, { url: "b", status: 301, location: "a" }], redirectLoop: true },
    });
    expect(decideCulprit(f)).toBe("redirect-loop");
  });

  it("5xx → http-5xx; 4xx → http-4xx; slow → slow-ttfb", () => {
    expect(decideCulprit(mod({ http: { ...HEALTHY.http!, finalStatus: 503 } }))).toBe("http-5xx");
    expect(decideCulprit(mod({ http: { ...HEALTHY.http!, finalStatus: 404 } }))).toBe("http-4xx");
    expect(decideCulprit(mod({ http: { ...HEALTHY.http!, ttfbMs: 4000 } }))).toBe("slow-ttfb");
    expect(decideCulprit(mod({ http: { ...HEALTHY.http!, ttfbMs: 4000 } }), 5000)).toBe("none");
  });

  it("priority: hosts-override beats a dead server; dead server beats a bad cert", () => {
    const messy = mod({
      dns: { ...HEALTHY.dns, hostsOverride: [{ ip: "10.0.0.50", line: 2 }] },
      tcp: [{ ip: "10.0.0.50", ok: false, error: "ECONNREFUSED" }],
      tls: { ok: false, error: "CERT_EXPIRED", daysToExpiry: -5, hostCovered: true },
    });
    expect(decideCulprit(messy)).toBe("hosts-override");
    const deadAndExpired = mod({
      tcp: [{ ip: "93.184.216.34", ok: false, error: "ETIMEDOUT" }],
      tls: { ok: false, error: "CERT_EXPIRED", daysToExpiry: -5, hostCovered: true },
    });
    expect(decideCulprit(deadAndExpired)).toBe("all-ips-dead");
  });
});

describe("resolversDisagree", () => {
  it("ignores errored answers and detects set differences", () => {
    expect(resolversDisagree([ans("a", ["1.1.1.1"]), ans("b", [], "TIMEOUT"), ans("c", ["1.1.1.1"])])).toBeNull();
    expect(resolversDisagree([ans("a", ["1.1.1.1"]), ans("c", ["2.2.2.2"])])).not.toBeNull();
  });
});

describe("verse lines", () => {
  it("healthy findings produce all-green verses", () => {
    const d = analyze(HEALTHY);
    expect(d.lines.filter((l) => l.verse === 1).every((l) => l.ok === true)).toBe(true);
    expect(d.lines.some((l) => l.text.includes("A @1.1.1.1"))).toBe(true);
    expect(d.lines.some((l) => l.text.includes("first byte"))).toBe(true);
  });
  it("a cert near expiry renders as a warning line", () => {
    const d = analyze(mod({ tls: { ok: true, daysToExpiry: 3, issuer: "LE", hostCovered: true } }));
    const tlsLine = d.lines.find((l) => l.text.startsWith("tls ok"));
    expect(tlsLine?.ok).toBe("warn");
  });
});
