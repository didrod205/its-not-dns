import { describe, it, expect } from "vitest";
import { analyze } from "../src/analyze.js";
import { renderMarkdown, renderJSON } from "../src/render/markdown.js";
import { renderConsole } from "../src/render/console.js";
import type { Findings } from "../src/types.js";

const FOUND_IT: Findings = {
  target: { host: "shop.example.com", port: 443, scheme: "https", path: "/" },
  dns: {
    lookup: { addresses: ["1.2.3.4"] },
    a: [
      { resolver: "system", addresses: ["1.2.3.4"] },
      { resolver: "1.1.1.1", addresses: ["5.6.7.8"] },
    ],
    aaaa: [],
    cnameChain: ["edge.cdn.example.net"],
  },
  tcp: [{ ip: "1.2.3.4", ok: true, ms: 9 }],
};

describe("renderers", () => {
  const d = analyze(FOUND_IT);

  it("console prints all three verses and the verdict", () => {
    const out = renderConsole(d);
    expect(out).toContain("It's not DNS.");
    expect(out).toContain("There's no way it's DNS.");
    expect(out).toContain("It was DNS.");
    expect(out).toContain("CNAME chain: shop.example.com → edge.cdn.example.net");
    expect(out).toContain("resolvers disagree");
  });

  it("markdown leads with the verdict quote", () => {
    const md = renderMarkdown(d);
    expect(md.startsWith("# its-not-dns — shop.example.com:443")).toBe(true);
    expect(md).toContain("> **“It was DNS.”**");
    expect(md).toContain("## “It's not DNS.”");
  });

  it("json round-trips the diagnosis", () => {
    const parsed = JSON.parse(renderJSON(d));
    expect(parsed.verdict.culprit).toBe("resolver-disagreement");
    expect(parsed.findings.target.host).toBe("shop.example.com");
  });
});
