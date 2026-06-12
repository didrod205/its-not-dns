import { describe, it, expect } from "vitest";
import { findHostsOverrides, isLoopback } from "../src/hosts.js";

const SAMPLE = `# comment
127.0.0.1   localhost
255.255.255.255 broadcasthost
10.0.0.50   api.example.com staging.example.com  # pinned during incident
# 1.2.3.4   api.example.com (old, commented out)
::1         localhost
`;

describe("findHostsOverrides", () => {
  it("finds the line that pins a host", () => {
    expect(findHostsOverrides(SAMPLE, "api.example.com")).toEqual([{ ip: "10.0.0.50", line: 4 }]);
  });
  it("matches any alias on the line, case-insensitively", () => {
    expect(findHostsOverrides(SAMPLE, "STAGING.example.com")).toEqual([{ ip: "10.0.0.50", line: 4 }]);
  });
  it("ignores comments and unrelated hosts", () => {
    expect(findHostsOverrides(SAMPLE, "example.com")).toEqual([]);
  });
  it("can return multiple matches", () => {
    const multi = "1.1.1.1 a.test\n2.2.2.2 a.test\n";
    expect(findHostsOverrides(multi, "a.test")).toHaveLength(2);
  });
});

describe("isLoopback", () => {
  it("classifies loopbacks", () => {
    expect(isLoopback("127.0.0.1")).toBe(true);
    expect(isLoopback("127.1.2.3")).toBe(true);
    expect(isLoopback("::1")).toBe(true);
    expect(isLoopback("10.0.0.50")).toBe(false);
  });
});
