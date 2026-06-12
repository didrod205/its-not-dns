import { describe, it, expect } from "vitest";
import { parseTarget, isIpLiteral } from "../src/target.js";

describe("parseTarget", () => {
  it("parses bare hosts with https defaults", () => {
    expect(parseTarget("Example.com")).toEqual({ host: "example.com", port: 443, scheme: "https", path: "/" });
  });
  it("parses URLs with scheme, port, and path", () => {
    expect(parseTarget("http://api.example.com:3000/health?x=1")).toEqual({
      host: "api.example.com",
      port: 3000,
      scheme: "http",
      path: "/health?x=1",
    });
  });
  it("infers http for :80 and keeps explicit schemes", () => {
    expect(parseTarget("example.com:80").scheme).toBe("http");
    expect(parseTarget("https://example.com:80").scheme).toBe("https");
  });
  it("strips trailing dots and userinfo", () => {
    expect(parseTarget("example.com.").host).toBe("example.com");
    expect(parseTarget("https://user:pw@example.com/").host).toBe("example.com");
  });
  it("rejects junk", () => {
    expect(() => parseTarget("")).toThrow();
    expect(() => parseTarget("ftp://example.com")).toThrow(/http/);
    expect(() => parseTarget("example.com:notaport")).toThrow(/port/);
  });
});

describe("isIpLiteral", () => {
  it("detects v4/v6 literals", () => {
    expect(isIpLiteral("10.0.0.5")).toBe(true);
    expect(isIpLiteral("256.1.1.1")).toBe(false);
    expect(isIpLiteral("2606:4700::1")).toBe(true);
    expect(isIpLiteral("example.com")).toBe(false);
  });
});
