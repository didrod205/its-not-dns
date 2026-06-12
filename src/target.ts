import type { Target } from "./types.js";

/**
 * Parse what the user typed into a Target. Accepts:
 *   example.com · example.com:8443 · https://example.com/path · http://10.0.0.5:3000
 * Pure string work — no DNS here.
 */
export function parseTarget(input: string): Target {
  let raw = input.trim();
  if (raw.length === 0) throw new Error("Give me a host or URL, e.g. `its-not-dns example.com`.");

  let scheme: "http" | "https" = "https";
  let explicitScheme = false;
  const m = raw.match(/^([a-z][a-z0-9+.-]*):\/\//i);
  if (m) {
    const s = m[1]!.toLowerCase();
    if (s !== "http" && s !== "https") {
      throw new Error(`I debug http/https, not ${s}:// — give me a hostname or an http(s) URL.`);
    }
    scheme = s;
    explicitScheme = true;
    raw = raw.slice(m[0].length);
  }

  // path/query
  let path = "/";
  const slash = raw.indexOf("/");
  if (slash !== -1) {
    path = raw.slice(slash) || "/";
    raw = raw.slice(0, slash);
  }

  // strip userinfo if someone pasted it
  const at = raw.lastIndexOf("@");
  if (at !== -1) raw = raw.slice(at + 1);

  // port
  let port: number | undefined;
  const colon = raw.lastIndexOf(":");
  if (colon !== -1 && !raw.includes("]")) {
    const p = Number(raw.slice(colon + 1));
    if (Number.isInteger(p) && p > 0 && p < 65536) {
      port = p;
      raw = raw.slice(0, colon);
    } else if (raw.slice(colon + 1).length > 0) {
      throw new Error(`"${raw.slice(colon + 1)}" is not a port.`);
    }
  }

  const host = raw.replace(/\.$/, "").toLowerCase();
  if (host.length === 0 || /\s/.test(host)) throw new Error(`"${input}" doesn't look like a host.`);
  if (!explicitScheme && port === 80) scheme = "http";

  return { host, scheme, path, port: port ?? (scheme === "http" ? 80 : 443) };
}

/** Is this string an IP literal (then DNS verses get skipped)? */
export function isIpLiteral(host: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return host.split(".").every((o) => Number(o) <= 255);
  }
  return /^[0-9a-f:]+$/i.test(host) && host.includes(":");
}
