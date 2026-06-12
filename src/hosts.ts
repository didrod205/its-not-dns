// /etc/hosts parsing — the single most-forgotten cause of "but it resolves for
// me". Pure: hand it the file content, it finds overrides for a host.

export interface HostsEntry {
  ip: string;
  line: number;
}

/** Find non-comment lines that map `host` (exactly, case-insensitive) to an IP. */
export function findHostsOverrides(content: string, host: string): HostsEntry[] {
  const out: HostsEntry[] = [];
  const want = host.toLowerCase();
  const lines = content.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const noComment = line.split("#")[0]!.trim();
    if (!noComment) continue;
    const parts = noComment.split(/\s+/);
    if (parts.length < 2) continue;
    const ip = parts[0]!;
    for (const name of parts.slice(1)) {
      if (name.toLowerCase() === want) {
        out.push({ ip, line: i + 1 });
        break;
      }
    }
  }
  return out;
}

/** Localhost-y targets are usually intentional; flag only surprising overrides. */
export function isLoopback(ip: string): boolean {
  return ip === "127.0.0.1" || ip === "::1" || ip.startsWith("127.");
}
