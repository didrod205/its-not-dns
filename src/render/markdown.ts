import type { Diagnosis } from "../types.js";

function mark(ok: boolean | "warn"): string {
  if (ok === "warn") return "⚠️";
  return ok ? "✅" : "❌";
}

/** Markdown for incident docs / issue comments. */
export function renderMarkdown(d: Diagnosis): string {
  const t = d.findings.target;
  const L: string[] = [];
  L.push(`# its-not-dns — ${t.host}:${t.port}`);
  L.push("");
  L.push(`> **“${d.verdict.line}”**`);
  L.push(">");
  L.push(`> ${d.verdict.explanation}${d.verdict.fix ? `\n>\n> **fix:** ${d.verdict.fix}` : ""}`);
  L.push("");
  L.push(`## “It's not DNS.”`);
  L.push("");
  for (const l of d.lines.filter((x) => x.verse === 1)) L.push(`- ${mark(l.ok)} ${l.text}`);
  L.push("");
  L.push(`## “There's no way it's DNS.”`);
  L.push("");
  const v2 = d.lines.filter((x) => x.verse === 2);
  if (v2.length === 0) L.push("- _never got far enough to check_");
  for (const l of v2) L.push(`- ${mark(l.ok)} ${l.text}`);
  L.push("");
  L.push("<sub>generated locally by [its-not-dns](https://github.com/didrod205/its-not-dns)</sub>");
  return L.join("\n") + "\n";
}

export function renderJSON(d: Diagnosis): string {
  return JSON.stringify(d, null, 2);
}
