import pc from "picocolors";
import type { Diagnosis } from "../types.js";

function mark(ok: boolean | "warn"): string {
  if (ok === "warn") return pc.yellow("!");
  return ok ? pc.green("✓") : pc.red("✗");
}

/** The whole point. */
export function renderConsole(d: Diagnosis): string {
  const L: string[] = [];
  const ind = "  ";
  const t = d.findings.target;

  L.push("");
  L.push(`${ind}${pc.bold(`${t.host}`)}${pc.dim(`:${t.port} (${t.scheme})`)}`);
  L.push("");

  const verse1 = d.lines.filter((l) => l.verse === 1);
  const verse2 = d.lines.filter((l) => l.verse === 2);

  L.push(`${ind}${pc.bold(pc.cyan("“It's not DNS.”"))}`);
  for (const l of verse1) {
    L.push(`${ind}  ${mark(l.ok)} ${l.text}${l.detail ? pc.dim(`  (${l.detail})`) : ""}`);
  }
  L.push("");

  L.push(`${ind}${pc.bold(pc.cyan("“There's no way it's DNS.”"))}`);
  if (verse2.length === 0) {
    L.push(`${ind}  ${pc.dim("— never got far enough to check —")}`);
  }
  for (const l of verse2) {
    L.push(`${ind}  ${mark(l.ok)} ${l.text}${l.detail ? pc.dim(`  (${l.detail})`) : ""}`);
  }
  L.push("");

  const v = d.verdict;
  const line = v.wasDns ? pc.bold(pc.red(`“${v.line}”`)) : pc.bold(pc.green(`“${v.line}”`));
  L.push(`${ind}${line}`);
  L.push("");
  L.push(`${ind}${v.explanation}`);
  if (v.fix) L.push(`${ind}${pc.dim("fix: ")}${v.fix}`);
  L.push("");
  L.push(`${ind}${pc.dim("checked locally by its-not-dns — no API, no upload, just the blame chain")}`);
  L.push("");
  return L.join("\n");
}
