#!/usr/bin/env node
import { cac } from "cac";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseTarget } from "./target.js";
import { probeAll } from "./probes.js";
import { analyze } from "./analyze.js";
import { renderMarkdown, renderJSON } from "./render/markdown.js";

const VERSION = "0.1.0";

interface Flags {
  port?: number;
  timeout?: number;
  resolver?: string;
  slow?: number;
  noHttp?: boolean;
  json?: boolean | string;
  md?: boolean | string;
  quiet?: boolean;
  color?: boolean;
}

function fail(message: string): never {
  process.stderr.write(`\nits-not-dns: ${message}\n\n`);
  process.exit(2);
}

async function run(input: string | undefined, flags: Flags): Promise<void> {
  if (!input) {
    fail("Give me a host or URL: `its-not-dns yoursite.com`");
  }
  let target;
  try {
    target = parseTarget(input);
  } catch (err) {
    fail((err as Error).message);
  }
  if (flags.port !== undefined) {
    if (!Number.isInteger(flags.port) || flags.port < 1 || flags.port > 65535) fail(`--port must be 1-65535`);
    target = { ...target, port: flags.port };
  }
  const timeout = Math.max(500, Math.min(30000, flags.timeout ?? 5000));

  if (!flags.quiet) {
    process.stderr.write(`\n  interrogating ${target.host}:${target.port} …\n`);
  }

  const findings = await probeAll(target, {
    timeout,
    resolver: flags.resolver,
    skipHttp: flags.noHttp,
  });
  const diagnosis = analyze(findings, flags.slow ?? 2000);

  if (flags.color === false) process.env["NO_COLOR"] = "1";

  const writeOrPrint = (flag: boolean | string | undefined, content: string, fallback: string) => {
    if (flag === undefined) return;
    if (typeof flag === "string") {
      writeFileSync(resolve(flag), content, "utf8");
      process.stdout.write(`Wrote ${resolve(flag)}\n`);
    } else if (flag) {
      process.stdout.write(content);
    }
    void fallback;
  };

  if (flags.json !== undefined || flags.md !== undefined) {
    writeOrPrint(flags.json, renderJSON(diagnosis) + "\n", "its-not-dns.json");
    writeOrPrint(flags.md, renderMarkdown(diagnosis), "its-not-dns.md");
  } else {
    const { renderConsole } = await import("./render/console.js");
    process.stdout.write(renderConsole(diagnosis));
  }

  // Exit codes: 0 = everything fine, 1 = found a culprit, 2 = usage error.
  process.exitCode = diagnosis.verdict.culprit === "none" ? 0 : 1;
}

const cli = cac("its-not-dns");

cli
  .command("[target]", "Walk the blame chain for a host/URL and print the verdict")
  .option("--port <port>", "Port to test (default: 443, or from the URL)")
  .option("--timeout <ms>", "Per-check timeout in ms (default 5000)")
  .option("--resolver <ip>", "Also query this DNS resolver (e.g. your corp DNS)")
  .option("--slow <ms>", "TTFB above this is 'slow' (default 2000)")
  .option("--no-http", "Stop after DNS/TCP/TLS (no HTTP request)")
  .option("--json [file]", "JSON output (print, or write to file)")
  .option("--md [file]", "Markdown output (print, or write to file)")
  .option("--quiet", "No progress line")
  .option("--no-color", "Disable colors")
  .action(run);

cli.help();
cli.version(VERSION);

cli.parse(process.argv, { run: false });
void (async () => {
  try {
    await cli.runMatchedCommand();
  } catch (err) {
    fail((err as Error).message);
  }
})();
