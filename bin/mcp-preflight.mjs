#!/usr/bin/env node
import { runPreflight, formatReport, exitCodeFor, VERSION } from "../src/checks.mjs";

const HELP = `mcp-preflight ${VERSION} — preflight a remote MCP server for production readiness

Usage:
  mcp-preflight <mcp-url> [options]

Options:
  --json            Print a machine-readable JSON report (includes the HTTP exchanges)
  --strict          Treat warnings as failures (exit 1)
  --timeout <ms>    Per-request timeout (default 10000)
  --no-color        Disable ANSI colours
  -h, --help        Show this help
  -v, --version     Show version

Checks:
  1. RFC 9728 Protected Resource Metadata discovery (401 + WWW-Authenticate resource_metadata, well-known fallback)
  2. Protected Resource Metadata JSON validity (resource, authorization_servers, scopes_supported)
  3. Transport & HTTP hygiene (HTTPS, Content-Type, Mcp-Session-Id, GET/DELETE handling, Retry-After, leaks)

Exit codes:
  0  no failures (warnings allowed unless --strict)
  1  one or more checks failed
  2  usage error or invalid URL
`;

function parseArgs(argv) {
  const opts = { json: false, strict: false, timeoutMs: 10000, color: null, help: false, version: false, url: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") opts.json = true;
    else if (a === "--strict") opts.strict = true;
    else if (a === "--no-color") opts.color = false;
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a === "--timeout") opts.timeoutMs = Number(argv[++i]);
    else if (a.startsWith("--timeout=")) opts.timeoutMs = Number(a.slice(10));
    else if (a.startsWith("-")) throw new Error("Unknown option: " + a);
    else if (opts.url === null) opts.url = a;
    else throw new Error("Unexpected argument: " + a);
  }
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0) throw new Error("--timeout must be a positive number of milliseconds");
  return opts;
}

async function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write("mcp-preflight: " + err.message + "\n\n" + HELP);
    return 2;
  }
  if (opts.help) { process.stdout.write(HELP); return 0; }
  if (opts.version) { process.stdout.write(VERSION + "\n"); return 0; }
  if (!opts.url) { process.stderr.write(HELP); return 2; }

  let report;
  try {
    report = await runPreflight(opts.url, { timeoutMs: opts.timeoutMs });
  } catch (err) {
    process.stderr.write("mcp-preflight: " + err.message + "\n");
    return 2;
  }
  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    const color = opts.color === false ? false : Boolean(process.stdout.isTTY) && !process.env.NO_COLOR;
    process.stdout.write(formatReport(report, { color }) + "\n");
  }
  return exitCodeFor(report, { strict: opts.strict });
}

main().then((code) => { process.exitCode = code; }, (err) => {
  process.stderr.write("mcp-preflight: " + (err && err.stack || err) + "\n");
  process.exitCode = 2;
});
