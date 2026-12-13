import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { runPreflight, parseChallenge, wellKnownCandidates } from "../src/checks.mjs";

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "mcp-preflight.mjs");

/** Start a mock MCP server. handler(req, res, base) decides responses. */
async function startServer(handler) {
  const server = http.createServer((req, res) => {
    const base = "http://127.0.0.1:" + server.address().port;
    handler(req, res, base);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = "http://127.0.0.1:" + server.address().port;
  return { base, close: () => new Promise((r) => server.close(r)) };
}

function json(res, status, body, headers = {}) {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

// A well-behaved, OAuth-protected Streamable HTTP MCP server.
function goodHandler(req, res, base) {
  const url = new URL(req.url, base);
  const meta = {
    resource: base + "/mcp",
    authorization_servers: ["https://auth.example.com"],
    scopes_supported: ["mcp:read", "mcp:write"],
    bearer_methods_supported: ["header"],
  };
  if (url.pathname === "/.well-known/oauth-protected-resource/mcp" || url.pathname === "/.well-known/oauth-protected-resource") {
    return json(res, 200, meta);
  }
  if (url.pathname === "/mcp") {
    if (req.method === "POST") {
      res.writeHead(401, {
        "content-type": "application/json",
        "www-authenticate": 'Bearer realm="mcp", resource_metadata="' + base + '/.well-known/oauth-protected-resource/mcp"',
      });
      return res.end(JSON.stringify({ error: "unauthorized" }));
    }
    res.writeHead(405, { allow: "POST" });
    return res.end();
  }
  res.writeHead(404);
  res.end();
}

// A broken server: anonymous 200 HTML catch-all, no metadata, stack trace + framework headers leak.
function badHandler(req, res) {
  if (req.method === "POST") {
    res.writeHead(500, { "content-type": "text/plain", "x-powered-by": "Express" });
    return res.end("Error: boom\n    at handler (/home/app/node_modules/express/lib/router.js:10:5)\n    at Layer.handle (/home/app/src/server.js:42:3)");
  }
  res.writeHead(200, { "content-type": "text/html" });
  res.end("<!doctype html><html><body>SPA</body></html>");
}

// 401 without resource_metadata, but well-known metadata exists (fallback path).
function fallbackHandler(req, res, base) {
  const url = new URL(req.url, base);
  if (url.pathname.startsWith("/.well-known/oauth-protected-resource")) {
    return json(res, 200, { resource: base + "/mcp", authorization_servers: ["https://auth.example.com"], scopes_supported: ["mcp:read"] });
  }
  if (req.method === "POST") {
    res.writeHead(401, { "www-authenticate": "Bearer" });
    return res.end();
  }
  res.writeHead(405);
  res.end();
}

// Good discovery, but metadata is invalid: http authorization server, missing resource, bad scopes.
function badMetadataHandler(req, res, base) {
  const url = new URL(req.url, base);
  if (url.pathname.startsWith("/.well-known/oauth-protected-resource")) {
    return json(res, 200, { authorization_servers: ["http://auth.example.com"], scopes_supported: "mcp:read" });
  }
  if (req.method === "POST") {
    res.writeHead(401, { "www-authenticate": 'Bearer resource_metadata="' + base + '/.well-known/oauth-protected-resource/mcp"' });
    return res.end();
  }
  res.writeHead(405);
  res.end();
}

function runCli(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [BIN, ...args], { env: { ...process.env, NO_COLOR: "1" } });
    let stdout = "", stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

const byId = (report, id) => report.checks.find((c) => c.id === id);

let good, bad, fallback, badMeta;
before(async () => {
  good = await startServer(goodHandler);
  bad = await startServer(badHandler);
  fallback = await startServer(fallbackHandler);
  badMeta = await startServer(badMetadataHandler);
});
after(async () => {
  await Promise.all([good, bad, fallback, badMeta].map((s) => s.close()));
});

test("helpers: parseChallenge extracts resource_metadata", () => {
  const c = parseChallenge('Bearer realm="mcp", resource_metadata="https://api.example.com/.well-known/oauth-protected-resource/mcp", scope="mcp:read"');
  assert.equal(c.scheme, "Bearer");
  assert.equal(c.params.resource_metadata, "https://api.example.com/.well-known/oauth-protected-resource/mcp");
  assert.equal(c.params.scope, "mcp:read");
  assert.equal(parseChallenge(null).present, false);
});

test("helpers: wellKnownCandidates uses RFC 9728 path insertion then root", () => {
  assert.deepEqual(wellKnownCandidates("https://api.example.com/mcp"), [
    "https://api.example.com/.well-known/oauth-protected-resource/mcp",
    "https://api.example.com/.well-known/oauth-protected-resource",
  ]);
  assert.deepEqual(wellKnownCandidates("https://api.example.com/"), [
    "https://api.example.com/.well-known/oauth-protected-resource",
  ]);
});

test("good server: discovery and metadata pass, transport only warns about loopback HTTP", async () => {
  const report = await runPreflight(good.base + "/mcp");
  assert.equal(byId(report, "discovery").status, "pass");
  assert.equal(byId(report, "metadata").status, "pass");
  assert.equal(byId(report, "transport").status, "warn");
  assert.match(byId(report, "transport").details.join("\n"), /loopback/);
  assert.deepEqual(report.summary, { pass: 2, warn: 1, fail: 0 });
  assert.equal(report.ok, true);
});

test("bad server: all three checks fail with specific reasons", async () => {
  const report = await runPreflight(bad.base + "/mcp");
  assert.equal(byId(report, "discovery").status, "fail");
  assert.equal(byId(report, "metadata").status, "fail");
  assert.equal(byId(report, "transport").status, "fail");
  const t = byId(report, "transport").details.join("\n");
  assert.match(t, /JavaScript stack trace/);
  assert.match(t, /x-powered-by: Express/);
  assert.match(t, /HTML/);
  assert.equal(report.summary.fail, 3);
  assert.equal(report.ok, false);
});

test("fallback: 401 without resource_metadata but well-known metadata -> discovery warn, metadata pass", async () => {
  const report = await runPreflight(fallback.base + "/mcp");
  const d = byId(report, "discovery");
  assert.equal(d.status, "warn");
  assert.match(d.details.join("\n"), /Falling back to well-known/);
  assert.equal(byId(report, "metadata").status, "pass");
});

test("invalid metadata: missing resource, http authorization server, non-array scopes -> metadata fail", async () => {
  const report = await runPreflight(badMeta.base + "/mcp");
  assert.equal(byId(report, "discovery").status, "pass");
  const m = byId(report, "metadata");
  assert.equal(m.status, "fail");
  const d = m.details.join("\n");
  assert.match(d, /Missing required 'resource'/);
  assert.match(d, /non-HTTPS or invalid entries: http:\/\/auth\.example\.com/);
  assert.match(d, /'scopes_supported' must be an array of strings/);
});

test("unreachable server -> failures, no crash", async () => {
  const report = await runPreflight("http://127.0.0.1:9/mcp", { timeoutMs: 2000 });
  assert.equal(report.ok, false);
  assert.equal(byId(report, "discovery").status, "fail");
});

test("invalid URL throws", async () => {
  await assert.rejects(() => runPreflight("not a url"), /Invalid URL/);
  await assert.rejects(() => runPreflight("ftp://example.com/mcp"), /http/);
});

test("CLI: good server --json exits 0 and prints parseable report", async () => {
  const r = await runCli([good.base + "/mcp", "--json"]);
  assert.equal(r.code, 0, r.stderr);
  const report = JSON.parse(r.stdout);
  assert.equal(report.tool, "mcp-preflight");
  assert.equal(report.checks.length, 3);
  assert.ok(report.checks.every((c) => Array.isArray(c.exchanges)));
});

test("CLI: good server table output shows PASS/WARN and summary", async () => {
  const r = await runCli([good.base + "/mcp"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /PASS\s+RFC 9728 Protected Resource Metadata discovery/);
  assert.match(r.stdout, /PASS\s+Protected Resource Metadata JSON validity/);
  assert.match(r.stdout, /WARN\s+Transport & HTTP hygiene/);
  assert.match(r.stdout, /Summary: 2 passed, 1 warning\(s\), 0 failed/);
});

test("CLI: --strict turns warnings into exit 1", async () => {
  const r = await runCli([good.base + "/mcp", "--strict"]);
  assert.equal(r.code, 1);
});

test("CLI: bad server exits 1", async () => {
  const r = await runCli([bad.base + "/mcp"]);
  assert.equal(r.code, 1);
  assert.match(r.stdout, /NOT READY/);
});

test("CLI: usage errors exit 2", async () => {
  assert.equal((await runCli([])).code, 2);
  assert.equal((await runCli(["not-a-url"])).code, 2);
  assert.equal((await runCli(["--bogus", good.base])).code, 2);
  assert.equal((await runCli(["--help"])).code, 0);
});
