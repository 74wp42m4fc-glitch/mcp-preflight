// mcp-preflight checks. Zero external dependencies; Node.js 20+ (global fetch).

export const VERSION = "0.1.0";

const INIT_BODY = JSON.stringify({
  jsonrpc: "2.0",
  id: "mcp-preflight",
  method: "initialize",
  params: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "mcp-preflight", version: VERSION },
  },
});

const MCP_HEADERS = {
  "content-type": "application/json",
  accept: "application/json, text/event-stream",
  "user-agent": "mcp-preflight/" + VERSION,
};

const LOOPBACK = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

export function isLoopback(u) {
  return LOOPBACK.has(u.hostname);
}

/** RFC 9728 §3.1 well-known URLs for a resource identifier, path-inserted form first, then root. */
export function wellKnownCandidates(resourceUrl) {
  const u = new URL(resourceUrl);
  const path = u.pathname.replace(/\/+$/, "");
  const out = [];
  if (path) out.push(u.origin + "/.well-known/oauth-protected-resource" + path);
  out.push(u.origin + "/.well-known/oauth-protected-resource");
  return out;
}

/** Parse auth-param values out of a WWW-Authenticate header. */
export function parseChallenge(header) {
  const result = { present: Boolean(header), scheme: null, params: {} };
  if (!header) return result;
  const m = /^\s*([A-Za-z][A-Za-z0-9._-]*)/.exec(header);
  result.scheme = m ? m[1] : null;
  const re = /([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^,\s]+))/g;
  let p;
  while ((p = re.exec(header))) {
    result.params[p[1].toLowerCase()] = p[2] !== undefined ? p[2].replace(/\\(.)/g, "$1") : p[3];
  }
  return result;
}

async function request(url, { method = "GET", headers = {}, body, timeoutMs = 10000 } = {}) {
  const started = Date.now();
  try {
    const res = await fetch(url, {
      method,
      headers,
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await res.text();
    return { ok: true, method, url: String(url), status: res.status, headers: res.headers, body: text, ms: Date.now() - started };
  } catch (err) {
    const cause = err && err.cause ? err.cause.code || err.cause.message : "";
    const msg = err && err.name === "TimeoutError" ? "timeout after " + timeoutMs + "ms" : (err && err.message) || String(err);
    return { ok: false, method, url: String(url), error: msg + (cause ? " (" + cause + ")" : ""), ms: Date.now() - started };
  }
}

function tryJson(text) {
  try { return { ok: true, value: JSON.parse(text) }; } catch { return { ok: false }; }
}

function ct(res) {
  return (res.headers.get("content-type") || "").toLowerCase();
}

function isHtml(res) {
  return ct(res).includes("text/html") || /^\s*<(!doctype|html)/i.test(res.body || "");
}

function exchange(res) {
  if (!res) return null;
  if (!res.ok) return { request: res.method + " " + res.url, error: res.error };
  return {
    request: res.method + " " + res.url,
    status: res.status,
    headers: Object.fromEntries([...res.headers.entries()].filter(([k]) => k !== "set-cookie")),
    bodyPreview: (res.body || "").slice(0, 300),
  };
}

function mk(id, title, status, summary, details = [], exchanges = []) {
  return { id, title, status, summary, details, exchanges: exchanges.filter(Boolean).map(exchange) };
}

const worst = (statuses) => (statuses.includes("fail") ? "fail" : statuses.includes("warn") ? "warn" : "pass");

// ---------------------------------------------------------------------------

async function checkDiscovery(ctx) {
  const { probe, target } = ctx;
  const title = "RFC 9728 Protected Resource Metadata discovery";
  const details = [];
  const candidates = wellKnownCandidates(target.href);
  let metadataUrl = null;
  let status;

  if (!probe.ok) {
    return mk("discovery", title, "fail", "Could not reach the MCP endpoint: " + probe.error, [], [probe]);
  }

  const challenge = parseChallenge(probe.headers.get("www-authenticate"));

  if (probe.status === 401) {
    if (challenge.params.resource_metadata) {
      status = "pass";
      metadataUrl = challenge.params.resource_metadata;
      details.push('401 Unauthorized with WWW-Authenticate: Bearer resource_metadata="' + metadataUrl + '"');
      if ((challenge.scheme || "").toLowerCase() !== "bearer") {
        status = "warn";
        details.push("Challenge scheme is " + challenge.scheme + ", expected Bearer.");
      }
      try {
        const mu = new URL(metadataUrl);
        if (mu.protocol !== "https:" && !isLoopback(mu)) {
          status = "warn";
          details.push("resource_metadata URL is not HTTPS.");
        }
      } catch {
        status = "fail";
        details.push("resource_metadata is not a valid absolute URL.");
        metadataUrl = null;
      }
    } else {
      status = "warn";
      details.push(challenge.present
        ? "401 returned, but WWW-Authenticate has no resource_metadata parameter (RFC 9728 §5.1)."
        : "401 returned without a WWW-Authenticate header (RFC 9728 §5.1).");
    }
  } else if (probe.status === 403) {
    status = "warn";
    details.push("Unauthenticated request got 403; the MCP spec expects 401 for missing/invalid tokens.");
  } else if (probe.status >= 200 && probe.status < 300) {
    status = "warn";
    details.push("Unauthenticated initialize succeeded (HTTP " + probe.status + "): the endpoint accepts anonymous requests. Fine for public servers, not for paid/protected ones.");
  } else if (probe.status >= 300 && probe.status < 400) {
    status = "fail";
    details.push("Endpoint redirected (HTTP " + probe.status + " to " + (probe.headers.get("location") || "?") + "). Point mcp-preflight at the final MCP URL.");
  } else {
    status = "fail";
    details.push("Unauthenticated initialize returned HTTP " + probe.status + "; expected 401 (protected) or a JSON-RPC initialize result.");
  }

  const wk = [];
  for (const c of candidates) {
    const r = await request(c, { headers: { accept: "application/json" }, timeoutMs: ctx.timeoutMs });
    wk.push(r);
    if (r.ok) {
      const j = tryJson(r.body);
      if (r.status === 200 && j.ok && j.value && typeof j.value === "object") {
        details.push("Well-known metadata found at " + c);
        if (!metadataUrl) metadataUrl = c;
      } else if (r.status === 200) {
        details.push("Well-known " + c + " returned 200 but " + (isHtml(r) ? "HTML" : "non-JSON") + " (catch-all route?).");
      } else {
        details.push("Well-known " + c + " returned HTTP " + r.status + ".");
      }
    } else {
      details.push("Well-known " + c + " unreachable: " + r.error);
    }
  }
  ctx.metadataUrl = metadataUrl;

  if (!metadataUrl) {
    status = "fail";
    details.push("No Protected Resource Metadata discoverable via WWW-Authenticate or /.well-known/oauth-protected-resource.");
  } else if (status === "warn" && probe.status === 401) {
    details.push("Falling back to well-known metadata at " + metadataUrl + ".");
  }

  const summary = status === "pass"
    ? "401 challenge advertises resource_metadata"
    : status === "warn"
      ? "Metadata reachable, but the 401 challenge is incomplete or the endpoint is anonymous"
      : "No RFC 9728 metadata discovery";
  return mk("discovery", title, status, summary, details, [probe, ...wk]);
}

async function checkMetadata(ctx) {
  const title = "Protected Resource Metadata JSON validity";
  if (!ctx.metadataUrl) {
    return mk("metadata", title, "fail", "Skipped: no metadata URL discovered", []);
  }
  const r = await request(ctx.metadataUrl, { headers: { accept: "application/json" }, timeoutMs: ctx.timeoutMs });
  if (!r.ok) return mk("metadata", title, "fail", "Could not fetch metadata: " + r.error, [], [r]);
  const details = ["Fetched " + ctx.metadataUrl + " -> HTTP " + r.status];
  if (r.status !== 200) return mk("metadata", title, "fail", "Metadata URL returned HTTP " + r.status, details, [r]);
  const j = tryJson(r.body);
  if (!j.ok || !j.value || typeof j.value !== "object" || Array.isArray(j.value)) {
    return mk("metadata", title, "fail", isHtml(r) ? "Metadata URL returned HTML, not JSON" : "Metadata is not a JSON object", details, [r]);
  }
  const md = j.value;
  ctx.metadata = md;
  const statuses = [];
  if (!ct(r).includes("application/json")) {
    statuses.push("warn");
    details.push('Content-Type is "' + (ct(r) || "(none)") + '", expected application/json.');
  }

  if (typeof md.resource !== "string" || !md.resource) {
    statuses.push("fail");
    details.push("Missing required 'resource' field.");
  } else {
    let ru = null;
    try { ru = new URL(md.resource); } catch {}
    if (!ru) {
      statuses.push("fail");
      details.push("'resource' is not a valid URL: " + md.resource);
    } else {
      const norm = (s) => s.replace(/\/+$/, "");
      if (norm(md.resource) === norm(ctx.target.href)) {
        details.push("'resource' = " + md.resource + " (matches the MCP endpoint).");
      } else {
        statuses.push("warn");
        details.push("'resource' = " + md.resource + " does not match the MCP endpoint " + ctx.target.href + " (clients validate this, RFC 9728 §3.3).");
      }
    }
  }

  const as = md.authorization_servers;
  if (!Array.isArray(as) || as.length === 0) {
    statuses.push("fail");
    details.push("'authorization_servers' is missing or empty; clients cannot find where to get a token.");
  } else {
    const bad = [];
    for (const a of as) {
      let au = null;
      try { au = new URL(a); } catch {}
      if (!au || (au.protocol !== "https:" && !(au.protocol === "http:" && isLoopback(au)))) bad.push(String(a));
    }
    if (bad.length) {
      statuses.push("fail");
      details.push("'authorization_servers' contains non-HTTPS or invalid entries: " + bad.join(", "));
    } else {
      details.push("'authorization_servers' = [" + as.join(", ") + "]");
    }
  }

  const sc = md.scopes_supported;
  if (sc === undefined) {
    statuses.push("warn");
    details.push("'scopes_supported' not advertised; clients cannot request least-privilege scopes up front.");
  } else if (!Array.isArray(sc) || sc.some((s) => typeof s !== "string")) {
    statuses.push("fail");
    details.push("'scopes_supported' must be an array of strings.");
  } else if (sc.length === 0) {
    statuses.push("warn");
    details.push("'scopes_supported' is an empty array.");
  } else {
    details.push("'scopes_supported' = [" + sc.join(", ") + "]");
  }

  if (Array.isArray(md.bearer_methods_supported) && !md.bearer_methods_supported.includes("header")) {
    statuses.push("warn");
    details.push("'bearer_methods_supported' does not include \"header\".");
  }

  const status = worst(statuses);
  return mk("metadata", title, status,
    status === "pass" ? "resource, authorization_servers and scopes_supported are valid" : "Metadata has problems (see details)",
    details, [r]);
}

const LEAK_BODY_PATTERNS = [
  [/\n\s+at\s+(?:async\s+)?[^\n]*:\d+:\d+\)?/, "JavaScript stack trace"],
  [/Traceback \(most recent call last\)/, "Python traceback"],
  [/(?:\/Users\/|\/home\/|\/var\/task\/|[A-Z]:\\)/, "internal filesystem path"],
  [/node_modules\//, "node_modules path"],
  [/\b(?:SequelizeDatabaseError|PrismaClientKnownRequestError|MongoServerError|ECONNREFUSED)\b/, "internal error detail"],
];

const LEAK_HEADERS = ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-debug-token", "x-debug-token-link"];

async function checkTransport(ctx) {
  const title = "Transport & HTTP hygiene";
  const { probe, target } = ctx;
  const details = [];
  const statuses = [];
  const exchanges = [probe];

  if (target.protocol === "https:") {
    details.push("Endpoint uses HTTPS.");
  } else if (isLoopback(target)) {
    statuses.push("warn");
    details.push("Endpoint uses plain HTTP on loopback (fine for local dev; production must use HTTPS).");
  } else {
    statuses.push("fail");
    details.push("Endpoint uses plain HTTP. Remote MCP servers must use HTTPS; bearer tokens would be exposed.");
  }

  if (!probe.ok) {
    return mk("transport", title, "fail", "Could not reach the MCP endpoint: " + probe.error, details, [probe]);
  }

  const pct = ct(probe);
  if (probe.status === 401 || probe.status === 403) {
    if (isHtml(probe)) {
      statuses.push("warn");
      details.push("HTTP " + probe.status + " body is HTML; return an empty body or a JSON error.");
    } else {
      details.push("HTTP " + probe.status + " response Content-Type: " + (pct || "(none)") + ".");
    }
  } else if (probe.status >= 200 && probe.status < 300) {
    if (pct.includes("application/json") || pct.includes("text/event-stream")) {
      details.push("Initialize response Content-Type: " + pct + ".");
    } else {
      statuses.push("fail");
      details.push('Initialize response Content-Type is "' + (pct || "(none)") + '"; Streamable HTTP requires application/json or text/event-stream.');
    }
    const sid = probe.headers.get("mcp-session-id");
    if (sid) {
      details.push("Mcp-Session-Id issued (" + sid.length + " chars).");
      if (sid.length < 16 || !/^[\x21-\x7e]+$/.test(sid)) {
        statuses.push("warn");
        details.push("Mcp-Session-Id looks short or contains non-visible characters; use a cryptographically random ID.");
      }
    } else {
      details.push("No Mcp-Session-Id (optional; stateless servers are allowed).");
    }
  }

  for (const method of ["GET", "DELETE"]) {
    const r = await request(target.href, { method, headers: { accept: "text/event-stream", "user-agent": MCP_HEADERS["user-agent"] }, timeoutMs: ctx.timeoutMs });
    exchanges.push(r);
    if (!r.ok) {
      statuses.push("warn");
      details.push(method + " " + target.pathname + " failed: " + r.error);
      continue;
    }
    if (r.status === 405 || r.status === 401 || r.status === 403) {
      details.push(method + " -> HTTP " + r.status + " (OK).");
    } else if (method === "GET" && r.status === 200 && ct(r).includes("text/event-stream")) {
      details.push("GET -> 200 text/event-stream (SSE stream offered).");
    } else if (isHtml(r)) {
      statuses.push("fail");
      details.push(method + " -> HTTP " + r.status + " HTML. A catch-all/SPA route is answering the MCP path; return 405 instead.");
    } else if (r.status === 404) {
      statuses.push("warn");
      details.push(method + " -> 404; 405 Method Not Allowed is the expected answer when unsupported.");
    } else {
      statuses.push("warn");
      details.push(method + " -> HTTP " + r.status + " (" + (ct(r) || "no content-type") + "); expected 405 or 401.");
    }
  }

  const observed429 = exchanges.filter((e) => e.ok && e.status === 429);
  if (observed429.length) {
    for (const e of observed429) {
      if (e.headers.get("retry-after")) details.push("429 includes Retry-After: " + e.headers.get("retry-after"));
      else { statuses.push("warn"); details.push("429 response without Retry-After header."); }
    }
  } else {
    details.push("No 429 observed (rate limiting not probed; mcp-preflight never floods a server).");
  }

  const leaks = [];
  for (const e of exchanges) {
    if (!e.ok) continue;
    for (const [re, label] of LEAK_BODY_PATTERNS) {
      if (re.test(e.body || "")) leaks.push(label + " in " + e.method + " response body");
    }
    for (const h of LEAK_HEADERS) {
      if (e.headers.get(h)) leaks.push(h + ": " + e.headers.get(h) + " header on " + e.method);
    }
    const server = e.headers.get("server");
    if (server && /\d+\.\d+/.test(server)) leaks.push("Server header discloses version: " + server);
  }
  const isHard = (l) => /stack|traceback|path|node_modules|internal error/.test(l);
  const hardLeaks = [...new Set(leaks.filter(isHard))];
  const softLeaks = [...new Set(leaks.filter((l) => !isHard(l)))];
  if (hardLeaks.length) {
    statuses.push("fail");
    details.push(...hardLeaks.map((l) => "Leak: " + l));
  }
  if (softLeaks.length) {
    statuses.push("warn");
    details.push(...softLeaks.map((l) => "Info disclosure: " + l));
  }
  if (!leaks.length) details.push("No stack traces, internal paths, or framework/version headers detected.");

  const status = worst(statuses);
  return mk("transport", title, status,
    status === "pass" ? "HTTPS, content types, method handling and responses look clean" : "Transport hygiene issues found (see details)",
    details, exchanges);
}

/**
 * Run all preflight checks against a remote MCP URL.
 */
export async function runPreflight(url, { timeoutMs = 10000 } = {}) {
  let target;
  try {
    target = new URL(url);
  } catch {
    throw new Error("Invalid URL: " + url);
  }
  if (!/^https?:$/.test(target.protocol)) throw new Error("URL must be http(s): " + url);

  const ctx = { target, timeoutMs };
  ctx.probe = await request(target.href, { method: "POST", headers: MCP_HEADERS, body: INIT_BODY, timeoutMs });

  const checks = [];
  checks.push(await checkDiscovery(ctx));
  checks.push(await checkMetadata(ctx));
  checks.push(await checkTransport(ctx));

  const summary = { pass: 0, warn: 0, fail: 0 };
  for (const c of checks) summary[c.status]++;
  return {
    tool: "mcp-preflight",
    version: VERSION,
    url: target.href,
    timestamp: new Date().toISOString(),
    ok: summary.fail === 0,
    summary,
    checks,
  };
}

const LABEL = { pass: "PASS", warn: "WARN", fail: "FAIL" };

export function formatReport(report, { color = false, verbose = true } = {}) {
  const paint = (s, code) => (color ? "\x1b[" + code + "m" + s + "\x1b[0m" : s);
  const colour = { pass: "32", warn: "33", fail: "31" };
  const lines = [];
  lines.push("mcp-preflight " + report.version + "  ->  " + report.url);
  lines.push("");
  const w = Math.max(...report.checks.map((c) => c.title.length));
  for (const c of report.checks) {
    lines.push("  " + paint(LABEL[c.status], colour[c.status]) + "  " + c.title.padEnd(w) + "  " + c.summary);
    if (verbose) for (const d of c.details) lines.push("        - " + d);
  }
  lines.push("");
  const s = report.summary;
  lines.push("Summary: " + s.pass + " passed, " + s.warn + " warning(s), " + s.fail + " failed  =>  " +
    (report.ok ? paint("READY (no failures)", "32") : paint("NOT READY", "31")));
  return lines.join("\n");
}

export function exitCodeFor(report, { strict = false } = {}) {
  if (report.summary.fail > 0) return 1;
  if (strict && report.summary.warn > 0) return 1;
  return 0;
}
