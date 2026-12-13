# mcp-preflight

**Zero-dependency CLI that preflights a remote MCP server for OAuth 2.1 discovery (RFC 9728), Streamable HTTP hygiene, and production readiness.**

Point it at a deployed (or local) [Model Context Protocol](https://modelcontextprotocol.io) Streamable HTTP endpoint. It sends the requests a spec-compliant client sends before it has a token, and tells you exactly which HTTP exchange is wrong.

- Node.js 20+ only, **no dependencies**
- Human-readable pass / warn / fail table, or `--json` for machines
- CI-friendly exit codes

> **Name note:** the npm package name `mcp-preflight` is already used by an unrelated security-scanning project. This tool is distributed from this GitHub repository; run it from a clone (see Quickstart). Do not `npx mcp-preflight` — that would fetch the other package.

## What it checks

| # | Check | Passes when | Warns / fails when |
|---|---|---|---|
| 1 | **RFC 9728 Protected Resource Metadata discovery** | An unauthenticated `initialize` POST gets `401 Unauthorized` with `WWW-Authenticate: Bearer resource_metadata="..."` | **Warn** if the 401 lacks `resource_metadata` but `/.well-known/oauth-protected-resource` (path-inserted per RFC 9728 §3.1, then root) serves JSON metadata, or if the endpoint accepts anonymous requests. **Fail** if no metadata is discoverable either way. |
| 2 | **Protected Resource Metadata JSON validity** | Metadata is JSON with a `resource` URL, a non-empty `authorization_servers` array of HTTPS URLs, and `scopes_supported` | **Warn** if `resource` differs from the MCP URL, `scopes_supported` is missing, or Content-Type isn't JSON. **Fail** if `resource` is missing/invalid, `authorization_servers` is missing/empty/non-HTTPS, or the body is HTML/not JSON. |
| 3 | **Transport & HTTP hygiene** | HTTPS; sensible `Content-Type`; `GET`/`DELETE` on the MCP path return 405/401 (or an SSE stream for GET); no leaks | **Warn** on plain HTTP on loopback, HTML error bodies, 404 on GET/DELETE, a 429 without `Retry-After`, `X-Powered-By`/version-disclosing `Server` headers, weak `Mcp-Session-Id`. **Fail** on plain HTTP to a remote host, HTML 200 from a catch-all route on GET/DELETE, wrong success Content-Type, or stack traces / internal filesystem paths in responses. |

References: [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728), [MCP authorization spec](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization), [Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http).

### What it does not test

- It does **not** validate your authorization server, tokens, or business logic.
- It does **not** send credentials, so the `403 insufficient_scope` step-up is not covered.
- It never floods a server: rate limiting is only inspected if a `429` happens to be observed.
- It does not replace the official [@modelcontextprotocol/conformance`](https://github.com/modelcontextprotocol/conformance) suite; use both.
- It is aimed at **OAuth-protected** remote servers. Public, anonymous servers will (correctly) show discovery failures because they publish no Protected Resource Metadata.

## Quickstart

```bash
git clone https://github.com/74wp42m4fc-glitch/mcp-preflight.git
cd mcp-preflight

node bin/mcp-preflight.mjs https://your-server.example.com/mcp
```

From a local checkout you can also link it: `npm link` then `mcp-preflight <url>`.

### Options

```
mcp-preflight <mcp-url> [options]

  --json            Print a machine-readable JSON report (includes the HTTP exchanges)
  --strict          Treat warnings as failures (exit 1)
  --timeout <ms>    Per-request timeout (default 10000)
  --no-color        Disable ANSI colours
  -h, --help        Show this help
  -v, --version     Show version
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No failures (warnings allowed unless `--strict`) |
| 1 | One or more checks failed (or warnings with `--strict`) |
| 2 | Usage error or invalid URL |

## Sample output

Run against a local protected server (loopback HTTP therefore warns):

```text
mcp-preflight 0.1.0  ->  http://127.0.0.1:8765/mcp

  PASS  RFC 9728 Protected Resource Metadata discovery  401 challenge advertises resource_metadata
        - 401 Unauthorized with WWW-Authenticate: Bearer resource_metadata="http://127.0.0.1:8765/.well-known/oauth-protected-resource/mcp"
        - Well-known metadata found at http://127.0.0.1:8765/.well-known/oauth-protected-resource/mcp
        - Well-known metadata found at http://127.0.0.1:8765/.well-known/oauth-protected-resource
  PASS  Protected Resource Metadata JSON validity       resource, authorization_servers and scopes_supported are valid
        - Fetched http://127.0.0.1:8765/.well-known/oauth-protected-resource/mcp -> HTTP 200
        - 'resource' = http://127.0.0.1:8765/mcp (matches the MCP endpoint).
        - 'authorization_servers' = [https://auth.example.com]
        - 'scopes_supported' = [mcp:read]
  WARN  Transport & HTTP hygiene                        Transport hygiene issues found (see details)
        - Endpoint uses plain HTTP on loopback (fine for local dev; production must use HTTPS).
        - HTTP 401 response Content-Type: (none).
        - GET -> HTTP 405 (OK).
        - DELETE -> HTTP 405 (OK).
        - No 429 observed (rate limiting not probed; mcp-preflight never floods a server).
        - No stack traces, internal paths, or framework/version headers detected.

Summary: 2 passed, 1 warning(s), 0 failed  =>  READY (no failures)
```

## CI usage

```yaml
# .github/workflows/mcp-preflight.yml
name: MCP preflight
on: [deployment_status]
jobs:
  preflight:
    if: github.event.deployment_status.state == 'success'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          repository: 74wp42m4fc-glitch/mcp-preflight
          path: mcp-preflight
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: node mcp-preflight/bin/mcp-preflight.mjs https://your-server.example.com/mcp --strict
```

Or consume the JSON in a script:

```bash
node bin/mcp-preflight.mjs https://your-server.example.com/mcp --json | jq '.summary, (.checks[] | {id, status})'
```

## Development

```bash
npm test   # node --test, spins up local mock MCP servers (passing and failing cases)
```

## Need the full OAuth 2.1 + Stripe metering server?

mcp-preflight tells you what's broken. The **MCP Production & Monetization Kit** ships the pieces that pass these checks by default — scoped OAuth 2.1 resource-server auth, RFC 9728 metadata, rate limiting, usage metering and Stripe billing — as a self-hosted TypeScript repo.

## License

[MIT](./LICENSE) © 2026 mcp-preflight contributors
