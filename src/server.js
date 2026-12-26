import http from "node:http";
import { loadConfig } from "./config.js";
import { SpritesConnectorClient } from "./connectorClient.js";
import { SpriteStateStore } from "./stateStore.js";
import { SpriteGuardAgent } from "./agent.js";
import { auditZeroSecretsOnBox } from "./securityAudit.js";
import { createMockSpritesGateway } from "./mockGateway.js";

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderDashboardHtml(status) {
  const safeSpriteName = escapeHtml(status.sprite.name);
  const safeRegion = escapeHtml(status.sprite.region);
  const badgeClass = status.security.zeroSecretsVerified ? "badge ok" : "badge warn";
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SpriteGuard: Fly.io Hack-mas 2026 Personal Security Agent</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f8f9fb;
      --card: #ffffff;
      --ink: #111827;
      --muted: #526071;
      --border: #e5e7eb;
      --accent: #5b21b6;
      --ok: #15803d;
      --warn: #b91c1c;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0f1117;
        --card: #161923;
        --ink: #f3f4f6;
        --muted: #9ca3af;
        --border: #262b38;
        --accent: #a78bfa;
        --ok: #4ade80;
        --warn: #f87171;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }
    .wrap { max-width: 880px; margin: 0 auto; padding: 24px 16px 48px; }
    header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 24px; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 14px; margin: 4px 0 0; }
    .badge {
      display: inline-flex; align-items: center; gap: 6px;
      padding: 6px 12px; border-radius: 999px; font-size: 13px; font-weight: 600;
      border: 1px solid var(--border); background: var(--card);
    }
    .badge.ok { color: var(--ok); }
    .badge.warn { color: var(--warn); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin-bottom: 20px; }
    .card {
      background: var(--card); border: 1px solid var(--border);
      border-radius: 14px; padding: 16px;
    }
    .kpi-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
    .kpi-val { font-size: 24px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
    .actions { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px; }
    button {
      cursor: pointer; border: 1px solid var(--border); background: var(--card); color: var(--ink);
      padding: 10px 16px; border-radius: 10px; font-weight: 600; font-size: 14px; min-height: 40px;
    }
    button.primary { background: var(--accent); color: #fff; border-color: transparent; }
    button:disabled { opacity: 0.6; cursor: wait; }
    pre {
      margin: 0; padding: 14px; border-radius: 10px; overflow-x: auto;
      background: rgba(127, 127, 127, 0.1); font-size: 12.5px; line-height: 1.45;
    }
    .sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0,0,0,0); }
  </style>
</head>
<body>
  <main class="wrap">
    <header>
      <div>
        <h1>SpriteGuard</h1>
        <p class="sub">Zero-Secrets-on-Box Personal Security &amp; Repo Triage Agent for Fly.io Hack-mas 2026</p>
      </div>
      <span class="${badgeClass}" id="zero-secrets-badge" aria-live="polite">
        ${status.security.zeroSecretsVerified ? "Zero Secrets on Sprite: VERIFIED" : "Secret Leak Detected"}
      </span>
    </header>

    <section class="grid" aria-label="Sprite and Security Metrics">
      <div class="card">
        <div class="kpi-label">Sprite Persistence</div>
        <div class="kpi-val" id="kpi-boots">Boot #${status.sprite.bootCount}</div>
        <div class="sub">${safeSpriteName} (${safeRegion})</div>
      </div>
      <div class="card">
        <div class="kpi-label">Off-Box Connectors</div>
        <div class="kpi-val">${status.gateway.connectors.filter((c) => c.connected !== false).length} Active</div>
        <div class="sub">${status.gateway.connectors.map((c) => `${escapeHtml(c.provider === "github" ? "GitHub" : "Box")}: ${c.connected !== false ? "live" : "ready"}`).join(" · ")}</div>
      </div>
      <div class="card">
        <div class="kpi-label">Attacks Defended</div>
        <div class="kpi-val" id="kpi-blocked">${status.stats.blockedAttacksCount}</div>
        <div class="sub">0 credentials leaked</div>
      </div>
    </section>

    <section class="card" aria-label="Interactive Judge Demo">
      <div class="actions">
        <button class="primary" id="btn-triage" type="button">Run GitHub PR Triage + Box Archive</button>
        <button id="btn-attack" type="button">Simulate Prompt-Injection Attack</button>
        <button id="btn-audit" type="button">Verify Zero Secrets in Env</button>
      </div>
      <pre id="output" aria-live="polite">Click an action above to test live Sprites Connector isolation.</pre>
    </section>
  </main>
  <script>
    const out = document.getElementById("output");
    const blockedEl = document.getElementById("kpi-blocked");
    async function callApi(path, method) {
      out.textContent = "Running " + method + " " + path + "...";
      try {
        const res = await fetch(path, { method });
        const json = await res.json();
        out.textContent = JSON.stringify(json, null, 2);
        const st = await fetch("/api/status").then(r => r.json());
        blockedEl.textContent = String(st.stats.blockedAttacksCount);
      } catch (err) {
        out.textContent = "Error: " + err.message;
      }
    }
    document.getElementById("btn-triage").onclick = () => callApi("/api/triage", "POST");
    document.getElementById("btn-attack").onclick = () => callApi("/api/simulate-attack", "POST");
    document.getElementById("btn-audit").onclick = () => callApi("/api/audit/secrets", "GET");
  </script>
</body>
</html>`;
}

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
};

function sendJson(res, statusCode, data) {
  res.writeHead(statusCode, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
  });
  res.end(JSON.stringify(data));
}

export function createSpriteGuardServer({ config, agent, env = process.env }) {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${config.host}:${config.port}`);

    try {
      if (req.method === "GET" && url.pathname === "/health") {
        return sendJson(res, 200, {
          ok: true,
          service: "spriteguard",
          sprite: config.spriteName,
          zeroSecretsVerified: auditZeroSecretsOnBox(env).zeroSecretsVerified,
        });
      }

      if (req.method === "GET" && url.pathname === "/") {
        const html = renderDashboardHtml(agent.getStatus(env));
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "text/html; charset=utf-8",
        });
        res.end(html);
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/status") {
        return sendJson(res, 200, agent.getStatus(env));
      }

      if (req.method === "GET" && url.pathname === "/api/audit/secrets") {
        return sendJson(res, 200, auditZeroSecretsOnBox(env));
      }

      if (req.method === "POST" && url.pathname === "/api/triage") {
        if (/\\|%(?:25)*(?:2e|5c)/i.test(url.search)) {
          return sendJson(res, 400, {
            error: "bad_request",
            message: "Invalid repository format: encoded dot ('%2e') and backslash segments are forbidden.",
          });
        }
        const repo = url.searchParams.get("repo") || config.defaultRepo || "truegrow/demo-repo";
        const result = await agent.triageRepository(repo, { archiveToBox: true });
        return sendJson(res, 200, result);
      }

      if (req.method === "POST" && url.pathname === "/api/simulate-attack") {
        const result = await agent.simulateAttack(env);
        return sendJson(res, 200, result);
      }

      return sendJson(res, 404, { error: "not_found" });
    } catch (err) {
      const isBadRequest =
        err?.statusCode === 400 ||
        /Invalid repository format|Invalid connector apiPath/i.test(err?.message || "");
      return sendJson(res, isBadRequest ? 400 : 500, {
        error: isBadRequest ? "bad_request" : "internal_error",
        message: err.message,
      });
    }
  });
}

export async function startApp(env = process.env) {
  const config = loadConfig(env);
  let mockGateway = null;

  if (config.useMockGateway) {
    mockGateway = createMockSpritesGateway();
    const started = await mockGateway.start(0);
    config.gatewayUrl = started.gatewayUrl;
  }

  const stateStore = new SpriteStateStore(config.stateDir);
  stateStore.recordBoot(config.spriteName);

  const connectorClient = new SpritesConnectorClient({
    gatewayUrl: config.gatewayUrl,
    providerGatewayUrls: config.providerGatewayUrls,
  });
  const agent = new SpriteGuardAgent({ config, connectorClient, stateStore });
  const server = createSpriteGuardServer({ config, agent, env });

  await new Promise((resolve) => server.listen(config.port, config.host, resolve));
  const address = server.address();

  return {
    config,
    agent,
    server,
    port: address.port,
    baseUrl: `http://${config.host}:${address.port}`,
    async stop() {
      await new Promise((resolve) => server.close(resolve));
      if (mockGateway) {
        await mockGateway.stop();
      }
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  startApp(process.env)
    .then((app) => {
      console.log(`SpriteGuard listening at ${app.baseUrl} (gateway: ${app.config.gatewayUrl})`);
      const shutdown = () => {
        app.stop().finally(() => process.exit(0));
      };
      process.on("SIGTERM", shutdown);
      process.on("SIGINT", shutdown);
    })
    .catch((err) => {
      console.error("Failed to start SpriteGuard:", err);
      process.exit(1);
    });
}
