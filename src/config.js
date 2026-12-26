import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const SPRITE_ENV_BIN = "/.sprite/bin/sprite-env";

/**
 * Discovers active Fly.io Sprites Connectors inside a live Sprite without
 * ever reading or storing API tokens inside the box.
 */
function discoverSpriteConnectors() {
  const providerGatewayUrls = {};
  const connectionIds = {};
  if (!fs.existsSync(SPRITE_ENV_BIN)) {
    return { providerGatewayUrls, connectionIds };
  }
  try {
    const raw = execFileSync(SPRITE_ENV_BIN, ["connectors", "list"], {
      encoding: "utf8",
      timeout: 4000,
    });
    const parsed = JSON.parse(raw);
    for (const conn of parsed.connections || []) {
      if (conn?.provider && conn?.gateway_base_url) {
        providerGatewayUrls[conn.provider] = String(conn.gateway_base_url).replace(/\/+$/, "");
      }
      if (conn?.provider && conn?.id) {
        connectionIds[conn.provider] = String(conn.id);
      }
    }
  } catch {
    // Gracefully fall back to env/default gateway configuration outside live Sprite runtime
  }
  return { providerGatewayUrls, connectionIds };
}

/**
 * Runtime configuration for SpriteGuard.
 * Notice: ZERO provider API keys or OAuth tokens are read from process.env.
 * All external service calls go through the Fly.io Sprites Connector Gateway.
 */
export function loadConfig(env = process.env) {
  const useMockGateway = env.SPRITEGUARD_MOCK_GATEWAY === "1";
  const inSprite = fs.existsSync(SPRITE_ENV_BIN);
  const discovered =
    !useMockGateway && inSprite
      ? discoverSpriteConnectors()
      : { providerGatewayUrls: {}, connectionIds: {} };

  const gatewayUrl = (
    env.SPRITES_GATEWAY_URL || "http://sprite.internal/v1/gateway"
  ).replace(/\/+$/, "");

  const isContainerOrProd = Boolean(env.FLY_APP_NAME) || env.NODE_ENV === "production";
  const providerGatewayUrls = { ...discovered.providerGatewayUrls };
  if (env.GITHUB_GATEWAY_URL) {
    providerGatewayUrls.github = env.GITHUB_GATEWAY_URL.replace(/\/+$/, "");
  }
  if (env.BOX_GATEWAY_URL) {
    providerGatewayUrls.box = env.BOX_GATEWAY_URL.replace(/\/+$/, "");
  }

  return {
    port: Number(env.PORT || 8080),
    host: env.HOST || (isContainerOrProd ? "0.0.0.0" : "127.0.0.1"),
    spriteName: env.SPRITE_NAME || "spriteguard-local-dev",
    region: env.FLY_REGION || env.SPRITE_REGION || (inSprite ? "fly-sprites" : "local"),
    gatewayUrl,
    providerGatewayUrls,
    githubConnectionId:
      env.GITHUB_CONNECTION_ID ||
      discovered.connectionIds.github ||
      "spriteguard-github",
    boxConnectionId:
      env.BOX_CONNECTION_ID ||
      discovered.connectionIds.box ||
      "spriteguard-box-vault",
    boxConnectorConnected: Boolean(providerGatewayUrls.box) || useMockGateway,
    githubConnectorConnected: Boolean(providerGatewayUrls.github) || useMockGateway,
    defaultRepo:
      env.DEFAULT_TRIAGE_REPO ||
      (useMockGateway
        ? "truegrow/demo-repo"
        : "its-bash33r-here/spriteguard-hackmas-2026"),
    stateDir: env.SPRITE_STATE_DIR || path.resolve(process.cwd(), ".sprite-state"),
    useMockGateway,
  };
}
