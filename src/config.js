import path from "node:path";

/**
 * Runtime configuration for SpriteGuard.
 * Notice: ZERO provider API keys or OAuth tokens are read from process.env.
 * All external service calls go through the Fly.io Sprites Connector Gateway.
 */
export function loadConfig(env = process.env) {
  const gatewayUrl = (
    env.SPRITES_GATEWAY_URL || "http://sprite.internal/v1/gateway"
  ).replace(/\/+$/, "");

  const isContainerOrProd = Boolean(env.FLY_APP_NAME) || env.NODE_ENV === "production";

  return {
    port: Number(env.PORT || 8080),
    host: env.HOST || (isContainerOrProd ? "0.0.0.0" : "127.0.0.1"),
    spriteName: env.SPRITE_NAME || "spriteguard-local-dev",
    region: env.FLY_REGION || env.SPRITE_REGION || "local",
    gatewayUrl,
    githubConnectionId: env.GITHUB_CONNECTION_ID || "spriteguard-github",
    boxConnectionId: env.BOX_CONNECTION_ID || "spriteguard-box-vault",
    stateDir: env.SPRITE_STATE_DIR || path.resolve(process.cwd(), ".sprite-state"),
    useMockGateway: env.SPRITEGUARD_MOCK_GATEWAY === "1",
  };
}
