/**
 * Fly.io Sprites Connector Gateway Client.
 *
 * Calls external services through the Sprites Gateway:
 *   Sprites 2: http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>
 *   Sprites 1: https://api.sprites.dev/v1/gateway/<provider>/<connection_id>/<path>
 *
 * Security invariant: This client explicitly rejects any caller attempt to attach
 * Authorization, X-Api-Key, or Cookie headers — credentials must live off-box in the Connector.
 */

const FORBIDDEN_AUTH_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "cookie",
  "x-github-token",
  "x-box-token",
]);

export class SpritesConnectorClient {
  constructor({ gatewayUrl, fetchImpl = fetch } = {}) {
    this.gatewayUrl = String(gatewayUrl || "http://sprite.internal/v1/gateway").replace(/\/+$/, "");
    this.fetchImpl = fetchImpl;
  }

  buildUrl(provider, connectionId, apiPath) {
    if (!provider || !connectionId) {
      throw new Error("SpritesConnectorClient requires both provider and connectionId.");
    }
    const rawPath = String(apiPath || "");
    if (/(^|\/)\.\.?(\/|$)/.test(rawPath) || /\\|%(?:25)*(?:2e|5c)/i.test(rawPath)) {
      const err = new Error(
        "Invalid connector apiPath: path traversal segments ('.', '..', '%2e', '\\') are forbidden."
      );
      err.statusCode = 400;
      throw err;
    }
    const cleanPath = rawPath.replace(/^\/+/, "");
    return `${this.gatewayUrl}/${encodeURIComponent(provider)}/${encodeURIComponent(connectionId)}/${cleanPath}`;
  }

  async request({ provider, connectionId, apiPath, method = "GET", headers = {}, body }) {
    for (const headerName of Object.keys(headers)) {
      if (FORBIDDEN_AUTH_HEADERS.has(headerName.toLowerCase())) {
        throw new Error(
          `Zero-Secrets invariant violation: refusing to send '${headerName}' from Sprite. Credentials belong off-box in the Sprites Connector.`
        );
      }
    }

    const url = this.buildUrl(provider, connectionId, apiPath);
    const reqHeaders = {
      Accept: "application/json",
      ...headers,
    };

    const init = { method, headers: reqHeaders };
    if (body !== undefined) {
      reqHeaders["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }

    const response = await this.fetchImpl(url, init);
    const text = await response.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { raw: text };
    }

    return {
      ok: response.ok,
      status: response.status,
      url,
      gatewayPolicyDecision: response.headers.get("x-sprites-policy-decision") || "unknown",
      credentialInjectedOffBox: response.headers.get("x-sprites-credential-injected") === "off-box",
      data,
    };
  }
}
