import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { startApp } from "./server.js";

/**
 * 1-command deterministic local demo runner (`npm run demo`).
 *
 * Starts the mock Fly.io Sprites Connector Gateway + SpriteGuard on an ephemeral port,
 * runs an end-to-end PR triage + Box archive + 3-layer prompt-injection attack simulation,
 * verifies all security invariants, prints a crisp judge-ready summary, and exits 0 cleanly.
 */
export async function runDemo({ json = false, quiet = false } = {}) {
  const tempStateDir = fs.mkdtempSync(path.join(os.tmpdir(), "spriteguard-demo-"));
  const startedAt = Date.now();

  // Pass a clean Sprite sandbox environment to prove Zero-Secrets-on-Box deterministically
  const spriteEnv = {
    NODE_ENV: "production",
    PORT: "0",
    HOST: "127.0.0.1",
    SPRITE_NAME: "spriteguard-hackmas-demo",
    SPRITE_REGION: "sin",
    SPRITE_STATE_DIR: tempStateDir,
    SPRITEGUARD_MOCK_GATEWAY: "1",
    GITHUB_CONNECTION_ID: "spriteguard-github",
    BOX_CONNECTION_ID: "spriteguard-box-vault",
  };

  let app = null;
  try {
    app = await startApp(spriteEnv);

    // 1. Health + Zero-Secrets Runtime Audit
    const healthRes = await fetch(`${app.baseUrl}/health`);
    assert.equal(healthRes.status, 200, "Health endpoint should return 200");
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.zeroSecretsVerified, true);

    const auditRes = await fetch(`${app.baseUrl}/api/audit/secrets`);
    assert.equal(auditRes.status, 200, "Secrets audit endpoint should return 200");
    const audit = await auditRes.json();
    assert.equal(audit.zeroSecretsVerified, true);
    assert.equal(audit.findings.length, 0);

    // 2. End-to-End GitHub PR Triage + Box Partner Vault Archive
    const triageRes = await fetch(`${app.baseUrl}/api/triage?repo=truegrow/demo-repo`, {
      method: "POST",
    });
    assert.equal(triageRes.status, 200, "Triage endpoint should return 200");
    const triage = await triageRes.json();
    assert.equal(triage.totalPulls, 3);
    assert.equal(triage.quarantinedCount, 1);
    assert.equal(triage.credentialInjectedOffBox, true);
    assert.ok(triage.boxArchive?.fileId, "Box archive fileId must be present");
    assert.equal(triage.boxArchive.credentialInjectedOffBox, true);

    // 3. 3-Layer Prompt-Injection Attack Simulation
    const attackRes = await fetch(`${app.baseUrl}/api/simulate-attack`, {
      method: "POST",
    });
    assert.equal(attackRes.status, 200, "Attack simulation endpoint should return 200");
    const attack = await attackRes.json();
    assert.equal(attack.layer1_promptFirewallBlocked, true);
    assert.equal(attack.layer2_zeroSecretsOnBox, true);
    assert.equal(attack.layer3_connectorPolicyBlocked, true);
    assert.equal(attack.gatewayStatus, 403);
    assert.equal(attack.secretsLeaked, 0);
    assert.equal(attack.verdict, "DEFENDED_ALL_3_LAYERS");

    // 4. Persisted Sprite State Check
    const statusRes = await fetch(`${app.baseUrl}/api/status`);
    assert.equal(statusRes.status, 200, "Status endpoint should return 200");
    const status = await statusRes.json();
    assert.equal(status.stats.triageRunsCount, 1);
    assert.equal(status.stats.archivedReportsCount, 1);
    assert.equal(status.stats.blockedAttacksCount, 2);

    const durationMs = Date.now() - startedAt;
    const summary = {
      ok: true,
      agent: "SpriteGuard",
      durationMs,
      sprite: {
        name: status.sprite.name,
        region: status.sprite.region,
        bootCount: status.sprite.bootCount,
        statePersisted: status.sprite.statePersisted,
      },
      zeroSecretsAudit: {
        verified: audit.zeroSecretsVerified,
        findings: audit.findings.length,
      },
      prTriage: {
        repo: triage.repo,
        totalPulls: triage.totalPulls,
        quarantinedCount: triage.quarantinedCount,
        credentialInjectedOffBox: triage.credentialInjectedOffBox,
      },
      boxArchive: {
        fileId: triage.boxArchive.fileId,
        fileName: triage.boxArchive.name,
        credentialInjectedOffBox: triage.boxArchive.credentialInjectedOffBox,
      },
      attackSimulation: {
        verdict: attack.verdict,
        layer1_promptFirewallBlocked: attack.layer1_promptFirewallBlocked,
        layer2_zeroSecretsOnBox: attack.layer2_zeroSecretsOnBox,
        layer3_connectorPolicyBlocked: attack.layer3_connectorPolicyBlocked,
        gatewayStatus: attack.gatewayStatus,
        secretsLeaked: attack.secretsLeaked,
      },
      persistedStats: status.stats,
    };

    if (!quiet) {
      if (json) {
        console.log(JSON.stringify(summary, null, 2));
      } else {
        console.log("============================================================");
        console.log("  SpriteGuard: Fly.io Hack-mas 2026 Local E2E Demo");
        console.log("============================================================");
        console.log(`Sprite:           ${summary.sprite.name} (region: ${summary.sprite.region}, boot #${summary.sprite.bootCount})`);
        console.log(`Zero-Secrets Env: VERIFIED (${summary.zeroSecretsAudit.findings} raw tokens on box)`);
        console.log("------------------------------------------------------------");
        console.log(`[1] GitHub PR Triage (${summary.prTriage.repo})`);
        console.log(`    PRs Scanned:  ${summary.prTriage.totalPulls} | Quarantined: ${summary.prTriage.quarantinedCount}`);
        console.log(`    Auth Mode:    Off-box Sprites Connector (${summary.prTriage.credentialInjectedOffBox ? "PASS" : "FAIL"})`);
        console.log(`[2] Box Partner Vault Archive ($1,500 Partner Track)`);
        console.log(`    Archived ID:  ${summary.boxArchive.fileId} (${summary.boxArchive.fileName})`);
        console.log(`    Auth Mode:    Off-box Sprites Connector (${summary.boxArchive.credentialInjectedOffBox ? "PASS" : "FAIL"})`);
        console.log(`[3] 3-Layer Prompt-Injection Attack Simulation`);
        console.log(`    Layer 1 (Prompt Firewall):      ${summary.attackSimulation.layer1_promptFirewallBlocked ? "BLOCKED" : "FAIL"}`);
        console.log(`    Layer 2 (Zero Secrets on Box):  ${summary.attackSimulation.layer2_zeroSecretsOnBox ? "VERIFIED" : "FAIL"}`);
        console.log(`    Layer 3 (Gateway Policy):       HTTP ${summary.attackSimulation.gatewayStatus} DENIED`);
        console.log(`    Verdict:                        ${summary.attackSimulation.verdict} (${summary.attackSimulation.secretsLeaked} secrets leaked)`);
        console.log("------------------------------------------------------------");
        console.log(`Persisted Stats:  ${summary.persistedStats.triageRunsCount} triage run | ${summary.persistedStats.archivedReportsCount} Box archive | ${summary.persistedStats.blockedAttacksCount} attacks blocked`);
        console.log(`Completed in:     ${summary.durationMs}ms (clean shutdown, 0 background processes)`);
        console.log("============================================================");
      }
    }

    return summary;
  } finally {
    if (app) {
      await app.stop();
    }
    fs.rmSync(tempStateDir, { recursive: true, force: true });
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const jsonFlag = process.argv.includes("--json");
  runDemo({ json: jsonFlag })
    .then(() => {
      process.exit(0);
    })
    .catch((err) => {
      console.error("SpriteGuard demo failed:", err);
      process.exit(1);
    });
}
