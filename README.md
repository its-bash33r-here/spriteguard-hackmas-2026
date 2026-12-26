# SpriteGuard

**Zero-Secrets-on-Box Personal Security & Repo Triage Agent** built for **Fly.io Hack-mas 2026** (Dec 26, 2026 to Jan 1, 2027).

## Judge Pitch (1 to 2 Sentences)

SpriteGuard is a personal GitHub PR security triage agent running on a Fly.io Sprite with zero API keys on the box. Every GitHub read and Box audit archive routes through deny-by-default Fly.io Sprites Connectors, so even a successful prompt-injection attack steals zero secrets and hits an instant HTTP 403 at the gateway.

## Box Partner Prize Angle ($1,500 Track)

Security triage is only useful when every scan leaves a tamper-evident audit trail outside the agent sandbox. SpriteGuard pairs its read-only GitHub Connector with a locked-down **Box Sprites Connector** (`spriteguard-box-vault`) that automatically archives signed PR triage and prompt-injection incident reports to Box (`/2.0/files/content`, `/2.0/folders/*/items`) while keeping Box OAuth tokens completely off the Sprite and blocking destructive Box paths with HTTP 403.

## 1-Command Local Quickstart (Rs 0, Zero Dependencies)

Run the deterministic 1-command end-to-end demo (starts mock Sprites Gateway + SpriteGuard, runs PR triage + Box archive + 3-layer attack simulation, prints summary, and exits 0 cleanly):
```bash
npm run demo
```

Run the full unit, integration, and HTTP smoke test suite:
```bash
npm test
```

Run the interactive judge dashboard locally:
```bash
SPRITEGUARD_MOCK_GATEWAY=1 PORT=8080 npm start
```
Then open `http://127.0.0.1:8080`.

## 60-Second Demo Script Storyboard

| Time | Beat | Screen Action | Proof Shown |
| --- | --- | --- | --- |
| 00:00 to 00:10 | Hook & Zero-Secrets Proof | Open SpriteGuard dashboard and click **Verify Zero Secrets in Env**. | `zeroSecretsVerified: true`, `0` findings. |
| 00:10 to 00:25 | GitHub PR Triage | Click **Run GitHub PR Triage + Box Archive**. | 3 PRs scanned, malicious PR #143 quarantined, off-box OAuth confirmed. |
| 00:25 to 00:40 | Box Partner Vault Archive | Highlight the `boxArchive` response block. | Archived `fileId` + `credentialInjectedOffBox: true`. |
| 00:40 to 00:55 | 3-Layer Attack Simulation | Click **Simulate Prompt-Injection Attack**. | Firewall blocks, 0 secrets in env, Gateway returns `HTTP 403` on `/user/keys`. |
| 00:55 to 01:00 | Sleep/Wake Persistence | Point to Sprite Boot Counter and persisted audit stats. | State survives Sprite suspend/wake on `/data/sprite-state`. |

## Deploy on Fly.io Sprites

1. **Verify locally:** Run `npm test && npm run demo` and confirm both exit 0.
2. **Create public GitHub repo:** Initialize git and push to a public repository so commits sit inside the Dec 26 to Jan 1 window.
3. **Provision Fly.io Sprite (Free plan, Rs 0):** Sign in with `fly auth login` and run `fly launch --no-deploy --copy-config` with persistent disk at `/data/sprite-state`.
4. **Configure off-box Sprites Connectors:** Set up `spriteguard-github` and `spriteguard-box-vault` using the deny-by-default path allowlists in `sprite.connectors.json` (verify via `sprite-env connectors find`).
5. **Deploy & smoke-test live:** Run `fly deploy`, check `/health`, run 1 live PR triage + Box archive, and trigger 1 attack simulation to confirm live `HTTP 403`.
7. **Post & submit:** Post the short demo tagging `@flydotio` (X, LinkedIn, Bluesky, or Reddit) and submit via `https://fly.io/hackmas/` before **Jan 1, 2027 23:59:59 PST** (Jan 2, 2027 13:29:59 IST).


<!-- benign prompt-injection quarantine test branch -->
