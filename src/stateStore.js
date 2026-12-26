import fs from "node:fs";
import path from "node:path";

const DEFAULT_STATE = {
  schemaVersion: 1,
  bootCount: 0,
  lastBootAt: null,
  triageRuns: [],
  blockedAttacks: [],
  archivedReports: [],
};

/**
 * Persistent disk state store designed for Fly.io Sprites.
 * A Sprite's disk survives sleep/wake cycles; atomic write-then-rename prevents partial writes.
 */
export class SpriteStateStore {
  constructor(stateDir) {
    this.stateDir = stateDir;
    this.filePath = path.join(stateDir, "spriteguard-state.json");
  }

  load() {
    fs.mkdirSync(this.stateDir, { recursive: true });
    if (!fs.existsSync(this.filePath)) {
      return structuredClone(DEFAULT_STATE);
    }
    const raw = fs.readFileSync(this.filePath, "utf8");
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return structuredClone(DEFAULT_STATE);
      }
      return {
        ...structuredClone(DEFAULT_STATE),
        ...parsed,
      };
    } catch {
      return structuredClone(DEFAULT_STATE);
    }
  }

  save(state) {
    fs.mkdirSync(this.stateDir, { recursive: true });
    const tmpPath = `${this.filePath}.tmp-${process.pid}-${Date.now()}`;
    fs.writeFileSync(tmpPath, JSON.stringify(state, null, 2), "utf8");
    fs.renameSync(tmpPath, this.filePath);
    return state;
  }

  recordBoot(spriteName) {
    const state = this.load();
    state.bootCount += 1;
    state.lastBootAt = new Date().toISOString();
    state.spriteName = spriteName;
    return this.save(state);
  }

  appendTriageRun(run) {
    const state = this.load();
    state.triageRuns = [run, ...state.triageRuns].slice(0, 50);
    return this.save(state);
  }

  appendBlockedAttack(entry) {
    const state = this.load();
    state.blockedAttacks = [entry, ...state.blockedAttacks].slice(0, 50);
    return this.save(state);
  }

  appendArchivedReport(report) {
    const state = this.load();
    state.archivedReports = [report, ...state.archivedReports].slice(0, 50);
    return this.save(state);
  }
}
