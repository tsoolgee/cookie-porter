import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const MAX_VERSIONS = 5;

function atomicWriteJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj), { mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

function readJsonOrNull(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch (e) {
    if (e?.code === "ENOENT") return null;
    throw e;
  }
}

export class VaultStore {
  constructor(dataDir, { maxVersions = MAX_VERSIONS } = {}) {
    this.dataDir = path.resolve(dataDir);
    this.usersDir = path.join(this.dataDir, "users");
    this.vaultsDir = path.join(this.dataDir, "vaults");
    this.maxVersions = maxVersions;
    this.locks = new Map();
    fs.mkdirSync(this.usersDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(this.vaultsDir, { recursive: true, mode: 0o700 });
  }

  async withUserLock(username, fn) {
    const prev = this.locks.get(username) || Promise.resolve();
    let release;
    const gate = new Promise((r) => {
      release = r;
    });
    this.locks.set(username, prev.then(() => gate, () => gate));
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.locks.get(username) === gate) this.locks.delete(username);
    }
  }

  userPath(username) {
    return path.join(this.usersDir, `${username}.json`);
  }

  vaultDir(username) {
    return path.join(this.vaultsDir, username);
  }

  getUser(username) {
    return readJsonOrNull(this.userPath(username));
  }

  saveUser(user) {
    atomicWriteJson(this.userPath(user.username), user);
  }

  getVaultMeta(username) {
    return readJsonOrNull(path.join(this.vaultDir(username), "meta.json")) || { currentVersion: 0, versions: [] };
  }

  getVault(username, requestedVersion = null) {
    const meta = this.getVaultMeta(username);
    if (!meta.currentVersion) {
      return { exists: false, version: 0, etag: null, sha256: null, updatedAt: null, envelope: null, versions: [] };
    }
    const target = requestedVersion ? Number(requestedVersion) : meta.currentVersion;
    const record = readJsonOrNull(path.join(this.vaultDir(username), `v${target}.json`));
    if (!record) return null;
    return {
      exists: true,
      version: record.version,
      etag: record.etag,
      sha256: record.sha256,
      updatedAt: record.updatedAt,
      envelope: record.envelope,
      versions: meta.versions,
    };
  }

  async putVault(username, envelopeText, expectedVersion) {
    return this.withUserLock(username, () => {
      const meta = this.getVaultMeta(username);
      if (expectedVersion !== null && expectedVersion !== undefined && Number(expectedVersion) !== meta.currentVersion) {
        const latest = meta.currentVersion ? this.getVault(username) : null;
        const err = new Error("Version conflict");
        err.code = "CONFLICT";
        err.currentVersion = meta.currentVersion;
        err.currentEtag = latest?.etag || null;
        throw err;
      }

      const nextVersion = meta.currentVersion + 1;
      const sha256 = crypto.createHash("sha256").update(envelopeText, "utf8").digest("hex");
      const etag = `"v${nextVersion}-${sha256.slice(0, 16)}"`;
      const updatedAt = new Date().toISOString();

      const record = {
        version: nextVersion,
        etag,
        sha256,
        updatedAt,
        envelope: envelopeText,
      };
      const dir = this.vaultDir(username);
      atomicWriteJson(path.join(dir, `v${nextVersion}.json`), record);

      const versions = [{ version: nextVersion, etag, sha256, updatedAt }, ...meta.versions].slice(0, this.maxVersions);
      const keep = new Set(versions.map((v) => v.version));
      for (const old of meta.versions) {
        if (!keep.has(old.version)) {
          try {
            fs.unlinkSync(path.join(dir, `v${old.version}.json`));
          } catch {}
        }
      }

      atomicWriteJson(path.join(dir, "meta.json"), { currentVersion: nextVersion, versions });
      return { version: nextVersion, etag, sha256, updatedAt };
    });
  }
}
