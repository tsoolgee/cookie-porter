export class RateLimiter {
  constructor({ ipMaxPerMin = 30 } = {}) {
    this.ipMaxPerMin = ipMaxPerMin;
    this.ipHits = new Map();
    this.userFailures = new Map();
  }

  checkIp(ip, nowMs = Date.now()) {
    const key = ip || "unknown";
    const cutoff = nowMs - 60_000;
    const list = (this.ipHits.get(key) || []).filter((t) => t > cutoff);
    if (list.length >= this.ipMaxPerMin) {
      this.ipHits.set(key, list);
      const retryAfterSec = Math.max(1, Math.ceil((list[0] + 60_000 - nowMs) / 1000));
      return { allowed: false, retryAfterSec };
    }
    list.push(nowMs);
    this.ipHits.set(key, list);
    return { allowed: true, retryAfterSec: 0 };
  }

  checkAccountLock(username, nowMs = Date.now()) {
    const rec = this.userFailures.get(username);
    if (!rec || !rec.lockedUntil || rec.lockedUntil <= nowMs) return { locked: false, retryAfterSec: 0 };
    return { locked: true, retryAfterSec: Math.max(1, Math.ceil((rec.lockedUntil - nowMs) / 1000)) };
  }

  recordFailure(username, nowMs = Date.now()) {
    const rec = this.userFailures.get(username) || { count: 0, lockedUntil: 0 };
    rec.count += 1;
    let lockMs = 0;
    if (rec.count >= 10) lockMs = 15 * 60_000;
    else if (rec.count >= 8) lockMs = 5 * 60_000;
    else if (rec.count >= 5) lockMs = 30_000;
    if (lockMs > 0) rec.lockedUntil = nowMs + lockMs;
    this.userFailures.set(username, rec);
    return rec;
  }

  clearFailures(username) {
    this.userFailures.delete(username);
  }
}
