import { VaultLockedError } from "./types.js";
/**
 * Decides when a Lockable backend is unlocked.
 *
 *  - Unlocks on demand, when a call needs the vault.
 *  - Idle and max-lifetime timers lock it again.
 *  - Concurrent callers share one unlock attempt. After a failed, denied or timed-out one,
 *    new attempts are refused for a cooldown so an agent can't spam the user with prompts.
 */
export class VaultSession {
    vault;
    opts;
    unlockedAt = 0;
    lastUse = 0;
    inflight = 0;
    idleTimer = null;
    maxTimer = null;
    unlocking = null;
    cooldownUntil = 0;
    cooldownReason = "";
    lockedBecause = "the server just started";
    unlocker = null;
    closed = false;
    /** True between markUnlocked() and lock(): the unlock this session knows about and has timers for. */
    tracked = false;
    now;
    constructor(vault, opts) {
        this.vault = vault;
        this.opts = opts;
        this.now = opts.now ?? Date.now;
    }
    setUnlocker(u) {
        this.unlocker = u;
    }
    isUnlocked() {
        return this.vault.isUnlocked();
    }
    status() {
        if (!this.vault.isUnlocked())
            return { state: "locked", locked_because: this.lockedBecause };
        return {
            state: "unlocked",
            unlocked_for_seconds: Math.round((this.now() - this.unlockedAt) / 1000),
            idle_lock_in_seconds: this.opts.idleLockMs ? Math.max(0, Math.round((this.lastUse + this.opts.idleLockMs - this.now()) / 1000)) : null,
        };
    }
    /** Tell the session the backend was unlocked outside of ensureUnlocked (e.g. a key adopted at startup). */
    markUnlocked(how) {
        if (!this.vault.isUnlocked())
            return;
        this.tracked = true;
        this.unlockedAt = this.lastUse = this.now();
        this.armTimers();
        this.opts.onEvent?.({ event: "unlocked", detail: how });
        this.opts.log?.(`vault unlocked (${how})`);
    }
    armTimers() {
        this.clearTimers();
        if (this.opts.idleLockMs > 0)
            this.scheduleIdle(this.lastUse + this.opts.idleLockMs - this.now());
        if (this.opts.maxUnlockedMs > 0) {
            const due = this.unlockedAt + this.opts.maxUnlockedMs - this.now();
            this.maxTimer = setTimeout(() => void this.lock(`it reached the ${fmtMinutes(this.opts.maxUnlockedMs)} maximum unlock time`), Math.max(0, due));
            this.maxTimer.unref();
        }
    }
    scheduleIdle(ms) {
        if (this.idleTimer)
            clearTimeout(this.idleTimer);
        this.idleTimer = setTimeout(() => this.onIdle(), Math.max(0, ms));
        this.idleTimer.unref();
    }
    clearTimers() {
        if (this.idleTimer)
            clearTimeout(this.idleTimer);
        if (this.maxTimer)
            clearTimeout(this.maxTimer);
        this.idleTimer = this.maxTimer = null;
    }
    onIdle() {
        if (!this.vault.isUnlocked())
            return;
        const idleFor = this.now() - this.lastUse;
        if (this.inflight > 0 || idleFor < this.opts.idleLockMs) {
            // In use, or used since the timer was set: check again when it would next expire.
            this.scheduleIdle(Math.max(1000, this.opts.idleLockMs - idleFor));
            return;
        }
        void this.lock(`it was idle for ${fmtMinutes(this.opts.idleLockMs)}`);
    }
    /** Locks now. Safe to call when already locked. */
    async lock(because) {
        this.clearTimers();
        this.tracked = false;
        const was = this.vault.isUnlocked();
        this.lockedBecause = because;
        await this.vault.lock();
        if (!was)
            return;
        this.opts.onEvent?.({ event: "locked", detail: because });
        this.opts.log?.(`vault locked: ${because}`);
    }
    /** Runs `fn` with the vault unlocked, unlocking first if needed. Counts as use for the idle timer. */
    async use(fn, ctx = {}) {
        for (let attempt = 0;; attempt++) {
            await this.ensureUnlocked(ctx);
            this.inflight++;
            this.lastUse = this.now();
            try {
                return await fn();
            }
            catch (e) {
                // The key stopped working underneath us (e.g. someone ran `bw lock`): unlock again once.
                if (e instanceof VaultLockedError && attempt === 0 && this.vault.isUnlocked()) {
                    await this.lock("the vault reported itself locked");
                    continue;
                }
                throw e;
            }
            finally {
                this.inflight--;
                this.lastUse = this.now();
            }
        }
    }
    async ensureUnlocked(ctx = {}) {
        if (this.closed)
            throw new VaultLockedError("the server is shutting down");
        if (this.vault.isUnlocked())
            return;
        if (this.unlocking)
            return this.unlocking;
        if (this.now() < this.cooldownUntil) {
            const s = Math.ceil((this.cooldownUntil - this.now()) / 1000);
            throw new VaultLockedError(`the vault is locked and the last unlock attempt ${this.cooldownReason}; try again in ${s}s`);
        }
        const unlocker = this.unlocker;
        if (!unlocker)
            throw new VaultLockedError("the vault is locked and no unlock method is configured");
        let settled = false;
        // A password can arrive (or `bw unlock` can finish) after this attempt already failed or timed
        // out. Such a late success must not leave the vault unlocked with no idle/max timers armed.
        const tryPassword = async (pw) => {
            const ok = await this.vault.unlock(pw);
            if (ok && settled && !this.tracked && !this.unlocking) {
                await this.vault.lock().catch(() => undefined);
                return false;
            }
            return ok;
        };
        this.unlocking = (async () => {
            if ((await this.vault.setupState?.().catch(() => "ready")) === "needs_setup") {
                throw new VaultLockedError(this.vault.setupHint ?? "the vault backend is not set up yet");
            }
            try {
                try {
                    await unlocker({ ...ctx, lockedBecause: this.lockedBecause }, tryPassword);
                }
                finally {
                    settled = true;
                }
                if (!this.vault.isUnlocked())
                    throw new Error("unlock did not complete");
            }
            catch (e) {
                // The password may have been accepted after the unlock was given up on (e.g. it timed out
                // while `bw unlock` was still running). Don't leave the vault unlocked with no timers armed.
                if (this.vault.isUnlocked())
                    await this.vault.lock().catch(() => undefined);
                const msg = e.message;
                this.cooldownReason = /denied|declin|cancel/i.test(msg) ? "was denied" : /timed? ?out/i.test(msg) ? "timed out" : "failed";
                this.cooldownUntil = this.now() + this.opts.retryCooldownMs;
                this.opts.onEvent?.({ event: "unlock_failed", detail: msg });
                throw e instanceof VaultLockedError ? e : new VaultLockedError(`the vault is locked and unlocking failed: ${msg}`);
            }
            if (this.closed) {
                await this.vault.lock().catch(() => undefined);
                throw new VaultLockedError("the server is shutting down");
            }
            this.markUnlocked("unlocked on demand");
        })().finally(() => {
            this.unlocking = null;
        });
        return this.unlocking;
    }
    /** Lock and stop timers (shutdown). */
    async close() {
        this.closed = true;
        await this.lock("the server is shutting down");
    }
}
function fmtMinutes(ms) {
    const m = Math.round(ms / 60_000);
    return m >= 1 ? `${m} minute${m === 1 ? "" : "s"}` : `${Math.round(ms / 1000)} seconds`;
}
