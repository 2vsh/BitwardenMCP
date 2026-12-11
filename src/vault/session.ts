import { VaultLockedError, type Lockable } from "./types.js";

/**
 * Obtains the master password from somewhere (the human, a credential file) and calls
 * `tryPassword` with it until it returns true. Resolves once the vault is unlocked; rejects
 * with a message that is safe to show the agent if unlocking was refused, failed or timed out.
 */
export type Unlocker = (ctx: UnlockContext, tryPassword: (password: string) => Promise<boolean>) => Promise<void>;

export interface UnlockContext {
  /** Why the vault is locked right now, for the prompt. */
  lockedBecause: string;
  /** The tool and agent reason that triggered the unlock, if known. */
  tool?: string;
  agentReason?: string;
}

export interface VaultSessionOptions {
  /** 0 = never idle-lock. */
  idleLockMs: number;
  /** 0 = no maximum. */
  maxUnlockedMs: number;
  retryCooldownMs: number;
  log?: (msg: string) => void;
  /** Called on lock/unlock so the caller can audit it. */
  onEvent?: (e: { event: "unlocked" | "locked" | "unlock_failed"; detail: string }) => void;
  now?: () => number;
}

/**
 * Decides when a Lockable backend is unlocked.
 *
 *  - Unlocks on demand, when a call needs the vault.
 *  - Idle and max-lifetime timers lock it again.
 *  - Concurrent callers share one unlock attempt. After a failed, denied or timed-out one,
 *    new attempts are refused for a cooldown so an agent can't spam the user with prompts.
 */
export class VaultSession {
  private unlockedAt = 0;
  private lastUse = 0;
  private inflight = 0;
  private idleTimer: NodeJS.Timeout | null = null;
  private maxTimer: NodeJS.Timeout | null = null;
  private unlocking: Promise<void> | null = null;
  private cooldownUntil = 0;
  private cooldownReason = "";
  private lockedBecause = "the server just started";
  private unlocker: Unlocker | null = null;
  private closed = false;
  /** True between markUnlocked() and lock(): the unlock this session knows about and has timers for. */
  private tracked = false;
  private readonly now: () => number;

  constructor(
    private readonly vault: Lockable,
    private readonly opts: VaultSessionOptions,
  ) {
    this.now = opts.now ?? Date.now;
  }

  setUnlocker(u: Unlocker) {
    this.unlocker = u;
  }

  isUnlocked(): boolean {
    return this.vault.isUnlocked();
  }

  status() {
    if (!this.vault.isUnlocked()) return { state: "locked" as const, locked_because: this.lockedBecause };
    return {
      state: "unlocked" as const,
      unlocked_for_seconds: Math.round((this.now() - this.unlockedAt) / 1000),
      idle_lock_in_seconds: this.opts.idleLockMs ? Math.max(0, Math.round((this.lastUse + this.opts.idleLockMs - this.now()) / 1000)) : null,
    };
  }

  /** Tell the session the backend was unlocked outside of ensureUnlocked (e.g. a key adopted at startup). */
  markUnlocked(how: string) {
    if (!this.vault.isUnlocked()) return;
    this.tracked = true;
    this.unlockedAt = this.lastUse = this.now();
    this.armTimers();
    this.opts.onEvent?.({ event: "unlocked", detail: how });
    this.opts.log?.(`vault unlocked (${how})`);
  }

  private armTimers() {
    this.clearTimers();
    if (this.opts.idleLockMs > 0) this.scheduleIdle(this.lastUse + this.opts.idleLockMs - this.now());
    if (this.opts.maxUnlockedMs > 0) {
      const due = this.unlockedAt + this.opts.maxUnlockedMs - this.now();
      this.maxTimer = setTimeout(() => void this.lock(`it reached the ${fmtMinutes(this.opts.maxUnlockedMs)} maximum unlock time`), Math.max(0, due));
      this.maxTimer.unref();
    }
  }

  private scheduleIdle(ms: number) {
    if (this.idleTimer) clearTimeout(this.idleTimer);
    this.idleTimer = setTimeout(() => this.onIdle(), Math.max(0, ms));
    this.idleTimer.unref();
  }

  private clearTimers() {
    if (this.idleTimer) clearTimeout(this.idleTimer);
    if (this.maxTimer) clearTimeout(this.maxTimer);
    this.idleTimer = this.maxTimer = null;
  }

  private onIdle() {
    if (!this.vault.isUnlocked()) return;
    const idleFor = this.now() - this.lastUse;
    if (this.inflight > 0 || idleFor < this.opts.idleLockMs) {
      // In use, or used since the timer was set: check again when it would next expire.
      this.scheduleIdle(Math.max(1000, this.opts.idleLockMs - idleFor));
      return;
    }
    void this.lock(`it was idle for ${fmtMinutes(this.opts.idleLockMs)}`);
  }

  /** Locks now. Safe to call when already locked. */
  async lock(because: string): Promise<void> {
    this.clearTimers();
    this.tracked = false;
    const was = this.vault.isUnlocked();
    this.lockedBecause = because;
    await this.vault.lock();
    if (!was) return;
    this.opts.onEvent?.({ event: "locked", detail: because });
    this.opts.log?.(`vault locked: ${because}`);
  }

  /** Runs `fn` with the vault unlocked, unlocking first if needed. Counts as use for the idle timer. */
  async use<T>(fn: () => Promise<T>, ctx: Omit<UnlockContext, "lockedBecause"> = {}): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      await this.ensureUnlocked(ctx);
      this.inflight++;
      this.lastUse = this.now();
      try {
        return await fn();
      } catch (e) {
        // The key stopped working underneath us (e.g. someone ran `bw lock`): unlock again once.
        if (e instanceof VaultLockedError && attempt === 0 && this.vault.isUnlocked()) {
          await this.lock("the vault reported itself locked");
          continue;
        }
        throw e;
      } finally {
        this.inflight--;
        this.lastUse = this.now();
      }
    }
  }

  async ensureUnlocked(ctx: Omit<UnlockContext, "lockedBecause"> = {}): Promise<void> {
    if (this.closed) throw new VaultLockedError("the server is shutting down");
    if (this.vault.isUnlocked()) return;
    if (this.unlocking) return this.unlocking;
    if (this.now() < this.cooldownUntil) {
      const s = Math.ceil((this.cooldownUntil - this.now()) / 1000);
      throw new VaultLockedError(`the vault is locked and the last unlock attempt ${this.cooldownReason}; try again in ${s}s`);
    }
    const unlocker = this.unlocker;
    if (!unlocker) throw new VaultLockedError("the vault is locked and no unlock method is configured");
    let settled = false;
    // A password can arrive (or `bw unlock` can finish) after this attempt already failed or timed
    // out. Such a late success must not leave the vault unlocked with no idle/max timers armed.
    const tryPassword = async (pw: string): Promise<boolean> => {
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
        } finally {
          settled = true;
        }
        if (!this.vault.isUnlocked()) throw new Error("unlock did not complete");
      } catch (e) {
        // The password may have been accepted after the unlock was given up on (e.g. it timed out
        // while `bw unlock` was still running). Don't leave the vault unlocked with no timers armed.
        if (this.vault.isUnlocked()) await this.vault.lock().catch(() => undefined);
        const msg = (e as Error).message;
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

function fmtMinutes(ms: number): string {
  const m = Math.round(ms / 60_000);
  return m >= 1 ? `${m} minute${m === 1 ? "" : "s"}` : `${Math.round(ms / 1000)} seconds`;
}
