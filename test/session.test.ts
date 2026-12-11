import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { callContext } from "../src/context.js";
import { secrets, redact } from "../src/redact.js";
import { LockingVault } from "../src/vault/locking.js";
import { VaultSession, type Unlocker } from "../src/vault/session.js";
import { VaultLockedError, type Lockable } from "../src/vault/types.js";
import { demoVault } from "../src/demo.js";

class FakeLock implements Lockable {
  unlocked = false;
  unlockCalls = 0;
  lockCalls = 0;
  constructor(private readonly password = "hunter22") {}
  async unlock(pw: string) {
    this.unlockCalls++;
    if (pw !== this.password) return false;
    this.unlocked = true;
    return true;
  }
  async lock() {
    this.lockCalls++;
    this.unlocked = false;
  }
  isUnlocked() {
    return this.unlocked;
  }
}

const MIN = 60_000;
const withPassword = (pw: string): Unlocker => async (_ctx, tryPw) => {
  if (!(await tryPw(pw))) throw new Error("wrong password");
};

function make(opts: Partial<{ idle: number; max: number; cooldown: number }> = {}) {
  const lock = new FakeLock();
  const events: string[] = [];
  const session = new VaultSession(lock, {
    idleLockMs: opts.idle ?? 15 * MIN,
    maxUnlockedMs: opts.max ?? 0,
    retryCooldownMs: opts.cooldown ?? 60_000,
    onEvent: (e) => events.push(`${e.event}: ${e.detail}`),
  });
  session.setUnlocker(withPassword("hunter22"));
  return { lock, session, events };
}

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

describe("VaultSession", () => {
  it("starts locked and unlocks on first use", async () => {
    const { lock, session, events } = make();
    expect(session.status()).toMatchObject({ state: "locked", locked_because: "the server just started" });
    expect(await session.use(async () => 42)).toBe(42);
    expect(lock.unlocked).toBe(true);
    expect(events).toEqual(["unlocked: unlocked on demand"]);
  });

  it("locks after the idle timeout, and use() pushes the timeout back", async () => {
    const { lock, session, events } = make({ idle: 10 * MIN });
    await session.use(async () => 1);
    await vi.advanceTimersByTimeAsync(9 * MIN);
    await session.use(async () => 1); // activity resets the clock
    await vi.advanceTimersByTimeAsync(9 * MIN);
    expect(lock.unlocked).toBe(true);
    await vi.advanceTimersByTimeAsync(2 * MIN);
    expect(lock.unlocked).toBe(false);
    expect(events.at(-1)).toBe("locked: it was idle for 10 minutes");
    expect(session.status()).toMatchObject({ state: "locked", locked_because: "it was idle for 10 minutes" });
  });

  it("idle_lock_minutes 0 never idle-locks", async () => {
    const { lock, session } = make({ idle: 0 });
    await session.use(async () => 1);
    await vi.advanceTimersByTimeAsync(30 * 24 * 60 * MIN);
    expect(lock.unlocked).toBe(true);
    expect(session.status()).toMatchObject({ state: "unlocked", idle_lock_in_seconds: null });
  });

  it("does not idle-lock while a call is in flight", async () => {
    const { lock, session } = make({ idle: MIN });
    let release!: () => void;
    const slow = session.use(() => new Promise<void>((r) => (release = r)));
    await vi.advanceTimersByTimeAsync(5 * MIN);
    expect(lock.unlocked).toBe(true);
    release();
    await slow;
    await vi.advanceTimersByTimeAsync(2 * MIN);
    expect(lock.unlocked).toBe(false);
  });

  it("enforces the maximum unlock time even when busy", async () => {
    const { lock, session, events } = make({ idle: 0, max: 30 * MIN });
    await session.use(async () => 1);
    for (let i = 0; i < 5; i++) {
      await vi.advanceTimersByTimeAsync(5 * MIN);
      await session.use(async () => 1);
    }
    expect(lock.unlocked).toBe(true);
    await vi.advanceTimersByTimeAsync(6 * MIN);
    expect(lock.unlocked).toBe(false);
    expect(events.at(-1)).toMatch(/maximum unlock time/);
  });

  it("shares one unlock between concurrent callers", async () => {
    const { lock, session } = make();
    let calls = 0;
    session.setUnlocker(async (_c, tryPw) => {
      calls++;
      await new Promise((r) => setTimeout(r, 100));
      await tryPw("hunter22");
    });
    const all = Promise.all([1, 2, 3].map((n) => session.use(async () => n)));
    await vi.advanceTimersByTimeAsync(200);
    expect(await all).toEqual([1, 2, 3]);
    expect(calls).toBe(1);
    expect(lock.unlockCalls).toBe(1);
  });

  it("refuses new unlocks during the cooldown after a failure, then allows them", async () => {
    const { session, events } = make({ cooldown: 60_000 });
    session.setUnlocker(async () => {
      throw new Error("unlock was denied by the user");
    });
    await expect(session.use(async () => 1)).rejects.toThrow(VaultLockedError);
    await expect(session.use(async () => 1)).rejects.toThrow(/was denied; try again in 60s/);
    expect(events).toEqual(["unlock_failed: unlock was denied by the user"]);
    session.setUnlocker(withPassword("hunter22"));
    await vi.advanceTimersByTimeAsync(61_000);
    expect(await session.use(async () => "ok")).toBe("ok");
  });

  it("locks again if the password is accepted after the unlock attempt gave up (no untimed unlock)", async () => {
    const { lock, session } = make({ idle: 15 * MIN, cooldown: 0 });
    let late: Promise<boolean> | null = null;
    session.setUnlocker(async (_ctx, tryPw) => {
      // The page times out while `bw unlock` is still running; its result arrives afterwards.
      late = new Promise((r) => setTimeout(r, 5_000)).then(() => tryPw("hunter22"));
      throw new Error("unlock timed out");
    });
    await expect(session.use(async () => 1)).rejects.toThrow(/timed out/);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await late).toBe(false);
    expect(lock.unlocked).toBe(false);
    expect(session.status().state).toBe("locked");
  });

  it("locks again if the unlocker fails after the vault already unlocked", async () => {
    const { lock, session } = make();
    session.setUnlocker(async (_ctx, tryPw) => {
      await tryPw("hunter22");
      throw new Error("elicitation complete failed");
    });
    await expect(session.use(async () => 1)).rejects.toThrow(VaultLockedError);
    expect(lock.unlocked).toBe(false);
  });

  it("does not unlock after close(), even if an unlock was in progress", async () => {
    const { lock, session } = make();
    let release!: () => void;
    session.setUnlocker(async (_ctx, tryPw) => {
      await new Promise<void>((r) => (release = r));
      await tryPw("hunter22");
    });
    const p = session.use(async () => 1);
    await vi.advanceTimersByTimeAsync(0);
    await session.close();
    release();
    await expect(p).rejects.toThrow(/shutting down/);
    expect(lock.unlocked).toBe(false);
    await expect(session.use(async () => 1)).rejects.toThrow(/shutting down/);
  });

  it("re-unlocks once if the backend reports itself locked mid-call", async () => {
    const { lock, session } = make();
    let n = 0;
    const r = await session.use(async () => {
      if (n++ === 0) throw new VaultLockedError("vault is locked");
      return "second try";
    });
    expect(r).toBe("second try");
    expect(lock.unlockCalls).toBe(2);
  });

  it("refuses to unlock when the backend needs setup", async () => {
    const lock = Object.assign(new FakeLock(), { setupState: async () => "needs_setup" as const, setupHint: "run bw login" });
    const session = new VaultSession(lock, { idleLockMs: 0, maxUnlockedMs: 0, retryCooldownMs: 0 });
    session.setUnlocker(withPassword("hunter22"));
    await expect(session.use(async () => 1)).rejects.toThrow("run bw login");
  });

  it("lock() is idempotent and reports why", async () => {
    const { session, events } = make();
    await session.use(async () => 1);
    await session.lock("the agent locked it");
    await session.lock("again");
    expect(events.filter((e) => e.startsWith("locked"))).toEqual(["locked: the agent locked it"]);
  });
});

describe("LockingVault", () => {
  it("unlocks before vault calls and passes the triggering tool to the unlocker", async () => {
    vi.useRealTimers();
    const lock = new FakeLock();
    const session = new VaultSession(lock, { idleLockMs: 0, maxUnlockedMs: 0, retryCooldownMs: 0 });
    const seen: unknown[] = [];
    session.setUnlocker(async (ctx, tryPw) => {
      seen.push({ tool: ctx.tool, reason: ctx.agentReason });
      await tryPw("hunter22");
    });
    const vault = new LockingVault(demoVault(), session);
    const r = await callContext.run({ tool: "get_totp", agentReason: "log in to eBay" }, () => vault.search({ query: "GitHub" }));
    expect(r.map((i) => i.name)).toEqual(["GitHub"]);
    expect(seen).toEqual([{ tool: "get_totp", reason: "log in to eBay" }]);
  });
});

describe("redact", () => {
  it("scrubs registered secrets from text", () => {
    secrets.add("s3cr3t-session-key");
    expect(redact("key=s3cr3t-session-key!")).toBe("key=[redacted]!");
    secrets.delete("s3cr3t-session-key");
    expect(redact("s3cr3t-session-key")).toBe("s3cr3t-session-key");
  });
});
