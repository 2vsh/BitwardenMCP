/** Sliding-window counter, kept in memory for the life of the server process. */
export class RateLimiter {
  private readonly events = new Map<string, number[]>();
  constructor(private readonly now: () => number = Date.now) {}

  count(key: string, windowSeconds: number): number {
    const cutoff = this.now() - windowSeconds * 1000;
    const list = (this.events.get(key) ?? []).filter((t) => t > cutoff);
    this.events.set(key, list);
    return list.length;
  }

  /** Records n events now. Returns their timestamp, which `unrecord` takes to undo them. */
  record(key: string, n = 1): number {
    const t = this.now();
    const list = this.events.get(key) ?? [];
    for (let i = 0; i < n; i++) list.push(t);
    this.events.set(key, list);
    return t;
  }

  /** Removes up to n events recorded at time t (from `record`). */
  unrecord(key: string, n: number, t: number): void {
    const list = this.events.get(key);
    if (!list) return;
    for (let i = list.length - 1; i >= 0 && n > 0; i--) {
      if (list[i] === t) {
        list.splice(i, 1);
        n--;
      }
    }
  }
}
