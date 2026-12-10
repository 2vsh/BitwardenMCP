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

  record(key: string, n = 1): void {
    const list = this.events.get(key) ?? [];
    for (let i = 0; i < n; i++) list.push(this.now());
    this.events.set(key, list);
  }
}
