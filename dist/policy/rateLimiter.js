/** Sliding-window counter, kept in memory for the life of the server process. */
export class RateLimiter {
    now;
    events = new Map();
    constructor(now = Date.now) {
        this.now = now;
    }
    count(key, windowSeconds) {
        const cutoff = this.now() - windowSeconds * 1000;
        const list = (this.events.get(key) ?? []).filter((t) => t > cutoff);
        this.events.set(key, list);
        return list.length;
    }
    /** Records n events now. Returns their timestamp, which `unrecord` takes to undo them. */
    record(key, n = 1) {
        const t = this.now();
        const list = this.events.get(key) ?? [];
        for (let i = 0; i < n; i++)
            list.push(t);
        this.events.set(key, list);
        return t;
    }
    /** Removes up to n events recorded at time t (from `record`). */
    unrecord(key, n, t) {
        const list = this.events.get(key);
        if (!list)
            return;
        for (let i = list.length - 1; i >= 0 && n > 0; i--) {
            if (list[i] === t) {
                list.splice(i, 1);
                n--;
            }
        }
    }
}
