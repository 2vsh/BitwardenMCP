export class GrantStore {
    now;
    grants;
    counter;
    owner;
    constructor(now = Date.now, shared) {
        this.now = now;
        this.grants = shared?.grants ?? [];
        this.counter = shared?.counter ?? { next: 1 };
        this.owner = shared?.owner;
    }
    /** A view that shares storage (so listing and revoking still see everything) but only matches its owner's grants. */
    forOwner(owner) {
        return new GrantStore(this.now, { grants: this.grants, counter: this.counter, owner });
    }
    add(g) {
        const grant = {
            id: this.counter.next++,
            itemIds: new Set(g.itemIds.map((i) => i.toLowerCase())),
            fields: new Set(g.fields),
            expiresAt: this.now() + g.minutes * 60_000,
            via: g.via,
            requestId: g.requestId,
            labels: g.labels ?? [],
            owner: this.owner,
        };
        this.grants.push(grant);
        return grant;
    }
    /** A grant that covers every requested item and field, or null. */
    find(itemIds, fields) {
        this.prune();
        const ids = itemIds.map((i) => i.toLowerCase());
        return this.grants.find((g) => g.owner === this.owner && ids.every((i) => g.itemIds.has(i)) && fields.every((f) => g.fields.has(f))) ?? null;
    }
    active() {
        this.prune();
        return [...this.grants];
    }
    /** Revokes all grants; returns how many were active. */
    revokeAll() {
        this.prune();
        const n = this.grants.length;
        this.grants.length = 0;
        return n;
    }
    prune() {
        const t = this.now();
        for (let i = this.grants.length - 1; i >= 0; i--)
            if (this.grants[i].expiresAt <= t)
                this.grants.splice(i, 1);
    }
}
