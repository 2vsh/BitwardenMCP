/**
 * Time-limited approvals ("approve for N minutes").
 *
 * A grant is created only when a human approved a grantable read request and picked a duration.
 * It covers later read requests for a subset of the same items and fields until it expires.
 * Grants never cover writes, re-prompt items, or requests the policy escalated for rate limits:
 * the policy engine decides that (Decision.grantable), and the broker only consults grants then.
 *
 * Grants live in memory only: restarting the server revokes all of them.
 */
export interface Grant {
  id: number;
  itemIds: Set<string>;
  fields: Set<string>;
  expiresAt: number;
  /** Channel that approved the grant (e.g. "telegram"). */
  via: string;
  /** Request that created the grant, for the audit trail. */
  requestId: string;
  /** Item names, for listing grants to the human. */
  labels: string[];
  /** Remote mode: the OAuth grant the approval was made for. A grant only covers requests from the same owner. */
  owner?: string;
}

export class GrantStore {
  private readonly grants: Grant[];
  private readonly counter: { next: number };
  private readonly owner?: string;

  constructor(
    private readonly now: () => number = Date.now,
    shared?: { grants: Grant[]; counter: { next: number }; owner: string },
  ) {
    this.grants = shared?.grants ?? [];
    this.counter = shared?.counter ?? { next: 1 };
    this.owner = shared?.owner;
  }

  /** A view that shares storage (so listing and revoking still see everything) but only matches its owner's grants. */
  forOwner(owner: string): GrantStore {
    return new GrantStore(this.now, { grants: this.grants, counter: this.counter, owner });
  }

  add(g: { itemIds: string[]; fields: string[]; minutes: number; via: string; requestId: string; labels?: string[] }): Grant {
    const grant: Grant = {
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
  find(itemIds: string[], fields: string[]): Grant | null {
    this.prune();
    const ids = itemIds.map((i) => i.toLowerCase());
    return this.grants.find((g) => g.owner === this.owner && ids.every((i) => g.itemIds.has(i)) && fields.every((f) => g.fields.has(f))) ?? null;
  }

  active(): Grant[] {
    this.prune();
    return [...this.grants];
  }

  /** Revokes all grants; returns how many were active. */
  revokeAll(): number {
    this.prune();
    const n = this.grants.length;
    this.grants.length = 0;
    return n;
  }

  private prune() {
    const t = this.now();
    for (let i = this.grants.length - 1; i >= 0; i--) if (this.grants[i].expiresAt <= t) this.grants.splice(i, 1);
  }
}
