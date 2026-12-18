import { callContext } from "../context.js";
/**
 * Wraps a backend so every call first makes sure the vault is unlocked (asking for the
 * master password or an approval if needed) and counts as activity for the idle timer.
 */
export class LockingVault {
    inner;
    session;
    constructor(inner, session) {
        this.inner = inner;
        this.session = session;
    }
    use(fn) {
        const ctx = callContext.getStore();
        return this.session.use(fn, { tool: ctx?.tool, agentReason: ctx?.agentReason });
    }
    search(opts) {
        return this.use(() => this.inner.search(opts));
    }
    getSummary(id) {
        return this.use(() => this.inner.getSummary(id));
    }
    getItem(id) {
        return this.use(() => this.inner.getItem(id));
    }
    getTotp(id) {
        return this.use(() => this.inner.getTotp(id));
    }
    listFolders() {
        return this.use(() => this.inner.listFolders());
    }
    create(item) {
        return this.use(() => this.inner.create(item));
    }
    update(id, patch) {
        return this.use(() => this.inner.update(id, patch));
    }
    delete(id) {
        return this.use(() => this.inner.delete(id));
    }
}
