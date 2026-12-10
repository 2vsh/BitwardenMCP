import type { Policy, ScopeConfig } from "../config.js";
import { hostnameOf, type ItemSummary } from "../vault/types.js";

export function globToRegExp(glob: string): RegExp {
  const escaped = glob.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${escaped}$`, "i");
}

/** "github.com" matches github.com and *.github.com; "*.github.com" matches subdomains only. */
export function domainMatches(pattern: string, host: string): boolean {
  const p = pattern.toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  const h = host.toLowerCase();
  if (p.startsWith("*.")) return h.endsWith(p.slice(1));
  return h === p || h.endsWith(`.${p}`);
}

/** Every criterion present in the match block must be satisfied (AND); values within one criterion are alternatives (OR). */
export function scopeMatches(scope: ScopeConfig, item: ItemSummary): boolean {
  const m = scope.match;
  if (m.item_ids?.length && !m.item_ids.some((id) => id.toLowerCase() === item.id.toLowerCase())) return false;
  if (m.domains?.length) {
    const hosts = item.uris.map(hostnameOf).filter((h): h is string => !!h);
    if (!m.domains.some((d) => hosts.some((h) => domainMatches(d, h)))) return false;
  }
  if (m.folders?.length) {
    const folder = (item.folderName ?? "(none)").toLowerCase();
    if (!m.folders.some((f) => f.toLowerCase() === folder)) return false;
  }
  if (m.names?.length && !m.names.some((n) => globToRegExp(n).test(item.name))) return false;
  if (m.organization_ids?.length && !(item.organizationId && m.organization_ids.includes(item.organizationId))) return false;
  if (m.collection_ids?.length && !m.collection_ids.some((c) => item.collectionIds.includes(c))) return false;
  return true;
}

/** First matching scope wins, so order scopes from most to least specific. Unmatched items are invisible to agents. */
export function findScope(policy: Policy, item: ItemSummary): ScopeConfig | null {
  return policy.scopes.find((s) => scopeMatches(s, item)) ?? null;
}
