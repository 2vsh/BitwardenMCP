import type { IdentityConfig, Policy } from "../config.js";

export const DEFAULT_IDENTITY: IdentityConfig = {
  name: "owner",
  description: "No scopes configured",
  scopes: [],
  force_manual: true,
  allow_writes: false,
};

export function identitiesOf(policy: Policy): IdentityConfig[] {
  return policy.remote?.identities ?? [DEFAULT_IDENTITY];
}

/**
 * The policy as seen by one identity. Scopes the identity may not use are kept in place but turned into
 * deny scopes, never removed: with first-match-wins, removing a scope could let its items fall through
 * to a later, more permissive scope.
 */
export function policyForIdentity(policy: Policy, identity: IdentityConfig): Policy {
  const allowed = identity.scopes ? new Set(identity.scopes) : null;
  return {
    ...policy,
    // Forced manual reads require fresh approval. Suppress timed options in list_scopes too.
    approval: identity.force_manual
      ? { ...policy.approval, grants: { ...policy.approval.grants, durations_minutes: [] } }
      : policy.approval,
    scopes: policy.scopes.map((s) => {
      if (allowed && !allowed.has(s.name)) {
        return { ...s, approval: "deny" as const, writes: { create: "deny" as const, edit: "deny" as const, delete: "deny" as const } };
      }
      return {
        ...s,
        allow_grants: !identity.force_manual && s.allow_grants,
        approval: identity.force_manual && s.approval === "auto" ? ("manual" as const) : s.approval,
        writes: identity.allow_writes ? s.writes : { create: "deny" as const, edit: "deny" as const, delete: "deny" as const },
      };
    }),
  };
}
