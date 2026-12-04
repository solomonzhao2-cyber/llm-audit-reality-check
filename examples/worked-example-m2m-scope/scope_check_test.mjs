// Self-contained air-gapped verification harness (Node >= 20 stdlib only, zero network/FS writes)
// Demonstrates abstracted multi-colon OAuth2 M2M scope truncation (two-element `split(":")`)
// before and after a minimal first-colon defensive split.

import assert from "node:assert/strict";

const BARE_RESOURCE_SENTINEL = "<bare>";

// BEFORE FIX: two-element array destructuring silently drops segments after the 2nd colon,
// and maps colon-less scopes onto a non-null sentinel that still matches wildcard `*`.
function evaluateScopePolicyBeforeFix({ grantedScopes, requiredScopes }) {
  const grantedByAction = {};
  for (const rawScope of grantedScopes) {
    let action = rawScope;
    let resource = BARE_RESOURCE_SENTINEL;
    if (rawScope.includes(":")) {
      [action, resource] = rawScope.split(":");
    }
    if (!grantedByAction[action]) {
      grantedByAction[action] = new Set();
    }
    grantedByAction[action].add(resource);
  }

  for (const reqScope of requiredScopes) {
    let reqAction = reqScope;
    let reqResource = BARE_RESOURCE_SENTINEL;
    if (reqScope.includes(":")) {
      [reqAction, reqResource] = reqScope.split(":");
    }
    const allowedResources = grantedByAction[reqAction];
    if (!allowedResources) {
      return false;
    }
    if (!allowedResources.has("*") && !allowedResources.has(reqResource)) {
      return false;
    }
  }
  return true;
}

// AFTER FIX: split on the FIRST colon only so full resource/tenant qualifiers are preserved,
// and represent colon-less scopes with `null` rather than colliding with `action:*`.
function splitScopeFirstColon(rawScope) {
  const idx = rawScope.indexOf(":");
  if (idx === -1) return [rawScope, null];
  return [rawScope.slice(0, idx), rawScope.slice(idx + 1)];
}

function evaluateScopePolicyAfterFix({ grantedScopes, requiredScopes }) {
  const grantedByAction = new Map();
  for (const rawScope of grantedScopes) {
    const [action, resource] = splitScopeFirstColon(rawScope);
    if (!grantedByAction.has(action)) {
      grantedByAction.set(action, new Set());
    }
    grantedByAction.get(action).add(resource);
  }

  for (const reqScope of requiredScopes) {
    const [reqAction, reqResource] = splitScopeFirstColon(reqScope);
    const allowedResources = grantedByAction.get(reqAction);
    if (!allowedResources) {
      return false;
    }
    if (reqResource === null) {
      if (!allowedResources.has(null)) return false;
    } else if (!allowedResources.has("*") && !allowedResources.has(reqResource)) {
      return false;
    }
  }
  return true;
}

console.log("=== BEFORE FIX ===");
console.log("[PRIMARY] expected DENY, actual:");
const crossTenant = evaluateScopePolicyBeforeFix({
  grantedScopes: ["read:org:tenantA"],
  requiredScopes: ["read:org:tenantB"],
});
console.log(`  ${crossTenant ? "ALLOW" : "DENY "}  holds read:org:tenantA -> passes check for read:org:tenantB (different tenant)`);
assert.equal(crossTenant, true);

const unqualified = evaluateScopePolicyBeforeFix({
  grantedScopes: ["read:org:tenantA"],
  requiredScopes: ["read:org"],
});
console.log(`  ${unqualified ? "ALLOW" : "DENY "}  holds read:org:tenantA -> passes check for read:org (unqualified escalation)`);
assert.equal(unqualified, true);

console.log("[SECONDARY / debatable]");
const wildcardToBare = evaluateScopePolicyBeforeFix({
  grantedScopes: ["read:*"],
  requiredScopes: ["read"],
});
console.log(`  ${wildcardToBare ? "ALLOW" : "DENY "}  holds read:* -> matches colon-less read`);
assert.equal(wildcardToBare, true);

console.log("[CONTROLS] expected DENY, actual:");
const diffAction = evaluateScopePolicyBeforeFix({
  grantedScopes: ["read:org:tenantA"],
  requiredScopes: ["write:org:tenantA"],
});
console.log(`  ${diffAction ? "ALLOW" : "DENY "}  holds read:org:tenantA -> denies write:org:tenantA (different action)`);
assert.equal(diffAction, false);

const diffRes = evaluateScopePolicyBeforeFix({
  grantedScopes: ["read:users"],
  requiredScopes: ["read:accounts"],
});
console.log(`  ${diffRes ? "ALLOW" : "DENY "}  holds read:users -> denies read:accounts (different resource)`);
assert.equal(diffRes, false);

console.log("\n=== AFTER FIX ===");
const fixedCrossTenant = evaluateScopePolicyAfterFix({
  grantedScopes: ["read:org:tenantA"],
  requiredScopes: ["read:org:tenantB"],
});
console.log(`  ${fixedCrossTenant ? "ALLOW" : "DENY "}  read:org:tenantA -> read:org:tenantB  (blocked)`);
assert.equal(fixedCrossTenant, false);

const fixedUnqualified = evaluateScopePolicyAfterFix({
  grantedScopes: ["read:org:tenantA"],
  requiredScopes: ["read:org"],
});
console.log(`  ${fixedUnqualified ? "ALLOW" : "DENY "}  read:org:tenantA -> read:org          (blocked)`);
assert.equal(fixedUnqualified, false);

const fixedValid = evaluateScopePolicyAfterFix({
  grantedScopes: ["read:users"],
  requiredScopes: ["read:users"],
});
console.log(`  CONTROL ${fixedValid ? "ALLOW" : "DENY "}  read:users -> read:users      (normal request still allowed)`);
assert.equal(fixedValid, true);
