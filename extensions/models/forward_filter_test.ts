/**
 * Unit tests for the @shrug/vyos forward-filter base-chain family.
 *
 * Covers the pure marker helpers, the set-path emitter, the reconcile planner
 * (co-tenant preservation, owned-only prune, rule-number-aware relocate, exact
 * clear-then-set, collision refusal, shadow warnings), and the ensure/sync
 * methods over a stubbed SSH transport.
 *
 * @module
 */
import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import { model } from "./vyos.ts";
import { fakeContext, type SshCall } from "./test_support.ts";
import {
  assertValidOwner,
  formatMarker,
  forwardJumpSetPaths,
  inboundOverlaps,
  parseMarker,
  planForwardFilterReconcile,
} from "./forward_filter.ts";
import type { ForwardJumpDesired } from "./forward_filter.ts";
import { parseFirewallRuleset } from "./firewall.ts";
import type { FirewallRuleDesired, FirewallRulesetState } from "./firewall.ts";
import {
  SENTINEL_CHANGED,
  SENTINEL_COMMITTED,
  SENTINEL_NOCHANGE,
  SENTINEL_PRECOMMIT,
} from "./core.ts";
import type { SshResult, SshRunner } from "./core.ts";

// deno-lint-ignore no-explicit-any
const ensureExec = (model.methods.ensureForwardFilter.execute) as any;
// deno-lint-ignore no-explicit-any
const syncExec = (model.methods.syncForwardFilter.execute) as any;

/** Build a current-chain state from loose rule specs. */
function chain(
  rules: FirewallRuleDesired[],
  defaultAction?: string,
): FirewallRulesetState {
  return { defaultAction, enableDefaultLog: false, rules };
}

/** A jump with the given slug/num and an optional inbound-interface. */
function jump(
  slug: string,
  num: number,
  jumpTarget: string,
  inboundInterface?: string,
): ForwardJumpDesired {
  return { slug, num, jumpTarget, inboundInterface };
}

/**
 * Build an `_ssh` runner that answers a `show configuration json` read with
 * `configJson` and any `/bin/vbash -s` apply with `applyResult`.
 */
function stubRouter(
  configJson: Record<string, unknown>,
  applyResult: Partial<SshResult>,
  calls: SshCall[],
): SshRunner {
  return (_cfg, opts) => {
    calls.push({ command: opts.command, stdin: opts.stdin });
    const cmd = (opts.command ?? []).join(" ");
    if (cmd.includes("show") && cmd.includes("configuration")) {
      return Promise.resolve({
        stdout: JSON.stringify(configJson),
        stderr: "",
        code: 0,
      });
    }
    return Promise.resolve({
      stdout: applyResult.stdout ?? "",
      stderr: applyResult.stderr ?? "",
      code: applyResult.code ?? 0,
    });
  };
}

// --- marker helpers -------------------------------------------------------

Deno.test("formatMarker builds the four-field triple", () => {
  assertEquals(
    formatMarker("tenant-a", "vlan-a"),
    "shrug:fwd:tenant-a:vlan-a",
  );
});

Deno.test("formatMarker rejects a colon or whitespace in owner/slug", () => {
  assertThrows(() => formatMarker("dmz:6", "x"), Error, "owner must match");
  assertThrows(() => formatMarker("dmz", "a b"), Error, "slug must match");
  assertThrows(() => formatMarker("bad owner", "x"), Error, "owner must match");
});

Deno.test("parseMarker round-trips a valid marker", () => {
  assertEquals(parseMarker("shrug:fwd:tenant-a:vlan-a"), {
    owner: "tenant-a",
    slug: "vlan-a",
  });
});

Deno.test("parseMarker rejects non-markers and ambiguous forms", () => {
  assertEquals(parseMarker(undefined), null);
  assertEquals(parseMarker("just a comment"), null);
  // wrong namespace
  assertEquals(parseMarker("shrug:fw:tenant-a:x"), null);
  // embedded colon -> five fields -> not owned (N1)
  assertEquals(parseMarker("shrug:fwd:dmz:6:slug"), null);
  // too few fields
  assertEquals(parseMarker("shrug:fwd:tenant-a"), null);
  // co-tenant different scheme preserved as not-owned
  assertEquals(parseMarker("tenant-b-owned"), null);
});

// --- set-path emitter -----------------------------------------------------

Deno.test("forwardJumpSetPaths emits jump + target + marker + selector", () => {
  const paths = forwardJumpSetPaths("ipv4", "forward", "tenant-a", {
    slug: "vlan-a",
    num: 400,
    jumpTarget: "DMZ-A-FWD",
    inboundInterface: "eth1.40",
  });
  assert(paths.includes("firewall ipv4 forward filter rule 400 action jump"));
  assert(
    paths.includes(
      "firewall ipv4 forward filter rule 400 jump-target DMZ-A-FWD",
    ),
  );
  assert(
    paths.includes(
      "firewall ipv4 forward filter rule 400 description shrug:fwd:tenant-a:vlan-a",
    ),
  );
  assert(
    paths.includes(
      "firewall ipv4 forward filter rule 400 inbound-interface name eth1.40",
    ),
  );
});

Deno.test("forwardJumpSetPaths carries match/log/disable leaves", () => {
  const paths = forwardJumpSetPaths("ipv4", "forward", "tenant-a", {
    slug: "s",
    num: 10,
    jumpTarget: "T",
    destination: { address: "10.6.67.0/24" },
    log: true,
    disable: true,
  });
  assert(
    paths.includes(
      "firewall ipv4 forward filter rule 10 destination address 10.6.67.0/24",
    ),
  );
  assert(paths.includes("firewall ipv4 forward filter rule 10 log"));
  assert(paths.includes("firewall ipv4 forward filter rule 10 disable"));
});

// --- reconcile: basics ----------------------------------------------------

Deno.test("reconcile adds an owned jump to an empty chain (no deletes)", () => {
  const plan = planForwardFilterReconcile({
    current: chain([]),
    desired: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  assertEquals(plan.deletes, []);
  assert(
    plan.sets.includes(
      "firewall ipv4 forward filter rule 400 jump-target DMZ-A-FWD",
    ),
  );
  assertEquals(plan.preservedCount, 0);
});

Deno.test("reconcile prunes an owned slug no longer desired (prune on)", () => {
  const cur = chain([
    {
      num: 400,
      jumpTarget: "DMZ-A-FWD",
      description: "shrug:fwd:tenant-a:vlan-a",
    },
    {
      num: 410,
      jumpTarget: "OLD-FWD",
      description: "shrug:fwd:tenant-a:stale",
    },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  assert(plan.deletes.includes("firewall ipv4 forward filter rule 410"));
});

Deno.test("reconcile keeps an undesired owned rule when prune is off (orphan)", () => {
  const cur = chain([
    {
      num: 410,
      jumpTarget: "OLD-FWD",
      description: "shrug:fwd:tenant-a:stale",
    },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: false,
    allowEmpty: false,
  });
  assertEquals(plan.deletes, []);
  assertEquals(plan.orphanOwned, [{ slug: "stale", num: 410 }]);
});

// --- reconcile: CO-TENANT PRESERVATION (headline) -------------------------

Deno.test("reconcile preserves co-tenant and unmarked rules verbatim", () => {
  const cur = chain([
    // tenant-b co-tenant jump (different owner marker)
    {
      num: 300,
      jumpTarget: "DMZ-B-FWD",
      description: "shrug:fwd:tenant-b:vlan-b",
    },
    // hand-authored unmarked rule
    { num: 350, jumpTarget: "WAN-IN", description: "inbound from wan" },
    // tenant-a's own stale jump
    {
      num: 400,
      jumpTarget: "DMZ-A-OLD",
      description: "shrug:fwd:tenant-a:vlan-a",
    },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  // Every set/delete must reference ONLY tenant-a's own rule number (400).
  for (const p of [...plan.sets, ...plan.deletes]) {
    assert(
      !p.includes("rule 300") && !p.includes("rule 350"),
      `co-tenant rule referenced: ${p}`,
    );
  }
  assert(plan.deletes.includes("firewall ipv4 forward filter rule 400"));
  assertEquals(plan.preservedCount, 2);
});

// --- reconcile: F1 relocate + N3 exact clear ------------------------------

Deno.test("F1 relocate: slug moves 100->110 with no duplicate", () => {
  const cur = chain([
    {
      num: 100,
      jumpTarget: "DMZ-A-FWD",
      description: "shrug:fwd:tenant-a:vlan-a",
    },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("vlan-a", 110, "DMZ-A-FWD", "eth1.40")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  assert(plan.deletes.includes("firewall ipv4 forward filter rule 100"));
  assert(
    plan.sets.some((s) =>
      s.startsWith("firewall ipv4 forward filter rule 110")
    ),
  );
  // Only the old number is deleted (no stray duplicate left at 100 or 110).
  assertEquals(
    plan.deletes.filter((d) => d.includes("rule 110")).length,
    0,
  );
  assertEquals(plan.placementDrift, [{
    slug: "vlan-a",
    fromNum: 100,
    toNum: 110,
  }]);
});

Deno.test("N3 exact clear: a kept same-number rule is deleted then re-set", () => {
  // On-device the jump is disabled; desired omits disable. Without clear-then-set
  // the stale `disable` leaf would persist and the jump would stay inert.
  const cur = chain([
    {
      num: 400,
      jumpTarget: "DMZ-A-FWD",
      description: "shrug:fwd:tenant-a:vlan-a",
      disable: true,
    },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  // The rule's own number is deleted (clear) and re-set without `disable`.
  assert(plan.deletes.includes("firewall ipv4 forward filter rule 400"));
  assert(
    !plan.sets.some((s) => s.endsWith("rule 400 disable")),
    "desired set must not re-add disable",
  );
  assertEquals(plan.placementDrift, []); // same number -> not a relocation
});

Deno.test("intra-owner swap: a@100,b@110 -> a@110,b@100 deletes both, no collision", () => {
  const cur = chain([
    { num: 100, jumpTarget: "A", description: "shrug:fwd:tenant-a:a" },
    { num: 110, jumpTarget: "B", description: "shrug:fwd:tenant-a:b" },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("a", 110, "A"), jump("b", 100, "B")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  assert(plan.deletes.includes("firewall ipv4 forward filter rule 100"));
  assert(plan.deletes.includes("firewall ipv4 forward filter rule 110"));
  assertEquals(plan.collisions, []);
});

// --- reconcile: F2 prefix collision ---------------------------------------

Deno.test("F2 prefix collision: owner dmz6 is not owned by dmz, never pruned", () => {
  const cur = chain([
    { num: 300, jumpTarget: "DMZ6-FWD", description: "shrug:fwd:dmz6:v6" },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("v4", 400, "DMZ-B-FWD", "eth1")],
    owner: "dmz",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  // dmz6's rule is classified NOT-owned and preserved; never referenced.
  assertEquals(plan.preservedCount, 1);
  for (const p of [...plan.sets, ...plan.deletes]) {
    assert(!p.includes("rule 300"), `dmz6 co-tenant referenced: ${p}`);
  }
});

// --- reconcile: F3 desired-set validation + collision ---------------------

Deno.test("F3 duplicate desired number throws", () => {
  assertThrows(
    () =>
      planForwardFilterReconcile({
        current: chain([]),
        desired: [jump("a", 400, "A"), jump("b", 400, "B")],
        owner: "tenant-a",
        family: "ipv4",
        hook: "forward",
        prune: true,
        allowEmpty: false,
      }),
    Error,
    "duplicate desired rule number",
  );
});

Deno.test("F3 duplicate desired slug throws", () => {
  assertThrows(
    () =>
      planForwardFilterReconcile({
        current: chain([]),
        desired: [jump("dup", 400, "A"), jump("dup", 410, "B")],
        owner: "tenant-a",
        family: "ipv4",
        hook: "forward",
        prune: true,
        allowEmpty: false,
      }),
    Error,
    "duplicate desired slug",
  );
});

Deno.test("collision: a desired number on a non-owned rule throws fail-closed", () => {
  const cur = chain([
    {
      num: 400,
      jumpTarget: "DMZ-B-FWD",
      description: "shrug:fwd:tenant-b:vlan-b",
    },
  ]);
  assertThrows(
    () =>
      planForwardFilterReconcile({
        current: cur,
        desired: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
        owner: "tenant-a",
        family: "ipv4",
        hook: "forward",
        prune: true,
        allowEmpty: false,
      }),
    Error,
    "occupied by non-owned",
  );
});

// --- reconcile: empty-under-prune refusal ---------------------------------

Deno.test("empty desired under prune throws unless allowEmpty", () => {
  const cur = chain([
    {
      num: 400,
      jumpTarget: "DMZ-A-FWD",
      description: "shrug:fwd:tenant-a:vlan-a",
    },
  ]);
  assertThrows(
    () =>
      planForwardFilterReconcile({
        current: cur,
        desired: [],
        owner: "tenant-a",
        family: "ipv4",
        hook: "forward",
        prune: true,
        allowEmpty: false,
      }),
    Error,
    "refusing to prune",
  );
  // allowEmpty permits the teardown and deletes the owner's own rule.
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: true,
  });
  assert(plan.deletes.includes("firewall ipv4 forward filter rule 400"));
});

// --- shadow detection (F4 + N2) -------------------------------------------

Deno.test("N2 shadow: lower-numbered catch-all / wildcard / group flagged", () => {
  const cur = chain([
    // catch-all (no inbound-interface) below the owned jump
    { num: 10, jumpTarget: "X", description: "shrug:fwd:tenant-b:any" },
    // wildcard interface below the owned jump
    {
      num: 20,
      jumpTarget: "Y",
      description: "noise",
      inboundInterface: "eth2.*",
    },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  const nums = plan.shadowWarnings.map((w) => w.shadowingNum).sort();
  assertEquals(nums, [10, 20]);
});

Deno.test("no shadow when a lower non-owned rule has a disjoint selector", () => {
  const cur = chain([
    {
      num: 10,
      jumpTarget: "X",
      description: "noise",
      inboundInterface: "eth9",
    },
  ]);
  const plan = planForwardFilterReconcile({
    current: cur,
    desired: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    owner: "tenant-a",
    family: "ipv4",
    hook: "forward",
    prune: true,
    allowEmpty: false,
  });
  assertEquals(plan.shadowWarnings, []);
});

Deno.test("inboundOverlaps covers the selector cases", () => {
  assert(inboundOverlaps("eth1.40", undefined).overlaps); // theirs catch-all
  assert(inboundOverlaps(undefined, "eth1.40").overlaps); // owned catch-all
  assert(inboundOverlaps("eth1.40", "eth1.*").overlaps); // wildcard
  assert(inboundOverlaps("eth1.40", "eth1.40").overlaps); // same
  assert(inboundOverlaps("eth1.40", "eth1").overlaps); // parent VLAN
  assert(inboundOverlaps("eth1", "eth1.40").overlaps); // child VLAN
  assertEquals(inboundOverlaps("eth1.40", "eth9").overlaps, false); // disjoint
});

// --- parse/partition from a real show-configuration-json fixture ----------

Deno.test("parseFirewallRuleset + parseMarker partition a base-chain fixture", () => {
  const node = {
    "default-action": "drop",
    rule: {
      "300": {
        action: "jump",
        "jump-target": "DMZ-B-FWD",
        description: "shrug:fwd:tenant-b:vlan-b",
        "inbound-interface": { name: "eth1.30" },
      },
      "400": {
        action: "jump",
        "jump-target": "DMZ-A-FWD",
        description: "shrug:fwd:tenant-a:vlan-a",
        "inbound-interface": { name: "eth1.40" },
      },
    },
  };
  const chainState = parseFirewallRuleset(node);
  assertEquals(chainState.defaultAction, "drop");
  const owners = chainState.rules.map((r) => parseMarker(r.description)?.owner);
  assertEquals(owners, ["tenant-b", "tenant-a"]);
});

// --- ensureForwardFilter over a stubbed router ----------------------------

Deno.test("ensureForwardFilter (dryRun default) reads, plans, writes result", async () => {
  const calls: SshCall[] = [];
  const cfg = {
    firewall: {
      ipv4: {
        forward: {
          filter: {
            rule: {
              "300": {
                action: "jump",
                "jump-target": "DMZ-B-FWD",
                description: "shrug:fwd:tenant-b:vlan-b",
                "inbound-interface": { name: "eth1.30" },
              },
            },
          },
        },
      },
    },
  };
  // dryRun stub: compare showed a change.
  const stub = stubRouter(
    cfg,
    { stdout: `diff\n${SENTINEL_CHANGED}`, code: 0 },
    calls,
  );
  const { context, writes } = fakeContext();
  await ensureExec({
    family: "ipv4",
    hook: "forward",
    owner: "tenant-a",
    jumps: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    ownDefaultAction: false,
    prune: true,
    allowEmpty: false,
    commit: true,
    save: true,
    dryRun: true,
    _ssh: stub,
  }, context);
  const w = writes.find((x) => x.specName === "forwardFilterResult");
  assert(w, "forwardFilterResult written");
  assertEquals(w!.data.changed, true);
  assertEquals(w!.data.committed, false);
  assertEquals(w!.data.preservedCount, 1);
  // The script must not touch the co-tenant's rule 300.
  const applyCall = calls.find((c) =>
    (c.command ?? []).join(" ").includes("vbash")
  );
  assert(applyCall);
  assert(!applyCall!.stdin!.includes("rule 300"), "co-tenant rule left alone");
});

Deno.test("NEW1 idempotence: NOCHANGE sentinel -> changed=false despite non-empty ops", async () => {
  const calls: SshCall[] = [];
  const cfg = {
    firewall: {
      ipv4: {
        forward: {
          filter: {
            rule: {
              "400": {
                action: "jump",
                "jump-target": "DMZ-A-FWD",
                description: "shrug:fwd:tenant-a:vlan-a",
                "inbound-interface": { name: "eth1.40" },
              },
            },
          },
        },
      },
    },
  };
  // clear-then-set makes sets+deletes non-empty, but compare says no net change.
  const stub = stubRouter(cfg, { stdout: SENTINEL_NOCHANGE, code: 0 }, calls);
  const { context, writes } = fakeContext();
  await ensureExec({
    family: "ipv4",
    hook: "forward",
    owner: "tenant-a",
    jumps: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    ownDefaultAction: false,
    prune: true,
    allowEmpty: false,
    commit: true,
    save: true,
    dryRun: true,
    _ssh: stub,
  }, context);
  const w = writes.find((x) => x.specName === "forwardFilterResult")!;
  assertEquals(w.data.changed, false);
  // The ops arrays are non-empty (delete 400 + re-set), proving changed is NOT
  // derived from their length.
  assert((w.data.delete as string[]).length > 0);
  assert((w.data.set as string[]).length > 0);
});

Deno.test("ensureForwardFilter live apply derives committed from COMMITTED sentinel", async () => {
  const calls: SshCall[] = [];
  const cfg = { firewall: { ipv4: { forward: { filter: {} } } } };
  const stub = stubRouter(
    cfg,
    { stdout: `diff\n${SENTINEL_PRECOMMIT}\n${SENTINEL_COMMITTED}`, code: 0 },
    calls,
  );
  const { context, writes } = fakeContext();
  await ensureExec({
    family: "ipv4",
    hook: "forward",
    owner: "tenant-a",
    jumps: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
    ownDefaultAction: false,
    prune: true,
    allowEmpty: false,
    commit: true,
    save: true,
    dryRun: false,
    _ssh: stub,
  }, context);
  const w = writes.find((x) => x.specName === "forwardFilterResult")!;
  assertEquals(w.data.changed, true);
  assertEquals(w.data.committed, true);
  assertEquals(w.data.saved, true);
});

// --- F5 commit-confirm guards ---------------------------------------------

Deno.test("F5 confirmMinutes with dryRun is rejected", async () => {
  const { context } = fakeContext();
  await assertRejects(
    () =>
      ensureExec({
        family: "ipv4",
        hook: "forward",
        owner: "tenant-a",
        jumps: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
        ownDefaultAction: false,
        prune: true,
        allowEmpty: false,
        commit: true,
        save: true,
        confirmMinutes: 5,
        dryRun: true,
        _ssh: stubRouter({}, {}, []),
      }, context),
    Error,
    "cannot be combined with dryRun",
  );
});

Deno.test("F5 confirmMinutes with commit=false is rejected", async () => {
  const { context } = fakeContext();
  await assertRejects(
    () =>
      ensureExec({
        family: "ipv4",
        hook: "forward",
        owner: "tenant-a",
        jumps: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
        ownDefaultAction: false,
        prune: true,
        allowEmpty: false,
        commit: false,
        save: true,
        confirmMinutes: 5,
        dryRun: false,
        _ssh: stubRouter({}, {}, []),
      }, context),
    Error,
    "requires commit=true",
  );
});

// --- L1 owner validation at the method boundary ---------------------------

Deno.test("assertValidOwner rejects a malformed owner", () => {
  assertValidOwner("tenant-a"); // ok, no throw
  assertThrows(() => assertValidOwner("bad:owner"), Error, "owner must match");
  assertThrows(() => assertValidOwner("bad owner"), Error, "owner must match");
});

Deno.test("ensureForwardFilter rejects a malformed owner before any SSH", async () => {
  const calls: SshCall[] = [];
  const { context } = fakeContext();
  await assertRejects(
    () =>
      ensureExec({
        family: "ipv4",
        hook: "forward",
        owner: "bad:owner",
        jumps: [],
        ownDefaultAction: false,
        prune: true,
        allowEmpty: true,
        commit: true,
        save: true,
        dryRun: true,
        _ssh: stubRouter({}, {}, calls),
      }, context),
    Error,
    "owner must match",
  );
  assertEquals(calls.length, 0); // failed closed before reading the router
});

Deno.test("syncForwardFilter rejects a malformed owner before any SSH", async () => {
  const calls: SshCall[] = [];
  const { context } = fakeContext();
  await assertRejects(
    () =>
      syncExec(
        {
          family: "ipv4",
          hook: "forward",
          owner: "bad owner",
          _ssh: stubRouter({}, {}, calls),
        },
        context,
      ),
    Error,
    "owner must match",
  );
  assertEquals(calls.length, 0);
});

// --- shared-singleton default-action --------------------------------------

Deno.test("default-action is untouched unless ownDefaultAction=true", async () => {
  const cfg = { firewall: { ipv4: { forward: { filter: {} } } } };
  // ownDefaultAction false -> no default-action set path emitted.
  {
    const calls: SshCall[] = [];
    const stub = stubRouter(cfg, { stdout: SENTINEL_CHANGED, code: 0 }, calls);
    const { context } = fakeContext();
    await ensureExec({
      family: "ipv4",
      hook: "forward",
      owner: "tenant-a",
      jumps: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
      defaultAction: "drop",
      ownDefaultAction: false,
      prune: true,
      allowEmpty: false,
      commit: true,
      save: true,
      dryRun: true,
      _ssh: stub,
    }, context);
    const apply = calls.find((c) =>
      (c.command ?? []).join(" ").includes("vbash")
    )!;
    assert(
      !apply.stdin!.includes("default-action"),
      "default-action must not be written when ownDefaultAction is false",
    );
  }
  // ownDefaultAction true -> the default-action set path is emitted.
  {
    const calls: SshCall[] = [];
    const stub = stubRouter(cfg, { stdout: SENTINEL_CHANGED, code: 0 }, calls);
    const { context } = fakeContext();
    await ensureExec({
      family: "ipv4",
      hook: "forward",
      owner: "tenant-a",
      jumps: [jump("vlan-a", 400, "DMZ-A-FWD", "eth1.40")],
      defaultAction: "drop",
      ownDefaultAction: true,
      prune: true,
      allowEmpty: false,
      commit: true,
      save: true,
      dryRun: true,
      _ssh: stub,
    }, context);
    const apply = calls.find((c) =>
      (c.command ?? []).join(" ").includes("vbash")
    )!;
    assertStringIncludes(
      apply.stdin!,
      "firewall ipv4 forward filter default-action drop",
    );
  }
});

// --- syncForwardFilter ----------------------------------------------------

Deno.test("syncForwardFilter reports owned jumps, preserved count, shadows", async () => {
  const calls: SshCall[] = [];
  const cfg = {
    firewall: {
      ipv4: {
        forward: {
          filter: {
            rule: {
              "10": {
                action: "jump",
                "jump-target": "X",
                description: "catchall",
              },
              "300": {
                action: "jump",
                "jump-target": "DMZ-B-FWD",
                description: "shrug:fwd:tenant-b:vlan-b",
                "inbound-interface": { name: "eth1.30" },
              },
              "400": {
                action: "jump",
                "jump-target": "DMZ-A-FWD",
                description: "shrug:fwd:tenant-a:vlan-a",
                "inbound-interface": { name: "eth1.40" },
              },
            },
          },
        },
      },
    },
  };
  const stub = stubRouter(cfg, {}, calls);
  const { context, writes } = fakeContext();
  await syncExec(
    { family: "ipv4", hook: "forward", owner: "tenant-a", _ssh: stub },
    context,
  );
  const w = writes.find((x) => x.specName === "forwardFilter")!;
  assertEquals(w.data.exists, true);
  assertEquals((w.data.ownedJumps as unknown[]).length, 1);
  // rule 10 (catch-all) + rule 300 (tenant-b) are preserved (not owned).
  assertEquals(w.data.preservedCount, 2);
  // the catch-all at 10 is below tenant-a's 400 -> a shadow warning.
  assert((w.data.shadowWarnings as unknown[]).length >= 1);
});
