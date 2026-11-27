/**
 * VyOS forward-filter BASE hook-chain ownership model: schemas, marker helpers,
 * a pure reconciler, resource specs, and the ensure/sync methods. Assembled into
 * the model in `vyos.ts`.
 *
 * Unlike {@link ./firewall.ts} (which owns a whole NAMED ruleset `firewall
 * <family> name <NAME>` and reconciles it by deleting the whole subtree then
 * re-setting), this family manages the BASE hook chain `firewall <family>
 * <hook> filter` - the inbound-interface dispatch that decides which named
 * ruleset handles forwarded traffic (e.g. `firewall ipv4 forward filter rule N
 * action jump DMZ-A-FWD`). That base chain is CO-TENANT: several owners add
 * jump rules to the same chain. So a whole-subtree replace is unsafe here.
 *
 * ensureForwardFilter is a SOLE-OWNER-OF-A-SLICE reconciler. Each owned jump
 * rule carries an ownership marker in its VyOS rule `description`, the structured
 * triple `shrug:fwd:<owner>:<slug>`. The method converges ONLY rules whose
 * parsed owner equals the caller's owner and PRESERVES every other rule
 * (co-tenant markers and unmarked/hand-authored rules) verbatim. It never
 * deletes the chain or the whole forward-filter subtree; its deletes are scoped
 * to this owner's own rule numbers.
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  buildConfigScript,
  detectConfigFailure,
  OP_WRAPPER,
  ownershipDiagnostic,
  SCRIPT_REDACTED,
  SENTINEL_CHANGED,
  SENTINEL_COMMITTED,
  SENTINEL_PRECOMMIT,
  sshExec,
  validateApplyPaths,
} from "./core.ts";
import type { ExecuteContext, ExecuteResult, SshRunner } from "./core.ts";
import {
  FirewallMatchSchema,
  firewallMatchSetPaths,
  parseFirewallRuleset,
} from "./firewall.ts";
import type { FirewallMatchDesired, FirewallRulesetState } from "./firewall.ts";

/** The fixed marker namespace stamped into every owned rule's description. */
export const MARKER_PREFIX = "shrug:fwd";

/**
 * Strict identifier charset for `owner` and `slug`. Rejecting ':' (the marker
 * delimiter) and whitespace is load-bearing: it keeps the `shrug:fwd:<owner>:
 * <slug>` triple unambiguous to split, so the parsed owner can never be blurred
 * by an embedded delimiter - the equality check that gates co-tenant
 * preservation and the collision guard depends on it.
 */
export const OWNER_SLUG_RE = /^[A-Za-z0-9_-]+$/;

/**
 * Format the ownership marker for one owned jump. Fails closed if `owner` or
 * `slug` is not a strict identifier, so a bad token can never be written to the
 * device where it would later mis-parse.
 */
export function formatMarker(owner: string, slug: string): string {
  if (!OWNER_SLUG_RE.test(owner)) {
    throw new Error(
      `forward-filter owner must match ${OWNER_SLUG_RE} (no ':' or whitespace): ${
        JSON.stringify(owner)
      }`,
    );
  }
  if (!OWNER_SLUG_RE.test(slug)) {
    throw new Error(
      `forward-filter slug must match ${OWNER_SLUG_RE} (no ':' or whitespace): ${
        JSON.stringify(slug)
      }`,
    );
  }
  return `${MARKER_PREFIX}:${owner}:${slug}`;
}

/**
 * Parse an owned-rule marker out of a rule `description`. Returns `{owner,
 * slug}` ONLY for a description that is exactly the four-field triple
 * `shrug:fwd:<owner>:<slug>` with both tokens strict identifiers; anything else
 * (a co-tenant's different scheme, a hand-authored comment, an extra ':'
 * segment) returns null so the rule is treated as NOT owned and is preserved.
 */
export function parseMarker(
  description: string | undefined,
): { owner: string; slug: string } | null {
  if (description === undefined) return null;
  const parts = description.split(":");
  if (parts.length !== 4) return null;
  const [p0, p1, owner, slug] = parts;
  if (p0 !== "shrug" || p1 !== "fwd") return null;
  if (!OWNER_SLUG_RE.test(owner) || !OWNER_SLUG_RE.test(slug)) return null;
  return { owner, slug };
}

/**
 * Validate an `owner` token at a method boundary (fail-closed). `owner` gates
 * co-tenant preservation (the `m.owner === owner` equality) and the collision
 * guard, so a malformed token must fail loudly and immediately rather than
 * silently matching nothing (syncForwardFilter) or throwing late inside
 * formatMarker while building set paths (ensureForwardFilter).
 */
export function assertValidOwner(owner: string): void {
  if (!OWNER_SLUG_RE.test(owner)) {
    throw new Error(
      `forward-filter owner must match ${OWNER_SLUG_RE} (no ':' or whitespace): ${
        JSON.stringify(owner)
      }`,
    );
  }
}

/**
 * One owned jump rule in the forward-filter base chain: for traffic arriving on
 * `inboundInterface` (the dispatch selector), jump to the named ruleset
 * `jumpTarget`. `num` is the VyOS rule number (config-tree key and first-match
 * evaluation order); `slug` is this owner's stable identity for the rule,
 * independent of the number, so a rule can be renumbered without losing its
 * identity.
 */
export const ForwardJumpSchema = z.object({
  slug: z.string().describe(
    "Owner-stable identity for this jump (strict identifier; stamped into the rule description marker)",
  ),
  num: z.number().int().positive().describe(
    "VyOS rule number (ordering key within the base chain)",
  ),
  jumpTarget: z.string().describe(
    "Named ruleset to jump to, e.g. DMZ-A-FWD",
  ),
  inboundInterface: z.string().optional().describe(
    "VyOS `inbound-interface name` - the dispatch selector (omit for a catch-all jump)",
  ),
  outboundInterface: z.string().optional().describe(
    "VyOS `outbound-interface name`",
  ),
  source: FirewallMatchSchema.optional(),
  destination: FirewallMatchSchema.optional(),
  log: z.boolean().optional().describe("Emit the valueless `log` leaf"),
  disable: z.boolean().optional().describe("Emit the valueless `disable` leaf"),
});

/** A desired owned jump rule for {@link forwardJumpSetPaths}. */
export interface ForwardJumpDesired {
  slug: string;
  num: number;
  jumpTarget: string;
  inboundInterface?: string;
  outboundInterface?: string;
  source?: FirewallMatchDesired;
  destination?: FirewallMatchDesired;
  log?: boolean;
  disable?: boolean;
}

/**
 * Translate ONE desired owned jump into the VyOS `set` leaves (bare, no leading
 * `set`) under `firewall <family> <hook> filter rule <num>`. The action is
 * always `jump`; the description leaf carries the ownership marker.
 */
export function forwardJumpSetPaths(
  family: string,
  hook: string,
  owner: string,
  jump: ForwardJumpDesired,
): string[] {
  const rb = `firewall ${family} ${hook} filter rule ${jump.num}`;
  const paths: string[] = [
    `${rb} action jump`,
    `${rb} jump-target ${jump.jumpTarget}`,
    `${rb} description ${formatMarker(owner, jump.slug)}`,
  ];
  if (jump.inboundInterface !== undefined) {
    paths.push(`${rb} inbound-interface name ${jump.inboundInterface}`);
  }
  if (jump.outboundInterface !== undefined) {
    paths.push(`${rb} outbound-interface name ${jump.outboundInterface}`);
  }
  if (jump.source) {
    paths.push(...firewallMatchSetPaths(rb, "source", jump.source));
  }
  if (jump.destination) {
    paths.push(...firewallMatchSetPaths(rb, "destination", jump.destination));
  }
  if (jump.log === true) paths.push(`${rb} log`);
  if (jump.disable === true) paths.push(`${rb} disable`);
  return paths;
}

/** A shadow warning: a lower-numbered non-owned rule that may shadow an owned jump. */
export interface ShadowWarning {
  ownedSlug: string;
  ownedNum: number;
  ownedInbound?: string;
  shadowingNum: number;
  shadowingInbound?: string;
  reason: string;
}

/** A placement drift record: an owned slug found on-device at a different number. */
export interface PlacementDrift {
  slug: string;
  fromNum: number;
  toNum: number;
}

/** A numbering collision: a desired number is occupied by a non-owned rule. */
export interface ForwardCollision {
  num: number;
  conflictingDescription?: string;
}

/** Result of the pure forward-filter reconcile planner. */
export interface ForwardFilterPlan {
  sets: string[];
  deletes: string[];
  preservedCount: number;
  collisions: ForwardCollision[];
  placementDrift: PlacementDrift[];
  shadowWarnings: ShadowWarning[];
  orphanOwned: Array<{ slug: string; num: number }>;
}

/**
 * Does a lower-numbered non-owned selector overlap an owned jump's selector
 * such that it could shadow the owned jump under first-match? Conservative: an
 * absent selector (catch-all, or an `inbound-interface group` the JSON parser
 * does not surface as `name`) and a wildcard are treated as overlapping, so the
 * inert-bind case is flagged rather than silently passed.
 */
export function inboundOverlaps(
  ownedInbound: string | undefined,
  theirsInbound: string | undefined,
): { overlaps: boolean; reason: string } {
  if (theirsInbound === undefined) {
    return {
      overlaps: true,
      reason:
        "non-owned rule has no inbound-interface name (catch-all or interface-group)",
    };
  }
  if (ownedInbound === undefined) {
    return {
      overlaps: true,
      reason: "owned jump is itself a catch-all; any lower rule can shadow it",
    };
  }
  if (theirsInbound.includes("*")) {
    return {
      overlaps: true,
      reason: "non-owned rule uses a wildcard interface",
    };
  }
  if (theirsInbound === ownedInbound) {
    return { overlaps: true, reason: "same inbound-interface" };
  }
  // VLAN sub-interface vs its parent (eth2 vs eth1.40) in either direction.
  if (
    ownedInbound.startsWith(theirsInbound + ".") ||
    theirsInbound.startsWith(ownedInbound + ".")
  ) {
    return {
      overlaps: true,
      reason: "overlapping parent/VLAN sub-interface selector",
    };
  }
  return { overlaps: false, reason: "" };
}

/**
 * Pure reconcile planner for one owner's slice of the forward-filter base chain.
 *
 * Partitions the current chain into MINE (description marker owner == `owner`)
 * and THEIRS (any other owner, or unmarked). Computes the `set` leaves for the
 * desired owned jumps and the owned-ONLY `delete` list, and never references a
 * THEIRS rule number. Each kept owned rule is cleared-then-set (its current
 * number is deleted so no stale leaf - disable/log/extra match - survives), and
 * a relocated slug's old number is deleted too; buildConfigScript runs all
 * deletes before all sets, so clear-then-set and swaps are safe in one session.
 *
 * Fail-closed (throws) on: a desired set with a duplicate `num` or duplicate
 * `slug`; a desired `num` occupied by a THEIRS rule (never overwrite or move a
 * co-tenant); and an empty desired set under `prune` unless `allowEmpty`.
 */
export function planForwardFilterReconcile(opts: {
  current: FirewallRulesetState;
  desired: ForwardJumpDesired[];
  owner: string;
  family: string;
  hook: string;
  prune: boolean;
  allowEmpty: boolean;
}): ForwardFilterPlan {
  const { current, desired, owner, family, hook, prune, allowEmpty } = opts;

  // Validate the DESIRED set before touching anything (F3).
  const seenNum = new Set<number>();
  const seenSlug = new Set<string>();
  for (const d of desired) {
    if (seenNum.has(d.num)) {
      throw new Error(
        `ensureForwardFilter: duplicate desired rule number ${d.num}`,
      );
    }
    if (seenSlug.has(d.slug)) {
      throw new Error(
        `ensureForwardFilter: duplicate desired slug ${JSON.stringify(d.slug)}`,
      );
    }
    seenNum.add(d.num);
    seenSlug.add(d.slug);
  }

  if (desired.length === 0 && prune && !allowEmpty) {
    throw new Error(
      "ensureForwardFilter: refusing to prune this owner's entire slice from " +
        "an empty desired set; pass allowEmpty=true to confirm teardown",
    );
  }

  // Partition the on-device chain.
  interface ClassifiedRule {
    num: number;
    slug?: string;
    mine: boolean;
    inboundInterface?: string;
    description?: string;
  }
  const classified: ClassifiedRule[] = current.rules.map((r) => {
    const num = Number(r.num);
    const m = parseMarker(r.description);
    return {
      num,
      slug: m?.slug,
      mine: m !== null && m.owner === owner,
      inboundInterface: r.inboundInterface,
      description: r.description,
    };
  });
  const mine = classified.filter((r) => r.mine);
  const theirs = classified.filter((r) => !r.mine);

  const desiredNums = new Set(desired.map((d) => d.num));
  const desiredSlugs = new Set(desired.map((d) => d.slug));

  // Collision guard (F1-collision): a desired number occupied by a THEIRS rule.
  const collisions: ForwardCollision[] = [];
  for (const d of desired) {
    const t = theirs.find((r) => r.num === d.num);
    if (t) {
      collisions.push({ num: d.num, conflictingDescription: t.description });
    }
  }
  if (collisions.length > 0) {
    const detail = collisions
      .map((c) =>
        `rule ${c.num} (non-owned: ${
          c.conflictingDescription ?? "no description"
        })`
      )
      .join(", ");
    throw new Error(
      `ensureForwardFilter: desired rule number(s) are occupied by non-owned ` +
        `co-tenant rules; refusing to overwrite or move them: ${detail}`,
    );
  }

  // Owned-only deletes (F1 + N3 exact clear).
  const deletes: string[] = [];
  const placementDrift: PlacementDrift[] = [];
  const orphanOwned: Array<{ slug: string; num: number }> = [];
  const delBase = `firewall ${family} ${hook} filter rule`;
  // Map desired slug -> desired num (for relocate/drift detection).
  const desiredBySlug = new Map(desired.map((d) => [d.slug, d.num] as const));
  for (const r of mine) {
    const slugDesired = r.slug !== undefined && desiredSlugs.has(r.slug);
    const reclaimsOwnSlot = desiredNums.has(r.num);
    if (slugDesired) {
      // Clear-then-set: delete the current number so the rule is re-set to
      // exactly desired (removing any stale leaf). Record drift if relocating.
      deletes.push(`${delBase} ${r.num}`);
      const toNum = desiredBySlug.get(r.slug!)!;
      if (toNum !== r.num) {
        placementDrift.push({ slug: r.slug!, fromNum: r.num, toNum });
      }
    } else if (prune || reclaimsOwnSlot) {
      // No longer desired (prune) OR sitting on a number a desired rule wants
      // (reclaim our own slot even when prune is off): delete it.
      deletes.push(`${delBase} ${r.num}`);
    } else {
      // prune off and not in the way: an owned rule left in place, reported.
      orphanOwned.push({ slug: r.slug ?? "", num: r.num });
    }
  }

  // Desired set leaves.
  const sets: string[] = [];
  for (const d of desired) {
    sets.push(...forwardJumpSetPaths(family, hook, owner, d));
  }

  // Shadow warnings (F4 + N2): a lower-numbered THEIRS rule that may shadow an
  // owned jump under first-match. Advisory - fed to grounding/canary, not a gate.
  const shadowWarnings: ShadowWarning[] = [];
  for (const d of desired) {
    for (const t of theirs) {
      if (t.num >= d.num) continue;
      const ov = inboundOverlaps(d.inboundInterface, t.inboundInterface);
      if (ov.overlaps) {
        shadowWarnings.push({
          ownedSlug: d.slug,
          ownedNum: d.num,
          ownedInbound: d.inboundInterface,
          shadowingNum: t.num,
          shadowingInbound: t.inboundInterface,
          reason: ov.reason,
        });
      }
    }
  }

  return {
    sets,
    deletes,
    preservedCount: theirs.length,
    collisions,
    placementDrift,
    shadowWarnings,
    orphanOwned,
  };
}

/** Parsed owned-jump view for the synced resource. */
const SyncedJumpSchema = z.object({
  slug: z.string(),
  num: z.number().int(),
  jumpTarget: z.string().optional(),
  inboundInterface: z.string().optional(),
});

const ShadowWarningSchema = z.object({
  ownedSlug: z.string(),
  ownedNum: z.number().int(),
  ownedInbound: z.string().optional(),
  shadowingNum: z.number().int(),
  shadowingInbound: z.string().optional(),
  reason: z.string(),
});

const PlacementDriftSchema = z.object({
  slug: z.string(),
  fromNum: z.number().int(),
  toNum: z.number().int(),
});

const CollisionSchema = z.object({
  num: z.number().int(),
  conflictingDescription: z.string().optional(),
});

/** Typed snapshot of one owner's view of a forward-filter base chain. */
const ForwardFilterSchema = z.object({
  host: z.string(),
  family: z.string(),
  hook: z.string(),
  owner: z.string(),
  exists: z.boolean(),
  defaultAction: z.string().optional(),
  ownedJumps: z.array(SyncedJumpSchema).default([]),
  preservedCount: z.number().int().default(0),
  shadowWarnings: z.array(ShadowWarningSchema).default([]),
  retrievedAt: z.iso.datetime(),
});

/** Typed outcome of an ensureForwardFilter reconcile. */
const ForwardFilterResultSchema = z.object({
  host: z.string(),
  family: z.string(),
  hook: z.string(),
  owner: z.string(),
  set: z.array(z.string()),
  delete: z.array(z.string()),
  preservedCount: z.number().int(),
  collisions: z.array(CollisionSchema).default([]),
  placementDrift: z.array(PlacementDriftSchema).default([]),
  shadowWarnings: z.array(ShadowWarningSchema).default([]),
  orphanOwned: z.array(z.object({ slug: z.string(), num: z.number().int() }))
    .default([]),
  dryRun: z.boolean(),
  changed: z.boolean(),
  committed: z.boolean(),
  saved: z.boolean(),
  confirmMinutes: z.number().int().default(0),
  confirmPending: z.boolean().default(false),
  script: z.string(),
  stdout: z.string(),
  stderr: z.string(),
  exitCode: z.number().int(),
  appliedAt: z.iso.datetime(),
});

/** Resource specs contributed by the forward-filter family. */
export const forwardFilterResources = {
  "forwardFilter": {
    description:
      "One owner's view of a VyOS forward-filter base hook chain (owned jumps + preserved co-tenant count + shadow warnings)",
    schema: ForwardFilterSchema,
    lifetime: "infinite",
    garbageCollection: 30,
  },
  "forwardFilterResult": {
    description:
      "Outcome of an ensureForwardFilter reconcile over one owner's slice of a forward-filter base chain",
    schema: ForwardFilterResultSchema,
    lifetime: "infinite",
    garbageCollection: 50,
  },
};

/** Read the firewall.<family>.<hook>.filter node from a parsed config tree. */
function baseChainNode(
  parsed: Record<string, unknown>,
  family: string,
  hook: string,
): Record<string, unknown> | undefined {
  // deno-lint-ignore no-explicit-any
  const fw = (parsed.firewall ?? {}) as Record<string, any>;
  const famNode = (fw[family] ?? {}) as Record<string, unknown>;
  const hookNode = (famNode[hook] ?? {}) as Record<string, unknown>;
  return hookNode.filter as Record<string, unknown> | undefined;
}

/** Method definitions contributed by the forward-filter family. */
export const forwardFilterMethods = {
  syncForwardFilter: {
    description:
      "Read one owner's view of a forward-filter base hook chain (firewall <family> <hook> filter): owned jump rules, preserved co-tenant count, and any shadow warnings.",
    arguments: z.object({
      family: z.enum(["ipv4", "ipv6"]).describe("Firewall address family"),
      hook: z.enum(["forward", "input", "output"]).default("forward").describe(
        "Base hook chain (the use case is `forward`)",
      ),
      owner: z.string().describe("Ownership namespace, e.g. tenant-a"),
    }),
    execute: async (
      args: {
        family: "ipv4" | "ipv6";
        hook: "forward" | "input" | "output";
        owner: string;
        _ssh?: SshRunner;
      },
      context: ExecuteContext,
    ): Promise<ExecuteResult> => {
      const cfg = context.globalArgs;
      const ssh = args._ssh ?? sshExec;
      assertValidOwner(args.owner);
      context.logger.info(
        "Reading firewall {family} {hook} filter on {host} (owner {owner})",
        {
          family: args.family,
          hook: args.hook,
          host: cfg.host,
          owner: args.owner,
        },
      );
      const result = await ssh(cfg, {
        command: [OP_WRAPPER, "show", "configuration", "json"],
      });
      if (result.code !== 0) {
        context.logger.error(
          "syncForwardFilter failed on {host} (exit {code})",
          {
            host: cfg.host,
            code: result.code,
          },
        );
        throw new Error(
          `syncForwardFilter failed on ${cfg.host} (exit ${result.code}): ${result.stderr}`,
        );
      }
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(result.stdout);
      } catch (e) {
        throw new Error(
          `syncForwardFilter: could not parse config json from ${cfg.host}: ${
            e instanceof Error ? e.message : String(e)
          }`,
        );
      }
      const node = baseChainNode(parsed, args.family, args.hook);
      const chain = parseFirewallRuleset(node);
      const owned: Array<
        {
          slug: string;
          num: number;
          jumpTarget?: string;
          inboundInterface?: string;
        }
      > = [];
      let preserved = 0;
      for (const r of chain.rules) {
        const m = parseMarker(r.description);
        if (m !== null && m.owner === args.owner) {
          owned.push({
            slug: m.slug,
            num: Number(r.num),
            jumpTarget: r.jumpTarget,
            inboundInterface: r.inboundInterface,
          });
        } else {
          preserved++;
        }
      }
      // Shadow warnings for this owner's jumps against lower-numbered others.
      const shadowWarnings: ShadowWarning[] = [];
      for (const o of owned) {
        for (const r of chain.rules) {
          const rn = Number(r.num);
          if (rn >= o.num) continue;
          const m = parseMarker(r.description);
          if (m !== null && m.owner === args.owner) continue;
          const ov = inboundOverlaps(o.inboundInterface, r.inboundInterface);
          if (ov.overlaps) {
            shadowWarnings.push({
              ownedSlug: o.slug,
              ownedNum: o.num,
              ownedInbound: o.inboundInterface,
              shadowingNum: rn,
              shadowingInbound: r.inboundInterface,
              reason: ov.reason,
            });
          }
        }
      }
      const handle = await context.writeResource(
        "forwardFilter",
        `${args.family}-${args.hook}-${args.owner}`,
        {
          host: cfg.host,
          family: args.family,
          hook: args.hook,
          owner: args.owner,
          exists: node !== undefined,
          defaultAction: chain.defaultAction,
          ownedJumps: owned,
          preservedCount: preserved,
          shadowWarnings,
          retrievedAt: new Date().toISOString(),
        },
      );
      context.logger.info(
        "firewall {family} {hook} filter: {owned} owned jump(s), {preserved} preserved, {shadow} shadow warning(s)",
        {
          family: args.family,
          hook: args.hook,
          owned: owned.length,
          preserved,
          shadow: shadowWarnings.length,
        },
      );
      return { dataHandles: [handle] };
    },
  },
  ensureForwardFilter: {
    description:
      "Declaratively own and reconcile ONE owner's slice of a forward-filter base hook chain (firewall <family> <hook> filter): add/update/relocate this owner's jump rules (marker shrug:fwd:<owner>:<slug>) while preserving every co-tenant and unmarked rule verbatim. Never deletes the chain. dryRun defaults TRUE (the base chain governs all forwarded traffic across tenants).",
    arguments: z.object({
      family: z.enum(["ipv4", "ipv6"]).describe("Firewall address family"),
      hook: z.enum(["forward", "input", "output"]).default("forward").describe(
        "Base hook chain (the use case is `forward`)",
      ),
      owner: z.string().describe(
        "Ownership namespace stamped into each rule marker, e.g. tenant-a (strict identifier)",
      ),
      jumps: z.array(ForwardJumpSchema).default([]).describe(
        "This owner's desired jump rules (reconciled to exactly this set within the owner's slice)",
      ),
      defaultAction: z.string().optional().describe(
        "Base-chain default-action (accept|drop) - a SHARED singleton; only written when ownDefaultAction=true",
      ),
      ownDefaultAction: z.boolean().default(false).describe(
        "Opt in to owning the shared base-chain default-action singleton (default false = leave it untouched)",
      ),
      prune: z.boolean().default(true).describe(
        "Remove this owner's on-device jumps whose slug is no longer desired (owner-scoped only)",
      ),
      allowEmpty: z.boolean().default(false).describe(
        "Permit an empty desired set under prune (deliberate teardown of this owner's whole slice)",
      ),
      commit: z.boolean().default(true),
      save: z.boolean().default(true),
      confirmMinutes: z.number().int().min(0).default(0).describe(
        "When > 0, commit with `commit-confirm <N>` (auto-revert timer) and do not save until `confirm`; requires commit=true and dryRun=false",
      ),
      dryRun: z.boolean().default(true).describe(
        "Preview the diff without committing (defaults TRUE for this base-chain method)",
      ),
    }),
    execute: async (
      args: {
        family: "ipv4" | "ipv6";
        hook: "forward" | "input" | "output";
        owner: string;
        jumps: ForwardJumpDesired[];
        defaultAction?: string;
        ownDefaultAction: boolean;
        prune: boolean;
        allowEmpty: boolean;
        commit: boolean;
        save: boolean;
        confirmMinutes?: number;
        dryRun: boolean;
        _ssh?: SshRunner;
      },
      context: ExecuteContext,
    ): Promise<ExecuteResult> => {
      const cfg = context.globalArgs;
      const ssh = args._ssh ?? sshExec;
      assertValidOwner(args.owner);
      // Tests call execute directly, bypassing zod defaults, so read defensively.
      const confirmMinutes = args.confirmMinutes ?? 0;
      // F5 commit-confirm guards (mirrors raw.ts apply): since dryRun defaults
      // TRUE here, these stop an operator who armed the auto-revert timer but
      // forgot dryRun=false from getting a silent no-op where no timer is armed.
      if (confirmMinutes > 0 && !args.commit) {
        throw new Error(
          "ensureForwardFilter: confirmMinutes requires commit=true (a commit-confirm is a commit)",
        );
      }
      if (confirmMinutes > 0 && args.dryRun) {
        throw new Error(
          "ensureForwardFilter: confirmMinutes cannot be combined with dryRun (dryRun never commits)",
        );
      }

      // Read the current base chain.
      const read = await ssh(cfg, {
        command: [OP_WRAPPER, "show", "configuration", "json"],
      });
      if (read.code !== 0) {
        throw new Error(
          `ensureForwardFilter: could not read config from ${cfg.host} (exit ${read.code}): ${read.stderr}`,
        );
      }
      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(read.stdout);
      } catch (e) {
        throw new Error(
          `ensureForwardFilter: could not parse config json from ${cfg.host}: ${
            e instanceof Error ? e.message : String(e)
          }`,
        );
      }
      const node = baseChainNode(parsed, args.family, args.hook);
      const current = parseFirewallRuleset(node);

      // Pure reconcile (throws fail-closed on dup num/slug, THEIRS collision,
      // empty-under-prune).
      const plan = planForwardFilterReconcile({
        current,
        desired: args.jumps,
        owner: args.owner,
        family: args.family,
        hook: args.hook,
        prune: args.prune,
        allowEmpty: args.allowEmpty,
      });

      const sets = [...plan.sets];
      // Shared-singleton default-action: only when the caller explicitly opts in.
      if (args.ownDefaultAction && args.defaultAction !== undefined) {
        sets.push(
          `firewall ${args.family} ${args.hook} filter default-action ${args.defaultAction}`,
        );
      }
      const deletes = plan.deletes;

      if (sets.length === 0 && deletes.length === 0) {
        context.logger.info(
          "ensureForwardFilter: nothing to do for owner {owner} on {host} (no owned jumps, no prunes)",
          { owner: args.owner, host: cfg.host },
        );
      }

      validateApplyPaths(sets, deletes);
      const script = buildConfigScript({
        sets,
        deletes,
        commit: args.commit,
        save: args.save,
        dryRun: args.dryRun,
        confirmMinutes,
      });
      context.logger.info(
        "Ensuring firewall {family} {hook} filter on {host} for owner {owner} ({sets} set, {deletes} delete, {preserved} preserved, dryRun={dryRun})",
        {
          family: args.family,
          hook: args.hook,
          host: cfg.host,
          owner: args.owner,
          sets: sets.length,
          deletes: deletes.length,
          preserved: plan.preservedCount,
          dryRun: args.dryRun,
        },
      );
      if (plan.shadowWarnings.length > 0) {
        context.logger.warning(
          "ensureForwardFilter: {n} shadow warning(s) - a lower-numbered non-owned rule may shadow an owned jump (inert bind)",
          { n: plan.shadowWarnings.length },
        );
      }
      const result = await ssh(cfg, {
        command: ["/bin/vbash", "-s"],
        stdin: script,
      });

      const failure = detectConfigFailure(result.stdout, result.stderr);
      if (failure) {
        throw new Error(
          ownershipDiagnostic(failure, sets.length, deletes.length),
        );
      }

      // changed/committed derived from the config-script sentinels (NEW1): never
      // from the non-emptiness of sets/deletes, which N3's clear-then-set makes
      // always non-empty even on a true no-op. compare gates the commit, so an
      // already-correct apply reports changed=false.
      const changed = result.stdout.includes(SENTINEL_PRECOMMIT) ||
        result.stdout.includes(SENTINEL_CHANGED);
      const committed = result.stdout.includes(SENTINEL_COMMITTED);
      const confirmPending = confirmMinutes > 0 && committed;

      const handle = await context.writeResource(
        "forwardFilterResult",
        `${args.family}-${args.hook}-${args.owner}`,
        {
          host: cfg.host,
          family: args.family,
          hook: args.hook,
          owner: args.owner,
          set: sets,
          delete: deletes,
          preservedCount: plan.preservedCount,
          collisions: plan.collisions,
          placementDrift: plan.placementDrift,
          shadowWarnings: plan.shadowWarnings,
          orphanOwned: plan.orphanOwned,
          dryRun: args.dryRun,
          changed,
          committed,
          saved: committed && args.save && confirmMinutes === 0,
          confirmMinutes,
          confirmPending,
          script: SCRIPT_REDACTED,
          stdout: result.stdout,
          stderr: result.stderr,
          exitCode: result.code,
          appliedAt: new Date().toISOString(),
        },
      );
      if (result.code !== 0) {
        context.logger.error(
          "ensureForwardFilter failed on {host} (exit {code})",
          { host: cfg.host, code: result.code },
        );
        throw new Error(
          `ensureForwardFilter failed on ${cfg.host} (exit ${result.code}): ${result.stderr}`,
        );
      }
      context.logger.info(
        "ensureForwardFilter complete for owner {owner} (changed={changed}, committed={committed}, preserved={preserved})",
        {
          owner: args.owner,
          changed,
          committed,
          preserved: plan.preservedCount,
        },
      );
      return { dataHandles: [handle] };
    },
  },
};

/** Methods that require the live-reachable check. */
export const forwardFilterCheckMethods = ["ensureForwardFilter"];
