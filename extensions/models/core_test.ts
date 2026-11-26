/**
 * Unit tests for the @shrug/vyos core transport/script/validation helpers.
 *
 * @module
 */
import { assert, assertEquals, assertThrows } from "jsr:@std/assert@1";
import {
  awaitWithTimeout,
  buildConfigScript,
  detectConfigFailure,
  extractDiff,
  ownershipDiagnostic,
  validateApplyPaths,
} from "./core.ts";

Deno.test("validateApplyPaths accepts bare single-line paths", () => {
  validateApplyPaths(["interface eth0 address 192.0.2.1/24"], ["service dns"]);
});

Deno.test("validateApplyPaths rejects an empty path", () => {
  assertThrows(() => validateApplyPaths(["   "], []), Error, "empty path");
});

Deno.test("validateApplyPaths rejects embedded newlines", () => {
  assertThrows(
    () => validateApplyPaths([], ["a\nb"]),
    Error,
    "single-line",
  );
});

Deno.test("validateApplyPaths rejects a leading set/delete prefix", () => {
  assertThrows(
    () => validateApplyPaths(["set interface eth0"], []),
    Error,
    "omit the leading",
  );
  assertThrows(
    () => validateApplyPaths([], ["delete interface eth0"]),
    Error,
    "omit the leading",
  );
});

Deno.test("buildConfigScript guards deletes with existsActive", () => {
  const script = buildConfigScript({
    sets: [],
    deletes: ["service router-advert interface eth1 prefix 2001:db8:1::/64"],
    commit: true,
    save: true,
    dryRun: false,
  });
  assert(
    script.includes(
      "if cli-shell-api existsActive service router-advert interface eth1 prefix 2001:db8:1::/64; then delete",
    ),
  );
});

Deno.test("buildConfigScript commits and saves only under sessionChanged", () => {
  const script = buildConfigScript({
    sets: ["interface eth0 description test"],
    deletes: [],
    commit: true,
    save: true,
    dryRun: false,
  });
  assert(script.includes("if cli-shell-api sessionChanged; then"));
  assert(script.includes("  commit"));
  assert(script.includes("  save"));
  assert(script.includes("  exit"));
  assert(script.includes("SWAMP_APPLY_PRECOMMIT"));
  assert(script.includes("SWAMP_APPLY_COMMITTED"));
  assert(script.includes("SWAMP_APPLY_NOCHANGE"));
});

Deno.test("buildConfigScript commit-confirm arms the timer and does not save", () => {
  const script = buildConfigScript({
    sets: ["firewall ipv4 input filter default-action drop"],
    deletes: [],
    commit: true,
    save: true,
    dryRun: false,
    confirmMinutes: 5,
  });
  // commit-confirm replaces a bare commit and answers its interactive prompt on
  // the command's own stdin (here-string), so the prompt never loops on the
  // script stream...
  assert(script.includes("commit-confirm 5 <<<'y'"));
  assert(!script.includes("\n    commit\n"));
  // ...does NOT save even though save=true (no-save-until-confirm)...
  assert(!script.includes("\n    save"));
  // ...marks the commit point with PRECOMMIT and proves completion with
  // COMMITTED, keeping the committed session via a plain `exit`.
  assert(script.includes("SWAMP_APPLY_PRECOMMIT"));
  assert(script.includes("echo SWAMP_APPLY_COMMITTED\n    exit\n"));
});

Deno.test("buildConfigScript commit path echoes the diff and PRECOMMIT before COMMITTED", () => {
  const script = buildConfigScript({
    sets: ["qos interface eth0 egress CAKE"],
    deletes: [],
    commit: true,
    save: true,
    dryRun: false,
  });
  const diffIdx = script.indexOf('echo "$__cmp"');
  const preIdx = script.indexOf("SWAMP_APPLY_PRECOMMIT");
  const commitIdx = script.indexOf("\n    commit\n");
  const doneIdx = script.indexOf("SWAMP_APPLY_COMMITTED");
  assert(diffIdx !== -1 && preIdx !== -1 && commitIdx !== -1 && doneIdx !== -1);
  // diff + PRECOMMIT are emitted before the commit; COMMITTED only after it.
  assert(diffIdx < preIdx);
  assert(preIdx < commitIdx);
  assert(commitIdx < doneIdx);
});

Deno.test("buildConfigScript dryRun compares (net) and discards, never commits", () => {
  const script = buildConfigScript({
    sets: ["interface eth0 description test"],
    deletes: [],
    commit: true,
    save: true,
    dryRun: true,
  });
  // gates on the real compare diff, echoes it, never commits/saves
  assert(script.includes('__cmp="$(compare)"'));
  assert(script.includes("No changes between working and active"));
  assert(script.includes('echo "$__cmp"'));
  assert(script.includes("exit discard"));
  assert(!script.includes("commit"));
  assert(!script.includes("\n    save"));
});

Deno.test("buildConfigScript treats a net-zero staged change as no-op", () => {
  // reconcile pattern: delete a subtree then re-set it identically
  const script = buildConfigScript({
    sets: ["service router-advert interface br0 prefix ::/64"],
    deletes: ["service router-advert interface br0"],
    commit: true,
    save: true,
    dryRun: false,
  });
  // the "No changes" branch discards + reports NOCHANGE before committing
  const idx = script.indexOf("No changes between working and active");
  const commitIdx = script.indexOf("commit");
  assert(idx !== -1 && idx < commitIdx);
  assert(script.includes(`${"SWAMP_APPLY_NOCHANGE"}`));
});

Deno.test("buildConfigScript discards the session when commit=false", () => {
  const script = buildConfigScript({
    sets: ["interface eth0 description test"],
    deletes: [],
    commit: false,
    save: false,
    dryRun: false,
  });
  assert(!script.includes("\n  commit"));
  assert(script.includes("  exit discard"));
});

Deno.test("extractDiff strips the sentinel and trailing whitespace", () => {
  assertEquals(
    extractDiff("+set x y\n-delete z\nSWAMP_APPLY_CHANGED\n"),
    "+set x y\n-delete z",
  );
});

Deno.test("extractDiff returns empty for a no-op", () => {
  assertEquals(extractDiff("SWAMP_APPLY_NOCHANGE\n"), "");
});

Deno.test("detectConfigFailure catches the CLI 'Set failed' marker", () => {
  assertEquals(
    detectConfigFailure("Set failed\nSWAMP_APPLY_NOCHANGE\n", ""),
    "Set failed",
  );
  assertEquals(
    detectConfigFailure("", "Delete failed\n"),
    "Delete failed",
  );
  assertEquals(
    detectConfigFailure("Commit failed [interface eth0]\n", ""),
    "Commit failed [interface eth0]",
  );
});

Deno.test("detectConfigFailure ignores clean output and staged set lines", () => {
  // A clean no-op or a '+set ...'/'set ...' compare line is NOT a failure: the
  // marker is anchored to a line-leading capitalized verb.
  assertEquals(detectConfigFailure("SWAMP_APPLY_NOCHANGE\n", ""), null);
  assertEquals(
    detectConfigFailure("+set firewall rule description 'Set failed logins'\n", ""),
    null,
  );
  assertEquals(
    detectConfigFailure("set interface eth0 description test\n", ""),
    null,
  );
});

Deno.test("ownershipDiagnostic names the root cause and the fix", () => {
  const msg = ownershipDiagnostic("Set failed", 3, 0);
  assert(msg.includes("Set failed"));
  assert(msg.includes("3 set"));
  assert(msg.includes("root:vyattacfg"));
  assert(msg.includes("EACCES"));
});

Deno.test("awaitWithTimeout kills the child and reports timedOut on expiry", async () => {
  let killed = false;
  const never = new Promise<Deno.CommandOutput>(() => {});
  const res = await awaitWithTimeout(
    never,
    { kill: () => { killed = true; } },
    0.01,
  );
  assert(res.timedOut);
  assert(killed);
  assertEquals(res.output, undefined);
});

Deno.test("awaitWithTimeout passes the output through when it wins the race", async () => {
  let killed = false;
  const fake = {
    code: 0,
    success: true,
    signal: null,
    stdout: new Uint8Array(),
    stderr: new Uint8Array(),
  } as unknown as Deno.CommandOutput;
  const res = await awaitWithTimeout(
    Promise.resolve(fake),
    { kill: () => { killed = true; } },
    5,
  );
  assert(!res.timedOut);
  assertEquals(res.output, fake);
  assert(!killed);
});
