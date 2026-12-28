// Airlock Nine — Independent JavaScript Reference Enumerator (TEST ORACLE ONLY).
//
// IMPORTANT: This module is strictly an independent reference/test oracle used to
// cross-check the Blood v0.0.24 + pkg/verify 0.1.0 WASM verification engine.
// It is NEVER substituted for Blood in production execution.

import { canonicalizeJson } from "../src/jcs.js";

export const ORACLE_ROLE =
  "INDEPENDENT_JS_REFERENCE_ORACLE_ONLY_NEVER_SUBSTITUTED_FOR_BLOOD";

function checkInvariants(spec, state) {
  for (const [id, ok] of spec.check(state)) {
    if (!ok) return { ok: false, violatedInvariantId: id };
  }
  return { ok: true, violatedInvariantId: null };
}

export function exploreOracleBfs(
  spec,
  {
    mode = "check_on_pop",
    maxStates = null,
    maxEdges = null,
    maxDepth = null,
  } = {}
) {
  const init = spec.initialState;
  const initKey = canonicalizeJson(init);

  if (maxStates !== null && maxStates === 0) {
    return {
      verdict: "INCONCLUSIVE",
      terminationReason: "MAX_STATES",
      discoveredStates: 0,
      examinedEdges: 0,
      maxStateDepth: 0,
      rawVerifyDepth: 0,
      spaceExhausted: false,
      violatedInvariantId: null,
      witnessActions: null,
    };
  }

  const statesByKey = new Map([[initKey, init]]);
  const depthByKey = new Map([[initKey, 0]]);
  const parentByKey = new Map([[initKey, null]]);
  const queue = [initKey];
  let qHead = 0;

  let edges = 0;
  let maxStateDepth = 0;
  let rawVerifyDepth = 0;
  let hitStates = false;
  let hitEdges = false;
  let hitDepth = false;

  const reconstruct = (k) => {
    const acts = [];
    let cur = k;
    while (parentByKey.get(cur) !== null) {
      const { prev, act } = parentByKey.get(cur);
      acts.push(act);
      cur = prev;
    }
    acts.reverse();
    return acts;
  };

  if (mode === "check_on_enqueue") {
    const chk = checkInvariants(spec, init);
    if (!chk.ok) {
      return {
        verdict: "FAIL",
        terminationReason: "VIOLATION",
        discoveredStates: 1,
        examinedEdges: 0,
        maxStateDepth: 0,
        rawVerifyDepth: 0,
        spaceExhausted: false,
        violatedInvariantId: chk.violatedInvariantId,
        witnessActions: [],
      };
    }
  }

  while (qHead < queue.length) {
    const currKey = queue[qHead++];
    const currState = statesByKey.get(currKey);
    const currDepth = depthByKey.get(currKey);

    if (mode === "check_on_pop") {
      const chk = checkInvariants(spec, currState);
      if (!chk.ok) {
        const w = reconstruct(currKey);
        return {
          verdict: "FAIL",
          terminationReason: "VIOLATION",
          discoveredStates: statesByKey.size,
          examinedEdges: edges,
          maxStateDepth,
          rawVerifyDepth: w.length,
          spaceExhausted: false,
          violatedInvariantId: chk.violatedInvariantId,
          witnessActions: w,
        };
      }
    }

    if (maxDepth !== null && currDepth >= maxDepth) {
      hitDepth = true;
      continue;
    }
    if (hitStates || hitEdges) {
      continue;
    }

    for (const act of spec.actionOrder) {
      const nxt = spec.step(currState, act);
      if (nxt === null) continue;

      if (maxEdges !== null && edges >= maxEdges) {
        hitEdges = true;
        break;
      }

      const nxtKey = canonicalizeJson(nxt);
      const nd = currDepth + 1;
      if (statesByKey.has(nxtKey)) {
        edges += 1;
        if (nd > rawVerifyDepth) rawVerifyDepth = nd;
      } else if (maxStates !== null && statesByKey.size >= maxStates) {
        hitStates = true;
        break;
      } else {
        edges += 1;
        if (nd > rawVerifyDepth) rawVerifyDepth = nd;
        if (nd > maxStateDepth) maxStateDepth = nd;
        statesByKey.set(nxtKey, nxt);
        depthByKey.set(nxtKey, nd);
        parentByKey.set(nxtKey, { prev: currKey, act });
        if (mode === "check_on_enqueue") {
          const chk = checkInvariants(spec, nxt);
          if (!chk.ok) {
            const w = reconstruct(nxtKey);
            return {
              verdict: "FAIL",
              terminationReason: "VIOLATION",
              discoveredStates: statesByKey.size,
              examinedEdges: edges,
              maxStateDepth,
              rawVerifyDepth: w.length,
              spaceExhausted: false,
              violatedInvariantId: chk.violatedInvariantId,
              witnessActions: w,
            };
          }
        }
        queue.push(nxtKey);
      }
    }
  }

  if (hitEdges || hitStates || hitDepth) {
    return {
      verdict: "INCONCLUSIVE",
      terminationReason: hitEdges
        ? "MAX_EDGES"
        : hitStates
          ? "MAX_STATES"
          : "MAX_DEPTH",
      discoveredStates: statesByKey.size,
      examinedEdges: edges,
      maxStateDepth,
      rawVerifyDepth,
      spaceExhausted: false,
      violatedInvariantId: null,
      witnessActions: null,
    };
  }

  return {
    verdict: "PASS",
    terminationReason: "EXHAUSTIVE",
    discoveredStates: statesByKey.size,
    examinedEdges: edges,
    maxStateDepth,
    rawVerifyDepth,
    spaceExhausted: true,
    violatedInvariantId: null,
    witnessActions: null,
  };
}

function makeM0(guarded) {
  return {
    modelKey: guarded ? "m0-guarded" : "m0-teaching",
    initialState: { inner: false, outer: false },
    actionOrder: ["open_inner", "open_outer", "close_inner", "close_outer"],
    step(s, act) {
      if (act === "open_inner") {
        if (s.inner || (guarded && s.outer)) return null;
        return { inner: true, outer: s.outer };
      }
      if (act === "open_outer") {
        if (s.outer || (guarded && s.inner)) return null;
        return { inner: s.inner, outer: true };
      }
      if (act === "close_inner") return s.inner ? { inner: false, outer: s.outer } : null;
      if (act === "close_outer") return s.outer ? { inner: s.inner, outer: false } : null;
      throw new Error(`Unknown action: ${act}`);
    },
    check(s) {
      return [["M0_MUTUAL_EXCLUSION", !(s.inner && s.outer)]];
    },
  };
}

function makeM1(guarded) {
  return {
    modelKey: guarded ? "m1-guarded" : "m1-teaching",
    initialState: {
      remainingUnits: 2,
      releasedUnits: 0,
      refundedUnits: 0,
      released: false,
      refunded: false,
    },
    actionOrder: ["release_one", "refund_remaining"],
    step(s, act) {
      if (act === "release_one") {
        if (s.remainingUnits <= 0 || (guarded && s.refunded)) return null;
        return {
          remainingUnits: s.remainingUnits - 1,
          releasedUnits: s.releasedUnits + 1,
          refundedUnits: s.refundedUnits,
          released: true,
          refunded: s.refunded,
        };
      }
      if (act === "refund_remaining") {
        if (s.remainingUnits <= 0 || (guarded && s.released)) return null;
        return {
          remainingUnits: 0,
          releasedUnits: s.releasedUnits,
          refundedUnits: s.refundedUnits + s.remainingUnits,
          released: s.released,
          refunded: true,
        };
      }
      throw new Error(`Unknown action: ${act}`);
    },
    check(s) {
      return [
        ["M1_MUTUAL_EXCLUSION", !(s.released && s.refunded)],
        ["M1_CONSERVATION", s.remainingUnits + s.releasedUnits + s.refundedUnits === 2],
        [
          "M1_FLAG_CONSISTENCY",
          s.released === s.releasedUnits > 0 && s.refunded === s.refundedUnits > 0,
        ],
      ];
    },
  };
}

function makeM2(guarded) {
  return {
    modelKey: guarded ? "m2-guarded" : "m2-teaching",
    initialState: {
      slot: 0,
      unlockSlot: 2,
      authority: "A",
      withdrawn: false,
      withdrawnActor: null,
      withdrawnAuthority: null,
      withdrawnSlot: null,
      withdrawnUnlockSlot: null,
    },
    actionOrder: [
      "tick",
      "rotate_authority_by_A",
      "rotate_authority_by_B",
      "extend_unlock_by_A",
      "extend_unlock_by_B",
      "withdraw_by_A",
      "withdraw_by_B",
    ],
    step(s, act) {
      if (act === "tick") return s.slot < 4 ? { ...s, slot: s.slot + 1 } : null;
      if (act === "rotate_authority_by_A")
        return !s.withdrawn && s.authority === "A" ? { ...s, authority: "B" } : null;
      if (act === "rotate_authority_by_B")
        return !s.withdrawn && s.authority === "B" ? { ...s, authority: "A" } : null;
      if (act === "extend_unlock_by_A")
        return !s.withdrawn && s.authority === "A" && s.unlockSlot < 4
          ? { ...s, unlockSlot: s.unlockSlot + 1 }
          : null;
      if (act === "extend_unlock_by_B")
        return !s.withdrawn && s.authority === "B" && s.unlockSlot < 4
          ? { ...s, unlockSlot: s.unlockSlot + 1 }
          : null;
      if (act === "withdraw_by_A") {
        if (s.withdrawn || s.authority !== "A" || (guarded && s.slot < s.unlockSlot))
          return null;
        return {
          ...s,
          withdrawn: true,
          withdrawnActor: "A",
          withdrawnAuthority: s.authority,
          withdrawnSlot: s.slot,
          withdrawnUnlockSlot: s.unlockSlot,
        };
      }
      if (act === "withdraw_by_B") {
        if (s.withdrawn || s.authority !== "B" || (guarded && s.slot < s.unlockSlot))
          return null;
        return {
          ...s,
          withdrawn: true,
          withdrawnActor: "B",
          withdrawnAuthority: s.authority,
          withdrawnSlot: s.slot,
          withdrawnUnlockSlot: s.unlockSlot,
        };
      }
      throw new Error(`Unknown action: ${act}`);
    },
    check(s) {
      const domainOk =
        s.slot >= 0 &&
        s.slot <= 4 &&
        s.unlockSlot >= 2 &&
        s.unlockSlot <= 4 &&
        (s.authority === "A" || s.authority === "B");
      if (!s.withdrawn) {
        const evOk =
          s.withdrawnActor === null &&
          s.withdrawnAuthority === null &&
          s.withdrawnSlot === null &&
          s.withdrawnUnlockSlot === null;
        return [
          ["M2_DOMAIN_BOUNDS", domainOk],
          ["M2_EVENT_CONSISTENCY", evOk],
        ];
      }
      const evOk =
        (s.withdrawnActor === "A" || s.withdrawnActor === "B") &&
        s.withdrawnAuthority === s.authority &&
        s.withdrawnSlot <= s.slot &&
        s.withdrawnUnlockSlot === s.unlockSlot;
      return [
        ["M2_DOMAIN_BOUNDS", domainOk],
        ["M2_EVENT_CONSISTENCY", evOk],
        ["M2_UNLOCK_TIME", s.withdrawnSlot >= s.withdrawnUnlockSlot],
        ["M2_AUTHORITY_MATCH", s.withdrawnActor === s.withdrawnAuthority],
      ];
    },
  };
}

function makeM3(guarded) {
  const membersAll = ["A", "B", "C", "D"];
  const qvotes = (members, epoch, s, prefix = "voteEpoch") =>
    membersAll.reduce(
      (acc, m) => acc + (members.includes(m) && s[`${prefix}${m}`] === epoch ? 1 : 0),
      0
    );
  const rvotes = (s) =>
    membersAll.reduce((acc, m) => acc + (s[`voteEpoch${m}`] !== null ? 1 : 0), 0);

  return {
    modelKey: guarded ? "m3-guarded" : "m3-teaching",
    initialState: {
      epoch: 0,
      members: ["A", "B", "C"],
      status: "Live",
      voteEpochA: null,
      voteEpochB: null,
      voteEpochC: null,
      voteEpochD: null,
      execEpoch: null,
      execMembers: null,
      execVoteEpochA: null,
      execVoteEpochB: null,
      execVoteEpochC: null,
      execVoteEpochD: null,
    },
    actionOrder: [
      "approve_A",
      "approve_B",
      "approve_C",
      "approve_D",
      "rotate_replace_A",
      "rotate_replace_B",
      "rotate_replace_C",
      "cancel",
      "execute",
    ],
    step(s, act) {
      if (s.status !== "Live") return null;
      if (act.startsWith("approve_")) {
        const m = act.split("_")[1];
        if (!s.members.includes(m) || s[`voteEpoch${m}`] === s.epoch) return null;
        return { ...s, [`voteEpoch${m}`]: s.epoch };
      }
      if (act.startsWith("rotate_replace_")) {
        if (s.epoch !== 0) return null;
        const rep = act.split("_")[2];
        const nextMembers = ["A", "B", "C"].filter((m) => m !== rep).concat(["D"]);
        const ns = { ...s, epoch: 1, members: nextMembers };
        if (guarded) {
          ns.voteEpochA = null;
          ns.voteEpochB = null;
          ns.voteEpochC = null;
          ns.voteEpochD = null;
        }
        return ns;
      }
      if (act === "cancel") return { ...s, status: "Cancelled" };
      if (act === "execute") {
        const cnt = guarded ? qvotes(s.members, s.epoch, s) : rvotes(s);
        if (cnt < 2) return null;
        return {
          ...s,
          status: "Executed",
          execEpoch: s.epoch,
          execMembers: [...s.members],
          execVoteEpochA: s.voteEpochA,
          execVoteEpochB: s.voteEpochB,
          execVoteEpochC: s.voteEpochC,
          execVoteEpochD: s.voteEpochD,
        };
      }
      throw new Error(`Unknown action: ${act}`);
    },
    check(s) {
      const memOk =
        s.epoch === 0
          ? JSON.stringify(s.members) === '["A","B","C"]'
          : s.epoch === 1 && s.members.includes("D") && s.members.length === 3;
      if (s.status !== "Executed") {
        const recOk =
          s.execEpoch === null &&
          s.execMembers === null &&
          s.execVoteEpochA === null &&
          s.execVoteEpochB === null &&
          s.execVoteEpochC === null &&
          s.execVoteEpochD === null;
        return [
          ["M3_MEMBERSHIP_VALID", memOk],
          ["M3_EXEC_RECORD_CONSISTENCY", recOk],
        ];
      }
      const recOk =
        s.execEpoch === s.epoch &&
        JSON.stringify(s.execMembers) === JSON.stringify(s.members) &&
        s.execVoteEpochA === s.voteEpochA &&
        s.execVoteEpochB === s.voteEpochB &&
        s.execVoteEpochC === s.voteEpochC &&
        s.execVoteEpochD === s.voteEpochD;
      const qOk = qvotes(s.execMembers, s.execEpoch, s, "execVoteEpoch") >= 2;
      return [
        ["M3_MEMBERSHIP_VALID", memOk],
        ["M3_EXEC_RECORD_CONSISTENCY", recOk],
        ["M3_QUALIFYING_QUORUM", qOk],
      ];
    },
  };
}

export const ORACLE_SPECS = Object.freeze({
  "m0-guarded": makeM0(true),
  "m0-teaching": makeM0(false),
  "m1-guarded": makeM1(true),
  "m1-teaching": makeM1(false),
  "m2-guarded": makeM2(true),
  "m2-teaching": makeM2(false),
  "m3-guarded": makeM3(true),
  "m3-teaching": makeM3(false),
});
