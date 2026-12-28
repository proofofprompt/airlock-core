#!/usr/bin/env python3
"""
Airlock Nine — Independent Python Reference Enumerator (TEST ORACLE ONLY).

IMPORTANT: This module is strictly an independent reference/test oracle used to
cross-check the Blood v0.0.24 + pkg/verify 0.1.0 WASM verification engine.
It is NEVER substituted for Blood in production execution.

Supports both:
- mode="check_on_pop"     (matches official pkg/verify 0.1.0 check-on-FIFO-dequeue semantics)
- mode="check_on_enqueue" (matches Airlock specification Section 4 check-on-discovery semantics)
"""

from __future__ import annotations

import json
import sys
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple


def canonical_key(state: Dict[str, Any]) -> str:
    return json.dumps(state, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class OracleSpec:
    model_key: str
    short_id: str
    variant: str
    initial_state: Dict[str, Any]
    action_order: Tuple[str, ...]
    step_fn: Callable[[Dict[str, Any], str], Optional[Dict[str, Any]]]
    check_fn: Callable[[Dict[str, Any]], List[Tuple[str, bool]]]


def check_invariants(spec: OracleSpec, state: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    for inv_id, ok in spec.check_fn(state):
        if not ok:
            return False, inv_id
    return True, None


def explore_bfs(
    spec: OracleSpec,
    mode: str = "check_on_pop",
    max_states: Optional[int] = None,
    max_edges: Optional[int] = None,
    max_depth: Optional[int] = None,
) -> Dict[str, Any]:
    init = spec.initial_state
    init_k = canonical_key(init)

    if max_states is not None and max_states == 0:
        return {
            "verdict": "INCONCLUSIVE",
            "terminationReason": "MAX_STATES",
            "discoveredStates": 0,
            "examinedEdges": 0,
            "maxStateDepth": 0,
            "rawVerifyDepth": 0,
            "spaceExhausted": False,
            "violatedInvariantId": None,
            "witnessActions": None,
        }

    states_by_key: Dict[str, Dict[str, Any]] = {init_k: init}
    depth_by_key: Dict[str, int] = {init_k: 0}
    parent_by_key: Dict[str, Optional[Tuple[str, str]]] = {init_k: None}
    queue: deque[str] = deque([init_k])

    edges = 0
    max_state_depth = 0
    raw_verify_depth = 0
    hit_states = False
    hit_edges = False
    hit_depth = False

    def reconstruct(k: str) -> List[str]:
        acts: List[str] = []
        cur = k
        while parent_by_key[cur] is not None:
            prev_k, act = parent_by_key[cur]  # type: ignore[misc]
            acts.append(act)
            cur = prev_k
        acts.reverse()
        return acts

    if mode == "check_on_enqueue":
        ok, inv = check_invariants(spec, init)
        if not ok:
            return {
                "verdict": "FAIL",
                "terminationReason": "VIOLATION",
                "discoveredStates": 1,
                "examinedEdges": 0,
                "maxStateDepth": 0,
                "rawVerifyDepth": 0,
                "spaceExhausted": False,
                "violatedInvariantId": inv,
                "witnessActions": [],
            }

    while queue:
        curr_k = queue.popleft()
        curr_s = states_by_key[curr_k]
        curr_d = depth_by_key[curr_k]

        if mode == "check_on_pop":
            ok, inv = check_invariants(spec, curr_s)
            if not ok:
                w = reconstruct(curr_k)
                return {
                    "verdict": "FAIL",
                    "terminationReason": "VIOLATION",
                    "discoveredStates": len(states_by_key),
                    "examinedEdges": edges,
                    "maxStateDepth": max_state_depth,
                    "rawVerifyDepth": len(w),
                    "spaceExhausted": False,
                    "violatedInvariantId": inv,
                    "witnessActions": w,
                }

        if max_depth is not None and curr_d >= max_depth:
            hit_depth = True
            continue
        if hit_states or hit_edges:
            continue

        for act in spec.action_order:
            nxt = spec.step_fn(curr_s, act)
            if nxt is None:
                continue
            if max_edges is not None and edges >= max_edges:
                hit_edges = True
                break
            nxt_k = canonical_key(nxt)
            nd = curr_d + 1
            if nxt_k in states_by_key:
                edges += 1
                if nd > raw_verify_depth:
                    raw_verify_depth = nd
            elif max_states is not None and len(states_by_key) >= max_states:
                hit_states = True
                break
            else:
                edges += 1
                if nd > raw_verify_depth:
                    raw_verify_depth = nd
                if nd > max_state_depth:
                    max_state_depth = nd
                states_by_key[nxt_k] = nxt
                depth_by_key[nxt_k] = nd
                parent_by_key[nxt_k] = (curr_k, act)
                if mode == "check_on_enqueue":
                    ok, inv = check_invariants(spec, nxt)
                    if not ok:
                        w = reconstruct(nxt_k)
                        return {
                            "verdict": "FAIL",
                            "terminationReason": "VIOLATION",
                            "discoveredStates": len(states_by_key),
                            "examinedEdges": edges,
                            "maxStateDepth": max_state_depth,
                            "rawVerifyDepth": len(w),
                            "spaceExhausted": False,
                            "violatedInvariantId": inv,
                            "witnessActions": w,
                        }
                queue.append(nxt_k)

    if hit_edges:
        reason = "MAX_EDGES"
    elif hit_states:
        reason = "MAX_STATES"
    elif hit_depth:
        reason = "MAX_DEPTH"
    else:
        return {
            "verdict": "PASS",
            "terminationReason": "EXHAUSTIVE",
            "discoveredStates": len(states_by_key),
            "examinedEdges": edges,
            "maxStateDepth": max_state_depth,
            "rawVerifyDepth": raw_verify_depth,
            "spaceExhausted": True,
            "violatedInvariantId": None,
            "witnessActions": None,
        }

    return {
        "verdict": "INCONCLUSIVE",
        "terminationReason": reason,
        "discoveredStates": len(states_by_key),
        "examinedEdges": edges,
        "maxStateDepth": max_state_depth,
        "rawVerifyDepth": raw_verify_depth,
        "spaceExhausted": False,
        "violatedInvariantId": None,
        "witnessActions": None,
    }


def make_m0(guarded: bool) -> OracleSpec:
    def step(s: Dict[str, Any], act: str) -> Optional[Dict[str, Any]]:
        inner, outer = s["inner"], s["outer"]
        if act == "open_inner":
            if inner or (guarded and outer):
                return None
            return {"inner": True, "outer": outer}
        if act == "open_outer":
            if outer or (guarded and inner):
                return None
            return {"inner": inner, "outer": True}
        if act == "close_inner":
            return {"inner": False, "outer": outer} if inner else None
        if act == "close_outer":
            return {"inner": inner, "outer": False} if outer else None
        raise ValueError(act)

    def check(s: Dict[str, Any]) -> List[Tuple[str, bool]]:
        return [("M0_MUTUAL_EXCLUSION", not (s["inner"] and s["outer"]))]

    return OracleSpec(
        model_key="m0-guarded" if guarded else "m0-teaching",
        short_id="M0",
        variant="guarded" if guarded else "teaching",
        initial_state={"inner": False, "outer": False},
        action_order=("open_inner", "open_outer", "close_inner", "close_outer"),
        step_fn=step,
        check_fn=check,
    )


def make_m1(guarded: bool) -> OracleSpec:
    def step(s: Dict[str, Any], act: str) -> Optional[Dict[str, Any]]:
        rem, rel_u, ref_u = s["remainingUnits"], s["releasedUnits"], s["refundedUnits"]
        rel, ref = s["released"], s["refunded"]
        if act == "release_one":
            if rem <= 0 or (guarded and ref):
                return None
            return {
                "remainingUnits": rem - 1,
                "releasedUnits": rel_u + 1,
                "refundedUnits": ref_u,
                "released": True,
                "refunded": ref,
            }
        if act == "refund_remaining":
            if rem <= 0 or (guarded and rel):
                return None
            return {
                "remainingUnits": 0,
                "releasedUnits": rel_u,
                "refundedUnits": ref_u + rem,
                "released": rel,
                "refunded": True,
            }
        raise ValueError(act)

    def check(s: Dict[str, Any]) -> List[Tuple[str, bool]]:
        rem, rel_u, ref_u = s["remainingUnits"], s["releasedUnits"], s["refundedUnits"]
        rel, ref = s["released"], s["refunded"]
        return [
            ("M1_MUTUAL_EXCLUSION", not (rel and ref)),
            ("M1_CONSERVATION", (rem + rel_u + ref_u) == 2),
            ("M1_FLAG_CONSISTENCY", (rel == (rel_u > 0)) and (ref == (ref_u > 0))),
        ]

    return OracleSpec(
        model_key="m1-guarded" if guarded else "m1-teaching",
        short_id="M1",
        variant="guarded" if guarded else "teaching",
        initial_state={
            "remainingUnits": 2,
            "releasedUnits": 0,
            "refundedUnits": 0,
            "released": False,
            "refunded": False,
        },
        action_order=("release_one", "refund_remaining"),
        step_fn=step,
        check_fn=check,
    )


def make_m2(guarded: bool) -> OracleSpec:
    def step(s: Dict[str, Any], act: str) -> Optional[Dict[str, Any]]:
        slot, unlock, auth, w = s["slot"], s["unlockSlot"], s["authority"], s["withdrawn"]
        if act == "tick":
            if slot >= 4:
                return None
            ns = dict(s); ns["slot"] = slot + 1; return ns
        if act == "rotate_authority_by_A":
            if w or auth != "A": return None
            ns = dict(s); ns["authority"] = "B"; return ns
        if act == "rotate_authority_by_B":
            if w or auth != "B": return None
            ns = dict(s); ns["authority"] = "A"; return ns
        if act == "extend_unlock_by_A":
            if w or auth != "A" or unlock >= 4: return None
            ns = dict(s); ns["unlockSlot"] = unlock + 1; return ns
        if act == "extend_unlock_by_B":
            if w or auth != "B" or unlock >= 4: return None
            ns = dict(s); ns["unlockSlot"] = unlock + 1; return ns
        if act == "withdraw_by_A":
            if w or auth != "A" or (guarded and slot < unlock): return None
            ns = dict(s)
            ns.update(withdrawn=True, withdrawnActor="A", withdrawnAuthority=auth, withdrawnSlot=slot, withdrawnUnlockSlot=unlock)
            return ns
        if act == "withdraw_by_B":
            if w or auth != "B" or (guarded and slot < unlock): return None
            ns = dict(s)
            ns.update(withdrawn=True, withdrawnActor="B", withdrawnAuthority=auth, withdrawnSlot=slot, withdrawnUnlockSlot=unlock)
            return ns
        raise ValueError(act)

    def check(s: Dict[str, Any]) -> List[Tuple[str, bool]]:
        slot, unlock, auth, w = s["slot"], s["unlockSlot"], s["authority"], s["withdrawn"]
        domain_ok = (0 <= slot <= 4) and (2 <= unlock <= 4) and (auth in ("A", "B"))
        if not w:
            ev_ok = all(s[k] is None for k in ("withdrawnActor", "withdrawnAuthority", "withdrawnSlot", "withdrawnUnlockSlot"))
            return [("M2_DOMAIN_BOUNDS", domain_ok), ("M2_EVENT_CONSISTENCY", ev_ok)]
        ev_ok = (
            s["withdrawnActor"] in ("A", "B")
            and s["withdrawnAuthority"] == auth
            and s["withdrawnSlot"] <= slot
            and s["withdrawnUnlockSlot"] == unlock
        )
        return [
            ("M2_DOMAIN_BOUNDS", domain_ok),
            ("M2_EVENT_CONSISTENCY", ev_ok),
            ("M2_UNLOCK_TIME", s["withdrawnSlot"] >= s["withdrawnUnlockSlot"]),
            ("M2_AUTHORITY_MATCH", s["withdrawnActor"] == s["withdrawnAuthority"]),
        ]

    return OracleSpec(
        model_key="m2-guarded" if guarded else "m2-teaching",
        short_id="M2",
        variant="guarded" if guarded else "teaching",
        initial_state={
            "slot": 0, "unlockSlot": 2, "authority": "A", "withdrawn": False,
            "withdrawnActor": None, "withdrawnAuthority": None,
            "withdrawnSlot": None, "withdrawnUnlockSlot": None,
        },
        action_order=(
            "tick", "rotate_authority_by_A", "rotate_authority_by_B",
            "extend_unlock_by_A", "extend_unlock_by_B",
            "withdraw_by_A", "withdraw_by_B",
        ),
        step_fn=step,
        check_fn=check,
    )


def make_m3(guarded: bool) -> OracleSpec:
    def qvotes(members: List[str], epoch: int, s: Dict[str, Any], prefix: str = "voteEpoch") -> int:
        return sum(1 for m in ("A", "B", "C", "D") if m in members and s[f"{prefix}{m}"] == epoch)

    def rvotes(s: Dict[str, Any]) -> int:
        return sum(1 for m in ("A", "B", "C", "D") if s[f"voteEpoch{m}"] is not None)

    def step(s: Dict[str, Any], act: str) -> Optional[Dict[str, Any]]:
        if s["status"] != "Live":
            return None
        epoch, members = s["epoch"], list(s["members"])
        if act.startswith("approve_"):
            m = act.split("_")[1]
            if m not in members or s[f"voteEpoch{m}"] == epoch:
                return None
            ns = dict(s); ns[f"voteEpoch{m}"] = epoch; return ns
        if act.startswith("rotate_replace_"):
            if epoch != 0:
                return None
            rep = act.split("_")[2]
            ns = dict(s)
            ns["epoch"] = 1
            ns["members"] = [m for m in ("A", "B", "C") if m != rep] + ["D"]
            if guarded:
                for m in ("A", "B", "C", "D"):
                    ns[f"voteEpoch{m}"] = None
            return ns
        if act == "cancel":
            ns = dict(s); ns["status"] = "Cancelled"; return ns
        if act == "execute":
            cnt = qvotes(members, epoch, s) if guarded else rvotes(s)
            if cnt < 2:
                return None
            ns = dict(s)
            ns["status"] = "Executed"
            ns["execEpoch"] = epoch
            ns["execMembers"] = list(members)
            for m in ("A", "B", "C", "D"):
                ns[f"execVoteEpoch{m}"] = s[f"voteEpoch{m}"]
            return ns
        raise ValueError(act)

    def check(s: Dict[str, Any]) -> List[Tuple[str, bool]]:
        ep, mems, st = s["epoch"], s["members"], s["status"]
        mem_ok = (mems == ["A", "B", "C"]) if ep == 0 else (ep == 1 and "D" in mems and len(mems) == 3)
        if st != "Executed":
            rec_ok = s["execEpoch"] is None and s["execMembers"] is None and all(s[f"execVoteEpoch{m}"] is None for m in ("A", "B", "C", "D"))
            return [("M3_MEMBERSHIP_VALID", mem_ok), ("M3_EXEC_RECORD_CONSISTENCY", rec_ok)]
        rec_ok = (
            s["execEpoch"] == ep
            and s["execMembers"] == mems
            and all(s[f"execVoteEpoch{m}"] == s[f"voteEpoch{m}"] for m in ("A", "B", "C", "D"))
        )
        q_ok = qvotes(s["execMembers"], s["execEpoch"], s, prefix="execVoteEpoch") >= 2
        return [
            ("M3_MEMBERSHIP_VALID", mem_ok),
            ("M3_EXEC_RECORD_CONSISTENCY", rec_ok),
            ("M3_QUALIFYING_QUORUM", q_ok),
        ]

    return OracleSpec(
        model_key="m3-guarded" if guarded else "m3-teaching",
        short_id="M3",
        variant="guarded" if guarded else "teaching",
        initial_state={
            "epoch": 0, "members": ["A", "B", "C"], "status": "Live",
            "voteEpochA": None, "voteEpochB": None, "voteEpochC": None, "voteEpochD": None,
            "execEpoch": None, "execMembers": None,
            "execVoteEpochA": None, "execVoteEpochB": None, "execVoteEpochC": None, "execVoteEpochD": None,
        },
        action_order=(
            "approve_A", "approve_B", "approve_C", "approve_D",
            "rotate_replace_A", "rotate_replace_B", "rotate_replace_C",
            "cancel", "execute",
        ),
        step_fn=step,
        check_fn=check,
    )


ALL_SPECS = [
    make_m0(True), make_m0(False),
    make_m1(True), make_m1(False),
    make_m2(True), make_m2(False),
    make_m3(True), make_m3(False),
]


def main() -> int:
    out: Dict[str, Any] = {
        "oracleRole": "INDEPENDENT_PYTHON_REFERENCE_ORACLE_ONLY_NEVER_SUBSTITUTED_FOR_BLOOD",
        "models": {},
    }
    for sp in ALL_SPECS:
        out["models"][sp.model_key] = {
            "checkOnPop": explore_bfs(sp, mode="check_on_pop"),
            "checkOnEnqueue": explore_bfs(sp, mode="check_on_enqueue"),
        }
    json.dump(out, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
