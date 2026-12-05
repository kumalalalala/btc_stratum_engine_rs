"""Tier 3: Cross-Feature Pairwise Combinatorial Scenarios (T3-P01 .. T3-P12, 12 scenarios)."""

from __future__ import annotations

import json
import shutil
import tempfile
import time
from pathlib import Path

from e2e_common import (
    ManagedServer,
    SSEStream,
    StateView,
    TestSuiteRunner,
    address_to_script_pubkey,
    assert_no_secret_leak,
    assert_zero_jargon,
    verify_pow_share,
    verify_wallet_consistency,
    wait_until,
)
from fake_stratum import FakeStratumConfig, FakeStratumServer


def _gen_wallet(srv: ManagedServer) -> tuple[str, str]:
    c, _, obj, txt = srv.http().post_json("/api/wallet/generate", {})
    assert c in (200, 201) and isinstance(obj, dict), txt
    v = StateView(obj)
    assert v.address and v.pubkey_hex
    return v.address, v.pubkey_hex


def register_and_run(runner: TestSuiteRunner, exe_path: str, keep_on_fail: bool = False) -> None:
    # T3-P01: F1 + F3 + F4 (Generate -> Cold Restart -> Guarded Reveal -> Oracle)
    def t3_p01() -> str:
        work_dir = Path(tempfile.mkdtemp(prefix="btc_e2e_p01_"))
        try:
            with ManagedServer(exe_path, work_dir=work_dir, keep_on_fail=keep_on_fail) as s1:
                addr, pk = _gen_wallet(s1)
            with ManagedServer(exe_path, work_dir=work_dir, keep_on_fail=keep_on_fail) as s2:
                st = StateView(s2.get_state())
                if st.address != addr:
                    c, _, _, txt = s2.http().post_json("/api/wallet/load", {})
                    assert c == 200, txt
                    st = StateView(s2.get_state())
                assert st.address == addr and (st.pubkey_hex or "").lower() == pk.lower()
                rc, _, robj, rtxt = s2.http().post_json("/api/wallet/reveal-wif", {"confirm": True})
                assert rc == 200 and isinstance(robj, dict), rtxt
                wif = robj.get("wif") or (robj.get("secret") or {}).get("wif")
                assert isinstance(wif, str)
                verify_wallet_consistency(addr, pk, wif=wif)
                assert_no_secret_leak(obj=s2.get_state(), known_secrets=(wif,), context="T3-P01")
                return "wallet round-trip survived cold restart"
        finally:
            if not keep_on_fail:
                shutil.rmtree(work_dir, ignore_errors=True)

    # T3-P02: F3 + F9 + F10 (bc1q -> authorize -> coinbase 0014<20B> + BIP-34 height)
    def t3_p02() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001, height=912345)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            addr, _ = _gen_wallet(srv)
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": False, "cpu": True, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "p02"},
            )
            sess = fp.wait_for_authorized(timeout=10.0)
            st = wait_until(
                lambda: (lambda v: v if v.audit_passed is True and v.block_height == 912345 else None)(
                    StateView(srv.get_state())
                ),
                timeout_s=10.0,
            )
            assert sess.worker_spk == address_to_script_pubkey(addr)
            assert st.audit_passed is True and st.block_height == 912345
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return "bc1q authorize + coinbase audit + BIP-34 912345"

    # T3-P03: F2 + F5 + F8 + F9 (CPU d=0.0001 -> BE8 submit -> SHA-256d <= target_le)
    def t3_p03() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": False, "cpu": True, "pool": fp.endpoint, "suggested_diff": 1.0, "worker": "p03"},
            )
            sess = fp.wait_for_authorized(timeout=10.0)
            subs = fp.wait_for_shares(min_accepted=2, timeout=20.0)
            for s in subs:
                res = verify_pow_share(
                    sess.jobs_sent[s.job_id], s.extranonce1_hex, s.extranonce2_hex, s.ntime_be8, s.nonce_be8, 0.0001
                )
                assert res.meets_target
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return f"{len(subs)} CPU shares verified by SHA-256d oracle"

    # T3-P04: F5 + F6 + F7 + F9 (CUDA GPU d=0.0001 -> PoW oracle)
    def t3_p04() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": True, "cpu": False, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "p04"},
            )
            sess = fp.wait_for_authorized(timeout=10.0)
            subs = fp.wait_for_shares(min_accepted=2, timeout=25.0)
            for s in subs:
                res = verify_pow_share(
                    sess.jobs_sent[s.job_id], s.extranonce1_hex, s.extranonce2_hex, s.ntime_be8, s.nonce_be8, 0.0001
                )
                assert res.meets_target
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return f"{len(subs)} GPU shares verified by SHA-256d oracle"

    # T3-P05: F6 + F7 + F10 (GPU d=2.0 early exit + 3-branch Merkle)
    def t3_p05() -> str:
        branches = [
            "1adb3f2f08504e97092d24d8f58dac0d72549cf3e4b8d48bdf299734fe1ce80d",
            "edb52251f6dd759d50246fafacca05cafcc12bace91a64daad52101547961f32",
            "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0",
        ]
        cfg = FakeStratumConfig(forced_difficulty=2.0, merkle_branches_hex=branches)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": True, "cpu": False, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "p05"},
            )
            fp.wait_for_authorized(timeout=10.0)
            st = wait_until(
                lambda: (lambda v: v if (v.gpu_active and v.gpu_ghs > 0.1) else None)(StateView(srv.get_state())),
                timeout_s=12.0,
            )
            time.sleep(2.5)
            st2 = StateView(srv.get_state())
            assert st2.rejected == 0 and st2.gpu_ghs > 0.1
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return f"d=2.0 early-exit gpu_ghs={st.gpu_ghs:.3f}, rejected=0"

    # T3-P06: F7 + F8 + F11 (Concurrent GPU + CPU disjoint extranonce2 + /api/state)
    def t3_p06() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": True, "cpu": True, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "p06"},
            )
            fp.wait_for_authorized(timeout=10.0)
            st = wait_until(
                lambda: (
                    lambda v: v
                    if (v.gpu_active and v.cpu_active and v.gpu_ghs > 0 and v.cpu_ghs > 0 and v.accepted >= 2)
                    else None
                )(StateView(srv.get_state())),
                timeout_s=20.0,
            )
            en2s = {s.extranonce2_hex for s in fp.accepted_submissions}
            assert len(en2s) >= 2, f"expected disjoint extranonce2s, got {en2s}"
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return f"gpu={st.gpu_ghs:.3f}, cpu={st.cpu_ghs:.5f}, {len(en2s)} disjoint en2"

    # T3-P07: F8 + F11 + F12 (Live SSE /api/events across start -> share -> stop -> parity)
    def t3_p07() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            with SSEStream("127.0.0.1", srv.port) as sse:
                assert sse.status == 200
                srv.http().post_json(
                    "/api/mining/start",
                    {"gpu": False, "cpu": True, "pool": fp.endpoint, "suggested_diff": 1.0, "worker": "p07"},
                )
                fp.wait_for_shares(min_accepted=1, timeout=15.0)
                ev, seen = sse.wait_for_event(
                    lambda e: isinstance(e.get("json"), dict)
                    and (
                        StateView(e["json"]).accepted >= 1
                        or "share" in e["data"].lower()
                        or StateView(e["json"]).cpu_active
                    ),
                    timeout_s=8.0,
                )
                assert ev is not None, f"no matching SSE mining update during mining (saw {len(seen)} event(s))"
                srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            st = StateView(srv.get_state())
            assert st.accepted >= 1
            return f"SSE + /api/state parity (accepted={st.accepted})"

    # T3-P08: F5 + F9 + F11 (POST /api/config updates pool & suggested_diff=6.0)
    def t3_p08() -> str:
        cfg = FakeStratumConfig(forced_difficulty=None)  # honor client's suggest_difficulty!
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            c, _, _, txt = srv.http().post_json("/api/config", {"pool": fp.endpoint, "suggested_diff": 6.0})
            assert c == 200, txt
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": False, "cpu": True, "pool": fp.endpoint, "suggested_diff": 6.0, "worker": "p08"},
            )
            sess = fp.wait_for_authorized(timeout=10.0)
            assert sess.suggested_difficulty is not None and abs(sess.suggested_difficulty - 6.0) < 1e-6
            assert sess.method_sequence[:3] == [
                "mining.subscribe",
                "mining.suggest_difficulty",
                "mining.authorize",
            ]
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return "config suggested_diff=6.0 sent before authorize"

    # T3-P09: F9 + F10 + F11 (Tampered coinbase -> audit fail -> honest recovery)
    def t3_p09() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001, coinbase_mode="attacker")
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": False, "cpu": True, "pool": fp.endpoint, "suggested_diff": 1.0, "worker": "p09"},
            )
            fp.wait_for_authorized(timeout=10.0)
            time.sleep(2.0)
            assert StateView(srv.get_state()).audit_passed is False
            assert len(fp.all_submissions) == 0

            fp.push_job(coinbase_mode="honest", clean_jobs=True)
            fp.wait_for_shares(min_accepted=1, timeout=15.0)
            assert StateView(srv.get_state()).audit_passed is True
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return "hijacked blocked -> honest clean_jobs recovered"

    # T3-P10: F7 + F8 + F9 (Mid-batch clean_jobs=True job switch)
    def t3_p10() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": True, "cpu": True, "pool": fp.endpoint, "suggested_diff": 1.0, "worker": "p10"},
            )
            sess = fp.wait_for_authorized(timeout=10.0)
            fp.wait_for_shares(min_accepted=1, timeout=15.0)
            pushed = fp.push_job(coinbase_mode="honest", clean_jobs=True)
            new_jid = next(iter(pushed.values())).job_id
            wait_until(
                lambda: any(s.accepted and s.job_id == new_jid for s in sess.submissions),
                timeout_s=20.0,
                desc=f"new_jid {new_jid} accepted share",
            )
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return f"clean_jobs switched cleanly to {new_jid}"

    # T3-P11: F4 + F11 + F12 (Static UI + /api/state end-to-end audit)
    def t3_p11() -> str:
        with ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            rc, _, _, rtxt = srv.http().post_json("/api/wallet/reveal-wif", {"confirm": True})
            assert rc == 200
            robj = json.loads(rtxt)
            wif = robj.get("wif") or (robj.get("secret") or {}).get("wif") or ""
            _, _, h_raw = srv.http().request("GET", "/")
            _, _, c_raw = srv.http().request("GET", "/styles.css")
            _, _, j_raw = srv.http().request("GET", "/app.js")
            html = h_raw.decode("utf-8", errors="replace")
            css = c_raw.decode("utf-8", errors="replace")
            js = j_raw.decode("utf-8", errors="replace")
            assert "#09090b" in (css + html).lower()
            assert "#7c3aed" in (css + html).lower() or "#8b5cf6" in (css + html).lower()
            assert_zero_jargon(html + "\n" + js, extended=True, context="T3-P11")
            assert_no_secret_leak(
                obj=srv.get_state(),
                raw_text=html + "\n" + css + "\n" + js,
                known_secrets=(wif,) if wif else (),
                context="T3-P11",
            )
            return "UI palette + zero jargon + zero secret leak"

    # T3-P12: F3 + F9 + F11 (Blocked pool rejection -> valid pool config recovery)
    def t3_p12() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            bad_c, _, _, _ = srv.http().post_json(
                "/api/config", {"pool": "stratum.ckpool.org:3333", "suggested_diff": 2.0}
            )
            assert 400 <= bad_c < 500
            ok_c, _, _, txt = srv.http().post_json(
                "/api/config", {"pool": fp.endpoint, "suggested_diff": 2.0}
            )
            assert ok_c == 200, txt
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": False, "cpu": True, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "p12"},
            )
            fp.wait_for_shares(min_accepted=1, timeout=15.0)
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return "recovered from blocked pool to valid FakeStratum"

    cases = [
        ("T3-P01", "F1+F3+F4", t3_p01),
        ("T3-P02", "F3+F9+F10", t3_p02),
        ("T3-P03", "F2+F5+F8+F9", t3_p03),
        ("T3-P04", "F5+F6+F7+F9", t3_p04),
        ("T3-P05", "F6+F7+F10", t3_p05),
        ("T3-P06", "F7+F8+F11", t3_p06),
        ("T3-P07", "F8+F11+F12", t3_p07),
        ("T3-P08", "F5+F9+F11", t3_p08),
        ("T3-P09", "F9+F10+F11", t3_p09),
        ("T3-P10", "F7+F8+F9", t3_p10),
        ("T3-P11", "F4+F11+F12", t3_p11),
        ("T3-P12", "F3+F9+F11", t3_p12),
    ]
    for cid, feat, fn in cases:
        runner.run_case(cid, feat, fn)
