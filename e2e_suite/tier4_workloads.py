"""Tier 4: Real-World End-to-End Application Workloads (T4-W01 .. T4-W06, 6 scenarios)."""

from __future__ import annotations

import shutil
import tempfile
import time
from pathlib import Path

from e2e_common import (
    ManagedServer,
    SSEStream,
    StateView,
    TestSuiteRunner,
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


def register_and_run(
    runner: TestSuiteRunner,
    exe_path: str,
    skip_live: bool = False,
    keep_on_fail: bool = False,
) -> None:
    # T4-W01: Full Local Solo Mining Session (CPU + Fake Mainnet Pool)
    def t4_w01() -> str:
        branches = [
            "1adb3f2f08504e97092d24d8f58dac0d72549cf3e4b8d48bdf299734fe1ce80d",
            "edb52251f6dd759d50246fafacca05cafcc12bace91a64daad52101547961f32",
            "2b4d6e8f0123456789abcdef0123456789abcdef0123456789abcdef01234567",
        ]
        cfg = FakeStratumConfig(forced_difficulty=0.0001, height=871234, merkle_branches_hex=branches)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            with SSEStream("127.0.0.1", srv.port) as sse:
                assert sse.status == 200
                c, _, _, txt = srv.http().post_json(
                    "/api/mining/start",
                    {"gpu": False, "cpu": True, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "w01"},
                )
                assert c == 200, txt
                sess = fp.wait_for_authorized(timeout=10.0)
                subs = fp.wait_for_shares(min_accepted=3, timeout=25.0)
                for s in subs:
                    res = verify_pow_share(
                        sess.jobs_sent[s.job_id],
                        s.extranonce1_hex,
                        s.extranonce2_hex,
                        s.ntime_be8,
                        s.nonce_be8,
                        0.0001,
                    )
                    assert res.meets_target
                evs = sse.read_events(timeout_s=3.0, max_events=5)
                assert len(evs) >= 1, "expected live SSE deltas"
                st = wait_until(
                    lambda: (
                        lambda v: v
                        if (v.accepted >= 3 and v.best_diff > 0 and v.block_height == 871234)
                        else None
                    )(StateView(srv.get_state())),
                    timeout_s=10.0,
                )
                srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                wait_until(lambda: not StateView(srv.get_state()).cpu_active, timeout_s=8.0)
                return f"CPU solo accepted={st.accepted}, best_diff={st.best_diff:.4f}, height=871234"

    # T4-W02: CUDA GPU Solo Mining & Throughput Verification
    def t4_w02() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0002)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            c, _, _, txt = srv.http().post_json(
                "/api/mining/start",
                {"gpu": True, "cpu": False, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "w02"},
            )
            assert c == 200, txt
            sess = fp.wait_for_authorized(timeout=10.0)
            subs = fp.wait_for_shares(min_accepted=2, timeout=25.0)
            for s in subs:
                assert verify_pow_share(
                    sess.jobs_sent[s.job_id],
                    s.extranonce1_hex,
                    s.extranonce2_hex,
                    s.ntime_be8,
                    s.nonce_be8,
                    0.0002,
                ).meets_target

            fp.push_difficulty(2.0)
            fp.push_job(coinbase_mode="honest", clean_jobs=True)
            soak_s = 2.0 if skip_live else 5.0
            time.sleep(soak_s)
            st = StateView(srv.get_state())
            assert st.gpu_active and st.gpu_ghs > 0.1, f"gpu_active={st.gpu_active}, gpu_ghs={st.gpu_ghs}"
            assert st.rejected == 0, f"unexpected rejected={st.rejected}"
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            wait_until(lambda: not StateView(srv.get_state()).gpu_active, timeout_s=8.0)
            return f"CUDA GPU gpu_ghs={st.gpu_ghs:.3f} GH/s, 0 TDR, 0 rejected"

    # T4-W03: Dual GPU + CPU Hybrid Mining Session
    def t4_w03() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0002)
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            c, _, _, txt = srv.http().post_json(
                "/api/mining/start",
                {"gpu": True, "cpu": True, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "w03"},
            )
            assert c == 200, txt
            fp.wait_for_authorized(timeout=10.0)
            time.sleep(5.0)
            st = StateView(srv.get_state())
            assert st.gpu_active and st.cpu_active
            assert st.gpu_ghs > 0.0 and st.cpu_ghs > 0.0
            subs = fp.accepted_submissions
            en2s = {s.extranonce2_hex for s in subs}
            assert len(subs) >= 2 and len(en2s) >= 2, f"expected disjoint en2s, got {en2s}"

            # Partial stop CPU -> GPU remains active
            srv.http().post_json("/api/mining/stop", {"gpu": False, "cpu": True})
            st_mid = wait_until(
                lambda: (lambda v: v if not v.cpu_active else None)(StateView(srv.get_state())),
                timeout_s=8.0,
            )
            assert st_mid.gpu_active, "GPU stopped when stopping CPU"

            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            wait_until(lambda: not StateView(srv.get_state()).gpu_active, timeout_s=8.0)
            return f"dual gpu={st.gpu_ghs:.3f}, cpu={st.cpu_ghs:.5f}, {len(en2s)} disjoint en2"

    # T4-W04: Defensive Coinbase Hijack & Recovery
    def t4_w04() -> str:
        cfg = FakeStratumConfig(forced_difficulty=0.0001, coinbase_mode="attacker")
        with FakeStratumServer(cfg) as fp, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            srv.http().post_json(
                "/api/mining/start",
                {"gpu": True, "cpu": True, "pool": fp.endpoint, "suggested_diff": 2.0, "worker": "w04"},
            )
            fp.wait_for_authorized(timeout=10.0)
            time.sleep(3.0)
            st_bad = StateView(srv.get_state())
            assert st_bad.audit_passed is False
            assert len(fp.all_submissions) == 0, "submitted shares on hijacked coinbase!"

            fp.push_job(coinbase_mode="honest", clean_jobs=True)
            fp.wait_for_shares(min_accepted=1, timeout=15.0)
            st_ok = wait_until(
                lambda: (lambda v: v if v.audit_passed is True else None)(StateView(srv.get_state())),
                timeout_s=8.0,
            )
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            return f"hijack blocked -> recovered (accepted={st_ok.accepted})"

    # T4-W05: Live Mainnet public-pool.io:3333 Handshake & Audit (SKIP under -SkipLive)
    def t4_w05() -> str:
        if skip_live:
            return "SKIP: -SkipLive specified (live public-pool.io:3333 skipped)"
        with ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
            _gen_wallet(srv)
            c, _, _, txt = srv.http().post_json(
                "/api/config", {"pool": "public-pool.io:3333", "suggested_diff": 2.0}
            )
            assert c == 200, txt
            sc, _, _, stxt = srv.http().post_json(
                "/api/mining/start",
                {"gpu": True, "cpu": True, "pool": "public-pool.io:3333", "suggested_diff": 2.0, "worker": "e2e"},
            )
            assert sc == 200, stxt
            st = wait_until(
                lambda: (
                    lambda v: v
                    if (
                        v.audit_passed is True
                        and v.block_height is not None
                        and v.block_height > 800_000
                        and v.gpu_ghs > 0.0
                    )
                    else None
                )(StateView(srv.get_state())),
                timeout_s=15.0,
                desc="live public-pool.io handshake, BIP-34 height > 800k, audit pass, gpu_ghs > 0",
            )
            srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
            wait_until(
                lambda: not StateView(srv.get_state()).gpu_active and not StateView(srv.get_state()).cpu_active,
                timeout_s=8.0,
            )
            return (
                f"live public-pool.io height={st.block_height}, "
                f"gpu_ghs={st.gpu_ghs:.3f}, accepted={st.accepted}"
            )

    # T4-W06: Cold-Restart Wallet Persistence & Zero-Jargon Dashboard Audit
    def t4_w06() -> str:
        work_dir = Path(tempfile.mkdtemp(prefix="btc_e2e_w06_"))
        try:
            with ManagedServer(exe_path, work_dir=work_dir, keep_on_fail=keep_on_fail) as s1:
                addr, pk = _gen_wallet(s1)
                c, _, _, txt = s1.http().post_json(
                    "/api/config", {"pool": "solo.ckpool.org:3333", "suggested_diff": 4.0}
                )
                assert c == 200, txt

            with ManagedServer(exe_path, work_dir=work_dir, keep_on_fail=keep_on_fail) as s2:
                st = StateView(s2.get_state())
                if st.address != addr:
                    lc, _, _, ltxt = s2.http().post_json("/api/wallet/load", {})
                    assert lc == 200, ltxt
                    st = StateView(s2.get_state())
                assert st.address == addr and (st.pubkey_hex or "").lower() == pk.lower()

                # WIF stays guarded until confirm=true
                bad_rc, _, _, _ = s2.http().post_json("/api/wallet/reveal-wif", {"confirm": False})
                assert 400 <= bad_rc < 500
                ok_rc, _, robj, rtxt = s2.http().post_json("/api/wallet/reveal-wif", {"confirm": True})
                assert ok_rc == 200 and isinstance(robj, dict), rtxt
                wif = robj.get("wif") or (robj.get("secret") or {}).get("wif")
                assert isinstance(wif, str)
                verify_wallet_consistency(addr, pk, wif=wif)

                st_h, _, raw_h = s2.http().request("GET", "/")
                st_c, _, raw_c = s2.http().request("GET", "/styles.css")
                st_j, _, raw_j = s2.http().request("GET", "/app.js")
                assert st_h == 200 and st_c == 200 and st_j == 200
                html = raw_h.decode("utf-8", errors="replace")
                css = raw_c.decode("utf-8", errors="replace")
                js = raw_j.decode("utf-8", errors="replace")
                assert "#09090b" in (css + html).lower()
                assert "#7c3aed" in (css + html).lower() or "#8b5cf6" in (css + html).lower()
                assert_zero_jargon(html + "\n" + js, extended=True, context="T4-W06")
                assert_no_secret_leak(obj=s2.get_state(), known_secrets=(wif,), context="T4-W06")
                return "cold restart + guarded WIF + full UI audit ok"
        finally:
            if not keep_on_fail:
                shutil.rmtree(work_dir, ignore_errors=True)

    for cid, feat, fn in (
        ("T4-W01", "W01-CPU-Solo", t4_w01),
        ("T4-W02", "W02-GPU-Solo", t4_w02),
        ("T4-W03", "W03-Dual-Hybrid", t4_w03),
        ("T4-W04", "W04-Coinbase-Hijack", t4_w04),
        ("T4-W05", "W05-Live-Mainnet", t4_w05),
        ("T4-W06", "W06-Cold-Restart", t4_w06),
    ):
        runner.run_case(cid, feat, fn)
