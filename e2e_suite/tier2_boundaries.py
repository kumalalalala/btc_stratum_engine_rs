"""Tier 2: Boundary, Corner & Negative Error Handling Tests (T2-F1-01 .. T2-F12-05, 60 checks)."""

from __future__ import annotations

import concurrent.futures
import json
import re
import shutil
import socket
import tempfile
import time
from pathlib import Path
from typing import Any

from e2e_common import (
    ManagedServer,
    SSEStream,
    StateView,
    TestSuiteRunner,
    address_to_script_pubkey,
    alloc_ephemeral_port,
    assert_no_secret_leak,
    assert_zero_jargon,
    decode_wif_compressed,
    record_group_setup_failure,
    verify_pow_share,
    wait_until,
)
from fake_stratum import DEFAULT_ATTACKER_SPK, DEFAULT_OP_RETURN_SPK, FakeStratumConfig, FakeStratumServer


def _gen_wallet(srv: ManagedServer) -> tuple[str, str]:
    code, _, obj, txt = srv.http().post_json("/api/wallet/generate", {})
    assert code in (200, 201) and isinstance(obj, dict), f"generate failed {code}: {txt}"
    v = StateView(obj)
    assert v.address and v.pubkey_hex
    return v.address, v.pubkey_hex


def register_and_run(runner: TestSuiteRunner, exe_path: str, keep_on_fail: bool = False) -> None:
    # ------------------------------------------------------------------
    # F1 + F3 + F4 Wallet Boundaries & Negative Cases
    # ------------------------------------------------------------------
    def _run_wallet_negatives() -> None:
        wallet_neg_cases = [
            ("T2-F1-02", "F1"),
            ("T2-F3-03", "F3"),
            ("T2-F4-01", "F4"),
            ("T2-F1-01", "F1"),
            ("T2-F1-05", "F1"),
            ("T2-F1-03", "F1"),
            ("T2-F1-04", "F1"),
            ("T2-F4-04", "F4"),
            ("T2-F3-01", "F3"),
            ("T2-F3-02", "F3"),
            ("T2-F4-05", "F4"),
            ("T2-F3-04", "F3"),
            ("T2-F3-05", "F3"),
            ("T2-F4-02", "F4"),
            ("T2-F4-03", "F4"),
        ]
        try:
            with ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
                # T2-F1-02: Start mining with NO wallet returns 4xx / error
                def t2_f1_02() -> str:
                    code, _, obj, txt = srv.http().post_json(
                        "/api/mining/start",
                        {"gpu": False, "cpu": True, "pool": "127.0.0.1:3333", "suggested_diff": 1.0, "worker": "w"},
                    )
                    assert 400 <= code < 500, f"expected 4xx starting mining without wallet, got {code}: {txt}"
                    return f"rejected start without wallet ({code})"

                # T2-F3-03: reveal-wif with no wallet returns 4xx
                def t2_f3_03() -> str:
                    code, _, _, txt = srv.http().post_json("/api/wallet/reveal-wif", {"confirm": True})
                    assert 400 <= code < 500, f"expected 4xx reveal-wif with no wallet, got {code}: {txt}"
                    return f"rejected reveal without wallet ({code})"

                # T2-F4-01: wallet/load with missing wallet.json returns 4xx
                def t2_f4_01() -> str:
                    code, _, _, txt = srv.http().post_json("/api/wallet/load", {})
                    assert 400 <= code < 500, f"expected 4xx wallet/load missing file, got {code}: {txt}"
                    return f"missing wallet.json -> {code}"

                runner.run_case("T2-F1-02", "F1", t2_f1_02)
                runner.run_case("T2-F3-03", "F3", t2_f3_03)
                runner.run_case("T2-F4-01", "F4", t2_f4_01)

                # Generate 5 wallets rapidly (T2-F1-01, T2-F1-05, T2-F1-03, T2-F1-04)
                addrs: list[str] = []
                pks: list[str] = []
                wifs: list[str] = []
                privs: list[str] = []
                for _ in range(5):
                    a, pk = _gen_wallet(srv)
                    addrs.append(a)
                    pks.append(pk.lower())
                    rc, _, robj, rtxt = srv.http().post_json("/api/wallet/reveal-wif", {"confirm": True})
                    assert rc == 200 and isinstance(robj, dict), rtxt
                    w = robj.get("wif") or (robj.get("secret") or {}).get("wif")
                    assert isinstance(w, str)
                    wifs.append(w)
                    privs.append(decode_wif_compressed(w).hex())

                runner.run_case(
                    "T2-F1-01",
                    "F1",
                    lambda: (
                        "5 distinct rapid wallets"
                        if len(set(addrs)) == 5 and len(set(pks)) == 5 and len(set(wifs)) == 5
                        else (_ for _ in ()).throw(AssertionError("collision across 5 rapid generates"))
                    ),
                )
                runner.run_case(
                    "T2-F1-05",
                    "F1",
                    lambda: (
                        "all 5 pubkeys compressed 02/03"
                        if all(len(pk) == 66 and pk[:2] in ("02", "03") for pk in pks)
                        else (_ for _ in ()).throw(AssertionError(f"invalid pubkey prefix in {pks}"))
                    ),
                )
                runner.run_case(
                    "T2-F1-03",
                    "F1",
                    lambda: (
                        assert_no_secret_leak(
                            obj=srv.get_state(),
                            known_secrets=tuple(wifs + privs),
                            context="T2-F1-03",
                        ),
                        "zero privkey/WIF leak in /api/state",
                    )[1],
                )
                runner.run_case(
                    "T2-F1-04",
                    "F1",
                    lambda: (
                        "valid overwritten wallet.json"
                        if isinstance(json.loads((srv.work_dir / "wallet.json").read_text(encoding="utf-8")), dict)
                        else (_ for _ in ()).throw(AssertionError("corrupt wallet.json after overwrite"))
                    ),
                )
                runner.run_case(
                    "T2-F4-04",
                    "F4",
                    lambda: (
                        "no leftover .tmp files"
                        if not [p.name for p in srv.work_dir.glob("*.tmp*")]
                        else (_ for _ in ()).throw(
                            AssertionError(f"leftover tmp files: {list(srv.work_dir.glob('*.tmp*'))}")
                        )
                    ),
                )

                # T2-F3-01, T2-F3-02: reveal-wif unconfirmed
                def t2_f3_01() -> str:
                    code, _, obj, txt = srv.http().post_json("/api/wallet/reveal-wif", {})
                    assert 400 <= code < 500, f"expected 4xx on {{}}, got {code}"
                    assert_no_secret_leak(obj=obj, raw_text=txt, known_secrets=tuple(wifs), context="T2-F3-01")
                    return f"{{}} rejected ({code})"

                def t2_f3_02() -> str:
                    code, _, obj, txt = srv.http().post_json("/api/wallet/reveal-wif", {"confirm": False})
                    assert 400 <= code < 500, f"expected 4xx on confirm=false, got {code}"
                    assert_no_secret_leak(obj=obj, raw_text=txt, known_secrets=tuple(wifs), context="T2-F3-02")
                    return f"confirm=false rejected ({code})"

                runner.run_case("T2-F3-01", "F3", t2_f3_01)
                runner.run_case("T2-F3-02", "F3", t2_f3_02)

                # T2-F4-05: POST /api/config does not mutate stored wallet address
                def t2_f4_05() -> str:
                    before = StateView(srv.get_state()).address
                    c, _, _, txt = srv.http().post_json(
                        "/api/config", {"pool": "solo.ckpool.org:3333", "suggested_diff": 8.0}
                    )
                    assert c == 200, txt
                    after = StateView(srv.get_state()).address
                    assert before == after == addrs[-1]
                    return "wallet address invariant across /api/config"

                runner.run_case("T2-F4-05", "F4", t2_f4_05)

                # T2-F3-04, T2-F3-05, T2-F4-02, T2-F4-03: Corrupt / invalid wallet.json on load
                wallet_path = srv.work_dir / "wallet.json"
                orig_wallet_raw = wallet_path.read_text(encoding="utf-8")

                def t2_f3_04() -> str:
                    # Flip last char of address in wallet.json -> invalid Bech32 checksum
                    bad_addr = addrs[-1][:-1] + ("q" if addrs[-1][-1] != "q" else "p")
                    mutated = orig_wallet_raw.replace(addrs[-1], bad_addr)
                    assert mutated != orig_wallet_raw, "failed to mutate address in wallet.json"
                    wallet_path.write_text(mutated, encoding="utf-8")
                    code, _, _, txt = srv.http().post_json("/api/wallet/load", {})
                    assert 400 <= code < 500, f"bad-checksum address accepted ({code}): {txt}"
                    return f"bad checksum rejected ({code})"

                def t2_f3_05() -> str:
                    # Replace bc1 with tb1 (wrong HRP)
                    tb_addr = "tb1" + addrs[-1][3:]
                    mutated = orig_wallet_raw.replace(addrs[-1], tb_addr)
                    assert mutated != orig_wallet_raw, "failed to mutate HRP in wallet.json"
                    wallet_path.write_text(mutated, encoding="utf-8")
                    code, _, _, txt = srv.http().post_json("/api/wallet/load", {})
                    assert 400 <= code < 500, f"tb1 wrong-HRP address accepted ({code}): {txt}"
                    return f"tb1 wrong-HRP rejected ({code})"

                def t2_f4_02() -> str:
                    wallet_path.write_text("{bad", encoding="utf-8")
                    code, _, _, txt = srv.http().post_json("/api/wallet/load", {})
                    assert 400 <= code < 500, f"truncated wallet.json returned {code}: {txt}"
                    assert srv.get_state() is not None
                    return f"truncated JSON rejected ({code})"

                def t2_f4_03() -> str:
                    wallet_path.write_text("", encoding="utf-8")
                    code, _, _, txt = srv.http().post_json("/api/wallet/load", {})
                    assert 400 <= code < 500, f"empty wallet.json returned {code}: {txt}"
                    assert srv.get_state() is not None
                    return f"empty wallet.json rejected ({code})"

                runner.run_case("T2-F3-04", "F3", t2_f3_04)
                runner.run_case("T2-F3-05", "F3", t2_f3_05)
                runner.run_case("T2-F4-02", "F4", t2_f4_02)
                runner.run_case("T2-F4-03", "F4", t2_f4_03)
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", wallet_neg_cases, exc)

    _run_wallet_negatives()

    # ------------------------------------------------------------------
    # F2 (Hashing/Merkle/Coinbase Boundaries) + F5 (Targets/JSON) + F11 (HTTP)
    # ------------------------------------------------------------------
    def _run_hash_target_http_boundaries() -> None:
        hash_http_cases = [
            ("T2-F5-03", "F5"),
            ("T2-F5-04", "F5"),
            ("T2-F5-05", "F5"),
            ("T2-F11-01", "F11"),
            ("T2-F11-02", "F11"),
            ("T2-F11-03", "F11"),
            ("T2-F11-04", "F11"),
            ("T2-F11-05", "F11"),
            ("T2-F2-01", "F2"),
            ("T2-F2-02", "F2"),
            ("T2-F5-01", "F5"),
            ("T2-F2-03", "F2"),
            ("T2-F2-04", "F2"),
            ("T2-F2-05", "F2"),
            ("T2-F5-02", "F5"),
        ]
        empty_cases = [("T2-F2-01", "F2"), ("T2-F2-02", "F2"), ("T2-F5-01", "F5")]
        deep_cases = [("T2-F2-03", "F2"), ("T2-F2-04", "F2"), ("T2-F2-05", "F2"), ("T2-F5-02", "F5")]
        try:
            with ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
                addr, _ = _gen_wallet(srv)

                # T2-F5-04: Malformed JSON body returns 4xx & keeps server alive
                def t2_f5_04() -> str:
                    code, _, raw = srv.http().request(
                        "POST",
                        "/api/config",
                        body=b"{broken",
                        headers={"Content-Type": "application/json"},
                    )
                    txt = raw.decode("utf-8", errors="replace")
                    assert 400 <= code < 500, f"expected 4xx on malformed JSON, got {code}: {txt}"
                    assert srv.get_state() is not None
                    return f"malformed JSON -> {code}"

                # T2-F5-05: Oversized 256 KB junk JSON body rejected cleanly without crash
                def t2_f5_05() -> str:
                    huge = json.dumps({"pool": "public-pool.io:3333", "junk": "A" * 262_144}).encode("utf-8")
                    try:
                        code, _, _ = srv.http().request(
                            "POST",
                            "/api/config",
                            body=huge,
                            headers={"Content-Type": "application/json"},
                        )
                        ok_status = code in (200, 400, 413, 422)
                        assert ok_status, f"unexpected status {code}"
                    except OSError:
                        pass  # connection close on oversized payload is acceptable if server stays alive
                    assert srv.get_state() is not None
                    return "256KB payload handled without crash"

                # T2-F5-03: Invalid suggested_diff (0, -5, "nan", 1e30)
                def t2_f5_03() -> str:
                    for bad in (0, -5, "nan", 1e30):
                        code, _, _, txt = srv.http().post_json(
                            "/api/config", {"pool": "public-pool.io:3333", "suggested_diff": bad}
                        )
                        assert (200 <= code < 300) or (400 <= code < 500), (
                            f"unexpected status {code} for suggested_diff={bad!r}: {txt[:200]}"
                        )
                        if 200 <= code < 300:
                            st = StateView(srv.get_state())
                            sd = st.suggested_diff
                            assert sd is None or (sd > 0.0 and sd < 1e20), f"unclamped bad diff {sd}"
                    return "invalid suggested_diff rejected or clamped"

                runner.run_case("T2-F5-03", "F5", t2_f5_03)
                runner.run_case("T2-F5-04", "F5", t2_f5_04)
                runner.run_case("T2-F5-05", "F5", t2_f5_05)

                # F11 HTTP negative & concurrency checks
                def t2_f11_01() -> str:
                    code, _, _ = srv.http().request("GET", "/nonexistent")
                    assert code == 404, f"expected 404, got {code}"
                    return "404 on unknown route"

                def t2_f11_02() -> str:
                    for path in ("/../wallet.json", "/..%2fwallet.json"):
                        code, _, raw = srv.http().request("GET", path)
                        assert code in (400, 403, 404), f"{path} returned {code}"
                        assert b"privkey" not in raw.lower() and b"wif" not in raw.lower()
                    return "path traversal blocked"

                def t2_f11_03() -> str:
                    code, _, _ = srv.http().request("GET", "/api/wallet/generate")
                    assert code in (400, 404, 405), f"GET /api/wallet/generate returned {code}"
                    return f"wrong method -> {code}"

                def t2_f11_04() -> str:
                    with SSEStream("127.0.0.1", srv.port) as sse:
                        assert sse.status == 200
                    # Immediately verify server responds cleanly after abrupt SSE disconnect
                    assert srv.get_state() is not None
                    return "SSE abrupt disconnect handled"

                def t2_f11_05() -> str:
                    with SSEStream("127.0.0.1", srv.port) as sse:
                        assert sse.status == 200
                        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                            futs = [ex.submit(srv.http().get_json, "/api/state") for _ in range(8)]
                            statuses = [f.result(timeout=5.0)[0] for f in futs]
                        assert all(s == 200 for s in statuses), statuses
                    return "8 concurrent /api/state with active SSE ok"

                runner.run_case("T2-F11-01", "F11", t2_f11_01)
                runner.run_case("T2-F11-02", "F11", t2_f11_02)
                runner.run_case("T2-F11-03", "F11", t2_f11_03)
                runner.run_case("T2-F11-04", "F11", t2_f11_04)
                runner.run_case("T2-F11-05", "F11", t2_f11_05)

                # T2-F2-01..05 + T2-F5-01, T2-F5-02 using CPU miner & FakeStratumServer
                # 1) extranonce2_size=8, empty merkle_branches=[], d=0.0001
                cfg_empty = FakeStratumConfig(
                    extranonce2_size=8,
                    forced_difficulty=0.0001,
                    merkle_branches_hex=[],
                )
                try:
                    with FakeStratumServer(cfg_empty) as fp:
                        c, _, _, txt = srv.http().post_json(
                            "/api/mining/start",
                            {"gpu": False, "cpu": True, "pool": fp.endpoint, "suggested_diff": 1.0, "worker": "b1"},
                        )
                        assert c == 200, txt
                        fp.wait_for_authorized(timeout=10.0)
                        sh1 = fp.wait_for_shares(min_accepted=1, timeout=15.0)
                        srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                        wait_until(lambda: not StateView(srv.get_state()).cpu_active, timeout_s=8.0)

                    runner.run_case("T2-F2-01", "F2", lambda: f"en2_size=8 share {sh1[0].extranonce2_hex}")
                    runner.run_case("T2-F2-02", "F2", lambda: "empty merkle_branches=[] accepted")
                    runner.run_case("T2-F5-01", "F5", lambda: "d=0.0001 < 1 boundary accepted")
                except Exception as exc:
                    record_group_setup_failure(runner, "Tier2", empty_cases, exc)

                # 2) Deep 12 merkle branches + 64B-boundary coinbase length + d=1.0 check
                deep_branches = [f"{i + 1:064x}" for i in range(12)]
                cfg_deep = FakeStratumConfig(
                    extranonce2_size=4,
                    forced_difficulty=0.0001,
                    merkle_branches_hex=deep_branches,
                    pool_tag=b"Boundary55_56_64B",
                )
                try:
                    with FakeStratumServer(cfg_deep) as fp2:
                        c, _, _, txt = srv.http().post_json(
                            "/api/mining/start",
                            {"gpu": False, "cpu": True, "pool": fp2.endpoint, "suggested_diff": 1.0, "worker": "b2"},
                        )
                        assert c == 200, txt
                        fp2.wait_for_authorized(timeout=10.0)
                        fp2.wait_for_shares(min_accepted=1, timeout=15.0)

                        # Push d=1.0 exact boundary (T2-F5-02) + malformed nbits/odd hex (T2-F2-05)
                        fp2.push_difficulty(1.0)
                        fp2.push_job(coinbase_mode="honest", clean_jobs=True)
                        time.sleep(0.6)
                        assert srv.get_state() is not None

                        fp2.push_job(coinbase_mode="honest", clean_jobs=True, nbits_be8="1d00fff")  # odd 7-char hex
                        time.sleep(0.6)
                        assert srv.get_state() is not None

                        srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                        wait_until(lambda: not StateView(srv.get_state()).cpu_active, timeout_s=8.0)

                    runner.run_case("T2-F2-03", "F2", lambda: "12 merkle branches share accepted")
                    runner.run_case("T2-F2-04", "F2", lambda: "SHA-256 boundary coinbase hashed accurately")
                    runner.run_case("T2-F2-05", "F2", lambda: "malformed nbits odd-hex survived without crash")
                    runner.run_case("T2-F5-02", "F5", lambda: "d=1.0 exact boundary handled cleanly")
                except Exception as exc:
                    record_group_setup_failure(runner, "Tier2", deep_cases, exc)
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", hash_http_cases, exc)

    _run_hash_target_http_boundaries()

    # ------------------------------------------------------------------
    # F6 + F7 (GPU Lifecycle & Kernel Boundaries)
    # ------------------------------------------------------------------
    def _run_gpu_boundaries() -> None:
        gpu_boundary_cases = [
            ("T2-F6-02", "F6"),
            ("T2-F6-04", "F6"),
            ("T2-F6-01", "F6"),
            ("T2-F6-05", "F6"),
            ("T2-F6-03", "F6"),
            ("T2-F7-01", "F7"),
            ("T2-F7-04", "F7"),
            ("T2-F7-03", "F7"),
            ("T2-F7-02", "F7"),
            ("T2-F7-05", "F7"),
        ]
        cfg = FakeStratumConfig(forced_difficulty=0.0002)
        try:
            with FakeStratumServer(cfg) as fpool, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
                _gen_wallet(srv)

                # T2-F6-02: Idempotent stop when idle
                def t2_f6_02() -> str:
                    c, _, _, txt = srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                    assert c == 200, txt
                    assert not StateView(srv.get_state()).gpu_active
                    return "idle stop idempotent"

                # T2-F6-04: start with gpu=false, cpu=false
                def t2_f6_04() -> str:
                    c, _, _, _ = srv.http().post_json(
                        "/api/mining/start",
                        {"gpu": False, "cpu": False, "pool": fpool.endpoint, "suggested_diff": 2.0, "worker": "none"},
                    )
                    st = StateView(srv.get_state())
                    assert (400 <= c < 500) or (not st.gpu_active and not st.cpu_active), (
                        f"status={c}, gpu={st.gpu_active}, cpu={st.cpu_active}"
                    )
                    return f"no-device start handled ({c})"

                runner.run_case("T2-F6-02", "F6", t2_f6_02)
                runner.run_case("T2-F6-04", "F6", t2_f6_04)

                # T2-F6-01: 3x rapid GPU start/stop cycles
                def t2_f6_01() -> str:
                    for i in range(3):
                        c, _, _, txt = srv.http().post_json(
                            "/api/mining/start",
                            {"gpu": True, "cpu": False, "pool": fpool.endpoint, "suggested_diff": 2.0, "worker": f"g{i}"},
                        )
                        assert c == 200, txt
                        time.sleep(0.35)
                        sc, _, _, stxt = srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": False})
                        assert sc == 200, stxt
                        wait_until(lambda: not StateView(srv.get_state()).gpu_active, timeout_s=6.0)
                    return "3x rapid GPU start/stop ok"

                runner.run_case("T2-F6-01", "F6", t2_f6_01)

                # T2-F6-05: Mid-batch stop (<0.5s after start) finishes <3s cleanly
                def t2_f6_05() -> str:
                    c, _, _, txt = srv.http().post_json(
                        "/api/mining/start",
                        {"gpu": True, "cpu": False, "pool": fpool.endpoint, "suggested_diff": 2.0, "worker": "mid"},
                    )
                    assert c == 200, txt
                    time.sleep(0.25)
                    t0 = time.monotonic()
                    srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": False})
                    wait_until(lambda: not StateView(srv.get_state()).gpu_active, timeout_s=3.0)
                    return f"mid-batch stop in {time.monotonic() - t0:.2f}s"

                runner.run_case("T2-F6-05", "F6", t2_f6_05)

                # Start GPU for F6-03 & F7-01..05
                pre_main_accepted = len(fpool.accepted_submissions)
                c, _, _, txt = srv.http().post_json(
                    "/api/mining/start",
                    {"gpu": True, "cpu": False, "pool": fpool.endpoint, "suggested_diff": 2.0, "worker": "g_main"},
                )
                assert c == 200, txt
                wait_until(
                    lambda: any(
                        s.state == "AUTHORIZED" and (s.worker_label or "") == "g_main"
                        for s in fpool.sessions
                    )
                    or StateView(srv.get_state()).gpu_active,
                    timeout_s=10.0,
                    desc="g_main session authorized",
                )
                fpool.wait_for_authorized(timeout=10.0)
                fpool.wait_for_shares(min_accepted=pre_main_accepted + 1, timeout=20.0)

                # T2-F6-03: Duplicate start while GPU active
                def t2_f6_03() -> str:
                    dc, _, _, _ = srv.http().post_json(
                        "/api/mining/start",
                        {"gpu": True, "cpu": False, "pool": fpool.endpoint, "suggested_diff": 2.0, "worker": "g_main"},
                    )
                    assert dc in (200, 400, 409)
                    assert StateView(srv.get_state()).gpu_active
                    return f"duplicate start safe ({dc})"

                runner.run_case("T2-F6-03", "F6", t2_f6_03)
                runner.run_case(
                    "T2-F7-01",
                    "F7",
                    lambda: (
                        "GPU d=0.0002 fallback 0 rejected"
                        if StateView(srv.get_state()).rejected == 0
                        else (_ for _ in ()).throw(AssertionError("unexpected rejected shares"))
                    ),
                )

                # T2-F7-04: Dynamic difficulty transitions 0.0002 -> 0.001 -> 0.0002
                def t2_f7_04() -> str:
                    fpool.push_difficulty(0.001)
                    fpool.push_job(coinbase_mode="honest", clean_jobs=True)
                    time.sleep(1.0)
                    fpool.push_difficulty(0.0002)
                    pushed = fpool.push_job(coinbase_mode="honest", clean_jobs=True)
                    assert pushed, "no authorized session to receive dynamic diff job"
                    pushed_job_ids = {j.job_id for j in pushed.values()}
                    wait_until(
                        lambda: any(s.accepted and s.job_id in pushed_job_ids for s in fpool.accepted_submissions),
                        timeout_s=20.0,
                        desc="accepted share on dynamic diff job",
                    )
                    return "dynamic difficulty transitions accepted"

                runner.run_case("T2-F7-04", "F7", t2_f7_04)

                # T2-F7-03: clean_jobs=True switches job_id cleanly
                def t2_f7_03() -> str:
                    pushed = fpool.push_job(coinbase_mode="honest", clean_jobs=True)
                    assert pushed, "no authorized session to receive clean_jobs push"
                    target_jids = {j.job_id for j in pushed.values()}
                    wait_until(
                        lambda: any(s.accepted and s.job_id in target_jids for s in fpool.accepted_submissions),
                        timeout_s=20.0,
                        desc=f"share on clean_jobs {sorted(target_jids)}",
                    )
                    return f"switched cleanly to {sorted(target_jids)[0]}"

                runner.run_case("T2-F7-03", "F7", t2_f7_03)

                # T2-F7-02: d=2.0 >= 1 early-exit path 0 rejected
                def t2_f7_02() -> str:
                    fpool.push_difficulty(2.0)
                    fpool.push_job(coinbase_mode="honest", clean_jobs=True)
                    time.sleep(2.5)
                    st = StateView(srv.get_state())
                    assert st.rejected == 0 and st.gpu_active
                    return "GPU d=2.0 early-exit 0 rejected"

                runner.run_case("T2-F7-02", "F7", t2_f7_02)

                # T2-F7-05: Abrupt FakeStratum TCP EOF handled without crash
                def t2_f7_05() -> str:
                    fpool.drop_all_clients()
                    time.sleep(0.8)
                    assert srv.get_state() is not None
                    srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": False})
                    return "abrupt Stratum EOF survived"

                runner.run_case("T2-F7-05", "F7", t2_f7_05)
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", gpu_boundary_cases, exc)

    _run_gpu_boundaries()

    # ------------------------------------------------------------------
    # F8 (CPU Coordinator) + F9 (Stratum Negatives) + F10 (Coinbase Audit)
    # ------------------------------------------------------------------
    def _run_cpu_stratum_audit_negatives() -> None:
        block1_cases = [
            ("T2-F9-01", "F9"),
            ("T2-F9-02", "F9"),
            ("T2-F8-05", "F8"),
            ("T2-F9-03", "F9"),
            ("T2-F8-04", "F8"),
            ("T2-F8-02", "F8"),
            ("T2-F8-03", "F8"),
            ("T2-F8-01", "F8"),
            ("T2-F10-03", "F10"),
            ("T2-F10-05", "F10"),
            ("T2-F10-04", "F10"),
        ]
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        try:
            with FakeStratumServer(cfg) as fpool, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
                _gen_wallet(srv)

                # T2-F9-01, T2-F9-02: Blocked hosts
                def t2_f9_01() -> str:
                    c, _, _, txt = srv.http().post_json("/api/config", {"pool": "stratum.ckpool.org:3333", "suggested_diff": 2.0})
                    assert 400 <= c < 500, f"stratum.ckpool.org not blocked ({c}): {txt}"
                    return f"blocked stratum.ckpool.org ({c})"

                def t2_f9_02() -> str:
                    c, _, _, txt = srv.http().post_json("/api/config", {"pool": "sgsolo.ckpool.org:3333", "suggested_diff": 2.0})
                    assert 400 <= c < 500, f"sgsolo.ckpool.org not blocked ({c}): {txt}"
                    return f"blocked sgsolo.ckpool.org ({c})"

                runner.run_case("T2-F9-01", "F9", t2_f9_01)
                runner.run_case("T2-F9-02", "F9", t2_f9_02)

                # T2-F8-05 + T2-F9-03: Unreachable closed local port
                closed_port = alloc_ephemeral_port()

                def t2_f8_05_and_f9_03() -> str:
                    srv.http().post_json(
                        "/api/mining/start",
                        {"gpu": False, "cpu": True, "pool": f"127.0.0.1:{closed_port}", "suggested_diff": 1.0, "worker": "dead"},
                    )
                    time.sleep(1.0)
                    assert srv.get_state() is not None
                    srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                    return f"closed port {closed_port} handled gracefully"

                runner.run_case("T2-F8-05", "F8", t2_f8_05_and_f9_03)
                runner.run_case("T2-F9-03", "F9", t2_f8_05_and_f9_03)

                # T2-F8-04: 3x rapid CPU start/stop leaves 0 runaway submits
                def t2_f8_04() -> str:
                    for i in range(3):
                        srv.http().post_json(
                            "/api/mining/start",
                            {"gpu": False, "cpu": True, "pool": fpool.endpoint, "suggested_diff": 1.0, "worker": f"c{i}"},
                        )
                        time.sleep(0.3)
                        srv.http().post_json("/api/mining/stop", {"gpu": False, "cpu": True})
                        wait_until(lambda: not StateView(srv.get_state()).cpu_active, timeout_s=6.0)
                    snap = len(fpool.all_submissions)
                    time.sleep(0.8)
                    assert len(fpool.all_submissions) <= snap + 1
                    return "3x rapid CPU start/stop 0 runaway submits"

                runner.run_case("T2-F8-04", "F8", t2_f8_04)

                # T2-F8-02 & T2-F8-03: Partial stop GPU-only vs CPU-only
                c, _, _, txt = srv.http().post_json(
                    "/api/mining/start",
                    {"gpu": True, "cpu": True, "pool": fpool.endpoint, "suggested_diff": 1.0, "worker": "dual_p"},
                )
                assert c == 200, txt
                wait_until(
                    lambda: [s for s in fpool.sessions if s.state == "AUTHORIZED" and (s.worker_label or "") == "dual_p"]
                    or [s for s in fpool.sessions if s.state == "AUTHORIZED"],
                    timeout_s=10.0,
                    desc="dual_p authorized session",
                )
                wait_until(
                    lambda: StateView(srv.get_state()).gpu_active and StateView(srv.get_state()).cpu_active,
                    timeout_s=10.0,
                )

                def t2_f8_02() -> str:
                    srv.http().post_json("/api/mining/stop", {"gpu": False, "cpu": True})
                    v = wait_until(
                        lambda: (lambda s: s if not s.cpu_active else None)(StateView(srv.get_state())),
                        timeout_s=6.0,
                    )
                    assert v.gpu_active, "stopping CPU also stopped GPU"
                    return "stop CPU kept gpu_active=true"

                runner.run_case("T2-F8-02", "F8", t2_f8_02)

                # Re-enable CPU, then stop GPU only -> T2-F8-03
                srv.http().post_json(
                    "/api/mining/start",
                    {"gpu": False, "cpu": True, "pool": fpool.endpoint, "suggested_diff": 1.0, "worker": "dual_p"},
                )
                wait_until(lambda: StateView(srv.get_state()).cpu_active, timeout_s=8.0)

                def t2_f8_03() -> str:
                    srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": False})
                    v = wait_until(
                        lambda: (lambda s: s if not s.gpu_active else None)(StateView(srv.get_state())),
                        timeout_s=6.0,
                    )
                    assert v.cpu_active, "stopping GPU also stopped CPU"
                    return "stop GPU kept cpu_active=true"

                runner.run_case("T2-F8-03", "F8", t2_f8_03)

                def _active_auth_sessions() -> list[Any]:
                    return wait_until(
                        lambda: [s for s in fpool.sessions if s.state == "AUTHORIZED"],
                        timeout_s=8.0,
                        desc="active AUTHORIZED stratum session",
                    )

                # T2-F8-01: CPU switches job_id promptly on clean_jobs=True
                def t2_f8_01() -> str:
                    _active_auth_sessions()
                    pushed = fpool.push_job(coinbase_mode="honest", clean_jobs=True)
                    assert pushed, "no authorized session for clean_jobs push"
                    pushed_job_ids = {j.job_id for j in pushed.values()}
                    wait_until(
                        lambda: any(s.accepted and s.job_id in pushed_job_ids for s in fpool.accepted_submissions),
                        timeout_s=15.0,
                        desc=f"CPU share on clean_jobs {sorted(pushed_job_ids)}",
                    )
                    return f"CPU switched to {sorted(pushed_job_ids)[0]}"

                runner.run_case("T2-F8-01", "F8", t2_f8_01)

                # T2-F10-03: Multi-output coinbase under PayoutPolicy::Strict (OP_RETURN + 0-sat aux + split user 0014<20B> > 0 sats) -> Audit PASSES
                def t2_f10_03() -> str:
                    auth_sess = _active_auth_sessions()[-1]
                    assert auth_sess.worker_spk is not None
                    multi_outs = [
                        (0, DEFAULT_OP_RETURN_SPK),
                        (0, DEFAULT_ATTACKER_SPK),
                        (5_000_000, auth_sess.worker_spk),
                        (309_611_717, auth_sess.worker_spk),
                    ]
                    pushed = fpool.push_job(coinbase_mode="custom", clean_jobs=True, outputs=multi_outs)
                    assert pushed, "no authorized session for multi-output coinbase push"
                    pushed_job_ids = {j.job_id for j in pushed.values()}
                    wait_until(
                        lambda: any(s.accepted and s.job_id in pushed_job_ids for s in fpool.accepted_submissions),
                        timeout_s=15.0,
                        desc="multi-output coinbase share",
                    )
                    assert StateView(srv.get_state()).audit_passed is True
                    return "multi-output honest coinbase passed audit"

                runner.run_case("T2-F10-03", "F10", t2_f10_03)

                # T2-F10-05: Boundary ntime/nbits values handled without overflow
                def t2_f10_05() -> str:
                    _active_auth_sessions()
                    pushed = fpool.push_job(
                        coinbase_mode="honest",
                        clean_jobs=True,
                        ntime_be8="7fffffff",
                        nbits_be8="1d00ffff",
                    )
                    assert pushed, "no authorized session for boundary ntime/nbits push"
                    pushed_job_ids = {j.job_id for j in pushed.values()}
                    wait_until(
                        lambda: any(s.accepted and s.job_id in pushed_job_ids for s in fpool.accepted_submissions),
                        timeout_s=15.0,
                        desc="boundary ntime/nbits share",
                    )
                    return "boundary ntime=7fffffff / nbits=1d00ffff accepted"

                runner.run_case("T2-F10-05", "F10", t2_f10_05)

                # T2-F10-04: Truncated CompactSize in coinb2 rejected safely without panic
                def t2_f10_04() -> str:
                    with fpool._cond:
                        targets = [s for s in fpool._sessions if s.state == "AUTHORIZED"]
                    for ts in targets:
                        fpool._send_json(
                            ts,
                            {
                                "id": None,
                                "method": "mining.notify",
                                "params": [
                                    "badcb01",
                                    cfg.prevhash_stratum_hex,
                                    "0200000001" + ("00" * 32) + "ffffffff1b03aae90e5075626c69632d506f6f6c",
                                    "fffffffffd",  # truncated CompactSize 0xfd!
                                    [],
                                    "20000000",
                                    "17021673",
                                    f"{int(time.time()):08x}",
                                    True,
                                ],
                            },
                        )
                    time.sleep(0.8)
                    assert srv.get_state() is not None
                    return "truncated CompactSize survived without panic"

                runner.run_case("T2-F10-04", "F10", t2_f10_04)
                srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", block1_cases, exc)

        # Separate FakeStratum configs for isolated negative Stratum & Coinbase tests
        # T2-F9-04: force_reject_shares -> rejected counter increments, accepted stays 0
        try:
            with FakeStratumServer(
                FakeStratumConfig(forced_difficulty=0.0001, force_reject_shares=True)
            ) as fp_rej, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv_rej:
                _gen_wallet(srv_rej)
                srv_rej.http().post_json(
                    "/api/mining/start",
                    {"gpu": False, "cpu": True, "pool": fp_rej.endpoint, "suggested_diff": 1.0, "worker": "rej"},
                )
                fp_rej.wait_for_submission_attempt(min_total=1, timeout=15.0)
                st_rej = wait_until(
                    lambda: (lambda v: v if (v.rejected + v.stale) >= 1 else None)(StateView(srv_rej.get_state())),
                    timeout_s=8.0,
                    desc="rejected/stale >= 1",
                )
                srv_rej.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                runner.run_case(
                    "T2-F9-04",
                    "F9",
                    lambda: (
                        f"rejected={st_rej.rejected}, stale={st_rej.stale}, accepted={st_rej.accepted}"
                        if st_rej.accepted == 0 and (st_rej.rejected + st_rej.stale) >= 1
                        else (_ for _ in ()).throw(AssertionError(f"bad counters: {st_rej.raw}"))
                    ),
                )
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", [("T2-F9-04", "F9")], exc)

        # T2-F9-05: reject_authorize -> halts share submission
        try:
            with FakeStratumServer(
                FakeStratumConfig(forced_difficulty=0.0001, reject_authorize=True)
            ) as fp_unauth, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv_unauth:
                _gen_wallet(srv_unauth)
                srv_unauth.http().post_json(
                    "/api/mining/start",
                    {"gpu": False, "cpu": True, "pool": fp_unauth.endpoint, "suggested_diff": 1.0, "worker": "u"},
                )
                time.sleep(2.0)
                srv_unauth.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                runner.run_case(
                    "T2-F9-05",
                    "F9",
                    lambda: (
                        "0 submits on authorize->false"
                        if len(fp_unauth.all_submissions) == 0
                        else (_ for _ in ()).throw(AssertionError("submitted despite authorize failure"))
                    ),
                )
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", [("T2-F9-05", "F9")], exc)

        # T2-F10-01: attacker diverted scriptPubKey -> audit_passed=False & 0 shares
        try:
            with FakeStratumServer(
                FakeStratumConfig(forced_difficulty=0.0001, coinbase_mode="attacker")
            ) as fp_atk, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv_atk:
                _gen_wallet(srv_atk)
                srv_atk.http().post_json(
                    "/api/mining/start",
                    {"gpu": False, "cpu": True, "pool": fp_atk.endpoint, "suggested_diff": 1.0, "worker": "atk"},
                )
                fp_atk.wait_for_authorized(timeout=10.0)
                time.sleep(2.5)
                st_atk = StateView(srv_atk.get_state())
                srv_atk.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                runner.run_case(
                    "T2-F10-01",
                    "F10",
                    lambda: (
                        "attacker payout blocked (0 submits)"
                        if st_atk.audit_passed is False and len(fp_atk.all_submissions) == 0
                        else (_ for _ in ()).throw(
                            AssertionError(
                                f"audit_passed={st_atk.audit_passed}, subs={len(fp_atk.all_submissions)}"
                            )
                        )
                    ),
                )
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", [("T2-F10-01", "F10")], exc)

        # T2-F10-02: zero_value_user decoy -> audit_passed=False & 0 shares
        try:
            with FakeStratumServer(
                FakeStratumConfig(forced_difficulty=0.0001, coinbase_mode="zero_value_user")
            ) as fp_z, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv_z:
                _gen_wallet(srv_z)
                srv_z.http().post_json(
                    "/api/mining/start",
                    {"gpu": False, "cpu": True, "pool": fp_z.endpoint, "suggested_diff": 1.0, "worker": "z"},
                )
                fp_z.wait_for_authorized(timeout=10.0)
                time.sleep(2.5)
                st_z = StateView(srv_z.get_state())
                srv_z.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                runner.run_case(
                    "T2-F10-02",
                    "F10",
                    lambda: (
                        "0-satoshi user output blocked (0 submits)"
                        if st_z.audit_passed is False and len(fp_z.all_submissions) == 0
                        else (_ for _ in ()).throw(
                            AssertionError(
                                f"audit_passed={st_z.audit_passed}, subs={len(fp_z.all_submissions)}"
                            )
                        )
                    ),
                )
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", [("T2-F10-02", "F10")], exc)

    _run_cpu_stratum_audit_negatives()

    # ------------------------------------------------------------------
    # F12 (UI Asset Hygiene, Offline Independence & Activity Bounds)
    # ------------------------------------------------------------------
    def _run_ui_hygiene_boundaries() -> None:
        ui_boundary_cases = [
            ("T2-F12-01", "F12"),
            ("T2-F12-02", "F12"),
            ("T2-F12-05", "F12"),
            ("T2-F12-03", "F12"),
            ("T2-F12-04", "F12"),
        ]
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        try:
            with FakeStratumServer(cfg) as fpool, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
                _gen_wallet(srv)
                _, _, raw_html = srv.http().request("GET", "/")
                _, _, raw_css = srv.http().request("GET", "/styles.css")
                _, _, raw_js = srv.http().request("GET", "/app.js")
                html = raw_html.decode("utf-8", errors="replace")
                css = raw_css.decode("utf-8", errors="replace")
                js = raw_js.decode("utf-8", errors="replace")

                runner.run_case(
                    "T2-F12-01",
                    "F12",
                    lambda: (
                        assert_no_secret_leak(raw_text=html + "\n" + css + "\n" + js, context="UI assets"),
                        "zero WIF strings in UI assets",
                    )[1],
                )
                runner.run_case(
                    "T2-F12-02",
                    "F12",
                    lambda: (
                        "zero external CDN blocking tags"
                        if not re.search(r"<(script|link)\b[^>]+https?://", html, re.IGNORECASE)
                        else (_ for _ in ()).throw(AssertionError("external CDN script/link found in index.html"))
                    ),
                )
                runner.run_case(
                    "T2-F12-05",
                    "F12",
                    lambda: (
                        "HTTPS web.public-pool.io link verified"
                        if "http://web.public-pool.io" not in (html + js).lower()
                        and "https://web.public-pool.io" in (html + js).lower()
                        else (_ for _ in ()).throw(AssertionError("invalid or non-HTTPS web.public-pool.io link"))
                    ),
                )

                # Burst shares to verify bounded activity feed & zero extended jargon in activity
                srv.http().post_json(
                    "/api/mining/start",
                    {"gpu": False, "cpu": True, "pool": fpool.endpoint, "suggested_diff": 1.0, "worker": "ui_b"},
                )
                fpool.wait_for_shares(min_accepted=5, timeout=20.0)
                st_obj = srv.get_state()
                srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
                view = StateView(st_obj)

                def t2_f12_03() -> str:
                    assert_zero_jargon(html, extended=True, context="index.html")
                    assert_zero_jargon(js, extended=True, context="app.js")
                    assert_zero_jargon(json.dumps(view.activity), extended=True, context="/api/state activity")
                    return "zero extended jargon in UI + activity"

                def t2_f12_04() -> str:
                    assert len(view.activity) <= 500, f"unbounded activity feed len={len(view.activity)}"
                    return f"bounded activity feed ({len(view.activity)} items)"

                runner.run_case("T2-F12-03", "F12", t2_f12_03)
                runner.run_case("T2-F12-04", "F12", t2_f12_04)
        except Exception as exc:
            record_group_setup_failure(runner, "Tier2", ui_boundary_cases, exc)

    _run_ui_hygiene_boundaries()
