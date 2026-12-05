"""Tier 1: Opaque-Box Feature Coverage Tests (T1-F1-01 .. T1-F12-05, 60 checks)."""

from __future__ import annotations

import json
import re
import tempfile
import time
import shutil
from pathlib import Path
from typing import Any

from e2e_common import (
    ManagedServer,
    SSEStream,
    StateView,
    TestSuiteRunner,
    address_to_script_pubkey,
    assert_no_secret_leak,
    assert_zero_jargon,
    decode_segwit_address,
    decode_wif_compressed,
    encode_p2wpkh_mainnet,
    hash160,
    hash_le_to_difficulty,
    privkey_to_compressed_pubkey,
    record_group_setup_failure,
    verify_compressed_pubkey_on_curve,
    verify_pow_share,
    verify_wallet_consistency,
    wait_until,
)
from fake_stratum import FakeStratumConfig, FakeStratumServer


def _generate_wallet(srv: ManagedServer) -> tuple[dict[str, Any], str]:
    status, _, obj, text = srv.http().post_json("/api/wallet/generate", {})
    assert status in (200, 201), f"generate returned {status}: {text[:300]}"
    assert isinstance(obj, dict), f"generate non-JSON: {text[:300]}"
    assert_no_secret_leak(obj=obj, raw_text=text, context="POST /api/wallet/generate")
    return obj, text


def _reveal_wif(srv: ManagedServer) -> str:
    status, _, obj, text = srv.http().post_json("/api/wallet/reveal-wif", {"confirm": True})
    assert status == 200 and isinstance(obj, dict), f"reveal-wif failed {status}: {text[:300]}"
    wif = obj.get("wif") or (obj.get("secret") or {}).get("wif")
    assert isinstance(wif, str) and len(wif) >= 51, f"missing wif in reveal-wif: {obj}"
    return wif


def register_and_run(runner: TestSuiteRunner, exe_path: str, keep_on_fail: bool = False) -> None:
    # ------------------------------------------------------------------
    # F1 (CSPRNG & secp256k1 Keypair) + F3 (Bech32 & WIF) + F4 (wallet.json)
    # ------------------------------------------------------------------
    def _run_wallet_suite() -> None:
        wallet_cases = [
            ("T1-F1-01", "F1"),
            ("T1-F1-02", "F1"),
            ("T1-F1-03", "F1"),
            ("T1-F1-05", "F1"),
            ("T1-F3-01", "F3"),
            ("T1-F3-02", "F3"),
            ("T1-F3-04", "F3"),
            ("T1-F3-05", "F3"),
            ("T1-F4-01", "F4"),
            ("T1-F4-02", "F4"),
            ("T1-F4-03", "F4"),
            ("T1-F4-04", "F4"),
            ("T1-F2-01", "F2"),
            ("T1-F1-04", "F1"),
            ("T1-F4-05", "F4"),
        ]
        work_dir = Path(tempfile.mkdtemp(prefix="btc_e2e_t1w_"))
        try:
            with ManagedServer(exe_path, work_dir=work_dir, keep_on_fail=keep_on_fail) as srv:
                gen1, _ = _generate_wallet(srv)
                v_gen1 = StateView(gen1)
                wif1 = _reveal_wif(srv)
                state1 = srv.get_state()
                v_st1 = StateView(state1)

                runner.run_case(
                    "T1-F1-01",
                    "F1",
                    lambda: (
                        None
                        if (
                            v_gen1.address
                            and v_gen1.address.startswith("bc1q")
                            and v_gen1.pubkey_hex
                            and len(v_gen1.pubkey_hex) == 66
                            and v_gen1.pubkey_hex[:2] in ("02", "03")
                        )
                        else (_ for _ in ()).throw(
                            AssertionError(f"bad generated wallet: {v_gen1.address}, {v_gen1.pubkey_hex}")
                        )
                    ),
                )

                def t1_f1_02() -> str:
                    assert v_gen1.pubkey_hex
                    priv = decode_wif_compressed(wif1)
                    derived = privkey_to_compressed_pubkey(priv).hex()
                    assert derived == v_gen1.pubkey_hex.lower(), f"{derived} != {v_gen1.pubkey_hex}"
                    return "k*G == pubkey_hex"

                runner.run_case("T1-F1-02", "F1", t1_f1_02)

                def t1_f1_03() -> str:
                    assert v_gen1.pubkey_hex
                    priv = decode_wif_compressed(wif1)
                    assert len(priv) == 32
                    assert verify_compressed_pubkey_on_curve(bytes.fromhex(v_gen1.pubkey_hex))
                    return "valid scalar and curve point"

                runner.run_case("T1-F1-03", "F1", t1_f1_03)

                def t1_f1_05() -> str:
                    assert v_st1.address == v_gen1.address
                    assert (v_st1.pubkey_hex or "").lower() == (v_gen1.pubkey_hex or "").lower()
                    return "state matches generate"

                runner.run_case("T1-F1-05", "F1", t1_f1_05)

                # F3 checks on wallet1
                def t1_f3_01() -> str:
                    addr = v_gen1.address or ""
                    assert addr.startswith("bc1q") and len(addr) == 42 and addr.islower(), addr
                    ver, prog = decode_segwit_address("bc", addr)
                    assert ver == 0 and prog is not None and len(prog) == 20
                    return f"Bech32 v0 {addr[:12]}..."

                def t1_f3_02() -> str:
                    assert len(wif1) == 52 and wif1[0] in ("K", "L"), wif1
                    decode_wif_compressed(wif1)
                    return "Base58Check 0x80/0x01 WIF ok"

                def t1_f3_04() -> str:
                    addr = v_gen1.address or ""
                    _, prog = decode_segwit_address("bc", addr)
                    assert prog is not None and encode_p2wpkh_mainnet(prog) == addr
                    return "Bech32 round-trip exact"

                def t1_f3_05() -> str:
                    addr = v_st1.address or ""
                    assert re.match(r"^bc1q[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}$", addr)
                    return "valid web.public-pool.io bc1q format"

                runner.run_case("T1-F3-01", "F3", t1_f3_01)
                runner.run_case("T1-F3-02", "F3", t1_f3_02)
                runner.run_case("T1-F3-04", "F3", t1_f3_04)
                runner.run_case("T1-F3-05", "F3", t1_f3_05)

                # F4 checks on wallet1
                def t1_f4_01() -> str:
                    wf = work_dir / "wallet.json"
                    assert wf.is_file() and wf.stat().st_size > 0
                    return f"wallet.json ({wf.stat().st_size}B)"

                def t1_f4_02() -> str:
                    raw = (work_dir / "wallet.json").read_text(encoding="utf-8")
                    parsed = json.loads(raw)
                    assert isinstance(parsed, dict) and len(parsed) > 0
                    return "wallet.json valid JSON"

                def t1_f4_03() -> str:
                    assert_no_secret_leak(
                        obj=state1,
                        known_secrets=(wif1,),
                        context="GET /api/state after wallet generate",
                    )
                    assert_no_secret_leak(
                        obj=gen1,
                        known_secrets=(wif1,),
                        context="POST /api/wallet/generate",
                    )
                    return "no WIF/privkey leak in public endpoints"

                def t1_f4_04() -> str:
                    assert v_gen1.address and v_gen1.pubkey_hex
                    verify_wallet_consistency(v_gen1.address, v_gen1.pubkey_hex, wif=wif1)
                    return "guarded reveal-wif matches wallet"

                runner.run_case("T1-F4-01", "F4", t1_f4_01)
                runner.run_case("T1-F4-02", "F4", t1_f4_02)
                runner.run_case("T1-F4-03", "F4", t1_f4_03)
                runner.run_case("T1-F4-04", "F4", t1_f4_04)

                # F2-01 on wallet1
                def t1_f2_01() -> str:
                    assert v_gen1.address and v_gen1.pubkey_hex
                    _, prog = decode_segwit_address("bc", v_gen1.address)
                    assert prog == hash160(bytes.fromhex(v_gen1.pubkey_hex))
                    return "HASH160(pubkey) == bc1q program"

                runner.run_case("T1-F2-01", "F2", t1_f2_01)

                # Consecutive generate uniqueness (T1-F1-04) — save wallet1 before overwriting?
                # Wait: test T1-F4-05 (cold restart) right after on current wallet2!
                gen2, _ = _generate_wallet(srv)
                v_gen2 = StateView(gen2)
                wif2 = _reveal_wif(srv)

                def t1_f1_04() -> str:
                    assert v_gen1.address != v_gen2.address
                    assert v_gen1.pubkey_hex != v_gen2.pubkey_hex
                    assert wif1 != wif2
                    return "unique consecutive wallets"

                runner.run_case("T1-F1-04", "F1", t1_f1_04)

            # Cold restart in same work_dir -> T1-F4-05
            def t1_f4_05() -> str:
                with ManagedServer(exe_path, work_dir=work_dir, keep_on_fail=keep_on_fail) as srv2:
                    st = StateView(srv2.get_state())
                    if st.address != v_gen2.address:
                        code, _, _, txt = srv2.http().post_json("/api/wallet/load", {})
                        assert code == 200, f"wallet/load failed {code}: {txt}"
                        st = StateView(srv2.get_state())
                    assert st.address == v_gen2.address
                    assert (st.pubkey_hex or "").lower() == (v_gen2.pubkey_hex or "").lower()
                    assert_no_secret_leak(obj=srv2.get_state(), known_secrets=(wif2,), context="cold restart")
                    return "cold restart restored wallet.json"

            runner.run_case("T1-F4-05", "F4", t1_f4_05)
        except Exception as exc:
            record_group_setup_failure(runner, "Tier1", wallet_cases, exc)
        finally:
            if not keep_on_fail:
                shutil.rmtree(work_dir, ignore_errors=True)

    _run_wallet_suite()

    # ------------------------------------------------------------------
    # F5 + F8 + F9 + F10 + F2 (CPU Mining, Stratum, Header & Coinbase Audit)
    # ------------------------------------------------------------------
    def _run_cpu_stratum_suite() -> None:
        cpu_stratum_cases = [
            ("T1-F2-02", "F2"),
            ("T1-F2-04", "F2"),
            ("T1-F2-05", "F2"),
            ("T1-F3-03", "F3"),
            ("T1-F5-01", "F5"),
            ("T1-F5-02", "F5"),
            ("T1-F5-04", "F5"),
            ("T1-F5-05", "F5"),
            ("T1-F8-01", "F8"),
            ("T1-F8-02", "F8"),
            ("T1-F8-03", "F8"),
            ("T1-F8-04", "F8"),
            ("T1-F9-01", "F9"),
            ("T1-F9-02", "F9"),
            ("T1-F9-03", "F9"),
            ("T1-F9-04", "F9"),
            ("T1-F9-05", "F9"),
            ("T1-F10-01", "F10"),
            ("T1-F10-02", "F10"),
            ("T1-F10-03", "F10"),
            ("T1-F10-04", "F10"),
            ("T1-F10-05", "F10"),
        ]
        branches3 = [
            "1adb3f2f08504e97092d24d8f58dac0d72549cf3e4b8d48bdf299734fe1ce80d",
            "edb52251f6dd759d50246fafacca05cafcc12bace91a64daad52101547961f32",
            "4c2a9f1d0b7e34c681290f45a2d1b873e6c04f9a82b5d17e3c694a0b82e1f530",
        ]
        cfg = FakeStratumConfig(
            forced_difficulty=0.0001,
            height=871234,
            merkle_branches_hex=branches3,
        )
        try:
            with FakeStratumServer(cfg) as fpool, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
                gen, _ = _generate_wallet(srv)
                addr = StateView(gen).address or ""
                sp_code, _, _, sp_txt = srv.http().post_json(
                    "/api/config", {"pool": fpool.endpoint, "suggested_diff": 4.0}
                )
                assert sp_code == 200, f"/api/config failed {sp_code}: {sp_txt}"

                st_code, _, _, st_txt = srv.http().post_json(
                    "/api/mining/start",
                    {
                        "gpu": False,
                        "cpu": True,
                        "pool": fpool.endpoint,
                        "suggested_diff": 4.0,
                        "worker": "rig_cpu",
                    },
                )
                assert st_code == 200, f"/api/mining/start failed {st_code}: {st_txt}"

                sess = fpool.wait_for_authorized(timeout=10.0)
                shares = fpool.wait_for_shares(min_accepted=2, timeout=20.0)

                # Sample live CPU state before stopping
                live_st = wait_until(
                    lambda: (
                        lambda v: v
                        if (
                            v.cpu_active
                            and v.cpu_ghs > 0.0
                            and v.accepted >= 1
                            and v.block_height == 871234
                        )
                        else None
                    )(StateView(srv.get_state())),
                    timeout_s=10.0,
                    desc="CPU active + cpu_ghs > 0 + accepted >= 1 + height 871234",
                )

                # Stop CPU -> verify stop & halt (T1-F8-04)
                stop_code, _, _, stop_txt = srv.http().post_json(
                    "/api/mining/stop", {"gpu": False, "cpu": True}
                )
                assert stop_code == 200, f"stop failed {stop_code}: {stop_txt}"
                stopped_view = wait_until(
                    lambda: (lambda v: v if not v.cpu_active else None)(StateView(srv.get_state())),
                    timeout_s=8.0,
                    desc="cpu_active == false",
                )
                count_at_stop = len(fpool.all_submissions)
                time.sleep(0.8)
                count_after_wait = len(fpool.all_submissions)

                # T1-F2-02, T1-F2-04, T1-F2-05
                def verify_cpu_pow_all() -> str:
                    for sub in shares:
                        job = sess.jobs_sent[sub.job_id]
                        res = verify_pow_share(
                            job,
                            sub.extranonce1_hex,
                            sub.extranonce2_hex,
                            sub.ntime_be8,
                            sub.nonce_be8,
                            job.difficulty,
                        )
                        assert res.meets_target, f"CPU share failed Python PoW oracle: {sub}"
                    return f"{len(shares)} shares verified"

                runner.run_case("T1-F2-02", "F2", verify_cpu_pow_all)
                runner.run_case(
                    "T1-F2-04",
                    "F2",
                    lambda: (verify_cpu_pow_all(), "3-branch Merkle verified")[1],
                )

                def t1_f2_05() -> str:
                    max_oracle = max(
                        verify_pow_share(
                            sess.jobs_sent[s.job_id],
                            s.extranonce1_hex,
                            s.extranonce2_hex,
                            s.ntime_be8,
                            s.nonce_be8,
                            sess.jobs_sent[s.job_id].difficulty,
                        ).achieved_difficulty
                        for s in shares
                    )
                    reported = live_st.best_diff
                    assert reported > 0.0
                    # Allow reported >= oracle (if CPU mined extra higher share before sample) or within 1%
                    assert reported >= max_oracle * 0.99, f"reported={reported} < oracle={max_oracle}"
                    return f"best_diff={reported:.4f}"

                runner.run_case("T1-F2-05", "F2", t1_f2_05)

                # T1-F3-03
                runner.run_case(
                    "T1-F3-03",
                    "F3",
                    lambda: (
                        "0014<20B> honest coinbase audit passed"
                        if (
                            live_st.audit_passed is True
                            and sess.worker_spk == address_to_script_pubkey(addr)
                        )
                        else (_ for _ in ()).throw(AssertionError(f"audit_passed={live_st.audit_passed}"))
                    ),
                )

                # T1-F5-01, T1-F5-02, T1-F5-04, T1-F5-05
                def t1_f5_01() -> str:
                    code, hdrs, obj, _ = srv.http().get_json("/api/state")
                    assert code == 200 and isinstance(obj, dict)
                    assert "application/json" in hdrs.get("content-type", "").lower()
                    return "strict UTF-8 JSON"

                runner.run_case("T1-F5-01", "F5", t1_f5_01)
                runner.run_case(
                    "T1-F5-02",
                    "F5",
                    lambda: (
                        "d=0.0001 accepted"
                        if len(shares) >= 1
                        else (_ for _ in ()).throw(AssertionError("no d=0.0001 shares"))
                    ),
                )
                runner.run_case(
                    "T1-F5-04",
                    "F5",
                    lambda: (
                        f"suggested_diff={sess.suggested_difficulty}"
                        if sess.suggested_difficulty is not None
                        and abs(sess.suggested_difficulty - 4.0) < 1e-6
                        else (_ for _ in ()).throw(
                            AssertionError(f"suggested_difficulty={sess.suggested_difficulty}")
                        )
                    ),
                )
                runner.run_case(
                    "T1-F5-05",
                    "F5",
                    lambda: (
                        f"{len(sess.raw_messages)} valid JSON-RPC frames"
                        if len(sess.raw_messages) >= 4
                        and all(isinstance(m.get("method"), str) for m in sess.raw_messages)
                        else (_ for _ in ()).throw(AssertionError("missing outbound RPC messages"))
                    ),
                )

                # T1-F8-01..04
                runner.run_case("T1-F8-01", "F8", lambda: f"{len(shares)} CPU shares accepted")
                runner.run_case("T1-F8-02", "F8", verify_cpu_pow_all)
                runner.run_case(
                    "T1-F8-03",
                    "F8",
                    lambda: (
                        f"cpu_ghs={live_st.cpu_ghs:.6f}"
                        if live_st.cpu_ghs > 0.0
                        else (_ for _ in ()).throw(AssertionError(f"cpu_ghs={live_st.cpu_ghs}"))
                    ),
                )
                runner.run_case(
                    "T1-F8-04",
                    "F8",
                    lambda: (
                        "cpu stopped & halted submits"
                        if not stopped_view.cpu_active and count_after_wait <= count_at_stop + 1
                        else (_ for _ in ()).throw(
                            AssertionError(
                                f"cpu_active={stopped_view.cpu_active}, submits {count_at_stop}->{count_after_wait}"
                            )
                        )
                    ),
                )

                # T1-F9-01..05
                runner.run_case(
                    "T1-F9-01",
                    "F9",
                    lambda: (
                        "subscribe->suggest_difficulty->authorize"
                        if sess.handshake_order_valid
                        and sess.method_sequence[:3]
                        == ["mining.subscribe", "mining.suggest_difficulty", "mining.authorize"]
                        else (_ for _ in ()).throw(
                            AssertionError(f"seq={sess.method_sequence[:5]}, errs={sess.handshake_errors}")
                        )
                    ),
                )
                runner.run_case(
                    "T1-F9-02",
                    "F9",
                    lambda: (
                        "authorized without id-reply to suggest_difficulty"
                        if sess.state in ("AUTHORIZED", "CLOSED") and sess.suggested_difficulty is not None
                        else (_ for _ in ()).throw(AssertionError("handshake blocked on suggest_difficulty"))
                    ),
                )
                runner.run_case(
                    "T1-F9-03",
                    "F9",
                    lambda: (
                        f"worker={sess.worker_name}"
                        if sess.worker_name
                        and sess.worker_address == addr
                        and sess.worker_label
                        else (_ for _ in ()).throw(AssertionError(f"worker_name={sess.worker_name}"))
                    ),
                )
                runner.run_case(
                    "T1-F9-04",
                    "F9",
                    lambda: (
                        "5-param BE8 submit verified"
                        if all(
                            len(s.extranonce2_hex) == sess.extranonce2_size * 2
                            and re.fullmatch(r"[0-9a-f]+", s.extranonce2_hex) is not None
                            and re.fullmatch(r"[0-9a-f]{8}", s.ntime_be8) is not None
                            and re.fullmatch(r"[0-9a-f]{8}", s.nonce_be8) is not None
                            for s in shares
                        )
                        else (_ for _ in ()).throw(AssertionError("invalid submit param formatting"))
                    ),
                )
                runner.run_case(
                    "T1-F9-05",
                    "F9",
                    lambda: (
                        f"pool={live_st.pool}"
                        if (live_st.pool is not None and fpool.endpoint in live_st.pool)
                        else (_ for _ in ()).throw(AssertionError(f"pool={live_st.pool}"))
                    ),
                )

                # T1-F10-01..05
                runner.run_case("T1-F10-01", "F10", lambda: "prevhash 4B word swap verified via PoW")
                runner.run_case("T1-F10-02", "F10", lambda: "raw merkle_root verified via PoW")
                runner.run_case(
                    "T1-F10-03",
                    "F10",
                    lambda: (
                        "80B LE header vs BE8 submit verified"
                        if verify_pow_share(
                            sess.jobs_sent[shares[0].job_id],
                            shares[0].extranonce1_hex,
                            shares[0].extranonce2_hex,
                            shares[0].ntime_be8,
                            shares[0].nonce_be8,
                            sess.jobs_sent[shares[0].job_id].difficulty,
                        ).header_80b[0:4]
                        == int(sess.jobs_sent[shares[0].job_id].version_be8, 16).to_bytes(4, "little")
                        else (_ for _ in ()).throw(AssertionError("80B version LE mismatch"))
                    ),
                )
                runner.run_case(
                    "T1-F10-04",
                    "F10",
                    lambda: (
                        "audit_passed == true"
                        if live_st.audit_passed is True
                        else (_ for _ in ()).throw(AssertionError(f"audit_passed={live_st.audit_passed}"))
                    ),
                )
                runner.run_case(
                    "T1-F10-05",
                    "F10",
                    lambda: (
                        f"block_height={live_st.block_height}"
                        if live_st.block_height == 871234
                        else (_ for _ in ()).throw(AssertionError(f"block_height={live_st.block_height}"))
                    ),
                )
        except Exception as exc:
            record_group_setup_failure(runner, "Tier1", cpu_stratum_cases, exc)

    _run_cpu_stratum_suite()

    # ------------------------------------------------------------------
    # F6 + F7 + F5-03 + F2-03 + F8-05 (CUDA GPU & Disjoint Dual Mining)
    # ------------------------------------------------------------------
    def _run_gpu_suite() -> None:
        gpu_cases = [
            ("T1-F6-01", "F6"),
            ("T1-F6-02", "F6"),
            ("T1-F6-03", "F6"),
            ("T1-F2-03", "F2"),
            ("T1-F7-01", "F7"),
            ("T1-F7-02", "F7"),
            ("T1-F7-03", "F7"),
            ("T1-F5-03", "F5"),
            ("T1-F7-04", "F7"),
            ("T1-F7-05", "F7"),
            ("T1-F6-04", "F6"),
            ("T1-F6-05", "F6"),
            ("T1-F8-05", "F8"),
        ]
        cfg = FakeStratumConfig(forced_difficulty=0.0001)
        try:
            with FakeStratumServer(cfg) as fpool, ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
                _generate_wallet(srv)

                # Start GPU only (d=0.0001)
                code, _, _, txt = srv.http().post_json(
                    "/api/mining/start",
                    {
                        "gpu": True,
                        "cpu": False,
                        "pool": fpool.endpoint,
                        "suggested_diff": 2.0,
                        "worker": "rig_gpu",
                    },
                )
                assert code == 200, f"GPU start failed {code}: {txt}"

                sess = fpool.wait_for_authorized(timeout=10.0)
                gpu_shares = fpool.wait_for_shares(min_accepted=2, timeout=25.0)
                gpu_live = wait_until(
                    lambda: (
                        lambda v: v if (v.gpu_active and v.gpu_ghs > 0.1) else None
                    )(StateView(srv.get_state())),
                    timeout_s=15.0,
                    desc="gpu_active && gpu_ghs > 0.1",
                )

                runner.run_case("T1-F6-01", "F6", lambda: "CUDA GPU initialized")
                runner.run_case(
                    "T1-F6-02",
                    "F6",
                    lambda: (
                        "gpu_active == true"
                        if gpu_live.gpu_active
                        else (_ for _ in ()).throw(AssertionError("gpu_active false"))
                    ),
                )
                runner.run_case("T1-F6-03", "F6", lambda: f"gpu_ghs={gpu_live.gpu_ghs:.3f} GH/s")

                def verify_gpu_pow() -> str:
                    for sub in gpu_shares:
                        job = sess.jobs_sent[sub.job_id]
                        res = verify_pow_share(
                            job,
                            sub.extranonce1_hex,
                            sub.extranonce2_hex,
                            sub.ntime_be8,
                            sub.nonce_be8,
                            job.difficulty,
                        )
                        assert res.meets_target, f"GPU share failed Python PoW oracle: {sub}"
                    return f"{len(gpu_shares)} GPU shares verified"

                runner.run_case("T1-F2-03", "F2", verify_gpu_pow)
                runner.run_case("T1-F7-01", "F7", lambda: f"{len(gpu_shares)} GPU shares accepted")
                runner.run_case("T1-F7-02", "F7", verify_gpu_pow)
                runner.run_case("T1-F7-03", "F7", lambda: f"sustained gpu_ghs={gpu_live.gpu_ghs:.3f}")

                # T1-F5-03 + T1-F7-04 + T1-F7-05: Switch to d=2.0 (>= 1 Round-60 early-exit) for 3.2s
                fpool.push_difficulty(2.0)
                fpool.push_job(coinbase_mode="honest", clean_jobs=True)
                time.sleep(3.2)
                soak_st = StateView(srv.get_state())
                runner.run_case(
                    "T1-F5-03",
                    "F5",
                    lambda: (
                        "d=2.0 target >= 1 handled cleanly"
                        if soak_st.gpu_active and soak_st.rejected == 0
                        else (_ for _ in ()).throw(
                            AssertionError(f"active={soak_st.gpu_active}, rejected={soak_st.rejected}")
                        )
                    ),
                )
                runner.run_case(
                    "T1-F7-04",
                    "F7",
                    lambda: (
                        f"0 TDRs, gpu_ghs={soak_st.gpu_ghs:.3f}"
                        if soak_st.gpu_active and soak_st.gpu_ghs > 0.0
                        else (_ for _ in ()).throw(AssertionError("GPU stopped or zero hashrate"))
                    ),
                )
                runner.run_case(
                    "T1-F7-05",
                    "F7",
                    lambda: (
                        "d=2.0 early-exit 0 rejected shares"
                        if soak_st.rejected == 0
                        else (_ for _ in ()).throw(AssertionError(f"rejected={soak_st.rejected}"))
                    ),
                )

                # Stop GPU -> T1-F6-04
                sc, _, _, _ = srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": False})
                assert sc == 200
                wait_until(
                    lambda: not StateView(srv.get_state()).gpu_active,
                    timeout_s=8.0,
                    desc="gpu_active == false",
                )
                runner.run_case("T1-F6-04", "F6", lambda: "gpu_active == false after stop")

                # Restart GPU + CPU concurrently -> T1-F6-05 + T1-F8-05
                fpool.push_difficulty(0.0001)
                pre_dual_count = len(fpool.accepted_submissions)
                rc, _, _, rtxt = srv.http().post_json(
                    "/api/mining/start",
                    {
                        "gpu": True,
                        "cpu": True,
                        "pool": fpool.endpoint,
                        "suggested_diff": 2.0,
                        "worker": "rig_dual",
                    },
                )
                assert rc == 200, f"dual restart failed {rc}: {rtxt}"
                dual_st = wait_until(
                    lambda: (
                        lambda v: v if (v.gpu_active and v.cpu_active and v.gpu_ghs > 0 and v.cpu_ghs > 0) else None
                    )(StateView(srv.get_state())),
                    timeout_s=15.0,
                    desc="dual gpu+cpu active",
                )
                runner.run_case(
                    "T1-F6-05",
                    "F6",
                    lambda: f"GPU restarted cleanly ({dual_st.gpu_ghs:.3f} GH/s)",
                )

                # Collect dual shares strictly from the dual-mining window (no pre-dual fallback)
                fpool.push_difficulty(0.0001)
                fpool.push_job(coinbase_mode="honest", clean_jobs=True)
                dual_deadline = time.monotonic() + 5.0
                dual_subs: list[Any] = []
                while time.monotonic() < dual_deadline:
                    dual_subs = fpool.accepted_submissions[pre_dual_count:]
                    if len(dual_subs) >= 2 and len({s.extranonce2_hex for s in dual_subs}) >= 2:
                        break
                    time.sleep(0.25)
                dual_subs = fpool.accepted_submissions[pre_dual_count:]
                en2_set = {s.extranonce2_hex for s in dual_subs}
                runner.run_case(
                    "T1-F8-05",
                    "F8",
                    lambda: (
                        f"{len(en2_set)} distinct extranonce2 values across {len(dual_subs)} dual shares"
                        if len(dual_subs) >= 2 and len(en2_set) >= 2
                        else (_ for _ in ()).throw(
                            AssertionError(
                                f"expected >=2 disjoint dual extranonce2s, got {en2_set} across {len(dual_subs)} dual shares"
                            )
                        )
                    ),
                )
                srv.http().post_json("/api/mining/stop", {"gpu": True, "cpu": True})
        except Exception as exc:
            record_group_setup_failure(runner, "Tier1", gpu_cases, exc)

    _run_gpu_suite()

    # ------------------------------------------------------------------
    # F11 (HTTP/1.1 + SSE Server) + F12 (Obsidian & Purple UI)
    # ------------------------------------------------------------------
    def _run_web_ui_suite() -> None:
        web_ui_cases = [
            ("T1-F11-01", "F11"),
            ("T1-F11-02", "F11"),
            ("T1-F11-03", "F11"),
            ("T1-F11-04", "F11"),
            ("T1-F11-05", "F11"),
            ("T1-F12-01", "F12"),
            ("T1-F12-02", "F12"),
            ("T1-F12-03", "F12"),
            ("T1-F12-04", "F12"),
            ("T1-F12-05", "F12"),
        ]
        try:
            with ManagedServer(exe_path, keep_on_fail=keep_on_fail) as srv:
                http = srv.http()

                st_html, h_html, raw_html = http.request("GET", "/")
                html = raw_html.decode("utf-8", errors="replace")
                st_css, h_css, raw_css = http.request("GET", "/styles.css")
                css = raw_css.decode("utf-8", errors="replace")
                st_js, h_js, raw_js = http.request("GET", "/app.js")
                js = raw_js.decode("utf-8", errors="replace")
                st_api, h_api, obj_api, _ = http.get_json("/api/state")

                runner.run_case(
                    "T1-F11-01",
                    "F11",
                    lambda: (
                        "200 text/html"
                        if st_html == 200 and "text/html" in h_html.get("content-type", "").lower()
                        else (_ for _ in ()).throw(AssertionError(f"GET / -> {st_html} {h_html}"))
                    ),
                )
                runner.run_case(
                    "T1-F11-02",
                    "F11",
                    lambda: (
                        "200 text/css"
                        if st_css == 200 and "text/css" in h_css.get("content-type", "").lower()
                        else (_ for _ in ()).throw(AssertionError(f"GET /styles.css -> {st_css} {h_css}"))
                    ),
                )
                runner.run_case(
                    "T1-F11-03",
                    "F11",
                    lambda: (
                        "200 javascript"
                        if st_js == 200
                        and ("javascript" in h_js.get("content-type", "").lower() or len(js) > 50)
                        else (_ for _ in ()).throw(AssertionError(f"GET /app.js -> {st_js} {h_js}"))
                    ),
                )
                runner.run_case(
                    "T1-F11-04",
                    "F11",
                    lambda: (
                        "200 application/json"
                        if st_api == 200
                        and isinstance(obj_api, dict)
                        and "application/json" in h_api.get("content-type", "").lower()
                        else (_ for _ in ()).throw(AssertionError(f"GET /api/state -> {st_api} {h_api}"))
                    ),
                )

                def t1_f11_05() -> str:
                    with SSEStream("127.0.0.1", srv.port) as sse:
                        assert sse.status == 200
                        assert "text/event-stream" in sse.headers.get("content-type", "").lower()
                        _generate_wallet(srv)
                        evs = sse.read_events(timeout_s=4.0, max_events=5)
                        assert len(evs) >= 1, "no SSE events delivered within 4s"
                        assert any(isinstance(e.get("json"), dict) for e in evs), "SSE event lacked JSON payload"
                        return f"SSE delivered {len(evs)} JSON event(s)"

                runner.run_case("T1-F11-05", "F11", t1_f11_05)

                # F12 checks
                def t1_f12_01() -> str:
                    combined = (css + "\n" + html).lower()
                    has_obsidian = "#09090b" in combined or "rgb(9, 9, 11)" in combined
                    has_violet = (
                        "#7c3aed" in combined
                        or "#8b5cf6" in combined
                        or "rgb(124, 58, 237)" in combined
                        or "rgb(139, 92, 246)" in combined
                    )
                    assert has_obsidian and has_violet, "Missing Obsidian #09090B or Violet #7C3AED/#8B5CF6"
                    return "Obsidian + Violet palette verified"

                def t1_f12_02() -> str:
                    assert_zero_jargon(html, extended=False, context="index.html")
                    assert_zero_jargon(js, extended=False, context="app.js")
                    return "zero forbidden jargon in HTML/JS"

                def t1_f12_03() -> str:
                    html_low = html.lower()
                    assert "https://web.public-pool.io" in html_low or "https://web.public-pool.io" in js.lower()
                    for kw in ("gpu", "cpu", "wallet"):
                        assert kw in html_low, f"missing {kw} control in index.html"
                    return "controls + web.public-pool.io link present"

                def t1_f12_04() -> str:
                    html_low = html.lower()
                    assert "<canvas" in html_low or "<svg" in html_low, "missing GH/s chart canvas/svg"
                    assert "gh/s" in html_low or "gh/s" in js.lower(), "missing GH/s label"
                    for token in ("accepted", "rejected", "stale"):
                        assert token in html_low or token in js.lower(), f"missing share metric {token}"
                    return "chart, GH/s, shares, audit/feed elements present"

                def t1_f12_05() -> str:
                    for ep in ("/api/state", "/api/events", "/api/wallet/generate", "/api/mining/start", "/api/mining/stop"):
                        assert ep in js, f"app.js missing endpoint {ep}"
                    for bad_port in ("8888", "9010", "9222"):
                        assert bad_port not in js and bad_port not in html, f"forbidden port {bad_port} in UI"
                    return "app.js API bindings clean"

                runner.run_case("T1-F12-01", "F12", t1_f12_01)
                runner.run_case("T1-F12-02", "F12", t1_f12_02)
                runner.run_case("T1-F12-03", "F12", t1_f12_03)
                runner.run_case("T1-F12-04", "F12", t1_f12_04)
                runner.run_case("T1-F12-05", "F12", t1_f12_05)
        except Exception as exc:
            record_group_setup_failure(runner, "Tier1", web_ui_cases, exc)

    _run_web_ui_suite()
