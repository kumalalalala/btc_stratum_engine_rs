"""Ephemeral local Stratum V1 TCP JSON-RPC server (127.0.0.1:0) mirroring
public-pool.io:3333 handshake semantics, non-witness coinbase builder,
tamper modes, dynamic clean_jobs/difficulty pushes, and PoW verification.
"""

from __future__ import annotations

import dataclasses
import json
import math
import re
import socket
import threading
import time
from typing import Any

from e2e_common import (
    address_to_script_pubkey,
    build_coinbase_parts,
    compact_size,
    difficulty_to_target_le,
    encode_bip34_height,
    reconstruct_coinbase_and_merkle,
    reconstruct_header_80b,
    sha256d,
    verify_pow_share,
)

HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")

DEFAULT_OP_RETURN_SPK = bytes.fromhex(
    "6a24aa21a9ed8156f9a3f46158cfa903edd80fc838b1dc2abbbfd72f4fda746b7d6e4c9f149a"
)
DEFAULT_ATTACKER_SPK = bytes.fromhex(
    "001406afd46bcdfd22ef94ac122aa11f241244a37ecc"
)
DEFAULT_MERKLE_BRANCHES = [
    "1adb3f2f08504e97092d24d8f58dac0d72549cf3e4b8d48bdf299734fe1ce80d",
    "edb52251f6dd759d50246fafacca05cafcc12bace91a64daad52101547961f32",
]


@dataclasses.dataclass
class FakeStratumConfig:
    extranonce1_prefix: str = "f902d9"
    extranonce2_size: int = 8
    forced_difficulty: float | None = 0.0001
    coinbase_mode: str = "honest"  # honest | attacker | zero_value_user | custom
    custom_outputs: list[tuple[int, bytes]] | None = None
    include_op_return: bool = True
    reward_sats: int = 314_611_717
    pool_tag: bytes = b"Public-Pool"
    height: int = 977322
    version_be8: str = "20000000"
    prevhash_stratum_hex: str = (
        "82da8ff40e4062b35c0e73e127a0582c38cb819e0000bac60000000000000000"
    )
    nbits_be8: str = "17021673"
    ntime_be8: str | None = None
    merkle_branches_hex: list[str] = dataclasses.field(
        default_factory=lambda: list(DEFAULT_MERKLE_BRANCHES)
    )
    strict_worker_bech32: bool = True
    allow_ntime_roll_secs: int = 7200
    reject_authorize: bool = False
    force_reject_shares: bool = False


@dataclasses.dataclass
class JobRecord:
    job_id: str
    coinb1_hex: str
    coinb2_hex: str
    merkle_branches_hex: list[str]
    version_be8: str
    prevhash_stratum_hex: str
    nbits_be8: str
    ntime_be8: str
    clean_jobs: bool
    difficulty: float
    coinbase_mode: str
    height: int
    stale: bool = False


@dataclasses.dataclass
class SubmissionRecord:
    session_id: int
    worker_name: str
    job_id: str
    extranonce1_hex: str
    extranonce2_hex: str
    ntime_be8: str
    nonce_be8: str
    accepted: bool
    error_code: int | None
    error_message: str | None
    achieved_difficulty: float | None
    hash_be_hex: str | None
    timestamp: float


@dataclasses.dataclass
class SessionRecord:
    session_id: int
    extranonce1_hex: str
    extranonce2_size: int
    state: str = "CONNECTED"
    method_sequence: list[str] = dataclasses.field(default_factory=list)
    raw_messages: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    suggested_difficulty: float | None = None
    pending_difficulty: float = 0.0001
    set_difficulty_sent: bool = False
    worker_name: str | None = None
    worker_address: str | None = None
    worker_label: str | None = None
    worker_spk: bytes | None = None
    handshake_order_valid: bool = True
    handshake_errors: list[str] = dataclasses.field(default_factory=list)
    jobs_sent: dict[str, JobRecord] = dataclasses.field(default_factory=dict)
    seen_shares: set[tuple[str, str, str, str]] = dataclasses.field(default_factory=set)
    submissions: list[SubmissionRecord] = dataclasses.field(default_factory=list)
    sock: socket.socket | None = None
    send_lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)


class FakeStratumServer:
    """Thread-safe local Stratum V1 server bound on 127.0.0.1:0."""

    def __init__(self, config: FakeStratumConfig | None = None) -> None:
        self.config = config or FakeStratumConfig()
        self.host = "127.0.0.1"
        self.port = 0
        self._srv_sock: socket.socket | None = None
        self._stop_event = threading.Event()
        self._cond = threading.Condition()
        self._accept_thread: threading.Thread | None = None
        self._client_threads: list[threading.Thread] = []
        self._sessions: list[SessionRecord] = []
        self._next_session_id = 1
        self._next_job_seq = 1

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.port}"

    def __enter__(self) -> "FakeStratumServer":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def start(self) -> None:
        if self._srv_sock is not None:
            return
        self._stop_event.clear()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, 0))
        srv.listen(16)
        srv.settimeout(0.25)
        self.port = int(srv.getsockname()[1])
        self._srv_sock = srv
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name=f"FakeStratumAccept-{self.port}",
            daemon=True,
        )
        self._accept_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._srv_sock is not None:
            try:
                self._srv_sock.close()
            except OSError:
                pass
            self._srv_sock = None

        with self._cond:
            sessions = list(self._sessions)
            self._cond.notify_all()

        for sess in sessions:
            if sess.sock is not None:
                try:
                    sess.sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sess.sock.close()
                except OSError:
                    pass

        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None

        for t in list(self._client_threads):
            t.join(timeout=2.0)
        self._client_threads.clear()

    def drop_all_clients(self) -> None:
        with self._cond:
            sessions = list(self._sessions)
        for sess in sessions:
            if sess.sock is not None:
                try:
                    sess.sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sess.sock.close()
                except OSError:
                    pass

    @property
    def sessions(self) -> list[SessionRecord]:
        with self._cond:
            return list(self._sessions)

    @property
    def all_submissions(self) -> list[SubmissionRecord]:
        with self._cond:
            out: list[SubmissionRecord] = []
            for s in self._sessions:
                out.extend(s.submissions)
            return out

    @property
    def accepted_submissions(self) -> list[SubmissionRecord]:
        return [s for s in self.all_submissions if s.accepted]

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set() and self._srv_sock is not None:
            try:
                conn, _ = self._srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._cond:
                sid = self._next_session_id
                self._next_session_id += 1
                en1_hex = f"{self.config.extranonce1_prefix}{sid & 0xFF:02x}"
                init_diff = (
                    float(self.config.forced_difficulty)
                    if self.config.forced_difficulty is not None
                    else 1.0
                )
                sess = SessionRecord(
                    session_id=sid,
                    extranonce1_hex=en1_hex,
                    extranonce2_size=self.config.extranonce2_size,
                    pending_difficulty=init_diff,
                    sock=conn,
                )
                self._sessions.append(sess)
                self._cond.notify_all()

            t = threading.Thread(
                target=self._client_loop,
                args=(sess, conn),
                name=f"FakeStratumClient-{self.port}-{sid}",
                daemon=True,
            )
            self._client_threads.append(t)
            t.start()

    def _send_json(self, sess: SessionRecord, payload: dict[str, Any]) -> bool:
        if sess.sock is None:
            return False
        line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            with sess.send_lock:
                sess.sock.sendall(line)
            return True
        except OSError:
            return False

    def _build_outputs(
        self,
        worker_spk: bytes,
        coinbase_mode: str,
        custom_outputs: list[tuple[int, bytes]] | None,
    ) -> list[tuple[int, bytes]]:
        if coinbase_mode == "custom":
            if not custom_outputs:
                raise ValueError("custom_outputs required when coinbase_mode='custom'")
            return list(custom_outputs)
        if coinbase_mode == "honest":
            outs = [(self.config.reward_sats, worker_spk)]
            if self.config.include_op_return:
                outs.append((0, DEFAULT_OP_RETURN_SPK))
            return outs
        if coinbase_mode == "attacker":
            alt_spk = DEFAULT_ATTACKER_SPK
            if alt_spk == worker_spk:
                alt_spk = bytes.fromhex("0014" + "11" * 20)
            outs = [(self.config.reward_sats, alt_spk)]
            if self.config.include_op_return:
                outs.append((0, DEFAULT_OP_RETURN_SPK))
            return outs
        if coinbase_mode == "zero_value_user":
            alt_spk = DEFAULT_ATTACKER_SPK
            if alt_spk == worker_spk:
                alt_spk = bytes.fromhex("0014" + "22" * 20)
            outs = [(0, worker_spk), (self.config.reward_sats, alt_spk)]
            if self.config.include_op_return:
                outs.append((0, DEFAULT_OP_RETURN_SPK))
            return outs
        raise ValueError(f"Unsupported coinbase_mode: {coinbase_mode!r}")

    def _create_job_for_session(
        self,
        sess: SessionRecord,
        coinbase_mode: str | None = None,
        clean_jobs: bool = True,
        height: int | None = None,
        outputs: list[tuple[int, bytes]] | None = None,
        ntime_be8: str | None = None,
        merkle_branches_hex: list[str] | None = None,
        nbits_be8: str | None = None,
    ) -> JobRecord:
        mode = coinbase_mode or self.config.coinbase_mode
        blk_height = self.config.height if height is None else height
        worker_spk = sess.worker_spk or DEFAULT_ATTACKER_SPK
        resolved_outputs = self._build_outputs(
            worker_spk,
            mode,
            outputs if outputs is not None else self.config.custom_outputs,
        )
        en1_len = len(bytes.fromhex(sess.extranonce1_hex))
        cb1, cb2 = build_coinbase_parts(
            height=blk_height,
            extranonce1_len=en1_len,
            extranonce2_len=sess.extranonce2_size,
            outputs=resolved_outputs,
            pool_tag=self.config.pool_tag,
        )
        with self._cond:
            seq = self._next_job_seq
            self._next_job_seq += 1
            if clean_jobs:
                for old in sess.jobs_sent.values():
                    old.stale = True
            job_id = f"job{seq:04x}"
            nt = ntime_be8 or self.config.ntime_be8 or f"{int(time.time()):08x}"
            branches = (
                list(merkle_branches_hex)
                if merkle_branches_hex is not None
                else list(self.config.merkle_branches_hex)
            )
            job = JobRecord(
                job_id=job_id,
                coinb1_hex=cb1.hex(),
                coinb2_hex=cb2.hex(),
                merkle_branches_hex=branches,
                version_be8=self.config.version_be8,
                prevhash_stratum_hex=self.config.prevhash_stratum_hex,
                nbits_be8=nbits_be8 or self.config.nbits_be8,
                ntime_be8=nt,
                clean_jobs=clean_jobs,
                difficulty=sess.pending_difficulty,
                coinbase_mode=mode,
                height=blk_height,
                stale=False,
            )
            sess.jobs_sent[job_id] = job
            self._cond.notify_all()
        return job

    def _send_notify(self, sess: SessionRecord, job: JobRecord) -> None:
        self._send_json(
            sess,
            {
                "id": None,
                "method": "mining.notify",
                "params": [
                    job.job_id,
                    job.prevhash_stratum_hex,
                    job.coinb1_hex,
                    job.coinb2_hex,
                    job.merkle_branches_hex,
                    job.version_be8,
                    job.nbits_be8,
                    job.ntime_be8,
                    job.clean_jobs,
                ],
            },
        )

    def push_difficulty(self, new_diff: float) -> None:
        with self._cond:
            targets = [s for s in self._sessions if s.state == "AUTHORIZED"]
            for s in targets:
                s.pending_difficulty = float(new_diff)
        for s in targets:
            self._send_json(
                s,
                {"id": None, "method": "mining.set_difficulty", "params": [float(new_diff)]},
            )
        with self._cond:
            self._cond.notify_all()

    def push_job(
        self,
        coinbase_mode: str = "honest",
        clean_jobs: bool = True,
        height: int | None = None,
        outputs: list[tuple[int, bytes]] | None = None,
        ntime_be8: str | None = None,
        merkle_branches_hex: list[str] | None = None,
        nbits_be8: str | None = None,
    ) -> dict[int, JobRecord]:
        with self._cond:
            targets = [s for s in self._sessions if s.state == "AUTHORIZED"]
        pushed: dict[int, JobRecord] = {}
        for s in targets:
            job = self._create_job_for_session(
                s,
                coinbase_mode=coinbase_mode,
                clean_jobs=clean_jobs,
                height=height,
                outputs=outputs,
                ntime_be8=ntime_be8,
                merkle_branches_hex=merkle_branches_hex,
                nbits_be8=nbits_be8,
            )
            self._send_notify(s, job)
            pushed[s.session_id] = job
        return pushed

    def wait_for_authorized(self, timeout: float = 10.0) -> SessionRecord:
        deadline = time.monotonic() + timeout
        with self._cond:
            while time.monotonic() < deadline:
                for s in self._sessions:
                    if s.state == "AUTHORIZED":
                        return s
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._cond.wait(timeout=min(rem, 0.2))
        raise TimeoutError(f"FakeStratumServer: no authorized session within {timeout}s")

    def wait_for_shares(self, min_accepted: int = 1, timeout: float = 15.0) -> list[SubmissionRecord]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while time.monotonic() < deadline:
                accepted = [
                    sub
                    for s in self._sessions
                    for sub in s.submissions
                    if sub.accepted
                ]
                if len(accepted) >= min_accepted:
                    return accepted
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._cond.wait(timeout=min(rem, 0.2))
        raise TimeoutError(
            f"FakeStratumServer: expected >= {min_accepted} accepted shares within {timeout}s"
        )

    def wait_for_submission_attempt(
        self, min_total: int = 1, timeout: float = 15.0
    ) -> list[SubmissionRecord]:
        deadline = time.monotonic() + timeout
        with self._cond:
            while time.monotonic() < deadline:
                all_subs = [sub for s in self._sessions for sub in s.submissions]
                if len(all_subs) >= min_total:
                    return all_subs
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                self._cond.wait(timeout=min(rem, 0.2))
        raise TimeoutError(
            f"FakeStratumServer: expected >= {min_total} submission attempts within {timeout}s"
        )

    def _client_loop(self, sess: SessionRecord, conn: socket.socket) -> None:
        conn.settimeout(0.25)
        buf = bytearray()
        try:
            while not self._stop_event.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf.extend(chunk)
                while True:
                    nl = buf.find(b"\n")
                    if nl == -1:
                        break
                    raw_line = bytes(buf[:nl]).rstrip(b"\r")
                    del buf[: nl + 1]
                    if not raw_line.strip():
                        continue
                    try:
                        msg = json.loads(raw_line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        self._send_json(sess, {"id": None, "error": [20, "Invalid JSON", None], "result": None})
                        continue
                    if isinstance(msg, dict):
                        self._handle_message(sess, msg)
        finally:
            with self._cond:
                sess.state = "CLOSED"
                self._cond.notify_all()
            try:
                conn.close()
            except OSError:
                pass

    def _handle_message(self, sess: SessionRecord, msg: dict[str, Any]) -> None:
        req_id = msg.get("id")
        method = msg.get("method")
        params = msg.get("params")
        with self._cond:
            sess.raw_messages.append(msg)
            if isinstance(method, str):
                sess.method_sequence.append(method)

        if method == "mining.subscribe":
            if sess.state != "CONNECTED":
                sess.handshake_order_valid = False
                sess.handshake_errors.append("mining.subscribe out of order")
            self._send_json(
                sess,
                {
                    "id": req_id,
                    "error": None,
                    "result": [
                        [["mining.notify", sess.extranonce1_hex]],
                        sess.extranonce1_hex,
                        sess.extranonce2_size,
                    ],
                },
            )
            with self._cond:
                sess.state = "SUBSCRIBED"
                self._cond.notify_all()
            return

        if method == "mining.suggest_difficulty":
            if sess.state != "SUBSCRIBED":
                sess.handshake_order_valid = False
                sess.handshake_errors.append(f"mining.suggest_difficulty in state {sess.state}")
            if (
                isinstance(params, list)
                and len(params) >= 1
                and isinstance(params[0], (int, float))
                and not isinstance(params[0], bool)
                and math.isfinite(params[0])
                and params[0] > 0
            ):
                sugg = float(params[0])
                sess.suggested_difficulty = sugg
                eff = (
                    float(self.config.forced_difficulty)
                    if self.config.forced_difficulty is not None
                    else sugg
                )
                sess.pending_difficulty = eff
                # CRITICAL public-pool.io behavior: NO RPC reply for req_id; push set_difficulty!
                self._send_json(
                    sess,
                    {"id": None, "method": "mining.set_difficulty", "params": [eff]},
                )
                sess.set_difficulty_sent = True
            with self._cond:
                self._cond.notify_all()
            return

        if method == "mining.authorize":
            if sess.state != "SUBSCRIBED":
                sess.handshake_order_valid = False
                sess.handshake_errors.append(
                    f"mining.authorize in state {sess.state} (expected SUBSCRIBED)"
                )
                self._send_json(
                    sess,
                    {"id": req_id, "error": [25, "Not subscribed", None], "result": False},
                )
                return
            if sess.method_sequence[:3] != [
                "mining.subscribe",
                "mining.suggest_difficulty",
                "mining.authorize",
            ]:
                sess.handshake_order_valid = False
                sess.handshake_errors.append(
                    f"unexpected handshake sequence: {sess.method_sequence[:4]}"
                )
            if self.config.reject_authorize:
                self._send_json(
                    sess,
                    {"id": req_id, "error": [24, "Unauthorized worker", None], "result": False},
                )
                return

            if (
                not isinstance(params, list)
                or len(params) != 2
                or not isinstance(params[0], str)
                or not isinstance(params[1], str)
            ):
                self._send_json(
                    sess,
                    {"id": req_id, "error": [24, "Unauthorized worker", None], "result": False},
                )
                return

            worker_full = params[0]
            if self.config.strict_worker_bech32:
                parts = worker_full.split(".", 1)
                if len(parts) != 2 or not parts[1]:
                    self._send_json(
                        sess,
                        {"id": req_id, "error": [24, "Unauthorized worker", None], "result": False},
                    )
                    return
                addr, label = parts
                try:
                    spk = address_to_script_pubkey(addr)
                except ValueError:
                    self._send_json(
                        sess,
                        {"id": req_id, "error": [24, "Invalid bc1q address", None], "result": False},
                    )
                    return
                sess.worker_address = addr
                sess.worker_label = label
                sess.worker_spk = spk
            else:
                sess.worker_address = worker_full.split(".", 1)[0]
                sess.worker_label = worker_full.split(".", 1)[1] if "." in worker_full else ""
                sess.worker_spk = DEFAULT_ATTACKER_SPK

            sess.worker_name = worker_full
            self._send_json(sess, {"id": req_id, "error": None, "result": True})
            with self._cond:
                sess.state = "AUTHORIZED"
                self._cond.notify_all()

            if not sess.set_difficulty_sent:
                self._send_json(
                    sess,
                    {
                        "id": None,
                        "method": "mining.set_difficulty",
                        "params": [sess.pending_difficulty],
                    },
                )
                sess.set_difficulty_sent = True

            job = self._create_job_for_session(sess, clean_jobs=True)
            self._send_notify(sess, job)
            return

        if method == "mining.submit":
            self._handle_submit(sess, req_id, params)
            return

        if req_id is not None:
            self._send_json(
                sess,
                {"id": req_id, "error": [20, f"Unknown method {method}", None], "result": None},
            )

    def _record_and_reply_submit(
        self,
        sess: SessionRecord,
        req_id: Any,
        worker_name: str,
        job_id: str,
        en2_hex: str,
        ntime_be8: str,
        nonce_be8: str,
        accepted: bool,
        error_code: int | None = None,
        error_msg: str | None = None,
        achieved_diff: float | None = None,
        hash_be_hex: str | None = None,
    ) -> None:
        rec = SubmissionRecord(
            session_id=sess.session_id,
            worker_name=worker_name,
            job_id=job_id,
            extranonce1_hex=sess.extranonce1_hex,
            extranonce2_hex=en2_hex,
            ntime_be8=ntime_be8,
            nonce_be8=nonce_be8,
            accepted=accepted,
            error_code=error_code,
            error_message=error_msg,
            achieved_difficulty=achieved_diff,
            hash_be_hex=hash_be_hex,
            timestamp=time.time(),
        )
        with self._cond:
            sess.submissions.append(rec)
            self._cond.notify_all()

        if accepted:
            self._send_json(sess, {"id": req_id, "error": None, "result": True})
        else:
            self._send_json(
                sess,
                {"id": req_id, "error": [error_code or 20, error_msg or "Rejected", None], "result": False},
            )

    def _handle_submit(self, sess: SessionRecord, req_id: Any, params: Any) -> None:
        if sess.state != "AUTHORIZED":
            self._record_and_reply_submit(
                sess, req_id, "", "", "", "", "", False, 24, "Unauthorized worker"
            )
            return
        if not isinstance(params, list) or len(params) != 5 or not all(isinstance(x, str) for x in params):
            self._record_and_reply_submit(
                sess, req_id, "", "", "", "", "", False, 20, "Malformed submit params"
            )
            return

        worker_name, job_id, en2_hex, ntime_be8, nonce_be8 = params
        if worker_name != sess.worker_name:
            self._record_and_reply_submit(
                sess, req_id, worker_name, job_id, en2_hex, ntime_be8, nonce_be8, False, 24, "Worker mismatch"
            )
            return

        job = sess.jobs_sent.get(job_id)
        if job is None:
            self._record_and_reply_submit(
                sess, req_id, worker_name, job_id, en2_hex, ntime_be8, nonce_be8, False, 21, "Job not found"
            )
            return
        if job.stale:
            self._record_and_reply_submit(
                sess, req_id, worker_name, job_id, en2_hex, ntime_be8, nonce_be8, False, 21, "Stale job"
            )
            return

        if len(en2_hex) != sess.extranonce2_size * 2 or not HEX_LOWER_RE.match(en2_hex):
            self._record_and_reply_submit(
                sess, req_id, worker_name, job_id, en2_hex, ntime_be8, nonce_be8, False, 20, "Invalid extranonce2"
            )
            return
        if len(ntime_be8) != 8 or not HEX_LOWER_RE.match(ntime_be8):
            self._record_and_reply_submit(
                sess, req_id, worker_name, job_id, en2_hex, ntime_be8, nonce_be8, False, 20, "Invalid ntime"
            )
            return
        job_nt = int(job.ntime_be8, 16)
        sub_nt = int(ntime_be8, 16)
        if not (job_nt <= sub_nt <= job_nt + self.config.allow_ntime_roll_secs):
            self._record_and_reply_submit(
                sess, req_id, worker_name, job_id, en2_hex, ntime_be8, nonce_be8, False, 20, "Invalid ntime range"
            )
            return
        if len(nonce_be8) != 8 or not HEX_LOWER_RE.match(nonce_be8):
            self._record_and_reply_submit(
                sess, req_id, worker_name, job_id, en2_hex, ntime_be8, nonce_be8, False, 20, "Invalid nonce"
            )
            return

        share_key = (job_id, en2_hex, ntime_be8, nonce_be8)
        if share_key in sess.seen_shares:
            self._record_and_reply_submit(
                sess, req_id, worker_name, job_id, en2_hex, ntime_be8, nonce_be8, False, 22, "Duplicate share"
            )
            return
        sess.seen_shares.add(share_key)

        res = verify_pow_share(
            job,
            sess.extranonce1_hex,
            en2_hex,
            ntime_be8,
            nonce_be8,
            job.difficulty,
        )
        if self.config.force_reject_shares:
            self._record_and_reply_submit(
                sess,
                req_id,
                worker_name,
                job_id,
                en2_hex,
                ntime_be8,
                nonce_be8,
                False,
                23,
                "Forced share rejection",
                res.achieved_difficulty,
                res.hash_be_hex,
            )
            return

        if not res.meets_target:
            self._record_and_reply_submit(
                sess,
                req_id,
                worker_name,
                job_id,
                en2_hex,
                ntime_be8,
                nonce_be8,
                False,
                23,
                "Low difficulty share",
                res.achieved_difficulty,
                res.hash_be_hex,
            )
            return

        self._record_and_reply_submit(
            sess,
            req_id,
            worker_name,
            job_id,
            en2_hex,
            ntime_be8,
            nonce_be8,
            True,
            None,
            None,
            res.achieved_difficulty,
            res.hash_be_hex,
        )


def run_synthetic_client_self_test() -> None:
    """Exercise FakeStratumServer end-to-end with a synthetic Python miner client."""
    cfg = FakeStratumConfig(forced_difficulty=0.0001, ntime_be8="67428400")
    port_used = 0
    with FakeStratumServer(cfg) as srv:
        port_used = srv.port
        sock = socket.create_connection(("127.0.0.1", port_used), timeout=5.0)
        try:
            f = sock.makefile("r", encoding="utf-8", newline="\n")

            def send_rpc(obj: dict[str, Any]) -> None:
                sock.sendall((json.dumps(obj) + "\n").encode("utf-8"))

            def recv_rpc() -> dict[str, Any]:
                line = f.readline()
                assert line, "unexpected EOF from FakeStratumServer"
                return json.loads(line)

            # 1. subscribe
            send_rpc({"id": 1, "method": "mining.subscribe", "params": ["test-miner/1.0"]})
            r1 = recv_rpc()
            assert r1["id"] == 1 and r1["error"] is None
            en1_hex = r1["result"][1]
            en2_size = r1["result"][2]
            assert en2_size == 8

            # 2. suggest_difficulty (MUST NOT reply for id:2; pushes set_difficulty)
            send_rpc({"id": 2, "method": "mining.suggest_difficulty", "params": [2]})
            r2 = recv_rpc()
            assert r2.get("id") is None and r2.get("method") == "mining.set_difficulty"
            assert abs(float(r2["params"][0]) - 0.0001) < 1e-12

            # 3. authorize -> result:true + mining.notify
            worker = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.rig1"
            send_rpc({"id": 3, "method": "mining.authorize", "params": [worker, "x"]})
            r3 = recv_rpc()
            assert r3["id"] == 3 and r3["result"] is True
            notify = recv_rpc()
            assert notify["method"] == "mining.notify"
            job_id, prevhash, cb1, cb2, branches, ver, nbits, ntime, clean = notify["params"]
            assert clean is True and len(branches) == 2

            # 4. Brute-force valid nonce for d=0.0001 (~429k expected attempts)
            en2_hex = "00" * en2_size
            job_dict = {
                "coinb1_hex": cb1,
                "coinb2_hex": cb2,
                "merkle_branches_hex": branches,
                "version_be8": ver,
                "prevhash_stratum_hex": prevhash,
                "nbits_be8": nbits,
            }
            _, _, merkle_root = reconstruct_coinbase_and_merkle(cb1, en1_hex, en2_hex, cb2, branches)
            hdr_prefix76 = reconstruct_header_80b(ver, prevhash, merkle_root, ntime, nbits, "00000000")[:76]
            target_int = int.from_bytes(difficulty_to_target_le(0.0001), "little")
            found_nonce: str | None = None
            for nonce in range(2_000_000):
                h_le = sha256d(hdr_prefix76 + nonce.to_bytes(4, "little"))
                if int.from_bytes(h_le, "little") <= target_int:
                    n_hex = f"{nonce:08x}"
                    res = verify_pow_share(job_dict, en1_hex, en2_hex, ntime, n_hex, 0.0001)
                    if res.meets_target:
                        found_nonce = n_hex
                        break
            assert found_nonce is not None, "failed to find synthetic share in 2M nonces"

            # 5. Valid submit
            send_rpc(
                {
                    "id": 4,
                    "method": "mining.submit",
                    "params": [worker, job_id, en2_hex, ntime, found_nonce],
                }
            )
            r4 = recv_rpc()
            assert r4["id"] == 4 and r4["result"] is True and r4["error"] is None

            # 6. Duplicate share rejection [22]
            send_rpc(
                {
                    "id": 5,
                    "method": "mining.submit",
                    "params": [worker, job_id, en2_hex, ntime, found_nonce],
                }
            )
            r5 = recv_rpc()
            assert r5["id"] == 5 and r5["result"] is False and r5["error"][0] == 22

            # 7. clean_jobs=True makes old job stale [21]
            srv.push_job(coinbase_mode="honest", clean_jobs=True)
            notify2 = recv_rpc()
            assert notify2["method"] == "mining.notify" and notify2["params"][0] != job_id
            send_rpc(
                {
                    "id": 6,
                    "method": "mining.submit",
                    "params": [worker, job_id, en2_hex, ntime, f"{int(found_nonce, 16) + 1:08x}"],
                }
            )
            r6 = recv_rpc()
            assert r6["id"] == 6 and r6["result"] is False and r6["error"][0] == 21
        finally:
            sock.close()

    # Ensure listening socket is closed after context exit
    check = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        check.settimeout(0.3)
        try:
            check.connect(("127.0.0.1", port_used))
            raise AssertionError("FakeStratumServer port still accepting connections after stop()")
        except OSError:
            pass
    finally:
        check.close()
