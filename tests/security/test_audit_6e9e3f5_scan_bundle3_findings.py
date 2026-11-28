"""Regression tests for Scan-Bundle-3 / Report-9 security audit (revision 6e9e3f5, 6 findings).

Covers all 6 reportable findings:
1. [MEDIUM] live-aggression-effective-risk-confirmation: durable LIVE high-risk provenance & inherited ceiling binding.
2. [MEDIUM] treasury-submitted-withdrawal-finality-dead-end: nonterminal ACH_SUBMITTED reconcilable to SETTLED or NOT_EXECUTED; settled_at NULL until SETTLED.
3. [MEDIUM] treasury-reconciliation-not-operable-from-cockpit: owner-only RECONCILE_CONVERSION / RECONCILE_WITHDRAWAL with epoch guards & device 403.
4. [MEDIUM] treasury-provider-transaction-id-replay: rail/provider-qualified unique withdrawal provider_tx_key, collision fail-closed, cross-rail isolation.
5. [MEDIUM] device-explainer-shared-model-budget: partitioned device budget, pre-reservation rate/concurrency caps, usage telemetry & targeted device revocation.
6. [LOW]    device-sse-global-slot-starvation: owner-reserved SSE slots, max 1 stream per device, owner preemption of oldest device stream, prompt revocation release.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import http.client
import json
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from typing import Any, Mapping

from cas_forex_revamp.composition.autonomous_trader import AutonomousAiTrader
from cas_forex_revamp.composition.live_cockpit_server import (
    LoopbackCockpitServer,
    build_aggression_high_risk_confirmation,
)
from cas_forex_revamp.operator.model import DurableModelExecutionGate
from cas_forex_revamp.treasury.profit_sweep import (
    CONVERSION_STATUS_CONFIRMED,
    CONVERSION_STATUS_OUTCOME_UNKNOWN,
    OfframpSecurityError,
    ProfitSweepVault,
    RAIL_COINBASE_ACH,
    RAIL_KRAKEN_ACH,
    WITHDRAWAL_STATUS_NOT_STARTED,
    WITHDRAWAL_STATUS_OUTCOME_UNKNOWN,
    WITHDRAWAL_STATUS_SUBMITTED,
)
from cas_forex_revamp.valve.aggression_dial import (
    AggressionDialStore,
    HIGH_RISK_MIN_BPS,
    HighRiskConfirmationRequiredError,
    resolve_live_effective_caps,
)
from cas_forex_revamp.valve.daily_quota import DailyQuotaGovernanceStore
from cas_forex_revamp.valve.tks_meta_valve_controller import PeakEquityStore, load_default_forex_valve_gate
from cas_forex_revamp.composition.state_store import OwnerRecoveryVerifier

REPO_ROOT = Path(__file__).resolve().parents[2]
D = Decimal
T0 = datetime(2026, 11, 28, 16, 0, 0, tzinfo=timezone.utc)


def _http_json(
    port: int,
    method: str,
    path: str,
    *,
    headers: Mapping[str, str] | None = None,
    body_obj: Any = None,
    timeout: float = 5.0,
) -> tuple[int, Any]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        hdrs = {"Host": f"127.0.0.1:{port}"}
        if headers:
            hdrs.update(headers)
        raw_body: bytes | None = None
        if body_obj is not None:
            raw_body = json.dumps(body_obj).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
            hdrs["Origin"] = f"http://127.0.0.1:{port}"
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            doc = json.loads(raw) if raw.strip() else None
        except json.JSONDecodeError:
            doc = raw
        return resp.status, doc
    finally:
        conn.close()


def _pair_device(srv: LoopbackCockpitServer) -> tuple[str, str]:
    st_c, doc_c = _http_json(srv.bound_port, "POST", "/api/pair-code", headers=srv.auth_headers(), body_obj={})
    if st_c != 200:
        raise RuntimeError(f"pair-code failed: {st_c} {doc_c}")
    st_x, doc_x = _http_json(
        srv.bound_port,
        "POST",
        "/api/pair-exchange",
        body_obj={"pair_code": doc_c["pair_code"]},
    )
    if st_x != 200:
        raise RuntimeError(f"pair-exchange failed: {st_x} {doc_x}")
    tok = str(doc_x["session_token"])
    import hashlib
    dev_id = hashlib.sha256(tok.encode("utf-8")).hexdigest()[:16]
    return tok, dev_id


class _FakeCoinbaseClient:
    def __init__(self, *, tx_prefix: str = "cb-tx", dest: str = "pm-owner-bank-1", fail_withdraw: bool = False) -> None:
        self.tx_prefix = tx_prefix
        self.dest = dest
        self.fail_withdraw = fail_withdraw
        self.withdraw_calls = 0
        self.next_tx_override: str | None = None
        self.next_status_override: str | None = None

    @property
    def linked_bank_account_id(self) -> str:
        return self.dest

    @property
    def destination_bank_id(self) -> str:
        return self.dest

    @property
    def payment_method_id(self) -> str:
        return self.dest

    def withdraw_usd_to_linked_bank_ach(self, *, amount_usd: Decimal, client_reference_id: str) -> dict[str, Any]:
        self.withdraw_calls += 1
        if self.fail_withdraw:
            raise TimeoutError("simulated timeout after submit")
        tx = self.next_tx_override or f"{self.tx_prefix}-{self.withdraw_calls}"
        out: dict[str, Any] = {
            "id": tx,
            "client_reference_id": client_reference_id,
            "payment_method_id": self.dest,
            "amount_usd": str(amount_usd),
        }
        if self.next_status_override is not None:
            out["status"] = self.next_status_override
        return out


class _FakeKrakenClient:
    def __init__(self, *, tx_override: str = "SHARED-REF-42", dest: str = "krk-owner-bank-1") -> None:
        self.tx_override = tx_override
        self.dest = dest
        self.withdraw_calls = 0

    @property
    def linked_bank_account_id(self) -> str:
        return self.dest

    @property
    def destination_bank_id(self) -> str:
        return self.dest

    @property
    def withdrawal_key(self) -> str:
        return self.dest

    def withdraw_usd_to_linked_bank_ach(self, *, amount_usd: Decimal, client_reference_id: str) -> dict[str, Any]:
        self.withdraw_calls += 1
        return {
            "refid": self.tx_override,
            "client_reference_id": client_reference_id,
            "key": self.dest,
            "amount_usd": str(amount_usd),
        }


class _StubExplainerRegistry:
    def __init__(self, *, block_ev: threading.Event | None = None, entered_ev: threading.Event | None = None) -> None:
        self.active_model_id = "gemini-4-neon"
        self.fast_scout_enabled = False
        self._explainer_model_slug = "gemini-4-neon"
        self._explainer_tts_model_slug = "gemini-2.5-flash-preview-tts"
        self.ask_calls = 0
        self.tts_calls = 0
        self.block_ev = block_ev
        self.entered_ev = entered_ev

    def catalog_snapshot(self) -> dict[str, Any]:
        return {"schema": "cas-forex.ai-models/1", "active_model_id": self.active_model_id, "models": []}

    def answer_explainer_question(
        self,
        *,
        question: str,
        context_summary: Mapping[str, Any],
        audio_base64: str | None = None,
        audio_mime_type: str | None = None,
        execution_gate: Any = None,
        epoch_guard: Any = None,
    ) -> dict[str, Any]:
        if self.entered_ev is not None:
            self.entered_ev.set()
        if self.block_ev is not None:
            self.block_ev.wait(timeout=3.0)
        if execution_gate is not None:
            res = execution_gate.reserve_attempt(
                route_kind="explainer",
                model_id=self._explainer_model_slug,
                request_id=f"ask-{self.ask_calls + 1}",
                attempt_number=1,
                input_chars_or_tokens=len(question),
                max_output_tokens=256,
            )
            execution_gate.settle_attempt(
                res["reservation_id"],
                outcome="CONFIRMED_USAGE",
                input_tokens=64,
                output_tokens=64,
            )
        self.ask_calls += 1
        return {
            "schema": "cas-forex.explainer/1",
            "answer": f"ok:{question[:20]}",
            "model_id": self._explainer_model_slug,
        }

    def synthesize_explainer_speech(
        self,
        text: str,
        *,
        voice_name: str = "Kore",
        execution_gate: Any = None,
        epoch_guard: Any = None,
    ) -> dict[str, Any]:
        if execution_gate is not None:
            res = execution_gate.reserve_attempt(
                route_kind="tts",
                model_id=self._explainer_tts_model_slug,
                request_id=f"tts-{self.tts_calls + 1}",
                attempt_number=1,
                input_chars_or_tokens=len(text),
                max_output_tokens=256,
            )
            execution_gate.settle_attempt(
                res["reservation_id"],
                outcome="CONFIRMED_USAGE",
                input_tokens=32,
                output_tokens=32,
            )
        self.tts_calls += 1
        return {
            "schema": "cas-forex.explainer-tts/1",
            "ok": True,
            "voice_name": voice_name,
            "audio_base64": "AAAA",
            "mime_type": "audio/pcm",
        }


# ==============================================================================
# FINDING 1: LIVE aggression effective-risk confirmation & durable provenance
# ==============================================================================
class TestFinding01LiveAggressionEffectiveRiskConfirmation(unittest.TestCase):
    def test_fresh_live_state_clamped_below_80_and_inherited_ceiling_requires_bound_confirm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dial = AggressionDialStore(root / "dial.sqlite3")

            # 1. Fresh clean state in DEMO boosts to 95 in STRONG_TREND,
            #    but in LIVE mode WITHOUT durable confirmation provenance it MUST clamp <= 79 bps!
            demo_snap = dial.snapshot(regime="STRONG_TREND", live_mode=False)
            self.assertEqual(demo_snap["effective_risk_bps"], 95)
            live_snap = dial.snapshot(regime="STRONG_TREND", live_mode=True)
            self.assertFalse(live_snap["live_high_risk_confirmed"])
            self.assertLess(live_snap["effective_risk_bps"], HIGH_RISK_MIN_BPS)
            self.assertEqual(live_snap["effective_risk_bps"], 79)

            # 2. Direct store call: setting 20 bps in LIVE while inherited ceiling=100 & AI ON fails closed
            with self.assertRaises(HighRiskConfirmationRequiredError):
                dial.set_master_risk_bps(20, live_mode=True, high_risk_confirmed=False)

            # 3. Cockpit API in LIVE mode: 20-bps update omitting ceiling MUST return 409 bound to ceiling=100
            srv = LoopbackCockpitServer(
                repo_root=REPO_ROOT,
                port=0,
                broker_router_reader=lambda: {"execution_mode": "LIVE", "live_trading_armed": True},
                aggression_dial=dial,
            )
            srv.start()
            try:
                st_get, doc_get = _http_json(srv.bound_port, "GET", "/api/aggression-dial", headers=srv.auth_headers())
                self.assertEqual(st_get, 200)
                self.assertTrue(doc_get["live_mode"])
                self.assertFalse(doc_get["live_high_risk_confirmed"])

                st_409, err_409 = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/aggression-dial",
                    headers=srv.auth_headers(),
                    body_obj={"action": "SET_MASTER_RISK_BPS", "risk_bps": 20},
                )
                self.assertEqual(st_409, 409)
                self.assertEqual(err_409["code"], "HIGH_RISK_CONFIRMATION_REQUIRED")
                self.assertEqual(err_409["required_confirmation"]["target_bps"], 20)
                self.assertEqual(err_409["required_confirmation"]["ai_ceiling_bps"], 100)

                # Confirmation omitting ceiling=100 MUST be rejected
                _, bad_phrase = build_aggression_high_risk_confirmation(
                    dial.scope_id,
                    "SET_MASTER_RISK_BPS",
                    target_bps=20,
                )
                st_bad, _ = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/aggression-dial",
                    headers=srv.auth_headers(),
                    body_obj={
                        "action": "SET_MASTER_RISK_BPS",
                        "risk_bps": 20,
                        "high_risk_confirmed": True,
                        "confirmation_phrase": bad_phrase,
                    },
                )
                self.assertEqual(st_bad, 409)

                # Exact confirmation bound to target_bps=20 AND ai_ceiling_bps=100 succeeds and persists provenance
                _, good_phrase = build_aggression_high_risk_confirmation(
                    dial.scope_id,
                    "SET_MASTER_RISK_BPS",
                    target_bps=20,
                    ai_ceiling_bps=100,
                )
                st_ok, ok_doc = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/aggression-dial",
                    headers=srv.auth_headers(),
                    body_obj={
                        "action": "SET_MASTER_RISK_BPS",
                        "risk_bps": 20,
                        "high_risk_confirmed": True,
                        "confirmation_phrase": good_phrase,
                    },
                )
                self.assertEqual(st_ok, 200)
                self.assertTrue(ok_doc["live_high_risk_confirmed"])
                self.assertEqual(ok_doc["live_high_risk_confirmed_ceiling_bps"], 100)

                # Confirmed LIVE state now permits STRONG_TREND boost up to 95/100 (still <= 1.00% constitutional cap)
                snap_conf = dial.snapshot(regime="STRONG_TREND", live_mode=True)
                self.assertEqual(snap_conf["effective_risk_bps"], 95)
                self.assertLessEqual(D(snap_conf["effective_risk_pct"]), D("1.00"))

                # Wrong-scope provenance in SQLite fails closed back to <= 79 bps!
                with closing(sqlite3.connect(str(root / "dial.sqlite3"))) as conn:
                    conn.execute(
                        "UPDATE dial_state SET live_high_risk_confirmed_scope = 'wrong-scope' WHERE scope_id = ?",
                        (dial.scope_id,),
                    )
                    conn.commit()
                snap_tampered = dial.snapshot(regime="STRONG_TREND", live_mode=True)
                self.assertFalse(snap_tampered["live_high_risk_confirmed"])
                self.assertEqual(snap_tampered["effective_risk_bps"], 79)
            finally:
                srv.stop()

    def test_autonomous_trader_sizing_sink_revalidates_live_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dial = AggressionDialStore(root / "dial.sqlite3")

            class _LiveRouterStub:
                execution_mode = "LIVE"
                live_trading_armed = True

            # Verify resolve_live_effective_caps + _resolve_master_dial_summary_unlocked clamp unconfirmed LIVE state
            base_c, ai_c, ceil_c, ok_c = resolve_live_effective_caps(
                60, True, 100,
                live_mode=True,
                confirmed_ceiling_bps=0,
                confirmed_scope="",
                scope_id="default",
                confirmed_at="",
            )
            self.assertFalse(ok_c)
            self.assertEqual(ceil_c, 79)
            self.assertEqual(base_c, 60)
            self.assertTrue(ai_c)

            # Exercise _resolve_master_dial_summary_unlocked in LIVE mode on an unconfirmed dial
            trader = AutonomousAiTrader.__new__(AutonomousAiTrader)
            trader._router = _LiveRouterStub()  # type: ignore[assignment]
            trader._explicit_initial_capital_usd = D("10000.00")
            trader._last_valve_score = "0.75"
            trader._last_regime = "STRONG_TREND"
            raw_unconf = dial.snapshot(regime="STRONG_TREND", live_mode=False)
            summary_live = trader._resolve_master_dial_summary_unlocked(
                regime="STRONG_TREND",
                total_eq=D("10000.00"),
                peak_eq=D("10000.00"),
                quota_snap={"consecutive_losses": 0},
                raw_dial=raw_unconf,
            )
            self.assertIsNotNone(summary_live)
            self.assertFalse(summary_live["live_high_risk_confirmed"])  # type: ignore[index]
            self.assertLess(summary_live["effective_risk_bps"], HIGH_RISK_MIN_BPS)  # type: ignore[index]
            self.assertEqual(summary_live["effective_risk_bps"], 79)  # type: ignore[index]


# ==============================================================================
# FINDINGS 2 & 4: Nonterminal ACH_SUBMITTED reconciliation & provider_tx_id replay
# ==============================================================================
class TestFindings02And04TreasuryFinalityAndReplay(unittest.TestCase):
    def _setup_vault(self, root: Path, profit: Decimal = D("1000.00")) -> tuple[ProfitSweepVault, OwnerRecoveryVerifier]:
        vault = ProfitSweepVault(root / "vault.sqlite3", clock=lambda: T0)
        vault.record_realized_close(
            trade_id="tr-seed-1",
            symbol="EURUSD",
            broker_id="HUGOSWAY_MT5",
            realized_net_usd=profit,
            occurred_at=T0,
        )
        rec = OwnerRecoveryVerifier(db_path=root / "rec.sqlite3", clock=lambda: T0)
        return vault, rec

    def _submit_ach(
        self,
        vault: ProfitSweepVault,
        rec: OwnerRecoveryVerifier,
        *,
        amount: Decimal,
        req_id: str,
        rail: str = RAIL_COINBASE_ACH,
        cb: Any = None,
        krk: Any = None,
        retry_transfer_id: str | None = None,
    ) -> dict[str, Any]:
        prep = vault.prepare_offramp_ach_payout(
            rail=rail,
            amount_usd=amount,
            owner_request_id=req_id,
            reason="owner sweep",
            coinbase_client=cb,
            kraken_client=krk,
            retry_transfer_id=retry_transfer_id,
        )
        tok = rec.mint_token(action_scope="TREASURY_SWEEP", target_ref=prep["intent_sha256"], now=T0)
        return vault.execute_offramp_ach_payout(
            rail=rail,
            amount_usd=amount,
            owner_request_id=req_id,
            reason="owner sweep",
            verifier=rec,
            recovery_token=tok,
            coinbase_client=cb,
            kraken_client=krk,
            retry_transfer_id=retry_transfer_id,
            intent_id=prep["intent_id"],
            intent_sha256=prep["intent_sha256"],
        )

    def test_finding2_ack_is_nonterminal_and_reconciles_to_settled_or_not_executed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault, rec = self._setup_vault(root)
            cb = _FakeCoinbaseClient(tx_prefix="cb-finality")

            # 1. Immediate acknowledgement -> ACH_SUBMITTED, submitted_at set, settled_at MUST be NULL
            ack = self._submit_ach(vault, rec, amount=D("100.00"), req_id="req-f2-1", cb=cb)
            tid = ack["transfer_id"]
            self.assertEqual(ack["status"], "ACH_SUBMITTED")
            self.assertIsNotNone(ack["submitted_at"])
            self.assertIsNone(ack["settled_at"])
            snap_sub = vault.snapshot()
            self.assertEqual(D(snap_sub["confirmed_settled_disbursed_usd"]), D("0.00"))
            self.assertEqual(D(snap_sub["pending_or_unconfirmed_transfers_usd"]), D("100.00"))

            # 2. Reconcile while still PROCESSING -> remains ACH_SUBMITTED, settled_at still NULL
            rec_pend = vault.reconcile_withdrawal_outcome(
                transfer_id=tid,
                exchange_history_checker=lambda q: {
                    "status": "PROCESSING",
                    "provider_tx_id": ack["provider_tx_id"],
                    "client_reference_id": q["idempotency_key"],
                    "destination_bank_id": q["destination_bank_id"],
                    "amount_usd": q["amount_usd"],
                    "currency": "USD",
                    "rail": RAIL_COINBASE_ACH,
                },
            )
            self.assertEqual(rec_pend["status"], "ACH_SUBMITTED")
            self.assertIsNone(rec_pend["settled_at"])

            # 3. Reconcile with terminal SETTLED -> transitions ONCE to SETTLED & sets settled_at
            rec_set = vault.reconcile_withdrawal_outcome(
                transfer_id=tid,
                exchange_history_checker=lambda q: {
                    "status": "SETTLED",
                    "provider_tx_id": ack["provider_tx_id"],
                    "client_reference_id": q["idempotency_key"],
                    "destination_bank_id": q["destination_bank_id"],
                    "amount_usd": q["amount_usd"],
                    "currency": "USD",
                    "rail": RAIL_COINBASE_ACH,
                },
            )
            self.assertEqual(rec_set["status"], "SETTLED")
            self.assertIsNotNone(rec_set["settled_at"])
            snap_set = vault.snapshot()
            self.assertEqual(D(snap_set["confirmed_settled_disbursed_usd"]), D("100.00"))
            self.assertEqual(D(snap_set["pending_or_unconfirmed_transfers_usd"]), D("0.00"))

            # Subsequent reconcile on terminal SETTLED returns ALREADY_SETTLED without invoking history checker
            called = {"n": 0}
            def _boom(_q: Mapping[str, Any]) -> Mapping[str, Any]:
                called["n"] += 1
                raise AssertionError("should not query provider once SETTLED")

            rec_again = vault.reconcile_withdrawal_outcome(transfer_id=tid, exchange_history_checker=_boom)
            self.assertEqual(rec_again["reconciliation_outcome"], "ALREADY_SETTLED")
            self.assertEqual(called["n"], 0)

            # 4. Separate transfer acknowledged, then provider history proves FAILED_NOT_EXECUTED -> safe retry state
            ack2 = self._submit_ach(vault, rec, amount=D("80.00"), req_id="req-f2-2", cb=cb)
            tid2 = ack2["transfer_id"]
            rec_fail = vault.reconcile_withdrawal_outcome(
                transfer_id=tid2,
                exchange_history_checker=lambda q: {
                    "status": "FAILED_NOT_EXECUTED",
                    "history_complete": True,
                    "client_reference_id": q["idempotency_key"],
                    "destination_bank_id": q["destination_bank_id"],
                    "amount_usd": q["amount_usd"],
                },
            )
            self.assertEqual(rec_fail["status"], "RESERVED_PENDING_DISPATCH")
            self.assertEqual(rec_fail["withdrawal_status"], WITHDRAWAL_STATUS_NOT_STARTED)
            self.assertIsNone(rec_fail["provider_tx_id"])
            self.assertIsNone(rec_fail["settled_at"])

            # Clean retry succeeds with new tx ID
            ack2_retry = self._submit_ach(vault, rec, amount=D("80.00"), req_id="req-f2-2b", cb=cb, retry_transfer_id=tid2)
            self.assertEqual(ack2_retry["status"], "ACH_SUBMITTED")
            self.assertTrue(bool(vault.verify_audit_chain()["valid"]))

    def test_finding4_provider_tx_id_replay_blocked_on_ack_and_reconcile_and_cross_rail_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault, rec = self._setup_vault(root)
            cb = _FakeCoinbaseClient(tx_prefix="cb-rep")
            cb.next_tx_override = "SHARED-REF-42"

            # Transfer 1 binds COINBASE_ACH:SHARED-REF-42
            ack1 = self._submit_ach(vault, rec, amount=D("50.00"), req_id="req-f4-1", cb=cb)
            self.assertEqual(ack1["provider_tx_id"], "SHARED-REF-42")

            # Transfer 2 on SAME rail (COINBASE_ACH) returning same provider_tx_id MUST fail closed on ack!
            with self.assertRaises(OfframpSecurityError):
                self._submit_ach(vault, rec, amount=D("50.00"), req_id="req-f4-2", cb=cb)

            with closing(sqlite3.connect(str(root / "vault.sqlite3"))) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute("SELECT transfer_id, status, provider_tx_id, provider_tx_key FROM bank_transfers ORDER BY rowid ASC").fetchall()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["provider_tx_id"], "SHARED-REF-42")
            self.assertEqual(rows[1]["status"], "OUTCOME_UNKNOWN")
            self.assertIsNone(rows[1]["provider_tx_id"])
            self.assertIsNone(rows[1]["provider_tx_key"])

            # Transfer 2 reconciliation returning the colliding COINBASE_ACH tx ID ALSO fails closed!
            tid2 = str(rows[1]["transfer_id"])
            with self.assertRaises(OfframpSecurityError):
                vault.reconcile_withdrawal_outcome(
                    transfer_id=tid2,
                    exchange_history_checker=lambda q: {
                        "status": "SETTLED",
                        "provider_tx_id": "SHARED-REF-42",
                        "client_reference_id": q["idempotency_key"],
                        "destination_bank_id": q["destination_bank_id"],
                        "amount_usd": q["amount_usd"],
                        "currency": "USD",
                        "rail": RAIL_COINBASE_ACH,
                    },
                )
            with closing(sqlite3.connect(str(root / "vault.sqlite3"))) as conn:
                r2 = conn.execute("SELECT status, provider_tx_id FROM bank_transfers WHERE transfer_id = ?", (tid2,)).fetchone()
            self.assertEqual(r2[0], "OUTCOME_UNKNOWN")
            self.assertIsNone(r2[1])

            # Transfer 3 on DISTINCT provider namespace (KRAKEN_ACH) with equal textual ID "SHARED-REF-42" MUST NOT falsely collide!
            krk = _FakeKrakenClient(tx_override="SHARED-REF-42")
            ack3 = self._submit_ach(vault, rec, amount=D("50.00"), req_id="req-f4-3", rail=RAIL_KRAKEN_ACH, krk=krk)
            self.assertEqual(ack3["status"], "ACH_SUBMITTED")
            self.assertEqual(ack3["provider_tx_id"], "SHARED-REF-42")
            self.assertTrue(bool(vault.verify_audit_chain()["valid"]))


# ==============================================================================
# FINDING 3: Owner-only cockpit reconciliation + epoch rotation abort + device 403
# ==============================================================================
class TestFinding03CockpitTreasuryReconciliation(unittest.TestCase):
    def test_cockpit_owner_reconciles_unknown_withdrawal_and_device_403_and_epoch_rotation_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vault = ProfitSweepVault(root / "vault.sqlite3", clock=lambda: T0)
            vault.record_realized_close(
                trade_id="tr-c3-1",
                symbol="EURUSD",
                broker_id="HUGOSWAY_MT5",
                realized_net_usd=D("600.00"),
                occurred_at=T0,
            )
            rec = OwnerRecoveryVerifier(db_path=root / "rec_c3.sqlite3", clock=lambda: T0)
            cb_fail = _FakeCoinbaseClient(fail_withdraw=True)
            prep = vault.prepare_offramp_ach_payout(
                rail=RAIL_COINBASE_ACH,
                amount_usd=D("90.00"),
                owner_request_id="req-c3-1",
                reason="test timeout",
                coinbase_client=cb_fail,
            )
            tok = rec.mint_token(action_scope="TREASURY_SWEEP", target_ref=prep["intent_sha256"], now=T0)
            with self.assertRaises(TimeoutError):
                vault.execute_offramp_ach_payout(
                    rail=RAIL_COINBASE_ACH,
                    amount_usd=D("90.00"),
                    owner_request_id="req-c3-1",
                    reason="test timeout",
                    verifier=rec,
                    recovery_token=tok,
                    coinbase_client=cb_fail,
                    intent_id=prep["intent_id"],
                    intent_sha256=prep["intent_sha256"],
                )
            tid = prep["transfer_id"]

            mode = {"step": "unresolved"}
            srv_holder: dict[str, LoopbackCockpitServer] = {}

            def _checker(q: Mapping[str, Any]) -> Mapping[str, Any]:
                step = mode["step"]
                if step == "unresolved":
                    return {"status": "NOT_FOUND", "history_complete": False}
                if step == "rotate_mid_lookup":
                    srv_holder["srv"].rotate_auth_token()
                    return {
                        "status": "SETTLED",
                        "provider_tx_id": "cb-stale-epoch-1",
                        "client_reference_id": q["idempotency_key"],
                        "destination_bank_id": q["destination_bank_id"],
                        "amount_usd": q["amount_usd"],
                        "currency": "USD",
                        "rail": RAIL_COINBASE_ACH,
                    }
                return {
                    "status": "SETTLED",
                    "provider_tx_id": "cb-settled-cockpit-1",
                    "client_reference_id": q["idempotency_key"],
                    "destination_bank_id": q["destination_bank_id"],
                    "amount_usd": q["amount_usd"],
                    "currency": "USD",
                    "rail": RAIL_COINBASE_ACH,
                }

            srv = LoopbackCockpitServer(
                repo_root=REPO_ROOT,
                port=0,
                profit_vault=vault,
                owner_recovery=rec,
                treasury_history_checker=_checker,
            )
            srv_holder["srv"] = srv
            srv.start()
            try:
                dev_tok, _ = _pair_device(srv)

                # 1. Paired device CANNOT invoke recovery -> 403
                st_dev, _ = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/treasury-action",
                    headers={"Authorization": f"Bearer {dev_tok}"},
                    body_obj={"action": "RECONCILE_WITHDRAWAL", "transfer_id": tid},
                )
                self.assertEqual(st_dev, 403)

                # 2. Ambiguous history returns 409 UNRESOLVED and keeps transfer frozen
                st_u, doc_u = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/treasury-action",
                    headers=srv.auth_headers(),
                    body_obj={"action": "RECONCILE_WITHDRAWAL", "transfer_id": tid},
                )
                self.assertEqual(st_u, 409)
                self.assertEqual(doc_u["reconciliation_outcome"], "UNRESOLVED")
                self.assertTrue(doc_u["frozen"])

                # 3. Epoch rotation DURING provider lookup aborts stale local transition (401 or severed socket) and stays OUTCOME_UNKNOWN!
                mode["step"] = "rotate_mid_lookup"
                try:
                    st_rot, _ = _http_json(
                        srv.bound_port,
                        "POST",
                        "/api/treasury-action",
                        headers=srv.auth_headers(),
                        body_obj={"action": "RECONCILE_WITHDRAWAL", "transfer_id": tid},
                    )
                    self.assertEqual(st_rot, 401)
                except (http.client.RemoteDisconnected, ConnectionError, OSError):
                    pass
                with closing(sqlite3.connect(str(root / "vault.sqlite3"))) as conn:
                    st_db = conn.execute("SELECT status, provider_tx_id FROM bank_transfers WHERE transfer_id = ?", (tid,)).fetchone()
                self.assertEqual(st_db[0], "OUTCOME_UNKNOWN")
                self.assertIsNone(st_db[1])

                # 4. With fresh rotated owner token and authoritative SETTLED evidence -> 200 SETTLED!
                mode["step"] = "settled"
                st_ok, doc_ok = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/treasury-action",
                    headers=srv.auth_headers(),
                    body_obj={"action": "RECONCILE_WITHDRAWAL", "transfer_id": tid},
                )
                self.assertEqual(st_ok, 200)
                self.assertEqual(doc_ok["status"], "SETTLED")
                self.assertEqual(doc_ok["provider_tx_id"], "cb-settled-cockpit-1")
                self.assertIsNotNone(doc_ok["settled_at"])
            finally:
                srv.stop()


# ==============================================================================
# FINDING 5: Paired-device Explainer budget isolation, concurrency/rate caps & targeted revocation
# ==============================================================================
class TestFinding05DeviceExplainerBudgetIsolation(unittest.TestCase):
    def test_device_quota_exhaustion_preserves_autonomous_budget_and_enforces_concurrency_and_targeted_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            primary_gate = DurableModelExecutionGate(
                db_path=root / "model_gate.sqlite3",
                max_calls_per_day=5,
                max_daily_spend_usd=D("5.00"),
                scope_id="autonomous_main",
                clock=lambda: T0,
            )
            block_ev = threading.Event()
            entered_ev = threading.Event()
            reg = _StubExplainerRegistry(block_ev=block_ev, entered_ev=entered_ev)
            srv = LoopbackCockpitServer(
                repo_root=REPO_ROOT,
                port=0,
                ai_model_registry=reg,
                model_execution_gate=primary_gate,
                device_explainer_max_calls_per_day=2,
                device_explainer_max_daily_spend_usd=D("0.50"),
                device_explainer_rate_limit_per_minute=10,
                device_explainer_max_concurrent=1,
            )
            srv.start()
            try:
                dev1_tok, dev1_id = _pair_device(srv)
                dev2_tok, dev2_id = _pair_device(srv)

                # 1. Concurrency limit (max 1 concurrent call per device BEFORE provider reservation)
                first_res: dict[str, Any] = {}
                def _slow_call() -> None:
                    first_res["st"], first_res["doc"] = _http_json(
                        srv.bound_port,
                        "POST",
                        "/api/explainer-ask",
                        headers={"Authorization": f"Bearer {dev1_tok}"},
                        body_obj={"question": "hold slot"},
                    )

                t1 = threading.Thread(target=_slow_call, daemon=True)
                t1.start()
                self.assertTrue(entered_ev.wait(timeout=2.0))

                st_conc, doc_conc = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/explainer-ask",
                    headers={"Authorization": f"Bearer {dev1_tok}"},
                    body_obj={"question": "concurrent call"},
                )
                self.assertEqual(st_conc, 429)
                self.assertEqual(doc_conc["code"], "DEVICE_CONCURRENCY_LIMIT_EXCEEDED")

                block_ev.set()
                t1.join(timeout=3.0)
                self.assertEqual(first_res.get("st"), 200)

                # 2. Second device call uses device budget #2 -> 200; third call exhausts device budget -> 429
                st_2, _ = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/explainer-tts",
                    headers={"Authorization": f"Bearer {dev1_tok}"},
                    body_obj={"text": "second call"},
                )
                self.assertEqual(st_2, 200)

                st_3, doc_3 = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/explainer-ask",
                    headers={"Authorization": f"Bearer {dev1_tok}"},
                    body_obj={"question": "third call over device cap"},
                )
                self.assertEqual(st_3, 429)
                self.assertEqual(doc_3["code"], "MODEL_BUDGET_EXHAUSTED")

                # 3. Autonomous trader's PRIMARY gate MUST be 100% UNTOUCHED (0 calls spent) and still admit decisions!
                primary_snap = primary_gate.snapshot()
                self.assertEqual(int(primary_snap.get("calls_count", primary_snap.get("calls_today", 0))), 0)
                self.assertEqual(primary_gate.list_reservations(), [])
                admitted = primary_gate.reserve_attempt(
                    route_kind="decision",
                    model_id="gemini-4-neon",
                    request_id="auto-dec-1",
                    attempt_number=1,
                    input_chars_or_tokens=200,
                    max_output_tokens=256,
                )
                self.assertTrue(bool(admitted.get("reservation_id")))

                # 4. Owner metrics expose per-device usage & targeted revocation kills ONLY dev1 (dev2 stays active!)
                st_m, metrics = _http_json(srv.bound_port, "GET", "/api/metrics", headers=srv.auth_headers())
                self.assertEqual(st_m, 200)
                by_did = {item["device_id"]: item for item in metrics["paired_device_usage"]}
                self.assertIn(dev1_id, by_did)
                self.assertEqual(by_did[dev1_id]["calls_accepted"], 2)
                self.assertEqual(by_did[dev1_id]["calls_rejected_concurrency"], 1)
                self.assertEqual(by_did[dev1_id]["calls_rejected_budget"], 1)

                st_rv, rv_doc = _http_json(
                    srv.bound_port,
                    "POST",
                    "/api/pair-revoke",
                    headers=srv.auth_headers(),
                    body_obj={"device_id": dev1_id},
                )
                self.assertEqual(st_rv, 200)
                self.assertEqual(rv_doc["revoked_sessions"], 1)
                self.assertEqual(rv_doc["revoked_device_ids"], [dev1_id])

                # dev1 is now 401; dev2 still works (200)!
                st_d1, _ = _http_json(srv.bound_port, "GET", "/api/auth-session", headers={"Authorization": f"Bearer {dev1_tok}"})
                st_d2, _ = _http_json(srv.bound_port, "GET", "/api/auth-session", headers={"Authorization": f"Bearer {dev2_tok}"})
                self.assertEqual(st_d1, 401)
                self.assertEqual(st_d2, 200)
            finally:
                block_ev.set()
                srv.stop()


# ==============================================================================
# FINDING 6: Principal-partitioned SSE slots, max 1/device, owner preemption, prompt revoke
# ==============================================================================
class TestFinding06DeviceSseSlotIsolation(unittest.TestCase):
    def _open_sse(self, port: int, token: str) -> tuple[int, http.client.HTTPConnection | None]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4.0)
        conn.request(
            "GET",
            "/api/market-events",
            headers={"Host": f"127.0.0.1:{port}", "Authorization": f"Bearer {token}"},
        )
        resp = conn.getresponse()
        if resp.status != 200:
            resp.read()
            conn.close()
            return resp.status, None
        return resp.status, conn

    def test_sse_device_per_session_cap_owner_reservation_preemption_and_revoke_release(self) -> None:
        srv = LoopbackCockpitServer(
            repo_root=REPO_ROOT,
            port=0,
            market_stream_reader=lambda: {"schema": "cas-forex.market-stream/1", "sequence": 1, "markets": []},
            device_sse_max_total=2,
        )
        srv.start()
        open_conns: list[http.client.HTTPConnection] = []
        try:
            dev1_tok, dev1_id = _pair_device(srv)
            dev2_tok, dev2_id = _pair_device(srv)
            dev3_tok, _ = _pair_device(srv)
            owner_tok = srv.auth_headers()["Authorization"].split(" ", 1)[1]

            # 1. Device 1 opens 1 SSE stream -> 200; a 2nd concurrent stream from SAME device -> 429!
            st1, c1 = self._open_sse(srv.bound_port, dev1_tok)
            self.assertEqual(st1, 200)
            if c1 is not None:
                open_conns.append(c1)

            st1_dup, c1_dup = self._open_sse(srv.bound_port, dev1_tok)
            self.assertEqual(st1_dup, 429)
            self.assertIsNone(c1_dup)

            # 2. Device 2 fills device SSE pool (2/2); Device 3 is refused (429), but OWNER STILL SUCCEEDS (200)!
            st2, c2 = self._open_sse(srv.bound_port, dev2_tok)
            self.assertEqual(st2, 200)
            if c2 is not None:
                open_conns.append(c2)

            st3, c3 = self._open_sse(srv.bound_port, dev3_tok)
            self.assertEqual(st3, 429)
            self.assertIsNone(c3)

            st_o1, co1 = self._open_sse(srv.bound_port, owner_tok)
            self.assertEqual(st_o1, 200)
            if co1 is not None:
                open_conns.append(co1)

            st_o2, co2 = self._open_sse(srv.bound_port, owner_tok)
            self.assertEqual(st_o2, 200)
            if co2 is not None:
                open_conns.append(co2)

            # 3. All 4 total slots are now full (2 owner + 2 device).
            #    A 3rd OWNER stream MUST succeed by preempting ONLY the oldest device stream (dev1), never co1/co2!
            st_o3, co3 = self._open_sse(srv.bound_port, owner_tok)
            self.assertEqual(st_o3, 200)
            if co3 is not None:
                open_conns.append(co3)

            with srv._sse_slots_lock:
                self.assertEqual(len(srv._sse_owner_streams), 3)
                self.assertEqual(len(srv._sse_device_streams), 1)
                remaining_dev_ids = [k[:16] for k in srv._sse_device_streams.keys()]
            self.assertEqual(remaining_dev_ids, [dev2_id])

            # 4. Revoking dev2 promptly releases its SSE slot and leaves all 3 owner streams untouched!
            st_rv, rv_doc = _http_json(
                srv.bound_port,
                "POST",
                "/api/pair-revoke",
                headers=srv.auth_headers(),
                body_obj={"device_id": dev2_id},
            )
            self.assertEqual(st_rv, 200)
            self.assertEqual(rv_doc["closed_device_sse_streams"], 1)
            with srv._sse_slots_lock:
                self.assertEqual(len(srv._sse_device_streams), 0)
                self.assertEqual(len(srv._sse_owner_streams), 3)
        finally:
            for c in open_conns:
                try:
                    c.close()
                except OSError as exc_cl:
                    _cl = type(exc_cl).__name__
            srv.stop()


if __name__ == "__main__":
    unittest.main()
