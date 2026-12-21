"""Offline unit tests for Phase 7 pluggable enforcers and command consumer."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from iot_sentinel_agent.command_consumer import (
    process_command_payload,
    report_action_result,
)
from iot_sentinel_agent.enforcers import (
    AlertOnlyEnforcer,
    EnforcementCommand,
    PiholeEnforcer,
    SimulatedEnforcer,
    create_enforcer,
)
from iot_sentinel_agent.subnet_guard import SubnetGuard, SubnetViolationError


def _sample_command(operation: str = "apply", ip: str = "192.168.1.42") -> EnforcementCommand:
    return EnforcementCommand(
        command_id="cmd-apply-1-abc123",
        action_id=1,
        operation=operation,
        kind="isolate",
        device_id=42,
        ip=ip,
        mac="00:1A:2B:1B:F8:F2",
        hostname="Front-Door-Camera.local",
        approved_by="admin",
        reason="Exposed Telnet port 23 on home camera.",
    )


def test_simulated_enforcer_apply_undo_and_persists_state(tmp_path: Path) -> None:
    guard = SubnetGuard("192.168.1.0/24")
    state_file = tmp_path / "sim_state.json"
    enforcer = SimulatedEnforcer(guard, state_file=state_file)

    apply_res = enforcer.execute(_sample_command("apply"))
    assert apply_res.success is True
    assert apply_res.enforcer == "simulated"
    assert enforcer.is_isolated("192.168.1.42") is True
    assert state_file.exists()

    undo_res = enforcer.execute(_sample_command("undo"))
    assert undo_res.success is True
    assert enforcer.is_isolated("192.168.1.42") is False


def test_enforcer_blocks_out_of_subnet_target_before_execution() -> None:
    guard = SubnetGuard("192.168.1.0/24")
    enforcer = SimulatedEnforcer(guard)

    with pytest.raises(SubnetViolationError):
        enforcer.execute(_sample_command("apply", ip="8.8.8.8"))


def test_alert_only_enforcer_generates_spectrum_manual_steps_for_apply_and_undo() -> None:
    guard = SubnetGuard("192.168.1.0/24")
    enforcer = AlertOnlyEnforcer(guard)

    apply_res = enforcer.execute(_sample_command("apply"))
    assert apply_res.success is True
    assert apply_res.enforcer == "alert_only"
    assert apply_res.details["manual_action_required"] is True
    assert any("Pause Device" in step for step in apply_res.details["steps"])

    undo_res = enforcer.execute(_sample_command("undo"))
    assert undo_res.success is True
    assert any("Unpause Device" in step for step in undo_res.details["steps"])


def test_pihole_enforcer_authenticates_assigns_group_and_undoes_via_api() -> None:
    guard = SubnetGuard("192.168.1.0/24")
    mock_session = MagicMock()

    auth_resp = MagicMock()
    auth_resp.status_code = 200
    auth_resp.json.return_value = {"session": {"sid": "sid-test-123"}}

    put_not_found = MagicMock()
    put_not_found.status_code = 404

    post_ok = MagicMock()
    post_ok.status_code = 201

    put_ok = MagicMock()
    put_ok.status_code = 200

    mock_session.post.side_effect = [auth_resp, post_ok, auth_resp]
    mock_session.put.side_effect = [put_not_found, put_ok]

    enforcer = PiholeEnforcer(
        guard,
        base_url="http://192.168.1.2:8080",
        api_password="test-pihole-password",
        block_group_id=2,
        default_group_id=0,
        session=mock_session,
    )

    apply_res = enforcer.execute(_sample_command("apply"))
    assert apply_res.success is True
    assert apply_res.enforcer == "pihole"
    assert apply_res.details["group_id"] == 2

    undo_res = enforcer.execute(_sample_command("undo"))
    assert undo_res.success is True
    assert undo_res.details["group_id"] == 0


def test_command_consumer_completes_valid_and_dead_letters_unsafe_or_malformed() -> None:
    guard = SubnetGuard("192.168.1.0/24")
    enforcer = create_enforcer("simulated", guard)
    reported = []

    valid_json = _sample_command("apply").model_dump_json()
    settlement, result, _ = process_command_payload(
        valid_json,
        enforcer,
        report_fn=lambda aid, res: reported.append((aid, res)),
    )
    assert settlement == "complete"
    assert result is not None and result.success is True
    assert len(reported) == 1 and reported[0][0] == 1

    # Out-of-subnet command must be dead-lettered and never executed
    outside_json = _sample_command("apply", ip="10.99.99.9").model_dump_json()
    settlement2, result2, reason2 = process_command_payload(outside_json, enforcer)
    assert settlement2 == "dead_letter"
    assert result2 is None
    assert "Subnet guard" in reason2

    # Malformed JSON must be dead-lettered
    settlement3, result3, reason3 = process_command_payload("{bad json", enforcer)
    assert settlement3 == "dead_letter"
    assert result3 is None
    assert "Invalid command schema" in reason3


def test_report_action_result_posts_agent_token_and_payload() -> None:
    guard = SubnetGuard("192.168.1.0/24")
    enforcer = SimulatedEnforcer(guard)
    result = enforcer.execute(_sample_command("apply"))

    mock_session = MagicMock()
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {"id": 1, "status": "completed"}
    mock_session.post.return_value = resp

    body = report_action_result(
        "http://localhost:8080",
        "agent-secret-token",
        1,
        result,
        session=mock_session,
    )
    assert body["status"] == "completed"
    call_kwargs = mock_session.post.call_args.kwargs
    assert call_kwargs["headers"]["X-Agent-Token"] == "agent-secret-token"
    assert call_kwargs["json"]["operation"] == "apply"
    assert call_kwargs["json"]["enforcer"] == "simulated"
