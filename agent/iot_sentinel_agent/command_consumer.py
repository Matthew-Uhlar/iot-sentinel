"""Azure Service Bus 'commands' queue consumer for Phase 7 approval-gated enforcement.

Consumes human-approved apply/undo commands over AMQP-over-WebSockets (TCP 443),
validates every target IP through SubnetGuard, runs the configured DeviceEnforcer
and reports execution results back to POST /api/actions/{id}/result.
"""

from __future__ import annotations

import json
import sys
from typing import Callable

import requests
from pydantic import ValidationError

from iot_sentinel_agent.enforcers.base import (
    DeviceEnforcer,
    EnforcementCommand,
    EnforcementResult,
)
from iot_sentinel_agent.subnet_guard import SubnetViolationError


class CommandConsumerError(RuntimeError):
    """Raised when command queue consumption or callback reporting fails."""


def report_action_result(
    api_url: str,
    api_token: str,
    action_id: int,
    result: EnforcementResult,
    *,
    timeout_seconds: float = 15.0,
    session: requests.Session | None = None,
) -> dict:
    """POST an enforcer execution result back to the Spring Boot platform."""
    if not api_url or not api_url.strip():
        raise CommandConsumerError("PLATFORM_API_URL is required to report action results.")
    if not api_token or not api_token.strip():
        raise CommandConsumerError("AGENT_API_TOKEN is required to report action results.")

    endpoint = f"{api_url.rstrip('/')}/api/actions/{action_id}/result"
    client = session or requests.Session()
    resp = client.post(
        endpoint,
        headers={
            "X-Agent-Token": api_token,
            "Content-Type": "application/json",
        },
        json={
            "operation": result.operation,
            "success": result.success,
            "enforcer": result.enforcer,
            "summary": result.summary,
            "details": result.details,
        },
        timeout=timeout_seconds,
    )
    if resp.status_code >= 400:
        raise CommandConsumerError(
            f"Platform rejected action result for action #{action_id} (HTTP {resp.status_code}): {resp.text[:300]}"
        )
    return resp.json()


def process_command_payload(
    raw_body: str,
    enforcer: DeviceEnforcer,
    *,
    report_fn: Callable[[int, EnforcementResult], None] | None = None,
) -> tuple[str, EnforcementResult | None, str]:
    """Parse, validate, enforce and optionally report a single Service Bus command payload.

    Returns a tuple of (settlement_action, result_or_none, note):
      - ('complete', EnforcementResult, note)
      - ('dead_letter', None, reason)
    """
    try:
        data = json.loads(raw_body)
        command = EnforcementCommand.model_validate(data)
    except (ValueError, ValidationError) as exc:
        return ("dead_letter", None, f"Invalid command schema: {exc}")

    try:
        result = enforcer.execute(command)
    except SubnetViolationError as exc:
        return ("dead_letter", None, f"Subnet guard blocked command: {exc}")

    if report_fn is not None:
        report_fn(command.action_id, result)

    return ("complete", result, result.summary)


def run_command_consumer(
    *,
    connection_string: str,
    queue_name: str,
    enforcer: DeviceEnforcer,
    api_url: str | None = None,
    api_token: str | None = None,
    max_commands: int = 0,
    max_wait_seconds: int = 10,
) -> int:
    """Listen on Azure Service Bus 'commands' queue and execute approved commands."""
    if not connection_string or not connection_string.strip():
        raise CommandConsumerError(
            "AZURE_SERVICEBUS_CONNECTION_STRING is required for --listen-commands."
        )

    from azure.servicebus import ServiceBusClient, TransportType

    def _report(action_id: int, res: EnforcementResult) -> None:
        if api_url and api_token:
            report_action_result(api_url, api_token, action_id, res)

    processed = 0
    with ServiceBusClient.from_connection_string(
        conn_str=connection_string,
        transport_type=TransportType.AmqpOverWebsocket,
    ) as client:
        with client.get_queue_receiver(
            queue_name=queue_name,
            max_wait_time=max_wait_seconds,
        ) as receiver:
            for msg in receiver:
                raw_body = "".join(
                    part.decode("utf-8") if isinstance(part, (bytes, bytearray)) else str(part)
                    for part in msg.body
                )
                settlement, result, note = process_command_payload(
                    raw_body, enforcer, report_fn=_report
                )
                if settlement == "complete":
                    receiver.complete_message(msg)
                    print(
                        f"Executed command ({enforcer.name}): {note}",
                        file=sys.stderr,
                    )
                else:
                    receiver.dead_letter_message(
                        msg,
                        reason="InvalidOrUnsafeCommand",
                        error_description=note[:500],
                    )
                    print(f"Dead-lettered command: {note}", file=sys.stderr)

                processed += 1
                if max_commands > 0 and processed >= max_commands:
                    break
    return processed
