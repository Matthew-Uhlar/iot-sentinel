"""Allow running the agent via `python -m iot_sentinel_agent`."""

from iot_sentinel_agent.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
