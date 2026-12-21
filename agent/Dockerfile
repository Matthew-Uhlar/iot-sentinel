FROM python:3.12-slim
WORKDIR /app

COPY pyproject.toml requirements.txt README.md ./
COPY iot_sentinel_agent ./iot_sentinel_agent

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir . \
    && useradd --create-home --shell /bin/sh sentinel

USER sentinel
ENV DEMO_MODE=true
ENTRYPOINT ["iot-sentinel-agent"]
CMD ["--demo", "--demo-two-step", "--upload", "--wait-for-platform", "60", "--compact"]
