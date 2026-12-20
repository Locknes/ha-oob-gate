FROM python:3.12-alpine

RUN apk add --no-cache openssl

WORKDIR /app
COPY pyproject.toml README.md ha_sudo_gate.py ./
COPY ha_oob_gate/ ./ha_oob_gate/

RUN pip install --no-cache-dir . \
    && mkdir -p /tmp/ha-sudo \
    && chown 65534:65534 /tmp/ha-sudo

USER 65534:65534
EXPOSE 8443

ENTRYPOINT ["python3", "-m", "ha_oob_gate.cli"]
CMD ["--daemon", "--http-only"]
