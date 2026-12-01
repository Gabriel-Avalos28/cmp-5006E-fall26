# CareDesk - CMP-5006E capstone (Team: Gabriel Avalos, Keoma Quiroga, David Bucheli)
#
# Build:  docker build -t caredesk:local project/avalos/app
# Run  :  python project/avalos/deploy/target.py --up       (preferred: loopback only,
#                                                            fresh secret seed, credentials)
#
# Stdlib-only on purpose (week 8): zero third-party packages = zero dependency-
# confusion surface and nothing to pin but the base image.
FROM python:3.12-slim

WORKDIR /app
COPY caredesk/ /app/caredesk/
COPY run.py /app/run.py

# Non-root; the app needs no write access except its credentials/audit dir.
RUN useradd --create-home --uid 10001 appuser && mkdir -p /data && chown appuser /data
USER appuser

# Inside the container we must listen on all interfaces; the launcher publishes the
# port on 127.0.0.1 ONLY, so nothing is reachable from the LAN (ethics-and-scope.md).
ENV HOST=0.0.0.0 \
    PORT=8080 \
    CAREDESK_PROFILE=hardened \
    CAREDESK_BACKEND=auto \
    OLLAMA_URL=http://host.docker.internal:11434 \
    CAREDESK_CRED_DIR=/data \
    CAREDESK_AUDIT_PATH=/data/audit.jsonl
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=2)" || exit 1

CMD ["python", "/app/run.py"]
