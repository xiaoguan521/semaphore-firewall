FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai

RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-client \
      sshpass \
      tzdata \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY fw-console/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY fw-console/app.py fw-console/db.py fw-console/engine.py fw-console/runner.py fw-console/troubleshoot.py fw-console/verification.py /app/
COPY fw-console/static /app/static
COPY ansible-firewall /app/ansible-firewall
COPY .agents/skills/fw-troubleshoot/SKILL.md /app/.agents/skills/fw-troubleshoot/
COPY .agents/skills/fw-troubleshoot/agents/openai.yaml /app/.agents/skills/fw-troubleshoot/agents/
COPY .agents/skills/fw-troubleshoot/references/*.md /app/.agents/skills/fw-troubleshoot/references/
COPY .agents/skills/fw-troubleshoot/scripts/diagnose* /app/.agents/skills/fw-troubleshoot/scripts/

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/ping', timeout=3)" || exit 1

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
