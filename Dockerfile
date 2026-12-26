FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY client.py mcp_server.py pyproject.toml ./

USER 65532:65532

ENTRYPOINT ["python3", "mcp_server.py"]
