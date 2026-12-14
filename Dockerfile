# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependency layer: only re-runs when the manifest changes.
COPY pyproject.toml README.md ./
COPY tenable_sc_mcp/__init__.py tenable_sc_mcp/
RUN pip install --no-cache-dir "mcp>=2.0,<3" "httpx>=0.27" "starlette>=0.41" "uvicorn>=0.32"

COPY tenable_sc_mcp ./tenable_sc_mcp

RUN useradd --create-home --uid 1000 mcp \
 && chown -R mcp:mcp /app
USER mcp

ENV MCP_TRANSPORT=streamable-http \
    MCP_HOST=0.0.0.0 \
    MCP_PORT=8080 \
    LOG_LEVEL=INFO

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('MCP_PORT','8080')+'/health', timeout=4)"

ENTRYPOINT ["python", "-m", "tenable_sc_mcp"]
CMD ["--transport", "streamable-http"]
