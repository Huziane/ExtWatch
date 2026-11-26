FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EXTWATCH_DB=/data/extwatch.db

WORKDIR /app

# Copy packaging metadata and source
COPY pyproject.toml README.md ./
COPY extwatch/ ./extwatch/

# Install ExtWatch with dashboard dependencies
RUN pip install --no-cache-dir ".[dashboard]"

# Persist SQLite history database in /data
RUN mkdir -p /data && useradd --create-home --shell /bin/bash extwatch && chown -R extwatch:extwatch /data /app
USER extwatch

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)" || exit 1

CMD ["extwatch", "dashboard", "--host", "0.0.0.0", "--port", "8000", "--db", "/data/extwatch.db"]
