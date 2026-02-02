FROM python:3.11-slim

# -----------------------------
# System settings
# -----------------------------
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    FILE_ROOT=/app/iams-docs-upload \
    DEFAULT_TTL_SECONDS=300

WORKDIR /srv

# -----------------------------
# Install dependencies
# -----------------------------
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# -----------------------------
# Copy app source
# -----------------------------
COPY app ./app

# Create mount directory (bind-mount will override, but this ensures path exists)
RUN mkdir -p /app/iams-docs-upload && chmod -R 777 /app/iams-docs-upload

# -----------------------------
# Expose service port
# -----------------------------
EXPOSE 8080

# -----------------------------
# Healthcheck (expects /health)
# -----------------------------
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health').read()" || exit 1

# -----------------------------
# Run (gunicorn)
# -----------------------------
# workers: tune based on CPU; 2 is safe default.
# threads: helps for streaming files.
CMD ["gunicorn", "-w", "2", "--threads", "4", "-b", "0.0.0.0:8080", "app.app:app"]
