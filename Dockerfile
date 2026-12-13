FROM python:3.14-slim

# exiftool  → embedded metadata (EXIF, XMP, PDF, Office)
# ffmpeg    → provides ffprobe for audio/video stream details
# fonts     → DejaVu for the PDF report, Noto for non-Latin scripts (e.g. Devanagari)
RUN apt-get update \
 && apt-get install -y --no-install-recommends libimage-exiftool-perl ffmpeg fonts-dejavu-core fonts-noto-core \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY rotanev ./rotanev

# Run unprivileged: root ignores file permissions, which would defeat the
# vault's read-only (0444) protection of original evidence.
RUN useradd --create-home --uid 1000 rotanev \
 && mkdir /data && chown rotanev:rotanev /data
USER rotanev

ENV ROTANEV_DATA_DIR=/data \
    FLASK_APP=rotanev \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
VOLUME ["/data"]
EXPOSE 8000

# The slim image has no curl, so probe the login page with Python itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/login', timeout=4)" || exit 1

# gthread workers keep long multi-GB uploads from blocking other requests.
# One worker process (with threads) keeps SQLite writes and the custody
# hash chain strictly sequential. The control socket is not used, so it is
# disabled (it would also need a writable home directory).
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--worker-class", "gthread", \
     "--threads", "8", "--timeout", "120", "--no-control-socket", "rotanev:create_app()"]
