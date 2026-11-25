FROM python:3.12-slim-bookworm

WORKDIR /app

COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/ ./backend/
COPY frontend/ ./frontend/

# Data volume for SQLite
RUN mkdir -p /data

EXPOSE 3002

ENV PORT=3002
ENV DB_PATH=/data/dcmonitor.db

CMD ["gunicorn", "--bind", "0.0.0.0:3002", "--workers", "1", "--threads", "4", \
     "--worker-class", "gthread", "--timeout", "300", "--chdir", "backend", "entrypoint:app"]
