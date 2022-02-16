FROM node:24-alpine AS dashboard
WORKDIR /build/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY sentinel ./sentinel
RUN pip install --no-cache-dir .
COPY --from=dashboard /build/web/dist ./web/dist
RUN mkdir -p /data
ENV SENTINEL_DB_PATH=/data/sentinel.db SENTINEL_WEB_DIST=/app/web/dist SENTINEL_PROC_ROOT=/host/proc SENTINEL_HOST=0.0.0.0 SENTINEL_PORT=8000
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3).status == 200 else 1)"
CMD ["uvicorn", "sentinel.server.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
