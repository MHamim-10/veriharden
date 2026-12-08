# Production image for the API and scan worker.
# Build context is the repository root:  docker build -f backend/Dockerfile .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DJANGO_ENV=production

WORKDIR /app
RUN useradd --create-home --uid 10001 veriharden

COPY scanner/ /app/scanner/
COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install -r /app/backend/requirements.txt /app/scanner

COPY backend/ /app/backend/
WORKDIR /app/backend
RUN chmod +x bin/start.sh

USER veriharden
EXPOSE 8000
CMD ["bin/start.sh"]
