FROM python:3.13-alpine

RUN apk add --no-cache openssl

WORKDIR /app
COPY certwatch/ ./certwatch/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    STATE_FILE=/data/state.json

VOLUME /data

ENTRYPOINT ["python", "-m", "certwatch"]
CMD ["--loop"]
