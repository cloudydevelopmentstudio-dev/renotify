FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 RENOTIFY_DB=/data/renotify.db
RUN useradd --system --uid 10001 renotify && mkdir /data && chown renotify /data
WORKDIR /srv
COPY pyproject.toml ./
COPY renotify ./renotify
RUN pip install --no-cache-dir .
USER renotify
VOLUME /data
EXPOSE 8000
# the same image runs the API (default) or the delivery worker: `docker run ... renotify worker`
ENTRYPOINT ["python", "-m", "renotify"]
CMD ["serve"]
