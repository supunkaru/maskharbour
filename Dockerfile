FROM python:3.13-slim

WORKDIR /app
COPY model-requirement.txt pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir '.[ner]' -r model-requirement.txt \
 && useradd --uid 10001 --create-home shield \
 && install -d -o shield -m 700 /data

USER shield
ENV MASKHARBOUR_DATA_DIR=/data PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8100
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8100/health', timeout=4)"]
ENTRYPOINT ["maskharbour"]
CMD ["serve"]
