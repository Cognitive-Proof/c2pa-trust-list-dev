FROM python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir cryptography==50.0.2 cbor2==5.6.5
COPY registry registry
COPY trustlist trustlist
COPY tests/fixtures/registry/film-A.json tests/fixtures/registry/film-B.json tests/fixtures/registry/music.json tests/fixtures/registry/*-reviewer.pub fixtures/
COPY integration/cloud/server.py .
USER 65534
CMD ["python","server.py"]
