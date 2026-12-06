# The relay plus the web client it serves, in one image.
#
#   docker compose -f deploy/docker-compose.yml --profile stack build
#
# Build stage: Rust for the server, wasm32 + wasm-bindgen for the client.
FROM rust:1.97-trixie AS build
RUN rustup target add wasm32-unknown-unknown \
 && cargo install wasm-bindgen-cli --version 0.2.128 --locked
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p ephemera-server \
 && web/build.sh

# Runtime stage: the binary, the static client, nothing else.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin ephemera \
 && mkdir -p /var/lib/ephemera/blobs \
 && chown -R ephemera /var/lib/ephemera
COPY --from=build /src/target/release/ephemera-server /usr/local/bin/ephemera-server
# Only what the browser needs: no tests, no build scripts.
COPY --from=build /src/web/index.html /src/web/privacy.html /src/web/404.html /src/web/style.css /src/web/favicon.svg /srv/web/
COPY --from=build /src/web/fonts /srv/web/fonts
COPY --from=build /src/web/img /srv/web/img
COPY --from=build /src/web/js /srv/web/js
COPY --from=build /src/web/pkg /srv/web/pkg
USER ephemera
ENV BIND=0.0.0.0:8080 \
    WEB_DIR=/srv/web \
    BLOB_DIR=/var/lib/ephemera/blobs
VOLUME /var/lib/ephemera
EXPOSE 8080
CMD ["ephemera-server"]
