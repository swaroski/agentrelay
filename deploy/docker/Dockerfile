# Build:  docker build -f deploy/docker/Dockerfile -t agentrelay .
FROM rust:1.89-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p agentrelay

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /data agentrelay \
    && mkdir -p /data && chown agentrelay /data
COPY --from=build /src/target/release/agentrelay /usr/local/bin/agentrelay
USER agentrelay
WORKDIR /data
ENV AGENTRELAY_CONFIG=/data/agentrelay.yaml
EXPOSE 8080
ENTRYPOINT ["agentrelay"]
CMD ["gateway", "start"]
