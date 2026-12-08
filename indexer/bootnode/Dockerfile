# Upstream SPP bootnode, built from the source commit StealthBridge pins
# (stealthbridge-contracts/integrations/privacy-dependency-lock.v2.json,
# cli-v0.5.0). Upstream publishes no bootnode image, so it is built here with
# upstream's own Dockerfile steps; only the manifest differs (ours adds the
# StealthBridge USDC pool, see deployments.testnet.json).
FROM rust:1.97.1-bookworm AS builder
ARG SPP_REPO=https://github.com/NethermindEth/stellar-private-payments.git
ARG SPP_COMMIT=95f1e4590b3ef0bec5d836d2f51d2b47b42e290e
WORKDIR /workspace
RUN git init -q . && git remote add origin "$SPP_REPO" \
 && git fetch -q --depth 1 origin "$SPP_COMMIT" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$SPP_COMMIT"
RUN cargo build --locked --manifest-path tools/bootnode/Cargo.toml --release

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /workspace/tools/bootnode/target/release/bootnode /usr/local/bin/bootnode
COPY deployments.testnet.json /deployment/deployments.json
ENV BOOTNODE_DEPLOYMENT=/deployment/deployments.json
USER 65532:65532
EXPOSE 443
ENTRYPOINT ["/usr/local/bin/bootnode"]
