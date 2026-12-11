# The acme-proxy image as the lab runs it: the binary from the published image
# (`acme-proxy-base-e2e`, built from the root Containerfile with
# CARGO_PROFILE=e2e) on the same runtime, plus the tools a lab script running
# *inside* the server needs. A `script` hook is a subprocess of acme-proxy
# itself, so whatever it calls has to be in this image, not the client's.
#
# bind9-dnsutils is for the relay's `script` DNS provider scenarios
# (tests/e2e/relay_signer.rs): their script publishes the upstream's TXT
# record with `nsupdate` against the lab's bind. Kept out of the root
# Containerfile so the released image carries no DNS tooling it never uses.
#
# The runtime stage is the root Containerfile's, restated rather than layered
# over: `acme-proxy-base-e2e` changes with every crate edit, and an apt layer
# on top of it would be rebuilt — and need the network — on every lab run. Here
# the tools sit below the binary, so the inner loop rebuilds only the COPY.
# Keep the base digest, packages, user and directories in step with the root
# Containerfile's runtime stage.
FROM debian:trixie-slim@sha256:62bd423aeee912639ca8ee681c2b762cb3e25137e0a92b20be455898a9f034ad
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl bind9-dnsutils \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --gid 1000 acme-proxy \
    && useradd --uid 1000 --gid 1000 --no-create-home --home-dir /data \
       --shell /usr/sbin/nologin acme-proxy \
    && mkdir -p /data/ca /data/ca-key /data/admin-tls \
    && chown acme-proxy:acme-proxy /data /data/ca /data/ca-key /data/admin-tls \
    && chmod 0700 /data/ca-key
COPY --from=acme-proxy-base-e2e /usr/local/bin/acme-proxy /usr/local/bin/acme-proxy
WORKDIR /data
USER acme-proxy
ENTRYPOINT ["acme-proxy"]
CMD ["serve"]
