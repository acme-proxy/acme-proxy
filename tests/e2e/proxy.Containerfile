# The acme-proxy image as the lab runs it: the published image
# (`acme-proxy-base-e2e`, built from the root Containerfile with
# CARGO_PROFILE=e2e) plus the tools a lab script running *inside* the server
# needs. A `script` hook is a subprocess of acme-proxy itself, so whatever it
# calls has to be in this image, not the client's.
#
# bind9-dnsutils is for the relay's `script` DNS provider scenarios
# (tests/e2e/relay_signer.rs): their script publishes the upstream's TXT
# record with `nsupdate` against the lab's bind. Kept out of the root
# Containerfile so the released image carries no DNS tooling it never uses.
#
# The one Containerfile here not `FROM debian:trixie-slim` directly: it is a
# layer over the root one, which is.
FROM acme-proxy-base-e2e
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends bind9-dnsutils \
    && rm -rf /var/lib/apt/lists/*
USER acme-proxy
