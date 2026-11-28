# peerward container image. Built by .github/workflows/container.yml from the
# Sigstore-verified release archives; nothing is compiled here.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETOS
ARG TARGETARCH
COPY dist/${TARGETOS}_${TARGETARCH}/peerward /usr/local/bin/peerward

LABEL org.opencontainers.image.title="peerward" \
      org.opencontainers.image.description="Sign, verify, audit and pin A2A Agent Cards, and fail CI when a peer agent drifts" \
      org.opencontainers.image.source="https://github.com/Breaktroughf1/peerward" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /src
ENTRYPOINT ["/usr/local/bin/peerward"]
CMD ["--help"]
