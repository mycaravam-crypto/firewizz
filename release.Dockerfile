# Release image built from the archive produced by the release workflow.
# It contains the exact checked binary and generated licence notices.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
LABEL org.opencontainers.image.licenses="Apache-2.0"
COPY firewizz /usr/local/bin/firewizz
COPY LICENSE THIRD-PARTY-LICENSES.txt /usr/share/doc/firewizz/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/firewizz"]
CMD ["serve"]
