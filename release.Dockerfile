# Release image built from the archive produced by the release workflow.
# It contains the exact checked binary and generated licence notices.
# Distroless cc: glibc (>= 2.34 needed, Debian 12 has 2.36) and libgcc_s for
# unwinding, no shell or package manager (#6).
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
LABEL org.opencontainers.image.licenses="Apache-2.0"
COPY firewizz /usr/local/bin/firewizz
COPY LICENSE THIRD-PARTY-LICENSES.txt /usr/share/doc/firewizz/
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/firewizz"]
CMD ["serve"]
