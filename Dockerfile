# Development image built from source. Releases use release.Dockerfile with the
# released binary on the same distroless base.
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked --target x86_64-unknown-linux-gnu
FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/x86_64-unknown-linux-gnu/release/firewizz /usr/local/bin/firewizz
COPY LICENSE /usr/share/doc/firewizz/LICENSE
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/firewizz"]
CMD ["serve"]
