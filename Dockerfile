# Development image built from source. Releases use release.Dockerfile with the
# released binary; the final libc and base choice is an M5/M6 gate.
FROM rust:1.100.1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked --target x86_64-unknown-linux-gnu
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /src/target/x86_64-unknown-linux-gnu/release/firewizz /usr/local/bin/firewizz
COPY LICENSE /usr/share/doc/firewizz/LICENSE
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/firewizz"]
CMD ["serve"]
