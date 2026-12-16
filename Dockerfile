# Development image; production base digests and libc choice are M5/M6 gates.
FROM rust:1.100.1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked --target x86_64-unknown-linux-gnu
FROM debian:bookworm-slim
COPY --from=build /src/target/x86_64-unknown-linux-gnu/release/firewizz /usr/local/bin/firewizz
COPY LICENSE /usr/share/doc/firewizz/LICENSE
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/firewizz"]
CMD ["serve"]
