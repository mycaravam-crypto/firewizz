# Releasing

Firewizz uses [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html). A release is created by pushing an annotated tag `vMAJOR.MINOR.PATCH` (optionally `-PRERELEASE`, for example `v0.2.0-rc.1`) that points to a commit on `main` whose `Cargo.toml` version matches the tag. Build metadata (`+...`) is not used.

## Version policy

The public interface covered by SemVer is the command line (arguments, exit codes, output streams), the configuration file, the supported OpenAPI policy profile and the JSONL event schema. The event schema also carries its own `schema_version`.

- **0.y.z (current):** development releases. Increment MINOR for any incompatible change to the public interface or a newly enforced restriction that can reject previously allowed traffic; increment PATCH for compatible fixes. All 0.y.z releases are published as GitHub pre-releases.
- **1.0.0** is reserved for the first release that passes the M5 security and M6 deployment gates. From then on, MAJOR changes break compatibility, MINOR adds compatible behaviour, PATCH fixes.
- A version suffix (`-rc.1`, `-beta.2`) always produces a pre-release.

A security fix that makes enforcement stricter is still a fix; state any compatibility effect in the release notes.

## Steps

1. On a branch, set `version` in `Cargo.toml`, then run any Cargo command (for example `cargo check`) so `Cargo.lock` records the new version. Run the quality gates from [TESTING.md](TESTING.md).
2. Merge the change to `main` through a pull request.
3. Tag the merged commit and push the tag:

   ```sh
   git switch main && git pull --ff-only
   bash tools/release-version.sh v0.2.0   # checks the tag format and Cargo.toml version
   git tag -a v0.2.0 -m "Firewizz 0.2.0"
   git push origin v0.2.0
   ```

The [Release workflow](../.github/workflows/release.yml) then:

1. reruns the CI gates (format, Clippy, tests, release build, cargo-deny);
2. checks that the tag is on `main` and equals the crate version, and that the built binary reports the same version;
3. builds `x86_64-unknown-linux-gnu` with the locked dependencies and release profile;
4. packages `firewizz-VERSION-x86_64-unknown-linux-gnu.tar.gz` with the binary, `LICENSE`, `README.md` and `THIRD-PARTY-LICENSES.txt`, and a `SHA256SUMS` file;
5. builds the container image `ghcr.io/mycaravam-crypto/firewizz:VERSION` from that archive with [release.Dockerfile](../release.Dockerfile), so it contains exactly the released binary and licence notices on a digest-pinned Debian slim base; existing version tags are never replaced;
6. checks the image version and runs the Compose smoke test against it;
7. pushes the image and records its digest reference (`ghcr.io/mycaravam-crypto/firewizz@sha256:…`);
8. creates the GitHub release with generated notes and the image digest, as a pre-release for 0.y.z or suffixed versions.

Deployments should pin the digest from the release notes, not the version tag. The image is built for `linux/amd64` only.

After the first release, an administrator must make the `firewizz` package public in repository package settings. GitHub creates new packages as private, so unauthenticated Compose pulls otherwise fail.

The archive is reproducible: ordering, ownership, permissions and timestamps (the tagged commit's time) are fixed, so the same commit and binary give the same checksum. Reproduce locally with:

```sh
cargo build --release --locked --target x86_64-unknown-linux-gnu
bash tools/package-release.sh 0.2.0
```

Verify a download with `sha256sum -c SHA256SUMS`. To reproduce the image locally, unpack the archive into an empty directory and run `docker build --file release.Dockerfile <directory>`; `FIREWIZZ_IMAGE=<image> bash tools/compose-smoke.sh` tests it without rebuilding.

## Failures and corrections

- If the workflow fails before the image is pushed, fix the cause on `main`, delete the tag (`git push --delete origin v0.2.0` and `git tag -d v0.2.0`) and tag again. If it fails after the image is pushed, the registry tag already exists and cannot be replaced; publish a new PATCH version.
- Never move or reuse the tag of a published release; the workflow refuses to overwrite an existing release. Publish a new PATCH version instead.
- Repository administrators should protect `v*` tags with a ruleset so only maintainers can create them and nobody can move or delete them.
