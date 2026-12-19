# Verifying a release

Every release carries, for each binary:

- a SHA-256 checksum in `SHA256SUMS`;
- SLSA build provenance, recorded as a GitHub artifact attestation and signed
  with Sigstore keyless signing by the release workflow;
- an SPDX SBOM (`lambda-sca.spdx.json`), attested the same way.

Builds are reproducible: the release workflow builds each binary twice and
fails if they differ, so you can rebuild from the tag and compare.

## Online

```sh
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify lambda-sca_<version>_linux_amd64 --repo tmatens/lambda-sca
```

## Offline

On a machine with network access, save the attestation bundle and the
Sigstore trusted root once:

```sh
gh attestation download lambda-sca_<version>_linux_amd64 --repo tmatens/lambda-sca
gh attestation trusted-root > trusted_root.jsonl
```

Copy the binary, the `*.jsonl` bundle and `trusted_root.jsonl` to the offline
machine, then:

```sh
gh attestation verify lambda-sca_<version>_linux_amd64 \
  --repo tmatens/lambda-sca \
  --bundle sha256:<digest>.jsonl \
  --custom-trusted-root trusted_root.jsonl
```

Verification checks that the binary was built by
`.github/workflows/release.yml` in this repository, from the tagged commit.

## Rebuilding

Build with exactly the Go version on the `go` line of `go.mod`. Any other
version, newer included, produces a different binary. `GOTOOLCHAIN` makes
the `go` command fetch and use that version:

```sh
git checkout v<version>
export GOTOOLCHAIN=go$(awk '$1 == "go" {print $2}' go.mod)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=true \
  -ldflags "-s -w -buildid= -X github.com/tmatens/lambda-sca/internal/cli.Version=v<version>" \
  -o lambda-sca ./cmd/lambda-sca
sha256sum lambda-sca
```

The checksum matches the release binary's line in `SHA256SUMS`.
