# lambda-sca

Offline software composition analysis for AWS Lambda deployment artifacts.

Given a function ZIP, its layer ZIPs in attach order and the runtime
identifier, `lambda-sca` reports known vulnerabilities in what the function
actually ships, and three things general-purpose scanners do not:

- **Layer-aware resolution.** Which copy of a package the runtime would load
  when the function and its layers carry different versions, and which copies
  are shadowed.
- **Origin attribution.** Whether each finding comes from the function package
  or from a specific layer.
- **Blind-spot detection.** Content the scan cannot see into, such as bundled
  JavaScript, Python installed without metadata, shaded jars and opaque
  binaries. A scan with blind spots is never reported as clean.

It needs no AWS account or credentials and makes no network connections during
a scan.

## Status

Pre-release; nothing is usable yet. The design is in [PLAN.md](PLAN.md) and
decisions are recorded in [docs/adr](docs/adr).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
