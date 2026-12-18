# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/tmatens/lambda-sca/security/advisories/new).
Do not open a public issue.

Include the version, the command you ran and, if you can, an archive that
reproduces the problem. Archives that trigger a crash or excessive resource
use are expected and welcome.

## Scope

`lambda-sca` reads untrusted archives. In scope:

- writing outside its temporary directory, or following links out of it;
- unbounded memory, disk or CPU use despite the limits it reports;
- a crash or hang on a crafted archive;
- any network connection during a scan;
- findings or a "complete" result that are wrong because of crafted input.

Vulnerabilities in Syft or Grype themselves are best reported upstream to
Anchore; tell us too if `lambda-sca` is affected.

## Supported versions

Before 1.0, only the latest release receives fixes.
