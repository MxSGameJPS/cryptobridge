# CycloneDX 0.33.0 binary reference experiment — 2026-12-16

Candidate 990faff4b9a1592a8cba614e65ddcb6ac0ac1b6a. This is isolated research, not a replacement of the required OCI-image gate.

Registry research run 49906315514 established availability of the identical pinned Debian digest on ECR Public (linux/amd64). The configured Google cache did not retrieve the pinned CycloneDX image; the daemon reported unauthorized. CI #1797 and its repeat also encountered HTTP 429.

The Docker Hub tag listing associates the original AMD64 digest prefix c9a988698855 with 0.33.0. Official release v0.33.0 asset 487560898 (cyclonedx-linux-x64, 80324140 bytes) has GitHub release metadata SHA-256 5e546226f942e92cbcaa978620375cc27f1d520dc2135f3b8aa2b470d1c680cf. The tagged upstream release workflow copies bin/linux-x64/cyclonedx into bin/linux-amd64/cyclonedx before the Docker build, and uploads bin/linux-x64/cyclonedx as the release binary. The tagged Dockerfile copies that platform binary into the image.

Sources:
- https://hub.docker.com/r/cyclonedx/cyclonedx-cli/tags
- https://api.github.com/repos/CycloneDX/cyclonedx-cli/releases/tags/v0.33.0
- https://github.com/CycloneDX/cyclonedx-cli/blob/v0.33.0/.github/workflows/release.yml
- https://github.com/CycloneDX/cyclonedx-cli/blob/v0.33.0/Dockerfile

The experiment pins size and digest, checks version, and runs the original CLI interoperability assertions against the exact candidate using the separately verified Debian reference, without network, capabilities or mutable root filesystem. The copied assertion block is from the candidate CI. Known converter-loss diagnoses are preserved. The binary is downloaded into ephemeral runner storage, not committed or included in the evidence artifact.

The release metadata is a publisher-channel hash, not independent signature verification; byte equality with the executable inside the unavailable original image is not yet measured. The surrounding OS and native libraries differ from the official container. A successful run would establish bounded functional evidence for this alternative, not container equivalence. Existing CI remains mandatory. Do not switch references or approve release based solely on this experiment. Results pending.
