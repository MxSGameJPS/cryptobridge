# Pinned registry availability experiment — 2026-12-16

Scope: isolated research only, not a release or a substitution of a reference implementation.

The consolidated candidate 8a80caf5b69943129cbbb10a05479056f8d87a1a encountered Docker Hub authentication HTTP 429 in CI #1797 and Website corrected WebKitGTK #1; the retry also failed. Original results remain unchanged.

This workflow tests the official Docker ECR Public mirror for the exact Debian manifest digest and the documented Google Docker Hub cache configuration on a disposable hosted runner for the exact CycloneDX CLI manifest digest. It requires a successful pull of the pinned digest and linux/amd64 platform. It does not execute either image, publish anything, use credentials, or accept a tag, another digest, or an alternate binary. A successful pull with the daemon cache configured does not establish that the cache served the image, because Docker may use the upstream registry.

Sources:
- https://www.docker.com/blog/news-from-aws-reinvent-docker-official-images-on-amazon-ecr-public/
- https://gallery.ecr.aws/docker/library/debian
- https://docs.cloud.google.com/artifact-registry/docs/pull-cached-dockerhub-images

The candidate workflows remain unchanged. A successful acquisition experiment is not a successful cryptographic or CBOM test. Any candidate adaptation requires review and rerun of the full existing gates. Results pending.
