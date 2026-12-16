#!/usr/bin/env bash
set -euo pipefail
dir="$RUNNER_TEMP/cbom-binary-evidence"
tool="$RUNNER_TEMP/cbom-binary-tool"
mkdir -p "$dir" "$tool"
node scripts/cbom-fixture.js > "$dir/original.json"
node scripts/agent-cbom-fixture.js > "$dir/agent.json"
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --max-time 180 https://github.com/CycloneDX/cyclonedx-cli/releases/download/v0.33.0/cyclonedx-linux-x64 -o "$tool/cyclonedx"
test "$(wc -c < "$tool/cyclonedx")" -eq 80324140
printf '%s  %s\n' '5e546226f942e92cbcaa978620375cc27f1d520dc2135f3b8aa2b470d1c680cf' "$tool/cyclonedx" | sha256sum --check | tee "$dir/binary-integrity.txt"
sha256sum "$tool/cyclonedx" > "$dir/binary-sha256.txt"
chmod 0555 "$tool/cyclonedx"
docker build --build-arg REFERENCE_UID="$(id -u)" --build-arg REFERENCE_GID="$(id -g)" -f reference/browser/webkitgtk.Dockerfile -t cb-cbom-binary-research reference/browser
docker run --rm --network none --cap-drop ALL cb-cbom-binary-research dpkg-query -W > "$dir/packages.txt"
cdx() {
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,exec,nosuid,nodev,size=256m -e DOTNET_BUNDLE_EXTRACT_BASE_DIR=/tmp/dotnet-bundle -v "$tool/cyclonedx:/tool/cyclonedx:ro" -v "$dir:/data:rw" cb-cbom-binary-research /tool/cyclonedx "$@"
}
cdx --version | tee "$dir/version.txt"
grep -Fx '0.33.0+241078a4a6b01ebe457bf0c12e3bf66b0b212b0b' "$dir/version.txt"
cdx validate --input-file /data/original.json --input-version v1_6 --fail-on-errors
cdx validate --input-file /data/agent.json --input-version v1_6 --fail-on-errors
node scripts/cbom-fixture.js --include-candidate-components > "$dir/candidates.json"
node scripts/cbom-fixture.js --xml --include-candidate-components > "$dir/candidates.xml"
for file in candidates.json candidates.xml; do
  cdx validate --input-file "/data/$file" --input-version v1_6 --fail-on-errors
done
python3 scripts/cbom-xml-projection.py "$dir/candidates.xml" > "$dir/candidates-projection.json"
node scripts/cbom-roundtrip.js "$dir/candidates.json" "$dir/candidates-projection.json" | tee "$dir/candidates-result.json"
node scripts/cbom-parameter-fixture.js > "$dir/parameters.json"
node scripts/cbom-parameter-fixture.js --xml > "$dir/parameters.xml"
node scripts/cbom-parameter-fixture.js --minimized > "$dir/parameters-agent.json"
for file in parameters.json parameters.xml parameters-agent.json; do
  cdx validate --input-file "/data/$file" --input-version v1_6 --fail-on-errors
done
python3 scripts/cbom-xml-projection.py "$dir/parameters.xml" > "$dir/parameters-projection.json"
node scripts/cbom-roundtrip.js "$dir/parameters.json" "$dir/parameters-projection.json" | tee "$dir/parameters-result.json"
node scripts/cbom-fixture.js --xml > "$dir/native.xml"
cdx validate --input-file /data/native.xml --input-version v1_6 --fail-on-errors
python3 scripts/cbom-xml-projection.py "$dir/native.xml" > "$dir/native-projection.json"
node scripts/cbom-roundtrip.js "$dir/original.json" "$dir/native-projection.json" | tee "$dir/result.json"
cdx convert --input-file /data/native.xml --output-file /data/native-converted.json --output-format json --output-version v1_6
cdx validate --input-file /data/native-converted.json --input-version v1_6 --fail-on-errors
node scripts/cbom-roundtrip.js "$dir/original.json" "$dir/native-converted.json" --diagnose-pinned-xml-converter | tee "$dir/native-conversion-result.json"
if [[ "$(node -p "require(process.argv[1]).status" "$dir/native-conversion-result.json")" == unsupported ]]; then
  echo '::warning::Pinned CycloneDX XML-to-JSON conversion loses evidence and adds security levels; external conversion remains unsupported'
fi
cdx convert --input-file /data/original.json --output-file /data/converted.xml --output-format xml --output-version v1_6
if cdx validate --input-file /data/converted.xml --input-version v1_6 --fail-on-errors > "$dir/converter-validation.txt" 2>&1; then
  cdx convert --input-file /data/converted.xml --output-file /data/roundtrip.json --output-format json --output-version v1_6
  cdx validate --input-file /data/roundtrip.json --input-version v1_6 --fail-on-errors
  node scripts/cbom-roundtrip.js "$dir/original.json" "$dir/roundtrip.json"
else
  cat "$dir/converter-validation.txt"
  node scripts/cbom-roundtrip.js "$dir/converter-validation.txt" "$dir/converted.xml" --diagnose-pinned-json-converter | tee "$dir/json-conversion-result.json"
  echo '::warning::Known CycloneDX CLI conversion defect reproduced; external round-trip remains unsupported'
fi
