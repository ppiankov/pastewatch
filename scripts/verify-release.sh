#!/usr/bin/env bash
# WO-693@v1: independently verify published release artifacts without changing remote state.
set -euo pipefail

# WO-693@v1: failures identify the check without exposing downloaded content or tool diagnostics.
fail() {
    printf 'FAIL %s\n' "$1" >&2
    exit 1
}

# WO-737@v1: each executable must prove exactly both native slices without replaying tool diagnostics.
check_architectures() {
    local binary=$1 label=$2 archs
    if archs=$(lipo -archs "$binary" 2>/dev/null); then
        case "$archs" in
            "arm64 x86_64"|"x86_64 arm64")
                printf 'PASS macOS architectures %s\n' "$label"
                return 0
                ;;
        esac
    fi
    printf 'FAIL macOS architectures %s\n' "$label" >&2
    return 1
}

[[ $# -eq 1 && $1 =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'version: expected X.Y.Z without v'
# WO-732@v2: signature verification is an operator proof that requires the macOS codesign tool.
[[ $(uname -s) == Darwin ]] || fail 'macOS is required for signature verification'
version=$1
tag="v$version"
repository=ppiankov/pastewatch
max_polls=${VERIFY_RELEASE_MAX_POLLS:-60}
poll_interval_seconds=30
[[ $max_polls =~ ^[1-9][0-9]*$ ]] || fail 'poll limit: expected a positive integer'

# WO-693@v1: peel annotated tags so release runs are always matched to the commit, not a tag object.
reference=$(gh api "repos/$repository/git/ref/tags/$tag" \
    --jq '.object | [.type, .sha] | @tsv' 2>/dev/null) || fail 'tag lookup'
max_tag_depth=16
for ((depth = 0; depth < max_tag_depth; depth++)); do
    IFS=$'\t' read -r object_type tag_commit <<< "$reference"
    [[ $tag_commit =~ ^[0-9a-f]{40}$ ]] || fail 'tag commit'
    [[ $object_type != commit ]] || break
    [[ $object_type == tag ]] || fail 'tag object type'
    reference=$(gh api "repos/$repository/git/tags/$tag_commit" \
        --jq '.object | [.type, .sha] | @tsv' 2>/dev/null) || fail 'annotated tag lookup'
done
[[ $object_type == commit ]] || fail 'tag depth limit'
printf 'PASS tag %s %s\n' "$tag" "$tag_commit"

# WO-693@v1: workflow_dispatch releases may run on main; only the tag commit selects release runs.
run_list=$(gh run list --repo "$repository" --workflow release.yml --commit "$tag_commit" --limit 1000 \
    --json databaseId,headSha,event,status,conclusion \
    --jq ".[] | select(.headSha == \"$tag_commit\") | .databaseId" 2>/dev/null) || fail 'release run lookup'
run_ids=()
while IFS= read -r run_id; do
    [[ -n $run_id ]] || continue
    [[ $run_id =~ ^[0-9]+$ ]] || fail 'release run id'
    run_ids+=("$run_id")
done <<< "$run_list"
[[ ${#run_ids[@]} -gt 0 ]] || fail 'no release run for tag commit'
if [[ ${#run_ids[@]} -gt 1 ]]; then
    printf 'WARN DOUBLE-RUN'
    printf ' %s' "${run_ids[@]}"
    printf '\n'
fi

# WO-693@v1: every selected run must finish successfully within the bounded polling interval.
for ((poll = 1; poll <= max_polls; poll++)); do
    pending=0
    for run_id in "${run_ids[@]}"; do
        state=$(gh run view "$run_id" --repo "$repository" --json status,conclusion \
            --jq '[.status, (.conclusion // "")] | @tsv' 2>/dev/null) || fail "release run $run_id status"
        IFS=$'\t' read -r status conclusion <<< "$state"
        [[ -n $status ]] || fail "release run $run_id status"
        if [[ $status == completed ]]; then
            [[ $conclusion == success ]] || fail "release run $run_id conclusion"
        else
            pending=1
        fi
    done
    [[ $pending -ne 0 ]] || break
    [[ $poll -lt $max_polls ]] || fail 'release run polling limit'
    sleep "$poll_interval_seconds"
done
for run_id in "${run_ids[@]}"; do
    printf 'PASS release run %s\n' "$run_id"
done

# WO-693@v1: downloads stay in a private temporary directory and are removed on every exit.
scratch=$(mktemp -d /tmp/pastewatch-verify-release.XXXXXX) || fail 'temporary directory'
trap 'rm -rf "$scratch"' EXIT
download_url="https://github.com/$repository/releases/download/$tag"
# WO-735@v1: published app containers require checksum proofs independently of the CLI cask.
# WO-737@v1: inspect the checksum-verified standalone GUI as well as the executable inside the app ZIP.
assets=(pastewatch-cli pastewatch-cli-linux-amd64 pastewatch-cli-linux-arm64
        "Pastewatch-$tag.dmg" "Pastewatch-$tag.zip" pastewatch)
digests=()
for asset in "${assets[@]}"; do
    curl -fsSL -o "$scratch/$asset" "$download_url/$asset" 2>/dev/null || fail "download $asset"
    curl -fsSL -o "$scratch/$asset.sha256" "$download_url/$asset.sha256" 2>/dev/null || fail "download $asset.sha256"
    expected=$(awk 'NR == 1 { print tolower($1) }' "$scratch/$asset.sha256") || fail "checksum file $asset"
    actual=$(shasum -a 256 "$scratch/$asset" 2>/dev/null | awk '{ print tolower($1) }') || fail "checksum $asset"
    [[ $expected =~ ^[0-9a-f]{64}$ && $actual =~ ^[0-9a-f]{64}$ && $actual == "$expected" ]] \
        || fail "published checksum $asset"
    digests+=("$actual")
    printf 'PASS checksum %s %s\n' "$asset" "$actual"
done

# WO-731@v2: inspect the published cask without executing tap Ruby, using the publisher's platform-aware parser.
gh api --method GET 'repos/ppiankov/homebrew-tap/contents/Casks/pastewatch.rb?ref=main' \
    -H 'Accept: application/vnd.github.raw+json' > "$scratch/cask.rb" 2>/dev/null || fail 'cask download'
metadata=$(bash "$(dirname "$0")/publish-homebrew-cask.sh" --metadata "$scratch/cask.rb" 2>/dev/null) \
    || fail 'cask metadata'
IFS=$'\t' read -r cask_version cask_mac cask_amd64 cask_arm64 <<< "$metadata"
[[ $cask_version == "$version" ]] || fail 'cask version'
printf 'PASS cask version %s\n' "$version"
cask_digests=("$cask_mac" "$cask_amd64" "$cask_arm64")
# WO-731@v2: preserve per-asset checksum assertions rather than comparing an unordered digest set.
# WO-735@v1: only the original three CLI assets belong to the cask's platform digest set.
for ((index = 0; index < ${#cask_digests[@]}; index++)); do
    asset=${assets[index]}
    [[ ${cask_digests[index]} == "${digests[index]}" ]] || fail "cask checksum $asset"
    printf 'PASS cask checksum %s %s\n' "$asset" "${digests[index]}"
done

# WO-732@v2: matching checksums cannot prove that Gatekeeper accepts the macOS CLI's signing identity and runtime.
signature=$(codesign -dvvv "$scratch/pastewatch-cli" 2>&1) || fail 'macOS binary signature details'
[[ $signature == *"Authority=Developer ID Application:"* ]] || fail 'macOS binary Developer ID Application authority'
runtime_flags='flags=0x[[:xdigit:]]+\(([^)]*,)?runtime(,|\))'
[[ $signature =~ $runtime_flags ]] || fail 'macOS binary hardened runtime'
printf 'PASS macOS binary Developer ID Application and runtime\n'

# WO-693@v1: the downloaded macOS CLI must identify the requested version after its digest is verified.
if [[ $(uname -s) == Darwin ]]; then
    chmod u+x "$scratch/pastewatch-cli" || fail 'macOS binary permissions'
    installed_version=$("$scratch/pastewatch-cli" --version 2>/dev/null) || fail 'macOS binary version'
    [[ $installed_version == "$version" ]] || fail 'macOS binary version'
    printf 'PASS macOS binary version %s\n' "$version"
fi
# WO-735@v1: published bundle integrity and a stapled ticket are independent proofs, not upload success.
app_root="$scratch/app"
mkdir -p "$app_root" || fail 'macOS app staging'
ditto -x -k "$scratch/Pastewatch-$tag.zip" "$app_root" >/dev/null 2>&1 || fail 'macOS app extraction'
app="$app_root/Pastewatch.app"
codesign --verify --deep --strict "$app" >/dev/null 2>&1 || fail 'macOS app signature verification'
app_signature=$(codesign -dvvv "$app" 2>&1) || fail 'macOS app signature details'
[[ $app_signature == *"Authority=Developer ID Application:"* ]] || fail 'macOS app Developer ID Application authority'
[[ $app_signature =~ $runtime_flags ]] || fail 'macOS app hardened runtime'
xcrun stapler validate "$app" >/dev/null 2>&1 || fail 'macOS app stapled notarization'
printf 'PASS macOS app Developer ID Application, runtime and stapled notarization\n'
# WO-737@v1: report every architecture defect in one run while refusing the release if any proof fails.
architecture_failure=0
check_architectures "$scratch/pastewatch-cli" pastewatch-cli || architecture_failure=1
check_architectures "$scratch/pastewatch" pastewatch || architecture_failure=1
check_architectures "$app/Contents/MacOS/Pastewatch" "Pastewatch.app/Contents/MacOS/Pastewatch" || architecture_failure=1
[[ $architecture_failure -eq 0 ]] || fail 'macOS architecture checks'
printf 'VERIFIED %s\n' "$tag"
