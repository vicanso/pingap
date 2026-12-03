#!/bin/bash
set -euo pipefail

# Usage: publish_nightly.sh <COMMIT_SHA> <ASSETS_DIR> [PREV_SHA]
#
# Updates the rolling `nightly` tag and prerelease with all archives built from
# COMMIT_SHA, plus SHA256SUMS.txt and commit notes. Run by nightly.yml after
# all platform build jobs succeed.

if [ $# -lt 2 ]; then
    echo "Usage: publish_nightly.sh <COMMIT_SHA> <ASSETS_DIR> [PREV_SHA]"
    exit 1
fi

commit=$1
assets_dir=$2
prev_sha="${3:-}"
repo="${GITHUB_REPOSITORY:-vicanso/pingap}"

# Keep in sync with publish_release.sh: every archive `install.sh` may request.
expected="
pingap-darwin-aarch64 pingap-darwin-aarch64-full
pingap-darwin-x86 pingap-darwin-x86-full
pingap-linux-musl-x86 pingap-linux-musl-x86-full pingap-linux-musl-x86-rustls-full
pingap-linux-musl-aarch64 pingap-linux-musl-aarch64-full pingap-linux-musl-aarch64-rustls-full
pingap-linux-gnu-x86 pingap-linux-gnu-x86-full pingap-linux-gnu-x86-rustls-full
pingap-linux-gnu-aarch64 pingap-linux-gnu-aarch64-full pingap-linux-gnu-aarch64-rustls-full
"

files=()
missing=""
for name in $expected; do
    archive="${assets_dir}/${name}.tar.gz"
    if [ -f "$archive" ]; then
        files+=("$archive")
    else
        missing="${missing} ${name}.tar.gz"
    fi
done

if [ -n "$missing" ]; then
    echo "::error::not publishing nightly, missing:${missing}"
    exit 1
fi
echo "All $(echo "$expected" | wc -w | tr -d ' ') archives of nightly are present"

for deb in pingap-linux-x86.deb pingap-linux-aarch64.deb; do
    if [ -f "${assets_dir}/${deb}" ]; then
        files+=("${assets_dir}/${deb}")
    fi
done

sum_targets=()
for f in "${files[@]}"; do
    sum_targets+=("$(basename "$f")")
done
(
    cd "$assets_dir"
    printf '%s\n' "${sum_targets[@]}" | LC_ALL=C sort | xargs sha256sum > SHA256SUMS.txt
)
files+=("${assets_dir}/SHA256SUMS.txt")

# Move (or create) the rolling `nightly` tag to COMMIT_SHA before creating/updating the release.
existing_ref="$(
    gh api "repos/${repo}/git/ref/tags/nightly" \
        -q '(if type == "array" then map(select(.ref == "refs/tags/nightly")) | .[0] else . end) | select(. != null) | .ref' 2>/dev/null || true
)"
if [ "$existing_ref" = "refs/tags/nightly" ]; then
    gh api -X PATCH "repos/${repo}/git/refs/tags/nightly" \
        -f sha="$commit" -F force=true >/dev/null
else
    gh api -X POST "repos/${repo}/git/refs" \
        -f ref="refs/tags/nightly" -f sha="$commit" >/dev/null
fi

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT

build_date="$(date -u +%Y-%m-%d)"
build_time="$(date -u '+%Y-%m-%d %H:%M UTC')"
short_sha="$(git rev-parse --short "$commit" 2>/dev/null || printf '%s' "${commit:0:8}")"
title="Nightly (${build_date})"

{
    echo "Rolling nightly prerelease built automatically from \`main\`."
    echo ""
    echo "- **Commit**: [\`${short_sha}\`](https://github.com/${repo}/commit/${commit}) (\`${commit}\`)"
    echo "- **Built at**: ${build_time}"
    echo ""
    echo "### Quick install"
    echo ""
    echo '```bash'
    echo "curl -sSL https://raw.githubusercontent.com/${repo}/main/install.sh | PINGAP_VERSION=nightly sh"
    echo '```'
} > "$notes"

wrote_changes=false
if [ -n "$prev_sha" ] && [ "$prev_sha" != "$commit" ] && git merge-base --is-ancestor "$prev_sha" "$commit" 2>/dev/null; then
    changes="$(git log --no-merges -n 50 --pretty=format:'- %h %s' "${prev_sha}..${commit}")"
    if [ -n "$changes" ]; then
        {
            echo ""
            echo "### Changes since previous nightly (\`${prev_sha:0:8}\`..\`${short_sha}\`)"
            echo ""
            echo "$changes"
        } >> "$notes"
        wrote_changes=true
    fi
fi

last_tag="$(git describe --tags --abbrev=0 --match 'v[0-9]*' "$commit" 2>/dev/null || true)"
if [ -n "$last_tag" ]; then
    if [ "$wrote_changes" != "true" ]; then
        since_tag="$(git log --no-merges -n 50 --pretty=format:'- %h %s' "${last_tag}..${commit}")"
        if [ -n "$since_tag" ]; then
            {
                echo ""
                echo "### Changes since ${last_tag}"
                echo ""
                echo "$since_tag"
            } >> "$notes"
        fi
    fi
    {
        echo ""
        echo "**Full Changelog**: https://github.com/${repo}/compare/${last_tag}...${commit}"
    } >> "$notes"
fi

# Through the Releases API, which lists drafts as well.
release_ids="$(
    gh api --paginate "repos/${repo}/releases" \
        -q '.[] | select(.tag_name == "nightly") | .id'
)"
count="$(printf '%s' "$release_ids" | grep -c . || true)"

if [ "$count" -gt 1 ]; then
    echo "::error::there are ${count} releases for nightly: remove duplicates manually"
    exit 1
elif [ "$count" = 0 ]; then
    gh release create nightly -R "$repo" \
        --draft --prerelease --verify-tag \
        --title "$title" --notes-file "$notes"

    id="$(
        gh api --paginate "repos/${repo}/releases" \
            -q '.[] | select(.tag_name == "nightly") | .id' | head -n 1
    )"
    if [ -z "$id" ]; then
        echo "::error::failed to locate created draft release for nightly"
        exit 1
    fi

    gh release upload nightly "${files[@]}" -R "$repo" --clobber
    gh api -X PATCH "repos/${repo}/releases/${id}" \
        -F draft=false -F prerelease=true -f make_latest=false -q '.html_url'
else
    id="$(printf '%s' "$release_ids" | head -n 1)"
    gh release upload nightly "${files[@]}" -R "$repo" --clobber

    keep_names=" "
    for f in "${files[@]}"; do
        keep_names="${keep_names}$(basename "$f") "
    done
    while IFS=$'\t' read -r asset_id asset_name; do
        [ -n "$asset_id" ] || continue
        case "$keep_names" in
            *" ${asset_name} "*) ;;
            *)
                echo "Removing stale asset: ${asset_name} (${asset_id})"
                gh api -X DELETE "repos/${repo}/releases/assets/${asset_id}"
                ;;
        esac
    done < <(gh api --paginate "repos/${repo}/releases/${id}/assets" -q '.[] | [.id, .name] | @tsv')

    gh api -X PATCH "repos/${repo}/releases/${id}" \
        -f name="$title" -F body=@"$notes" \
        -F draft=false -F prerelease=true -f make_latest=false -q '.html_url'
fi

printf "\e[32mNightly published\e[0m\n"
