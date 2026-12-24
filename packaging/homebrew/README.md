# Homebrew Tap Formula Template

[`pingap.rb`](./pingap.rb) is a Homebrew tap formula template that installs the prebuilt `-full` Pingap binary (with Prometheus metrics, OpenTelemetry tracing, and image optimization enabled) across:

- macOS Apple Silicon (`pingap-darwin-aarch64-full.tar.gz`)
- macOS Intel (`pingap-darwin-x86-full.tar.gz`)
- Linux ARM64 (`pingap-linux-musl-aarch64-full.tar.gz`)
- Linux x86_64 (`pingap-linux-musl-x86-full.tar.gz`)

## Setting up a Homebrew tap

1. Create a GitHub repository named `homebrew-tap` (for example `github.com/<owner>/homebrew-tap`).
2. Copy `packaging/homebrew/pingap.rb` into `Formula/pingap.rb` in that repository.
3. Replace `version` and the four `REPLACE_WITH_*_SHA256` placeholders with the release tag and checksums (see [Updating version and SHA-256 digests](#updating-version-and-sha-256-digests)).

Users can then install and manage Pingap with:

```bash
brew tap <owner>/tap
brew install pingap
```

### Managing the service

```bash
# Generate and edit a starter config
pingap --template > "$(brew --prefix)/etc/pingap/conf/basic.toml"
pingap -c "$(brew --prefix)/etc/pingap/conf" -t --strict

# Start / restart / stop (prefix with sudo when listening on ports 80 or 443)
brew services start pingap
brew services restart pingap
brew services stop pingap
```

Logs are written to `$(brew --prefix)/var/log/pingap/pingap.log` and `pingap.err.log`.

## Updating version and SHA-256 digests

Whenever a new Pingap release tag `vX.Y.Z` is published, compute the SHA-256 checksums for all four `-full` tarballs:

```bash
VERSION="0.18.0"
BASE="https://github.com/vicanso/pingap/releases/download/v${VERSION}"

for asset in \
  pingap-darwin-aarch64-full.tar.gz \
  pingap-darwin-x86-full.tar.gz \
  pingap-linux-musl-aarch64-full.tar.gz \
  pingap-linux-musl-x86-full.tar.gz
do
  sha=$(curl -fsSL "${BASE}/${asset}" | shasum -a 256 | awk '{print $1}')
  printf '%s  %s\n' "${sha}" "${asset}"
done
```

Update `version` and the four `sha256` lines in `Formula/pingap.rb`, then verify syntax, Homebrew audit rules, and the formula test block:

```bash
ruby -c Formula/pingap.rb
brew install --formula ./Formula/pingap.rb
brew test ./Formula/pingap.rb
brew audit --strict --formula ./Formula/pingap.rb
```
