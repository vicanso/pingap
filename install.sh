#!/usr/bin/env sh

set -eu
printf '\n'

BOLD="$(tput bold 2>/dev/null || printf '')"
GREY="$(tput setaf 0 2>/dev/null || printf '')"
GREEN="$(tput setaf 2 2>/dev/null || printf '')"
YELLOW="$(tput setaf 3 2>/dev/null || printf '')"
RED="$(tput setaf 1 2>/dev/null || printf '')"
NO_COLOR="$(tput sgr0 2>/dev/null || printf '')"

info() {
  printf '%s\n' "${BOLD}${GREY}>${NO_COLOR} $*"
}

warn() {
  printf '%s\n' "${YELLOW}! $*${NO_COLOR}"
}

error() {
  printf '%s\n' "${RED}x $*${NO_COLOR}" >&2
}

completed() {
  printf '%s\n' "${GREEN}✓${NO_COLOR} $*"
}

has() {
  command -v "$1" 1>/dev/null 2>&1
}

REPO="vicanso/pingap"
SUPPORTED_TARGETS="Linux_x86_64 Linux_arm64 Darwin_x86_64 Darwin_arm64 Windows_x86_64"

# PINGAP_FULL=1 to install the -full variant (all features enabled)
FULL_SUFFIX=""
if [ "${PINGAP_FULL:-0}" = "1" ]; then
  FULL_SUFFIX="-full"
fi

# PINGAP_LIBC=gnu to use glibc build on Linux (default: musl, statically linked)
LINUX_LIBC="${PINGAP_LIBC:-musl}"

# PINGAP_TLS=rustls to install the rustls TLS backend build. Linux only, and
# only published with the full feature set, so it implies PINGAP_FULL=1.
TLS_BACKEND="${PINGAP_TLS:-openssl}"
case "${TLS_BACKEND}" in
  openssl|rustls) ;;
  *)
    error "PINGAP_TLS must be openssl or rustls (got: ${TLS_BACKEND})"
    exit 1
    ;;
esac
if [ "${TLS_BACKEND}" = "rustls" ]; then
  FULL_SUFFIX="-rustls-full"
fi

# PINGAP_VERSION=0.15.0 (or nightly) installs that release instead of the latest one.
# PINGAP_SERVICE=1 to also install a systemd unit (Linux) or launchd daemon (macOS).
INSTALL_SERVICE="${PINGAP_SERVICE:-0}"

TARGET_BIN="/usr/local/bin/pingap"
SERVICE_UNIT="/etc/systemd/system/pingap.service"
SERVICE_CONF_DIR="/etc/pingap/conf"
LAUNCHD_PLIST="/Library/LaunchDaemons/io.pingap.daemon.plist"
LAUNCHD_CONF_DIR="/usr/local/etc/pingap/conf"
LAUNCHD_LOG_DIR="/var/log/pingap"

# Downloads $1 to the file $2.
fetch() {
  if has curl; then
    curl -sSL --fail "$1" -o "$2"
  elif has wget; then
    wget -q "$1" -O "$2"
  else
    error "curl or wget not found."
    exit 1
  fi
}

# Runs a command as root: as it is when already root, through sudo otherwise.
as_root() {
  if [ "$(id -u)" = "0" ]; then
    "$@"
  elif has sudo; then
    sudo "$@"
  else
    error "Root permission is required (run as root or install sudo): $*"
    return 1
  fi
}

# The tag of the latest release. With curl or with wget, like `fetch`: a
# machine that has only wget got as far as here and was told the tag could
# not be fetched.
get_latest_release() {
  url="https://api.github.com/repos/${REPO}/releases/latest"
  if has curl; then
    curl --silent "${url}"
  elif has wget; then
    wget -q -O - "${url}"
  fi |
    grep '"tag_name":' |
    sed -E 's/.*"([^"]+)".*/\1/'
}

detect_platform() {
  platform="$(uname -s)"
  case "${platform}" in
    Linux*) platform="Linux" ;;
    Darwin*) platform="Darwin" ;;
    MINGW*|MSYS*|CYGWIN*) platform="Windows" ;;
    *)
      error "Unsupported platform: ${platform}"
      exit 1
      ;;
  esac
  printf '%s' "${platform}"
}

detect_arch() {
  arch="$(uname -m)"
  case "${arch}" in
    x86_64|amd64) arch="x86_64" ;;
    aarch64|arm64) arch="arm64" ;;
    *)
      error "Unsupported architecture: ${arch}"
      exit 1
      ;;
  esac
  printf '%s' "${arch}"
}

# Map (platform, arch) -> archive filename + binary name inside the archive.
# Pingap release naming (see .github/workflows/publish.yml):
#   pingap-linux-musl-x86[-full].tar.gz       -> pingap-linux-musl-x86[-full]
#   pingap-linux-musl-aarch64[-full].tar.gz   -> pingap-linux-musl-aarch64[-full]
#   pingap-linux-gnu-x86[-full].tar.gz        -> pingap-linux-gnu-x86[-full]
#   pingap-linux-gnu-aarch64[-full].tar.gz    -> pingap-linux-gnu-aarch64[-full]
#   pingap-linux-{musl,gnu}-{x86,aarch64}-rustls-full.tar.gz (PINGAP_TLS=rustls)
#   pingap-darwin-x86[-full].tar.gz           -> pingap-darwin-x86[-full]
#   pingap-darwin-aarch64[-full].tar.gz       -> pingap-darwin-aarch64[-full]
#   pingap-windows.exe.zip                    -> pingap-windows.exe
resolve_filename() {
  platform="$1"
  arch="$2"

  case "${platform}" in
    Linux)
      case "${LINUX_LIBC}" in
        musl|gnu) ;;
        *)
          error "PINGAP_LIBC must be musl or gnu (got: ${LINUX_LIBC})"
          exit 1
          ;;
      esac
      if [ "${arch}" = "x86_64" ]; then
        arch_tag="x86"
      else
        arch_tag="aarch64"
      fi
      basename="pingap-linux-${LINUX_LIBC}-${arch_tag}${FULL_SUFFIX}"
      filename="${basename}.tar.gz"
      binary_name="${basename}"
      ;;
    Darwin)
      if [ "${TLS_BACKEND}" = "rustls" ]; then
        error "PINGAP_TLS=rustls is only published for Linux."
        exit 1
      fi
      if [ "${arch}" = "x86_64" ]; then
        arch_tag="x86"
      else
        arch_tag="aarch64"
      fi
      basename="pingap-darwin-${arch_tag}${FULL_SUFFIX}"
      filename="${basename}.tar.gz"
      binary_name="${basename}"
      ;;
    Windows)
      if [ "${TLS_BACKEND}" = "rustls" ]; then
        error "PINGAP_TLS=rustls is only published for Linux."
        exit 1
      fi
      if [ -n "${FULL_SUFFIX}" ]; then
        warn "Windows release does not have a separate -full variant; PINGAP_FULL ignored."
      fi
      filename="pingap-windows.exe.zip"
      binary_name="pingap-windows.exe"
      ;;
  esac
}

download_and_install() {
  version="$1"
  platform="$2"
  arch="$3"

  resolve_filename "${platform}" "${arch}"

  url="https://github.com/${REPO}/releases/download/${version}/${filename}"

  info "Downloading pingap ${version}..."
  info "URL: ${url}"

  fetch "${url}" "${filename}"

  info "Extracting ${filename}..."
  extract_dir="pingap_tmp"
  rm -rf "${extract_dir}"
  mkdir -p "${extract_dir}"

  if echo "${filename}" | grep -q '\.zip$'; then
    if ! has unzip; then error "unzip not found"; exit 1; fi
    unzip -q "${filename}" -d "${extract_dir}"
  else
    tar -xzf "${filename}" -C "${extract_dir}"
  fi

  info "Installing..."

  binary_path=$(find "${extract_dir}" -name "${binary_name}" -type f | head -n 1)

  # Fallback: if naming inside the archive ever changes, take the first regular file.
  if [ -z "${binary_path}" ]; then
    binary_path=$(find "${extract_dir}" -type f | head -n 1)
  fi

  if [ -z "${binary_path}" ]; then
    error "Binary not found in archive."
    ls -R "${extract_dir}"
    exit 1
  fi

  chmod +x "${binary_path}"

  if [ "${platform}" = "Windows" ]; then
    info "Windows detected. Please manually move ${binary_path} to a directory in your PATH."
  else
    target_dir="$(dirname "${TARGET_BIN}")"
    if [ ! -d "${target_dir}" ]; then
      as_root mkdir -p "${target_dir}"
    fi
    if [ -w "${target_dir}" ]; then
      mv "${binary_path}" "${TARGET_BIN}"
    elif has sudo; then
      sudo mv "${binary_path}" "${TARGET_BIN}"
    else
      error "No write permission to ${target_dir} and sudo not available."
      exit 1
    fi
    completed "Installed to ${TARGET_BIN}"
  fi

  rm -rf "${filename}" "${extract_dir}"
}

# Installs the starter basic.toml into $2 only when the directory is empty.
install_starter_config() {
  conf_url="$1"
  conf_dir="$2"
  conf_tmp="$3"

  # A config directory with anything in it is the user's: leave it alone.
  if [ -n "$(ls -A "${conf_dir}" 2>/dev/null)" ]; then
    info "Keeping the existing configuration in ${conf_dir}"
  elif fetch "${conf_url}" "${conf_tmp}/basic.toml"; then
    as_root cp "${conf_tmp}/basic.toml" "${conf_dir}/basic.toml"
    as_root chmod 644 "${conf_dir}/basic.toml"
    completed "Created ${conf_dir}/basic.toml"
  else
    warn "Failed to download ${conf_url}; create your configuration in ${conf_dir}."
  fi
}

# Installs the systemd unit from the repository, pointed at the binary this
# script installed, and the config directory the unit reads. Like the .deb it
# neither enables nor starts the service: the shipped configuration defines no
# server, so starting it would only produce a failed unit.
install_systemd_service() {
  version="$1"

  if ! has systemctl || [ ! -d /run/systemd/system ]; then
    warn "systemd is not running here; service not installed."
    return 0
  fi

  info "Installing systemd service..."
  service_tmp="pingap_service_tmp"
  rm -rf "${service_tmp}"
  mkdir -p "${service_tmp}"

  # The unit comes from main, like this script, so the two always match; the
  # configuration comes from the release, like the binary.
  unit_url="https://raw.githubusercontent.com/${REPO}/main/pingap.service"
  conf_url="https://raw.githubusercontent.com/${REPO}/${version}/conf/basic.toml"

  if ! fetch "${unit_url}" "${service_tmp}/pingap.service.in"; then
    error "Failed to download ${unit_url}"
    rm -rf "${service_tmp}"
    exit 1
  fi
  # The unit is written for the .deb, which installs the binary to /usr/sbin.
  sed "s|/usr/sbin/pingap|${TARGET_BIN}|g" \
    "${service_tmp}/pingap.service.in" > "${service_tmp}/pingap.service"
  if ! grep -q "^ExecStart=${TARGET_BIN} " "${service_tmp}/pingap.service"; then
    error "Unexpected content in ${unit_url}; service not installed."
    rm -rf "${service_tmp}"
    exit 1
  fi

  as_root mkdir -p "$(dirname "${SERVICE_UNIT}")" "${SERVICE_CONF_DIR}"
  as_root cp "${service_tmp}/pingap.service" "${SERVICE_UNIT}"
  as_root chmod 644 "${SERVICE_UNIT}"
  completed "Installed ${SERVICE_UNIT}"

  install_starter_config "${conf_url}" "${SERVICE_CONF_DIR}" "${service_tmp}"
  rm -rf "${service_tmp}"

  as_root systemctl daemon-reload

  if systemctl is-active --quiet pingap 2>/dev/null; then
    info "pingap is running. Use the new version with: sudo systemctl restart pingap"
  else
    info "Add your servers to ${SERVICE_CONF_DIR}, then run: sudo systemctl enable --now pingap"
  fi
}

# Installs the launchd daemon plist from the repository, pointed at the binary
# this script installed, and the config/log directories it reads. Like systemd,
# it neither loads nor starts the daemon because the starter config defines no
# server yet.
install_launchd_service() {
  version="$1"

  if ! has launchctl; then
    warn "launchctl not found; service not installed."
    return 0
  fi

  info "Installing launchd daemon..."
  service_tmp="pingap_service_tmp"
  rm -rf "${service_tmp}"
  mkdir -p "${service_tmp}"

  plist_url="https://raw.githubusercontent.com/${REPO}/main/packaging/macos/io.pingap.daemon.plist"
  conf_url="https://raw.githubusercontent.com/${REPO}/${version}/conf/basic.toml"

  if ! fetch "${plist_url}" "${service_tmp}/io.pingap.daemon.plist.in"; then
    error "Failed to download ${plist_url}"
    rm -rf "${service_tmp}"
    exit 1
  fi
  sed \
    -e "s|/usr/local/bin/pingap|${TARGET_BIN}|g" \
    -e "s|/usr/local/etc/pingap/conf|${LAUNCHD_CONF_DIR}|g" \
    -e "s|/var/log/pingap|${LAUNCHD_LOG_DIR}|g" \
    "${service_tmp}/io.pingap.daemon.plist.in" > "${service_tmp}/io.pingap.daemon.plist"
  if ! grep -q "<string>io.pingap.daemon</string>" "${service_tmp}/io.pingap.daemon.plist" || \
     ! grep -q "<string>${TARGET_BIN}</string>" "${service_tmp}/io.pingap.daemon.plist"; then
    error "Unexpected content in ${plist_url}; service not installed."
    rm -rf "${service_tmp}"
    exit 1
  fi

  as_root mkdir -p "$(dirname "${LAUNCHD_PLIST}")" "${LAUNCHD_CONF_DIR}" "${LAUNCHD_LOG_DIR}"
  as_root cp "${service_tmp}/io.pingap.daemon.plist" "${LAUNCHD_PLIST}"
  as_root chown root:wheel "${LAUNCHD_PLIST}"
  as_root chmod 644 "${LAUNCHD_PLIST}"
  completed "Installed ${LAUNCHD_PLIST}"

  install_starter_config "${conf_url}" "${LAUNCHD_CONF_DIR}" "${service_tmp}"
  rm -rf "${service_tmp}"

  if launchctl print system/io.pingap.daemon >/dev/null 2>&1; then
    info "io.pingap.daemon is loaded. Use the new version with: sudo launchctl kickstart -k system/io.pingap.daemon"
  else
    info "Add your servers to ${LAUNCHD_CONF_DIR}, then run:"
    info "  sudo launchctl bootstrap system ${LAUNCHD_PLIST}"
    info "  sudo launchctl enable system/io.pingap.daemon"
  fi
}

install_service() {
  version="$1"
  platform="$2"

  case "${platform}" in
    Linux) install_systemd_service "${version}" ;;
    Darwin) install_launchd_service "${version}" ;;
    *)
      warn "PINGAP_SERVICE needs Linux with systemd or macOS with launchd; service not installed."
      return 0
      ;;
  esac
}

main() {
  platform="$(detect_platform)"
  arch="$(detect_arch)"

  info "Detected: ${platform} (${arch})"
  if [ "${platform}" = "Linux" ]; then
    info "Linux libc: ${LINUX_LIBC} (override with PINGAP_LIBC=gnu|musl)"
  fi
  if [ "${TLS_BACKEND}" = "rustls" ]; then
    info "Variant: rustls-full (rustls TLS backend, all features enabled)"
  elif [ -n "${FULL_SUFFIX}" ]; then
    info "Variant: full (all features enabled)"
  else
    info "Variant: default (set PINGAP_FULL=1 for the full-featured build)"
  fi
  if [ "${INSTALL_SERVICE}" = "1" ]; then
    case "${platform}" in
      Linux) info "Service: systemd unit requested (PINGAP_SERVICE=1)" ;;
      Darwin) info "Service: launchd daemon requested (PINGAP_SERVICE=1)" ;;
      *) info "Service: requested (PINGAP_SERVICE=1)" ;;
    esac
  fi

  target="${platform}_${arch}"
  if ! echo "${SUPPORTED_TARGETS}" | grep -q "${target}"; then
    error "Unsupported target: ${target}"
    exit 1
  fi

  if [ "${platform}" = "Windows" ]; then
    warn "The Windows release job is currently disabled in publish.yml; the asset may not exist for the latest tag."
  fi

  # PINGAP_VERSION=0.15.0 (or v0.15.0) installs that release, and `nightly`
  # installs the rolling prerelease from main; the latest release otherwise.
  version="${PINGAP_VERSION:-}"
  if [ -n "${version}" ]; then
    case "${version}" in
      v*|nightly) ;;
      *) version="v${version}" ;;
    esac
  else
    version="$(get_latest_release)"
  fi
  if [ -z "${version}" ]; then
    error "Failed to fetch latest release tag from GitHub API."
    exit 1
  fi

  download_and_install "${version}" "${platform}" "${arch}"

  if [ "${INSTALL_SERVICE}" = "1" ]; then
    install_service "${version}" "${platform}"
  fi
}

main
