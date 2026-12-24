# Homebrew tap formula template for Pingap (`-full` default release build).
# Copy to `<your-tap-repo>/Formula/pingap.rb` and replace the version and
# SHA-256 placeholders for the target release tag before publishing.
class Pingap < Formula
  desc "High-performance reverse proxy and application gateway based on Cloudflare Pingora"
  homepage "https://pingap.io"
  version "0.18.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/vicanso/pingap/releases/download/v#{version}/pingap-darwin-aarch64-full.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_AARCH64_FULL_SHA256"
    end

    on_intel do
      url "https://github.com/vicanso/pingap/releases/download/v#{version}/pingap-darwin-x86-full.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_X86_FULL_SHA256"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/vicanso/pingap/releases/download/v#{version}/pingap-linux-musl-aarch64-full.tar.gz"
      sha256 "REPLACE_WITH_LINUX_MUSL_AARCH64_FULL_SHA256"
    end

    on_intel do
      url "https://github.com/vicanso/pingap/releases/download/v#{version}/pingap-linux-musl-x86-full.tar.gz"
      sha256 "REPLACE_WITH_LINUX_MUSL_X86_FULL_SHA256"
    end
  end

  def install
    binary = if OS.mac?
      Hardware::CPU.arm? ? "pingap-darwin-aarch64-full" : "pingap-darwin-x86-full"
    else
      Hardware::CPU.arm? ? "pingap-linux-musl-aarch64-full" : "pingap-linux-musl-x86-full"
    end
    bin.install binary => "pingap"
  end

  def post_install
    (etc/"pingap/conf").mkpath
    (var/"pingap").mkpath
    (var/"log/pingap").mkpath
  end

  def caveats
    <<~EOS
      This formula installs the -full release build (including Prometheus metrics,
      OpenTelemetry tracing, and image optimization).

      Add your configuration under:
        #{etc}/pingap/conf

      Generate a starter config and validate it before starting the service:
        pingap --template > #{etc}/pingap/conf/basic.toml
        pingap -c #{etc}/pingap/conf -t --strict

      Then start Pingap via brew services (use sudo if binding ports < 1024):
        brew services start pingap
    EOS
  end

  service do
    run [opt_bin/"pingap", "-c", etc/"pingap/conf", "--autoreload"]
    keep_alive true
    working_dir var/"pingap"
    log_path var/"log/pingap/pingap.log"
    error_log_path var/"log/pingap/pingap.err.log"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pingap --version")
    assert_match "[servers.httpServer]", shell_output("#{bin}/pingap --template")

    (testpath/"pingap.toml").write <<~TOML
      [basic]
      pid_file = "#{testpath}/pingap.pid"

      [upstreams.backend]
      addrs = ["127.0.0.1:6189"]

      [locations.root]
      upstream = "backend"
      path = "/"

      [servers.test]
      addr = "127.0.0.1:6188"
      locations = ["root"]
    TOML

    system bin/"pingap", "-c", testpath/"pingap.toml", "-t", "--strict"
  end
end
