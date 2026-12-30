# Homebrew formula for agent-ssh.
#
# Users install via the tap in this repository:
#
#   brew tap aibunny/agent-ssh https://github.com/aibunny/agent-ssh
#   brew install agent-ssh
#
# To upgrade:
#   brew upgrade agent-ssh
#
# For development / unreleased builds, install from source:
#   brew install --build-from-source Formula/agent-ssh.rb

class AgentSsh < Formula
  desc "Security-first SSH broker — run named commands on named servers without exposing credentials"
  homepage "https://github.com/aibunny/agent-ssh"
  license "MIT"
  version "0.3.0"

  # ---------------------------------------------------------------------------
  # Prebuilt binaries — updated automatically by the release workflow.
  # ---------------------------------------------------------------------------

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aibunny/agent-ssh/releases/download/v#{version}/agent-ssh-aarch64-apple-darwin.tar.gz"
      sha256 "acf1b9a0ff97b8ac127b80e9bd96961eca6c1de2c0dfcae767eee84d62eda7f1"
    else
      url "https://github.com/aibunny/agent-ssh/releases/download/v#{version}/agent-ssh-x86_64-apple-darwin.tar.gz"
      sha256 "a814e94b4895659976a822019aa4c69d3f0e6a77b5561a21f070f87e7ef2a612"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/aibunny/agent-ssh/releases/download/v#{version}/agent-ssh-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "633782a30c0a6c80eff3ab50ca40ffa408ed0dcb4af8c2a40d913ae37162fb08"
    else
      url "https://github.com/aibunny/agent-ssh/releases/download/v#{version}/agent-ssh-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b13f2a2d53344029618ffae7d1f88e4097173a24d2161c703fc286a711599c95"
    end
  end

  # ---------------------------------------------------------------------------
  # Source-based fallback (used by --build-from-source and Homebrew CI).
  # ---------------------------------------------------------------------------

  head do
    url "https://github.com/aibunny/agent-ssh.git", branch: "main"
    depends_on "rust" => :build
  end

  # ---------------------------------------------------------------------------

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args(path: "crates/cli")
    else
      bin.install "agent-ssh"
    end
  end

  def caveats
    <<~EOS
      Quick start:
        agent-ssh init                     # create agent-ssh.toml
        agent-ssh config validate          # check config
        agent-ssh hosts list               # see what is configured

      Full documentation:
        #{homepage}#readme
    EOS
  end

  test do
    # Smoke-test: init should write a valid TOML file.
    system bin/"agent-ssh", "init", "--output", testpath/"agent-ssh.toml"
    assert_predicate testpath/"agent-ssh.toml", :exist?

    output = shell_output("#{bin}/agent-ssh --version")
    assert_match version.to_s, output
  end
end
