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
  version "0.2.0"

  # ---------------------------------------------------------------------------
  # Prebuilt binaries — updated automatically by the release workflow.
  # ---------------------------------------------------------------------------

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/aibunny/agent-ssh/releases/download/v#{version}/agent-ssh-aarch64-apple-darwin.tar.gz"
      sha256 "3a0597a80b63c464cecec6cb3e1247f9b85ff6010491722968eb05b167f126b7"
    else
      url "https://github.com/aibunny/agent-ssh/releases/download/v#{version}/agent-ssh-x86_64-apple-darwin.tar.gz"
      sha256 "48f396534c7b609ba8c1f601f076b066addb64e6f204859411a223ca6a07079b"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/aibunny/agent-ssh/releases/download/v#{version}/agent-ssh-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "00b0fb527d964b29da78770ceb41eb250f4c15c579d478dec9dd535bfcb1d7e4"
    else
      url "https://github.com/aibunny/agent-ssh/releases/download/v#{version}/agent-ssh-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "1f5000e96ccfb05945fa42f366c5b8a4b87858fbf8d08b049c7dcdfbc8bef523"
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
