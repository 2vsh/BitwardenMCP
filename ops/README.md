# Reviewed releases

This upgrade assumes a working user service, an existing bare source.git, current and last-good release symlinks under ~/.local/share/bwmcp, and a valid policy. The deployment target is Ubuntu with Node 22, git, Python 3, npm, curl, systemd user namespaces and cgroup memory controls.

1. Create a dedicated Ed25519 signing key on the review workstation at ~/.ssh/bwmcp-release. Keep the private key off the server. Install only the public key, prefixed by the principal "reviewer " on one line in ~/.local/share/bwmcp/allowed_signers. Pin the fingerprint independently.
2. Stop the previous timer, install deploy.sh as mode 0700 under that directory and install http.conf, tunnel.conf and deploy.conf as drop-ins for bwmcp.service, bwmcp-tunnel.service and bwmcp-deploy.service respectively. Reload the user manager, restart and verify the services, then enable the timer. Never run the old build-on-host installer over this setup.
3. Review all changes including CI, the lockfile and build tools. Test and push main. From that clean checkout run ./ops/publish.sh to authorize that specific revision. Only sign trusted code. The workstation runs the compiler and holds the key. For stronger separation use a dedicated builder and hardware-backed signing.
4. The timer checks main, the pinned signature on the release commit, its sole parent, the manifests and the corresponding GitHub Actions CI result. The public tag bwmcp-<full-sha> contains compiled JavaScript and manifests. Production installs locked dependencies with lifecycle scripts disabled. Main alone cannot cause a build or activation. Missing approvals or failed checks leave the previous release running.
5. Inspect journalctl --user -u bwmcp-deploy.service and compare current/.revision with main. A failed service health check restores the last good symlink. Back up policy and state separately before migrations. Rollback does not revert data.

The HTTP and tunnel units use separate filesystem views. User units still share an administrative Unix account, including SSH stdio sessions. Use separate OS accounts for a stronger boundary. Measure memory after workload changes.
