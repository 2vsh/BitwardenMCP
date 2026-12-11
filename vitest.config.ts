import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // Argon2id key derivation is slow on small VPSes (1 vCPU); the 5 s default flakes there.
    testTimeout: 30_000,
  },
});
