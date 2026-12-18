import { describe, expect, it } from "vitest";
import { generateTotp } from "../src/vault/totp.js";

describe("totp", () => {
  // Public test vector from bitwarden/sdk-internal, crates/bitwarden-vault/src/totp.rs.
  it("matches Bitwarden Steam Guard at the start and end of a 30-second window", () => {
    const seed = "steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ";
    const start = Date.parse("2023-01-01T00:00:00Z");
    expect(generateTotp(seed, start)).toEqual({ code: "7W6CJ", expiresIn: 30 });
    expect(generateTotp(seed.toUpperCase(), start + 29_999)).toEqual({ code: "7W6CJ", expiresIn: 1 });
    expect(generateTotp(seed, start + 30_000).code).not.toBe("7W6CJ");
  });

  it.each(["steam://", "steam://A", "steam://invalid!"])("rejects malformed Steam keys (%s)", (seed) => {
    expect(() => generateTotp(seed)).toThrow();
  });

  it("matches the RFC 6238 SHA1 test vector", () => {
    const uri = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";
    expect(generateTotp(uri, 59_000)).toEqual({ code: "94287082", expiresIn: 1 });
    expect(generateTotp(uri, 1111111109_000).code).toBe("07081804");
  });
});
