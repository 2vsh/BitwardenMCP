import { describe, expect, it } from "vitest";
import { generateTotp } from "../src/vault/totp.js";

describe("totp", () => {
  it("matches the RFC 6238 SHA1 test vector", () => {
    const uri = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";
    expect(generateTotp(uri, 59_000)).toEqual({ code: "94287082", expiresIn: 1 });
    expect(generateTotp(uri, 1111111109_000).code).toBe("07081804");
  });
});
