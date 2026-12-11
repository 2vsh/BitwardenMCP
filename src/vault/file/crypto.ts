import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { argon2idAsync } from "@noble/hashes/argon2.js";

/**
 * Crypto for the encrypted file vault.
 *
 *  - Key derivation: Argon2id (RFC 9106). Defaults follow the RFC's second recommended
 *    option (64 MiB, t=3, p=4 lanes), which takes well under a second on a small VPS.
 *  - Encryption: AES-256-GCM with a fresh random 96-bit nonce per write. Every box is bound to
 *    its purpose and item id through the GCM additional data, so a file can't be swapped
 *    for another item's file or another section without failing authentication.
 */

export interface KdfParams {
  alg: "argon2id";
  /** Iterations. */
  t: number;
  /** Memory in KiB. */
  m: number;
  /** Parallelism (lanes). */
  p: number;
  /** base64 salt, 16 bytes. */
  salt: string;
}

/** An encrypted value: base64 nonce and base64 ciphertext with the 16-byte GCM tag appended. */
export interface Box {
  n: string;
  c: string;
}

export const DEFAULT_KDF = { t: 3, m: 64 * 1024, p: 4 } as const;
/** Lower bounds enforced when reading a vault header, so a tampered header can't silently weaken the KDF. */
const MIN_KDF = { t: 2, m: 19 * 1024, p: 1 } as const;

export function newKdfParams(overrides: Partial<Pick<KdfParams, "t" | "m" | "p">> = {}): KdfParams {
  return { alg: "argon2id", ...DEFAULT_KDF, ...overrides, salt: randomBytes(16).toString("base64") };
}

export function checkKdfParams(k: KdfParams): void {
  if (k.alg !== "argon2id") throw new Error(`unsupported KDF ${String(k.alg)}`);
  const salt = Buffer.from(k.salt ?? "", "base64");
  if (salt.length < 16) throw new Error("vault header has a short salt");
  if (![k.t, k.m, k.p].every((x) => typeof x === "number" && Number.isInteger(x))) throw new Error("vault header has malformed KDF parameters");
  if (k.m < 8 * k.p) throw new Error("vault header has KDF memory below 8 KiB per lane");
  if (k.t < MIN_KDF.t || k.m < MIN_KDF.m || k.p < MIN_KDF.p) {
    throw new Error("vault header has KDF parameters below the minimum; refusing to use it");
  }
  if (k.m > 4 * 1024 * 1024 || k.t > 64 || k.p > 64) throw new Error("vault header has unreasonable KDF parameters");
}

export async function deriveKey(password: string, k: KdfParams): Promise<Buffer> {
  const out = await argon2idAsync(password.normalize("NFC"), Buffer.from(k.salt, "base64"), { t: k.t, m: k.m, p: k.p, dkLen: 32 });
  const key = Buffer.from(out);
  out.fill(0);
  return key;
}

export function seal(key: Buffer, plaintext: Buffer, aad: string): Box {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const c = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  return { n: nonce.toString("base64"), c: c.toString("base64") };
}

export class DecryptError extends Error {}

export function open(key: Buffer, box: Box, aad: string): Buffer {
  try {
    const nonce = Buffer.from(box.n, "base64");
    const data = Buffer.from(box.c, "base64");
    if (nonce.length !== 12 || data.length < 16) throw new Error("malformed");
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(Buffer.from(aad, "utf8"));
    decipher.setAuthTag(data.subarray(data.length - 16));
    return Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]);
  } catch {
    throw new DecryptError("decryption failed (wrong password, or the file was modified)");
  }
}

export function sealJson(key: Buffer, value: unknown, aad: string): Box {
  const buf = Buffer.from(JSON.stringify(value), "utf8");
  try {
    return seal(key, buf, aad);
  } finally {
    buf.fill(0);
  }
}

export function openJson<T>(key: Buffer, box: Box, aad: string): T {
  const buf = open(key, box, aad);
  try {
    return JSON.parse(buf.toString("utf8")) as T;
  } finally {
    buf.fill(0);
  }
}
