import { createHmac } from "node:crypto";
function base32Decode(input) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const clean = input.toUpperCase().replace(/[\s=-]/g, "");
    let bits = 0;
    let value = 0;
    const out = [];
    for (const ch of clean) {
        const idx = alphabet.indexOf(ch);
        if (idx === -1)
            throw new Error("invalid base32 TOTP secret");
        value = (value << 5) | idx;
        bits += 5;
        if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 0xff);
            bits -= 8;
        }
    }
    return Buffer.from(out);
}
const STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY";
function steamCode(value) {
    // Steam takes the least significant character first.
    let code = "";
    for (let i = 0; i < 5; i++) {
        code += STEAM_ALPHABET[value % STEAM_ALPHABET.length];
        value = Math.floor(value / STEAM_ALPHABET.length);
    }
    return code;
}
/** RFC 6238 TOTP and Bitwarden's steam:// variant, computed from a single seed. */
export function generateTotp(seed, now = Date.now()) {
    let secret = seed;
    let digits = 6;
    let period = 30;
    let algorithm = "sha1";
    const steam = /^steam:\/\//i.test(seed);
    if (steam) {
        secret = seed.slice("steam://".length);
    }
    else if (seed.startsWith("otpauth://")) {
        const url = new URL(seed);
        secret = url.searchParams.get("secret") ?? "";
        digits = Number(url.searchParams.get("digits") ?? 6);
        period = Number(url.searchParams.get("period") ?? 30);
        algorithm = (url.searchParams.get("algorithm") ?? "SHA1").toLowerCase();
    }
    const key = base32Decode(secret);
    if (!key.length)
        throw new Error("empty TOTP secret");
    const counter = Math.floor(now / 1000 / period);
    const buf = Buffer.alloc(8);
    buf.writeBigUInt64BE(BigInt(counter));
    const hmac = createHmac(algorithm, key).update(buf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const bin = ((hmac[offset] & 0x7f) << 24) |
        ((hmac[offset + 1] & 0xff) << 16) |
        ((hmac[offset + 2] & 0xff) << 8) |
        (hmac[offset + 3] & 0xff);
    const code = steam ? steamCode(bin) : (bin % 10 ** digits).toString().padStart(digits, "0");
    const expiresIn = period - (Math.floor(now / 1000) % period);
    return { code, expiresIn };
}
