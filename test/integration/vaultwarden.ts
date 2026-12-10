/**
 * Creates an account on a Vaultwarden test server, doing the client-side key setup that the
 * Bitwarden clients normally do (the CLI can't register accounts). Test-only code.
 */
import { createCipheriv, createHmac, generateKeyPairSync, pbkdf2Sync, randomBytes } from "node:crypto";

const KDF_ITERATIONS = 600_000;

function hkdfExpand(prk: Buffer, info: string, len: number): Buffer {
  // HKDF-Expand only (Bitwarden stretches the master key without an extract step).
  const out: Buffer[] = [];
  let prev = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < len; i++) {
    prev = createHmac("sha256", prk).update(Buffer.concat([prev, Buffer.from(info), Buffer.from([i])])).digest();
    out.push(prev);
  }
  return Buffer.concat(out).subarray(0, len);
}

/** EncString type 2: AES-256-CBC + HMAC-SHA256. */
function encString(plain: Buffer, encKey: Buffer, macKey: Buffer): string {
  const iv = randomBytes(16);
  const c = createCipheriv("aes-256-cbc", encKey, iv);
  const ct = Buffer.concat([c.update(plain), c.final()]);
  const mac = createHmac("sha256", macKey).update(Buffer.concat([iv, ct])).digest();
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${mac.toString("base64")}`;
}

export async function registerAccount(serverUrl: string, email: string, password: string): Promise<void> {
  const masterKey = pbkdf2Sync(password, email.toLowerCase(), KDF_ITERATIONS, 32, "sha256");
  const masterPasswordHash = pbkdf2Sync(masterKey, password, 1, 32, "sha256").toString("base64");
  const stretchedEnc = hkdfExpand(masterKey, "enc", 32);
  const stretchedMac = hkdfExpand(masterKey, "mac", 32);
  const userKey = randomBytes(64);
  const key = encString(userKey, stretchedEnc, stretchedMac);
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pub = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const priv = encString(privateKey.export({ type: "pkcs8", format: "der" }) as Buffer, userKey.subarray(0, 32), userKey.subarray(32));
  const base = serverUrl.replace(/\/$/, "");
  const post = (path: string, body: unknown) =>
    fetch(base + path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

  // Current Vaultwarden: two-step registration. With no mail server configured, step 1 returns the token directly.
  const step1 = await post("/identity/accounts/register/send-verification-email", { email, name: "bwmcp-test", receiveMarketingEmails: false });
  if (step1.ok) {
    const token = (await step1.text()).replace(/^"|"$/g, "");
    const r = await post("/identity/accounts/register/finish", {
      email,
      emailVerificationToken: token || undefined,
      masterPasswordHash,
      masterPasswordHint: null,
      userSymmetricKey: key,
      userAsymmetricKeys: { publicKey: pub, encryptedPrivateKey: priv },
      kdf: 0,
      kdfIterations: KDF_ITERATIONS,
    });
    if (r.ok) return;
    throw new Error(`could not register test account: ${r.status} ${(await r.text()).slice(0, 300)}`);
  }
  // Older servers: one-step registration.
  const r = await post("/api/accounts/register", {
    email,
    name: "bwmcp-test",
    masterPasswordHash,
    masterPasswordHint: null,
    key,
    kdf: 0,
    kdfIterations: KDF_ITERATIONS,
    keys: { publicKey: pub, encryptedPrivateKey: priv },
  });
  if (!r.ok) throw new Error(`could not register test account: ${r.status} ${(await r.text()).slice(0, 300)}`);
}
