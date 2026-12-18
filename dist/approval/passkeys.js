import { randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse, } from "@simplewebauthn/server";
/**
 * Registered passkeys, persisted as JSON (mode 0600). Only public keys are stored,
 * so the file is not secret, but anyone who can write it can add their own passkey:
 * keep it next to policy.yaml, outside anything the agent can write.
 */
export class PasskeyStore {
    path;
    data;
    constructor(path) {
        this.path = path;
        this.data = { version: 1, userId: randomBytes(16).toString("base64url"), credentials: [] };
        if (path && existsSync(path)) {
            const parsed = JSON.parse(readFileSync(path, "utf8"));
            if (parsed.version !== 1 || !Array.isArray(parsed.credentials) || typeof parsed.userId !== "string") {
                throw new Error(`passkey store ${path} is not in the expected format`);
            }
            this.data = parsed;
        }
    }
    get userId() {
        return this.data.userId;
    }
    list() {
        return this.data.credentials;
    }
    get(id) {
        return this.data.credentials.find((c) => c.id === id);
    }
    add(p) {
        if (this.get(p.id))
            throw new Error("passkey already registered");
        this.data.credentials.push(p);
        this.save();
    }
    touch(id, counter) {
        const c = this.get(id);
        if (!c)
            return;
        c.counter = counter;
        c.lastUsedAt = new Date().toISOString();
        this.save();
    }
    save() {
        if (!this.path)
            return;
        mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
        const tmp = `${this.path}.${process.pid}.tmp`;
        writeFileSync(tmp, JSON.stringify(this.data, null, 2) + "\n", { mode: 0o600 });
        renameSync(tmp, this.path);
        if (process.platform !== "win32")
            chmodSync(this.path, 0o600);
    }
}
const CHALLENGE_TTL_MS = 2 * 60_000;
/**
 * Sign-in challenges can be requested without being signed in, so cap how many are outstanding:
 * otherwise anyone on the internet could grow this map until the server runs out of memory.
 * When full, the oldest sign-in challenge is dropped (its ceremony fails and can simply be retried).
 */
export const MAX_LOGIN_CHALLENGES = 500;
/**
 * WebAuthn ceremonies for the approval page. Every challenge is single-use, expires after
 * two minutes, and is bound to the browser session it was issued to and (for approvals) to
 * one approval request, so an assertion can't be replayed or moved to another request.
 * User verification (biometric / device PIN) is always required.
 */
export class PasskeyAuth {
    opts;
    rpId;
    origin;
    challenges = new Map();
    constructor(opts) {
        this.opts = opts;
        const u = new URL(opts.origin);
        this.origin = u.origin;
        this.rpId = u.hostname;
    }
    get store() {
        return this.opts.store;
    }
    remember(challenge, entry) {
        const now = Date.now();
        let logins = 0;
        for (const [k, v] of this.challenges) {
            if (v.expires < now)
                this.challenges.delete(k);
            else if (v.purpose === "login")
                logins++;
        }
        if (entry.purpose === "login") {
            // Map iteration is insertion order, so the first login entries are the oldest.
            for (const [k, v] of this.challenges) {
                if (logins < MAX_LOGIN_CHALLENGES)
                    break;
                if (v.purpose === "login") {
                    this.challenges.delete(k);
                    logins--;
                }
            }
        }
        this.challenges.set(challenge, { ...entry, expires: now + CHALLENGE_TTL_MS });
    }
    /** Test hook: number of outstanding challenges. */
    outstandingChallenges() {
        return this.challenges.size;
    }
    /** Looks up and consumes the challenge embedded in a response's clientDataJSON. */
    consume(clientDataJSON, purpose, binding, requestId) {
        let challenge;
        try {
            challenge = JSON.parse(Buffer.from(String(clientDataJSON), "base64url").toString("utf8")).challenge;
        }
        catch {
            throw new Error("malformed passkey response");
        }
        const entry = typeof challenge === "string" ? this.challenges.get(challenge) : undefined;
        if (!entry || typeof challenge !== "string")
            throw new Error("unknown or expired challenge");
        this.challenges.delete(challenge);
        if (entry.expires < Date.now())
            throw new Error("challenge expired");
        if (entry.purpose !== purpose || entry.binding !== binding || entry.requestId !== requestId) {
            throw new Error("challenge was issued for something else");
        }
        return challenge;
    }
    async registrationOptions(binding) {
        const opts = await generateRegistrationOptions({
            rpName: this.opts.rpName ?? "Bitwarden MCP approvals",
            rpID: this.rpId,
            userName: "approver",
            userDisplayName: "Bitwarden MCP approver",
            userID: Buffer.from(this.store.userId, "base64url"),
            attestationType: "none",
            excludeCredentials: this.store.list().map((c) => ({ id: c.id, transports: c.transports })),
            authenticatorSelection: { residentKey: "required", userVerification: "required" },
            timeout: CHALLENGE_TTL_MS,
        });
        this.remember(opts.challenge, { purpose: "register", binding });
        return opts;
    }
    async verifyRegistration(response, binding, name) {
        const expectedChallenge = this.consume(response?.response?.clientDataJSON, "register", binding);
        const v = await verifyRegistrationResponse({
            response,
            expectedChallenge,
            expectedOrigin: this.origin,
            expectedRPID: this.rpId,
            requireUserVerification: true,
        });
        if (!v.verified)
            throw new Error("passkey registration could not be verified");
        const { credential } = v.registrationInfo;
        const stored = {
            id: credential.id,
            publicKey: Buffer.from(credential.publicKey).toString("base64url"),
            counter: credential.counter,
            transports: credential.transports,
            // Shown on the page and written to the log: keep it to one short line of printable text.
            name: name.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu, " ").trim().slice(0, 64) || "passkey",
            createdAt: new Date().toISOString(),
        };
        this.store.add(stored);
        return stored;
    }
    async authenticationOptions(binding, purpose, requestId) {
        const opts = await generateAuthenticationOptions({
            rpID: this.rpId,
            allowCredentials: this.store.list().map((c) => ({ id: c.id, transports: c.transports })),
            userVerification: "required",
            timeout: CHALLENGE_TTL_MS,
        });
        this.remember(opts.challenge, { purpose, binding, requestId });
        return opts;
    }
    /** Throws unless the assertion is valid, user-verified, fresh and bound to this purpose/session/request. */
    async verifyAuthentication(response, binding, purpose, requestId) {
        const expectedChallenge = this.consume(response?.response?.clientDataJSON, purpose, binding, requestId);
        const cred = typeof response.id === "string" ? this.store.get(response.id) : undefined;
        if (!cred)
            throw new Error("unknown passkey");
        const v = await verifyAuthenticationResponse({
            response,
            expectedChallenge,
            expectedOrigin: this.origin,
            expectedRPID: this.rpId,
            requireUserVerification: true,
            credential: { id: cred.id, publicKey: Buffer.from(cred.publicKey, "base64url"), counter: cred.counter, transports: cred.transports },
        });
        if (!v.verified || !v.authenticationInfo.userVerified)
            throw new Error("passkey assertion could not be verified");
        this.store.touch(cred.id, v.authenticationInfo.newCounter);
        return cred;
    }
}
