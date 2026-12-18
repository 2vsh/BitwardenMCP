/**
 * Values that must never appear in logs or error messages (session keys, master passwords
 * while an unlock is in progress). Anything we print goes through `redact` first as a
 * last line of defence; the main defence is never formatting secrets into strings at all.
 */
class SecretRegistry {
    values = new Set();
    add(v) {
        if (v && v.length >= 4)
            this.values.add(v);
    }
    delete(v) {
        this.values.delete(v);
    }
    redact(text) {
        let out = text;
        for (const v of this.values)
            if (out.includes(v))
                out = out.split(v).join("[redacted]");
        return out;
    }
}
export const secrets = new SecretRegistry();
export const redact = (text) => secrets.redact(text);
