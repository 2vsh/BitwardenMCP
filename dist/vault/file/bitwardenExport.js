import { domainMatches, globToRegExp } from "../../policy/match.js";
import { hostnameOf } from "../types.js";
/**
 * Parses an *unencrypted* Bitwarden JSON export (Tools → Export vault → .json).
 * Only login items (type 1) are returned; cards, identities, notes and SSH keys are ignored.
 */
export function parseBitwardenExport(text) {
    let data;
    try {
        data = JSON.parse(text.replace(/^﻿/, ""));
    }
    catch {
        throw new Error("not a JSON file; export your vault as .json (not .csv)");
    }
    if (data.encrypted || data.passwordProtected) {
        throw new Error("this is an encrypted Bitwarden export; export as plain .json, import it, then securely delete the export file");
    }
    if (!Array.isArray(data.items))
        throw new Error("not a Bitwarden JSON export (no items array)");
    const folders = new Map((data.folders ?? []).map((f) => [f.id, f.name]));
    const logins = [];
    let skipped = 0;
    for (const it of data.items) {
        if (it.type !== 1 || !it.login || it.deletedDate || !it.name) {
            skipped++;
            continue;
        }
        logins.push({
            sourceId: String(it.id ?? ""),
            name: it.name,
            folder: (it.folderId && folders.get(it.folderId)) || null,
            uris: (it.login.uris ?? []).map((u) => u.uri ?? "").filter(Boolean),
            username: it.login.username || null,
            password: it.login.password || null,
            totp: it.login.totp || null,
            notes: it.notes || null,
            reprompt: it.reprompt === 1,
        });
    }
    return { logins, skipped };
}
/** A login is selected if it matches ANY of the given folders, name globs or domains (or `all`). */
export function selectLogins(logins, sel) {
    if (sel.all)
        return logins;
    const folders = (sel.folders ?? []).map((f) => f.toLowerCase());
    const names = (sel.names ?? []).map(globToRegExp);
    const domains = sel.domains ?? [];
    return logins.filter((l) => {
        if (folders.includes((l.folder ?? "(none)").toLowerCase()))
            return true;
        if (names.some((r) => r.test(l.name)))
            return true;
        const hosts = l.uris.map(hostnameOf).filter((h) => !!h);
        return domains.some((d) => hosts.some((h) => domainMatches(d, h)));
    });
}
