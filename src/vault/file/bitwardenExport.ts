import { domainMatches, globToRegExp } from "../../policy/match.js";
import { hostnameOf } from "../types.js";

/** A login parsed out of a Bitwarden JSON export. */
export interface ExportedLogin {
  sourceId: string;
  name: string;
  folder: string | null;
  uris: string[];
  username: string | null;
  password: string | null;
  totp: string | null;
  notes: string | null;
  reprompt: boolean;
}

interface BwExport {
  encrypted?: boolean;
  passwordProtected?: boolean;
  folders?: { id: string; name: string }[];
  items?: Array<{
    id?: string;
    type?: number;
    name?: string;
    notes?: string | null;
    folderId?: string | null;
    reprompt?: number;
    deletedDate?: string | null;
    login?: { username?: string | null; password?: string | null; totp?: string | null; uris?: { uri?: string | null }[] | null } | null;
  }>;
}

/**
 * Parses an *unencrypted* Bitwarden JSON export (Tools → Export vault → .json).
 * Only login items (type 1) are returned; cards, identities, notes and SSH keys are ignored.
 */
export function parseBitwardenExport(text: string): { logins: ExportedLogin[]; skipped: number } {
  let data: BwExport;
  try {
    data = JSON.parse(text.replace(/^﻿/, ""));
  } catch {
    throw new Error("not a JSON file; export your vault as .json (not .csv)");
  }
  if (data.encrypted || data.passwordProtected) {
    throw new Error("this is an encrypted Bitwarden export; export as plain .json, import it, then securely delete the export file");
  }
  if (!Array.isArray(data.items)) throw new Error("not a Bitwarden JSON export (no items array)");
  const folders = new Map((data.folders ?? []).map((f) => [f.id, f.name]));
  const logins: ExportedLogin[] = [];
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

export interface ImportSelector {
  folders?: string[];
  names?: string[];
  domains?: string[];
  all?: boolean;
}

/** A login is selected if it matches ANY of the given folders, name globs or domains (or `all`). */
export function selectLogins(logins: ExportedLogin[], sel: ImportSelector): ExportedLogin[] {
  if (sel.all) return logins;
  const folders = (sel.folders ?? []).map((f) => f.toLowerCase());
  const names = (sel.names ?? []).map(globToRegExp);
  const domains = sel.domains ?? [];
  return logins.filter((l) => {
    if (folders.includes((l.folder ?? "(none)").toLowerCase())) return true;
    if (names.some((r) => r.test(l.name))) return true;
    const hosts = l.uris.map(hostnameOf).filter((h): h is string => !!h);
    return domains.some((d) => hosts.some((h) => domainMatches(d, h)));
  });
}
