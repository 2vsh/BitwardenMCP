import { MemoryBackend } from "./vault/memory.js";
/** A small fake vault for trying the server without a real Bitwarden account. */
export function demoVault() {
    return new MemoryBackend({
        folders: { "f0000000-0000-4000-8000-000000000001": "Dev", "f0000000-0000-4000-8000-000000000002": "Finance" },
        items: [
            { id: "a0000000-0000-4000-8000-000000000001", name: "GitHub", folderId: "f0000000-0000-4000-8000-000000000001", uris: ["https://github.com/login"], username: "dev@example.com", password: "demo-github-pw", totpSeed: "JBSWY3DPEHPK3PXP" },
            { id: "a0000000-0000-4000-8000-000000000002", name: "Vercel", folderId: "f0000000-0000-4000-8000-000000000001", uris: ["https://vercel.com"], username: "dev@example.com", password: "demo-vercel-pw" },
            { id: "a0000000-0000-4000-8000-000000000003", name: "Staging admin", folderId: "f0000000-0000-4000-8000-000000000001", uris: ["https://staging.example.com/admin"], username: "admin", password: "demo-staging-pw" },
            { id: "a0000000-0000-4000-8000-000000000004", name: "Chase", folderId: "f0000000-0000-4000-8000-000000000002", uris: ["https://chase.com"], username: "me", password: "demo-bank-pw", reprompt: true },
        ],
    });
}
