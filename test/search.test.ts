import { describe, expect, it, vi } from "vitest";
import { IDS, setup } from "./helpers.js";

describe("search matches only visible metadata", () => {
  it("excludes private parts of a login URL from text matching", async () => {
    const { broker, vault } = setup();
    await vault.update(IDS.github, { uris: ["https://hiddenuser:privatepass@github.com:8443/privatepath?token=privatequery#privatefragment"] });
    for (const query of ["hiddenuser", "privatepass", "8443", "privatepath", "privatequery", "privatefragment"]) {
      expect(await broker.search({ query })).toEqual({ results: [], truncated: false });
    }
    expect((await broker.search({ query: "HUB.COM" })).results.map((r) => r.id)).toEqual([IDS.github]);
  });

  it("matches URL searches by hostname and subdomains even when the backend returns unrelated candidates", async () => {
    const { broker, vault, audit } = setup();
    const items = await vault.search({});
    const search = vi.spyOn(vault, "search").mockResolvedValue(items);
    const log = vi.spyOn(audit, "write");
    const domain = "https://example.com/secretpath?token=hidden";
    expect((await broker.search({ domain })).results.map((r) => r.id)).toEqual([IDS.staging]);
    expect(JSON.stringify([search.mock.calls, log.mock.calls])).not.toContain("secretpath");
    expect((await broker.search({ domain, query: "GitHub" })).results).toEqual([]);
    expect((await broker.search({ domain: "ample.com" })).results).toEqual([]);
    await expect(broker.search({ domain: "https://" })).rejects.toThrow(/valid domain/);
  });
});
