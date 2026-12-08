import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import { build } from "./build.mts";
import { MAX_FEED_BYTES, SITE_URL, parseFeed } from "./feed.mts";
import { servePreview } from "./preview.mts";

const SOURCE = join(import.meta.dirname, "advisories.json");
const EXAMPLES = join(import.meta.dirname, "examples", "advisories.json");

function fixture(): { advisories: Record<string, unknown>[]; conditionalAdvisories: Record<string, unknown>[] } {
    return JSON.parse(readFileSync(EXAMPLES, "utf8"));
}

function parse(feed: unknown) {
    return parseFeed(Buffer.from(JSON.stringify(feed)));
}

function tempDirectory(t: TestContext): string {
    const directory = mkdtempSync(join(tmpdir(), "secswitch-advisories-"));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    return directory;
}

test("production feed excludes example values", () => {
    const published = parseFeed(readFileSync(SOURCE));
    const exampleIds = new Set(parseFeed(readFileSync(EXAMPLES)).map(({ id }) => id.toLowerCase()));
    assert.ok(published.every(({ id }) => !exampleIds.has(id.toLowerCase())));
});

test("invalid affected ranges and blank clauses are rejected", () => {
    const feed = fixture();
    for (const value of [
        "", ">=1.2.0 || || <3.0", ">=1.2.0||||<3.0", ">=1.2.0&&",
        ">=1.2.0 &&&& <3.0", ">=1.2.0-beta", "! || <3.0",
    ]) {
        feed.advisories[0].affectedVersions = value;
        assert.throws(() => parse(feed), /advisories\[0\]/u, value);
    }
});

test("the offered fix is outside the affected range with four-part comparison", () => {
    const feed = fixture();
    const advisory = feed.advisories[1];
    advisory.fixedVersion = "1.2.0.0";
    assert.equal(parse(feed).length, 3);
    advisory.affectedVersions = "<=1.2.0";
    assert.throws(() => parse(feed), /fixedVersion is within affectedVersions/u);
});

test("conditional advisories accept native dependency names and conditions", () => {
    const feed = fixture();
    const advisory = feed.conditionalAdvisories[0];
    delete advisory.dependencies;
    const dependencies = [
        { Identifier: "Example" },
        { identifier: "Another.Example", Condition: null },
        { Identifier: "Example.Three", condition: " \t " },
        { Identifier: "Example.Conflicting", Condition: "!" },
        { Identifier: "Example.Alternative", Condition: "! || >=2.0.0" },
        { IDENTIFIER: "BTCPayServer", CONDITION: ">=2.4.7 && <3.0.0" },
    ];
    advisory.Dependencies = dependencies;
    assert.deepEqual(parse(feed).find(({ id }) => id === "EXAMPLE-COMBINED")?.dependencies, [
        { identifier: "Example" },
        { identifier: "Another.Example", condition: null },
        { identifier: "Example.Three", condition: " \t " },
        { identifier: "Example.Conflicting", condition: "!" },
        { identifier: "Example.Alternative", condition: "! || >=2.0.0" },
        { identifier: "BTCPayServer", condition: ">=2.4.7 && <3.0.0" },
    ]);
    advisory.dependencies = dependencies;
    assert.throws(() => parse(feed), /Duplicate JSON key/u);
    delete advisory.dependencies;
    dependencies[0].identifier = "Duplicate";
    assert.throws(() => parse(feed), /Duplicate JSON key/u);
});

test("direct, self, legacy and malformed dependencies are rejected", () => {
    const feed = fixture();
    const advisory = feed.conditionalAdvisories[0];
    feed.advisories.push({ ...advisory });
    assert.throws(() => parse(feed), /direct advisories cannot declare dependencies/u);
    feed.advisories.pop();

    advisory.dependencies = [{ identifier: "BTCPAYSERVER.PLUGINS.EXAMPLE" }];
    assert.throws(() => parse(feed), /cannot depend on its own target/u);
    for (const condition of [false, "1.2.0", ">=1.2.0 || || <3.0", ">=1.2.0&&", "! || "]) {
        advisory.dependencies = [{ identifier: "Another.Example", condition }];
        assert.throws(() => parse(feed), /dependencies\[0\]/u, String(condition));
    }

    delete advisory.dependencies;
    assert.throws(() => parse(feed), /dependencies must be a nonempty array/u);
    advisory.dependencies = [];
    assert.throws(() => parse(feed), /dependencies must be a nonempty array/u);
    advisory.requires = { identifier: "Example", affectedVersions: ">=1.0" };
    assert.throws(() => parse(feed), /replace requires with dependencies/u);
    delete advisory.requires;
    advisory.identifier = "BTCPayServer";
    advisory.dependencies = [{ identifier: "Example" }];
    assert.throws(() => parse(feed), /target must be a plugin/u);
});

test("ambiguous and oversized feed JSON is rejected", () => {
    const feed = fixture();
    feed.advisories[0].id = "example-combined";
    assert.throws(() => parse(feed), /duplicate advisory id/u);
    assert.throws(() => parseFeed(Buffer.from('{"advisories":[],"advisories":[]}')), /Duplicate JSON key/u);
    assert.throws(() => parseFeed(Buffer.from('{"advisories":[],"adv\\u0069sories":[]}')), /Duplicate JSON key/u);
    assert.throws(() => parseFeed(Buffer.alloc(MAX_FEED_BYTES + 1)), /exceeds/u);
    assert.throws(() => parseFeed(Buffer.from([0xff])), /valid for encoding/u);
});

test("publisher allowlists fields, UTC dates, severity and HTTPS links", () => {
    for (const [field, value, expected] of [
        ["url", "javascript:alert(1)", /Invalid HTTPS URL/u],
        ["url", "https://admin@example.invalid/", /Invalid HTTPS URL/u],
        ["publishedAt", "2026-02-30T09:00:00Z", /Invalid UTC date/u],
        ["severity", "7", /invalid severity/u],
        ["command", "disable", /unexpected fields/u],
    ] as const) {
        const feed = fixture();
        feed.advisories[0][field] = value;
        assert.throws(() => parse(feed), expected);
    }
});

test("one source builds interlinked HTML, RSS and byte-identical JSON", (t) => {
    const output = tempDirectory(t);
    const raw = readFileSync(EXAMPLES);
    const entries = parseFeed(raw);
    assert.equal(build(EXAMPLES, output), 3);
    assert.deepEqual(readFileSync(join(output, "advisories.json")), raw);
    const rss = readFileSync(join(output, "rss.xml"), "utf8");
    const index = readFileSync(join(output, "index.html"), "utf8");
    const items = [...rss.matchAll(/<item>(.*?)<\/item>/gsu)];
    assert.equal(items.length, entries.length);
    for (const [position, entry] of entries.entries()) {
        const item = items[position][1];
        const url = SITE_URL + "/" + entry.id + "/";
        assert.ok(index.includes('href="' + entry.id + '/"'));
        assert.ok(item.includes("<link>" + url + "</link>"));
        assert.ok(item.includes('<guid isPermaLink="true">' + url + "</guid>"));
        const date = item.match(/<pubDate>(.*?)<\/pubDate>/u)?.[1];
        assert.ok(date && Number.isFinite(Date.parse(date)));
        const page = readFileSync(join(output, entry.id, "index.html"), "utf8");
        assert.ok(page.includes(entry.identifier));
        for (const dependency of entry.dependencies ?? []) assert.ok(page.includes(dependency.identifier));
        if (entry.id === "EXAMPLE-COMBINED") {
            assert.ok(page.includes("Every condition must match"));
            assert.ok(page.includes("must be absent"));
        }
    }
    assert.throws(() => build(EXAMPLES, output), /Output directory must be empty/u);
});

test("titles and descriptions are escaped for HTML and RSS", (t) => {
    const directory = tempDirectory(t);
    const source = join(directory, "source.json");
    const output = join(directory, "site");
    const feed = fixture();
    feed.advisories[0].title = "BTCPay <script>";
    feed.advisories[0].summary = 'A & B <script> with a quote and a key-shaped value "}:"';
    writeFileSync(source, JSON.stringify(feed));
    build(source, output);
    const index = readFileSync(join(output, "index.html"), "utf8");
    const rss = readFileSync(join(output, "rss.xml"), "utf8");
    assert.ok(index.includes("BTCPay &lt;script&gt;"));
    assert.ok(!index.includes("<script>"));
    assert.ok(rss.includes("<title>BTCPay &lt;script&gt;</title>"));
    assert.ok(rss.includes("A &amp;amp; B &amp;lt;script&amp;gt;"));
});

test("the preview only binds loopback and serves the generated endpoints", async (t) => {
    const output = tempDirectory(t);
    build(EXAMPLES, output);
    const server = servePreview(output, 0);
    await once(server, "listening");
    t.after(() => new Promise<void>((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
    }));
    const address = server.address();
    assert.ok(address && typeof address === "object");
    assert.equal(address.address, "127.0.0.1");
    const base = "http://" + address.address + ":" + address.port;
    const site = await fetch(base + "/");
    assert.equal(site.status, 200);
    assert.match(await site.text(), /BTCPay Security Advisories/u);
    const json = await fetch(base + "/advisories.json");
    assert.equal(json.status, 200);
    assert.deepEqual(Buffer.from(await json.arrayBuffer()), readFileSync(EXAMPLES));
    const rss = await fetch(base + "/rss.xml", { method: "HEAD" });
    assert.equal(rss.status, 200);
    assert.equal(rss.headers.get("content-type"), "application/rss+xml; charset=utf-8");
    const advisory = await fetch(base + "/EXAMPLE-COMBINED/");
    assert.equal(advisory.status, 200);
    assert.match(await advisory.text(), /Every condition must match/u);
    assert.equal((await fetch(base + "/index.html/")).status, 404);
    assert.equal((await fetch(base + "/advisories.json", { method: "POST" })).status, 405);
});
