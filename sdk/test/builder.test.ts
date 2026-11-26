import fc from "fast-check";
import { describe, expect, it, vi } from "vitest";
import { parse } from "yaml";
import { CoreModelBuilder, PhantomApiError, PhantomClient, SecurityModel, toYAML, validateModel } from "../src/index.js";
import { reportsPlatform } from "../examples/reports-platform.js";

describe("builders", () => {
  it("builds the reports platform and serialises it to YAML that parses back", () => {
    const model = reportsPlatform();
    const doc = model.toJSON();
    expect(doc.security?.endpoints?.["get-report"]?.effects).toEqual([{ forward: { to: "render", identity: "service" } }]);
    expect(parse(model.toYAML())).toEqual(doc);
    expect(validateModel(doc)).toEqual([]);
  });

  it("builds core-language models", () => {
    const m = new CoreModelBuilder("counter")
      .variable("n", { type: "int[0..3]" })
      .action("inc", { guard: "n < 3", effect: "n := n + 1" })
      .invariant("small", { always: "n <= 3", severity: "low" });
    expect(parse(m.toYAML())).toEqual(m.toJSON());
    expect(validateModel(m.toJSON())).toEqual([]);
  });

  it("reports broken references and expressions", () => {
    const doc = new SecurityModel("broken")
      .role("viewer", ["r"], { inherits: ["ghost"] })
      .user("u", { roles: ["nobody"] })
      .resource("doc", { read: "r", owner: "stranger" })
      .service("api")
      .endpoint("e", { service: "missing", effects: [{ forward: "nowhere" }, { serve: "cache" }] })
      .invariant("bad", { always: "a and" })
      .toJSON();
    const messages = validateModel(doc).map((i) => `${i.path}: ${i.message}`);
    expect(messages).toEqual(
      expect.arrayContaining([
        "security.roles.viewer.inherits: unknown role 'ghost'",
        "security.users.u.roles: unknown role 'nobody'",
        "security.resources.doc.owner: unknown user 'stranger'",
        "security.endpoints.e.service: unknown service 'missing'",
        "security.endpoints.e.effects[0]: unknown endpoint 'nowhere'",
        "security.endpoints.e.effects[1]: unknown store 'cache'",
      ]),
    );
    expect(messages.some((m) => m.startsWith("invariants.bad:"))).toBe(true);
  });
});

describe("yaml emitter", () => {
  const json = fc.letrec<{ v: unknown }>((tie) => ({
    v: fc.oneof(
      { depthSize: "small" },
      fc.string(),
      fc.constantFrom("yes", "no", "on", "off", "null", "true", "1.5", "0x1f", "- item", "a: b", "#x", " lead", "trail ", "multi\nline"),
      fc.integer(),
      fc.boolean(),
      fc.array(tie("v"), { maxLength: 4 }),
      fc.dictionary(fc.string({ minLength: 1, maxLength: 8 }), tie("v"), { maxKeys: 4 }),
    ),
  })).v;

  it("round-trips arbitrary JSON values through a YAML parser (property)", () => {
    fc.assert(
      fc.property(fc.dictionary(fc.string({ minLength: 1, maxLength: 8 }), json, { maxKeys: 5 }), (value) => {
        const back = parse(toYAML(value));
        const norm = (x: unknown): unknown => JSON.parse(JSON.stringify(x, (_k, v) => (typeof v === "string" && v.includes("\n") ? v.replace(/\n+$/, "") : v)));
        expect(norm(back ?? {})).toEqual(norm(value));
      }),
      { numRuns: 300 },
    );
  });
});

describe("client", () => {
  it("sends the API key and surfaces model errors", async () => {
    const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      expect((init?.headers as Record<string, string>)["X-API-Key"]).toBe("k");
      return new Response(JSON.stringify({ ok: false, error: { message: "unknown name 'zz'", line: 3 } }), { status: 422 });
    });
    const client = new PhantomClient({ baseUrl: "http://x/", apiKey: "k", fetch: fetchMock as unknown as typeof fetch });
    await expect(client.validate("name: x")).rejects.toMatchObject({ status: 422, message: "unknown name 'zz'" });
    expect(fetchMock.mock.calls[0]![0]).toBe("http://x/api/validate");
    expect(new PhantomApiError(500, "boom")).toBeInstanceOf(Error);
  });

  it("polls a scan until it finishes", async () => {
    let calls = 0;
    const fetchMock = vi.fn(async () => {
      calls++;
      return new Response(JSON.stringify({ id: "s", status: calls < 3 ? "running" : "completed" }), { status: 200 });
    });
    const client = new PhantomClient({ fetch: fetchMock as unknown as typeof fetch });
    const seen: string[] = [];
    const done = await client.waitForScan("s", { intervalMs: 1, onProgress: (s) => seen.push(s.status) });
    expect(done.status).toBe("completed");
    expect(seen).toEqual(["running", "running", "completed"]);
  });
});
