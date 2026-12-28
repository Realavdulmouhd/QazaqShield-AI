import { describe, expect, it } from "vitest";
import { WS, fill } from "../../lib/i18n-ws";
import { wsAllowed } from "../../lib/ws-allow";

const ID = "6f0d7d0c-1b2a-4c3d-8e4f-5a6b7c8d9e0f";

describe("wsAllowed", () => {
  it.each([
    ["POST", "cases"],
    ["PATCH", `cases/${ID}`],
    ["POST", `cases/${ID}/notes`],
    ["POST", `cases/${ID}/scans`],
    ["GET", `cases/${ID}/scans/${ID}/message`],
    ["GET", "workspace/indicators/stix"],
    ["GET", "workspace/attack-layer"],
    ["POST", "me/keys"],
    ["DELETE", `me/keys/${ID}`],
    ["PATCH", `admin/users/${ID}`],
  ])("%s %s is allowed", (m, p) => {
    expect(wsAllowed(m, p)).toBe(true);
  });

  it.each([
    ["GET", "cases"],
    ["DELETE", `cases/${ID}`],
    ["GET", "admin/audit"],
    ["GET", "admin/users"],
    ["POST", `admin/users/${ID}`],
    ["PATCH", "admin/users/not-a-uuid"],
    ["PATCH", `admin/users/${ID}/../../keys`],
    ["GET", `cases/${ID}/scans/${ID}/message/extra`],
    ["GET", `cases/${ID.toUpperCase()}/scans/${ID}/message`],
    ["POST", "me/keys/"],
    ["DELETE", "me/keys"],
    ["GET", "../v1/auth/me"],
    ["OPTIONS", "cases"],
  ])("%s %s is refused", (m, p) => {
    expect(wsAllowed(m, p)).toBe(false);
  });
});

describe("fill", () => {
  it("replaces named values and leaves unknown ones", () => {
    expect(fill("{a} of {b}, {c}", { a: 3, b: "ten" })).toBe("3 of ten, {c}");
  });

  it("does not read values from the prototype", () => {
    expect(fill("{toString}", {})).toBe("{toString}");
  });
});

function leaves(o: unknown, path = ""): [string, string][] {
  if (typeof o === "string") return [[path, o]];
  return Object.entries(o as Record<string, unknown>).flatMap(([k, v]) => leaves(v, path ? `${path}.${k}` : k));
}

describe("workspace strings", () => {
  const en = new Map(leaves(WS.en));
  for (const locale of ["ru", "kk"] as const) {
    it(`${locale} has every key with the same placeholders`, () => {
      const other = new Map(leaves(WS[locale]));
      expect([...other.keys()].sort()).toEqual([...en.keys()].sort());
      for (const [k, v] of en) {
        const want = (v.match(/\{\w+\}/g) ?? []).sort();
        expect((other.get(k)!.match(/\{\w+\}/g) ?? []).sort(), k).toEqual(want);
      }
    });
  }

  it("uses no curly quotes, long dashes or hidden characters", () => {
    for (const locale of ["en", "ru", "kk"] as const) {
      for (const [k, v] of leaves(WS[locale])) {
        expect(v, `${locale}.${k}`).not.toMatch(/[\u2012-\u2015\u2018-\u201f\u00ab\u00bb\u00a0\u200b-\u200d\ufeff]/);
      }
    }
  });
});
