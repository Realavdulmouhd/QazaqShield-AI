import { describe, expect, it } from "vitest";
import { ANALYST_ROLES, ANY_ROLE, accessFor, safeNext, type Account, type Role } from "../../lib/access";

const as = (role: Role): Account => ({ user: { id: "u", email: "a@b.test", role }, expires_at: null });

describe("accessFor", () => {
  it("sends a visitor without a valid sign-in to the sign-in page", () => {
    expect(accessFor(null, ANY_ROLE)).toBe("signin");
    expect(accessFor(null, ANALYST_ROLES)).toBe("signin");
  });
  it("refuses a member on an analyst page", () => {
    expect(accessFor(as("member"), ANALYST_ROLES)).toBe("forbidden");
  });
  it("lets analysts and admins into analyst pages", () => {
    expect(accessFor(as("analyst"), ANALYST_ROLES)).toBe("ok");
    expect(accessFor(as("admin"), ANALYST_ROLES)).toBe("ok");
  });
  it("lets every role open the account page", () => {
    expect(accessFor(as("member"), ANY_ROLE)).toBe("ok");
  });
});

describe("safeNext", () => {
  it.each([
    [null, "/kk/account"],
    ["/kk/model", "/kk/model"],
    ["/ru/model", "/kk/account"],
    ["//evil.test/kk/", "/kk/account"],
    ["https://evil.test", "/kk/account"],
    ["/kk/\\evil.test", "/kk/account"],
  ])("%s -> %s", (next, want) => {
    expect(safeNext(next, "kk")).toBe(want);
  });
});
