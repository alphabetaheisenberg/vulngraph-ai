import { expect, test } from "vitest";
import { cvss, Finding, kev } from "./api";

test("missing signals are shown as unknown, not zero", () => {
  const f = { breakdown: { cvss: null, kev: null } } as unknown as Finding;
  expect([cvss(f), kev(f)]).toEqual(["unknown", "unknown"]);
});
