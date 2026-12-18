import assert from "node:assert/strict";
import { test } from "node:test";
import { use } from "../src/i18n";
import { expiresIn } from "../src/review";

test("an approval says how long it has left", () => {
  use("en", {});
  const now = Date.parse("2026-12-18T12:00:00Z");
  assert.equal(expiresIn(null, now), "");
  assert.equal(expiresIn("not a date", now), "");
  assert.equal(expiresIn("2026-12-18T11:59:00Z", now), "expired");
  assert.equal(expiresIn("2026-12-18T12:01:00Z", now), "expires in 1 minute");
  assert.equal(expiresIn("2026-12-18T12:45:00Z", now), "expires in 45 minutes");
  assert.equal(expiresIn("2026-12-19T12:00:00Z", now), "expires in 24 hours");
});
