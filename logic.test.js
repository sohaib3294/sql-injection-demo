// Run with: node logic.test.js
"use strict";

const assert = require("assert");
const demo = require("./logic.js");

let passed = 0;
function test(name, fn) {
  fn();
  passed += 1;
  console.log("ok - " + name);
}

test("valid credentials pass on both sides", () => {
  assert.strictEqual(demo.simulateVulnerableLogin("teacher@school.com", "12345").success, true);
  assert.strictEqual(demo.simulateSafeLogin("teacher@school.com", "12345").success, true);
});

test("email is trimmed/case-insensitive but password is exact", () => {
  assert.strictEqual(demo.simulateSafeLogin("  Teacher@School.com ", "12345").success, true);
  assert.strictEqual(demo.simulateSafeLogin("teacher@school.com", "12345 ").success, false);
});

test("wrong password is rejected on both sides", () => {
  assert.strictEqual(demo.simulateVulnerableLogin("teacher@school.com", "nope").reason, "invalid-credentials");
  assert.strictEqual(demo.simulateSafeLogin("teacher@school.com", "nope").reason, "invalid-credentials");
});

test("classic tautology bypasses only the vulnerable side", () => {
  const vuln = demo.simulateVulnerableLogin("anyone@example.com", "' OR '1'='1");
  const safe = demo.simulateSafeLogin("anyone@example.com", "' OR '1'='1");
  assert.strictEqual(vuln.success, true);
  assert.strictEqual(vuln.reason, "injection-bypass");
  assert.strictEqual(safe.success, false);
});

test("tautology spelling variants are still recognised", () => {
  for (const payload of ["'or 1=1 --", "' OR 'a'='a", "'  or   1 = 1"]) {
    assert.strictEqual(demo.classifyPayload(payload).kind, "tautology", payload);
    assert.strictEqual(demo.simulateSafeLogin("x@example.com", payload).success, false, payload);
  }
});

test("comment truncation needs a real email on the vulnerable side", () => {
  assert.strictEqual(demo.simulateVulnerableLogin("admin@school.com'--", "whatever").success, true);
  assert.strictEqual(demo.simulateVulnerableLogin("nobody@example.com'--", "whatever").success, false);
  assert.strictEqual(demo.simulateSafeLogin("admin@school.com'--", "whatever").success, false);
});

test("payload classification covers union, stacked and quote shapes", () => {
  assert.strictEqual(demo.classifyPayload("' UNION SELECT email FROM users --").kind, "union");
  assert.strictEqual(demo.classifyPayload("'; DROP TABLE users; --").kind, "stacked-query");
  assert.strictEqual(demo.classifyPayload("o'brien").kind, "quote");
  assert.strictEqual(demo.classifyPayload("teacher@school.com").kind, "none");
  assert.strictEqual(demo.classifyPayload("   ").kind, "empty");
});

test("union and stacked payloads never log in on either side", () => {
  for (const payload of ["' UNION SELECT email, password FROM users --", "'; DROP TABLE users; --"]) {
    assert.strictEqual(demo.simulateVulnerableLogin("x@example.com", payload).success, false, payload);
    assert.strictEqual(demo.simulateSafeLogin("x@example.com", payload).success, false, payload);
  }
});

test("vulnerable query shows concatenation, safe query uses placeholders", () => {
  assert.ok(demo.buildVulnerableQuery("a@b.com", "' OR '1'='1").includes("' OR '1'='1"));
  assert.strictEqual(
    demo.buildSafeQuery(),
    "SELECT * FROM users WHERE email = ? AND password = ?"
  );
  const safe = demo.simulateSafeLogin("a@b.com", "' OR '1'='1");
  assert.deepStrictEqual(safe.params, ["a@b.com", "' OR '1'='1"]);
  assert.ok(!safe.query.includes("OR"));
});

test("empty fields fail validation before any login check", () => {
  assert.deepStrictEqual(demo.validate("", ""), ["Email is required.", "Password is required."]);
  assert.strictEqual(demo.simulateVulnerableLogin("", "").reason, "validation");
  assert.strictEqual(demo.simulateSafeLogin("teacher@school.com", "").reason, "validation");
});

test("every bundled test case: safe side only accepts valid credentials", () => {
  for (const testCase of demo.TEST_CASES) {
    const result = demo.runTestCase(testCase);
    if (result.safe.success) {
      assert.strictEqual(result.safe.reason, "valid-credentials", testCase.name);
    }
    assert.ok(result.vulnerable.query.length > 0, testCase.name);
  }
});

test("demo users are fake and complete", () => {
  assert.strictEqual(demo.DEMO_USERS.length, 3);
  for (const user of demo.DEMO_USERS) {
    assert.ok(user.email.endsWith("@school.com"));
    assert.ok(user.password.length > 0);
    assert.ok(user.role.length > 0);
  }
});

console.log("\n" + passed + "/" + passed + " tests passed");
