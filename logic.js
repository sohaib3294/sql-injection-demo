// Pure logic for the SQL injection demo.
// This is a browser-only simulation with fake users. There is no database,
// and no input is ever executed as SQL. The "vulnerable" side only
// pattern-matches the classic payload shapes a concatenated query would
// have let through, so learners can see why parameterization matters.
(function (global) {
  "use strict";

  var DEMO_USERS = [
    { email: "teacher@school.com", password: "12345", role: "Teacher" },
    { email: "admin@school.com", password: "admin123", role: "Admin" },
    { email: "student@school.com", password: "learn2026", role: "Student" }
  ];

  function asText(value) {
    return value === null || value === undefined ? "" : String(value);
  }

  // Collapse the cosmetic differences between payload spellings so that
  // ' OR '1'='1, ' or 1 = 1 and 'OR'1'='1 are recognised as one idea.
  function normalize(value) {
    return asText(value).toLowerCase().replace(/\s+/g, " ").trim();
  }

  // Classify what a piece of input is trying to do. Used by the UI to
  // explain the attempt, and by a QA tester as a checklist of shapes to
  // try (only on systems they own or are authorised to test).
  function classifyPayload(value) {
    var text = normalize(value);
    if (!text) return { kind: "empty", label: "Empty input" };

    // ' OR '1'='1  /  ' or 1=1  /  ' or 'a'='a  (always-true condition)
    // The closing quote is optional: ' OR '1'='1 relies on the query's
    // own trailing quote to complete the last string literal.
    var tautology = /'\s*or\s+('?)([a-z0-9]+)\1\s*=\s*\1\2\1?/.test(text) ||
      /'\s*or\s+1\s*=\s*1/.test(text);
    if (tautology) {
      return {
        kind: "tautology",
        label: "Tautology (always-true OR condition)",
        detail: "The OR half is always true, so the WHERE clause passes for every row."
      };
    }

    // admin'--  (comment out the rest of the query, e.g. password check)
    if (/'\s*(--|\/\*|#)/.test(text)) {
      return {
        kind: "comment-truncation",
        label: "Comment truncation",
        detail: "Everything after the comment marker is ignored by SQL, including the password check."
      };
    }

    // ' UNION SELECT ...  (try to pull extra columns/rows into the result)
    if (/'\s*union\s+(all\s+)?select/.test(text)) {
      return {
        kind: "union",
        label: "UNION SELECT attempt",
        detail: "Tries to append a second SELECT so extra data comes back with the result."
      };
    }

    // '; DROP TABLE ...  (stacked query)
    if (/;\s*(drop|delete|update|insert|alter)\b/.test(text)) {
      return {
        kind: "stacked-query",
        label: "Stacked query attempt",
        detail: "Tries to end the first statement and run a second, destructive one."
      };
    }

    if (text.indexOf("'") !== -1) {
      return {
        kind: "quote",
        label: "Contains a quote",
        detail: "A lone quote can break out of a string literal in a concatenated query."
      };
    }

    return { kind: "none", label: "Normal input" };
  }

  function isBypassKind(kind) {
    return kind === "tautology" || kind === "comment-truncation";
  }

  function buildVulnerableQuery(email, password) {
    return "SELECT * FROM users WHERE email = '" + asText(email) +
      "' AND password = '" + asText(password) + "'";
  }

  function buildSafeQuery() {
    return "SELECT * FROM users WHERE email = ? AND password = ?";
  }

  function findUser(email, password) {
    var wanted = normalize(email);
    for (var i = 0; i < DEMO_USERS.length; i++) {
      // Email match is case-insensitive and trimmed; password is exact.
      if (DEMO_USERS[i].email === wanted && DEMO_USERS[i].password === asText(password)) {
        return DEMO_USERS[i];
      }
    }
    return null;
  }

  function validate(email, password) {
    var errors = [];
    if (!normalize(email)) errors.push("Email is required.");
    if (!asText(password)) errors.push("Password is required.");
    return errors;
  }

  // Simulates a login that concatenates input straight into the query.
  function simulateVulnerableLogin(email, password) {
    var errors = validate(email, password);
    if (errors.length) {
      return { success: false, reason: "validation", errors: errors, query: buildVulnerableQuery(email, password) };
    }

    var emailPayload = classifyPayload(email);
    var passwordPayload = classifyPayload(password);

    // A comment payload in the email field comments out the password
    // check, so it only works when the email before the quote is real.
    if (passwordPayload.kind === "tautology" || emailPayload.kind === "tautology") {
      return {
        success: true,
        reason: "injection-bypass",
        payload: passwordPayload.kind === "tautology" ? passwordPayload : emailPayload,
        user: DEMO_USERS[0],
        query: buildVulnerableQuery(email, password),
        explanation: "The injected OR condition is always true, so the query returns a row without knowing any password."
      };
    }

    if (emailPayload.kind === "comment-truncation") {
      var prefix = normalize(email).split("'")[0];
      for (var i = 0; i < DEMO_USERS.length; i++) {
        if (DEMO_USERS[i].email === prefix) {
          return {
            success: true,
            reason: "injection-bypass",
            payload: emailPayload,
            user: DEMO_USERS[i],
            query: buildVulnerableQuery(email, password),
            explanation: "The comment marker cuts the query off before the password check, so only the email had to be right."
          };
        }
      }
    }

    var user = findUser(email, password);
    if (user) {
      return { success: true, reason: "valid-credentials", user: user, query: buildVulnerableQuery(email, password) };
    }
    return {
      success: false,
      reason: "invalid-credentials",
      payload: isBypassKind(emailPayload.kind) ? emailPayload : passwordPayload,
      query: buildVulnerableQuery(email, password)
    };
  }

  // Simulates a parameterized (prepared statement) login: the query shape
  // is fixed and input can only ever be compared as plain text values.
  function simulateSafeLogin(email, password) {
    var errors = validate(email, password);
    var base = { query: buildSafeQuery(), params: [asText(email), asText(password)] };
    if (errors.length) {
      return Object.assign({ success: false, reason: "validation", errors: errors }, base);
    }
    var user = findUser(email, password);
    if (user) {
      return Object.assign({ success: true, reason: "valid-credentials", user: user }, base);
    }
    var payload = classifyPayload(password).kind !== "none" && classifyPayload(password).kind !== "empty"
      ? classifyPayload(password)
      : classifyPayload(email);
    return Object.assign({
      success: false,
      reason: "invalid-credentials",
      payload: payload,
      explanation: payload.kind === "none"
        ? "Email or password did not match."
        : "The payload was treated as plain text, so it simply did not match any stored password."
    }, base);
  }

  // Ready-made cases for the UI and for manual QA practice. Expected
  // results are derived from the simulators, never hard-coded in the UI.
  var TEST_CASES = [
    {
      name: "Valid teacher login",
      email: "teacher@school.com",
      password: "12345",
      note: "Happy path: both sides should accept."
    },
    {
      name: "Wrong password",
      email: "teacher@school.com",
      password: "wrong-password",
      note: "Both sides should reject with the same generic message."
    },
    {
      name: "Classic tautology in password",
      email: "anyone@example.com",
      password: "' OR '1'='1",
      note: "Vulnerable side lets it in; safe side treats it as text."
    },
    {
      name: "Tautology, different spacing/case",
      email: "anyone@example.com",
      password: "'or 1=1 --",
      note: "Same idea, different spelling: a blocklist of one exact string would miss this."
    },
    {
      name: "Comment truncation on a known email",
      email: "admin@school.com'--",
      password: "whatever",
      note: "Vulnerable side skips the password check; safe side does not."
    },
    {
      name: "UNION SELECT attempt",
      email: "anyone@example.com",
      password: "' UNION SELECT email, password FROM users --",
      note: "Classified and explained; this demo never runs it."
    },
    {
      name: "Empty fields",
      email: "",
      password: "",
      note: "Validation should stop the attempt before any query is built."
    }
  ];

  function runTestCase(testCase) {
    return {
      name: testCase.name,
      note: testCase.note,
      vulnerable: simulateVulnerableLogin(testCase.email, testCase.password),
      safe: simulateSafeLogin(testCase.email, testCase.password)
    };
  }

  var api = {
    DEMO_USERS: DEMO_USERS,
    TEST_CASES: TEST_CASES,
    normalize: normalize,
    classifyPayload: classifyPayload,
    buildVulnerableQuery: buildVulnerableQuery,
    buildSafeQuery: buildSafeQuery,
    findUser: findUser,
    validate: validate,
    simulateVulnerableLogin: simulateVulnerableLogin,
    simulateSafeLogin: simulateSafeLogin,
    runTestCase: runTestCase
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  global.SqlInjectionDemo = api;
})(typeof window !== "undefined" ? window : globalThis);
