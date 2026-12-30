// UI wiring only. All decisions live in logic.js so they can be unit
// tested with Node. Every dynamic string is rendered with textContent.
(function () {
  "use strict";

  var demo = window.SqlInjectionDemo;
  var emailInput = document.getElementById("email");
  var passwordInput = document.getElementById("password");
  var form = document.getElementById("login-form");
  var formError = document.getElementById("form-error");
  var stats = { runs: 0, bypasses: 0, blocked: 0 };

  function el(id) { return document.getElementById(id); }

  function describe(result) {
    if (result.reason === "valid-credentials") {
      return "Logged in as " + result.user.email + " (" + result.user.role + ").";
    }
    if (result.reason === "injection-bypass") {
      return "Logged in as " + result.user.email + " — without knowing the password.";
    }
    if (result.reason === "validation") {
      return "Stopped by validation: " + result.errors.join(" ");
    }
    return "Login failed — invalid email or password.";
  }

  function renderPanel(prefix, result, queryText) {
    el(prefix + "-query").textContent = queryText;
    var resultEl = el(prefix + "-result");
    resultEl.textContent = describe(result);
    resultEl.className = "result " + (
      result.reason === "injection-bypass" ? "result-bypass"
        : result.success ? "result-pass" : ""
    );
    var explanation = result.explanation || "";
    if (result.payload && result.payload.detail && result.reason !== "valid-credentials") {
      explanation = result.payload.label + ". " + result.payload.detail +
        (explanation ? " " + explanation : "");
    }
    el(prefix + "-explanation").textContent = explanation;
  }

  function renderStats() {
    if (!stats.runs) { el("stats").textContent = ""; return; }
    el("stats").textContent =
      "Attempts run: " + stats.runs +
      " · vulnerable side bypassed: " + stats.bypasses +
      " · bypass attempts blocked by the safe side: " + stats.blocked + ".";
  }

  function run() {
    var email = emailInput.value;
    var password = passwordInput.value;
    var errors = demo.validate(email, password);
    formError.hidden = errors.length === 0;
    formError.textContent = errors.join(" ");

    var vulnerable = demo.simulateVulnerableLogin(email, password);
    var safe = demo.simulateSafeLogin(email, password);

    renderPanel("vuln", vulnerable, vulnerable.query);
    renderPanel(
      "safe",
      safe,
      safe.query + "\nparameters: [" +
        safe.params.map(function (p) { return JSON.stringify(p); }).join(", ") + "]"
    );

    if (!errors.length) {
      stats.runs += 1;
      if (vulnerable.reason === "injection-bypass") {
        stats.bypasses += 1;
        if (!safe.success) stats.blocked += 1;
      }
      renderStats();
    }
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    run();
  });

  // Preset buttons load a bundled QA case into the form and run it.
  var presets = el("presets");
  demo.TEST_CASES.forEach(function (testCase) {
    var button = document.createElement("button");
    button.type = "button";
    button.textContent = testCase.name;
    button.addEventListener("click", function () {
      emailInput.value = testCase.email;
      passwordInput.value = testCase.password;
      run();
    });
    presets.appendChild(button);
  });

  // QA table: expected results come from running the logic, not from
  // hand-typed text, so the table can never drift from the behaviour.
  function outcomeBadge(result) {
    var span = document.createElement("span");
    if (result.reason === "injection-bypass") {
      span.className = "badge badge-in";
      span.textContent = "BYPASSED";
    } else if (result.success) {
      span.className = "badge badge-valid";
      span.textContent = "Logged in";
    } else if (result.reason === "validation") {
      span.className = "badge badge-out";
      span.textContent = "Validation";
    } else {
      span.className = "badge badge-out";
      span.textContent = "Rejected";
    }
    return span;
  }

  var tbody = el("cases-body");
  demo.TEST_CASES.forEach(function (testCase) {
    var result = demo.runTestCase(testCase);
    var row = document.createElement("tr");

    var nameCell = document.createElement("td");
    nameCell.textContent = testCase.name;
    row.appendChild(nameCell);

    var inputCell = document.createElement("td");
    var inputText = document.createElement("span");
    inputText.className = "cell-input";
    inputText.textContent =
      "email: " + (testCase.email || "(empty)") +
      " · password: " + (testCase.password || "(empty)");
    inputCell.appendChild(inputText);
    row.appendChild(inputCell);

    var vulnCell = document.createElement("td");
    vulnCell.appendChild(outcomeBadge(result.vulnerable));
    row.appendChild(vulnCell);

    var safeCell = document.createElement("td");
    safeCell.appendChild(outcomeBadge(result.safe));
    row.appendChild(safeCell);

    var noteCell = document.createElement("td");
    noteCell.textContent = testCase.note;
    row.appendChild(noteCell);

    tbody.appendChild(row);
  });

  // Start on the classic case so the difference is visible immediately.
  emailInput.value = "anyone@example.com";
  passwordInput.value = "' OR '1'='1";
  run();
})();
