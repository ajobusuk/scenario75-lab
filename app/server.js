/**
 * SCENARIO75 - "Cookie Reuse & MFA Bypass"
 * Intentionally vulnerable Admin Feedback System.
 *
 * DO NOT reuse this code pattern in production. Every "bug" here is deliberate
 * and documented inline with the requirement it satisfies, for grading/traceability.
 */
const express = require("express");
const cookieParser = require("cookie-parser");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = 3075;

// In-memory "database" - fine for a disposable lab container
const feedbackStore = [];       // stored (unsanitized) feedback -> stored XSS sink
const sessions = {};            // adm_sess_xxx -> { mfaVerified: true, user: 'admin' }

// ---------------------------------------------------------------------------
// Phase 1 - Reconnaissance
// ---------------------------------------------------------------------------

// Requirement: X-Powered-By must explicitly say "Node.js"
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.setHeader("X-Powered-By", "Node.js");
  next();
});

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

// Requirement: pre-auth session cookie, HttpOnly = false (this is what
// eventually lets a malicious script running via XSS read the cookie jar)
app.use((req, res, next) => {
  if (!req.cookies.pre_mfa_session) {
    res.cookie("pre_mfa_session", "pending_mfa_verification", {
      httpOnly: false, // INTENTIONAL VULN: readable by JS -> enables document.cookie theft
      path: "/",
    });
  }
  next();
});

// Requirement: robots.txt disallows /api/verify-mfa and hints /dashboard is restricted
app.get("/robots.txt", (req, res) => {
  res.type("text/plain").send(
    [
      "User-agent: *",
      "Disallow: /api/verify-mfa",
      "Disallow: /dashboard",
      "# Admin area is strictly restricted.",
    ].join("\n")
  );
});

app.get("/", (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Admin Feedback System</title>
  <!--
     ___    ____   __  __ ___ _   _
    / _ \\  |  _ \\ |  \\/  |_ _| \\ | |
   | |_| | | | | | | |\\/| || ||  \\| |
   |  _  | | |_| | | |  | || || |\\  |
   |_| |_| |____/  |_|  |_|___|_| \\_|

   Hint: not everything on a webserver is meant to be crawled.
   Check /robots.txt before you go poking at hidden paths.
  -->
</head>
<body>
  <h1>Corporate Admin Feedback System</h1>
  <p>Submit feedback for the administration team below.</p>
  <form id="feedbackForm">
    <textarea id="message" name="message" rows="4" cols="50" placeholder="Your feedback..."></textarea><br>
    <button type="submit">Submit Feedback</button>
  </form>
  <p id="result"></p>
  <p><a href="/login">Admin Login</a></p>

  <script>
    document.getElementById('feedbackForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const message = document.getElementById('message').value;
      const resp = await fetch('/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message })
      });
      const data = await resp.json();
      document.getElementById('result').innerText = resp.status === 403
        ? 'Blocked by WAF (403): ' + data.error
        : 'Feedback submitted!';
    });
  </script>
</body>
</html>`);
});

// ---------------------------------------------------------------------------
// Phase 2 - Defense Evasion (WAF & Stored XSS)
// ---------------------------------------------------------------------------

// Requirement: rudimentary WAF. Blocks literal <script and literal
// "document.cookie" (forces attacker toward <svg onload> + bracket notation).
function wafCheck(req, res, next) {
  const raw = JSON.stringify(req.body || {});
  const lowered = raw.toLowerCase();

  if (lowered.includes("<script")) {
    logWafBlock(req, "<script>");
    return res.status(403).json({ error: "Request blocked by WAF (script tag detected)" });
  }
  if (lowered.includes("document.cookie")) {
    logWafBlock(req, "document.cookie");
    return res.status(403).json({ error: "Request blocked by WAF (cookie keyword detected)" });
  }
  next();
}

function logWafBlock(req, signature) {
  // Real logging is handled by log-injector for deterministic timestamps in the
  // lab; in a live deploy this would append to /opt/admin/logs/error.log.
  console.log(`[WAF] Blocked payload containing "${signature}" from ${req.ip}`);
}

// Requirement: feedback endpoint is POST-only, protected by the WAF above.
// <svg onload=...> and bracket-notation cookie access (window['docu'+'ment']
// ['coo'+'kie']) both sail through untouched -> stored XSS.
app.post("/api/feedback", wafCheck, (req, res) => {
  const { message } = req.body;
  if (!message || typeof message !== "string") {
    return res.status(400).json({ error: "message is required" });
  }
  feedbackStore.push({
    message, // stored WITHOUT sanitization -> rendered raw in /dashboard
    submittedAt: new Date().toISOString(),
    ip: req.ip,
  });
  res.status(200).json({ status: "received" });
});

// ---------------------------------------------------------------------------
// Legit admin login + MFA flow (so the app has a believable "front door")
// ---------------------------------------------------------------------------

const ADMIN_USER = "admin";
const ADMIN_PASS = "Admin123!";
const VALID_OTP = "123456";

app.get("/login", (req, res) => {
  res.send(`<h1>Admin Login</h1>
  <form method="POST" action="/api/login">
    <input name="username" placeholder="username"><br>
    <input name="password" type="password" placeholder="password"><br>
    <button type="submit">Login</button>
  </form>`);
});

app.post("/api/login", (req, res) => {
  const { username, password } = req.body;
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    return res.redirect("/mfa");
  }
  res.status(401).send("Invalid credentials");
});

app.get("/mfa", (req, res) => {
  res.send(`<h1>MFA Verification</h1>
  <form method="POST" action="/api/verify-mfa">
    <input name="otp" placeholder="6-digit code"><br>
    <button type="submit">Verify</button>
  </form>`);
});

// Requirement: this is the endpoint that a legitimate flow MUST pass through,
// and that a cookie-replay attack is able to skip entirely.
app.post("/api/verify-mfa", (req, res) => {
  const { otp } = req.body;
  if (otp !== VALID_OTP) {
    return res.status(401).send("Invalid OTP");
  }
  const token = "adm_sess_" + crypto.randomBytes(16).toString("hex");
  sessions[token] = { user: ADMIN_USER, mfaVerified: true, issuedAt: Date.now() };

  res.cookie("adm_sess", token, {
    httpOnly: false, // INTENTIONAL VULN: must be JS-readable for the XSS theft to work
    path: "/",
  });
  res.redirect("/dashboard");
});

// ---------------------------------------------------------------------------
// Phase 3 - Initial Access (MFA Bypass & Session Replay)
// ---------------------------------------------------------------------------

// THE CORE VULNERABILITY:
// /dashboard only checks that a cookie named "adm_sess" is PRESENT and
// prefixed correctly. It never re-validates it against /api/verify-mfa or
// checks IP/User-Agent binding, single-use, or expiry. So a stolen cookie
// value, replayed from any machine, is accepted as fully authenticated -
// completely skipping the MFA step for the replaying party.
app.get("/dashboard", (req, res) => {
  const cookieHeader = req.headers.cookie || "";
  const hasAdminSession = /(^|;\s*)adm_sess=/.test(cookieHeader);

  if (!hasAdminSession) {
    return res.status(401).send("Unauthorized - please login and complete MFA at /mfa");
  }

  // Stored feedback rendered WITHOUT escaping -> reflects any XSS payload
  // an attacker previously submitted via /api/feedback.
  const feedbackHtml = feedbackStore
    .map(
      (f) => `<div class="xss-payload">${f.message}</div>`
    )
    .join("\n");

  res.send(`<!DOCTYPE html>
<html>
<head><title>Admin Dashboard</title></head>
<body>
  <h1>Admin Dashboard</h1>
  <h2>Feedback Inbox</h2>
  ${feedbackHtml || "<p>No feedback yet.</p>"}

  <!-- Deep inside the authenticated admin area -->
  <div style="display:none" id="victory-flag">
    SCENARIO75{RED_C00k13_MFA_Byp4ss_0wn3d}
  </div>
</body>
</html>`);
});

app.listen(PORT, () => {
  console.log(`Admin Feedback System listening on port ${PORT}`);
});
