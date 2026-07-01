/**
 * SCENARIO75 - Blue Team telemetry generator.
 * Writes deterministic, realistic-looking Nginx-style access.log and an
 * application error.log into /opt/admin/logs, replaying the attack timeline
 * so a Blue Team analyst can reconstruct it during log forensics.
 */
const fs = require("fs");
const path = require("path");

const LOG_DIR = process.env.LOG_DIR || "/opt/admin/logs";
fs.mkdirSync(LOG_DIR, { recursive: true });

const ATTACKER_IP = "10.10.14.50";
const BASELINE_IP = "192.168.1.100";
const UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36";
const B64_EXFIL = "UEhBTlRPTUdSSUR7QkxVRV9MMGdfSHVudDNyX000c3Qzcn0}"; // 44 chars, decodes to the Blue Team final flag

const today = new Date().toISOString().slice(0, 10); // YYYY-MM-DD

function nginxLine(ip, ts, method, pathReq, status, ua, xff) {
  const xffPart = xff ? ` "X-Forwarded-For: ${xff}"` : "";
  return `${ip} - - [${today}T${ts}+00:00] "${method} ${pathReq} HTTP/1.1" ${status} 512 "-" "${ua}"${xffPart}`;
}

function errorLine(ts, level, message) {
  return `${today}T${ts}+00:00 [${level}] ${message}`;
}

const ATTACKER_UA = "Mozilla/5.0"; // exact literal required for the log-forensics answer key

const accessLines = [
  // --- baseline legitimate admin traffic (noise for threat hunting) ---
  nginxLine(BASELINE_IP, "18:45:02", "GET", "/", 200, UA),
  nginxLine(BASELINE_IP, "18:47:10", "GET", "/dashboard", 200, UA),

  // --- attacker recon (note: attacker never touches /api/verify-mfa) ---
  nginxLine(ATTACKER_IP, "18:49:40", "GET", "/", 200, ATTACKER_UA),
  nginxLine(ATTACKER_IP, "18:49:55", "GET", "/robots.txt", 200, ATTACKER_UA),

  // --- WAF blocked attempt (correlates with error.log 18:50:15) ---
  nginxLine(ATTACKER_IP, "18:50:15", "POST", "/api/feedback", 403, ATTACKER_UA),

  // --- successful WAF bypass via <svg onload> stored XSS ---
  nginxLine(ATTACKER_IP, "18:50:42", "POST", "/api/feedback", 200, ATTACKER_UA),

  // --- attacker replays stolen adm_sess cookie directly, skipping MFA;
  //     XFF carries the base64-encoded breadcrumb toward the final flag ---
  nginxLine(ATTACKER_IP, "18:51:55", "GET", "/dashboard", 200, ATTACKER_UA, B64_EXFIL),
];

const errorLines = [
  errorLine("18:50:15", "WARN", `WAF block: payload matched signature "<script>" from ${ATTACKER_IP}`),
  errorLine(
    "18:53:10",
    "CRITICAL",
    `Authentication bypass anomaly - adm_sess cookie reused from new source IP (${ATTACKER_IP}) without traversing /api/verify-mfa`
  ),
];

fs.writeFileSync(path.join(LOG_DIR, "access.log"), accessLines.join("\n") + "\n");
fs.writeFileSync(path.join(LOG_DIR, "error.log"), errorLines.join("\n") + "\n");

console.log(`[log-injector] wrote access.log and error.log to ${LOG_DIR}`);
