// Integration tests against a deployed (or `supabase functions serve`) function.
// Usage: SUPABASE_FUNCTION_URL=https://<project-ref>.functions.supabase.co/analyze deno test --allow-net --allow-env
// The function must be deployed with `--no-verify-jwt` (it holds no user data).
import { assertEquals, assert } from "https://deno.land/std@0.224.0/assert/mod.ts";

const ENDPOINT = Deno.env.get("SUPABASE_FUNCTION_URL") ?? "http://127.0.0.1:54321/functions/v1/analyze";

async function analyze(type: string, content: string) {
  const res = await fetch(ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ type, content }),
  });
  const data = await res.json();
  assertEquals(res.status, 200);
  return data;
}

// ═══════════════════════════════════════
// 1️⃣ TEXT MESSAGES
// ═══════════════════════════════════════

Deno.test("Text: normal safe message → Safe", async () => {
  const r = await analyze("text", "Hi! Your appointment is tomorrow at 2 PM. See you then!");
  assertEquals(r.riskLevel, "safe");
  assert(r.riskScore < 30, `Expected score < 30, got ${r.riskScore}`);
  assertEquals(r.flags.length, 0);
});

Deno.test("Text: scam keywords (urgent, verify, account suspended) → Scam", async () => {
  const r = await analyze("text", "URGENT: Your account has been suspended. Verify immediately at http://secure-bank.tk/login");
  assertEquals(r.riskLevel, "scam");
  assert(r.riskScore >= 60, `Expected score >= 60, got ${r.riskScore}`);
  assert(r.flags.length > 0, "Expected flags");
});

Deno.test("Text: borderline message → Warning", async () => {
  const r = await analyze("text", "Urgent: your OTP code has been sent. Please check your bank transaction and update your credit card details.");
  assertEquals(r.riskLevel, "warning");
  assert(r.riskScore >= 30 && r.riskScore < 60, `Expected 30-59, got ${r.riskScore}`);
});

Deno.test("Text: prize scam → Scam", async () => {
  const r = await analyze("text", "CONGRATULATIONS!!! You won $50,000! Claim your prize NOW by sending your SSN!");
  assertEquals(r.riskLevel, "scam");
  assert(r.details.some((d: { category: string }) => d.category === "Prize Scam"));
});

Deno.test("Text: OTP scam with IP URL → Scam", async () => {
  const r = await analyze("text", "Dear Customer, your OTP code is 4829. Click here to secure your account: http://192.168.1.1/secure");
  assertEquals(r.riskLevel, "scam");
  assert(r.details.some((d: { category: string }) => d.category === "IP Address"));
});

// ═══════════════════════════════════════
// 2️⃣ URL ANALYSIS
// ═══════════════════════════════════════

Deno.test("URL: suspicious TLD .xyz → Scam", async () => {
  const r = await analyze("url", "http://secure-bank-login.xyz");
  assertEquals(r.riskLevel, "scam");
  assert(r.flags.some((f: string) => f.includes(".xyz")));
});

Deno.test("URL: legitimate domain google.com → Safe", async () => {
  const r = await analyze("url", "https://google.com");
  assertEquals(r.riskLevel, "safe");
  assertEquals(r.riskScore, 0);
});

Deno.test("URL: bit.ly shortener → Scam (score >= 30)", async () => {
  const r = await analyze("url", "http://bit.ly/fake-login");
  assert(r.riskScore >= 30, `Expected >= 30, got ${r.riskScore}`);
  assert(r.flags.some((f: string) => f.includes("shortener")));
});

Deno.test("URL: leet-speak g00gle domain → Scam", async () => {
  const r = await analyze("url", "http://g00gle-security-alert.net");
  assert(r.riskScore >= 30, `Expected >= 30, got ${r.riskScore}`);
  assert(r.details.some((d: { category: string }) => d.category === "Leet-speak Impersonation"));
});

Deno.test("URL: IP address URL → flagged", async () => {
  const r = await analyze("url", "http://192.168.1.100/login");
  assert(r.flags.some((f: string) => f.includes("IP address")));
});

Deno.test("URL: HTTP insecure → flagged", async () => {
  const r = await analyze("url", "http://example.com");
  assert(r.flags.some((f: string) => f.includes("HTTP")));
});

Deno.test("URL: excessive subdomains → flagged", async () => {
  const r = await analyze("url", "https://a.b.c.d.example.com/login");
  assert(r.flags.some((f: string) => f.includes("subdomain")));
});

// ═══════════════════════════════════════
// 3️⃣ IMAGE (mock OCR text) TEST
// ═══════════════════════════════════════

Deno.test("Image OCR text: scam screenshot → Scam", async () => {
  const ocrText = "URGENT: Your Chase Bank account has been locked. Verify now at http://chase-secure-login.tk/verify or your funds will be frozen!";
  const r = await analyze("text", ocrText);
  assertEquals(r.riskLevel, "scam");
  assert(r.riskScore >= 60);
});

Deno.test("Image OCR text: safe screenshot → Safe", async () => {
  const ocrText = "Welcome to our store! Today's special: 20% off all items. Visit us at 123 Main Street.";
  const r = await analyze("text", ocrText);
  assertEquals(r.riskLevel, "safe");
});

// ═══════════════════════════════════════
// 4️⃣ BACKEND VALIDATION
// ═══════════════════════════════════════

Deno.test("Backend: returns correct JSON structure", async () => {
  const r = await analyze("text", "Test message");
  assert("riskLevel" in r);
  assert("riskScore" in r);
  assert("flags" in r);
  assert("details" in r);
  assert(Array.isArray(r.flags));
  assert(Array.isArray(r.details));
  assert(["safe", "warning", "scam"].includes(r.riskLevel));
  assert(typeof r.riskScore === "number");
  assert(r.riskScore >= 0 && r.riskScore <= 100);
});

Deno.test("Backend: missing body → 400", async () => {
  const res = await fetch(ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({}),
  });
  const data = await res.json();
  assertEquals(res.status, 400);
  assert("error" in data);
});

Deno.test("Backend: CORS preflight returns ok", async () => {
  const res = await fetch(ENDPOINT, { method: "OPTIONS" });
  const body = await res.text();
  assertEquals(res.status, 200);
  assertEquals(res.headers.get("Access-Control-Allow-Origin"), "*");
});

Deno.test("Backend: detail severity values are valid", async () => {
  const r = await analyze("text", "URGENT: Your account suspended. Verify now!");
  for (const d of r.details) {
    assert(["low", "medium", "high"].includes(d.severity), `Invalid severity: ${d.severity}`);
    assert(typeof d.category === "string");
    assert(typeof d.description === "string");
  }
});
