/**
 * Pure helpers shared by the serverless function and the unit tests:
 * input validation / sanitisation and a tiny in-memory rate limiter.
 */

export const MAX_TEXT_LENGTH = 4000;
export const MAX_URL_LENGTH = 2048;
/** ~3 MB of base64 (Vercel serverless request bodies are capped at ~4.5 MB). */
export const MAX_IMAGE_BASE64_LENGTH = 3_000_000;
export const ALLOWED_IMAGE_MIME = ['image/png', 'image/jpeg', 'image/webp'] as const;

export type AnalyzeType = 'text' | 'url' | 'image';

export interface ValidInput {
  type: AnalyzeType;
  content: string;
  mimeType?: string;
}

export type ValidationResult =
  | { ok: true; value: ValidInput }
  | { ok: false; error: string };

/** Strip ASCII control characters (keeps \n and \t) and the Unicode bidi/zero-width controls. */
export function stripControlChars(input: string): string {
  return input
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g, '')
    .replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '');
}

export function validateBody(body: unknown): ValidationResult {
  if (!body || typeof body !== 'object') return { ok: false, error: 'Request body must be a JSON object.' };
  const { type, content, mimeType } = body as Record<string, unknown>;

  if (type !== 'text' && type !== 'url' && type !== 'image') {
    return { ok: false, error: "Field 'type' must be 'text', 'url' or 'image'." };
  }
  if (typeof content !== 'string' || content.trim().length === 0) {
    return { ok: false, error: "Field 'content' must be a non-empty string." };
  }

  if (type === 'image') {
    if (typeof mimeType !== 'string' || !(ALLOWED_IMAGE_MIME as readonly string[]).includes(mimeType)) {
      return { ok: false, error: `Field 'mimeType' must be one of: ${ALLOWED_IMAGE_MIME.join(', ')}.` };
    }
    if (content.length > MAX_IMAGE_BASE64_LENGTH) return { ok: false, error: 'Image is too large.' };
    if (!/^[A-Za-z0-9+/=\r\n]+$/.test(content)) return { ok: false, error: 'Image must be base64 encoded.' };
    return { ok: true, value: { type, content: content.replace(/\s+/g, ''), mimeType } };
  }

  const max = type === 'url' ? MAX_URL_LENGTH : MAX_TEXT_LENGTH;
  const cleaned = stripControlChars(content).trim();
  if (cleaned.length === 0) return { ok: false, error: "Field 'content' is empty after sanitising." };
  if (cleaned.length > max) return { ok: false, error: `Content is too long (max ${max} characters).` };
  return { ok: true, value: { type, content: cleaned } };
}

/**
 * Fixed-window, per-key rate limiter kept in memory.
 * NOTE: serverless instances do not share memory, so this is best-effort
 * protection against casual abuse. Use a shared store (e.g. Upstash/Vercel KV)
 * or Vercel's firewall rate limiting for hard guarantees.
 */
export function createRateLimiter(limit: number, windowMs: number) {
  const hits = new Map<string, { count: number; resetAt: number }>();
  return function check(key: string, now = Date.now()): { allowed: boolean; retryAfterSec: number } {
    // Opportunistic cleanup so the map cannot grow without bound.
    if (hits.size > 5000) {
      for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
    }
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      hits.set(key, { count: 1, resetAt: now + windowMs });
      return { allowed: true, retryAfterSec: 0 };
    }
    entry.count += 1;
    if (entry.count > limit) {
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) };
    }
    return { allowed: true, retryAfterSec: 0 };
  };
}

export function clientIp(headers: Record<string, string | string[] | undefined>, fallback = 'unknown'): string {
  const xff = headers['x-forwarded-for'];
  const raw = Array.isArray(xff) ? xff[0] : xff;
  if (raw) return raw.split(',')[0].trim() || fallback;
  const real = headers['x-real-ip'];
  const r = Array.isArray(real) ? real[0] : real;
  return r || fallback;
}

export interface AiVerdict {
  verdict: 'SAFE' | 'WARNING' | 'SCAM' | 'AI-GENERATED';
  confidence: number;
  reasoning: string;
}

/** Normalise whatever the model returned into a safe, bounded shape. */
export function normaliseVerdict(raw: unknown): AiVerdict {
  const o = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const v = String(o.verdict ?? '').toUpperCase();
  const verdict = (['SAFE', 'WARNING', 'SCAM', 'AI-GENERATED'] as const).find((x) => x === v) ?? 'WARNING';
  const c = Number(o.confidence);
  const confidence = Number.isFinite(c) ? Math.min(100, Math.max(0, Math.round(c))) : 50;
  const reasoning = stripControlChars(String(o.reasoning ?? 'No explanation returned.')).slice(0, 1500);
  return { verdict, confidence, reasoning };
}
