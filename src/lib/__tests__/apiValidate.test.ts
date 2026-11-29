import { describe, it, expect } from 'vitest';
import {
  clientIp,
  createRateLimiter,
  MAX_TEXT_LENGTH,
  normaliseVerdict,
  stripControlChars,
  validateBody,
} from '../../../api/_lib/validate';

describe('api input validation', () => {
  it('strips control and bidi characters but keeps newlines', () => {
    expect(stripControlChars('a\u0000b\u0007c\nd\u202Ee')).toBe('abc\nde');
  });

  it('rejects unknown types and empty content', () => {
    expect(validateBody({ type: 'video', content: 'x' }).ok).toBe(false);
    expect(validateBody({ type: 'text', content: '   ' }).ok).toBe(false);
    expect(validateBody(null).ok).toBe(false);
  });

  it('rejects over-long text', () => {
    expect(validateBody({ type: 'text', content: 'a'.repeat(MAX_TEXT_LENGTH + 1) }).ok).toBe(false);
  });

  it('sanitises valid text', () => {
    const r = validateBody({ type: 'text', content: ' hi\u0000 there ' });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.content).toBe('hi there');
  });

  it('validates image mime type and base64', () => {
    expect(validateBody({ type: 'image', content: 'QUJD', mimeType: 'image/gif' }).ok).toBe(false);
    expect(validateBody({ type: 'image', content: '<script>', mimeType: 'image/png' }).ok).toBe(false);
    expect(validateBody({ type: 'image', content: 'QUJD', mimeType: 'image/png' }).ok).toBe(true);
  });
});

describe('rate limiter', () => {
  it('blocks after the limit and recovers after the window', () => {
    const check = createRateLimiter(2, 1000);
    expect(check('ip', 0).allowed).toBe(true);
    expect(check('ip', 10).allowed).toBe(true);
    const blocked = check('ip', 20);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThan(0);
    expect(check('other', 20).allowed).toBe(true);
    expect(check('ip', 1500).allowed).toBe(true);
  });

  it('reads the client ip from x-forwarded-for', () => {
    expect(clientIp({ 'x-forwarded-for': '1.2.3.4, 5.6.7.8' })).toBe('1.2.3.4');
    expect(clientIp({})).toBe('unknown');
  });
});

describe('verdict normalisation', () => {
  it('clamps and defaults model output', () => {
    expect(normaliseVerdict({ verdict: 'scam', confidence: 250, reasoning: 'x' })).toEqual({
      verdict: 'SCAM',
      confidence: 100,
      reasoning: 'x',
    });
    expect(normaliseVerdict('garbage').verdict).toBe('WARNING');
  });
});
