import { describe, it, expect } from 'vitest';
import { analyzeMessage, analyzeUrlInput, analyzeOffline, extractUrls } from '../ruleEngine';
import { EXAMPLE_MESSAGES } from '../scamDetector';

describe('offline rule engine', () => {
  it('marks a normal message as safe', () => {
    const r = analyzeMessage(EXAMPLE_MESSAGES[3].text);
    expect(r.riskLevel).toBe('safe');
    expect(r.source).toBe('rules');
  });

  it('flags the fake bank alert as a scam', () => {
    expect(analyzeMessage(EXAMPLE_MESSAGES[0].text).riskLevel).toBe('scam');
  });

  it('flags the prize scam as a scam', () => {
    expect(analyzeMessage(EXAMPLE_MESSAGES[1].text).riskLevel).toBe('scam');
  });

  it('flags the OTP scam with an IP-based link', () => {
    const r = analyzeMessage(EXAMPLE_MESSAGES[2].text);
    expect(['warning', 'scam']).toContain(r.riskLevel);
    expect(r.flags.some((f) => f.includes('IP address'))).toBe(true);
  });

  it('extracts URLs from text', () => {
    expect(extractUrls('see http://a.tk/x and https://b.com')).toEqual(['http://a.tk/x', 'https://b.com']);
  });

  it('URL: suspicious TLD is high risk', () => {
    expect(analyzeUrlInput('http://free-gift.xyz/claim').riskLevel).not.toBe('safe');
  });

  it('URL: legitimate domain is safe', () => {
    const r = analyzeUrlInput('https://www.google.com');
    expect(r.riskLevel).toBe('safe');
    expect(r.riskScore).toBe(0);
  });

  it('URL: shortener is flagged', () => {
    expect(analyzeUrlInput('https://bit.ly/abc').riskScore).toBeGreaterThanOrEqual(30);
  });

  it('URL: leet-speak brand impersonation is a scam', () => {
    expect(analyzeUrlInput('http://g00gle-login.com').riskLevel).toBe('scam');
  });

  it('accepts bare domains without a scheme', () => {
    expect(analyzeUrlInput('paypa1-secure.tk/verify').riskLevel).toBe('scam');
  });

  it('analyzeOffline dispatches by type', () => {
    expect(analyzeOffline('url', 'https://bit.ly/x').riskScore).toBeGreaterThan(0);
    expect(analyzeOffline('text', 'hello there').riskLevel).toBe('safe');
  });
});
