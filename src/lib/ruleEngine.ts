/**
 * Offline, deterministic, rule-based scam / phishing detector.
 *
 * Runs entirely in the browser: no network, no API keys. This is the default
 * ("demo") engine of ScamShield AI. The Supabase edge function in
 * `supabase/functions/analyze` ships a copy of the same rule set.
 */
import type { AnalysisResult, RiskLevel } from './scamDetector';

const SCAM_KEYWORDS = {
  high: [
    'account suspended', 'verify immediately', 'confirm your identity',
    'unusual activity', 'unauthorized transaction', 'click here now',
    'your account will be closed', 'security alert', 'act now',
    'limited time', 'expires today', 'final warning', 'suspended',
    'blocked', 'frozen account', 'illegal activity detected',
    'verify your account', 'update payment', 'confirm payment',
  ],
  medium: [
    'urgent', 'verify', 'congratulations', 'winner', 'prize',
    'claim', 'reward', 'free', 'won', 'selected', 'lucky',
    'offer expires', "don't miss", 'act fast', 'hurry',
    'otp', 'one-time password', 'pin number', 'cvv',
  ],
  low: [
    'click', 'link', 'update', 'confirm', 'login', 'password',
    'bank', 'credit card', 'debit card', 'transaction',
  ],
};

const SUSPICIOUS_DOMAINS = [
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
  'is.gd', 'buff.ly', 'adf.ly', 'bc.vc', 'j.mp',
  'rb.gy', 'shorturl.at', 'cutt.ly',
];

const SUSPICIOUS_TLDS = [
  '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.click',
  '.buzz', '.rest', '.icu', '.cam', '.surf', '.monster', '.quest',
];

const FAKE_BANK_PATTERNS = [
  /paypa[l1][.-]/i, /app[l1]e[.-]/i, /amaz[o0]n[.-]/i,
  /g[o0]{2}g[l1]e[.-]/i, /micr[o0]s[o0]ft[.-]/i,
  /we[l1]{2}sfarg[o0]/i, /chasebank/i, /bankofamer[i1]ca/i,
  /c[i1]t[i1]bank/i, /hsbc[.-]/i, /barc[l1]ays/i,
  /-secure\./i, /-verify\./i, /-login\./i, /-update\./i,
];

const LEGITIMATE_DOMAINS = new Set([
  'google.com', 'www.google.com', 'apple.com', 'www.apple.com',
  'amazon.com', 'www.amazon.com', 'microsoft.com', 'www.microsoft.com',
  'paypal.com', 'www.paypal.com', 'netflix.com', 'www.netflix.com',
  'facebook.com', 'www.facebook.com', 'instagram.com', 'www.instagram.com',
  'chase.com', 'www.chase.com', 'wellsfargo.com', 'www.wellsfargo.com',
  'citibank.com', 'www.citibank.com', 'bankofamerica.com', 'www.bankofamerica.com',
  'hsbc.com', 'www.hsbc.com', 'barclays.com', 'www.barclays.com',
  'chatgpt.com', 'www.chatgpt.com', 'openai.com', 'www.openai.com',
]);

const LEET_SPEAK_MAP: Record<string, string> = {
  '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a',
};

function decodeLeetSpeak(text: string): string {
  return text.split('').map((c) => LEET_SPEAK_MAP[c] || c).join('');
}

const KNOWN_BRANDS = [
  'google', 'apple', 'amazon', 'microsoft', 'paypal', 'netflix',
  'facebook', 'instagram', 'chase', 'wellsfargo', 'citibank',
  'bankofamerica', 'hsbc', 'barclays',
];

const SCAM_PATTERNS = [
  { pattern: /dear\s+(customer|user|valued|member)/i, category: 'Phishing', desc: 'Generic greeting typical of phishing' },
  { pattern: /click\s+(here|below|the\s+link)/i, category: 'Phishing', desc: 'Suspicious call-to-action link' },
  { pattern: /\b\d{4,}\b.*\b(otp|code|pin)\b/i, category: 'OTP Scam', desc: 'Mentions OTP/PIN with numbers' },
  { pattern: /(won|win|winner).*\$[\d,]+/i, category: 'Prize Scam', desc: 'Claims you won money' },
  { pattern: /\$[\d,]+.*\b(won|win|prize|reward)\b/i, category: 'Prize Scam', desc: 'Claims monetary prize' },
  { pattern: /(send|transfer|pay).*\$[\d,]+/i, category: 'Money Scam', desc: 'Requests money transfer' },
  { pattern: /account.*(suspend|block|close|freez)/i, category: 'Account Threat', desc: 'Threatens account action' },
  { pattern: /(suspend|block|close|freez).*account/i, category: 'Account Threat', desc: 'Threatens account action' },
  { pattern: /\b(ssn|social\s+security)\b/i, category: 'Identity Theft', desc: 'Requests sensitive personal info' },
  { pattern: /(verify|confirm).*\b(identity|account|payment)\b/i, category: 'Verification Scam', desc: 'Fake verification request' },
];

type Detail = AnalysisResult['details'][number];

interface PartialResult {
  score: number;
  flags: string[];
  details: Detail[];
}

export function extractUrls(text: string): string[] {
  const urlRegex = /https?:\/\/[^\s<>"{}|\\^`[\]]+/gi;
  return text.match(urlRegex) || [];
}

function toRiskLevel(score: number): RiskLevel {
  if (score >= 60) return 'scam';
  if (score >= 30) return 'warning';
  return 'safe';
}

function analyzeText(text: string): PartialResult {
  const lower = text.toLowerCase();
  let score = 0;
  const flags: string[] = [];
  const details: Detail[] = [];

  for (const keyword of SCAM_KEYWORDS.high) {
    if (lower.includes(keyword)) {
      score += 25;
      flags.push(`High-risk keyword: "${keyword}"`);
      details.push({ category: 'Keyword', description: `Contains high-risk phrase: "${keyword}"`, severity: 'high' });
    }
  }
  for (const keyword of SCAM_KEYWORDS.medium) {
    if (lower.includes(keyword)) {
      score += 12;
      flags.push(`Suspicious keyword: "${keyword}"`);
      details.push({ category: 'Keyword', description: `Contains suspicious word: "${keyword}"`, severity: 'medium' });
    }
  }
  for (const keyword of SCAM_KEYWORDS.low) {
    if (lower.includes(keyword)) score += 5;
  }

  for (const { pattern, category, desc } of SCAM_PATTERNS) {
    if (pattern.test(text)) {
      score += 20;
      flags.push(desc);
      details.push({ category, description: desc, severity: 'high' });
    }
  }

  if (/[A-Z]{5,}/.test(text)) {
    score += 8;
    flags.push('Excessive capitalization (pressure tactic)');
    details.push({ category: 'Style', description: 'Uses ALL CAPS to create urgency', severity: 'medium' });
  }
  if ((text.match(/!/g) || []).length > 2) {
    score += 5;
    flags.push('Excessive exclamation marks');
    details.push({ category: 'Style', description: 'Multiple exclamation marks suggest urgency manipulation', severity: 'low' });
  }

  return { score: Math.min(score, 100), flags, details };
}

function analyzeUrl(url: string): PartialResult {
  let score = 0;
  const flags: string[] = [];
  const details: Detail[] = [];

  try {
    // Allow bare domains such as "paypa1-login.tk/verify".
    const parsed = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url.trim()) ? url.trim() : `http://${url.trim()}`);
    const hostname = parsed.hostname.toLowerCase();

    if (LEGITIMATE_DOMAINS.has(hostname)) {
      return { score: 0, flags: [], details: [] };
    }

    if (SUSPICIOUS_DOMAINS.some((d) => hostname === d || hostname.endsWith('.' + d))) {
      score += 30;
      flags.push('URL shortener detected (hides real destination)');
      details.push({ category: 'URL Shortener', description: `Shortened URL: ${hostname} — real destination hidden`, severity: 'high' });
    }

    for (const tld of SUSPICIOUS_TLDS) {
      if (hostname.endsWith(tld)) {
        score += 25;
        flags.push(`Suspicious TLD detected (${tld})`);
        details.push({ category: 'Suspicious Domain', description: `Domain uses suspicious TLD "${tld}" — commonly used in scams`, severity: 'high' });
        break;
      }
    }

    for (const pattern of FAKE_BANK_PATTERNS) {
      if (pattern.test(hostname)) {
        score += 40;
        flags.push(`Suspicious domain mimicking known brand: ${hostname}`);
        details.push({ category: 'Brand Impersonation', description: `Domain "${hostname}" resembles a known brand — likely fake`, severity: 'high' });
        break;
      }
    }

    const stripped = hostname.replace(/[.-]/g, '');
    const decoded = decodeLeetSpeak(stripped);
    for (const brand of KNOWN_BRANDS) {
      if (decoded !== stripped && decoded.includes(brand)) {
        score += 35;
        flags.push(`Possible fake domain using number substitutions (looks like "${brand}")`);
        details.push({ category: 'Leet-speak Impersonation', description: `Domain uses character substitutions to mimic "${brand}"`, severity: 'high' });
        break;
      }
    }

    if (parsed.protocol === 'http:') {
      score += 15;
      flags.push('Insecure HTTP connection (no encryption)');
      details.push({ category: 'Security', description: 'Uses HTTP instead of HTTPS — data not encrypted', severity: 'medium' });
    }

    if (/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(hostname)) {
      score += 25;
      flags.push('URL uses IP address instead of domain name');
      details.push({ category: 'IP Address', description: 'IP-based URL often used in phishing attacks', severity: 'high' });
    }

    if (hostname.split('.').length > 3) {
      score += 10;
      flags.push('Excessive subdomains in URL');
      details.push({ category: 'URL Structure', description: 'Multiple subdomains may indicate phishing', severity: 'medium' });
    }
  } catch {
    score += 10;
    flags.push('Malformed URL detected');
    details.push({ category: 'URL', description: 'URL format is invalid or suspicious', severity: 'medium' });
  }

  return { score: Math.min(score, 100), flags, details };
}

export function analyzeMessage(text: string): AnalysisResult {
  const textResult = analyzeText(text);
  let totalScore = textResult.score;
  const flags = [...textResult.flags];
  const details = [...textResult.details];

  for (const url of extractUrls(text)) {
    const urlResult = analyzeUrl(url);
    totalScore += urlResult.score;
    flags.push(...urlResult.flags);
    details.push(...urlResult.details);
  }

  totalScore = Math.min(totalScore, 100);
  return { riskLevel: toRiskLevel(totalScore), riskScore: totalScore, flags, details, source: 'rules' };
}

export function analyzeUrlInput(url: string): AnalysisResult {
  const r = analyzeUrl(url);
  return { riskLevel: toRiskLevel(r.score), riskScore: r.score, flags: r.flags, details: r.details, source: 'rules' };
}

/** Single entry point used by the UI in offline mode. */
export function analyzeOffline(type: 'text' | 'url', content: string): AnalysisResult {
  return type === 'url' ? analyzeUrlInput(content) : analyzeMessage(content);
}
