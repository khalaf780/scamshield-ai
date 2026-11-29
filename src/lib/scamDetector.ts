export type RiskLevel = 'safe' | 'warning' | 'scam';

export interface AnalysisResult {
  /** Which engine produced this result (shown as a badge in the UI). */
  source?: 'rules' | 'ai';
  riskLevel: RiskLevel;
  riskScore: number;
  flags: string[];
  details: {
    category: string;
    description: string;
    severity: 'low' | 'medium' | 'high';
  }[];
}

export const EXAMPLE_MESSAGES = [
  {
    label: 'Fake Bank Alert',
    text: 'URGENT: Your bank account has been suspended due to unusual activity. Click here immediately to verify your identity: http://secure-bankofamerica-verify.tk/login',
  },
  {
    label: 'Prize Scam',
    text: 'CONGRATULATIONS!!! You have been selected as the WINNER of $50,000! Claim your prize NOW by sending your SSN and bank details to verify your identity!',
  },
  {
    label: 'OTP Scam',
    text: 'Dear Customer, your OTP code is 4829. If you did not request this, your account may be compromised. Click here to secure your account: http://192.168.1.1/secure',
  },
  {
    label: 'Safe Message',
    text: 'Hi! Just a reminder that your appointment is scheduled for tomorrow at 2 PM. Please arrive 10 minutes early. See you then!',
  },
];

export interface DashboardStats {
  totalAnalyzed: number;
  scamCount: number;
  warningCount: number;
  safeCount: number;
  topKeywords: { word: string; count: number }[];
  topDomains: { domain: string; count: number }[];
}

/** DEMO DATA ONLY - static, made-up numbers used to illustrate the dashboard layout. */
export function getDemoStats(): DashboardStats {
  return {
    totalAnalyzed: 1247,
    scamCount: 342,
    warningCount: 289,
    safeCount: 616,
    topKeywords: [
      { word: 'verify', count: 187 },
      { word: 'urgent', count: 156 },
      { word: 'suspended', count: 134 },
      { word: 'click here', count: 121 },
      { word: 'prize', count: 98 },
      { word: 'winner', count: 87 },
    ],
    topDomains: [
      { domain: 'bit.ly', count: 89 },
      { domain: 'secure-bank.tk', count: 67 },
      { domain: 'paypal-verify.ml', count: 54 },
      { domain: 'amazon-alert.cf', count: 43 },
      { domain: 'chase-update.ga', count: 38 },
    ],
  };
}
