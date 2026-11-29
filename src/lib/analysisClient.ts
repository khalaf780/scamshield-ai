/**
 * Analysis orchestration.
 *
 * - Offline rules (default): pure in-browser engine, no network, no keys.
 * - AI-assisted (optional): calls a same-origin serverless endpoint
 *   (`/api/analyze`, or the URL in VITE_AI_ENDPOINT). The Gemini key lives only
 *   on the server. If the endpoint is unavailable we fall back to offline rules.
 */
import type { AnalysisResult } from './scamDetector';
import { analyzeOffline } from './ruleEngine';

/** AI mode is only offered when the deployment opts in at build time. */
export const AI_AVAILABLE = import.meta.env.VITE_ENABLE_AI === 'true';
export const AI_ENDPOINT: string = import.meta.env.VITE_AI_ENDPOINT || '/api/analyze';

export interface AiVerdict {
  verdict: 'SAFE' | 'WARNING' | 'SCAM' | 'AI-GENERATED';
  confidence: number;
  reasoning: string;
}

async function postToAi(payload: Record<string, unknown>): Promise<AiVerdict> {
  const res = await fetch(AI_ENDPOINT, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ...payload, ai: true }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error((err as { error?: string }).error || `AI endpoint returned ${res.status}`);
  }
  const data = await res.json();
  if (!data || typeof data.verdict !== 'string') throw new Error('Unexpected AI response');
  return data as AiVerdict;
}

/** Map an AI verdict (+ optional offline rule findings) to the UI result shape. */
export function verdictToResult(ai: AiVerdict, rules?: AnalysisResult): AnalysisResult {
  const riskLevel = ai.verdict === 'SCAM' ? 'scam' : ai.verdict === 'SAFE' ? 'safe' : 'warning';
  const riskScore = ai.verdict === 'SAFE' ? 100 - ai.confidence : ai.confidence;
  const severity = riskLevel === 'scam' ? 'high' : riskLevel === 'warning' ? 'medium' : 'low';
  return {
    source: 'ai',
    riskLevel,
    riskScore,
    flags: [`AI verdict: ${ai.verdict} (${ai.confidence}% confidence)`, ...(rules?.flags ?? [])],
    details: [
      { category: 'AI analysis', description: ai.reasoning, severity },
      ...(rules?.details ?? []),
    ],
  };
}

export function withNotice(result: AnalysisResult, notice: string): AnalysisResult {
  return {
    ...result,
    details: [...result.details, { category: 'Notice', description: notice, severity: 'low' }],
  };
}

export async function analyzeInput(
  type: 'text' | 'url',
  content: string,
  useAi: boolean,
): Promise<AnalysisResult> {
  const rules = analyzeOffline(type, content);
  if (!useAi || !AI_AVAILABLE) return rules;
  try {
    const ai = await postToAi({ type, content });
    return verdictToResult(ai, rules);
  } catch (err) {
    const reason = err instanceof Error ? err.message : 'unknown error';
    return withNotice(rules, `AI mode unavailable (${reason}). Showing the offline rule-based result instead.`);
  }
}

/** Downscale + re-encode an image so the request stays well under serverless body limits. */
export async function fileToCompressedBase64(file: File, maxSide = 1280): Promise<{ data: string; mimeType: string }> {
  const bitmap = await createImageBitmap(file);
  const scale = Math.min(1, maxSide / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.max(1, Math.round(bitmap.width * scale));
  canvas.height = Math.max(1, Math.round(bitmap.height * scale));
  canvas.getContext('2d')!.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
  const dataUrl = canvas.toDataURL('image/jpeg', 0.85);
  return { data: dataUrl.split(',')[1], mimeType: 'image/jpeg' };
}

export async function analyzeImageWithAi(file: File): Promise<AiVerdict> {
  const { data, mimeType } = await fileToCompressedBase64(file);
  return postToAi({ type: 'image', content: data, mimeType });
}
