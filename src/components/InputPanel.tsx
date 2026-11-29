import { useState } from 'react';
// @ts-ignore
import Tesseract from 'tesseract.js';
import { MessageSquare, Link, Image, Sparkles, Loader2 } from 'lucide-react';
import { Button } from './ui/button';
import { Textarea } from './ui/textarea';
import { Input } from './ui/input';
import {
  AI_AVAILABLE,
  analyzeImageWithAi,
  analyzeInput,
  verdictToResult,
  withNotice,
} from '../lib/analysisClient';
import { analyzeOffline } from '../lib/ruleEngine';
import { EXAMPLE_MESSAGES, type AnalysisResult } from '../lib/scamDetector';

type InputMode = 'text' | 'url' | 'image';

interface InputPanelProps {
  onResult: (result: AnalysisResult) => void;
  onAnalyze: () => void;
}

const InputPanel = ({ onResult, onAnalyze }: InputPanelProps) => {
  const [mode, setMode] = useState<InputMode>('text');
  const [textInput, setTextInput] = useState('');
  const [urlInput, setUrlInput] = useState('');
  const [loading, setLoading] = useState(false);
  const [imagePreview, setImagePreview] = useState<string | null>(null);
  const [ocrText, setOcrText] = useState('');
  const [useAi, setUseAi] = useState(false);

  const errorResult = (description: string): AnalysisResult => ({
    source: 'rules',
    riskLevel: 'warning',
    riskScore: 0,
    flags: ['System error'],
    details: [{ category: 'Error', description, severity: 'medium' }],
  });

  const handleAnalyze = async () => {
    if ((mode === 'text' && !textInput.trim()) || (mode === 'url' && !urlInput.trim())) return;

    setLoading(true);
    onAnalyze();

    try {
      const type = mode === 'url' ? 'url' : 'text';
      const content = mode === 'url' ? urlInput : textInput;
      onResult(await analyzeInput(type, content, useAi));
    } catch {
      onResult(errorResult('Analysis process failed. Please try again.'));
    } finally {
      setLoading(false);
    }
  };

  const handleImageUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setLoading(true);
    onAnalyze();
    setImagePreview(URL.createObjectURL(file));
    setOcrText('');

    try {
      // 1) OCR runs locally in the browser (tesseract.js).
      const { data: { text } } = await Tesseract.recognize(file, 'eng');
      setOcrText(text);
      const rules = text.trim() ? analyzeOffline('text', text) : null;

      // 2) Optional AI vision pass via the server-side endpoint.
      if (useAi && AI_AVAILABLE) {
        try {
          const ai = await analyzeImageWithAi(file);
          onResult(verdictToResult(ai, rules ?? undefined));
          return;
        } catch (err) {
          const reason = err instanceof Error ? err.message : 'unknown error';
          if (rules) {
            onResult(withNotice(rules, `AI mode unavailable (${reason}). Showing the offline rule-based result instead.`));
            return;
          }
        }
      }

      if (rules) {
        onResult(rules);
      } else {
        onResult({
          source: 'rules',
          riskLevel: 'warning',
          riskScore: 0,
          flags: ['No text found'],
          details: [{
            category: 'Image',
            description: 'No readable text was found in the image. Offline mode only analyzes extracted text.',
            severity: 'low',
          }],
        });
      }
    } catch {
      onResult(errorResult('Could not read the image. Please try a clearer screenshot.'));
    } finally {
      setLoading(false);
    }
  };

  const handleExample = (text: string) => {
    setMode('text');
    setTextInput(text);
  };

  const tabs = [
    { id: 'text' as InputMode, icon: MessageSquare, label: 'Message' },
    { id: 'url' as InputMode, icon: Link, label: 'URL' },
    { id: 'image' as InputMode, icon: Image, label: 'Image' },
  ];

  const canAnalyze = mode === 'text' ? textInput.trim() : mode === 'url' ? urlInput.trim() : false;
  const aiActive = AI_AVAILABLE && useAi;

  return (
    <div className="glass-card rounded-2xl p-6 animate-fade-up-delay-1">
      <div className="flex items-center justify-between mb-4 gap-2">
        <h2 className="text-xl font-bold text-foreground flex items-center gap-2">
          <Sparkles className="w-5 h-5 text-primary" />
          Analyze for Scams
        </h2>
        <span
          data-testid="mode-badge"
          className={`text-xs font-semibold px-2.5 py-1 rounded-full border ${
            aiActive ? 'border-primary/40 text-primary bg-primary/10' : 'border-border/50 text-muted-foreground bg-muted/30'
          }`}
        >
          {aiActive ? 'AI-assisted' : 'Offline rules'}
        </span>
      </div>

      {AI_AVAILABLE && (
        <label className="flex items-center gap-2 text-sm text-muted-foreground mb-4 cursor-pointer">
          <input type="checkbox" checked={useAi} onChange={(e) => setUseAi(e.target.checked)} />
          Use AI-assisted analysis (sends your input to this site's server-side AI endpoint)
        </label>
      )}

      <div className="flex gap-1 p-1 rounded-xl bg-muted/50 mb-5">
        {tabs.map(({ id, icon: Icon, label }) => (
          <button
            key={id}
            onClick={() => setMode(id)}
            className={`flex-1 flex items-center justify-center gap-2 py-2.5 rounded-lg text-sm font-medium transition-all duration-200 ${
              mode === id
                ? 'bg-primary text-primary-foreground shadow-lg'
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            <Icon className="w-4 h-4" />
            {label}
          </button>
        ))}
      </div>

      {mode === 'text' && (
        <Textarea
          placeholder="Paste a suspicious message here..."
          value={textInput}
          onChange={(e) => setTextInput(e.target.value)}
          maxLength={4000}
          className="min-h-[120px] bg-muted/30 border-border/50 text-foreground placeholder:text-muted-foreground resize-none focus:ring-2 focus:ring-primary/50 rounded-xl"
        />
      )}
      {mode === 'url' && (
        <Input
          placeholder="Enter a suspicious URL..."
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          maxLength={2048}
          className="bg-muted/30 border-border/50 text-foreground placeholder:text-muted-foreground focus:ring-2 focus:ring-primary/50 rounded-xl"
        />
      )}
      {mode === 'image' && (
        <div className="flex flex-col items-center gap-3">
          <label className="flex flex-col items-center justify-center h-[120px] w-full border-2 border-dashed border-border/50 rounded-xl cursor-pointer hover:border-primary/50 transition-colors bg-muted/20">
            {imagePreview ? (
              <img src={imagePreview} alt="Preview" className="max-h-[110px] object-contain mb-2" />
            ) : (
              <Image className="w-8 h-8 text-muted-foreground mb-2" />
            )}
            <span className="text-sm text-muted-foreground">Click to upload screenshot</span>
            <input type="file" accept="image/*" className="hidden" onChange={handleImageUpload} />
          </label>
          <p className="text-xs text-muted-foreground w-full">
            Text is extracted in your browser with OCR (English). The first scan downloads OCR language data.
          </p>
          {ocrText && (
            <div className="w-full bg-muted/30 border border-border/50 rounded-xl p-2 text-xs text-foreground mt-1">
              <span className="font-semibold text-primary">Extracted Text:</span>
              <div className="whitespace-pre-wrap mt-1 opacity-90">{ocrText}</div>
            </div>
          )}
        </div>
      )}

      <Button
        onClick={handleAnalyze}
        disabled={(!canAnalyze && mode !== 'image') || mode === 'image' || loading}
        className="w-full mt-4 h-12 rounded-xl bg-primary hover:bg-primary/90 text-primary-foreground font-semibold text-base glow-blue transition-all duration-300 disabled:opacity-40"
      >
        {loading ? (
          <span className="flex items-center gap-2">
            <Loader2 className="w-5 h-5 animate-spin" />
            Analyzing...
          </span>
        ) : (
          <span className="flex items-center gap-2">{mode === 'image' ? 'Upload an image to analyze' : 'Analyze Now'}</span>
        )}
      </Button>

      <div className="mt-5">
        <p className="text-xs text-muted-foreground mb-2 font-medium uppercase tracking-wider">Try an example:</p>
        <div className="flex flex-wrap gap-2">
          {EXAMPLE_MESSAGES.map((ex) => (
            <button
              key={ex.label}
              onClick={() => handleExample(ex.text)}
              className="text-xs px-3 py-1.5 rounded-lg glass border border-border/30 text-muted-foreground hover:text-foreground hover:border-primary/50 transition-all duration-200"
            >
              {ex.label}
            </button>
          ))}
        </div>
      </div>
    </div>
  );
};

export default InputPanel;
