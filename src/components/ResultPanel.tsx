import { AlertTriangle, CheckCircle, XCircle, ShieldAlert } from 'lucide-react';
import RiskGauge from './RiskGauge';
import type { AnalysisResult } from '@/lib/scamDetector';

interface ResultPanelProps {
  result: AnalysisResult | null;
  loading: boolean;
}

const ResultPanel = ({ result, loading }: ResultPanelProps) => {
  if (loading) {
    return (
      <div className="glass-card rounded-2xl p-8 flex flex-col items-center justify-center min-h-[400px] animate-fade-up-delay-2">
        <div className="relative">
          <div className="w-20 h-20 rounded-full border-4 border-muted border-t-primary animate-spin" />
          <ShieldAlert className="absolute inset-0 m-auto w-8 h-8 text-primary" />
        </div>
        <p className="text-muted-foreground mt-6 font-medium">Scanning for threats...</p>
        <div className="flex gap-1 mt-3">
          {[0, 1, 2].map(i => (
            <div key={i} className="w-2 h-2 rounded-full bg-primary animate-pulse" style={{ animationDelay: `${i * 0.2}s` }} />
          ))}
        </div>
      </div>
    );
  }

  if (!result) {
    return (
      <div className="glass-card rounded-2xl p-8 flex flex-col items-center justify-center min-h-[400px] animate-fade-up-delay-2">
        <ShieldAlert className="w-16 h-16 text-muted-foreground/30 mb-4" />
        <p className="text-muted-foreground text-center">
          Enter a message, URL, or upload an image<br />to start scanning for scams
        </p>
      </div>
    );
  }

  const severityIcon = {
    high: <XCircle className="w-4 h-4 text-danger flex-shrink-0" />,
    medium: <AlertTriangle className="w-4 h-4 text-warning flex-shrink-0" />,
    low: <CheckCircle className="w-4 h-4 text-muted-foreground flex-shrink-0" />,
  };

  const glowClass = result.riskLevel === 'scam' ? 'glow-red' : result.riskLevel === 'warning' ? 'glow-yellow' : 'glow-green';

  return (
    <div className={`glass-card rounded-2xl p-8 animate-fade-up-delay-2 ${glowClass} transition-shadow duration-500`}>
      <h2 className="text-xl font-bold text-foreground mb-2 text-center">Analysis Result</h2>
      <div className="flex justify-center mb-6">
        <span data-testid="engine-badge" className="text-xs font-semibold px-2.5 py-1 rounded-full border border-border/50 text-muted-foreground bg-muted/30">
          {result.source === 'ai' ? 'AI-assisted' : 'Offline rules'}
        </span>
      </div>

      {/* Gauge */}
      <div className="flex justify-center mb-8">
        <RiskGauge score={result.riskScore} riskLevel={result.riskLevel} />
      </div>

      {/* Flags */}
      {result.details.length > 0 && (
        <div className="space-y-3">
          <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider">Threat Details</h3>
          <div className="space-y-2 max-h-[250px] overflow-y-auto pr-2">
            {result.details.map((detail, i) => (
              <div key={i} className="flex items-start gap-3 p-3 rounded-xl bg-muted/30 border border-border/30">
                {severityIcon[detail.severity]}
                <div className="min-w-0">
                  <span className="text-xs font-semibold text-primary uppercase tracking-wider">{detail.category}</span>
                  <p className="text-sm text-foreground/80 mt-0.5">{detail.description}</p>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {result.details.length === 0 && (
        <div className="text-center py-4">
          <CheckCircle className="w-8 h-8 text-success mx-auto mb-2" />
          <p className="text-sm text-muted-foreground">No threats detected. This message appears safe.</p>
        </div>
      )}
    </div>
  );
};

export default ResultPanel;
