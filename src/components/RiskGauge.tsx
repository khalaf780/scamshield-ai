import { useEffect, useState } from 'react';
import type { RiskLevel } from '@/lib/scamDetector';

interface RiskGaugeProps {
  score: number;
  riskLevel: RiskLevel;
}

const RiskGauge = ({ score, riskLevel }: RiskGaugeProps) => {
  const [animatedScore, setAnimatedScore] = useState(0);

  useEffect(() => {
    const timer = setTimeout(() => setAnimatedScore(score), 100);
    return () => clearTimeout(timer);
  }, [score]);

  const circumference = 2 * Math.PI * 45;
  const strokeDashoffset = circumference - (animatedScore / 100) * circumference * 0.75;

  const colorMap = {
    safe: { stroke: 'hsl(var(--success))', glow: 'glow-green', label: '🟢 Safe', text: 'text-success' },
    warning: { stroke: 'hsl(var(--warning))', glow: 'glow-yellow', label: '🟡 Warning', text: 'text-warning' },
    scam: { stroke: 'hsl(var(--danger))', glow: 'glow-red', label: '🔴 Scam Detected', text: 'text-danger' },
  };

  const config = colorMap[riskLevel];

  return (
    <div className="flex flex-col items-center gap-4">
      <div className={`relative ${config.glow} rounded-full p-2`}>
        <svg width="160" height="140" viewBox="0 0 120 110" className="transform -rotate-[135deg]">
          {/* Background arc */}
          <circle
            cx="60"
            cy="60"
            r="45"
            fill="none"
            stroke="hsl(var(--muted))"
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={circumference * 0.25}
          />
          {/* Animated value arc */}
          <circle
            cx="60"
            cy="60"
            r="45"
            fill="none"
            stroke={config.stroke}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-1000 ease-out"
            style={{ filter: `drop-shadow(0 0 8px ${config.stroke})` }}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pt-2">
          <span className={`text-4xl font-black ${config.text}`}>{animatedScore}</span>
          <span className="text-xs text-muted-foreground font-medium">/ 100</span>
        </div>
      </div>
      <span className={`text-lg font-bold ${config.text}`}>{config.label}</span>
    </div>
  );
};

export default RiskGauge;
