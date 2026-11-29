import { useState } from 'react';
import Navbar from '@/components/Navbar';
import HeroSection from '@/components/HeroSection';
import InputPanel from '@/components/InputPanel';
import ResultPanel from '@/components/ResultPanel';
import Dashboard from '@/components/Dashboard';
import type { AnalysisResult } from '@/lib/scamDetector';

const Index = () => {
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [loading, setLoading] = useState(false);

  const handleAnalyze = () => {
    setLoading(true);
    setResult(null);
  };

  const handleResult = (r: AnalysisResult) => {
    setResult(r);
    setLoading(false);
  };

  return (
    <div className="min-h-screen bg-background">
      <Navbar />
      <HeroSection />

      {/* Analysis Section */}
      <section className="px-4 pb-16 -mt-4">
        <div className="max-w-5xl mx-auto grid md:grid-cols-2 gap-6">
          <InputPanel onResult={handleResult} onAnalyze={handleAnalyze} />
          <ResultPanel result={result} loading={loading} />
        </div>
      </section>

      <Dashboard />

      {/* Footer */}
      <footer className="border-t border-border/30 py-8 text-center">
        <p className="text-sm text-muted-foreground">
          © 2026 ScamShield AI - educational project. Results are heuristic and not a guarantee of safety.
        </p>
      </footer>
    </div>
  );
};

export default Index;
