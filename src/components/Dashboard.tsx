import { BarChart3, ShieldCheck, ShieldAlert, ShieldX, TrendingUp } from 'lucide-react';
import { getDemoStats } from '@/lib/scamDetector';

const Dashboard = () => {
  const stats = getDemoStats();
  const scamRate = Math.round((stats.scamCount / stats.totalAnalyzed) * 100);

  const statCards = [
    { label: 'Total Analyzed', value: stats.totalAnalyzed.toLocaleString(), icon: BarChart3, accent: 'text-primary', glow: 'glow-blue' },
    { label: 'Scams Detected', value: stats.scamCount, icon: ShieldX, accent: 'text-danger', glow: 'glow-red' },
    { label: 'Warnings', value: stats.warningCount, icon: ShieldAlert, accent: 'text-warning', glow: 'glow-yellow' },
    { label: 'Safe Messages', value: stats.safeCount, icon: ShieldCheck, accent: 'text-success', glow: 'glow-green' },
  ];

  return (
    <section className="py-16 px-4">
      <div className="max-w-6xl mx-auto">
        <div className="text-center mb-12">
          <h2 className="text-3xl md:text-4xl font-black text-foreground mb-3 flex items-center justify-center gap-3">
            <TrendingUp className="w-8 h-8 text-primary" />
            Threat Dashboard (Demo)
          </h2>
          <p className="text-muted-foreground">Illustrative analytics layout</p>
          <span className="inline-block mt-3 text-xs font-semibold px-3 py-1 rounded-full border border-warning/40 bg-warning/10 text-warning">
            DEMO DATA - static sample numbers, not real detections
          </span>
        </div>

        {/* Stat cards */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-10">
          {statCards.map(({ label, value, icon: Icon, accent, glow }, i) => (
            <div key={label} className={`glass-card rounded-2xl p-5 text-center hover:${glow} transition-shadow duration-300 animate-fade-up`} style={{ animationDelay: `${i * 0.1}s` }}>
              <Icon className={`w-6 h-6 ${accent} mx-auto mb-2`} />
              <div className={`text-2xl md:text-3xl font-black ${accent}`}>{value}</div>
              <div className="text-xs text-muted-foreground mt-1 font-medium">{label}</div>
            </div>
          ))}
        </div>

        <div className="grid md:grid-cols-2 gap-6">
          {/* Scam Rate Bar */}
          <div className="glass-card rounded-2xl p-6">
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider mb-4">Scam Detection Rate</h3>
            <div className="space-y-4">
              <div>
                <div className="flex justify-between text-sm mb-1">
                  <span className="text-foreground font-medium">Scam</span>
                  <span className="text-danger font-bold">{scamRate}%</span>
                </div>
                <div className="h-3 rounded-full bg-muted/50 overflow-hidden">
                  <div className="h-full rounded-full bg-danger transition-all duration-1000" style={{ width: `${scamRate}%` }} />
                </div>
              </div>
              <div>
                <div className="flex justify-between text-sm mb-1">
                  <span className="text-foreground font-medium">Warning</span>
                  <span className="text-warning font-bold">{Math.round((stats.warningCount / stats.totalAnalyzed) * 100)}%</span>
                </div>
                <div className="h-3 rounded-full bg-muted/50 overflow-hidden">
                  <div className="h-full rounded-full bg-warning transition-all duration-1000" style={{ width: `${Math.round((stats.warningCount / stats.totalAnalyzed) * 100)}%` }} />
                </div>
              </div>
              <div>
                <div className="flex justify-between text-sm mb-1">
                  <span className="text-foreground font-medium">Safe</span>
                  <span className="text-success font-bold">{Math.round((stats.safeCount / stats.totalAnalyzed) * 100)}%</span>
                </div>
                <div className="h-3 rounded-full bg-muted/50 overflow-hidden">
                  <div className="h-full rounded-full bg-success transition-all duration-1000" style={{ width: `${Math.round((stats.safeCount / stats.totalAnalyzed) * 100)}%` }} />
                </div>
              </div>
            </div>
          </div>

          {/* Top keywords & domains */}
          <div className="glass-card rounded-2xl p-6">
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider mb-4">Top Scam Keywords</h3>
            <div className="space-y-2">
              {stats.topKeywords.map((kw, i) => (
                <div key={kw.word} className="flex items-center gap-3">
                  <span className="text-xs font-bold text-muted-foreground w-4">{i + 1}</span>
                  <div className="flex-1 flex items-center gap-2">
                    <span className="text-sm text-foreground font-medium">{kw.word}</span>
                    <div className="flex-1 h-1.5 rounded-full bg-muted/50 overflow-hidden">
                      <div className="h-full rounded-full bg-primary/60" style={{ width: `${(kw.count / stats.topKeywords[0].count) * 100}%` }} />
                    </div>
                  </div>
                  <span className="text-xs text-muted-foreground font-mono">{kw.count}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Dangerous domains */}
          <div className="glass-card rounded-2xl p-6 md:col-span-2">
            <h3 className="text-sm font-semibold text-muted-foreground uppercase tracking-wider mb-4">Most Dangerous Domains</h3>
            <div className="grid sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-5 gap-3">
              {stats.topDomains.map((d) => (
                <div key={d.domain} className="flex items-center gap-2 p-3 rounded-xl bg-danger/5 border border-danger/10">
                  <ShieldX className="w-4 h-4 text-danger flex-shrink-0" />
                  <div className="min-w-0">
                    <p className="text-sm text-foreground font-medium truncate">{d.domain}</p>
                    <p className="text-xs text-muted-foreground">{d.count} sample reports</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};

export default Dashboard;
