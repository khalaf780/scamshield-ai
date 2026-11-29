import { Shield, Lock, Zap } from 'lucide-react';

const HeroSection = () => {
  return (
    <section className="relative overflow-hidden py-20 px-4">
      {/* Background effects */}
      <div className="absolute inset-0 bg-grid opacity-30" />
      <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] rounded-full bg-primary/5 blur-[120px]" />
      <div className="absolute top-1/4 right-1/4 w-[300px] h-[300px] rounded-full bg-secondary/5 blur-[100px]" />

      <div className="relative z-10 max-w-4xl mx-auto text-center">
        {/* Badge */}
        <div className="inline-flex items-center gap-2 glass-card rounded-full px-4 py-2 mb-8 animate-fade-up">
          <div className="w-2 h-2 rounded-full bg-success animate-pulse" />
          <span className="text-sm font-medium text-muted-foreground">Scam Detection - runs offline in your browser</span>
        </div>

        {/* Shield icon */}
        <div className="flex justify-center mb-8 animate-fade-up-delay-1">
          <div className="relative">
            <div className="absolute inset-0 bg-primary/20 rounded-full blur-2xl animate-pulse-glow" />
            <div className="relative glass-card rounded-full p-6 glow-blue">
              <Shield className="w-12 h-12 text-primary" />
            </div>
          </div>
        </div>

        {/* Heading */}
        <h1 className="text-5xl md:text-7xl font-black tracking-tight mb-6 animate-fade-up-delay-1">
          <span className="text-gradient">ScamShield</span>
          <span className="text-foreground"> AI</span>
        </h1>

        <p className="text-lg md:text-xl text-muted-foreground max-w-2xl mx-auto mb-10 animate-fade-up-delay-2">
          Protect yourself from banking scams, phishing attacks, and fraud. 
          Analyze messages, links, and screenshots with a transparent rule-based engine that runs locally. An optional AI-assisted mode can be enabled by the deployer.
        </p>

        {/* Feature pills */}
        <div className="flex flex-wrap justify-center gap-3 animate-fade-up-delay-3">
          {[
            { icon: Shield, label: 'Scam Detection' },
            { icon: Lock, label: 'Link Analysis' },
            { icon: Zap, label: 'Instant Results' },
          ].map(({ icon: Icon, label }) => (
            <div key={label} className="glass-card rounded-full px-5 py-2.5 flex items-center gap-2 hover:glow-blue transition-shadow duration-300">
              <Icon className="w-4 h-4 text-primary" />
              <span className="text-sm font-medium text-foreground">{label}</span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
};

export default HeroSection;
