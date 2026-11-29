import { Shield } from 'lucide-react';

const Navbar = () => (
  <nav className="glass sticky top-0 z-50 border-b border-border/30">
    <div className="max-w-6xl mx-auto px-4 h-16 flex items-center justify-between">
      <div className="flex items-center gap-2.5">
        <div className="p-1.5 rounded-lg bg-primary/10">
          <Shield className="w-5 h-5 text-primary" />
        </div>
        <span className="text-lg font-bold text-foreground">ScamShield <span className="text-primary">AI</span></span>
      </div>
      <div className="flex items-center gap-1 text-sm">
        <div className="w-2 h-2 rounded-full bg-success animate-pulse" />
        <span className="text-muted-foreground font-medium">Demo</span>
      </div>
    </div>
  </nav>
);

export default Navbar;
