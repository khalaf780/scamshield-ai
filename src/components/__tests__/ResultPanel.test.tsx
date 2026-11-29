import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import ResultPanel from "../ResultPanel";
import type { AnalysisResult } from "@/lib/scamDetector";

describe("ResultPanel", () => {
  it("shows loading state with spinner text", () => {
    render(<ResultPanel result={null} loading={true} />);
    expect(screen.getByText("Scanning for threats...")).toBeInTheDocument();
  });

  it("shows empty state when no result and not loading", () => {
    render(<ResultPanel result={null} loading={false} />);
    expect(screen.getByText(/Enter a message/)).toBeInTheDocument();
  });

  it("displays safe result with no threats message", () => {
    const result: AnalysisResult = {
      riskLevel: "safe",
      riskScore: 0,
      flags: [],
      details: [],
    };
    render(<ResultPanel result={result} loading={false} />);
    expect(screen.getByText(/No threats detected/)).toBeInTheDocument();
  });

  it("displays scam result with threat details", () => {
    const result: AnalysisResult = {
      riskLevel: "scam",
      riskScore: 95,
      flags: ["Suspicious TLD"],
      details: [
        { category: "Suspicious Domain", description: 'Uses suspicious TLD ".xyz"', severity: "high" },
        { category: "Security", description: "Uses HTTP instead of HTTPS", severity: "medium" },
      ],
    };
    render(<ResultPanel result={result} loading={false} />);
    expect(screen.getByText("Analysis Result")).toBeInTheDocument();
    expect(screen.getByText("Suspicious Domain")).toBeInTheDocument();
    expect(screen.getByText(/Uses suspicious TLD/)).toBeInTheDocument();
    expect(screen.getByText("Security")).toBeInTheDocument();
  });

  it("displays warning result details", () => {
    const result: AnalysisResult = {
      riskLevel: "warning",
      riskScore: 40,
      flags: ["Suspicious keyword"],
      details: [
        { category: "Keyword", description: 'Contains suspicious word: "verify"', severity: "medium" },
      ],
    };
    render(<ResultPanel result={result} loading={false} />);
    expect(screen.getByText("Keyword")).toBeInTheDocument();
  });
});
