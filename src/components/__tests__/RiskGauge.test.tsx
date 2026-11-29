import { describe, it, expect } from "vitest";
import { render, screen } from "@testing-library/react";
import RiskGauge from "../RiskGauge";

describe("RiskGauge", () => {
  it("renders safe label for safe risk level", () => {
    render(<RiskGauge score={0} riskLevel="safe" />);
    expect(screen.getByText("🟢 Safe")).toBeInTheDocument();
  });

  it("renders warning label", () => {
    render(<RiskGauge score={45} riskLevel="warning" />);
    expect(screen.getByText("🟡 Warning")).toBeInTheDocument();
  });

  it("renders scam label", () => {
    render(<RiskGauge score={90} riskLevel="scam" />);
    expect(screen.getByText("🔴 Scam Detected")).toBeInTheDocument();
  });

  it("displays score value", () => {
    render(<RiskGauge score={75} riskLevel="scam" />);
    expect(screen.getByText("/ 100")).toBeInTheDocument();
  });
});
