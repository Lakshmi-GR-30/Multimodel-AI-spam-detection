import React, { useEffect, useState } from "react";
import { AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";
import { RiskTier } from "../types";

interface RiskGaugeProps {
  score: number;
  tier: RiskTier;
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ score, tier }) => {
  const [displayScore, setDisplayScore] = useState(0);

  useEffect(() => {
    let frame: number;
    const start = performance.now();
    const duration = 650;
    const target = Math.max(0, Math.min(100, score));

    const tick = (now: number) => {
      const progress = Math.min(1, (now - start) / duration);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplayScore(Math.round(target * eased));
      if (progress < 1) {
        frame = requestAnimationFrame(tick);
      }
    };

    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [score]);

  const radius = 66;
  const circumference = Math.PI * radius;
  const strokeDashoffset = circumference - (displayScore / 100) * circumference;

  const palette =
    tier === "High Risk"
      ? {
          stroke: "#dc2626",
          track: "#fee2e2",
          badgeBg: "bg-red-50 border-red-200 text-red-700",
          scoreText: "text-red-600",
          Icon: ShieldAlert,
        }
      : tier === "Suspicious"
      ? {
          stroke: "#d97706",
          track: "#fef3c7",
          badgeBg: "bg-amber-50 border-amber-200 text-amber-800",
          scoreText: "text-amber-600",
          Icon: AlertTriangle,
        }
      : {
          stroke: "#059669",
          track: "#d1fae5",
          badgeBg: "bg-emerald-50 border-emerald-200 text-emerald-700",
          scoreText: "text-emerald-600",
          Icon: ShieldCheck,
        };

  const TierIcon = palette.Icon;

  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-slate-200 bg-white p-6 shadow-sm">
      <div className="relative flex flex-col items-center">
        <svg width="184" height="110" viewBox="0 0 184 110" className="overflow-visible">
          <path
            d="M 26 94 A 66 66 0 0 1 158 94"
            fill="none"
            stroke="#e2e8f0"
            strokeWidth="14"
            strokeLinecap="round"
          />
          <path
            d="M 26 94 A 66 66 0 0 1 158 94"
            fill="none"
            stroke={palette.stroke}
            strokeWidth="14"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            style={{
              transition: "stroke-dashoffset 120ms linear, stroke 300ms ease",
            }}
          />
        </svg>

        <div className="-mt-12 flex flex-col items-center">
          <span className={`text-4xl font-bold tracking-tight ${palette.scoreText}`}>
            {displayScore}
          </span>
          <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Risk Score / 100
          </span>
        </div>
      </div>

      <div
        className={`mt-4 inline-flex items-center gap-2 rounded-full border px-4 py-1.5 text-sm font-semibold ${palette.badgeBg}`}
      >
        <TierIcon className="h-4 w-4" />
        {tier}
      </div>
    </div>
  );
};
