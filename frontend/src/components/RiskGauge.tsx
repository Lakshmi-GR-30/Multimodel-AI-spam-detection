import React, { useEffect, useState } from "react";
import { AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";
import { RiskTier } from "../types";

interface RiskGaugeProps {
  score: number;
  tier: RiskTier;
  theme?: "light" | "dark";
}

export const RiskGauge: React.FC<RiskGaugeProps> = ({ score, tier, theme = "light" }) => {
  const [displayScore, setDisplayScore] = useState(0);
  const isDark = theme === "dark";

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
          stroke: isDark ? "#f87171" : "#dc2626",
          badgeBg: isDark
            ? "bg-red-500/15 border-red-500/35 text-red-300"
            : "bg-red-50 border-red-200 text-red-700",
          scoreText: isDark ? "text-red-400" : "text-red-600",
          Icon: ShieldAlert,
        }
      : tier === "Suspicious"
      ? {
          stroke: isDark ? "#fbbf24" : "#d97706",
          badgeBg: isDark
            ? "bg-amber-500/15 border-amber-500/35 text-amber-300"
            : "bg-amber-50 border-amber-200 text-amber-800",
          scoreText: isDark ? "text-amber-400" : "text-amber-600",
          Icon: AlertTriangle,
        }
      : {
          stroke: isDark ? "#24C391" : "#059669",
          badgeBg: isDark
            ? "bg-[#24C391]/15 border-[#24C391]/40 text-[#8CF0D0]"
            : "bg-emerald-50 border-emerald-200 text-emerald-700",
          scoreText: isDark ? "text-[#8CF0D0]" : "text-emerald-600",
          Icon: ShieldCheck,
        };

  const TierIcon = palette.Icon;

  return (
    <div
      className={`flex flex-col items-center justify-center rounded-2xl border p-6 shadow-sm ${
        isDark
          ? "border-white/10 bg-white/[0.04] backdrop-blur-xl"
          : "border-slate-200 bg-white"
      }`}
    >
      <div className="relative flex flex-col items-center">
        <svg width="184" height="110" viewBox="0 0 184 110" className="overflow-visible">
          <path
            d="M 26 94 A 66 66 0 0 1 158 94"
            fill="none"
            stroke={isDark ? "#1e293b" : "#e2e8f0"}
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
          <span
            className={`text-[11px] font-semibold uppercase tracking-wider ${
              isDark ? "text-slate-400" : "text-slate-500"
            }`}
          >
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
