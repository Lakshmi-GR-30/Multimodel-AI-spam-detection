import React, { useEffect, useRef } from "react";
import { UnifiedRiskReport } from "../types";

interface AudioWaveVisualizerProps {
  isAnalyzing?: boolean;
  hasAudio?: boolean;
  report?: UnifiedRiskReport | null;
  vadLevel?: number;
  nlpLevel?: number;
  urlLevel?: number;
}

export const AudioWaveVisualizer: React.FC<AudioWaveVisualizerProps> = ({
  isAnalyzing = false,
  hasAudio = false,
  report,
  vadLevel = 85,
  nlpLevel = 90,
  urlLevel = 95,
}) => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const levelsRef = useRef({ vadLevel, nlpLevel, urlLevel, isAnalyzing, hasAudio, report });
  levelsRef.current = { vadLevel, nlpLevel, urlLevel, isAnalyzing, hasAudio, report };

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId = 0;
    let t = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = canvas.clientWidth || 720;
      const h = canvas.clientHeight || 220;
      canvas.width = w * dpr;
      canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    window.addEventListener("resize", resize);

    const draw = () => {
      rafId = requestAnimationFrame(draw);
      const w = canvas.clientWidth || 720;
      const h = canvas.clientHeight || 220;
      ctx.clearRect(0, 0, w, h);

      const {
        vadLevel: curVad,
        nlpLevel: curNlp,
        urlLevel: curUrl,
        isAnalyzing: activeScan,
        hasAudio: audioReady,
        report: curReport,
      } = levelsRef.current;

      const intensity = activeScan ? 1.55 : audioReady ? 1.2 : 0.9;
      const speed = activeScan ? 0.055 : 0.024;
      t += speed;

      const vadScale = 0.4 + (curVad / 100) * 1.1;
      const nlpScale = 0.4 + (curNlp / 100) * 1.1;
      const urlScale = 0.4 + (curUrl / 100) * 1.1;

      const isHighRisk = curReport?.risk_tier === "High Risk";
      const isSuspicious = curReport?.risk_tier === "Suspicious";

      // Wave 1 = Silero VAD, Wave 2 = Urgency NLP, Wave 3 = URL Trace
      const waves = [
        {
          amp: 24 * intensity * vadScale,
          freq: 0.011 + (curVad / 100) * 0.004,
          phase: t * 1.1,
          color: isHighRisk ? "rgba(248, 113, 113, 0.55)" : "rgba(140, 240, 208, 0.55)",
          width: 2.4,
        },
        {
          amp: 32 * intensity * nlpScale,
          freq: 0.008 + (curNlp / 100) * 0.003,
          phase: -t * 0.85 + 1.2,
          color: isHighRisk
            ? "rgba(239, 68, 68, 0.78)"
            : isSuspicious
            ? "rgba(245, 158, 11, 0.72)"
            : "rgba(36, 195, 145, 0.85)",
          width: 3.0,
        },
        {
          amp: 18 * intensity * urlScale,
          freq: 0.015 + (curUrl / 100) * 0.005,
          phase: t * 1.55 + 2.4,
          color: "rgba(167, 243, 208, 0.38)",
          width: 1.7,
        },
      ];

      // Subtle center horizon line
      ctx.strokeStyle = "rgba(255, 255, 255, 0.07)";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(0, h / 2);
      ctx.lineTo(w, h / 2);
      ctx.stroke();

      for (const wave of waves) {
        ctx.beginPath();
        ctx.strokeStyle = wave.color;
        ctx.lineWidth = wave.width;
        for (let x = 0; x <= w; x += 4) {
          const envelope = Math.sin((x / w) * Math.PI); // Smooth tapered ends
          const y =
            h / 2 +
            Math.sin(x * wave.freq + wave.phase) * wave.amp * envelope +
            Math.cos(x * wave.freq * 0.5 - wave.phase * 0.7) * (wave.amp * 0.35) * envelope;
          if (x === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();
      }
    };

    draw();
    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener("resize", resize);
    };
  }, []);

  return (
    <div className="relative overflow-hidden rounded-2xl border border-white/10 bg-[#0D1317]/90 p-3">
      <div className="pointer-events-none absolute -left-16 -top-16 h-44 w-44 rounded-full bg-[#24C391]/15 blur-3xl" />
      <div className="pointer-events-none absolute -bottom-16 -right-16 h-44 w-44 rounded-full bg-[#8CF0D0]/10 blur-3xl" />
      <canvas
        ref={canvasRef}
        className="h-40 w-full sm:h-48"
        aria-label="MindWaves fluid acoustic wave visualizer"
      />
    </div>
  );
};
