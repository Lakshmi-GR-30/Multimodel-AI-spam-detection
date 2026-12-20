import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  ArrowDown,
  ArrowUp,
  AudioWaveform,
  Box,
  CheckSquare,
  Download,
  FileAudio,
  FileJson,
  History,
  Link2,
  Loader2,
  MessageSquareText,
  Moon,
  ScanLine,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  UploadCloud,
  X,
} from "lucide-react";
import { AnnotatedText } from "./components/AnnotatedText";
import { AudioWaveVisualizer } from "./components/AudioWaveVisualizer";
import { RiskGauge } from "./components/RiskGauge";
import { ScrollTape3D } from "./components/ScrollTape3D";
import { UrlBreakdownCards } from "./components/UrlBreakdownCards";
import { InputTab, ScanHistoryRecord, UnifiedRiskReport } from "./types";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "";

type UiExperience = "mindwaves" | "tape3d";

interface SamplePreset {
  id: string;
  label: string;
  badge: "High Risk" | "Low Risk";
  tab: InputTab;
  text?: string;
  url?: string;
}

const SAMPLE_PRESETS: SamplePreset[] = [
  {
    id: "fake-bank-kyc",
    label: "Fake Bank KYC SMS",
    badge: "High Risk",
    tab: "text",
    text:
      "URGENT SBI ALERT: Your KYC will be blocked within 2 hours due to incomplete PAN verification. " +
      "Click http://sbi-kyc-update.top/login immediately and share OTP to avoid account suspension.",
  },
  {
    id: "vishing-transcript",
    label: "Vishing Voice Note Transcript",
    badge: "High Risk",
    tab: "text",
    text:
      "This is Inspector Sharma from RBI and CBI Cyber Crime Department. An arrest warrant has been issued " +
      "for money laundering. Pay 50,000 rupees immediately via Apple gift card or transfer to ravi@oksbi, " +
      "or call +919876543210 within 24 hours.",
  },
  {
    id: "typosquatted-delivery",
    label: "Typosquatted Delivery Link",
    badge: "High Risk",
    tab: "url",
    url: "https://fedex-redelivery-verify.xyz/confirm?pkg=FX882910",
  },
  {
    id: "legit-bank-alert",
    label: "Legitimate Bank Debit Alert",
    badge: "Low Risk",
    tab: "text",
    text:
      "Your A/C XX1234 is debited for Rs. 1,250.00 at Amazon on 14-Dec. Avl Bal: Rs. 45,320.00. " +
      "Do not share this OTP or PIN with anyone. If not done by you, call official helpline 1800-11-2211.",
  },
];

const STORY_CHAPTERS = [
  {
    step: "01",
    tag: "EXTRACTION & ASR",
    title: "Unmask spoken & obfuscated lures.",
    body: "Voice notes are transcribed locally with Silero VAD. Spoken traps like 'h t t p s s b i hyphen verify dot click' and 'plus nine one...' are reconstructed into canonical URLs, E.164 phone numbers, UPI IDs, and crypto wallets.",
    metrics: ["faster-whisper int8", "Spoken URL normalizer", "BTC / ETH / UPI extraction"],
  },
  {
    step: "02",
    tag: "URL & LINK INTELLIGENCE",
    title: "Trace redirects before you ever click.",
    body: "Shortened links are unrolled across up to 5 non-executing HEAD hops with strict SSRF IP blocking. RapidFuzz checks 55+ brands for homoglyphs while WHOIS and TLS sockets inspect domain age and certificates.",
    metrics: ["SSRF private-IP guard", "WHOIS <30d risk check", "15-min TTL URL cache"],
  },
  {
    step: "03",
    tag: "EXPLAINABLE VERDICT",
    title: "Zero blind black-box risk scores.",
    body: "A local transformer pre-filter and Gemini 2.5 Flash calibrate social engineering against real transactional alerts. Every 0-100 score highlights exact manipulative phrases and exports redacted PDF & STIX-lite reports.",
    metrics: ["Hard override >= 80", "2FA false-positive cap <= 25", "PDF & IOC JSON export"],
  },
];

export function App() {
  const [experience, setExperience] = useState<UiExperience>("mindwaves");
  const isDark = experience === "mindwaves";

  const [activeTab, setActiveTab] = useState<InputTab>("text");
  const [textInput, setTextInput] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [audioFile, setAudioFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  // MindWaves-inspired interactive acoustic sensitivity mixer state
  const [vadSensitivity, setVadSensitivity] = useState(85);
  const [urgencyWeight, setUrgencyWeight] = useState(90);
  const [linkStrictness, setLinkStrictness] = useState(95);

  const [isLoading, setIsLoading] = useState(false);
  const [isExporting, setIsExporting] = useState<"pdf" | "json" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<UnifiedRiskReport | null>(null);
  const [history, setHistory] = useState<ScanHistoryRecord[]>([]);
  const [apiStatus, setApiStatus] = useState<"checking" | "online" | "offline">("checking");

  const [scrollProgress, setScrollProgress] = useState(0);
  const scrollStageRef = useRef<HTMLDivElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const onScroll = () => {
      const stage = scrollStageRef.current;
      if (!stage) return;
      const rect = stage.getBoundingClientRect();
      const scrollable = Math.max(1, rect.height - window.innerHeight * 0.75);
      const raw = -rect.top / scrollable;
      setScrollProgress(Math.max(0, Math.min(1, raw)));
    };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
    return () => {
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onScroll);
    };
  }, [experience]);

  const loadHistory = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/v1/history?limit=8`);
      if (res.ok) {
        const data = await res.json();
        setHistory(data.scans || []);
      }
    } catch {
      // Ignore history fetch errors if offline
    }
  }, []);

  useEffect(() => {
    let mounted = true;
    fetch(`${API_BASE}/health`)
      .then((res) => (res.ok ? res.json() : Promise.reject()))
      .then(() => {
        if (mounted) {
          setApiStatus("online");
          loadHistory();
        }
      })
      .catch(() => {
        if (mounted) setApiStatus("offline");
      });
    return () => {
      mounted = false;
    };
  }, [loadHistory]);

  const handleLoadSample = (preset: SamplePreset, scrollToScanner = false) => {
    setError(null);
    setActiveTab(preset.tab);
    if (preset.tab === "text") {
      setTextInput(preset.text || "");
      setUrlInput("");
      setAudioFile(null);
    } else if (preset.tab === "url") {
      setUrlInput(preset.url || "");
      setTextInput("");
      setAudioFile(null);
    }
    if (scrollToScanner) {
      document.getElementById("scanner")?.scrollIntoView({ behavior: "smooth" });
    }
  };

  const validateAndSetAudio = (file: File) => {
    const ext = file.name.split(".").pop()?.toLowerCase() || "";
    if (!["mp3", "wav", "ogg", "m4a", "webm"].includes(ext)) {
      setError("Unsupported audio format. Please upload .mp3, .wav, .ogg, .m4a, or .webm.");
      return;
    }
    setError(null);
    setAudioFile(file);
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const droppedFile = e.dataTransfer.files?.[0];
    if (droppedFile) {
      validateAndSetAudio(droppedFile);
    }
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (activeTab === "text" && !textInput.trim()) {
      setError("Please enter an SMS, email, or message transcript to analyze.");
      return;
    }
    if (activeTab === "url" && !urlInput.trim()) {
      setError("Please enter a URL or domain to inspect.");
      return;
    }
    if (activeTab === "audio" && !audioFile) {
      setError("Please upload a voice note (.mp3, .wav, .ogg, .m4a) first.");
      return;
    }

    setIsLoading(true);
    try {
      const formData = new FormData();
      if (activeTab === "text" && textInput.trim()) {
        formData.append("text", textInput.trim());
      } else if (activeTab === "url" && urlInput.trim()) {
        formData.append("url", urlInput.trim());
      } else if (activeTab === "audio" && audioFile) {
        formData.append("audio_file", audioFile);
        if (textInput.trim()) {
          formData.append("text", textInput.trim());
        }
      }

      const response = await fetch(`${API_BASE}/api/v1/analyze`, {
        method: "POST",
        body: formData,
      });

      if (!response.ok) {
        const errBody = await response.json().catch(() => ({}));
        throw new Error(errBody.detail || `Analysis failed with status ${response.status}`);
      }

      const data: UnifiedRiskReport = await response.json();
      setReport(data);
      setApiStatus("online");
      loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to reach ScamGuard AI API.");
    } finally {
      setIsLoading(false);
    }
  };

  const handleReset = () => {
    setTextInput("");
    setUrlInput("");
    setAudioFile(null);
    setReport(null);
    setError(null);
  };

  const handleExportReport = async (format: "pdf" | "json") => {
    if (!report) return;
    setIsExporting(format);
    setError(null);
    try {
      const response = await fetch(`${API_BASE}/api/v1/report/export?format=${format}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(report),
      });
      if (!response.ok) {
        throw new Error(`Export failed with status ${response.status}`);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download =
        format === "pdf"
          ? `scamguard-report-${report.scan_id.slice(0, 8)}.pdf`
          : "ioc_bundle.json";
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export incident report.");
    } finally {
      setIsExporting(null);
    }
  };

  const themeType = isDark ? "dark" : "light";

  return (
    <div
      className={`min-h-screen transition-colors duration-300 ${isDark ? "bg-[#0A0E11] text-slate-100" : "bg-[#F6F5F0] text-stone-900"
        }`}
    >
      {/* Top Navbar with Experience Switcher */}
      <header
        className={`sticky top-0 z-30 border-b backdrop-blur-xl transition-colors ${isDark
          ? "border-white/10 bg-[#0A0E11]/85"
          : "border-stone-200/90 bg-[#F6F5F0]/90"
          }`}
      >
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            {/* MindWaves-inspired circle + crescent/shield emblem in dark mode */}
            <div
              className={`relative flex h-10 w-10 items-center justify-center rounded-xl shadow-sm ${isDark
                ? "bg-gradient-to-br from-[#24C391] to-[#137A5A] text-[#0A0E11]"
                : "bg-stone-900 text-white"
                }`}
            >
              {isDark ? <AudioWaveform className="h-5 w-5" /> : <Shield className="h-4 w-4" />}
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight">ScamGuard AI</h1>
                <span
                  className={`hidden rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase sm:inline ${isDark
                    ? "border-[#24C391]/40 bg-[#24C391]/10 text-[#8CF0D0]"
                    : "border-stone-300 bg-white text-stone-600"
                    }`}
                >
                  {isDark ? "MindWaves Studio" : "3D Audit UI"}
                </span>
              </div>
              <p className={`text-xs ${isDark ? "text-slate-400" : "text-stone-500"}`}>
                Multi-Modal Threat Detection • Text, Voice Notes &amp; URLs
              </p>
            </div>
          </div>

          {/* Interactive Design Mode Switcher (MindWaves Dark <-> 3D Audit Tape) */}
          <div
            className={`inline-flex items-center rounded-full border p-1 text-xs font-semibold ${isDark
              ? "border-white/15 bg-white/[0.04]"
              : "border-stone-300 bg-white"
              }`}
          >
            <button
              type="button"
              onClick={() => setExperience("mindwaves")}
              className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 transition ${isDark
                ? "bg-[#24C391] text-[#0A0E11] shadow-sm"
                : "text-stone-600 hover:text-stone-900"
                }`}
            >
              <Moon className="h-3.5 w-3.5" />
              MindWaves Dark
            </button>
            <button
              type="button"
              onClick={() => setExperience("tape3d")}
              className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1.5 transition ${!isDark
                ? "bg-stone-900 text-white shadow-sm"
                : "text-slate-300 hover:text-white"
                }`}
            >
              <Box className="h-3.5 w-3.5" />
              3D Audit Tape
            </button>
          </div>

          <div className="flex items-center gap-2.5">
            <div
              className={`flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs ${isDark
                ? "border-white/10 bg-white/[0.04]"
                : "border-stone-200 bg-white"
                }`}
            >
              <Activity
                className={`h-3.5 w-3.5 ${apiStatus === "online"
                  ? isDark
                    ? "text-[#24C391]"
                    : "text-emerald-600"
                  : apiStatus === "offline"
                    ? "text-red-500"
                    : "text-amber-500"
                  }`}
              />
              <span className={`font-medium ${isDark ? "text-slate-200" : "text-stone-700"}`}>
                {apiStatus === "online"
                  ? "Engine Online"
                  : apiStatus === "offline"
                    ? "Engine Offline"
                    : "Checking"}
              </span>
            </div>
            <a
              href="#scanner"
              className={`hidden items-center gap-1.5 rounded-full px-3.5 py-1.5 text-xs font-semibold transition sm:inline-flex ${isDark
                ? "bg-[#24C391] text-[#0A0E11] hover:bg-[#3ad4a3]"
                : "bg-stone-900 text-white hover:bg-stone-800"
                }`}
            >
              Scan Now
              <ArrowDown className="h-3 w-3" />
            </a>
          </div>
        </div>
      </header>

      {/* HERO SECTION: MindWaves Atmospheric Acoustic Studio OR Scroll-Driven 3D Audit Tape */}
      {isDark ? (
        <section className="relative overflow-hidden border-b border-white/10">
          {/* Jade Green & Tropical Dream Ambient Orbs */}
          <div className="pointer-events-none absolute -left-24 top-0 h-96 w-96 rounded-full bg-[#24C391]/15 blur-[120px]" />
          <div className="pointer-events-none absolute right-0 top-12 h-80 w-80 rounded-full bg-[#8CF0D0]/10 blur-[110px]" />

          <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6 lg:py-16">
            <div className="grid gap-10 lg:grid-cols-12 lg:items-center">
              <div className="space-y-6 lg:col-span-6">
                <div className="inline-flex items-center gap-2 rounded-full border border-[#24C391]/35 bg-[#24C391]/10 px-3.5 py-1 text-xs font-semibold text-[#8CF0D0]">
                  <span className="h-2 w-2 animate-pulse rounded-full bg-[#24C391]" />
                  Acoustic &amp; Semantic Threat Shield
                </div>

                <h2 className="text-4xl font-bold leading-[1.08] tracking-tight text-white sm:text-5xl">
                  Calm clarity against{" "}
                  <span className="bg-gradient-to-r from-[#24C391] to-[#8CF0D0] bg-clip-text text-transparent">
                    voice &amp; link scams.
                  </span>
                </h2>

                <p className="max-w-xl text-base leading-relaxed text-slate-300">
                  Inspired by MindWaves fluid soundscapes, ScamGuard AI isolates deceptive voice notes, spoken phishing URLs, and urgent SMS manipulation—tuning out false alarms while surfacing crystal-clear risk scores.
                </p>

                <div className="flex flex-wrap items-center gap-3 pt-1">
                  <a
                    href="#scanner"
                    className="inline-flex items-center gap-2 rounded-full bg-gradient-to-r from-[#24C391] to-[#5CE0B8] px-6 py-3 text-sm font-bold text-[#0A0E11] shadow-lg shadow-[#24C391]/20 transition hover:brightness-110"
                  >
                    <AudioWaveform className="h-4 w-4" />
                    Start Threat Scan
                  </a>
                  <button
                    type="button"
                    onClick={() => handleLoadSample(SAMPLE_PRESETS[1], true)}
                    className="inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/[0.05] px-5 py-3 text-sm font-semibold text-slate-200 backdrop-blur transition hover:bg-white/[0.10]"
                  >
                    <Sparkles className="h-4 w-4 text-[#8CF0D0]" />
                    Test Vishing Transcript
                  </button>
                </div>
              </div>

              {/* MindWaves Fluid Soundwave Mixer Panel */}
              <div className="lg:col-span-6">
                <div className="rounded-3xl border border-white/10 bg-white/[0.04] p-5 shadow-2xl backdrop-blur-xl">
                  <div className="mb-3 flex items-center justify-between text-xs">
                    <span className="inline-flex items-center gap-2 font-semibold text-[#8CF0D0]">
                      <Sliders className="h-3.5 w-3.5" />
                      Live Threat Wave &amp; Signal Mixer
                    </span>
                    <span className="font-mono text-[11px] text-slate-400">
                      {report ? `VERDICT: ${report.risk_tier.toUpperCase()}` : "STANDBY • VAD READY"}
                    </span>
                  </div>

                  <AudioWaveVisualizer
                    isAnalyzing={isLoading}
                    hasAudio={Boolean(audioFile)}
                    report={report}
                    vadLevel={vadSensitivity}
                    nlpLevel={urgencyWeight}
                    urlLevel={linkStrictness}
                  />

                  <div className="mt-4 grid gap-3 sm:grid-cols-3">
                    {[
                      {
                        label: "Silero VAD",
                        val: vadSensitivity,
                        set: setVadSensitivity,
                        tag: "Voice Filter",
                      },
                      {
                        label: "Urgency NLP",
                        val: urgencyWeight,
                        set: setUrgencyWeight,
                        tag: "Gemini 2.5",
                      },
                      {
                        label: "URL Trace",
                        val: linkStrictness,
                        set: setLinkStrictness,
                        tag: "SSRF + WHOIS",
                      },
                    ].map((ctrl) => (
                      <div
                        key={ctrl.label}
                        className="rounded-2xl border border-white/10 bg-[#0A0E11]/70 p-3"
                      >
                        <div className="flex items-center justify-between text-xs">
                          <span className="font-semibold text-white">{ctrl.label}</span>
                          <span className="font-mono text-[#8CF0D0]">{ctrl.val}%</span>
                        </div>
                        <input
                          type="range"
                          min={50}
                          max={100}
                          value={ctrl.val}
                          onChange={(e) => ctrl.set(Number(e.target.value))}
                          className="mt-2 h-1.5 w-full cursor-pointer accent-[#24C391]"
                          aria-label={ctrl.label}
                        />
                        <div className="mt-1 text-[10px] uppercase tracking-wider text-slate-500">
                          {ctrl.tag}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>
      ) : (
        <section id="tape-stage" ref={scrollStageRef} className="receipt-grid-bg border-b border-stone-200">
          <div className="mx-auto max-w-6xl px-4 py-12 sm:px-6 lg:py-16">
            <div className="grid gap-10 lg:grid-cols-12 lg:items-start">
              {/* Sticky 3D WebGL Audit Tape Column */}
              <div className="lg:sticky lg:top-24 lg:col-span-5">
                <div className="relative overflow-hidden rounded-3xl border border-stone-300/80 bg-gradient-to-b from-[#EDEBE3] to-[#E3E0D6] p-4 shadow-inner">
                  <div className="flex items-center justify-between px-2 pt-1 font-mono text-[11px] font-semibold uppercase tracking-wider text-stone-600">
                    <span className="inline-flex items-center gap-1.5">
                      <ScanLine className="h-3.5 w-3.5 text-stone-800" />
                      {report ? "Live Scan Audit Tape" : "3D Forensic Audit Tape"}
                    </span>
                    <span>UNROLL {Math.round(scrollProgress * 100)}%</span>
                  </div>

                  <ScrollTape3D scrollProgress={scrollProgress} report={report} />

                  <div className="mt-2 flex items-center justify-between px-2 pb-1 font-mono text-[11px] text-stone-500">
                    <span>SCROLL PAGE OR DRAG TO TILT</span>
                    <span className="font-semibold text-stone-700">
                      {report ? `${report.risk_tier.toUpperCase()} (${report.overall_score})` : "DEMO TRACE"}
                    </span>
                  </div>
                </div>
              </div>

              {/* Scrolling Editorial Narrative & 3 Pipeline Chapters */}
              <div className="space-y-12 lg:col-span-7 lg:py-4">
                <div className="space-y-5">
                  <div className="inline-flex items-center gap-2 rounded-full border border-stone-300 bg-white px-3 py-1 font-mono text-[11px] font-semibold uppercase tracking-wider text-stone-700">
                    <span className="h-2 w-2 rounded-full bg-emerald-600" />
                    Multi-Modal Threat Parsing Engine
                  </div>
                  <h2 className="font-serif text-4xl font-bold leading-[1.1] tracking-tight text-stone-900 sm:text-5xl">
                    Every scam leaves a paper trail. Unroll the forensic tape.
                  </h2>
                  <p className="max-w-xl text-base leading-relaxed text-stone-600">
                    Drop an SMS, paste a suspicious link, or upload a voice note. ScamGuard AI unrolls every hidden redirect, spoken URL, phone number, and social-engineering tactic into an explainable 0-100 risk audit.
                  </p>
                  <div className="flex flex-wrap items-center gap-3 pt-1">
                    <a
                      href="#scanner"
                      className="inline-flex items-center gap-2 rounded-xl bg-stone-900 px-5 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-stone-800"
                    >
                      Launch Multi-Modal Scanner
                      <ArrowDown className="h-4 w-4" />
                    </a>
                    <button
                      type="button"
                      onClick={() => handleLoadSample(SAMPLE_PRESETS[0], true)}
                      className="inline-flex items-center gap-2 rounded-xl border border-stone-300 bg-white px-4 py-3 text-sm font-semibold text-stone-800 transition hover:bg-stone-50"
                    >
                      <Sparkles className="h-4 w-4 text-amber-600" />
                      Demo Fake Bank KYC
                    </button>
                  </div>
                </div>

                <div className="space-y-6 pt-2">
                  {STORY_CHAPTERS.map((ch) => (
                    <div
                      key={ch.step}
                      className="rounded-2xl border border-stone-200 bg-white/95 p-6 shadow-sm transition hover:border-stone-300"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs font-bold uppercase tracking-widest text-emerald-700">
                          {ch.step} // {ch.tag}
                        </span>
                        <span className="h-2 w-2 rounded-full bg-stone-300" />
                      </div>
                      <h3 className="mt-2 font-serif text-2xl font-bold text-stone-900">
                        {ch.title}
                      </h3>
                      <p className="mt-2 text-sm leading-relaxed text-stone-600">{ch.body}</p>
                      <div className="mt-4 flex flex-wrap gap-2">
                        {ch.metrics.map((m) => (
                          <span
                            key={m}
                            className="rounded-md border border-stone-200 bg-[#F6F5F0] px-2.5 py-1 font-mono text-[11px] font-medium text-stone-700"
                          >
                            {m}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Main Interactive Multi-Modal Scanner & Report Section */}
      <main id="scanner" className="mx-auto max-w-6xl space-y-6 px-4 py-10 sm:px-6">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <span
              className={`font-mono text-xs font-bold uppercase tracking-widest ${isDark ? "text-[#8CF0D0]" : "text-stone-500"
                }`}
            >
              LIVE INSPECTION WORKBENCH
            </span>
            <h2
              className={`mt-1 text-3xl font-bold ${isDark ? "text-white" : "font-serif text-stone-900"
                }`}
            >
              Analyze Text, Voice Note, or URL
            </h2>
          </div>
          {report && !isDark && (
            <a
              href="#tape-stage"
              className="inline-flex items-center gap-1.5 rounded-full border border-stone-300 bg-white px-3 py-1.5 text-xs font-semibold text-stone-700 transition hover:bg-stone-50"
            >
              <ArrowUp className="h-3.5 w-3.5" />
              View Live Result on 3D Tape
            </a>
          )}
        </div>

        {/* Multi-Modal Submission Panel */}
        <section
          className={`rounded-2xl border p-5 shadow-sm sm:p-6 ${isDark
            ? "border-white/10 bg-white/[0.04] backdrop-blur-xl"
            : "border-slate-200 bg-white"
            }`}
        >
          <div
            className={`flex flex-col gap-4 border-b pb-4 lg:flex-row lg:items-center lg:justify-between ${isDark ? "border-white/10" : "border-slate-100"
              }`}
          >
            {/* 3 Input Modes */}
            <div
              className={`inline-flex rounded-xl border p-1 ${isDark
                ? "border-white/10 bg-[#0A0E11]"
                : "border-slate-200 bg-slate-100"
                }`}
            >
              {[
                { id: "text" as InputTab, label: "Text / SMS", Icon: MessageSquareText },
                { id: "audio" as InputTab, label: "Voice Note", Icon: FileAudio },
                { id: "url" as InputTab, label: "URL Check", Icon: Link2 },
              ].map(({ id, label, Icon }) => {
                const active = activeTab === id;
                return (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setActiveTab(id)}
                    className={`flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition ${active
                      ? isDark
                        ? "bg-[#24C391] text-[#0A0E11] shadow-sm"
                        : "bg-white text-slate-900 shadow-sm"
                      : isDark
                        ? "text-slate-300 hover:text-white"
                        : "text-slate-600 hover:text-slate-900"
                      }`}
                  >
                    <Icon
                      className={`h-4 w-4 ${active && isDark
                        ? "text-[#0A0E11]"
                        : isDark
                          ? "text-[#24C391]"
                          : "text-sky-600"
                        }`}
                    />
                    {label}
                  </button>
                );
              })}
            </div>

            {/* 4 Quick-Test Preset Chips */}
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`flex items-center gap-1 text-xs font-semibold ${isDark ? "text-slate-400" : "text-slate-500"
                  }`}
              >
                <Sparkles
                  className={`h-3.5 w-3.5 ${isDark ? "text-[#8CF0D0]" : "text-amber-500"}`}
                />
                Quick Test:
              </span>
              {SAMPLE_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleLoadSample(preset)}
                  className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium transition ${isDark
                    ? "border-white/15 bg-white/[0.05] text-slate-200 hover:border-[#24C391]/50 hover:bg-[#24C391]/10"
                    : "border-slate-200 bg-slate-50 text-slate-700 hover:border-sky-300 hover:bg-sky-50 hover:text-sky-800"
                    }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${preset.badge === "High Risk" ? "bg-red-500" : "bg-emerald-500"
                      }`}
                  />
                  {preset.label}
                </button>
              ))}
            </div>
          </div>

          <form onSubmit={handleAnalyze} className="mt-5 space-y-4">
            {activeTab === "text" && (
              <div>
                <label
                  className={`mb-2 block text-xs font-semibold uppercase tracking-wider ${isDark ? "text-slate-400" : "text-slate-500"
                    }`}
                >
                  Suspicious SMS, Email, or Message Text (links inside are automatically inspected)
                </label>
                <textarea
                  rows={5}
                  value={textInput}
                  onChange={(e) => setTextInput(e.target.value)}
                  placeholder="Paste any suspicious SMS, WhatsApp forward, email, or call transcript..."
                  className={`w-full rounded-xl border p-3.5 text-sm focus:outline-none focus:ring-2 ${isDark
                    ? "border-white/15 bg-[#0A0E11] text-slate-100 placeholder-slate-500 focus:border-[#24C391] focus:ring-[#24C391]/20"
                    : "border-slate-300 bg-white text-slate-900 placeholder-slate-400 focus:border-stone-900 focus:ring-stone-900/10"
                    }`}
                />
              </div>
            )}

            {activeTab === "audio" && (
              <div className="space-y-4">
                <label
                  className={`block text-xs font-semibold uppercase tracking-wider ${isDark ? "text-slate-400" : "text-slate-500"
                    }`}
                >
                  Upload Voice Note (.mp3, .wav, .ogg, .m4a)
                </label>
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setIsDragging(true);
                  }}
                  onDragLeave={() => setIsDragging(false)}
                  onDrop={handleDrop}
                  onClick={() => fileInputRef.current?.click()}
                  className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-8 text-center transition ${isDark
                    ? isDragging
                      ? "border-[#24C391] bg-[#24C391]/10"
                      : "border-white/15 bg-[#0A0E11]/70 hover:border-[#24C391]/50"
                    : isDragging
                      ? "border-stone-900 bg-stone-100"
                      : "border-slate-300 bg-slate-50 hover:border-slate-400"
                    }`}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".mp3,.wav,.ogg,.m4a,.webm,audio/*"
                    className="hidden"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) validateAndSetAudio(f);
                    }}
                  />
                  <UploadCloud
                    className={`h-9 w-9 ${isDark ? "text-[#24C391]" : "text-stone-700"}`}
                  />
                  {audioFile ? (
                    <div
                      className={`mt-3 flex items-center gap-2 rounded-lg border px-3 py-1.5 text-sm ${isDark
                        ? "border-[#24C391]/40 bg-[#24C391]/15 text-[#8CF0D0]"
                        : "border-stone-300 bg-white text-stone-900"
                        }`}
                    >
                      <FileAudio className="h-4 w-4" />
                      <span className="font-medium">{audioFile.name}</span>
                      <span className="text-xs opacity-70">
                        ({(audioFile.size / 1024).toFixed(1)} KB)
                      </span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setAudioFile(null);
                        }}
                        className="ml-1 rounded p-0.5 hover:bg-black/20"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ) : (
                    <>
                      <p
                        className={`mt-3 text-sm font-medium ${isDark ? "text-slate-200" : "text-slate-800"
                          }`}
                      >
                        Drag &amp; drop a voice note here, or click to browse
                      </p>
                      <p className={`mt-1 text-xs ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                        Supports .mp3, .wav, .ogg, .m4a — transcribed with Silero VAD &amp; analyzed for spoken URLs, phone numbers &amp; social engineering
                      </p>
                    </>
                  )}
                </div>
              </div>
            )}

            {activeTab === "url" && (
              <div>
                <label
                  className={`mb-2 block text-xs font-semibold uppercase tracking-wider ${isDark ? "text-slate-400" : "text-slate-500"
                    }`}
                >
                  Suspicious URL or Domain
                </label>
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://sbi-kyc-update.top/login or bit.ly/3xyz"
                  className={`w-full rounded-xl border px-4 py-3 font-mono text-sm focus:outline-none focus:ring-2 ${isDark
                    ? "border-white/15 bg-[#0A0E11] text-slate-100 placeholder-slate-500 focus:border-[#24C391] focus:ring-[#24C391]/20"
                    : "border-slate-300 bg-white text-slate-900 placeholder-slate-400 focus:border-stone-900 focus:ring-stone-900/10"
                    }`}
                />
                <p className={`mt-2 text-xs ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                  Defanged links (hxxp://, [.]) and shortened URLs are safely traced with SSRF protection before lexical, WHOIS, and SSL checks.
                </p>
              </div>
            )}

            {error && (
              <div
                className={`flex items-center gap-2 rounded-xl border px-4 py-3 text-sm ${isDark
                  ? "border-red-500/40 bg-red-500/10 text-red-300"
                  : "border-red-200 bg-red-50 text-red-700"
                  }`}
              >
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <button
                type="button"
                onClick={handleReset}
                className={`rounded-xl border px-4 py-2.5 text-sm font-medium transition ${isDark
                  ? "border-white/15 bg-white/[0.04] text-slate-300 hover:bg-white/[0.08]"
                  : "border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
                  }`}
              >
                Clear
              </button>
              <button
                type="submit"
                disabled={isLoading}
                className={`inline-flex items-center gap-2 rounded-xl px-6 py-2.5 text-sm font-semibold shadow-sm transition disabled:cursor-not-allowed disabled:opacity-60 ${isDark
                  ? "bg-[#24C391] text-[#0A0E11] hover:bg-[#3ad4a3]"
                  : "bg-stone-900 text-white hover:bg-stone-800"
                  }`}
              >
                {isLoading ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Running Multi-Modal Pipeline...
                  </>
                ) : (
                  <>
                    <Shield className="h-4 w-4" />
                    Analyze Risk
                  </>
                )}
              </button>
            </div>
          </form>
        </section>

        {/* Explainable Risk Assessment Report View */}
        {report && (
          <section className="space-y-6">
            {/* Score & Verdict Header */}
            <div className="grid gap-6 lg:grid-cols-3">
              <RiskGauge score={report.overall_score} tier={report.risk_tier} theme={themeType} />

              <div
                className={`flex flex-col justify-between rounded-2xl border p-6 shadow-sm lg:col-span-2 ${isDark
                  ? "border-white/10 bg-white/[0.04] backdrop-blur-xl"
                  : "border-slate-200 bg-white"
                  }`}
              >
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded-full border px-3 py-1 text-xs font-semibold ${isDark
                          ? "border-white/15 bg-white/10 text-white"
                          : "border-slate-200 bg-slate-100 text-slate-800"
                          }`}
                      >
                        {report.scam_category}
                      </span>
                      {report.is_likely_legitimate_alert && (
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-semibold ${isDark
                            ? "border-[#24C391]/40 bg-[#24C391]/15 text-[#8CF0D0]"
                            : "border-emerald-200 bg-emerald-50 text-emerald-700"
                            }`}
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Verified Transactional Alert Pattern
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded-md border px-2 py-0.5 font-mono text-[11px] uppercase ${isDark
                          ? "border-white/15 bg-white/5 text-slate-400"
                          : "border-slate-200 bg-slate-50 text-slate-500"
                          }`}
                      >
                        {report.input_type}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleExportReport("pdf")}
                        disabled={isExporting !== null}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold shadow-sm transition disabled:opacity-60 ${isDark
                          ? "border-white/15 bg-white/10 text-white hover:bg-white/15"
                          : "border-slate-300 bg-white text-slate-800 hover:bg-slate-50"
                          }`}
                      >
                        <Download
                          className={`h-3.5 w-3.5 ${isDark ? "text-[#8CF0D0]" : "text-sky-600"}`}
                        />
                        {isExporting === "pdf" ? "Generating PDF..." : "Download Incident Report"}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleExportReport("json")}
                        disabled={isExporting !== null}
                        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition disabled:opacity-60 ${isDark
                          ? "border-white/10 bg-white/[0.04] text-slate-300 hover:bg-white/10"
                          : "border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100"
                          }`}
                        title="Download STIX-lite JSON Threat Indicator Bundle (ioc_bundle.json)"
                      >
                        <FileJson className="h-3.5 w-3.5" />
                        {isExporting === "json" ? "Exporting..." : "IOC JSON"}
                      </button>
                    </div>
                  </div>

                  <p
                    className={`mt-3 text-sm leading-relaxed ${isDark ? "text-slate-300" : "text-slate-700"
                      }`}
                  >
                    {report.plain_language_explanation}
                  </p>

                  {report.override_applied && report.override_reason && (
                    <div
                      className={`mt-3 flex items-start gap-2 rounded-xl border p-3 text-xs ${report.risk_tier === "High Risk"
                        ? isDark
                          ? "border-red-500/35 bg-red-500/10 text-red-200"
                          : "border-red-200 bg-red-50 text-red-800"
                        : isDark
                          ? "border-[#24C391]/40 bg-[#24C391]/10 text-[#8CF0D0]"
                          : "border-emerald-200 bg-emerald-50 text-emerald-800"
                        }`}
                    >
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                      <div>
                        <span className="font-semibold">Calibration Rule Applied: </span>
                        {report.override_reason}
                      </div>
                    </div>
                  )}
                </div>

                {/* Score Breakdown */}
                <div
                  className={`mt-5 grid gap-3 border-t pt-4 sm:grid-cols-3 ${isDark ? "border-white/10" : "border-slate-100"
                    }`}
                >
                  {[
                    { label: "Max URL Risk", value: report.score_breakdown.max_url_risk_score },
                    { label: "NLP / Semantic Risk", value: report.score_breakdown.nlp_risk_score },
                    { label: "Entity Bonus", value: report.score_breakdown.entity_bonus },
                  ].map((item) => (
                    <div
                      key={item.label}
                      className={`rounded-xl border p-3 ${isDark
                        ? "border-white/10 bg-[#0A0E11]/70"
                        : "border-slate-200 bg-slate-50"
                        }`}
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-medium text-slate-400">{item.label}</span>
                        <span
                          className={`font-mono font-semibold ${isDark ? "text-white" : "text-slate-900"
                            }`}
                        >
                          {item.value}
                        </span>
                      </div>
                      <div
                        className={`mt-2 h-1.5 w-full overflow-hidden rounded-full ${isDark ? "bg-slate-800" : "bg-slate-200"
                          }`}
                      >
                        <div
                          className={`h-full rounded-full ${item.value >= 70
                            ? "bg-red-500"
                            : item.value >= 30
                              ? "bg-amber-500"
                              : isDark
                                ? "bg-[#24C391]"
                                : "bg-emerald-500"
                            }`}
                          style={{ width: `${Math.min(100, item.value)}%` }}
                        />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Interactive Highlighted Transcript / Text Box */}
            <AnnotatedText
              text={report.analyzed_text}
              phrases={report.highlighted_phrases}
              audioMetadata={report.audio_metadata}
              theme={themeType}
            />

            {/* Extracted Entities & URL Inspection Cards */}
            <UrlBreakdownCards
              urls={report.url_results}
              entities={report.extracted_entities}
              theme={themeType}
            />

            {/* Plain-Language Red Flags & Action Checklist */}
            <div className="grid gap-6 md:grid-cols-2">
              <div
                className={`rounded-2xl border p-5 shadow-sm ${isDark
                  ? "border-white/10 bg-white/[0.04] backdrop-blur-xl"
                  : "border-slate-200 bg-white"
                  }`}
              >
                <h3
                  className={`flex items-center gap-2 text-sm font-semibold uppercase tracking-wider ${isDark ? "text-red-300" : "text-red-700"
                    }`}
                >
                  <ShieldAlert className="h-4 w-4" />
                  Plain-Language Red Flags ({report.red_flags.length})
                </h3>
                {report.red_flags.length > 0 ? (
                  <ul
                    className={`mt-3 space-y-2.5 text-sm ${isDark ? "text-slate-200" : "text-slate-700"
                      }`}
                  >
                    {report.red_flags.map((flag, idx) => (
                      <li
                        key={idx}
                        className={`flex items-start gap-2.5 rounded-xl border p-3 ${isDark
                          ? "border-white/10 bg-[#0A0E11]/70"
                          : "border-slate-200 bg-slate-50"
                          }`}
                      >
                        <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-red-500" />
                        <span>{flag}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className={`mt-3 text-sm ${isDark ? "text-slate-400" : "text-slate-500"}`}>
                    No red flags were triggered by URL, entity, or semantic checks.
                  </p>
                )}
              </div>

              <div
                className={`rounded-2xl border p-5 shadow-sm ${isDark
                  ? "border-white/10 bg-white/[0.04] backdrop-blur-xl"
                  : "border-slate-200 bg-white"
                  }`}
              >
                <h3
                  className={`flex items-center gap-2 text-sm font-semibold uppercase tracking-wider ${isDark ? "text-[#8CF0D0]" : "text-emerald-700"
                    }`}
                >
                  <CheckSquare className="h-4 w-4" />
                  What You Should Do Next
                </h3>
                <ul
                  className={`mt-3 space-y-2.5 text-sm ${isDark ? "text-slate-200" : "text-slate-700"
                    }`}
                >
                  {report.recommended_actions.map((action, idx) => (
                    <li
                      key={idx}
                      className={`flex items-start gap-2.5 rounded-xl border p-3 ${isDark
                        ? "border-white/10 bg-[#0A0E11]/70"
                        : "border-slate-200 bg-slate-50"
                        }`}
                    >
                      <span
                        className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-md text-xs font-bold ${isDark
                          ? "bg-[#24C391]/20 text-[#8CF0D0]"
                          : "bg-emerald-100 text-emerald-700"
                          }`}
                      >
                        {idx + 1}
                      </span>
                      <span>{action}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </section>
        )}

        {/* Anonymized Scan History */}
        {history.length > 0 && (
          <section
            id="history"
            className={`rounded-2xl border p-5 shadow-sm ${isDark
              ? "border-white/10 bg-white/[0.04] backdrop-blur-xl"
              : "border-slate-200 bg-white"
              }`}
          >
            <h3
              className={`flex items-center gap-2 text-sm font-semibold uppercase tracking-wider ${isDark ? "text-slate-200" : "text-slate-700"
                }`}
            >
              <History className="h-4 w-4 text-slate-400" />
              Recent Anonymized Scans
            </h3>
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr
                    className={`border-b ${isDark
                      ? "border-white/10 text-slate-400"
                      : "border-slate-200 text-slate-500"
                      }`}
                  >
                    <th className="py-2 pr-4 font-semibold">Input</th>
                    <th className="py-2 pr-4 font-semibold">Category</th>
                    <th className="py-2 pr-4 font-semibold">Score</th>
                    <th className="py-2 pr-4 font-semibold">Tier</th>
                    <th className="py-2 font-semibold">Timestamp</th>
                  </tr>
                </thead>
                <tbody
                  className={`divide-y ${isDark ? "divide-white/5" : "divide-slate-100"}`}
                >
                  {history.map((item) => (
                    <tr
                      key={item.scan_id}
                      className={isDark ? "text-slate-300" : "text-slate-700"}
                    >
                      <td className="py-2 pr-4 font-mono uppercase opacity-80">
                        {item.input_type}
                      </td>
                      <td className="py-2 pr-4">{item.scam_category || "—"}</td>
                      <td className="py-2 pr-4 font-mono font-semibold">
                        {item.overall_score}/100
                      </td>
                      <td className="py-2 pr-4">
                        <span
                          className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-semibold ${item.risk_tier === "High Risk"
                            ? isDark
                              ? "bg-red-500/20 text-red-300"
                              : "bg-red-100 text-red-700"
                            : item.risk_tier === "Suspicious"
                              ? isDark
                                ? "bg-amber-500/20 text-amber-300"
                                : "bg-amber-100 text-amber-800"
                              : isDark
                                ? "bg-[#24C391]/20 text-[#8CF0D0]"
                                : "bg-emerald-100 text-emerald-700"
                            }`}
                        >
                          {item.risk_tier}
                        </span>
                      </td>
                      <td className="py-2 opacity-70">
                        {new Date(item.created_at).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}

export default App;
