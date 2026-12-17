import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertCircle,
  CheckSquare,
  Download,
  FileAudio,
  FileJson,
  History,
  Link2,
  Loader2,
  MessageSquareText,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UploadCloud,
  X,
} from "lucide-react";
import { AnnotatedText } from "./components/AnnotatedText";
import { RiskGauge } from "./components/RiskGauge";
import { UrlBreakdownCards } from "./components/UrlBreakdownCards";
import { InputTab, ScanHistoryRecord, UnifiedRiskReport } from "./types";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "";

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

export function App() {
  const [activeTab, setActiveTab] = useState<InputTab>("text");
  const [textInput, setTextInput] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [audioFile, setAudioFile] = useState<File | null>(null);
  const [isDragging, setIsDragging] = useState(false);

  const [isLoading, setIsLoading] = useState(false);
  const [isExporting, setIsExporting] = useState<"pdf" | "json" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<UnifiedRiskReport | null>(null);
  const [history, setHistory] = useState<ScanHistoryRecord[]>([]);
  const [apiStatus, setApiStatus] = useState<"checking" | "online" | "offline">("checking");

  const fileInputRef = useRef<HTMLInputElement | null>(null);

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

  const handleLoadSample = (preset: SamplePreset) => {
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

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* High-Trust Light Security Navbar */}
      <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-600 text-white shadow-sm">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-bold tracking-tight text-slate-900">ScamGuard AI</h1>
              <p className="text-xs text-slate-500">
                Explainable Multi-Modal Scam Detection • Audio, Text & URL Intelligence
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs">
            <Activity
              className={`h-3.5 w-3.5 ${
                apiStatus === "online"
                  ? "text-emerald-600"
                  : apiStatus === "offline"
                  ? "text-red-600"
                  : "text-amber-600"
              }`}
            />
            <span className="text-slate-600">
              Engine:{" "}
              <strong
                className={
                  apiStatus === "online"
                    ? "text-emerald-700"
                    : apiStatus === "offline"
                    ? "text-red-700"
                    : "text-amber-700"
                }
              >
                {apiStatus === "online" ? "Online" : apiStatus === "offline" ? "Offline" : "Checking"}
              </strong>
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-4 py-8 sm:px-6">
        {/* Multi-Modal Submission Panel */}
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6">
          <div className="flex flex-col gap-4 border-b border-slate-100 pb-4 lg:flex-row lg:items-center lg:justify-between">
            {/* 3 Input Modes */}
            <div className="inline-flex rounded-xl border border-slate-200 bg-slate-100 p-1">
              <button
                type="button"
                onClick={() => setActiveTab("text")}
                className={`flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition ${
                  activeTab === "text"
                    ? "bg-white text-slate-900 shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                <MessageSquareText className="h-4 w-4 text-sky-600" />
                Text / SMS
              </button>
              <button
                type="button"
                onClick={() => setActiveTab("audio")}
                className={`flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition ${
                  activeTab === "audio"
                    ? "bg-white text-slate-900 shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                <FileAudio className="h-4 w-4 text-sky-600" />
                Voice Note
              </button>
              <button
                type="button"
                onClick={() => setActiveTab("url")}
                className={`flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition ${
                  activeTab === "url"
                    ? "bg-white text-slate-900 shadow-sm"
                    : "text-slate-600 hover:text-slate-900"
                }`}
              >
                <Link2 className="h-4 w-4 text-sky-600" />
                URL Check
              </button>
            </div>

            {/* 4 Quick-Test Preset Chips */}
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex items-center gap-1 text-xs font-semibold text-slate-500">
                <Sparkles className="h-3.5 w-3.5 text-amber-500" />
                Quick Test:
              </span>
              {SAMPLE_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleLoadSample(preset)}
                  className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-3 py-1 text-xs font-medium text-slate-700 transition hover:border-sky-300 hover:bg-sky-50 hover:text-sky-800"
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      preset.badge === "High Risk" ? "bg-red-500" : "bg-emerald-500"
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
                <label className="mb-2 block text-xs font-semibold uppercase tracking-wider text-slate-500">
                  Suspicious SMS, Email, or Message Text (links inside are automatically inspected)
                </label>
                <textarea
                  rows={5}
                  value={textInput}
                  onChange={(e) => setTextInput(e.target.value)}
                  placeholder="Paste any suspicious SMS, WhatsApp forward, email, or call transcript..."
                  className="w-full rounded-xl border border-slate-300 bg-white p-3.5 text-sm text-slate-900 placeholder-slate-400 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/20"
                />
              </div>
            )}

            {activeTab === "audio" && (
              <div>
                <label className="mb-2 block text-xs font-semibold uppercase tracking-wider text-slate-500">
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
                  className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-8 text-center transition ${
                    isDragging
                      ? "border-sky-500 bg-sky-50"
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
                  <UploadCloud className="h-9 w-9 text-sky-600" />
                  {audioFile ? (
                    <div className="mt-3 flex items-center gap-2 rounded-lg border border-sky-200 bg-sky-50 px-3 py-1.5 text-sm text-sky-900">
                      <FileAudio className="h-4 w-4 text-sky-600" />
                      <span className="font-medium">{audioFile.name}</span>
                      <span className="text-xs text-slate-500">
                        ({(audioFile.size / 1024).toFixed(1)} KB)
                      </span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          setAudioFile(null);
                        }}
                        className="ml-1 rounded p-0.5 hover:bg-sky-100"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  ) : (
                    <>
                      <p className="mt-3 text-sm font-medium text-slate-800">
                        Drag & drop a voice note here, or click to browse
                      </p>
                      <p className="mt-1 text-xs text-slate-500">
                        Supports .mp3, .wav, .ogg, .m4a — transcribed with Silero VAD & analyzed for spoken URLs, phone numbers & social engineering
                      </p>
                    </>
                  )}
                </div>
              </div>
            )}

            {activeTab === "url" && (
              <div>
                <label className="mb-2 block text-xs font-semibold uppercase tracking-wider text-slate-500">
                  Suspicious URL or Domain
                </label>
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://sbi-kyc-update.top/login or bit.ly/3xyz"
                  className="w-full rounded-xl border border-slate-300 bg-white px-4 py-3 font-mono text-sm text-slate-900 placeholder-slate-400 focus:border-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/20"
                />
                <p className="mt-2 text-xs text-slate-500">
                  Defanged links (hxxp://, [.]) and shortened URLs are safely traced with SSRF protection before lexical, WHOIS, and SSL checks.
                </p>
              </div>
            )}

            {error && (
              <div className="flex items-center gap-2 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700">
                <AlertCircle className="h-4 w-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <button
                type="button"
                onClick={handleReset}
                className="rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-sm font-medium text-slate-700 transition hover:bg-slate-50"
              >
                Clear
              </button>
              <button
                type="submit"
                disabled={isLoading}
                className="inline-flex items-center gap-2 rounded-xl bg-sky-600 px-6 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-sky-700 disabled:cursor-not-allowed disabled:opacity-60"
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
              <RiskGauge score={report.overall_score} tier={report.risk_tier} />

              <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-6 shadow-sm lg:col-span-2">
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-full border border-slate-200 bg-slate-100 px-3 py-1 text-xs font-semibold text-slate-800">
                        {report.scam_category}
                      </span>
                      {report.is_likely_legitimate_alert && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-xs font-semibold text-emerald-700">
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Verified Transactional Alert Pattern
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] uppercase text-slate-500">
                        {report.input_type}
                      </span>
                      <button
                        type="button"
                        onClick={() => handleExportReport("pdf")}
                        disabled={isExporting !== null}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 shadow-sm transition hover:bg-slate-50 disabled:opacity-60"
                      >
                        <Download className="h-3.5 w-3.5 text-sky-600" />
                        {isExporting === "pdf" ? "Generating PDF..." : "Download Incident Report"}
                      </button>
                      <button
                        type="button"
                        onClick={() => handleExportReport("json")}
                        disabled={isExporting !== null}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition hover:bg-slate-100 disabled:opacity-60"
                        title="Download STIX-lite JSON Threat Indicator Bundle (ioc_bundle.json)"
                      >
                        <FileJson className="h-3.5 w-3.5 text-slate-600" />
                        {isExporting === "json" ? "Exporting..." : "IOC JSON"}
                      </button>
                    </div>
                  </div>

                  <p className="mt-3 text-sm leading-relaxed text-slate-700">
                    {report.plain_language_explanation}
                  </p>

                  {report.override_applied && report.override_reason && (
                    <div
                      className={`mt-3 flex items-start gap-2 rounded-xl border p-3 text-xs ${
                        report.risk_tier === "High Risk"
                          ? "border-red-200 bg-red-50 text-red-800"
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
                <div className="mt-5 grid gap-3 border-t border-slate-100 pt-4 sm:grid-cols-3">
                  {[
                    { label: "Max URL Risk", value: report.score_breakdown.max_url_risk_score },
                    { label: "NLP / Semantic Risk", value: report.score_breakdown.nlp_risk_score },
                    { label: "Entity Bonus", value: report.score_breakdown.entity_bonus },
                  ].map((item) => (
                    <div
                      key={item.label}
                      className="rounded-xl border border-slate-200 bg-slate-50 p-3"
                    >
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-medium text-slate-500">{item.label}</span>
                        <span className="font-mono font-semibold text-slate-900">
                          {item.value}
                        </span>
                      </div>
                      <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200">
                        <div
                          className={`h-full rounded-full ${
                            item.value >= 70
                              ? "bg-red-500"
                              : item.value >= 30
                              ? "bg-amber-500"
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
            />

            {/* Extracted Entities & URL Inspection Cards */}
            <UrlBreakdownCards
              urls={report.url_results}
              entities={report.extracted_entities}
            />

            {/* Plain-Language Red Flags & Action Checklist */}
            <div className="grid gap-6 md:grid-cols-2">
              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
                <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-red-700">
                  <ShieldAlert className="h-4 w-4" />
                  Plain-Language Red Flags ({report.red_flags.length})
                </h3>
                {report.red_flags.length > 0 ? (
                  <ul className="mt-3 space-y-2.5 text-sm text-slate-700">
                    {report.red_flags.map((flag, idx) => (
                      <li
                        key={idx}
                        className="flex items-start gap-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3"
                      >
                        <span className="mt-1.5 h-2 w-2 shrink-0 rounded-full bg-red-500" />
                        <span>{flag}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-3 text-sm text-slate-500">
                    No red flags were triggered by URL, entity, or semantic checks.
                  </p>
                )}
              </div>

              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
                <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-emerald-700">
                  <CheckSquare className="h-4 w-4" />
                  What You Should Do Next
                </h3>
                <ul className="mt-3 space-y-2.5 text-sm text-slate-700">
                  {report.recommended_actions.map((action, idx) => (
                    <li
                      key={idx}
                      className="flex items-start gap-2.5 rounded-xl border border-slate-200 bg-slate-50 p-3"
                    >
                      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-md bg-emerald-100 text-xs font-bold text-emerald-700">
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
          <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
            <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wider text-slate-700">
              <History className="h-4 w-4 text-slate-500" />
              Recent Anonymized Scans
            </h3>
            <div className="mt-3 overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="py-2 pr-4 font-semibold">Input</th>
                    <th className="py-2 pr-4 font-semibold">Category</th>
                    <th className="py-2 pr-4 font-semibold">Score</th>
                    <th className="py-2 pr-4 font-semibold">Tier</th>
                    <th className="py-2 font-semibold">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {history.map((item) => (
                    <tr key={item.scan_id} className="text-slate-700">
                      <td className="py-2 pr-4 font-mono uppercase text-slate-600">
                        {item.input_type}
                      </td>
                      <td className="py-2 pr-4">{item.scam_category || "—"}</td>
                      <td className="py-2 pr-4 font-mono font-semibold">{item.overall_score}/100</td>
                      <td className="py-2 pr-4">
                        <span
                          className={`inline-flex rounded-full px-2 py-0.5 text-[11px] font-semibold ${
                            item.risk_tier === "High Risk"
                              ? "bg-red-100 text-red-700"
                              : item.risk_tier === "Suspicious"
                              ? "bg-amber-100 text-amber-800"
                              : "bg-emerald-100 text-emerald-700"
                          }`}
                        >
                          {item.risk_tier}
                        </span>
                      </td>
                      <td className="py-2 text-slate-500">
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
