import React, { useState } from "react";
import { Info, Languages, Clock } from "lucide-react";
import { AudioMetadataSummary, HighlightedPhraseReason } from "../types";

interface AnnotatedTextProps {
  text: string;
  phrases: HighlightedPhraseReason[];
  audioMetadata?: AudioMetadataSummary | null;
}

interface TextSegment {
  text: string;
  match?: HighlightedPhraseReason;
}

function buildAnnotatedSegments(text: string, phrases: HighlightedPhraseReason[]): TextSegment[] {
  if (!text || phrases.length === 0) {
    return [{ text }];
  }

  const lowerText = text.toLowerCase();
  const spans: Array<{ start: number; end: number; match: HighlightedPhraseReason }> = [];

  for (const item of phrases) {
    const target = item.phrase.trim();
    if (!target) continue;
    const lowerTarget = target.toLowerCase();
    let searchFrom = 0;

    while (searchFrom < lowerText.length) {
      const idx = lowerText.indexOf(lowerTarget, searchFrom);
      if (idx === -1) break;
      const end = idx + target.length;
      const overlaps = spans.some((s) => !(end <= s.start || idx >= s.end));
      if (!overlaps) {
        spans.push({ start: idx, end, match: item });
      }
      searchFrom = end;
    }
  }

  spans.sort((a, b) => a.start - b.start);

  const segments: TextSegment[] = [];
  let cursor = 0;
  for (const span of spans) {
    if (span.start > cursor) {
      segments.push({ text: text.slice(cursor, span.start) });
    }
    segments.push({ text: text.slice(span.start, span.end), match: span.match });
    cursor = span.end;
  }
  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor) });
  }

  return segments;
}

export const AnnotatedText: React.FC<AnnotatedTextProps> = ({
  text,
  phrases,
  audioMetadata,
}) => {
  const [activePhrase, setActivePhrase] = useState<HighlightedPhraseReason | null>(
    phrases[0] || null
  );
  const segments = buildAnnotatedSegments(text, phrases);

  return (
    <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-700">
            {audioMetadata ? "Normalized Voice Transcript" : "Annotated Message Viewer"}
          </h3>
          {audioMetadata && (
            <>
              <span className="inline-flex items-center gap-1 rounded-full border border-sky-200 bg-sky-50 px-2.5 py-0.5 text-xs font-medium text-sky-700">
                <Languages className="h-3 w-3" />
                {audioMetadata.language.toUpperCase()} ({Math.round(audioMetadata.language_probability * 100)}%)
              </span>
              <span className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-slate-100 px-2.5 py-0.5 text-xs font-medium text-slate-700">
                <Clock className="h-3 w-3" />
                {audioMetadata.duration_seconds}s
              </span>
            </>
          )}
        </div>

        <span className="text-xs font-medium text-slate-500">
          {phrases.length > 0
            ? `Hover or click ${phrases.length} highlighted phrase${phrases.length === 1 ? "" : "s"} to inspect`
            : "0 suspicious phrases highlighted"}
        </span>
      </div>

      <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-sm leading-relaxed text-slate-800 whitespace-pre-wrap">
        {text ? (
          segments.map((seg, i) => {
            if (!seg.match) {
              return <React.Fragment key={i}>{seg.text}</React.Fragment>;
            }
            const isSelected = activePhrase?.phrase === seg.match.phrase;
            return (
              <mark
                key={i}
                onMouseEnter={() => setActivePhrase(seg.match!)}
                onClick={() => setActivePhrase(seg.match!)}
                title={seg.match.reason}
                className={`cursor-pointer rounded px-1.5 py-0.5 font-medium underline decoration-red-500 decoration-2 underline-offset-4 transition ${
                  isSelected
                    ? "bg-red-200/80 text-red-950 ring-2 ring-red-400"
                    : "bg-red-100 text-red-900 hover:bg-red-200/70"
                }`}
              >
                {seg.text}
              </mark>
            );
          })
        ) : (
          <span className="italic text-slate-500">
            No message text provided (standalone URL inspection).
          </span>
        )}
      </div>

      {/* Interactive Phrase Reason Card */}
      {activePhrase && (
        <div className="mt-3 flex items-start gap-2.5 rounded-xl border border-red-200 bg-red-50/70 p-3 text-xs text-red-900">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-red-600" />
          <div>
            <span className="font-semibold">"{activePhrase.phrase}"</span>
            <span className="mx-1.5 text-red-400">•</span>
            <span>{activePhrase.reason}</span>
          </div>
        </div>
      )}
    </div>
  );
};
