import React from "react";
import {
  AlertTriangle,
  ArrowRight,
  Building2,
  CheckCircle2,
  Clock,
  Coins,
  Globe,
  Link2,
  Lock,
  LockOpen,
  Phone,
  ShieldAlert,
  Wallet,
} from "lucide-react";
import { ExtractedEntities, UrlAnalysisItem } from "../types";

interface UrlBreakdownCardsProps {
  urls: UrlAnalysisItem[];
  entities: ExtractedEntities;
  theme?: "light" | "dark";
}

export const UrlBreakdownCards: React.FC<UrlBreakdownCardsProps> = ({
  urls,
  entities,
  theme = "light",
}) => {
  const isDark = theme === "dark";
  const hasEntities =
    entities.phone_numbers.length > 0 ||
    entities.crypto_wallets.length > 0 ||
    entities.payment_handles.length > 0 ||
    entities.organizations.length > 0 ||
    entities.amounts.length > 0;

  const cardClass = isDark
    ? "border-white/10 bg-white/[0.04] backdrop-blur-xl"
    : "border-slate-200 bg-white";
  const subBoxClass = isDark
    ? "border-white/10 bg-[#0A0E11]/70"
    : "border-slate-200 bg-slate-50";

  return (
    <div className="space-y-5">
      {hasEntities && (
        <div className={`rounded-2xl border p-5 shadow-sm ${cardClass}`}>
          <h3
            className={`text-sm font-semibold uppercase tracking-wider ${
              isDark ? "text-slate-200" : "text-slate-700"
            }`}
          >
            Extracted Entities &amp; Financial Artifacts
          </h3>
          <div className="mt-3 flex flex-wrap gap-2">
            {entities.phone_numbers.map((phone) => (
              <span
                key={`phone-${phone}`}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs font-medium ${
                  isDark
                    ? "border-indigo-400/30 bg-indigo-500/15 text-indigo-200"
                    : "border-indigo-200 bg-indigo-50 text-indigo-800"
                }`}
              >
                <Phone className="h-3.5 w-3.5" />
                {phone}
              </span>
            ))}
            {entities.payment_handles.map((handle) => (
              <span
                key={`pay-${handle}`}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs font-medium ${
                  isDark
                    ? "border-amber-400/30 bg-amber-500/15 text-amber-200"
                    : "border-amber-200 bg-amber-50 text-amber-900"
                }`}
              >
                <Wallet className="h-3.5 w-3.5" />
                {handle}
              </span>
            ))}
            {entities.crypto_wallets.map((wallet) => (
              <span
                key={`crypto-${wallet}`}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 font-mono text-xs font-medium ${
                  isDark
                    ? "border-red-400/30 bg-red-500/15 text-red-200"
                    : "border-red-200 bg-red-50 text-red-800"
                }`}
              >
                <Coins className="h-3.5 w-3.5" />
                {wallet}
              </span>
            ))}
            {entities.organizations.map((org) => (
              <span
                key={`org-${org}`}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                  isDark
                    ? "border-white/15 bg-white/10 text-slate-200"
                    : "border-slate-200 bg-slate-100 text-slate-800"
                }`}
              >
                <Building2 className="h-3.5 w-3.5" />
                {org}
              </span>
            ))}
            {entities.amounts.map((amt) => (
              <span
                key={`amt-${amt}`}
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                  isDark
                    ? "border-[#24C391]/40 bg-[#24C391]/15 text-[#8CF0D0]"
                    : "border-emerald-200 bg-emerald-50 text-emerald-800"
                }`}
              >
                {amt}
              </span>
            ))}
          </div>
        </div>
      )}

      <div className="space-y-3">
        <h3
          className={`flex items-center gap-2 text-sm font-semibold uppercase tracking-wider ${
            isDark ? "text-slate-200" : "text-slate-700"
          }`}
        >
          <Link2 className={`h-4 w-4 ${isDark ? "text-[#24C391]" : "text-sky-600"}`} />
          URL &amp; Domain Intelligence ({urls.length})
        </h3>

        {urls.length === 0 ? (
          <div
            className={`rounded-2xl border p-5 text-sm shadow-sm ${cardClass} ${
              isDark ? "text-slate-400" : "text-slate-500"
            }`}
          >
            No URLs or links were detected in this submission.
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2">
            {urls.map((item, idx) => {
              const badgeStyle =
                item.verdict === "malicious"
                  ? isDark
                    ? "border-red-400/35 bg-red-500/15 text-red-300"
                    : "border-red-200 bg-red-50 text-red-700"
                  : item.verdict === "suspicious"
                  ? isDark
                    ? "border-amber-400/35 bg-amber-500/15 text-amber-300"
                    : "border-amber-200 bg-amber-50 text-amber-800"
                  : isDark
                  ? "border-[#24C391]/40 bg-[#24C391]/15 text-[#8CF0D0]"
                  : "border-emerald-200 bg-emerald-50 text-emerald-700";

              const VerdictIcon =
                item.verdict === "malicious"
                  ? ShieldAlert
                  : item.verdict === "suspicious"
                  ? AlertTriangle
                  : CheckCircle2;

              return (
                <div
                  key={idx}
                  className={`flex flex-col justify-between rounded-2xl border p-5 shadow-sm ${cardClass}`}
                >
                  <div>
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div
                          className={`flex items-center gap-2 text-sm font-semibold ${
                            isDark ? "text-white" : "text-slate-900"
                          }`}
                        >
                          <Globe
                            className={`h-4 w-4 shrink-0 ${
                              isDark ? "text-[#24C391]" : "text-sky-600"
                            }`}
                          />
                          <span className="truncate font-mono">{item.final_url}</span>
                        </div>
                        {item.is_shortened && (
                          <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-xs text-slate-400">
                            <span className="truncate">{item.original_url}</span>
                            <ArrowRight className="h-3 w-3 shrink-0" />
                            <span className={`truncate ${isDark ? "text-slate-200" : "text-slate-700"}`}>
                              {item.final_url}
                            </span>
                          </div>
                        )}
                      </div>

                      <span
                        className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-semibold capitalize ${badgeStyle}`}
                      >
                        <VerdictIcon className="h-3.5 w-3.5" />
                        {item.verdict} ({item.risk_score})
                      </span>
                    </div>

                    <div className="mt-4 grid grid-cols-2 gap-2.5 text-xs">
                      <div className={`rounded-lg border p-2.5 ${subBoxClass}`}>
                        <div className="flex items-center gap-1.5 text-slate-400">
                          <Clock className="h-3.5 w-3.5" />
                          Domain Age
                        </div>
                        <div
                          className={`mt-1 font-semibold ${
                            item.domain_age_days !== null && item.domain_age_days < 30
                              ? isDark
                                ? "text-red-300"
                                : "text-red-600"
                              : isDark
                              ? "text-slate-200"
                              : "text-slate-800"
                          }`}
                        >
                          {item.domain_age_days !== null
                            ? `${item.domain_age_days} days old`
                            : "Unavailable / Private"}
                        </div>
                      </div>

                      <div className={`rounded-lg border p-2.5 ${subBoxClass}`}>
                        <div className="flex items-center gap-1.5 text-slate-400">
                          {item.ssl_valid ? (
                            <Lock
                              className={`h-3.5 w-3.5 ${
                                isDark ? "text-[#24C391]" : "text-emerald-600"
                              }`}
                            />
                          ) : (
                            <LockOpen className="h-3.5 w-3.5 text-amber-500" />
                          )}
                          SSL / TLS
                        </div>
                        <div
                          className={`mt-1 font-semibold ${
                            isDark ? "text-slate-200" : "text-slate-800"
                          }`}
                        >
                          {item.ssl_valid === true
                            ? item.ssl_issuer || "Valid HTTPS"
                            : item.ssl_valid === false
                            ? "Invalid / Expired"
                            : "Unverified"}
                        </div>
                      </div>

                      <div className={`rounded-lg border p-2.5 ${subBoxClass}`}>
                        <div className="text-slate-400">Typosquatting Check</div>
                        <div
                          className={`mt-1 font-semibold ${
                            item.typosquat_target
                              ? isDark
                                ? "text-red-300"
                                : "text-red-600"
                              : isDark
                              ? "text-[#8CF0D0]"
                              : "text-emerald-700"
                          }`}
                        >
                          {item.typosquat_target
                            ? `Mimics ${item.typosquat_target}`
                            : "No Spoofing Detected"}
                        </div>
                      </div>

                      <div className={`rounded-lg border p-2.5 ${subBoxClass}`}>
                        <div className="text-slate-400">Redirect Hops</div>
                        <div
                          className={`mt-1 font-semibold ${
                            isDark ? "text-slate-200" : "text-slate-800"
                          }`}
                        >
                          {item.redirect_chain.length > 1
                            ? `${item.redirect_chain.length - 1} hop(s)`
                            : item.is_shortened
                            ? "Shortener detected"
                            : "Direct URL"}
                        </div>
                      </div>
                    </div>

                    {item.flags.length > 0 && (
                      <ul
                        className={`mt-3 space-y-1.5 border-t pt-3 text-xs ${
                          isDark
                            ? "border-white/10 text-slate-300"
                            : "border-slate-100 text-slate-700"
                        }`}
                      >
                        {item.flags.map((flag, fIdx) => (
                          <li key={fIdx} className="flex items-start gap-2">
                            <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-amber-400" />
                            <span>{flag}</span>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
