import { useEffect, useState } from 'react';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Info,
  Copy,
  Download,
  Search,
  Check,
  Globe,
  Lock,
  Unlock,
  ShoppingBag,
  Cpu,
  ChevronDown,
  ChevronUp,
  CheckCircle2,
  XCircle,
  AlertOctagon,
  BarChart3,
} from 'lucide-react';
import {
  ML_MODEL_METRICS,
  UrlAnalysisResult,
  UrlClassKey,
  UrlRiskLevel,
  WebsiteCategory,
} from './urlAnalyzer';

interface UrlResultDashboardProps {
  result: UrlAnalysisResult;
  onCopy: () => void;
  onDownload: () => void;
  onReset: () => void;
  copied: boolean;
}

const CLASS_ORDER: UrlClassKey[] = [
  'genuine_ecommerce',
  'non_ecommerce',
  'suspicious_shopping',
  'fake_ecommerce',
  'phishing',
];

const CLASS_BAR_META: Record<UrlClassKey, { label: string; color: string }> = {
  genuine_ecommerce: { label: 'Genuine E-Commerce', color: '#16A34A' },
  non_ecommerce: { label: 'Non-E-Commerce', color: '#64748B' },
  suspicious_shopping: { label: 'Suspicious Shopping', color: '#E99A22' },
  fake_ecommerce: { label: 'Fake E-Commerce', color: '#EA580C' },
  phishing: { label: 'Phishing', color: '#DC2626' },
};

const CATEGORY_STYLE: Record<
  WebsiteCategory,
  { badgeClass: string; icon: typeof ShoppingBag }
> = {
  'Genuine E-Commerce': {
    badgeClass:
      'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/30',
    icon: ShoppingBag,
  },
  'Non-E-Commerce Website': {
    badgeClass:
      'bg-slate-500/10 text-slate-700 dark:text-slate-300 border-slate-500/30',
    icon: Globe,
  },
  'Unverified / Unknown Website': {
    badgeClass:
      'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30',
    icon: AlertTriangle,
  },
  'Fake E-Commerce': {
    badgeClass:
      'bg-orange-500/10 text-orange-700 dark:text-orange-300 border-orange-500/30',
    icon: ShieldAlert,
  },
  'Suspicious Shopping Website': {
    badgeClass:
      'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30',
    icon: AlertOctagon,
  },
  'Phishing Website': {
    badgeClass:
      'bg-red-500/10 text-red-700 dark:text-red-300 border-red-500/30',
    icon: ShieldAlert,
  },
};

function UrlRiskGauge({
  riskPct,
  riskLevel,
  riskColor,
  labelText,
}: {
  riskPct: number;
  riskLevel: UrlRiskLevel | string;
  riskColor: string;
  labelText?: string;
}) {
  const [displayPct, setDisplayPct] = useState(0);

  useEffect(() => {
    let start: number | null = null;
    const duration = 650;
    let rafId = 0;
    const step = (ts: number) => {
      if (start === null) start = ts;
      const progress = Math.min((ts - start) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplayPct(Math.round(eased * riskPct));
      if (progress < 1) {
        rafId = requestAnimationFrame(step);
      }
    };
    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [riskPct]);

  // Angle maps 0% (safe, left) -> 100% (critical, right)
  const angle = -90 + (displayPct / 100) * 180;

  return (
    <div className="flex flex-col items-center justify-center select-none w-full">
      <div className="relative w-64 h-36 sm:w-72 sm:h-40">
        <svg viewBox="0 0 240 135" className="w-full h-full overflow-visible">
          <path
            d="M 20 120 A 100 100 0 0 1 24.89 89.10"
            fill="none"
            stroke="#16A34A"
            strokeWidth="18"
            strokeLinecap="round"
            opacity="0.92"
          />
          <path
            d="M 26.8 83.2 A 100 100 0 0 1 61.22 39.10"
            fill="none"
            stroke="#22C55E"
            strokeWidth="18"
            strokeLinecap="butt"
            opacity="0.9"
          />
          <path
            d="M 66.2 35.6 A 100 100 0 0 1 117.5 20.03"
            fill="none"
            stroke="#E99A22"
            strokeWidth="18"
            strokeLinecap="butt"
            opacity="0.9"
          />
          <path
            d="M 122.5 20.03 A 100 100 0 0 1 188.6 47.4"
            fill="none"
            stroke="#EA580C"
            strokeWidth="18"
            strokeLinecap="butt"
            opacity="0.9"
          />
          <path
            d="M 192.6 51.3 A 100 100 0 0 1 220 120"
            fill="none"
            stroke="#DC2626"
            strokeWidth="18"
            strokeLinecap="round"
            opacity="0.92"
          />

          <g transform={`translate(120, 120) rotate(${angle})`}>
            <line
              x1="0"
              y1="0"
              x2="0"
              y2="-82"
              stroke="currentColor"
              strokeWidth="4"
              strokeLinecap="round"
              className="text-slate-900 dark:text-white"
            />
            <circle
              cx="0"
              cy="0"
              r="8"
              fill="currentColor"
              className="text-slate-900 dark:text-white"
            />
            <circle cx="0" cy="0" r="3.5" fill={riskColor} />
          </g>
        </svg>
      </div>

      <div className="text-center -mt-2">
        <div
          className="text-4xl sm:text-5xl font-extrabold tracking-tight tabular-nums"
          style={{ color: riskColor }}
        >
          {displayPct}
          <span className="text-2xl font-bold">%</span>
        </div>
        <div className="text-[11px] font-semibold uppercase tracking-widest text-slate-400 mt-0.5">
          {labelText ?? 'Risk Percentage'}
        </div>
        <div
          className="inline-flex items-center gap-1.5 mt-2.5 px-3.5 py-1 rounded-full text-xs font-bold tracking-wider uppercase text-white shadow-sm"
          style={{ backgroundColor: riskColor }}
        >
          {riskPct <= 10 ? (
            <ShieldCheck className="w-3.5 h-3.5" />
          ) : riskPct <= 50 ? (
            <AlertTriangle className="w-3.5 h-3.5" />
          ) : (
            <ShieldAlert className="w-3.5 h-3.5" />
          )}
          {riskLevel}
        </div>
      </div>

      <div className="grid grid-cols-5 gap-1 w-full max-w-sm mt-5 text-center text-[10px] font-semibold tabular-nums">
        <div className="rounded-md bg-emerald-600/10 text-emerald-700 dark:text-emerald-300 py-1 px-0.5">
          <div className="font-bold">0–10</div>
          <div>V.Low</div>
        </div>
        <div className="rounded-md bg-green-500/10 text-green-700 dark:text-green-300 py-1 px-0.5">
          <div className="font-bold">11–30</div>
          <div>Low</div>
        </div>
        <div className="rounded-md bg-amber-500/10 text-amber-700 dark:text-amber-300 py-1 px-0.5">
          <div className="font-bold">31–50</div>
          <div>Med</div>
        </div>
        <div className="rounded-md bg-orange-500/10 text-orange-700 dark:text-orange-300 py-1 px-0.5">
          <div className="font-bold">51–75</div>
          <div>High</div>
        </div>
        <div className="rounded-md bg-red-600/10 text-red-700 dark:text-red-300 py-1 px-0.5">
          <div className="font-bold">76–100</div>
          <div>Crit</div>
        </div>
      </div>
    </div>
  );
}

export function buildUrlReportText(res: UrlAnalysisResult): string {
  const lines = [
    'X-RAY – E-Commerce Only URL Access Report',
    '-----------------------------------------',
    `Timestamp: ${new Date(res.timestamp).toLocaleString()}`,
    `Entered URL: ${res.enteredUrl}`,
    `Normalized URL: ${res.normalizedUrl}`,
    `Access Decision: ${res.accessDecision}`,
    `Access Message: ${res.accessMessage}`,
    `Policy Rejection Score: ${res.policyRejectionScore}%`,
    `Website Category: ${res.category} (${res.detectedSiteType})`,
    `Actual Cybersecurity Risk: ${res.riskPercentage}% (${res.riskLevel})`,
    `Security Status: ${res.securityStatus}`,
    `ML Model Confidence: ${res.mlConfidence.toFixed(1)}% (${ML_MODEL_METRICS.model_type})`,
    '',
    'Domain Information:',
    `- Protocol: ${res.domainInfo.scheme}`,
    `- Registered Domain (eTLD+1): ${res.domainInfo.registeredDomain}`,
    `- Subdomain: ${res.domainInfo.subdomain}`,
    `- TLD: ${res.domainInfo.tld}`,
    `- Port: ${res.domainInfo.port}`,
    `- URL Length: ${res.domainInfo.urlLength} chars`,
    `- Hostname Entropy: ${res.domainInfo.hostnameEntropy.toFixed(2)}`,
    `- Allowlist Verified: ${res.domainInfo.allowlistVerified ? 'Yes' : 'No'}`,
    `- Live Reputation: ${res.domainInfo.liveReputationStatus}`,
    `- Domain Age: ${res.domainInfo.domainAgeStatus}`,
    `- Redirect Trace: ${res.domainInfo.redirectTraceStatus}`,
    '',
    'Random Forest Class Probabilities:',
    ...CLASS_ORDER.map(
      (k) => `- ${CLASS_BAR_META[k].label}: ${(res.classProbabilities[k] * 100).toFixed(1)}%`
    ),
    '',
    'Detected Security Indicators:',
    ...res.indicators.map(
      (ind) => `- [${ind.severity.toUpperCase()}] ${ind.label}: ${ind.detail}`
    ),
    '',
    `Recommendation: ${res.recommendation}`,
    '',
    'Disclaimer: Analysis ran safely inside your browser without fetching or executing the target URL. No automated score guarantees 100% safety.',
  ];
  return lines.join('\n');
}

export function UrlResultDashboard({
  result,
  onCopy,
  onDownload,
  onReset,
  copied,
}: UrlResultDashboardProps) {
  const [showMetrics, setShowMetrics] = useState(false);

  const catMeta = CATEGORY_STYLE[result.category];
  const CategoryIcon = catMeta.icon;
  const isHttps = result.domainInfo.scheme === 'HTTPS';

  const testMetrics = ML_MODEL_METRICS.test_metrics;
  const matrix = testMetrics.confusion_matrix;

  return (
    <div className="mt-10 rounded-2xl bg-[#F7F9FC] dark:bg-[#0B1120] border-2 border-[#10998C]/35 p-5 sm:p-8 shadow-lg">
      {/* Header & Action Bar */}
      <div className="flex flex-wrap items-start justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
        <div>
          <div className="inline-flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-widest text-[#10998C] mb-1">
            <Cpu className="w-3.5 h-3.5" />
            AI URL Analysis · Random Forest ({ML_MODEL_METRICS.hyperparameters.n_estimators} trees)
          </div>
          <h3 className="text-xl sm:text-2xl font-extrabold text-[#10182D] dark:text-white">
            URL Risk &amp; Security Dashboard
          </h3>
          <p className="text-xs text-slate-500 mt-1 tabular-nums">
            Analyzed safely offline at {new Date(result.timestamp).toLocaleTimeString()} · Target URL was never fetched or opened
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={onCopy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 text-xs font-semibold hover:border-[#10998C] whitespace-nowrap"
          >
            {copied ? (
              <Check className="w-4 h-4 text-[#16A34A]" />
            ) : (
              <Copy className="w-4 h-4" />
            )}
            {copied ? 'Copied' : 'Copy Report'}
          </button>
          <button
            onClick={onDownload}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 text-xs font-semibold hover:border-[#10998C] whitespace-nowrap"
          >
            <Download className="w-4 h-4" />
            Download (.txt)
          </button>
          <button
            onClick={onReset}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#10998C] text-white text-xs font-semibold hover:bg-[#0d8277] whitespace-nowrap"
          >
            <Search className="w-4 h-4" />
            Scan Another Link
          </button>
        </div>
      </div>

      {/* Access Decision Banner */}
      <div
        role="status"
        className={`mt-5 rounded-xl border p-4 flex items-start gap-3 ${
          result.accessDecision === 'ALLOWED'
            ? 'bg-emerald-50 border-emerald-200 text-emerald-900 dark:bg-emerald-500/10 dark:border-emerald-500/30 dark:text-emerald-200'
            : result.blockReason === 'security_threat'
              ? 'bg-red-50 border-red-200 text-red-900 dark:bg-red-500/10 dark:border-red-500/30 dark:text-red-200'
              : 'bg-amber-50 border-amber-200 text-amber-900 dark:bg-amber-500/10 dark:border-amber-500/30 dark:text-amber-200'
        }`}
      >
        {result.accessDecision === 'ALLOWED' ? (
          <ShieldCheck className="w-5 h-5 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
        ) : result.blockReason === 'security_threat' ? (
          <ShieldAlert className="w-5 h-5 shrink-0 mt-0.5 text-red-600 dark:text-red-400" />
        ) : (
          <AlertTriangle className="w-5 h-5 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
        )}
        <div className="space-y-0.5">
          <div className="text-sm font-extrabold">{result.accessMessage}</div>
          <div className="text-xs opacity-90">
            {result.accessDecision === 'ALLOWED'
              ? 'Exact registered domain verified on the approved E-Commerce allowlist.'
              : result.blockReason === 'security_threat'
                ? 'Blocked by cybersecurity verification checks.'
                : `Policy rejection (100%) is separate from actual security risk (${result.riskPercentage}% — ${result.riskLevel}).`}
          </div>
        </div>
      </div>

      {/* Main Summary Grid: Gauge + Core Verdict */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 py-6">
        {/* Left: Animated Gauge (Policy Rejection for non-ecommerce/unverified, Security Risk otherwise) */}
        <div className="lg:col-span-5 flex flex-col items-center justify-center bg-white dark:bg-[#10182D] rounded-2xl border border-slate-200 dark:border-slate-800 p-6">
          {result.blockReason === 'non_ecommerce' || result.blockReason === 'unverified' ? (
            <UrlRiskGauge
              riskPct={result.policyRejectionScore}
              riskLevel="POLICY BLOCKED"
              riskColor="#E99A22"
              labelText="Policy Rejection Score"
            />
          ) : (
            <UrlRiskGauge
              riskPct={result.riskPercentage}
              riskLevel={result.riskLevel}
              riskColor={result.riskColor}
              labelText="Security Risk Score"
            />
          )}
          <div className="mt-4 pt-4 border-t border-slate-100 dark:border-slate-800 w-full space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-slate-500 font-medium">Actual Security Risk</span>
              <span className="font-extrabold tabular-nums" style={{ color: result.riskColor }}>
                {result.riskPercentage}% ({result.riskLevel})
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 font-medium">Detected Site Type</span>
              <span className="font-bold text-[#10182D] dark:text-white text-right">
                {result.detectedSiteType}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-500 font-medium">ML Model Confidence</span>
              <span className="font-extrabold text-[#10182D] dark:text-white tabular-nums">
                {result.mlConfidence.toFixed(1)}%
              </span>
            </div>
          </div>
        </div>

        {/* Right: Entered URL (plain text, safe), Category, Status & ML Confidence */}
        <div className="lg:col-span-7 flex flex-col gap-4">
          <div className="bg-white dark:bg-[#10182D] rounded-2xl border border-slate-200 dark:border-slate-800 p-5 space-y-4">
            {/* Plain-text non-clickable URL */}
            <div>
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <span className="text-[11px] font-bold uppercase tracking-wider text-slate-500">
                  Entered URL (Non-clickable for safety)
                </span>
                <span
                  className={`inline-flex items-center gap-1 text-[11px] font-bold px-2 py-0.5 rounded-md ${
                    isHttps
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                      : 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                  }`}
                >
                  {isHttps ? <Lock className="w-3 h-3" /> : <Unlock className="w-3 h-3" />}
                  {result.domainInfo.scheme}
                </span>
              </div>
              <div className="rounded-lg bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-700 px-3.5 py-2.5 font-mono text-xs sm:text-sm text-[#10182D] dark:text-slate-200 break-all select-all">
                {result.enteredUrl}
              </div>
            </div>

            {/* Category + Security Status */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="rounded-xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-3.5">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1.5">
                  Website Category
                </div>
                <div
                  className={`inline-flex items-center gap-1.5 text-xs font-bold px-2.5 py-1 rounded-lg border ${catMeta.badgeClass}`}
                >
                  <CategoryIcon className="w-3.5 h-3.5 shrink-0" />
                  <span>{result.category}</span>
                </div>
              </div>

              <div className="rounded-xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-3.5">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-1.5">
                  Security Status
                </div>
                <div
                  className="text-xs sm:text-sm font-bold leading-snug"
                  style={{ color: result.riskColor }}
                >
                  {result.securityStatus}
                </div>
              </div>
            </div>

            {/* Recommendation */}
            <div className="rounded-xl bg-[#10998C]/10 border border-[#10998C]/25 px-4 py-3 text-xs sm:text-sm text-[#10182D] dark:text-slate-100">
              <span className="font-bold text-[#10998C]">Recommendation: </span>
              {result.recommendation}
            </div>
          </div>

          {/* 5-Class ML Probabilities */}
          <div className="bg-white dark:bg-[#10182D] rounded-2xl border border-slate-200 dark:border-slate-800 p-5">
            <div className="flex items-center justify-between mb-3">
              <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
                ML Class Probability Breakdown
              </span>
              <span className="text-[11px] font-semibold text-slate-400 tabular-nums">
                30 URL features
              </span>
            </div>
            <div className="space-y-2.5">
              {CLASS_ORDER.map((cls) => {
                const probPct = Math.round((result.classProbabilities[cls] ?? 0) * 1000) / 10;
                const isWinner = result.predictedClass === cls;
                return (
                  <div key={cls} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span
                        className={
                          isWinner
                            ? 'font-bold text-[#10182D] dark:text-white'
                            : 'font-medium text-slate-600 dark:text-slate-400'
                        }
                      >
                        {CLASS_BAR_META[cls].label}
                        {isWinner && (
                          <span className="ml-1.5 text-[10px] uppercase tracking-wider text-[#10998C]">
                            (top)
                          </span>
                        )}
                      </span>
                      <span className="tabular-nums font-semibold text-slate-700 dark:text-slate-300">
                        {probPct.toFixed(1)}%
                      </span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                      <div
                        className="h-full rounded-full transition-all duration-500"
                        style={{
                          width: `${Math.max(probPct, probPct > 0 ? 1.5 : 0)}%`,
                          backgroundColor: CLASS_BAR_META[cls].color,
                          opacity: isWinner ? 1 : 0.65,
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {/* Domain Information & Honest Offline Checks */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 mt-2">
        <div className="lg:col-span-5 bg-white dark:bg-[#10182D] rounded-2xl border border-slate-200 dark:border-slate-800 p-5">
          <h4 className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-3.5">
            Domain Information
          </h4>
          <dl className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
            {[
              { label: 'Registered Domain (eTLD+1)', value: result.domainInfo.registeredDomain, mono: true },
              { label: 'Subdomain', value: result.domainInfo.subdomain, mono: true },
              { label: 'TLD Extension', value: result.domainInfo.tld, mono: true },
              { label: 'Port', value: result.domainInfo.port, mono: false },
              { label: 'URL / Path Length', value: `${result.domainInfo.urlLength} / ${result.domainInfo.pathLength} chars`, mono: false },
              { label: 'Hostname Entropy', value: result.domainInfo.hostnameEntropy.toFixed(2), mono: false },
              {
                label: 'Allowlist Match',
                value: result.domainInfo.allowlistVerified
                  ? 'Verified Domain'
                  : 'Not on Verified List',
                highlight: result.domainInfo.allowlistVerified ? 'safe' : 'neutral',
              },
              { label: 'Live Reputation', value: result.domainInfo.liveReputationStatus, mono: false },
              { label: 'Domain Age (WHOIS)', value: result.domainInfo.domainAgeStatus, mono: false },
              { label: 'Redirect Trace', value: result.domainInfo.redirectTraceStatus, mono: false },
            ].map((row) => (
              <div key={row.label} className="py-2 flex items-start justify-between gap-3">
                <dt className="text-slate-500 dark:text-slate-400 shrink-0">{row.label}</dt>
                <dd
                  className={`text-right break-all font-semibold ${
                    row.mono ? 'font-mono text-[11px]' : ''
                  } ${
                    row.highlight === 'safe'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : 'text-[#10182D] dark:text-slate-200'
                  }`}
                >
                  {row.value}
                </dd>
              </div>
            ))}
          </dl>
        </div>

        {/* Detected Security Indicators */}
        <div className="lg:col-span-7 bg-white dark:bg-[#10182D] rounded-2xl border border-slate-200 dark:border-slate-800 p-5">
          <div className="flex items-center justify-between mb-3.5">
            <h4 className="text-xs font-bold uppercase tracking-wider text-slate-500">
              Detected Security Indicators
            </h4>
            <span className="text-xs font-semibold text-[#10998C] tabular-nums">
              {result.indicators.length} check{result.indicators.length === 1 ? '' : 's'}
            </span>
          </div>

          <div className="space-y-2.5">
            {result.indicators.map((ind) => {
              const Icon =
                ind.severity === 'safe'
                  ? CheckCircle2
                  : ind.severity === 'danger'
                    ? XCircle
                    : ind.severity === 'warning'
                      ? AlertTriangle
                      : Info;
              const style =
                ind.severity === 'safe'
                  ? 'bg-emerald-50 border-emerald-200 text-emerald-900 dark:bg-emerald-500/10 dark:border-emerald-500/30 dark:text-emerald-200'
                  : ind.severity === 'danger'
                    ? 'bg-red-50 border-red-200 text-red-900 dark:bg-red-500/10 dark:border-red-500/30 dark:text-red-200'
                    : ind.severity === 'warning'
                      ? 'bg-amber-50 border-amber-200 text-amber-900 dark:bg-amber-500/10 dark:border-amber-500/30 dark:text-amber-200'
                      : 'bg-sky-50 border-sky-200 text-sky-900 dark:bg-sky-500/10 dark:border-sky-500/30 dark:text-sky-200';
              return (
                <div
                  key={ind.id}
                  className={`rounded-xl border px-3.5 py-2.5 flex items-start gap-2.5 text-xs ${style}`}
                >
                  <Icon className="w-4 h-4 shrink-0 mt-0.5" />
                  <div>
                    <div className="font-bold">{ind.label}</div>
                    <div className="opacity-90 mt-0.5 leading-relaxed">{ind.detail}</div>
                    {ind.id === 'virustotal' && result.virusTotal?.permalink && (
                      <a
                        href={result.virusTotal.permalink}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-block mt-1 font-bold underline hover:opacity-80"
                      >
                        View full VirusTotal report →
                      </a>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Collapsible ML Model Evaluation Metrics & Confusion Matrix */}
      <div className="mt-6 rounded-2xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-800 overflow-hidden">
        <button
          type="button"
          onClick={() => setShowMetrics((v) => !v)}
          className="w-full px-5 py-3.5 flex items-center justify-between text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
        >
          <div className="flex items-center gap-2">
            <BarChart3 className="w-4 h-4 text-[#10998C]" />
            <span className="text-sm font-bold text-[#10182D] dark:text-white">
              ML Model Performance &amp; Confusion Matrix
            </span>
            <span className="hidden sm:inline text-xs font-semibold text-slate-500 tabular-nums">
              Test Acc {(testMetrics.accuracy * 100).toFixed(1)}% · Macro F1{' '}
              {(testMetrics.f1_macro * 100).toFixed(1)}%
            </span>
          </div>
          {showMetrics ? (
            <ChevronUp className="w-4 h-4 text-slate-500" />
          ) : (
            <ChevronDown className="w-4 h-4 text-slate-500" />
          )}
        </button>

        {showMetrics && (
          <div className="px-5 pb-5 pt-2 border-t border-slate-100 dark:border-slate-800 space-y-5">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Trained with <strong>{ML_MODEL_METRICS.model_type}</strong> on{' '}
              {ML_MODEL_METRICS.dataset.total_samples} URLs across{' '}
              {ML_MODEL_METRICS.dataset.unique_domains} unique domains using{' '}
              <strong>{ML_MODEL_METRICS.split_strategy}</strong> (zero domain leakage between train/validation/test splits).
            </p>

            {/* Summary KPI row */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-center tabular-nums">
              {[
                { label: 'Test Accuracy', value: `${(testMetrics.accuracy * 100).toFixed(1)}%` },
                { label: 'Macro Precision', value: `${(testMetrics.precision_macro * 100).toFixed(1)}%` },
                { label: 'Macro Recall', value: `${(testMetrics.recall_macro * 100).toFixed(1)}%` },
                { label: 'Macro F1-Score', value: `${(testMetrics.f1_macro * 100).toFixed(1)}%` },
              ].map((kpi) => (
                <div
                  key={kpi.label}
                  className="rounded-xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-3"
                >
                  <div className="text-xl font-extrabold text-[#10998C]">{kpi.value}</div>
                  <div className="text-[11px] font-medium text-slate-500 mt-0.5">{kpi.label}</div>
                </div>
              ))}
            </div>

            {/* Confusion Matrix */}
            <div className="overflow-x-auto">
              <div className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-2">
                Held-Out Test Confusion Matrix ({testMetrics.samples} URLs)
              </div>
              <table className="w-full min-w-[440px] text-xs border-collapse tabular-nums">
                <thead>
                  <tr>
                    <th className="p-2 text-left text-slate-400 font-semibold">Actual \ Pred</th>
                    {ML_MODEL_METRICS.class_names.map((c) => (
                      <th key={c} className="p-2 text-center font-semibold text-slate-600 dark:text-slate-300">
                        {c.replace('_', ' ')}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {matrix.map((row, rIdx) => (
                    <tr key={ML_MODEL_METRICS.class_names[rIdx]}>
                      <td className="p-2 font-semibold text-slate-700 dark:text-slate-300 whitespace-nowrap">
                        {ML_MODEL_METRICS.class_names[rIdx].replace('_', ' ')}
                      </td>
                      {row.map((val, cIdx) => {
                        const isDiag = rIdx === cIdx;
                        const cellStyle = isDiag
                          ? 'bg-emerald-500/15 text-emerald-800 dark:text-emerald-200 font-bold'
                          : val > 0
                            ? 'bg-red-500/15 text-red-700 dark:text-red-300 font-bold'
                            : 'text-slate-400';
                        return (
                          <td
                            key={cIdx}
                            className={`p-2 text-center border border-slate-200 dark:border-slate-800 ${cellStyle}`}
                          >
                            {val}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Top Feature Importances */}
            <div>
              <div className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-2">
                Top Contributing URL Features
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2 text-xs">
                {ML_MODEL_METRICS.top_features.slice(0, 6).map((f) => (
                  <div key={f.feature} className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300 w-44 truncate">
                      {f.feature}
                    </span>
                    <div className="flex-1 h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-[#10998C]"
                        style={{ width: `${Math.min(100, f.importance * 300)}%` }}
                      />
                    </div>
                    <span className="tabular-nums font-semibold text-slate-500 w-10 text-right">
                      {(f.importance * 100).toFixed(1)}%
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Honest Safety Disclaimer */}
      <div className="mt-5 rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 p-4 flex items-start gap-3 text-xs text-amber-900 dark:text-amber-200">
        <Info className="w-4 h-4 shrink-0 mt-0.5 text-[#E99A22]" />
        <p>
          <strong>Safe Analysis Notice:</strong> This check runs 100% locally in your browser without fetching, loading, or executing the submitted URL. Live WHOIS domain age, live redirect tracing, and cloud malware feeds are not contacted in offline static mode.
        </p>
      </div>
    </div>
  );
}
