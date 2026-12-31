import { useState, useEffect, useRef } from 'react';
import {
  Shield, ShieldAlert, ShieldCheck, AlertTriangle, Search, ScanLine,
  Clock, DollarSign, CheckSquare, MessageSquareWarning, Link2, Languages,
  Copy, Download, Trash2, History, Moon, Sun, Menu, X,
  Lock, Cpu, EyeOff, Info, Check, RotateCcw,
  FileText, ArrowRight, Globe, QrCode, BookOpen, Layers
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { PWAInstallButton, PWAInstallBanner } from './PWAInstallButton';
import { OfflineIndicator } from './OfflineIndicator';
import { AppLanguage, TRANSLATIONS } from './i18n';
import { FeedbackLanguageSection } from './FeedbackLanguageSection';
import { analyzeUrl, applyVirusTotalToResult, UrlAnalysisResult } from './urlAnalyzer';
import { UrlResultDashboard, buildUrlReportText } from './UrlResultDashboard';
import { checkVirusTotal } from './virusTotal';

// ============================================================================
// 1. TYPES & MODULAR RULE-BASED DETECTION ENGINE
// ============================================================================

type InputMode = 'text' | 'message' | 'url';
type Severity = 'warning' | 'danger';

interface RulePattern {
  regex: RegExp;
  label: string;
}

interface DetectionRule {
  id: string;
  name: string;
  shortName: string;
  points: number;
  severity: Severity;
  icon: LucideIcon;
  description: string;
  hinglish: string;
  recommendation: string;
  patterns: RulePattern[];
}

interface HighlightMatch {
  start: number;
  end: number;
  text: string;
  categoryId: string;
  categoryName: string;
  points: number;
  reason: string;
  severity: Severity;
}

interface CategoryMatch {
  phrase: string;
  reason: string;
}

interface DetectedCategory {
  id: string;
  name: string;
  shortName: string;
  points: number;
  severity: Severity;
  description: string;
  hinglish: string;
  recommendation: string;
  matches: CategoryMatch[];
}

interface ScanResult {
  id: string;
  timestamp: string;
  mode: InputMode;
  inputText: string;
  score: number;
  totalDeduction: number;
  riskLevel: 'SAFE' | 'CAUTION' | 'HIGH RISK';
  riskColor: string;
  detectedCategories: DetectedCategory[];
  highlights: HighlightMatch[];
}

interface SampleInput {
  label: string;
  mode: InputMode;
  badge: string;
  text: string;
}

interface EducationCard {
  id: string;
  title: string;
  example: string;
  english: string;
  hinglish: string;
  deduction: string;
  color: string;
  icon: LucideIcon;
}

const DETECTION_RULES: DetectionRule[] = [
  {
    id: 'fake_rush',
    name: 'Fake Rush & Low Stock',
    shortName: 'Fake Rush',
    points: 20,
    severity: 'warning',
    icon: Clock,
    description: 'Uses artificial urgency, countdown timers, or low-stock claims to pressure you into paying before thinking.',
    hinglish: 'Jaldi khareedne ka pressure banaya ja raha hai taaki aap price ya seller check na kar sakein.',
    recommendation: 'Close the countdown or wait 10 minutes. Genuine deals rarely disappear in a few seconds.',
    patterns: [
      { regex: /\bonly\s+\d+\s+left\b/gi, label: 'Low-stock claim' },
      { regex: /\bonly\s+few\s+left\b/gi, label: 'Low-stock claim' },
      { regex: /\bhurry\s+up\b/gi, label: 'Urgency wording' },
      { regex: /\bhurry\b/gi, label: 'Urgency wording' },
      { regex: /\blimited\s+time(?:\s+offer)?\b/gi, label: 'Limited-time pressure' },
      { regex: /\boffer\s+ends\b/gi, label: 'Offer expiry pressure' },
      { regex: /\bcountdown\b/gi, label: 'Countdown pressure' },
      { regex: /\blast\s+chance\b/gi, label: 'Last-chance pressure' },
      { regex: /\bjaldi\s+karein\b/gi, label: 'Hinglish urgency ("Jaldi karein")' },
      { regex: /\bjaldi\s+karo\b/gi, label: 'Hinglish urgency ("Jaldi karo")' },
      { regex: /\bact\s+now\b/gi, label: 'Immediate-action pressure' },
      { regex: /\b04:59\b/g, label: 'Simulated countdown timer' },
      { regex: /\b\d{1,2}:\d{2}\b(?=.{0,25}(?:left|ends|hurry|offer|deal|expire|jaldi))/gi, label: 'Countdown timer near urgency' },
      { regex: /(?:left|ends|hurry|offer|deal|expire|jaldi).{0,25}\b\d{1,2}:\d{2}\b/gi, label: 'Urgency near countdown timer' }
    ]
  },
  {
    id: 'surprise_fees',
    name: 'Surprise Extra Fees',
    shortName: 'Surprise Fees',
    points: 25,
    severity: 'danger',
    icon: DollarSign,
    description: 'Adds unexpected charges late in checkout (drip pricing), making the final total higher than the advertised price.',
    hinglish: 'Checkout ke aakhir mein chhupi hui extra fees jodi gayi hain jo shuru mein nahi dikhayi gayi thi.',
    recommendation: 'Compare the item price with the final payable amount. Check if handling, platform, or surge fees are justified.',
    patterns: [
      { regex: /\bhandling\s*(?:\+\s*surge\s*)?fee\b/gi, label: 'Handling fee' },
      { regex: /\bplatform\s+fee\b/gi, label: 'Platform fee' },
      { regex: /\bpackaging\s+charges?\b/gi, label: 'Packaging charge' },
      { regex: /\bpackaging\s+fee\b/gi, label: 'Packaging fee' },
      { regex: /\bsurge\s+fee\b/gi, label: 'Surge fee' },
      { regex: /\bconvenience\s+fee\b/gi, label: 'Convenience fee' },
      { regex: /\bhidden\s+fee\b/gi, label: 'Hidden fee' },
      { regex: /\bunexpected\s+(?:fee|charge)s?\b/gi, label: 'Unexpected charge' },
      { regex: /\bextra\s+fee\b/gi, label: 'Extra fee' },
      { regex: /\bdelivery\s+surge\b/gi, label: 'Delivery surge' },
      { regex: /\bprocessing\s+fee\b/gi, label: 'Processing fee' }
    ]
  },
  {
    id: 'guilt_trip',
    name: 'Guilt-Trip Buttons',
    shortName: 'Guilt-Trip',
    points: 15,
    severity: 'warning',
    icon: MessageSquareWarning,
    description: 'Uses shaming or sarcastic decline wording (confirm shaming) to make you feel foolish for saying no.',
    hinglish: '"No" bolne par aapko bura ya bewakoof feel karane wale button wording ka istemal.',
    recommendation: 'Ignore the guilt-trip wording. Saying no to an unwanted add-on is always a smart financial choice.',
    patterns: [
      { regex: /no,?\s*i\s+like\s+taking\s+risks/gi, label: 'Shaming decline button' },
      { regex: /no\s+thanks,?\s*i\s+don'?t\s+want\s+to\s+save(?:\s+money)?/gi, label: 'Guilt-based decline wording' },
      { regex: /i\s+don'?t\s+want\s+to\s+save\s+money/gi, label: 'Guilt-based decline wording' },
      { regex: /i\s+prefer\s+paying\s+full\s+price/gi, label: 'Sarcastic decline wording' },
      { regex: /no,?\s*i\s+hate\s+discounts/gi, label: 'Sarcastic decline wording' },
      { regex: /\bmiss\s+out\b/gi, label: 'Fear-of-missing-out wording' },
      { regex: /\bleave\s+without\s+protection\b/gi, label: 'Fear-based decline wording' }
    ]
  },
  {
    id: 'already_ticked',
    name: 'Already-Ticked Extras',
    shortName: 'Ticked Extras',
    points: 20,
    severity: 'warning',
    icon: CheckSquare,
    description: 'Paid add-ons like warranties, donations, or tips are pre-selected automatically (basket sneaking).',
    hinglish: 'Warranty, donation ya tip jaise paid extras aapki marzi ke bina pehle se tick kiye hue hain.',
    recommendation: 'Review every checkbox on the checkout screen and manually untick any extra you did not choose.',
    patterns: [
      { regex: /\balready\s+selected\b/gi, label: 'Pre-selected option' },
      { regex: /\bpre-?selected\b/gi, label: 'Pre-selected add-on' },
      { regex: /\bpaid\s+warranty\b/gi, label: 'Paid warranty add-on' },
      { regex: /\bautomatic\s+donation\b/gi, label: 'Automatic donation' },
      { regex: /\bauto-?added\b/gi, label: 'Auto-added extra' },
      { regex: /\balready\s+ticked\b/gi, label: 'Already ticked checkbox' },
      { regex: /\bpre-?selected\s+tip\b/gi, label: 'Pre-selected tip' },
      { regex: /\boptional\s+tip\s+added\b/gi, label: 'Tip auto-added' },
      { regex: /\bextended\s+warranty\s+added\b/gi, label: 'Warranty auto-added' },
      { regex: /\badd-?on\s+selected\b/gi, label: 'Add-on pre-selected' }
    ]
  },
  {
    id: 'fake_links',
    name: 'Fake Links & Gift Bait',
    shortName: 'Gift Bait / Link',
    points: 40,
    severity: 'danger',
    icon: Link2,
    description: 'Contains viral forward-for-gift scams, suspicious prize claims, or lookalike/shortened phishing URL patterns.',
    hinglish: 'Group mein forward karne par free gift ya nakli/lookalike link se phishing ka bada khatra.',
    recommendation: 'Do NOT click the link, forward the message, or enter UPI/card details. Verify directly on the official app.',
    patterns: [
      { regex: /forward\s+to\s+\d+\s+groups?/gi, label: 'Viral forward-to-groups bait' },
      { regex: /forward\s+to\s+groups?/gi, label: 'Forward-for-gift bait' },
      { regex: /\bfree\s+gift\b/gi, label: 'Free gift lure' },
      { regex: /\bwin\s+a\s+prize\b/gi, label: 'Prize claim lure' },
      { regex: /\byou\s+won\b/gi, label: 'Unverified prize claim' },
      { regex: /\bclaim\s+your\s+prize\b/gi, label: 'Prize claim phishing' },
      { regex: /\bclaim\s+free\b/gi, label: 'Free offer lure' },
      { regex: /\blookalike\b/gi, label: 'Lookalike link warning' },
      { regex: /\b(?:https?:\/\/)?(?:bit\.ly|tinyurl\.com|t\.co|rb\.gy|is\.gd)\/[^\s),.;!?'"\]]*/gi, label: 'Shortened URL (hides destination)' },
      { regex: /\b(?:https?:\/\/)?[a-z0-9.-]+\.(?:xyz|top|click|buzz|gq|tk|ml|cf)(?:\/[^\s),.;!?'"\]]*)?\b/gi, label: 'High-risk domain extension' },
      { regex: /\b(?:https?:\/\/)?\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:\/[^\s),.;!?'"\]]*)?/g, label: 'Raw IP-address URL' },
      { regex: /\b(?:https?:\/\/)?[a-z0-9-]*(?:amazon-free-gift|flipkart-offer|free-iphone|mega-prize|claim-reward)[a-z0-9.-]*(?:\/[^\s),.;!?'"\]]*)?/gi, label: 'Suspicious brand-spoof URL' },
      { regex: /\bxn--[a-z0-9-]+\b/gi, label: 'Punycode (possible lookalike domain)' },
      { regex: /\bhttps?:\/\/[^\s@]+@[^\s),.;!?'"\]]+/gi, label: 'Obfuscated URL containing "@"' }
    ]
  }
];

function runXRayScan(inputText: string, mode: InputMode = 'text'): ScanResult | null {
  const text = (inputText || '').trim();
  if (!text) return null;

  const detectedCategories: DetectedCategory[] = [];
  const allMatches: HighlightMatch[] = [];

  for (const rule of DETECTION_RULES) {
    const categoryMatches: CategoryMatch[] = [];
    const seenPhrases = new Set<string>();

    for (const pattern of rule.patterns) {
      const regex = new RegExp(pattern.regex.source, pattern.regex.flags);
      let match: RegExpExecArray | null;
      while ((match = regex.exec(text)) !== null) {
        const matchedStr = match[0];
        if (!matchedStr) {
          regex.lastIndex++;
          continue;
        }
        const start = match.index;
        const end = start + matchedStr.length;

        allMatches.push({
          start,
          end,
          text: matchedStr,
          categoryId: rule.id,
          categoryName: rule.name,
          points: rule.points,
          reason: pattern.label,
          severity: rule.severity
        });

        const normalized = matchedStr.toLowerCase();
        if (!seenPhrases.has(normalized)) {
          seenPhrases.add(normalized);
          categoryMatches.push({ phrase: matchedStr, reason: pattern.label });
        }

        if (!pattern.regex.global) break;
      }
    }

    // Deduct AT MOST ONCE per category
    if (categoryMatches.length > 0) {
      detectedCategories.push({
        id: rule.id,
        name: rule.name,
        shortName: rule.shortName,
        points: rule.points,
        severity: rule.severity,
        description: rule.description,
        hinglish: rule.hinglish,
        recommendation: rule.recommendation,
        matches: categoryMatches
      });
    }
  }

  // Select highest-priority, non-overlapping spans (never drop contained higher-severity matches)
  const prioritized = [...allMatches].sort(
    (a, b) => b.points - a.points || (b.end - b.start) - (a.end - a.start) || a.start - b.start
  );
  const mergedHighlights: HighlightMatch[] = [];
  for (const candidate of prioritized) {
    const overlaps = mergedHighlights.some(
      (kept) => candidate.start < kept.end && candidate.end > kept.start
    );
    if (!overlaps) {
      mergedHighlights.push(candidate);
    }
  }
  mergedHighlights.sort((a, b) => a.start - b.start);

  const totalDeduction = detectedCategories.reduce((sum, c) => sum + c.points, 0);
  const score = Math.max(0, 100 - totalDeduction);

  let riskLevel: ScanResult['riskLevel'] = 'SAFE';
  let riskColor = '#16A34A';
  if (score <= 49) {
    riskLevel = 'HIGH RISK';
    riskColor = '#DC2626';
  } else if (score <= 79) {
    riskLevel = 'CAUTION';
    riskColor = '#E99A22';
  }

  return {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
    timestamp: new Date().toISOString(),
    mode,
    inputText: text,
    score,
    totalDeduction,
    riskLevel,
    riskColor,
    detectedCategories,
    highlights: mergedHighlights
  };
}

// ============================================================================
// 2. SAMPLE INPUTS & EDUCATION DATA
// ============================================================================

const SAMPLE_INPUTS: SampleInput[] = [
  {
    label: 'Checkout Trap Example (35/100)',
    mode: 'text',
    badge: 'HIGH RISK',
    text: 'Only 1 left! Hurry up! Pay ₹499 + ₹68 handling fee. Paid warranty ₹99 already selected.'
  },
  {
    label: 'WhatsApp Gift Bait (40/100)',
    mode: 'message',
    badge: 'HIGH RISK',
    text: 'Only 1 left! Jaldi karein. Forward to 10 groups for a free gift: https://amazon-free-gift.xyz/claim'
  },
  {
    label: 'Guilt-Trip Upsell',
    mode: 'text',
    badge: 'CAUTION',
    text: 'Add extended protection plan for ₹199? "No, I like taking risks" — Offer ends in 04:59.'
  },
  {
    label: 'Clean Receipt (100/100)',
    mode: 'text',
    badge: 'SAFE',
    text: 'Order Summary: Wireless Mouse ₹499. Delivery: Free. Total Payable: ₹499. Return policy: 7 days replacement.'
  }
];

const URL_SAMPLE_INPUTS: SampleInput[] = [
  {
    label: 'Amazon.in (Verified)',
    mode: 'url',
    badge: 'VERY LOW',
    text: 'https://www.amazon.in/dp/B09G9FPHY6'
  },
  {
    label: 'Flipkart (Verified)',
    mode: 'url',
    badge: 'VERY LOW',
    text: 'https://www.flipkart.com/product/wireless-headphones'
  },
  {
    label: 'MIT.edu (Non-Shopping)',
    mode: 'url',
    badge: 'NON-SHOP',
    text: 'https://mit.edu/research'
  },
  {
    label: 'Fake Amazon (.xyz)',
    mode: 'url',
    badge: 'CRITICAL',
    text: 'https://amazon-free-gift.xyz/claim'
  },
  {
    label: 'IP Phishing',
    mode: 'url',
    badge: 'CRITICAL',
    text: 'http://192.168.1.10/kyc/verify-bank'
  },
  {
    label: '@ Obfuscated',
    mode: 'url',
    badge: 'CRITICAL',
    text: 'https://amazon.in@evil-redirect.xyz/login'
  }
];

const EDUCATION_CARDS: EducationCard[] = [
  {
    id: 'urgency',
    title: 'Fake Urgency',
    example: '"Only 1 left!" + countdown timer',
    english: 'Creates artificial time pressure or fake low-stock alerts so you rush into paying without checking the final price or seller.',
    hinglish: 'Nakli jaldbazi aur countdown timer dikhakar aapko sochne ka waqt diye bina payment karwane ki koshish.',
    deduction: '-20 pts',
    color: 'text-orange-600 bg-orange-500/10 border-orange-500/20',
    icon: Clock
  },
  {
    id: 'fees',
    title: 'Surprise Fees',
    example: 'Platform / handling / packaging / surge fee',
    english: 'Hidden charges added right at the final checkout step (drip pricing), making the bill much higher than the displayed price.',
    hinglish: 'Shuru mein kam price dikhakar checkout ke aakhir mein extra handling ya platform fee jod dena.',
    deduction: '-25 pts',
    color: 'text-red-600 bg-red-500/10 border-red-500/20',
    icon: DollarSign
  },
  {
    id: 'extras',
    title: 'Pre-selected Extras',
    example: '☑ Warranty, donation or tip already ticked',
    english: 'Paid add-ons are automatically ticked for you (basket sneaking). If you do not notice and untick them, you pay extra.',
    hinglish: 'Paid warranty, donation ya tip jaise options pehle se tick rehte hain taaki aap galti se extra paise de dein.',
    deduction: '-20 pts',
    color: 'text-orange-600 bg-orange-500/10 border-orange-500/20',
    icon: CheckSquare
  },
  {
    id: 'wording',
    title: 'Manipulative Wording',
    example: '"No, I like taking risks"',
    english: 'Guilt-based or shaming decline buttons (confirm shaming) designed to make you feel foolish for rejecting an upsell.',
    hinglish: 'Offer mana karne wale button par aise shabd likhna jisse aapko "No" bolne mein jhijhak ya dar lage.',
    deduction: '-15 pts',
    color: 'text-amber-600 bg-amber-500/10 border-amber-500/20',
    icon: MessageSquareWarning
  },
  {
    id: 'links',
    title: 'Suspicious Links',
    example: '"Forward to 10 groups for a free gift"',
    english: 'Viral prize forwards and lookalike domains (.xyz, shortened URLs, spoofed brand names) designed to steal data or money.',
    hinglish: 'WhatsApp par free gift wale forward messages aur nakli website links jo asli site jaisi dikhti hain.',
    deduction: '-40 pts',
    color: 'text-red-600 bg-red-500/10 border-red-500/20',
    icon: Link2
  },
  {
    id: 'language',
    title: 'Language Gap',
    example: '"Jaldi karein!" (English / Hinglish)',
    english: 'Mixed English and Hinglish phrasing can make manipulative offers harder for everyday shoppers and seniors to assess quickly.',
    hinglish: 'English aur Hinglish ke mix offers ko jaldi mein samajhna mushkil hota hai—X-RAY dono ko check karta hai.',
    deduction: 'Awareness',
    color: 'text-teal-600 bg-teal-500/10 border-teal-500/20',
    icon: Languages
  }
];

// ============================================================================
// 3. ANIMATED RISK GAUGE COMPONENT (SVG SEMI-CIRCLE)
// ============================================================================

function RiskGauge({
  score,
  riskLevel,
  riskColor
}: {
  score: number;
  riskLevel: ScanResult['riskLevel'];
  riskColor: string;
}) {
  const [displayScore, setDisplayScore] = useState(0);

  useEffect(() => {
    let start: number | null = null;
    const duration = 650;
    let rafId = 0;
    const step = (ts: number) => {
      if (start === null) start = ts;
      const progress = Math.min((ts - start) / duration, 1);
      const eased = 1 - Math.pow(1 - progress, 3);
      setDisplayScore(Math.round(eased * score));
      if (progress < 1) {
        rafId = requestAnimationFrame(step);
      }
    };
    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [score]);

  // Angle from -90 (score 0) to +90 (score 100)
  const angle = -90 + (displayScore / 100) * 180;

  // Exact arc geometry for center (120, 120), radius 100:
  // 0->49 Red (-90deg to -1.8deg), 50->79 Orange (0deg to 52.2deg), 80->100 Green (54deg to 90deg)
  return (
    <div className="flex flex-col items-center justify-center select-none">
      <div className="relative w-64 h-36 sm:w-72 sm:h-40">
        <svg viewBox="0 0 240 135" className="w-full h-full overflow-visible">
          {/* Background track segments: 0-49 Red, 50-79 Orange, 80-100 Green */}
          <path
            d="M 20 120 A 100 100 0 0 1 116.86 20.05"
            fill="none"
            stroke="#DC2626"
            strokeWidth="18"
            strokeLinecap="round"
            opacity="0.9"
          />
          <path
            d="M 123.5 20.06 A 100 100 0 0 1 196.6 55.72"
            fill="none"
            stroke="#E99A22"
            strokeWidth="18"
            strokeLinecap="butt"
            opacity="0.9"
          />
          <path
            d="M 201.9 62.6 A 100 100 0 0 1 220 120"
            fill="none"
            stroke="#16A34A"
            strokeWidth="18"
            strokeLinecap="round"
            opacity="0.9"
          />

          {/* Needle */}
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
            <circle cx="0" cy="0" r="8" fill="currentColor" className="text-slate-900 dark:text-white" />
            <circle cx="0" cy="0" r="3.5" fill={riskColor} />
          </g>
        </svg>
      </div>

      <div className="text-center -mt-2">
        <div className="text-4xl sm:text-5xl font-extrabold tracking-tight tabular-nums" style={{ color: riskColor }}>
          {displayScore}
          <span className="text-lg font-semibold text-slate-400">/100</span>
        </div>
        <div
          className="inline-flex items-center gap-1.5 mt-2 px-3.5 py-1 rounded-full text-xs font-bold tracking-wider uppercase text-white shadow-sm"
          style={{ backgroundColor: riskColor }}
        >
          {score <= 49 ? (
            <ShieldAlert className="w-3.5 h-3.5" />
          ) : score <= 79 ? (
            <AlertTriangle className="w-3.5 h-3.5" />
          ) : (
            <ShieldCheck className="w-3.5 h-3.5" />
          )}
          {riskLevel}
        </div>
      </div>

      {/* Legend */}
      <div className="grid grid-cols-3 gap-2 w-full max-w-xs mt-4 text-center text-[11px] font-semibold tabular-nums">
        <div className="rounded-lg bg-red-500/10 text-red-600 dark:text-red-400 py-1.5 px-2">0–49 High Risk</div>
        <div className="rounded-lg bg-amber-500/10 text-amber-600 dark:text-amber-400 py-1.5 px-2">50–79 Caution</div>
        <div className="rounded-lg bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 py-1.5 px-2">80–100 Safe</div>
      </div>
    </div>
  );
}

// ============================================================================
// 4. HIGHLIGHTED TEXT WITH INTERACTIVE TOOLTIPS
// ============================================================================

function HighlightedText({ text, highlights }: { text: string; highlights: HighlightMatch[] }) {
  if (!highlights || highlights.length === 0) {
    return (
      <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300 whitespace-pre-wrap break-words">
        {text}
      </p>
    );
  }

  const segments: React.ReactNode[] = [];
  let cursor = 0;

  highlights.forEach((h, idx) => {
    if (h.start > cursor) {
      segments.push(
        <span key={`t-${idx}`} className="text-slate-700 dark:text-slate-300">
          {text.slice(cursor, h.start)}
        </span>
      );
    }
    const chipClasses =
      h.severity === 'danger'
        ? 'bg-red-100 text-red-800 border-red-300 dark:bg-red-500/20 dark:text-red-200 dark:border-red-500/40'
        : 'bg-amber-100 text-amber-900 border-amber-300 dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-500/40';

    segments.push(
      <span
        key={`h-${idx}`}
        tabIndex={0}
        className="relative group inline-block mx-0.5 my-0.5 rounded-md focus:outline-none focus:ring-2 focus:ring-[#10998C]"
        title={`${h.categoryName} (-${h.points}): ${h.reason}`}
      >
        <mark className={`px-1.5 py-0.5 rounded-md border font-medium cursor-help ${chipClasses}`}>
          {text.slice(h.start, h.end)}
        </mark>
        <span className="pointer-events-none opacity-0 group-hover:opacity-100 group-focus:opacity-100 transition-opacity absolute z-30 bottom-full left-1/2 -translate-x-1/2 mb-2 w-56 max-w-[calc(100vw-3rem)] rounded-lg bg-[#10182D] text-white text-xs p-2.5 shadow-xl border border-slate-700">
          <span className="block font-bold text-[#10998C]">
            {h.categoryName} (-{h.points})
          </span>
          <span className="block text-slate-300 mt-0.5">{h.reason}</span>
        </span>
      </span>
    );
    cursor = h.end;
  });

  if (cursor < text.length) {
    segments.push(
      <span key="t-end" className="text-slate-700 dark:text-slate-300">
        {text.slice(cursor)}
      </span>
    );
  }

  return <div className="text-sm leading-7 whitespace-pre-wrap break-words">{segments}</div>;
}

// ============================================================================
// 5. MAIN APPLICATION
// ============================================================================

export default function App() {
  const [darkMode, setDarkMode] = useState(() => {
    try {
      return localStorage.getItem('xray_dark_mode_v1') === 'true';
    } catch {
      return false;
    }
  });
  const [language, setLanguage] = useState<AppLanguage>(() => {
    try {
      const saved = localStorage.getItem('xray_language_v1');
      if (saved === 'en' || saved === 'hinglish' || saved === 'hi') return saved;
      return 'en';
    } catch {
      return 'en';
    }
  });
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [inputMode, setInputMode] = useState<InputMode>('text');
  const [inputText, setInputText] = useState('');
  const [scanResult, setScanResult] = useState<ScanResult | null>(null);
  const [urlResult, setUrlResult] = useState<UrlAnalysisResult | null>(null);
  const [urlError, setUrlError] = useState('');
  const [copied, setCopied] = useState(false);
  const [toastMsg, setToastMsg] = useState('');

  const [history, setHistory] = useState<ScanResult[]>(() => {
    try {
      const saved = localStorage.getItem('xray_scan_history_v1');
      return saved ? (JSON.parse(saved) as ScanResult[]) : [];
    } catch {
      return [];
    }
  });

  const [urlHistory, setUrlHistory] = useState<UrlAnalysisResult[]>(() => {
    try {
      const saved = localStorage.getItem('xray_url_history_v1');
      return saved ? (JSON.parse(saved) as UrlAnalysisResult[]) : [];
    } catch {
      return [];
    }
  });

  const scannerRef = useRef<HTMLElement | null>(null);
  const resultRef = useRef<HTMLDivElement | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const activeUrlScanIdRef = useRef<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', darkMode);
    try {
      localStorage.setItem('xray_dark_mode_v1', String(darkMode));
    } catch {
      // ignore storage errors
    }
  }, [darkMode]);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem('xray_scan_history_v1', JSON.stringify(history));
    } catch {
      // ignore storage errors
    }
  }, [history]);

  useEffect(() => {
    try {
      localStorage.setItem('xray_url_history_v1', JSON.stringify(urlHistory));
    } catch {
      // ignore storage errors
    }
  }, [urlHistory]);

  const showToast = (msg: string) => {
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    setToastMsg(msg);
    toastTimerRef.current = window.setTimeout(() => {
      setToastMsg('');
      toastTimerRef.current = null;
    }, 2500);
  };

  const scrollToSection = (id: string) => {
    setMobileMenuOpen(false);
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleScan = (overrideText: string | null = null, overrideMode: InputMode | null = null) => {
    const textToScan = overrideText !== null ? overrideText : inputText;
    const modeToUse = overrideMode !== null ? overrideMode : inputMode;
    if (!textToScan.trim()) {
      setUrlError('');
      showToast('Please paste shopping text, a message, or a URL first.');
      return;
    }

    if (modeToUse === 'url') {
      const analysis = analyzeUrl(textToScan);
      if (!analysis.ok) {
        setUrlError(analysis.error);
        setUrlResult(null);
        setScanResult(null);
        return;
      }
      setUrlError('');
      setScanResult(null);
      const initialChecking = applyVirusTotalToResult(analysis.result, {
        configured: true,
        status: 'checking',
        message: 'Checking live VirusTotal vendor reputation…',
      });
      const currentScanId = initialChecking.id;
      activeUrlScanIdRef.current = currentScanId;
      setUrlResult(initialChecking);
      setUrlHistory((prev) =>
        [initialChecking, ...prev.filter((h) => h.normalizedUrl !== initialChecking.normalizedUrl)].slice(0, 15)
      );
      setTimeout(() => {
        if (resultRef.current) {
          resultRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      }, 60);

      void checkVirusTotal(initialChecking.normalizedUrl).then((vt) => {
        const merged = applyVirusTotalToResult(analysis.result, vt);
        if (activeUrlScanIdRef.current === currentScanId) {
          setUrlResult(merged);
        }
        setUrlHistory((prev) =>
          prev.map((item) => (item.id === currentScanId ? merged : item))
        );
      });
      return;
    }

    activeUrlScanIdRef.current = null;
    setUrlError('');
    setUrlResult(null);
    const result = runXRayScan(textToScan, modeToUse);
    if (!result) return;

    setScanResult(result);
    setHistory((prev) => [result, ...prev.filter((h) => h.inputText !== result.inputText)].slice(0, 15));

    setTimeout(() => {
      if (resultRef.current) {
        resultRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    }, 60);
  };

  const handleSampleClick = (sample: SampleInput) => {
    setInputMode(sample.mode);
    setInputText(sample.text);
    setUrlError('');
    handleScan(sample.text, sample.mode);
  };

  const buildReportText = (res: ScanResult | null): string => {
    if (!res) return '';
    const lines = [
      'X-RAY – Dark-Pattern & Fake-Offer X-Ray Scanner Report',
      '------------------------------------------------------',
      `Timestamp: ${new Date(res.timestamp).toLocaleString()}`,
      `Input Mode: ${res.mode.toUpperCase()}`,
      `Risk Score: ${res.score}/100 (${res.riskLevel})`,
      `Total Deductions: -${res.totalDeduction} pts`,
      '',
      'Analyzed Content:',
      res.inputText,
      '',
      'Detected Dark Patterns:'
    ];
    if (res.detectedCategories.length === 0) {
      lines.push('- None detected by local rules.');
    } else {
      res.detectedCategories.forEach((cat) => {
        lines.push(`- ${cat.name} (-${cat.points} pts): ${cat.matches.map((m) => `"${m.phrase}"`).join(', ')}`);
        lines.push(`  Why flagged: ${cat.description}`);
        lines.push(`  Tip: ${cat.recommendation}`);
      });
    }
    lines.push('');
    lines.push('Disclaimer: X-RAY provides warning signals based on local rules, not a guarantee of safety.');
    return lines.join('\n');
  };

  const handleCopyReport = async () => {
    const report = urlResult ? buildUrlReportText(urlResult) : buildReportText(scanResult);
    if (!report) return;
    try {
      await navigator.clipboard.writeText(report);
      setCopied(true);
      showToast('Scan report copied to clipboard!');
      setTimeout(() => setCopied(false), 2000);
    } catch {
      showToast('Copy failed. Please use Download TXT.');
    }
  };

  const handleDownloadReport = () => {
    const report = urlResult ? buildUrlReportText(urlResult) : buildReportText(scanResult);
    if (!report) return;
    const filename = urlResult
      ? `XRAY-URL-Risk-${urlResult.riskPercentage}pct.txt`
      : `XRAY-Report-${scanResult!.score}-of-100.txt`;
    const blob = new Blob([report], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('Report downloaded as TXT.');
  };

  const t = TRANSLATIONS[language];

  const handleLanguageChange = (nextLang: AppLanguage) => {
    setLanguage(nextLang);
    try {
      localStorage.setItem('xray_language_v1', nextLang);
    } catch {
      // ignore storage errors
    }
    showToast(TRANSLATIONS[nextLang].languageChangedToast);
  };

  const navLinks = [
    { label: t.navScanner, id: 'scanner' },
    { label: t.navPatterns, id: 'patterns' },
    { label: t.navHowItWorks, id: 'how-it-works' },
    { label: t.navPrivacy, id: 'privacy' },
    { label: t.navRoadmap, id: 'roadmap' },
    { label: t.navFeedback, id: 'feedback' }
  ];

  const inputPlaceholder =
    inputMode === 'url' ? t.placeholderUrl : t.placeholderText;

  return (
    <div className="min-h-screen bg-[#F7F9FC] dark:bg-[#0B1120] text-[#10182D] dark:text-slate-100 transition-colors duration-200 font-sans">
      {/* Toast notification */}
      {toastMsg && (
        <div className="fixed bottom-5 right-5 z-50 flex items-center gap-2 rounded-xl bg-[#10182D] text-white px-4 py-3 text-sm font-medium shadow-xl border border-[#10998C]/40">
          <Check className="w-4 h-4 text-[#10998C]" />
          {toastMsg}
        </div>
      )}
      <OfflineIndicator />

      {/* ================================================================= */}
      {/* 1. NAVBAR                                                         */}
      {/* ================================================================= */}
      <header className="sticky top-0 z-40 w-full border-b border-slate-200/80 dark:border-slate-800 bg-white/90 dark:bg-[#10182D]/90 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-6">
          {/* Brand Logo */}
          <button
            onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
            className="flex items-center gap-2.5 text-left group shrink-0"
          >
            <div className="w-9 h-9 rounded-xl bg-[#10182D] dark:bg-[#10998C] flex items-center justify-center shadow-sm">
              <ScanLine className="w-5 h-5 text-[#10998C] dark:text-white" />
            </div>
            <div>
              <div className="text-lg font-extrabold tracking-tight leading-none whitespace-nowrap">
                X-RAY
              </div>
              <div className="text-[10px] font-semibold uppercase tracking-widest text-[#10998C] whitespace-nowrap">
                {t.brandSubtitle}
              </div>
            </div>
          </button>

          {/* Desktop Nav */}
          <nav className="hidden md:flex items-center gap-6">
            {navLinks.map((link) => (
              <button
                key={link.id}
                onClick={() => scrollToSection(link.id)}
                className="text-sm font-medium text-slate-600 dark:text-slate-300 hover:text-[#10998C] dark:hover:text-[#10998C] transition-colors whitespace-nowrap shrink-0"
              >
                {link.label}
              </button>
            ))}
          </nav>

          {/* Actions */}
          <div className="flex items-center gap-2.5 shrink-0">
            <div className="hidden lg:block">
              <PWAInstallButton />
            </div>
            <button
              onClick={() => setDarkMode((d) => !d)}
              aria-label="Toggle dark mode"
              className="p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <button
              onClick={() => scrollToSection('scanner')}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-lg bg-[#10998C] hover:bg-[#0d8277] text-white px-4 py-2 text-sm font-semibold shadow-sm transition-colors whitespace-nowrap shrink-0"
            >
              <Search className="w-4 h-4" />
              {t.scanNowBtn}
            </button>

            <button
              onClick={() => setMobileMenuOpen((o) => !o)}
              aria-label="Toggle menu"
              className="md:hidden p-2 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {/* Mobile Menu */}
        {mobileMenuOpen && (
          <div className="md:hidden border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#10182D] px-4 py-3 space-y-1">
            {navLinks.map((link) => (
              <button
                key={link.id}
                onClick={() => scrollToSection(link.id)}
                className="block w-full text-left px-3 py-2.5 rounded-lg text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                {link.label}
              </button>
            ))}
            <button
              onClick={() => scrollToSection('scanner')}
              className="mt-2 w-full inline-flex items-center justify-center gap-2 rounded-lg bg-[#10998C] text-white px-4 py-2.5 text-sm font-semibold"
            >
              <Search className="w-4 h-4" /> {t.scanNowBtn}
            </button>
            <div className="pt-2">
              <PWAInstallButton compact />
            </div>
          </div>
        )}
      </header>

      {/* ================================================================= */}
      {/* 2. HERO SECTION                                                   */}
      {/* ================================================================= */}
      <section className="relative overflow-hidden py-14 sm:py-20 lg:py-24">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
            {/* Left Copy */}
            <div className="lg:col-span-7 space-y-6">
              <div className="inline-flex items-center gap-2 rounded-full bg-[#10998C]/10 border border-[#10998C]/25 px-3.5 py-1.5 text-xs font-semibold text-[#10998C]">
                <Shield className="w-3.5 h-3.5" />
                {t.heroBadge}
              </div>

              <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight leading-[1.1] text-[#10182D] dark:text-white text-balance">
                {t.heroTitleStart}<span className="text-[#10998C]">{t.heroTitleAccent}</span>{t.heroTitleEnd}
              </h1>

              <p className="text-base sm:text-lg text-slate-600 dark:text-slate-300 max-w-2xl leading-relaxed">
                {t.heroSubtitle}
              </p>

              <p className="text-sm font-semibold text-slate-500 dark:text-slate-400">
                {t.heroTagline}
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <button
                  onClick={() => scrollToSection('scanner')}
                  className="inline-flex items-center gap-2 rounded-xl bg-[#10998C] hover:bg-[#0d8277] text-white px-6 py-3.5 text-sm sm:text-base font-bold shadow-md hover:shadow-lg transition-all whitespace-nowrap"
                >
                  <ScanLine className="w-5 h-5" />
                  {t.heroPrimaryCta}
                </button>
                <button
                  onClick={() => scrollToSection('how-it-works')}
                  className="inline-flex items-center gap-2 rounded-xl bg-white dark:bg-[#10182D] hover:bg-slate-50 dark:hover:bg-slate-800 text-[#10182D] dark:text-white border border-slate-300 dark:border-slate-700 px-6 py-3.5 text-sm sm:text-base font-semibold transition-all whitespace-nowrap"
                >
                  {t.heroSecondaryCta}
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-3 gap-4 pt-6 border-t border-slate-200 dark:border-slate-800 max-w-lg">
                <div>
                  <div className="text-xl font-extrabold text-[#10182D] dark:text-white tabular-nums">AI + 5 Rules</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">ML link &amp; pattern engine</div>
                </div>
                <div>
                  <div className="text-xl font-extrabold text-[#10998C] tabular-nums">100% Local</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">No text uploaded</div>
                </div>
                <div>
                  <div className="text-xl font-extrabold text-[#10182D] dark:text-white">Zero Cost</div>
                  <div className="text-xs text-slate-500 dark:text-slate-400">Browser-based MVP</div>
                </div>
              </div>
            </div>

            {/* Right Animated X-Ray Scanner Illustration */}
            <div className="lg:col-span-5">
              <div className="relative mx-auto max-w-md rounded-2xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 shadow-xl p-6 overflow-hidden">
                {/* Sweeping X-Ray Teal Beam */}
                <div className="pointer-events-none absolute inset-x-0 top-0 h-1 bg-[#10998C] shadow-[0_0_24px_6px_rgba(16,153,140,0.45)] animate-xray-sweep z-20" />

                <div className="flex items-center justify-between mb-4">
                  <div className="text-sm font-bold text-[#10182D] dark:text-white">
                    Checkout <span className="font-normal text-slate-400">simulated</span>
                  </div>
                  <span className="text-[11px] font-bold px-2.5 py-1 rounded-full bg-red-100 text-[#DC2626] dark:bg-red-500/20 dark:text-red-300 flex items-center gap-1 tabular-nums">
                    <AlertTriangle className="w-3 h-3" /> HIGH RISK (35/100)
                  </span>
                </div>

                {/* Simulated Checkout Rows */}
                <div className="space-y-3 text-sm tabular-nums">
                  <div className="flex items-center justify-between rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 px-3 py-2 text-[#DC2626] dark:text-red-300 font-semibold">
                    <span className="flex items-center gap-1.5">
                      <Clock className="w-4 h-4" /> Only 1 left! 04:59
                    </span>
                    <span className="text-xs font-bold">-20</span>
                  </div>

                  <div className="flex items-center justify-between px-3 py-1.5 text-slate-700 dark:text-slate-300">
                    <span>Item</span>
                    <span className="font-semibold">₹499</span>
                  </div>

                  <div className="flex items-center justify-between rounded-lg bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 px-3 py-2 text-[#DC2626] dark:text-red-300 font-medium">
                    <span>Handling + surge fee</span>
                    <span className="font-bold">
                      ₹68 <span className="text-xs opacity-80">(-25)</span>
                    </span>
                  </div>

                  <div className="flex items-center justify-between rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 px-3 py-2 text-[#E99A22] dark:text-amber-300 font-medium">
                    <span className="flex items-center gap-2">
                      <CheckSquare className="w-4 h-4" /> Paid warranty
                    </span>
                    <span className="font-bold">
                      ₹99 <span className="text-xs opacity-80">(-20)</span>
                    </span>
                  </div>

                  <div className="pt-2">
                    <div className="w-full rounded-xl bg-[#10998C] text-white font-bold text-center py-3 shadow-sm">
                      Pay ₹666
                    </div>
                    <div className="text-center text-xs text-slate-400 underline mt-2.5">
                      No, I like taking risks
                    </div>
                  </div>
                </div>

                <div className="mt-4 pt-3 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between text-[11px] text-slate-500">
                  <span>Illustrative X-Ray scan</span>
                  <button
                    onClick={() => handleSampleClick(SAMPLE_INPUTS[0])}
                    className="text-[#10998C] font-semibold hover:underline"
                  >
                    Try this example →
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ================================================================= */}
      {/* 3. MAIN X-RAY SCANNER DASHBOARD                                   */}
      {/* ================================================================= */}
      <section id="scanner" ref={scannerRef} className="py-16 bg-white dark:bg-[#10182D] border-y border-slate-200 dark:border-slate-800">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto mb-10">
            <span className="text-xs font-bold uppercase tracking-widest text-[#10998C]">
              {t.scannerBadge}
            </span>
            <h2 className="text-3xl sm:text-4xl font-extrabold mt-2 text-[#10182D] dark:text-white">
              {t.scannerTitle}
            </h2>
            <p className="text-sm sm:text-base text-slate-600 dark:text-slate-300 mt-2">
              {t.scannerDesc}
            </p>
          </div>

          <div className="rounded-2xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-5 sm:p-8 shadow-sm">
            {/* Input Mode Tabs */}
            <div className="flex flex-wrap gap-2 mb-5">
              {(
                [
                  { id: 'text', label: t.tabText, icon: FileText },
                  { id: 'message', label: t.tabMessage, icon: MessageSquareWarning },
                  { id: 'url', label: t.tabUrl, icon: Globe }
                ] as const
              ).map((tab) => {
                const Icon = tab.icon;
                const active = inputMode === tab.id;
                return (
                  <button
                    key={tab.id}
                    onClick={() => {
                      setInputMode(tab.id);
                      setUrlError('');
                    }}
                    className={`inline-flex items-center gap-2 px-4 py-2.5 rounded-xl text-sm font-semibold transition-all border whitespace-nowrap ${
                      active
                        ? 'bg-[#10182D] text-white border-[#10182D] dark:bg-[#10998C] dark:border-[#10998C] shadow-sm'
                        : 'bg-white dark:bg-[#10182D] text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:border-[#10998C]'
                    }`}
                  >
                    <Icon className="w-4 h-4" />
                    {tab.label}
                  </button>
                );
              })}
            </div>

            {/* Large Textarea */}
            <textarea
              rows={inputMode === 'url' ? 2 : 5}
              value={inputText}
              onChange={(e) => {
                setInputText(e.target.value);
                if (urlError) setUrlError('');
              }}
              onKeyDown={(e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                  handleScan();
                }
              }}
              placeholder={inputPlaceholder}
              className={`w-full rounded-xl bg-white dark:bg-[#10182D] border focus:ring-2 outline-none p-4 text-sm sm:text-base text-[#10182D] dark:text-slate-100 placeholder:text-slate-400 resize-y transition-all ${
                urlError
                  ? 'border-red-400 focus:border-red-500 focus:ring-red-500/20'
                  : 'border-slate-300 dark:border-slate-700 focus:border-[#10998C] focus:ring-[#10998C]/20'
              }`}
            />

            {/* Inline URL Validation Error */}
            {urlError && (
              <div
                role="alert"
                className="mt-3 rounded-xl bg-red-50 dark:bg-red-500/10 border border-red-200 dark:border-red-500/30 px-4 py-3 text-xs sm:text-sm text-red-700 dark:text-red-300 flex items-start gap-2.5"
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{urlError}</span>
              </div>
            )}

            {/* Sample Buttons & Action Bar */}
            <div className="mt-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-semibold text-slate-500 mr-1">{t.trySample}</span>
                {(inputMode === 'url' ? URL_SAMPLE_INPUTS : SAMPLE_INPUTS).map((s) => (
                  <button
                    key={s.label}
                    onClick={() => handleSampleClick(s)}
                    className="text-xs font-semibold px-3 py-1.5 rounded-lg bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 hover:border-[#10998C] hover:text-[#10998C] transition-colors whitespace-nowrap"
                  >
                    {s.label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2.5 shrink-0">
                {inputText && (
                  <button
                    onClick={() => {
                      setInputText('');
                      setScanResult(null);
                      setUrlResult(null);
                      setUrlError('');
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-3 rounded-xl text-sm font-semibold text-slate-600 dark:text-slate-300 border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    <RotateCcw className="w-4 h-4" />
                    {t.clearBtn}
                  </button>
                )}
                <button
                  onClick={() => handleScan()}
                  className="inline-flex items-center justify-center gap-2 px-7 py-3 rounded-xl bg-[#10998C] hover:bg-[#0d8277] text-white text-sm sm:text-base font-extrabold tracking-wide shadow-md hover:shadow-lg transition-all whitespace-nowrap"
                >
                  <ScanLine className="w-5 h-5" />
                  {t.scanNowUpper}
                </button>
              </div>
            </div>
          </div>

          {/* ============================================================= */}
          {/* 4. SCAN RESULT DASHBOARD (URL AI or Dark-Pattern Text)        */}
          {/* ============================================================= */}
          {urlResult && (
            <div ref={resultRef}>
              <UrlResultDashboard
                result={urlResult}
                onCopy={handleCopyReport}
                onDownload={handleDownloadReport}
                onReset={() => {
                  setInputText('');
                  setUrlResult(null);
                  setUrlError('');
                  scrollToSection('scanner');
                }}
                copied={copied}
              />
            </div>
          )}

          {scanResult && (
            <div
              ref={resultRef}
              className="mt-10 rounded-2xl bg-[#F7F9FC] dark:bg-[#0B1120] border-2 border-[#10998C]/30 p-6 sm:p-8 shadow-lg"
            >
              <div className="flex flex-wrap items-center justify-between gap-4 pb-6 border-b border-slate-200 dark:border-slate-800">
                <div>
                  <h3 className="text-xl sm:text-2xl font-extrabold text-[#10182D] dark:text-white">
                    Scan Result Dashboard
                  </h3>
                  <p className="text-xs text-slate-500 mt-1 tabular-nums">
                    Scanned locally at {new Date(scanResult.timestamp).toLocaleTimeString()} · Starts at 100 pts · Total deducted: -{scanResult.totalDeduction} pts
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    onClick={handleCopyReport}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 text-xs font-semibold hover:border-[#10998C] whitespace-nowrap"
                  >
                    {copied ? <Check className="w-4 h-4 text-[#16A34A]" /> : <Copy className="w-4 h-4" />}
                    {copied ? 'Copied' : 'Copy Report'}
                  </button>
                  <button
                    onClick={handleDownloadReport}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 text-xs font-semibold hover:border-[#10998C] whitespace-nowrap"
                  >
                    <Download className="w-4 h-4" />
                    Download (.txt)
                  </button>
                  <button
                    onClick={() => {
                      setInputText('');
                      setScanResult(null);
                      scrollToSection('scanner');
                    }}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#10998C] text-white text-xs font-semibold hover:bg-[#0d8277] whitespace-nowrap"
                  >
                    <Search className="w-4 h-4" />
                    Scan Another Offer
                  </button>
                </div>
              </div>

              {/* Gauge + Highlighted Text */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 py-6">
                <div className="lg:col-span-5 flex items-center justify-center bg-white dark:bg-[#10182D] rounded-2xl border border-slate-200 dark:border-slate-800 p-6">
                  <RiskGauge
                    score={scanResult.score}
                    riskLevel={scanResult.riskLevel}
                    riskColor={scanResult.riskColor}
                  />
                </div>

                <div className="lg:col-span-7 flex flex-col gap-4">
                  <div className="bg-white dark:bg-[#10182D] rounded-2xl border border-slate-200 dark:border-slate-800 p-5 flex-1">
                    <div className="flex items-center justify-between mb-3">
                      <span className="text-xs font-bold uppercase tracking-wider text-slate-500">
                        Analyzed Text (Hover highlighted phrases)
                      </span>
                      <span className="text-xs font-semibold text-[#10998C] tabular-nums">
                        {scanResult.detectedCategories.length} pattern{scanResult.detectedCategories.length === 1 ? '' : 's'} flagged
                      </span>
                    </div>
                    <HighlightedText text={scanResult.inputText} highlights={scanResult.highlights} />
                  </div>

                  {/* Mandatory Honest Disclaimer */}
                  <div className="rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 p-4 flex items-start gap-3 text-xs text-amber-900 dark:text-amber-200">
                    <Info className="w-4 h-4 shrink-0 mt-0.5 text-[#E99A22]" />
                    <p>
                      <strong>Important Disclaimer:</strong> X-RAY provides warning signals based on local rules, not a guarantee of safety. Always verify the seller, URL, and final payment amount independently.
                    </p>
                  </div>
                </div>
              </div>

              {/* Breakdown of Detected Categories */}
              <div className="mt-2">
                <h4 className="text-sm font-bold uppercase tracking-wider text-slate-500 mb-3">
                  Rule Breakdown &amp; Recommendations
                </h4>

                {scanResult.detectedCategories.length === 0 ? (
                  <div className="rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 p-6 text-center">
                    <ShieldCheck className="w-10 h-10 text-[#16A34A] mx-auto mb-2" />
                    <p className="font-bold text-[#16A34A]">No dark patterns detected by current local rules.</p>
                    <p className="text-xs text-slate-600 dark:text-slate-300 mt-1">
                      A high score does not guarantee a website is completely safe. Always verify the seller, domain, and final payable amount.
                    </p>
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    {scanResult.detectedCategories.map((cat) => (
                      <div
                        key={cat.id}
                        className="rounded-xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-800 p-5 shadow-sm"
                      >
                        <div className="flex items-start justify-between gap-2">
                          <h5 className="font-bold text-[#10182D] dark:text-white">{cat.name}</h5>
                          <span
                            className={`text-xs font-extrabold px-2.5 py-1 rounded-full tabular-nums whitespace-nowrap ${
                              cat.severity === 'danger'
                                ? 'bg-red-100 text-[#DC2626] dark:bg-red-500/20 dark:text-red-300'
                                : 'bg-amber-100 text-[#E99A22] dark:bg-amber-500/20 dark:text-amber-300'
                            }`}
                          >
                            -{cat.points} pts
                          </span>
                        </div>

                        <div className="flex flex-wrap gap-1.5 mt-2.5">
                          {cat.matches.map((m, i) => (
                            <span
                              key={i}
                              className="text-[11px] font-semibold px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700"
                            >
                              &ldquo;{m.phrase}&rdquo;
                            </span>
                          ))}
                        </div>

                        <p className="text-xs text-slate-600 dark:text-slate-300 mt-3 leading-relaxed">
                          {cat.description}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5 italic">
                          Hinglish: {cat.hinglish}
                        </p>
                        <div className="mt-3 pt-2.5 border-t border-slate-100 dark:border-slate-800 text-xs font-medium text-[#10998C]">
                          Suggested Action: {cat.recommendation}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ============================================================= */}
          {/* 5. LOCAL SCAN HISTORY PANEL                                   */}
          {/* ============================================================= */}
          {(history.length > 0 || urlHistory.length > 0) && (
            <div className="mt-10 rounded-2xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-5 sm:p-6">
              <div className="flex items-center justify-between mb-4">
                <div className="flex items-center gap-2">
                  <History className="w-4 h-4 text-[#10998C]" />
                  <h4 className="text-sm font-bold text-[#10182D] dark:text-white tabular-nums">
                    Local Scan History ({history.length + urlHistory.length})
                  </h4>
                </div>
                <button
                  onClick={() => {
                    setHistory([]);
                    setUrlHistory([]);
                    showToast('Local scan history cleared.');
                  }}
                  className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#DC2626] hover:underline"
                >
                  <Trash2 className="w-3.5 h-3.5" /> Clear History
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {[
                  ...urlHistory.map((u) => ({ kind: 'url' as const, ts: u.timestamp, item: u })),
                  ...history.map((h) => ({ kind: 'text' as const, ts: h.timestamp, item: h }))
                ]
                  .sort((a, b) => (a.ts < b.ts ? 1 : -1))
                  .slice(0, 18)
                  .map((entry) =>
                    entry.kind === 'url' ? (
                      <button
                        key={`url-${entry.item.id}`}
                        onClick={() => {
                          setInputText(entry.item.enteredUrl);
                          setInputMode('url');
                          setUrlError('');
                          setScanResult(null);
                          setUrlResult(entry.item);
                          setTimeout(() => {
                            resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                          }, 50);
                        }}
                        className="text-left rounded-xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 hover:border-[#10998C] p-3.5 transition-all"
                      >
                        <div className="flex items-center justify-between gap-2 mb-1.5 tabular-nums">
                          <span
                            className="text-[10px] font-bold px-2 py-0.5 rounded-full text-white whitespace-nowrap"
                            style={{
                              backgroundColor:
                                entry.item.accessDecision === 'ALLOWED'
                                  ? '#16A34A'
                                  : entry.item.blockReason === 'security_threat'
                                    ? '#DC2626'
                                    : '#E99A22',
                            }}
                          >
                            {entry.item.accessDecision === 'ALLOWED'
                              ? `ALLOWED · ${entry.item.riskPercentage}%`
                              : entry.item.blockReason === 'security_threat'
                                ? `BLOCKED · ${entry.item.riskPercentage}%`
                                : 'POLICY BLOCKED · 100%'}
                          </span>
                          <span className="text-[10px] text-slate-400">
                            {new Date(entry.item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                          </span>
                        </div>
                        <div className="text-[10px] font-bold uppercase tracking-wider text-[#10998C] mb-0.5">
                          URL · {entry.item.category}
                        </div>
                        <p className="text-xs font-mono text-slate-600 dark:text-slate-300 truncate">
                          {entry.item.enteredUrl}
                        </p>
                      </button>
                    ) : (
                      <button
                        key={`text-${entry.item.id}`}
                        onClick={() => {
                          setInputText(entry.item.inputText);
                          setInputMode(entry.item.mode);
                          setUrlError('');
                          setUrlResult(null);
                          setScanResult(entry.item);
                          setTimeout(() => {
                            resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                          }, 50);
                        }}
                        className="text-left rounded-xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 hover:border-[#10998C] p-3.5 transition-all"
                      >
                        <div className="flex items-center justify-between gap-2 mb-1.5 tabular-nums">
                          <span
                            className="text-[10px] font-bold px-2 py-0.5 rounded-full text-white whitespace-nowrap"
                            style={{ backgroundColor: entry.item.riskColor }}
                          >
                            {entry.item.riskLevel} · {entry.item.score}/100
                          </span>
                          <span className="text-[10px] text-slate-400">
                            {new Date(entry.item.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                          </span>
                        </div>
                        <p className="text-xs text-slate-600 dark:text-slate-300 line-clamp-2">
                          {entry.item.inputText}
                        </p>
                      </button>
                    )
                  )}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* ================================================================= */}
      {/* 6. SIX DARK PATTERN EDUCATION CARDS                               */}
      {/* ================================================================= */}
      <section id="patterns" className="py-16 lg:py-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto mb-12">
            <span className="text-xs font-bold uppercase tracking-widest text-[#10998C]">
              Know The Tricks
            </span>
            <h2 className="text-3xl sm:text-4xl font-extrabold mt-2 text-[#10182D] dark:text-white">
              Six Ways a Checkout Can Trick You
            </h2>
            <p className="text-sm sm:text-base text-slate-600 dark:text-slate-300 mt-2">
              Online shopping can hide more than the price. Learn to spot these patterns in English and Hinglish.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
            {EDUCATION_CARDS.map((card) => {
              const Icon = card.icon;
              return (
                <div
                  key={card.id}
                  className="rounded-2xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-800 p-6 shadow-sm hover:shadow-md hover:-translate-y-0.5 transition-all"
                >
                  <div className="flex items-center justify-between mb-4">
                    <div className={`w-11 h-11 rounded-xl border flex items-center justify-center ${card.color}`}>
                      <Icon className="w-5 h-5" />
                    </div>
                    <span className="text-xs font-bold px-2.5 py-1 rounded-full bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 tabular-nums">
                      {card.deduction}
                    </span>
                  </div>
                  <h3 className="text-lg font-bold text-[#10182D] dark:text-white">{card.title}</h3>
                  <div className="mt-2 text-xs font-semibold px-2.5 py-1.5 rounded-lg bg-[#F7F9FC] dark:bg-[#0B1120] text-slate-700 dark:text-slate-300 border border-slate-200/80 dark:border-slate-800">
                    Example: {card.example}
                  </div>
                  <p className="mt-3 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                    {card.english}
                  </p>
                  <p className="mt-2.5 pt-2.5 border-t border-slate-100 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                    <strong className="text-[#10998C]">Hinglish:</strong> {card.hinglish}
                  </p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* ================================================================= */}
      {/* 7. HOW IT WORKS + COMPARISON TABLE                                */}
      {/* ================================================================= */}
      <section id="how-it-works" className="py-16 bg-white dark:bg-[#10182D] border-y border-slate-200 dark:border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto mb-12">
            <span className="text-xs font-bold uppercase tracking-widest text-[#10998C]">
              Read. Check. Warn.
            </span>
            <h2 className="text-3xl sm:text-4xl font-extrabold mt-2 text-[#10182D] dark:text-white">
              How X-RAY Works
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-14">
            {[
              {
                step: '01',
                title: 'READ',
                desc: 'User pastes checkout text, a suspicious message, or a link into the scanner dashboard.'
              },
              {
                step: '02',
                title: 'CHECK',
                desc: 'The rule engine compares wording, fee labels, link patterns, and pre-selected extras locally.'
              },
              {
                step: '03',
                title: 'WARN',
                desc: 'X-RAY displays a score out of 100, explains every detected signal, and prompts a final amount review.'
              }
            ].map((s) => (
              <div
                key={s.step}
                className="rounded-2xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-6"
              >
                <div className="text-3xl font-extrabold text-[#10998C]/40 tabular-nums">{s.step}</div>
                <h3 className="text-xl font-extrabold mt-2 text-[#10182D] dark:text-white">{s.title}</h3>
                <p className="text-sm text-slate-600 dark:text-slate-300 mt-2 leading-relaxed">{s.desc}</p>
              </div>
            ))}
          </div>

          {/* Tool Comparison Table */}
          <div className="max-w-3xl mx-auto rounded-2xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-[#F7F9FC] dark:bg-[#0B1120]">
            <div className="px-6 py-4 bg-[#10182D] text-white font-bold text-sm">
              Where X-RAY Focuses
            </div>
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-100 dark:bg-slate-800/60 text-slate-600 dark:text-slate-300">
                <tr>
                  <th className="px-6 py-3 font-semibold">Tool</th>
                  <th className="px-6 py-3 font-semibold">Primary Focus</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                <tr>
                  <td className="px-6 py-3.5 font-medium">Keepa</td>
                  <td className="px-6 py-3.5 text-slate-600 dark:text-slate-300">Price tracking</td>
                </tr>
                <tr>
                  <td className="px-6 py-3.5 font-medium">Honey</td>
                  <td className="px-6 py-3.5 text-slate-600 dark:text-slate-300">Coupons and deals</td>
                </tr>
                <tr className="bg-[#10998C]/10">
                  <td className="px-6 py-3.5 font-bold text-[#10998C]">X-RAY (proposed)</td>
                  <td className="px-6 py-3.5 font-semibold text-[#10182D] dark:text-white">
                    Checkout tricks and suspicious offers
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* ================================================================= */}
      {/* 8. PRIVACY & SECURITY + CCPA REFERENCE                            */}
      {/* ================================================================= */}
      <section id="privacy" className="py-16 lg:py-20">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-center">
            <div className="lg:col-span-5">
              <span className="text-xs font-bold uppercase tracking-widest text-[#10998C]">
                Lightweight &amp; Honest
              </span>
              <h2 className="text-3xl font-extrabold mt-2 text-[#10182D] dark:text-white">
                Privacy-First &amp; Transparent Limits
              </h2>
              <p className="text-sm text-slate-600 dark:text-slate-300 mt-3 leading-relaxed">
                Built on a zero-cost, browser-first architecture. Basic checks stay in your browser with no external upload of pasted text by default.
              </p>

              <div className="mt-6 rounded-xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-800 p-4 text-xs text-slate-600 dark:text-slate-300">
                <div className="font-bold text-[#10182D] dark:text-white mb-1 flex items-center gap-1.5">
                  <BookOpen className="w-4 h-4 text-[#10998C]" /> Policy Basis (CCPA 2023)
                </div>
                Grounded in the <em>Guidelines for Prevention and Regulation of Dark Patterns, 2023</em> issued by the Central Consumer Protection Authority (Dept. of Consumer Affairs), covering patterns like false urgency, drip pricing, basket sneaking, and confirm shaming.
              </div>
            </div>

            <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-4">
              {[
                { icon: Lock, title: 'Local Execution', desc: 'All text checks run locally in your browser using JavaScript rule matching.' },
                { icon: EyeOff, title: 'No Data Upload', desc: 'Your pasted offers, receipts, and messages are never sent to any external server.' },
                { icon: Cpu, title: 'Zero Paid Server', desc: 'No subscription or paid API required for the core local checking prototype.' },
                { icon: AlertTriangle, title: 'Honest Limitations', desc: 'Scam wording changes constantly. No score guarantees safety—always verify independently.' }
              ].map((item) => {
                const Icon = item.icon;
                return (
                  <div
                    key={item.title}
                    className="rounded-2xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-800 p-5 shadow-sm"
                  >
                    <Icon className="w-5 h-5 text-[#10998C] mb-3" />
                    <h3 className="font-bold text-sm text-[#10182D] dark:text-white">{item.title}</h3>
                    <p className="text-xs text-slate-600 dark:text-slate-300 mt-1.5 leading-relaxed">{item.desc}</p>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      {/* ================================================================= */}
      {/* 9. FUTURE ROADMAP (PLANNED FEATURES)                              */}
      {/* ================================================================= */}
      <section id="roadmap" className="py-16 bg-white dark:bg-[#10182D] border-y border-slate-200 dark:border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="text-center max-w-2xl mx-auto mb-10">
            <span className="text-xs font-bold uppercase tracking-widest text-[#10998C]">
              Future Scope
            </span>
            <h2 className="text-3xl font-extrabold mt-2 text-[#10182D] dark:text-white">
              Planned Development Roadmap
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-300 mt-2">
              These capabilities are planned for future iterations and are not yet implemented in this MVP prototype.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
            {[
              { icon: QrCode, title: 'UPI QR Checks', desc: 'Inspect payment QR details before confirming UPI transfers.' },
              { icon: Layers, title: 'Multi-Browser Support', desc: 'Planned Chrome Add-On and extensions for other browsers.' },
              { icon: Languages, title: 'Regional Indian Languages', desc: 'Expand detection beyond English & Hinglish to regional scripts.' },
              { icon: ShieldCheck, title: 'Verified Rule Library', desc: 'Community-tested and regularly reviewed dark-pattern rule sets.' }
            ].map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.title}
                  className="rounded-2xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-dashed border-slate-300 dark:border-slate-700 p-5"
                >
                  <div className="flex items-center justify-between mb-3">
                    <Icon className="w-5 h-5 text-[#10998C]" />
                    <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded-full bg-amber-100 text-[#E99A22] dark:bg-amber-500/20 dark:text-amber-300">
                      PLANNED
                    </span>
                  </div>
                  <h3 className="font-bold text-sm text-[#10182D] dark:text-white">{item.title}</h3>
                  <p className="text-xs text-slate-600 dark:text-slate-300 mt-1.5 leading-relaxed">{item.desc}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* Language & Feedback Section */}
      <FeedbackLanguageSection
        language={language}
        onLanguageChange={handleLanguageChange}
        t={t}
        onToast={showToast}
      />

      {/* Install App Banner */}
      <PWAInstallBanner />

      {/* Footer */}
      <footer className="bg-[#10182D] text-slate-400 py-8 border-t border-slate-800">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs">
          <div>
            <span className="font-bold text-white">X-RAY</span> · Dark-Pattern &amp; Fake-Offer X-Ray Scanner
          </div>
          <div className="text-center sm:text-right">
            {t.footerDisclaimer}
          </div>
        </div>
      </footer>
    </div>
  );
}
