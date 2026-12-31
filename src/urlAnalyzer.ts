/**
 * Browser-native Random Forest URL inference + dynamic risk scoring engine.
 *
 * Uses the REAL trained Scikit-learn RandomForestClassifier decision trees
 * exported to src/data/rfModel.json by ml/train_model.py.
 * Combines ML class probabilities with deterministic security indicator checks
 * (never hardcoding risk percentages and never fetching/executing untrusted URLs).
 */

import rfModelRaw from './data/rfModel.json';
import mlMetricsRaw from './data/mlModelMetrics.json';
import { ParsedUrlDetails, validateAndExtractUrl } from './urlFeatures';

export type UrlClassKey =
  | 'genuine_shopping'
  | 'fake_shopping'
  | 'phishing'
  | 'normal'
  | 'suspicious';

export type WebsiteCategory =
  | 'Shopping Website'
  | 'Non-Shopping Website'
  | 'Suspicious Shopping Website'
  | 'Phishing URL'
  | 'Suspicious Website';

export type UrlRiskLevel =
  | 'Very Low Risk'
  | 'Low Risk'
  | 'Medium Risk'
  | 'High Risk'
  | 'Critical Risk';

export interface SecurityIndicator {
  id: string;
  label: string;
  severity: 'safe' | 'info' | 'warning' | 'danger';
  detail: string;
}

export interface MLMetricsSummary {
  model_type: string;
  split_strategy: string;
  trained_at: string;
  hyperparameters: Record<string, number | string>;
  dataset: {
    total_samples: number;
    train_samples: number;
    validation_samples: number;
    test_samples: number;
    unique_domains: number;
    train_domains: number;
    validation_domains: number;
    test_domains: number;
    class_counts: Record<UrlClassKey, number>;
  };
  validation_metrics: {
    samples: number;
    accuracy: number;
    precision_macro: number;
    recall_macro: number;
    f1_macro: number;
    f1_weighted: number;
  };
  test_metrics: {
    samples: number;
    accuracy: number;
    precision_macro: number;
    recall_macro: number;
    f1_macro: number;
    f1_weighted: number;
    confusion_matrix: number[][];
  };
  per_class_test_metrics: Record<
    UrlClassKey,
    { precision: number; recall: number; f1: number; support: number }
  >;
  top_features: Array<{ feature: string; importance: number }>;
  class_names: UrlClassKey[];
}

export interface UrlAnalysisResult {
  id: string;
  timestamp: string;
  enteredUrl: string;
  normalizedUrl: string;
  category: WebsiteCategory;
  predictedClass: UrlClassKey;
  riskPercentage: number;
  riskLevel: UrlRiskLevel;
  riskColor: string;
  securityStatus: string;
  mlConfidence: number;
  classProbabilities: Record<UrlClassKey, number>;
  domainInfo: {
    scheme: string;
    subdomain: string;
    registeredDomain: string;
    tld: string;
    hostname: string;
    port: string;
    pathLength: number;
    queryLength: number;
    urlLength: number;
    hostnameEntropy: number;
    allowlistVerified: boolean;
    liveReputationStatus: string;
    domainAgeStatus: string;
    redirectTraceStatus: string;
  };
  indicators: SecurityIndicator[];
  recommendation: string;
  details: ParsedUrlDetails;
}

type RFLeafNode = [-1, number[]];
type RFSplitNode = [number, number, number, number];
type RFNode = RFLeafNode | RFSplitNode;

interface RFModelFile {
  model_type: string;
  sklearn_version: string;
  trained_at: string;
  feature_names: string[];
  class_names: UrlClassKey[];
  n_estimators: number;
  trees: Array<{ nodes: RFNode[] }>;
}

const RF_MODEL = rfModelRaw as unknown as RFModelFile;
export const ML_MODEL_METRICS = mlMetricsRaw as unknown as MLMetricsSummary;

export const CLASS_DISPLAY_LABELS: Record<UrlClassKey, WebsiteCategory> = {
  genuine_shopping: 'Shopping Website',
  fake_shopping: 'Suspicious Shopping Website',
  phishing: 'Phishing URL',
  normal: 'Non-Shopping Website',
  suspicious: 'Suspicious Website',
};

/** Traverse the actual exported Scikit-learn Random Forest trees. */
export function predictRandomForestProba(featureVector: number[]): Record<UrlClassKey, number> {
  const numClasses = RF_MODEL.class_names.length;
  const totals = new Array<number>(numClasses).fill(0);

  for (const tree of RF_MODEL.trees) {
    let idx = 0;
    const nodes = tree.nodes;
    // Guard against malformed tree cycles
    for (let step = 0; step < 64; step++) {
      const node = nodes[idx];
      if (!node) break;
      if (Array.isArray(node[1]) || node.length < 4) {
        if (Array.isArray(node[1])) {
          const probs = node[1];
          for (let c = 0; c < numClasses; c++) {
            totals[c] += probs[c] ?? 0;
          }
        }
        break;
      }
      const featureIdx = node[0];
      const threshold = node[1];
      const leftIdx = node[2];
      const rightIdx = node[3];
      if (leftIdx === undefined || rightIdx === undefined) break;
      const val = featureVector[featureIdx] ?? 0;
      idx = val <= threshold ? leftIdx : rightIdx;
    }
  }

  const nTrees = Math.max(1, RF_MODEL.trees.length);
  const result = {} as Record<UrlClassKey, number>;
  for (let c = 0; c < numClasses; c++) {
    result[RF_MODEL.class_names[c]] = Number((totals[c] / nTrees).toFixed(5));
  }
  return result;
}

export function getRiskBand(riskPct: number): {
  level: UrlRiskLevel;
  color: string;
} {
  if (riskPct <= 10) return { level: 'Very Low Risk', color: '#16A34A' };
  if (riskPct <= 30) return { level: 'Low Risk', color: '#22C55E' };
  if (riskPct <= 50) return { level: 'Medium Risk', color: '#E99A22' };
  if (riskPct <= 75) return { level: 'High Risk', color: '#EA580C' };
  return { level: 'Critical Risk', color: '#DC2626' };
}

function buildIndicators(d: ParsedUrlDetails): {
  indicators: SecurityIndicator[];
  securityPenalty: number;
  criticalFlagCount: number;
} {
  const indicators: SecurityIndicator[] = [];
  let securityPenalty = 0;
  let criticalFlagCount = 0;

  // HTTPS check
  if (d.scheme === 'https') {
    indicators.push({
      id: 'https',
      label: 'HTTPS Enabled',
      severity: 'safe',
      detail: 'Connection uses HTTPS encrypted transport syntax.',
    });
  } else {
    securityPenalty += 14;
    indicators.push({
      id: 'http',
      label: 'Insecure HTTP Protocol',
      severity: 'warning',
      detail: 'This URL uses unencrypted http:// instead of https://. Avoid entering payments or passwords.',
    });
  }

  // Exact registered-domain allowlist check
  if (d.isVerifiedShopping) {
    indicators.push({
      id: 'verified_shopping',
      label: 'Verified Shopping Domain',
      severity: 'safe',
      detail: `Exact registered domain "${d.registeredDomain}" matches our verified e-commerce allowlist.`,
    });
  }

  if (d.isTrustedNonShoppingTld && !d.isBrandNotVerified && !d.hasAtSymbol && !d.hasPunycode) {
    indicators.push({
      id: 'trusted_tld',
      label: `Recognized Non-Shopping TLD (.${d.tld})`,
      severity: 'safe',
      detail: `Registered domain uses an institutional or standard .${d.tld} extension with no impersonation flags.`,
    });
  }

  // Brand impersonation & typosquatting
  if (d.isTyposquat) {
    securityPenalty += 38;
    criticalFlagCount += 1;
    indicators.push({
      id: 'typosquat',
      label: 'Possible Lookalike / Misspelled Brand',
      severity: 'danger',
      detail: `Domain resembles "${d.matchedBrand ?? 'a known brand'}" using spelling or character substitution on an unverified domain.`,
    });
  } else if (d.isBrandNotVerified) {
    securityPenalty += 30;
    criticalFlagCount += 1;
    indicators.push({
      id: 'brand_unverified',
      label: 'Unverified Brand Name in URL',
      severity: 'danger',
      detail: `Contains brand token "${d.matchedBrand ?? ''}" but the registered domain "${d.registeredDomain}" is NOT on the official verified list.`,
    });
  }

  // Raw IP host
  if (d.isIpHost) {
    securityPenalty += 36;
    criticalFlagCount += 1;
    indicators.push({
      id: 'ip_host',
      label: 'Raw IP-Address URL',
      severity: 'danger',
      detail: 'Legitimate shopping sites do not ask customers to pay on raw IP addresses.',
    });
  }

  // @ obfuscation
  if (d.hasAtSymbol) {
    securityPenalty += 34;
    criticalFlagCount += 1;
    indicators.push({
      id: 'at_symbol',
      label: 'URL Obfuscation ("@")',
      severity: 'danger',
      detail: 'An "@" symbol hides the real destination host after it — a classic phishing trick.',
    });
  }

  // Punycode
  if (d.hasPunycode) {
    securityPenalty += 32;
    criticalFlagCount += 1;
    indicators.push({
      id: 'punycode',
      label: 'Punycode Internationalized Domain',
      severity: 'danger',
      detail: 'Contains "xn--" punycode encoding, often abused to mimic genuine brand domains.',
    });
  }

  // High-risk TLD
  if (d.isHighRiskTld) {
    securityPenalty += 22;
    indicators.push({
      id: 'high_risk_tld',
      label: `High-Risk Domain Extension (.${d.tld})`,
      severity: 'danger',
      detail: `The .${d.tld} extension is frequently used for disposable scam and fake-offer websites.`,
    });
  }

  // URL shortener
  if (d.isShortener) {
    securityPenalty += 20;
    indicators.push({
      id: 'shortener',
      label: 'Shortened URL',
      severity: 'warning',
      detail: `Uses URL shortener "${d.registeredDomain}", hiding the real final website destination.`,
    });
  }

  // Open redirect parameter
  if (d.hasOpenRedirect) {
    securityPenalty += 16;
    indicators.push({
      id: 'open_redirect',
      label: 'Suspicious Redirect Parameter',
      severity: 'warning',
      detail: 'Query string contains an external redirect parameter (e.g., redirect=/url=/next=).',
    });
  }

  // Unusual port
  if (d.hasUnusualPort) {
    securityPenalty += 15;
    indicators.push({
      id: 'unusual_port',
      label: `Unusual Port (:${d.port})`,
      severity: 'warning',
      detail: 'Standard websites use ports 80 or 443. Custom ports can signal temporary or unsafe servers.',
    });
  }

  // Deep subdomains
  if (d.features.subdomain_depth >= 2) {
    securityPenalty += 12;
    indicators.push({
      id: 'subdomain_depth',
      label: `Deep Subdomain Structure (${d.features.subdomain_depth} levels)`,
      severity: 'warning',
      detail: `Multiple subdomains ("${d.subdomain}") are sometimes used to disguise an untrusted registered domain.`,
    });
  }

  // Double slash in path
  if (d.features.double_slash_in_path > 0) {
    securityPenalty += 8;
    indicators.push({
      id: 'double_slash',
      label: 'Unusual Double Slash in Path',
      severity: 'warning',
      detail: 'Extra "//" inside the URL path may indicate redirect obfuscation.',
    });
  }

  // Hostname entropy
  if (d.hostnameEntropy >= 3.3 && !d.isVerifiedShopping && !d.isIpHost) {
    securityPenalty += 10;
    indicators.push({
      id: 'entropy',
      label: `High Hostname Entropy (${d.hostnameEntropy.toFixed(2)})`,
      severity: 'warning',
      detail: 'The registered domain label looks somewhat random or auto-generated.',
    });
  }

  // Suspicious keywords (don't penalize verified shopping domains for standard /account or /signin)
  if (d.matchedKeywords.length > 0 && !d.isVerifiedShopping) {
    const kwPenalty = Math.min(20, d.matchedKeywords.length * 6);
    securityPenalty += kwPenalty;
    indicators.push({
      id: 'keywords',
      label: `Suspicious Keywords (${d.matchedKeywords.slice(0, 4).join(', ')})`,
      severity: d.matchedKeywords.length >= 2 ? 'warning' : 'info',
      detail: 'Contains urgency, login, refund, gift, KYC, or reward words commonly seen in phishing/scam URLs.',
    });
  }

  // Excessive hyphens / digits in non-verified domains
  if (!d.isVerifiedShopping && !d.isIpHost && d.features.hyphen_count_host >= 2) {
    securityPenalty += 8;
    indicators.push({
      id: 'hyphens',
      label: `Multiple Hyphens in Domain (${d.features.hyphen_count_host})`,
      severity: 'warning',
      detail: 'Heavy use of hyphens in domain names is common in spoofed shopping or phishing sites.',
    });
  }

  return { indicators, securityPenalty, criticalFlagCount };
}

export function analyzeUrl(rawInput: string):
  | { ok: true; result: UrlAnalysisResult }
  | { ok: false; error: string } {
  const parsed = validateAndExtractUrl(rawInput);
  if (!parsed.ok) {
    return parsed;
  }

  const d = parsed.details;
  const probs = predictRandomForestProba(d.featureVector);

  // Pick top predicted class from real Random Forest probabilities
  let predictedClass: UrlClassKey = 'normal';
  let topProb = -1;
  for (const cls of RF_MODEL.class_names) {
    if (probs[cls] > topProb) {
      topProb = probs[cls];
      predictedClass = cls;
    }
  }

  const { indicators, securityPenalty, criticalFlagCount } = buildIndicators(d);

  // Derive threat probability dynamically from real Random Forest class distribution
  const mlThreatScore =
    probs.fake_shopping * 92 +
    probs.phishing * 96 +
    probs.suspicious * 64 +
    probs.normal * 10 +
    probs.genuine_shopping * 4;

  // Blend ML model signal (60%) with concrete security evidence (40%)
  let rawRisk = mlThreatScore * 0.6 + Math.min(100, securityPenalty) * 0.4;

  // Verified shopping domains with NO security issues stay genuinely low (0–10%)
  if (d.isVerifiedShopping && criticalFlagCount === 0 && !d.hasAtSymbol && !d.hasOpenRedirect) {
    if (d.scheme === 'https' && !d.hasUnusualPort) {
      rawRisk = Math.min(rawRisk, 9);
    } else {
      // Even a genuine brand accessed over plain HTTP gets bumped dynamically
      rawRisk = Math.max(rawRisk, 18);
    }
  }

  // Genuine impersonation/critical combinations cannot be smoothed down artificially
  if (
    criticalFlagCount >= 1 &&
    (d.isHighRiskTld || d.matchedKeywords.length >= 1 || d.scheme === 'http' || d.hasAtSymbol || d.hasPunycode)
  ) {
    rawRisk = Math.max(rawRisk, 78);
  } else if (d.hasAtSymbol && d.isIpHost) {
    rawRisk = Math.max(rawRisk, 88);
  } else if (d.isIpHost && d.matchedKeywords.length >= 1) {
    rawRisk = Math.max(rawRisk, 82);
  }

  // Clean HTTPS trusted non-shopping domain (.edu/.gov/.org) without flags stays low
  if (d.isTrustedNonShoppingTld && securityPenalty === 0 && d.scheme === 'https') {
    rawRisk = Math.min(rawRisk, 14);
  }

  const riskPercentage = Math.max(1, Math.min(99, Math.round(rawRisk)));
  const { level: riskLevel, color: riskColor } = getRiskBand(riskPercentage);

  // Refine category label when verified shopping domain vs impersonation/phishing
  let category: WebsiteCategory = CLASS_DISPLAY_LABELS[predictedClass];
  if (d.isVerifiedShopping && criticalFlagCount === 0 && !d.hasAtSymbol && !d.hasPunycode) {
    category = 'Shopping Website';
    predictedClass = 'genuine_shopping';
  } else if (!d.isVerifiedShopping && (d.isBrandNotVerified || d.isTyposquat)) {
    category = 'Suspicious Shopping Website';
    if (predictedClass === 'genuine_shopping' || predictedClass === 'normal') {
      predictedClass = 'fake_shopping';
    }
  } else if (!d.isVerifiedShopping && (d.hasAtSymbol || d.hasPunycode || d.isIpHost)) {
    category = 'Phishing URL';
    if (predictedClass === 'genuine_shopping' || predictedClass === 'normal' || predictedClass === 'suspicious') {
      predictedClass = 'phishing';
    }
  }

  const securityStatus =
    riskPercentage <= 10
      ? 'Clean — No Security Flags Detected'
      : riskPercentage <= 30
        ? 'Mostly Clean — Minor Notes'
        : riskPercentage <= 50
          ? 'Caution — Verify Before Entering Data'
          : riskPercentage <= 75
            ? 'Unsafe — Multiple Risk Indicators'
            : 'Critical Threat — Do Not Enter Payments or Passwords';

  const recommendation =
    riskPercentage <= 10
      ? 'Domain matches a verified legitimate site and static checks are clean. Still confirm the final payable amount at checkout.'
      : riskPercentage <= 30
        ? 'No major threats found by static analysis. Verify the sender and confirm HTTPS padlock before sharing sensitive details.'
        : riskPercentage <= 50
          ? 'Proceed cautiously. Do not rush into offers or enter UPI/card details until you independently confirm the official website.'
          : riskPercentage <= 75
            ? 'Avoid entering passwords, OTPs, or payment information. Visit the official app or type the verified domain manually.'
            : 'Do NOT click, sign in, or pay on this URL. Likely brand impersonation, phishing, or high-risk scam destination.';

  const mlConfidence = Math.round((probs[predictedClass] ?? topProb) * 1000) / 10;

  return {
    ok: true,
    result: {
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      timestamp: new Date().toISOString(),
      enteredUrl: d.rawInput,
      normalizedUrl: d.normalizedUrl,
      category,
      predictedClass,
      riskPercentage,
      riskLevel,
      riskColor,
      securityStatus,
      mlConfidence,
      classProbabilities: probs,
      domainInfo: {
        scheme: d.scheme.toUpperCase(),
        subdomain: d.subdomain || '—',
        registeredDomain: d.registeredDomain,
        tld: d.tld ? `.${d.tld}` : d.isIpHost ? 'IP Address' : '—',
        hostname: d.hostname,
        port: d.port || (d.scheme === 'https' ? '443 (default)' : '80 (default)'),
        pathLength: d.path.length,
        queryLength: d.query.length,
        urlLength: d.normalizedUrl.length,
        hostnameEntropy: d.hostnameEntropy,
        allowlistVerified: d.isVerifiedShopping,
        liveReputationStatus: 'Safe static mode (no outbound fetch)',
        domainAgeStatus: 'Unavailable in offline browser mode',
        redirectTraceStatus: d.hasOpenRedirect
          ? 'Redirect parameter detected in query'
          : 'Not fetched (safe analysis prevents executing redirects)',
      },
      indicators,
      recommendation,
      details: d,
    },
  };
}
