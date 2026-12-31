/**
 * Browser-native 6-class Random Forest URL inference + decoupled security risk engine.
 *
 * Design principle:
 *   1. Website Category Classification (ML 6-class model + exact eTLD+1 registries)
 *   2. Actual Security Risk Assessment (0–100% from concrete security evidence & threat probabilities)
 *   3. ML Prediction Confidence (separate from riskPercentage!)
 *
 * Never treats "non-shopping" or "unknown" category alone as high risk.
 * Never fetches, opens, or executes submitted URLs.
 */

import rfModelRaw from './data/rfModel.json';
import mlMetricsRaw from './data/mlModelMetrics.json';
import { ParsedUrlDetails, validateAndExtractUrl } from './urlFeatures';

export type UrlClassKey =
  | 'genuine_shopping'
  | 'genuine_non_shopping'
  | 'fake_shopping'
  | 'phishing'
  | 'suspicious'
  | 'unknown';

export type WebsiteCategory =
  | 'Shopping Website'
  | 'Search & Tech Website'
  | 'Social Media Website'
  | 'Entertainment Website'
  | 'Educational Website'
  | 'Government Website'
  | 'News Website'
  | 'Banking & Finance Website'
  | 'Non-Shopping Website'
  | 'Personal / Unknown Website'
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
  genuine_non_shopping: 'Non-Shopping Website',
  fake_shopping: 'Suspicious Shopping Website',
  phishing: 'Phishing URL',
  suspicious: 'Suspicious Website',
  unknown: 'Personal / Unknown Website',
};

/** Traverse the actual exported Scikit-learn Random Forest trees. */
export function predictRandomForestProba(featureVector: number[]): Record<UrlClassKey, number> {
  const numClasses = RF_MODEL.class_names.length;
  const totals = new Array<number>(numClasses).fill(0);

  for (const tree of RF_MODEL.trees) {
    let idx = 0;
    const nodes = tree.nodes;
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

function buildSecurityIndicators(d: ParsedUrlDetails): {
  indicators: SecurityIndicator[];
  securityRiskPoints: number;
  criticalFlagCount: number;
} {
  const indicators: SecurityIndicator[] = [];
  let securityRiskPoints = 0;
  let criticalFlagCount = 0;

  const isTrustedDomain = d.isVerifiedShopping || d.isVerifiedNonShopping;
  const isCleanInstitutional =
    d.isTrustedNonShoppingTld &&
    !d.isBrandNotVerified &&
    !d.isNonShoppingBrandNotVerified &&
    !d.hasAtSymbol &&
    !d.hasPunycode;

  // HTTPS / HTTP transport check
  if (d.scheme === 'https') {
    indicators.push({
      id: 'https',
      label: 'HTTPS Enabled',
      severity: 'safe',
      detail: 'Connection uses HTTPS encrypted transport syntax.',
    });
  } else {
    securityRiskPoints += 18;
    indicators.push({
      id: 'http',
      label: 'Insecure HTTP Protocol',
      severity: 'warning',
      detail: 'This URL uses unencrypted http:// instead of https://. Avoid entering payments or passwords.',
    });
  }

  // Exact registered-domain verification (shopping OR non-shopping)
  if (d.isVerifiedShopping) {
    indicators.push({
      id: 'verified_shopping',
      label: 'Verified Shopping Domain',
      severity: 'safe',
      detail: `Exact registered domain "${d.registeredDomain}" matches the verified e-commerce allowlist.`,
    });
  } else if (d.isVerifiedNonShopping) {
    indicators.push({
      id: 'verified_non_shopping',
      label: `Verified ${d.verifiedNonShoppingCategory ?? 'Non-Shopping Domain'}`,
      severity: 'safe',
      detail: `Exact registered domain "${d.registeredDomain}" matches a verified legitimate non-shopping platform.`,
    });
  } else if (isCleanInstitutional) {
    indicators.push({
      id: 'trusted_tld',
      label: `Recognized Institutional TLD (.${d.tld})`,
      severity: 'safe',
      detail: `Registered domain uses a restricted .${d.tld} extension with no impersonation signals.`,
    });
  } else if (
    !d.isIpHost &&
    !d.isHighRiskTld &&
    !d.isShortener &&
    !d.isBrandNotVerified &&
    !d.isNonShoppingBrandNotVerified &&
    !d.hasAtSymbol &&
    !d.hasPunycode
  ) {
    // Unknown domain with no obvious threat signals — minor uncertainty, NOT high risk
    securityRiskPoints += 10;
    indicators.push({
      id: 'unknown_domain',
      label: 'Unverified / Unknown Domain',
      severity: 'info',
      detail: `"${d.registeredDomain}" is not on the verified allowlist yet. No impersonation or phishing flags were found — verify before paying.`,
    });
  }

  // Shopping brand impersonation & typosquatting
  if (d.isTyposquat) {
    securityRiskPoints += 44;
    criticalFlagCount += 1;
    indicators.push({
      id: 'typosquat',
      label: 'Possible Lookalike / Misspelled Shopping Brand',
      severity: 'danger',
      detail: `Domain resembles "${d.matchedBrand ?? 'a known shopping brand'}" using spelling or character substitution on an unverified domain.`,
    });
  } else if (d.isBrandNotVerified) {
    securityRiskPoints += 36;
    criticalFlagCount += 1;
    indicators.push({
      id: 'brand_unverified',
      label: 'Unverified Shopping Brand Name in URL',
      severity: 'danger',
      detail: `Contains brand token "${d.matchedBrand ?? ''}" but the registered domain "${d.registeredDomain}" is NOT on the official verified shopping list.`,
    });
  }

  // Non-shopping brand impersonation (Google, YouTube, Instagram, Facebook, SBI, HDFC, etc.)
  if (!d.isVerifiedNonShopping && d.isNonShoppingTyposquat) {
    securityRiskPoints += 46;
    criticalFlagCount += 1;
    indicators.push({
      id: 'non_shop_typosquat',
      label: 'Possible Lookalike / Misspelled Platform or Bank',
      severity: 'danger',
      detail: `Domain resembles "${d.matchedNonShoppingBrand ?? 'a known platform'}" on an unverified domain.`,
    });
  } else if (!d.isVerifiedNonShopping && d.isNonShoppingBrandNotVerified) {
    securityRiskPoints += 38;
    criticalFlagCount += 1;
    indicators.push({
      id: 'non_shop_brand_unverified',
      label: 'Unverified Bank / Social / Tech Brand in URL',
      severity: 'danger',
      detail: `Contains "${d.matchedNonShoppingBrand ?? ''}" on unverified registered domain "${d.registeredDomain}". Common in credential phishing.`,
    });
  }

  // Raw IP host
  if (d.isIpHost) {
    securityRiskPoints += 42;
    criticalFlagCount += 1;
    indicators.push({
      id: 'ip_host',
      label: 'Raw IP-Address URL',
      severity: 'danger',
      detail: 'Legitimate shopping, banking, and major platforms do not ask users to sign in or pay on raw IP addresses.',
    });
  }

  // @ obfuscation
  if (d.hasAtSymbol) {
    securityRiskPoints += 44;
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
    securityRiskPoints += 40;
    criticalFlagCount += 1;
    indicators.push({
      id: 'punycode',
      label: 'Punycode Internationalized Domain',
      severity: 'danger',
      detail: 'Contains "xn--" punycode encoding, often abused to mimic genuine domains.',
    });
  }

  // High-risk TLD
  if (d.isHighRiskTld) {
    securityRiskPoints += 24;
    indicators.push({
      id: 'high_risk_tld',
      label: `High-Risk Domain Extension (.${d.tld})`,
      severity: 'danger',
      detail: `The .${d.tld} extension is frequently abused for disposable scam and phishing websites.`,
    });
  }

  // URL shortener
  if (d.isShortener) {
    securityRiskPoints += 22;
    indicators.push({
      id: 'shortener',
      label: 'Shortened URL',
      severity: 'warning',
      detail: `Uses URL shortener "${d.registeredDomain}", hiding the real final website destination.`,
    });
  }

  // Open redirect parameter (ignore standard verified sites with internal return_to)
  if (d.hasOpenRedirect && !isTrustedDomain) {
    securityRiskPoints += 16;
    indicators.push({
      id: 'open_redirect',
      label: 'Suspicious Redirect Parameter',
      severity: 'warning',
      detail: 'Query string contains an external redirect parameter (e.g., redirect=/url=/next=).',
    });
  }

  // Unusual port
  if (d.hasUnusualPort) {
    securityRiskPoints += 15;
    indicators.push({
      id: 'unusual_port',
      label: `Unusual Port (:${d.port})`,
      severity: 'warning',
      detail: 'Standard websites use ports 80 or 443. Custom ports can signal temporary or unsafe servers.',
    });
  }

  // Deep subdomains (only warn when unverified)
  if (d.features.subdomain_depth >= 2 && !isTrustedDomain) {
    securityRiskPoints += 12;
    indicators.push({
      id: 'subdomain_depth',
      label: `Deep Subdomain Structure (${d.features.subdomain_depth} levels)`,
      severity: 'warning',
      detail: `Multiple subdomains ("${d.subdomain}") are sometimes used to disguise an untrusted registered domain.`,
    });
  }

  // Double slash in path
  if (d.features.double_slash_in_path > 0) {
    securityRiskPoints += 10;
    indicators.push({
      id: 'double_slash',
      label: 'Unusual Double Slash in Path',
      severity: 'warning',
      detail: 'Extra "//" inside the URL path may indicate redirect obfuscation.',
    });
  }

  // Hostname entropy
  if (d.hostnameEntropy >= 3.45 && !isTrustedDomain && !d.isIpHost) {
    securityRiskPoints += 10;
    indicators.push({
      id: 'entropy',
      label: `High Hostname Entropy (${d.hostnameEntropy.toFixed(2)})`,
      severity: 'warning',
      detail: 'The registered domain label looks somewhat random or auto-generated.',
    });
  }

  // Suspicious keywords (never penalize verified shopping/non-shopping domains for standard login/account paths)
  if (d.matchedKeywords.length > 0 && !isTrustedDomain) {
    const kwPenalty = Math.min(22, d.matchedKeywords.length * 7);
    securityRiskPoints += kwPenalty;
    indicators.push({
      id: 'keywords',
      label: `Suspicious Keywords (${d.matchedKeywords.slice(0, 4).join(', ')})`,
      severity: d.matchedKeywords.length >= 2 ? 'warning' : 'info',
      detail: 'Contains urgency, login, refund, gift, KYC, or reward words commonly seen in phishing/scam URLs.',
    });
  }

  // Excessive hyphens in unverified domains
  if (!isTrustedDomain && !d.isIpHost && d.features.hyphen_count_host >= 2) {
    securityRiskPoints += 8;
    indicators.push({
      id: 'hyphens',
      label: `Multiple Hyphens in Domain (${d.features.hyphen_count_host})`,
      severity: 'warning',
      detail: 'Heavy use of hyphens in domain names is common in spoofed shopping or phishing sites.',
    });
  }

  return { indicators, securityRiskPoints, criticalFlagCount };
}

function resolveCategory(
  d: ParsedUrlDetails,
  predictedClass: UrlClassKey,
  criticalFlagCount: number
): { category: WebsiteCategory; refinedClass: UrlClassKey } {
  // 1. Clean verified shopping domain
  if (d.isVerifiedShopping && criticalFlagCount === 0 && !d.hasAtSymbol && !d.hasPunycode) {
    return { category: 'Shopping Website', refinedClass: 'genuine_shopping' };
  }

  // 2. Clean verified non-shopping domain (Google, YouTube, Instagram, Facebook, Edu, Gov, News, Banking)
  if (d.isVerifiedNonShopping && criticalFlagCount === 0 && !d.hasAtSymbol && !d.hasPunycode) {
    return {
      category: (d.verifiedNonShoppingCategory as WebsiteCategory) ?? 'Non-Shopping Website',
      refinedClass: 'genuine_non_shopping',
    };
  }

  // 3. Brand impersonation — shopping vs bank/social/tech
  if (!d.isVerifiedShopping && (d.isBrandNotVerified || d.isTyposquat)) {
    return {
      category: 'Suspicious Shopping Website',
      refinedClass: predictedClass === 'phishing' ? 'phishing' : 'fake_shopping',
    };
  }
  if (
    !d.isVerifiedNonShopping &&
    (d.isNonShoppingBrandNotVerified || d.isNonShoppingTyposquat)
  ) {
    return { category: 'Phishing URL', refinedClass: 'phishing' };
  }

  // 4. Hard technical phishing indicators
  if (d.hasAtSymbol || d.hasPunycode || d.isIpHost) {
    return { category: 'Phishing URL', refinedClass: 'phishing' };
  }

  // 5. Institutional TLDs (.edu / .gov / .ac.in / .gov.in / .nic.in) without phishing flags
  if (d.isTrustedNonShoppingTld && criticalFlagCount === 0) {
    if (d.tld.includes('edu') || d.tld.startsWith('ac.')) {
      return { category: 'Educational Website', refinedClass: 'genuine_non_shopping' };
    }
    if (d.tld.includes('gov') || d.tld.includes('nic.') || d.tld === 'mil') {
      return { category: 'Government Website', refinedClass: 'genuine_non_shopping' };
    }
    return { category: 'Non-Shopping Website', refinedClass: 'genuine_non_shopping' };
  }

  // 6. Clean ordinary unknown site (no threat indicators)
  if (
    predictedClass === 'unknown' ||
    (predictedClass === 'genuine_non_shopping' && !d.isVerifiedNonShopping)
  ) {
    return { category: 'Personal / Unknown Website', refinedClass: 'unknown' };
  }

  return {
    category: CLASS_DISPLAY_LABELS[predictedClass],
    refinedClass: predictedClass,
  };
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
  let topClass: UrlClassKey = 'unknown';
  let topProb = -1;
  for (const cls of RF_MODEL.class_names) {
    if ((probs[cls] ?? 0) > topProb) {
      topProb = probs[cls] ?? 0;
      topClass = cls;
    }
  }

  const { indicators, securityRiskPoints, criticalFlagCount } = buildSecurityIndicators(d);
  const { category, refinedClass } = resolveCategory(d, topClass, criticalFlagCount);

  // =========================================================================
  // DECOUPLED RISK CALCULATION (based on security evidence + threat probability)
  // Category alone (e.g., non-shopping or unknown) does NOT inflate risk.
  // =========================================================================
  const mlThreatProb =
    (probs.phishing ?? 0) * 1.0 +
    (probs.fake_shopping ?? 0) * 0.95 +
    (probs.suspicious ?? 0) * 0.65;
  const mlThreatScore = Math.min(100, mlThreatProb * 100);

  // Security evidence carries 75% weight; ML threat probability carries 25%
  let rawRisk = securityRiskPoints * 0.75 + mlThreatScore * 0.25;

  const isVerifiedClean =
    (d.isVerifiedShopping || d.isVerifiedNonShopping) &&
    criticalFlagCount === 0 &&
    !d.hasAtSymbol &&
    !d.hasPunycode &&
    !d.hasUnusualPort;

  if (isVerifiedClean && d.scheme === 'https') {
    // Verified legitimate shopping & non-shopping websites with clean HTTPS stay 0–10%
    rawRisk = Math.min(Math.max(rawRisk, 2), 9);
  } else if (isVerifiedClean && d.scheme === 'http') {
    // Verified site accessed over plain HTTP gets a moderate protocol warning
    rawRisk = Math.max(18, Math.min(rawRisk + 8, 30));
  } else if (d.isTrustedNonShoppingTld && criticalFlagCount === 0 && d.scheme === 'https' && securityRiskPoints === 0) {
    rawRisk = Math.min(Math.max(rawRisk, 3), 10);
  } else if (criticalFlagCount >= 1) {
    // Verified impersonation / raw IP / @ obfuscation / punycode cannot be smoothed down
    if (d.hasAtSymbol && d.isIpHost) {
      rawRisk = Math.max(rawRisk, 90);
    } else if (
      d.isHighRiskTld ||
      d.matchedKeywords.length >= 1 ||
      d.scheme === 'http' ||
      d.hasAtSymbol ||
      d.hasPunycode
    ) {
      rawRisk = Math.max(rawRisk, 78);
    } else {
      rawRisk = Math.max(rawRisk, 62);
    }
  } else if (d.isHighRiskTld && d.matchedKeywords.length >= 1) {
    rawRisk = Math.max(rawRisk, 58);
  }

  const riskPercentage = Math.max(1, Math.min(99, Math.round(rawRisk)));
  const { level: riskLevel, color: riskColor } = getRiskBand(riskPercentage);

  const securityStatus =
    riskPercentage <= 10
      ? 'Clean — Verified & No Security Flags'
      : riskPercentage <= 30
        ? 'Low Risk — No Major Threats Found'
        : riskPercentage <= 50
          ? 'Caution — Verify Before Entering Data'
          : riskPercentage <= 75
            ? 'Unsafe — Multiple Risk Indicators'
            : 'Critical Threat — Do Not Enter Payments or Passwords';

  const recommendation =
    riskPercentage <= 10
      ? 'Exact domain is verified and static security checks are clean. Still confirm the final payable amount before paying.'
      : riskPercentage <= 30
        ? 'No phishing or impersonation indicators detected. Because this may be an unverified or HTTP site, double-check before entering card/UPI details.'
        : riskPercentage <= 50
          ? 'Proceed cautiously. Do not rush into offers or enter sensitive information until you confirm the official domain.'
          : riskPercentage <= 75
            ? 'Avoid entering passwords, OTPs, or payment details. Visit the official app or type the verified domain manually.'
            : 'Do NOT click, sign in, or pay on this URL. High likelihood of brand impersonation, phishing, or malicious destination.';

  // Keep AI prediction confidence strictly separate from riskPercentage
  const mlConfidence = Math.round((probs[refinedClass] ?? topProb) * 1000) / 10;

  return {
    ok: true,
    result: {
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      timestamp: new Date().toISOString(),
      enteredUrl: d.rawInput,
      normalizedUrl: d.normalizedUrl,
      category,
      predictedClass: refinedClass,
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
        allowlistVerified: d.isVerifiedShopping || d.isVerifiedNonShopping,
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
