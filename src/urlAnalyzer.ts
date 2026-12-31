/**
 * E-Commerce Only URL Access System — browser-native 5-class sklearn inference
 * + exact domain verification + separate Policy Rejection vs Security Risk scores.
 *
 * Access Rule:
 *   - VERIFIED E-COMMERCE + CLEAN HTTPS SECURITY CHECKS -> ALLOWED (0–10% risk)
 *   - NON-E-COMMERCE (Google, YouTube, Instagram, Edu, Gov, News, Banking, Personal) -> BLOCKED (100% policy rejection, actual security risk shown separately)
 *   - UNKNOWN / UNVERIFIED -> BLOCKED UNTIL VERIFIED (100% policy rejection, actual security risk shown separately)
 *   - FAKE E-COMMERCE / SUSPICIOUS SHOPPING / PHISHING -> BLOCKED (51–100% security risk)
 *
 * Never fetches, opens, or executes submitted URLs.
 */

import rfModelRaw from './data/rfModel.json';
import mlMetricsRaw from './data/mlModelMetrics.json';
import { ParsedUrlDetails, validateAndExtractUrl } from './urlFeatures';
import type { VirusTotalResult } from './virusTotal';

export type UrlClassKey =
  | 'genuine_ecommerce'
  | 'fake_ecommerce'
  | 'suspicious_shopping'
  | 'phishing'
  | 'non_ecommerce';

export type WebsiteCategory =
  | 'Genuine E-Commerce'
  | 'Fake E-Commerce'
  | 'Suspicious Shopping Website'
  | 'Phishing Website'
  | 'Non-E-Commerce Website'
  | 'Unverified / Unknown Website';

export type AccessDecision = 'ALLOWED' | 'BLOCKED';
export type BlockReason = 'non_ecommerce' | 'unverified' | 'security_threat' | null;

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
  accessDecision: AccessDecision;
  blockReason: BlockReason;
  accessMessage: string;
  policyRejectionScore: number;
  category: WebsiteCategory;
  detectedSiteType: string;
  predictedClass: UrlClassKey;
  /** Actual cybersecurity risk percentage (0–100%), distinct from policy rejection! */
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
  virusTotal?: VirusTotalResult;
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

export const POLICY_DENIED_MESSAGE =
  'ACCESS DENIED: This website is not an approved E-Commerce platform.';

export const CLASS_DISPLAY_LABELS: Record<UrlClassKey, WebsiteCategory> = {
  genuine_ecommerce: 'Genuine E-Commerce',
  fake_ecommerce: 'Fake E-Commerce',
  suspicious_shopping: 'Suspicious Shopping Website',
  phishing: 'Phishing Website',
  non_ecommerce: 'Non-E-Commerce Website',
};

/** Traverse the actual exported Scikit-learn tree ensemble. */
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
      detail: 'Uses unencrypted http:// instead of https://. E-Commerce access requires HTTPS.',
    });
  }

  if (d.isVerifiedShopping) {
    indicators.push({
      id: 'verified_ecommerce',
      label: 'Approved E-Commerce Domain',
      severity: 'safe',
      detail: `Exact registered domain "${d.registeredDomain}" is on the approved E-Commerce allowlist.`,
    });
  } else if (d.isVerifiedNonShopping) {
    indicators.push({
      id: 'policy_non_ecommerce',
      label: `Policy Blocked — ${d.verifiedNonShoppingCategory ?? 'Non-E-Commerce'}`,
      severity: 'info',
      detail: `"${d.registeredDomain}" appears legitimate, but is blocked because only approved E-Commerce platforms are allowed.`,
    });
  } else if (isCleanInstitutional) {
    indicators.push({
      id: 'policy_institutional',
      label: `Policy Blocked — Institutional Site (.${d.tld})`,
      severity: 'info',
      detail: `No threat signals found, but .${d.tld} domains are not approved E-Commerce platforms.`,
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
    securityRiskPoints += 10;
    indicators.push({
      id: 'unverified_domain',
      label: 'Unverified / Unknown Domain',
      severity: 'warning',
      detail: `"${d.registeredDomain}" is not on the approved E-Commerce allowlist. Blocked until verified.`,
    });
  }

  if (d.isTyposquat) {
    securityRiskPoints += 44;
    criticalFlagCount += 1;
    indicators.push({
      id: 'typosquat',
      label: 'Possible Lookalike / Misspelled Shopping Brand',
      severity: 'danger',
      detail: `Domain resembles "${d.matchedBrand ?? 'a known shopping brand'}" on an unverified domain.`,
    });
  } else if (d.isBrandNotVerified) {
    securityRiskPoints += 36;
    criticalFlagCount += 1;
    indicators.push({
      id: 'brand_unverified',
      label: 'Unverified Shopping Brand Name in URL',
      severity: 'danger',
      detail: `Contains "${d.matchedBrand ?? ''}" but registered domain "${d.registeredDomain}" is NOT on the approved shopping list.`,
    });
  }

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
      detail: `Contains "${d.matchedNonShoppingBrand ?? ''}" on unverified registered domain "${d.registeredDomain}".`,
    });
  }

  if (d.isIpHost) {
    securityRiskPoints += 42;
    criticalFlagCount += 1;
    indicators.push({
      id: 'ip_host',
      label: 'Raw IP-Address URL',
      severity: 'danger',
      detail: 'Approved E-Commerce sites never operate on raw IP addresses.',
    });
  }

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

  if (d.hasPunycode) {
    securityRiskPoints += 40;
    criticalFlagCount += 1;
    indicators.push({
      id: 'punycode',
      label: 'Punycode Internationalized Domain',
      severity: 'danger',
      detail: 'Contains "xn--" punycode encoding, often abused to mimic genuine brands.',
    });
  }

  if (d.isHighRiskTld) {
    securityRiskPoints += 26;
    indicators.push({
      id: 'high_risk_tld',
      label: `High-Risk Domain Extension (.${d.tld})`,
      severity: 'danger',
      detail: `The .${d.tld} extension is frequently abused for disposable scam and phishing websites.`,
    });
  }

  if (d.isShortener) {
    securityRiskPoints += 24;
    indicators.push({
      id: 'shortener',
      label: 'Shortened URL',
      severity: 'warning',
      detail: `Uses URL shortener "${d.registeredDomain}", hiding the real destination domain.`,
    });
  }

  if (d.hasOpenRedirect && !isTrustedDomain) {
    securityRiskPoints += 16;
    indicators.push({
      id: 'open_redirect',
      label: 'Suspicious Redirect Parameter',
      severity: 'warning',
      detail: 'Query string contains an external redirect parameter (e.g., redirect=/url=/next=).',
    });
  }

  if (d.hasUnusualPort) {
    securityRiskPoints += 15;
    indicators.push({
      id: 'unusual_port',
      label: `Unusual Port (:${d.port})`,
      severity: 'warning',
      detail: 'Standard websites use ports 80 or 443. Custom ports fail E-Commerce security checks.',
    });
  }

  if (d.features.subdomain_depth >= 2 && !isTrustedDomain) {
    securityRiskPoints += 12;
    indicators.push({
      id: 'subdomain_depth',
      label: `Deep Subdomain Structure (${d.features.subdomain_depth} levels)`,
      severity: 'warning',
      detail: `Multiple subdomains ("${d.subdomain}") can disguise an unverified domain.`,
    });
  }

  if (d.features.double_slash_in_path > 0) {
    securityRiskPoints += 10;
    indicators.push({
      id: 'double_slash',
      label: 'Unusual Double Slash in Path',
      severity: 'warning',
      detail: 'Extra "//" inside the URL path may indicate redirect obfuscation.',
    });
  }

  if (d.hostnameEntropy >= 3.45 && !isTrustedDomain && !d.isIpHost) {
    securityRiskPoints += 10;
    indicators.push({
      id: 'entropy',
      label: `High Hostname Entropy (${d.hostnameEntropy.toFixed(2)})`,
      severity: 'warning',
      detail: 'The domain label appears somewhat random or auto-generated.',
    });
  }

  if (d.matchedKeywords.length > 0 && !isTrustedDomain) {
    const kwPenalty = Math.min(22, d.matchedKeywords.length * 7);
    securityRiskPoints += kwPenalty;
    indicators.push({
      id: 'keywords',
      label: `Suspicious Keywords (${d.matchedKeywords.slice(0, 4).join(', ')})`,
      severity: d.matchedKeywords.length >= 2 ? 'warning' : 'info',
      detail: 'Contains urgency, login, refund, gift, KYC, or reward words commonly used in scams.',
    });
  }

  if (!isTrustedDomain && !d.isIpHost && d.features.hyphen_count_host >= 2) {
    securityRiskPoints += 8;
    indicators.push({
      id: 'hyphens',
      label: `Multiple Hyphens in Domain (${d.features.hyphen_count_host})`,
      severity: 'warning',
      detail: 'Heavy hyphen usage is common in spoofed shopping or phishing sites.',
    });
  }

  return { indicators, securityRiskPoints, criticalFlagCount };
}

function detectReadableSiteType(d: ParsedUrlDetails, category: WebsiteCategory): string {
  if (d.isVerifiedShopping && category === 'Genuine E-Commerce') {
    return 'Approved E-Commerce Store';
  }
  if (d.isVerifiedNonShopping && d.verifiedNonShoppingCategory) {
    return d.verifiedNonShoppingCategory;
  }
  if (d.isTrustedNonShoppingTld) {
    if (d.tld.includes('edu') || d.tld.startsWith('ac.')) return 'Educational Website';
    if (d.tld.includes('gov') || d.tld.includes('nic.') || d.tld === 'mil') return 'Government Website';
  }
  if (category === 'Unverified / Unknown Website') {
    return 'Unverified / Personal / Unknown Website';
  }
  return category;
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

  let topClass: UrlClassKey = 'non_ecommerce';
  let topProb = -1;
  for (const cls of RF_MODEL.class_names) {
    if ((probs[cls] ?? 0) > topProb) {
      topProb = probs[cls] ?? 0;
      topClass = cls;
    }
  }

  const { indicators, securityRiskPoints, criticalFlagCount } = buildSecurityIndicators(d);

  // Determine exact ML + rule-refined category
  let refinedClass: UrlClassKey = topClass;
  let category: WebsiteCategory = CLASS_DISPLAY_LABELS[topClass];

  if (d.isVerifiedShopping && criticalFlagCount === 0 && !d.hasAtSymbol && !d.hasPunycode) {
    refinedClass = 'genuine_ecommerce';
    category = 'Genuine E-Commerce';
  } else if (!d.isVerifiedShopping && (d.isBrandNotVerified || d.isTyposquat)) {
    refinedClass = topClass === 'phishing' ? 'phishing' : 'fake_ecommerce';
    category = refinedClass === 'phishing' ? 'Phishing Website' : 'Fake E-Commerce';
  } else if (
    (!d.isVerifiedNonShopping && (d.isNonShoppingBrandNotVerified || d.isNonShoppingTyposquat)) ||
    d.hasAtSymbol ||
    d.hasPunycode ||
    d.isIpHost
  ) {
    refinedClass = 'phishing';
    category = 'Phishing Website';
  } else if (d.isVerifiedNonShopping || d.isTrustedNonShoppingTld) {
    refinedClass = 'non_ecommerce';
    category = 'Non-E-Commerce Website';
  } else if (
    topClass === 'phishing' ||
    (d.isHighRiskTld && d.matchedKeywords.length >= 2)
  ) {
    refinedClass = 'phishing';
    category = 'Phishing Website';
  } else if (topClass === 'suspicious_shopping' || d.isHighRiskTld) {
    refinedClass = 'suspicious_shopping';
    category = 'Suspicious Shopping Website';
  } else {
    refinedClass = 'non_ecommerce';
    category = 'Unverified / Unknown Website';
  }

  // Actual cybersecurity risk (strictly separated from policy rejection!)
  const mlThreatProb =
    (probs.phishing ?? 0) * 1.0 +
    (probs.fake_ecommerce ?? 0) * 0.96 +
    (probs.suspicious_shopping ?? 0) * 0.72;
  let rawSecurityRisk = securityRiskPoints * 0.75 + Math.min(100, mlThreatProb * 100) * 0.25;

  const isCleanVerifiedShopping =
    d.isVerifiedShopping &&
    d.scheme === 'https' &&
    !d.hasUnusualPort &&
    criticalFlagCount === 0 &&
    !d.hasAtSymbol &&
    !d.hasPunycode;

  const isCleanVerifiedNonShopping =
    (d.isVerifiedNonShopping || d.isTrustedNonShoppingTld) &&
    d.scheme === 'https' &&
    !d.hasUnusualPort &&
    criticalFlagCount === 0 &&
    !d.hasAtSymbol &&
    !d.hasPunycode;

  if (isCleanVerifiedShopping) {
    rawSecurityRisk = Math.min(Math.max(rawSecurityRisk, 2), 9);
  } else if (isCleanVerifiedNonShopping) {
    rawSecurityRisk = Math.min(Math.max(rawSecurityRisk, 2), 10);
  } else if (d.isVerifiedShopping && d.scheme !== 'https') {
    rawSecurityRisk = Math.max(22, Math.min(rawSecurityRisk + 10, 40));
  } else if (criticalFlagCount >= 1) {
    if (d.hasAtSymbol && d.isIpHost) {
      rawSecurityRisk = Math.max(rawSecurityRisk, 92);
    } else if (
      d.isHighRiskTld ||
      d.matchedKeywords.length >= 1 ||
      d.scheme === 'http' ||
      d.hasAtSymbol ||
      d.hasPunycode
    ) {
      rawSecurityRisk = Math.max(rawSecurityRisk, 78);
    } else {
      rawSecurityRisk = Math.max(rawSecurityRisk, 62);
    }
  } else if (category === 'Phishing Website') {
    rawSecurityRisk = Math.max(rawSecurityRisk, 76);
  } else if (category === 'Suspicious Shopping Website' || (d.isHighRiskTld && !d.isVerifiedShopping)) {
    // Suspicious shopping websites strictly land in 51–100%
    rawSecurityRisk = Math.max(rawSecurityRisk, 54);
  }

  const riskPercentage = Math.max(1, Math.min(99, Math.round(rawSecurityRisk)));
  const { level: riskLevel, color: riskColor } = getRiskBand(riskPercentage);

  // =========================================================================
  // E-COMMERCE ONLY ACCESS DECISION RULE
  // =========================================================================
  let accessDecision: AccessDecision = 'BLOCKED';
  let blockReason: BlockReason = 'non_ecommerce';
  let accessMessage = POLICY_DENIED_MESSAGE;
  let policyRejectionScore = 100;

  if (isCleanVerifiedShopping && riskPercentage <= 10) {
    accessDecision = 'ALLOWED';
    blockReason = null;
    accessMessage = 'ACCESS ALLOWED: Verified and secure E-Commerce platform.';
    policyRejectionScore = 0;
  } else if (
    category === 'Fake E-Commerce' ||
    category === 'Suspicious Shopping Website' ||
    category === 'Phishing Website' ||
    criticalFlagCount >= 1 ||
    riskPercentage >= 51
  ) {
    accessDecision = 'BLOCKED';
    blockReason = 'security_threat';
    accessMessage =
      'ACCESS DENIED: Blocked due to security threats (fake, suspicious shopping, or phishing URL).';
    policyRejectionScore = 100;
  } else if (d.isVerifiedShopping && d.scheme !== 'https') {
    accessDecision = 'BLOCKED';
    blockReason = 'security_threat';
    accessMessage =
      'ACCESS DENIED: Approved E-Commerce domain failed HTTPS security check. Use https://.';
    policyRejectionScore = 100;
  } else if (category === 'Unverified / Unknown Website') {
    accessDecision = 'BLOCKED';
    blockReason = 'unverified';
    accessMessage = POLICY_DENIED_MESSAGE;
    policyRejectionScore = 100;
  } else {
    accessDecision = 'BLOCKED';
    blockReason = 'non_ecommerce';
    accessMessage = POLICY_DENIED_MESSAGE;
    policyRejectionScore = 100;
  }

  const detectedSiteType = detectReadableSiteType(d, category);

  const securityStatus =
    accessDecision === 'ALLOWED'
      ? 'Approved & Clean — Safe E-Commerce Platform'
      : blockReason === 'non_ecommerce'
        ? `Policy Blocked (Not E-Commerce) · Actual Security Risk: ${riskPercentage}% (${riskLevel})`
        : blockReason === 'unverified'
          ? `Policy Blocked (Unverified) · Actual Security Risk: ${riskPercentage}% (${riskLevel})`
          : riskPercentage >= 76
            ? 'Critical Threat — Do Not Enter Payments or Passwords'
            : 'Security Threat — Blocked Unsafe or Suspicious Link';

  const recommendation =
    accessDecision === 'ALLOWED'
      ? 'This domain is on the approved E-Commerce allowlist and passed static security checks. Always verify the final payable amount at checkout.'
      : blockReason === 'non_ecommerce'
        ? `This website (${detectedSiteType}) is NOT flagged as malicious by our security check (${riskPercentage}% risk), but it is blocked by the E-Commerce Only Access Policy.`
        : blockReason === 'unverified'
          ? 'This domain is not yet on the approved E-Commerce list. Access is blocked until the domain is verified.'
          : 'Do NOT click, sign in, or pay on this URL. Visit an official approved E-Commerce platform directly.';

  const mlConfidence = Math.round((probs[refinedClass] ?? topProb) * 1000) / 10;

  return {
    ok: true,
    result: {
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      timestamp: new Date().toISOString(),
      enteredUrl: d.rawInput,
      normalizedUrl: d.normalizedUrl,
      accessDecision,
      blockReason,
      accessMessage,
      policyRejectionScore,
      category,
      detectedSiteType,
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

/** Merge a live VirusTotal report into an existing local URL analysis result. */
export function applyVirusTotalToResult(
  base: UrlAnalysisResult,
  vt: VirusTotalResult
): UrlAnalysisResult {
  const withoutOldVt = base.indicators.filter((i) => i.id !== 'virustotal');
  let liveReputationStatus = base.domainInfo.liveReputationStatus;
  let updatedRisk = base.riskPercentage;
  let accessDecision = base.accessDecision;
  let blockReason = base.blockReason;
  let accessMessage = base.accessMessage;
  let policyRejectionScore = base.policyRejectionScore;
  let category = base.category;
  let securityStatus = base.securityStatus;
  let recommendation = base.recommendation;
  let vtIndicator: SecurityIndicator;

  if (vt.status === 'checking') {
    liveReputationStatus = 'Checking VirusTotal…';
    vtIndicator = {
      id: 'virustotal',
      label: 'VirusTotal Live Check',
      severity: 'info',
      detail: 'Checking live vendor reputation via server proxy…',
    };
  } else if (vt.status === 'ok') {
    const mal = vt.malicious ?? 0;
    const sus = vt.suspicious ?? 0;
    const total = vt.totalEngines ?? 0;

    if (mal > 0) {
      liveReputationStatus = `VirusTotal: ${mal}/${total} malicious`;
      updatedRisk = Math.max(updatedRisk, mal >= 3 ? 95 : 85);
      accessDecision = 'BLOCKED';
      blockReason = 'security_threat';
      policyRejectionScore = 100;
      accessMessage = `ACCESS DENIED: Flagged malicious by ${mal}/${total} VirusTotal security vendors.`;
      category = base.details.isBrandNotVerified ? 'Fake E-Commerce' : 'Phishing Website';
      securityStatus = 'Critical Threat — Flagged by VirusTotal';
      recommendation = 'Do NOT open, sign in, or pay on this URL. Multiple security vendors flagged it as malicious.';
      vtIndicator = {
        id: 'virustotal',
        label: `VirusTotal Threat Detected (${mal}/${total} malicious)`,
        severity: 'danger',
        detail: vt.message,
      };
    } else if (sus >= 2) {
      liveReputationStatus = `VirusTotal: ${sus}/${total} suspicious`;
      updatedRisk = Math.max(updatedRisk, 65);
      accessDecision = 'BLOCKED';
      blockReason = 'security_threat';
      policyRejectionScore = 100;
      accessMessage = `ACCESS DENIED: Flagged suspicious by ${sus}/${total} VirusTotal vendors.`;
      securityStatus = 'Security Threat — Suspicious VirusTotal Detections';
      recommendation = 'Avoid entering personal or payment details on this link.';
      vtIndicator = {
        id: 'virustotal',
        label: `VirusTotal Suspicious (${sus}/${total})`,
        severity: 'warning',
        detail: vt.message,
      };
    } else if (sus === 1) {
      liveReputationStatus = `VirusTotal: 1/${total} suspicious`;
      vtIndicator = {
        id: 'virustotal',
        label: `VirusTotal Minor Flag (1/${total} suspicious)`,
        severity: 'warning',
        detail: vt.message,
      };
    } else {
      liveReputationStatus = `VirusTotal: Clean (0/${total})`;
      vtIndicator = {
        id: 'virustotal',
        label: `VirusTotal Clean (0/${total} vendors)`,
        severity: 'safe',
        detail: vt.message,
      };
    }
  } else if (vt.status === 'not_indexed') {
    liveReputationStatus = 'VirusTotal: Not indexed yet';
    vtIndicator = {
      id: 'virustotal',
      label: 'VirusTotal — No Existing Report',
      severity: 'info',
      detail: vt.message,
    };
  } else {
    liveReputationStatus = vt.configured ? `VirusTotal: ${vt.status}` : 'VirusTotal unavailable (no key / static mode)';
    vtIndicator = {
      id: 'virustotal',
      label: 'VirusTotal Live Check Unavailable',
      severity: 'info',
      detail: vt.message,
    };
  }

  const { level: riskLevel, color: riskColor } = getRiskBand(updatedRisk);

  return {
    ...base,
    accessDecision,
    blockReason,
    accessMessage,
    policyRejectionScore,
    category,
    riskPercentage: updatedRisk,
    riskLevel,
    riskColor,
    securityStatus,
    recommendation,
    domainInfo: {
      ...base.domainInfo,
      liveReputationStatus,
    },
    indicators: [vtIndicator, ...withoutOldVt],
    virusTotal: vt,
  };
}
