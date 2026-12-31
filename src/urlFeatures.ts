/**
 * Shared URL validation, exact registered-domain (eTLD+1) parsing, and
 * 25-feature extraction mirrored 1:1 with ml/features.py.
 *
 * Security note: Never fetches or executes submitted URLs. Rejects unsafe
 * schemes (javascript:, data:, vbscript:, file:, etc.).
 */

export const MULTI_PART_TLDS = new Set([
  'co.in', 'org.in', 'net.in', 'gov.in', 'ac.in', 'edu.in', 'res.in',
  'firm.in', 'gen.in', 'ind.in', 'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
  'com.au', 'org.au', 'net.au', 'edu.au', 'gov.au', 'co.jp', 'co.nz',
  'com.br', 'com.mx', 'com.sg', 'com.hk', 'co.za', 'co.kr', 'com.tr',
  'com.ar', 'com.my', 'com.ph', 'co.id', 'co.th', 'com.vn', 'com.pk',
  'com.bd', 'com.ng', 'com.eg', 'com.sa', 'com.ae',
]);

export const VERIFIED_SHOPPING_DOMAINS = new Set([
  // India major e-commerce & D2C
  'amazon.in', 'flipkart.com', 'myntra.com', 'meesho.com', 'ajio.com',
  'nykaa.com', 'nykaafashion.com', 'tatacliq.com', 'snapdeal.com',
  'croma.com', 'reliancedigital.in', 'jiomart.com', 'bigbasket.com',
  'blinkit.com', 'zeptonow.com', 'swiggy.com', 'zomato.com',
  'firstcry.com', 'lenskart.com', 'boat-lifestyle.com', 'vijaysales.com',
  'shoppersstop.com', 'lifestyle.in', 'lifestylestores.com', 'westside.com',
  'decathlon.in', 'mamaearth.in', 'bewakoof.com', 'pepperfry.com',
  'urbanladder.com', 'indiamart.com', 'tradeindia.com', 'paytmmall.com',
  'shopsy.in', 'purplle.com', 'sugarcosmetics.com', '1mg.com',
  'pharmeasy.in', 'netmeds.com', 'apollopharmacy.in', 'caratlane.com',
  'tanishq.co.in', 'bluestone.com', 'titan.co.in', 'fastrack.in',
  'noise.com', 'gonoise.com', 'oneplus.in', 'mi.com', 'samsung.com',
  'realme.com', 'hp.com', 'dell.com', 'lenovo.com', 'asus.com',
  // Global major e-commerce
  'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.ca', 'amazon.com.au',
  'amazon.co.jp', 'amazon.fr', 'amazon.es', 'amazon.it', 'amazon.sg',
  'apple.com', 'ebay.com', 'ebay.in', 'ebay.co.uk', 'etsy.com',
  'walmart.com', 'target.com', 'bestbuy.com', 'costco.com', 'homedepot.com',
  'lowes.com', 'ikea.com', 'ikea.in', 'aliexpress.com', 'alibaba.com',
  'shopify.com', 'nike.com', 'adidas.com', 'adidas.co.in', 'puma.com',
  'zara.com', 'hm.com', 'uniqlo.com', 'sephora.com', 'asos.com',
  'macys.com', 'nordstrom.com', 'wayfair.com', 'chewy.com', 'newegg.com',
  'bhphotovideo.com', 'booking.com', 'expedia.com', 'makemytrip.com',
  'goibibo.com', 'cleartrip.com', 'bookmyshow.com', 'nykaaman.com',
  'dmart.in', 'dmartready.com', 'licious.in', 'cult.fit', 'zivame.com',
  'clovia.com', 'snitch.co.in', 'thesouledstore.com', 'headphonezone.in',
]);

export const SHOPPING_BRAND_TOKENS = [
  'amazon', 'flipkart', 'myntra', 'meesho', 'ajio', 'nykaa', 'tatacliq',
  'snapdeal', 'croma', 'jiomart', 'bigbasket', 'blinkit', 'zepto',
  'swiggy', 'zomato', 'firstcry', 'lenskart', 'shoppersstop', 'mamaearth',
  'pepperfry', 'shopsy', 'purplle', 'pharmeasy', 'netmeds', 'tanishq',
  'apple', 'ebay', 'etsy', 'walmart', 'target', 'bestbuy', 'ikea',
  'aliexpress', 'alibaba', 'nike', 'adidas', 'puma', 'zara', 'sephora',
  'paytm', 'phonepe', 'gpay', 'makemytrip', 'bookmyshow', 'reliance',
];

export const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'is.gd', 'cutt.ly',
  'shorturl.at', 'ow.ly', 'buff.ly', 'goo.gl', 'tiny.cc', 'rebrand.ly',
  's.id', 'bl.ink', 'v.gd', 'lnkd.in', 'amzn.to', 'fkrt.it', 'u.to',
]);

export const HIGH_RISK_TLDS = new Set([
  'xyz', 'top', 'click', 'buzz', 'gq', 'tk', 'ml', 'cf', 'ga',
  'work', 'zip', 'mov', 'support', 'rest', 'loan', 'cam', 'monster',
  'cyou', 'cfd', 'sbs', 'icu', 'hair', 'quest', 'beauty', 'skin',
  'lol', 'mom', 'boats', 'bond', 'bar', 'surf', 'uno', 'bid',
]);

export const TRUSTED_NON_SHOPPING_TLDS = new Set([
  'edu', 'gov', 'ac.in', 'gov.in', 'edu.in', 'res.in', 'org', 'ac.uk', 'gov.uk',
  'edu.au', 'gov.au',
]);

export const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'secure', 'kyc',
  'account', 'update', 'claim', 'free', 'gift', 'prize', 'reward', 'otp',
  'upi', 'refund', 'winner', 'bonus', 'password', 'passwd', 'bank',
  'suspend', 'suspended', 'urgent', 'alert', 'jackpot', 'lucky', 'lottery',
  'cashback', 'voucher', 'coupon', 'giveaway', 'confirm', 'unlock',
  'billing', 'wallet', 'reset', 'auth', 'checkout-verify', 'mega-sale',
  'flash-sale', '99store', 'clearance', 'unclaimed', 'congrats',
];

export const FEATURE_NAMES = [
  'is_https',
  'url_length',
  'hostname_length',
  'path_length',
  'query_length',
  'dot_count',
  'subdomain_depth',
  'hyphen_count_host',
  'digit_count_host',
  'digit_ratio_host',
  'special_char_count_url',
  'has_at_symbol',
  'has_ip_host',
  'has_punycode',
  'is_shortener',
  'is_high_risk_tld',
  'is_verified_shopping_domain',
  'is_trusted_non_shopping_tld',
  'has_brand_not_verified',
  'is_typosquat_brand',
  'hostname_entropy',
  'suspicious_keyword_count',
  'has_unusual_port',
  'has_open_redirect_param',
  'double_slash_in_path',
] as const;

export type FeatureName = (typeof FEATURE_NAMES)[number];

export interface ParsedUrlDetails {
  rawInput: string;
  normalizedUrl: string;
  scheme: string;
  hostname: string;
  registeredDomain: string;
  subdomain: string;
  tld: string;
  port: string;
  path: string;
  query: string;
  features: Record<FeatureName, number>;
  featureVector: number[];
  matchedBrand: string | null;
  matchedKeywords: string[];
  isVerifiedShopping: boolean;
  isShortener: boolean;
  isHighRiskTld: boolean;
  isTrustedNonShoppingTld: boolean;
  isIpHost: boolean;
  hasPunycode: boolean;
  hasAtSymbol: boolean;
  hasOpenRedirect: boolean;
  hasUnusualPort: boolean;
  isBrandNotVerified: boolean;
  isTyposquat: boolean;
  hostnameEntropy: number;
}

const UNSAFE_SCHEME_RE = /^(?:javascript|data|vbscript|file|blob|about|chrome):/i;

export function normalizeHomoglyphs(text: string): string {
  return text
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/@/g, 'a')
    .replace(/\$/g, 's')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

export function levenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (!a) return b.length;
  if (!b) return a.length;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const curr: number[] = [i];
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      curr.push(Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost));
    }
    prev = curr;
  }
  return prev[b.length];
}

export function isIpHostname(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '');
  if (!clean) return false;
  // IPv4 strict check
  const v4 = clean.split('.');
  if (v4.length === 4 && v4.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255)) {
    return true;
  }
  // IPv6 basic check (contains colon and valid hex/colon/dot chars)
  if (clean.includes(':') && /^[0-9a-fA-F:.]+$/.test(clean)) {
    return true;
  }
  return false;
}

export function extractRegisteredDomain(hostname: string): {
  registeredDomain: string;
  subdomain: string;
  tld: string;
} {
  const host = hostname.toLowerCase().replace(/\.+$/, '');
  if (!host || isIpHostname(host)) {
    return { registeredDomain: host, subdomain: '', tld: '' };
  }
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 1) {
    return { registeredDomain: host, subdomain: '', tld: '' };
  }
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return {
      registeredDomain: parts.slice(-3).join('.'),
      subdomain: parts.slice(0, -3).join('.'),
      tld: lastTwo,
    };
  }
  return {
    registeredDomain: lastTwo,
    subdomain: parts.slice(0, -2).join('.'),
    tld: parts[parts.length - 1],
  };
}

export function shannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = text.length;
  for (const c of counts.values()) {
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function detectBrandSignals(
  hostname: string,
  registeredDomain: string,
  isVerified: boolean
): {
  hasBrandNotVerified: boolean;
  isTyposquat: boolean;
  matchedBrand: string | null;
} {
  if (isVerified || !hostname || isIpHostname(hostname)) {
    return { hasBrandNotVerified: false, isTyposquat: false, matchedBrand: null };
  }

  const hostLower = hostname.toLowerCase();
  const regLower = registeredDomain.toLowerCase();
  const labels = hostLower.split('.').filter(Boolean);
  const regLabel = regLower.includes('.') ? regLower.split('.')[0] : regLower;
  const hostWithoutTld = labels.length > 1 ? labels.slice(0, -1).join('.') : hostLower;
  const hostNorm = normalizeHomoglyphs(hostWithoutTld);
  const regLabelNorm = normalizeHomoglyphs(regLabel);

  let hasBrandNotVerified = false;
  let isTyposquat = false;
  let matchedBrand: string | null = null;

  for (const token of SHOPPING_BRAND_TOKENS) {
    if (token.length < 4) continue;
    if (hostWithoutTld.includes(token)) {
      hasBrandNotVerified = true;
      matchedBrand = matchedBrand ?? token;
    }
    if (hostNorm.includes(token) && !hostWithoutTld.includes(token)) {
      isTyposquat = true;
      hasBrandNotVerified = true;
      matchedBrand = matchedBrand ?? token;
    }

    for (const candidate of [regLabel, regLabelNorm]) {
      const cleaned = candidate.replace(/[^a-z]/g, '');
      if (!cleaned || cleaned.length < 4) continue;
      const maxDist = token.length <= 5 ? 1 : 2;
      if (Math.abs(cleaned.length - token.length) <= maxDist) {
        const dist = levenshtein(cleaned, token);
        if (dist > 0 && dist <= maxDist) {
          isTyposquat = true;
          hasBrandNotVerified = true;
          matchedBrand = matchedBrand ?? token;
        } else if (dist === 0 && candidate !== regLabel) {
          isTyposquat = true;
          hasBrandNotVerified = true;
          matchedBrand = matchedBrand ?? token;
        }
      }
    }
  }

  return { hasBrandNotVerified, isTyposquat, matchedBrand };
}

export function validateAndExtractUrl(rawInput: string):
  | { ok: true; details: ParsedUrlDetails }
  | { ok: false; error: string } {
  const trimmed = (rawInput || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'Please enter a website URL to analyze.' };
  }
  if (/\s/.test(trimmed)) {
    return {
      ok: false,
      error: 'URL cannot contain spaces. Switch to "Paste Checkout Text" or "Offer / WhatsApp Message" to scan messages.',
    };
  }
  if (UNSAFE_SCHEME_RE.test(trimmed)) {
    return {
      ok: false,
      error: 'Blocked unsafe link scheme (e.g., javascript:, data:, file:). Only http:// and https:// URLs can be analyzed safely.',
    };
  }

  const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  const candidate = hasExplicitScheme ? trimmed : `https://${trimmed}`;

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return {
      ok: false,
      error: 'Invalid URL format. Example: https://www.amazon.in/dp/B09G9FPHY6',
    };
  }

  const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') {
    return {
      ok: false,
      error: `Unsupported URL protocol "${scheme}:". Only http:// and https:// URLs are supported.`,
    };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  const hasIp = isIpHostname(hostname);
  if (!hostname || (!hasIp && !hostname.includes('.'))) {
    return {
      ok: false,
      error: 'Invalid domain name. Please include a valid domain extension (e.g., .com, .in, .org, .edu).',
    };
  }
  if (!hasIp && /[^a-z0-9.-]/.test(hostname)) {
    return {
      ok: false,
      error: 'Hostname contains invalid characters.',
    };
  }

  const { registeredDomain, subdomain, tld } = extractRegisteredDomain(hostname);
  const subLabels = subdomain
    .split('.')
    .filter((s) => s.length > 0 && s !== 'www');
  const isVerified = !hasIp && VERIFIED_SHOPPING_DOMAINS.has(registeredDomain);
  const isShortener = !hasIp && URL_SHORTENERS.has(registeredDomain);
  const isHighRiskTld = !hasIp && HIGH_RISK_TLDS.has(tld);
  const isTrustedNonShoppingTld = !hasIp && TRUSTED_NON_SHOPPING_TLDS.has(tld);
  const { hasBrandNotVerified, isTyposquat, matchedBrand } = detectBrandSignals(
    hostname,
    registeredDomain,
    isVerified
  );

  // Mirror Python urlparse path/query normalization: strip trailing empty root slash differences accurately
  const urlForLength = candidate;
  const path = parsed.pathname || '';
  const query = parsed.search ? parsed.search.slice(1) : '';
  const hostLen = hostname.length;
  const digitCount = (hostname.match(/\d/g) || []).length;
  const regLabel = registeredDomain.includes('.')
    ? registeredDomain.split('.')[0]
    : registeredDomain;

  const lowerFull = urlForLength.toLowerCase();
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lowerFull.includes(kw));
  const hasAtSymbol = urlForLength.split('#')[0].includes('@');
  const hasPunycode = hostname.includes('xn--');
  const port = parsed.port || '';
  const hasUnusualPort = Boolean(port && port !== '80' && port !== '443');
  const hasOpenRedirect =
    /(?:redirect|redirect_uri|redirect_url|url|next|goto|return_to|dest|target)=(?:https?(?:%3a|:)|%2f%2f|\/\/)/i.test(
      query
    );
  const doubleSlashInPath = path.includes('//');
  const specialChars = (urlForLength.match(/[@?=&%_~;]/g) || []).length;
  const entropy = Number(shannonEntropy(regLabel).toFixed(6));

  const features: Record<FeatureName, number> = {
    is_https: scheme === 'https' ? 1 : 0,
    url_length: urlForLength.length,
    hostname_length: hostLen,
    path_length: path.length,
    query_length: query.length,
    dot_count: (hostname.match(/\./g) || []).length,
    subdomain_depth: subLabels.length,
    hyphen_count_host: (hostname.match(/-/g) || []).length,
    digit_count_host: digitCount,
    digit_ratio_host: digitCount / Math.max(1, hostLen),
    special_char_count_url: specialChars,
    has_at_symbol: hasAtSymbol ? 1 : 0,
    has_ip_host: hasIp ? 1 : 0,
    has_punycode: hasPunycode ? 1 : 0,
    is_shortener: isShortener ? 1 : 0,
    is_high_risk_tld: isHighRiskTld ? 1 : 0,
    is_verified_shopping_domain: isVerified ? 1 : 0,
    is_trusted_non_shopping_tld: isTrustedNonShoppingTld ? 1 : 0,
    has_brand_not_verified: hasBrandNotVerified ? 1 : 0,
    is_typosquat_brand: isTyposquat ? 1 : 0,
    hostname_entropy: entropy,
    suspicious_keyword_count: matchedKeywords.length,
    has_unusual_port: hasUnusualPort ? 1 : 0,
    has_open_redirect_param: hasOpenRedirect ? 1 : 0,
    double_slash_in_path: doubleSlashInPath ? 1 : 0,
  };

  const featureVector = FEATURE_NAMES.map((name) => features[name]);

  return {
    ok: true,
    details: {
      rawInput: trimmed,
      normalizedUrl: urlForLength,
      scheme,
      hostname,
      registeredDomain,
      subdomain,
      tld,
      port,
      path,
      query,
      features,
      featureVector,
      matchedBrand,
      matchedKeywords,
      isVerifiedShopping: isVerified,
      isShortener,
      isHighRiskTld,
      isTrustedNonShoppingTld,
      isIpHost: hasIp,
      hasPunycode,
      hasAtSymbol,
      hasOpenRedirect,
      hasUnusualPort,
      isBrandNotVerified: hasBrandNotVerified,
      isTyposquat,
      hostnameEntropy: entropy,
    },
  };
}
