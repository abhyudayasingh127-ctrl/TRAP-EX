/**
 * Shared URL validation, exact registered-domain (eTLD+1) parsing, verified
 * shopping & non-shopping category registries, and 30-feature extraction
 * mirrored 1:1 with ml/features.py.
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

// Verified genuine e-commerce & shopping platforms (exact eTLD+1 match only)
export const VERIFIED_SHOPPING_DOMAINS = new Set([
  // India major e-commerce & D2C
  'amazon.in', 'flipkart.com', 'myntra.com', 'meesho.com', 'ajio.com',
  'nykaa.com', 'nykaafashion.com', 'nykaaman.com', 'tatacliq.com',
  'snapdeal.com', 'croma.com', 'reliancedigital.in', 'jiomart.com',
  'bigbasket.com', 'blinkit.com', 'zeptonow.com', 'swiggy.com', 'zomato.com',
  'firstcry.com', 'lenskart.com', 'boat-lifestyle.com', 'vijaysales.com',
  'shoppersstop.com', 'lifestyle.in', 'lifestylestores.com', 'westside.com',
  'decathlon.in', 'mamaearth.in', 'bewakoof.com', 'pepperfry.com',
  'urbanladder.com', 'indiamart.com', 'tradeindia.com', 'paytmmall.com',
  'shopsy.in', 'purplle.com', 'sugarcosmetics.com', '1mg.com',
  'pharmeasy.in', 'netmeds.com', 'apollopharmacy.in', 'caratlane.com',
  'tanishq.co.in', 'bluestone.com', 'titan.co.in', 'fastrack.in',
  'noise.com', 'gonoise.com', 'oneplus.in', 'mi.com', 'samsung.com',
  'realme.com', 'hp.com', 'dell.com', 'lenovo.com', 'asus.com',
  'dmart.in', 'dmartready.com', 'licious.in', 'cult.fit', 'zivame.com',
  'clovia.com', 'snitch.co.in', 'thesouledstore.com', 'headphonezone.in',
  'maxfashion.in', 'pantaloons.com', 'fabindia.com', 'biba.in',
  'wforwoman.com', 'limeroad.com', 'craftsvilla.com', 'chumbak.com',
  'healthkart.com', 'wowskinscience.com', 'mcaffeine.com',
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
  'goibibo.com', 'cleartrip.com', 'bookmyshow.com',
]);

// Verified non-shopping domain registry mapped to specific display categories
export const VERIFIED_NON_SHOPPING_CATEGORIES: Record<string, string> = {
  // Search, Tech & Developer Platforms
  'google.com': 'Search & Tech Website',
  'google.co.in': 'Search & Tech Website',
  'google.co.uk': 'Search & Tech Website',
  'bing.com': 'Search & Tech Website',
  'duckduckgo.com': 'Search & Tech Website',
  'yahoo.com': 'Search & Tech Website',
  'microsoft.com': 'Search & Tech Website',
  'github.com': 'Search & Tech Website',
  'gitlab.com': 'Search & Tech Website',
  'stackoverflow.com': 'Search & Tech Website',
  'mozilla.org': 'Search & Tech Website',
  'cloudflare.com': 'Search & Tech Website',
  'vercel.com': 'Search & Tech Website',
  'netlify.com': 'Search & Tech Website',
  'docker.com': 'Search & Tech Website',
  'kubernetes.io': 'Search & Tech Website',
  'linux.org': 'Search & Tech Website',
  'ubuntu.com': 'Search & Tech Website',
  'python.org': 'Search & Tech Website',
  'nodejs.org': 'Search & Tech Website',
  'reactjs.org': 'Search & Tech Website',
  'typescriptlang.org': 'Search & Tech Website',
  'tailwindcss.com': 'Search & Tech Website',
  'w3.org': 'Search & Tech Website',
  'apache.org': 'Search & Tech Website',
  'gnu.org': 'Search & Tech Website',
  'openai.com': 'Search & Tech Website',
  'anthropic.com': 'Search & Tech Website',
  'deepmind.google': 'Search & Tech Website',
  'notion.so': 'Search & Tech Website',
  'figma.com': 'Search & Tech Website',
  'canva.com': 'Search & Tech Website',
  'dev.to': 'Search & Tech Website',
  'medium.com': 'Search & Tech Website',
  'openstreetmap.org': 'Search & Tech Website',
  'weather.com': 'Search & Tech Website',
  'timeanddate.com': 'Search & Tech Website',
  'archive.org': 'Search & Tech Website',
  // Social Media & Messaging
  'instagram.com': 'Social Media Website',
  'facebook.com': 'Social Media Website',
  'fb.com': 'Social Media Website',
  'whatsapp.com': 'Social Media Website',
  'x.com': 'Social Media Website',
  'twitter.com': 'Social Media Website',
  'linkedin.com': 'Social Media Website',
  'reddit.com': 'Social Media Website',
  'quora.com': 'Social Media Website',
  'pinterest.com': 'Social Media Website',
  'snapchat.com': 'Social Media Website',
  'telegram.org': 'Social Media Website',
  'discord.com': 'Social Media Website',
  'threads.net': 'Social Media Website',
  'tumblr.com': 'Social Media Website',
  // Entertainment & Media
  'youtube.com': 'Entertainment Website',
  'netflix.com': 'Entertainment Website',
  'spotify.com': 'Entertainment Website',
  'hotstar.com': 'Entertainment Website',
  'jiocinema.com': 'Entertainment Website',
  'sonyliv.com': 'Entertainment Website',
  'zee5.com': 'Entertainment Website',
  'primevideo.com': 'Entertainment Website',
  'vimeo.com': 'Entertainment Website',
  'twitch.tv': 'Entertainment Website',
  'imdb.com': 'Entertainment Website',
  'goodreads.com': 'Entertainment Website',
  'espn.com': 'Entertainment Website',
  'cricbuzz.com': 'Entertainment Website',
  'espncricinfo.com': 'Entertainment Website',
  'soundcloud.com': 'Entertainment Website',
  'gaana.com': 'Entertainment Website',
  'jiosaavn.com': 'Entertainment Website',
  'mxplayer.in': 'Entertainment Website',
  // Educational & Reference
  'wikipedia.org': 'Educational Website',
  'coursera.org': 'Educational Website',
  'edx.org': 'Educational Website',
  'khanacademy.org': 'Educational Website',
  'geeksforgeeks.org': 'Educational Website',
  'freecodecamp.org': 'Educational Website',
  'w3schools.com': 'Educational Website',
  'kaggle.com': 'Educational Website',
  'arxiv.org': 'Educational Website',
  'nature.com': 'Educational Website',
  'sciencedirect.com': 'Educational Website',
  'udemy.com': 'Educational Website',
  'byjus.com': 'Educational Website',
  'unacademy.com': 'Educational Website',
  'pw.live': 'Educational Website',
  'vedantu.com': 'Educational Website',
  'toppr.com': 'Educational Website',
  'mit.edu': 'Educational Website',
  'stanford.edu': 'Educational Website',
  'harvard.edu': 'Educational Website',
  'berkeley.edu': 'Educational Website',
  'cmu.edu': 'Educational Website',
  'princeton.edu': 'Educational Website',
  'yale.edu': 'Educational Website',
  'caltech.edu': 'Educational Website',
  'ox.ac.uk': 'Educational Website',
  'cam.ac.uk': 'Educational Website',
  'iitb.ac.in': 'Educational Website',
  'iitd.ac.in': 'Educational Website',
  'iitm.ac.in': 'Educational Website',
  'iisc.ac.in': 'Educational Website',
  'nptel.ac.in': 'Educational Website',
  'du.ac.in': 'Educational Website',
  'bhu.ac.in': 'Educational Website',
  'jnu.ac.in': 'Educational Website',
  'bits-pilani.ac.in': 'Educational Website',
  'vit.ac.in': 'Educational Website',
  // Government & Public Institutions
  'india.gov.in': 'Government Website',
  'nic.in': 'Government Website',
  'ugc.gov.in': 'Government Website',
  'isro.gov.in': 'Government Website',
  'cbse.gov.in': 'Government Website',
  'ncert.nic.in': 'Government Website',
  'incometax.gov.in': 'Government Website',
  'uidai.gov.in': 'Government Website',
  'digilocker.gov.in': 'Government Website',
  'epfindia.gov.in': 'Government Website',
  'mygov.in': 'Government Website',
  'nasa.gov': 'Government Website',
  'noaa.gov': 'Government Website',
  'who.int': 'Government Website',
  'un.org': 'Government Website',
  'usa.gov': 'Government Website',
  'gov.uk': 'Government Website',
  // News & Journalism
  'bbc.com': 'News Website',
  'bbc.co.uk': 'News Website',
  'reuters.com': 'News Website',
  'thehindu.com': 'News Website',
  'indianexpress.com': 'News Website',
  'ndtv.com': 'News Website',
  'timesofindia.indiatimes.com': 'News Website',
  'indiatimes.com': 'News Website',
  'hindustantimes.com': 'News Website',
  'livemint.com': 'News Website',
  'economictimes.indiatimes.com': 'News Website',
  'nytimes.com': 'News Website',
  'theguardian.com': 'News Website',
  'apnews.com': 'News Website',
  'cnn.com': 'News Website',
  'forbes.com': 'News Website',
  'bloomberg.com': 'News Website',
  'techcrunch.com': 'News Website',
  'theverge.com': 'News Website',
  'aajtak.in': 'News Website',
  'indiatoday.in': 'News Website',
  // Banking & Financial Services
  'sbi.co.in': 'Banking & Finance Website',
  'onlinesbi.sbi': 'Banking & Finance Website',
  'hdfcbank.com': 'Banking & Finance Website',
  'icicibank.com': 'Banking & Finance Website',
  'axisbank.com': 'Banking & Finance Website',
  'kotak.com': 'Banking & Finance Website',
  'pnbindia.in': 'Banking & Finance Website',
  'bankofbaroda.in': 'Banking & Finance Website',
  'canarabank.com': 'Banking & Finance Website',
  'rbi.org.in': 'Banking & Finance Website',
  'npci.org.in': 'Banking & Finance Website',
  'paypal.com': 'Banking & Finance Website',
  'paytm.com': 'Banking & Finance Website',
  'phonepe.com': 'Banking & Finance Website',
  'razorpay.com': 'Banking & Finance Website',
  'stripe.com': 'Banking & Finance Website',
  'visa.com': 'Banking & Finance Website',
  'mastercard.com': 'Banking & Finance Website',
  'chase.com': 'Banking & Finance Website',
  'bankofamerica.com': 'Banking & Finance Website',
  'citi.com': 'Banking & Finance Website',
  'hsbc.com': 'Banking & Finance Website',
  'zerodha.com': 'Banking & Finance Website',
  'groww.in': 'Banking & Finance Website',
};

export const SHOPPING_BRAND_TOKENS = [
  'amazon', 'flipkart', 'myntra', 'meesho', 'ajio', 'nykaa', 'tatacliq',
  'snapdeal', 'croma', 'jiomart', 'bigbasket', 'blinkit', 'zepto',
  'swiggy', 'zomato', 'firstcry', 'lenskart', 'shoppersstop', 'mamaearth',
  'pepperfry', 'shopsy', 'purplle', 'pharmeasy', 'netmeds', 'tanishq',
  'apple', 'ebay', 'etsy', 'walmart', 'target', 'bestbuy', 'ikea',
  'aliexpress', 'alibaba', 'nike', 'adidas', 'puma', 'zara', 'sephora',
  'makemytrip', 'bookmyshow', 'reliance',
];

export const NON_SHOPPING_BRAND_TOKENS = [
  'google', 'youtube', 'instagram', 'facebook', 'whatsapp', 'netflix',
  'spotify', 'linkedin', 'microsoft', 'paypal', 'paytm', 'phonepe',
  'gpay', 'hdfcbank', 'icicibank', 'axisbank', 'onlinesbi', 'incometax',
  'aadhaar', 'epfo', 'digilocker', 'hotstar', 'twitter', 'snapchat',
  'telegram', 'discord', 'github', 'wikipedia',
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
  'edu', 'gov', 'ac.in', 'gov.in', 'edu.in', 'res.in', 'nic.in',
  'ac.uk', 'gov.uk', 'edu.au', 'gov.au', 'mil', 'int',
]);

export const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'sign-in', 'verify', 'verification', 'secure', 'kyc',
  'account', 'update', 'claim', 'free', 'gift', 'prize', 'reward', 'otp',
  'upi', 'refund', 'winner', 'bonus', 'password', 'passwd', 'bank',
  'suspend', 'suspended', 'urgent', 'alert', 'jackpot', 'lucky', 'lottery',
  'cashback', 'voucher', 'coupon', 'giveaway', 'confirm', 'unlock',
  'billing', 'wallet', 'reset', 'auth', 'checkout-verify', 'mega-sale',
  'flash-sale', '99store', 'clearance', 'unclaimed', 'congrats', 'airdrop',
];

export const SHOPPING_PATH_HINTS = [
  '/dp/', '/product/', '/products/', '/p/', '/shop', '/store', '/cart',
  '/checkout', '/buy', '/orders', '/wishlist', '/deals', '/sale',
  '/category/', '/grocery', '/beauty', '/shoes', '/fashion',
];

export const GENERIC_INFO_PATH_HINTS = [
  '/docs', '/wiki', '/research', '/about', '/blog', '/news', '/courses',
  '/contact', '/articles', '/tutorials', '/watch', '/reel', '/posts',
  '/profile', '/explore', '/status', '/services', '/help', '/portfolio',
  '/projects', '/resume', '/menu',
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
  'is_verified_non_shopping_domain',
  'has_non_shopping_brand_not_verified',
  'is_typosquat_non_shopping_brand',
  'has_shopping_path_hint',
  'has_generic_info_path_hint',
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
  matchedNonShoppingBrand: string | null;
  matchedKeywords: string[];
  verifiedNonShoppingCategory: string | null;
  isVerifiedShopping: boolean;
  isVerifiedNonShopping: boolean;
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
  isNonShoppingBrandNotVerified: boolean;
  isNonShoppingTyposquat: boolean;
  hasShoppingPathHint: boolean;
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
  const v4 = clean.split('.');
  if (v4.length === 4 && v4.every((part) => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255)) {
    return true;
  }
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

function detectTokenSignals(
  hostname: string,
  registeredDomain: string,
  isVerified: boolean,
  tokens: string[]
): {
  hasBrand: boolean;
  isTyposquat: boolean;
  matchedBrand: string | null;
} {
  if (isVerified || !hostname || isIpHostname(hostname)) {
    return { hasBrand: false, isTyposquat: false, matchedBrand: null };
  }

  const hostLower = hostname.toLowerCase();
  const regLower = registeredDomain.toLowerCase();
  const labels = hostLower.split('.').filter(Boolean);
  const regLabel = regLower.includes('.') ? regLower.split('.')[0] : regLower;
  const hostWithoutTld = labels.length > 1 ? labels.slice(0, -1).join('.') : hostLower;
  const hostNorm = normalizeHomoglyphs(hostWithoutTld);
  const regLabelNorm = normalizeHomoglyphs(regLabel);

  let hasBrand = false;
  let isTyposquat = false;
  let matchedBrand: string | null = null;

  for (const token of tokens) {
    if (token.length < 4) continue;
    if (hostWithoutTld.includes(token)) {
      hasBrand = true;
      matchedBrand = matchedBrand ?? token;
    }
    if (hostNorm.includes(token) && !hostWithoutTld.includes(token)) {
      isTyposquat = true;
      hasBrand = true;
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
          hasBrand = true;
          matchedBrand = matchedBrand ?? token;
        } else if (dist === 0 && candidate !== regLabel) {
          isTyposquat = true;
          hasBrand = true;
          matchedBrand = matchedBrand ?? token;
        }
      }
    }
  }

  return { hasBrand, isTyposquat, matchedBrand };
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
  const isVerifiedShopping = !hasIp && VERIFIED_SHOPPING_DOMAINS.has(registeredDomain);
  const verifiedNonShoppingCategory = !hasIp
    ? (VERIFIED_NON_SHOPPING_CATEGORIES[registeredDomain] ??
        VERIFIED_NON_SHOPPING_CATEGORIES[hostname] ??
        null)
    : null;
  const isVerifiedNonShopping = verifiedNonShoppingCategory !== null;
  const isShortener = !hasIp && URL_SHORTENERS.has(registeredDomain);
  const isHighRiskTld = !hasIp && HIGH_RISK_TLDS.has(tld);
  const isTrustedNonShoppingTld = !hasIp && TRUSTED_NON_SHOPPING_TLDS.has(tld);

  const shopSig = detectTokenSignals(
    hostname,
    registeredDomain,
    isVerifiedShopping,
    SHOPPING_BRAND_TOKENS
  );
  const nonShopSig = detectTokenSignals(
    hostname,
    registeredDomain,
    isVerifiedNonShopping,
    NON_SHOPPING_BRAND_TOKENS
  );

  const urlForLength = candidate;
  const path = parsed.pathname || '';
  const query = parsed.search ? parsed.search.slice(1) : '';
  const hostLen = hostname.length;
  const digitCount = (hostname.match(/\d/g) || []).length;
  const regLabel = registeredDomain.includes('.')
    ? registeredDomain.split('.')[0]
    : registeredDomain;

  const lowerFull = urlForLength.toLowerCase();
  const lowerPath = path.toLowerCase();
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
  const hasShoppingPathHint = SHOPPING_PATH_HINTS.some((h) => lowerPath.includes(h));
  const hasGenericInfoPathHint = GENERIC_INFO_PATH_HINTS.some((h) => lowerPath.includes(h));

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
    is_verified_shopping_domain: isVerifiedShopping ? 1 : 0,
    is_trusted_non_shopping_tld: isTrustedNonShoppingTld ? 1 : 0,
    has_brand_not_verified: shopSig.hasBrand ? 1 : 0,
    is_typosquat_brand: shopSig.isTyposquat ? 1 : 0,
    hostname_entropy: entropy,
    suspicious_keyword_count: matchedKeywords.length,
    has_unusual_port: hasUnusualPort ? 1 : 0,
    has_open_redirect_param: hasOpenRedirect ? 1 : 0,
    double_slash_in_path: doubleSlashInPath ? 1 : 0,
    is_verified_non_shopping_domain: isVerifiedNonShopping ? 1 : 0,
    has_non_shopping_brand_not_verified: nonShopSig.hasBrand ? 1 : 0,
    is_typosquat_non_shopping_brand: nonShopSig.isTyposquat ? 1 : 0,
    has_shopping_path_hint: hasShoppingPathHint ? 1 : 0,
    has_generic_info_path_hint: hasGenericInfoPathHint ? 1 : 0,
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
      matchedBrand: shopSig.matchedBrand,
      matchedNonShoppingBrand: nonShopSig.matchedBrand,
      matchedKeywords,
      verifiedNonShoppingCategory,
      isVerifiedShopping,
      isVerifiedNonShopping,
      isShortener,
      isHighRiskTld,
      isTrustedNonShoppingTld,
      isIpHost: hasIp,
      hasPunycode,
      hasAtSymbol,
      hasOpenRedirect,
      hasUnusualPort,
      isBrandNotVerified: shopSig.hasBrand,
      isTyposquat: shopSig.isTyposquat,
      isNonShoppingBrandNotVerified: nonShopSig.hasBrand,
      isNonShoppingTyposquat: nonShopSig.isTyposquat,
      hasShoppingPathHint,
      hostnameEntropy: entropy,
    },
  };
}
