"""Shared URL parsing, exact registered-domain matching, and 30-feature extractor.

Supports 6 distinct ML classes:
  0 - genuine_shopping
  1 - genuine_non_shopping
  2 - fake_shopping
  3 - phishing
  4 - suspicious
  5 - unknown

Mirrored 1:1 in src/urlFeatures.ts so browser Random Forest inference matches
Python Scikit-learn predictions with exact feature parity.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

MULTI_PART_TLDS = {
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "res.in",
    "firm.in", "gen.in", "ind.in", "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "org.au", "net.au", "edu.au", "gov.au", "co.jp", "co.nz",
    "com.br", "com.mx", "com.sg", "com.hk", "co.za", "co.kr", "com.tr",
    "com.ar", "com.my", "com.ph", "co.id", "co.th", "com.vn", "com.pk",
    "com.bd", "com.ng", "com.eg", "com.sa", "com.ae",
}

# Verified genuine e-commerce & shopping platforms (exact eTLD+1 match only)
VERIFIED_SHOPPING_DOMAINS = {
    # India major e-commerce & D2C
    "amazon.in", "flipkart.com", "myntra.com", "meesho.com", "ajio.com",
    "nykaa.com", "nykaafashion.com", "nykaaman.com", "tatacliq.com",
    "snapdeal.com", "croma.com", "reliancedigital.in", "jiomart.com",
    "bigbasket.com", "blinkit.com", "zeptonow.com", "swiggy.com", "zomato.com",
    "firstcry.com", "lenskart.com", "boat-lifestyle.com", "vijaysales.com",
    "shoppersstop.com", "lifestyle.in", "lifestylestores.com", "westside.com",
    "decathlon.in", "mamaearth.in", "bewakoof.com", "pepperfry.com",
    "urbanladder.com", "indiamart.com", "tradeindia.com", "paytmmall.com",
    "shopsy.in", "purplle.com", "sugarcosmetics.com", "1mg.com",
    "pharmeasy.in", "netmeds.com", "apollopharmacy.in", "caratlane.com",
    "tanishq.co.in", "bluestone.com", "titan.co.in", "fastrack.in",
    "noise.com", "gonoise.com", "oneplus.in", "mi.com", "samsung.com",
    "realme.com", "hp.com", "dell.com", "lenovo.com", "asus.com",
    "dmart.in", "dmartready.com", "licious.in", "cult.fit", "zivame.com",
    "clovia.com", "snitch.co.in", "thesouledstore.com", "headphonezone.in",
    "maxfashion.in", "pantaloons.com", "fabindia.com", "biba.in",
    "wforwoman.com", "limeroad.com", "craftsvilla.com", "chumbak.com",
    "healthkart.com", "wowskinscience.com", "mcaffeine.com",
    # Global major e-commerce
    "amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "amazon.com.au",
    "amazon.co.jp", "amazon.fr", "amazon.es", "amazon.it", "amazon.sg",
    "apple.com", "ebay.com", "ebay.in", "ebay.co.uk", "etsy.com",
    "walmart.com", "target.com", "bestbuy.com", "costco.com", "homedepot.com",
    "lowes.com", "ikea.com", "ikea.in", "aliexpress.com", "alibaba.com",
    "shopify.com", "nike.com", "adidas.com", "adidas.co.in", "puma.com",
    "zara.com", "hm.com", "uniqlo.com", "sephora.com", "asos.com",
    "macys.com", "nordstrom.com", "wayfair.com", "chewy.com", "newegg.com",
    "bhphotovideo.com", "booking.com", "expedia.com", "makemytrip.com",
    "goibibo.com", "cleartrip.com", "bookmyshow.com",
}

# Verified non-shopping domain registry mapped to specific display categories
VERIFIED_NON_SHOPPING_CATEGORIES: Dict[str, str] = {
    # Search, Tech & Developer Platforms
    "google.com": "Search & Tech Website",
    "google.co.in": "Search & Tech Website",
    "google.co.uk": "Search & Tech Website",
    "bing.com": "Search & Tech Website",
    "duckduckgo.com": "Search & Tech Website",
    "yahoo.com": "Search & Tech Website",
    "microsoft.com": "Search & Tech Website",
    "github.com": "Search & Tech Website",
    "gitlab.com": "Search & Tech Website",
    "stackoverflow.com": "Search & Tech Website",
    "mozilla.org": "Search & Tech Website",
    "cloudflare.com": "Search & Tech Website",
    "vercel.com": "Search & Tech Website",
    "netlify.com": "Search & Tech Website",
    "docker.com": "Search & Tech Website",
    "kubernetes.io": "Search & Tech Website",
    "linux.org": "Search & Tech Website",
    "ubuntu.com": "Search & Tech Website",
    "python.org": "Search & Tech Website",
    "nodejs.org": "Search & Tech Website",
    "reactjs.org": "Search & Tech Website",
    "typescriptlang.org": "Search & Tech Website",
    "tailwindcss.com": "Search & Tech Website",
    "w3.org": "Search & Tech Website",
    "apache.org": "Search & Tech Website",
    "gnu.org": "Search & Tech Website",
    "openai.com": "Search & Tech Website",
    "anthropic.com": "Search & Tech Website",
    "deepmind.google": "Search & Tech Website",
    "notion.so": "Search & Tech Website",
    "figma.com": "Search & Tech Website",
    "canva.com": "Search & Tech Website",
    "dev.to": "Search & Tech Website",
    "medium.com": "Search & Tech Website",
    "openstreetmap.org": "Search & Tech Website",
    "weather.com": "Search & Tech Website",
    "timeanddate.com": "Search & Tech Website",
    "archive.org": "Search & Tech Website",
    # Social Media & Messaging
    "instagram.com": "Social Media Website",
    "facebook.com": "Social Media Website",
    "fb.com": "Social Media Website",
    "whatsapp.com": "Social Media Website",
    "x.com": "Social Media Website",
    "twitter.com": "Social Media Website",
    "linkedin.com": "Social Media Website",
    "reddit.com": "Social Media Website",
    "quora.com": "Social Media Website",
    "pinterest.com": "Social Media Website",
    "snapchat.com": "Social Media Website",
    "telegram.org": "Social Media Website",
    "discord.com": "Social Media Website",
    "threads.net": "Social Media Website",
    "tumblr.com": "Social Media Website",
    # Entertainment & Media
    "youtube.com": "Entertainment Website",
    "netflix.com": "Entertainment Website",
    "spotify.com": "Entertainment Website",
    "hotstar.com": "Entertainment Website",
    "jiocinema.com": "Entertainment Website",
    "sonyliv.com": "Entertainment Website",
    "zee5.com": "Entertainment Website",
    "primevideo.com": "Entertainment Website",
    "vimeo.com": "Entertainment Website",
    "twitch.tv": "Entertainment Website",
    "imdb.com": "Entertainment Website",
    "goodreads.com": "Entertainment Website",
    "espn.com": "Entertainment Website",
    "cricbuzz.com": "Entertainment Website",
    "espncricinfo.com": "Entertainment Website",
    "soundcloud.com": "Entertainment Website",
    "gaana.com": "Entertainment Website",
    "jiosaavn.com": "Entertainment Website",
    "mxplayer.in": "Entertainment Website",
    # Educational & Reference
    "wikipedia.org": "Educational Website",
    "coursera.org": "Educational Website",
    "edx.org": "Educational Website",
    "khanacademy.org": "Educational Website",
    "geeksforgeeks.org": "Educational Website",
    "freecodecamp.org": "Educational Website",
    "w3schools.com": "Educational Website",
    "kaggle.com": "Educational Website",
    "arxiv.org": "Educational Website",
    "nature.com": "Educational Website",
    "sciencedirect.com": "Educational Website",
    "udemy.com": "Educational Website",
    "byjus.com": "Educational Website",
    "unacademy.com": "Educational Website",
    "pw.live": "Educational Website",
    "vedantu.com": "Educational Website",
    "toppr.com": "Educational Website",
    "mit.edu": "Educational Website",
    "stanford.edu": "Educational Website",
    "harvard.edu": "Educational Website",
    "berkeley.edu": "Educational Website",
    "cmu.edu": "Educational Website",
    "princeton.edu": "Educational Website",
    "yale.edu": "Educational Website",
    "caltech.edu": "Educational Website",
    "ox.ac.uk": "Educational Website",
    "cam.ac.uk": "Educational Website",
    "iitb.ac.in": "Educational Website",
    "iitd.ac.in": "Educational Website",
    "iitm.ac.in": "Educational Website",
    "iisc.ac.in": "Educational Website",
    "nptel.ac.in": "Educational Website",
    "du.ac.in": "Educational Website",
    "bhu.ac.in": "Educational Website",
    "jnu.ac.in": "Educational Website",
    "bits-pilani.ac.in": "Educational Website",
    "vit.ac.in": "Educational Website",
    # Government & Public Institutions
    "india.gov.in": "Government Website",
    "nic.in": "Government Website",
    "ugc.gov.in": "Government Website",
    "isro.gov.in": "Government Website",
    "cbse.gov.in": "Government Website",
    "ncert.nic.in": "Government Website",
    "incometax.gov.in": "Government Website",
    "uidai.gov.in": "Government Website",
    "digilocker.gov.in": "Government Website",
    "epfindia.gov.in": "Government Website",
    "mygov.in": "Government Website",
    "nasa.gov": "Government Website",
    "noaa.gov": "Government Website",
    "who.int": "Government Website",
    "un.org": "Government Website",
    "usa.gov": "Government Website",
    "gov.uk": "Government Website",
    # News & Journalism
    "bbc.com": "News Website",
    "bbc.co.uk": "News Website",
    "reuters.com": "News Website",
    "thehindu.com": "News Website",
    "indianexpress.com": "News Website",
    "ndtv.com": "News Website",
    "timesofindia.indiatimes.com": "News Website",
    "indiatimes.com": "News Website",
    "hindustantimes.com": "News Website",
    "livemint.com": "News Website",
    "economictimes.indiatimes.com": "News Website",
    "nytimes.com": "News Website",
    "theguardian.com": "News Website",
    "apnews.com": "News Website",
    "cnn.com": "News Website",
    "forbes.com": "News Website",
    "bloomberg.com": "News Website",
    "techcrunch.com": "News Website",
    "theverge.com": "News Website",
    "aajtak.in": "News Website",
    "indiatoday.in": "News Website",
    # Banking & Financial Services
    "sbi.co.in": "Banking & Finance Website",
    "onlinesbi.sbi": "Banking & Finance Website",
    "hdfcbank.com": "Banking & Finance Website",
    "icicibank.com": "Banking & Finance Website",
    "axisbank.com": "Banking & Finance Website",
    "kotak.com": "Banking & Finance Website",
    "pnbindia.in": "Banking & Finance Website",
    "bankofbaroda.in": "Banking & Finance Website",
    "canarabank.com": "Banking & Finance Website",
    "rbi.org.in": "Banking & Finance Website",
    "npci.org.in": "Banking & Finance Website",
    "paypal.com": "Banking & Finance Website",
    "paytm.com": "Banking & Finance Website",
    "phonepe.com": "Banking & Finance Website",
    "razorpay.com": "Banking & Finance Website",
    "stripe.com": "Banking & Finance Website",
    "visa.com": "Banking & Finance Website",
    "mastercard.com": "Banking & Finance Website",
    "chase.com": "Banking & Finance Website",
    "bankofamerica.com": "Banking & Finance Website",
    "citi.com": "Banking & Finance Website",
    "hsbc.com": "Banking & Finance Website",
    "zerodha.com": "Banking & Finance Website",
    "groww.in": "Banking & Finance Website",
}

SHOPPING_BRAND_TOKENS = [
    "amazon", "flipkart", "myntra", "meesho", "ajio", "nykaa", "tatacliq",
    "snapdeal", "croma", "jiomart", "bigbasket", "blinkit", "zepto",
    "swiggy", "zomato", "firstcry", "lenskart", "shoppersstop", "mamaearth",
    "pepperfry", "shopsy", "purplle", "pharmeasy", "netmeds", "tanishq",
    "apple", "ebay", "etsy", "walmart", "target", "bestbuy", "ikea",
    "aliexpress", "alibaba", "nike", "adidas", "puma", "zara", "sephora",
    "makemytrip", "bookmyshow", "reliance",
]

NON_SHOPPING_BRAND_TOKENS = [
    "google", "youtube", "instagram", "facebook", "whatsapp", "netflix",
    "spotify", "linkedin", "microsoft", "paypal", "paytm", "phonepe",
    "gpay", "hdfcbank", "icicibank", "axisbank", "onlinesbi", "incometax",
    "aadhaar", "epfo", "digilocker", "hotstar", "twitter", "snapchat",
    "telegram", "discord", "github", "wikipedia",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly",
    "shorturl.at", "ow.ly", "buff.ly", "goo.gl", "tiny.cc", "rebrand.ly",
    "s.id", "bl.ink", "v.gd", "lnkd.in", "amzn.to", "fkrt.it", "u.to",
}

HIGH_RISK_TLDS = {
    "xyz", "top", "click", "buzz", "gq", "tk", "ml", "cf", "ga",
    "work", "zip", "mov", "support", "rest", "loan", "cam", "monster",
    "cyou", "cfd", "sbs", "icu", "hair", "quest", "beauty", "skin",
    "lol", "mom", "boats", "bond", "bar", "surf", "uno", "bid",
}

TRUSTED_NON_SHOPPING_TLDS = {
    "edu", "gov", "ac.in", "gov.in", "edu.in", "res.in", "nic.in",
    "ac.uk", "gov.uk", "edu.au", "gov.au", "mil", "int",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "kyc",
    "account", "update", "claim", "free", "gift", "prize", "reward", "otp",
    "upi", "refund", "winner", "bonus", "password", "passwd", "bank",
    "suspend", "suspended", "urgent", "alert", "jackpot", "lucky", "lottery",
    "cashback", "voucher", "coupon", "giveaway", "confirm", "unlock",
    "billing", "wallet", "reset", "auth", "checkout-verify", "mega-sale",
    "flash-sale", "99store", "clearance", "unclaimed", "congrats", "airdrop",
]

SHOPPING_PATH_HINTS = [
    "/dp/", "/product/", "/products/", "/p/", "/shop", "/store", "/cart",
    "/checkout", "/buy", "/orders", "/wishlist", "/deals", "/sale",
    "/category/", "/grocery", "/beauty", "/shoes", "/fashion",
]

GENERIC_INFO_PATH_HINTS = [
    "/docs", "/wiki", "/research", "/about", "/blog", "/news", "/courses",
    "/contact", "/articles", "/tutorials", "/watch", "/reel", "/posts",
    "/profile", "/explore", "/status", "/services", "/help", "/portfolio",
    "/projects", "/resume", "/menu",
]

FEATURE_NAMES: List[str] = [
    "is_https",
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "subdomain_depth",
    "hyphen_count_host",
    "digit_count_host",
    "digit_ratio_host",
    "special_char_count_url",
    "has_at_symbol",
    "has_ip_host",
    "has_punycode",
    "is_shortener",
    "is_high_risk_tld",
    "is_verified_shopping_domain",
    "is_trusted_non_shopping_tld",
    "has_brand_not_verified",
    "is_typosquat_brand",
    "hostname_entropy",
    "suspicious_keyword_count",
    "has_unusual_port",
    "has_open_redirect_param",
    "double_slash_in_path",
    "is_verified_non_shopping_domain",
    "has_non_shopping_brand_not_verified",
    "is_typosquat_non_shopping_brand",
    "has_shopping_path_hint",
    "has_generic_info_path_hint",
]

CLASS_NAMES: List[str] = [
    "genuine_shopping",
    "genuine_non_shopping",
    "fake_shopping",
    "phishing",
    "suspicious",
    "unknown",
]


def _normalize_homoglyphs(text: str) -> str:
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("7", "t")
        .replace("@", "a")
        .replace("$", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def is_ip_hostname(hostname: str) -> bool:
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def extract_registered_domain(hostname: str) -> Tuple[str, str, str]:
    """Return (registered_domain, subdomain, tld) using multi-part eTLD rules."""
    host = hostname.lower().rstrip(".")
    if not host or is_ip_hostname(host):
        return host, "", ""
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 1:
        return host, "", ""
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        reg = ".".join(parts[-3:])
        sub = ".".join(parts[:-3])
        return reg, sub, last_two
    reg = last_two
    sub = ".".join(parts[:-2])
    return reg, sub, parts[-1]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _detect_tokens_signals(
    hostname: str,
    registered_domain: str,
    is_verified: bool,
    tokens: List[str],
) -> Tuple[bool, bool, Optional[str]]:
    if is_verified or not hostname or is_ip_hostname(hostname):
        return False, False, None

    host_lower = hostname.lower()
    reg_lower = registered_domain.lower()
    labels = [p for p in host_lower.split(".") if p]
    reg_label = reg_lower.split(".")[0] if "." in reg_lower else reg_lower
    host_without_tld = ".".join(labels[:-1]) if len(labels) > 1 else host_lower
    host_norm = _normalize_homoglyphs(host_without_tld)
    reg_label_norm = _normalize_homoglyphs(reg_label)

    has_brand = False
    is_typosquat = False
    matched: Optional[str] = None

    for token in tokens:
        if len(token) < 4:
            continue
        if token in host_without_tld:
            has_brand = True
            matched = matched or token
        if token in host_norm and token not in host_without_tld:
            is_typosquat = True
            has_brand = True
            matched = matched or token

        for candidate in (reg_label, reg_label_norm):
            cleaned = re.sub(r"[^a-z]", "", candidate)
            if not cleaned or len(cleaned) < 4:
                continue
            max_dist = 1 if len(token) <= 5 else 2
            if abs(len(cleaned) - len(token)) <= max_dist:
                dist = _levenshtein(cleaned, token)
                if 0 < dist <= max_dist:
                    is_typosquat = True
                    has_brand = True
                    matched = matched or token
                elif dist == 0 and candidate != reg_label:
                    is_typosquat = True
                    has_brand = True
                    matched = matched or token

    return has_brand, is_typosquat, matched


def extract_features_dict(raw_url: str) -> Dict[str, float]:
    url_str = raw_url.strip()
    if "://" not in url_str:
        url_str = "https://" + url_str
    parsed = urlparse(url_str)

    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or ""
    query = parsed.query or ""
    port = parsed.port

    reg_domain, subdomain, tld = extract_registered_domain(hostname)
    sub_labels = [s for s in subdomain.split(".") if s and s != "www"]
    has_ip = is_ip_hostname(hostname)
    is_verified_shop = (not has_ip) and (reg_domain in VERIFIED_SHOPPING_DOMAINS)
    is_verified_non_shop = (not has_ip) and (
        reg_domain in VERIFIED_NON_SHOPPING_CATEGORIES
        or hostname in VERIFIED_NON_SHOPPING_CATEGORIES
    )
    is_shortener = (not has_ip) and (reg_domain in URL_SHORTENERS)
    is_high_risk_tld = (not has_ip) and (tld in HIGH_RISK_TLDS)
    is_trusted_non_shop_tld = (not has_ip) and (tld in TRUSTED_NON_SHOPPING_TLDS)

    has_shop_brand_unverified, is_shop_typo, _ = _detect_tokens_signals(
        hostname, reg_domain, is_verified_shop, SHOPPING_BRAND_TOKENS
    )
    has_non_shop_brand_unverified, is_non_shop_typo, _ = _detect_tokens_signals(
        hostname, reg_domain, is_verified_non_shop, NON_SHOPPING_BRAND_TOKENS
    )

    host_len = len(hostname)
    digit_count = sum(1 for c in hostname if c.isdigit())
    reg_label = reg_domain.split(".")[0] if "." in reg_domain else reg_domain

    lower_full = url_str.lower()
    lower_path = path.lower()
    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_full)
    has_at = 1.0 if "@" in url_str.split("#")[0] else 0.0
    has_puny = 1.0 if "xn--" in hostname else 0.0
    has_unusual_port = 1.0 if (port is not None and port not in (80, 443)) else 0.0
    has_open_redirect = (
        1.0
        if re.search(
            r"(?:redirect|redirect_uri|redirect_url|url|next|goto|return_to|dest|target)=(?:https?(?:%3a|:)|%2f%2f|//)",
            query.lower(),
        )
        else 0.0
    )
    double_slash_path = 1.0 if "//" in path else 0.0
    special_chars = sum(1 for c in url_str if c in "@?=&%_~;")
    has_shopping_path = 1.0 if any(h in lower_path for h in SHOPPING_PATH_HINTS) else 0.0
    has_generic_info_path = 1.0 if any(h in lower_path for h in GENERIC_INFO_PATH_HINTS) else 0.0

    return {
        "is_https": 1.0 if scheme == "https" else 0.0,
        "url_length": float(len(url_str)),
        "hostname_length": float(host_len),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "dot_count": float(hostname.count(".")),
        "subdomain_depth": float(len(sub_labels)),
        "hyphen_count_host": float(hostname.count("-")),
        "digit_count_host": float(digit_count),
        "digit_ratio_host": float(digit_count / max(1, host_len)),
        "special_char_count_url": float(special_chars),
        "has_at_symbol": has_at,
        "has_ip_host": 1.0 if has_ip else 0.0,
        "has_punycode": has_puny,
        "is_shortener": 1.0 if is_shortener else 0.0,
        "is_high_risk_tld": 1.0 if is_high_risk_tld else 0.0,
        "is_verified_shopping_domain": 1.0 if is_verified_shop else 0.0,
        "is_trusted_non_shopping_tld": 1.0 if is_trusted_non_shop_tld else 0.0,
        "has_brand_not_verified": 1.0 if has_shop_brand_unverified else 0.0,
        "is_typosquat_brand": 1.0 if is_shop_typo else 0.0,
        "hostname_entropy": round(shannon_entropy(reg_label), 6),
        "suspicious_keyword_count": float(keyword_hits),
        "has_unusual_port": has_unusual_port,
        "has_open_redirect_param": has_open_redirect,
        "double_slash_in_path": double_slash_path,
        "is_verified_non_shopping_domain": 1.0 if is_verified_non_shop else 0.0,
        "has_non_shopping_brand_not_verified": 1.0 if has_non_shop_brand_unverified else 0.0,
        "is_typosquat_non_shopping_brand": 1.0 if is_non_shop_typo else 0.0,
        "has_shopping_path_hint": has_shopping_path,
        "has_generic_info_path_hint": has_generic_info_path,
    }


def extract_feature_vector(raw_url: str) -> List[float]:
    d = extract_features_dict(raw_url)
    return [d[name] for name in FEATURE_NAMES]
