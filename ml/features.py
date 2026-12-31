"""Shared URL parsing, exact registered-domain matching, and 25-feature extractor.

This module is mirrored 1:1 in src/urlFeatures.ts so browser Random Forest
inference matches Python Scikit-learn predictions with exact feature parity.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import urlparse

MULTI_PART_TLDS = {
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "res.in",
    "firm.in", "gen.in", "ind.in", "co.uk", "org.uk", "gov.uk", "ac.uk",
    "com.au", "org.au", "net.au", "edu.au", "gov.au", "co.jp", "co.nz",
    "com.br", "com.mx", "com.sg", "com.hk", "co.za", "co.kr", "com.tr",
    "com.ar", "com.my", "com.ph", "co.id", "co.th", "com.vn", "com.pk",
    "com.bd", "com.ng", "com.eg", "com.sa", "com.ae",
}

VERIFIED_SHOPPING_DOMAINS = {
    # India major e-commerce & D2C
    "amazon.in", "flipkart.com", "myntra.com", "meesho.com", "ajio.com",
    "nykaa.com", "nykaafashion.com", "tatacliq.com", "snapdeal.com",
    "croma.com", "reliancedigital.in", "jiomart.com", "bigbasket.com",
    "blinkit.com", "zeptonow.com", "swiggy.com", "zomato.com",
    "firstcry.com", "lenskart.com", "boat-lifestyle.com", "vijaysales.com",
    "shoppersstop.com", "lifestyle.in", "lifestylestores.com", "westside.com",
    "decathlon.in", "mamaearth.in", "bewakoof.com", "pepperfry.com",
    "urbanladder.com", "indiamart.com", "tradeindia.com", "paytmmall.com",
    "shopsy.in", "purplle.com", "sugarcosmetics.com", "1mg.com",
    "pharmeasy.in", "netmeds.com", "apollopharmacy.in", "caratlane.com",
    "tanishq.co.in", "bluestone.com", "titan.co.in", "fastrack.in",
    "noise.com", "gonoise.com", "oneplus.in", "mi.com", "samsung.com",
    "realme.com", "hp.com", "dell.com", "lenovo.com", "asus.com",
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
    "goibibo.com", "cleartrip.com", "bookmyshow.com", "nykaaman.com",
    "dmart.in", "dmartready.com", "licious.in", "cult.fit", "zivame.com",
    "clovia.com", "snitch.co.in", "thesouledstore.com", "headphonezone.in",
}

SHOPPING_BRAND_TOKENS = [
    "amazon", "flipkart", "myntra", "meesho", "ajio", "nykaa", "tatacliq",
    "snapdeal", "croma", "jiomart", "bigbasket", "blinkit", "zepto",
    "swiggy", "zomato", "firstcry", "lenskart", "shoppersstop", "mamaearth",
    "pepperfry", "shopsy", "purplle", "pharmeasy", "netmeds", "tanishq",
    "apple", "ebay", "etsy", "walmart", "target", "bestbuy", "ikea",
    "aliexpress", "alibaba", "nike", "adidas", "puma", "zara", "sephora",
    "paytm", "phonepe", "gpay", "makemytrip", "bookmyshow", "reliance",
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
    "edu", "gov", "ac.in", "gov.in", "edu.in", "res.in", "org", "ac.uk", "gov.uk",
    "edu.au", "gov.au",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "kyc",
    "account", "update", "claim", "free", "gift", "prize", "reward", "otp",
    "upi", "refund", "winner", "bonus", "password", "passwd", "bank",
    "suspend", "suspended", "urgent", "alert", "jackpot", "lucky", "lottery",
    "cashback", "voucher", "coupon", "giveaway", "confirm", "unlock",
    "billing", "wallet", "reset", "auth", "checkout-verify", "mega-sale",
    "flash-sale", "99store", "clearance", "unclaimed", "congrats",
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
]

CLASS_NAMES: List[str] = [
    "genuine_shopping",
    "fake_shopping",
    "phishing",
    "normal",
    "suspicious",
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


def _detect_brand_signals(
    hostname: str, registered_domain: str, is_verified: bool
) -> Tuple[bool, bool]:
    """Return (has_brand_not_verified, is_typosquat_brand)."""
    if is_verified or not hostname or is_ip_hostname(hostname):
        return False, False

    host_lower = hostname.lower()
    reg_lower = registered_domain.lower()
    labels = [p for p in host_lower.split(".") if p]
    reg_label = reg_lower.split(".")[0] if "." in reg_lower else reg_lower
    # Ignore pure TLD labels when checking brand tokens
    host_without_tld = ".".join(labels[:-1]) if len(labels) > 1 else host_lower
    host_norm = _normalize_homoglyphs(host_without_tld)
    reg_label_norm = _normalize_homoglyphs(reg_label)

    has_brand_not_verified = False
    is_typosquat = False

    for token in SHOPPING_BRAND_TOKENS:
        if len(token) < 4:
            continue
        if token in host_without_tld:
            # Skip known unrelated legitimate substring collisions (e.g., "target" inside non-brand words if needed)
            has_brand_not_verified = True
        if token in host_norm and token not in host_without_tld:
            is_typosquat = True
            has_brand_not_verified = True

        # Check fuzzy edit distance on the registered domain primary label
        for candidate in (reg_label, reg_label_norm):
            cleaned = re.sub(r"[^a-z]", "", candidate)
            if not cleaned or len(cleaned) < 4:
                continue
            max_dist = 1 if len(token) <= 5 else 2
            if abs(len(cleaned) - len(token)) <= max_dist:
                dist = _levenshtein(cleaned, token)
                if 0 < dist <= max_dist:
                    is_typosquat = True
                    has_brand_not_verified = True
                elif dist == 0 and candidate != reg_label:
                    # Homoglyph substitution produced exact brand name
                    is_typosquat = True
                    has_brand_not_verified = True

    return has_brand_not_verified, is_typosquat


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
    is_verified = (not has_ip) and (reg_domain in VERIFIED_SHOPPING_DOMAINS)
    is_shortener = (not has_ip) and (reg_domain in URL_SHORTENERS)
    is_high_risk_tld = (not has_ip) and (tld in HIGH_RISK_TLDS)
    is_trusted_non_shop_tld = (not has_ip) and (tld in TRUSTED_NON_SHOPPING_TLDS)
    has_brand_not_verified, is_typosquat = _detect_brand_signals(
        hostname, reg_domain, is_verified
    )

    host_len = len(hostname)
    digit_count = sum(1 for c in hostname if c.isdigit())
    reg_label = reg_domain.split(".")[0] if "." in reg_domain else reg_domain

    lower_full = url_str.lower()
    keyword_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_full)
    # Count @ in netloc/full URL (excluding harmless mailto; only http/https)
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
        "is_verified_shopping_domain": 1.0 if is_verified else 0.0,
        "is_trusted_non_shopping_tld": 1.0 if is_trusted_non_shop_tld else 0.0,
        "has_brand_not_verified": 1.0 if has_brand_not_verified else 0.0,
        "is_typosquat_brand": 1.0 if is_typosquat else 0.0,
        "hostname_entropy": round(shannon_entropy(reg_label), 6),
        "suspicious_keyword_count": float(keyword_hits),
        "has_unusual_port": has_unusual_port,
        "has_open_redirect_param": has_open_redirect,
        "double_slash_in_path": double_slash_path,
    }


def extract_feature_vector(raw_url: str) -> List[float]:
    d = extract_features_dict(raw_url)
    return [d[name] for name in FEATURE_NAMES]
