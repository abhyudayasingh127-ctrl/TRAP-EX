"""Builds a realistic, balanced, domain-grouped URL dataset for 5-class training.

Classes:
  0 - genuine_shopping
  1 - fake_shopping
  2 - phishing
  3 - normal
  4 - suspicious

Every row includes its registered_domain so train/val/test splits can group by
domain and guarantee ZERO data leakage across splits.
"""

from __future__ import annotations

import csv
import random
from pathlib import Path
from typing import List, Tuple

from features import extract_registered_domain

SEED = 42


def _parse_reg(url: str) -> str:
    from urllib.parse import urlparse
    parsed = urlparse(url)
    reg, _, _ = extract_registered_domain(parsed.hostname or "")
    return reg


def build_rows() -> List[Tuple[str, str, str]]:
    rng = random.Random(SEED)
    rows: List[Tuple[str, str, str]] = []

    # ------------------------------------------------------------------
    # 1. GENUINE SHOPPING URLS (diverse verified registered domains)
    # ------------------------------------------------------------------
    genuine_domains = [
        "amazon.in", "amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca",
        "flipkart.com", "myntra.com", "meesho.com", "ajio.com", "nykaa.com",
        "nykaafashion.com", "tatacliq.com", "snapdeal.com", "croma.com",
        "reliancedigital.in", "jiomart.com", "bigbasket.com", "blinkit.com",
        "zeptonow.com", "swiggy.com", "zomato.com", "firstcry.com",
        "lenskart.com", "boat-lifestyle.com", "vijaysales.com",
        "shoppersstop.com", "lifestylestores.com", "westside.com",
        "decathlon.in", "mamaearth.in", "bewakoof.com", "pepperfry.com",
        "urbanladder.com", "indiamart.com", "shopsy.in", "purplle.com",
        "sugarcosmetics.com", "1mg.com", "pharmeasy.in", "netmeds.com",
        "apollopharmacy.in", "caratlane.com", "tanishq.co.in", "bluestone.com",
        "titan.co.in", "gonoise.com", "oneplus.in", "mi.com", "samsung.com",
        "realme.com", "ebay.com", "etsy.com", "walmart.com", "target.com",
        "bestbuy.com", "costco.com", "homedepot.com", "ikea.com", "ikea.in",
        "aliexpress.com", "alibaba.com", "shopify.com", "nike.com",
        "adidas.com", "adidas.co.in", "puma.com", "zara.com", "hm.com",
        "uniqlo.com", "sephora.com", "asos.com", "macys.com", "nordstrom.com",
        "wayfair.com", "chewy.com", "newegg.com", "booking.com", "expedia.com",
        "makemytrip.com", "goibibo.com", "bookmyshow.com", "dmart.in",
        "licious.in", "zivame.com", "clovia.com", "snitch.co.in",
        "thesouledstore.com", "headphonezone.in", "dell.com", "hp.com",
    ]
    genuine_paths = [
        "/", "/dp/B09G9FPHY6", "/product/wireless-headphones-2410",
        "/p/mens-cotton-kurta-1122", "/search?q=running+shoes",
        "/category/electronics/laptops", "/deals/daily-essentials",
        "/cart", "/orders", "/wishlist", "/beauty/skincare",
        "/grocery/fresh-fruits", "/shoes/sneakers?sort=price_asc",
        "/ap/signin?openid.return_to=https%3A%2F%2Fwww.amazon.in",
        "/account/orders?page=2", "/sale/festive-offer?ref=nav",
        "/help/customer-service", "/checkout/review",
    ]
    for dom in genuine_domains:
        chosen = rng.sample(genuine_paths, 3)
        for p in chosen:
            sub = rng.choice(["www.", "", "www.", "shop."])
            if p.startswith("/ap/") and "amazon" not in dom:
                p = "/account/login?ref=header"
            url = f"https://{sub}{dom}{p}"
            rows.append((url, "genuine_shopping", dom))

    # ------------------------------------------------------------------
    # 2. FAKE SHOPPING / IMPERSONATION URLS
    # ------------------------------------------------------------------
    fake_brands = [
        "amazon", "flipkart", "myntra", "meesho", "ajio", "nykaa", "tatacliq",
        "snapdeal", "croma", "jiomart", "bigbasket", "blinkit", "zepto",
        "firstcry", "lenskart", "apple", "ebay", "walmart", "nike", "adidas",
        "zara", "puma", "bestbuy", "target", "sephora", "shopify", "paytm",
        "bookmyshow", "makemytrip", "ikea",
    ]
    typo_map = {
        "amazon": ["amaz0n", "arnazon", "amzon", "ammazon", "amaznn"],
        "flipkart": ["fl1pkart", "flipkrt", "fllpkart", "flipckart", "f1ipkart"],
        "myntra": ["myntr4", "myntraa", "mnytra", "myntre"],
        "meesho": ["meesh0", "meeshoo", "meshoo", "meeshho"],
        "ajio": ["aj1o", "ajjio", "aji0"],
        "nykaa": ["nykaaa", "nyka4", "nyka", "nvykaa"],
        "apple": ["app1e", "applle", "appIe"],
        "walmart": ["wa1mart", "walmarrt", "walmrt"],
        "nike": ["n1ke", "niike", "nikke"],
        "adidas": ["ad1das", "addidas", "adidass"],
        "paytm": ["paytrn", "paytmm", "p4ytm"],
        "croma": ["cr0ma", "cromaa"],
        "ebay": ["eb4y", "ebbay"],
        "zara": ["z4ra", "zarra"],
        "puma": ["pum4", "pumaa"],
    }
    fake_suffixes = [
        "mega-sale", "free-gift", "99store", "clearance", "flash-deal",
        "festive-offer", "vip-reward", "prize-claim", "discount-zone",
        "official-sale", "big-billion", "diwali-deal", "cashback-hub",
        "loot-deals", "order-track", "refund-portal", "coupon-free",
        "lucky-draw", "exclusive-shop", "warehouse-sale",
    ]
    fake_tlds = [
        "xyz", "top", "click", "buzz", "gq", "tk", "ml", "cf", "work",
        "sbs", "icu", "shop", "online", "site", "store", "com", "net", "info",
    ]
    fake_paths = [
        "/claim", "/offer?free=true", "/checkout?upi=verify",
        "/free-gift/spin", "/mega-sale/99", "/login?next=reward",
        "/refund/claim-now", "/cart/discount-90", "/product/iphone-999",
        "/verify-order", "/",
    ]
    seen_fake_domains = set()
    # Brand + hyphenated lure
    while len(seen_fake_domains) < 120:
        b = rng.choice(fake_brands)
        suf = rng.choice(fake_suffixes)
        tld = rng.choice(fake_tlds)
        dom = f"{b}-{suf}.{tld}"
        if dom in seen_fake_domains:
            continue
        seen_fake_domains.add(dom)
        scheme = rng.choice(["https", "https", "http"])
        sub = rng.choice(["", "www.", "deals.", "claim.offer."])
        p = rng.choice(fake_paths)
        rows.append((f"{scheme}://{sub}{dom}{p}", "fake_shopping", dom))
        if len(rows) % 2 == 0:
            rows.append((f"{scheme}://{dom}{rng.choice(fake_paths)}", "fake_shopping", dom))

    # Typosquats & homoglyphs
    for b, typos in typo_map.items():
        for t in typos:
            tld = rng.choice(["com", "in", "xyz", "top", "shop", "net", "click", "co"])
            dom = f"{t}.{tld}"
            if dom in seen_fake_domains:
                continue
            seen_fake_domains.add(dom)
            scheme = rng.choice(["https", "http"])
            rows.append((f"{scheme}://www.{dom}{rng.choice(fake_paths)}", "fake_shopping", dom))
            rows.append((f"{scheme}://{dom}{rng.choice(fake_paths)}", "fake_shopping", dom))

    # Brand in subdomain of unrelated attacker domain
    attacker_bases = [
        "secure-dealhub.xyz", "claim-portal99.top", "fast-checkout24.click",
        "verify-orders.buzz", "mega-offer-zone.net", "giftbox-promo.com",
        "reward-center-in.info", "discount-mart-88.online", "track-parcel-x.site",
        "refund-desk-now.work", "sale-event-2026.sbs", "vip-coupon-box.icu",
        "bigdeal-gateway.store", "instant-cashback-in.com", "shop-promo-hub.co",
        "loot-bazaar-online.xyz", "win-prize-fast.top", "card-verify-shop.com",
    ]
    for base in attacker_bases:
        b = rng.choice(fake_brands)
        url = f"https://{b}.com.{base}{rng.choice(fake_paths)}"
        rows.append((url, "fake_shopping", base))
        url2 = f"http://{b}-in.official.{base}/login?verify=order"
        rows.append((url2, "fake_shopping", base))

    # ------------------------------------------------------------------
    # 3. PHISHING URLS (credential/KYC/bank/UPI/IP/@/punycode)
    # ------------------------------------------------------------------
    phishing_domains = [
        "sbi-kyc-update-alert.xyz", "hdfc-netbanking-verify.top",
        "icici-account-unlock.click", "axis-card-reward-claim.buzz",
        "upi-refund-verify-2026.gq", "paytm-wallet-kyc-now.tk",
        "phonepe-cashback-claim.ml", "gpay-reward-center.cf",
        "incometax-refund-portal.xyz", "aadhaar-update-verify.top",
        "pan-card-link-urgent.click", "secure-login-auth-check.work",
        "account-suspended-verify.sbs", "billing-confirm-portal.icu",
        "password-reset-secure-in.info", "otp-confirm-banking.online",
        "microsoft-365-auth-login.com", "google-security-alert-2026.net",
        "apple-id-locked-verify.xyz", "paypal-resolution-center.top",
        "netflix-billing-update-99.click", "whatsapp-web-verify-code.buzz",
        "telegram-bonus-airdrop.gq", "courier-customs-fee-pay.xyz",
        "fedex-parcel-hold-confirm.top", "dhl-delivery-fee-update.site",
        "epfo-claim-kyc-portal.online", "electricity-bill-urgent.click",
        "xn--amazn-oqa.xyz", "xn--flpkrt-9va.top", "xn--pypl-4na.com",
        "xn--appl-7pa.click", "xn--sbi-kyc-8wa.buzz", "xn--myntr-0qa.xyz",
        "kyc-verification-247.com", "urgent-bank-alert-44.net",
        "signin-account-protect.org", "verify-upi-pin-now.info",
        "secure-payment-gateway-91.xyz", "credit-limit-increase-88.top",
        "claim-lottery-winner-2026.buzz", "free-recharge-5g-jio.xyz",
        "airtel-free-data-claim.top", "govt-subsidy-apply-now.click",
    ]
    phish_paths = [
        "/login?verify=account&urgent=1",
        "/kyc/update?redirect=http://evil.example/steal",
        "/signin/password?session=98234123&next=https%3A%2F%2Fclaim.xyz",
        "/verify-otp?bank=auth&confirm=true",
        "/account/suspended/unlock//confirm",
        "/upi/refund/enter-pin",
        "/auth/reset-password?token=88472910283746",
    ]
    for dom in phishing_domains:
        scheme = rng.choice(["http", "https", "http"])
        sub = rng.choice(["secure.", "login.verify.", "auth.update.", ""])
        rows.append((f"{scheme}://{sub}{dom}{rng.choice(phish_paths)}", "phishing", dom))
        rows.append((f"{scheme}://{dom}{rng.choice(phish_paths)}", "phishing", dom))

    # Raw IP phishing URLs
    ip_hosts = [
        "192.168.45.12", "185.220.101.45", "103.24.77.19", "45.142.212.61",
        "91.199.212.52", "172.16.8.14", "10.0.14.99", "203.0.113.7",
        "198.51.100.24", "185.156.73.54", "5.188.86.172", "94.102.49.190",
        "194.26.29.112", "141.98.10.221", "80.66.88.11", "45.95.147.200",
    ]
    for ip in ip_hosts:
        port = rng.choice(["", ":8080", ":8443", ":8000"])
        rows.append((f"http://{ip}{port}/login/verify-bank", "phishing", ip))
        rows.append((f"http://{ip}{port}/secure/kyc/update?otp=1", "phishing", ip))

    # Punycode lookalike domains with varied paths (deals, offers, login, root)
    punycode_domains = [
        "xn--amazn-oqa.xyz", "xn--flpkrt-9va.top", "xn--pypl-4na.com",
        "xn--appl-7pa.click", "xn--sbi-kyc-8wa.buzz", "xn--myntr-0qa.xyz",
        "xn--meesh-0sa.shop", "xn--aji-9na.online", "xn--nyka-5la.top",
        "xn--gogle-2qa.net", "xn--hdfc-8ta.xyz", "xn--paytm-4va.click",
    ]
    punycode_paths = ["/", "/deal", "/offer", "/claim", "/shop", "/login?verify=1", "/checkout"]
    for dom in punycode_domains:
        rows.append((f"https://{dom}{rng.choice(punycode_paths)}", "phishing", dom))
        rows.append((f"http://www.{dom}{rng.choice(punycode_paths)}", "phishing", dom))

    # @ obfuscated phishing URLs with varied paths
    at_bases = [
        "cred-steal-01.xyz", "drop-zone-02.top", "auth-trap-03.click",
        "phish-gate-04.buzz", "log-harvest-05.net", "evil-redirect-06.com",
        "fake-portal-07.info", "steal-upi-08.online", "capture-pin-09.site",
        "bad-host-10.work", "masked-url-11.xyz", "spoof-link-12.top",
    ]
    at_paths = ["/", "/login?verify=1", "/account/update", "/deal", "/offer", "/checkout"]
    for base in at_bases:
        b = rng.choice(["amazon.in", "flipkart.com", "sbi.co.in", "paypal.com", "google.com", "myntra.com"])
        rows.append((f"https://{b}@{base}{rng.choice(at_paths)}", "phishing", base))
        rows.append((f"http://{b}:443@{base}{rng.choice(at_paths)}", "phishing", base))

    # ------------------------------------------------------------------
    # 4. NORMAL NON-SHOPPING WEBSITES (edu, gov, docs, news, open source)
    # ------------------------------------------------------------------
    normal_domains = [
        "wikipedia.org", "github.com", "stackoverflow.com", "mozilla.org",
        "mit.edu", "stanford.edu", "harvard.edu", "iitb.ac.in", "iitd.ac.in",
        "iitm.ac.in", "iisc.ac.in", "nptel.ac.in", "ugc.gov.in", "india.gov.in",
        "isro.gov.in", "nic.in", "cbse.gov.in", "ncert.nic.in", "bbc.com",
        "reuters.com", "thehindu.com", "indianexpress.com", "ndtv.com",
        "nytimes.com", "theguardian.com", "medium.com", "dev.to",
        "python.org", "nodejs.org", "reactjs.org", "typescriptlang.org",
        "tailwindcss.com", "w3.org", "archive.org", "coursera.org",
        "edx.org", "khanacademy.org", "geeksforgeeks.org", "freecodecamp.org",
        "w3schools.com", "kaggle.com", "arxiv.org", "nature.com",
        "sciencedirect.com", "pubmed.ncbi.nlm.nih.gov", "who.int", "un.org",
        "nasa.gov", "noaa.gov", "openstreetmap.org", "linkedin.com",
        "reddit.com", "quora.com", "youtube.com", "vimeo.com", "spotify.com",
        "notion.so", "figma.com", "canva.com", "cloudflare.com", "vercel.com",
        "netlify.com", "docker.com", "kubernetes.io", "linux.org", "ubuntu.com",
        "apache.org", "gnu.org", "openai.com", "anthropic.com", "deepmind.google",
        "weather.com", "timeanddate.com", "goodreads.com", "imdb.com",
        "espn.com", "cricbuzz.com", "espncricinfo.com", "du.ac.in", "bhu.ac.in",
        "jnu.ac.in", "bits-pilani.ac.in", "vit.ac.in", "ox.ac.uk", "cam.ac.uk",
        "berkeley.edu", "cmu.edu", "princeton.edu", "yale.edu", "caltech.edu",
    ]
    normal_paths = [
        "/", "/docs/getting-started", "/wiki/Computer_science",
        "/news/technology/2026", "/research/papers", "/about",
        "/courses/machine-learning", "/blog/web-performance",
        "/api/reference", "/tutorials/python-basics", "/contact",
        "/articles/cybersecurity-guide", "/explore?topic=science",
    ]
    for dom in normal_domains:
        for p in rng.sample(normal_paths, 2):
            sub = rng.choice(["www.", "", "docs." if "docs" in p else ""])
            if dom.endswith((".edu", ".ac.in", ".gov", ".gov.in", ".org")):
                sub = rng.choice(["www.", ""])
            rows.append((f"https://{sub}{dom}{p}", "normal", dom))

    # Benign plain-HTTP normal sites (legacy edu/blogs/docs without phishing flags)
    plain_http_normal = [
        "legacy-campus.edu", "cs-notes.org", "history-archive.org",
        "open-docs.net", "science-blog.com", "math-notes.edu",
        "local-library.org", "personal-wiki.info", "study-guide.com",
        "public-museum.org", "campus-radio.edu", "physics-lab.ac.in",
        "coding-journal.net", "design-notes.com", "weather-archive.org",
        "recipes-notebook.com", "gardening-tips.org", "book-club.net",
    ]
    for dom in plain_http_normal:
        rows.append((f"http://{dom}{rng.choice(normal_paths)}", "normal", dom))
        rows.append((f"http://www.{dom}{rng.choice(normal_paths)}", "normal", dom))

    # ------------------------------------------------------------------
    # 5. SUSPICIOUS NON-BRAND WEBSITES (HTTP-only, shorteners, shady TLDs, random entropy)
    # ------------------------------------------------------------------
    suspicious_domains = [
        "x9k2m7q4p8.xyz", "z4q8w2n6v1.top", "b7r3t9j5c2.click",
        "p8m4k1x6f9.buzz", "q2w8e4r6t9.gq", "m3n7b5v1c8.tk",
        "k9j5h3g1f7.ml", "d4s8a2p6o9.cf", "fast-cash-now-99.xyz",
        "win-instant-bonus-77.top", "get-rich-today-24.click",
        "mystery-box-drop-11.buzz", "daily-lucky-spin-88.work",
        "download-crack-app-99.sbs", "free-movies-hd-2026.icu",
        "crypto-double-profit.xyz", "airdrop-claim-fast-26.top",
        "adult-video-unlock-7.click", "survey-reward-cash-5.buzz",
        "quick-loan-no-docs.loan", "miracle-weight-loss-2.rest",
        "unverified-hosting-93.net", "temp-portal-44821.info",
        "promo-redirect-8812.online", "claim-points-now-55.site",
        "file-download-mirror-9.zip", "app-mod-apk-free-77.xyz",
        "streaming-proxy-221.top", "click-reward-panel-3.click",
        "unknown-server-4092.com", "bulk-sms-gateway-77.net",
        "r8t4y2u9i1.xyz", "w5e9r3t7y2.top", "c6v2b8n4m1.click",
        "j3k7l1p5o9.buzz", "f9g3h7j2k6.work", "v1b5n9m3q7.sbs",
        "a7s3d9f1g5.icu", "u2i6o8p4l1.online", "e8r4t2y6u3.site",
        "cheap-keys-digital-9.xyz", "vpn-free-unlimited-88.top",
        "proxy-tunnel-fast-77.click", "game-hacks-generator.buzz",
        "free-followers-boost-9.work", "dating-chat-alert-22.cam",
        "casino-jackpot-spin-88.xyz", "bet-bonus-claim-100.top",
        "old-http-shop-demo.com", "local-deals-unsecured.net",
        "bargain-outlet-334.info", "direct-apk-mirror-12.com",
    ]
    suspicious_paths = [
        "/bonus?ref=99182", "/redirect?url=http://other.xyz/go",
        "/download/installer.apk", "/promo/lucky-spin",
        "/claim?id=88374619", "/offer/free-access",
        "/entry?next=https%3A%2F%2Fpromo.top", "/go/123456",
        "/", "/index.php?cmd=view&ref=8821",
    ]
    for dom in suspicious_domains:
        scheme = rng.choice(["http", "https", "http"])
        sub = rng.choice(["", "app.", "go.track.", "cdn.promo."])
        rows.append((f"{scheme}://{sub}{dom}{rng.choice(suspicious_paths)}", "suspicious", dom))
        rows.append((f"{scheme}://{dom}{rng.choice(suspicious_paths)}", "suspicious", dom))

    # Shortener URLs with suspicious/ambiguous contexts
    shorteners = [
        "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly",
        "shorturl.at", "ow.ly", "tiny.cc", "rebrand.ly", "s.id", "v.gd",
    ]
    for sh in shorteners:
        rows.append((f"https://{sh}/free-gift-claim-{rng.randint(10,99)}", "suspicious", sh))
        rows.append((f"http://{sh}/win-prize-{rng.randint(100,999)}", "suspicious", sh))
        rows.append((f"https://{sh}/kyc-verify-now-{rng.randint(10,99)}", "phishing", sh))

    rng.shuffle(rows)
    return rows


def main() -> None:
    out_path = Path(__file__).parent / "dataset.csv"
    rows = build_rows()
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label", "registered_domain"])
        writer.writerows(rows)

    counts = {}
    for _, lbl, _ in rows:
        counts[lbl] = counts.get(lbl, 0) + 1
    print(f"Wrote {len(rows)} URLs to {out_path}")
    for k in sorted(counts):
        print(f"  {k}: {counts[k]}")


if __name__ == "__main__":
    main()
