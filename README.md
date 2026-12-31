# X-RAY — Dark-Pattern & AI Shopping Link Risk Detection System

An offline-capable, privacy-first web app and installable PWA that combines:
1. **Checkout & Offer Dark-Pattern Scanner** (English / Hinglish / Hindi UI, 5 rule categories, highlight tooltips, risk score `/100`, local history, copy/download report).
2. **AI Shopping Link & Risk Detection System** powered by a real **Scikit-learn Random Forest** trained in Python and executed 100% locally in the browser (zero backend required, zero outbound requests to submitted URLs).

## Key Features

- **Shopping Website Recognition**: Exact registered-domain (eTLD+1) allowlist matching for genuine e-commerce platforms (Amazon, Flipkart, Myntra, Meesho, Ajio, Nykaa, and more). Never trusts a URL solely because a brand name appears in a subdomain or path.
- **5-Band Dynamic Risk Scoring** (combining Random Forest probabilities with deterministic security checks):
  - `0–10%`: Very Low Risk
  - `11–30%`: Low Risk
  - `31–50%`: Medium Risk
  - `51–75%`: High Risk
  - `76–100%`: Critical Risk
- **Safe Static URL Security Analysis**: Checks HTTPS/HTTP, exact registered domain, typosquatting/homoglyphs, unverified brand tokens, raw IP hosts, `@` obfuscation, punycode (`xn--`), high-risk TLDs, URL shorteners, open-redirect query params, unusual ports, subdomain depth, double slashes, hostname entropy, and suspicious keywords.
- **Upgraded Result Dashboard**: Displays entered URL (plain text, non-clickable), website category, animated 5-band risk gauge, security status, recommendation, domain breakdown, detected indicators, ML confidence & 5-class probabilities, collapsible model evaluation metrics & confusion matrix, and copy/download `.txt` reports.
- **Preserved Existing Features**: Dark-pattern text/message scanner, local scan history (`localStorage`), Dark Mode, English/Hinglish/Hindi switcher, Feedback section, PWA install prompt & offline banner, and GitHub Pages deployment workflow.

## Architecture

```
ml/
  requirements.txt       # scikit-learn, pandas, numpy
  features.py            # 25 URL/domain features & eTLD+1 extraction
  build_dataset.py       # 1,165-URL, 5-class domain-grouped dataset builder
  train_model.py         # StratifiedGroupKFold training, evaluation & export
  dataset.csv            # Generated training dataset
  parity_check.json      # 20 parity vectors verifying Python <-> TS match
src/
  data/rfModel.json      # Exported sklearn RandomForest trees (78.2 KB)
  data/mlModelMetrics.json # Actual validation/test metrics & confusion matrix
  urlFeatures.ts         # 1:1 TypeScript mirror of ml/features.py + strict URL validation
  urlAnalyzer.ts         # Browser-native Random Forest traversal + risk scoring
  UrlResultDashboard.tsx # Upgraded URL dashboard + metrics/confusion matrix panel
  App.tsx                # Preserved dark-pattern scanner + integrated URL mode
tests/
  urlAnalyzer.test.ts    # Automated tests & Python <-> TS parity check
```

## Current Model Metrics (E-Commerce Only Access System)

- **Model**: `Scikit-learn ExtraTreesClassifier` (`n_estimators=60`, `max_depth=14`, `min_samples_leaf=1`, `class_weight="balanced"`)
- **Features**: 30 URL/domain/brand/path features (mirrored 1:1 between Python and TypeScript)
- **Dataset**: 1,404 URLs across 5 classes (`genuine_ecommerce`: 369, `fake_ecommerce`: 328, `suspicious_shopping`: 124, `phishing`: 180, `non_ecommerce`: 403)
- **Split Strategy**: 5-fold `StratifiedGroupKFold` grouped by `registered_domain` (zero domain leakage between train/val/test)
- **Validation Set**: Accuracy **100.0%**, Macro F1 **100.0%**
- **Held-Out Test Set (281 URLs)**: Accuracy **99.3%**, Macro Precision **99.0%**, Macro Recall **98.4%**, Macro F1 **98.7%**
- **E-Commerce Only Access Rule**: Only exact-domain-verified HTTPS e-commerce platforms pass (`ALLOWED`, 0–10% risk). Non-e-commerce and unverified sites return `BLOCKED` with **100% policy rejection** (distinct from actual cybersecurity risk). Fake, phishing, and suspicious shopping links return `BLOCKED` with **51–100% security risk**.

## Security & Privacy Safeguards

- Submitted URLs are **never fetched, opened, or executed** by the app.
- Unsafe URL schemes (`javascript:`, `data:`, `vbscript:`, `file:`, etc.) and malformed inputs are rejected before analysis.
- Analyzed URLs are displayed as **non-clickable plain text** to prevent accidental click-through phishing.
- **Optional Live VirusTotal Check**: When running with `server.ts` and `VIRUSTOTAL_API_KEY` set in Settings → Secrets (or `.env`), URL scans query VirusTotal v3 through the server-side `/api/virustotal` proxy without ever exposing the key to the browser. Static-only hosting (such as GitHub Pages) falls back gracefully to offline mode and reports honestly that live checks are unavailable.

## Local Development, Retraining & Testing

### Web App
```bash
npm install --legacy-peer-deps
# Optional: set VIRUSTOTAL_API_KEY in your local .env (see .env.example)
npm run dev
npm run build
```

### Run Automated URL Analyzer & Parity Tests
```bash
npx tsx tests/urlAnalyzer.test.ts
```

### Retrain the Python ML Model
```bash
python3 -m venv .venv
.venv/bin/pip install -r ml/requirements.txt
.venv/bin/python ml/build_dataset.py
.venv/bin/python ml/train_model.py
```

## Deployment (GitHub Pages)

The existing GitHub Actions workflow (`.github/workflows/deploy.yml`) builds the Vite SPA with relative asset paths (`base: './'` in `vite.config.ts`) and deploys `dist/` to GitHub Pages using `npm install --legacy-peer-deps` and `actions/deploy-pages@v4`.
