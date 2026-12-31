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

## Current Model Metrics (Held-Out Test Set)

- **Model**: `Scikit-learn RandomForestClassifier` (`n_estimators=65`, `max_depth=14`, `min_samples_leaf=1`, `class_weight="balanced"`)
- **Features**: 30 URL/domain/brand/path features (mirrored 1:1 between Python and TypeScript)
- **Dataset**: 1,545 URLs across 6 classes (`genuine_shopping`: 369, `genuine_non_shopping`: 342, `fake_shopping`: 328, `phishing`: 180, `suspicious`: 128, `unknown`: 198)
- **Split Strategy**: 5-fold `StratifiedGroupKFold` grouped by `registered_domain` (zero domain leakage between train/val/test)
- **Validation Set (308 URLs)**: Accuracy **99.7%**, Macro F1 **99.6%**
- **Held-Out Test Set (308 URLs)**: Accuracy **100.0%**, Macro Precision **100.0%**, Macro Recall **100.0%**, Macro F1 **100.0%**
- **Decoupled Risk Engine**: Website category classification, security risk percentage (0–100%), and ML prediction confidence are calculated separately so legitimate non-shopping and ordinary unknown sites are not penalized simply for not being shopping sites.

## Security & Privacy Safeguards

- Submitted URLs are **never fetched, opened, or executed** by the app.
- Unsafe URL schemes (`javascript:`, `data:`, `vbscript:`, `file:`, etc.) and malformed inputs are rejected before analysis.
- Analyzed URLs are displayed as **non-clickable plain text** to prevent accidental click-through phishing.
- Offline limitations are stated honestly: live WHOIS domain age, live redirect tracing, and cloud malware feeds are not contacted in browser-only static mode.

## Local Development, Retraining & Testing

### Web App
```bash
npm install --legacy-peer-deps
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
