/**
 * Automated verification suite for the E-Commerce Only URL Access System.
 * Run with: npx tsx tests/urlAnalyzer.test.ts
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { validateAndExtractUrl } from '../src/urlFeatures';
import {
  analyzeUrl,
  applyVirusTotalToResult,
  getRiskBand,
  predictRandomForestProba,
  ML_MODEL_METRICS,
  POLICY_DENIED_MESSAGE,
} from '../src/urlAnalyzer';

interface ParityEntry {
  url: string;
  features: number[];
  probs: number[];
}

let passed = 0;

function test(name: string, fn: () => void) {
  try {
    fn();
    passed++;
    console.log(`PASS  ${name}`);
  } catch (err) {
    console.error(`FAIL  ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

// 1. Python <-> TypeScript Parity Check
test('Python sklearn and browser TypeScript 5-class model match exactly', () => {
  const parityPath = path.resolve(process.cwd(), 'ml/parity_check.json');
  const entries = JSON.parse(fs.readFileSync(parityPath, 'utf8')) as ParityEntry[];
  assert.ok(entries.length >= 20);

  let maxFeatureDiff = 0;
  let maxProbDiff = 0;
  for (const row of entries) {
    const parsed = validateAndExtractUrl(row.url);
    assert.ok(parsed.ok, `Parity URL failed validation: ${row.url}`);
    row.features.forEach((expectedVal, idx) => {
      const diff = Math.abs(expectedVal - parsed.details.featureVector[idx]);
      if (diff > maxFeatureDiff) maxFeatureDiff = diff;
    });
    const probs = predictRandomForestProba(parsed.details.featureVector);
    ML_MODEL_METRICS.class_names.forEach((cls, idx) => {
      const diff = Math.abs(row.probs[idx] - probs[cls]);
      if (diff > maxProbDiff) maxProbDiff = diff;
    });
  }
  assert.ok(maxFeatureDiff <= 1e-6, `Feature drift too high: ${maxFeatureDiff}`);
  assert.ok(maxProbDiff <= 1e-4, `Probability drift too high: ${maxProbDiff}`);
});

// 2. ALLOWED: Genuine Verified E-Commerce Platforms (0–10% risk)
const allowedUrls = [
  'https://www.amazon.in/dp/B09G9FPHY6',
  'https://www.flipkart.com/product/wireless-headphones',
  'https://www.myntra.com/shoes',
  'https://www.meesho.com/',
  'https://www.ajio.com/',
  'https://www.nykaa.com/',
  'https://www.snapdeal.com/',
  'https://www.tatacliq.com/',
];
for (const url of allowedUrls) {
  test(`ALLOWED genuine E-Commerce (0-10% risk): ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.accessDecision, 'ALLOWED');
    assert.equal(out.result.blockReason, null);
    assert.equal(out.result.policyRejectionScore, 0);
    assert.equal(out.result.category, 'Genuine E-Commerce');
    assert.equal(out.result.domainInfo.allowlistVerified, true);
    assert.ok(out.result.riskPercentage >= 0 && out.result.riskPercentage <= 10, `Got ${out.result.riskPercentage}%`);
  });
}

// 3. BLOCKED (Policy): Non-E-Commerce websites — 100% policy rejection, LOW actual security risk!
const nonEcommerceSites = [
  'https://www.google.com/',
  'https://www.youtube.com/watch?v=abc123',
  'https://www.instagram.com/',
  'https://www.facebook.com/',
  'https://mit.edu/research',
  'https://www.india.gov.in/',
  'https://www.bbc.com/news',
  'https://www.sbi.co.in/',
  'https://en.wikipedia.org/wiki/Security',
  'https://github.com/torvalds/linux',
];
for (const url of nonEcommerceSites) {
  test(`BLOCKED non-ecommerce (policy 100%, low actual risk): ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.accessDecision, 'BLOCKED');
    assert.equal(out.result.blockReason, 'non_ecommerce');
    assert.equal(out.result.policyRejectionScore, 100);
    assert.equal(out.result.accessMessage, POLICY_DENIED_MESSAGE);
    // Do NOT falsely claim legitimate non-shopping sites are malicious!
    assert.ok(out.result.riskPercentage <= 10, `Expected low actual security risk, got ${out.result.riskPercentage}%`);
  });
}

// 4. BLOCKED (Unverified/Unknown): Blocked until verified
const unknownUrls = [
  'https://ananyaportfolio.me/projects',
  'https://localbakery.in/menu',
  'https://mynewmart.com/products',
];
for (const url of unknownUrls) {
  test(`BLOCKED unknown/unverified until verified: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.accessDecision, 'BLOCKED');
    assert.equal(out.result.blockReason, 'unverified');
    assert.equal(out.result.policyRejectionScore, 100);
    assert.equal(out.result.accessMessage, POLICY_DENIED_MESSAGE);
    assert.ok(out.result.riskPercentage <= 30, `Got ${out.result.riskPercentage}%`);
  });
}

// 5. BLOCKED (Security Threat): Fake E-Commerce / Suspicious Shopping / Phishing (51–100% risk)
const threatUrls = [
  'https://amazon-free-gift.xyz/claim',
  'https://amaz0n-mega-sale.top/offer',
  'https://flipkart.com.verify-order.xyz/login',
  'https://www.flipkart-offers.com/claim',
  'https://myntra.com@evil-redirect.xyz/login',
  'https://snapdeal-loot-deal.shop/claim',
  'https://mega-discount-99-store.xyz/offer',
  'http://192.168.1.10/kyc/verify-bank',
  'https://xn--amazn-oqa.xyz/deal',
  'https://google-account-verify-now.xyz/login',
  'http://sbi-kyc-update-alert.xyz/verify',
];
for (const url of threatUrls) {
  test(`BLOCKED security threat (51-100% risk): ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.accessDecision, 'BLOCKED');
    assert.equal(out.result.blockReason, 'security_threat');
    assert.equal(out.result.policyRejectionScore, 100);
    assert.ok(out.result.riskPercentage >= 51, `Expected >=51% risk, got ${out.result.riskPercentage}%`);
  });
}

// 6. Approved domain over insecure HTTP must be BLOCKED
test('Approved shopping domain over plain HTTP is BLOCKED', () => {
  const out = analyzeUrl('http://www.amazon.in/dp/B09G9FPHY6');
  assert.ok(out.ok);
  assert.equal(out.result.accessDecision, 'BLOCKED');
  assert.equal(out.result.blockReason, 'security_threat');
});

// 7. Invalid & unsafe schemes rejected
const invalidUrls = [
  '',
  '   ',
  'javascript:alert(1)',
  'data:text/html,<script>alert(1)</script>',
  'vbscript:msgbox(1)',
  'file:///etc/passwd',
  'not a valid url',
  'http://justlocalhost',
];
for (const url of invalidUrls) {
  test(`Invalid/unsafe input rejected: ${JSON.stringify(url)}`, () => {
    const out = analyzeUrl(url);
    assert.equal(out.ok, false);
    assert.ok(out.error.length > 0);
  });
}

// 8. 5-band risk level boundaries
test('5-band risk level mapping matches specification', () => {
  assert.equal(getRiskBand(0).level, 'Very Low Risk');
  assert.equal(getRiskBand(10).level, 'Very Low Risk');
  assert.equal(getRiskBand(11).level, 'Low Risk');
  assert.equal(getRiskBand(30).level, 'Low Risk');
  assert.equal(getRiskBand(31).level, 'Medium Risk');
  assert.equal(getRiskBand(50).level, 'Medium Risk');
  assert.equal(getRiskBand(51).level, 'High Risk');
  assert.equal(getRiskBand(75).level, 'High Risk');
  assert.equal(getRiskBand(76).level, 'Critical Risk');
  assert.equal(getRiskBand(100).level, 'Critical Risk');
});

// 9. VirusTotal result merging safeguards
test('VirusTotal malicious detection blocks even a previously allowed URL', () => {
  const base = analyzeUrl('https://www.amazon.in/dp/B09G9FPHY6');
  assert.ok(base.ok);
  assert.equal(base.result.accessDecision, 'ALLOWED');
  const merged = applyVirusTotalToResult(base.result, {
    configured: true,
    status: 'ok',
    malicious: 3,
    suspicious: 1,
    totalEngines: 90,
    message: 'Flagged malicious by 3/90 VirusTotal security vendors.',
  });
  assert.equal(merged.accessDecision, 'BLOCKED');
  assert.equal(merged.blockReason, 'security_threat');
  assert.ok(merged.riskPercentage >= 85);
});

test('VirusTotal unavailable state preserves honest status and does not fake clean', () => {
  const base = analyzeUrl('https://www.flipkart.com/');
  assert.ok(base.ok);
  const merged = applyVirusTotalToResult(base.result, {
    configured: false,
    status: 'unavailable',
    message: 'Live VirusTotal check is not configured.',
  });
  assert.equal(merged.accessDecision, 'ALLOWED');
  assert.ok(merged.domainInfo.liveReputationStatus.toLowerCase().includes('unavailable'));
});

if (process.exitCode && process.exitCode !== 0) {
  console.error('\nSome tests failed.');
  process.exit(1);
}
console.log(`\nAll ${passed} tests passed.`);
