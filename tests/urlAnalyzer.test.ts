/**
 * Automated verification suite for the AI Shopping Link & Risk Detection System.
 * Run with: npx tsx tests/urlAnalyzer.test.ts
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { validateAndExtractUrl } from '../src/urlFeatures';
import {
  analyzeUrl,
  getRiskBand,
  predictRandomForestProba,
  ML_MODEL_METRICS,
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
test('Python sklearn and browser TypeScript Random Forest match exactly', () => {
  const parityPath = path.resolve(process.cwd(), 'ml/parity_check.json');
  const entries = JSON.parse(fs.readFileSync(parityPath, 'utf8')) as ParityEntry[];
  assert.ok(entries.length >= 15, 'Expected at least 15 parity test vectors');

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

// 2. Genuine Shopping URLs
const genuineUrls = [
  'https://www.amazon.in/dp/B09G9FPHY6',
  'https://www.flipkart.com/product/wireless-headphones',
  'https://www.myntra.com/shoes',
  'https://www.meesho.com/',
  'https://www.ajio.com/',
  'https://www.nykaa.com/',
];
for (const url of genuineUrls) {
  test(`Genuine shopping URL verified low risk: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok, `Expected valid URL: ${url}`);
    assert.equal(out.result.category, 'Shopping Website');
    assert.equal(out.result.domainInfo.allowlistVerified, true);
    assert.ok(
      out.result.riskPercentage >= 0 && out.result.riskPercentage <= 10,
      `Expected 0-10% risk, got ${out.result.riskPercentage}%`
    );
    assert.equal(out.result.riskLevel, 'Very Low Risk');
  });
}

// 3. Exact-domain allowlist safety (brand spoofs must NOT be trusted)
const spoofUrls = [
  'https://amazon-free-gift.xyz/claim',
  'https://amaz0n-mega-sale.top/offer',
  'https://flipkart.com.verify-order.xyz/login',
  'https://www.flipkart-offers.com/claim',
  'https://myntra.com@evil-redirect.xyz/login',
];
for (const url of spoofUrls) {
  test(`Brand spoof NOT trusted by allowlist: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok, `Expected analyzable URL: ${url}`);
    assert.equal(out.result.domainInfo.allowlistVerified, false);
    assert.ok(
      out.result.riskPercentage >= 51,
      `Expected high/critical risk (>=51%), got ${out.result.riskPercentage}% for ${url}`
    );
  });
}

// 4. Non-shopping clean websites
const cleanNonShopping = [
  'https://mit.edu/research',
  'https://en.wikipedia.org/wiki/Security',
  'https://github.com/torvalds/linux',
];
for (const url of cleanNonShopping) {
  test(`Clean non-shopping website stays low risk: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.category, 'Non-Shopping Website');
    assert.ok(out.result.riskPercentage <= 30, `Got ${out.result.riskPercentage}%`);
  });
}

test('Benign plain-HTTP blog is not over-classified as High/Critical Risk', () => {
  const out = analyzeUrl('http://unsecured-blog.example/post');
  assert.ok(out.ok);
  assert.equal(out.result.category, 'Non-Shopping Website');
  assert.ok(out.result.riskPercentage <= 50, `Got ${out.result.riskPercentage}%`);
});

// 5. Phishing URLs (IP, @, punycode)
const phishingCases = [
  'http://192.168.1.10/kyc/verify-bank',
  'https://amazon.in@evil-redirect.xyz/login',
  'https://xn--amazn-oqa.xyz/deal',
];
for (const url of phishingCases) {
  test(`Phishing URL flagged Critical Risk: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.category, 'Phishing URL');
    assert.equal(out.result.riskLevel, 'Critical Risk');
    assert.ok(out.result.riskPercentage >= 76, `Got ${out.result.riskPercentage}%`);
  });
}

// 6. Invalid & unsafe URL schemes rejected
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

// 7. 5-band risk level boundaries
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

if (process.exitCode && process.exitCode !== 0) {
  console.error('\nSome tests failed.');
  process.exit(1);
}
console.log(`\nAll ${passed} tests passed.`);
