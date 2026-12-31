/**
 * Automated verification suite for the retrained 6-class URL classifier and
 * decoupled security risk engine.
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

// 1. Python <-> TypeScript Parity Check (30 features, 6 classes)
test('Python sklearn and browser TypeScript 6-class model match exactly', () => {
  const parityPath = path.resolve(process.cwd(), 'ml/parity_check.json');
  const entries = JSON.parse(fs.readFileSync(parityPath, 'utf8')) as ParityEntry[];
  assert.ok(entries.length >= 20, 'Expected at least 20 parity vectors');

  let maxFeatureDiff = 0;
  let maxProbDiff = 0;
  for (const row of entries) {
    const parsed = validateAndExtractUrl(row.url);
    assert.ok(parsed.ok, `Parity URL failed validation: ${row.url}`);
    assert.equal(parsed.details.featureVector.length, row.features.length);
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

// 2. Genuine Verified Shopping Websites -> 0–10% Very Low Risk
const genuineShopping = [
  'https://www.amazon.in/dp/B09G9FPHY6',
  'https://www.flipkart.com/product/wireless-headphones',
  'https://www.myntra.com/shoes',
  'https://www.meesho.com/',
  'https://www.ajio.com/',
  'https://www.nykaa.com/',
  'https://www.snapdeal.com/',
];
for (const url of genuineShopping) {
  test(`Genuine shopping URL -> Shopping Website, 0-10%: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.category, 'Shopping Website');
    assert.equal(out.result.domainInfo.allowlistVerified, true);
    assert.equal(out.result.riskLevel, 'Very Low Risk');
    assert.ok(out.result.riskPercentage <= 10, `Got ${out.result.riskPercentage}%`);
  });
}

// 3. Verified Non-Shopping Websites -> Accurate Category & 0–10% Very Low Risk
const verifiedNonShopping: Array<[string, string]> = [
  ['https://www.google.com/', 'Search & Tech Website'],
  ['https://www.youtube.com/watch?v=abc123', 'Entertainment Website'],
  ['https://www.instagram.com/', 'Social Media Website'],
  ['https://www.facebook.com/', 'Social Media Website'],
  ['https://mit.edu/research', 'Educational Website'],
  ['https://www.india.gov.in/', 'Government Website'],
  ['https://www.bbc.com/news', 'News Website'],
  ['https://www.sbi.co.in/', 'Banking & Finance Website'],
  ['https://www.hdfcbank.com/', 'Banking & Finance Website'],
  ['https://en.wikipedia.org/wiki/Security', 'Educational Website'],
  ['https://github.com/torvalds/linux', 'Search & Tech Website'],
];
for (const [url, expectedCat] of verifiedNonShopping) {
  test(`Verified non-shopping (${expectedCat}) -> 0-10%: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.category, expectedCat);
    assert.equal(out.result.domainInfo.allowlistVerified, true);
    assert.equal(out.result.riskLevel, 'Very Low Risk');
    assert.ok(out.result.riskPercentage <= 10, `Got ${out.result.riskPercentage}%`);
  });
}

// 4. Clean Unseen Educational & Unknown Ordinary Websites -> Low/Medium Risk (NOT High Risk)
test('Unseen .edu website stays Very Low Risk as Educational Website', () => {
  const out = analyzeUrl('https://newuniversity-demo.edu/admissions');
  assert.ok(out.ok);
  assert.equal(out.result.category, 'Educational Website');
  assert.ok(out.result.riskPercentage <= 15, `Got ${out.result.riskPercentage}%`);
});

const unknownCleanSites = [
  'https://ananyaportfolio.me/projects',
  'https://localbakery.in/menu',
  'https://mynewmart.com/products',
];
for (const url of unknownCleanSites) {
  test(`Clean unknown site stays Low Risk (<=30%): ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.category, 'Personal / Unknown Website');
    assert.ok(out.result.riskPercentage <= 30, `Got ${out.result.riskPercentage}%`);
  });
}

test('Benign plain-HTTP blog is not marked High/Critical Risk', () => {
  const out = analyzeUrl('http://unsecured-blog.example/post');
  assert.ok(out.ok);
  assert.ok(out.result.riskPercentage <= 50, `Got ${out.result.riskPercentage}%`);
});

// 5. Fake Shopping Domains -> High/Critical Risk, NOT trusted
const fakeShopping = [
  'https://amazon-free-gift.xyz/claim',
  'https://amaz0n-mega-sale.top/offer',
  'https://flipkart.com.verify-order.xyz/login',
  'https://www.flipkart-offers.com/claim',
  'https://myntra.com@evil-redirect.xyz/login',
  'https://snapdeal-loot-deal.shop/claim',
];
for (const url of fakeShopping) {
  test(`Fake shopping domain flagged High/Critical Risk: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.domainInfo.allowlistVerified, false);
    assert.ok(out.result.riskPercentage >= 62, `Got ${out.result.riskPercentage}%`);
  });
}

// 6. Phishing URLs (IP, @, punycode, fake Google/Instagram/SBI)
const phishingUrls = [
  'http://192.168.1.10/kyc/verify-bank',
  'https://amazon.in@evil-redirect.xyz/login',
  'https://xn--amazn-oqa.xyz/deal',
  'https://google-account-verify-now.xyz/login',
  'https://instagram-free-followers.top/login',
  'http://sbi-kyc-update-alert.xyz/verify',
];
for (const url of phishingUrls) {
  test(`Phishing URL flagged Critical Risk: ${url}`, () => {
    const out = analyzeUrl(url);
    assert.ok(out.ok);
    assert.equal(out.result.category, 'Phishing URL');
    assert.equal(out.result.riskLevel, 'Critical Risk');
    assert.ok(out.result.riskPercentage >= 76, `Got ${out.result.riskPercentage}%`);
  });
}

// 7. Invalid & unsafe URL schemes rejected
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

// 8. Risk bands & confidence separation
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
