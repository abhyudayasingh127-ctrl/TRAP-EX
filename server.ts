import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';

// Simple in-memory per-IP rate limiter (20 lookups/minute)
const RATE_WINDOW_MS = 60_000;
const RATE_MAX_REQUESTS = 20;
const rateBuckets = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(clientKey: string): boolean {
  const now = Date.now();
  const bucket = rateBuckets.get(clientKey);
  if (!bucket || now >= bucket.resetAt) {
    rateBuckets.set(clientKey, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return true;
  }
  if (bucket.count >= RATE_MAX_REQUESTS) {
    return false;
  }
  bucket.count += 1;
  return true;
}

function isPrivateOrLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.localhost')) {
    return true;
  }
  if (host === '::1' || host === '0.0.0.0') {
    return true;
  }
  const parts = host.split('.');
  if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p))) {
    const nums = parts.map(Number);
    const a = nums[0] ?? -1;
    const b = nums[1] ?? -1;
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  return false;
}

function validateTargetUrl(rawUrl: unknown): { ok: true; url: string } | { ok: false; error: string } {
  if (typeof rawUrl !== 'string') {
    return { ok: false, error: 'URL must be a string.' };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 2048) {
    return { ok: false, error: 'Please provide a valid URL (max 2048 characters).' };
  }
  if (/\s/.test(trimmed)) {
    return { ok: false, error: 'URL cannot contain spaces.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Invalid URL format.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Only http:// and https:// URLs are supported.' };
  }
  if (isPrivateOrLoopbackHost(parsed.hostname)) {
    return { ok: false, error: 'Private or loopback addresses cannot be queried on VirusTotal.' };
  }
  return { ok: true, url: parsed.toString() };
}

function toVirusTotalUrlId(url: string): string {
  return Buffer.from(url, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

async function startServer(): Promise<void> {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '16kb' }));

  app.get('/api/virustotal/status', (_req, res) => {
    const configured = Boolean(process.env.VIRUSTOTAL_API_KEY && process.env.VIRUSTOTAL_API_KEY.trim());
    res.json({ configured });
  });

  app.post('/api/virustotal', async (req, res) => {
    const apiKey = (process.env.VIRUSTOTAL_API_KEY || '').trim();
    if (!apiKey) {
      res.json({
        configured: false,
        status: 'unavailable',
        message: 'Live VirusTotal check is not configured. Add VIRUSTOTAL_API_KEY in Settings → Secrets.',
      });
      return;
    }

    const clientIp = req.ip || req.socket.remoteAddress || 'unknown';
    if (!checkRateLimit(clientIp)) {
      res.status(429).json({
        configured: true,
        status: 'rate_limited',
        message: 'Too many VirusTotal checks. Please wait a minute and try again.',
      });
      return;
    }

    const validated = validateTargetUrl((req.body as { url?: unknown } | undefined)?.url);
    if (!validated.ok) {
      res.status(400).json({
        configured: true,
        status: 'invalid',
        message: validated.error,
      });
      return;
    }

    try {
      const urlId = toVirusTotalUrlId(validated.url);
      // Only query the fixed VirusTotal API host; never fetch the user-supplied URL itself.
      const vtResponse = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
        method: 'GET',
        headers: {
          'x-apikey': apiKey,
          Accept: 'application/json',
        },
        signal: AbortSignal.timeout(8000),
      });

      if (vtResponse.status === 404) {
        res.json({
          configured: true,
          status: 'not_indexed',
          message: 'No existing VirusTotal report found for this URL yet.',
        });
        return;
      }

      if (vtResponse.status === 401 || vtResponse.status === 403) {
        res.status(502).json({
          configured: true,
          status: 'auth_error',
          message: 'VirusTotal rejected the API key. Verify VIRUSTOTAL_API_KEY in Settings → Secrets.',
        });
        return;
      }

      if (vtResponse.status === 429) {
        res.status(429).json({
          configured: true,
          status: 'rate_limited',
          message: 'VirusTotal rate limit reached. Try again shortly.',
        });
        return;
      }

      if (!vtResponse.ok) {
        res.status(502).json({
          configured: true,
          status: 'error',
          message: `VirusTotal returned status ${vtResponse.status}.`,
        });
        return;
      }

      const payload = (await vtResponse.json()) as {
        data?: {
          attributes?: {
            last_analysis_stats?: {
              malicious?: number;
              suspicious?: number;
              harmless?: number;
              undetected?: number;
              timeout?: number;
            };
            reputation?: number;
            last_analysis_date?: number;
          };
        };
      };

      const attrs = payload.data?.attributes;
      const stats = attrs?.last_analysis_stats;
      const malicious = Number(stats?.malicious ?? 0);
      const suspicious = Number(stats?.suspicious ?? 0);
      const harmless = Number(stats?.harmless ?? 0);
      const undetected = Number(stats?.undetected ?? 0);
      const timeout = Number(stats?.timeout ?? 0);
      const totalEngines = malicious + suspicious + harmless + undetected + timeout;

      res.json({
        configured: true,
        status: 'ok',
        malicious,
        suspicious,
        harmless,
        undetected,
        timeout,
        totalEngines,
        reputation: typeof attrs?.reputation === 'number' ? attrs.reputation : null,
        lastAnalysisDate:
          typeof attrs?.last_analysis_date === 'number'
            ? new Date(attrs.last_analysis_date * 1000).toISOString()
            : null,
        permalink: `https://www.virustotal.com/gui/url/${urlId}`,
        message:
          malicious > 0
            ? `Flagged malicious by ${malicious}/${totalEngines} VirusTotal security vendors.`
            : suspicious > 0
              ? `Flagged suspicious by ${suspicious}/${totalEngines} VirusTotal security vendors.`
              : `Clean across ${totalEngines} VirusTotal security vendors.`,
      });
    } catch {
      res.status(504).json({
        configured: true,
        status: 'error',
        message: 'Could not reach VirusTotal right now (timeout or network error).',
      });
    }
  });

  if (isProd) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.resolve(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`X-RAY server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
