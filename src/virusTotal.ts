/**
 * Client-side helper for calling the server-side /api/virustotal proxy.
 * Never handles or stores API keys in the browser.
 * Gracefully reports unavailable when running offline or on static hosting (e.g., GitHub Pages).
 */

export type VirusTotalStatus =
  | 'checking'
  | 'ok'
  | 'not_indexed'
  | 'unavailable'
  | 'rate_limited'
  | 'auth_error'
  | 'invalid'
  | 'error';

export interface VirusTotalResult {
  configured: boolean;
  status: VirusTotalStatus;
  message: string;
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  timeout?: number;
  totalEngines?: number;
  reputation?: number | null;
  lastAnalysisDate?: string | null;
  permalink?: string;
}

export async function checkVirusTotal(url: string): Promise<VirusTotalResult> {
  try {
    const response = await fetch('./api/virustotal', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
      signal: AbortSignal.timeout(10000),
    });

    const contentType = response.headers.get('content-type') || '';
    if (!contentType.includes('application/json')) {
      return {
        configured: false,
        status: 'unavailable',
        message: 'Live VirusTotal check is unavailable on static hosting (no backend proxy).',
      };
    }

    const data = (await response.json()) as Partial<VirusTotalResult>;
    return {
      configured: Boolean(data.configured),
      status: (data.status as VirusTotalStatus) ?? 'error',
      message: data.message ?? 'VirusTotal check completed.',
      malicious: typeof data.malicious === 'number' ? data.malicious : undefined,
      suspicious: typeof data.suspicious === 'number' ? data.suspicious : undefined,
      harmless: typeof data.harmless === 'number' ? data.harmless : undefined,
      undetected: typeof data.undetected === 'number' ? data.undetected : undefined,
      timeout: typeof data.timeout === 'number' ? data.timeout : undefined,
      totalEngines: typeof data.totalEngines === 'number' ? data.totalEngines : undefined,
      reputation: typeof data.reputation === 'number' ? data.reputation : null,
      lastAnalysisDate: typeof data.lastAnalysisDate === 'string' ? data.lastAnalysisDate : null,
      permalink:
        typeof data.permalink === 'string' && data.permalink.startsWith('https://www.virustotal.com/')
          ? data.permalink
          : undefined,
    };
  } catch {
    return {
      configured: false,
      status: 'unavailable',
      message: 'Live VirusTotal check unavailable (offline or backend unreachable).',
    };
  }
}
