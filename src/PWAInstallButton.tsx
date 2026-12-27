import { useState } from 'react';
import { Download, Smartphone, X } from 'lucide-react';
import { usePWAInstall } from './usePWAInstall';

interface PWAInstallButtonProps {
  compact?: boolean;
}

export function PWAInstallButton({ compact = false }: PWAInstallButtonProps) {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);

  if (isInstalled) {
    return null;
  }

  if (isInstallable) {
    return (
      <button
        onClick={install}
        className={`inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#10998C] text-[#10998C] hover:bg-[#10998C] hover:text-white font-semibold transition-colors whitespace-nowrap shrink-0 ${
          compact ? 'px-3 py-2 text-xs w-full' : 'px-3 py-2 text-xs sm:text-sm'
        }`}
      >
        <Download className="w-4 h-4" />
        Install App
      </button>
    );
  }

  if (isIOS) {
    return (
      <>
        <button
          onClick={() => setShowIOSGuide(true)}
          className={`inline-flex items-center justify-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-[#10998C] hover:text-[#10998C] font-semibold transition-colors whitespace-nowrap shrink-0 ${
            compact ? 'px-3 py-2 text-xs w-full' : 'px-3 py-2 text-xs sm:text-sm'
          }`}
        >
          <Smartphone className="w-4 h-4" />
          Install App
        </button>

        {showIOSGuide && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm">
            <div className="w-full max-w-sm rounded-2xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 p-6 shadow-2xl">
              <div className="flex items-start justify-between gap-3">
                <h3 className="text-lg font-extrabold text-[#10182D] dark:text-white">
                  Install X-RAY App
                </h3>
                <button
                  onClick={() => setShowIOSGuide(false)}
                  aria-label="Close"
                  className="p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-white"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>
              <p className="mt-3 text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
                1. Safari toolbar me <strong>Share</strong> button tap karein.<br />
                2. Neeche scroll karke <strong>Add to Home Screen</strong> tap karein.<br />
                3. Top-right par <strong>Add</strong> dabakar install complete karein.
              </p>
              <button
                onClick={() => setShowIOSGuide(false)}
                className="mt-5 w-full rounded-xl bg-[#10998C] hover:bg-[#0d8277] py-2.5 text-sm font-bold text-white transition-colors"
              >
                Got it
              </button>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
}
