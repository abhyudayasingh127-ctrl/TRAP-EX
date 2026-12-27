import { useState } from 'react';
import { Download, Smartphone, Monitor, X } from 'lucide-react';
import { usePWAInstall } from './usePWAInstall';

interface PWAInstallButtonProps {
  compact?: boolean;
  variant?: 'outline' | 'solid';
}

function InstallGuideModal({
  isIOS,
  onClose,
}: {
  isIOS: boolean;
  onClose: () => void;
}) {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
      onClick={onClose}
    >
      <div
        className="w-full max-w-md rounded-2xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 p-6 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-3">
            <img
              src="./icon.svg"
              alt="X-RAY App Icon"
              className="w-11 h-11 rounded-xl shrink-0"
            />
            <div>
              <h3 className="text-lg font-extrabold text-[#10182D] dark:text-white leading-tight">
                Install X-RAY App
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Works offline on phone &amp; desktop
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="p-1 rounded-lg text-slate-400 hover:text-slate-600 dark:hover:text-white"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="mt-5 space-y-3 text-sm text-slate-700 dark:text-slate-300">
          {!isIOS && (
            <div className="rounded-xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-3.5">
              <div className="flex items-center gap-2 font-bold text-[#10182D] dark:text-white mb-1">
                <Smartphone className="w-4 h-4 text-[#10998C]" />
                Android (Chrome)
              </div>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                Tap the <strong>⋮</strong> menu (top-right) → <strong>Install app</strong> or{' '}
                <strong>Add to Home screen</strong>.
              </p>
            </div>
          )}

          <div className="rounded-xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-3.5">
            <div className="flex items-center gap-2 font-bold text-[#10182D] dark:text-white mb-1">
              <Smartphone className="w-4 h-4 text-[#10998C]" />
              iPhone / iPad (Safari)
            </div>
            <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
              Tap the <strong>Share</strong> icon in Safari → scroll down →{' '}
              <strong>Add to Home Screen</strong> → <strong>Add</strong>.
            </p>
          </div>

          {!isIOS && (
            <div className="rounded-xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-3.5">
              <div className="flex items-center gap-2 font-bold text-[#10182D] dark:text-white mb-1">
                <Monitor className="w-4 h-4 text-[#10998C]" />
                Desktop (Chrome / Edge)
              </div>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                Click the <strong>Install icon</strong> on the right side of the browser address bar.
              </p>
            </div>
          )}
        </div>

        <button
          onClick={onClose}
          className="mt-5 w-full rounded-xl bg-[#10998C] hover:bg-[#0d8277] py-2.5 text-sm font-bold text-white transition-colors"
        >
          Got it
        </button>
      </div>
    </div>
  );
}

export function PWAInstallButton({
  compact = false,
  variant = 'outline',
}: PWAInstallButtonProps) {
  const { isInstallable, isInstalled, isIOS, install } = usePWAInstall();
  const [showGuide, setShowGuide] = useState(false);

  if (isInstalled) {
    return null;
  }

  const handleClick = async () => {
    if (isInstallable) {
      await install();
    } else {
      setShowGuide(true);
    }
  };

  const styleClasses =
    variant === 'solid'
      ? 'bg-[#10998C] hover:bg-[#0d8277] text-white shadow-md hover:shadow-lg'
      : 'border border-[#10998C] text-[#10998C] hover:bg-[#10998C] hover:text-white';

  return (
    <>
      <button
        onClick={handleClick}
        className={`inline-flex items-center justify-center gap-2 rounded-xl font-semibold transition-all whitespace-nowrap shrink-0 cursor-pointer ${styleClasses} ${
          compact ? 'px-4 py-2.5 text-sm w-full' : 'px-4 py-2 text-xs sm:text-sm'
        }`}
      >
        <Download className="w-4 h-4" />
        Install App
      </button>

      {showGuide && (
        <InstallGuideModal isIOS={isIOS} onClose={() => setShowGuide(false)} />
      )}
    </>
  );
}

export function PWAInstallBanner() {
  const { isInstalled } = usePWAInstall();

  if (isInstalled) {
    return null;
  }

  return (
    <section className="py-10 bg-[#F7F9FC] dark:bg-[#0B1120]">
      <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="rounded-2xl bg-white dark:bg-[#10182D] border border-[#10998C]/30 shadow-sm p-5 sm:p-6 flex flex-col sm:flex-row items-center justify-between gap-5">
          <div className="flex items-center gap-4 text-center sm:text-left flex-col sm:flex-row">
            <img
              src="./icon.svg"
              alt="X-RAY App Icon"
              className="w-14 h-14 rounded-2xl shadow-md shrink-0"
            />
            <div>
              <h3 className="text-lg font-extrabold text-[#10182D] dark:text-white">
                Install X-RAY App
              </h3>
              <p className="text-sm text-slate-600 dark:text-slate-300 mt-0.5">
                Keep the scanner on your home screen — fast, private, and works offline.
              </p>
            </div>
          </div>

          <div className="shrink-0 w-full sm:w-auto">
            <PWAInstallButton variant="solid" compact />
          </div>
        </div>
      </div>
    </section>
  );
}
