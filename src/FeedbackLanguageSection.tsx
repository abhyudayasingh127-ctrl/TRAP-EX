import { useState, useEffect } from 'react';
import { Languages, MessageSquare, Star, Send, Trash2, Check } from 'lucide-react';
import { AppLanguage, LANGUAGE_OPTIONS, Translations } from './i18n';

interface FeedbackEntry {
  id: string;
  rating: number;
  category: 'general' | 'bug' | 'suggestion';
  name: string;
  message: string;
  timestamp: string;
}

interface FeedbackLanguageSectionProps {
  language: AppLanguage;
  onLanguageChange: (lang: AppLanguage) => void;
  t: Translations;
  onToast: (msg: string) => void;
}

export function FeedbackLanguageSection({
  language,
  onLanguageChange,
  t,
  onToast,
}: FeedbackLanguageSectionProps) {
  const [rating, setRating] = useState(5);
  const [category, setCategory] = useState<FeedbackEntry['category']>('general');
  const [name, setName] = useState('');
  const [message, setMessage] = useState('');
  const [entries, setEntries] = useState<FeedbackEntry[]>(() => {
    try {
      const saved = localStorage.getItem('xray_feedback_v1');
      return saved ? (JSON.parse(saved) as FeedbackEntry[]) : [];
    } catch {
      return [];
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem('xray_feedback_v1', JSON.stringify(entries));
    } catch {
      // ignore storage errors
    }
  }, [entries]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = message.trim();
    if (!trimmed) {
      onToast(t.feedbackEmptyToast);
      return;
    }

    const newEntry: FeedbackEntry = {
      id: Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
      rating,
      category,
      name: name.trim(),
      message: trimmed,
      timestamp: new Date().toISOString(),
    };

    setEntries((prev) => [newEntry, ...prev].slice(0, 10));
    setName('');
    setMessage('');
    setRating(5);
    setCategory('general');
    onToast(t.feedbackSavedToast);
  };

  const categoryLabel = (cat: FeedbackEntry['category']) => {
    if (cat === 'bug') return t.catBug;
    if (cat === 'suggestion') return t.catSuggestion;
    return t.catGeneral;
  };

  return (
    <section
      id="feedback"
      className="py-16 bg-white dark:bg-[#10182D] border-t border-slate-200 dark:border-slate-800"
    >
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="text-center max-w-2xl mx-auto mb-10">
          <span className="text-xs font-bold uppercase tracking-widest text-[#10998C]">
            {t.feedbackSectionBadge}
          </span>
          <h2 className="text-3xl font-extrabold mt-2 text-[#10182D] dark:text-white">
            {t.feedbackSectionTitle}
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-300 mt-2">
            {t.feedbackSectionDesc}
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Language Switcher Card */}
          <div className="lg:col-span-5 rounded-2xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-6">
            <div className="flex items-center gap-2.5 mb-2">
              <div className="w-9 h-9 rounded-xl bg-[#10998C]/10 text-[#10998C] flex items-center justify-center">
                <Languages className="w-5 h-5" />
              </div>
              <h3 className="text-lg font-extrabold text-[#10182D] dark:text-white">
                {t.languageCardTitle}
              </h3>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-300 mb-4 leading-relaxed">
              {t.languageCardDesc}
            </p>

            <div className="space-y-2.5">
              {LANGUAGE_OPTIONS.map((opt) => {
                const active = language === opt.code;
                return (
                  <button
                    key={opt.code}
                    type="button"
                    onClick={() => onLanguageChange(opt.code)}
                    className={`w-full flex items-center justify-between gap-3 rounded-xl border p-3.5 text-left transition-all cursor-pointer ${
                      active
                        ? 'bg-[#10998C]/10 border-[#10998C] text-[#10182D] dark:text-white shadow-sm'
                        : 'bg-white dark:bg-[#10182D] border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:border-[#10998C]/60'
                    }`}
                  >
                    <div>
                      <div className="font-bold text-sm">{opt.nativeLabel}</div>
                      <div className="text-xs text-slate-500 dark:text-slate-400">{opt.desc}</div>
                    </div>
                    {active && (
                      <span className="w-6 h-6 rounded-full bg-[#10998C] text-white flex items-center justify-center shrink-0">
                        <Check className="w-3.5 h-3.5" />
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>

          {/* Feedback Form Card */}
          <div className="lg:col-span-7 rounded-2xl bg-[#F7F9FC] dark:bg-[#0B1120] border border-slate-200 dark:border-slate-800 p-6">
            <div className="flex items-center gap-2.5 mb-2">
              <div className="w-9 h-9 rounded-xl bg-[#10998C]/10 text-[#10998C] flex items-center justify-center">
                <MessageSquare className="w-5 h-5" />
              </div>
              <h3 className="text-lg font-extrabold text-[#10182D] dark:text-white">
                {t.feedbackCardTitle}
              </h3>
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-300 mb-5 leading-relaxed">
              {t.feedbackCardDesc}
            </p>

            <form onSubmit={handleSubmit} className="space-y-4">
              {/* Rating */}
              <div>
                <span className="block text-xs font-semibold text-slate-600 dark:text-slate-300 mb-2">
                  {t.ratingLabel}
                </span>
                <div className="flex items-center gap-1.5">
                  {[1, 2, 3, 4, 5].map((value) => (
                    <button
                      key={value}
                      type="button"
                      onClick={() => setRating(value)}
                      aria-label={`${value} star`}
                      className="p-1.5 rounded-lg hover:bg-amber-500/10 transition-colors cursor-pointer"
                    >
                      <Star
                        className={`w-6 h-6 transition-colors ${
                          value <= rating
                            ? 'fill-[#E99A22] text-[#E99A22]'
                            : 'text-slate-300 dark:text-slate-600'
                        }`}
                      />
                    </button>
                  ))}
                  <span className="ml-2 text-xs font-bold text-slate-500 dark:text-slate-400 tabular-nums">
                    {rating}/5
                  </span>
                </div>
              </div>

              {/* Category */}
              <div>
                <span className="block text-xs font-semibold text-slate-600 dark:text-slate-300 mb-2">
                  {t.categoryLabel}
                </span>
                <div className="flex flex-wrap gap-2">
                  {(['general', 'bug', 'suggestion'] as const).map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      onClick={() => setCategory(cat)}
                      className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold border transition-colors cursor-pointer ${
                        category === cat
                          ? 'bg-[#10182D] text-white border-[#10182D] dark:bg-[#10998C] dark:border-[#10998C]'
                          : 'bg-white dark:bg-[#10182D] text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:border-[#10998C]'
                      }`}
                    >
                      {categoryLabel(cat)}
                    </button>
                  ))}
                </div>
              </div>

              {/* Name */}
              <label className="block">
                <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
                  {t.nameLabel}
                </span>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t.namePlaceholder}
                  className="mt-1 w-full rounded-xl bg-white dark:bg-[#10182D] border border-slate-300 dark:border-slate-700 px-3.5 py-2.5 text-sm outline-none focus:border-[#10998C]"
                />
              </label>

              {/* Message */}
              <label className="block">
                <span className="text-xs font-semibold text-slate-600 dark:text-slate-300">
                  {t.messageLabel}
                </span>
                <textarea
                  rows={3}
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  placeholder={t.messagePlaceholder}
                  className="mt-1 w-full rounded-xl bg-white dark:bg-[#10182D] border border-slate-300 dark:border-slate-700 px-3.5 py-2.5 text-sm outline-none focus:border-[#10998C] resize-y"
                />
              </label>

              <button
                type="submit"
                className="inline-flex items-center justify-center gap-2 rounded-xl bg-[#10998C] hover:bg-[#0d8277] text-white px-6 py-2.5 text-sm font-bold shadow-sm transition-colors cursor-pointer"
              >
                <Send className="w-4 h-4" />
                {t.submitBtn}
              </button>
            </form>

            {/* Saved Feedback List */}
            {entries.length > 0 && (
              <div className="mt-6 pt-5 border-t border-slate-200 dark:border-slate-800">
                <div className="flex items-center justify-between mb-3">
                  <span className="text-xs font-bold uppercase tracking-wider text-slate-500 tabular-nums">
                    {t.savedListTitle} ({entries.length})
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setEntries([]);
                      onToast(t.feedbackClearedToast);
                    }}
                    className="inline-flex items-center gap-1 text-xs font-semibold text-[#DC2626] hover:underline cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    {t.clearFeedbackBtn}
                  </button>
                </div>

                <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
                  {entries.map((entry) => (
                    <div
                      key={entry.id}
                      className="rounded-xl bg-white dark:bg-[#10182D] border border-slate-200 dark:border-slate-700 p-3.5 text-xs"
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-[#10182D] dark:text-white">
                            {entry.name || 'Anonymous'}
                          </span>
                          <span className="px-2 py-0.5 rounded bg-[#10998C]/10 text-[#10998C] font-semibold">
                            {categoryLabel(entry.category)}
                          </span>
                        </div>
                        <span className="font-bold text-[#E99A22] tabular-nums">
                          {'★'.repeat(entry.rating)}
                        </span>
                      </div>
                      <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                        {entry.message}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
