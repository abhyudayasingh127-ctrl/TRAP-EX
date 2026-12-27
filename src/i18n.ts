export type AppLanguage = 'en' | 'hinglish' | 'hi';

export interface Translations {
  brandSubtitle: string;
  navScanner: string;
  navPatterns: string;
  navHowItWorks: string;
  navPrivacy: string;
  navRoadmap: string;
  navFeedback: string;
  scanNowBtn: string;
  heroBadge: string;
  heroTitleStart: string;
  heroTitleAccent: string;
  heroTitleEnd: string;
  heroSubtitle: string;
  heroTagline: string;
  heroPrimaryCta: string;
  heroSecondaryCta: string;
  scannerBadge: string;
  scannerTitle: string;
  scannerDesc: string;
  tabText: string;
  tabMessage: string;
  tabUrl: string;
  placeholderText: string;
  placeholderUrl: string;
  trySample: string;
  clearBtn: string;
  scanNowUpper: string;
  feedbackSectionBadge: string;
  feedbackSectionTitle: string;
  feedbackSectionDesc: string;
  languageCardTitle: string;
  languageCardDesc: string;
  feedbackCardTitle: string;
  feedbackCardDesc: string;
  ratingLabel: string;
  categoryLabel: string;
  catGeneral: string;
  catBug: string;
  catSuggestion: string;
  nameLabel: string;
  namePlaceholder: string;
  messageLabel: string;
  messagePlaceholder: string;
  submitBtn: string;
  savedListTitle: string;
  clearFeedbackBtn: string;
  feedbackSavedToast: string;
  feedbackEmptyToast: string;
  feedbackClearedToast: string;
  languageChangedToast: string;
  footerDisclaimer: string;
}

export const TRANSLATIONS: Record<AppLanguage, Translations> = {
  en: {
    brandSubtitle: 'TRAP-X',
    navScanner: 'Scanner',
    navPatterns: 'Patterns',
    navHowItWorks: 'How It Works',
    navPrivacy: 'Privacy',
    navRoadmap: 'Roadmap',
    navFeedback: 'Feedback',
    scanNowBtn: 'Scan Now',
    heroBadge: 'Consumer Safety · Local Browser Scanner',
    heroTitleStart: "Don't Let ",
    heroTitleAccent: 'Dark Patterns',
    heroTitleEnd: ' Fool You.',
    heroSubtitle:
      'Detect fake urgency, hidden charges, manipulative checkout tricks and suspicious offers before you pay.',
    heroTagline: 'Scan Before You Pay. Shop Without Manipulation.',
    heroPrimaryCta: 'Scan an Offer',
    heroSecondaryCta: 'Explore How It Works',
    scannerBadge: 'Live Scanner',
    scannerTitle: 'X-RAY Scanner Dashboard',
    scannerDesc:
      'Paste suspicious checkout text, a WhatsApp offer message, or a URL. Analysis runs instantly inside your browser using deterministic rules.',
    tabText: 'Paste Checkout Text',
    tabMessage: 'Offer / WhatsApp Message',
    tabUrl: 'Check Website URL',
    placeholderText:
      'Paste your shopping offer, checkout details, WhatsApp message or suspicious text here...',
    placeholderUrl:
      'Enter a website URL to check for suspicious patterns (e.g., https://amazon-free-gift.xyz/offer)...',
    trySample: 'Try sample:',
    clearBtn: 'Clear',
    scanNowUpper: 'SCAN NOW',
    feedbackSectionBadge: 'Preferences & Support',
    feedbackSectionTitle: 'Language & Feedback',
    feedbackSectionDesc:
      'Switch your preferred display language or share feedback about a scam pattern, bug, or idea.',
    languageCardTitle: 'App Language',
    languageCardDesc: 'Choose how X-RAY displays interface labels across the app.',
    feedbackCardTitle: 'Send Feedback',
    feedbackCardDesc: 'Saved locally in your browser so your notes stay private.',
    ratingLabel: 'Rate your experience',
    categoryLabel: 'Category',
    catGeneral: 'General',
    catBug: 'Bug Report',
    catSuggestion: 'Suggestion',
    nameLabel: 'Your Name (optional)',
    namePlaceholder: 'Enter your name...',
    messageLabel: 'Your Feedback',
    messagePlaceholder: 'Share what worked well, a bug you found, or a pattern we should detect...',
    submitBtn: 'Submit Feedback',
    savedListTitle: 'Saved Feedback',
    clearFeedbackBtn: 'Clear All',
    feedbackSavedToast: 'Thank you! Feedback saved locally.',
    feedbackEmptyToast: 'Please write a short feedback message first.',
    feedbackClearedToast: 'Saved feedback cleared.',
    languageChangedToast: 'Language changed to English.',
    footerDisclaimer:
      'Provides warning signals based on local rules, not a guarantee of safety.',
  },
  hinglish: {
    brandSubtitle: 'TRAP-X',
    navScanner: 'Scanner',
    navPatterns: 'Patterns',
    navHowItWorks: 'Kaise Kaam Kare',
    navPrivacy: 'Privacy',
    navRoadmap: 'Roadmap',
    navFeedback: 'Feedback',
    scanNowBtn: 'Scan Karein',
    heroBadge: 'Consumer Safety · Local Browser Scanner',
    heroTitleStart: '',
    heroTitleAccent: 'Dark Patterns',
    heroTitleEnd: ' Se Dhokha Mat Khaayein.',
    heroSubtitle:
      'Payment se pehle fake urgency, chhupi hui fees, manipulative checkout tricks aur suspicious offers pakdein.',
    heroTagline: 'Pay Karne Se Pehle Scan Karein. Safe Shopping Karein.',
    heroPrimaryCta: 'Offer Scan Karein',
    heroSecondaryCta: 'Kaise Kaam Karta Hai',
    scannerBadge: 'Live Scanner',
    scannerTitle: 'X-RAY Scanner Dashboard',
    scannerDesc:
      'Suspicious checkout text, WhatsApp offer message ya URL paste karein. Check seedha aapke browser me instant hota hai.',
    tabText: 'Checkout Text Paste Karein',
    tabMessage: 'Offer / WhatsApp Message',
    tabUrl: 'Website URL Check Karein',
    placeholderText:
      'Apna shopping offer, checkout detail, WhatsApp message ya suspicious text yahan paste karein...',
    placeholderUrl:
      'Suspicious website URL yahan daalein (jaise https://amazon-free-gift.xyz/offer)...',
    trySample: 'Sample try karein:',
    clearBtn: 'Clear',
    scanNowUpper: 'SCAN KAREIN',
    feedbackSectionBadge: 'Language & Feedback',
    feedbackSectionTitle: 'Bhasha aur Feedback',
    feedbackSectionDesc:
      'Apni pasand ki language chunein ya koi bug, suggestion ya naya scam pattern batayein.',
    languageCardTitle: 'App ki Language',
    languageCardDesc: 'Chunein ki X-RAY kis bhasha me labels dikhaye.',
    feedbackCardTitle: 'Feedback Bhejein',
    feedbackCardDesc: 'Aapka feedback aapke browser me privately save hota hai.',
    ratingLabel: 'Experience kaisa laga?',
    categoryLabel: 'Category',
    catGeneral: 'General',
    catBug: 'Bug Report',
    catSuggestion: 'Suggestion',
    nameLabel: 'Aapka Naam (optional)',
    namePlaceholder: 'Apna naam likhein...',
    messageLabel: 'Aapka Feedback',
    messagePlaceholder: 'Koi bug, idea ya naya scam pattern yahan likhein...',
    submitBtn: 'Feedback Submit Karein',
    savedListTitle: 'Save Kiye Gaye Feedback',
    clearFeedbackBtn: 'Sab Clear Karein',
    feedbackSavedToast: 'Shukriya! Feedback save ho gaya.',
    feedbackEmptyToast: 'Pehle thoda feedback message likhein.',
    feedbackClearedToast: 'Saved feedback clear ho gaya.',
    languageChangedToast: 'Language Hinglish par set ho gayi.',
    footerDisclaimer:
      'Ye local rules ke basis par warning deta hai, safety ki 100% guarantee nahi.',
  },
  hi: {
    brandSubtitle: 'TRAP-X',
    navScanner: 'स्कैनर',
    navPatterns: 'पैटर्न',
    navHowItWorks: 'कैसे काम करे',
    navPrivacy: 'गोपनीयता',
    navRoadmap: 'रोडमैप',
    navFeedback: 'फीडबैक',
    scanNowBtn: 'स्कैन करें',
    heroBadge: 'उपभोक्ता सुरक्षा · लोकल ब्राउज़र स्कैनर',
    heroTitleStart: '',
    heroTitleAccent: 'डार्क पैटर्न',
    heroTitleEnd: ' के जाल में न फंसें।',
    heroSubtitle:
      'भुगतान करने से पहले नकली जल्दबाज़ी, छिपे शुल्क, भ्रामक चेकआउट चालें और संदिग्ध ऑफर तुरंत पहचानें।',
    heroTagline: 'भुगतान से पहले स्कैन करें। सुरक्षित खरीदारी करें।',
    heroPrimaryCta: 'ऑफर स्कैन करें',
    heroSecondaryCta: 'कैसे काम करता है',
    scannerBadge: 'लाइव स्कैनर',
    scannerTitle: 'X-RAY स्कैनर डैशबोर्ड',
    scannerDesc:
      'संदिग्ध चेकआउट टेक्स्ट, व्हाट्सएप ऑफर मैसेज या लिंक यहाँ पेस्ट करें। जाँच तुरंत आपके ब्राउज़र में ही होती है।',
    tabText: 'चेकआउट टेक्स्ट पेस्ट करें',
    tabMessage: 'ऑफर / व्हाट्सएप संदेश',
    tabUrl: 'वेबसाइट URL जाँचें',
    placeholderText:
      'अपना शॉपिंग ऑफर, चेकआउट विवरण, व्हाट्सएप संदेश या संदिग्ध टेक्स्ट यहाँ पेस्ट करें...',
    placeholderUrl:
      'जाँच के लिए वेबसाइट लिंक यहाँ डालें (जैसे https://amazon-free-gift.xyz/offer)...',
    trySample: 'उदाहरण आज़माएँ:',
    clearBtn: 'साफ़ करें',
    scanNowUpper: 'स्कैन करें',
    feedbackSectionBadge: 'भाषा और सुझाव',
    feedbackSectionTitle: 'भाषा और फीडबैक',
    feedbackSectionDesc:
      'अपनी पसंदीदा भाषा चुनें या किसी बग, सुझाव अथवा नए स्कैम पैटर्न के बारे में बताएं।',
    languageCardTitle: 'ऐप की भाषा',
    languageCardDesc: 'चुनें कि X-RAY के लेबल किस भाषा में दिखें।',
    feedbackCardTitle: 'फीडबैक भेजें',
    feedbackCardDesc: 'आपका फीडबैक आपके ब्राउज़र में सुरक्षित रूप से सेव होता है।',
    ratingLabel: 'आपका अनुभव कैसा रहा?',
    categoryLabel: 'श्रेणी',
    catGeneral: 'सामान्य',
    catBug: 'बग रिपोर्ट',
    catSuggestion: 'सुझाव',
    nameLabel: 'आपका नाम (वैकल्पिक)',
    namePlaceholder: 'अपना नाम लिखें...',
    messageLabel: 'आपका संदेश',
    messagePlaceholder: 'कोई बग, सुझाव या नया पैटर्न यहाँ लिखें...',
    submitBtn: 'फीडबैक सबमिट करें',
    savedListTitle: 'सेव किए गए फीडबैक',
    clearFeedbackBtn: 'सब साफ़ करें',
    feedbackSavedToast: 'धन्यवाद! आपका फीडबैक सेव हो गया।',
    feedbackEmptyToast: 'कृपया पहले अपना फीडबैक संदेश लिखें।',
    feedbackClearedToast: 'सेव किए गए फीडबैक हटा दिए गए।',
    languageChangedToast: 'भाषा हिंदी पर सेट हो गई है।',
    footerDisclaimer:
      'यह लोकल नियमों के आधार पर चेतावनी देता है, पूर्ण सुरक्षा की गारंटी नहीं है।',
  },
};

export const LANGUAGE_OPTIONS: Array<{
  code: AppLanguage;
  label: string;
  nativeLabel: string;
  desc: string;
}> = [
  { code: 'en', label: 'English', nativeLabel: 'English', desc: 'Standard English interface' },
  { code: 'hinglish', label: 'Hinglish', nativeLabel: 'Hinglish', desc: 'Hindi written in English script' },
  { code: 'hi', label: 'Hindi', nativeLabel: 'हिंदी', desc: 'Devanagari Hindi interface' },
];
