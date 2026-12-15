// Zero-dependency `Intl`-based Localization & RTL Helper (`@portico/i18n`).
// Provides locale direction detection, number/currency/date-time formatting via
// native `Intl` APIs, safe `document.documentElement` lang/dir synchronization,
// and a compact built-in dictionary for core PORTICO shell labels.

export const SUPPORTED_LOCALES = Object.freeze(["en-US", "de-DE", "ja-JP", "ar-SA"]);

export const RTL_LANGS = Object.freeze(["ar", "he", "fa", "ur"]);

const DEFAULT_LOCALE = "en-US";
const DEFAULT_CURRENCY = "USD";

const SHELL_MESSAGES = Object.freeze({
  "en-US": Object.freeze({
    search_placeholder: "Search symbols, workspaces, or commands…",
    skip_to_content: "Skip to content",
    preferences: "Preferences",
    copilot: "Copilot",
    zen_mode: "Zen Mode",
    shortcuts: "Shortcuts",
  }),
  "de-DE": Object.freeze({
    search_placeholder: "Symbole, Arbeitsbereiche oder Befehle suchen…",
    skip_to_content: "Zum Inhalt springen",
    preferences: "Einstellungen",
    copilot: "Copilot",
    zen_mode: "Zen-Modus",
    shortcuts: "Tastenkürzel",
  }),
  "ja-JP": Object.freeze({
    search_placeholder: "銘柄、ワークスペース、コマンドを検索…",
    skip_to_content: "本文へスキップ",
    preferences: "設定",
    copilot: "コパイロット",
    zen_mode: "集中モード",
    shortcuts: "ショートカット",
  }),
  "ar-SA": Object.freeze({
    search_placeholder: "ابحث عن الرموز أو مساحات العمل أو الأوامر…",
    skip_to_content: "انتقل إلى المحتوى",
    preferences: "التفضيلات",
    copilot: "المساعد الذكي",
    zen_mode: "وضع التركيز",
    shortcuts: "الاختصارات",
  }),
});

const LANG_TO_LOCALE = Object.freeze({
  en: "en-US",
  de: "de-DE",
  ja: "ja-JP",
  ar: "ar-SA",
});

const DATE_TIME_COMPONENT_KEYS = [
  "dateStyle",
  "timeStyle",
  "year",
  "month",
  "day",
  "weekday",
  "hour",
  "minute",
  "second",
  "era",
  "timeZoneName",
  "fractionalSecondDigits",
  "dayPeriod",
];

function extractPrimaryLang(locale) {
  if (typeof locale !== "string") return "";
  const trimmed = locale.trim();
  if (trimmed.length === 0) return "";
  return trimmed.split(/[-_]/)[0].toLowerCase();
}

function normalizeLocale(locale) {
  if (typeof locale !== "string") return DEFAULT_LOCALE;
  const cleaned = locale.trim().replace(/_/g, "-");
  if (cleaned.length === 0) return DEFAULT_LOCALE;
  try {
    const canonical = Intl.getCanonicalLocales(cleaned);
    return canonical.length > 0 ? canonical[0] : DEFAULT_LOCALE;
  } catch {
    return DEFAULT_LOCALE;
  }
}

function normalizeCurrency(currency, fallback = DEFAULT_CURRENCY) {
  if (typeof currency !== "string") return fallback;
  const cleaned = currency.trim().toUpperCase();
  return /^[A-Z]{3}$/.test(cleaned) ? cleaned : fallback;
}

function toFiniteNumber(value) {
  if (value === null || value === undefined || value === "") return null;
  if (typeof value === "bigint") return value;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function toValidDate(unixMsOrDate) {
  if (unixMsOrDate === null || unixMsOrDate === undefined || unixMsOrDate === "") {
    return null;
  }
  let date;
  if (unixMsOrDate instanceof Date) {
    date = unixMsOrDate;
  } else if (typeof unixMsOrDate === "number") {
    date = new Date(unixMsOrDate);
  } else if (typeof unixMsOrDate === "string" && /^-?\d+$/.test(unixMsOrDate.trim())) {
    date = new Date(Number(unixMsOrDate.trim()));
  } else {
    date = new Date(unixMsOrDate);
  }
  return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * Returns `true` if the given BCP-47 locale uses a right-to-left script/language.
 *
 * @param {string} locale
 * @returns {boolean}
 */
export function isRtlLocale(locale) {
  const lang = extractPrimaryLang(locale);
  return lang.length > 0 && RTL_LANGS.includes(lang);
}

/**
 * Returns `"rtl"` for right-to-left locales and `"ltr"` otherwise.
 *
 * @param {string} locale
 * @returns {"rtl" | "ltr"}
 */
export function directionForLocale(locale) {
  return isRtlLocale(locale) ? "rtl" : "ltr";
}

function syncDocumentLocale(locale) {
  if (typeof document !== "undefined" && document && document.documentElement) {
    try {
      document.documentElement.lang = locale;
      document.documentElement.dir = directionForLocale(locale);
    } catch {
      // Ignore DOM sync errors in restricted or read-only environments.
    }
  }
}

/**
 * Creates a zero-dependency `Intl`-backed i18n helper instance.
 *
 * @param {object} [options]
 * @param {string} [options.locale="en-US"] Initial BCP-47 locale tag.
 * @param {string} [options.currency="USD"] Default ISO-4217 currency code.
 */
export function createI18n({ locale = DEFAULT_LOCALE, currency = DEFAULT_CURRENCY } = {}) {
  let currentLocale = normalizeLocale(locale);
  const defaultCurrency = normalizeCurrency(currency, DEFAULT_CURRENCY);

  function getLocale() {
    return currentLocale;
  }

  function getDirection() {
    return directionForLocale(currentLocale);
  }

  function setLocale(nextLocale) {
    currentLocale = normalizeLocale(nextLocale);
    syncDocumentLocale(currentLocale);
    return currentLocale;
  }

  function formatNumber(value, opts) {
    const num = toFiniteNumber(value);
    if (num === null) return "";
    return new Intl.NumberFormat(
      currentLocale,
      opts && typeof opts === "object" ? opts : undefined,
    ).format(num);
  }

  function formatCurrency(value, currencyCode, opts) {
    const num = toFiniteNumber(value);
    if (num === null) return "";
    const resolvedCurrency = normalizeCurrency(currencyCode, defaultCurrency);
    const baseOpts = opts && typeof opts === "object" ? { ...opts } : {};
    try {
      return new Intl.NumberFormat(currentLocale, {
        ...baseOpts,
        style: "currency",
        currency: resolvedCurrency,
      }).format(num);
    } catch {
      return new Intl.NumberFormat(currentLocale, {
        ...baseOpts,
        style: "currency",
        currency: DEFAULT_CURRENCY,
      }).format(num);
    }
  }

  function formatDateTime(unixMsOrDate, opts) {
    const date = toValidDate(unixMsOrDate);
    if (!date) return "";
    const hasCustomOpts = opts && typeof opts === "object";
    const hasExplicitParts =
      hasCustomOpts && DATE_TIME_COMPONENT_KEYS.some((k) => opts[k] !== undefined);
    const resolvedOpts = hasExplicitParts
      ? opts
      : {
          dateStyle: "medium",
          timeStyle: "short",
          ...(hasCustomOpts ? opts : {}),
        };
    return new Intl.DateTimeFormat(currentLocale, resolvedOpts).format(date);
  }

  function t(key) {
    if (key == null) return "";
    const lookupKey = String(key);
    if (lookupKey.length === 0) return "";

    const exactDict = SHELL_MESSAGES[currentLocale];
    if (exactDict && Object.prototype.hasOwnProperty.call(exactDict, lookupKey)) {
      return exactDict[lookupKey];
    }

    const lang = extractPrimaryLang(currentLocale);
    const matchedLocale = LANG_TO_LOCALE[lang];
    if (matchedLocale) {
      const langDict = SHELL_MESSAGES[matchedLocale];
      if (langDict && Object.prototype.hasOwnProperty.call(langDict, lookupKey)) {
        return langDict[lookupKey];
      }
    }

    const fallbackDict = SHELL_MESSAGES[DEFAULT_LOCALE];
    if (Object.prototype.hasOwnProperty.call(fallbackDict, lookupKey)) {
      return fallbackDict[lookupKey];
    }

    return lookupKey;
  }

  return {
    getLocale,
    getDirection,
    setLocale,
    formatNumber,
    formatCurrency,
    formatDateTime,
    t,
  };
}

export default createI18n;
