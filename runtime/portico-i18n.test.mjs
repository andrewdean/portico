import test from "node:test";
import assert from "node:assert/strict";

import {
  SUPPORTED_LOCALES,
  RTL_LANGS,
  isRtlLocale,
  directionForLocale,
  createI18n,
} from "./portico-i18n.js";

test("exports SUPPORTED_LOCALES and RTL_LANGS constants", () => {
  assert.deepEqual(SUPPORTED_LOCALES, ["en-US", "de-DE", "ja-JP", "ar-SA"]);
  assert.deepEqual(RTL_LANGS, ["ar", "he", "fa", "ur"]);
});

test("isRtlLocale and directionForLocale accurately detect RTL and LTR locales", () => {
  for (const rtl of ["ar", "ar-SA", "ar_EG", "HE-IL", "fa-IR", "ur-PK"]) {
    assert.equal(isRtlLocale(rtl), true, `expected ${rtl} to be RTL`);
    assert.equal(directionForLocale(rtl), "rtl", `expected ${rtl} direction to be rtl`);
  }

  for (const ltr of ["en-US", "de-DE", "ja-JP", "fr-FR", "", null, undefined, 42]) {
    assert.equal(isRtlLocale(ltr), false, `expected ${String(ltr)} to be LTR`);
    assert.equal(directionForLocale(ltr), "ltr", `expected ${String(ltr)} direction to be ltr`);
  }
});

test("createI18n manages locale, direction, and safely syncs document.documentElement", () => {
  const i18n = createI18n();
  assert.equal(i18n.getLocale(), "en-US");
  assert.equal(i18n.getDirection(), "ltr");

  // Works cleanly in Node without global document
  assert.equal(i18n.setLocale("ar-SA"), "ar-SA");
  assert.equal(i18n.getLocale(), "ar-SA");
  assert.equal(i18n.getDirection(), "rtl");

  // Updates document.documentElement.lang and .dir when document exists
  const prevDoc = globalThis.document;
  const mockElement = { lang: "", dir: "" };
  globalThis.document = { documentElement: mockElement };
  try {
    i18n.setLocale("ar-SA");
    assert.equal(mockElement.lang, "ar-SA");
    assert.equal(mockElement.dir, "rtl");

    i18n.setLocale("de-DE");
    assert.equal(mockElement.lang, "de-DE");
    assert.equal(mockElement.dir, "ltr");

    // Invalid/empty locale falls back cleanly to en-US
    i18n.setLocale("not_a_valid_locale_!!!");
    assert.equal(i18n.getLocale(), "en-US");
    assert.equal(mockElement.lang, "en-US");
    assert.equal(mockElement.dir, "ltr");
  } finally {
    if (prevDoc === undefined) {
      delete globalThis.document;
    } else {
      globalThis.document = prevDoc;
    }
  }
});

test("formatNumber formats numbers according to locale across en-US, de-DE, ja-JP, and ar-SA", () => {
  const sample = 1234567.89;

  for (const locale of SUPPORTED_LOCALES) {
    const i18n = createI18n({ locale });
    const expected = new Intl.NumberFormat(locale).format(sample);
    assert.equal(i18n.formatNumber(sample), expected);

    const expectedPct = new Intl.NumberFormat(locale, {
      style: "percent",
      maximumFractionDigits: 1,
    }).format(0.256);
    assert.equal(
      i18n.formatNumber(0.256, { style: "percent", maximumFractionDigits: 1 }),
      expectedPct,
    );
  }

  // Distinct grouping/decimal formatting between en-US and de-DE
  const en = createI18n({ locale: "en-US" }).formatNumber(sample);
  const de = createI18n({ locale: "de-DE" }).formatNumber(sample);
  assert.equal(en, "1,234,567.89");
  assert.equal(de, "1.234.567,89");

  // Non-finite or empty values return ""
  const i18n = createI18n();
  assert.equal(i18n.formatNumber(null), "");
  assert.equal(i18n.formatNumber(undefined), "");
  assert.equal(i18n.formatNumber(Number.NaN), "");
});

test("formatCurrency formats currencies across en-US, de-DE, ja-JP, and ar-SA", () => {
  const cases = [
    { locale: "en-US", currency: "USD", amount: 1499.5 },
    { locale: "de-DE", currency: "EUR", amount: 1499.5 },
    { locale: "ja-JP", currency: "JPY", amount: 150000 },
    { locale: "ar-SA", currency: "SAR", amount: 2500.75 },
  ];

  for (const { locale, currency, amount } of cases) {
    const i18n = createI18n({ locale, currency });
    const expectedDefault = new Intl.NumberFormat(locale, {
      style: "currency",
      currency,
    }).format(amount);
    assert.equal(i18n.formatCurrency(amount), expectedDefault);

    // Override currency argument takes precedence over instance default
    const expectedGbp = new Intl.NumberFormat(locale, {
      style: "currency",
      currency: "GBP",
    }).format(amount);
    assert.equal(i18n.formatCurrency(amount, "gbp"), expectedGbp);
  }

  assert.equal(createI18n().formatCurrency(Number.POSITIVE_INFINITY), "");
});

test("formatDateTime formats Unix ms timestamps and Date instances across all supported locales", () => {
  const unixMs = Date.UTC(2026, 6, 15, 14, 30, 0); // 2026-07-15T14:30:00Z
  const dateObj = new Date(unixMs);

  for (const locale of SUPPORTED_LOCALES) {
    const i18n = createI18n({ locale });

    const expectedDefault = new Intl.DateTimeFormat(locale, {
      dateStyle: "medium",
      timeStyle: "short",
      timeZone: "UTC",
    }).format(dateObj);

    assert.equal(i18n.formatDateTime(unixMs, { timeZone: "UTC" }), expectedDefault);
    assert.equal(i18n.formatDateTime(dateObj, { timeZone: "UTC" }), expectedDefault);

    // Explicit date/time component options do not conflict with default dateStyle/timeStyle
    const customOpts = { year: "numeric", month: "2-digit", day: "2-digit", timeZone: "UTC" };
    const expectedCustom = new Intl.DateTimeFormat(locale, customOpts).format(dateObj);
    assert.equal(i18n.formatDateTime(unixMs, customOpts), expectedCustom);
  }

  const i18n = createI18n();
  assert.equal(i18n.formatDateTime("not-a-date"), "");
  assert.equal(i18n.formatDateTime(null), "");
});

test("t() resolves built-in shell dictionary across all 4 locales with graceful English fallback", () => {
  const keys = [
    "search_placeholder",
    "skip_to_content",
    "preferences",
    "copilot",
    "zen_mode",
    "shortcuts",
  ];

  const en = createI18n({ locale: "en-US" });
  const de = createI18n({ locale: "de-DE" });
  const ja = createI18n({ locale: "ja-JP" });
  const ar = createI18n({ locale: "ar-SA" });

  for (const k of keys) {
    assert.ok(en.t(k).length > 0 && en.t(k) !== k, `en-US missing ${k}`);
    assert.ok(de.t(k).length > 0 && de.t(k) !== k, `de-DE missing ${k}`);
    assert.ok(ja.t(k).length > 0 && ja.t(k) !== k, `ja-JP missing ${k}`);
    assert.ok(ar.t(k).length > 0 && ar.t(k) !== k, `ar-SA missing ${k}`);
  }

  assert.equal(en.t("preferences"), "Preferences");
  assert.equal(de.t("preferences"), "Einstellungen");
  assert.equal(ja.t("preferences"), "設定");
  assert.equal(ar.t("preferences"), "التفضيلات");
  assert.equal(de.t("skip_to_content"), "Zum Inhalt springen");
  assert.equal(ja.t("zen_mode"), "集中モード");
  assert.equal(ar.t("shortcuts"), "الاختصارات");

  // Regional variant falls back to matching primary language dictionary
  const deAt = createI18n({ locale: "de-AT" });
  assert.equal(deAt.t("preferences"), "Einstellungen");

  const arEg = createI18n({ locale: "ar-EG" });
  assert.equal(arEg.getDirection(), "rtl");
  assert.equal(arEg.t("shortcuts"), "الاختصارات");

  // Unsupported locale falls back gracefully to en-US
  const fr = createI18n({ locale: "fr-FR" });
  assert.equal(fr.t("skip_to_content"), "Skip to content");
  assert.equal(fr.t("preferences"), "Preferences");

  // Unknown key falls back to the key string itself
  assert.equal(en.t("unknown_custom_key"), "unknown_custom_key");
  assert.equal(en.t(""), "");
});
