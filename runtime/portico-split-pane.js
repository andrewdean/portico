// Zero-dependency Accessible Resizable Split Pane (`<portico-split-pane>`).
// - Two slotted panes (`slot="primary"` and `slot="secondary"`, with automatic fallback
//   assigning the first two unslotted light-DOM element children).
// - Smooth pointer drag (`pointerdown` + `setPointerCapture` + `pointermove` + `pointerup`)
//   and WCAG keyboard resizing (`ArrowLeft`/`ArrowRight` ±5%, `Shift+Arrow` ±10%,
//   `Home` = min, `End` = max, `Enter` = reset 50%).
// - Optional `localStorage` persistence via `storage-key` attribute.
// - Emits `portico.event.v1.split_resized` CustomEvent on resize.
// - Safe to import in Node / SSR environments without a DOM.

export const DEFAULT_RATIO = 50;
export const DEFAULT_MIN_RATIO = 25;
export const DEFAULT_MAX_RATIO = 75;
export const HARD_MIN_RATIO = 20;
export const HARD_MAX_RATIO = 80;
export const DEFAULT_STEP = 5;

const HANDLED_KEYS = new Set(["ArrowLeft", "ArrowRight", "Home", "End", "Enter"]);

/**
 * Clamps a numeric split ratio (percentage) into `[min, max]`.
 * Falls back to `50` (clamped) when `value` is not a finite number.
 *
 * @param {number|string} value
 * @param {number} [min=25]
 * @param {number} [max=75]
 * @returns {number}
 */
export function clampRatio(value, min = DEFAULT_MIN_RATIO, max = DEFAULT_MAX_RATIO) {
  const rawMin = Number(min);
  const rawMax = Number(max);
  let lo = Number.isFinite(rawMin) ? rawMin : DEFAULT_MIN_RATIO;
  let hi = Number.isFinite(rawMax) ? rawMax : DEFAULT_MAX_RATIO;
  if (lo > hi) {
    const tmp = lo;
    lo = hi;
    hi = tmp;
  }
  const num = Number(value);
  if (!Number.isFinite(num)) {
    return Math.min(hi, Math.max(lo, DEFAULT_RATIO));
  }
  return Math.min(hi, Math.max(lo, num));
}

/**
 * Computes the next split ratio for a WCAG keyboard interaction on the separator handle.
 *
 * Supported keys:
 * - `ArrowLeft` / `Shift+ArrowLeft`: decreases ratio by `step` (or `2 * step` with `shiftKey`)
 * - `ArrowRight` / `Shift+ArrowRight`: increases ratio by `step` (or `2 * step` with `shiftKey`)
 * - `Home`: jumps to `min`
 * - `End`: jumps to `max`
 * - `Enter`: resets to `50` (clamped to `[min, max]`)
 *
 * @param {number} current Current split ratio percentage
 * @param {string} key KeyboardEvent.key (or `"Shift+ArrowLeft"` / `"Shift+ArrowRight"`)
 * @param {number|object} [step=5] Step increment in percent, or an options object
 * @param {object} [opts] Optional bounds and modifiers (`{ min, max, shiftKey, resetRatio }`)
 * @returns {number}
 */
export function stepRatio(current, key, step = DEFAULT_STEP, opts = {}) {
  const options = typeof step === "object" && step !== null ? step : opts || {};
  const rawStep = typeof step === "object" && step !== null ? step.step : step;
  const baseStep = Number.isFinite(Number(rawStep)) && Number(rawStep) > 0
    ? Number(rawStep)
    : DEFAULT_STEP;

  const min = options.min ?? DEFAULT_MIN_RATIO;
  const max = options.max ?? DEFAULT_MAX_RATIO;
  const resetRatio = options.resetRatio ?? DEFAULT_RATIO;
  const base = clampRatio(current, min, max);

  let normalizedKey = typeof key === "string" ? key : "";
  let shiftKey = Boolean(options.shiftKey);
  if (normalizedKey.startsWith("Shift+")) {
    shiftKey = true;
    normalizedKey = normalizedKey.slice("Shift+".length);
  }

  const delta = shiftKey ? baseStep * 2 : baseStep;

  switch (normalizedKey) {
    case "ArrowLeft":
      return clampRatio(base - delta, min, max);
    case "ArrowRight":
      return clampRatio(base + delta, min, max);
    case "Home":
      return clampRatio(min, min, max);
    case "End":
      return clampRatio(max, min, max);
    case "Enter":
      return clampRatio(resetRatio, min, max);
    default:
      return base;
  }
}

function readStoredRatio(storageKey) {
  if (!storageKey) return null;
  try {
    if (typeof globalThis !== "undefined" && globalThis.localStorage) {
      const raw = globalThis.localStorage.getItem(storageKey);
      if (raw !== null && raw !== "") {
        const parsed = Number(raw);
        if (Number.isFinite(parsed)) return parsed;
      }
    }
  } catch {
    // Ignore localStorage access errors in sandboxed/private contexts.
  }
  return null;
}

function writeStoredRatio(storageKey, ratio) {
  if (!storageKey) return;
  try {
    if (typeof globalThis !== "undefined" && globalThis.localStorage) {
      globalThis.localStorage.setItem(storageKey, String(ratio));
    }
  } catch {
    // Ignore QuotaExceededError / SecurityError.
  }
}

const SPLIT_PANE_STYLE = `
:host {
  display: block;
  width: 100%;
  height: 100%;
  min-width: 0;
  min-height: 0;
  box-sizing: border-box;
}
.portico-split-container {
  display: grid;
  grid-template-columns: minmax(0, calc(var(--portico-split-ratio, 50) * 1% - 4px)) 8px minmax(0, 1fr);
  width: 100%;
  height: 100%;
  min-width: 0;
  min-height: 0;
  align-items: stretch;
}
.portico-split-pane {
  min-width: 0;
  min-height: 0;
  overflow: auto;
  display: flex;
  flex-direction: column;
}
.portico-split-handle {
  position: relative;
  display: flex;
  align-items: center;
  justify-content: center;
  width: 8px;
  cursor: col-resize;
  touch-action: none;
  user-select: none;
  background: transparent;
  outline: none;
}
.portico-split-handle::before {
  content: "";
  position: absolute;
  inset: 0 3px;
  background: var(--portico-split-border, rgba(148, 163, 184, 0.35));
  transition: background-color 120ms ease;
}
.portico-split-handle::after {
  content: "";
  position: relative;
  z-index: 1;
  width: 4px;
  height: 28px;
  border-radius: 999px;
  background: var(--portico-split-grip, rgba(148, 163, 184, 0.7));
  transition: background-color 120ms ease, transform 120ms ease;
}
.portico-split-handle:hover::before,
:host([data-dragging="true"]) .portico-split-handle::before {
  background: var(--portico-split-active, #38bdf8);
}
.portico-split-handle:hover::after,
:host([data-dragging="true"]) .portico-split-handle::after {
  background: var(--portico-split-active, #38bdf8);
  transform: scaleY(1.15);
}
.portico-split-handle:focus-visible {
  outline: 2px solid var(--portico-split-focus, #38bdf8);
  outline-offset: -1px;
  border-radius: 3px;
}
@media (prefers-reduced-motion: reduce) {
  .portico-split-handle::before,
  .portico-split-handle::after {
    transition: none;
  }
}
`;

const BaseElement = typeof HTMLElement !== "undefined" ? HTMLElement : class {};

export class PorticoSplitPaneElement extends BaseElement {
  static get observedAttributes() {
    return ["ratio", "min", "max", "storage-key"];
  }

  constructor() {
    super();
    this._min = DEFAULT_MIN_RATIO;
    this._max = DEFAULT_MAX_RATIO;
    this._ratio = DEFAULT_RATIO;
    this._connected = false;
    this._dragging = false;
    this._activePointerId = null;
    this._suppressAttrSync = false;
    this._container = null;
    this._handle = null;
    this._childObserver = null;

    this._onPointerDown = this._handlePointerDown.bind(this);
    this._onPointerMove = this._handlePointerMove.bind(this);
    this._onPointerUp = this._handlePointerUp.bind(this);
    this._onKeyDown = this._handleKeyDown.bind(this);
    this._onDblClick = this._handleDblClick.bind(this);
  }

  get ratio() {
    return this._ratio;
  }

  set ratio(value) {
    this._applyRatio(value, { source: "api", persist: true, emit: true });
  }

  get min() {
    return this._min;
  }

  get max() {
    return this._max;
  }

  _getStorageKey() {
    const key = this.getAttribute("storage-key");
    return key && key.trim().length > 0 ? key.trim() : "";
  }

  _syncBoundsFromAttributes() {
    const minAttr = this.getAttribute("min");
    const maxAttr = this.getAttribute("max");
    const parsedMin = minAttr !== null && minAttr !== "" ? Number(minAttr) : DEFAULT_MIN_RATIO;
    const parsedMax = maxAttr !== null && maxAttr !== "" ? Number(maxAttr) : DEFAULT_MAX_RATIO;

    let min = clampRatio(parsedMin, HARD_MIN_RATIO, HARD_MAX_RATIO);
    let max = clampRatio(parsedMax, HARD_MIN_RATIO, HARD_MAX_RATIO);
    if (min > max) {
      const tmp = min;
      min = max;
      max = tmp;
    }
    this._min = min;
    this._max = max;
  }

  _renderShadowDom() {
    if (this.shadowRoot) return;
    const root = this.attachShadow({ mode: "open" });

    const style = document.createElement("style");
    style.textContent = SPLIT_PANE_STYLE;

    const container = document.createElement("div");
    container.className = "portico-split-container";

    const primaryPane = document.createElement("div");
    primaryPane.className = "portico-split-pane portico-split-pane-primary";
    primaryPane.setAttribute("part", "primary");
    const primarySlot = document.createElement("slot");
    primarySlot.name = "primary";
    primaryPane.appendChild(primarySlot);

    const handle = document.createElement("div");
    handle.className = "portico-split-handle";
    handle.setAttribute("part", "handle");
    handle.setAttribute("role", "separator");
    handle.setAttribute("tabindex", "0");
    handle.setAttribute("aria-orientation", "vertical");
    handle.setAttribute("aria-label", this.getAttribute("handle-label") || "Resize panes");

    const secondaryPane = document.createElement("div");
    secondaryPane.className = "portico-split-pane portico-split-pane-secondary";
    secondaryPane.setAttribute("part", "secondary");
    const secondarySlot = document.createElement("slot");
    secondarySlot.name = "secondary";
    secondaryPane.appendChild(secondarySlot);

    container.append(primaryPane, handle, secondaryPane);
    root.append(style, container);

    this._container = container;
    this._handle = handle;
  }

  _assignFallbackSlots() {
    const children = Array.from(this.children || []);
    if (children.length === 0) return;

    let hasPrimary = children.some((el) => el.getAttribute("slot") === "primary");
    let hasSecondary = children.some((el) => el.getAttribute("slot") === "secondary");

    if (hasPrimary && hasSecondary) return;

    const unslotted = children.filter((el) => !el.hasAttribute("slot"));
    let cursor = 0;
    if (!hasPrimary && cursor < unslotted.length) {
      unslotted[cursor].setAttribute("slot", "primary");
      hasPrimary = true;
      cursor += 1;
    }
    if (!hasSecondary && cursor < unslotted.length) {
      unslotted[cursor].setAttribute("slot", "secondary");
    }
  }

  _updateDom() {
    if (this._container) {
      this._container.style.setProperty("--portico-split-ratio", String(this._ratio));
    }
    if (this._handle) {
      this._handle.setAttribute("aria-valuemin", String(this._min));
      this._handle.setAttribute("aria-valuemax", String(this._max));
      this._handle.setAttribute("aria-valuenow", String(Math.round(this._ratio)));
    }
  }

  _applyRatio(nextValue, { source = "init", persist = false, emit = false } = {}) {
    const clamped = Math.round(clampRatio(nextValue, this._min, this._max) * 10) / 10;
    const changed = clamped !== this._ratio;
    this._ratio = clamped;
    this._updateDom();

    if (this._connected) {
      this._suppressAttrSync = true;
      try {
        this.setAttribute("ratio", String(clamped));
      } finally {
        this._suppressAttrSync = false;
      }
    }

    const storageKey = this._getStorageKey();
    if (persist && storageKey) {
      writeStoredRatio(storageKey, clamped);
    }

    if (emit && changed && typeof CustomEvent !== "undefined") {
      try {
        this.dispatchEvent(
          new CustomEvent("portico.event.v1.split_resized", {
            bubbles: true,
            composed: true,
            detail: {
              ratio: this._ratio,
              min: this._min,
              max: this._max,
              source,
              storageKey,
            },
          }),
        );
      } catch {
        // Ignore CustomEvent dispatch failures in restricted environments.
      }
    }
  }

  _handlePointerDown(ev) {
    if (ev.pointerType === "mouse" && ev.button !== 0) return;
    ev.preventDefault();
    this._dragging = true;
    this._activePointerId = ev.pointerId;
    this.setAttribute("data-dragging", "true");
    if (this._handle && typeof this._handle.setPointerCapture === "function") {
      try {
        this._handle.setPointerCapture(ev.pointerId);
      } catch {
        // Ignore synthetic pointer events without an active pointer ID.
      }
    }
  }

  _handlePointerMove(ev) {
    if (!this._dragging) return;
    if (this._activePointerId !== null && ev.pointerId !== this._activePointerId) return;
    if (!this._container) return;
    const rect = this._container.getBoundingClientRect();
    if (!rect || rect.width <= 0) return;
    const rawPct = ((ev.clientX - rect.left) / rect.width) * 100;
    this._applyRatio(rawPct, { source: "pointer", persist: true, emit: true });
  }

  _handlePointerUp(ev) {
    if (!this._dragging) return;
    if (this._activePointerId !== null && ev.pointerId !== this._activePointerId) return;
    this._dragging = false;
    this.removeAttribute("data-dragging");
    if (this._handle && typeof this._handle.releasePointerCapture === "function") {
      try {
        this._handle.releasePointerCapture(ev.pointerId);
      } catch {
        // Ignore if capture was already released.
      }
    }
    this._activePointerId = null;
  }

  _handleKeyDown(ev) {
    if (!HANDLED_KEYS.has(ev.key)) return;
    ev.preventDefault();
    const next = stepRatio(this._ratio, ev.key, DEFAULT_STEP, {
      min: this._min,
      max: this._max,
      shiftKey: Boolean(ev.shiftKey),
    });
    this._applyRatio(next, { source: "keyboard", persist: true, emit: true });
  }

  _handleDblClick() {
    this._applyRatio(DEFAULT_RATIO, { source: "dblclick", persist: true, emit: true });
  }

  connectedCallback() {
    this._renderShadowDom();
    this._connected = true;
    this._syncBoundsFromAttributes();
    this._assignFallbackSlots();

    const stored = readStoredRatio(this._getStorageKey());
    const attrRatio = this.getAttribute("ratio");
    const initial =
      stored !== null
        ? stored
        : attrRatio !== null && attrRatio !== ""
          ? Number(attrRatio)
          : DEFAULT_RATIO;

    this._applyRatio(initial, { source: "init", persist: false, emit: false });

    if (this._handle) {
      this._handle.addEventListener("pointerdown", this._onPointerDown);
      this._handle.addEventListener("pointermove", this._onPointerMove);
      this._handle.addEventListener("pointerup", this._onPointerUp);
      this._handle.addEventListener("pointercancel", this._onPointerUp);
      this._handle.addEventListener("keydown", this._onKeyDown);
      this._handle.addEventListener("dblclick", this._onDblClick);
    }

    if (typeof MutationObserver === "function") {
      this._childObserver = new MutationObserver(() => this._assignFallbackSlots());
      this._childObserver.observe(this, { childList: true });
    }
  }

  attributeChangedCallback(name, oldVal, newVal) {
    if (!this._connected || this._suppressAttrSync || oldVal === newVal) return;
    if (name === "min" || name === "max") {
      this._syncBoundsFromAttributes();
      this._applyRatio(this._ratio, { source: "attribute", persist: false, emit: false });
      return;
    }
    if (name === "ratio") {
      const next = newVal !== null && newVal !== "" ? Number(newVal) : DEFAULT_RATIO;
      this._applyRatio(next, { source: "attribute", persist: false, emit: false });
      return;
    }
    if (name === "storage-key") {
      const stored = readStoredRatio(this._getStorageKey());
      if (stored !== null) {
        this._applyRatio(stored, { source: "storage", persist: false, emit: false });
      }
    }
  }

  disconnectedCallback() {
    this._connected = false;
    this._dragging = false;
    this._activePointerId = null;
    if (this._handle) {
      this._handle.removeEventListener("pointerdown", this._onPointerDown);
      this._handle.removeEventListener("pointermove", this._onPointerMove);
      this._handle.removeEventListener("pointerup", this._onPointerUp);
      this._handle.removeEventListener("pointercancel", this._onPointerUp);
      this._handle.removeEventListener("keydown", this._onKeyDown);
      this._handle.removeEventListener("dblclick", this._onDblClick);
    }
    if (this._childObserver) {
      this._childObserver.disconnect();
      this._childObserver = null;
    }
  }
}

export function definePorticoSplitPane() {
  if (typeof customElements !== "undefined" && !customElements.get("portico-split-pane")) {
    customElements.define("portico-split-pane", PorticoSplitPaneElement);
  }
}

definePorticoSplitPane();

export default PorticoSplitPaneElement;
