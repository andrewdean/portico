import test from "node:test";
import assert from "node:assert/strict";

import PorticoSplitPaneElement, {
  clampRatio,
  stepRatio,
  definePorticoSplitPane,
  DEFAULT_RATIO,
  DEFAULT_MIN_RATIO,
  DEFAULT_MAX_RATIO,
} from "./portico-split-pane.js";

test("module imports safely in Node without DOM globals", () => {
  assert.equal(typeof PorticoSplitPaneElement, "function");
  assert.equal(typeof definePorticoSplitPane, "function");
  assert.deepEqual(PorticoSplitPaneElement.observedAttributes, [
    "ratio",
    "min",
    "max",
    "storage-key",
  ]);
  assert.equal(DEFAULT_RATIO, 50);
  assert.equal(DEFAULT_MIN_RATIO, 25);
  assert.equal(DEFAULT_MAX_RATIO, 75);
  assert.doesNotThrow(() => definePorticoSplitPane());
});

test("clampRatio enforces min/max bounds, defaults, swapped bounds, and non-finite fallback", () => {
  // Default bounds [25, 75]
  assert.equal(clampRatio(50), 50);
  assert.equal(clampRatio(10), 25);
  assert.equal(clampRatio(95), 75);
  assert.equal(clampRatio(25), 25);
  assert.equal(clampRatio(75), 75);

  // Explicit bounds
  assert.equal(clampRatio(15, 20, 80), 20);
  assert.equal(clampRatio(85, 20, 80), 80);
  assert.equal(clampRatio(62.5, 20, 80), 62.5);

  // Swapped bounds are normalized gracefully
  assert.equal(clampRatio(10, 80, 20), 20);
  assert.equal(clampRatio(90, 80, 20), 80);

  // Non-finite inputs fall back to 50 (clamped to bounds)
  assert.equal(clampRatio(Number.NaN, 25, 75), 50);
  assert.equal(clampRatio("not-a-number", 30, 40), 40);
  assert.equal(clampRatio(Number.POSITIVE_INFINITY, 60, 80), 60);
});

test("stepRatio handles ArrowLeft and ArrowRight with default 5% step and boundary clamping", () => {
  assert.equal(stepRatio(50, "ArrowLeft"), 45);
  assert.equal(stepRatio(50, "ArrowRight"), 55);

  // Clamps at default min (25) and max (75)
  assert.equal(stepRatio(27, "ArrowLeft"), 25);
  assert.equal(stepRatio(25, "ArrowLeft"), 25);
  assert.equal(stepRatio(73, "ArrowRight"), 75);
  assert.equal(stepRatio(75, "ArrowRight"), 75);

  // Custom step size
  assert.equal(stepRatio(50, "ArrowLeft", 10), 40);
  assert.equal(stepRatio(50, "ArrowRight", 10), 60);
});

test("stepRatio applies 2x Shift multiplier (+/-10%) via opts.shiftKey or Shift+ key prefix", () => {
  assert.equal(stepRatio(50, "ArrowLeft", 5, { shiftKey: true }), 40);
  assert.equal(stepRatio(50, "ArrowRight", 5, { shiftKey: true }), 60);

  assert.equal(stepRatio(50, "Shift+ArrowLeft"), 40);
  assert.equal(stepRatio(50, "Shift+ArrowRight"), 60);

  // Still clamps at bounds with Shift multiplier
  assert.equal(stepRatio(30, "ArrowLeft", 5, { shiftKey: true }), 25);
  assert.equal(stepRatio(70, "ArrowRight", 5, { shiftKey: true }), 75);

  // Custom bounds with Shift multiplier
  assert.equal(stepRatio(30, "ArrowLeft", 5, { shiftKey: true, min: 20, max: 80 }), 20);
  assert.equal(stepRatio(75, "ArrowRight", 5, { shiftKey: true, min: 20, max: 80 }), 80);
});

test("stepRatio handles Home (min), End (max), Enter (reset 50%), and ignores unrecognized keys", () => {
  assert.equal(stepRatio(50, "Home"), 25);
  assert.equal(stepRatio(50, "End"), 75);
  assert.equal(stepRatio(68, "Enter"), 50);
  assert.equal(stepRatio(25, "Enter"), 50);

  // Respects custom bounds for Home, End, and Enter
  assert.equal(stepRatio(50, "Home", 5, { min: 20, max: 80 }), 20);
  assert.equal(stepRatio(50, "End", 5, { min: 20, max: 80 }), 80);
  assert.equal(stepRatio(70, "Enter", 5, { min: 60, max: 80 }), 60);

  // Options object passed as 3rd argument works as well
  assert.equal(stepRatio(50, "ArrowRight", { step: 5, shiftKey: true, min: 20, max: 80 }), 60);

  // Unrecognized keys leave ratio unchanged (clamped)
  assert.equal(stepRatio(55, "Tab"), 55);
  assert.equal(stepRatio(55, "Escape"), 55);
  assert.equal(stepRatio(99, "KeyA"), 75);
});
