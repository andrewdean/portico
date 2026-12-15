import test from "node:test";
import assert from "node:assert/strict";
import {
  buildInputFragmentUrl,
  parseDatastarPatchElements,
  parseTriggerDelayMs,
} from "./portico-hypermedia.js";

test("parseTriggerDelayMs extracts bounded debounce delay", () => {
  assert.equal(parseTriggerDelayMs("input delay:120ms, search"), 120);
  assert.equal(parseTriggerDelayMs("input delay:5000ms"), 2000);
  assert.equal(parseTriggerDelayMs("change"), 0);
  assert.equal(parseTriggerDelayMs(""), 0);
});

test("buildInputFragmentUrl merges query parameter cleanly onto existing fragment URL", () => {
  const url = buildInputFragmentUrl(
    "/api/marketplace/fragments/catalog?principal=marcus&domain=research&tier=all&q=",
    "q",
    "filings pdf",
  );
  assert.equal(
    url,
    "/api/marketplace/fragments/catalog?principal=marcus&domain=research&tier=all&q=filings+pdf",
  );
});

test("parseDatastarPatchElements parses selector, mode, and multi-line elements", () => {
  const raw = [
    "selector #policy-proposals-body",
    "mode morph",
    'elements <tbody id="policy-proposals-body">',
    "elements   <tr><td>PROP-1</td></tr>",
    "elements </tbody>",
  ].join("\n");
  const parsed = parseDatastarPatchElements(raw);
  assert.equal(parsed.selector, "#policy-proposals-body");
  assert.equal(parsed.mode, "morph");
  assert.equal(
    parsed.elements,
    '<tbody id="policy-proposals-body">\n  <tr><td>PROP-1</td></tr>\n</tbody>',
  );
});

test("parseDatastarPatchElements defaults mode to morph when omitted", () => {
  const parsed = parseDatastarPatchElements("selector #ops-canary-body\nelements <tbody></tbody>");
  assert.equal(parsed.selector, "#ops-canary-body");
  assert.equal(parsed.mode, "morph");
  assert.equal(parsed.elements, "<tbody></tbody>");
});
