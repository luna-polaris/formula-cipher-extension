// ---- Default character pool for x ----
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const SPECIAL = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const DEFAULT_SEQUENCE = LOWER + UPPER + DIGITS + SPECIAL;
const DEFAULT_FORMULA = "x + y";

const PRESETS = [
  { label: "x + y", formula: "x + y" },
  { label: "x - y", formula: "x - y" },
  { label: "x + y*2", formula: "x + y * 2" },
  { label: "n-1-x (reverse)", formula: "n - 1 - x" },
  { label: "x*3 + 7", formula: "x * 3 + 7" },
  { label: "x + Math.floor(y/2)", formula: "x + Math.floor(y / 2)" },
];

// Formulas are parsed and evaluated by the small interpreter below rather
// than handed to the JS engine. Extension pages run under a Content Security
// Policy of script-src 'self', which blocks eval() and new Function(), and
// Manifest V3 does not permit relaxing it. Parsing ourselves also means an
// unexpected formula can only ever do arithmetic.
const FUNCTIONS = {
  abs: Math.abs, sign: Math.sign,
  floor: Math.floor, ceil: Math.ceil, round: Math.round, trunc: Math.trunc,
  sqrt: Math.sqrt, cbrt: Math.cbrt, pow: Math.pow, hypot: Math.hypot,
  min: Math.min, max: Math.max,
  log: Math.log, log2: Math.log2, log10: Math.log10, exp: Math.exp,
  sin: Math.sin, cos: Math.cos, tan: Math.tan,
  asin: Math.asin, acos: Math.acos, atan: Math.atan, atan2: Math.atan2,
};

const CONSTANTS = { PI: Math.PI, E: Math.E };

const els = {
  sequence: document.getElementById("sequence"),
  sequenceLength: document.getElementById("sequenceLength"),
  resetSequence: document.getElementById("resetSequence"),
  formula: document.getElementById("formula"),
  presets: document.getElementById("presets"),
  inputText: document.getElementById("inputText"),
  outputText: document.getElementById("outputText"),
  encryptBtn: document.getElementById("encryptBtn"),
  decryptBtn: document.getElementById("decryptBtn"),
  swapBtn: document.getElementById("swapBtn"),
  copyBtn: document.getElementById("copyBtn"),
  copiedMsg: document.getElementById("copiedMsg"),
  errorBox: document.getElementById("errorBox"),
  warnBox: document.getElementById("warnBox"),
  manualToggle: document.getElementById("manualToggle"),
  formulaStatus: document.getElementById("formulaStatus"),
  padValues: document.getElementById("padValues"),
  padOps: document.getElementById("padOps"),
  padFns: document.getElementById("padFns"),
  padControls: document.getElementById("padControls"),
  pad: document.querySelector(".pad"),
  padToggle: document.getElementById("padToggle"),
};

// Tooltips for the function keys, in plain language.
const FUNCTION_HELP = {
  floor: "Round down to a whole number",
  ceil: "Round up to a whole number",
  round: "Round to the nearest whole number",
  abs: "Absolute value — drops the minus sign",
  sqrt: "Square root",
  min: "Smallest of two or more values",
  max: "Largest of two or more values",
  pow: "pow(a, b) raises a to the power of b",
};

function mod(n, m) {
  return ((n % m) + m) % m;
}

// A repeated character would give one character two indices, which makes
// decryption ambiguous, so the cipher always runs on a deduplicated sequence.
function normalizeSequence(seq) {
  return [...new Set(seq)].join("");
}

function buildCharIndex(seq) {
  const map = new Map();
  for (let i = 0; i < seq.length; i++) {
    map.set(seq[i], i);
  }
  return map;
}

function tokenize(src) {
  const tokens = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (/[0-9.]/.test(ch)) {
      const m = /^\d*\.?\d+(?:[eE][+-]?\d+)?/.exec(src.slice(i));
      if (!m) throw new Error(`Unexpected '.' at position ${i + 1}.`);
      tokens.push({ type: "num", value: parseFloat(m[0]) });
      i += m[0].length;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      // Accepts a bare name or a dotted one such as Math.floor.
      const m = /^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*/.exec(src.slice(i));
      tokens.push({ type: "name", value: m[0].replace(/\s+/g, "") });
      i += m[0].length;
      continue;
    }
    const three = src.substr(i, 3);
    const two = src.substr(i, 2);
    if (three === ">>>") {
      tokens.push({ type: "op", value: three });
      i += 3;
      continue;
    }
    if (two === "**" || two === "<<" || two === ">>") {
      tokens.push({ type: "op", value: two });
      i += 2;
      continue;
    }
    if ("+-*/%^&|(),".includes(ch)) {
      tokens.push({ type: "op", value: ch });
      i++;
      continue;
    }
    throw new Error(`Unexpected character '${ch}' at position ${i + 1}.`);
  }
  tokens.push({ type: "end", value: "end of formula" });
  return tokens;
}

// Parses the formula once into a nested closure, so encrypting a long text
// re-runs the arithmetic without re-parsing. Operator precedence and
// associativity follow JavaScript's.
function parseFormula(src) {
  const tokens = tokenize(src);
  let pos = 0;

  const peek = () => tokens[pos];
  const atOp = (...ops) => peek().type === "op" && ops.includes(peek().value);
  const expect = (op) => {
    if (!atOp(op)) {
      if (op === ")" && peek().type === "end") {
        throw new Error("Formula is missing a closing bracket.");
      }
      throw new Error(`Expected '${op}' but found '${peek().value}'.`);
    }
    pos++;
  };

  const BINARY = {
    "+": (a, b) => a + b,
    "-": (a, b) => a - b,
    "*": (a, b) => a * b,
    "/": (a, b) => a / b,
    "%": (a, b) => a % b,
    "**": (a, b) => a ** b,
    "|": (a, b) => a | b,
    "^": (a, b) => a ^ b,
    "&": (a, b) => a & b,
    "<<": (a, b) => a << b,
    ">>": (a, b) => a >> b,
    ">>>": (a, b) => a >>> b,
  };

  // Each level parses the tighter-binding level beneath it, lowest first.
  function level(ops, next) {
    return function () {
      let left = next();
      while (atOp(...ops)) {
        const apply = BINARY[peek().value];
        pos++;
        const right = next();
        const l = left;
        left = (x, y, n) => apply(l(x, y, n), right(x, y, n));
      }
      return left;
    };
  }

  function unary() {
    if (atOp("-")) {
      pos++;
      const operand = unary();
      return (x, y, n) => -operand(x, y, n);
    }
    if (atOp("+")) {
      pos++;
      return unary();
    }
    return power();
  }

  function power() {
    const base = primary();
    if (atOp("**")) {
      pos++;
      const exponent = unary(); // right-associative
      return (x, y, n) => base(x, y, n) ** exponent(x, y, n);
    }
    return base;
  }

  function primary() {
    const token = peek();

    if (atOp("(")) {
      pos++;
      const inner = bitOr();
      expect(")");
      return inner;
    }

    if (token.type === "num") {
      pos++;
      return () => token.value;
    }

    if (token.type === "name") {
      pos++;
      const name = token.value.replace(/^Math\./, "");

      if (atOp("(")) {
        pos++;
        const args = [];
        if (!atOp(")")) {
          args.push(bitOr());
          while (atOp(",")) {
            pos++;
            args.push(bitOr());
          }
        }
        expect(")");
        const fn = FUNCTIONS[name];
        if (!fn) {
          throw new Error(`Unknown function '${token.value}'. Available: ${Object.keys(FUNCTIONS).join(", ")}.`);
        }
        return (x, y, n) => fn(...args.map((a) => a(x, y, n)));
      }

      if (name === "x") return (x) => x;
      if (name === "y") return (x, y) => y;
      if (name === "n") return (x, y, n) => n;
      if (name in CONSTANTS) {
        const value = CONSTANTS[name];
        return () => value;
      }
      if (name in FUNCTIONS) {
        throw new Error(`'${token.value}' is a function — write it as ${token.value}(...).`);
      }
      throw new Error(`Unknown name '${token.value}'. Use x, y, n, numbers, or Math functions.`);
    }

    // Reached while the user is still building, so keep this one plain.
    if (token.type === "end") {
      throw new Error("Formula looks unfinished.");
    }
    throw new Error(`Unexpected '${token.value}' in formula.`);
  }

  const multiplicative = level(["*", "/", "%"], unary);
  const additive = level(["+", "-"], multiplicative);
  const shift = level(["<<", ">>", ">>>"], additive);
  const bitAnd = level(["&"], shift);
  const bitXor = level(["^"], bitAnd);
  const bitOr = level(["|"], bitXor);

  const compiled = bitOr();
  if (peek().type !== "end") {
    throw new Error(`Unexpected '${peek().value}' after the end of the formula.`);
  }
  return compiled;
}

function compileFormula(expr) {
  const trimmed = expr.trim();
  if (!trimmed) throw new Error("Formula can't be empty.");

  let fn;
  try {
    // x = index of char in your sequence, y = index of char in the text,
    // n = sequence length (handy for modulo formulas).
    fn = parseFormula(trimmed);
  } catch (e) {
    throw new Error("Couldn't parse formula: " + e.message);
  }
  // Smoke-test it so errors surface before we start transforming text.
  const test = fn(0, 0, 1);
  if (typeof test !== "number") {
    throw new Error("Formula must evaluate to a number.");
  }
  return fn;
}

function encryptText(text, seq, formulaFn) {
  const idx = buildCharIndex(seq);
  const n = seq.length;
  let out = "";
  for (let y = 0; y < text.length; y++) {
    const ch = text[y];
    const x = idx.get(ch);
    if (x === undefined) {
      out += ch;
      continue;
    }
    const raw = formulaFn(x, y, n);
    if (!Number.isFinite(raw)) {
      throw new Error(`Formula produced a non-numeric result at position ${y} ('${ch}').`);
    }
    out += seq[mod(Math.round(raw), n)];
  }
  return out;
}

function decryptText(text, seq, formulaFn) {
  const idx = buildCharIndex(seq);
  const n = seq.length;
  let out = "";
  for (let y = 0; y < text.length; y++) {
    const ch = text[y];
    const targetIdx = idx.get(ch);
    if (targetIdx === undefined) {
      out += ch;
      continue;
    }
    let found = -1;
    for (let x = 0; x < n; x++) {
      const raw = formulaFn(x, y, n);
      if (!Number.isFinite(raw)) continue;
      if (mod(Math.round(raw), n) === targetIdx) {
        found = x;
        break;
      }
    }
    if (found === -1) {
      throw new Error(`No character maps to '${ch}' at position ${y} with this formula — try a different formula or sequence.`);
    }
    out += seq[found];
  }
  return out;
}

// Two different characters must never encrypt to the same character, or
// decryption silently returns the wrong text. Sample a few positions rather
// than every one so long inputs stay fast.
function findCollision(seq, formulaFn, textLength) {
  const n = seq.length;
  const positions = Math.min(textLength, 12);
  for (let y = 0; y < positions; y++) {
    const seen = new Map();
    for (let x = 0; x < n; x++) {
      const raw = formulaFn(x, y, n);
      if (!Number.isFinite(raw)) continue;
      const out = mod(Math.round(raw), n);
      if (seen.has(out)) {
        return { a: seq[seen.get(out)], b: seq[x], result: seq[out], y };
      }
      seen.set(out, x);
    }
  }
  return null;
}

function showWarning(message) {
  if (!message) {
    els.warnBox.hidden = true;
    els.warnBox.textContent = "";
    return;
  }
  els.warnBox.hidden = false;
  els.warnBox.textContent = message;
}

function showError(message) {
  if (!message) {
    els.errorBox.hidden = true;
    els.errorBox.textContent = "";
    return;
  }
  els.errorBox.hidden = false;
  els.errorBox.textContent = message;
}

function updateSequenceInfo() {
  const seq = els.sequence.value;
  const uniqueCount = normalizeSequence(seq).length;
  const dupes = seq.length - uniqueCount;
  els.sequenceLength.textContent = dupes > 0
    ? `${uniqueCount} (${dupes} duplicate${dupes === 1 ? "" : "s"} ignored)`
    : String(uniqueCount);
}

function runOperation(mode) {
  showError(null);
  showWarning(null);
  const seq = normalizeSequence(els.sequence.value);
  const text = els.inputText.value;

  if (!seq) {
    showError("Add a character sequence first.");
    return;
  }
  if (!text) {
    els.outputText.value = "";
    return;
  }

  try {
    const formulaFn = compileFormula(els.formula.value);
    const result = mode === "encrypt"
      ? encryptText(text, seq, formulaFn)
      : decryptText(text, seq, formulaFn);
    els.outputText.value = result;

    const collision = findCollision(seq, formulaFn, text.length);
    if (collision) {
      showWarning(
        `Heads up: this formula maps both '${collision.a}' and '${collision.b}' to '${collision.result}' ` +
        `(at position ${collision.y}), so decrypting won't reliably recover the original text. ` +
        `Try a formula that only adds/subtracts, or multiplies by a number sharing no factor with ${seq.length}.`
      );
    }
  } catch (e) {
    els.outputText.value = "";
    showError(e.message || String(e));
  }
}

function saveState() {
  chrome.storage.local.set({
    sequence: els.sequence.value,
    formula: els.formula.value,
    padHidden: els.pad.hidden,
  });
}

function loadState() {
  chrome.storage.local.get(["sequence", "formula", "padHidden"], (data) => {
    els.sequence.value = data.sequence || DEFAULT_SEQUENCE;
    els.formula.value = data.formula || DEFAULT_FORMULA;
    setPadHidden(Boolean(data.padHidden));
    updateSequenceInfo();
    updateFormulaStatus();
  });
}

function renderPresets() {
  els.presets.innerHTML = "";
  for (const preset of PRESETS) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "preset-chip";
    chip.textContent = preset.label;
    chip.title = preset.formula;
    chip.addEventListener("mousedown", keepFocusInFormula);
    chip.addEventListener("click", () => {
      els.formula.value = preset.formula;
      setCaret(preset.formula.length);
      onFormulaChanged();
    });
    els.presets.appendChild(chip);
  }
}

// ---- Formula keypad ----

// Pressing a button moves focus away from the formula field, which drops the
// caret and would send every insert to the end of the line. Suppressing the
// default on mousedown keeps focus in the field, and the caret is mirrored in
// savedCaret as well so inserts land in the right place either way.
function keepFocusInFormula(event) {
  event.preventDefault();
}

let savedCaret = null;

function rememberCaret() {
  if (document.activeElement !== els.formula) return;
  savedCaret = {
    start: els.formula.selectionStart,
    end: els.formula.selectionEnd,
  };
}

function setCaret(position) {
  const clamped = Math.max(0, Math.min(position, els.formula.value.length));
  savedCaret = { start: clamped, end: clamped };
  if (document.activeElement === els.formula) {
    els.formula.setSelectionRange(clamped, clamped);
  }
}

// Where the next insert or delete should act: the live selection when the
// field has focus, the last known caret when it does not, and the end of the
// formula if the user has not placed one yet.
function currentRange() {
  const el = els.formula;
  if (document.activeElement === el) {
    return { start: el.selectionStart, end: el.selectionEnd };
  }
  if (savedCaret) {
    const max = el.value.length;
    return {
      start: Math.min(savedCaret.start, max),
      end: Math.min(savedCaret.end, max),
    };
  }
  return { start: el.value.length, end: el.value.length };
}

// `back` is how many characters to step the caret back from the end of the
// inserted text — used to land it inside a function's parentheses.
function insertToken(text, back = 0) {
  const el = els.formula;
  const { start, end } = currentRange();

  el.value = el.value.slice(0, start) + text + el.value.slice(end);
  el.focus();
  setCaret(start + text.length - back);
  onFormulaChanged();
}

function backspace() {
  const el = els.formula;
  let { start, end } = currentRange();

  if (start === end) {
    if (start === 0) return;
    start -= 1;
  }
  el.value = el.value.slice(0, start) + el.value.slice(end);
  el.focus();
  setCaret(start);
  onFormulaChanged();
}

function makeKey(spec) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "key" + (spec.className ? " " + spec.className : "");
  btn.textContent = spec.label;
  if (spec.title) btn.title = spec.title;
  btn.addEventListener("mousedown", keepFocusInFormula);
  btn.addEventListener("click", spec.onClick);
  return btn;
}

function renderKeys(container, specs) {
  container.innerHTML = "";
  for (const spec of specs) container.appendChild(makeKey(spec));
}

function renderPad() {
  const insertKey = (label, text, title, className) => ({
    label,
    title,
    className,
    onClick: () => insertToken(text),
  });

  const values = [
    insertKey("x", "x", "Index of the character in your sequence", "key-var"),
    insertKey("y", "y", "Position of the character in your text", "key-var"),
    insertKey("n", "n", "Length of your sequence", "key-var"),
  ];
  for (const d of "0123456789") values.push(insertKey(d, d));
  values.push(insertKey(".", ".", "Decimal point"));

  const operators = [
    insertKey("+", " + ", "Add"),
    insertKey("-", " - ", "Subtract"),
    insertKey("*", " * ", "Multiply"),
    insertKey("/", " / ", "Divide"),
    insertKey("%", " % ", "Remainder"),
    insertKey("**", " ** ", "Power"),
    insertKey("^", " ^ ", "Bitwise XOR"),
    insertKey("(", "(", "Open bracket"),
    insertKey(")", ")", "Close bracket"),
    insertKey(",", ", ", "Separates function arguments"),
  ];

  const fns = ["floor", "ceil", "round", "abs", "sqrt", "min", "max", "pow"].map((name) => ({
    label: name + "()",
    title: FUNCTION_HELP[name] || name,
    className: "key-fn",
    // Land the caret between the brackets so the argument is typed inside.
    onClick: () => insertToken(name + "()", 1),
  }));

  const controls = [
    { label: "⌫", title: "Delete the character before the cursor", onClick: backspace },
    {
      label: "Clear",
      title: "Clear the whole formula",
      className: "key-danger",
      onClick: () => {
        els.formula.value = "";
        els.formula.focus();
        setCaret(0);
        onFormulaChanged();
      },
    },
  ];

  renderKeys(els.padValues, values);
  renderKeys(els.padOps, operators);
  renderKeys(els.padFns, fns);
  renderKeys(els.padControls, controls);
}

// Shown live as the formula is built, so a half-finished formula reads as
// guidance rather than as a failure.
function updateFormulaStatus() {
  const raw = els.formula.value.trim();
  if (!raw) {
    els.formulaStatus.textContent = "";
    els.formulaStatus.className = "formula-status";
    return;
  }
  try {
    compileFormula(raw);
    els.formulaStatus.textContent = "✓ Valid formula";
    els.formulaStatus.className = "formula-status ok";
  } catch (e) {
    els.formulaStatus.textContent = e.message.replace(/^Couldn't parse formula: /, "");
    els.formulaStatus.className = "formula-status";
  }
}

function onFormulaChanged() {
  saveState();
  showError(null);
  updateFormulaStatus();
}

function copyResult() {
  const value = els.outputText.value;
  if (!value) return;
  const done = () => {
    els.copiedMsg.textContent = "Copied!";
    els.copiedMsg.classList.add("show");
    setTimeout(() => els.copiedMsg.classList.remove("show"), 1500);
  };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(value).then(done).catch(() => fallbackCopy(value, done));
  } else {
    fallbackCopy(value, done);
  }
}

function fallbackCopy(value, done) {
  els.outputText.select();
  try {
    document.execCommand("copy");
    done();
  } catch (e) {
    // ignore
  }
}

els.resetSequence.addEventListener("click", () => {
  els.sequence.value = DEFAULT_SEQUENCE;
  updateSequenceInfo();
  saveState();
});

els.sequence.addEventListener("input", () => {
  updateSequenceInfo();
  saveState();
});

els.formula.addEventListener("input", () => {
  rememberCaret();
  onFormulaChanged();
});

for (const evt of ["focus", "click", "keyup", "select"]) {
  els.formula.addEventListener(evt, rememberCaret);
}

// The keypad is tall, so it can be folded away once a formula is settled —
// the popup then opens compact, with the text box and buttons in view.
function setPadHidden(hidden) {
  els.pad.hidden = hidden;
  els.padToggle.textContent = hidden ? "Show keys" : "Hide keys";
}

els.padToggle.addEventListener("click", () => {
  setPadHidden(!els.pad.hidden);
  saveState();
});

// The field is button-driven by default; this unlocks it for direct typing.
els.manualToggle.addEventListener("click", () => {
  els.formula.readOnly = !els.formula.readOnly;
  els.manualToggle.textContent = els.formula.readOnly ? "Type manually" : "Done typing";
  els.formula.placeholder = els.formula.readOnly
    ? "Tap the keys below to build a formula"
    : "e.g. x + y, x * 3 - y, (x + y * 2) % 97";
  if (!els.formula.readOnly) {
    els.formula.focus();
    const end = els.formula.value.length;
    els.formula.setSelectionRange(end, end);
  }
});

els.encryptBtn.addEventListener("click", () => runOperation("encrypt"));
els.decryptBtn.addEventListener("click", () => runOperation("decrypt"));

els.swapBtn.addEventListener("click", () => {
  const output = els.outputText.value;
  if (!output) return;
  els.inputText.value = output;
  els.outputText.value = "";
  showError(null);
});

els.copyBtn.addEventListener("click", copyResult);

renderPad();
renderPresets();
loadState();
