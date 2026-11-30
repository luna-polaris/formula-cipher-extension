// ---- Defaults ----
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const SPECIAL = " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const DEFAULT_SEQUENCE = LOWER + UPPER + DIGITS + SPECIAL;
const DEFAULT_FORMULA = "x + y";
const DEFAULT_METHOD = "secure";

// Classic formulas are checked over this many text positions while you type.
// Encrypting and decrypting additionally check every position of the text.
const LIVE_CHECK_POSITIONS = 256;

// ---- Secure message format (documented in the README) ----
const SECURE_PREFIX = "FC1.";
const KEY_CODE_PREFIX = "FCK1.";
const PBKDF2_ITERATIONS = 600000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;

const utf8 = new TextEncoder();
const SECURE_AAD = utf8.encode("FC1");

const PRESETS = [
  { label: "x + y", formula: "x + y" },
  { label: "x - y", formula: "x - y" },
  { label: "x + y*2", formula: "x + y * 2" },
  { label: "x*3 + y*7 + 11", formula: "x * 3 + y * 7 + 11" },
  { label: "n-1-x (reverse)", formula: "n - 1 - x" },
  { label: "x + floor(y/2)", formula: "x + floor(y / 2)" },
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
  inputText: document.getElementById("inputText"),
  outputText: document.getElementById("outputText"),
  encryptBtn: document.getElementById("encryptBtn"),
  decryptBtn: document.getElementById("decryptBtn"),
  messageBox: document.getElementById("messageBox"),
  copyBtn: document.getElementById("copyBtn"),
  useResultBtn: document.getElementById("useResultBtn"),
  copiedMsg: document.getElementById("copiedMsg"),
  keySection: document.getElementById("keySection"),
  keySummary: document.getElementById("keySummary"),
  methodRadios: document.querySelectorAll('input[name="method"]'),
  methodHint: document.getElementById("methodHint"),
  formula: document.getElementById("formula"),
  formulaStatus: document.getElementById("formulaStatus"),
  padToggle: document.getElementById("padToggle"),
  pad: document.getElementById("pad"),
  padValues: document.getElementById("padValues"),
  padOps: document.getElementById("padOps"),
  padFns: document.getElementById("padFns"),
  padControls: document.getElementById("padControls"),
  presets: document.getElementById("presets"),
  sequence: document.getElementById("sequence"),
  sequenceInfo: document.getElementById("sequenceInfo"),
  shuffleSequence: document.getElementById("shuffleSequence"),
  resetSequence: document.getElementById("resetSequence"),
  strength: document.getElementById("strength"),
  copyKeyBtn: document.getElementById("copyKeyBtn"),
  importToggle: document.getElementById("importToggle"),
  importRow: document.getElementById("importRow"),
  importInput: document.getElementById("importInput"),
  importBtn: document.getElementById("importBtn"),
  keyNote: document.getElementById("keyNote"),
};

const state = { method: DEFAULT_METHOD, busy: false };

// Tooltips for the function keys, in plain language.
const FUNCTION_HELP = {
  floor: "Round down to a whole number, e.g. floor(y / 2)",
  ceil: "Round up to a whole number",
  round: "Round to the nearest whole number",
  abs: "Absolute value (drops the minus sign). Use it on y: around x it usually breaks decryption",
  sqrt: "Square root. Use it on y: around x it usually breaks decryption",
  min: "Smallest of the values, e.g. min(y, 10)",
  max: "Largest of the values, e.g. max(y, 3)",
  pow: "pow(a, b) raises a to the power of b",
};

function mod(n, m) {
  return ((n % m) + m) % m;
}

// Text is handled as Unicode code points rather than UTF-16 units, so an
// emoji or other character outside the Basic Multilingual Plane counts as
// one character instead of two halves.
function toChars(str) {
  return Array.from(str);
}

// A repeated character would give one character two indices, which makes
// decryption ambiguous, so the cipher always runs on a deduplicated sequence.
function normalizeSequence(seq) {
  return [...new Set(seq)].join("");
}

function buildCharIndex(chars) {
  const map = new Map();
  for (let i = 0; i < chars.length; i++) {
    map.set(chars[i], i);
  }
  return map;
}

function describeChar(ch) {
  if (ch === " ") return "space";
  if (ch === "\n") return "newline";
  if (ch === "\t") return "tab";
  return `'${ch}'`;
}

// ---- Formula parser ----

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
      tokens.push({ type: "num", value: parseFloat(m[0]), text: m[0] });
      i += m[0].length;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      // Accepts a bare name or a dotted one such as Math.floor.
      const m = /^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*/.exec(src.slice(i));
      const name = m[0].replace(/\s+/g, "");
      tokens.push({ type: "name", value: name, text: name });
      i += m[0].length;
      continue;
    }
    const three = src.substr(i, 3);
    const two = src.substr(i, 2);
    if (three === ">>>") {
      tokens.push({ type: "op", value: three, text: three });
      i += 3;
      continue;
    }
    if (two === "**" || two === "<<" || two === ">>") {
      tokens.push({ type: "op", value: two, text: two });
      i += 2;
      continue;
    }
    if ("+-*/%^&|(),".includes(ch)) {
      tokens.push({ type: "op", value: ch, text: ch });
      i++;
      continue;
    }
    throw new Error(`Unexpected character '${ch}' at position ${i + 1}.`);
  }
  tokens.push({ type: "end", value: "end of formula", text: "" });
  return tokens;
}

const bareName = (name) => name.replace(/^Math\./, "");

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
      const name = bareName(token.value);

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

// Returns f(x, y, n): x = index of the character in your sequence,
// y = position of the character in the text, n = sequence length.
function compileFormula(expr) {
  const trimmed = expr.trim();
  if (!trimmed) throw new Error("Formula can't be empty.");

  let fn;
  try {
    fn = parseFormula(trimmed);
  } catch (e) {
    throw new Error("Couldn't parse formula: " + e.message);
  }
  // A formula without y maps every position the same way, so its mapping
  // only needs to be worked out once.
  fn.usesY = tokenize(trimmed).some((t) => t.type === "name" && bareName(t.value) === "y");
  return fn;
}

// The formula as it takes part in a Secure key: spacing and the optional
// Math. prefix are ignored, so "x+y" and "x + y" are the same key.
function canonicalFormula(src) {
  return tokenize(src.trim())
    .filter((t) => t.type !== "end")
    .map((t) => (t.type === "name" ? bareName(t.value) : t.text))
    .join(" ");
}

// ---- Classic method ----

// Works out where every character of the sequence goes at text position y,
// and refuses if two characters would land on the same one. Checking all n
// characters is what makes decryption exact: it is then a table lookup, not
// a guess.
function permutationAt(chars, fn, y) {
  const n = chars.length;
  const where = fn.usesY ? ` at character ${y + 1}` : "";
  const forward = new Array(n);
  const inverse = new Array(n).fill(-1);
  for (let x = 0; x < n; x++) {
    const raw = fn(x, y, n);
    if (!Number.isFinite(raw)) {
      throw new Error(`The formula gives no usable number for ${describeChar(chars[x])}${where} (dividing by zero?).`);
    }
    const r = Math.round(raw);
    // Past 2^53 JavaScript numbers skip integers, so x + 1 can equal x.
    if (!Number.isSafeInteger(r)) {
      throw new Error(`The formula's numbers get too big to compute exactly${where}. Use smaller powers or multipliers.`);
    }
    const c = mod(r, n);
    if (inverse[c] !== -1) {
      throw new Error(
        `Can't be decrypted: ${describeChar(chars[inverse[c]])} and ${describeChar(chars[x])} ` +
        `would both become ${describeChar(chars[c])}${where}.`
      );
    }
    forward[x] = c;
    inverse[c] = x;
  }
  return { forward, inverse };
}

// Throws a plain-language explanation if the formula can't work as a Classic
// cipher over the first `positions` characters of a text.
function checkClassicFormula(chars, fn, positions = LIVE_CHECK_POSITIONS) {
  if (chars.length < 2) {
    throw new Error("The character sequence needs at least 2 characters.");
  }
  const count = fn.usesY ? positions : 1;
  let changesSomething = false;
  for (let y = 0; y < count; y++) {
    const { forward } = permutationAt(chars, fn, y);
    if (!changesSomething && forward.some((c, x) => c !== x)) changesSomething = true;
  }
  if (!changesSomething) {
    throw new Error(
      "This formula doesn't change the text: every character maps to itself. " +
      "Results wrap around at n, so adding a multiple of n (n, x * n, y * n…) does nothing."
    );
  }
}

function classicTransform(text, seq, fn, direction) {
  const chars = toChars(seq);
  const index = buildCharIndex(chars);
  const input = toChars(text);
  const fixed = fn.usesY ? null : permutationAt(chars, fn, 0);
  let out = "";
  for (let y = 0; y < input.length; y++) {
    const ch = input[y];
    const i = index.get(ch);
    if (i === undefined) {
      out += ch;
      continue;
    }
    const p = fixed || permutationAt(chars, fn, y);
    out += chars[direction === "encrypt" ? p.forward[i] : p.inverse[i]];
  }
  return out;
}

function encryptText(text, seq, fn) {
  return classicTransform(text, seq, fn, "encrypt");
}

function decryptText(text, seq, fn) {
  return classicTransform(text, seq, fn, "decrypt");
}

// ---- Secure method: AES-256-GCM, key from PBKDF2-SHA256 ----

function bytesToBase64Url(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function base64UrlToBytes(text) {
  // Chat apps sometimes wrap long lines, so whitespace is ignored.
  const clean = text.replace(/\s+/g, "");
  if (!/^[A-Za-z0-9_-]*$/.test(clean) || clean.length % 4 === 1) {
    throw new Error("Not base64url.");
  }
  const b64 = clean.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (clean.length % 4)) % 4);
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// The password fed to PBKDF2. The NUL separators keep the parts apart, and
// a formula can never contain one.
function keySecret(seq, formula) {
  return "formula-cipher/v1\u0000" + seq + "\u0000" + canonicalFormula(formula);
}

async function deriveAesKey(secret, salt) {
  const material = await crypto.subtle.importKey("raw", utf8.encode(secret), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

// A fresh random salt and IV per message, so encrypting the same text twice
// gives two unrelated results.
async function secureEncrypt(text, secret) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveAesKey(secret, salt);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: SECURE_AAD }, key, utf8.encode(text))
  );
  const packed = new Uint8Array(SALT_BYTES + IV_BYTES + sealed.length);
  packed.set(salt, 0);
  packed.set(iv, SALT_BYTES);
  packed.set(sealed, SALT_BYTES + IV_BYTES);
  return SECURE_PREFIX + bytesToBase64Url(packed);
}

function isSecureMessage(text) {
  return text.trim().startsWith(SECURE_PREFIX);
}

async function secureDecrypt(message, secret) {
  const damaged = "This secure message is damaged: part of it is missing or was changed. Copy the whole message again.";
  let packed;
  try {
    packed = base64UrlToBytes(message.trim().slice(SECURE_PREFIX.length));
  } catch {
    throw new Error(damaged);
  }
  if (packed.length < SALT_BYTES + IV_BYTES + TAG_BYTES) throw new Error(damaged);

  const salt = packed.subarray(0, SALT_BYTES);
  const iv = packed.subarray(SALT_BYTES, SALT_BYTES + IV_BYTES);
  const sealed = packed.subarray(SALT_BYTES + IV_BYTES);
  const key = await deriveAesKey(secret, salt);
  let plain;
  try {
    // GCM checks an authentication tag, so a wrong key or an altered message
    // fails here instead of producing garbage.
    plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: SECURE_AAD }, key, sealed);
  } catch {
    throw new Error(
      "Couldn't decrypt: this key doesn't match the one used to encrypt, or the message was changed. " +
      "Check that the formula and character sequence are exactly the same."
    );
  }
  return new TextDecoder().decode(plain);
}

// ---- Key strength, shuffling and sharing ----

function log2Factorial(n) {
  let sum = 0;
  for (let k = 2; k <= n; k++) sum += Math.log2(k);
  return sum;
}

// A rough guess at how hard the sequence is to guess. A well-shuffled
// sequence is a strong secret (95 characters can be ordered ~2^490 ways);
// one still in or near the default order adds almost nothing to the formula.
function estimateKeyStrength(seq) {
  const chars = toChars(seq);
  if (chars.length < 2) return "weak";
  const defaultIndex = buildCharIndex(toChars(DEFAULT_SEQUENCE));
  const rank = (c) => (defaultIndex.has(c) ? defaultIndex.get(c) : 1000 + c.codePointAt(0));
  let breaks = 0;
  for (let i = 1; i < chars.length; i++) {
    if (Math.abs(rank(chars[i]) - rank(chars[i - 1])) !== 1) breaks++;
  }
  const bits = (breaks / (chars.length - 1)) * log2Factorial(chars.length);
  if (bits >= 128) return "strong";
  if (bits >= 64) return "fair";
  return "weak";
}

// Unbiased random integer in [0, limit) from the system's secure generator.
function randomBelow(limit) {
  const buf = new Uint32Array(1);
  const ceiling = Math.floor(0x100000000 / limit) * limit;
  do {
    crypto.getRandomValues(buf);
  } while (buf[0] >= ceiling);
  return buf[0] % limit;
}

function shuffledSequence(seq) {
  const chars = toChars(normalizeSequence(seq) || DEFAULT_SEQUENCE);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomBelow(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

// One copyable string holding the whole key, so a shuffled sequence full of
// spaces and punctuation survives being sent through a chat app.
function makeKeyCode() {
  const json = JSON.stringify({
    v: 1,
    method: state.method,
    sequence: normalizeSequence(els.sequence.value),
    formula: els.formula.value.trim(),
  });
  return KEY_CODE_PREFIX + bytesToBase64Url(utf8.encode(json));
}

function parseKeyCode(code) {
  const trimmed = code.trim();
  const bad = new Error("That isn't a valid key code. Key codes start with FCK1. — copy the whole code again.");
  if (!trimmed.startsWith(KEY_CODE_PREFIX)) throw bad;
  let data;
  try {
    const bytes = base64UrlToBytes(trimmed.slice(KEY_CODE_PREFIX.length));
    data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw bad;
  }
  if (!data || typeof data.sequence !== "string" || typeof data.formula !== "string" ||
      !["secure", "classic"].includes(data.method)) {
    throw bad;
  }
  return data;
}

// ---- UI: messages and status ----

function showMessage(kind, text) {
  const box = els.messageBox;
  if (!text) {
    box.hidden = true;
    box.textContent = "";
    box.className = "message";
    return;
  }
  box.hidden = false;
  box.className = "message " + kind;
  box.textContent = text;
}

let keyNoteTimer = null;

function showKeyNote(text, options = {}) {
  clearTimeout(keyNoteTimer);
  els.keyNote.textContent = text || "";
  els.keyNote.className = "key-note" + (options.tone ? " " + options.tone : "");
  if (text && options.undo) {
    const undo = document.createElement("button");
    undo.type = "button";
    undo.className = "link-btn";
    undo.textContent = "Undo";
    undo.addEventListener("click", () => {
      options.undo();
      showKeyNote("");
    });
    els.keyNote.append(" ", undo);
  }
  if (text && !options.sticky) {
    keyNoteTimer = setTimeout(() => showKeyNote(""), options.undo ? 10000 : 5000);
  }
}

function flash(el, text) {
  el.textContent = text;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 1500);
}

// The formula's state for the current method, shown live as it is built so a
// half-finished formula reads as guidance rather than as a failure.
function describeFormula(seq) {
  const raw = els.formula.value.trim();
  if (!raw) return { text: "Enter a formula, or pick a preset below.", tone: "", valid: false };
  let fn;
  try {
    fn = compileFormula(raw);
  } catch (e) {
    return { text: e.message.replace(/^Couldn't parse formula: /, ""), tone: "", valid: false };
  }
  if (state.method === "secure") return { text: "✓ Valid formula", tone: "ok", valid: true };
  try {
    checkClassicFormula(toChars(seq), fn);
    return { text: "✓ Valid and reversible", tone: "ok", valid: true };
  } catch (e) {
    return { text: e.message, tone: "bad", valid: false };
  }
}

const STRENGTH_TEXT = {
  strong: "Strong key: the shuffled sequence makes it practically impossible to guess.",
  fair: "Fair key: shuffle a longer sequence to make it strong.",
  weak: "Weak key: the sequence is in (nearly) default order, so only the formula is secret, " +
        "and short formulas can be guessed. Click Shuffle for a strong key.",
};

function updateKeyStatus() {
  const seq = normalizeSequence(els.sequence.value);

  const total = toChars(els.sequence.value).length;
  const unique = toChars(seq).length;
  const repeats = total - unique;
  els.sequenceInfo.textContent = `${unique} character${unique === 1 ? "" : "s"}` +
    (repeats ? ` (${repeats} repeat${repeats === 1 ? "" : "s"} ignored)` : "");

  els.methodHint.textContent = state.method === "secure"
    ? "AES-256 encryption. Your formula and character sequence together are the password."
    : "Shifts each character using your formula. Not secure: it can be cracked in seconds, " +
      "so use it for puzzles, not secrets. Characters missing from the sequence stay as they are.";

  const formula = describeFormula(seq);
  els.formulaStatus.textContent = formula.text;
  els.formulaStatus.className = "formula-status" + (formula.tone ? " " + formula.tone : "");

  const level = estimateKeyStrength(seq);
  if (state.method === "secure") {
    els.strength.textContent = STRENGTH_TEXT[level];
    els.strength.className = "strength " + level;
  } else {
    els.strength.textContent = "Classic mode is not secure, whatever the key.";
    els.strength.className = "strength weak";
  }

  let summary;
  let tone;
  if (!formula.valid || !seq) {
    summary = "fix the formula";
    tone = "bad";
  } else if (state.method === "classic") {
    summary = "not secure";
    tone = "weak";
  } else {
    summary = level + " key";
    tone = level;
  }
  els.keySummary.textContent = `${state.method === "secure" ? "Secure" : "Classic"} · ${summary}`;
  els.keySummary.className = "key-summary " + tone;
  return formula.valid;
}

function setMethod(method) {
  state.method = method === "classic" ? "classic" : "secure";
  for (const radio of els.methodRadios) radio.checked = radio.value === state.method;
  updateKeyStatus();
}

// ---- UI: running a cipher ----

function setBusy(mode) {
  state.busy = Boolean(mode);
  els.encryptBtn.disabled = state.busy;
  els.decryptBtn.disabled = state.busy;
  els.encryptBtn.textContent = mode === "encrypt" ? "Encrypting…" : "Encrypt";
  els.decryptBtn.textContent = mode === "decrypt" ? "Decrypting…" : "Decrypt";
}

function keyProblem(message) {
  els.outputText.value = "";
  showMessage("error", message);
  els.keySection.open = true;
}

async function runOperation(mode) {
  if (state.busy) return;
  showMessage(null);
  const text = els.inputText.value;

  if (!text.trim()) {
    els.outputText.value = "";
    showMessage("error", mode === "encrypt"
      ? "Type or paste some text to encrypt first."
      : "Paste an encrypted message to decrypt first.");
    return;
  }

  const seq = normalizeSequence(els.sequence.value);
  if (!seq) {
    keyProblem("Your key has no character sequence. Open Your key and click Reset or Shuffle.");
    return;
  }
  let fn;
  try {
    fn = compileFormula(els.formula.value);
  } catch (e) {
    keyProblem("Fix the formula in Your key first: " + e.message.replace(/^Couldn't parse formula: /, ""));
    return;
  }

  // A Secure message is recognisable by its prefix, so it is always opened
  // with the Secure method whichever method is selected.
  const secureMessage = mode === "decrypt" && isSecureMessage(text);
  const useSecure = mode === "encrypt" ? state.method === "secure" : secureMessage;
  if (mode === "decrypt" && state.method === "secure" && !secureMessage) {
    els.outputText.value = "";
    showMessage("error",
      `This isn't a Secure message (those start with ${SECURE_PREFIX}). ` +
      "If it was encrypted with the Classic method, switch Your key to Classic.");
    return;
  }

  setBusy(mode);
  try {
    let result;
    if (useSecure) {
      const secret = keySecret(seq, els.formula.value);
      result = mode === "encrypt" ? await secureEncrypt(text, secret) : await secureDecrypt(text, secret);
    } else {
      checkClassicFormula(toChars(seq), fn);
      result = mode === "encrypt" ? encryptText(text, seq, fn) : decryptText(text, seq, fn);
    }
    els.outputText.value = result;
    if (secureMessage && state.method === "classic") {
      showMessage("note", "This was a Secure message, so it was decrypted with the Secure method.");
    }
  } catch (e) {
    els.outputText.value = "";
    showMessage("error", e.message || String(e));
  } finally {
    setBusy(null);
  }
}

// ---- UI: persistence ----

function saveState() {
  chrome.storage.local.set({
    sequence: els.sequence.value,
    formula: els.formula.value,
    method: state.method,
    keypadOpen: !els.pad.hidden,
    keyOpen: els.keySection.open,
  });
}

function loadState() {
  chrome.storage.local.get(["sequence", "formula", "method", "keypadOpen", "keyOpen"], (data) => {
    els.sequence.value = data.sequence || DEFAULT_SEQUENCE;
    els.formula.value = data.formula || DEFAULT_FORMULA;
    setPadOpen(Boolean(data.keypadOpen));
    setMethod(data.method);
    // Key settings start open on first use, and whenever the key needs fixing.
    const valid = updateKeyStatus();
    els.keySection.open = data.keyOpen === undefined || Boolean(data.keyOpen) || !valid;
  });
}

function onKeyChanged() {
  saveState();
  showMessage(null);
  updateKeyStatus();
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
      onKeyChanged();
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
  onKeyChanged();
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
  onKeyChanged();
}

function makeKey(spec) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "key" + (spec.className ? " " + spec.className : "");
  btn.textContent = spec.label;
  if (spec.title) btn.title = spec.title;
  if (spec.ariaLabel) btn.setAttribute("aria-label", spec.ariaLabel);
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
    insertKey("%", " % ", "Remainder, e.g. y % 7"),
    insertKey("**", " ** ", "Power, e.g. y ** 2"),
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
    { label: "⌫", title: "Delete the character before the cursor", ariaLabel: "Backspace", onClick: backspace },
    {
      label: "Clear",
      title: "Clear the whole formula",
      className: "key-danger",
      onClick: () => {
        els.formula.value = "";
        els.formula.focus();
        setCaret(0);
        onKeyChanged();
      },
    },
  ];

  renderKeys(els.padValues, values);
  renderKeys(els.padOps, operators);
  renderKeys(els.padFns, fns);
  renderKeys(els.padControls, controls);
}

function setPadOpen(open) {
  els.pad.hidden = !open;
  els.padToggle.textContent = open ? "Hide keypad" : "Show keypad";
  els.padToggle.setAttribute("aria-expanded", String(open));
}

// ---- UI: copying and key sharing ----

function copyText(value, onDone) {
  if (!value) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(value).then(onDone).catch(() => fallbackCopy(value, onDone));
  } else {
    fallbackCopy(value, onDone);
  }
}

function fallbackCopy(value, onDone) {
  const scratch = document.createElement("textarea");
  scratch.value = value;
  scratch.setAttribute("readonly", "");
  scratch.style.position = "fixed";
  scratch.style.opacity = "0";
  document.body.appendChild(scratch);
  scratch.select();
  try {
    if (document.execCommand("copy")) onDone();
  } catch {
    // Copying is best-effort; the text is still there to select by hand.
  } finally {
    scratch.remove();
  }
}

function replaceSequence(next, note) {
  const previous = els.sequence.value;
  if (previous === next) return;
  els.sequence.value = next;
  onKeyChanged();
  showKeyNote(note, {
    undo: () => {
      els.sequence.value = previous;
      onKeyChanged();
    },
  });
}

function importKey() {
  let data;
  try {
    data = parseKeyCode(els.importInput.value);
  } catch (e) {
    showKeyNote(e.message, { tone: "bad", sticky: true });
    return;
  }
  els.sequence.value = data.sequence;
  els.formula.value = data.formula;
  setMethod(data.method);
  onKeyChanged();
  els.importInput.value = "";
  setImportOpen(false);
  showKeyNote("Key loaded.", { tone: "ok" });
}

function setImportOpen(open) {
  els.importRow.hidden = !open;
  els.importToggle.setAttribute("aria-expanded", String(open));
  if (open) els.importInput.focus();
  else showKeyNote(""); // drop a leftover "invalid key code" note
}

// ---- Wiring ----

els.encryptBtn.addEventListener("click", () => runOperation("encrypt"));
els.decryptBtn.addEventListener("click", () => runOperation("decrypt"));

// Ctrl+Enter encrypts and Ctrl+Shift+Enter decrypts, from anywhere in the popup.
document.addEventListener("keydown", (event) => {
  if (event.key !== "Enter" || !(event.ctrlKey || event.metaKey)) return;
  event.preventDefault();
  runOperation(event.shiftKey ? "decrypt" : "encrypt");
});

els.copyBtn.addEventListener("click", () => {
  copyText(els.outputText.value, () => flash(els.copiedMsg, "Copied!"));
});

els.useResultBtn.addEventListener("click", () => {
  const output = els.outputText.value;
  if (!output) return;
  els.inputText.value = output;
  els.outputText.value = "";
  showMessage(null);
  els.inputText.focus();
});

els.keySection.addEventListener("toggle", saveState);

for (const radio of els.methodRadios) {
  radio.addEventListener("change", () => {
    if (!radio.checked) return;
    setMethod(radio.value);
    saveState();
    showMessage(null);
  });
}

els.formula.addEventListener("input", () => {
  rememberCaret();
  onKeyChanged();
});

for (const evt of ["focus", "click", "keyup", "select"]) {
  els.formula.addEventListener(evt, rememberCaret);
}

els.padToggle.addEventListener("click", () => {
  setPadOpen(els.pad.hidden);
  saveState();
});

els.sequence.addEventListener("input", onKeyChanged);

els.shuffleSequence.addEventListener("click", () => {
  replaceSequence(
    shuffledSequence(els.sequence.value),
    "Sequence shuffled. The other person needs this new key: send them a key code."
  );
});

els.resetSequence.addEventListener("click", () => {
  replaceSequence(DEFAULT_SEQUENCE, "Sequence reset to the default order.");
});

els.copyKeyBtn.addEventListener("click", () => {
  copyText(makeKeyCode(), () => showKeyNote(
    "Key code copied. Send it privately: anyone who has it can read your messages.",
    { tone: "ok" }
  ));
});

els.importToggle.addEventListener("click", () => setImportOpen(els.importRow.hidden));
els.importBtn.addEventListener("click", importKey);
els.importInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.ctrlKey && !event.metaKey) {
    event.preventDefault();
    importKey();
  }
});

renderPad();
renderPresets();
loadState();
