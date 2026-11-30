// Test-only harness. Exercises the real popup under a Manifest V3-equivalent CSP.
(async () => {
  const q = (s) => document.querySelector(s);
  const seqEl = q("#sequence"), inp = q("#inputText"), out = q("#outputText");
  const f = q("#formula"), msg = q("#messageBox"), status = q("#formulaStatus");
  const results = [];
  const fail = [];

  function check(name, cond, detail) {
    results.push(`${cond ? "PASS" : "FAIL"}  ${name}${detail ? "  " + detail : ""}`);
    if (!cond) fail.push(name + (detail ? " " + detail : ""));
  }

  // Runs one operation through the popup itself, as a user would.
  async function run(mode, { method, seq = DEF, formula, text }) {
    if (method) setMethod(method);
    seqEl.value = seq;
    if (formula !== undefined) f.value = formula;
    updateKeyStatus();
    inp.value = text;
    await runOperation(mode);
    const shown = !msg.hidden;
    return {
      out: out.value,
      err: shown && msg.classList.contains("error") ? msg.textContent : null,
      note: shown && msg.classList.contains("note") ? msg.textContent : null,
    };
  }

  async function roundTrip(opts) {
    const e = await run("encrypt", opts);
    if (e.err) return { ok: false, err: e.err };
    const d = await run("decrypt", { ...opts, text: e.out });
    return { ok: !d.err && d.out === opts.text, cipher: e.out, back: d.out, err: d.err };
  }

  // 0. Confirm the CSP really is blocking eval here, so a regression to
  //    new Function() would be caught rather than silently passing.
  let evalBlocked = false;
  try { new Function("return 1")(); } catch (e) { evalBlocked = true; }
  check("CSP blocks new Function()", evalBlocked);

  const DEF = seqEl.value;
  check("default sequence loaded (95 chars)", DEF.length === 95, `got ${DEF.length}`);

  // 1. Layout: the main workflow must be visible without scrolling the
  //    600px-tall popup, and errors must show up next to the buttons.
  q("#keySection").open = true;
  const encBottom = q("#encryptBtn").getBoundingClientRect().bottom - document.body.getBoundingClientRect().top;
  check("Encrypt button is above the popup's fold", encBottom < 600, `bottom at ${Math.round(encBottom)}px`);
  check("messages appear before the result, next to the buttons",
    Boolean(msg.compareDocumentPosition(out) & Node.DOCUMENT_POSITION_FOLLOWING));

  // 2. Parser correctness: value and precedence, checked against known answers.
  //    x=5, y=3, n=95 for every case below.
  const expected = [
    ["x + y", 8], ["x - y", 2], ["x * y", 15], ["x / y", 5 / 3], ["x % y", 2],
    ["x + y * 2", 11], ["(x + y) * 2", 16], ["n - 1 - x", 89],
    ["2 ** 3 ** 2", 512],            // right-associative
    ["-x ** 2", -25],                // unary binds looser than **
    ["10 - 3 - 2", 5],               // left-associative
    ["x ^ y", 6], ["x & y", 1], ["x | y", 7],
    ["x << 2", 20], ["x >> 1", 2],
    ["x | y ^ 2", 5],                // ^ binds tighter than |
    ["1 + 2 & 3", 3],                // + binds tighter than &
    ["Math.floor(y / 2)", 1], ["floor(y / 2)", 1],
    ["Math.max(x, y)", 5], ["min(x, y, 2)", 2],
    ["Math.pow(2, 3)", 8], ["abs(y - x)", 2],
    ["-5 + x", 0], ["+x", 5], ["--x", 5],
    ["1.5 * 2", 3], [".5 + x", 5.5], ["1e2", 100],
    ["PI > 3 ? 1 : 0", null],        // ternary unsupported -> must error
  ];
  let calcFails = 0;
  for (const [expr, want] of expected) {
    let got = null, errored = false;
    try { got = compileFormula(expr)(5, 3, 95); } catch (e) { errored = true; }
    const ok = want === null ? errored : !errored && Math.abs(got - want) < 1e-9;
    if (!ok) { calcFails++; fail.push(`calc ${expr} want=${want} got=${errored ? "error" : got}`); }
  }
  check(`formula evaluation (${expected.length} cases)`, calcFails === 0, `${calcFails} failed`);

  // 3. Bad input must produce a clean message, never a crash or silent wrong answer.
  const bad = [
    "x +* y", "", "   ", "((x + y)", "x + y)", "window.location",
    "chrome.storage", "alert(1)", "x; y", "foo(x)", "x $ y", "Math.nope(x)",
    "floor", "x +", "* x", "x,y", "'str'", "1..2",
  ];
  let badFails = 0;
  for (const expr of bad) {
    let threw = false, message = "";
    try { compileFormula(expr); } catch (e) { threw = true; message = e.message; }
    if (!threw || !message) { badFails++; fail.push(`bad input accepted: ${JSON.stringify(expr)}`); }
  }
  check(`invalid formulas rejected (${bad.length} cases)`, badFails === 0, `${badFails} failed`);

  // Half-built formulas are the normal state while tapping keys, so their
  // messages must read as plain guidance.
  const partials = [
    ["x +", "Formula looks unfinished."],
    ["floor(", "Formula looks unfinished."],   // fails on the empty argument first
    ["(x + y", "Formula is missing a closing bracket."],
    ["floor(y", "Formula is missing a closing bracket."],
  ];
  let partialFails = 0;
  for (const [expr, want] of partials) {
    let message = "";
    try { compileFormula(expr); } catch (e) { message = e.message.replace(/^Couldn't parse formula: /, ""); }
    if (message !== want) { partialFails++; fail.push(`partial ${JSON.stringify(expr)} -> ${JSON.stringify(message)}`); }
  }
  check("half-built formulas explain themselves", partialFails === 0, `${partialFails} failed`);

  // 4. Classic: reversible formulas round-trip across text shapes, including
  //    emoji and texts far longer than any sampling window.
  const longText = "The quick brown fox jumps over the lazy dog, 0123456789! ".repeat(6);
  const texts = [
    "Hello, World! 123",
    "tab\tand\nnewline",
    "a",
    "éü你好 outside sequence",
    "Hi 😀 there 👋🏽! Emoji count as one character.",
    longText,
  ];
  const reversible = [
    "x + y", "x - y", "x + y * 2", "x * 3 + y * 7 + 11", "n - 1 - x", "x * 3 + 7",
    "x + floor(y / 2)", "x + Math.floor(y / 2)", "-x + y", "x + (y << 1)", "x + PI",
    "x * 3 - min(y, 10)", "x + max(y, 3)", "x + y ** 2",
  ];
  let rtFails = 0;
  for (const formula of reversible) {
    for (const text of texts) {
      const r = await roundTrip({ method: "classic", formula, text });
      if (!r.ok) { rtFails++; fail.push(`classic round trip ${formula} / ${JSON.stringify(text.slice(0, 16))} -> ${r.err || r.back}`); }
    }
  }
  check(`classic round trips (${reversible.length * texts.length} cases)`, rtFails === 0, `${rtFails} failed`);

  const enc = await run("encrypt", { method: "classic", formula: "x + y", text: "abc" });
  check("classic x + y still encrypts abc to ace", enc.out === "ace", enc.out);

  // 5. Classic: formulas that can't be decrypted, or that don't encrypt at
  //    all, are refused with an explanation instead of producing output.
  const refused = [
    ["x * 5", "both become"],
    ["x * 19", "both become"],
    ["x ^ y", "both become"],
    ["abs(x - y)", "both become"],
    ["n + 1", "both become"],
    ["(x + y) % (n + 1)", "both become"],
    ["(x * 3 + y) % (n + 1)", "both become"],
    ["(x + y * 2) % 97", "both become"],
    ["x * (1 + 4 * floor(y / 12))", "at character 13"],
    ["x * (n + 1)", "doesn't change the text"],
    ["x + n", "doesn't change the text"],
    ["x + y * n", "doesn't change the text"],
    ["x + y ** 10", "too big"],
    ["x / 0", "no usable number"],
  ];
  let refuseFails = 0;
  for (const [formula, why] of refused) {
    for (const mode of ["encrypt", "decrypt"]) {
      const r = await run(mode, { method: "classic", formula, text: "hello world" });
      if (!r.err || !r.err.includes(why) || r.out !== "") {
        refuseFails++;
        fail.push(`refuse ${mode} ${formula}: err=${JSON.stringify(r.err)} out=${JSON.stringify(r.out)}`);
      }
    }
  }
  check(`unusable classic formulas refused (${refused.length * 2} cases)`, refuseFails === 0, `${refuseFails} failed`);

  // 6. No silent corruption: any formula either round-trips exactly or is
  //    refused. Random formulas from a fixed seed, over a long text.
  let seed = 12345;
  const rand = () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (list) => list[Math.floor(rand() * list.length)];
  const atoms = ["x", "y", "n", "1", "2", "3", "7", "13", "x * 2", "y * y", "y ** 3"];
  const binops = [" + ", " - ", " * ", " % ", " / ", " ^ ", " << "];
  const fnNames = ["floor", "abs", "round", "sqrt", "min", "max"];
  function randomFormula(depth) {
    const r = rand();
    if (depth <= 0 || r < 0.25) return pick(atoms);
    if (r < 0.75) return randomFormula(depth - 1) + pick(binops) + randomFormula(depth - 1);
    if (r < 0.85) return "(" + randomFormula(depth - 1) + ")";
    const name = pick(fnNames);
    return name === "min" || name === "max"
      ? `${name}(${randomFormula(depth - 1)}, ${randomFormula(depth - 1)})`
      : `${name}(${randomFormula(depth - 1)})`;
  }
  const fuzzText = longText.slice(0, 150) + " 😀 end";
  let fuzzOk = 0, fuzzRefused = 0, fuzzSilent = 0;
  for (let i = 0; i < 400; i++) {
    const formula = "x" + pick([" + ", " - ", " * 3 + "]) + randomFormula(3);
    const r = await roundTrip({ method: "classic", formula, text: fuzzText });
    if (r.ok) fuzzOk++;
    else if (r.err && r.back === undefined) fuzzRefused++;
    else { fuzzSilent++; fail.push(`SILENT corruption: ${formula} -> ${r.err || r.back}`); }
  }
  check("no silent corruption (400 random formulas)", fuzzSilent === 0 && fuzzOk > 20,
        `${fuzzOk} round-tripped, ${fuzzRefused} refused, ${fuzzSilent} corrupted`);

  // 7. Emoji in the sequence itself count as one character each.
  const emoji = await roundTrip({ method: "classic", seq: "ab😀😁", formula: "x + y", text: "😀😁ab😀" });
  check("emoji in the sequence round-trip", emoji.ok, emoji.err || emoji.back);
  seqEl.value = "ab😀😁"; updateKeyStatus();
  check("emoji count as one sequence character", q("#sequenceInfo").textContent === "4 characters",
        q("#sequenceInfo").textContent);

  // 8. Duplicate characters in a custom sequence must still round-trip.
  const dup = await roundTrip({ method: "classic", seq: "aabc", formula: "x + y", text: "abcabc" });
  check("duplicate-char sequence round-trips", dup.ok, dup.err || dup.back);

  // 9. The live status judges the formula for the selected method.
  const statusOf = (method, formula) => {
    setMethod(method);
    seqEl.value = DEF;
    f.value = formula;
    updateKeyStatus();
    return { text: status.textContent, cls: status.className };
  };
  const lossy = statusOf("classic", "x * 5");
  const identity = statusOf("classic", "x * (n + 1)");
  const good = statusOf("classic", "x + y");
  const partial = statusOf("classic", "x +");
  const secureLossy = statusOf("secure", "x * 5");
  check("live status: lossy formula flagged in Classic",
        lossy.cls.includes("bad") && lossy.text.includes("both become"), lossy.text);
  check("live status: do-nothing formula flagged in Classic",
        identity.cls.includes("bad") && identity.text.includes("doesn't change"), identity.text);
  check("live status: reversible formula approved", good.cls.includes("ok"), good.text);
  check("live status: half-built formula is guidance, not an error",
        !partial.cls.includes("bad") && !partial.cls.includes("ok"), partial.text);
  check("live status: any valid formula is fine as a Secure key", secureLossy.cls.includes("ok"), secureLossy.text);

  // 10. Secure method.
  const secret = "Meet me at the north gate at 9pm 🌙, bring the map!";
  const s1 = await run("encrypt", { method: "secure", formula: "x + y", text: secret });
  check("secure: output is FC1. plus chat-safe characters", /^FC1\.[A-Za-z0-9_-]+$/.test(s1.out), s1.err || s1.out);
  const s2 = await run("encrypt", { method: "secure", formula: "x + y", text: secret });
  check("secure: same text encrypts differently each time", s1.out !== s2.out);
  const d1 = await run("decrypt", { method: "secure", formula: "x+y", text: s1.out });
  check("secure: round trip (spacing in the formula doesn't matter)", d1.out === secret, d1.err || d1.out);

  const wrongFormula = await run("decrypt", { method: "secure", formula: "x + y + 1", text: s1.out });
  check("secure: wrong formula is an error, not garbage",
        wrongFormula.out === "" && Boolean(wrongFormula.err) && wrongFormula.err.includes("doesn't match"), wrongFormula.err);
  const wrongSeq = await run("decrypt", { method: "secure", seq: shuffledSequence(DEF), formula: "x + y", text: s1.out });
  check("secure: wrong sequence is an error", wrongSeq.out === "" && Boolean(wrongSeq.err), wrongSeq.err);

  const body = s1.out.slice(4);
  const flipped = "FC1." + body.slice(0, 30) + (body[30] === "A" ? "B" : "A") + body.slice(31);
  const tampered = await run("decrypt", { method: "secure", formula: "x + y", text: flipped });
  check("secure: altered message is detected", tampered.out === "" && Boolean(tampered.err), tampered.err);
  const truncated = await run("decrypt", { method: "secure", formula: "x + y", text: s1.out.slice(0, 30) });
  check("secure: truncated message reported as damaged",
        Boolean(truncated.err) && truncated.err.includes("damaged"), truncated.err);
  const wrapped = s1.out.replace(/(.{20})/g, "$1\n");
  const unwrapped = await run("decrypt", { method: "secure", formula: "x + y", text: wrapped });
  check("secure: line breaks added by chat apps are ignored", unwrapped.out === secret, unwrapped.err);

  const auto = await run("decrypt", { method: "classic", formula: "x + y", text: s1.out });
  check("secure message decrypts even with Classic selected",
        auto.out === secret && Boolean(auto.note), auto.err || auto.out);
  const classicCipher = (await run("encrypt", { method: "classic", formula: "x + y", text: "hello" })).out;
  const mismatch = await run("decrypt", { method: "secure", formula: "x + y", text: classicCipher });
  check("Classic ciphertext in Secure mode explains the mismatch",
        Boolean(mismatch.err) && mismatch.err.includes("Classic"), mismatch.err);

  check("secure key ignores spacing and the Math. prefix",
        keySecret(DEF, "Math.floor(y/2)+x") === keySecret(DEF, "floor( y / 2 ) + x"));
  check("secure key still depends on the formula", keySecret(DEF, "x + y") !== keySecret(DEF, "y + x"));

  setMethod("secure");
  inp.value = "busy check";
  const pending = runOperation("encrypt");
  const disabledWhileBusy = q("#encryptBtn").disabled && q("#decryptBtn").disabled;
  await pending;
  check("buttons are disabled while working", disabledWhileBusy && !q("#encryptBtn").disabled);

  // 11. Empty input explains itself.
  const empty = await run("encrypt", { method: "classic", formula: "x + y", text: "" });
  check("empty text gives a hint", Boolean(empty.err));

  // 12. Ctrl+Enter encrypts, Ctrl+Shift+Enter decrypts.
  setMethod("classic"); seqEl.value = DEF; f.value = "x + y"; inp.value = "abc";
  inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", ctrlKey: true, bubbles: true }));
  await new Promise((r) => setTimeout(r, 0));
  const viaShortcut = out.value;
  inp.value = "ace";
  inp.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", ctrlKey: true, shiftKey: true, bubbles: true }));
  await new Promise((r) => setTimeout(r, 0));
  check("keyboard shortcuts", viaShortcut === "ace" && out.value === "abc", `${viaShortcut} / ${out.value}`);

  // 13. Key strength, shuffling and undo.
  seqEl.value = DEF; setMethod("secure");
  check("default sequence is a weak key", estimateKeyStrength(DEF) === "weak" && q("#strength").classList.contains("weak"));
  q("#shuffleSequence").click();
  const shuffled = seqEl.value;
  const sameChars = [...shuffled].sort().join("") === [...DEF].sort().join("");
  check("shuffle reorders the same characters into a strong key",
        shuffled !== DEF && sameChars && estimateKeyStrength(shuffled) === "strong"
          && q("#strength").classList.contains("strong") && window.__store.sequence === shuffled);
  q("#keyNote button").click();
  check("shuffle can be undone", seqEl.value === DEF);
  check("a shuffled 26-letter alphabet is only fair", estimateKeyStrength(shuffledSequence("abcdefghijklmnopqrstuvwxyz")) === "fair");

  // 14. Key codes carry the whole key.
  setMethod("classic");
  seqEl.value = shuffledSequence(DEF);
  f.value = "x * 3 + y * 7 + 11";
  updateKeyStatus();
  const code = makeKeyCode();
  const savedKey = { seq: seqEl.value, formula: f.value };
  check("key code is chat-safe", /^FCK1\.[A-Za-z0-9_-]+$/.test(code), code.slice(0, 20));
  setMethod("secure"); seqEl.value = DEF; f.value = "x";
  q("#importToggle").click();
  q("#importInput").value = code;
  q("#importBtn").click();
  check("importing a key code restores method, sequence and formula",
        seqEl.value === savedKey.seq && f.value === savedKey.formula && state.method === "classic"
          && q("#importRow").hidden);
  q("#importToggle").click();
  q("#importInput").value = "FCK1.not-a-real-code!";
  q("#importBtn").click();
  check("a broken key code is refused and changes nothing",
        q("#keyNote").classList.contains("bad") && seqEl.value === savedKey.seq);
  q("#importToggle").click();

  // 15. Keypad builds formulas correctly.
  seqEl.value = DEF; setMethod("classic");
  q("#keySection").open = true;
  const padToggle = q("#padToggle"), padEl = q("#pad");
  const closedAtStart = padEl.hidden;
  padToggle.click();
  const opened = !padEl.hidden && padToggle.textContent === "Hide keypad" && window.__store.keypadOpen === true;

  const key = (label) => [...document.querySelectorAll(".key")].find((b) => b.textContent === label);
  const tapAll = (labels) => {
    key("Clear").click();
    for (const l of labels) key(l).click();
    return f.value;
  };

  check("all expected keys rendered",
    ["x", "y", "n", "0", "9", ".", "+", "-", "*", "/", "%", "**", "(", ")", ",",
     "floor()", "ceil()", "round()", "abs()", "sqrt()", "min()", "max()", "pow()", "⌫", "Clear"]
      .every((l) => !!key(l)) && !key("^"));

  const builds = [
    { taps: ["x", "+", "y"], text: "x + y", value: 8 },
    { taps: ["n", "-", "1", "-", "x"], text: "n - 1 - x", value: 89 },
    { taps: ["x", "*", "3", "+", "7"], text: "x * 3 + 7", value: 22 },
    { taps: ["floor()", "y", "/", "2"], text: "floor(y / 2)", value: 1 },
    { taps: ["(", "x", "+", "y", ")", "*", "2"], text: "(x + y) * 2", value: 16 },
    { taps: ["max()", "x", ",", "y"], text: "max(x, y)", value: 5 },
    { taps: ["pow()", "2", ",", "3"], text: "pow(2, 3)", value: 8 },
  ];
  let buildFails = 0;
  for (const b of builds) {
    const built = tapAll(b.taps);
    let value = null;
    try { value = compileFormula(built)(5, 3, 95); } catch (e) { value = "error: " + e.message; }
    if (built !== b.text || value !== b.value) {
      buildFails++;
      fail.push(`build [${b.taps.join(" ")}] -> ${JSON.stringify(built)} (want ${JSON.stringify(b.text)}), value=${value} want=${b.value}`);
    }
  }
  check(`keypad builds formulas (${builds.length} cases)`, buildFails === 0, `${buildFails} failed`);

  key("Clear").click();
  key("floor()").click();
  check("caret lands inside function brackets", f.selectionStart === "floor(".length, `at ${f.selectionStart}`);

  key("Clear").click();
  ["x", "+", "y"].forEach((l) => key(l).click());
  f.focus();
  f.setSelectionRange(1, 1);
  key("*").click();
  key("2").click();
  check("inserts at the caret, not the end", f.value === "x * 2 + y", f.value);

  // A real mouse press on a key moves focus off the field before the click
  // fires. Blurring here reproduces that, so the caret must survive it.
  key("Clear").click();
  ["x", "+", "y"].forEach((l) => key(l).click());
  f.focus();
  f.setSelectionRange(1, 1);
  f.dispatchEvent(new Event("select"));
  f.blur();
  key("2").click();
  check("caret survives the field losing focus", f.value === "x2 + y", f.value);

  savedCaret = null;
  f.blur();
  key("2").click();
  check("appends when no caret has been placed", f.value === "x2 + y2", f.value);

  key("Clear").click();
  ["x", "+", "y"].forEach((l) => key(l).click());
  key("⌫").click();
  const afterBack = f.value;
  f.focus(); f.setSelectionRange(0, f.value.length);
  key("⌫").click();
  check("backspace deletes char then selection",
    afterBack === "x + " && f.value === "", `${JSON.stringify(afterBack)} / ${JSON.stringify(f.value)}`);

  key("Clear").click(); key("⌫").click();
  check("backspace on empty field is safe", f.value === "");

  check("formula field accepts typing by default", !f.readOnly);

  padToggle.click();
  const closedAgain = padEl.hidden && window.__store.keypadOpen === false;
  check("keypad starts hidden, opens, persists and closes", closedAtStart && opened && closedAgain);

  // 16. Every preset is valid and round-trips in Classic mode.
  let presetFails = 0;
  for (const chip of document.querySelectorAll(".preset-chip")) {
    chip.click();
    const applied = f.value;
    if (!status.classList.contains("ok")) { presetFails++; fail.push(`preset ${applied} not approved: ${status.textContent}`); continue; }
    const r = await roundTrip({ method: "classic", formula: applied, text: "Secret Message 42!" });
    if (!r.ok) { presetFails++; fail.push(`preset ${applied} -> ${r.err || r.back}`); }
  }
  check("preset chips are valid and round-trip", presetFails === 0, `${presetFails} failed`);

  // Leave the page in its default state.
  seqEl.value = DEF; f.value = DEFAULT_FORMULA; inp.value = ""; out.value = "";
  setMethod(DEFAULT_METHOD); showMessage(null);

  const summary = `${fail.length === 0 ? "ALL PASS" : fail.length + " FAILURE(S)"}\n\n` +
    results.join("\n") + (fail.length ? "\n\nDetails:\n" + fail.join("\n") : "");
  document.getElementById("results").textContent = summary;
  window.__testSummary = summary;
})().catch((e) => {
  document.getElementById("results").textContent = "TEST CRASH: " + (e.stack || e.message);
  window.__testSummary = "TEST CRASH: " + e.message;
});
