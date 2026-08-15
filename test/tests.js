// Test-only harness. Exercises the cipher under a Manifest V3-equivalent CSP.
(() => {
  const q = (s) => document.querySelector(s);
  const seqEl = q("#sequence"), inp = q("#inputText"), out = q("#outputText");
  const f = q("#formula"), err = q("#errorBox"), warn = q("#warnBox");
  const results = [];
  const fail = [];

  function check(name, cond, detail) {
    results.push(`${cond ? "PASS" : "FAIL"}  ${name}${detail ? "  " + detail : ""}`);
    if (!cond) fail.push(name + (detail ? " " + detail : ""));
  }

  // 0. Confirm the CSP really is blocking eval here, so a regression to
  //    new Function() would be caught rather than silently passing.
  let evalBlocked = false;
  try { new Function("return 1")(); } catch (e) { evalBlocked = true; }
  check("CSP blocks new Function()", evalBlocked);

  const DEF = seqEl.value;
  check("default sequence loaded (95 chars)", DEF.length === 95, `got ${DEF.length}`);

  function encrypt(seq, formula, text) {
    seqEl.value = seq; f.value = formula; inp.value = text;
    q("#encryptBtn").click();
    return { out: out.value, err: err.hidden ? null : err.textContent, warned: !warn.hidden };
  }

  function roundTrip(seq, formula, text) {
    const e = encrypt(seq, formula, text);
    if (e.err) return { ok: false, err: e.err };
    inp.value = e.out;
    q("#decryptBtn").click();
    return { ok: out.value === text, warned: e.warned, cipher: e.out, back: out.value };
  }

  // 1. Round-trips across formulas and text shapes.
  const formulas = [
    "x + y", "x - y", "x + y * 2", "n - 1 - x", "x * 3 + 7",
    "x + Math.floor(y / 2)", "(x + y * 2) % 97", "x ^ y", "x + y ** 2",
    "Math.abs(x - y)", "x + max(y, 3)", "x * 3 - Math.min(y, 10)",
    "-x + y", "x + (y << 1)", "x + PI",
  ];
  const texts = [
    "Hello, World! 123",
    "The quick brown fox jumps over the lazy dog. !@#$%^&*()",
    "tab\tand\nnewline",
    "a",
    "éü你好 outside sequence",
  ];
  // The safety property: a formula either round-trips, or it warns the user
  // that it cannot. Silently returning the wrong plaintext is the real bug.
  let rtFails = 0, unwarned = 0;
  for (const fo of formulas) {
    for (const t of texts) {
      const r = roundTrip(DEF, fo, t);
      if (r.ok) continue;
      rtFails++;
      if (!r.warned) {
        unwarned++;
        fail.push(`SILENT corruption: ${fo} / ${JSON.stringify(t.slice(0, 12))} -> ${r.err || r.back}`);
      }
    }
  }
  check(`no silent corruption (${formulas.length * texts.length} cases)`, unwarned === 0,
        `${rtFails} lossy, all warned`);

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
    const ok = want === null
      ? errored
      : !errored && Math.abs(got - want) < 1e-9;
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
    let threw = false, msg = "";
    try { compileFormula(expr); } catch (e) { threw = true; msg = e.message; }
    if (!threw || !msg) { badFails++; fail.push(`bad input accepted: ${JSON.stringify(expr)}`); }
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
    let msg = "";
    try { compileFormula(expr); } catch (e) { msg = e.message.replace(/^Couldn't parse formula: /, ""); }
    if (msg !== want) { partialFails++; fail.push(`partial ${JSON.stringify(expr)} -> ${JSON.stringify(msg)}`); }
  }
  check("half-built formulas explain themselves", partialFails === 0, `${partialFails} failed`);

  // 4. Collision warning fires only when the formula is not reversible.
  // x ^ y and abs() are lossy on a 95-char sequence, so they must warn.
  const warnCases = [
    ["x * 5", true], ["x * 19", true], ["x ^ y", true], ["Math.abs(x - y)", true],
    ["x * 3", false], ["x + y", false], ["n - 1 - x", false], ["x + Math.floor(y / 2)", false],
  ];
  let warnFails = 0;
  for (const [fo, shouldWarn] of warnCases) {
    const e = encrypt(DEF, fo, "hello world");
    if (e.warned !== shouldWarn) { warnFails++; fail.push(`warn ${fo} expected=${shouldWarn} got=${e.warned}`); }
  }
  check("collision warnings", warnFails === 0, `${warnFails} failed`);

  // 5. Duplicate characters in a custom sequence must still round-trip.
  const dup = roundTrip("aabc", "x + y", "abcabc");
  check("duplicate-char sequence round-trips", dup.ok, dup.back);

  // 6. Runtime errors surface and clear stale output.
  const div0 = encrypt(DEF, "x / 0", "abc");
  check("divide by zero reports an error", !!div0.err && out.value === "", div0.err || "");

  // 7. Keypad builds formulas correctly.
  const key = (label) => [...document.querySelectorAll(".key")]
    .find((b) => b.textContent === label);
  const tapAll = (labels) => {
    key("Clear").click();
    for (const l of labels) key(l).click();
    return f.value;
  };

  check("all expected keys rendered",
    ["x", "y", "n", "0", "9", ".", "+", "-", "*", "/", "%", "**", "^", "(", ")", ",",
     "floor()", "ceil()", "round()", "abs()", "sqrt()", "min()", "max()", "pow()", "⌫", "Clear"]
      .every((l) => !!key(l)));

  // Tapping keys must produce a formula that parses to the right value.
  const builds = [
    { taps: ["x", "+", "y"], text: "x + y", value: 8 },
    { taps: ["n", "-", "1", "-", "x"], text: "n - 1 - x", value: 89 },
    { taps: ["x", "*", "3", "+", "7"], text: "x * 3 + 7", value: 22 },
    { taps: ["floor()", "y", "/", "2"], text: "floor(y / 2)", value: 1 },
    { taps: ["(", "x", "+", "y", ")", "*", "2"], text: "(x + y) * 2", value: 16 },
    { taps: ["max()", "x", ",", "y"], text: "max(x, y)", value: 5 },
    { taps: ["pow()", "2", ",", "3"], text: "pow(2, 3)", value: 8 },
    { taps: ["x", "^", "y"], text: "x ^ y", value: 6 },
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

  // Function keys must leave the caret inside the brackets.
  key("Clear").click();
  key("floor()").click();
  const caretInside = f.selectionStart === "floor(".length;
  check("caret lands inside function brackets", caretInside, `at ${f.selectionStart}`);

  // Inserting mid-formula must respect the caret rather than appending.
  key("Clear").click();
  ["x", "+", "y"].forEach((l) => key(l).click());
  f.focus();
  f.setSelectionRange(1, 1);           // just after the x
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

  // With no caret ever placed, keys append rather than jumping to the start.
  savedCaret = null;
  f.blur();
  key("2").click();
  check("appends when no caret has been placed", f.value === "x2 + y2", f.value);

  // Backspace deletes one character, and a selection when there is one.
  key("Clear").click();
  ["x", "+", "y"].forEach((l) => key(l).click());
  key("⌫").click();
  const afterBack = f.value;
  f.focus(); f.setSelectionRange(0, f.value.length);
  key("⌫").click();
  check("backspace deletes char then selection",
    afterBack === "x + " && f.value === "", `${JSON.stringify(afterBack)} / ${JSON.stringify(f.value)}`);

  // Clear on an already-empty field must not throw or go negative.
  key("Clear").click(); key("⌫").click();
  check("backspace on empty field is safe", f.value === "");

  // Live status reflects validity without blocking a half-built formula.
  key("Clear").click(); ["x", "+"].forEach((l) => key(l).click());
  const midStatus = q("#formulaStatus");
  const midText = midStatus.textContent;
  const midOk = midText.length > 0 && !midStatus.classList.contains("ok");
  key("y").click();
  const doneOk = midStatus.classList.contains("ok");
  check("status: guidance while building, ✓ when valid", midOk && doneOk,
        `mid=${JSON.stringify(midText)}`);

  // The manual-typing toggle unlocks and relocks the field.
  const lockedAtStart = f.readOnly;
  q("#manualToggle").click();
  const unlocked = !f.readOnly;
  q("#manualToggle").click();
  check("manual toggle unlocks and relocks", lockedAtStart && unlocked && f.readOnly);

  // Collapsing the keypad must persist, and must not break key insertion.
  const padEl = document.querySelector(".pad");
  const openAtStart = !padEl.hidden;
  q("#padToggle").click();
  const collapsed = padEl.hidden && q("#padToggle").textContent === "Show keys"
    && window.__store.padHidden === true;
  q("#padToggle").click();
  const reopened = !padEl.hidden && window.__store.padHidden === false;
  check("keypad collapses, persists and reopens", openAtStart && collapsed && reopened);

  // Every preset must still round-trip after being applied via its chip.
  let presetFails = 0;
  for (const chip of document.querySelectorAll(".preset-chip")) {
    chip.click();
    const applied = f.value;
    inp.value = "Secret Message 42!";
    q("#encryptBtn").click();
    if (!err.hidden) { presetFails++; fail.push(`preset ${applied} errored`); continue; }
    inp.value = out.value;
    q("#decryptBtn").click();
    if (out.value !== "Secret Message 42!") { presetFails++; fail.push(`preset ${applied} lost data`); }
  }
  check("preset chips round-trip", presetFails === 0, `${presetFails} failed`);

  seqEl.value = DEF;
  const summary = `${fail.length === 0 ? "ALL PASS" : fail.length + " FAILURE(S)"}\n\n` +
    results.join("\n") + (fail.length ? "\n\nDetails:\n" + fail.join("\n") : "");
  document.getElementById("results").textContent = summary;
  window.__testSummary = summary;
})();
