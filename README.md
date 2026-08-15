# Formula Cipher

A Chrome extension that encrypts and decrypts text using a formula you write yourself.

## Installing

1. Open `chrome://extensions` in Chrome.
2. Turn on **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select this folder.
4. Pin "Formula Cipher" to the toolbar and click it to open the popup.

## How it works

Every character is converted to a number, that number is run through your formula, and the result is converted back to a character.

| Variable | Meaning |
| --- | --- |
| `x` | Position of the current character within your **character sequence** (0-based) |
| `y` | Position of the character within your **text** (0-based) |
| `n` | Length of your character sequence |

The result wraps around with modulo, so it always lands on a valid character. Characters that are not in your sequence (newlines, tabs, accented letters, emoji, and so on) are passed through untouched.

### Example

With the default sequence, `a` is at index 0, `b` at 1, `c` at 2. Using the formula `x + y`:

| Text | `x` | `y` | `x + y` | Result |
| --- | --- | --- | --- | --- |
| `a` | 0 | 0 | 0 | `a` |
| `b` | 1 | 1 | 2 | `c` |
| `c` | 2 | 2 | 4 | `e` |

So `abc` encrypts to `ace`.

## Building formulas

The formula field is driven by an on-screen keypad, so there is no syntax to memorise or type:

- **Values** — `x`, `y`, `n`, the digits `0`–`9`, and `.`
- **Operators** — `+ - * / % ** ^ ( ) ,`
- **Functions** — `floor() ceil() round() abs() sqrt() min() max() pow()`, which drop the cursor between the brackets ready for an argument
- **⌫ / Clear** — delete one character, or start over

Every key inserts at the cursor, so you can click into the middle of a formula and edit in place. Hover any key for a plain-language description of what it does. Below the field, a live status reads `✓ Valid formula` once the formula is complete, or explains what is still missing (`Formula looks unfinished.`) while you build.

Two links sit above the field:

- **Type manually** unlocks the field for direct keyboard entry, for anyone who prefers it — click again to relock
- **Hide keys** folds the keypad away once your formula is set, so the popup stays compact. The choice is remembered.

The preset chips underneath fill in a complete working formula as a starting point.

### Formula reference

Formulas are arithmetic expressions:

```
x + y
x - y
x * 3 + 7
n - 1 - x
(x + y * 2) % 97
x + Math.floor(y / 2)
```

Supported syntax:

| Category | Available |
| --- | --- |
| Values | `x`, `y`, `n`, numbers (`3`, `1.5`, `.5`, `1e2`), `PI`, `E` |
| Arithmetic | `+` `-` `*` `/` `%` `**`, unary minus, parentheses |
| Bitwise | `^` `&` `\|` `<<` `>>` `>>>` |
| Functions | `abs` `sign` `floor` `ceil` `round` `trunc` `sqrt` `cbrt` `pow` `hypot` `min` `max` `log` `log2` `log10` `exp` `sin` `cos` `tan` `asin` `acos` `atan` `atan2` |

Functions work with or without the `Math.` prefix — `floor(y / 2)` and `Math.floor(y / 2)` are the same. Precedence follows JavaScript's rules. Anything else (unknown names, ternaries, assignments) is rejected with an error message. The keypad covers the common subset; the rest is reachable via **Type manually**.

### Formulas must be reversible

Two different characters must never produce the same result, or the original text cannot be recovered. Safe choices:

- Adding or subtracting anything: `x + y`, `x - y * 5`
- Multiplying by a number sharing no common factor with your sequence length (95 by default): `x * 3`, `x * 7`
- Reversing: `n - 1 - x`

Lossy examples, all of which trigger a warning above the result:

- `x * 5` — 5 divides 95, so characters collide
- `Math.abs(x - y)` — `abs` folds two inputs onto one output
- `x ^ y` — XOR can exceed 94 and wrap around mod 95 (it *is* safe if you set your sequence to a power-of-two length, such as 64 characters)

The warning tells you which two characters collided. Heed it: decrypting a text encrypted with a lossy formula returns plausible-looking but incorrect output.

## Customizing the sequence

The character sequence is the alphabet the cipher operates on. It defaults to lowercase, uppercase, digits, space, and common punctuation (95 characters).

You can replace it with anything — reorder it to act as a secret key, or shrink it to `0123456789` to cipher digits only. Repeated characters are ignored automatically. **Both sides must use the same sequence and formula** to exchange messages.

Your sequence and formula are saved locally and restored the next time you open the popup.

## Files

| File | Purpose |
| --- | --- |
| `manifest.json` | Extension manifest (Manifest V3) |
| `popup.html` | Popup markup |
| `popup.css` | Popup styling |
| `popup.js` | Cipher logic, formula parser, UI wiring |
| `icons/` | Toolbar icons |
| `test/` | Test harness (not part of the extension) |

## Running the tests

From this folder, start any static file server:

```bash
python -m http.server 8778
```

Then open `http://localhost:8778/test/index.html`. Results print on the page.

The test page sets the same `script-src 'self'` policy that Chrome applies to extension pages, and asserts up front that `new Function` is blocked — so it fails loudly if the formula evaluator ever regresses to `eval`. Beyond that it covers round-trips across formulas and text (including tabs, newlines and non-Latin characters), operator precedence, rejection of invalid formulas, the collision warnings, and the keypad: what each key inserts, cursor placement inside function brackets, insertion mid-formula, backspace, and the collapse toggle.

## Privacy

Everything runs locally in the popup. The extension requests only the `storage` permission (to remember your sequence and formula) and makes no network requests.

Formulas are parsed and evaluated by a small built-in interpreter, not by `eval` or `new Function`. Manifest V3 forbids those under its `script-src 'self'` policy, and parsing the expression directly means a formula can only ever do arithmetic.
