# Formula Cipher

A Chrome extension that encrypts and decrypts text with a key you make yourself: a **formula** plus a **character sequence**.

## Installing

1. Open `chrome://extensions` in Chrome.
2. Turn on **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select this folder.
4. Pin "Formula Cipher" to the toolbar and click it to open the popup.

## Using it

1. Type a message in **Text** and click **Encrypt** (or press `Ctrl+Enter`).
2. Copy the **Result** and send it.
3. The other person pastes it into **Text** and clicks **Decrypt** (`Ctrl+Shift+Enter`).

**Use as input** moves the result back into the Text box. Errors appear right under the buttons.

Both people need the same key. Open **Your key** to set it up:

- **Method:** Secure or Classic (see below).
- **Formula:** for example `x + y * 3`.
- **Character sequence:** the alphabet the key is built on. **Shuffle** randomly reorders it, which turns it into a strong secret. **Reset** goes back to the default order. Both can be undone.
- **Copy key code** copies the whole key (method, formula and sequence) as one `FCK1.…` string that survives chat apps. The other person pastes it under **Import key code**. Send it privately: anyone with the key code can read your messages.

The key settings start open on first use and fold away afterwards. Their header always shows the method and key strength, for example `Secure · weak key`.

## The two methods

### Secure (default)

Your formula and sequence together form a password. The message is encrypted with AES-256-GCM, using a key derived from that password with PBKDF2. The result looks like `FC1.4PBozyf1Mm…`.

- Each encryption uses a fresh random salt and IV, so the same text never encrypts the same way twice.
- A wrong key, or a message altered in transit, gives a clear error rather than garbage.
- Any valid formula works; it doesn't have to be reversible.

The strength depends on how guessable the key is. With the default sequence, only the formula is secret, and a short formula can be guessed, so the popup marks it as a **weak key**. Click **Shuffle**: a well-shuffled 95-character sequence can be ordered in about 2^490 ways, which makes the key strong.

`Decrypt` recognises `FC1.` messages and always opens them with the Secure method, even when Classic is selected.

### Classic (not secure)

Each character is converted to a number, the formula transforms it, and the result is converted back to a character. It is a fun, classical cipher, but it can be broken in seconds: a ciphertext-only search over formulas like `a·x + b·y + c` recovers both the formula and the message. Use it for puzzles, not secrets.

| Variable | Meaning |
| --- | --- |
| `x` | Position of the current character within your **character sequence** (0-based) |
| `y` | Position of the character within your **text** (0-based) |
| `n` | Length of your character sequence |

Results wrap around at `n`, so they always land on a valid character. Characters that are not in your sequence (newlines, tabs, accented letters, emoji and so on) are passed through untouched. Emoji count as one character.

With the default sequence, `a` is at index 0, `b` at 1, `c` at 2. Using the formula `x + y`:

| Text | `x` | `y` | `x + y` | Result |
| --- | --- | --- | --- | --- |
| `a` | 0 | 0 | 0 | `a` |
| `b` | 1 | 1 | 2 | `c` |
| `c` | 2 | 2 | 4 | `e` |

So `abc` encrypts to `ace`.

#### Formulas must be reversible

Two different characters must never become the same one, or the original text can't be recovered. For every text position, the extension works out where all `n` characters go. If two collide, it refuses to encrypt or decrypt and names them, for example *Can't be decrypted: 'a' and 't' would both become 'a'*. The status under the formula shows this live as you type. Decryption is an exact reverse lookup, so it can never silently return the wrong text.

Formulas are also refused when:

- **They don't change anything.** Because results wrap around at `n`, adding a multiple of `n` does nothing. `x + n`, `x + y * n` and `x * (n + 1)` all leave the text exactly as it was.
- **Their numbers get too big.** Past 2^53, JavaScript numbers skip integers. `x + y ** 10` loses `x` once `y` reaches 40.
- **They produce no number,** for example dividing by zero.

Safe patterns:

- Adding or subtracting something that depends only on `y`: `x + y`, `x - y * 5`, `x + floor(y / 2)`.
- Multiplying `x` by a number sharing no factor with `n` (95 by default): `x * 3 + y`, `x * 7`.
- Reversing: `n - 1 - x`.

Common traps:

- `x * 5`: 5 divides 95.
- `abs(x - y)`, `x ^ y`.
- Any `% (n + 1)` or other inner modulus: that squeezes `n + 1` possible values into `n` slots.

## Building formulas

Type the formula directly, or click **Show keypad** for buttons:

- **Values:** `x`, `y`, `n`, the digits `0`–`9`, and `.`
- **Operators:** `+ - * / % ** ( ) ,`
- **Functions:** `floor() ceil() round() abs() sqrt() min() max() pow()`. These drop the cursor between the brackets, ready for an argument.
- **⌫ / Clear:** delete one character, or start over.

Keys insert at the cursor, so you can click into the middle of a formula and edit in place. The preset chips fill in a complete, reversible formula. Whether the keypad is open is remembered.

### Formula reference

| Category | Available |
| --- | --- |
| Values | `x`, `y`, `n`, numbers (`3`, `1.5`, `.5`, `1e2`), `PI`, `E` |
| Arithmetic | `+` `-` `*` `/` `%` `**`, unary minus, parentheses |
| Bitwise | `^` `&` `\|` `<<` `>>` `>>>` |
| Functions | `abs` `sign` `floor` `ceil` `round` `trunc` `sqrt` `cbrt` `pow` `hypot` `min` `max` `log` `log2` `log10` `exp` `sin` `cos` `tan` `asin` `acos` `atan` `atan2` |

Functions work with or without the `Math.` prefix: `floor(y / 2)` and `Math.floor(y / 2)` are the same. Precedence follows JavaScript's rules. Anything else (unknown names, ternaries, assignments) is rejected with an error message.

## Secure message format

This section is for anyone writing a compatible implementation, such as the Android app.

```
message  = "FC1." + base64url_nopad( salt[16] || iv[12] || ciphertext || tag[16] )
password = "formula-cipher/v1" + U+0000 + sequence + U+0000 + canonical_formula   (UTF-8)
key      = PBKDF2-HMAC-SHA256(password, salt, 600000 iterations, 32 bytes)
cipher   = AES-256-GCM(key, iv, plaintext as UTF-8, additional data = "FC1", 128-bit tag)
```

- `sequence` is the character sequence with repeated characters removed, keeping each character's first occurrence.
- `canonical_formula` is the formula's tokens joined by single spaces. Names lose any `Math.` prefix; numbers and operators are kept as written. So `Math.floor(y/2)+x` becomes `floor ( y / 2 ) + x`.
- Whitespace inside the base64url part is ignored when decrypting.

A key code is `"FCK1." + base64url_nopad(UTF-8 JSON {"v":1,"method","sequence","formula"})`.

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

The test page loads the real `popup.html` and `popup.js`, under the same `script-src 'self'` policy Chrome applies to extension pages. It asserts up front that `new Function` is blocked, so it fails loudly if the formula evaluator ever regresses to `eval`.

It covers:

- **Layout:** the Encrypt button sits above the popup's fold.
- **The formula parser:** values, precedence, and rejection of invalid formulas.
- **Classic round trips:** long texts, tabs, newlines, non-Latin characters and emoji.
- **Refusal of unusable formulas:** colliding, do-nothing, overflowing and divide-by-zero formulas.
- **A seeded fuzz test:** 400 random formulas, each of which must either round-trip exactly or be refused.
- **The Secure method:** round trips, random output, wrong key and tampering detection, and line-wrapped messages.
- **Key handling:** key strength, Shuffle and Undo, and key codes.
- **Keyboard shortcuts and the keypad.**

## Privacy

Everything runs locally in the popup. The extension requests only the `storage` permission and makes no network requests.

Your method, formula and sequence are saved in Chrome's local extension storage, so they are restored when you reopen the popup. They are not encrypted there: anyone with access to your Chrome profile can read your key.

Formulas are parsed and evaluated by a small built-in interpreter, not by `eval` or `new Function`. Manifest V3 forbids those under its `script-src 'self'` policy, and parsing the expression directly means a formula can only ever do arithmetic.
