# Native FastIAM × FastUI browser smoke test

This **optional** acceptance probe is an SDK/adapter transport test, not a
rendered FastUI React/Studio screen test. It bundles the source of
`FastUIClient`, `createIAMAPI` and `createFastIAMAuthAdapter` directly from a
local FastUI checkout, then drives them in real headless Chromium against the
native `httpapi/identity` and `httpapi/admin` handlers. There are no mocked
responses or prebuilt UI packages.

## Run

From the FastIAM repository root, use locally installed Node.js, Bun, Go, a
Playwright package and Chrome/Chromium. Prewarm your normal Go module cache
before running this offline build; the script does not install dependencies.

```sh
FASTUI_DIR=../fastui \
FASTUI_PLAYWRIGHT=/path/to/node_modules/playwright/index.mjs \
FASTUI_CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
node httpapi/admin/testdata/fastui/run.mjs
```

- `FASTUI_DIR` defaults to the sibling FastUI checkout.
- `FASTUI_PLAYWRIGHT` points to the entrypoint of an already installed
  Playwright package. `FASTUI_CHROME` is optional when Playwright Chromium is
  already installed.
- `GO` and `BUN` optionally override the tool paths. The fixture build uses
  `GOWORK=off GOPROXY=off`. The FastUI checkout remains read-only.
- Start Chrome with an isolated browser context/profile. The only certificate
  exception is the Test TLS certificate's SPKI; there is no system trust-store
  change. Requests from the browser context are restricted to two randomly
  assigned HTTPS loopback origins. Both use the ephemeral fixture process and
  no external service or real account. Scratch files and processes are removed
  on test completion.

This check is deliberately outside `go test ./...` and the default CI; FastIAM
does not require Node/Bun/FastUI/Chromium to be installed by Go consumers.

## Assertions

- Anonymous native admin API returns 401.
- Identity login returns no bearer token. The adapter uses a browser-managed,
  host-only `__Host-` cookie (Secure, HttpOnly, SameSite=Lax, path=/).
- FastUI IAM adapter lists the system accounts, creates a synthetic user
  (HTTP 201) and reads it back with the exact display name.
- The wrong explicit realm is refused; profile updates and the committed
  administration audit event are observed through the native adapters.
- A second HTTPS origin on another local port issues a cookie-bearing POST.
  The native handler returns 403 and no additional account is recorded.
  The probe verifies the secondary Origin and the actual attached cookie, not
  just the browser's opaque response or the SameSite attribute.
- Logout returns 204 and the cookie disappears; subsequent admin reads return
  401. No external request is allowed.

A passing run prints a single `PASS: Chromium + native HTTPS; ...` line.
This proves the exercised single-realm HTTP contract and real browser cookie
behavior; it does not prove every FastUI view, API mutation, storage backend,
or HA deployment.
