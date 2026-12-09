# ADR 0005 — Emergency Kit is printable HTML, not a generated PDF

Status: Accepted (2026-12-09)

## Context

`docs/00` and `docs/03 §7` require an Emergency Kit PDF containing the vault id, the Secret Key, a QR code and recovery
instructions. Producing a PDF needs a PDF library (new dependency touching secret handling and the supply chain) or a
native print stack that differs per platform.

## Decision

The Emergency Kit is generated as a **self-contained, print-styled HTML document** that the app saves wherever the user
chooses; the user prints it (`Ctrl+P` → "Save as PDF" on Windows, or any browser's print dialog). The document:

* contains the vault id, the Secret Key and recovery steps;
* states explicitly that it never contains the master password;
* contains no items, no notes and no telemetry;
* is written only through the file picker (never to a temp path, never automatically).

## Why

* No new dependency (rule 10) and no risk of a PDF library leaking the key through logs or temp files.
* Works identically on Windows, macOS, Linux and Android (any browser can print).
* Still satisfies the user-facing requirement: a paper backup with the Secret Key.

## Consequences

* The roadmap wording "Emergency Kit PDF" means "printable kit"; the UI says "Save the Emergency Kit…" and the HTML is
  print-ready.
* A future ADR may add a QR code image (generated locally) and/or a real PDF if a vetted, well-scoped library is accepted.
* `tests/Arcon.App.Tests` covers the kit builder indirectly through the setup flow; the HTML escaping is exercised by
  construction (`WebUtility.HtmlEncode` on every substituted value).
