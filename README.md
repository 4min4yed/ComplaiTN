# Complai TN frontend

The root route opens the Complai TN sign-in and AYED Corporation workspace. The workspace starts empty; signing out clears in-memory data.

Organization context is split into asset inventory and security controls. Advisory records are imported independently and are matched only when both an inventory and explicit affected-product/version criteria exist. Regulation parts are matched to related controls and assets, with verdicts included in the assessment report. Connected ANCS/NIST advisory sources and the Presidency of the Government regulatory source are available after configuration; connected-source and file imports simulate two records progressively. Risk settings support CVSS Base Score v3.1 scaled to 5, 10, 20, or 100, or likelihood × impact (1–5 each) scaled to the selected range. Text advisories and control documents can be uploaded; PDF/Word control originals remain attached only in browser memory.

This is a client-side demonstration workspace: import progress, connected-feed updates, Lansweeper discovery, and provider health checks are simulated. Unrecognized or unreadable asset CSV files fall back to the built-in sample inventory; document imports likewise produce structured sample records. Signing out clears connector credentials and other in-memory workspace data. The existing authenticated DocTrace document workspace remains available at `/documents`.

Run the frontend from this directory:

```sh
npm ci
npm run dev
```
