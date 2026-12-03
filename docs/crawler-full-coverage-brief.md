# Browser crawler coverage

The optional Playwright crawler records UI coverage against a single build of a
development system under test. The bundled routes and selectors are examples for
a Telegram Mini App. Adapt them to your application in
[crawl.mjs](../browser/crawl.mjs).

## Coverage records

The crawler reads the build identifier from `GET /version`. It seeds expected
routes, tabs, dialogs, wizard steps, and scenarios. It posts observations to
`POST /coverage/ui` and candidates to `POST /findings/ingest` using an ultraQA
admin credential. The application session uses a separate disposable test user.

Each record is keyed by origin, kind, path, and build identifier. Updates retain
the furthest status reached and accumulate click and finding counts.
`GET /coverage/ui` returns totals for a build and an `unvisited` list of
expected entries that the crawl did not reach.

## Running against a development app

Install the browser dependencies from the repository root:

```bash
npm --prefix browser ci
(cd browser && npx playwright install chromium)
```

Export `APP_URL`, `TELEGRAM_BOT_TOKEN` and an ultraQA `ULTRAQA_TOKEN`, then run
`browser/run-crawl.sh`. Use a development bot token. Set `ULTRAQA_URL` if the API
is on a different address. The wrapper also accepts settings from the shell
file at `ULTRAQA_CRAWL_ENV`.

The crawler runs as a separate process. It uses a destructive-label denylist and
same-origin navigation for exploratory crawling. Set up browser network isolation
for the development target. Keep mutation scenarios disabled for ordinary runs.
