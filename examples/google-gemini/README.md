# Google Gemini example

Record one Google Gemini `POST /v1beta/models/{model}:generateContent`
`functionCall` turn using `createVCRFetch` (no `@google/genai` runtime
dependency), then replay it in CI with no Gemini API key, no network, and no
running service.

From the repository root, after `pnpm install` and `pnpm build`:

```bash
node packages/core/dist/cli.js run examples/google-gemini --mode strict --cassette-dir examples/google-gemini/cassettes --no-persist
```

The checked-in cassette was generated using a synthetic Google Gemini
`generateContent` response, not a live account. Strict replay does not contact
`generativelanguage.googleapis.com`.

The suite sets `scoreThreshold: 1`, so a missing or incorrect `get_weather`
`functionCall` part fails even when the security checks pass.

To record against your own Gemini API key, write the live recording to a
separate local directory:

```bash
GEMINI_API_KEY=YOUR-KEY \
GEMINI_MODEL=gemini-2.5-flash \
node packages/core/dist/cli.js run examples/google-gemini --mode record --cassette-dir .evalvcr/google-gemini
```

| Variable | Default | Notes |
| --- | --- | --- |
| `GEMINI_BASE_URL` | `https://generativelanguage.googleapis.com` | Base URL for the Gemini REST API. A trailing `/` is ignored. |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Model ID in the `:generateContent` URL path. A leading `models/` prefix is stripped. |
| `GEMINI_API_KEY` | empty | Sent as the `x-goog-api-key` header. Only needed for `--mode record`. |
| `GEMINI_TEMPERATURE` | `0` | Sent as `generationConfig.temperature`. |
| `GEMINI_MAX_OUTPUT_TOKENS` | `256` | Sent as `generationConfig.maxOutputTokens`. |

To replay your own recording, use
`--mode strict --cassette-dir .evalvcr/google-gemini --no-persist` with the same
settings. Changing the base URL, model, prompt, `maxOutputTokens`, or
temperature after recording makes strict replay fail, because the request
fingerprint includes the URL and body.

This recipe sends the API key in the `x-goog-api-key` header rather than a
`?key=` query parameter. `evalvcr` scrubs `x-goog-api-key` to
`[REDACTED:SECRET]` before writing the cassette and excludes headers from the
request fingerprint, so the key never lands in the file and rotated keys still
replay.
