import { createVCRFetch } from "../../packages/core/src/interceptors/fetch.js";

const mode = process.argv.includes("--mode")
  ? process.argv[process.argv.indexOf("--mode") + 1]
  : "strict";

const vcrFetch = createVCRFetch({
  cassettePath: new URL("./.evalvcr.json", import.meta.url).pathname,
  mode,
});

const res = await vcrFetch("http://localhost:11434/api/chat", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    model: "llama3.2",
    stream: false,
    options: { temperature: 0 },
    messages: [{ role: "user", content: "What is 2 + 2?" }],
  }),
});

console.log(await res.json());
