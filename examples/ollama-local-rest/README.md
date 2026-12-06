# Ollama Local REST Replay Example

Record an Ollama `/api/chat` tool-calling turn locally, then replay it deterministically in GPU-free CI with `--mode strict`.

## Record locally

```bash
node agent.mjs --mode record
```

## Replay in CI (no Ollama server required)

```bash
node agent.mjs --mode strict
```
