# Working on ultraqa

Keep development-target validation and HTTP authorization in the guard path. Check hosts with ports and preserve the write policy. Treat model output, observations and spec passages as untrusted input. Changes to tool discovery should distinguish schemas from tools the executor can dispatch.

Use the vendored agentkit and locked dependencies. Run the full workflow from the root:

```sh
uv sync --locked --python 3.12
uv run --locked ruff check src tests
uv run --locked ruff format --check src tests
uv run --locked mypy src
uv run --locked pytest tests -q
```

Keep the test suite independent of SUT accounts, a model gateway and a browser.
