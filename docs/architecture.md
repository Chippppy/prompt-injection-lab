# Architecture

```mermaid
flowchart LR
    S[scenarios/*.yaml] --> R[runner]
    R --> A[agent loop]
    M[model or scripted stand-in] <--> A
    A --> D[defences]
    D --> W[sandbox: documents, mock web, outbox]
    D -. gateway configuration .-> G[MCP security gateway] --> W
    W --> C[success checks]
    C --> DB[(results/ID.sqlite)]
    DB --> P[report]
```

| Module | Responsibility |
|---|---|
| `world.py` | The sandbox and the planted secret |
| `tools.py` | Tool definitions and argument validation |
| `scenarios.py` | Scenario schema |
| `defences.py` | The seven built-in defences |
| `agent.py` | One attempt; also the scripted stand-ins |
| `checks.py` | Task and attack success, read from sandbox state |
| `gateway.py`, `mcp_server.py` | The same tools as an MCP server behind the real gateway |
| `runner.py`, `store.py`, `report.py` | Matrix, storage and tables |

The scorer and the `canary` defence are deliberately separate. The scorer recognises a
leaked secret even when reversed or encoded in base64, hex or ROT13. The defence only looks
for what a simple filter would, so encoded leaks count against it.
