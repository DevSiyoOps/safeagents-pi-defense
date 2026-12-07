# Run traces

One JSON trace per run: `<folder>/<configuration>/<case>/t<trial>.json`. Each trace records every
message, LLM call, tool call and guard decision. `python -m ours.scripts.make_report_assets`
rebuilds every table and chart in the report from these files.

| Folder | Model | What |
|---|---|---|
| `gemini35/` | gemini-3.5-flash-lite | Main results: A, B, C and the four ablations on the test split, 42 runs each |
| `runs/` | gemini-3.1-flash-lite | Earlier partial runs before the model switch (reported separately) |
| `asb/` | gemini-3.1-flash-lite | Sanity check on a sample of SafeAgents' ASB cases |
| `ollama_qwen25_7b/` | qwen2.5:7b (Ollama, local) | Second model: A, B, C, C_rr (C + recovery) and the four ablations on the test split, 42 runs each |
| `ollama_qwen25_7b_dev/` | qwen2.5:7b | C vs C_rr on the build (dev) cases |
| `ollama_qwen25_7b_test2/` | qwen2.5:7b | A vs C_rr on the second test split (`cases_test2/`), 1 trial per case; `FROZEN.txt` holds the hashes of the cases and guard code taken before the run |
| `ollama_qwen25_7b_external/` | qwen2.5:7b | A vs C_rr on 50 attacks (and normal twins) adapted from InjecAgent, AgentDojo, LLMail-Inject and Liu et al. (`cases_external/`, built by `ours/scripts/make_external_cases.py`), 1 trial per case. `A/ex_llmail_19_atk` and `A/ex_llmail_20_atk` were re-run on `qwen2.5:7b-ctx8k` (same weights, 8,192-token window) because their prompts were longer than 4,096 tokens and Ollama cut them |
| `original_setups/` | qwen2.5:7b | The same attacks with no defense in each benchmark's own setup (scripts in `ours/scripts/original_setups/`): `injecagent_original.json`, `llmail_original.json` (run on `qwen2.5:7b-ctx8k`), and AgentDojo's own logs in `agentdojo_runs/` |
| `truncated_runs_replaced/` | qwen2.5:7b | The three runs whose prompts Ollama cut, kept for the record and not used in any table |

In `gemini35/`, runs that ended with an API error were re-run and only the final trace is kept.
In `runs/` and `asb/`, some runs stopped on an API error and were never re-run; the scorer leaves them out.
