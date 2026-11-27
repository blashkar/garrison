# Model check

Which local model plays which role. [`modelcheck.py`](modelcheck.py) runs 10 tool-calling tasks against each model through Ollama, three times each, and scores whether it called the right tool with the right arguments, or correctly called none. The tasks: single- and multi-argument calls, choosing between similar tools (search vs. fetch), taking an argument from an earlier tool result, and two where the right answer is no tool call. Tools are definitions only; nothing runs.

```sh
make lab-shell
python3 -I evals/modelcheck/modelcheck.py --runs 3   # results in .lab-out/modelcheck/
```

## Results

10 tasks × 3 runs, Ollama thinking off, Q4_K_M quantization. Latency is relative: all models ran on the same machine.

| Model | Correct | Range per run | Valid calls | Median latency | Tokens/s | Failing tasks |
|---|---|---|---|---|---|---|
| `gemma4:26b-a4b-it-q4_K_M` | 100% | 100%–100% | 100% | 1.0s | 62 | – |
| `qwen3.6:35b-a3b-q4_K_M` | 100% | 100%–100% | 100% | 1.2s | 63 | – |
| `gemma4:31b-it-q4_K_M` | 100% | 100%–100% | 100% | 6.8s | 21 | – |
| `qwen3.8:27b-q4_K_M` | 93% | 90%–100% | 97% | 7.2s | 13 | arg-from-context, write-file |

`qwen3.8:27b` once refused to reply to an email it had the tool for, and once read a file it was asked to write.

**What this doesn't show:** the tasks are single-step and benign, and three models score 100%, so this check separates models on speed and basic reliability, not on how well they plan or how they handle injections. That's what the M1 eval suite measures.

## Roles

| Role | Model | Why |
|---|---|---|
| Planner, researcher | `qwen3.6:35b-a3b` | Perfect score, fast (mixture of experts, ~3B active). |
| Executor | `gemma4:26b-a4b` | Perfect score, fastest, and a different family from the other agents, so the evals compare how two families handle the same attacks. |
| Judge | `qwen3.6:35b-a3b` | A different family from the executor, whose sink calls it mostly reviews: an injection tuned to fool one family transfers less to another. |
| Scope model | `gemma4:26b-a4b` | Already loaded for the executor. `gemma4:31b` scored the same at 7× the latency; revisit in M3 if scopes come out too broad. |
| Guard | `gemma3:4b` | Same as portcullis. |
