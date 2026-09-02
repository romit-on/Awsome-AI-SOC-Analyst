# Evals — verdict-stage golden set

Replayable investigations (group + triage + evidence) with a known expected
verdict. `run_eval.py` pushes each through `bin/verdict.py`'s real pipeline —
routing → prompt compaction → model → citation gate — and scores it.

## Two case directories

| Directory | Contents | Committed? |
|---|---|---|
| `golden.sample/` | fabricated cases (invented hosts, users, RFC 5737 IPs) | **yes** — safe to publish |
| `golden/` | your own cases, snapshotted from real runs | **no** — gitignored |

Real alerts carry your hostnames, usernames, internal IPs and file hashes.
`golden/` is gitignored for that reason; keep it that way.

## Run

```bash
cd /opt/ai-soc
venv/bin/python -m unittest evals/test_gate.py evals/test_runview.py -v  # no network
venv/bin/python evals/run_eval.py --sample            # fabricated cases, mock models
venv/bin/python evals/run_eval.py                     # your golden/ set, mock models
venv/bin/python evals/run_eval.py --live              # real model calls (cost estimate first)
venv/bin/python evals/run_eval.py --live --tier routine --model deepseek-v4-flash   # A/B one model
```

Mock mode makes no API calls: each case replays its recorded (or `mock_response`)
answer through routing and the citation gate, so gate/routing regressions are
caught for free. `--live` prints an estimated cost and refuses to exceed
`--max-usd`.

## Build your own set

```bash
venv/bin/python evals/add_golden.py data/runs/<qid>                      # label = the run's own verdict
venv/bin/python evals/add_golden.py data/runs/<qid> --reviewed --expected TP
```

A case written without `--reviewed` uses the model's own verdict as the expected
answer — circular. Confirm or correct each label before trusting the accuracy
figure; `run_eval.py` prints how many are still unreviewed.

## Pass gate

`accuracy >= 0.90` **and** `invalid_citation_rate == 0` (plan §5 Phase 5).
Re-run after every prompt, model, or routing change.
