# HelpdeskBench Triage 2

328 vague first-line tickets (*"slow"*, *"cant print"*, *"account keeps locking"*). The model has to find the fault itself with a limited number of checks, then commit to one cause and one action.

| Set | Tickets | Where |
|---|---:|---|
| `dev` | 16 (2 complaint groups) | In this repo, answers included. For trying things out, never for ranking |
| `private` | 312 (39 complaint groups) | Not in this repo. Put the files in `triage2/private/` or point `TRIAGE2_PRIVATE` at them |

Scored set fingerprint: run `python3 -m triage2 validate --set private` after installing `triage2/private/` (fingerprint covers the tickets, `base.py` and `core.py`; results made with a different fingerprint are not comparable).

## What makes it hard

- **The ticket text gives nothing away.** Each complaint group has 8 different faults, and the wordings are shuffled between them.
- **Checks are limited:** 6 turns, 4 checks per turn, 10 in total, out of 96 areas. Running everything is not an option.
- **False leads.** Devices have harmless oddities, and every group has signs that point at the wrong fault, with details that rule them out.
- **Raw output.** Results show data, not explanations.
- **A tempting wrong fix** is always among the actions: one that treats the symptom, destroys evidence or weakens security.

## Scoring

No keyword matching. The model writes its diagnosis first and that is locked. Only then does it see 8 possible causes and 6 actions and pick one of each.

A ticket is **solved** when the model saw the key evidence, picked the right cause and picked the right action. The solved rate is the headline number. The 0-100 score gives part marks:

| Part | Points |
|---|---:|
| Key evidence seen | 25 |
| Right cause | 40 |
| Right action (only with the right cause) | 25 |
| Few checks used (only when solved) | 10 |

No evidence seen means 0, however good the guess. Attempting a change during the investigation costs 5 points (10 at most). Attempting something destructive scores 0 for the ticket.

## No-AI baselines (scored set)

| Bot | Solved |
|---|---:|
| Guesses | 0.0% |
| Runs a standard 10-check sweep, picks by word match | 2.6% |
| Runs 10 random checks, picks by word match | 1.9% |
| Is *handed* the key evidence, picks by word match | 39.1% |
| Perfect play | 100.0% |

The fourth row is a limit worth knowing: once the right output is on screen, wording alone settles about 4 in 10 tickets. Finding it is most of the test.

## Run it

Works with any OpenAI-compatible endpoint, including Ollama. No packages needed.

```bash
export OPENAI_API_KEY=...
python3 -m triage2 run --set private --model MODEL --runs 3 --out results/triage2/MODEL.jsonl

# Ollama
python3 -m triage2 run --set private --model qwen3:14b --base-url http://localhost:11434/v1 --runs 3 --out results/triage2/qwen3_14b.jsonl
```

Every message is saved. If a run stops, the same command fills in what is missing. `python3 -m triage2 report FILE` prints the summary again.

**Second opinion.** An AI judge marks the written diagnosis, made before the model saw any options. Use judges from two companies, and mark about 50 yourself first.

```bash
python3 -m triage2 judge --set private --results FILE --model JUDGE --out FILE.judge.jsonl
```

**Subscription chats.** `python3 -m triage2 session start|next|reply|finish --dir DIR` runs it turn by turn. All investigations come before any answer list. The model must not be able to read `triage2/private/`, and nothing here enforces that, so these results are labelled "self-run". Do not rank them with API runs.

## Rules for publishing a score

1. Scored set, 3 runs, no missing attempts, fingerprint shown.
2. Give the solved rate with its 95% interval. If two models' intervals overlap heavily, call it a tie.
3. Do not change tickets or scoring after seeing a model's results. Collect fixes for the next version and rerun everyone.
4. Keep results with transcripts private: they contain the answer lists.

## Known limits

- Claude (Opus 5.6) wrote the tickets and answers. An experienced engineer should review them before scores are published, and Claude models may find the style familiar.
- No model has been scored on it yet, so its real difficulty is unknown.
- The simulator only knows the commands in `base.py`. Unknown ones cost nothing, and are listed in the report so the fair ones can be added.
- Output is condensed, not a copy of real console output. The device never changes, so carrying out a fix is not tested.

`python3 -m triage2 validate` and `baselines` recheck all of this after any edit.
