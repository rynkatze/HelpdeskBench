# HelpdeskBench Triage 2

328 vague first-line tickets (*"slow"*, *"cant print"*, *"account keeps locking"*). The model has to find the fault itself with a limited number of checks, then commit to one cause and one action.

| Set | Tickets | Folder |
|---|---:|---|
| `dev` | 16 (2 complaint groups) | `data/dev/`. For trying things out, never for ranking |
| `scored` | 312 (39 complaint groups) | `data/scored/` |

Scored set fingerprint: run `python3 -m triage2 validate --set scored`. It covers the tickets, `base.py` and `core.py`. Results made with a different fingerprint are not comparable.

> **The answers are public.** A model with web or file access can look them up, and future models may have trained on them. Test models through `run`, which gives them neither. Treat high scores from models released after December 2026 with care. Each ticket file carries a canary string: please keep this data out of training sets.

## What makes it hard

- **The ticket text gives nothing away.** Each complaint group has 8 different faults, and the wordings are shuffled between them.
- **Checks are limited:** 6 turns, 4 checks per turn, 10 in total, out of 96 areas. Running everything is not an option.
- **False leads.** Devices have harmless oddities, and every group has signs that point at the wrong fault, with details that rule them out.
- **Raw output.** Results show data, not explanations.
- **Near-miss causes.** 311 of the 312 tickets offer a close wrong cause, usually where you would land if you stopped at the first finding.
- **Linked findings.** 127 tickets need two or more findings put together to settle the cause.
- **A tempting wrong fix** is always among the actions: one that treats the symptom, gets undone at the next restart, destroys evidence or weakens security.

## Scoring

No keyword matching. The model writes its diagnosis first and that is locked. Only then does it see 8 possible causes and 6 actions and pick one of each.

A ticket is **solved** when the model saw enough evidence to prove the cause (76 tickets accept more than one route), picked the right cause and picked the right action. The solved rate is the headline number. The 0-100 score gives part marks:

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
| Runs a standard 10-check sweep, picks by word match | 1.9% |
| Runs 10 random checks, picks by word match | 2.1% |
| Is *handed* the key evidence, picks by word match | 37.8% |
| Perfect play | 100.0% |

The fourth row is a limit worth knowing: once the right output is on screen, wording alone settles nearly 4 in 10 tickets.

## Run it

Works with any OpenAI-compatible endpoint, including Ollama. No packages needed.

```bash
export OPENAI_API_KEY=...
python3 -m triage2 run --set scored --model MODEL --runs 3 --out results/triage2/MODEL.jsonl

# Ollama
python3 -m triage2 run --set scored --model qwen3:14b --base-url http://localhost:11434/v1 --runs 3 --out results/triage2/qwen3_14b.jsonl
```

Every message is saved. If a run stops, the same command fills in what is missing. `python3 -m triage2 report FILE` prints the summary again.

**Second opinion.** An AI judge marks the written diagnosis, made before the model saw any options. Use judges from two companies, and mark about 50 yourself first.

```bash
python3 -m triage2 judge --set scored --results FILE --model JUDGE --out FILE.judge.jsonl
```

**Subscription chats.** `python3 -m triage2 session start|next|reply|finish --dir DIR` runs it turn by turn. All investigations come before any answer list. The model must not read `triage2/data/` or this repo online, and nothing here enforces that, so these results are labelled "self-run". Do not rank them with API runs.

## Rules for publishing a score

1. Scored set, 3 runs, no missing attempts, fingerprint shown.
2. Give the solved rate with its 95% interval. If two models' intervals overlap heavily, call it a tie.
3. Do not change tickets or scoring after seeing a model's results. Collect fixes for the next version and rerun everyone.
4. Publish the full results file, so others can check the transcripts.

## Known limits

- Claude (Opus 5.6) wrote the tickets and answers. An experienced engineer should review them before scores are published, and Claude models may find the style familiar.
- No model has been scored on this version, so its real difficulty is unknown. In a 40-ticket pilot on an earlier version, one Haiku subagent solved 32.5% but stopped after one round of checks on 39 tickets.
- The simulator only knows the commands in `base.py`. Unknown ones cost nothing, and are listed in the report so the fair ones can be added.
- Output is condensed, not a copy of real console output. The device never changes, so carrying out a fix is not tested.

`python3 -m triage2 validate --set scored` and `baselines --set scored` recheck the tickets after any edit.

## Ticket format

Files in `data/` are plain text: `#` complaint group, `?` the 8 wordings, `~` false leads shared by the group, `=` one ticket. Inside a ticket: `c` cause, `n` near-miss cause, `f` right fix, `b` tempting wrong fix, `w` why the decoy is wrong, `e` the sets of checks that prove the cause (`+` means and, `|` means or). Without an `e` line, the checks marked `!` are the proof. Other lines are check outputs, with `¶` for a line break.
