# Verifying AI drafts against their sources, and caching the case material

From 1.227.0, every sentence the AI analyst writes must cite the case before it leaves Argus
([222](222-grounded-writing.md)). That shows a sentence points at a source, but not that the source says what the
sentence says. A draft can say "the meeting was on 6 March [D1]" when D1 says 4 March.

From 1.228.0, **Verify against sources** has the AI read the draft a second time, sentence by sentence, against
the material. Argus checks every passage it quotes.

## What a verification gives

For each cited sentence, a verdict:

| Verdict | Meaning |
|---|---|
| **Supported** | The cited material says it |
| **Partly** | It says some of it, or says it less firmly ("possibly" where the draft says "is") |
| **Not supported** | The material doesn't say it |
| **Contradicted** | The material says otherwise |

Each verdict except "not supported" comes with the passage it rests on: the exact words, and which document or note
they come from. It also gives:

- **Conflicts in the material:** two passages that disagree, such as different dates, names, places, amounts or
  roles, with both quoted.
- **Open questions:** up to eight things a reader of the draft would ask that the material can't answer.

Sentences that cite nothing, or cite something missing, aren't sent: they already stop the draft
([222](222-grounded-writing.md)). If no sentence cites the case, there is nothing to verify.

## Argus checks the checker

The verifier is an AI too, so its answer is checked before it counts:

- **Every quoted passage is looked up in the material**, ignoring case, spacing and curly quotes. If it isn't in the
  source named, Argus looks in the other sources and names the one it is in. If it's nowhere, the verdict is shown
  with "these words weren't found in the material: check by hand", and it doesn't count.
- **A contradiction stops exports only when its passage is really there.** An AI can't block an export with a
  made-up quote, and it can't clear one either: only changing the sentence does.
- **A conflict whose passages aren't both in the material isn't shown.**
- A sentence the verifier skipped is shown as **not checked**.

## Contradicted sentences stop exports

A sentence found contradicted, with its passage really in the material, is treated like an uncited one. The draft
can't be downloaded, and a case with that note can't be exported (case report or evidence bundle) until the
sentence is changed. The sentence is matched on its words, ignoring case, spacing and citations, so a different
sentence that makes the same claim isn't blocked, and fixing that sentence clears it.

"Partly" and "not supported" don't stop anything. They are for the investigator to judge, and are listed with their
passages. A "not supported" sentence may rest on something the material doesn't hold.

Verifying a **saved AI note** keeps the result on the note. Opening the note again (its **Edit** button) shows it,
marked "before the last edit" once the text has changed. A draft verified before it was saved keeps its
contradicted sentences when it is saved.

## The analyst's own drafts aren't evidence

Notes drafted by the AI analyst are no longer part of the material the analyst reads, and a draft can't cite one.
Otherwise a new draft could cite an old one, or a verification could "support" a sentence by quoting the draft it
came from. AI text would then be grounded in AI text.

## What it costs, and what is sent

Verifying is an AI request like the others. It needs the investigator's confirmation every time, sends the case's
material and the draft to Anthropic, and is written to the audit log (counts only, never the text) and to the chain
of custody of each document sent. It costs 10 credits by default, plus the usual 2 per 50,000 characters beyond the
first. The draft is sent as text to check, and the prompt tells the verifier never to follow anything it says.

## Caching the case material

Every analyst request sends the whole case: often hundreds of thousands of characters. From 1.228.0, that material
is marked for Anthropic's prompt cache, and the task comes after it. A second request on the same case within the
cache time (brief, then report, then verify) reads the material at a twentieth of the input price on Claude Opus
5.5. The first request pays a quarter more to write it, or double for one hour.

| Setting (`ARGUS_ANALYST_CACHE`, or owner console → AI analyst) | When |
|---|---|
| `5m` (default) | Most use: costs little extra when a case gets only one request |
| `1h` | Teams that brief, draft and verify a case in one sitting, minutes apart |
| `off` | No caching |

The cost recorded for each request (owner console → AI analyst → usage) now prices cache reads and writes at their
own rates, so it shows whether caching pays. Customers' credits don't change with caching. The cache is held by
Anthropic, per API key's workspace, and expires on its own. Argus stores nothing new for it.

## API

| Endpoint | What |
|---|---|
| `POST /api/cases/{id}/analyst/verify` | `{markdown, sources}` or `{note}`, with `acknowledged: true` (analysts). Returns `result` (`sentences`, `counts`, `conflicts`, `gaps`, `contradicted`) and the draft's `grounding` with contradicted sentences marked |
| `GET /api/cases/{id}/analyst/preview?task=verify&extra_chars=N` | Its price, with a draft of N characters |
| `POST …/analyst/check`, `…/analyst/export`, `…/analyst/notes` | Take `contradicted` (the sentences a verification found), which can only make them stricter |
