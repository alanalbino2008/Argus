# Competing hypotheses: weighing the possible answers to a question

Some questions in a case have more than one reasonable answer: who controls a company, whether two accounts are
the same person, why a payment was made. The natural thing is to pick the likeliest answer and collect evidence for
it. The trouble is that most evidence fits several answers, so it feels like support while telling nothing apart.

From 1.237.0 the case **Board** has **Questions to weigh**, which use Richards Heuer's *analysis of competing
hypotheses* (*Psychology of Intelligence Analysis*, 1999, chapter 8). Its point is simple: **evidence against an
answer is what separates the answers**. So Argus ranks the answers by how much evidence is inconsistent with each,
fewest first, and says which evidence actually tells them apart.

## A question

| Part | What it is |
|---|---|
| Question | What you are trying to decide, in a line |
| Possible answers | Up to 12, as the matrix's columns. Include the uncomfortable ones: an answer nobody listed can't win |
| Evidence | Up to 200 pieces, as its rows: facts, records, and absences that matter ("no other director was ever named") |
| Credibility and relevance | For each piece of evidence, **High**, **Medium** or **Low**. Together they set its weight: high is 1, medium 0.7, low 0.4, and the weight is the two multiplied |
| Ratings | How each piece of evidence bears on each answer |
| Conclusion | What you decided and why, once you have. **Conclude** freezes the matrix; **Reopen** unfreezes it |

A piece of evidence can be **about** something in the case: select it in any view first (the Timeline, Link chart,
Map or Table), then tick **About …** when you add the evidence. **About …** on the row selects it again and opens it
in the Table. A protected person is never named: the row says "a protected person".

## Rating a cell

Each cell is one of:

| Rating | Meaning |
|---|---|
| **CC** | Very consistent with this answer |
| **C** | Consistent |
| **N** | Neutral, or doesn't apply to this answer |
| **I** | Inconsistent |
| **II** | Very inconsistent |
| **–** | Not rated yet |

Each cell is a list you can choose from with the keyboard, and a screen reader reads it as, for example, *"She signs
every filing" against "A nominee for someone else": Consistent*.

## What the matrix shows

- **Evidence against (weighted)**, under each answer: each **I** counts 1 and each **II** counts 2, times the
  evidence's weight. **Lower is better.** The answer (or answers, when tied) with the least evidence against is
  marked **Least against**, and the question's summary says it in words.
- **Evidence for** is shown too, but never ranks an answer: evidence that fits an answer is not a reason to believe
  it if it fits the others as well.
- **Doesn't tell the answers apart**, on a row rated the same way for every answer. Such evidence can be true and
  still useless for this question. Look for evidence that would be inconsistent with at least one answer.
- **The leading answer rests on this**, on each row whose removal would change which answer leads. Those are the
  pieces of evidence to check twice: is the record genuine, could it be read another way, is the source reliable?
  This is Heuer's step 6, sensitivity.

The score is a guide, not a verdict. Heuer's advice stands: the conclusion is yours, and it should say why.

## Working together

- **Rating cells** saves at once. Two people can rate at the same moment, even the same question, and both ratings
  are kept.
- **Changing the answers, the evidence or the conclusion** is made to the version you are looking at. If someone
  else saved a change in the meantime, yours is not applied: Argus says so and shows you their version, so nothing
  is silently overwritten. Make your change again.
- Everyone with the board open sees changes within a moment, without reloading.
- **The activity feed** lists each question asked, with its text; each change to its answers or evidence; each
  question concluded or removed. Rating cells is in the audit log but not the feed, which would otherwise fill up
  with every cell.

Viewers can see the questions; analysts and administrators can change them. A case holds up to 50 questions.

## API

| Method and path | What it does | Role |
|---|---|---|
| `GET /api/cases/{id}/questions` | Every question, each with its `analysis` (see below), the names to show, and whether you can change them | viewer |
| `GET /api/cases/{id}/questions/{qid}` | One question with its analysis | viewer |
| `POST /api/cases/{id}/questions` | Ask one: `question`, and optionally `hypotheses` (`[{id, text}]`) and `evidence` (`[{id, text, credibility, relevance, ref}]`) | analyst |
| `PATCH /api/cases/{id}/questions/{qid}` | `cells` (`{"e1:h2": "I"}`) rates single cells, merged with what is there now; `NA` clears one. Anything else (`question`, `hypotheses`, `evidence`, `ratings`, `status`, `conclusion`) needs the `version` it was made to; a stale version answers **409** with `detail.current`, the question as it is now | analyst |
| `DELETE /api/cases/{id}/questions/{qid}` | Remove a question | analyst |

`analysis` has `ranking` (each answer's `inconsistency`, `support` and how many of its cells are `rated`, least
inconsistent first), `leading`, `diagnostic` (per evidence id), `rests_on` and `unrated` (cells not rated).
Removing an answer or a piece of evidence removes its ratings. Evidence that points at something in the case must
point at something there when it is added; a pointer saved before its item was removed is kept.

`GET /api/cases/{id}/live` answers with a `board_version` that now also changes when a question does. Changes are
written to the audit log as `case.question_add`, `case.question_update`, `case.question_rate`,
`case.question_conclude` and `case.question_delete`, without the question's text.
