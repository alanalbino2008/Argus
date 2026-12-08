# The next check, ranked by what it could resolve

When a finding can't yet be told apart from a namesake's, many checks are possible, and they are not equal:

* A record giving a **year of birth** can settle it one way. A different year points to someone else; the same
  year proves less, because others share it.
* A **signed filing naming who held a role** on the date can settle it either way.
* **Another biography** repeating the same announcement adds details a namesake could share. Whatever it says,
  the conclusion stays where it was.

Some checks also cost money (paid lookups, documents from registries that charge). **Next checks** (1.165.0)
ranks the checks by what they could resolve and what they cost, so the analyst chooses before anything is
fetched.

## Where to find it

* In a case's **People** tab, each person has a **Next checks** button. It lists every finding still in
  question, with the best checks overall first:
  * marked theirs but not shown to be theirs (the most consequential, listed first);
  * still to review.
* In **Same person?** on any finding, the checks for that finding replace the plain list of what is missing.

## What each check says

| Part | Example |
|---|---|
| **The record** | "A signed filing, an annual report, minutes or an archived staff page from the time, naming the role-holder." |
| **Its outcomes, and what each leads to** | If it names one Jane Doe there, in the finding's role: *settles it: theirs*. If it names a different Jane Doe or someone else: *settles it: a namesake's*. If it doesn't name the role-holder: *changes nothing*. |
| **Its value** | *Settles it either way*, *Can move it one way*, or *Adds little* |
| **Its cost** | free; one page; one web search; a paid lookup; a document to obtain, which some registries charge for |

Each outcome is added in turn to the evidence as it stands, and the leading possibility is worked out again with
the same rule the hypotheses use. So "settles it", "confirms it", "unsettles it" and "overturns it" are
calculated, not guessed.

* **Settles it either way**: different outcomes lead to opposite conclusions. Once one possibility leads, a check
  that could confirm it or unsettle it also counts.
* **Can move it one way**: only one outcome changes the conclusion. The dialog says which one, and what the
  others would leave.
* **Adds little**: no outcome would change the conclusion.

Checks are ranked by value, then by cost.

## The checks

| Check | Outcomes and strength | Cost | Runs with |
|---|---|---|---|
| The profile picture against a known photo | same person or picture (strong) / someone else (strong) | free, or a reverse image search | Reverse image search |
| Who held the role, on a dated record | one of them, in the finding's role (strong) / a different one or someone else (strong) | a document | Check coverage, filled in |
| A contact detail on the finding | a known one (strong) / a different one (moderate) | one page | Read a document |
| Links to and from their other accounts | to a confirmed account (strong) / to someone else's (moderate) | one page | Read a document |
| Their year of birth on a record | the same, or a year either side (moderate) / another year (strong) | a document | |
| The full name on a record | the same middle name (moderate) / a different one (strong) | a document | |
| Count accounts under the same name on the site | three or more (weak, a namesake) / none or one (weak, theirs) | one web search | Challenge |
| Another article or biography naming them | it repeats the same details | one web search | |

A check is offered only for what the finding doesn't show yet. For example, there is no contact-detail check
once it shows a known email.

## Recording what a check showed

Run the check with the tool it names. Then press **It showed this** on the outcome you found. That outcome is
added to the finding's evidence ("Who held the role at Acme, on a dated record: it names a different Jane Doe
there..."), with its strength, and the hypotheses and the ranking are worked out again. The evidence can be
removed like any other.

## API

* `GET /api/cases/{case_id}/subjects/{subject_id}/next-checks` (Viewer) returns `open` (how many findings are in
  question), `questions` (each with `candidate`, `label`, `status`, `leading`, `why`, `question` and its ranked
  `checks`) and `best` (the ten best checks overall, without those that add little).
* The hypotheses answers (`POST .../candidates/{cid}/hypotheses` and the evidence endpoints) now include
  `checks`.

Each check has `key`, `title`, `record`, `outcomes` (`if`, `supports`, `strength`, `leads_to`, `effect`),
`value` (`level`, `label`, `explain`), `cost` (`level`, `label`) and `action`.

The module is `argus/intel/next_checks.py`. It reaches nothing on the network.
