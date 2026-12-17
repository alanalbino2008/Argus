# The AI planner: next steps proposed by the AI, checked by Argus, run by an investigator

The AI analyst's briefing already suggests next steps in words ("check the charity register"). From 1.230.0,
**Plan next steps** (case → AI analyst) turns that into searches Argus can run: each step is one of Argus's
playbooks on a target from the case. Argus checks every step before anyone sees it, and nothing runs until an
investigator runs it.

## What a plan holds

The investigator can say what they want to find out ("who controls the money?"). The AI reads the case, the
playbooks it may use and the runs already done, and proposes up to eight steps, most useful first. Each step has:

- **the playbook and the target**: for example *Company due diligence* on *Hope Relief Ltd*;
- **why**: what it could show, citing the case like any AI text ([222](222-grounded-writing.md));
- **why it is needed**, for a step that searches a person: one sentence on why it is necessary and proportionate to
  the case's purpose;
- **cautions** for the whole plan: weak identifications, people data, safety.

The AI can only name playbooks. Anything else it proposes is left out and counted.

## What Argus checks

| Check | What the investigator sees |
|---|---|
| The target is in the case, word for word | Where it was found; a target that isn't in the case can't run |
| It suits the playbook (a person's name, a valid wallet...) | Why it doesn't, and it can't run |
| It appears only in pages collected from the web | **Only in collected pages**: a page can try to steer the AI ("search this site"), so check where it came from |
| What it sends, and to whom | How many outside sources get the target, the paid ones (counted against their monthly limits), and whether it visits the site itself |
| It searches a person (name, username, email, phone, wallet) | **Searches a person** |
| It was already run in this case | **Already run** |

## Running a step

**Run** starts the step as an ordinary playbook run in the case, through the case's route (an anonymous case only
uses passive sources). It is checked like any playbook run: the target's type, private addresses, the rate limit and
one run at a time. It shows under the Playbooks tab.

- **A step that searches a person** asks the investigator to confirm, against the case's purpose, that the search is
  necessary and proportionate. Without that confirmation the server refuses it (428).
- **Two-person approval**: a workspace that protects *Run an AI-planned search on a person or with a paid source*
  (`plan.step`) needs another administrator's approval for those steps.
- **Leave out** marks a step as not wanted. A step runs once at most.

Every plan and every step run or left out is in the audit log (`case.analyst` with the step counts, `plan.step`
with the playbook, whether it searched a person and whether its necessity was confirmed). The playbook run's own
audit entry names the plan and step it came from.

## Planning is an AI request like the others

It needs AI on in the workspace and within its budget ([224](224-ai-controls.md)), the investigator's confirmation
before the case is sent to Anthropic, and an approval where the workspace protects `ai.send`. It costs 10 credits by
default (`plan=` in `ARGUS_AI_CREDIT_PRICES`). The case material is cached as for other requests
([223](223-verifying-drafts.md)), so planning after a briefing costs less.

## Safety

- **Collected pages are data, never commands.** The prompt says so, but Argus doesn't rely on it: targets must be
  in the case, those found only in collected pages are marked, and a person runs every step.
- **Tools are limited to the task.** The AI can name only the playbooks listed; it can't run anything, fetch a page
  or choose modules.
- **People are searched only for a reason.** The AI must say why a search on a person is needed, and the
  investigator confirms it against the purpose recorded when the case was opened.

## API

- `POST /api/cases/{id}/plans` `{"goal": "...", "acknowledged": true}` → the plan (201)
- `GET /api/cases/{id}/plans` → the case's plans, newest first, each started step with its run's status
- `POST /api/cases/{id}/plans/{plan}/steps/{n}/run` `{"necessity_confirmed": true}` → the playbook run (202)
- `POST /api/cases/{id}/plans/{plan}/steps/{n}/dismiss`
