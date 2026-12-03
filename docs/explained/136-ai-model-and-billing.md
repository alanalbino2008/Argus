# 136. The AI model, and what AI costs

The AI analyst uses Claude, Anthropic's model, for case briefs, entity extraction, report drafts, person
dossiers and reading confirmed accounts. From 1.136.0:

* the model is **pinned** to Claude Opus 5.5;
* on a server that charges for Argus, each AI request **uses the workspace's credits**;
* every request is **recorded with what it cost**, so the owner can see whether AI makes or loses money.

## Which model

**Claude Opus 5.5** (`claude-opus-5-5`) by default, at Anthropic's list price of $4 per million input
tokens and $20 per million output tokens. Thinking counts as output. It is accurate and careful with
evidence at a fair price.

Previously Argus picked "the newest Opus" by itself, so a new release could change results or cost
without anyone choosing it. Now the model only changes when the owner changes it.

Owner console → **AI analyst**:

| Setting | What it does |
| --- | --- |
| Claude (Anthropic) API key | The key that pays for customers' AI requests (moved here from Data sources). |
| Model | The model for briefs, dossiers and reports. `claude-fable-5-2` is the most capable and costs twice as much ($8 / $40). `claude-sonnet-5-5` costs half as much ($2 / $10). |
| Model for reading accounts and documents | Reading a confirmed account and pulling entities out of documents. Argus checks every quote these answers make against the source, so a lighter model such as `claude-sonnet-5-5` can do. Empty means the same model as above. |
| How hard it thinks | Low to max. High (the default) suits investigations. |
| Credits per AI request | Overrides the default prices, e.g. `brief=15,report=30`. |

Accuracy also comes from how Argus uses the model, not just from the model itself:

* every claim cites the material it rests on, and made-up references are flagged;
* extracted entities and facts must quote their source word for word, and anything that doesn't match
  is dropped;
* nothing the AI suggests is added until a person ticks it.

## Credits

On a server that charges for Argus (*Charge for Argus on this server*), plans include a monthly
allowance of credits, shown on the plan cards as *AI analyst credits a month*. An AI request takes:

| Request | Credits |
| --- | --- |
| Case brief | 10 |
| Entities from documents | 10 |
| Report draft | 20 |
| Person dossier | 10 |
| Read a confirmed account | 5 |

Larger cases cost 2 more credits for every 50,000 characters beyond the first 50,000.

* The price is shown before anything is sent, with what is left.
* Credits come from the month's allowance first, then from bought credits.
* A request that fails is refunded.
* When there aren't enough credits, the request is refused (402) and nothing is sent to Anthropic.
* Settings → Plan and billing shows the credits left.
* Only workspaces made by sign-up are charged. The owner's own workspaces, and workspaces an
  administrator creates, are never charged. Their requests are still recorded.

## Is AI making money?

Owner console → AI analyst → **AI usage this month** shows:

* the number of requests and the tokens they used;
* the estimated cost at list prices;
* the credits charged;
* the **cost per credit charged**, next to what a credit earns on each plan. For example, Professional
  at $49 for 2,000 credits earns $0.0245 a credit.

If the cost per credit comes close to what a credit earns, raise the credits per request. The cost is an
estimate from the token counts Anthropic reports: Anthropic's invoice is what counts.

Rough costs on Opus 5.5 at high effort:

* reading an account: about $0.07;
* a dossier or brief: about $0.20;
* a report on a large case: $0.50 to $1.

The table above is what to rely on.

## API

* `GET /api/analyst` adds `charged`; `credits` holds the prices when a request is charged.
* `GET /api/cases/{id}/analyst/preview` adds `credits_available`.
* `GET /api/plan` adds `credits` (`available`, `allowance`, `allowance_remaining`, `purchased`).
* `GET /api/owner/console/ai-usage` returns this month's totals, by task, by model, the top workspaces,
  the cost per credit charged, and each plan's value per credit.
