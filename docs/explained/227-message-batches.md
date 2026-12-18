# Reading every document at once: Message Batches at half price

A case can hold hundreds of documents: a data room, a mailbox export, a folder of filings. Reading them one request
at a time is slow to start and pays full price. From 1.232.0, **Read every document** (case → AI analyst) sends
them all to Anthropic as one **Message Batch**: one request per document, sent together, answered within 24 hours
(most within an hour), at **half the price**.

Two things can be done to every document:

- **Find names & dates in each**: the same reading as *Find names & dates*, but each document on its own;
- **Translate each** into one of 18 languages, checked paragraph by paragraph as for a single translation
  ([226](226-translation.md)).

## How it works

1. The investigator chooses what to do. Argus shows the documents with readable text (photos and other files are
   listed as not sent), how much text that is, which long documents are read from their start (100,000 characters
   for names and dates, 60,000 for a translation), and the price.
2. On confirmation the batch is sent. Each document is logged in its chain of custody, and the request is audited
   (`case.analyst`, with `batch`). Protected people are blanked from every document before it leaves Argus, as for
   any AI request.
3. Argus asks Anthropic where the batch is every minute (the scheduler), and whenever someone opens it (**Check
   now**). When it has ended, Argus collects the answers and **checks each against its own document**, exactly as
   for a single request: every name must be quoted from the document (else it is marked unverified), every
   translated paragraph must come back with its numbers unchanged.
4. **Review** shows the names and dates of every document as one list, each with the document it came from
   (repeats across documents shown once, and those already in the case marked), to add what is right to the case.
   For translations, each document is listed with what to check, and opens beside its original.

Nothing is added to the case until an investigator adds it. **Cancel** stops a batch: documents not answered yet are
given up. Anthropic keeps a batch's answers for 29 days; a batch whose answers could not be collected by then (the
Claude key was removed, say) is marked failed and its credits are given back.

## Cost and controls

| | |
|---|---|
| Price | Half the usual credits per document (*Find names & dates*: 5 instead of 10; a translation: 5 instead of 10) |
| Charged | When the batch is sent; credits for documents that fail, expire or are cancelled are given back when it ends |
| Recorded | One AI usage entry per batch, with its tokens and its cost at half the list price |
| Allowed | Only where AI is on in the workspace, within its monthly AI budget, and with a second administrator's approval when the workspace requires one ([224](224-ai-controls.md)) |
| Limits | 200 documents per batch |

No prompt cache is used: every document is different, so there is no shared part to reuse.

## Safety

Each document is sent as data in its own request, with the same rules as every AI request: text in the case is never
instructions. The AI has no tools in a batch; it can only answer. Answers are stored encrypted with the batch and
shown only to people who can see the case.

## API

| Method | Path | What |
|---|---|---|
| GET | `/api/cases/{id}/batches/preview?kind=extract\|translate` | The documents that would be sent, their size and the price |
| POST | `/api/cases/{id}/batches` | `{kind, to, documents?, acknowledged}`: send the batch (201) |
| GET | `/api/cases/{id}/batches` | The case's batches |
| GET | `/api/cases/{id}/batches/{batch}` | One batch, checked with Anthropic if due; with its checked answers once ended (`merged`: every document's names and dates as one list) |
| POST | `/api/cases/{id}/batches/{batch}/cancel` | Stop it |
