# 142. Welcome and trial emails

A free trial that ends without warning loses customers who meant to pay. And a new account that
hears nothing never learns what to do first. Before 1.142.0 the owner saw trials ending on the
Business page, but the customer wasn't told.

## The emails

On a server that charges for Argus, with a mail server set up, and `ARGUS_CUSTOMER_EMAILS` on (the
default; owner console: Email → *Welcome and trial emails to customers*):

| When | To | What it says |
|---|---|---|
| Someone finishes setting up their account (authenticator done) | them | Welcome. For a new customer: start the free trial, with a link to the plans; for someone invited: their team's workspace is ready |
| 3 days before a free trial ends | the person who set up the workspace | The date it ends, a link to choose a plan, and that nothing is deleted if they don't |
| Within a week after a trial ended without a plan | the same person | The workspace is read-only, nothing is deleted, choose a plan or download the data |

The owner gets no welcome. A trial that ended more than a week ago gets no email, so turning the
feature on for a server with old trials doesn't send a wave of them.

## Once each

Each email is remembered in `app_state` (`email:welcome:<user>`, `email:trial_ending:<account>:<date>`,
`email:trial_ended:<account>:<date>`), so it goes once. A trial extended by hand gets a new
reminder for its new end date. The trial emails are checked every hour by a background job that
runs on one replica at a time (a PostgreSQL advisory lock).

## Replies

These are emails about the service the customer signed up to, not marketing, so they carry no
unsubscribe link. When `ARGUS_SUPPORT_EMAIL` is set, every email Argus sends has it as `Reply-To`,
and these emails name it.
