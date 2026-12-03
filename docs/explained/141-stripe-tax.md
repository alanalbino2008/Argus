# 141. VAT and sales tax with Stripe Tax

Selling software to people in other places means charging their tax: UK VAT to UK customers, VAT
in each EU country to EU consumers, sales tax in some US states, and none (a *reverse charge*) to a
business that gives a valid VAT number. Working that out by hand is error-prone. Before 1.141.0
Argus asked businesses for their VAT number but charged every price without tax.

## What Argus does

`ARGUS_STRIPE_TAX` (owner console: Payments) turns on **Stripe Tax** for Argus's checkout:

* `automatic_tax`: Stripe works out the tax from the billing address and adds it to the invoice;
* `billing_address_collection=required`: the address it needs;
* `tax_id_collection`: businesses can enter a VAT or tax number, which Stripe checks, and the tax
  then follows the reverse-charge rules;
* for a customer Stripe already knows, what they type updates their record
  (`customer_update[address|name]=auto`).

A business that gave its address and VAT number in Argus's *Billing details* starts with a Stripe
customer that already has them: the address, and the number as `gb_vat`, `eu_vat`, `ch_vat`,
`no_vat` or `au_abn` by country. If Stripe refuses the number, the payment still goes ahead and
they can type it on Stripe's page.

## Showing prices

Stripe prices carry a **tax behaviour**. Argus reads it with the price and shows "plus tax" for an
exclusive price and "tax included" for an inclusive one, on the home page and the plan cards
(`price.tax` in `/api/pricing` and `/api/plan`).

## What the owner does

Turn on Stripe Tax in the Stripe dashboard, add the registrations where you must collect tax, and
give the plan prices a tax behaviour. Then turn the setting on. Subscriptions that started earlier
keep their settings.
