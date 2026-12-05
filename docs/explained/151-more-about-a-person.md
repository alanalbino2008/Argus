# Domains they registered, their phone number every way it's written, and professional registers

Three more sources for the person search (1.154.0).

## 1. Domains they registered (`domain_registrations`)

Registering a domain asks for the owner's name, email address, town and phone number, and until 2018
(GDPR) most registries published them. [Whoxy](https://www.whoxy.com) keeps every version of a domain's
WHOIS record it has seen since 2012, so a search by a person's **email address** or **name** finds domains
they registered years ago, before privacy masking hid them: a personal site, an old business, a project
under another name.

* Each domain is a **record candidate**, "Registered janedoe.dev (2014 to 2020)", with the registrar and
  the registrant's name, organisation, town, country, email address and phone number as published. What a
  privacy service put in their place ("REDACTED FOR PRIVACY", "Domains By Proxy") is left out.
* **Found by a known email address**: graded *strong*. The address registered it, though anyone can type
  someone else's address into a form, so it is not *verified*.
* **Found by the name**: graded *possible*, since names are shared. Only registrations in that exact name
  are kept (not organisations or near names); those in the known town come first and score higher.
* Confirming one **offers its website to search** (and the email address and phone number it showed), as
  for anything confirmed. With *Search what confirmed items show, automatically* on
  ([150](150-automatic-pivoting.md)), the address and number are searched straight away; the website still
  waits for a tick.

It needs a **Whoxy API key** (owner console → Data sources → *Whoxy API key*, or `ARGUS_WHOXY_API_KEY`, or
`secrets.whoxyApiKey` in the Helm chart). Each search uses one Whoxy query (about $10 for 1,000). It runs
only on the person's own details (their name and known addresses), never on what a search turns up.

## 2. A phone number, every way it is written (`person_dorks`)

A search engine finds a number only as it is written on the page, and people write the same number many
ways. A known phone number is now searched:

* in each common form on its own: `07911 123456`, `+44 7911 123456`, `07911123456`, `+447911123456`,
  `+44 (0)7911 123456`, `07911-123456` (and `(415) 555-2671`, `415-555-2671`, `415.555.2671` for US numbers);
* on **classified ads and marketplaces** (Gumtree, Craigslist, Facebook Marketplace, eBay, Preloved, Vinted...);
* on **social networks**, in **business listings and directories** (Yell, Yelp, Checkatrade, Trustpilot,
  192.com...) and in **CVs and documents** (PDF, Word);
* in **WhatsApp links** (`wa.me/447911123456`) people put in their bios.

At most 11 searches per number. Every result is checked: the number's digits must really be on it, with any
spacing, so a near miss or another number is dropped. Invented and reserved numbers (such as the UK's
07700 900xxx) are never searched. This replaces the single combined search a phone number had before.

## 3. Professional registers (`professional_registers`)

Regulated professions must be on a public register, with the person's name, where they practise and since
when. A match is strong evidence of a career, an employer and a town, from an official source.

* **US NPI Registry**: every US doctor, nurse, therapist, pharmacist and other healthcare provider,
  through its free official API (no key). Each entry is a record: credentials, specialty, licence, practice
  town and phone number, and when they registered. With a known town, the registry is asked for that town
  only; with none, entries are shown only when five people or fewer have the name.
* **UK registers**, through the search engines: the FCA Financial Services Register, Find a Solicitor and
  the SRA, the GMC (doctors), NMC (nurses and midwives), HCPC, GDC (dentists), GPhC (pharmacists), the
  Architects Register, RICS and ICAEW. Their pages are searched for the exact name, and each match is a
  page candidate marked *On a professional register*.

The FCA has an API too, but it needs a key and its documentation could not be checked when this was built,
so it is searched through its published pages instead. The GMC, NMC and SRA offer no open search API.

## What none of these do

Only Whoxy, the NPI Registry and the search engines are asked: never the domains, the registers' own
search forms, or the person. Every result is a possibility to confirm or reject, never an identification.
