# A person's name in other scripts and spellings

People are often written about in their own script, or spelt differently from one record to the next: Дмитрий
Иванов on VK, Dmitrii Ivanov in a passport, Dmitriy Ivanov in a sanctions list, Dmitry Ivanov in the press.
Searching only one form misses the others. Matching only one form calls the same person "a different name".
Version 1.162.0 does both.

## Where to find it

In a case's **People** tab, each person has a **Name in other languages** button next to *Edit known details*.
It works out the other forms of every known name and offers them as suggestions, under **Their name in other
scripts and spellings**. Each one says how it was worked out, with a confidence pill:

| Confidence | Meaning | Ticked to start with |
|---|---|---|
| **Standard** | A Cyrillic or Greek name written in Latin letters by a published system. Each system gives one answer. | yes |
| **Likely: check it** | The name in its own script, worked out from a list of common given names and the rules for Slavic surnames. | no |
| **Possible: shared by others too** | Another Latin spelling: transliteration variants, accents and umlauts written out, name order. | no |

Tick what is theirs and **Add ticked and search**. The ticked forms are added to the known names, and every
known name is searched. A dismissed form is never offered again, and pressing the button again offers only
new forms.

A variant can belong to other people as well, and a common spelling of a common name more so. Add only the
forms you have reason to think the person uses.

## How the forms are worked out

`argus/intel/transliterate.py`:

* **From Cyrillic** (Russian, Ukrainian) by each system: the Russian passport (ICAO, `Dmitrii`), BGN/PCGN
  (`Dmitriy`, `Yevgeniy`, `Yeryomin`), the usual English spelling (`Dmitry`, `Dostoevsky`) and, for a name with
  Ukrainian letters, the official Ukrainian system (`Oleksii Hnativ`, where Г is "h"). **From Greek** by ELOT 743
  (`Γιώργος Παπαδόπουλος` → `Giorgos Papadopoulos`).
* **Into Cyrillic**, only where it can be worked out: the given name must be a common Russian or Ukrainian name
  (Dmitry, Ekaterina, Andrey and so on) and the surname must have a Slavic ending (-ov, -ova, -ev, -in, -sky,
  -enko...) with no letters Russian does not use (w, q, x). A Polish `-ski` (`Kowalski`) is not turned into
  Cyrillic.
* **Into Arabic**, only when every part of the name is a common name (`Mohammed Al-Rashid` → `محمد الرشيد`).
  A surname's Arabic letters can't be guessed from its Latin spelling, so `Mohammed Smith` gets none.
* **Into Greek**: never. Greek vowels and accents can't be worked out from Latin letters.
* **Other Latin spellings:** the spelling families of common names (Mohammed, Muhammad, Mohamed, Mohammad;
  Sergey, Sergei, Serhiy); accents dropped (`José Martínez` → `Jose Martinez`); umlauts written both ways
  (`Jürgen Müller` → `Jurgen Muller`, `Juergen Mueller`); the old `-off` ending (`Ivanoff`); `-sky`, `-ski`,
  `-skiy` and `-skii`; and family-name-first names in both orders (`Wang Wei` → `Wei Wang`).

At most 20 forms per name are offered, and at most 60 suggestions are kept for a person.

## Matching across scripts

Names are compared in `argus/intel/names.py`, `similarity`, and that now handles other scripts:

* A name in Cyrillic or Greek is compared in each of its Latin forms, and the best match counts:
  `Дмитрий Иванов` against `Dmitry Ivanov` is 1.0.
* Two words in the same spelling family count as nearly the same (0.95): `Mohammed Ali` against `Muhammad Ali`.

So a profile showing `Дмитрий Иванов` counts as **the same name**, even when only `Dmitry Ivanov` is known.
Each found profile or record is now compared with the known name **most like** the name it shows, not only
the first one: with both `Dmitry Ivanov` and `Дмитрий Иванов` known, a Cyrillic profile is matched against the
Cyrillic name.

**API.** `POST /api/cases/{case_id}/subjects/{subject_id}/name-variants` (Analyst). It adds the forms as
pending suggestions (`field` `names`, `via` `variants`, `confidence` `standard`, `likely` or `possible`, `why`,
`from`). It returns the person with `variants_added`, and is audited as `subject.name_variants`. Accept and
dismiss them as any other suggestion: `POST .../suggestions/accept` and `.../suggestions/dismiss`.

It sends nothing anywhere: the forms are worked out on the server.
