# International names: nicknames, particles and common names

Argus compares names in many places:
- the sanctions screen;
- company officers and owners;
- court cases, donations, patents and other registers;
- records found by the person search.

Matching already did a lot of work:
- it removes accents and ignores case;
- it puts "SURNAME, Given" back in order and matches words in any order;
- it allows small spelling differences;
- it knows spelling families (Mohammed, Muhammad, Mohamed);
- it compares Cyrillic and Greek names in every transliteration system
  ([name variants](158-name-variants.md)).

1.220.0 adds the three gaps investigators meet most outside English-speaking countries. It is part of Argus 2.0's
Phase 2.

## Nicknames

"Bob Smith" on one register and "Robert Smith" on another are very often the same person. So are:
- Pepe and José García;
- Sasha and Aleksandr Petrov;
- Hans and Johannes Müller.

`argus/intel/name_data.py` lists about 150 full names with their usual short forms. It covers English, Russian,
Spanish, Italian, German and Portuguese, plus a few Arabic ones. Argus compiled the list itself, from general
knowledge of naming customs.

- A nickname matches its full name with a word score of 0.9. Spelling variants score 0.95 and the same word 1.0.
  So "Bob Smith" against "Robert Smith" scores 0.95, which is above the sanctions threshold of 0.88 and still below
  an exact match.
- Two nicknames do **not** match each other. "Bill" and "Will" are both William, and often two different people.
- The sanctions index also files a name under its nicknames' or full name's first letters, so "Bob Smith" finds
  "SMITH, Robert" even when nothing else is shared.
- Name variants (the person search's "Other spellings" suggestions) now offer nicknames to tick. For example,
  Robert Smith offers Bob, Bobby, Rob and Robbie Smith, each marked as a nickname with "possible" confidence. They
  are only offered for a whole name, never a first name alone.

## Particles

Many names have joining words that registers keep or drop at will:
- Arabic: al, el, bin, ibn, bint, abu;
- Dutch and German: van, von, der, den, zu;
- Romance languages: de, da, del, della, dos, la.

So "Mohammed Al-Saud" and "Mohammed Saud" were scored as different lengths, and "Maria de la Cruz" against "Maria
Cruz" had two words unmatched.

Now a person's name is compared twice, as written and without particles, and the better score counts. Particles
are only dropped when at least two words remain. "Le" is also a Vietnamese family name and "Van" a Vietnamese
middle name, so "Le Thanh" keeps its "Le". Particles are also left out of the sanctions index's keys, where "van"
or "bin" would gather half of a list.

## Common names

A sanctions match on "John Smith" says almost nothing: thousands of people share the name. Analysts know this, but
a 97% score in red invites more weight than it deserves.

`commonness(name)` returns one of three values:
- **very common**: a common given name with a common surname ("John Smith", "Maria García"), or one of the surnames
  several per cent of a country share ("Wang", "Nguyen", "Kim", "Singh");
- **common**: a common surname with an uncommon given name ("Xavier Smith");
- nothing otherwise.

The lists are short and built in: a few dozen of the most frequent surnames per country Argus is used in most, and
about a hundred given names. A name that isn't flagged may still be common somewhere.

Where it shows:
- **Sanctions matches** carry `common_name`. The details panel adds a note under the warning, for example: "A very
  common name: many people share it, so the name alone says very little here."
- **API v2:** `GET /api/v2/names?q=Robert Smith&compare=Bob Smith` returns the name's commonness, its variants
  (scripts, spellings, nicknames), and how alike the two names are, as the sanctions screen scores them.

## What did not change

- Word order is still free, so family-name-first names (Chinese, Korean, Vietnamese, Japanese, Hungarian) already
  matched.
- Patronymics (Ivan Petrovich Sidorov) still count as middle names: optional, with a small penalty.
- A single word still never identifies a person, and every word of the shorter name must match.

## Files

- `argus/intel/name_data.py`: nicknames, particles, common surnames and given names.
- `argus/intel/names.py`: nickname scores, `without_particles`, blocking keys, `commonness`.
- `argus/intel/transliterate.py`: nickname variants.
- `argus/intel/watchlists.py`: `common_name` on matches.
- `argus/web/js/views/graphview.js`: the common-name note.
- `argus/api/v2.py`: `GET /api/v2/names`.
- Tests: `tests/test_international_names.py`.
