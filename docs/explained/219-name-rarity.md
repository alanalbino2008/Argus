# Name rarity: how many people share a name

Scoring v2 ([218](218-scoring-v2.md)) counts "the same name" for less when the name is common. Until now "common"
came from a short built-in list ([215](215-international-names.md)): a few dozen very common surnames and first
names. A name not on the list counted as if it were rare, whether three people had it or thirty thousand.

1.224.0 measures it. Two public-domain files say how many people have each surname and each first name:

| File | Publisher | What it counts | How Argus gets it |
|---|---|---|---|
| Surnames, 2010 Census | US Census Bureau | Every surname at least 100 people gave (162,253 of them), with how many did | Downloaded from census.gov (its robots.txt allows it), once: the file is published once a decade |
| First names | US Social Security Administration | Every first name given to at least 5 babies of one sex in a year since 1880 | Only from a copy you save: ssa.gov refuses automated requests, so Argus never asks it |

Both are imported like the other local copies ([213](213-register-copies.md)): `ARGUS_REGISTERS` including
`names`. The owner console lists them under Data sources with their publisher and licence.

## From two counts to a number of people

For a full name, Argus estimates how many people in the US have it: the population times the share of people
with the first name times the share with the surname. "John Smith" comes out at tens of thousands; a rare first
name with a rare surname at fewer than ten.

It is an estimate. First names and surnames aren't independent (some first names are far more common with some
surnames), and people born outside the US aren't in the first-name file. It is good at what scoring needs: telling
a name that one person in a country has from one that thousands have.

## How much the same name counts

| People in the US with the name | "The same name" counts |
|---|---|
| 10,000 or more | 1.3 (weak) |
| 1,000 to 9,999 | 2 (weak) |
| 100 to 999 | 3 (moderate) |
| 10 to 99 | 4.5 (moderate) |
| Fewer than 10 | 6 (moderate) |

The candidate card says why: "the same name (Zebulon Quarrington) (moderate: fewer than 10 people in the US have
this name (US Census Bureau and Social Security counts))".

When either part of the name isn't in the files (a name from another country, a name in another script) or the
files aren't loaded, scoring uses the built-in list, as before.

## Small enough for every process

Every process that scores keeps both tables in memory. Holding 260,000 names as text would take tens of megabytes
per process. Instead each name is an 8-byte hash in a sorted array next to its count, about 2.6 MB for the
surnames, looked up by binary search. Each process reads the latest import at start-up and again every ten
minutes.

## Setting it up

1. Add `names` to `ARGUS_REGISTERS` (Helm: `registers.enabled`). The surname file downloads at the scheduler's next
   pass.
2. For first names, save the national data file (`names.zip`) from
   https://www.ssa.gov/oact/babynames/limits.html into a folder and set `ARGUS_NAME_FILES` to it (Helm:
   `registers.nameFiles`). The Census file can go in the same folder for offline installs: although both
   publishers call their file `names.zip`, each import reads only its own files inside.

Until both are loaded, names are weighed by the built-in list.
