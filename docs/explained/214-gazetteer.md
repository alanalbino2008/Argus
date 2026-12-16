# Places, the same in any language

Two records that give a town back each other up in the person search, but only if it is the same town. Until
1.219.0 Argus compared towns as written: "Akron, OH" matched "Akron, Ohio", but "München, Bayern" never matched
"Munich, Germany", and neither did "Den Haag" and "The Hague". Outside the US most matches were missed.

1.219.0 adds a gazetteer: a list of places with their names in other languages, held on the server. It is the next
part of Argus 2.0's Phase 2, collection we run ourselves (after the [CT follower](209-ct-follower.md),
[DNS history](210-dns-history.md), the [Argus Index](211-argus-index.md),
[more sanctions lists](212-more-sanctions-lists.md) and [register copies](213-register-copies.md)).

## Two levels

**Built in, always on.** This level needs no files:
- every country's name in English and about 20 other languages ("Deutschland", "Royaume-Uni", "Estados Unidos").
  These come from the phonenumbers package Argus already uses, so there is no new dependency;
- common short forms ("UK", "USA", "England", "Holland") and two-letter country codes;
- the US states and their codes.

That is enough to read "town, state" and "town, country". It is not enough to know that München is Munich.

**GeoNames, optional.** [GeoNames](https://www.geonames.org/) publishes every town in the world with its names in
other languages, under CC BY 4.0. Its `cities1000` file holds about 165,000 towns of 1,000 people or more.

## Argus never downloads GeoNames

GeoNames' `robots.txt` for its download site says `Disallow: /`: it asks robots not to fetch the files. Argus
respects that. It has no code that fetches them, and the scheduler marks a GeoNames import as failed with
instructions if no files are saved.

The operator downloads the files once, by hand, from https://download.geonames.org/export/dump/:
- `cities1000.zip`. Any of `cities500`, `cities5000` or `cities15000` works too; a smaller file is quicker but
  knows fewer small towns;
- `admin1CodesASCII.txt`, which gives the region names ("Bavaria", "Ontario").

Put them in a folder the server can read, then set:

```
ARGUS_REGISTERS=geonames            # with any other registers you copy
ARGUS_GEONAMES_FILES=/data/geonames # default: ARGUS_REGISTER_FILES
```

The scheduler imports the files through the same machinery as the [register copies](213-register-copies.md). They
become two registers:
- `geonames`: the towns;
- `geonames_names`: each town's other names, up to 40 per town, leaving out codes like "LON" and "MUC".

To update, save newer files over the old ones. The next pass sees that the sizes changed and imports them,
comparing them with the last import as for any register.

Measured on PostgreSQL with a file the size of `cities1000`: the towns import in 10 seconds and their 1.3 million
other names in about 100 seconds. Together they take about 0.55 GB, indexes included.

## Reading a place

`argus/intel/gazetteer.py` reads "town, region, country" from the right:

| Written | Read as |
|---|---|
| `Akron, Ohio` / `Akron, OH` | Akron in the US state OH |
| `Munich, Germany` / `München, Deutschland` | Munich (München) in DE |
| `Atlanta, Georgia` | the US state first, then the country Georgia |
| `Berlin, DE` | Delaware first, then Germany |
| `London, Ontario` | London in the region Ontario |

When one part could be two things (Georgia, DE, CA, IN), both readings are kept, the US state first. With
GeoNames loaded, Argus looks the town up by its own name and by its other names. It then takes the first reading
that has such a town, and the biggest town where several fit:
- "Tbilisi, Georgia" finds no Tbilisi in the US state, so it reads the country;
- "Atlanta, Georgia" stays in the US.

A region GeoNames doesn't know by that name ("Bayern" rather than "Bavaria") is dropped, and the country or the
town's size decides.

A place is **certain** in two cases:
- the region or country given leaves one town;
- no region or country is given, but one town of that name is ten times the size of the next ("Akron" alone is
  Akron, Ohio).

"Springfield" alone is not certain: there are several of a size. Only certain places are used to match records.

## Where it is used

- **The person search.** Each record found with a location of the form "town, region or country" is given the place
  it resolves to, kept as `facts.place` with the GeoNames id, label and position. Two records from independent
  sources now back each other up when they name the same GeoNames place, whatever the language. Records without a
  place (found before GeoNames was loaded, or with GeoNames off) compare as written, as before.
- **The case map.** "Find on map" places a town ("Akron, Ohio") from the GeoNames copy, so nothing is sent to the
  outside geocoder. The audit log records the route as "none (local gazetteer)". A street address still goes to the
  geocoder, through the case's route. With GeoNames loaded, the button shows even when the geocoder is switched off.
- **API v2.** `GET /api/v2/places?q=München, Bayern` returns the reading: town, region, country, the GeoNames
  place, its position, other places of that name, and the credit. It is answered on the server.

## Credit

Data from GeoNames carries the credit "GeoNames (geonames.org), CC BY 4.0" in three places:
- each resolved place (`facts.place.credit`, and the API's `credit`);
- the attributes of a map point placed from it;
- the owner console's register list (Data sources → Register copies), which shows the licence.

## Lookups saved

Each resolution is counted in `argus_register_lookups_total{register="geonames"}`:
- `answered_by="local"` when the copy answered;
- `answered_by="none"` when it had no such town.

Each "local" answer on the case map is one geocoder request not made. A resolved place is cached in memory (4,096
places). Resolving through another-language name took 7 ms on the benchmark's PostgreSQL.

## Files

- `argus/intel/gazetteer.py`: built-in names, `readings`, `resolve`, `tag`, `same_place`.
- `argus/collect/registers.py`: `parse_geonames`, `parse_geonames_names`, `FOLDER_ONLY` (never downloaded),
  `ARGUS_GEONAMES_FILES`.
- `argus/intel/subjects.py`: `record_reasons` compares towns with `same_place`.
- `argus/api/subject_routes.py`: tags found records' places.
- `argus/api/map_routes.py`: "Find on map" from the gazetteer.
- `argus/api/v2.py`: `GET /api/v2/places`.
- Helm: `registers.geonamesFiles`.
- Tests: `tests/test_gazetteer.py`.
