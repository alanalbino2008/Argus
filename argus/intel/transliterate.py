# ruff: noqa: RUF001, RUF002 - Cyrillic, Greek and Arabic letters are this module's data
"""Names in other scripts and spellings: the same person as their own language writes them.

A Russian director appears on a Russian register as **Дмитрий Иванов**, in a passport as **Dmitrii Ivanov**,
in an English newspaper as **Dmitry Ivanov** and on an old website as **Dmitri Ivanoff**. A search for one
spelling misses the others. This module gives a name's variants, each with how it was made and how sure it is:

* **From another script to Latin** (``to_latin``): Russian, Ukrainian and Belarusian (Cyrillic) and Greek, in
  each system in use: passports (ICAO 9303), BGN/PCGN (maps, the UK and US governments), the official
  Ukrainian system (2010), ELOT 743 (Greece), and the plain English spelling newspapers use. Writing a
  script out in Latin letters is mechanical, so these variants are **standard**.
* **From Latin to the person's own script** (``to_native``): going back is ambiguous (``i`` could be и or й,
  ``e`` е or э), so Argus uses the native form of **common given names** (Дмитрий, Олександр, محمد) and
  spells out a **surname** in Cyrillic only when it has a typical Russian or Ukrainian ending (-ov, -enko,
  -sky...; not Polish -ski or a w). Arabic is written only when every part of the name is a common name
  (Mohammed Al-Rashid). These variants are **likely**: check them. A Greek surname is not spelled back
  into Greek (the accent and the vowels can't be worked out), so no Greek is guessed.
* **Other Latin spellings**: the spelling families of common given names (Mohammed, Muhammad, Mohamed...;
  Sergey, Sergei, Serhiy...), the name without accents (José → Jose) and with German umlauts written out
  (Müller → Mueller), old surname spellings (-off for -ov), and the other order for names whose family name
  is written first (Wang Wei, Wei Wang; Nguyen Van An). These are **possible**: more people may share them.

Chinese, Japanese and Korean characters, and Arabic surnames, can't be worked out from a Latin spelling, so
no characters are guessed for them; given names in Arabic come from the list of common names.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

from argus.intel.name_data import FULL_NAMES, NICKNAMES

# ---------------------------------------------------------------- scripts
_RANGES = {"cyrillic": (0x0400, 0x052F), "greek": (0x0370, 0x03FF), "arabic": (0x0600, 0x06FF),
           "hebrew": (0x0590, 0x05FF), "cjk": (0x3040, 0x9FFF), "hangul": (0xAC00, 0xD7AF)}  # fmt: skip


def script_of(text: str) -> str:
    """The script most of the letters are in: latin, cyrillic, greek, arabic, hebrew, cjk, hangul (or "")."""
    counts: dict[str, int] = {}
    for ch in text:
        if not ch.isalpha():
            continue
        code = ord(ch)
        name = next((s for s, (lo, hi) in _RANGES.items() if lo <= code <= hi), "latin" if code < 0x0250 else "other")
        counts[name] = counts.get(name, 0) + 1
    return max(counts, key=lambda k: counts[k]) if counts else ""


# ---------------------------------------------------------------- Cyrillic and Greek to Latin
_RU_COMMON = {"а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh", "з": "z", "и": "i",
              "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t",
              "у": "u", "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y",
              "ь": "", "э": "e", "ю": "yu", "я": "ya", "і": "i", "ї": "yi", "є": "ye", "ґ": "g", "ў": "u"}  # fmt: skip
SYSTEMS: dict[str, dict[str, str]] = {
    # Russian passports since 2014 (ICAO Doc 9303)
    "passport": {**_RU_COMMON, "й": "i", "х": "kh", "ц": "ts", "ъ": "ie", "ю": "iu", "я": "ia", "ы": "y"},
    # BGN/PCGN (UK and US governments, maps)
    "bgn": {**_RU_COMMON, "ё": "yo"},
    # The plain English spelling (newspapers): BGN/PCGN, with "-iy"/"-yy" endings written "-y"
    "english": dict(_RU_COMMON),
    # Ukrainian, the official 2010 system (Г is "h")
    "ukrainian": {
        **_RU_COMMON,
        "г": "h",
        "и": "y",
        "і": "i",
        "ї": "i",
        "й": "i",
        "є": "ie",
        "ю": "iu",
        "я": "ia",
        "щ": "shch",
        "х": "kh",
    },
}
SYSTEM_LABELS = {"passport": "passport spelling (ICAO)", "bgn": "BGN/PCGN spelling", "english": "usual English spelling",
                 "ukrainian": "official Ukrainian spelling", "elot": "Greek ELOT 743 spelling"}  # fmt: skip
_UK_FIRST = {"є": "ye", "ї": "yi", "й": "y", "ю": "yu", "я": "ya"}  # at the start of a word (Ukrainian system)
_VOWELS_CY = set("аеёиоуыэюяіїєъь")

_GREEK = [("ου", "ou"), ("αι", "ai"), ("ει", "ei"), ("οι", "oi"), ("αυ", "av"), ("ευ", "ev"), ("μπ", "b"), ("ντ", "d"),
          ("γγ", "ng"), ("γκ", "g"), ("θ", "th"), ("χ", "ch"), ("ψ", "ps"), ("ξ", "x"), ("α", "a"), ("β", "v"),
          ("γ", "g"), ("δ", "d"), ("ε", "e"), ("ζ", "z"), ("η", "i"), ("ι", "i"), ("κ", "k"), ("λ", "l"), ("μ", "m"),
          ("ν", "n"), ("ο", "o"), ("π", "p"), ("ρ", "r"), ("σ", "s"), ("ς", "s"), ("τ", "t"), ("υ", "y"),
          ("φ", "f"), ("ω", "o")]  # fmt: skip


def _strip_marks(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", text) if not unicodedata.combining(c))


def _cyrillic_word(word: str, system: str) -> str:
    table = SYSTEMS[system]
    lower = word.lower()
    out = []
    for i, ch in enumerate(lower):
        prev = lower[i - 1] if i else ""
        if system == "ukrainian" and i == 0 and ch in _UK_FIRST:
            out.append(_UK_FIRST[ch])
        elif system == "bgn" and ch == "е" and (i == 0 or prev in _VOWELS_CY):
            out.append("ye")
        elif system == "ukrainian" and ch == "г" and prev == "з":
            out.append("gh")  # зг: "zgh", so it is not read as ж
        else:
            out.append(table.get(ch, ch))
    latin = "".join(out)
    if system == "english":
        latin = re.sub(r"(?:iy|yy|ii)$", "y", latin)  # Дмитрий: Dmitry; Достоевский: Dostoevsky
    return latin


def _greek_word(word: str) -> str:
    text = _strip_marks(word.lower())
    out = []
    i = 0
    while i < len(text):
        for g, latin in _GREEK:
            if text.startswith(g, i):
                out.append(latin)
                i += len(g)
                break
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _title(word: str) -> str:
    return "-".join(p[:1].upper() + p[1:] for p in word.split("-"))


def to_latin(name: str) -> dict[str, str]:
    """A Cyrillic or Greek name in Latin letters, by system: ``{"passport": "Dmitrii Ivanov", ...}``."""
    words = name.split()
    script = script_of(name)
    if script == "greek":
        return {"elot": " ".join(_title(_greek_word(w)) for w in words)}
    if script != "cyrillic":
        return {}
    ukrainian = bool(re.search(r"[іїєґ]", name.lower()))
    systems = ["ukrainian", "passport"] if ukrainian else ["english", "bgn", "passport"]
    return {s: " ".join(_title(_cyrillic_word(w, s)) for w in words) for s in systems}


# ---------------------------------------------------------------- common given names, in their own scripts
# Latin spellings (lower case, any of them) -> (language, the native form)
GIVEN: dict[str, tuple[str, str]] = {}
for _native, _lang, _spellings in [
    ("Дмитрий", "Russian", "dmitry dmitri dmitriy dmitrii"), ("Александр", "Russian", "aleksandr alexander alexandr aleksander"),
    ("Сергей", "Russian", "sergey sergei sergej"), ("Андрей", "Russian", "andrey andrei andrej"),
    ("Алексей", "Russian", "alexey alexei aleksei aleksey"), ("Михаил", "Russian", "mikhail mikhael"),
    ("Николай", "Russian", "nikolai nikolay nicolai"), ("Владимир", "Russian", "vladimir wladimir"),
    ("Евгений", "Russian", "yevgeny evgeny evgeniy yevgeniy evgenii"), ("Юрий", "Russian", "yuri yury yuriy iurii"),
    ("Иван", "Russian", "ivan"), ("Игорь", "Russian", "igor"), ("Олег", "Russian", "oleg"), ("Павел", "Russian", "pavel"),
    ("Максим", "Russian", "maksim maxim"), ("Артём", "Russian", "artem artyom artiom"), ("Виктор", "Russian", "viktor victor"),
    ("Роман", "Russian", "roman"), ("Антон", "Russian", "anton"), ("Денис", "Russian", "denis"),
    ("Кирилл", "Russian", "kirill kiril"), ("Илья", "Russian", "ilya ilia"), ("Константин", "Russian", "konstantin"),
    ("Борис", "Russian", "boris"), ("Григорий", "Russian", "grigory grigoriy grigorii"), ("Пётр", "Russian", "pyotr petr"),
    ("Анна", "Russian", "anna"), ("Мария", "Russian", "maria mariya"), ("Елена", "Russian", "elena yelena"),
    ("Ольга", "Russian", "olga"), ("Наталья", "Russian", "natalya natalia nataliya natalja"),
    ("Екатерина", "Russian", "ekaterina yekaterina"), ("Татьяна", "Russian", "tatyana tatiana tatjana"),
    ("Ирина", "Russian", "irina"), ("Светлана", "Russian", "svetlana"), ("Юлия", "Russian", "yulia yuliya julia iuliia"),
    ("Анастасия", "Russian", "anastasia anastasiya"), ("Ксения", "Russian", "ksenia kseniya xenia"),
    ("Олександр", "Ukrainian", "oleksandr olexandr"), ("Сергій", "Ukrainian", "serhiy serhii sergiy"),
    ("Андрій", "Ukrainian", "andriy andrii"), ("Олексій", "Ukrainian", "oleksiy oleksii"),
    ("Микола", "Ukrainian", "mykola"), ("Володимир", "Ukrainian", "volodymyr"), ("Юрій", "Ukrainian", "yurii yuriy"),
    ("Олена", "Ukrainian", "olena"), ("Ольга", "Ukrainian", "olha"), ("Тетяна", "Ukrainian", "tetiana tetyana"),
    ("Наталія", "Ukrainian", "nataliia"), ("Богдан", "Ukrainian", "bohdan"), ("Тарас", "Ukrainian", "taras"),
    ("Γιώργος", "Greek", "giorgos georgios yiorgos"), ("Δημήτρης", "Greek", "dimitris dimitrios"),
    ("Νίκος", "Greek", "nikos nikolaos"), ("Κώστας", "Greek", "kostas konstantinos"),
    ("Γιάννης", "Greek", "giannis yiannis ioannis"), ("Μαρία", "Greek", "maria"), ("Ελένη", "Greek", "eleni"),
    ("Παναγιώτης", "Greek", "panagiotis panayiotis"), ("Χρήστος", "Greek", "christos"), ("Σοφία", "Greek", "sofia"),
    ("محمد", "Arabic", "mohammed muhammad mohamed mohammad muhammed mohamad mohammod"),
    ("أحمد", "Arabic", "ahmed ahmad"), ("علي", "Arabic", "ali"), ("عمر", "Arabic", "omar umar"),
    ("حسن", "Arabic", "hassan hasan"), ("حسين", "Arabic", "hussein hussain husain hossein"),
    ("خالد", "Arabic", "khalid khaled"), ("عبد الله", "Arabic", "abdullah abdallah abdulla"),
    ("محمود", "Arabic", "mahmoud mahmud mahmood"), ("مصطفى", "Arabic", "mustafa mostafa moustafa"),
    ("إبراهيم", "Arabic", "ibrahim ebrahim"), ("يوسف", "Arabic", "youssef yusuf yousef yousif"),
    ("فاطمة", "Arabic", "fatima fatimah fatma"), ("عائشة", "Arabic", "aisha aysha ayesha"),
    ("مريم", "Arabic", "mariam maryam"), ("ليلى", "Arabic", "layla leila laila"), ("نور", "Arabic", "nour noor nur"),
    ("طارق", "Arabic", "tariq tarek tarik"), ("سمير", "Arabic", "samir sameer"), ("كريم", "Arabic", "karim kareem"),
    ("رشيد", "Arabic", "rashid rachid rasheed"), ("سعيد", "Arabic", "said saeed saeid"), ("حمزة", "Arabic", "hamza hamzah"),
    ("زينب", "Arabic", "zainab zaynab zeinab"), ("ياسمين", "Arabic", "yasmin yasmine jasmin"),
]:  # fmt: skip
    for _s in _spellings.split():
        GIVEN.setdefault(_s, (_lang, _native))

# Latin spelling families: each spelling -> the others
_FAMILIES = [
    "mohammed muhammad mohamed mohammad muhammed mohamad", "ahmed ahmad ahmet", "hussein hussain husain hossein huseyin",
    "youssef yusuf yousef yousif", "mustafa mostafa moustafa", "khalid khaled", "omar umar", "hassan hasan",
    "abdullah abdallah", "fatima fatimah fatma", "aisha ayesha aysha",
    "dmitry dmitri dmitriy dmitrii", "aleksandr alexander alexandr oleksandr", "sergey sergei serhiy serhii",
    "andrey andrei andriy andrii", "alexey alexei aleksei oleksiy oleksii", "nikolai nikolay mykola",
    "vladimir volodymyr", "yevgeny evgeny evgeniy yevgeniy", "yuri yury yuriy yurii iurii", "olga olha",
    "natalya natalia nataliya nataliia", "tatyana tatiana tetiana", "elena yelena olena", "yulia yuliya julia iuliia",
    "ekaterina yekaterina", "anastasia anastasiya", "maksim maxim", "artem artyom",
    "giorgos georgios yiorgos", "giannis yiannis ioannis", "dimitris dimitrios", "panagiotis panayiotis",
]  # fmt: skip
FAMILY = {s: [o for o in group.split() if o != s] for group in _FAMILIES for s in group.split()}

FAMILY_NAME_FIRST = {"wang", "li", "zhang", "liu", "chen", "yang", "huang", "zhao", "wu", "zhou", "xu", "sun", "ma", "zhu", "hu", "guo", "he", "lin", "gao", "luo", "zheng", "liang", "xie", "tang", "kim", "lee", "park", "choi", "jung", "kang", "cho", "yoon", "jang", "lim", "han", "shin", "nguyen", "tran", "le", "pham", "hoang", "huynh", "phan", "vu", "vo", "dang", "bui", "do", "ngo", "duong", "ly", "sato", "suzuki", "takahashi", "tanaka", "watanabe", "ito", "yamamoto", "nakamura", "kobayashi", "kato"}  # fmt: skip
SLAVIC_SURNAME = re.compile(r"(ov|ova|ev|eva|yev|yeva|in|ina|sky|skiy|skii|ski|skaya|skaia|enko|chuk|uk|yuk|ich|vich|"
                            r"ovich|evich|ovna|evna|chenko|ko|nyk|niak)$")  # fmt: skip

# Latin to Cyrillic, for a surname (longest first)
_TO_CYR = [("shch", "щ"), ("skiy", "ский"), ("skii", "ский"), ("sky", "ский"), ("skaya", "ская"), ("skaia", "ская"),
           ("zh", "ж"), ("kh", "х"), ("ts", "ц"), ("ch", "ч"), ("sh", "ш"), ("yu", "ю"), ("iu", "ю"), ("ya", "я"),
           ("ia", "ия"), ("yo", "ё"), ("ye", "е"), ("a", "а"), ("b", "б"), ("v", "в"), ("w", "в"), ("g", "г"),
           ("h", "х"), ("d", "д"), ("e", "е"), ("z", "з"), ("i", "и"), ("j", "й"), ("k", "к"), ("l", "л"), ("m", "м"),
           ("n", "н"), ("o", "о"), ("p", "п"), ("r", "р"), ("s", "с"), ("t", "т"), ("u", "у"), ("f", "ф"),
           ("c", "к"), ("x", "кс"), ("y", "ы"), ("q", "к")]  # fmt: skip


def _cyrillic_surname(word: str) -> str:
    text = word.lower()
    out = []
    i = 0
    while i < len(text):
        if text[i] == "e" and i == 0:
            out.append("э")  # Eduardov: Э at the start
            i += 1
            continue
        if text[i] == "y" and i + 1 == len(text) and out and out[-1] in "аеиоуыэюя":
            out.append("й")
            i += 1
            continue
        for latin, cyr in _TO_CYR:
            if text.startswith(latin, i):
                out.append(cyr)
                i += len(latin)
                break
        else:
            out.append(text[i])
            i += 1
    return "".join(out).capitalize()


def to_native(name: str) -> list[dict[str, str]]:
    """A Latin name in the person's own script, where that can be worked out: ``[{value, language, how}]``."""
    words = name.split()
    if script_of(name) != "latin" or not 2 <= len(words) <= 4:
        return []
    lowered = [_strip_marks(w).lower().strip(".,") for w in words]
    given = GIVEN.get(lowered[0])
    if not given:
        return []
    language, native = given
    rest = lowered[1:]
    out: list[dict[str, str]] = []
    if (
        language in ("Russian", "Ukrainian")
        and SLAVIC_SURNAME.search(rest[-1])
        and not re.search(r"[wqx]|ski$", rest[-1])
    ):
        middle = [GIVEN[w][1] for w in rest[:-1] if w in GIVEN]
        if len(middle) == len(rest) - 1:
            value = " ".join([native, *middle, _cyrillic_surname(rest[-1])])
            out.append({"value": value, "language": language,
                        "how": f"{language} in Cyrillic: the usual form of {words[0]}, the surname spelled out"})  # fmt: skip
    elif language == "Arabic":
        parts = [native]
        for w in rest:
            stem = re.sub(r"^(al|el)-?", "", w)
            if stem in GIVEN and GIVEN[stem][0] == "Arabic":
                parts.append(("ال" if stem != w else "") + GIVEN[stem][1])
            else:
                return []  # a surname not on the list: no guessing its Arabic letters
        out.append(
            {"value": " ".join(parts), "language": "Arabic", "how": "Arabic: the usual written form of each name"}
        )
    return out


# ---------------------------------------------------------------- the variants of a name
def _latin_spellings(name: str) -> list[dict[str, str]]:
    words = name.split()
    out: list[dict[str, str]] = []
    plain = _strip_marks(name.replace("ß", "ss").replace("ł", "l").replace("Ł", "L").replace("ı", "i"))
    if plain != name:
        out.append({"value": plain, "how": "without accents (how many forms and sites store it)"})
    umlauts = {"ä": "ae", "ö": "oe", "ü": "ue", "Ä": "Ae", "Ö": "Oe", "Ü": "Ue", "ß": "ss"}
    if any(c in name for c in umlauts):
        out.append({"value": "".join(umlauts.get(c, c) for c in name), "how": "German umlauts written out"})
    first = _strip_marks(words[0]).lower()
    out.extend({"value": " ".join([_title(other), *words[1:]]), "how": f"another spelling of {words[0]}"}
               for other in FAMILY.get(first, []))  # fmt: skip
    if len(words) >= 2:  # nicknames (1.220.0): Robert Smith is often Bob Smith, and Pepe García is José García
        for other in sorted(NICKNAMES.get(first, ()))[:4]:
            how = (f"{words[0]} is short for {_title(other)}" if other in FULL_NAMES
                   else f"{_title(other)} is a nickname for {words[0]}")  # fmt: skip
            out.append({"value": " ".join([_title(other), *words[1:]]), "how": how, "kind": "nickname"})
    last = _strip_marks(words[-1]).lower()
    if len(words) >= 2 and re.search(r"[^aeiou]ov$|[^aeiou]ev$", last):
        out.append({"value": " ".join([*words[:-1], words[-1][:-1] + "ff"]),
                    "how": f"the old spelling of {words[-1]} (-off)"})  # fmt: skip
    if len(words) >= 2 and re.search(r"(sky|ski|skiy|skii)$", last):
        stem = re.sub(r"(sky|ski|skiy|skii)$", "", words[-1])
        current = re.search(r"(sky|ski|skiy|skii)$", last)
        out.extend({"value": " ".join([*words[:-1], stem + ending]), "how": f"another spelling of {words[-1]}"}
                   for ending in ("sky", "ski", "skiy", "skii") if current and ending != current.group(1))  # fmt: skip
    if len(words) == 2 and (first in FAMILY_NAME_FIRST or last in FAMILY_NAME_FIRST):
        out.append({"value": f"{words[1]} {words[0]}", "how": "the other order (the family name is written first in "
                                                              "Chinese, Korean, Vietnamese and Japanese)"})  # fmt: skip
    return out


def variants(name: str) -> list[dict[str, Any]]:
    """Every variant of a name, each with ``value``, ``kind`` (script/native/spelling), ``how`` and ``confidence``."""
    name = " ".join(str(name or "").split())
    out: list[dict[str, Any]] = []
    out.extend({"value": value, "kind": "script", "how": f"in Latin letters, {SYSTEM_LABELS[system]}",
                "confidence": "standard"} for system, value in to_latin(name).items())  # fmt: skip
    out.extend({"value": v["value"], "kind": "native", "how": v["how"], "confidence": "likely",
                "language": v["language"]} for v in to_native(name))  # fmt: skip
    if script_of(name) == "latin":
        out += [{"kind": "spelling", **v, "confidence": "possible"} for v in _latin_spellings(name)]
    seen = {name.casefold()}
    unique = []
    for v in out:
        if v["value"].casefold() not in seen:
            seen.add(v["value"].casefold())
            unique.append(v)
    return unique[:20]


def latin_forms(name: str) -> list[str]:
    """The name as it is, and in Latin letters by every system (for comparing names across scripts)."""
    return [name, *dict.fromkeys(to_latin(name).values())]
