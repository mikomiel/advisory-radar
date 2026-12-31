"""Whether an advisory says in words that a flaw is exploited.

A false critical costs trust, so this is a short list of complete sentences: "<this flaw> <is exploited>", and nothing
else in the sentence. A real statement in other words is missed; KEV and SSVC still catch it later.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

#: The start of an item's text, and of a CVE description, that is read. Every pattern below is bounded too.
ITEM_CHARS = 800
RECORD_CHARS = 4096

_CVE = r"CVE-\d{4}-\d{4,19}"
_FLAW = (
    rf"(?:{_CVE}(?:(?:, and |, | and ){_CVE}){{0,9}}"
    rf"|(?:this|the) (?:vulnerability|flaw|issue|bug|defect)(?: \({_CVE}\))?)"
)
_WHERE = r"(?: in the wild| as a zero[- ]day| in (?:limited,? )?(?:targeted )?attacks)"
_MONTH = r"(?:January|February|March|April|May|June|July|August|September|October|November|December)"
_YEAR = r"(?:19|20)\d\d"
_WHEN = rf"(?: (?:in|since(?: at least)?) (?:{_MONTH} )?{_YEAR}| at the time of (?:disclosure|publication))"
_IS = r"(?:is|are|was|were|has been|have been)(?: (?:now|currently|already))?(?: being)?"
_IS_EXPLOITED = (
    rf"(?:{_IS} (?:known to be )?(?:actively exploited{_WHERE}{{0,2}}|exploited{_WHERE}{{1,2}})"
    rf"|{_IS} (?:known to be exploited|under active (?:exploitation|attack))){_WHEN}?"
)
#: One capitalised word, so "If Foo is aware" is no name. A second one is allowed from a list only.
_NAME = (
    r"(?-i:(?!(?i:no|nor|not|none|noone|nobody|nothing|neither)\b)"
    r"[A-Z][\w-]{1,30}(?: (?:PSIRT|Networks|Security|Project))?)"
)
_AWARE = rf"(?:We are|{_NAME} is) aware that "
_EXPLOITED = re.compile(
    rf"(?:Note: )?(?:(?:{_AWARE})?{_FLAW} {_IS_EXPLOITED}"
    rf"|{_AWARE}(?:an )?exploits? for {_FLAW} exists? in the wild)[.!]",
    re.IGNORECASE,
)
#: The closing words of a CVE record, and the words that can turn the sentence around.
_CLOSING = re.compile(rf", (as exploited in the wild in {_MONTH} {_YEAR}\.)$")
_TURNED = re.compile(r"\b(?:not?|cannot|never|unrelated)\b|n['\u2019]t\b", re.IGNORECASE)
#: Any other full stop can be an abbreviation or a version, so the words before it stay in the sentence. A new line
#: is a start too, but not one that can be the rest of a wrapped sentence.
_END = re.compile(
    rf"(?:(?<!\S)(?:(?!(?:etc|resp|approx|corp|dept|misc|ver|incl)\.)(?:[a-z]+-)*[a-z]{{3,}}|{_YEAR}|{_CVE})|\))[.!]\s(?=[^a-z])|\n(?=[A-Z])(?!CVE-)"
)


def _sentences(text: str, limit: int) -> list[str]:
    """The sentences in the first ``limit`` characters, without the last one when the text is longer."""
    lines = (" ".join(line.split()) for line in text[:limit].splitlines())
    read = "\n".join(filter(None, lines))
    ends = [0, *(match.end() for match in _END.finditer(read)), len(read)]
    found = [" ".join(read[start:end].split()) for start, end in zip(ends, ends[1:], strict=False)]
    return found[:-1] if len(text) > limit else found


def _ids(text: str) -> set[str]:
    return {cve.upper() for cve in re.findall(_CVE, text, re.IGNORECASE)}


def _exploited(sentences: Iterable[str], named: set[str]) -> dict[str, str]:
    """The sentence that states exploitation, by CVE. One without an id counts only when ``named`` is one CVE."""
    found: dict[str, str] = {}
    for sentence in filter(_EXPLOITED.fullmatch, sentences):
        for cve in _ids(sentence) or (named if len(named) == 1 else ()):
            found.setdefault(cve, sentence)
    return found


def in_item(title: str, text: str, about: Iterable[str]) -> dict[str, str]:
    """What a vendor's item says is exploited. ``about`` has every flaw it names. A title needs no full stop."""
    titled = _sentences(title if title.endswith((".", "!")) else f"{title}.", ITEM_CHARS)
    return _exploited([*titled, *_sentences(text, ITEM_CHARS)], {*about, *_ids(title), *_ids(text)})


def in_record(text: str, cve: str) -> str | None:
    """The words in the description of the record of ``cve`` that say it is exploited."""
    sentences = _sentences(text, RECORD_CHARS)
    if words := _exploited(sentences, {cve, *_ids(text)}).get(cve):
        return words
    left = text.lower().count("exploit")
    for sentence in sentences:
        left -= sentence.lower().count("exploit")
        closing = _CLOSING.search(sentence)
        if closing and not left and _ids(sentence) <= {cve} and not _TURNED.search(sentence):
            return closing[1]
    return None
