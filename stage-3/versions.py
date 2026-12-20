import re


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"{NUMBER}\.{NUMBER}\.{NUMBER}"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(TRIPLE)
WREN = re.compile(rf"({TRIPLE})(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?")
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
CRANE_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
HERON_SUFFIX = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
CRANE_SPECIAL = {"~": 0, ".": 130, "+": 131}
CRANE_END = ((1,), 0)


def in_range(bounds, order):
    start, end = bounds
    return (start is None or start <= order) and (end is None or order < end)


def numeric_parts(text):
    return tuple(map(int, text.split(".")))


def wren_identifier(text):
    if not text.isdigit():
        return 0, text
    if not re.fullmatch(NUMBER, text):
        raise ValueError("Invalid numeric pre-release identifier")
    return 1, int(text)


def crane_part(text):
    runs = []
    for alpha, digits in CRANE_RUNS.findall(text):
        if not alpha and not digits:
            break
        if len(digits) > 9:
            raise ValueError("A crane digit run exceeds nine digits")
        encoded = tuple(CRANE_SPECIAL.get(char, ord(char)) for char in alpha) + (1,)
        runs.append((encoded, int(digits or 0)))
    while runs and runs[-1] == CRANE_END:
        runs.pop()
    # Missing digit runs are zero. The end of a non-digit run sorts after a tilde.
    return tuple(runs) + (CRANE_END,)


def version(ecosystem, text):
    if type(text) is not str or len(text) > 64:
        raise ValueError("Invalid version")
    if ecosystem == "plain" and PLAIN.fullmatch(text):
        return numeric_parts(text)
    if ecosystem == "wren":
        found = WREN.fullmatch(text)
        if found:
            release, pre = found.groups()
            identifiers = () if pre is None else tuple(wren_identifier(item) for item in pre.split("."))
            return numeric_parts(release), pre is None, identifiers
    if ecosystem == "heron":
        found = HERON.fullmatch(text)
        if found:
            epoch, release, suffix, number = found.groups()
            parts = numeric_parts(release)
            return int(epoch or 0), parts + (0,) * (5 - len(parts)), HERON_SUFFIX[suffix], int(number or 0)
    if ecosystem == "crane":
        found = CRANE.fullmatch(text)
        if found:
            epoch, upstream, revision = found.groups()
            return int(epoch or 0), crane_part(upstream), crane_part(revision or "0")
    raise ValueError("Invalid version")
