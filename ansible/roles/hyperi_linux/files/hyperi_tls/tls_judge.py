# Source: edge-integration-linux, ansible/roles/hyperi_linux.
"""Judge what a reader found against a reporting profile, and give the records.

The judge takes facts, a profile, the time and the last state. It reads no file
and runs nothing. The contract is shared/compliance/README.md, and the cases folder
beside it holds its tests. Standard library only, for Python 3.6 and later.
"""

import datetime
import hashlib
import json
import re

AXES = ("versions", "ciphers", "groups", "signatures", "certificates")
UTC = datetime.timezone.utc

PASS, WARN, UNKNOWN, FAIL, OTHER = "pass", "warn", "unknown", "fail", "other"
STATUS = {
    UNKNOWN: (0, "Unknown"),
    PASS: (1, "Pass"),
    WARN: (2, "Warning"),
    FAIL: (3, "Fail"),
    OTHER: (99, "Other"),
}
# The summary takes the last of these any check has.
WORSE = (OTHER, PASS, WARN, UNKNOWN, FAIL)
COUNTED = (
    (PASS, "passed"),
    (WARN, "warned"),
    (FAIL, "failed"),
    (UNKNOWN, "unreadable"),
    (OTHER, "not_in_use"),
)
SEVERITY = {"low": 2, "medium": 3, "high": 4, "critical": 5}
UNREADABLE = {
    "permission_denied": "the reader has no permission",
    "not_found": "its settings were not found",
    "timeout": "reading it took too long",
    "too_large": "its settings are over the size limit",
    "not_set": "it is not set, and this version's default is not known",
    "untrusted": "an account that is not an administrator can change its settings",
    "error": "its settings could not be read",
}
SAYS = {
    PASS: "{target}, {title}: meets {against}",
    WARN: "{target}, {title}: meets {against} for now ({detail})",
    FAIL: "{target}, {title}: does not meet {against} ({detail})",
    UNKNOWN: "{target}, {title}: could not be checked ({detail})",
    OTHER: "{target}, {title}: does not apply ({detail})",
}
FULL_EVERY = datetime.timedelta(hours=24)
MAX_NAME, MAX_VALUE, MAX_DETAIL, MAX_TEXT = 64, 256, 500, 800
# A list inside a detail, which leaves room for the words around it.
MAX_PART = 150
MAX_VALUES = 512
VERSION = re.compile(r"[0-9]{1,9}(\.[0-9]{1,9}){0,7}\Z")
STAMP = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]+)?"
    r"(?:Z|([+-])([0-9]{2}):([0-9]{2}))\Z"
)
# What a config setting can say without being on the check's list and still be shown.
PLAIN_WORDS = {
    "yes",
    "no",
    "on",
    "off",
    "true",
    "false",
    "enabled",
    "disabled",
    "none",
}
NOT_SHOWN = "a value not shown"
# What a service's own default can say that is a list of suites and not one.
KEYWORDS = ("DEFAULT", "HIGH", "MEDIUM")
# The versions a live test asks for one by one, so one it lacks was refused.
ASKED = ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")


class ProfileError(ValueError):
    """A profile that can't be used, with the reason."""

    code = "profile_error"


class ChecksError(ValueError):
    """A site's check file that can't be used, with the reason."""

    code = "checks_error"


# --- The part of JSON Schema the contract uses -------------------------------

_KNOWN = {
    "$defs",
    "$ref",
    "$schema",
    "additionalProperties",
    "anyOf",
    "const",
    "default",
    "description",
    "enum",
    "format",
    "items",
    "maxItems",
    "maxProperties",
    "maximum",
    "minItems",
    "minProperties",
    "minimum",
    "not",
    "oneOf",
    "pattern",
    "properties",
    "propertyNames",
    "required",
    "title",
    "type",
}
_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
}


def _same(left, right):
    return left == right and isinstance(left, bool) == isinstance(right, bool)


def _string_mistakes(value, rule, path):
    pattern = rule.get("pattern")
    # Python's $ also matches before a last newline, which JSON Schema's does not.
    if pattern and (not re.search(pattern, value) or value.endswith("\n")):
        yield path
    if rule.get("format") == "date":
        try:
            parse_day(value)
        except ValueError:
            yield path


def _array_mistakes(value, rule, root, path):
    if not rule.get("minItems", 0) <= len(value) <= rule.get("maxItems", len(value)):
        yield path
    for i, item in enumerate(value):
        yield from mistakes(item, rule.get("items", {}), root, (*path, i))


def _object_mistakes(value, rule, root, path):
    most = rule.get("maxProperties", len(value))
    if not rule.get("minProperties", 0) <= len(value) <= most:
        yield path
    if any(key not in value for key in rule.get("required", ())):
        yield path
    known = rule.get("properties", {})
    others = rule.get("additionalProperties", True)
    for key, item in value.items():
        if "propertyNames" in rule:
            yield from mistakes(key, rule["propertyNames"], root, path)
        if key in known:
            yield from mistakes(item, known[key], root, (*path, key))
        elif others is False:
            yield path
        elif others is not True:
            yield from mistakes(item, others, root, (*path, key))


def mistakes(value, rule, root, path=()):
    """Check a value against a schema that uses the keywords in _KNOWN alone.

    Args:
        value: What to check.
        rule: The schema, or the part of it for this value.
        root: The whole schema, where a $ref looks.
        path: The keys and indexes that lead to value.

    Yields:
        The path to each part that breaks the schema.

    Raises:
        NotImplementedError: The schema has a keyword this does not know.
    """
    unknown = set(rule) - _KNOWN
    if unknown:
        raise NotImplementedError("schema keywords: " + ", ".join(sorted(unknown)))
    if "$ref" in rule:
        under = root["$defs"][rule["$ref"].rsplit("/", 1)[1]]
        yield from mistakes(value, under, root, path)
    if "type" in rule and not _TYPES[rule["type"]](value):
        yield path
    if "const" in rule and not _same(value, rule["const"]):
        yield path
    if "enum" in rule and not any(_same(value, option) for option in rule["enum"]):
        yield path
    if "not" in rule and fits(value, rule["not"], root):
        yield path
    if "anyOf" in rule and not any(fits(value, r, root) for r in rule["anyOf"]):
        yield path
    if "oneOf" in rule and sum(fits(value, r, root) for r in rule["oneOf"]) != 1:
        yield path
    if _TYPES["integer"](value):
        if not rule.get("minimum", value) <= value <= rule.get("maximum", value):
            yield path
    elif isinstance(value, str):
        yield from _string_mistakes(value, rule, path)
    elif isinstance(value, list):
        yield from _array_mistakes(value, rule, root, path)
    elif isinstance(value, dict):
        yield from _object_mistakes(value, rule, root, path)


def fits(value, rule, root):
    """Return whether a value has no mistake against a schema."""
    return next(mistakes(value, rule, root), None) is None


# --- Text and dates -----------------------------------------------------------


def parse_day(text):
    """Return a date from YYYY-MM-DD."""
    return datetime.datetime.strptime(text, "%Y-%m-%d").date()


def parse_time(text):
    """Return a UTC time from an RFC 3339 stamp, to the second."""
    m = STAMP.match(text)
    if not m:
        raise ValueError("not an RFC 3339 time")
    at = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    if m.group(2):
        offset = datetime.timedelta(hours=int(m.group(3)), minutes=int(m.group(4)))
        at = at - offset if m.group(2) == "+" else at + offset
    return at.replace(tzinfo=UTC)


def stamp(at):
    """Return a UTC time as the records write it."""
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_lines(lines):
    """Return the SHA-256 of lines, joined by a newline."""
    return hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()


def norm(name):
    """Return the form in which two spellings of a name are equal."""
    return re.sub(r"[-. ]", "_", name.lower())


def rsa_bits(name):
    """Return the size in an RSA key's name, or None for any other name."""
    size = re.match(r"rsa_([1-9][0-9]{2,4})\Z", norm(name))
    return int(size.group(1)) if size else None


def word(value):
    """Return a check's value as JSON writes it, a text without its quotes."""
    return value if isinstance(value, str) else json.dumps(value)


def folded(value):
    """Return a value with its ASCII letters in lower case, and no others."""
    return "".join(c.lower() if ord(c) < 128 else c for c in value)


def width(text):
    """Return the length of text in JSON, where a quote or a backslash takes two."""
    return len(text) + text.count('"') + text.count("\\")


def clean(value, limit=MAX_VALUE):
    """Return value as printable ASCII, cut to limit characters of JSON."""
    text = re.sub(r"[^\x20-\x7e]", "?", str(value)[:limit])
    while width(text) > limit:
        text = text[:-1]
    return text


def joined(items, limit=MAX_TEXT):
    """Return items as one list, saying how many did not fit in limit."""
    items = list(items)
    text = ", ".join(items)
    kept = len(items)
    while width(text) > limit:
        kept -= 1
        text = "{} and {} more".format(", ".join(items[:kept]), len(items) - kept)
    return text


def labelled(value, limit):
    """Return a profile's name or version as a record has it, or nothing."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = json.dumps(value)
    return clean(value, limit) if isinstance(value, str) else ""


def named(names):
    """Return names as a record shows them, a cut one ending as no name can."""
    shown = []
    for name in names:
        kept = clean(name, MAX_NAME)
        whole = len(kept) == len(name)
        shown.append(kept if whole else clean(name, MAX_NAME - 1) + "?")
    return unique(shown)


def as_list(value):
    """Return one item, or a list of them, as a list."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def unique(items):
    """Return each item once, in the order found."""
    return list(dict.fromkeys(items))


# --- Profiles -----------------------------------------------------------------


class Axis:
    """What one axis of a profile takes.

    Attributes:
        allow: Names that pass.
        until: Names that pass with a warning, with the last day of each.
        require: Names that must be there, each with a first day or None.
    """

    def __init__(self, allow=(), until=(), require=()):
        self.allow = list(allow)
        self.until = dict(until)
        self.require = dict(require)

    def wanted(self):
        """Return each accepted name, with its last day where it has one."""
        dated = [f"{n} until {day}" for n, day in self.until.items()]
        return joined(self.allow + dated)

    def whole(self):
        """Accept each name the axis requires too, and return the axis."""
        for name in self.require:
            # The date of a smaller RSA key is no date for the size it requires.
            if self.entry(name) != name and self.entry(name) not in self.allow:
                self.allow.append(name)
        return self

    def entry(self, name):
        """Return what says what name gets, for an RSA key the one nearest its size."""
        return match(name, self.allow + list(self.until))

    def accepts(self, name, today):
        """Return whether a name passes today, with a warning or without."""
        entry = self.entry(name)
        return entry is not None and today <= self.until.get(entry, today)


def match(name, entries):
    """Return the entry that takes name, an RSA entry taking its size or larger."""
    if name in entries:
        return name
    bits = rsa_bits(name)
    if bits is None:
        return None
    sizes = [size for size in map(rsa_bits, entries) if size is not None]
    fitting = [size for size in sizes if size <= bits]
    return f"RSA-{max(fitting)}" if fitting else None


class Names:
    """Every spelling of every known name, per axis."""

    def __init__(self, *docs):
        self.index = {axis: {} for axis in AXES}
        for doc in docs:
            for axis in (axis for axis in doc if axis in self.index):
                for name, row in doc[axis].items():
                    code = [row["code"]] if "code" in row else []
                    for spelling in [name, *row.get("also", []), *code]:
                        self.index[axis].setdefault(norm(spelling), name)

    def find(self, axis, name):
        """Return the IANA name for any spelling of it, or None."""
        if any(ord(c) > 127 for c in name):
            return None
        bits = rsa_bits(name)
        if axis == "certificates" and bits:
            return f"RSA-{bits}"
        return self.index[axis].get(norm(name))

    def canonical(self, axis, values):
        """Return values by IANA name or as written, each once, in the order found."""
        return unique(self.find(axis, v) or v for v in values)


class Profile:
    """A profile with its base merged in."""

    def __init__(self, name, version, axes, names):
        self.name = name
        self.version = version
        self.axes = axes
        self.names = names

    def digest(self):
        """Return the SHA-256 of the lists and names, the same in every reporter."""
        lines = [f"{self.name} {self.version}"]
        for key in AXES:
            for name, row in sorted(self.names.get(key, {}).items()):
                also = ",".join(norm(other) for other in row.get("also", []))
                code = row.get("code", "-")
                lines.append(f"{key} name {norm(name)} {code} {also}")
        for key in AXES:
            axis = self.axes.get(key)
            if axis is None:
                continue
            if not (axis.allow or axis.until or axis.require):
                lines.append(f"{key} takes nothing")
            lines += [f"{key} allow {n}" for n in axis.allow]
            lines += [f"{key} until {n} {d}" for n, d in axis.until.items()]
            lines += [
                "{} require {} {}".format(key, n, day or "-")
                for n, day in axis.require.items()
            ]
        return sha256_lines(lines)


def read_axis(key, value, names):
    """Return one axis with every name looked up."""

    def known(name):
        found = names.find(key, name)
        if found is None:
            raise ProfileError(f"{key}: {clean(name, MAX_NAME)} is not a known name")
        return found

    body = value if isinstance(value, dict) else {"allow": value}
    until = [
        (known(entry["name"]), parse_day(entry["date"]))
        for entry in as_list(body.get("until"))
    ]
    require = [
        (known(entry["name"]), parse_day(entry["from"]))
        if isinstance(entry, dict)
        else (known(entry), None)
        for entry in as_list(body.get("require"))
    ]
    allow = [known(name) for name in as_list(body.get("allow"))]
    for of_one in ([n for n, _ in until] + allow, [n for n, _ in require]):
        for i, name in enumerate(of_one):
            if name in of_one[:i]:
                raise ProfileError(f"{key}: {name} is there twice")
    return Axis(allow, until, require)


def merge(base, more):
    """Return base with more added, whose word on a name wins."""
    kept = [name for name in base.allow if name not in more.until]
    allow = unique(kept + more.allow)
    until = dict(base.until, **more.until)
    return Axis(
        allow,
        {n: day for n, day in until.items() if n not in allow},
        dict(base.require, **more.require),
    )


def own_names_hold(names):
    """Return whether each spelling of a profile's own names is of one name.

    A word such as AES128 or ECDHE+AESGCM is a class of cipher suites in OpenSSL, and
    each suite's name has a dash or an underscore. TLSv1.2 is one too.
    """
    for axis, rows in names.items():
        spelled = [
            {norm(s) for s in [name, *row.get("also", []), row.get("code", name)]}
            for name, row in rows.items()
        ]
        spellings = [spelling for of_one in spelled for spelling in of_one]
        reserved = {norm(keyword) for keyword in KEYWORDS}
        if len(set(spellings)) != len(spellings) or reserved & set(spellings):
            return False
        words = [s for name, row in rows.items() for s in [name, *row.get("also", [])]]
        # An RSA key's size is no other algorithm's name, as a larger one passes for it.
        if any(rsa_bits(s) is not None for s in words):
            return False
        if axis == "ciphers" and any(
            "+" in s or not re.search("[-_]", s) or norm(s).startswith("tlsv")
            for s in words
        ):
            return False
    return True


def _check_profile(doc, rule, builtin):
    """Raise a ProfileError that names the first mistake in the profile."""
    if not isinstance(doc, dict):
        raise ProfileError("the profile is not valid")
    known = rule["properties"]
    odd = sorted(str(key) for key in doc if key not in known)
    if odd:
        raise ProfileError(f"{clean(odd[0], MAX_NAME)} is not a key of a profile")
    wrong = list(mistakes(doc, rule, rule))
    if () in wrong:
        raise ProfileError("the profile is not valid")
    tops = {path[0] for path in wrong}
    name = doc["name"]
    taken = isinstance(name, str) and name in builtin and doc != builtin[name]
    if taken and not {"schema", "name"} & tops:
        raise ProfileError(f"name: {name} is a built-in profile's")
    if "names" not in tops and not own_names_hold(doc.get("names", {})):
        tops.add("names")
    if tops:
        first = next(key for key in known if key in tops)
        raise ProfileError(f"{first} is not valid")


def load_profile(doc, shared, rule):
    """Return the profile doc describes, and the names it can use.

    Raises:
        ProfileError: The profile breaks its schema, has a name nothing knows or
            takes a built-in's name.
    """
    builtin = shared["profiles"]
    _check_profile(doc, rule, builtin)
    names = Names(shared["names"], doc.get("names", {}))
    base = doc.get("extends")
    if base is not None and base not in builtin:
        raise ProfileError(f"extends: {base} is not a built-in profile")
    under = builtin[base] if base else {}
    axes = {key: read_axis(key, under[key], names) for key in AXES if key in under}
    for key in (key for key in AXES if key in doc):
        axis = read_axis(key, doc[key], names)
        replaces = isinstance(doc[key], dict) and doc[key].get("replace", False)
        axes[key] = axis if replaces or key not in axes else merge(axes[key], axis)
    axes = {key: axis.whole() for key, axis in axes.items()}
    return Profile(doc["name"], doc["version"], axes, doc.get("names", {})), names


def load_checks(rows, rule):
    """Return a site's checks by id.

    Raises:
        ChecksError: One breaks the schema, is not in the set site or is there twice.
    """
    wrong = list(mistakes({"schema": 1, "checks": rows}, rule, rule))
    if wrong:
        numbers = [path[1] + 1 for path in wrong if len(path) > 1]
        whole = len(numbers) < len(wrong)
        where = "the file" if whole else f"check {min(numbers)}"
        raise ChecksError(f"{where} is not valid")
    checks = {}
    for check in rows:
        if not check["id"].startswith("site.") or "read" not in check:
            raise ChecksError("{} is not a site's own check".format(check["id"]))
        if "profile" in check["want"]:
            raise ChecksError("{} asks for a profile".format(check["id"]))
        if check["id"] in checks:
            raise ChecksError("{} is there twice".format(check["id"]))
        checks[check["id"]] = check
    return checks


def load_state(doc, now, rule):
    """Return the last scan's state, or None for one that can't be right."""
    if not fits(doc, rule, rule):
        return None
    try:
        return doc if parse_time(doc["full"]) <= now else None
    except ValueError:
        return None


# --- Verdicts -----------------------------------------------------------------


class Verdict:
    """What one check found."""

    def __init__(self, result, code, detail="", found="", wanted="", live=""):
        self.result = result
        self.code = code
        self.detail = detail
        self.found = found
        self.wanted = wanted
        self.live = live
        self.outside = ""
        self.until = ""
        self.lines = ""

    def note(self, label, texts):
        """Add a line for each text, with its length so no two lists read the same."""
        for text in texts:
            size = len(text.encode("utf-8", "surrogatepass"))
            self.lines += f"{label} {size}:{text}\n"

    def told(self):
        """Return all that one fact came to, its own code first."""
        return f"code {len(self.code)}:{self.code}\n{self.lines}"

    def seen(self):
        """Return the SHA-256 of all that was found, as a record can cut a list."""
        whole = self.lines.encode("utf-8", "surrogatepass")
        return hashlib.sha256(whole).hexdigest()


def why_unreadable(fact):
    """Return why a fact has nothing to judge, or None when it has."""
    if "unreadable" in fact:
        return fact["unreadable"]
    return "too_large" if len(fact.get("values", [])) > MAX_VALUES else None


def unreadable(code, wanted):
    """Return the verdict on a fact nothing could read."""
    verdict = Verdict(UNKNOWN, code, UNREADABLE[code], wanted=wanted)
    verdict.note("unread", [code])
    return verdict


class Grades:
    """The names of one fact, by what the profile says of each."""

    def __init__(self, found, key, axis, names, today):
        self.refused, self.expired, self.unknown, self.dated = [], [], [], []
        for name in found:
            entry = axis.entry(name)
            if names.find(key, name) is None:
                self.unknown.append(name)
            elif entry is None:
                self.refused.append(name)
            elif entry in axis.until and today > axis.until[entry]:
                self.expired.append(name)
            elif entry in axis.until:
                self.dated.append((name, axis.until[entry]))


def version_limited(fact, key, axis, names, absent, today):
    """Return whether no setting of the installed version meets the profile."""
    if fact.get("fixed", False):
        return True
    if "available" not in fact:
        return False
    available = names.canonical(key, fact["available"])
    fits_today = [name for name in available if axis.accepts(name, today)]
    return not fits_today or any(
        not any(match(value, [name]) for value in fits_today) for name in absent
    )


def live_says(live, readable, extra, rejected):
    """Return what the live test said of the config, or an empty string."""
    if not live:
        return ""
    if "values" not in live:
        return "failed"
    if not readable:
        return "only"
    # What one address does says nothing of the one that didn't answer.
    if live["cut"] and not extra:
        return "failed"
    return "differs" if extra or rejected else "agrees"


def judge_axis(fact, live, key, profile, names, today, is_part):
    """Judge one TLS fact, with the live test of it where there was one.

    With is_part another fact says there may be more, so no name counts as missing.
    """
    axis = profile.axes.get(key)
    if axis is None:
        return Verdict(OTHER, "not_in_profile", "the profile sets nothing for it")
    off = fact.get("off", False)
    cut = live["cut"] if live else None
    why = why_unreadable(fact)
    if why is None and not off and not fact["values"]:
        why = "not_set"
    readable = why is None
    values = names.canonical(key, fact.get("values", [])) if readable else []
    seen = names.canonical(key, live.get("values", [])) if live else []
    listed = names.canonical(key, live["listed"]) if live else []
    extra = [name for name in seen if name not in values and name not in listed]
    rejected = []
    if key == "versions" and live and "values" in live and cut is None:
        rejected = [name for name in values if name in ASKED and name not in seen]
    state = live_says(live, readable, extra, rejected)
    if not readable:
        verdict = unreadable(why, axis.wanted())
        verdict.found = joined(named(seen))
    elif not values and not extra:
        return Verdict(OTHER, "tls_off", "TLS is off", wanted=axis.wanted(), live=state)
    else:
        shown_names = [
            name + " (refused)" if name in rejected else name for name in named(values)
        ]
        shown_names += [name + " (live)" for name in named(extra)]
        verdict = Verdict(PASS, "met", found=joined(shown_names), wanted=axis.wanted())
    verdict.live = state
    both = Grades(values + extra, key, axis, names, today)
    # A service that takes TLS with it off in the config runs with an older one.
    in_use = seen if off else values
    whole = readable and not is_part and not (off and cut)
    # A name the version doesn't have does nothing in its config.
    has = names.canonical(key, fact["available"]) if "available" in fact else in_use
    usable = [value for value in in_use if value in has]
    missing = [
        (name, day)
        for name, day in axis.require.items()
        if whole and not any(match(value, [name]) for value in usable)
    ]
    absent = [name for name, day in missing if day is None or today >= day]
    outside = both.refused + both.expired
    verdict.outside = joined(outside)
    for label, texts in (
        ("value", values),
        ("live", extra),
        ("refused", rejected),
        ("outside", outside),
        ("missing", absent),
    ):
        verdict.note(label, texts)
    if outside or absent:
        parts = [
            f"{said}: {joined(found, MAX_PART)}"
            for said, found in (
                ("not allowed", both.refused),
                ("no longer allowed", both.expired),
                ("missing", absent),
            )
            if found
        ]
        verdict.result = FAIL
        if version_limited(fact, key, axis, names, absent, today):
            verdict.code = "version_limit"
            parts.append("this version has no setting that meets the profile")
        elif readable and (off or not (absent or set(outside) & set(values))):
            verdict.code = "live_differs"
            parts.append("the config does not show it, the running service does")
        elif both.refused:
            verdict.code = "not_allowed"
        else:
            verdict.code = "expired" if both.expired else "missing"
        if not readable:
            parts.append("seen by the live test alone, as the config was not read")
        verdict.detail = joined(parts, MAX_DETAIL)
    elif off and cut:
        verdict.result, verdict.code = UNKNOWN, cut
        verdict.detail = (
            "TLS is off in the config, the running service takes it "
            "and its live test didn't end"
        )
    elif readable and both.unknown:
        verdict.result, verdict.code = UNKNOWN, "unrecognized"
        verdict.detail = "not recognised: " + joined(named(both.unknown), MAX_PART)
    elif readable and (both.dated or missing):
        eve = datetime.timedelta(days=1)
        last_days = [day for _, day in both.dated]
        last_days += [day - eve for _, day in missing if day]
        verdict.until = min(last_days).isoformat()
        parts = [f"{name} until {day}" for name, day in both.dated]
        parts += [f"{name} needed from {day}" for name, day in missing]
        verdict.result, verdict.code = WARN, "allowed_until"
        verdict.detail = joined(parts, MAX_DETAIL)
    return verdict


def version_key(text):
    """Return the numbers of a dotted version, so that 1.0 and 1.0.0 are equal."""
    parts = [int(part) for part in text.split(".")]
    while parts and parts[-1] == 0:
        parts.pop()
    return parts


def only_item(mapping):
    """Return the one key and value of a mapping."""
    return next(iter(mapping.items()))


def shown(value, check):
    """Return a value, or words in its place where it could be a secret."""
    kind, wanted = only_item(check["want"])
    if kind == "present":
        return "present"
    listed = {folded(word(entry)) for entry in as_list(wanted)}
    safe = (
        only_item(check["read"])[0] in ("package", "file", "service")
        or folded(value) in listed | PLAIN_WORDS
        or (kind == "at_least" and VERSION.match(value))
    )
    return clean(value) if safe else NOT_SHOWN


def judge_value(fact, check):
    """Judge a fact that is not about TLS against what its check wants."""
    kind, wanted = only_item(check["want"])
    if kind == "present":
        asked = "present" if wanted else "absent"
    else:
        lead = {"one_of": "", "none_of": "none of ", "at_least": "at least "}[kind]
        listed = [word(entry) for entry in as_list(wanted)]
        asked = lead + joined(listed, MAX_TEXT - len(lead))
    why = why_unreadable(fact)
    if why is None and kind != "present" and not fact["values"]:
        why = "not_set"
    if why is not None:
        return unreadable(why, asked)
    values = list(fact["values"])
    odd, outside = [], []
    if kind == "at_least" or (kind != "present" and "package" in check["read"]):
        odd = [v for v in values if not VERSION.match(v)]
    if kind == "present":
        wrong = bool(values) != wanted
    else:
        if kind == "at_least":
            floor = version_key(wanted)
            outside = [v for v in values if v not in odd and version_key(v) < floor]
        else:
            listed = {folded(entry) for entry in listed}
            outside = [
                v for v in values if (folded(v) in listed) == (kind == "none_of")
            ]
        if kind == "one_of":
            outside = [v for v in outside if v not in odd]
        wrong = bool(outside)
    said = unique(shown(value, check) for value in values) or ["absent"]
    verdict = Verdict(PASS, "met", found=joined(said), wanted=asked)
    verdict.note("value", values)
    verdict.note("outside", outside)
    if wrong:
        verdict.result, verdict.code = FAIL, "not_allowed"
        verdict.outside = joined(unique(shown(value, check) for value in outside))
        verdict.detail = (
            f"found {joined(said, MAX_PART)}, wanted {clean(asked, MAX_PART)}"
        )
    elif odd:
        verdict.result, verdict.code = UNKNOWN, "unrecognized"
        verdict.detail = "its value is not a plain version number"
    return verdict


# --- Records ------------------------------------------------------------------


class Scan:
    """What every record of one scan says about it."""

    def __init__(self, case, reference):
        self.case = case
        self.reference = reference

    def uid(self, target, check):
        """Return the id of one finding, which no other host shares."""
        device = self.case["device"]
        return "/".join((device["hostname"].lower(), device["uid"], target, check))

    def record(self, uid, title, why, verdict, severity, said):
        """Return the fields a check record and a summary share."""
        reason, activity = why
        status_id, status = STATUS[verdict.result]
        return {
            "activity_id": activity,
            "category_uid": 2,
            "class_name": "Compliance Finding",
            "class_uid": 2003,
            "type_uid": 200300 + activity,
            "time": stamp(parse_time(self.case["now"])),
            "severity_id": severity,
            "message": clean(said, MAX_TEXT),
            "metadata": {
                "version": "1.10.0",
                "product": dict({"vendor_name": "HyperI"}, **self.case["product"]),
            },
            "device": self.case["device"],
            "finding_info": {"uid": uid, "title": title},
            "compliance": {
                "control": uid.rsplit("/", 1)[1],
                "standards": [self.reference["name"]],
                "status_id": status_id,
                "status": status,
                "status_code": verdict.code,
                "status_detail": verdict.detail,
            },
            "profile": self.reference,
            "report": {
                "schema": 1,
                "reason": reason,
                "scan_uid": self.case["scan_uid"],
                "checker_hash": self.case["checker_hash"],
            },
        }

    def check(self, check, target, method, why, verdict, severity=1):
        """Return the record of one check on one target.

        Args:
            check: The check, with its id and title.
            target: What it looked at.
            method: Where the value came from.
            why: Why the record is sent, and OCSF's activity_id: 1 the first time,
                2 again, 3 for a check that has gone.
            verdict: What the check found.
            severity: How much it matters.

        Returns:
            The record.
        """
        says = SAYS[verdict.result]
        if verdict.code == "removed":
            says = "{target}, {title}: is no longer checked"
        said = says.format(
            target=target["name"],
            title=check["title"],
            against=self.reference["name"],
            detail=verdict.detail,
        )
        uid = self.uid(target["id"], check["id"])
        out = self.record(uid, check["title"], why, verdict, severity, said)
        out["target"] = {
            key: clean(target.get(key, ""))
            for key in ("id", "name", "kind", "version", "path", "role")
        }
        out["check"] = {
            "found": verdict.found,
            "wanted": verdict.wanted,
            "outside": verdict.outside,
            "until": verdict.until,
            "method": method,
            "live": verdict.live,
        }
        return out

    def summary(self, title, start, verdict, counts, said, severity=4):
        """Return the record that closes the scan, or says why there was none."""
        uid = self.uid("summary", self.case["set"] + ".summary")
        why = ("start", 1) if start else ("interval", 2)
        out = self.record(uid, title + " summary", why, verdict, severity, said)
        out["report"]["interval_secs"] = self.case["interval_secs"]
        out["report"].update(counts)
        return out


def matters(check, verdict, lost):
    """Return the severity of a verdict.

    An unknown the last scan could still tell matters as much as a failure. A
    not_set doesn't, as an OS update can give it on every host at once.
    """
    failed = SEVERITY[check.get("severity", "high")]
    unsure = failed if lost and verdict.code != "not_set" else 2
    return {FAIL: failed, WARN: 2, UNKNOWN: unsure}.get(verdict.result, 1)


def rank(verdict):
    """Return how bad a verdict is beside another on the same target and check.

    A not_set is the least unknown, and the first date the worst warning.
    """
    last = -parse_day(verdict.until).toordinal() if verdict.until else 0
    return WORSE.index(verdict.result), verdict.code != "not_set", last


def side(fact):
    """Return what a fact is about: a check on one side of one library or service."""
    target = fact["target"]
    ends = (target.get("role", ""), target.get("version", ""))
    return (target["id"], fact["check"], *ends)


def live_tests(facts, read):
    """Return the live test of each target and check, every address's in one."""
    tested = {}
    for fact in (fact for fact in facts if fact["method"] == "live"):
        key = (fact["target"]["id"], fact["check"])
        held = tested.setdefault(key, {"cut": None, "listed": []})
        why = why_unreadable(fact)
        if why is None:
            held["values"] = held.get("values", []) + fact.get("values", [])
        else:
            # What the others saw stays, and nothing is told as refused.
            held["cut"] = held["cut"] or why
    for fact in read:
        key = (fact["target"]["id"], fact["check"])
        if key in tested and why_unreadable(fact) is None:
            tested[key]["listed"] += fact.get("values", [])
    return tested


def judge_all(case, checks, profile, names, today):
    """Return each target and check once, with its worst fact and the verdict on it."""
    read = [fact for fact in case["facts"] if fact["method"] != "live"]
    tested = live_tests(case["facts"], read)
    # Each side of each library or service with a part that wasn't read.
    parts = {side(fact) for fact in read if why_unreadable(fact)}
    worst, lines = {}, {}
    for fact in (fact for fact in read if fact["check"] in checks):
        check, key = checks[fact["check"]], (fact["target"]["id"], fact["check"])
        axis = check["want"].get("profile")
        if axis:
            is_part = side(fact) in parts
            live = tested.get(key)
            verdict = judge_axis(fact, live, axis, profile, names, today, is_part)
        else:
            verdict = judge_value(fact, check)
        lines[key] = lines.get(key, "") + verdict.told()
        if key not in worst or rank(verdict) > rank(worst[key][2]):
            worst[key] = (fact, check, verdict)
    for key, (_, _, verdict) in worst.items():
        verdict.lines = lines[key]
    return list(worst.values())


def _refused(case, doc, title, start, counts, error):
    """Return the one summary of a scan whose profile or check file can't be used."""
    label = labelled(doc.get("name"), MAX_NAME)
    version = labelled(doc.get("version"), 32)
    what = "profile " + label
    if isinstance(error, ChecksError):
        label, version, what = title, "", "the check file"
    scan = Scan(case, {"name": label, "version": version, "hash": ""})
    verdict = Verdict(UNKNOWN, error.code, clean(error, MAX_DETAIL))
    said = f"{title}: nothing was checked, as {what} can't be used ({error})"
    return scan.summary(title, start, verdict, counts, said)


def run_scan(case, shared, schemas):
    """Return the records one scan sends, and the state the next scan needs.

    Args:
        case: What compliance/schema/case.schema.json describes, without its records.
        shared: compliance/compliance.json.
        schemas: The profile, checks and state schemas, by name.

    Returns:
        The records in the order they go, and the state or None.
    """
    now = parse_time(case["now"])
    before = load_state(case.get("state"), now, schemas["state"])
    start = before is None or before["boot"] != case["boot"]
    title = shared["checks"]["sets"].get(case["set"], case["set"])
    counts = dict([("checks", 0)] + [(key, 0) for _, key in COUNTED])
    doc = case.get("profile", {"schema": 1, "name": case["set"], "version": "0"})
    is_there = not isinstance(doc, str) or doc in shared["profiles"]
    if isinstance(doc, str):
        doc = shared["profiles"].get(doc, {"name": doc})
    try:
        if not is_there:
            raise ProfileError("this reporter has no profile of that name")
        profile, names = load_profile(doc, shared, schemas["profile"])
        if "checks" in case:
            checks = load_checks(case["checks"], schemas["checks"])
        else:
            checks = {check["id"]: check for check in shared["checks"]["checks"]}
    except (ProfileError, ChecksError) as e:
        doc = doc if isinstance(doc, dict) else {}
        return [_refused(case, doc, title, start, counts, e)], before
    reference = {
        "name": profile.name,
        "version": profile.version,
        "hash": profile.digest(),
    }
    if "checks" in case:
        reference = {"name": title, "version": "", "hash": case["checks_hash"]}
    scan = Scan(case, reference)
    old = before["results"] if before else {}
    daily = not start and now - parse_time(before["full"]) >= FULL_EVERY
    sent, results, worst, top = [], {}, OTHER, 1
    for fact, check, verdict in judge_all(case, checks, profile, names, now.date()):
        target = fact["target"]
        counts["checks"] += 1
        counts[dict(COUNTED)[verdict.result]] += 1
        worst = max(worst, verdict.result, key=WORSE.index)
        row = target["id"] + "/" + check["id"]
        result = {
            "status_id": STATUS[verdict.result][0],
            "status_code": verdict.code,
            "seen": verdict.seen(),
            "name": clean(target["name"]),
            "kind": target["kind"],
        }
        results[row] = result
        was = old.get(row, {})
        severity = matters(check, verdict, was.get("status_id", 0) != 0)
        top = max(top, severity)
        reason = "start" if start else "daily" if daily else ""
        if not start and any(
            was.get(key) != result[key] for key in ("status_id", "status_code", "seen")
        ):
            reason = "change"
        if reason:
            why = (reason, 1 if start or not was else 2)
            method = fact["method"]
            sent.append(scan.check(check, target, method, why, verdict, severity))
    for row, was in sorted(old.items()):
        if row not in results:
            target_id, check_id = row.split("/")
            gone = {"id": target_id, "name": was["name"], "kind": was["kind"]}
            check = checks.get(check_id, {"id": check_id, "title": check_id})
            verdict = Verdict(OTHER, "removed", "it is no longer there to check")
            why = ("start" if start else "change", 3)
            sent.append(scan.check(check, gone, "", why, verdict))
    about = title if "checks" in case else f"{title}, {profile.name}"
    said = (
        "{about}: {checks} checked, {passed} passed, {warned} warned, {failed} failed, "
        "{unreadable} could not be checked, {not_in_use} not applicable"
    ).format(about=about, **counts)
    closing = Verdict(worst, {PASS: "met", OTHER: "none_apply"}.get(worst, worst))
    sent.append(scan.summary(title, start, closing, counts, said, top))
    full = sent[-1]["time"] if start or daily else before["full"]
    state = {"schema": 1, "boot": case["boot"], "full": full, "results": results}
    return sent, state
