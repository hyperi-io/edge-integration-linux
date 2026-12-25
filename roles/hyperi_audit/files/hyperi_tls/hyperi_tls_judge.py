# Source: edge-integration-linux, roles/hyperi_audit.
"""Judge what a reader found against a reporting profile, and give the records.

The judge takes facts, a profile, the time and the last state. It reads no file
and runs nothing. The contract is compliance/README.md, and compliance/cases/
holds its tests. Standard library only, for Python 3.6 and later.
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
    "minItems",
    "minProperties",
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
    if isinstance(value, str):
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

    def accepts(self, name, today):
        """Return whether a name passes today, with a warning or without."""
        return bool(match(name, self.allow)) or any(
            match(name, [n]) and today <= day for n, day in self.until.items()
        )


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
        """Return values by IANA name, each once, in the order found."""
        return unique(self.find(axis, v) or clean(v, MAX_NAME) for v in values)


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
            axis = self.axes.get(key, Axis())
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
    return Axis([known(name) for name in as_list(body.get("allow"))], until, require)


def merge(base, more):
    """Return base with more added, a name now allowed losing its end date."""
    allow = unique(base.allow + more.allow)
    until = dict(base.until, **more.until)
    return Axis(
        allow,
        {n: day for n, day in until.items() if n not in allow},
        dict(base.require, **more.require),
    )


def _check_profile(doc, rule):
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
    if wrong:
        tops = {path[0] for path in wrong}
        first = next(key for key in known if key in tops)
        raise ProfileError(f"{first} is not valid")


def load_profile(doc, shared, rule):
    """Return the profile doc describes, and the names it can use.

    Raises:
        ProfileError: The profile breaks its schema, has a name nothing knows or
            takes a built-in's name.
    """
    builtin = shared["profiles"]
    _check_profile(doc, rule)
    if doc["name"] in builtin and doc != builtin[doc["name"]]:
        raise ProfileError("name: {} is a built-in profile's".format(doc["name"]))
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
        self.values = []

    def seen(self):
        """Return the SHA-256 of every value found, as a record can cut its list."""
        return sha256_lines(self.values)


def why_unreadable(fact):
    """Return why a fact has nothing to judge, or None when it has."""
    if "unreadable" in fact:
        return fact["unreadable"]
    return "too_large" if len(fact.get("values", [])) > MAX_VALUES else None


def unreadable(code, wanted):
    """Return the verdict on a fact nothing could read."""
    return Verdict(UNKNOWN, code, UNREADABLE[code], wanted=wanted)


class Grades:
    """The names of one fact, by what the profile says of each."""

    def __init__(self, found, key, axis, names, today):
        self.refused, self.expired, self.unknown, self.dated = [], [], [], []
        for name in found:
            if names.find(key, name) is None:
                self.unknown.append(name)
            elif not match(name, axis.allow):
                entry = match(name, list(axis.until))
                if entry is None:
                    self.refused.append(name)
                elif today > axis.until[entry]:
                    self.expired.append(name)
                else:
                    self.dated.append((name, axis.until[entry]))


def version_limited(fact, key, axis, names, absent, today):
    """Return whether no setting of the installed version meets the profile."""
    if fact.get("fixed", False):
        return True
    if "available" not in fact:
        return False
    available = names.canonical(key, fact["available"])
    none_fits = not any(axis.accepts(name, today) for name in available)
    return none_fits or any(name not in available for name in absent)


def live_says(live, readable, extra):
    """Return what the live test said of the config, or an empty string."""
    if not live:
        return ""
    if "values" not in live:
        return "failed"
    if not readable:
        return "only"
    return "differs" if extra else "agrees"


def judge_axis(fact, live, key, profile, names, today):
    """Judge one TLS fact, with the live test of it where there was one."""
    axis = profile.axes.get(key)
    if axis is None:
        return Verdict(OTHER, "not_in_profile", "the profile sets nothing for it")
    why = why_unreadable(fact)
    if why is None and not fact.get("off", False) and not fact["values"]:
        why = "not_set"
    readable = why is None
    values = names.canonical(key, fact.get("values", [])) if readable else []
    seen = names.canonical(key, live.get("values", [])) if live else []
    extra = [name for name in seen if name not in values]
    state = live_says(live, readable, extra)
    if not readable:
        verdict = unreadable(why, axis.wanted())
        verdict.found = joined(seen)
    elif not values and not seen:
        return Verdict(OTHER, "tls_off", "TLS is off", wanted=axis.wanted(), live=state)
    else:
        shown_live = [name + " (live)" for name in extra]
        verdict = Verdict(
            PASS, "met", found=joined(values + shown_live), wanted=axis.wanted()
        )
    verdict.live, verdict.values = state, values + extra
    from_config = Grades(values, key, axis, names, today)
    both = Grades(values + extra, key, axis, names, today)
    missing = [
        (n, day) for n, day in axis.require.items() if readable and n not in values
    ]
    absent = [name for name, day in missing if day is None or today >= day]
    verdict.outside = joined(both.refused + both.expired)
    if both.refused or both.expired or absent:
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
        elif readable and not (from_config.refused or from_config.expired or absent):
            verdict.code = "live_differs"
            parts.append("the config does not show it, the running service does")
        elif both.refused:
            verdict.code = "not_allowed"
        else:
            verdict.code = "expired" if both.expired else "missing"
        if not readable:
            parts.append("seen by the live test alone, as the config was not read")
        verdict.detail = joined(parts, MAX_DETAIL)
    elif readable and both.unknown:
        verdict.result, verdict.code = UNKNOWN, "unrecognized"
        verdict.detail = "not recognised: " + joined(both.unknown, MAX_PART)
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
    listed = {word(entry).lower() for entry in as_list(wanted)}
    safe = (
        only_item(check["read"])[0] in ("package", "file", "service")
        or value.lower() in listed | PLAIN_WORDS
        or (kind == "at_least" and VERSION.match(value))
    )
    return value if safe else NOT_SHOWN


def judge_value(fact, check):
    """Judge a fact that is not about TLS against what its check wants."""
    kind, wanted = only_item(check["want"])
    if kind == "present":
        asked = "present" if wanted else "absent"
    else:
        lead = {"one_of": "", "none_of": "none of ", "at_least": "at least "}[kind]
        asked = lead + joined(word(entry) for entry in as_list(wanted))
    why = why_unreadable(fact)
    if why is None and kind != "present" and not fact["values"]:
        why = "not_set"
    if why is not None:
        return unreadable(why, asked)
    values = [clean(value) for value in fact["values"]]
    odd, outside = [], []
    if kind == "present":
        wrong = bool(values) != wanted
    elif kind == "at_least":
        odd = [v for v in values if not VERSION.match(v)]
        floor = version_key(wanted)
        outside = [v for v in values if v not in odd and version_key(v) < floor]
        wrong = bool(outside)
    else:
        listed = {word(entry).lower() for entry in as_list(wanted)}
        outside = [v for v in values if (v.lower() in listed) == (kind == "none_of")]
        wrong = bool(outside)
    said = unique(shown(value, check) for value in values) or ["absent"]
    verdict = Verdict(PASS, "met", found=joined(said), wanted=asked)
    verdict.values = values
    if wrong:
        verdict.result, verdict.code = FAIL, "not_allowed"
        verdict.outside = joined(unique(shown(value, check) for value in outside))
        verdict.detail = (
            f"found {joined(said, MAX_PART)}, wanted {joined([asked], MAX_PART)}"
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

    def record(self, uid, title, reason, verdict, severity, said):
        """Return the fields a check record and a summary share."""
        activity = 1 if reason == "start" else 2
        if verdict.code == "removed":
            activity = 3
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

    def check(self, check, target, method, reason, verdict, severity=1):
        """Return the record of one check on one target.

        Args:
            check: The check, with its id and title.
            target: What it looked at.
            method: Where the value came from.
            reason: Why the record is sent.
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
        out = self.record(uid, check["title"], reason, verdict, severity, said)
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
        reason = "start" if start else "interval"
        out = self.record(uid, title + " summary", reason, verdict, severity, said)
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


def judge_all(case, checks, profile, names, today):
    """Return each target and check once, with its worst fact and the verdict on it."""
    tested = {
        (fact["target"]["id"], fact["check"]): fact
        for fact in case["facts"]
        if fact["method"] == "live"
    }
    worst, values = {}, {}
    for fact in (fact for fact in case["facts"] if fact["method"] != "live"):
        check, key = checks[fact["check"]], (fact["target"]["id"], fact["check"])
        axis = check["want"].get("profile")
        if axis:
            verdict = judge_axis(fact, tested.get(key), axis, profile, names, today)
        else:
            verdict = judge_value(fact, check)
        # The empty line shows a value that moved from one fact to another.
        values[key] = values[key] + [""] if key in values else []
        values[key] += verdict.values
        if key not in worst or rank(verdict) > rank(worst[key][2]):
            worst[key] = (fact, check, verdict)
    for key, (_, _, verdict) in worst.items():
        verdict.values = values[key]
    return list(worst.values())


def _refused(case, doc, title, start, counts, error):
    """Return the one summary of a scan whose profile or check file can't be used."""
    label, version = clean(doc.get("name", ""), MAX_NAME), doc.get("version", "")
    what = "profile " + label
    if isinstance(error, ChecksError):
        label, version, what = title, "", "the check file"
    scan = Scan(case, {"name": label, "version": clean(version, 32), "hash": ""})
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
            method = fact["method"]
            sent.append(scan.check(check, target, method, reason, verdict, severity))
    for row, was in old.items():
        if row not in results:
            target_id, check_id = row.split("/")
            gone = {"id": target_id, "name": was["name"], "kind": was["kind"]}
            check = checks.get(check_id, {"id": check_id, "title": check_id})
            verdict = Verdict(OTHER, "removed", "it is no longer there to check")
            reason = "start" if start else "change"
            sent.append(scan.check(check, gone, "", reason, verdict))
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
