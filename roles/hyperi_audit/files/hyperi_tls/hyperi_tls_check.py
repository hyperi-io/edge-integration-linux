# Source: edge-integration-linux, roles/hyperi_audit.
"""Report what TLS this host's own libraries offer by default.

Each library starts a client session into a local socket pair, and its
ClientHello lists what it offers once its config and the system crypto policy
apply. The records go to a file rsyslog reads. No network and no child process.
Standard library only, for Python 3.6 and later, started with python3 -I.
"""

import contextlib
import ctypes
import glob
import hashlib
import json
import os
import re
import socket
import stat
import struct
import sys
import time

PROGRAM = os.path.dirname(os.path.abspath(__file__))
CONFIG = "/etc/hyperi-tls/config.json"
STATE = "/var/lib/hyperi-tls/state.json"
RECORDS = "/var/log/hyperi-tls/records.ndjson"
UNITS = "/etc/systemd/system/hyperi-tls.*"
# The most one file can hold, and what OpenSSL's config and its includes can together.
MAX_CONFIG, MAX_OPENSSL = 4 * 1024 * 1024, 1024 * 1024
MAX_INCLUDES = 256
# What an OpenSSL config can say that leaves an include's real path unknown.
# A `..` after a link is not the folder its text says.
UNCLEAR = re.compile(
    r"^\s*(\.pragma.*includedir|\.include.*([$\"'\\]|\.\.(/|\s*$)))", re.MULTILINE
)
INTERVAL_SECS = 3600

NAME = "edge-integration-linux"
URL = "https://hyperi.io/open-source/edge-integration-linux/"

# Where a package puts a library. A copy in /usr/local is not the OS's.
LIBRARIES = (
    "/usr/lib64",
    "/usr/lib/" + getattr(sys.implementation, "_multiarch", ""),
    "/usr/lib",
    "/lib64",
    "/lib",
)
OPENSSL = ("libssl.so.4", "libssl.so.3", "libssl.so.1.1")
GNUTLS = ("libgnutls.so.30",)
# From OpenSSL's ssl.h and crypto.h.
SSL_CTRL_SET_GROUPS_LIST, SSL_CTRL_SET_SIGALGS_LIST = 92, 98
SSL_CTRL_GET_MIN_PROTO_VERSION = 130
OPENSSL_VERSION = 0
# From GnuTLS's gnutls.h.
GNUTLS_CLIENT, GNUTLS_NONBLOCK, GNUTLS_CRD_CERTIFICATE = 2, 8, 1
# TLS extension numbers, from IANA.
GROUPS, SIGNATURES, VERSIONS = 10, 13, 43
# Signals a client puts in the cipher list, which are not ciphers.
NOT_CIPHERS = {0x00FF, 0x5600}
# The contract's words for why this would not run with one of its files.
REFUSED = {
    "writable": "can be changed by an account that is not an administrator",
    "link": "is a link",
    "unread": "could not be looked at",
    "mismatch": "is not the one this version came with",
}
# The longest detail a record can hold, and each set's title.
MAX_DETAIL = 500
TITLES = {"tls": "TLS compliance", "site": "Site checks"}


class Unreadable(Exception):
    """Settings nothing could read, with the contract's word for why."""


# --- Who can change what this reads ------------------------------------------


def is_null(found):
    """Return whether a stat is of /dev/null, which stays empty whoever writes it."""
    return stat.S_ISCHR(found.st_mode) and found.st_rdev == os.makedev(1, 3)


def untrusted_part(path):
    """Return the first part of path an account other than root can write.

    Args:
        path: An absolute path. Each folder above it and each link on the way
            is looked at too.

    Returns:
        The part, or None when root alone can write them all.
    """
    todo, seen = [os.path.abspath(path)], set()
    while todo:
        part = todo.pop()
        if part in seen:
            continue
        seen.add(part)
        found = os.lstat(part)
        folder = os.path.dirname(part)
        if found.st_uid != 0:
            return part
        if stat.S_ISLNK(found.st_mode):
            todo.append(os.path.join(os.path.realpath(folder), os.readlink(part)))
        # A link to /dev/null masks a drop-in.
        elif found.st_mode & 0o022 and not is_null(found):
            return part
        todo.append(folder)
    return None


def refusal(paths):
    """Return the first file this must not run with and why, or None.

    A link is no reason of its own, as untrusted_part follows it.
    """
    for path in paths:
        try:
            part = untrusted_part(path)
        except OSError as e:
            return {"path": e.filename or path, "why": "unread"}
        if part:
            return {"path": part, "why": "writable"}
    return None


def check_config(path, limit):
    """Raise Unreadable unless root alone can write a config and all it includes.

    Together they can hold limit bytes, and each is looked at before it is
    opened. OpenSSL's `.include` names a file or a folder of .cnf and .conf
    files, from the working folder, which is /.
    """
    todo, seen = [path] if path else [], set()
    try:
        while todo:
            path = os.path.normpath(os.path.join("/", todo.pop()))
            if path in seen:
                continue
            seen.add(path)
            if len(seen) > MAX_INCLUDES:
                raise Unreadable("too_large")
            try:
                found = os.stat(path)
            except (FileNotFoundError, NotADirectoryError):
                continue
            if untrusted_part(path):
                raise Unreadable("untrusted")
            if stat.S_ISDIR(found.st_mode):
                todo += [
                    os.path.join(path, name)
                    for name in os.listdir(path)
                    if name.lower().endswith((".cnf", ".conf"))
                ]
                continue
            if is_null(found):
                continue
            # Opening a pipe would wait for a writer.
            if not stat.S_ISREG(found.st_mode):
                raise Unreadable("error")
            limit -= found.st_size
            if limit < 0:
                raise Unreadable("too_large")
            text = read_text(path)
            if UNCLEAR.search(text):
                raise Unreadable("error")
            todo += re.findall(r"^\s*\.include\s*=?\s*([^\s=]\S*)", text, re.MULTILINE)
    except PermissionError:
        raise Unreadable("permission_denied") from None


# --- What a library offers ----------------------------------------------------


def codes(data, start):
    """Return the 16-bit numbers in data from start on."""
    count = (len(data) - start) // 2
    return struct.unpack_from(f"!{count}H", data, start)


def read_hello(hello):
    """Return the versions, ciphers, groups and signatures in a ClientHello."""
    # The record and handshake headers take 9 bytes, the version 2 and the random 32.
    body, at = hello[9:], 34
    at += 1 + body[at]
    size = struct.unpack_from("!H", body, at)[0]
    ciphers = codes(body[at + 2 : at + 2 + size], 0)
    at += 2 + size
    at += 1 + body[at]
    end = at + 2 + struct.unpack_from("!H", body, at)[0]
    at += 2
    found = {}
    while at < end:
        kind, size = struct.unpack_from("!HH", body, at)
        if at + 4 + size > len(body):
            raise struct.error("the hello is cut short")
        found[kind] = body[at + 4 : at + 4 + size]
        at += 4 + size
    # Without the extension a client names its highest version alone.
    versions = codes(found[VERSIONS], 1) if VERSIONS in found else codes(body[:2], 0)
    lists = {
        "tls.versions": versions,
        "tls.ciphers": [code for code in ciphers if code not in NOT_CIPHERS],
        "tls.groups": codes(found[GROUPS], 2) if GROUPS in found else (),
        "tls.signatures": codes(found[SIGNATURES], 2) if SIGNATURES in found else (),
    }
    return {
        check: [f"0x{code:04X}" for code in values] for check, values in lists.items()
    }


def say_hello(connect):
    """Return what a library writes when connect starts a session on a socket."""
    ours, theirs = socket.socketpair()
    with ours, theirs:
        ours.setblocking(False)
        theirs.setblocking(False)
        connect(theirs.fileno())
        return ours.recv(65536)


def declare(lib, name, result, *arguments):
    """Return a C function with its types set, as ctypes cuts a pointer to an int."""
    function = getattr(lib, name)
    function.restype, function.argtypes = result, arguments
    return function


def decoded(text):
    """Return a C string as text."""
    return (text or b"").decode("ascii", "replace")


def ask_openssl(lib, names):
    """Return an OpenSSL library's version, config path, offer and reach."""
    pointer, number, text = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
    version = declare(lib, "OpenSSL_version", text, number)
    config = declare(lib, "CONF_get1_default_config_file", text)
    control = declare(
        lib, "SSL_CTX_ctrl", ctypes.c_long, pointer, number, ctypes.c_long, text
    )
    method = declare(lib, "TLS_method", pointer)
    context = declare(lib, "SSL_CTX_new", pointer, pointer)
    session = declare(lib, "SSL_new", pointer, pointer)
    set_fd = declare(lib, "SSL_set_fd", number, pointer, number)
    connect = declare(lib, "SSL_connect", number, pointer)

    said = decoded(version(OPENSSL_VERSION)).split()
    target = {"version": said[1] if len(said) > 1 else "", "path": decoded(config())}
    check_config(target["path"], MAX_OPENSSL)
    ctx = context(method())
    ssl = session(ctx) if ctx else None
    if not ssl:
        raise Unreadable("error")

    def start(fd):
        set_fd(ssl, fd)
        connect(ssl)

    hello = say_hello(start)
    lowest = control(ctx, SSL_CTRL_GET_MIN_PROTO_VERSION, 0, None)
    target["lowest"] = f"0x{lowest:04X}"
    # Settings the library takes, whatever the host's config picks.
    takes = {
        "tls.groups": (SSL_CTRL_SET_GROUPS_LIST, names["groups"]),
        "tls.signatures": (SSL_CTRL_SET_SIGALGS_LIST, names["signatures"]),
    }
    available = {
        check: [
            name
            for name, row in known.items()
            if any(
                control(ctx, command, 0, spelling.encode("ascii")) == 1
                # OpenSSL 1.1.1 knows x25519 in capitals alone.
                for spelling in [name, name.upper(), *row.get("also", [])]
            )
        ]
        for check, (command, known) in takes.items()
    }
    return target, hello, available


def ask_gnutls(lib, _names):
    """Return a GnuTLS library's version, config path and offer."""
    pointer, number, text = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
    version = declare(lib, "gnutls_check_version", text, text)
    target = {"version": decoded(version(None)), "path": ""}
    # Since 3.6.10.
    if hasattr(lib, "gnutls_get_system_config_file"):
        target["path"] = decoded(declare(lib, "gnutls_get_system_config_file", text)())
        check_config(target["path"], MAX_CONFIG)
    init = declare(lib, "gnutls_init", number, pointer, ctypes.c_uint)
    priority = declare(lib, "gnutls_set_default_priority", number, pointer)
    allocate = declare(lib, "gnutls_certificate_allocate_credentials", number, pointer)
    credentials = declare(
        lib, "gnutls_credentials_set", number, pointer, number, pointer
    )
    set_fd = declare(lib, "gnutls_transport_set_int2", None, pointer, number, number)
    handshake = declare(lib, "gnutls_handshake", number, pointer)

    session, store = pointer(), pointer()
    # Without credentials GnuTLS offers no cipher that needs a certificate.
    if (
        init(ctypes.byref(session), GNUTLS_CLIENT | GNUTLS_NONBLOCK) != 0
        or priority(session) != 0
        or allocate(ctypes.byref(store)) != 0
        or credentials(session, GNUTLS_CRD_CERTIFICATE, store) != 0
    ):
        raise Unreadable("error")

    def start(fd):
        set_fd(session, fd, fd)
        handshake(session)

    return target, say_hello(start), {}


def native(path):
    """Return whether a library has this program's word size."""
    with open(path, "rb") as f:
        return f.read(5)[4:] == (b"\x02" if sys.maxsize > 2**32 else b"\x01")


def load(soname):
    """Return a library from a folder root alone can write, or None without one."""
    for folder in LIBRARIES:
        path = os.path.join(folder, soname)
        if not os.path.exists(path):
            continue
        if untrusted_part(path):
            raise Unreadable("untrusted")
        # On a 64-bit EL host /usr/lib holds the 32-bit libraries.
        if native(path):
            return ctypes.CDLL(path)
    return None


def ask(uid, soname, call, shared, names):
    """Return the facts on one library, or none where it isn't installed."""
    target = {"id": uid, "name": shared["checks"]["targets"][uid]}
    target.update({"kind": "os", "role": "client"})
    try:
        lib = load(soname)
        if lib is None:
            return []
        about, hello, available = call(lib, names)
        lowest = about.pop("lowest", None)
        target.update(about)
        offered = read_hello(hello)
    except Unreadable as e:
        return unread(target, str(e))
    except (AttributeError, IndexError, OSError, struct.error):
        return unread(target, "error")
    drop_unused(offered, names)
    facts = []
    for check, values in offered.items():
        fact = {"target": target, "check": check, "method": "api", "values": values}
        if values is None:
            fact["unreadable"] = "error"
            del fact["values"]
        elif check in available:
            fact["available"] = available[check]
        facts.append(fact)
    versions = offered["tls.versions"]
    # Without TLS 1.3 a client names its highest version alone, so there may be more.
    if len(versions) == 1 and versions[0] not in ("0x0304", lowest):
        facts.append(dict(facts[0], check="tls.versions", unreadable="error"))
        facts[-1].pop("values", None)
    return facts


def drop_unused(offered, names):
    """Drop the groups and signatures whose row says `never` for this offer.

    GnuTLS lists what TLS 1.3 alone uses without it, and OpenSSL lists
    rsa_pkcs1_sha256 with TLS 1.3 alone, for certificates. One could meet a rule
    that asks for it. A list with none left becomes None.
    """
    versions = offered["tls.versions"]
    if "0x0304" not in versions:
        ruled_out_by = "tls12"
    elif len(versions) == 1:
        ruled_out_by = "tls13"
    else:
        return
    for key in ("groups", "signatures"):
        rows = names[key].values()
        unused = {row["code"] for row in rows if row.get(ruled_out_by) == "never"}
        left = [code for code in offered["tls." + key] if code not in unused]
        offered["tls." + key] = left or None


def unread(target, why):
    """Return each fact on a target as unreadable, with one reason."""
    checks = ("tls.versions", "tls.ciphers", "tls.groups", "tls.signatures")
    return [
        {"target": target, "check": check, "method": "api", "unreadable": why}
        for check in checks
    ]


def read_facts(shared, added):
    """Return the facts on every TLS library the host has.

    Args:
        shared: compliance/compliance.json.
        added: Names the profile adds to what each library is asked for. The
            contract's own come first, as they do in the judge.
    """
    names = {
        key: dict(added.get(key, {}), **shared["names"][key])
        for key in ("groups", "signatures")
    }
    facts = []
    for uid, sonames, call in (
        ("os-openssl", OPENSSL, ask_openssl),
        ("os-gnutls", GNUTLS, ask_gnutls),
    ):
        for soname in sonames:
            facts += ask(uid, soname, call, shared, names)
    if not any(fact["target"]["id"] == "os-openssl" for fact in facts):
        name = shared["checks"]["targets"]["os-openssl"]
        facts += unread({"id": "os-openssl", "name": name, "kind": "os"}, "not_found")
    return facts


# --- The host, the files and the records --------------------------------------


def read_text(path, limit=MAX_CONFIG):
    """Return a UTF-8 file, up to limit characters."""
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read(limit)


def plain(text, limit=250):
    """Return text as printable ASCII, cut to limit characters of JSON."""
    text = re.sub(r"[^\x20-\x7e]", "?", text)[:limit]
    while len(json.dumps(text)) - 2 > limit:
        text = text[:-1]
    return text


def host_name():
    """Return the name set on this host, not one the network gave it."""
    lines = []
    with contextlib.suppress(OSError):
        lines = read_text("/etc/hostname").splitlines()
    lines = [line.strip() for line in lines]
    name = next((line for line in lines if line and not line.startswith("#")), "")
    # systemd fills in a `?` itself, and takes a localhost name as none set.
    is_name = re.match(r"[A-Za-z0-9._-]{1,253}\Z", name)
    is_local = re.search(r"(^|\.)localhost(\.localdomain)?\.?\Z", name.lower())
    return name if is_name and not is_local else os.uname().nodename


def device():
    """Return who this host is."""
    about, uid = "", ""
    with contextlib.suppress(OSError):
        about = read_text("/etc/os-release")
    with contextlib.suppress(OSError):
        uid = read_text("/etc/machine-id").strip()
    release = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', about, re.MULTILINE))
    label = " ".join((release.get("NAME", "Linux"), release.get("VERSION_ID", "")))
    if not uid:
        raise SystemExit("not run: /etc/machine-id is empty, so the host has no id")
    return {
        "hostname": plain(host_name(), 253),
        "uid": uid,
        "os": {"name": plain(label.strip()), "type": "linux"},
    }


def product_record(case, stamp, start):
    """Return the record that says what sends this host's logs."""
    product = dict(case["product"], vendor_name="HyperI", url_string=URL)
    says = "started" if start else "is running"
    out = {
        "activity_id": 3 if start else 99,
        "category_uid": 6,
        "class_name": "Application Lifecycle",
        "class_uid": 6002,
        "type_uid": 600203 if start else 600299,
        "time": stamp,
        "severity_id": 1,
        "message": "{} {} by HyperI {}, {}".format(
            product["name"], product["version"], says, URL
        ),
        "metadata": {"version": "1.10.0", "product": product},
        "app": product,
        "device": case["device"],
    }
    if not start:
        out["activity_name"] = "Running"
    return out


def refused_detail(untrusted):
    """Return what stopped a run, with a long path cut and never the reason."""
    why = REFUSED[untrusted["why"]]
    return "{} {}".format(plain(untrusted["path"], MAX_DETAIL - len(why) - 1), why)


def refused_record(case, code, detail):
    """Return the one record of a check that would not run, or stopped.

    It is made here, as the judge can be the file someone else can write.
    """
    title, control = TITLES[case["set"]], case["set"] + ".summary"
    host = case["device"]
    counts = ("checks", "passed", "warned", "failed", "unreadable", "not_in_use")
    report = {
        "schema": 1,
        "reason": "interval",
        "scan_uid": case["scan_uid"],
        "checker_hash": "",
        "interval_secs": case["interval_secs"],
    }
    report.update(dict.fromkeys(counts, 0))
    return {
        "activity_id": 2,
        "category_uid": 2,
        "class_name": "Compliance Finding",
        "class_uid": 2003,
        "type_uid": 200302,
        "time": case["now"],
        "severity_id": 4,
        "message": f"{title}: nothing was checked, as {detail}",
        "metadata": {
            "version": "1.10.0",
            "product": dict(case["product"], vendor_name="HyperI"),
        },
        "device": host,
        "finding_info": {
            "uid": "/".join(
                (host["hostname"].lower(), host["uid"], "summary", control)
            ),
            "title": f"{title} summary",
        },
        "compliance": {
            "control": control,
            "standards": [""],
            "status_id": 0,
            "status": "Unknown",
            "status_code": code,
            "status_detail": detail,
        },
        "profile": {"name": "", "version": "", "hash": ""},
        "report": report,
    }


def last_state():
    """Return the last scan's state, or None."""
    try:
        return json.loads(read_text(STATE))
    except (OSError, ValueError, RecursionError):
        return None


def write_records(records):
    """Add the records to the file rsyslog reads.

    The file must be there, as this account can't create one in a folder of root's.
    """
    lines = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records)
    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW
    with os.fdopen(os.open(RECORDS, flags), "rb+") as f:
        # A full disk can have cut the last write short.
        size = f.seek(0, os.SEEK_END)
        f.seek(max(size - 1, 0))
        if f.read(1) not in (b"", b"\n"):
            lines = "\n" + lines
        f.write(lines.encode("ascii"))
        f.flush()
        os.fsync(f.fileno())


def write_state(state):
    """Put the state in place whole."""
    fresh = STATE + ".new"
    with open(fresh, "w", encoding="ascii") as f:
        json.dump(state, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(fresh, STATE)


def program_files():
    """Return this program's folder and every file in it."""
    inside = [PROGRAM]
    for top, folders, names in os.walk(PROGRAM):
        inside += [os.path.join(top, name) for name in folders + names]
    return sorted(inside)


def setting_files():
    """Return the files outside its folder that decide what this program does."""
    return [CONFIG, *sorted(glob.glob(UNITS) + glob.glob(UNITS + "/*"))]


def digest(paths):
    """Return the SHA-256 of the files' contents, in order."""
    total = hashlib.sha256()
    for path in paths:
        with open(path, "rb") as f:
            total.update(hashlib.sha256(f.read()).digest())
    return total.hexdigest()


def about_scan(version):
    """Return what a scan says of itself and this host, whatever it finds."""
    return {
        "set": "tls",
        "now": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "interval_secs": INTERVAL_SECS,
        # On Python 3.6 importing uuid starts ldconfig.
        "scan_uid": os.urandom(16).hex(),
        "product": {"name": NAME, "version": version},
        "device": device(),
    }


def wait_a_second():
    """Wait until no record has this second's time, as a check has one a second."""
    if os.path.getmtime(RECORDS) > time.time() - 1:
        time.sleep(1)


def refuse(code, detail):
    """Send the one record that says what stopped the check."""
    wait_a_second()
    # The version is in a file that can be the one someone else can write.
    version = "unknown"
    if not refusal([CONFIG]):
        with contextlib.suppress(
            KeyError, OSError, RecursionError, TypeError, ValueError
        ):
            version = json.loads(read_text(CONFIG))["version"]
    write_records([refused_record(about_scan(version), code, detail)])


def load_contract():
    """Return the judge, the shared contract and its schemas."""
    # python3 -I leaves the program's own folder off the path.
    if PROGRAM not in sys.path:
        sys.path.insert(0, PROGRAM)
    import hyperi_tls_judge as judge

    folder = os.path.join(PROGRAM, "compliance")
    shared = json.loads(read_text(os.path.join(folder, "compliance.json")))
    schemas = {
        name: json.loads(read_text(os.path.join(folder, name + ".schema.json")))
        for name in ("profile", "state")
    }
    return judge, shared, schemas


def check_profile(judge, shared, schemas, config):
    """Print why the profile can't be used, and return the exit code."""
    doc = config["profile"]
    if isinstance(doc, str) and doc not in shared["profiles"]:
        print(f"no built-in profile is named {judge.clean(doc)}")
        return 1
    doc = shared["profiles"][doc] if isinstance(doc, str) else doc
    try:
        judge.load_profile(doc, shared, schemas["profile"])
    except judge.ProfileError as e:
        print(e)
        return 1
    return 0


def scan(judge, shared, schemas, config):
    """Run one scan and return its records and its state."""
    wait_a_second()
    before = last_state()
    code = sorted(glob.glob(os.path.join(PROGRAM, "*.py")))
    data = sorted(glob.glob(os.path.join(PROGRAM, "compliance", "*.json")))
    # The kernel refuses a read of /proc/sys with a buffer of megabytes.
    boot = read_text("/proc/sys/kernel/random/boot_id", 64).strip()
    profile, added = config["profile"], {}
    if isinstance(profile, dict):
        # The judge names the mistake in the summary.
        with contextlib.suppress(judge.ProfileError):
            judge.load_profile(profile, shared, schemas["profile"])
            added = profile.get("names", {})
    case = {
        # A changed program or config is a new start, as a boot is.
        "boot": f"{boot}.{digest([*code, *data, CONFIG])[:16]}",
        "checker_hash": digest(code),
        "profile": profile,
        "state": before,
        "facts": read_facts(shared, added),
    }
    case.update(about_scan(config["version"]))
    records, state = judge.run_scan(case, shared, schemas)
    summary = records[-1]
    # Every record goes at start and once a day, and the product record with them.
    if state and state["full"] == summary["time"]:
        start = summary["report"]["reason"] == "start"
        records.insert(0, product_record(case, summary["time"], start))
    return records, state


def main(argv):
    """Check that root alone can change this program, then scan.

    Args:
        argv: ``--check-profile`` says whether the profile in the config on
            stdin can be used, and scans nothing.

    Returns:
        The exit code.
    """
    only_profile = argv == ["--check-profile"]
    if os.geteuid() == 0:
        print("not run: this needs an account with no rights", file=sys.stderr)
        return 2
    os.chdir("/")
    untrusted = refusal(program_files() + ([] if only_profile else setting_files()))
    if untrusted:
        detail = refused_detail(untrusted)
        print(f"not run: {detail}", file=sys.stderr)
        if not only_profile:
            refuse("untrusted", detail)
        return 1
    if only_profile:
        return check_profile(*load_contract(), json.loads(sys.stdin.read()))
    try:
        records, state = scan(*load_contract(), json.loads(read_text(CONFIG)))
    except Exception as e:
        refuse("error", f"the check stopped on an error ({type(e).__name__})")
        raise
    # From here a failure must not send "nothing was checked", as records can be out.
    write_records(records)
    if state:
        write_state(state)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
