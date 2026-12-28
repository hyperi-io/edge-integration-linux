"""The TLS reader: the ClientHello it parses, and what it refuses to trust."""

import io
import json
import os
import re
import stat
import struct
import subprocess
import sys
from pathlib import Path

import hyperi_tls_check as check
import hyperi_tls_judge as judge
import pytest

CONTRACT = Path(__file__).resolve().parent.parent / "shared/compliance"
SHARED = json.loads((CONTRACT / "compliance.json").read_text(encoding="utf-8"))
SCHEMAS = {
    name: json.loads((CONTRACT / f"schema/{name}.schema.json").read_text("utf-8"))
    for name in ("profile", "state")
}
NOT_ROOTS = "can be changed by an account that is not an administrator"


@pytest.fixture(autouse=True)
def _not_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check.os, "geteuid", lambda: 1000)


@pytest.fixture
def host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put the check's files in a folder, with the empty records file a deploy makes."""
    for name in ("CONFIG", "STATE", "RECORDS"):
        monkeypatch.setattr(check, name, str(tmp_path / name))
    monkeypatch.setattr(check, "UNITS", str(tmp_path / "hyperi-tls.*"))
    (tmp_path / "RECORDS").touch()
    return tmp_path


def records(host: Path) -> list[dict]:
    """Return the records written so far."""
    return [
        json.loads(line) for line in (host / "RECORDS").read_text("ascii").splitlines()
    ]


def client_hello(ciphers: list[int], extensions: dict[int, bytes]) -> bytes:
    """Return a TLS 1.2 ClientHello with a session id and these lists."""
    extra = b"".join(
        struct.pack("!HH", kind, len(data)) + data for kind, data in extensions.items()
    )
    body = struct.pack("!H", 0x0303) + bytes(32) + b"\x04abcd"
    body += struct.pack(f"!H{len(ciphers)}H", 2 * len(ciphers), *ciphers)
    body += b"\x01\x00" + struct.pack("!H", len(extra)) + extra
    return bytes(9) + body


def test_reads_each_list_and_leaves_out_what_is_no_cipher() -> None:
    hello = client_hello(
        [0x1302, 0xC030, 0x00FF],
        {
            0: b"",
            10: struct.pack("!HHH", 4, 0x0018, 0x001D),
            13: struct.pack("!HH", 2, 0x0503),
            43: b"\x04" + struct.pack("!HH", 0x0304, 0x0303),
        },
    )
    assert check.read_hello(hello) == {
        "tls.versions": ["0x0304", "0x0303"],
        "tls.ciphers": ["0x1302", "0xC030"],
        "tls.groups": ["0x0018", "0x001D"],
        "tls.signatures": ["0x0503"],
    }


def test_a_hello_with_no_extensions_names_its_highest_version() -> None:
    assert check.read_hello(client_hello([0x002F], {})) == {
        "tls.versions": ["0x0303"],
        "tls.ciphers": ["0x002F"],
        "tls.groups": [],
        "tls.signatures": [],
    }


@pytest.mark.parametrize("gone", [1, 4], ids=["in-a-list", "in-a-header"])
def test_a_hello_cut_short_is_an_error_for_every_check(
    monkeypatch: pytest.MonkeyPatch, gone: int
) -> None:
    monkeypatch.setattr(check, "load", lambda _: object())
    cut = client_hello([0x1302], {43: b"\x02\x03\x04"})[:-gone]
    facts = check.ask(
        "os-openssl",
        "libssl.so.3",
        lambda *_: ({"version": "3"}, cut, {}),
        SHARED,
        SHARED["names"],
    )
    assert [fact["unreadable"] for fact in facts] == ["error"] * 4


@pytest.mark.parametrize("kind", [10, 13], ids=["groups", "signatures"])
@pytest.mark.parametrize(
    ("versions", "listed", "found"),
    [
        ([0x0304], [0x11EC, 0x0018, 0x0401], {"values": ["0x11EC", "0x0018"]}),
        ([0x0304, 0x0303], [0x11EC, 0x0401], {"values": ["0x11EC", "0x0401"]}),
        ([0x0303], [0x11EC, 0x0018, 0x0401], {"values": ["0x0018", "0x0401"]}),
        ([0x0303], [0x11EC, 0x0100], {"values": ["0x0100"]}),
        ([0x0303], [0x11EC], {"unreadable": "error"}),
        ([0x0304], [0x0401], {"unreadable": "error"}),
        ([0x0303], [], {"unreadable": "error"}),
    ],
    ids=[
        "tls-1.3",
        "both",
        "tls-1.2",
        "later-openssl",
        "none-for-1.2",
        "none-for-1.3",
        "none-sent",
    ],
)
def test_what_no_version_in_the_offer_uses_does_not_count(
    monkeypatch: pytest.MonkeyPatch,
    versions: list[int],
    listed: list[int],
    found: dict,
    kind: int,
) -> None:
    monkeypatch.setattr(check, "load", lambda _: object())
    data = struct.pack(f"!H{len(listed)}H", 2 * len(listed), *listed)
    offered = struct.pack(f"!B{len(versions)}H", 2 * len(versions), *versions)
    hello = client_hello([0x1302], {kind: data, 43: offered})
    known = {
        "old": {"code": "0x0018", "tls13": "3.0"},
        "certificates": {"code": "0x0401", "tls13": "never"},
        "since-4.0": {"code": "0x0100", "tls12": "4.0"},
        "new": {"code": "0x11EC", "tls12": "never"},
    }
    name = {10: "tls.groups", 13: "tls.signatures"}[kind]
    facts = check.ask(
        "os-gnutls",
        "libgnutls.so.30",
        lambda *_: ({"version": "3.8.9"}, hello, {name: ["old"]}),
        SHARED,
        {"groups": known, "signatures": known},
    )
    fact = next(fact for fact in facts if fact["check"] == name)
    if "values" in found:
        found = found | {"available": ["old"]}
    says = ("values", "available", "unreadable")
    assert {k: v for k, v in fact.items() if k in says} == found


# A library reads its config once, so this runs in a process of its own.
READ_FACTS = """
import json, sys
sys.path.insert(0, sys.argv[1])
import hyperi_tls_check as check
check.untrusted_part = lambda path: None
shared = json.loads(check.read_text(sys.argv[2]))
print(json.dumps(check.read_facts(shared, {})))
"""


def openssl_facts(tmp_path: Path, settings: str) -> list[dict]:
    """Return what this host's OpenSSL offers with these settings as its defaults."""
    config = tmp_path / "openssl.cnf"
    config.write_text(
        "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = held\n"
        f"[held]\n{settings}",
        encoding="utf-8",
    )
    ran = subprocess.run(
        [
            sys.executable,
            "-c",
            READ_FACTS,
            check.PROGRAM,
            str(CONTRACT / "compliance.json"),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={"OPENSSL_CONF": str(config)},
        check=True,
        timeout=60,
    )
    return [f for f in json.loads(ran.stdout) if f["target"]["id"] == "os-openssl"]


def test_openssl_with_tls_1_3_alone_offers_no_rsa_pkcs1_signature(
    tmp_path: Path,
) -> None:
    facts = openssl_facts(tmp_path, "MinProtocol = TLSv1.3\n")
    offered = {fact["check"]: fact["values"] for fact in facts}
    assert offered["tls.versions"] == ["0x0304"]
    assert "0x0804" in offered["tls.signatures"]
    assert not {"0x0401", "0x0501", "0x0601"} & set(offered["tls.signatures"])


@pytest.mark.parametrize(
    ("floor", "known"),
    [("", False), ("MinProtocol = TLSv1.2\n", True)],
    ids=["no-floor", "floor"],
)
def test_openssl_held_below_tls_1_3_says_whether_there_is_more(
    tmp_path: Path, floor: str, known: bool
) -> None:
    facts = openssl_facts(tmp_path, f"MaxProtocol = TLSv1.2\n{floor}")
    more = [fact["check"] for fact in facts if "unreadable" in fact]
    assert more == ([] if known else ["tls.versions"])
    offered = {fact["check"]: fact["values"] for fact in facts if "values" in fact}
    assert offered["tls.versions"] == ["0x0303"]
    assert "0x1302" not in offered["tls.ciphers"]
    assert "0x11EC" not in offered["tls.groups"]

    case = {
        "set": "tls",
        "boot": "b",
        "now": "2026-12-26T00:00:00Z",
        "interval_secs": 3600,
        "scan_uid": "0" * 32,
        "checker_hash": "",
        "product": {"name": check.NAME, "version": "1.2.3"},
        "device": {
            "hostname": "web1",
            "uid": "1",
            "os": {"name": "L", "type": "linux"},
        },
        "profile": "cnsa2",
        "state": None,
        "facts": facts,
    }
    only_1_2 = {"schema": 1, "name": "s", "version": "1", "versions": "TLSv1.2"}
    for profile, says in (
        ("cnsa2", "Fail"),
        (only_1_2, "Pass" if known else "Unknown"),
    ):
        sent, _ = judge.run_scan(case | {"profile": profile}, SHARED, SCHEMAS)
        verdict = {r["compliance"]["control"]: r["compliance"]["status"] for r in sent}
        assert verdict["tls.versions"] == says


def test_this_host_s_libraries_say_what_they_offer() -> None:
    own = {"groups": {"P-521": {"code": "0x0019"}, "secp256r1": {"code": "0x0017"}}}
    facts = {
        (fact["target"]["id"], fact["check"]): fact
        for fact in check.read_facts(SHARED, own)
    }
    assert not [fact for fact in facts.values() if "unreadable" in fact]
    has_gnutls = check.load("libgnutls.so.30") is not None
    for library in ("os-openssl", "os-gnutls") if has_gnutls else ("os-openssl",):
        assert "0x0304" in facts[library, "tls.versions"]["values"]
        assert "0x1302" in facts[library, "tls.ciphers"]["values"]
    can = facts["os-openssl", "tls.groups"]["available"]
    assert {"x25519", "secp256r1", "P-521"} <= set(can)
    assert "ed25519" in facts["os-openssl", "tls.signatures"]["available"]


def test_a_library_with_an_untrusted_config_is_unreadable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def untrusted(*_: object) -> None:
        raise check.Unreadable("untrusted")

    monkeypatch.setattr(check, "check_config", untrusted)
    facts = check.read_facts(SHARED, {})
    assert {fact.get("unreadable") for fact in facts} == {"untrusted"}


@pytest.mark.parametrize(
    ("trusted", "loads", "says"),
    [(False, True, "untrusted"), (True, False, "error")],
    ids=["writable", "broken"],
)
def test_a_library_it_can_t_use_is_unreadable(
    monkeypatch: pytest.MonkeyPatch, trusted: bool, loads: bool, says: str
) -> None:
    def cdll(path: str) -> object:
        if not loads:
            raise OSError(path)
        return object()

    monkeypatch.setattr(check, "untrusted_part", lambda p: None if trusted else p)
    monkeypatch.setattr(check, "native", lambda _: True)
    monkeypatch.setattr(check, "LIBRARIES", ("/etc",))
    monkeypatch.setattr(check.ctypes, "CDLL", cdll)
    facts = check.ask("os-openssl", "passwd", check.ask_openssl, SHARED, {})
    assert [fact["unreadable"] for fact in facts] == [says] * 4


@pytest.mark.parametrize(
    ("changed", "found"),
    [
        ({}, None),
        ({"/data/x.cnf": (1000, stat.S_IFREG | 0o644)}, "/data/x.cnf"),
        ({"/data/x.cnf": (0, stat.S_IFREG | 0o664)}, "/data/x.cnf"),
        ({"/data": (0, stat.S_IFDIR | 0o1777)}, "/data"),
        ({"/etc/link": (1000, stat.S_IFLNK | 0o777)}, "/etc/link"),
    ],
    ids=["roots", "target-owner", "target-group", "target-folder", "link-owner"],
)
def test_a_link_is_followed_to_what_someone_else_can_write(
    monkeypatch: pytest.MonkeyPatch,
    changed: dict[str, tuple[int, int]],
    found: str | None,
) -> None:
    # A relative link to /dev/null gives a path such as this.
    assert check.untrusted_part(os.devnull) is None
    assert check.untrusted_part("/etc/../dev/null") is None
    folder, file = (0, stat.S_IFDIR | 0o755), (0, stat.S_IFREG | 0o644)
    tree = {"/": folder, "/etc": folder, "/data": folder, "/data/x.cnf": file}
    tree["/etc/link"] = (0, stat.S_IFLNK | 0o777)
    tree |= changed

    def lstat(path: str) -> os.stat_result:
        uid, mode = tree[os.path.normpath(path)]
        return os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    monkeypatch.setattr(check.os, "lstat", lstat)
    monkeypatch.setattr(check.os, "readlink", lambda _: "../data/x.cnf")
    monkeypatch.setattr(check.os.path, "realpath", lambda path: path)
    part = check.untrusted_part("/etc/link")
    assert (part and os.path.normpath(part)) == found


def test_a_scan_writes_its_records_then_its_state(
    host: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config: dict[str, object] = {"version": "1.2.3", "profile": "cnsa2"}
    monkeypatch.setattr(check, "refusal", lambda _: None)
    monkeypatch.setattr(check, "load_contract", lambda: (judge, SHARED, SCHEMAS))

    def scan() -> list[dict]:
        before = len(records(host))
        (host / "CONFIG").write_text(json.dumps(config), encoding="utf-8")
        assert check.main([]) == 0
        return records(host)[before:]

    product, *checks, summary = scan()
    assert product["app"]["version"] == "1.2.3"
    assert summary["report"]["checks"] == len(checks) > 0
    assert summary["report"]["reason"] == "start"
    state = (host / "STATE").read_text(encoding="utf-8")
    assert json.loads(state)["full"] == summary["time"]

    (again,) = scan()
    assert again["report"]["reason"] == "interval"

    config["profile"] = "cnsa2-strict"
    assert scan()[-1]["report"]["reason"] == "start"

    # A mistake in the config is the judge's to name, whatever it is.
    for profile in ({"schema": 1, "name": "a", "version": "1", "names": []}, 7):
        config["profile"] = profile
        (wrong,) = scan()
        assert wrong["compliance"]["status_code"] == "profile_error"

    # The library is asked for the names a profile adds.
    asked: list[object] = []
    facts = check.read_facts(SHARED, {})
    monkeypatch.setattr(
        check, "read_facts", lambda _, added: asked.append(added) or facts
    )
    names = {"groups": {"site-group": {"code": "0x11EB"}}}
    config["profile"] = {"schema": 1, "name": "a", "version": "1", "names": names}
    scan()
    assert asked == [names]

    config["profile"] = "cnsa2"
    state = (host / "STATE").read_text(encoding="utf-8")

    def full_disk(_records: list) -> None:
        raise OSError("no space left")

    monkeypatch.setattr(check, "write_records", full_disk)
    with pytest.raises(OSError, match="no space left"):
        check.main([])
    assert (host / "STATE").read_text(encoding="utf-8") == state


@pytest.mark.parametrize("start", [True, False], ids=["start", "daily"])
def test_the_product_record_is_the_contract_s_example(start: bool) -> None:
    name = "start" if start else "daily"
    example = json.loads(
        (CONTRACT / f"examples/product-{name}.json").read_text(encoding="utf-8")
    )
    case = {
        "product": {"name": check.NAME, "version": example["app"]["version"]},
        "device": example["device"],
    }
    assert check.product_record(case, example["time"], start) == example


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("web1.example\n", "web1.example"),
        ("\n # a comment\n  web_1 \nweb2\n", "web_1"),
        ("web1 # web\nweb2\n", None),
        ("web-????\n", None),
        ("w" * 253, "w" * 253),
        ("w" * 254, None),
        ("", None),
        ("localhost\n", None),
        ("Localhost.localdomain\n", None),
        ("web1.localhost\n", None),
        ("web1.localhost.\n", None),
        ("localhost.example\n", "localhost.example"),
        (None, None),
    ],
    ids=[
        "set",
        "comment",
        "two-words",
        "filled-in-by-systemd",
        "longest",
        "too-long",
        "empty",
        "localhost",
        "localdomain",
        "under-localhost",
        "final-dot",
        "a-name",
        "missing",
    ],
)
def test_the_name_set_on_the_host_comes_first(
    monkeypatch: pytest.MonkeyPatch, text: str | None, name: str | None
) -> None:
    def read_text(path: str) -> str:
        assert path == "/etc/hostname"
        if text is None:
            raise FileNotFoundError(path)
        return text

    real = check.read_text
    monkeypatch.setattr(check, "read_text", read_text)
    assert check.host_name() == (name or os.uname().nodename)

    # The records hold it whole.
    monkeypatch.setattr(
        check, "read_text", lambda p: (read_text if p == "/etc/hostname" else real)(p)
    )
    assert check.device()["hostname"] == check.host_name()


def test_what_it_must_not_run_with_is_named_with_the_reason(tmp_path: Path) -> None:
    gone = str(tmp_path / "gone")
    assert check.untrusted_part("/etc/passwd") is None
    assert check.refusal(["/etc/passwd"]) is None
    assert check.refusal(["/etc/passwd", str(tmp_path)]) == {
        "path": str(tmp_path),
        "why": "writable",
    }
    assert check.refusal([gone]) == {"path": gone, "why": "unread"}


def test_every_file_that_decides_what_it_does_is_looked_at(
    host: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    drop_in = host / "hyperi-tls.service.d"
    drop_in.mkdir()
    (drop_in / "a.conf").touch()
    (host / "hyperi-tls.timer").touch()
    looked_at: list[str] = []

    def refusal(paths: list[str]) -> dict | None:
        if len(paths) == 1:
            return None
        looked_at.extend(paths)
        return {"path": "/x", "why": "writable"}

    monkeypatch.setattr(check, "refusal", refusal)
    assert check.main([]) == 1
    program = Path(check.PROGRAM)
    for path in (
        program,
        program / "hyperi_tls_judge.py",
        host / "CONFIG",
        host / "hyperi-tls.timer",
        drop_in,
        drop_in / "a.conf",
    ):
        assert str(path) in looked_at


def test_root_must_not_run_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check.os, "geteuid", lambda: 0)
    assert check.main([]) == check.main(["--check-profile"]) == 2


@pytest.mark.parametrize(
    ("profile", "code", "says"),
    [
        ("cnsa2-strict", 0, ""),
        ("cnsa3", 1, "no built-in profile is named cnsa3\n"),
        (
            {"schema": 1, "name": "a", "version": "1", "groups": {"allow": "x25591"}},
            1,
            "x25591 is not a known name\n",
        ),
    ],
    ids=["built-in", "no-such-profile", "wrong-name"],
)
def test_a_profile_is_checked_before_it_is_installed(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    profile: object,
    code: int,
    says: str,
) -> None:
    schemas = {
        "profile": json.loads(
            (CONTRACT / "schema/profile.schema.json").read_text(encoding="utf-8")
        )
    }
    monkeypatch.setattr(check, "program_files", lambda: ["/etc/passwd"])
    monkeypatch.setattr(check, "load_contract", lambda: (judge, SHARED, schemas))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"profile": profile})))
    assert check.main(["--check-profile"]) == code
    assert capsys.readouterr().out.endswith(says)


def test_a_check_that_would_not_run_sends_one_summary(
    host: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(check, "program_files", lambda: [str(host)])
    assert check.main([]) == 1
    assert capsys.readouterr().err == f"not run: {host} {NOT_ROOTS}\n"
    (sent,) = records(host)
    assert sent["compliance"]["status_code"] == "untrusted"
    assert sent["compliance"]["status_detail"] == f"{host} {NOT_ROOTS}"
    assert sent["metadata"]["product"]["version"] == "unknown"


@pytest.mark.parametrize(
    ("config", "error"),
    [("not JSON", "JSONDecodeError"), (None, "FileNotFoundError")],
    ids=["not-json", "unreadable"],
)
def test_an_unexpected_error_sends_one_summary_and_keeps_the_state(
    host: Path, monkeypatch: pytest.MonkeyPatch, config: str | None, error: str
) -> None:
    if config is not None:
        (host / "CONFIG").write_text(config, encoding="utf-8")
    (host / "STATE").write_text("kept", encoding="utf-8")
    monkeypatch.setattr(check, "refusal", lambda _: None)
    monkeypatch.setattr(check, "load_contract", lambda: (judge, SHARED, {}))
    with pytest.raises((ValueError, OSError)):
        check.main([])
    (sent,) = records(host)
    assert sent["compliance"]["status_code"] == "error"
    detail = f"the check stopped on an error ({error})"
    assert sent["compliance"]["status_detail"] == detail
    assert sent["report"]["checker_hash"] == sent["profile"]["name"] == ""
    assert (host / "STATE").read_text("utf-8") == "kept"


def test_a_config_brings_each_file_it_includes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    folder = tmp_path / "conf.d"
    folder.mkdir()
    (folder / "a.cnf").touch()
    (folder / "B.CONF").touch()
    (folder / "notes.txt").touch()
    policy = tmp_path / "policy"
    policy.write_text(f"  .include = {tmp_path}/openssl.cnf\n", encoding="utf-8")
    (folder / "masked.cnf").symlink_to(os.devnull)
    main = tmp_path / "openssl.cnf"
    main.write_text(
        f".include {policy}\n.include {str(folder)[1:]}\n.include {tmp_path}/none\n",
        encoding="utf-8",
    )
    looked_at: list[str] = []
    monkeypatch.setattr(check, "untrusted_part", looked_at.append)
    check.check_config(str(main), 4096)
    read = (
        main,
        policy,
        folder,
        *(folder / n for n in ("a.cnf", "B.CONF", "masked.cnf")),
    )
    assert set(looked_at) == {str(p) for p in read}

    # Nothing is opened before it has been looked at, as a pipe there would hang.
    os.mkfifo(folder / "pipe.cnf")
    monkeypatch.setattr(
        check, "untrusted_part", lambda p: p if p.endswith("pipe.cnf") else None
    )
    with pytest.raises(check.Unreadable, match="untrusted"):
        check.check_config(str(main), 4096)

    monkeypatch.setattr(check, "untrusted_part", lambda _: None)
    with pytest.raises(check.Unreadable, match="error"):
        check.check_config(str(main), 4096)
    (folder / "pipe.cnf").unlink()
    monkeypatch.setattr(check, "MAX_INCLUDES", 3)
    with pytest.raises(check.Unreadable, match="too_large"):
        check.check_config(str(main), 4096)

    for line, says in (
        (".pragma = includedir:/srv\n.include x.cnf\n", "error"),
        ('.include "/srv/x.cnf"\n', "error"),
        (".include /srv/link/../x.cnf\n", "error"),
        (".include /srv/link/..\n", "error"),
        ("#" * 64, "too_large"),
    ):
        policy.write_text(line, encoding="utf-8")
        with pytest.raises(check.Unreadable, match=says):
            check.check_config(str(policy), 60)

    # The limit is on all of them together.
    monkeypatch.setattr(check, "MAX_INCLUDES", 256)
    policy.write_text("#" * 64, encoding="utf-8")
    whole = main.stat().st_size + 64
    check.check_config(str(main), whole)
    with pytest.raises(check.Unreadable, match="too_large"):
        check.check_config(str(main), whole - 1)

    def denied(path: str) -> None:
        raise PermissionError(path)

    # Not even its name can be looked up.
    monkeypatch.setattr(check.os, "stat", denied)
    with pytest.raises(check.Unreadable, match="permission_denied"):
        check.check_config(str(policy), 4096)


def test_a_state_that_is_not_json_counts_as_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state.json"
    monkeypatch.setattr(check, "STATE", str(state))
    assert check.last_state() is None
    for text in ("[" * 100_000, '{"full":'):
        state.write_text(text, encoding="utf-8")
        assert check.last_state() is None


def test_records_go_on_the_end_of_a_file_that_is_there(host: Path) -> None:
    file = host / "RECORDS"
    check.write_records([{"a": 1}])
    check.write_records([{"b": 2}, {"c": 3}])
    assert file.read_text(encoding="ascii") == '{"a":1}\n{"b":2}\n{"c":3}\n'

    # A full disk cut the last write short.
    file.write_text('{"a":1}\n{"b"', encoding="ascii")
    check.write_records([{"d": 4}])
    assert file.read_text(encoding="ascii") == '{"a":1}\n{"b"\n{"d":4}\n'

    file.unlink()
    with pytest.raises(FileNotFoundError):
        check.write_records([{"e": 5}])
    file.symlink_to(host / "elsewhere")
    with pytest.raises(OSError, match="symbolic links"):
        check.write_records([{"e": 5}])


def test_the_release_tarball_has_every_file_the_role_installs() -> None:
    root = Path(__file__).resolve().parent.parent
    role = Path("roles/hyperi_audit")
    tasks = (root / role / "tasks/compliance.yml").read_text(encoding="utf-8")
    names = re.findall(r"src: ([\w./-]+),|loop: \[(hyperi-tls\.\w+), (.+?)\]", tasks)
    files = [
        Path(os.path.normpath(role / "files" / name))
        for found in names
        for name in found
        if name
    ]
    assert len(files) == 9
    # The role reads its version and the keys' ATT&CK ids there. An ignored folder
    # says nothing of its files.
    files += [Path("CHANGELOG.md"), Path("shared/rules/labels/linux.json")]
    paths = {str(p) for file in files for p in (file, *file.parents)} - {"."}
    cmd = ["git", "-C", str(root), "check-attr", "export-ignore", "--", *paths]
    said = subprocess.run(
        cmd, capture_output=True, check=True, encoding="utf-8", timeout=30
    ).stdout.splitlines()
    assert set(said) == {f"{path}: export-ignore: unspecified" for path in paths}
    assert all((root / file).is_file() for file in files)
