"""The TLS reader: the ClientHello it parses, and what it refuses to trust."""

import json
import struct
from pathlib import Path

import hyperi_tls_check as check
import hyperi_tls_judge as judge
import pytest

CONTRACT = Path(check.PROGRAM).parent / "compliance"
SHARED = json.loads((CONTRACT / "compliance.json").read_text(encoding="utf-8"))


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


def test_a_hello_cut_short_is_an_error_for_every_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(check, "load", lambda _: object())
    cut = client_hello([0x1302], {43: b"\x02\x03\x04"})[:-4]
    facts = check.ask(
        "os-openssl", "libssl.so.3", lambda *_: ({"version": "3"}, cut, {}), SHARED
    )
    assert [fact["unreadable"] for fact in facts] == ["error"] * 4


def test_this_host_s_libraries_say_what_they_offer() -> None:
    facts = check.read_facts(SHARED)
    versions = {
        fact["target"]["id"]: fact["values"]
        for fact in facts
        if fact["check"] == "tls.versions"
    }
    assert "0x0304" in versions["os-openssl"]


def test_root_alone_can_write_the_hosts_own_files() -> None:
    assert check.untrusted_part("/etc/passwd") is None


def test_a_file_someone_else_can_write_is_found_through_a_link(tmp_path: Path) -> None:
    mine = tmp_path / "mine"
    mine.write_text("", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(mine)
    assert check.untrusted_part(str(mine)) == str(mine)
    assert check.untrusted_part(str(link)) == str(link)
    assert check.untrusted_part("/proc/self/cwd") is not None


def test_a_scan_writes_its_records_then_its_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("CONFIG", "STATE", "RECORDS"):
        monkeypatch.setattr(check, name, str(tmp_path / name))
    config = {"version": "1.2.3", "profile": "cnsa2"}
    (tmp_path / "CONFIG").write_text(json.dumps(config), encoding="utf-8")
    schemas = {
        name: json.loads((CONTRACT / f"schema/{name}.schema.json").read_text("utf-8"))
        for name in ("profile", "checks", "state")
    }
    for _ in range(2):
        check.scan(judge, SHARED, schemas, config)
    sent = (tmp_path / "RECORDS").read_text(encoding="ascii").splitlines()
    product, *checks, summary, again = map(json.loads, sent)
    assert product["app"]["version"] == "1.2.3"
    assert summary["report"]["checks"] == len(checks) > 0
    assert again["report"]["reason"] == "interval"
    state = json.loads((tmp_path / "STATE").read_text(encoding="utf-8"))
    assert state["full"] == summary["time"]


def test_what_it_must_not_run_with_is_named_with_the_reason(tmp_path: Path) -> None:
    gone = str(tmp_path / "gone")
    assert check.refusal(["/etc/passwd"]) is None
    assert check.refusal(["/etc/passwd", str(tmp_path)]) == {
        "path": str(tmp_path),
        "why": "writable",
    }
    assert check.refusal([gone]) == {"path": gone, "why": "unread"}


def test_a_check_that_would_not_run_sends_one_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    records = tmp_path / "records.ndjson"
    monkeypatch.setattr(check, "RECORDS", str(records))
    monkeypatch.setattr(check, "CONFIG", str(tmp_path / "config.json"))
    monkeypatch.setattr(check, "program_files", lambda: [str(tmp_path)])
    assert check.main([]) == 1
    detail = f"{tmp_path} can be changed by an account that is not an administrator"
    assert capsys.readouterr().err == f"not run: {detail}\n"
    (sent,) = map(json.loads, records.read_text(encoding="ascii").splitlines())
    assert sent["compliance"]["status_detail"] == detail
    assert sent["metadata"]["product"]["version"] == "unknown"


def test_an_unexpected_error_sends_one_summary_and_keeps_the_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("CONFIG", "STATE", "RECORDS"):
        monkeypatch.setattr(check, name, str(tmp_path / name))
    (tmp_path / "CONFIG").write_text("not JSON", encoding="utf-8")
    (tmp_path / "STATE").write_text("kept", encoding="utf-8")
    monkeypatch.setattr(check, "program_files", lambda: ["/etc/passwd"])
    monkeypatch.setattr(check, "load_contract", lambda: check.json.loads("{"))
    with pytest.raises(json.JSONDecodeError):
        check.main([])
    (sent,) = map(json.loads, (tmp_path / "RECORDS").read_text("ascii").splitlines())
    assert sent["compliance"]["status_code"] == "error"
    detail = "the check stopped on an error (JSONDecodeError)"
    assert sent["compliance"]["status_detail"] == detail
    assert sent["report"]["checker_hash"] == sent["profile"]["name"] == ""
    assert (tmp_path / "STATE").read_text("utf-8") == "kept"


def test_a_config_file_brings_the_files_it_includes(tmp_path: Path) -> None:
    folder = tmp_path / "conf.d"
    folder.mkdir()
    (folder / "a.cnf").write_text("", encoding="utf-8")
    policy = tmp_path / "policy"
    policy.write_text(f"  .include = {tmp_path}/openssl.cnf\n", encoding="utf-8")
    main = tmp_path / "openssl.cnf"
    main.write_text(
        f".include {policy}\n.include {folder}\n.include {tmp_path}/none\n",
        encoding="utf-8",
    )
    assert set(check.included(str(main))) == {
        str(main),
        str(policy),
        str(folder),
        str(folder / "a.cnf"),
    }
    with pytest.raises(check.Unreadable, match="untrusted"):
        check.check_config(check.included(str(main)))


def test_a_state_that_is_not_json_counts_as_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "state.json"
    monkeypatch.setattr(check, "STATE", str(state))
    assert check.last_state() is None
    state.write_text("[" * 100_000, encoding="utf-8")
    assert check.last_state() is None


def test_a_full_file_moves_aside_and_no_link_is_followed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    records = tmp_path / "records.ndjson"
    monkeypatch.setattr(check, "RECORDS", str(records))
    check.write_records([{"a": 1}])
    check.write_records([{"b": 2}])
    assert records.read_text(encoding="ascii") == '{"a":1}\n{"b":2}\n'
    monkeypatch.setattr(check, "ROTATE_BYTES", 16)
    check.write_records([{"c": 3}])
    assert records.read_text(encoding="ascii") == '{"c":3}\n'
    assert (tmp_path / "records.ndjson.1").read_text(encoding="ascii").endswith("2}\n")

    records.unlink()
    records.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(OSError, match="symbolic links"):
        check.write_records([{"d": 4}])
