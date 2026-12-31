"""pytest fixtures for the Docker test harness."""

import time
from collections.abc import Iterator, Mapping

import pytest

import harness


@pytest.fixture(scope="session")
def network() -> Iterator[str]:
    """Create the harness network for the whole run."""
    harness.run(["docker", "network", "create", harness.NETWORK], check=False)
    yield harness.NETWORK
    harness.run(["docker", "network", "rm", harness.NETWORK], check=False)


@pytest.fixture(scope="session")
def receiver(network: str) -> Iterator[str]:
    """Run one syslog receiver that every distro under test forwards into."""
    harness.build_receiver()
    harness.run(["docker", "rm", "-f", harness.RECEIVER_NAME], check=False)
    harness.run(
        [
            "docker",
            "run",
            "-d",
            "--name",
            harness.RECEIVER_NAME,
            "--network",
            network,
            harness.RECEIVER_IMAGE,
        ]
    )
    time.sleep(2)
    yield harness.RECEIVER_NAME
    # harness.run captures output, so print the receiver's log or it is lost.
    logs = harness.run(["docker", "logs", harness.RECEIVER_NAME], check=False)
    print(f"--- receiver rsyslogd stdout ---\n{logs.stdout}")
    print(f"--- receiver rsyslogd stderr ---\n{logs.stderr}")
    harness.run(["docker", "rm", "-f", harness.RECEIVER_NAME], check=False)


def _representative_distro() -> Mapping:
    return next(d for d in harness.DISTROS if not d.get("eol"))


@pytest.fixture(scope="module")
def representative(network: str) -> Iterator[tuple[Mapping, str]]:
    """One running current distro, shared by the tests in a module.

    Role-side logic (profile selection, input validation) is the same on every
    target, so one distro covers it. Cross-distro coverage is test_forwarding.py.
    """
    distro = _representative_distro()
    harness.bake(distro)
    name = harness.start_uut(distro)
    yield distro, name
    harness.teardown_uut(distro)


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Mark best-effort distros `eol`, so CI can run them as a separate job.

    The deploy and arrival tests go last, because they lock the kernel's audit rules.
    """
    last = ["test_deploy.py", "test_arrival.py"]
    items.sort(
        key=lambda item: item.path.name in last and last.index(item.path.name) + 1
    )
    for item in items:
        call = getattr(item, "callspec", None)
        distro = call.params.get("distro") if call else None
        if distro and (distro.get("eol") or distro.get("optional")):
            item.add_marker(pytest.mark.eol)
