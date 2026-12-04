import os
import shutil

import pytest

from firewall import render
from lab import cli, rootcheck
from lab.topology import load


def pytest_collection_modifyitems(items):
    if os.geteuid() != 0 or not shutil.which("ip") or not shutil.which("nft"):
        skip = pytest.mark.skip(reason="integration tests need root, iproute2 and nft")
        for item in items:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def lab():
    topo = load()
    rootcheck.save_baseline()
    cli.up(topo)
    yield topo
    cli.down(topo, quiet=True)


@pytest.fixture(scope="module")
def no_firewall(lab):
    render.flush(lab)
    return lab


@pytest.fixture(scope="module")
def firewall(lab):
    render.apply(lab)
    return lab
