from __future__ import annotations

import pytest

from snareline import MemorySink, Monitor, State


@pytest.fixture
def state(tmp_path):
    return State.init(tmp_path / ".snareline")


@pytest.fixture
def sink():
    return MemorySink()


@pytest.fixture
def monitor(state, sink):
    return Monitor(
        registry=state.registry(),
        keys=state.keys(),
        config=state.config,
        sessions_dir=state.sessions_dir,
        sinks=[sink],
    )


@pytest.fixture
def aws(state):
    """An AWS decoy registered in the state directory, plus a fresh monitor that knows it."""
    reg = state.registry()
    d = reg.create("aws", "test")
    reg.save()
    return d


def make_monitor(state, sink, **cfg):
    for k, v in cfg.items():
        setattr(state.config, k, v)
    return Monitor(
        registry=state.registry(), keys=state.keys(), config=state.config, sessions_dir=state.sessions_dir, sinks=[sink]
    )
