from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace

from tests.utils.assertions import expect

_CONFTEST_PATH = Path(__file__).resolve().parents[1] / "conftest.py"


def _load_conftest():
    spec = spec_from_file_location("r2morph_test_conftest", _CONFTEST_PATH)
    if spec is None or spec.loader is None:
        raise AssertionError("could not load tests/conftest.py")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_faulthandler_is_disabled_only_on_windows(monkeypatch) -> None:
    module = _load_conftest()
    disabled: list[bool] = []
    monkeypatch.setattr(module, "faulthandler", SimpleNamespace(disable=lambda: disabled.append(True)))

    monkeypatch.setattr(module, "os", SimpleNamespace(name="nt"))
    module.pytest_sessionstart(None)
    expect(disabled == [True])

    disabled.clear()
    monkeypatch.setattr(module, "os", SimpleNamespace(name="posix"))
    module.pytest_sessionstart(None)
    expect(not disabled)
