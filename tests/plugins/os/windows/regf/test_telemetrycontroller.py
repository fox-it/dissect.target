from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.helpers.regutil import VirtualKey
from dissect.target.plugins.os.windows.regf.telemetrycontroller import TelemetryControllerPlugin

if TYPE_CHECKING:
    from dissect.target.helpers.regutil import VirtualHive
    from dissect.target.target import Target

TELEMETRY_CONTROLLER_KEY = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\TelemetryController"


def add_subkey(hive: VirtualHive, name: str, values: dict[str, str | int]) -> None:
    path = f"{TELEMETRY_CONTROLLER_KEY}\\{name}"
    key = VirtualKey(hive, path)
    for value_name, value in values.items():
        key.add_value(value_name, value)
    hive.map_key(path, key)


def test_telemetrycontroller(target_win_users: Target, hive_hklm: VirtualHive) -> None:
    """Test if we can find commands configured in the Windows Telemetry TelemetryController registry key."""
    add_subkey(
        hive_hklm,
        "DeviceCensus",
        {"Command": "%windir%\\system32\\DeviceCensus.exe", "Nightly": 1},
    )
    add_subkey(
        hive_hklm,
        "Evil",
        {"Command": "C:\\Windows\\Temp\\payload.exe -arg", "Nightly": 1, "Maintenance": 0, "Oobe": 1},
    )
    add_subkey(hive_hklm, "Empty", {})

    target_win_users.add_plugin(TelemetryControllerPlugin)
    records = sorted(target_win_users.telemetrycontroller(), key=lambda record: record.name)

    assert len(records) == 3

    assert records[0].name == "DeviceCensus"
    assert records[0].command.executable == "%windir%\\system32\\DeviceCensus.exe"
    assert records[0].nightly
    assert records[0].maintenance is None
    assert records[0].oobe is None

    assert records[1].name == "Empty"
    assert records[1].command is None
    assert records[1].nightly is None

    assert records[2].name == "Evil"
    assert records[2].command.executable == "C:\\Windows\\Temp\\payload.exe"
    assert records[2].command.args == ("-arg",)
    assert records[2].nightly
    assert records[2].maintenance is not None
    assert not records[2].maintenance
    assert records[2].oobe
    assert records[2].source == f"HKEY_LOCAL_MACHINE\\{TELEMETRY_CONTROLLER_KEY}"
    assert records[2].regf_key_path.endswith(f"{TELEMETRY_CONTROLLER_KEY}\\Evil")


def test_telemetrycontroller_unsupported(target_win_users: Target) -> None:
    """Test if the plugin is incompatible with targets without a TelemetryController registry key."""
    with pytest.raises(UnsupportedPluginError):
        TelemetryControllerPlugin(target_win_users).check_compatible()
