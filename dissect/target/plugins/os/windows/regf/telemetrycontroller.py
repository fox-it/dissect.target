from __future__ import annotations

from typing import TYPE_CHECKING

from dissect.target.exceptions import RegistryError, UnsupportedPluginError
from dissect.target.plugin import Plugin, export
from dissect.target.plugins.os.windows.generic import UserRegistryRecordDescriptor

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.target.helpers.regutil import RegistryKey

TelemetryControllerRecord = UserRegistryRecordDescriptor(
    "windows/registry/telemetrycontroller",
    [
        ("datetime", "ts"),
        ("string", "name"),
        ("command", "command"),
        ("boolean", "nightly"),
        ("boolean", "maintenance"),
        ("boolean", "oobe"),
        ("string", "source"),
    ],
)


class TelemetryControllerPlugin(Plugin):
    """Windows Telemetry (CompatTelRunner.exe) TelemetryController plugin."""

    KEY = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\TelemetryController"

    def check_compatible(self) -> None:
        if not next(self.target.registry.keys(self.KEY), None):
            raise UnsupportedPluginError("No TelemetryController registry key found")

    @export(record=TelemetryControllerRecord)
    def telemetrycontroller(self) -> Iterator[TelemetryControllerRecord]:
        """Return the commands configured for Windows Telemetry (CompatTelRunner.exe) in the registry.

        The Windows Compatibility Telemetry binary ``CompatTelRunner.exe`` reads the subkeys of the
        ``AppCompatFlags\\TelemetryController`` registry key and executes the ``Command`` value of each subkey.
        It is started by the ``\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser``
        scheduled task and runs as SYSTEM. An attacker with administrative privileges can add a subkey with an
        arbitrary ``Command`` to gain persistent code execution as SYSTEM. The DWORD values ``Nightly``,
        ``Maintenance`` and ``Oobe`` control in which run modes the command is executed.

        Every subkey of the TelemetryController key is returned, including the ones created by Windows itself
        (e.g. ``%windir%\\system32\\CompatTelRunner.exe`` or ``%windir%\\system32\\DeviceCensus.exe`` commands).
        Subkeys with a command that does not belong to Windows telemetry warrant further investigation.

        References:
            - https://www.trustedsec.com/blog/abusing-windows-telemetry-for-persistence/
            - https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_telemetry_persistence.yml
            - https://attack.mitre.org/techniques/T1053/005/

        Yields TelemetryControllerRecords with fields:

        .. code-block:: text

            hostname (string): The target hostname.
            domain (string): The target domain.
            ts (datetime): The last modified timestamp of the TelemetryController subkey.
            name (string): The name of the TelemetryController subkey.
            command (command): The command that CompatTelRunner.exe executes.
            nightly (boolean): Whether the Nightly value is set (daily run mode).
            maintenance (boolean): Whether the Maintenance value is set (maintenance run mode).
            oobe (boolean): Whether the Oobe value is set (out-of-box experience run mode).
            source (string): The registry key the subkey was found under.
            regf_hive_path (string): The hive file that contains the registry key.
            regf_key_path (string): The key's full path in the registry.
        """
        for key in self.target.registry.keys(self.KEY):
            for subkey in key.subkeys():
                yield TelemetryControllerRecord(
                    ts=subkey.ts,
                    name=subkey.name,
                    command=_value(subkey, "Command") or None,
                    nightly=_flag(subkey, "Nightly"),
                    maintenance=_flag(subkey, "Maintenance"),
                    oobe=_flag(subkey, "Oobe"),
                    source=self.KEY,
                    _target=self.target,
                    _key=subkey,
                    _user=self.target.registry.get_user(subkey),
                )


def _value(key: RegistryKey, name: str) -> str | int | None:
    try:
        return key.value(name).value
    except RegistryError:
        return None


def _flag(key: RegistryKey, name: str) -> bool | None:
    value = _value(key, name)
    if value is None:
        return None
    try:
        return int(value) != 0
    except (TypeError, ValueError):
        return None
