from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from dissect.target.exceptions import UnsupportedPluginError
from dissect.target.plugins.apps.productivity.msoffice import MSOffice
from dissect.target.plugins.os.windows.lsa import LSAPlugin


def test_msoffice_check_compatible_missing_key_message() -> None:
    target = MagicMock()
    target.has_function.return_value = True
    target.registry.keys.return_value = []
    plugin = MSOffice(target)

    with pytest.raises(UnsupportedPluginError, match=r"Registry key not found: Software\\Microsoft\\Office"):
        plugin.check_compatible()


def test_lsa_check_compatible_missing_key_message() -> None:
    target = MagicMock()
    target.has_function.return_value = True
    target.registry.keys.return_value = []
    plugin = LSAPlugin(target)

    with pytest.raises(UnsupportedPluginError, match=r"Registry key not found: "):
        plugin.check_compatible()
