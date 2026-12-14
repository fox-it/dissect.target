from __future__ import annotations

from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest

from dissect.target import plugin
from dissect.target.plugins.os.default._os import DefaultOSPlugin

if TYPE_CHECKING:
    from dissect.target.target import Target


@pytest.mark.parametrize(
    ("method_name", "result"),
    [
        ("hostname", None),
        ("domain", None),
        ("ips", []),
        ("version", None),
        ("os", "default"),
        ("architecture", None),
    ],
)
def test_default_plugin_property_methods(
    target_default: Target,
    method_name: str,
    result: None | str | list,
) -> str:
    os_plugin = DefaultOSPlugin(target_default)
    attr = getattr(os_plugin, method_name)
    assert attr == result


def test_default_plugin_domain_without_plugin_lookup(target_default: Target) -> None:
    # Record descriptors read target.domain for every record, so it should not search the plugins
    with patch.object(plugin, "lookup", wraps=plugin.lookup) as mock_lookup:
        assert target_default.domain is None
        assert target_default.domain is None

    mock_lookup.assert_not_called()
