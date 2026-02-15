"""
Pytest configuration for mock environment tests.

This module imports and exposes fixtures from the fixtures module.
"""

# Import fixtures to make them available to pytest
from tests.mock_environment.fixtures import *  # noqa: F401, F403
