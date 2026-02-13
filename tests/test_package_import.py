"""Test that the pentest_workflow package can be imported."""

import sys
from pathlib import Path

# Add src directory to path
src_path = Path(__file__).parent.parent / "src"
sys.path.insert(0, str(src_path))


def test_package_import():
    """Test that the package can be imported."""
    import pentest_workflow

    assert hasattr(pentest_workflow, '__version__')
    assert hasattr(pentest_workflow, '__author__')
    assert hasattr(pentest_workflow, '__description__')

    assert pentest_workflow.__version__ == "0.1.0"
    assert pentest_workflow.__author__ == "Pentest Workflow Team"
    assert "security testing" in pentest_workflow.__description__.lower()


def test_package_metadata():
    """Test package metadata is correct."""
    import pentest_workflow

    assert isinstance(pentest_workflow.__version__, str)
    assert isinstance(pentest_workflow.__author__, str)
    assert isinstance(pentest_workflow.__description__, str)


if __name__ == "__main__":
    test_package_import()
    test_package_metadata()
    print("All tests passed!")
