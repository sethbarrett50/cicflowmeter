import subprocess
import sys

import pytest


@pytest.mark.parametrize('module', ['cicflowmeter.cli', 'cicflowmeter.sniffer'])
def test_module_help(module):
    result = subprocess.run(
        [sys.executable, '-m', module, '--help'],
        capture_output=True,
        text=True,
        check=True,
    )
    assert 'usage:' in result.stdout
    assert '--file' in result.stdout
