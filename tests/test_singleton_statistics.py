from cicflowmeter.utils import get_statistics


def test_singleton_statistics():
    assert get_statistics([7]) == {'total': 7, 'max': 7, 'min': 7, 'mean': 7, 'std': 0}


def test_empty_statistics():
    assert get_statistics([]) == {'total': 0, 'max': 0, 'min': 0, 'mean': 0, 'std': 0}
