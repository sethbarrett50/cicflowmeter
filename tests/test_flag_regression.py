from types import SimpleNamespace

import pytest

from scapy.all import IP, TCP, UDP

from cicflowmeter.features.context import PacketDirection
from cicflowmeter.features.flag_count import FlagCount


@pytest.mark.parametrize(
    'flag, mask',
    [('FIN', 1), ('SYN', 2), ('RST', 4), ('PSH', 8), ('ACK', 16), ('URG', 32), ('ECE', 64), ('CWR', 128)],
)
def test_flag_count(flag, mask):
    flow = SimpleNamespace(
        packets=[
            (IP() / TCP(flags=mask), PacketDirection.FORWARD),
            (IP() / TCP(flags=255 ^ mask), PacketDirection.REVERSE),
            (IP() / UDP(), PacketDirection.FORWARD),
        ],
    )
    counter = FlagCount(flow)
    assert counter.count(flag) == 1
    assert counter.count(flag, PacketDirection.FORWARD) == 1
    assert counter.count(flag, PacketDirection.REVERSE) == 0
