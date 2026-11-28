from decimal import Decimal
from types import SimpleNamespace

from cicflowmeter.features.packet_time import PacketTime


def test_timestamp_preserves_utc_microseconds():
    packet = SimpleNamespace(time=Decimal('1700000000.123456'))
    flow = SimpleNamespace(packets=[(packet, None)])
    assert PacketTime(flow).get_timestamp() == '2023-11-14T22:13:20.123456+00:00'
