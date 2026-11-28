import pytest

from scapy.all import IP, UDP

from cicflowmeter.features.context import PacketDirection
from cicflowmeter.flow import Flow


def test_active_idle_uses_absolute_packet_times():
    packet = IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=1234, dport=5678)
    packet.time = 100.0
    flow = Flow(packet, PacketDirection.FORWARD)
    for timestamp in (101.0, 108.0, 110.0):
        following = packet.copy()
        following.time = timestamp
        flow.add_packet(following, PacketDirection.FORWARD)
    data = flow.get_data()
    assert data['active_min'] == pytest.approx(1.0)
    assert data['active_max'] == pytest.approx(2.0)
    assert data['idle_mean'] == pytest.approx(7.0)
    assert flow.get_data() == data
