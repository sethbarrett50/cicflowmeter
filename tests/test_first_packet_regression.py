import pytest

from scapy.all import IP, UDP

from cicflowmeter.flow_session import FlowSession


def test_first_packet_is_counted_once(tmp_path):
    session = FlowSession(output_mode='csv', output=str(tmp_path / 'flows.csv'))
    packet = IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=1234, dport=5678)
    packet.time = 100.0
    session.process(packet)
    flow = next(iter(session.get_flows()))
    assert len(flow.packets) == 1
    assert flow.flow_interarrival_time == []
    second = packet.copy()
    second.time = 100.25
    session.process(second)
    assert len(flow.packets) == 2
    assert flow.flow_interarrival_time == pytest.approx([0.25])
    session.flush_flows()
