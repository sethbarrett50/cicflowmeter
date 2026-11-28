import csv

from scapy.all import ICMP, IP, UDP, Ether

from cicflowmeter.flow_session import FlowSession


def test_icmp_quoted_udp_is_not_a_udp_packet(tmp_path, caplog):
    output = tmp_path / 'flows.csv'
    session = FlowSession(output_mode='csv', output=str(output))
    udp = IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=1234, dport=80)
    quoted = IP(src='192.0.2.2', dst='192.0.2.1') / ICMP(type=3, code=3) / udp.copy()
    packets = [Ether() / udp, Ether() / quoted, Ether(type=0x88B5)]
    for index, packet in enumerate(packets):
        packet.time = 100 + index
        session.process(packet)
    session.flush_flows()
    assert session.packet_accounting == {
        'seen': 3,
        'accepted_17': 1,
        'excluded_ipv4_protocol': 1,
        'excluded_non_ipv4': 1,
    }
    assert session.emitted_packets == 1
    assert 'seen=3 tcp=0 udp=1' in caplog.text
    with output.open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 1
    assert rows[0]['protocol'] == '17'
    assert rows[0]['tot_fwd_pkts'] == '1'
