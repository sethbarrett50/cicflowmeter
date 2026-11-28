import csv

from scapy.all import IP, TCP, UDP

from cicflowmeter.flow_session import FlowSession


def test_protocol_separation_and_rollover(tmp_path):
    output = tmp_path / 'flows.csv'
    session = FlowSession(output_mode='csv', output=str(output))
    for transport, timestamp, reverse in [(TCP, 100, False), (UDP, 101, False), (TCP, 102, True), (UDP, 400, True)]:
        src, dst = ('192.0.2.2', '192.0.2.1') if reverse else ('192.0.2.1', '192.0.2.2')
        sport, dport = (5678, 1234) if reverse else (1234, 5678)
        packet = IP(src=src, dst=dst) / transport(sport=sport, dport=dport)
        packet.time = timestamp
        session.process(packet)
    session.flush_flows()
    with output.open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 3
    assert sum(int(row['tot_fwd_pkts']) + int(row['tot_bwd_pkts']) for row in rows) == 4
    tcp = next(row for row in rows if row['protocol'] == '6')
    assert (tcp['tot_fwd_pkts'], tcp['tot_bwd_pkts']) == ('1', '1')
    udp = [row for row in rows if row['protocol'] == '17']
    assert len(udp) == 2
    assert all(row['tot_fwd_pkts'] == '1' and row['tot_bwd_pkts'] == '0' for row in udp)
