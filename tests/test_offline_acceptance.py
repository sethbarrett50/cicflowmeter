import csv
import subprocess
import sys

from decimal import Decimal
from pathlib import Path

from scapy.all import IP, TCP, UDP, Ether, Raw, wrpcap


def test_offline_cli_acceptance(tmp_path):
    capture = tmp_path / 'fixture.pcap'
    packets = [
        Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / TCP(sport=1234, dport=80, flags='S'),
        Ether() / IP(src='192.0.2.2', dst='192.0.2.1') / TCP(sport=80, dport=1234, flags='A'),
        Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=1234, dport=80) / Raw(b'hello'),
    ]
    for index, packet in enumerate(packets):
        packet.time = Decimal('1700000000.123456') + Decimal(index) / 4
    wrpcap(str(capture), packets)
    first = tmp_path / 'first.csv'
    second = tmp_path / 'second.csv'
    executable = Path(sys.executable).with_name('cicflowmeter')
    subprocess.run([str(executable), '-f', str(capture), '-c', str(first)], check=True)
    subprocess.run(
        [sys.executable, '-m', 'cicflowmeter.sniffer', '-f', str(capture), '-c', str(second)],
        check=True,
    )
    assert first.read_bytes() == second.read_bytes()
    with first.open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 2
    tcp = next(row for row in rows if row['protocol'] == '6')
    udp = next(row for row in rows if row['protocol'] == '17')
    assert (int(tcp['tot_fwd_pkts']), int(tcp['tot_bwd_pkts'])) == (1, 1)
    assert float(tcp['flow_duration']) == 0.25
    assert float(tcp['flow_iat_min']) == 0.25
    assert int(tcp['totlen_fwd_pkts']) == 54
    assert int(tcp['totlen_bwd_pkts']) == 54
    assert int(tcp['syn_flag_cnt']) == 1
    assert int(tcp['ack_flag_cnt']) == 1
    assert tcp['timestamp'] == '2023-11-14T22:13:20.123456+00:00'
    assert int(udp['tot_fwd_pkts']) == 1
    assert int(udp['tot_bwd_pkts']) == 0
    assert int(udp['totlen_fwd_pkts']) == 47
    assert float(udp['flow_duration']) == 0
    assert int(udp['ack_flag_cnt']) == 0


def test_missing_capture_fails(tmp_path):
    output = tmp_path / 'output.csv'
    result = subprocess.run(
        [sys.executable, '-m', 'cicflowmeter.cli', '-f', str(tmp_path / 'missing.pcap'), '-c', str(output)],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert not output.exists()


def test_empty_directory_fails(tmp_path):
    result = subprocess.run(
        [sys.executable, '-m', 'cicflowmeter.cli', '-d', str(tmp_path), '-c', str(tmp_path / 'out')],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
