from cicflowmeter.sniffer import create_sniffer


def test_offline_does_not_start_wall_clock_gc(tmp_path):
    _, session = create_sniffer(
        input_file=str(tmp_path / 'input.pcap'),
        input_interface=None,
        output_mode='csv',
        output=str(tmp_path / 'output.csv'),
    )
    assert not hasattr(session, '_gc_thread')
    session.flush_flows()
    session.flush_flows()
