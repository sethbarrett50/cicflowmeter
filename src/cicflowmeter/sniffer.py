from __future__ import annotations

import threading
import time

from pathlib import Path
from typing import TYPE_CHECKING

from scapy.sendrecv import AsyncSniffer
from scapy.utils import PcapReader

from cicflowmeter.flow_session import FlowSession

if TYPE_CHECKING:
    from .cli import CliConfig


GC_INTERVAL = 1.0  # seconds


def _start_periodic_gc(session: FlowSession, interval: float = GC_INTERVAL) -> None:
    """Start a background thread that periodically garbage-collects flows."""
    stop_event = threading.Event()

    def _gc_loop() -> None:
        while not stop_event.wait(interval):
            try:
                session.garbage_collect(time.time())
            except Exception:
                # Do not let GC thread failures kill the process.
                session.logger.exception('Periodic GC error')

    gc_thread = threading.Thread(
        target=_gc_loop,
        name='flow-gc',
        daemon=True,
    )
    gc_thread.start()

    # Attach to the session so we can stop the thread later.
    setattr(session, '_gc_thread', gc_thread)
    setattr(session, '_gc_stop', stop_event)


def _stop_periodic_gc(session: FlowSession) -> None:
    """Stop the background GC thread if it exists."""
    stop_event = getattr(session, '_gc_stop', None)
    gc_thread = getattr(session, '_gc_thread', None)

    if stop_event is not None:
        stop_event.set()

    if gc_thread is not None:
        gc_thread.join()


def create_sniffer(
    input_file: str | None,
    input_interface: str | None,
    output_mode: str,
    output: str,
    input_directory: str | None = None,
    fields: list[str] | None = None,
    verbose: bool = False,
) -> tuple[AsyncSniffer, FlowSession]:
    """Create and configure a sniffer and flow session."""
    assert (
        sum([
            input_file is None,
            input_interface is None,
            input_directory is None,
        ])
        == 2
    ), 'Provide exactly one: interface, file, or directory input'

    session = FlowSession(
        output_mode=output_mode,
        output=output,
        fields=fields,
        verbose=verbose,
    )

    if input_file:
        sniffer = AsyncSniffer(
            offline=input_file,
            filter='ip and (tcp or udp)',
            prn=session.process,
            store=False,
        )
    else:
        _start_periodic_gc(session, interval=GC_INTERVAL)
        sniffer = AsyncSniffer(
            iface=input_interface,
            filter='ip and (tcp or udp)',
            prn=session.process,
            store=False,
        )

    return sniffer, session


def _read_offline(path: Path, session: FlowSession) -> None:
    """Read recorded packets directly; session enforces the supported protocol scope."""
    with PcapReader(str(path)) as reader:
        for packet in reader:
            session.process(packet)


def _extract_file(path: Path, output: str, mode: str, fields: list[str] | None, verbose: bool) -> None:
    if not path.is_file():
        raise FileNotFoundError(path)
    if mode == 'csv' and path.resolve() == Path(output).resolve():
        raise ValueError('Input and output paths must differ')
    session = FlowSession(output_mode=mode, output=output, fields=fields, verbose=verbose)
    try:
        _read_offline(path, session)
    finally:
        session.flush_flows()


def _batch_paths(input_dir: str | Path, output_dir: str | Path) -> tuple[list[Path], Path]:
    input_path = Path(input_dir)
    if not input_path.is_dir():
        raise NotADirectoryError(input_path)
    files = sorted([*input_path.glob('*.pcap'), *input_path.glob('*.pcapng')])
    if not files:
        raise ValueError(f'No pcap files found in {input_path}')
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    return files, output_path


def process_directory_merged(
    input_dir: str | Path,
    output_dir: str | Path,
    fields: list[str] | None = None,
    verbose: bool = False,
) -> None:
    """Combine independent per-file flows into one CSV without crossing session boundaries."""
    files, output_path = _batch_paths(input_dir, output_dir)
    output_file = output_path / 'merged_output.csv'
    session = FlowSession(output_mode='csv', output=str(output_file), fields=fields, verbose=verbose)
    try:
        for path in files:
            _read_offline(path, session)
            session.garbage_collect(None)
    finally:
        session.flush_flows()


def process_directory(
    input_dir: str | Path,
    output_dir: str | Path,
    fields: list[str] | None = None,
    verbose: bool = False,
) -> None:
    """Process independent capture files, failing if any extraction fails."""
    files, output_path = _batch_paths(input_dir, output_dir)
    if len({path.stem for path in files}) != len(files):
        raise ValueError('Multiple capture files have the same output stem')
    for path in files:
        _extract_file(path, str(output_path / f'{path.stem}.csv'), 'csv', fields, verbose)


def run(config: CliConfig) -> None:
    """Run the sniffer workflow from validated CLI configuration."""
    if config.input_directory is not None:
        process = process_directory_merged if config.merge else process_directory
        process(config.input_directory, config.output, config.fields, config.verbose)
        return
    if config.input_file is not None:
        _extract_file(Path(config.input_file), config.output, config.output_mode, config.fields, config.verbose)
        return

    sniffer, session = create_sniffer(
        input_file=None,
        input_interface=config.input_interface,
        output_mode=config.output_mode,
        output=config.output,
        fields=config.fields,
        verbose=config.verbose,
    )
    try:
        sniffer.start()
        sniffer.join()
    except KeyboardInterrupt:
        sniffer.stop()
    finally:
        _stop_periodic_gc(session)
        session.flush_flows()


if __name__ == '__main__':
    from cicflowmeter.cli import main

    raise SystemExit(main())
