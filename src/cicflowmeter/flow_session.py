import threading

from scapy.packet import Packet
from scapy.sessions import DefaultSession

from cicflowmeter.writer import output_writer_factory

from .constants import EXPIRED_UPDATE, PACKETS_PER_GC
from .features.context import PacketDirection, get_packet_flow_key
from .flow import Flow
from .utils import get_logger


class FlowSession(DefaultSession):
    """Creates a list of network flows."""

    def __init__(self, output_mode=None, output=None, fields=None, verbose=False, *args, **kwargs):
        self.flows: dict[tuple, Flow] = {}
        self.verbose = verbose
        self.fields = fields
        self.output_mode = output_mode
        self.output = output
        self.logger = get_logger(self.verbose)
        self.packets_count = 0
        self.output_writer = output_writer_factory(self.output_mode, self.output)

        # Serialize flow updates, expiration, and output writes.
        self._lock = threading.RLock()

        super(FlowSession, self).__init__(*args, **kwargs)

    def toPacketList(self):
        self.flush_flows()
        return super(FlowSession, self).toPacketList()

    def process(self, pkt: Packet):
        with self._lock:
            return self._process_locked(pkt)

    def _process_locked(self, pkt: Packet):
        """Assign each supported packet exactly once to its bidirectional flow."""
        if 'IP' not in pkt or pkt['IP'].proto not in (6, 17):
            return None
        protocol = int(pkt['IP'].proto)
        transport = 'TCP' if protocol == 6 else 'UDP'
        if transport not in pkt:
            return None
        self.packets_count += 1
        direction = PacketDirection.FORWARD
        forward_key = (*get_packet_flow_key(pkt, direction), protocol)
        reverse_key = (*get_packet_flow_key(pkt, PacketDirection.REVERSE), protocol)
        key = (forward_key, 0)
        flow = self.flows.get(key)
        if flow is None:
            key = (reverse_key, 0)
            flow = self.flows.get(key)
            direction = PacketDirection.REVERSE

        if flow is not None and (
            pkt.time - flow.latest_timestamp >= EXPIRED_UPDATE or pkt.time - flow.start_timestamp >= 120
        ):
            self.output_writer.write(flow.get_data(self.fields))
            del self.flows[key]
            flow = None

        if flow is None:
            direction = PacketDirection.FORWARD
            flow = Flow(pkt, direction)
            self.flows[(forward_key, 0)] = flow
        else:
            flow.add_packet(pkt, direction)

        if self.packets_count % PACKETS_PER_GC == 0:
            self.garbage_collect(pkt.time)
        return None

    def get_flows(self):
        with self._lock:
            return tuple(self.flows.values())

    def garbage_collect(self, latest_time) -> None:
        with self._lock:
            for key, flow in list(self.flows.items()):
                if (
                    latest_time is not None
                    and latest_time - flow.latest_timestamp < EXPIRED_UPDATE
                    and latest_time - flow.start_timestamp < 120
                ):
                    continue
                self.output_writer.write(flow.get_data(self.fields))
                del self.flows[key]
                self.logger.debug(f'Flow Collected! Remain Flows = {len(self.flows)}')

    def flush_flows(self):
        with self._lock:
            if not hasattr(self, 'output_writer'):
                return
            self.garbage_collect(None)
            del self.output_writer
