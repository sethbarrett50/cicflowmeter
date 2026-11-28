class FlagCount:
    """This class extracts features related to the Flags Count.

    TCP Flags: (UDP does not have flag)
        SYN: Synchronization
        ACK: Acknowledgement
        FIN: Finish
        RST: Reset
        URG: Urgent
        PSH: Push
        CWR
        ECE
    """

    def __init__(self, flow):
        self.flow = flow

    def count(self, flag, packet_direction=None) -> int:
        """Count packets by direction.

        Returns:
            packets_count (int):

        """
        count = 0
        if packet_direction is not None:
            packets = (packet for packet, direction in self.flow.packets if direction == packet_direction)
        else:
            packets = (packet for packet, _ in self.flow.packets)

        mask = {'FIN': 1, 'SYN': 2, 'RST': 4, 'PSH': 8, 'ACK': 16, 'URG': 32, 'ECE': 64, 'CWR': 128}[flag]
        for packet in packets:
            if 'TCP' in packet and int(packet['TCP'].flags) & mask:
                count += 1
        return count
