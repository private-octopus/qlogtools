# Analysis of ACK behavior from a qlog trace.
#
# For each ACK sent, report how many ack-eliciting packets were received since
# the previous ACK and how long the first of them waited, together with the ack frequency
# parameters (packet_tolerance, max_ack_delay) last received from the peer.
#
# ACKs are tracked per packet number space: (path_id, space), where space is
# "initial", "handshake" or "application". An ACK frame acknowledges path 0
# (or the path of the packet when it is not multipath); a PATH_ACK frame
# acknowledges the path in its path_id field.

from qlogtools import qlogparse

def number_space(packet_type):
    space = "application"
    if packet_type == "initial" or packet_type == "handshake":
        space = packet_type
    return space

# Frames that do not make a packet ack-eliciting.
non_eliciting_frames = ['ack', 'path_ack', 'padding', 'connection_close', 'time_stamp']

# A packet logged without frames is assumed ack-eliciting.
def is_ack_eliciting(frames):
    eliciting = len(frames) == 0
    for frame in frames:
        if not frame.get('frame_type', "") in non_eliciting_frames:
            eliciting = True
    return eliciting

# Highest packet number in a list of AckRange, each [pn] or [low, high].
def highest_acked(acked_ranges):
    highest = -1
    for r in acked_ranges:
        if len(r) > 0 and r[-1] > highest:
            highest = r[-1]
    return highest

class ack_state:
    def __init__(self):
        self.nb_received = 0
        self.time_first = 0
        self.first_recv = 0

    def recv_packet(self, recv_time, sequence_number):
        if self.nb_received == 0:
            self.time_first = recv_time
            self.first_recv = sequence_number
        self.nb_received += 1

    # Returns [nb_acked, delay] and starts a new ACK interval; [0, 0] if no ack-eliciting packet arrived since the last ACK.
    def sent_ack(self, ack_time, highest):
        v = [0, 0]
        if self.nb_received > 0:
            v = [highest - self.first_recv + 1, ack_time - self.time_first]
        self.nb_received = 0
        return v

class ack_trace:
    def __init__(self):
        self.states = dict()
        self.packet_tolerance = 0
        self.max_ack_delay = 0
        self.reordering_threshold = 0
        self.ack_log = []

    def ack_headers():
        headers = [
            'ack_time',
            'path_id',
            'space',
            'highest',
            'nb_acked',
            'packet_tolerance',
            'delay',
            'max_ack_delay'
        ]
        return headers

    def get_state(self, path_id, space):
        key = (path_id, space)
        if not key in self.states:
            self.states[key] = ack_state()
        return self.states[key]

    def on_packet_sent(self, evx):
        space = number_space(evx.data.get('header', {}).get('packet_type', ""))
        for frame in evx.data.get('frames', []):
            ft = frame.get('frame_type', "")
            if ft == 'ack' or ft == 'path_ack':
                if ft == 'path_ack':
                    path_id = frame.get('path_id', 0)
                else:
                    path_id = 0
                highest = highest_acked(frame.get('acked_ranges', []))
                if highest >= 0:
                    st = self.get_state(path_id, space)
                    nb_acked, delay = st.sent_ack(evx.event_time, highest)
                    self.ack_log.append([evx.event_time, path_id, space, highest, nb_acked,
                        self.packet_tolerance, delay, self.max_ack_delay])

    def on_packet_received(self, evx):
        header = evx.data.get('header', {})
        if 'packet_number' in header and is_ack_eliciting(evx.data.get('frames', [])):
            space = number_space(header.get('packet_type', ""))
            self.get_state(evx.path_id, space).recv_packet(evx.event_time, header['packet_number'])
        for frame in evx.data.get('frames', []):
            if frame.get('frame_type', "") == 'ack_frequency':
                self.packet_tolerance = frame.get('packet_tolerance', 0)
                if evx.is_new_format:
                    # new syntax: delay in float ms
                    self.max_ack_delay = qlogparse.ms_to_us(frame.get('max_ack_delay', 0))
                else:
                    self.max_ack_delay = frame.get('max_ack_delay', 0)
                self.reordering_threshold = frame.get('reordering_threshold', 0)

    def load(self, trace):
        for evx in trace.events:
            name = evx.quic_event()
            if name == "packet_sent":
                self.on_packet_sent(evx)
            elif name == "packet_received":
                self.on_packet_received(evx)

# Returns one ack_trace per trace in the qlog file.
def qlog_acks_parse(file_name):
    ack_traces = []
    for trace in qlogparse.qlog_parse(file_name):
        at = ack_trace()
        at.load(trace)
        ack_traces.append(at)
    return ack_traces
