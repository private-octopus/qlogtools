#
# Unit tests of the "ackstats" library module.
#
# Run from the repo root with:  py -m unittest discover -s tests -p "*test*.py" -v

import json
import os
import tempfile
import unittest

from qlogtools import ackstats

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
ECN_REF = os.path.join(DATA_DIR, "qlog_trace_ecn_ref.qlog")
MULTIPATH_REF = os.path.join(DATA_DIR, "multipath_qlog_ref.qlog")

def column(name):
    return ackstats.ack_trace.ack_headers().index(name)

class TestHelpers(unittest.TestCase):
    def test_highest_acked(self):
        self.assertEqual(ackstats.highest_acked([[0, 2], [5], [7, 9]]), 9)
        self.assertEqual(ackstats.highest_acked([[3]]), 3)
        self.assertEqual(ackstats.highest_acked([]), -1)

    def test_number_space(self):
        self.assertEqual(ackstats.number_space("initial"), "initial")
        self.assertEqual(ackstats.number_space("handshake"), "handshake")
        self.assertEqual(ackstats.number_space("1RTT"), "application")
        self.assertEqual(ackstats.number_space("0RTT"), "application")

    def test_is_ack_eliciting(self):
        self.assertFalse(ackstats.is_ack_eliciting([{"frame_type": "path_ack"}, {"frame_type": "padding"}]))
        self.assertTrue(ackstats.is_ack_eliciting([{"frame_type": "ack"}, {"frame_type": "ping"}]))
        self.assertTrue(ackstats.is_ack_eliciting([]))

    # A repeated ACK with no new ack-eliciting packet reports [0, 0].
    def test_re_ack(self):
        st = ackstats.ack_state()
        st.recv_packet(100, 4)
        self.assertEqual(st.sent_ack(300, 4), [1, 200])
        self.assertEqual(st.sent_ack(400, 4), [0, 0])

class TestNewFormat(unittest.TestCase):
    def test_ecn_acks(self):
        at = ackstats.qlog_acks_parse(ECN_REF)[0]
        self.assertEqual(len(at.ack_log), 4)
        self.assertEqual(at.ack_log[0][column("space")], "initial")
        last = at.ack_log[-1]
        self.assertEqual(last[column("highest")], 7)
        self.assertEqual(last[column("packet_tolerance")], 2)
        self.assertEqual(last[column("max_ack_delay")], 5500)

    # PATH_ACK frames are tracked on the path they acknowledge.
    def test_multipath_path_ack(self):
        at = ackstats.qlog_acks_parse(MULTIPATH_REF)[0]
        paths = set(v[column("path_id")] for v in at.ack_log)
        self.assertEqual(paths, {0, 1})

    # Packets carrying only PATH_ACK do not start the ACK delay.
    def test_multipath_ack_only_packets(self):
        at = ackstats.qlog_acks_parse(MULTIPATH_REF)[0]
        row = next(v for v in at.ack_log if v[column("ack_time")] == 132058)
        self.assertEqual(row[column("nb_acked")], 1)
        self.assertEqual(row[column("delay")], 0)

class TestOriginalSyntax(unittest.TestCase):
    def test_original_syntax(self):
        qlog_object = {"traces": [{
            "common_fields": {"reference_time": "0"},
            "event_fields": ["relative_time", "category", "event", "data"],
            "events": [
                [100, "transport", "packet_received", {"packet_type": "1RTT", "header": {"packet_number": 4}}],
                [200, "transport", "packet_received", {"packet_type": "1RTT", "header": {"packet_number": 5}}],
                [300, "transport", "packet_sent", {"packet_type": "1RTT", "header": {"packet_number": 9},
                    "frames": [{"frame_type": "ack", "acked_ranges": [[0, 5]]}]}]]}]}
        with tempfile.NamedTemporaryFile("w", suffix=".qlog", delete=False) as F:
            json.dump(qlog_object, F)
            name = F.name
        try:
            at = ackstats.qlog_acks_parse(name)[0]
        finally:
            os.remove(name)
        self.assertEqual(at.ack_log, [[300, 0, "application", 5, 2, 0, 200, 0]])

if __name__ == "__main__":
    unittest.main()
