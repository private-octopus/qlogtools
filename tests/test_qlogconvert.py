#
# Unit tests of the "qlogconvert" library module.
#
# data/conversion holds picoquic reference traces in both syntaxes: the
# "_old" files come from picoquic master before the qlogv2 changes, the "_v2"
# files from the qlogv2 branch after merging that master. The converted v2
# file must match the old one event by event, except for:
# - addresses: the two test runs use different ports;
# - smoothed_rtt: old picoquic repeated it in every metrics_updated event;
# - events that only the v2 runs produce, listed per test.

import difflib
import io
import json
import os
import unittest

from qlogtools import qlogconvert

CONVERSION_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "conversion")

def load(name):
    with open(os.path.join(CONVERSION_DIR, name), "r") as F:
        return json.load(F)

# One string per event, without the fields the two runs cannot share.
def event_rows(trace, is_old, with_packet_number=True):
    ef = trace["event_fields"]
    last_srtt = dict()
    rows = []
    for e in trace["events"]:
        d = dict(zip(ef, e))
        data = json.loads(json.dumps(d["data"]))
        path_id = d.get("path_id", 0)
        data.pop("addr_from", None)
        data.pop("addr_to", None)
        if d["event"] == "metrics_updated" and "smoothed_rtt" in data:
            if is_old and last_srtt.get(path_id) == data["smoothed_rtt"]:
                data.pop("smoothed_rtt")
            else:
                last_srtt[path_id] = data["smoothed_rtt"]
        if not with_packet_number:
            data.get("header", {}).pop("packet_number", None)
            rows.append(json.dumps([d["event"], data], sort_keys=True))
        else:
            rows.append(json.dumps([d["relative_time"], path_id, d["category"], d["event"], data], sort_keys=True))
    return rows

# Return the old events not matched, and the converted events not matched.
def compare_pair(base, with_packet_number=True):
    old = event_rows(load(base + "_old.qlog")["traces"][0], True, with_packet_number)
    conv_object = qlogconvert.convert_v2_to_old(load(base + "_v2.qlog"), time_in_ms=False)
    conv = event_rows(conv_object["traces"][0], False, with_packet_number)
    sm = difflib.SequenceMatcher(None, old, conv, autojunk=False)
    old_only = []
    conv_only = []
    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op != "equal":
            old_only += old[i1:i2]
            conv_only += conv[j1:j2]
    return old_only, conv_only

class TestReferencePairs(unittest.TestCase):
    # v2 also logs the datagram that triggers a stateless reset, and a message.
    def check_trace(self, base):
        old_only, conv_only = compare_pair(base)
        self.assertEqual(old_only, [])
        self.assertEqual([json.loads(c)[3] for c in conv_only], ["datagram_received", "message"])
        self.assertIn("stateless reset", conv_only[1])

    def test_qlog_trace(self):
        self.check_trace("qlog_trace_ref")

    def test_qlog_trace_ecn(self):
        self.check_trace("qlog_trace_ecn_ref")

    def test_multipath(self):
        old_only, conv_only = compare_pair("multipath_qlog_ref")
        self.assertEqual(old_only, [])
        self.assertEqual(conv_only, [])

    # The binlog test input changed in qlogv2: a crypto error CONNECTION_CLOSE,
    # a PATH_ABANDON code 0x3e instead of 0x11, version negotiation and retry
    # packets. Packet numbers shift, so compare without them.
    def test_binlog(self):
        old_only, conv_only = compare_pair("binlog_ref", with_packet_number=False)
        self.assertEqual(len(old_only), 1)
        self.assertIn('"reason": 17', old_only[0])
        self.assertEqual(len(conv_only), 4)
        self.assertIn('"reason": 62', conv_only[1])
        self.assertIn('"error_code": 632', conv_only[0])
        self.assertIn('"version_negotiation"', conv_only[2])
        self.assertIn('"retry"', conv_only[3])

class TestConversionDetails(unittest.TestCase):
    def convert_one(self, events, common_fields=None):
        trace = { "vantage_point": {"type": "server"}, "events": events }
        if common_fields is not None:
            trace["common_fields"] = common_fields
        return qlogconvert.convert_v2_to_old({ "traces": [trace] }, time_in_ms=False)["traces"][0]

    # ack_delay goes back to the encoded value: us >> exponent of the sender.
    def test_ack_delay_exponent(self):
        ack = { "frame_type": "ack", "ack_delay": 4.0, "acked_ranges": [[5, 5]] }
        t = self.convert_one([
            { "time": 0, "name": "quic:parameters_set", "data": { "initiator": "remote", "ack_delay_exponent": 5 } },
            { "time": 1, "name": "quic:packet_received", "data": { "header": { "packet_type": "1RTT" }, "frames": [ack] } },
            { "time": 2, "name": "quic:packet_sent", "data": { "header": { "packet_type": "1RTT" }, "frames": [ack] } }])
        self.assertEqual(t["events"][1][3]["frames"][0]["ack_delay"], 4000 >> 5)
        self.assertEqual(t["events"][2][3]["frames"][0]["ack_delay"], 4000 >> 3)

    def test_error_codes(self):
        self.assertEqual(qlogconvert.error_code({ "error": "no_viable_path" }), 0x10)
        self.assertEqual(qlogconvert.error_code({ "error": "crypto_error_0x178" }), 0x278)
        self.assertEqual(qlogconvert.error_code({ "error": "unknown", "error_code": 1028 }), 1028)

    def test_relative_to_previous_event(self):
        t = self.convert_one([
            { "time": 1.5, "name": "quic:spin_bit_updated", "data": { "state": True } },
            { "time": 2.0, "name": "quic:spin_bit_updated", "data": { "state": False } }],
            { "time_format": "relative_to_previous_event" })
        self.assertEqual([e[0] for e in t["events"]], [1500, 3500])

    def test_time_in_ms(self):
        conv = qlogconvert.convert_v2_to_old(load("qlog_trace_ref_v2.qlog"))["traces"][0]
        self.assertEqual(conv["configuration"]["time_units"], "ms")
        self.assertEqual(conv["common_fields"]["reference_time"], "11.001")
        self.assertIn(21.656, [e[0] for e in conv["events"]])
        # RTTs and ACK delays stay in ms, like the times
        metrics = [e[3] for e in conv["events"] if e[2] == "metrics_updated" and "latest_rtt" in e[3]]
        self.assertEqual(metrics[0]["latest_rtt"], 21.656)
        acks = [f for e in conv["events"] if e[2] == "packet_sent" for f in e[3].get("frames", []) if "ack_delay" in f]
        self.assertTrue(all(f["ack_delay"] < 1000 for f in acks))

    def test_old_input_rejected(self):
        with self.assertRaises(ValueError):
            qlogconvert.convert_v2_to_old(load("qlog_trace_ref_old.qlog"))

    # The written file is valid JSON, equal to the converted object.
    def test_write_old_qlog(self):
        conv = qlogconvert.convert_v2_to_old(load("multipath_qlog_ref_v2.qlog"))
        F = io.StringIO()
        qlogconvert.write_old_qlog(conv, F)
        self.assertEqual(json.loads(F.getvalue()), conv)

if __name__ == "__main__":
    unittest.main()
