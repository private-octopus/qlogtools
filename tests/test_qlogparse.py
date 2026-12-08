#
# Unit tests of the "qlogparse" library module.
#
# Run from the repo root with:  py -m unittest discover -s tests -p "*test*.py" -v
# (requires "py -m pip install -e ." once, so that qlogparse is importable)
#
# The traces in data/ use the new qlog syntax (main schema draft 15, QUIC
# events draft). The original syntax is tested with a small inline trace.

import json
import os
import tempfile
import unittest

from qlogtools import qlogparse

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data")
ECN_REF = os.path.join(DATA_DIR, "qlog_trace_ecn_ref.qlog")
MULTIPATH_REF = os.path.join(DATA_DIR, "multipath_qlog_ref.qlog")


def count_events(file_name, name):
    with open(file_name, "r") as F:
        qlog_object = json.load(F)
    return sum(1 for ev in qlog_object["traces"][0]["events"] if ev["name"] == name)


class TestImport(unittest.TestCase):
    def test_import(self):
        self.assertTrue(hasattr(qlogparse, "qlog_parse"))
        self.assertEqual(qlogparse.cc_state.cc_headers()[0], "event_time")

    def test_reference_files_present(self):
        self.assertTrue(os.path.isfile(ECN_REF))
        self.assertTrue(os.path.isfile(MULTIPATH_REF))


class TestNewFormat(unittest.TestCase):
    # reference_time is now an object {clock_type, epoch}, not an integer.
    def test_parse_does_not_raise(self):
        traces = qlogparse.qlog_parse(ECN_REF)
        self.assertEqual(len(traces), 1)

    # Events are now objects {time, name, data, ...}; there is no event_fields.
    def test_all_events_loaded(self):
        traces = qlogparse.qlog_parse(ECN_REF)
        with open(ECN_REF, "r") as F:
            nb_events = len(json.load(F)["traces"][0]["events"])
        self.assertEqual(len(traces[0].events), nb_events)

    # "recovery"/"metrics_updated" is now "quic:recovery_metrics_updated".
    def test_cc_log_from_recovery_metrics(self):
        traces = qlogparse.qlog_parse(ECN_REF)
        self.assertEqual(len(traces[0].cc_log),
                         count_events(ECN_REF, "quic:recovery_metrics_updated"))

    # "transport"/"datagram_sent" is now "quic:udp_datagrams_sent", raw[].length.
    def test_sent_log_from_udp_datagrams_sent(self):
        traces = qlogparse.qlog_parse(ECN_REF)
        self.assertEqual(len(traces[0].sent_log),
                         count_events(ECN_REF, "quic:udp_datagrams_sent"))
        self.assertTrue(all(v[1] > 0 for v in traces[0].sent_log))

    # "cwnd" is now "congestion_window".
    def test_congestion_window(self):
        traces = qlogparse.qlog_parse(ECN_REF)
        self.assertEqual(traces[0].cc_log[0][1], 15360)

    # Times and RTTs are now float milliseconds; consumers expect microseconds.
    # First event with latest_rtt is at time 21.662 ms with latest_rtt 21.662 ms.
    def test_times_in_microseconds(self):
        traces = qlogparse.qlog_parse(ECN_REF)
        headers = qlogparse.cc_state.cc_headers()
        rtt_i = headers.index("latest_rtt")
        first = next(v for v in traces[0].cc_log if v[rtt_i] > 0)
        self.assertEqual(first[rtt_i], 21662)

    # reference_time.epoch "1970-01-01T00:00:00.011001Z" is 11001 us.
    def test_epoch_reference_time(self):
        traces = qlogparse.qlog_parse(ECN_REF)
        self.assertEqual(traces[0].reference_time, 11001)
        self.assertEqual(traces[0].events[0].event_time, 11001)

    def test_connection_stats(self):
        cst = qlogparse.connection_stats()
        cst.load_qlog(ECN_REF)
        self.assertEqual(cst.max_rtt, 23046)
        self.assertGreater(cst.avg_rtt, 20000)
        self.assertGreater(cst.duration, 0)
        self.assertGreater(cst.send_rate, 0)
        self.assertEqual(cst.nb_sent, count_events(ECN_REF, "quic:packet_sent"))
        self.assertEqual(cst.nb_lost, 2)
        self.assertEqual(cst.bytes_lost, 2848)
        self.assertEqual(cst.lost_by_trigger, {"repeat": 2})
        self.assertAlmostEqual(cst.loss_rate, 2 / cst.nb_sent)

    def test_connection_stats_reused(self):
        # One object is reused for each run of a test: values must not carry over.
        cst = qlogparse.connection_stats()
        cst.load_qlog(MULTIPATH_REF)
        cst.load_qlog(ECN_REF)
        other = qlogparse.connection_stats()
        other.load_qlog(ECN_REF)
        self.assertEqual((cst.max_rtt, cst.nb_lost, cst.lost_by_trigger), (other.max_rtt, other.nb_lost, other.lost_by_trigger))


class TestMultipath(unittest.TestCase):
    # Metrics are tracked per path_id, so path 1 rows do not inherit path 0 values.
    def test_per_path_cc_state(self):
        traces = qlogparse.qlog_parse(MULTIPATH_REF)
        path_i = qlogparse.cc_state.cc_headers().index("path_id")
        rtt_i = qlogparse.cc_state.cc_headers().index("latest_rtt")
        path1 = [v for v in traces[0].cc_log if v[path_i] == 1]
        self.assertGreater(len(path1), 0)
        self.assertEqual(path1[0][rtt_i], 0)
        self.assertEqual(len(traces[0].cc_log),
                         count_events(MULTIPATH_REF, "quic:recovery_metrics_updated"))


def parse_inline(qlog_object):
    with tempfile.NamedTemporaryFile("w", suffix=".qlog", delete=False) as F:
        json.dump(qlog_object, F)
        name = F.name
    try:
        traces = qlogparse.qlog_parse(name)
    finally:
        os.remove(name)
    return traces


class TestSyntaxVariants(unittest.TestCase):
    def test_original_syntax(self):
        traces = parse_inline({"qlog_version": "draft-01", "traces": [{
            "common_fields": {"reference_time": "1000"},
            "event_fields": ["relative_time", "category", "event", "data"],
            "events": [
                [10, "recovery", "metrics_updated", {"cwnd": 15360, "latest_rtt": 21662}],
                [20, "transport", "datagram_sent", {"byte_length": 1252}]]}]})
        self.assertEqual(traces[0].cc_log[0][:2], [1010, 15360])
        self.assertEqual(traces[0].cc_log[0][6], 21662)
        self.assertEqual(traces[0].sent_log, [[1020, 1252]])

    def test_original_syntax_losses(self):
        traces = parse_inline({"qlog_version": "draft-01", "traces": [{
            "common_fields": {"reference_time": "1000"},
            "event_fields": ["relative_time", "category", "event", "data"],
            "events": [
                [10, "transport", "packet_sent", {"packet_type": "1RTT", "header": {"packet_number": 7, "packet_size": 1252}}],
                [20, "recovery", "packet_lost", {"packet_type": "1RTT", "packet_number": 7, "trigger": "timer"}]]}]})
        self.assertEqual(traces[0].nb_packets_sent, 1)
        self.assertEqual(traces[0].lost_log, [[1020, 0, "timer"]])

    def test_relative_to_previous_event(self):
        traces = parse_inline({"traces": [{
            "common_fields": {"time_format": "relative_to_previous_event"},
            "events": [
                {"time": 1.5, "name": "quic:udp_datagrams_sent", "data": {"raw": [{"length": 100}, {"length": 200}]}},
                {"time": 2.0, "name": "quic:udp_datagrams_sent", "data": {"raw": [{"length": 50}]}}]}]})
        self.assertEqual(traces[0].sent_log, [[1500, 300], [3500, 50]])


if __name__ == "__main__":
    unittest.main()
