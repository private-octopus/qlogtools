# parse a qlog file
#
# we want to draw graphs combining several logs, to show the results
# of competition between various congestion control algorithms
#
# we would like the logs to show:
# - CWIN
# - Bytes in flight
# - latest RTT sample
# - cumulative data
#
# we are getting these data from parsing the qlog file.
#
# Two syntaxes are supported:
# - the new syntax (draft-ietf-quic-qlog-main-schema, quic-events): events are
#   objects {time, name, data, path_id?}, times and RTTs in float milliseconds.
# - the original syntax: events are arrays described by "event_fields",
#   times and RTTs in integer microseconds.
# All times and RTTs are converted to integer microseconds.

import sys
import json
from datetime import datetime, timezone, timedelta

def ms_to_us(v):
    return int(round(float(v) * 1000))

# Microseconds from the Unix epoch to the RFC 3339 "epoch" of a reference_time.
def epoch_to_us(epoch):
    us = 0
    if isinstance(epoch, str) and epoch != "unknown":
        dt = datetime.fromisoformat(epoch.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        us = (dt - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(microseconds=1)
    return us

class cc_state:
    # Metrics defined in quic-events but not tracked here.
    ignored_metrics = ['ssthresh', 'packets_in_flight', 'pto_count', 'rtt_variance']

    def __init__(self, path_id=0):
        self.event_time = 0
        self.cwnd = 0
        self.bytes_in_flight = 0
        self.pacing_rate = 0
        self.smoothed_rtt = 0
        self.min_rtt = 0
        self.latest_rtt = 0
        self.app_limited = 0
        self.path_id = path_id

    # rtt_in_ms is True for the new syntax, where RTTs are float milliseconds.
    def cc_update(self, event_time, cc_data, rtt_in_ms=False):
        self.event_time = event_time
        if rtt_in_ms:
            rtt = ms_to_us
        else:
            rtt = int
        for x in cc_data:
            if x == 'cwnd' or x == 'congestion_window':
                self.cwnd = int(cc_data[x])
            elif x == 'bytes_in_flight':
                self.bytes_in_flight = int(cc_data[x])
            elif x == 'pacing_rate':
                self.pacing_rate = int(cc_data[x])
            elif x == 'smoothed_rtt':
                self.smoothed_rtt = rtt(cc_data[x])
            elif x == 'min_rtt':
                self.min_rtt = rtt(cc_data[x])
            elif x == 'latest_rtt':
                self.latest_rtt = rtt(cc_data[x])
            elif x == 'app_limited':
                self.app_limited = int(cc_data[x])
            elif x in cc_state.ignored_metrics:
                pass
            else:
                print("Unexpected cc element: " + x)

    def cc_vector(self):
        v = [
            self.event_time,
            self.cwnd,
            self.bytes_in_flight,
            self.pacing_rate,
            self.smoothed_rtt,
            self.min_rtt,
            self.latest_rtt,
            self.app_limited,
            self.path_id ]
        return v

    def cc_headers():
        headers = [
            'event_time',
            'cwnd',
            'bytes_in_flight',
            'pacing_rate',
            'smoothed_rtt',
            'min_rtt',
            'latest_rtt',
            'app_limited',
            'path_id'
        ]
        return headers

class data_sent:
    def __init__(self):
        self.event_time = 0
        self.bytes_sent = 0

    def data_update(self, event_time, ev_data):
        self.event_time = event_time
        self.bytes_sent = 0
        for x in ev_data:
            if x == 'byte_length':
                self.bytes_sent = int(ev_data[x])
            elif x == 'raw':
                # quic:udp_datagrams_sent: one RawInfo per datagram
                for r in ev_data[x]:
                    if 'length' in r:
                        self.bytes_sent += int(r['length'])
            else:
                pass

    def data_vector(self):
        v = [self.event_time, self.bytes_sent]
        return v

    def data_headers():
        headers = [
            'event_time',
            'bytes_sent'
        ]
        return headers


class qlog_event:
    def __init__(self):
        self.event_time = 0
        self.category = ""
        self.event = ""
        self.data = ""
        self.path_id = 0
        self.is_new_format = False

    # New syntax: ev is an object; "quic:packet_sent" gives category "quic",
    # event "packet_sent". The caller computes event_time from ev["time"].
    def load_new_event(self, ev, event_time):
        is_good = True
        self.is_new_format = True
        self.event_time = event_time
        name = ev.get('name', "")
        if ':' in name:
            self.category, self.event = name.split(':', 1)
        else:
            self.event = name
        self.data = ev.get('data', {})
        self.path_id = ev.get('path_id', 0)
        if not 'time' in ev or len(name) == 0:
            print("error. Missing time or name in event: " + str(ev))
            is_good = False
        return is_good

    def load_event(self, ev, ef, reference_time):
        is_good = True
        if len(ef) != len(ev):
            print("error. Only " + str(len(ev)) + " elements in event: " + str(ev))
            is_good = False
        else:
            for i in range(0, len(ef)):
                evt = ef[i]
                if evt == 'relative_time':
                    self.event_time = ev[i] + reference_time
                elif evt == 'category':
                    self.category = ev[i]
                elif evt == 'event':
                    self.event = ev[i]
                elif evt == 'data':
                    self.data = ev[i]
                else:
                    print("Unexpected event element: " + evt + ": " + str(ev[i]))
                    is_good = False
        return is_good

    # Original syntax names that differ from the quic-events names.
    old_names = {
        ("recovery", "metrics_updated"): "recovery_metrics_updated",
        ("transport", "datagram_sent"): "udp_datagrams_sent",
        ("transport", "datagram_received"): "udp_datagrams_received" }

    # quic-events name of the event (e.g. "packet_sent"), or "" if not a QUIC event.
    def quic_event(self):
        name = ""
        if self.is_new_format:
            if self.category == "quic":
                name = self.event
        elif (self.category, self.event) in qlog_event.old_names:
            name = qlog_event.old_names[(self.category, self.event)]
        elif self.category in ("transport", "recovery", "connectivity", "security"):
            name = self.event
        return name

    def is_metrics_updated(self):
        return self.quic_event() == "recovery_metrics_updated"

    def is_datagram_sent(self):
        return self.quic_event() == "udp_datagrams_sent"

    def is_packet_sent(self):
        return self.quic_event() == "packet_sent"

    def is_packet_lost(self):
        return self.quic_event() == "packet_lost"

    # Length of the packet in a packet_sent or packet_lost event, 0 if not logged.
    def packet_length(self):
        length = 0
        raw = self.data.get('raw', {}) if isinstance(self.data, dict) else {}
        if isinstance(raw, dict) and 'length' in raw:
            length = int(raw['length'])
        elif isinstance(self.data, dict) and 'packet_size' in self.data.get('header', {}):
            length = int(self.data['header']['packet_size'])
        return length

    def print_event(self):
        print("[ " + str(self.event_time) + ", " + self.category + ", " + self.event + ", data ]")

class qlog_trace:
    def __init__(self):
        self.ef = []
        self.reference_time = 0
        self.time_format = "relative_to_epoch"
        self.events = []
        self.cc_states = dict()
        self.cc_log = []
        self.data_sent = data_sent()
        self.sent_log = []
        self.nb_packets_sent = 0
        self.lost_log = []

    def load_event_fields(self, ef):
        self.ef = ef

    def load_common(self, cf):
        if "reference_time" in cf:
            rt = cf["reference_time"]
            if isinstance(rt, dict):
                # New syntax: {clock_type, epoch}, epoch as RFC 3339 or "unknown"
                self.reference_time = epoch_to_us(rt.get("epoch", "1970-01-01T00:00:00.000Z"))
            else:
                self.reference_time = int(rt)
        if "time_format" in cf:
            self.time_format = cf["time_format"]

    def add_event(self, evx):
        self.events.append(evx)
        if evx.is_metrics_updated():
            if not evx.path_id in self.cc_states:
                self.cc_states[evx.path_id] = cc_state(evx.path_id)
            cc = self.cc_states[evx.path_id]
            cc.cc_update(evx.event_time, evx.data, evx.is_new_format)
            self.cc_log.append(cc.cc_vector())
        elif evx.is_datagram_sent():
            self.data_sent.data_update(evx.event_time, evx.data)
            self.sent_log.append(self.data_sent.data_vector())
        elif evx.is_packet_sent():
            self.nb_packets_sent += 1
        elif evx.is_packet_lost():
            trigger = evx.data.get('trigger', "") if isinstance(evx.data, dict) else ""
            self.lost_log.append([evx.event_time, evx.packet_length(), trigger])

    def load_events(self, evts):
        previous_ms = 0.0
        for i in range(0, len(evts)):
            evx = qlog_event()
            if isinstance(evts[i], dict):
                ms = float(evts[i].get('time', 0))
                if self.time_format == "relative_to_previous_event":
                    ms += previous_ms
                previous_ms = ms
                is_good = evx.load_new_event(evts[i], self.reference_time + ms_to_us(ms))
            else:
                is_good = evx.load_event(evts[i], self.ef, self.reference_time)
            if not is_good:
                print("Error load event " + str(i))
                break
            else:
                self.add_event(evx)

    def load(self, trc):
        # common_fields and event_fields must be known before loading events
        if "common_fields" in trc:
            self.load_common(trc["common_fields"])
        if "event_fields" in trc:
            self.load_event_fields(trc["event_fields"])
        if "events" in trc:
            self.load_events(trc["events"])


def qlog_parse(file_name):
    traces = []
    with open(file_name,"r") as F:
        qlog_object = json.load(F)
        if "traces" in qlog_object:
            trcs = qlog_object["traces"]
            for i in range(0, len(trcs)):
                trace = qlog_trace()
                trace.load(trcs[i])
                traces.append(trace)
    return traces



# Analyse the qlog to compute the average and max RTT, the duration of the
# connection, the average send rate in bits per second, and the packet losses.

class connection_stats:
    def __init__(self):
        self.avg_rtt = 0
        self.max_rtt = 0
        self.std_rtt = 0
        self.duration = 0
        self.send_rate = 0
        self.start = 0
        self.end = 0
        self.sent_log = []
        self.nb_sent = 0
        self.nb_lost = 0
        self.bytes_lost = 0
        self.loss_rate = 0.0
        self.lost_by_trigger = dict()

    def load_qlog(self, qlog_file):
        trc = qlog_parse(qlog_file)
        self.max_rtt = 0
        rtt_sum2 = 0
        rtt_sum = 0
        rtt_nb = 0
        start = 0
        end = 0
        data_sent = 0
        for tre in trc:
            for ev in tre.cc_log:
                rtt = ev[6]  # latest_rtt
                if rtt > 0:
                    rtt_nb += 1
                    rtt_sum += rtt
                    rtt_sum2 += rtt*rtt
                if rtt > self.max_rtt:
                    self.max_rtt = rtt
            if rtt_nb == 0:
                self.avg_rtt = 0
                self.std_rtt = 0
            else:
                self.avg_rtt = int(rtt_sum / rtt_nb)
                v = (rtt_sum2 / rtt_nb) - (self.avg_rtt * self.avg_rtt)
                if v > 0:
                    self.std_rtt = int(v ** 0.5)
                else:
                    self.std_rtt = 0

            for ev in tre.sent_log:
                if start == 0:
                    start = ev[0]
                end = ev[0]
                data_sent += ev[1]

            self.duration = end - start
            if self.duration > 0:
                self.send_rate = int(8000000*data_sent / self.duration)
            self.start = start
            self.end = end
            self.sent_log = tre.sent_log

            self.nb_sent = tre.nb_packets_sent
            self.nb_lost = len(tre.lost_log)
            self.bytes_lost = 0
            self.lost_by_trigger = dict()
            for ev in tre.lost_log:
                self.bytes_lost += ev[1]
                self.lost_by_trigger[ev[2]] = self.lost_by_trigger.get(ev[2], 0) + 1
            self.loss_rate = self.nb_lost / self.nb_sent if self.nb_sent > 0 else 0.0

            # we only process the first trace in a set
            break

    # Restrict this connection's send rate to the time window during which
    # a competing connection (with window [other_start, other_end], on the
    # same shared qlog clock) was also active. Returns None if the two
    # connections' active windows do not overlap.
    def overlap_send_rate(self, other_start, other_end):
        lo = max(self.start, other_start)
        hi = min(self.end, other_end)
        if hi <= lo:
            return None
        data_sent = 0
        for ev in self.sent_log:
            if lo <= ev[0] <= hi:
                data_sent += ev[1]
        duration = hi - lo
        return int(8000000*data_sent / duration)