# Convert a qlog trace in the new syntax (draft-ietf-quic-qlog-main-schema,
# quic-events), as written by picoquic after the "qlogv2" changes, to the
# original syntax ("draft-00") that picoquic wrote before, which tools such
# as qvis can display.
#
# The conversion reverses the picoquic changes: event names, field names,
# units (float ms back to integer us) and the fields moved into "header" or
# "raw". Information that the original syntax cannot express is dropped:
# tuple identifiers, and the addresses of datagrams after the first one of
# each tuple.

import json
from qlogtools import qlogparse

# New transport parameter name -> original name.
tp_names = {
    "original_destination_connection_id": "original_connection_id",
    "max_idle_timeout": "idle_timeout",
    "max_udp_payload_size": "max_packet_size",
    "disable_active_migration": "disable_migration",
    "preferred_address": "server_preferred_address",
    "retry_source_connection_id": "retry_connection_id",
    "initial_source_connection_id": "handshake_connection_id" }

# Frame field name -> original name, for all frame types.
frame_field_names = {
    "retire_prior_to": "retire_before",
    "stateless_reset_token": "reset_token",
    "frame_type_bytes": "unknown_frame_type" }

# Error name -> code, for frames that only carry the name.
error_codes = {
    "no_error": 0x0, "internal_error": 0x1, "connection_refused": 0x2,
    "flow_control_error": 0x3, "stream_limit_error": 0x4, "stream_state_error": 0x5,
    "final_size_error": 0x6, "frame_encoding_error": 0x7, "transport_parameter_error": 0x8,
    "connection_id_limit_error": 0x9, "protocol_violation": 0xa, "invalid_token": 0xb,
    "application_error": 0xc, "crypto_buffer_exceeded": 0xd, "key_update_error": 0xe,
    "aead_limit_reached": 0xf, "no_viable_path": 0x10, "version_negotiation_error": 0x11,
    "application_abandon": 0x3e, "resource_limit_reached": 0x3e75,
    "unstable_interface": 0x3e76, "no_cid_available": 0x3e77 }

# New event name (without "quic:") -> (category, event) of the original syntax.
event_names = {
    "recovery_metrics_updated": ("recovery", "metrics_updated"),
    "congestion_state_updated": ("recovery", "congestion_state_updated"),
    "packet_lost": ("recovery", "packet_lost"),
    "udp_datagrams_sent": ("transport", "datagram_sent"),
    "udp_datagrams_received": ("transport", "datagram_received") }

def error_code(frame):
    code = frame.get("error_code", None)
    if code is None:
        name = frame.get("error", "")
        if name.startswith("crypto_error_0x"):
            code = 0x100 + int(name[len("crypto_error_0x"):], 16)
        else:
            code = error_codes.get(name, 0)
    return code

def address(a):
    # {"address_v4": {"ip", "port"}} -> {"ip_v4", "port_v4"}
    old = {}
    for family in ("v4", "v6"):
        if "address_" + family in a:
            old["ip_" + family] = a["address_" + family].get("ip", "")
            old["port_" + family] = a["address_" + family].get("port", 0)
    return old

class v2_converter:
    def __init__(self, time_in_ms=True):
        # Times, RTTs and ACK delays in float ms ("time_units": "ms"), or integer us as old picoquic
        self.time_in_ms = time_in_ms
        self.ack_delay_exponent = { "local": 3, "remote": 3 }
        self.tuples = dict()
        self.last_tuple_received = None
        self.sni = None
        self.is_server = True

    def convert_frame(self, f, initiator):
        old = dict()
        ft = f.get("frame_type", "")
        for k, v in f.items():
            if k == "raw":
                # stream, crypto, datagram: raw.length, raw.data
                if "length" in v:
                    old["length"] = v["length"]
                if "data" in v:
                    old["begins_with"] = v["data"]
            elif k == "error":
                pass
            elif k == "data" and ft in ("path_challenge", "path_response"):
                old[ft] = v
            elif k == "token" and ft == "new_token":
                old["new_token"] = v.get("raw", {}).get("data", "")
            elif k == "stream_id" and ft == "stream":
                old["id"] = v
            elif k == "ack_delay" and not self.time_in_ms:
                old[k] = qlogparse.ms_to_us(v) >> self.ack_delay_exponent[initiator]
            elif k == "max_ack_delay" and ft == "ack_frequency" and not self.time_in_ms:
                old[k] = qlogparse.ms_to_us(v)
            else:
                old[frame_field_names.get(k, k)] = v
        if "error" in f:
            if ft == "path_abandon":
                old["reason"] = error_code(f)
            else:
                old["error_code"] = error_code(f)
        return old

    def convert_packet(self, d, initiator):
        old = dict()
        header = d.get("header", {})
        raw = d.get("raw", {})
        if "packet_type" in header:
            old["packet_type"] = header["packet_type"]
        oh = dict()
        for k, v in header.items():
            if k != "packet_type":
                oh[k] = v
        if "length" in raw:
            oh["packet_size"] = raw["length"]
        if "payload_length" in raw:
            oh["payload_length"] = raw["payload_length"]
        old["header"] = oh
        for k, v in d.items():
            if k == "frames":
                old[k] = [self.convert_frame(f, initiator) for f in v]
            elif k == "supported_versions":
                old["proposed_versions"] = v
            elif k not in ("header", "raw"):
                old[k] = v
        return old

    def convert_parameters(self, d):
        old = dict()
        for k, v in d.items():
            if k == "initiator":
                old["owner"] = v
            else:
                old[tp_names.get(k, k)] = v
        if "ack_delay_exponent" in d:
            self.ack_delay_exponent[d.get("initiator", "local")] = d["ack_delay_exponent"]
        return old

    def convert_alpn(self, d):
        # The original syntax logs the ALPN as a remote parameters_set on the
        # server, with the SNI from the preceding "sni: " message.
        old = { "owner": "remote" if self.is_server else "local" }
        if self.sni is not None:
            old["sni"] = self.sni
            self.sni = None
        if "client_alpns" in d:
            old["proposed_alpn"] = [a.get("string_value", "") for a in d["client_alpns"]]
        if "chosen_alpn" in d:
            old["alpn"] = d["chosen_alpn"].get("string_value", "")
        return old

    # Return a list of (category, event, data) for one new-syntax event.
    def convert_event(self, ev):
        name = ev.get("name", "")
        namespace, _, short = name.partition(":")
        d = ev.get("data", {})
        out = []
        if namespace == "loglevel":
            msg = d.get("message", "")
            if msg.startswith("sni: "):
                self.sni = msg[len("sni: "):]
            else:
                out.append(("info", "message", { "message": msg }))
        elif short == "tuple_assigned":
            self.tuples[d.get("tuple_id", "")] = d
        elif short == "alpn_information":
            out.append(("transport", "parameters_set", self.convert_alpn(d)))
        elif short == "parameters_set":
            out.append(("transport", "parameters_set", self.convert_parameters(d)))
        elif short in ("packet_sent", "packet_received"):
            initiator = "local" if short == "packet_sent" else "remote"
            out.append(("transport", short, self.convert_packet(d, initiator)))
        elif short in ("udp_datagrams_sent", "udp_datagrams_received"):
            for r in d.get("raw", []):
                od = { "byte_length": r.get("length", 0) }
                if short == "udp_datagrams_received":
                    t = ev.get("tuple", None)
                    if t is not None and t != self.last_tuple_received and t in self.tuples:
                        od["addr_from"] = address(self.tuples[t].get("tuple_remote", {}))
                        od["addr_to"] = address(self.tuples[t].get("tuple_local", {}))
                        self.last_tuple_received = t
                    if "ecn" in d:
                        # one ECN codepoint per datagram, a string in the original syntax
                        ecn = d["ecn"]
                        od["ecn"] = ecn[0] if isinstance(ecn, list) and len(ecn) == 1 else ecn
                out.append(event_names[short] + (od,))
        elif short == "recovery_metrics_updated":
            od = dict()
            for k, v in d.items():
                if k == "congestion_window":
                    od["cwnd"] = v
                elif k in ("smoothed_rtt", "min_rtt", "latest_rtt", "rtt_variance") and not self.time_in_ms:
                    od[k] = qlogparse.ms_to_us(v)
                else:
                    od[k] = v
            out.append(("recovery", "metrics_updated", od))
        elif short in ("packet_lost", "packet_dropped", "packet_buffered"):
            header = d.get("header", {})
            raw = d.get("raw", {})
            od = dict()
            if short == "packet_buffered":
                if "packet_type" in header:
                    od["type"] = header["packet_type"]
            else:
                if "packet_type" in header:
                    od["packet_type"] = header["packet_type"]
                if short == "packet_lost" and "packet_number" in header:
                    od["packet_number"] = header["packet_number"]
                if short == "packet_dropped" and "length" in raw:
                    od["packet_size"] = raw["length"]
            for k, v in d.items():
                if k not in ("header", "raw"):
                    od[k] = v
            if short == "packet_lost":
                oh = dict(header)
                if "length" in raw:
                    oh["packet_size"] = raw["length"]
                od["header"] = oh
            out.append(event_names.get(short, ("transport", short)) + (od,))
        else:
            out.append(event_names.get(short, ("transport", short)) + (d,))
        return out

    def convert_trace(self, trace):
        cf = trace.get("common_fields", {})
        vp = trace.get("vantage_point", {})
        self.is_server = vp.get("type", "server") == "server"
        ref_us = 0
        rt = cf.get("reference_time", None)
        if isinstance(rt, dict):
            ref_us = qlogparse.epoch_to_us(rt.get("epoch", "1970-01-01T00:00:00.000Z"))
        events = trace.get("events", [])
        has_path_id = any("path_id" in ev for ev in events)
        old_events = []
        previous_ms = 0.0
        for ev in events:
            ms = float(ev.get("time", 0))
            if cf.get("time_format", "") == "relative_to_previous_event":
                ms += previous_ms
            previous_ms = ms
            for category, event, data in self.convert_event(ev):
                row = [round(ms, 3) if self.time_in_ms else qlogparse.ms_to_us(ms)]
                if has_path_id:
                    row.append(ev.get("path_id", 0))
                old_events.append(row + [category, event, data])
        event_fields = ["relative_time"]
        if has_path_id:
            event_fields.append("path_id")
        event_fields += ["category", "event", "data"]
        return {
            "vantage_point": vp,
            "title": "picoquic",
            "description": cf.get("odcid", ""),
            "event_fields": event_fields,
            "configuration": { "time_units": "ms" if self.time_in_ms else "us" },
            "common_fields": { "protocol_type": "QUIC_HTTP3",
                "reference_time": str(ref_us / 1000) if self.time_in_ms else str(ref_us) },
            "events": old_events }

def is_v2(qlog_object):
    traces = qlog_object.get("traces", [])
    return "file_schema" in qlog_object or any("event_fields" not in t for t in traces)

def convert_v2_to_old(qlog_object, time_in_ms=True):
    if not is_v2(qlog_object):
        raise ValueError("not a qlog file in the new syntax (it has event_fields, already old syntax?)")
    traces = [v2_converter(time_in_ms).convert_trace(t) for t in qlog_object.get("traces", [])]
    return { "qlog_version": "draft-00", "title": "picoquic", "traces": traces }

# Write one event per line, as picoquic did, so the file stays readable.
def write_old_qlog(old_object, F):
    F.write('{ "qlog_version": "draft-00", "title": "picoquic", "traces": [\n')
    for i, t in enumerate(old_object["traces"]):
        header = { k: v for k, v in t.items() if k != "events" }
        F.write(json.dumps(header)[:-1] + ', "events": [\n')
        F.write(",\n".join(json.dumps(e) for e in t["events"]))
        F.write("]}" + (",\n" if i + 1 < len(old_object["traces"]) else "\n"))
    F.write("]}\n")

def convert_file(v2_file, old_file, time_in_ms=True):
    with open(v2_file, "r") as F:
        qlog_object = json.load(F)
    old_object = convert_v2_to_old(qlog_object, time_in_ms)
    with open(old_file, "w") as F:
        write_old_qlog(old_object, F)
