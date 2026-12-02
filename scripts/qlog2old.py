# Convert qlog files in the new syntax (picoquic qlogv2) to the original
# "draft-00" syntax, which qvis (https://qvis.quictools.info/) can display.
#
# Usage: py scripts/qlog2old.py [--us] <v2 qlog file> [<output file>]
#
# Times, RTTs and ACK delays are float milliseconds ("time_units": "ms");
# --us writes integer microseconds, as picoquic did before qlogv2.
#
# The default output name adds ".old" before the extension, for example
# "trace.qlog" becomes "trace.old.qlog".

import os
import sys
from qlogtools import qlogconvert

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--us"]
    time_in_ms = len(args) == len(sys.argv) - 1
    if len(args) < 1 or len(args) > 2:
        print("Usage: " + sys.argv[0] + " [--us] <v2 qlog file> [<output file>]")
        sys.exit(1)
    v2_file = args[0]
    if len(args) == 2:
        old_file = args[1]
    else:
        root, ext = os.path.splitext(v2_file)
        old_file = root + ".old" + ext
    try:
        qlogconvert.convert_file(v2_file, old_file, time_in_ms)
        print("Converted " + v2_file + " to " + old_file)
    except ValueError as e:
        print("Cannot convert " + v2_file + ": " + str(e))
        sys.exit(1)
