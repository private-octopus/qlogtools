# Print the ACKs sent in a set of qlog files, as CSV lines.
#
# Usage: py scripts/qlogacks.py <qlog file> [<qlog file> ...]
#
# For each ACK sent, prints the time, path and number space, the highest
# packet number acknowledged, the number of packets acknowledged since the
# previous ACK, the peer's packet tolerance, the delay since the first of
# those packets was received, and the peer's max ack delay.

import sys
from qlogtools import ackstats

if __name__ == "__main__":
    print("file," + ",".join(ackstats.ack_trace.ack_headers()))
    for i in range(1, len(sys.argv)):
        for at in ackstats.qlog_acks_parse(sys.argv[i]):
            for v in at.ack_log:
                print(sys.argv[i] + "," + ",".join(str(x) for x in v))
