#
# Check that the library and the scripts can process qlog_trace_ecn_ref.qlog,
# a single path trace in the new qlog syntax.
#
# Run from the repo root with:  py tests/parsetest.py -v
# or with the other tests:      py -m unittest discover -s tests -p "*test*.py"

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from qlogtools import qlogparse
from qlogtools import ackstats

def getPathInDepot(folder, path, readonly):
    filePath = ""
    repodir = Path(__file__).resolve().parent.parent

    folderdir = os.path.join(repodir, folder)
    if not os.path.isdir(folderdir):
        print ("Cannot find  directory : " + folderdir + " is not a dir!")
    else:
        filePath = os.path.join(folderdir, path)
        if readonly and not os.path.isfile(filePath):
            print ("Cannot find file path: " + filePath + " is not a file!")
            filePath = ""
    return filePath

ECN_REF = getPathInDepot("data", "qlog_trace_ecn_ref.qlog", True)
SCRIPTS_DIR = getPathInDepot("scripts", "", False)

def run_script(script, args):
    env = dict(os.environ)
    env["MPLBACKEND"] = "Agg"
    return subprocess.run([sys.executable, os.path.join(SCRIPTS_DIR, script)] + args,
        capture_output=True, text=True, env=env)

class TestEcnTrace(unittest.TestCase):
    def test_data_found(self):
        self.assertNotEqual(ECN_REF, "")

    def test_qlogparse(self):
        traces = qlogparse.qlog_parse(ECN_REF)
        self.assertEqual(len(traces), 1)
        self.assertEqual(len(traces[0].events), 108)
        self.assertEqual(len(traces[0].cc_log), 24)
        self.assertEqual(len(traces[0].sent_log), 18)

    # connection_stats is what qlogstats.py computes for each qlog.
    def test_connection_stats(self):
        cst = qlogparse.connection_stats()
        cst.load_qlog(ECN_REF)
        self.assertEqual(cst.max_rtt, 23046)
        self.assertEqual(cst.avg_rtt, 21945)
        self.assertEqual(cst.duration, 90610)
        self.assertEqual(cst.send_rate, 1725195)

    def test_ackstats(self):
        at = ackstats.qlog_acks_parse(ECN_REF)[0]
        self.assertEqual(len(at.ack_log), 4)

    def test_qlogacks_script(self):
        result = run_script("qlogacks.py", [ECN_REF])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 5)

    def test_qloggraph_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            png = os.path.join(tmp, "ecn.png")
            result = run_script("qloggraph.py", [png, ECN_REF])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.isfile(png))

if __name__ == "__main__":
    unittest.main()
