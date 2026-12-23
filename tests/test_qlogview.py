# Tests of the HTML viewer builder.

import json
import os
import re
import subprocess
import sys
from qlogtools import qlogview

DATA = os.path.join(os.path.dirname(__file__), "..", "data")
REF = os.path.join(DATA, "qlog_trace_ecn_ref.qlog")
SCRIPT = os.path.join(os.path.dirname(__file__), "..", "scripts", "qlogview.py")


def embedded(page):
    return re.findall(r'<script type="application/qlog" data-name="([^"]*)">(.*?)</script>', page, re.S)


def test_template_has_marker():
    page = qlogview.viewer_template()
    assert page.startswith("<!DOCTYPE html>")
    assert page.count(qlogview.EMBED_MARK) == 1


def test_build_embeds_trace():
    page = qlogview.build_html([REF])
    blocks = embedded(page)
    assert len(blocks) == 1
    name, text = blocks[0]
    assert name == "qlog_trace_ecn_ref.qlog"
    assert json.loads(text)["traces"][0]["vantage_point"]["type"] == "server"
    assert qlogview.EMBED_MARK not in page


def test_embed_escapes_script_end():
    # A message containing "</script>" must not end the embedded block early
    trace = {"traces": [{"events": [{"time": 0, "name": "loglevel:info", "data": {"message": "a</script><b>"}}]}]}
    block = qlogview.embed_text('x"<.qlog', json.dumps(trace))
    assert block.count("</script>") == 1
    name, text = embedded(block)[0]
    assert name == "x&quot;&lt;.qlog"
    assert json.loads(text) == trace


def test_script_directory(tmp_path):
    out = tmp_path / "view.html"
    result = subprocess.run([sys.executable, SCRIPT, "-o", str(out), DATA], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    names = [n for n, _ in embedded(out.read_text(encoding="utf-8"))]
    assert names == ["multipath_qlog_ref.qlog", "qlog_trace_ecn_ref.qlog"]


def test_default_output_name():
    # Without -o the page goes to the temp folder, named after the first file or folder
    import importlib.util
    spec = importlib.util.spec_from_file_location("qlogview_script", SCRIPT)
    script = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(script)
    one = script.default_output([REF])
    assert os.path.basename(one) == "qlog_trace_ecn_ref.html"
    assert os.path.basename(os.path.dirname(one)) == "qlogview"
    assert os.path.basename(script.default_output([REF, REF, REF])) == "qlog_trace_ecn_ref_and_2_more.html"
    assert os.path.basename(script.default_output([os.path.join("runs", "fail_14.20s") + os.sep])) == "fail_14.20s.html"
