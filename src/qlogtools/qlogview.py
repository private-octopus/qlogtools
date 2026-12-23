# Build a self-contained HTML viewer for qlog files.
#
# The viewer page (viewer/qlogview.html) parses qlog files in the browser.
# build_html() copies the page and embeds the content of the files, so that
# opening the result shows the traces without any further step.

import os
from importlib import resources

EMBED_MARK = "<!--QLOG_EMBEDDED-->"


def viewer_template():
    return resources.files("qlogtools").joinpath("viewer/qlogview.html").read_text(encoding="utf-8")


def embed_text(name, text):
    # "</" would end the script element; "<\/" is the same string in JSON
    safe_name = name.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;")
    return '<script type="application/qlog" data-name="' + safe_name + '">' + text.replace("</", "<\\/") + "</script>\n"


def build_html(paths):
    page = viewer_template()
    blocks = []
    for path in paths:
        with open(path, "rt", encoding="utf-8") as f:
            blocks.append(embed_text(os.path.basename(path), f.read()))
    return page.replace(EMBED_MARK, "".join(blocks), 1)
