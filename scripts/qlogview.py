# Show qlog files in the browser: congestion view and ladder view.
#
# Usage: py qlogview.py file.qlog ...      opens the viewer in the default browser
#        py qlogview.py directory          same, with all the .qlog files in it
#        py qlogview.py -o out.html ...    saves the viewer page instead, --open to also show it
# The page is self-contained: it embeds the traces and needs no server.

import argparse
import os
import pathlib
import sys
import tempfile
import webbrowser
from qlogtools import qlogview


def list_files(args):
    files = []
    for a in args:
        if os.path.isdir(a):
            files += sorted(os.path.join(a, f) for f in os.listdir(a) if f.endswith(".qlog") or f.endswith(".sqlog"))
        else:
            files.append(a)
    return files


def default_output(inputs):
    # one page per trace set in the temp folder, named after the first file or folder given
    first = os.path.basename(os.path.normpath(inputs[0]))
    for ext in (".qlog", ".sqlog"):
        if first.endswith(ext):
            first = first[:-len(ext)]
    name = first + ("_and_" + str(len(inputs) - 1) + "_more" if len(inputs) > 1 else "") + ".html"
    folder = os.path.join(tempfile.gettempdir(), "qlogview")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, name)


def main():
    parser = argparse.ArgumentParser(description="Show qlog files in the browser: congestion view and ladder view.")
    parser.add_argument("inputs", nargs="+", help="qlog files, or directories containing them")
    parser.add_argument("-o", "--output", help="save the viewer page to this file instead of showing it")
    parser.add_argument("--open", action="store_true", help="with -o, also show the saved page")
    args = parser.parse_args()
    files = list_files(args.inputs)
    if len(files) == 0:
        print("No qlog file found.")
        return 1
    output = args.output if args.output else default_output(args.inputs)
    with open(output, "wt", encoding="utf-8") as f:
        f.write(qlogview.build_html(files))
    print("Wrote " + output + " with " + str(len(files)) + " traces.")
    if args.open or not args.output:
        webbrowser.open(pathlib.Path(os.path.abspath(output)).as_uri())
    return 0


if __name__ == "__main__":
    sys.exit(main())
