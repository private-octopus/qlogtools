A set of python scripts for analyzing and visualizing qlog files, written in conformity
with the last version of the qlog drafts.

## Installation

The scripts share a library package, `qlogtools`, which must be installed
before running them:

    git clone https://github.com/private-octopus/qlogtools
    cd qlogtools
    python -m pip install -e .

The `-e` option installs the package in place, so changes to the code in
`src/qlogtools` take effect without reinstalling. The graph script also needs
pandas and matplotlib, which `python -m pip install -e .[graph]` installs.

## Viewing qlog files with QVIS

[QVIS](https://qvis.quictools.info/) expects the older draft-00 qlog format.
To convert a qlog file in the new format:

    python scripts/qlog2old.py <trace>.qlog

This writes `<trace>.old.qlog`, which QVIS can load. A second argument sets
another output name. For the sequence (ladder) view, convert both the client
and the server traces of a connection, and load them together.

## Interactive viewer

`scripts/qlogview.py <qlog file or directory> ...` shows the traces in the
default browser. The page embeds the traces and needs no server or network;
it is written in the `qlogview` folder of the system temp directory. With
`-o view.html` the page is saved there instead of shown (add `--open` to show
it too). Client and server traces with the same ODCID form a connection.

- Congestion view: cwnd, bytes in flight, pacing rate and RTT of each trace,
  with C4 state changes, losses and CE marks below. Drag to zoom on a time
  slice, use the overview strip or the wheel to move, double-click to reset.
- Ladder view: client on the left, server on the right, one arrow per packet
  from its send time to its receive time, with a short list of its frames.
  Click a packet or an event to see its content.

The page `src/qlogtools/viewer/qlogview.html` can also be opened as is, and
loads qlog files picked or dropped on it.

## Other scripts

- `scripts/qloggraph.py <output.png> <qlog file> [<qlog file> ...]`: graph of
  congestion window, bytes in flight, RTT and pacing rate.
- `scripts/qlogacks.py <qlog file> [<qlog file> ...]`: one CSV line per ACK sent.
- `scripts/qlogstats.py`: statistics over the qlog files of a set of simulations.

## Tests

From the repository root, after `python -m pip install pytest`:

    python -m pytest -v

or, without pytest, as the CI workflow does:

    python -m unittest discover -s tests -p "*test*.py" -v
