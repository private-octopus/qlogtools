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
