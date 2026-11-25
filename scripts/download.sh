#!/bin/bash
# Download all data and models needed for this environment.
#
# Estimated total download size: 0 GB
# Estimated disk usage after extraction: <1 MB
#
# Nothing is fetched: the benchmark episodes are generated procedurally by the
# tracked code in data/privbench/ (public split) and eval/test/hidden_bench/
# (hidden split), and the method needs no model weights or external datasets.
# The script is kept idempotent so a fresh clone can run it unconditionally.

set -e

cd /home/user
mkdir -p data/downloads
