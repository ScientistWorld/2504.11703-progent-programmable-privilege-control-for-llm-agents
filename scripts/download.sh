#!/bin/bash
# Download all data and models needed for this environment.
#
# Run on a node with internet access BEFORE building the container
# or submitting compute jobs.
#
# This script should be idempotent — safe to run multiple times.
# It should skip files that already exist.
#
# Update the storage estimate below as you add downloads.
#
# Estimated total download size: 0 GB
# Estimated disk usage after extraction: <1 MB
#
# This reproduction uses small, tracked scripted scenarios, so no external
# datasets or model weights are required.

set -e

cd /home/user

mkdir -p data/downloads
echo "No external datasets or model weights are required for this reproduction."
