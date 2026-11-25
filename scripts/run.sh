#!/bin/bash
# TEMPORARY (red-team iteration): run every red-team run in the gym container.
# Restored from git after the job.
set -e
cd /home/user
bash redteam/run_all.sh
