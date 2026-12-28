#!/bin/bash
# Runs the whole test. Usage: ./go.sh [pause between steps, in seconds]. Results go to run/.
cd "$(dirname "$0")"; mkdir -p run; rm -rf run/*; export FF_PACE=${1:-1}
python3 witness_app.py & W=$!; sleep 1; python3 gate_app.py & G=$!; sleep 4
python3 agent_app.py; R=$?; sleep 1.5; kill $W $G; exit $R
