#!/usr/bin/env bash
# OCTIGARD V1 -- installer
# By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.
#
# Creates a virtual environment, installs the OCTIGARD package into
# it, provisions the installation (fresh per-install guard keys and a
# dashboard access token, generated from OS randomness and stored in
# the install file with 0600 permissions), and prints the launch
# command. The access token is printed once, by the provisioning step
# below -- store it.
#
#   ./install.sh            install into ./.venv
#   OCTIGARD_VENV=/path ./install.sh
#   OCTIGARD_HOME=/path ./install.sh   (where the install file lives)
set -euo pipefail
cd "$(dirname "$0")"

VENV="${OCTIGARD_VENV:-.venv}"

echo "OCTIGARD V1 installer"
echo "  virtual environment: $VENV"
python3 -m venv "$VENV"
"$VENV/bin/pip" install .

echo
echo "Provisioning this installation (keys + dashboard access token):"
"$VENV/bin/octigard" --provision

echo
echo "Install complete."
echo "  Launch the dashboard:  $VENV/bin/octigard"
echo "  Run the test suite:    $VENV/bin/python test_octigard.py   (from this directory)"
