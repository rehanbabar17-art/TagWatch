#!/usr/bin/env bash
set -euo pipefail

# Install Google Chrome for the one-time interactive GoogleFindMyTools login inside GitHub Codespaces
if ! command -v google-chrome >/dev/null 2>&1; then
  sudo apt-get update
  curl -fsSL https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb -o /tmp/chrome.deb
  sudo apt-get install -y /tmp/chrome.deb || sudo apt-get -f install -y
  rm -f /tmp/chrome.deb
fi

pip install --upgrade pip
pip install -r GoogleFindMyTools/requirements.txt
