#!/usr/bin/env bash
# Rakshana 24/7 — Render Build Script

set -o errexit  # exit on error

echo "=== Installing Python dependencies ==="
pip install --upgrade pip
pip install -r requirements.txt

echo "=== Downloading spaCy English model ==="
python -m spacy download en_core_web_sm || echo "spaCy model download skipped (optional)"

echo "=== Creating data directories ==="
mkdir -p /opt/render/project/data
mkdir -p uploads

echo "=== Initializing database ==="
python -c "
from app import app, db, init_app
init_app()
print('Database initialized successfully')
"

echo "=== Build complete ==="
