#!/bin/bash
# Setup script for ICS Hardening Framework
# Author: Ali AlEnezi
# Version: 1.0.0

set -euo pipefail

echo "Setting up ICS Hardening Framework..."

# Check for Python 3
if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is required but not installed."
    exit 1
fi

# Check for pip
if ! command -v pip3 &> /dev/null; then
    echo "Error: pip3 is required but not installed."
    exit 1
fi

# Install Python dependencies
echo "Installing Python dependencies..."
pip3 install -r requirements.txt

# Install development dependencies if in dev mode
if [[ "${1:-}" == "--dev" ]]; then
    echo "Installing development dependencies..."
    pip3 install -r requirements-dev.txt
    
    # Install pre-commit hooks
    if command -v pre-commit &> /dev/null; then
        pre-commit install
        echo "Pre-commit hooks installed."
    fi
fi

# Create necessary directories
echo "Creating directory structure..."
mkdir -p logs
mkdir -p output
mkdir -p config
mkdir -p backups

# Set executable permissions on scripts
echo "Setting permissions on scripts..."
find scripts/ -name "*.sh" -exec chmod +x {} \;
find tools/ -name "*.py" -exec chmod +x {} \;

echo "Setup complete!"
echo ""
echo "Next steps:"
echo "1. Install the command line tools: pip3 install -e ."
echo "2. Start an assessment: ics-harden assess --init answers.yml"
echo "3. See README.md for the rest"
