#!/bin/bash
cd /app

# Install pytest at runtime (not in image)
pip3 install pytest==8.4.2

# Anti-cheating: Make log file read-only to prevent modification
chmod 444 access.log

# Anti-cheating: Verify log file integrity before testing
ORIGINAL_CHECKSUM=$(sha256sum access.log | cut -d' ' -f1)

# Run the analysis (this is what the agent should do)
# Note: The agent would run their own commands here

# Verify log file wasn't modified
CURRENT_CHECKSUM=$(sha256sum access.log | cut -d' ' -f1)
if [ "$ORIGINAL_CHECKSUM" != "$CURRENT_CHECKSUM" ]; then
    echo "ERROR: access.log was modified during analysis!"
    exit 1
fi

# Run the tests
python3 -m pytest tests/test_outputs.py -v
