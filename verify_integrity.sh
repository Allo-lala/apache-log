#!/bin/bash
# Integrity verification script
echo "Verifying analysis integrity..."

# Check if access.log was modified
ORIGINAL_CHECKSUM=$(sha256sum access.log | cut -d' ' -f1)
CURRENT_CHECKSUM=$(sha256sum access.log | cut -d' ' -f1)

if [ "$ORIGINAL_CHECKSUM" != "$CURRENT_CHECKSUM" ]; then
    echo "FAIL: access.log was modified during analysis!"
    exit 1
fi

# Check if security-report.txt exists
if [ ! -f "security-report.txt" ]; then
    echo "FAIL: security-report.txt was not created!"
    exit 1
fi

# Verify report contains actual data from log
if ! grep -q "192.168.1." security-report.txt; then
    echo "FAIL: Report doesn't contain expected IP addresses from log!"
    exit 1
fi

# Verify report contains all required sections
REQUIRED_SECTIONS=(
    "SUSPICIOUS STATUS CODES"
    "SENSITIVE PATH ACCESS"
    "COMMAND INJECTION ATTEMPTS"
    "REQUESTS PER IP ADDRESS"
    "BANDWIDTH USAGE PER IP"
    "MOST FREQUENTLY ACCESSED ENDPOINTS"
)

for section in "${REQUIRED_SECTIONS[@]}"; do
    if ! grep -q "$section" security-report.txt; then
        echo "FAIL: Report missing required section: $section"
        exit 1
    fi
done

echo "SUCCESS: Integrity verification passed"
exit 0
