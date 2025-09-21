#!/bin/bash
# Apache Log Analysis Solution

INPUT_FILE="access.log"
OUTPUT_FILE="security-report.txt"

echo "SECURITY ANALYSIS REPORT - $(date)" > $OUTPUT_FILE
echo "======================================" >> $OUTPUT_FILE
echo "" >> $OUTPUT_FILE

# 1. Suspicious status codes (4xx, 5xx)
echo "SUSPICIOUS STATUS CODES (4xx, 5xx):" >> $OUTPUT_FILE
echo "------------------------------------" >> $OUTPUT_FILE
grep -E " (4[0-9]{2}|5[0-9]{2}) " $INPUT_FILE | awk '{print $1 " - " $7 " (" $9 ")"}' >> $OUTPUT_FILE
echo "" >> $OUTPUT_FILE

# 2. Sensitive paths
echo "SENSITIVE PATH ACCESS:" >> $OUTPUT_FILE
echo "----------------------" >> $OUTPUT_FILE
grep -E "(/admin|/wp-admin|/etc/passwd|/config|/\.env)" $INPUT_FILE | awk '{print $1 " - " $7 " (" $9 ")"}' >> $OUTPUT_FILE
echo "" >> $OUTPUT_FILE

# 3. Command injection patterns
echo "COMMAND INJECTION ATTEMPTS:" >> $OUTPUT_FILE
echo "---------------------------" >> $OUTPUT_FILE
grep -E "(\?cmd=|\?exec=|\?system=|\?php=)" $INPUT_FILE | awk '{print $1 " - " $7 " (" $9 ")"}' >> $OUTPUT_FILE
echo "" >> $OUTPUT_FILE

# 4. IP request counts
echo "REQUESTS PER IP ADDRESS:" >> $OUTPUT_FILE
echo "-----------------------" >> $OUTPUT_FILE
awk '{print $1}' $INPUT_FILE | sort | uniq -c | sort -nr >> $OUTPUT_FILE
echo "" >> $OUTPUT_FILE

# 5. Bandwidth usage per IP
echo "BANDWIDTH USAGE PER IP:" >> $OUTPUT_FILE
echo "-----------------------" >> $OUTPUT_FILE
awk '{ips[$1] += $10} END {for (ip in ips) print ips[ip] " bytes - " ip}' $INPUT_FILE | sort -nr >> $OUTPUT_FILE
echo "" >> $OUTPUT_FILE

# 6. Top endpoints
echo "MOST FREQUENTLY ACCESSED ENDPOINTS:" >> $OUTPUT_FILE
echo "-----------------------------------" >> $OUTPUT_FILE
awk '{print $7}' $INPUT_FILE | sort | uniq -c | sort -nr | head -5 >> $OUTPUT_FILE

echo "Report generated successfully: $OUTPUT_FILE"
