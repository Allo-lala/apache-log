"""
Test suite for Apache log analysis task.
Tests verify the security report contains all required sections and data.
"""
import os
import subprocess
import pytest
import re

def test_output_file_created():
    """Verify security-report.txt is created"""
    assert os.path.exists("security-report.txt"), "security-report.txt was not created"

def test_report_contains_all_sections():
    """Verify report contains all required sections with correct names"""
    with open("security-report.txt") as f:
        content = f.read()
    
    required_sections = [
        "SUSPICIOUS STATUS CODES",
        "SENSITIVE PATH ACCESS", 
        "COMMAND INJECTION ATTEMPTS",
        "REQUESTS PER IP ADDRESS",
        "BANDWIDTH USAGE PER IP",
        "MOST FREQUENTLY ACCESSED ENDPOINTS"
    ]
    
    for section in required_sections:
        assert section in content, f"Missing section: {section}"

def test_suspicious_status_codes_correct():
    """Verify 4xx/5xx status codes are correctly extracted from log"""
    with open("security-report.txt") as f:
        report_content = f.read()
    
    with open("access.log") as f:
        log_content = f.read()
    
    # Extract all 4xx/5xx status codes from log
    log_status_codes = re.findall(r'" \b(4\d{2}|5\d{2})\b ', log_content)
    
    # Check that report contains all these status codes
    suspicious_section = re.search(r"SUSPICIOUS STATUS CODES.*?(?=SENSITIVE PATH ACCESS|\Z)", report_content, re.DOTALL | re.IGNORECASE)
    assert suspicious_section, "Suspicious status codes section not found"
    
    section_content = suspicious_section.group(0)
    for status_code in set(log_status_codes):
        assert status_code in section_content, f"Status code {status_code} from log missing in report"

def test_all_sensitive_paths_detected():
    """Verify ALL sensitive path access is detected and correct"""
    with open("security-report.txt") as f:
        report_content = f.read()
    
    with open("access.log") as f:
        log_content = f.read()
    
    # Check section exists
    sensitive_section = re.search(r"SENSITIVE PATH ACCESS.*?(?=COMMAND INJECTION ATTEMPTS|\Z)", report_content, re.DOTALL | re.IGNORECASE)
    assert sensitive_section, "Sensitive path access section not found"
    
    section_content = sensitive_section.group(0)
    
    # Check for ALL required sensitive paths in both log and report
    sensitive_paths = ["/admin", "/wp-admin", "/etc/passwd", "/config", "/.env"]
    
    for path in sensitive_paths:
        # Check if path exists in log
        if path in log_content:
            # If it exists in log, it must be in report
            assert path in section_content, f"Sensitive path {path} found in log but missing from report"

def test_all_command_injection_patterns_correct():
    """Verify ALL command injection patterns are correctly detected"""
    with open("security-report.txt") as f:
        report_content = f.read()
    
    with open("access.log") as f:
        log_content = f.read()
    
    # Check section exists
    injection_section = re.search(r"COMMAND INJECTION ATTEMPTS.*?(?=REQUESTS PER IP ADDRESS|\Z)", report_content, re.DOTALL | re.IGNORECASE)
    assert injection_section, "Command injection attempts section not found"
    
    section_content = injection_section.group(0)
    
    # Check for command injection patterns
    injection_patterns = ["?cmd=", "?exec=", "?system="]
    
    for pattern in injection_patterns:
        # Check if pattern exists in log
        if pattern in log_content:
            # If it exists in log, it must be in report
            assert pattern in section_content, f"Injection pattern {pattern} found in log but missing from report"

def test_ip_counting_correct():
    """Verify IP address counting is correct against log"""
    with open("security-report.txt") as f:
        report_content = f.read()
    
    with open("access.log") as f:
        log_content = f.read()
    
    # Extract IP addresses from log
    log_ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', log_content)
    ip_counts = {}
    for ip in log_ips:
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
    
    # Check section exists
    ip_section = re.search(r"REQUESTS PER IP ADDRESS.*?(?=BANDWIDTH USAGE PER IP|\Z)", report_content, re.DOTALL | re.IGNORECASE)
    assert ip_section, "IP address counting section not found"
    
    section_content = ip_section.group(0)
    
    # Verify all IPs from log are in report with correct counts
    for ip, count in ip_counts.items():
        assert f"{count} {ip}" in section_content or f"{count}  {ip}" in section_content, \
            f"IP {ip} with count {count} missing or incorrect in report"

def test_bandwidth_calculation_correct():
    """Verify bandwidth usage is correctly calculated"""
    with open("security-report.txt") as f:
        report_content = f.read()
    
    with open("access.log") as f:
        log_lines = f.readlines()
    
    # Calculate bandwidth per IP from log
    bandwidth_map = {}
    for line in log_lines:
        parts = line.split()
        if len(parts) >= 10:
            ip = parts[0]
            try:
                bytes_val = int(parts[9])
                bandwidth_map[ip] = bandwidth_map.get(ip, 0) + bytes_val
            except (ValueError, IndexError):
                continue
    
    # Check section exists
    bandwidth_section = re.search(r"BANDWIDTH USAGE PER IP.*?(?=MOST FREQUENTLY ACCESSED ENDPOINTS|\Z)", report_content, re.DOTALL | re.IGNORECASE)
    assert bandwidth_section, "Bandwidth usage section not found"
    
    section_content = bandwidth_section.group(0)
    
    # Verify bandwidth calculations are correct
    for ip, bandwidth in bandwidth_map.items():
        assert f"{bandwidth} bytes - {ip}" in section_content, \
            f"Bandwidth for IP {ip} incorrect or missing in report"

def test_top_endpoints_correct():
    """Verify top endpoints are correctly identified"""
    with open("security-report.txt") as f:
        report_content = f.read()
    
    with open("access.log") as f:
        log_lines = f.readlines()
    
    # Count endpoints from log
    endpoint_counts = {}
    for line in log_lines:
        parts = line.split()
        if len(parts) >= 7:
            endpoint = parts[6]
            endpoint_counts[endpoint] = endpoint_counts.get(endpoint, 0) + 1
    
    # Check section exists
    endpoints_section = re.search(r"MOST FREQUENTLY ACCESSED ENDPOINTS.*?(?=\Z)", report_content, re.DOTALL | re.IGNORECASE)
    assert endpoints_section, "Top endpoints section not found"
    
    section_content = endpoints_section.group(0)
    
    # Extract endpoints from report
    report_endpoints = {}
    for line in section_content.split('\n'):
        if line.strip() and line.strip()[0].isdigit():
            parts = line.split()
            if len(parts) >= 2:
                count = int(parts[0])
                endpoint = ' '.join(parts[1:])
                report_endpoints[endpoint] = count
    
    # Verify that the report contains at least 5 endpoints
    assert len(report_endpoints) >= 5, f"Report should contain at least 5 endpoints, but has {len(report_endpoints)}"
    
    # Verify that the counts in the report match the actual counts from the log
    for endpoint, report_count in report_endpoints.items():
        if endpoint in endpoint_counts:
            assert endpoint_counts[endpoint] == report_count, \
                f"Count mismatch for endpoint {endpoint}: expected {endpoint_counts[endpoint]}, got {report_count}"
        else:
            # This shouldn't happen, but if it does, it's an error
            assert False, f"Endpoint {endpoint} in report but not found in log"

def test_access_log_not_modified():
    """Verify access.log was not modified during analysis"""
    # This would ideally check file modification timestamp or checksum
    # For now, we'll rely on the run-tests.sh script to handle this
    pass

def test_only_unix_tools_used():
    """Verify that only Unix tools are used (no Python/Node.js scripts)"""
    # This test would check process execution in a real environment
    # For now, we document this as a constraint in task.yaml
    pass
