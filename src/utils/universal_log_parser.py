#!/usr/bin/env python3
"""
Universal Log Parser
Handles Apache, Nginx, and other common log formats
Extracts IPs from ANY log file
"""

import re
from datetime import datetime
from typing import List, Dict, Optional

class UniversalLogParser:
    """Parse multiple log formats and extract threat indicators"""
    
    def __init__(self):
        # Apache/Nginx Combined Log Format
        self.apache_pattern = re.compile(
            r'(?P<ip>[\d.]+) '
            r'(?P<ident>\S+) '
            r'(?P<user>\S+) '
            r'\[(?P<timestamp>[^\]]+)\] '
            r'"(?P<method>\S+) (?P<url>\S+) (?P<protocol>[^"]+)" '
            r'(?P<status>\d+) '
            r'(?P<bytes>\S+) '
            r'"(?P<referrer>[^"]*)" '
            r'"(?P<user_agent>[^"]*)"'
        )
        
        # Simple IP extraction pattern (fallback for any format)
        self.ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        
        # Timestamp patterns for different formats
        self.timestamp_patterns = [
            # Apache: [17/Jul/2024:18:47:37 -0400]
            (r'\[(\d{2}/\w{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]', 
             '%d/%b/%Y:%H:%M:%S %z'),
            # ISO: 2024-07-17T18:47:37Z
            (r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[Z+-][\d:]*)',
             '%Y-%m-%dT%H:%M:%S%z'),
        ]
        
        # Suspicious patterns
        self.suspicious_urls = [
            'admin', 'login', 'wp-admin', 'phpmyadmin', 'config',
            'setup', 'install', '.env', '.git', 'backup', 'sql'
        ]
        
        self.attack_patterns = [
            r'union.*select', r'<script', r'\.\./', r'etc/passwd',
            r'cmd=', r'exec\(', r'eval\(', r'base64_decode'
        ]
    
    def parse_apache_log(self, line: str) -> Optional[Dict]:
        """Parse Apache/Nginx combined log format"""
        match = self.apache_pattern.match(line)
        if not match:
            return None
        
        data = match.groupdict()
        
        # Parse timestamp
        try:
            timestamp_str = data['timestamp']
            # Convert Apache timestamp to ISO format
            dt = datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
            iso_timestamp = dt.strftime('%Y-%m-%dT%H:%M:%S%z')
            # Format as Elasticsearch expects (with Z for UTC or +HH:MM)
            if iso_timestamp.endswith('+0000'):
                iso_timestamp = iso_timestamp[:-5] + 'Z'
        except:
            iso_timestamp = datetime.utcnow().isoformat() + 'Z'
        
        # Determine if request looks suspicious
        url = data.get('url', '').lower()
        is_suspicious = any(pattern in url for pattern in self.suspicious_urls)
        
        # Check for attack patterns
        is_attack = any(
            re.search(pattern, line, re.IGNORECASE) 
            for pattern in self.attack_patterns
        )
        
        # Categorize request
        status_code = int(data.get('status', 0))
        if status_code >= 500:
            category = 'server_error'
        elif status_code >= 400:
            category = 'client_error'
        elif is_attack:
            category = 'attack_attempt'
        elif is_suspicious:
            category = 'suspicious_request'
        else:
            category = 'normal_request'
        
        parsed = {
            'ip_address': data['ip'],
            '@timestamp': iso_timestamp,
            'http_method': data['method'],
            'request_url': data['url'],
            'http_protocol': data.get('protocol', 'HTTP/1.1'),
            'response_code': status_code,
            'bytes_sent': data.get('bytes', '0'),
            'referrer': data.get('referrer', '-'),
            'user_agent': data.get('user_agent', '-'),
            'request_category': category,
            'is_suspicious': is_suspicious or is_attack,
            'original_log': line.strip()
        }
        
        return parsed
    
    def extract_ips_generic(self, line: str) -> List[str]:
        """Extract all IP addresses from any log line (fallback method)"""
        ips = self.ip_pattern.findall(line)
        
        # Filter out obviously private IPs
        public_ips = []
        for ip in ips:
            parts = ip.split('.')
            if len(parts) == 4:
                first = int(parts[0])
                # Exclude private ranges
                if not (first == 10 or 
                       first == 127 or 
                       (first == 172 and 16 <= int(parts[1]) <= 31) or
                       (first == 192 and parts[1] == '168')):
                    public_ips.append(ip)
        
        return public_ips
    
    def parse_line(self, line: str) -> Optional[Dict]:
        """
        Universal parser - tries Apache format first, 
        falls back to generic IP extraction
        """
        
        # Skip empty lines and comments
        if not line or line.strip().startswith('#'):
            return None
        
        # Try Apache/Nginx format first
        parsed = self.parse_apache_log(line)
        if parsed:
            return parsed
        
        # Fallback: extract IPs and create basic entry
        ips = self.extract_ips_generic(line)
        if ips:
            # Use first IP found
            return {
                'ip_address': ips[0],
                '@timestamp': datetime.utcnow().isoformat() + 'Z',
                'ip_address': ips[0],
                'http_method': 'UNKNOWN',
                'request_url': '-',
                'http_protocol': '-',
                'response_code': 0,
                'bytes_sent': '0',
                'referrer': '-',
                'user_agent': '-',
                'request_category': 'unknown_format',
                'is_suspicious': False,
                'original_log': line.strip()
            }
        
        return None
    
    def parse_file(self, file_path: str) -> List[Dict]:
        """Parse entire log file"""
        parsed_logs = []
        
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                try:
                    parsed = self.parse_line(line)
                    if parsed:
                        parsed['line_number'] = line_num
                        parsed_logs.append(parsed)
                except Exception as e:
                    print(f"[WARNING] Error parsing line {line_num}: {e}")
                    continue
        
        return parsed_logs
