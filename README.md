# 🔥 XPloit - Advanced XSS Exploitation Framework

<div align="center">

![XPloit Logo](https://img.shields.io/badge/XPloit-v3.0.0-red?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.6+-blue?style=for-the-badge&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Platform](https://img.shields.io/badge/Platform-Linux-orange?style=for-the-badge&logo=linux)

**AI-Powered XSS Vulnerability Scanner with Advanced Detection**

[Features](#features) • [Installation](#installation) • [Usage](#usage) • [Examples](#examples) • [Contributing](#contributing)

</div>

---

## 🎯 Features

✨ **Advanced Capabilities:**
- 🤖 **AI-Powered Detection** - Smart pattern recognition with threat scoring
- ⚡ **Multi-Threading** - Fast scanning with customizable thread count
- 🎨 **Live Results** - Real-time vulnerability display on screen
- 📝 **Custom Payloads** - Load your own payload lists from TXT files
- 📊 **Comprehensive Reports** - Export results in TXT and JSON formats
- 🔍 **Smart Input Detection** - Automatically finds forms, parameters, search boxes
- 🛡️ **Error Handling** - Robust timeout and connection error management
- 🌈 **Colorful Interface** - Beautiful hacker-themed terminal output
- 🔧 **Proxy Support** - Works with Burp Suite, ZAP, and other proxies
- 🍪 **Cookie Support** - Test authenticated endpoints
- 📈 **Progress Tracking** - Real-time scan progress with statistics

## 📦 Installation

### Prerequisites
- Python 3.6 or higher
- pip package manager

### Quick Install
```bash
# Clone the repository
git clone https://github.com/yourusername/xploit.git
cd xploit

# Install dependencies
pip3 install -r requirements.txt

# Make executable
chmod +x xploit.py

# Run
python3 xploit.py -h
```

## 🚀 Usage

### Basic Scan
```bash
python3 xploit.py -u https://target.com
```

### Advanced Options
```bash
# Custom payloads
python3 xploit.py -u https://target.com -p payloads.txt

# Save report
python3 xploit.py -u https://target.com -o report.txt

# Fast scan with 20 threads
python3 xploit.py -u https://target.com -t 20

# With authentication cookie
python3 xploit.py -u https://target.com --cookie "session=abc123"

# Through proxy (Burp Suite)
python3 xploit.py -u https://target.com --proxy http://127.0.0.1:8080

# Verbose mode
python3 xploit.py -u https://target.com -v

# Custom timeout and delay
python3 xploit.py -u https://target.com --timeout 15 --delay 0.5
```

### Command Line Options
```
Options:
  -h, --help            Show help message
  -u URL, --url URL     Target URL to scan (required)
  -p FILE, --payloads FILE  Custom payloads file
  -o FILE, --output FILE    Output report file
  -t N, --threads N     Number of threads (default: 10)
  --timeout N           Request timeout in seconds (default: 10)
  --delay N             Delay between requests (default: 0)
  --cookie COOKIE       Cookie header for authentication
  --user-agent UA       Custom User-Agent string
  --proxy URL           Proxy URL (e.g., http://127.0.0.1:8080)
  -v, --verbose         Verbose output
  --no-color            Disable colored output
  --version             Show version number
```

## 📋 Examples

### Example 1: Basic Scan
```bash
python3 xploit.py -u https://example.com
```

### Example 2: Custom Payloads
Create `my_payloads.txt`:
```
<script>alert('Custom')</script>
<img src=x onerror=alert('Test')>
"><svg/onload=alert('XSS')>
```

Run:
```bash
python3 xploit.py -u https://example.com -p my_payloads.txt -o results.txt
```

### Example 3: Authenticated Scan
```bash
python3 xploit.py -u https://example.com \
  --cookie "session=abc123; token=xyz789" \
  -t 15 -o auth_scan.txt
```

### Example 4: Through Burp Suite
```bash
python3 xploit.py -u https://example.com \
  --proxy http://127.0.0.1:8080 \
  -v
```

## 📊 Output

XPloit provides real-time results:
```
[!] XSS VULNERABILITY DETECTED! [HIGH ⚡]
════════════════════════════════════════════════════════════
URL      : https://example.com/search
PARAM    : q
METHOD   : GET
TYPE     : SEARCH
STATUS   : 200
AI SCORE : 85/100
PAYLOAD  : <script>alert('XSS')</script>
════════════════════════════════════════════════════════════
```

## 📝 Report Formats

### Text Report (`report.txt`)
```
======================================================================
XPloit - Advanced XSS Vulnerability Report
======================================================================

Target: https://example.com
Scan Date: 2024-12-23 15:30:45
Total Tests: 300
Vulnerabilities Found: 3
Errors: 2

======================================================================
VULNERABILITIES
======================================================================

[1] VULNERABILITY
  URL: https://example.com/search
  Parameter: q
  Method: GET
  Type: SEARCH
  AI Score: 85/100
  HTTP Status: 200
  Timestamp: 2024-12-23 15:30:52
  Payload: <script>alert('XSS')</script>
```

### JSON Report (`report.json`)
```json
{
  "target": "https://example.com",
  "scan_date": "2024-12-23T15:30:45",
  "total_tests": 300,
  "vulnerabilities_found": 3,
  "errors": 2,
  "results": [
    {
      "url": "https://example.com/search",
      "param": "q",
      "payload": "<script>alert('XSS')</script>",
      "method": "GET",
      "type": "SEARCH",
      "ai_score": 85,
      "status": 200,
      "timestamp": "2024-12-23 15:30:52"
    }
  ]
}
```

## 🛠️ Payload Files

Create custom payload files with one payload per line:
```txt
# Basic XSS
<script>alert('XSS')</script>
<img src=x onerror=alert('XSS')>

# Advanced
"><svg/onload=alert('XSS')>
javascript:alert('XSS')

# Comments start with #
```

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

## ⚠️ Legal Disclaimer

**IMPORTANT:** This tool is for educational and authorized testing purposes only!

- ✅ Only use on systems you own or have explicit permission to test
- ✅ Obtain written authorization before testing
- ✅ Follow responsible disclosure practices
- ❌ Never use for malicious purposes
- ❌ Never test without permission

**The developers assume no liability and are not responsible for any misuse or damage caused by this tool.**

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- Thanks to the security research community
- Inspired by various XSS testing tools
- Built with Python and love for security

## 📧 Contact

- GitHub: [@yourusername](https://github.com/yourusername)
- Issues: [Report Bug](https://github.com/yourusername/xploit/issues)

---

<div align="center">

**Made with ❤️ for Security Researchers**

⭐ Star this repo if you find it useful!

</div>