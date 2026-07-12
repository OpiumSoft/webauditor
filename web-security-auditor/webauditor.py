import requests
import sys
import time
import argparse
import json
from typing import Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse
from dataclasses import dataclass, asdict
from datetime import datetime

@dataclass
class AuditResult:
    """Data class for storing audit results"""
    url: str
    timestamp: str
    headers: Dict
    files: List[Dict]
    errors: List[Dict]
    score: int
    grade: str

class WebSecurityAuditor:
    """Advanced web security scanner for detecting common vulnerabilities"""
    
    def __init__(self, target: str, timeout: int = 10, delay: float = 0.2):
        """
        Initialize the security auditor
        
        Args:
            target: Target URL to audit
            timeout: Request timeout in seconds
            delay: Delay between requests to avoid rate limiting
        """
        self.target = target.rstrip('/')
        self.timeout = timeout
        self.delay = delay
        self.results = {
            'headers': {},
            'files': [],
            'errors': [],
            'info': []
        }
        
        # Configure session with security headers
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Security Audit Tool; +https://github.com/yourusername/webaudit)',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.5',
            'Accept-Encoding': 'gzip, deflate',
        })
        
        # Suppress SSL warnings if needed
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except ImportError:
            pass

    # ──────────────────────────────────────────
    # 1. HEADER SECURITY CHECKS
    # ──────────────────────────────────────────
    def check_server_headers(self) -> Dict:
        """Check for security headers and information disclosure"""
        print("[*] Checking server headers...")
        
        try:
            resp = self.session.get(self.target, timeout=self.timeout, verify=False)
            headers = resp.headers

            # Critical security headers
            security_headers = {
                'X-Frame-Options': 'Protection against clickjacking',
                'X-Content-Type-Options': 'Prevents MIME-sniffing attacks',
                'X-XSS-Protection': 'Protection against XSS attacks',
                'Content-Security-Policy': 'Content security policy',
                'Strict-Transport-Security': 'Enforces HTTPS',
                'Referrer-Policy': 'Referrer policy control',
                'Permissions-Policy': 'Permissions policy control',
            }

            present = {}
            missing = {}
            info = {}

            # Check security headers
            for header, description in security_headers.items():
                if header in headers:
                    present[header] = headers[header]
                else:
                    missing[header] = description

            # Information disclosure headers
            info_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version', 
                          'X-Generator', 'X-Drupal-Cache', 'X-Varnish']
            for h in info_headers:
                if h in headers:
                    info[h] = headers[h]

            self.results['headers'] = {
                'status_code': resp.status_code,
                'present': present,
                'missing': missing,
                'info_leak': info,
                'server': headers.get('Server', 'Unknown')
            }

            print(f"   [✓] Status: {resp.status_code}")
            print(f"   [✓] Security headers found: {len(present)}/{len(security_headers)}")
            if info:
                print(f"   [!] Information disclosure: {', '.join(info.keys())}")

        except requests.exceptions.ConnectionError:
            print(f"   [✗] Connection failed to {self.target}")
            self.results['headers']['error'] = 'Connection failed'
        except requests.exceptions.Timeout:
            print(f"   [✗] Request timeout")
            self.results['headers']['error'] = 'Timeout'
        except Exception as e:
            print(f"   [✗] Error: {e}")
            self.results['headers']['error'] = str(e)

        return self.results['headers']

    # ──────────────────────────────────────────
    # 2. SENSITIVE FILE SCANNER
    # ──────────────────────────────────────────
    def check_common_files(self) -> List:
        """Scan for sensitive files and directories"""
        print("\n[*] Scanning for sensitive files and directories...")

        paths = [
            # Environment and configuration
            ('/.env', 'Critical', 'Environment file with secrets'),
            ('/.env.local', 'Critical', 'Local environment file'),
            ('/.env.backup', 'Critical', 'Environment backup'),
            ('/config.php', 'Critical', 'PHP configuration'),
            ('/wp-config.php', 'Critical', 'WordPress configuration'),
            ('/wp-config.php.bak', 'Critical', 'WordPress config backup'),
            ('/database.yml', 'Critical', 'Database configuration'),
            ('/config/database.yml', 'Critical', 'Database config'),
            ('/settings.py', 'Critical', 'Django settings'),
            ('/web.config', 'Critical', 'IIS configuration'),
            
            # Authentication and passwords
            ('/.htpasswd', 'Critical', 'Apache password file'),
            ('/.htaccess', 'High', 'Apache configuration'),
            ('/passwd', 'Critical', 'Password file'),
            ('/password.txt', 'Critical', 'Password text file'),
            
            # Backup files
            ('/backup.zip', 'High', 'Compressed backup'),
            ('/backup.sql', 'Critical', 'SQL database dump'),
            ('/db_backup.sql', 'Critical', 'Database backup'),
            ('/site.tar.gz', 'High', 'Site archive'),
            ('/backup.tar.gz', 'High', 'Backup archive'),
            ('/*.sql', 'Critical', 'SQL file'),
            
            # Admin panels
            ('/admin', 'Medium', 'Admin panel'),
            ('/admin/login', 'Medium', 'Admin login'),
            ('/wp-admin', 'Medium', 'WordPress admin'),
            ('/phpmyadmin', 'High', 'phpMyAdmin'),
            ('/cpanel', 'High', 'cPanel'),
            ('/dashboard', 'Medium', 'Dashboard'),
            ('/administrator', 'Medium', 'Administrator panel'),
            
            # Information disclosure
            ('/robots.txt', 'Low', 'Robots.txt file'),
            ('/sitemap.xml', 'Low', 'Sitemap'),
            ('/humans.txt', 'Low', 'Humans.txt'),
            ('/.well-known/security.txt', 'Low', 'Security.txt'),
            
            # Version control
            ('/.git/config', 'Critical', 'Git repository'),
            ('/.git/HEAD', 'Critical', 'Git HEAD'),
            ('/.svn/entries', 'Critical', 'SVN entries'),
            ('/.hg/hgrc', 'Critical', 'Mercurial config'),
            
            # Debug and logs
            ('/debug.log', 'High', 'Debug log file'),
            ('/error.log', 'High', 'Error log'),
            ('/logs/error.log', 'High', 'Error log'),
            ('/phpinfo.php', 'Critical', 'PHP info'),
            ('/info.php', 'Critical', 'PHP info'),
            ('/test.php', 'Medium', 'Test PHP file'),
        ]

        found = []
        total = len(paths)
        
        for i, (path, severity, description) in enumerate(paths, 1):
            url = urljoin(self.target, path)
            
            try:
                resp = self.session.get(url, timeout=self.timeout, 
                                      allow_redirects=False, verify=False)

                if resp.status_code == 200:
                    content_type = resp.headers.get('Content-Type', 'Unknown')
                    found.append({
                        'url': url,
                        'severity': severity,
                        'description': description,
                        'status': resp.status_code,
                        'size': len(resp.content),
                        'content_type': content_type
                    })
                    print(f"   [!] {severity}: {description}")
                    print(f"       URL: {url} [{resp.status_code}] - {len(resp.content)} bytes")

                elif resp.status_code in [301, 302, 303, 307, 308]:
                    redirect = resp.headers.get('Location', 'unknown')
                    print(f"   [~] Redirect: {url} -> {redirect}")

                # Progress indicator
                if i % 10 == 0:
                    print(f"   [.] Progress: {i}/{total} paths checked", end='\r')

                time.sleep(self.delay)

            except requests.exceptions.Timeout:
                continue
            except requests.exceptions.ConnectionError:
                continue
            except Exception:
                continue

        print(f"\n   [✓] Completed: {total} paths checked")
        if not found:
            print("   [✓] No sensitive files found")

        self.results['files'] = found
        return found

    # ──────────────────────────────────────────
    # 3. ERROR HANDLING ANALYSIS
    # ──────────────────────────────────────────
    def check_error_handling(self) -> List:
        """Test error handling for information disclosure"""
        print("\n[*] Testing error handling...")

        test_paths = [
            '/this-page-does-not-exist-12345',
            '/../../etc/passwd',
            '/index.php?id=<script>alert(1)</script>',
            '/search?q=\' OR 1=1--',
            '/admin/login?error=1&debug=true',
            '/.env%00',
            '/../etc/passwd',
            '/%2e%2e/etc/passwd',
        ]

        issues = []

        # Patterns that indicate information disclosure
        patterns = {
            'mysql': 'MySQL error disclosure',
            'syntax error': 'SQL syntax error',
            'stack trace': 'Stack trace exposure',
            'exception': 'Exception exposure',
            'traceback': 'Python traceback',
            'php warning': 'PHP warning',
            'fatal error': 'PHP fatal error',
            'ora-': 'Oracle error',
            'sqlstate': 'SQL state error',
            'warning:': 'Warning message',
            'notice:': 'Notice message',
            'deprecated': 'Deprecated warning',
            'file_get_contents': 'Path disclosure',
            'fopen': 'File path disclosure',
            'readfile': 'File read attempt',
            'include_path': 'Include path disclosure',
            'open_basedir': 'Open basedir restriction',
            'failed to open stream': 'File system error',
        }

        for path in test_paths:
            url = urljoin(self.target, path)
            try:
                resp = self.session.get(url, timeout=self.timeout, verify=False)
                body = resp.text.lower()

                findings = []
                for keyword, description in patterns.items():
                    if keyword in body:
                        findings.append(description)

                if findings:
                    issues.append({
                        'url': url,
                        'findings': findings,
                        'status': resp.status_code,
                        'length': len(resp.content)
                    })
                    print(f"   [!] Issue found: {url}")
                    for f in findings:
                        print(f"       -> {f}")

                time.sleep(self.delay)

            except Exception:
                pass

        if not issues:
            print("   [✓] No error handling issues detected")

        self.results['errors'] = issues
        return issues

    # ──────────────────────────────────────────
    # 4. SSL/TLS SECURITY CHECK
    # ──────────────────────────────────────────
    def check_ssl_security(self) -> Dict:
        """Basic SSL/TLS security checks"""
        print("\n[*] Checking SSL/TLS security...")
        
        ssl_info = {}
        
        if not self.target.startswith('https://'):
            print("   [!] Target does not use HTTPS")
            ssl_info['https'] = False
            return ssl_info
        
        try:
            import ssl
            import socket
            from urllib.parse import urlparse
            
            parsed = urlparse(self.target)
            hostname = parsed.hostname
            port = parsed.port or 443
            
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    ssl_info['https'] = True
                    ssl_info['protocol'] = ssock.version()
                    ssl_info['cipher'] = ssock.cipher()
                    ssl_info['certificate'] = {
                        'subject': dict(x[0] for x in cert.get('subject', [])),
                        'issuer': dict(x[0] for x in cert.get('issuer', [])),
                        'expiry': cert.get('notAfter', 'Unknown'),
                    }
                    
                    print(f"   [✓] Protocol: {ssl_info['protocol']}")
                    print(f"   [✓] Cipher: {ssl_info['cipher'][0]}")
                    
        except Exception as e:
            print(f"   [!] SSL check failed: {e}")
            ssl_info['error'] = str(e)
        
        return ssl_info

    # ──────────────────────────────────────────
    # 5. REPORT GENERATION
    # ──────────────────────────────────────────
    def generate_report(self, output_format: str = 'text') -> str:
        """
        Generate audit report in specified format
        
        Args:
            output_format: 'text' or 'json'
        
        Returns:
            Audit report as string
        """
        
        if output_format == 'json':
            return self._generate_json_report()
        
        return self._generate_text_report()

    def _generate_text_report(self) -> str:
        """Generate text format report"""
        report_lines = []
        separator = "=" * 80
        
        report_lines.append(separator)
        report_lines.append("WEB SECURITY AUDIT REPORT")
        report_lines.append(separator)
        report_lines.append(f"Target: {self.target}")
        report_lines.append(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append(separator)

        # Headers section
        report_lines.append("\n[SECURITY HEADERS]")
        h = self.results.get('headers', {})
        
        if 'error' in h:
            report_lines.append(f"   [!] Connection error: {h['error']}")
        else:
            if h.get('present'):
                report_lines.append("   [✓] Present:")
                for name, value in h['present'].items():
                    report_lines.append(f"      • {name}: {value[:100]}")
            
            if h.get('missing'):
                report_lines.append("   [!] Missing (recommended):")
                for name, desc in h['missing'].items():
                    report_lines.append(f"      • {name} — {desc}")
            
            if h.get('info_leak'):
                report_lines.append("   [~] Information disclosure:")
                for name, value in h['info_leak'].items():
                    report_lines.append(f"      • {name}: {value}")
            
            report_lines.append(f"   Server: {h.get('server', 'Unknown')}")

        # Files section
        report_lines.append("\n[SENSITIVE FILES & DIRECTORIES]")
        files = self.results.get('files', [])
        if files:
            for f in files:
                report_lines.append(f"   [{f['severity']}] {f['description']}")
                report_lines.append(f"      URL: {f['url']}")
                report_lines.append(f"      Size: {f['size']} bytes")
                report_lines.append(f"      Type: {f.get('content_type', 'Unknown')}")
        else:
            report_lines.append("   [✓] No sensitive files found")

        # Error handling section
        report_lines.append("\n[ERROR HANDLING ANALYSIS]")
        errors = self.results.get('errors', [])
        if errors:
            for e in errors:
                report_lines.append(f"   [!] {e['url']}")
                for finding in e['findings']:
                    report_lines.append(f"      → {finding}")
        else:
            report_lines.append("   [✓] No issues detected")

        # Score calculation
        report_lines.append("\n[SECURITY SCORE]")
        score, grade = self._calculate_score()
        
        report_lines.append(f"   Score: {score}/100 — {grade}")
        report_lines.append(f"   Missing headers: {len(h.get('missing', {}))}")
        report_lines.append(f"   Sensitive files: {len(files)}")
        report_lines.append(f"   Error issues: {len(errors)}")
        
        report_lines.append(separator)
        
        return "\n".join(report_lines)

    def _generate_json_report(self) -> str:
        """Generate JSON format report"""
        audit_result = AuditResult(
            url=self.target,
            timestamp=datetime.now().isoformat(),
            headers=self.results['headers'],
            files=self.results['files'],
            errors=self.results['errors'],
            score=self._calculate_score()[0],
            grade=self._calculate_score()[1]
        )
        return json.dumps(asdict(audit_result), indent=2, default=str)

    def _calculate_score(self) -> Tuple[int, str]:
        """Calculate security score"""
        h = self.results.get('headers', {})
        
        score = 100
        h_missing = len(h.get('missing', {}))
        f_found = len(self.results.get('files', []))
        e_found = len(self.results.get('errors', []))
        
        score -= h_missing * 5
        score -= f_found * 10
        score -= e_found * 15
        score = max(0, min(100, score))
        
        if score >= 80:
            grade = "EXCELLENT"
        elif score >= 60:
            grade = "GOOD"
        elif score >= 40:
            grade = "FAIR"
        else:
            grade = "POOR"
        
        return score, grade

    # ──────────────────────────────────────────
    # 6. MAIN SCAN METHOD
    # ──────────────────────────────────────────
    def run_audit(self, output_format: str = 'text') -> str:
        """
        Execute full security audit
        
        Args:
            output_format: Report format ('text' or 'json')
        
        Returns:
            Audit report as string
        """
        print(f"\n[*] Starting security audit: {self.target}")
        print(f"[*] Timeout: {self.timeout}s, Delay: {self.delay}s")
        
        start_time = time.time()
        
        self.check_server_headers()
        self.check_common_files()
        self.check_error_handling()
        self.check_ssl_security()
        
        elapsed = time.time() - start_time
        print(f"\n[*] Audit completed in {elapsed:.2f} seconds")
        
        return self.generate_report(output_format)


# ──────────────────────────────────────────
# COMMAND LINE INTERFACE
# ──────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description='Web Security Auditor - Automated security scanning tool',
        epilog='Example: python webaudit.py https://example.com'
    )
    
    parser.add_argument('target', nargs='?', 
                       help='Target URL to audit (e.g., https://example.com)')
    parser.add_argument('-t', '--timeout', type=int, default=10,
                       help='Request timeout in seconds (default: 10)')
    parser.add_argument('-d', '--delay', type=float, default=0.2,
                       help='Delay between requests in seconds (default: 0.2)')
    parser.add_argument('-o', '--output', choices=['text', 'json'], default='text',
                       help='Output format (default: text)')
    parser.add_argument('-f', '--file', help='Save report to file')
    parser.add_argument('--no-ssl', action='store_true',
                       help='Skip SSL/TLS checks')
    
    args = parser.parse_args()
    
    # Interactive mode if no target provided
    if not args.target:
        print("="*70)
        print("WEB SECURITY AUDITOR v2.0")
        print("="*70)
        print("\n[Interactive Mode]")
        
        target = input("Enter target URL: ").strip()
        if not target:
            print("[✗] No target provided")
            return
        
        if not target.startswith(('http://', 'https://')):
            target = 'https://' + target
        args.target = target
    
    print("="*70)
    print("WEB SECURITY AUDITOR v2.0")
    print("="*70)
    print(f"Target: {args.target}")
    print(f"Timeout: {args.timeout}s")
    print(f"Delay: {args.delay}s")
    print("="*70)
    
    # Confirm scan
    if not args.file:
        confirm = input("\nStart scanning? (y/N): ").strip().lower()
        if confirm not in ['y', 'yes']:
            print("Scan cancelled")
            return
    
    # Run audit
    auditor = WebSecurityAuditor(args.target, args.timeout, args.delay)
    report = auditor.run_audit(args.output)
    
    # Save or print report
    if args.file:
        with open(args.file, 'w', encoding='utf-8') as f:
            f.write(report)
        print(f"\n[✓] Report saved to: {args.file}")
    else:
        print("\n" + report)
    
    print("\n[✓] Audit complete!")

if __name__ == "__main__":
    main()