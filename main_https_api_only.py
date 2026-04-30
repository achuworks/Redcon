# -*- coding: utf-8 -*-
"""
Lightweight Redcon - HTTPS & API Enumeration Only
This version doesn't require impacket or AD modules
"""
import argparse
import os
from https_enumerator import HTTPSEnumerator
from api_enumerator import APIEnumerator

# Enable ANSI colors on Windows
os.system("")
RED = "\033[91m"
BLUE = "\033[94m"
GREEN = "\033[92m"
GREY = "\033[90m"
RESET = "\033[0m"

BANNER = f"""
{RED}
    ██████╗ ███████╗██████╗  ██████╗ ██████╗ ███╗   ██╗
    ██╔══██╗██╔════╝██╔══██╗██╔════╝██╔═══██╗████╗  ██║
    ██████╔╝█████╗  ██║  ██║██║     ██║   ██║██╔██╗ ██║
    ██╔══██╗██╔══╝  ██║  ██║██║     ██║   ██║██║╚██╗██║
    ██║  ██║███████╗██████╔╝╚██████╗╚██████╔╝██║ ╚████║
    ╚═╝  ╚═╝╚══════╝╚═════╝  ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
{RESET}{GREY}
    ──────────────────────────────────────────────────────
     Redcon - HTTPS & API Enumeration (Lightweight)
     No impacket required!
    ──────────────────────────────────────────────────────
{RESET}"""

def print_banner():
    print(BANNER)

def main():
    print_banner()
    parser = argparse.ArgumentParser(
        description="Redcon - HTTPS & API Enumeration Module",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('-t', '--target', required=True, help="Target IP or hostname")
    parser.add_argument('-u', '--username', default='', help="Username for API authentication")
    parser.add_argument('-p', '--password', default='', help="Password for API authentication")

    # HTTPS Arguments
    parser.add_argument('--https', action='store_true', help="Enumerate HTTPS/TLS certificate information and vulnerabilities")
    parser.add_argument('--https-port', type=int, default=443, help="HTTPS Port (default: 443)")
    parser.add_argument('--cert-info', action='store_true', help="Extract detailed SSL/TLS certificate information")
    parser.add_argument('--cert-vulns', action='store_true', help="Check for SSL/TLS certificate vulnerabilities")
    parser.add_argument('--ssl-protocols', action='store_true', help="Check supported SSL/TLS protocols and versions")
    parser.add_argument('--server-banner', action='store_true', help="Grab server banner and HTTP headers")

    # API Arguments
    parser.add_argument('--api', action='store_true', help="Enumerate API endpoints and check for vulnerabilities")
    parser.add_argument('--api-port', type=int, default=443, help="API Port (default: 443)")
    parser.add_argument('--api-protocol', choices=['http', 'https'], default='https', help="API Protocol (default: https)")
    parser.add_argument('--api-paths', action='store_true', help="Discover common API paths (/api, /swagger, etc.)")
    parser.add_argument('--api-endpoints', action='store_true', help="Discover common API endpoints (/users, /admin, etc.)")
    parser.add_argument('--api-vulns', action='store_true', help="Check for common API vulnerabilities")
    parser.add_argument('--api-creds', action='store_true', help="Test for default API credentials")
    parser.add_argument('--api-all', action='store_true', help="Run all API enumeration checks")

    args = parser.parse_args()

    # HTTPS ENUMERATION
    if args.https or args.cert_info or args.cert_vulns or args.ssl_protocols or args.server_banner:
        try:
            print(f"\n{BLUE}[*] Starting HTTPS/TLS Enumeration:{RESET}")
            https_enum = HTTPSEnumerator(
                target=args.target,
                port=args.https_port
            )
            if https_enum.connect():
                # Get certificate info
                if args.cert_info or args.https:
                    print(f"\n{BLUE}[*] Extracting Certificate Information:{RESET}")
                    cert_info = https_enum.get_certificate_info()
                    for k, v in cert_info.items():
                        print(f"    {BLUE}{k}{RESET}: {RED}{v}{RESET}")

                # Check certificate vulnerabilities
                if args.cert_vulns or args.https:
                    print(f"\n{BLUE}[*] Checking Certificate Vulnerabilities:{RESET}")
                    vulns = https_enum.check_certificate_vulnerabilities()
                    for k, v in vulns.items():
                        print(f"    {BLUE}{k}{RESET}: {RED}{v}{RESET}")

                # Get server banner
                if args.server_banner or args.https:
                    print(f"\n{BLUE}[*] Grabbing Server Banner:{RESET}")
                    banner = https_enum.get_server_banner()
                    for k, v in banner.items():
                        if v != 'N/A':
                            print(f"    {BLUE}{k}{RESET}: {RED}{v}{RESET}")

                # Check SSL/TLS protocols
                if args.ssl_protocols:
                    print(f"\n{BLUE}[*] Checking Supported SSL/TLS Protocols:{RESET}")
                    protocols = https_enum.get_ssl_protocols()
                    for proto, status in protocols.items():
                        color = RED if 'SUPPORTED' in status else GREEN
                        print(f"    {BLUE}{proto}{RESET}: {color}{status}{RESET}")

                # Check HTTPS redirect
                print(f"\n{BLUE}[*] Checking HTTP to HTTPS Redirect:{RESET}")
                redirect = https_enum.check_https_redirect()
                if redirect:
                    print(f"    {GREEN}[+] HTTP redirects to HTTPS{RESET}")
                elif redirect is False:
                    print(f"    {RED}[-] HTTP does NOT redirect to HTTPS{RESET}")
                else:
                    print(f"    {GREY}[*] HTTP port not accessible or no redirect info{RESET}")

                https_enum.close()
            else:
                print(f"{RED}[-] Failed to connect to target via HTTPS.{RESET}")
        except Exception as e:
            print(f"{RED}[-] HTTPS Enumeration Error: {e}{RESET}")

    # API ENUMERATION
    if args.api or args.api_paths or args.api_endpoints or args.api_vulns or args.api_creds or args.api_all:
        try:
            print(f"\n{BLUE}[*] Starting API Enumeration:{RESET}")
            api_enum = APIEnumerator(
                target=args.target,
                port=args.api_port,
                protocol=args.api_protocol,
                username=args.username,
                password=args.password
            )
            if api_enum.connect():
                # If api_all is set, enable all options
                if args.api_all:
                    args.api_paths = True
                    args.api_endpoints = True
                    args.api_vulns = True
                    args.api_creds = True

                # Discover API paths
                if args.api_paths or args.api:
                    print(f"\n{BLUE}[*] Discovering API Paths:{RESET}")
                    paths = api_enum.discover_api_paths()
                    if paths:
                        for path_info in paths:
                            print(f"    {GREEN}[+]{RESET} {path_info['path']} (Status: {path_info['status']}, Type: {path_info['content_type']})")
                    else:
                        print(f"    {GREY}[-] No common API paths found{RESET}")

                # Discover API endpoints
                if args.api_endpoints or args.api:
                    print(f"\n{BLUE}[*] Discovering API Endpoints:{RESET}")
                    endpoints = api_enum.discover_endpoints()
                    if endpoints:
                        for endpoint_info in endpoints:
                            print(f"    {GREEN}[+]{RESET} {endpoint_info['path']} (Status: {endpoint_info['status']})")
                    else:
                        print(f"    {GREY}[-] No common endpoints found{RESET}")

                # Check API vulnerabilities
                if args.api_vulns or args.api:
                    print(f"\n{BLUE}[*] Checking for API Vulnerabilities:{RESET}")
                    vulns = api_enum.check_api_vulnerabilities()
                    for vuln_type, description in vulns.items():
                        if 'No Major Issues' not in vuln_type:
                            print(f"    {RED}[!] {vuln_type}{RESET}: {description}")
                        else:
                            print(f"    {GREEN}[+] {vuln_type}{RESET}")

                # Test for default credentials
                if args.api_creds or args.api_all:
                    print(f"\n{BLUE}[*] Testing for Default Credentials:{RESET}")
                    creds = api_enum.test_default_credentials()
                    for cred, status in creds.items():
                        if 'VALID' in status:
                            print(f"    {RED}[!] Found: {cred} - {status}{RESET}")
                        else:
                            print(f"    {GREEN}[+] {status}{RESET}")

                # Get API version
                print(f"\n{BLUE}[*] Identifying API Version:{RESET}")
                version = api_enum.get_api_version()
                if version:
                    print(f"    {GREEN}[+] API Version: {version}{RESET}")
                else:
                    print(f"    {GREY}[-] Could not determine API version{RESET}")

                api_enum.close()
            else:
                print(f"{RED}[-] Failed to connect to target for API enumeration.{RESET}")
        except Exception as e:
            print(f"{RED}[-] API Enumeration Error: {e}{RESET}")

    print(f"\n{BLUE}[*] Enumeration Complete{RESET}\n")

if __name__ == '__main__':
    main()
