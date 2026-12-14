PulsePing
A lightweight Python Tkinter GUI tool to check your public IP, inspect active system DNS, scan a target across multiple common TCP ports, benchmark DNS resolvers (including gaming/EA domains), rank results by latency, jitter, packet loss, and score, and apply or reset system DNS.

Features
Public IP & System DNS: Displays your outbound public IPv4 address and current system DNS servers, with one-click refresh.

Multi-Port & Single-Port TCP Scan: Tests a target host/IP across multiple TCP ports (such as 53, 80, 443, 853, 3074, 3659, 27015) or a single port and ranks the fastest ports.

DNS & Gaming DNS Benchmark: Measures UDP DNS query speed and ranks resolvers from best to worst.

System DNS Management: Applies the #1 or selected DNS resolver and flushes DNS cache (with automatic Windows UAC elevation when needed) or resets back to DHCP.

Live Progress & Ranking: Shows real-time step progress alongside a sorted final ranking table with clipboard copy and list file import.

Requirements
Python 3.10+ (uses standard library modules including tkinter)
