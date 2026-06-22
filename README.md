# Network Sniffer

A basic network packet sniffer built in Python using Scapy.
Developed as part of a cybersecurity lab to understand how 
data flows through a network at the packet level.

## Features
- Captures live network traffic
- Identifies protocols (TCP, UDP, ICMP, DNS, HTTP, HTTPS)
- Displays source/destination IPs and ports
- Shows raw payload in hex + ASCII format
- Falls back to raw sockets if Scapy is unavailable

## Usage
pip install scapy
sudo python3 network_sniffer.py

## Disclaimer
For educational purposes only. Only use on networks you own or have permission to monitor.
