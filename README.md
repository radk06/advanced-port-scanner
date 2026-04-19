# Advanced Concurrent Port Scanner and Service Identifier

## 📌 Overview
This project is a multi-threaded TCP port scanner built in Python. It scans a target host for open ports and attempts to identify running services using banner grabbing techniques. The tool simulates basic functionality of professional scanners like Nmap.

---

## 🚀 Features
- Multi-threaded port scanning for faster performance  
- Configurable port ranges  
- Timeout and retry mechanisms  
- Service detection using:
  - Common port mapping  
  - System service lookup  
  - Banner grabbing  
- Latency measurement for open ports  
- Export results to:
  - Text file  
  - CSV file  

---

## 🛠 Technologies Used
- Python  
- TCP Sockets  
- ThreadPoolExecutor (multithreading)  
- File I/O (CSV and TXT output)  

---

## ▶️ Usage

### Basic scan
```bash
python advanced_port_scanner.py <target>