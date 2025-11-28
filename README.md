# Nids-packet-analyzer — Real-time Network Intrusion Detection System

`nids-packet-analyzer` is a real-time Network Intrusion Detection System (NIDS) built using packet capture, signature-based threat rules, and ML-driven anomaly detection.  
It includes a modern SOC-style dashboard with live charts, red alert markers, search filters, CSV export, and detailed reporting.

---

## 🎥 Demo 
<img width="1892" height="1022" alt="nisd" src="https://github.com/user-attachments/assets/336a9213-9819-42f5-a93f-a7ec5f5c26f3" />


---

## 🚀 Features

### Real-time Detection
- Live packet sniffing (Scapy)
- Suspicious payload and port-scan detection
- Signature-based detection rules
- ML anomaly detection (IsolationForest)

### SOC Dashboard
- Live timeline chart with red alert markers  
- Searchable alert feed  
- Stats: total alerts, last 10 minutes, unique IPs  
- Export full CSV reports  
- Clean UI using Bootstrap + Chart.js

### Monitoring Pipeline
- `capture.py` — packet capture  
- `detector.py` — threat + anomaly detection  
- `alert_store.py` — SQLite alert logging  
- `dashboard/app.py` — Flask API  
- `templates/index.html` — SOC-style analytics dashboard  

---

### 📜Requirements
- Scapy
- flask
- flask-socketio
- eventlet
- sqlalchemy
- pandas
- scikit-learn
- flask-cors
- joblib

### 🔐Ethical Use
Use only on networks with explicit permission.
This project is for legal research and cybersecurity learning.

### 📝License
MIT License

### 👤Author
Yash Jagtap
