# ⚡ NetScan Pro — Advanced Port Scanner

**Codtech IT Solutions | Cybersecurity & Ethical Hacking Internship**

| Field | Details |
|---|---|
| **Intern Name** | Nukathoti Akash |
| **Intern ID** | CITS2003 |
| **College** | Bapatla Engineering College |
| **Domain** | Cyber Security & Ethical Hacking |
| **No. of Weeks** | 6 Weeks (26 May 2026 – 07 July 2026) |
| **Project Name** | Advanced Port Scanner (Web App) |
| **Project Scope** | Full-stack web-based port scanner with multi-threading, banner grabbing, vulnerability analysis, and JSON/CSV report export |
| **Task** | Task 3 |

---

## 📌 Project Overview

NetScan Pro is a **web-based advanced port scanner** built with Python (Flask) and a custom dark-themed UI. It performs multi-threaded TCP port scanning with service detection, banner grabbing, and automated vulnerability risk assessment across 30+ known risky ports.

This is a **production-ready** tool, deployed live on Render and accessible via browser — no CLI installation needed.

---

## 🚀 Live Demo

> **Deployed on Render:** `https://your-app-name.onrender.com`

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔍 **Multi-threaded TCP Scanning** | Up to 300 concurrent threads for fast scanning |
| 🏷️ **Banner Grabbing** | Retrieves service version banners (SSH, HTTP, FTP, Redis, SMTP…) |
| ⚠️ **Vulnerability Analysis** | Flags 30+ dangerous ports with CVE references and risk levels |
| 📊 **Risk Visualization** | Color-coded risk distribution bar (Critical → Info) |
| 📁 **Export Reports** | Download results as JSON or CSV |
| 🎯 **Flexible Port Selection** | Top 100 preset / Well-known (1–1024) / Custom port ranges |
| 🌐 **Web UI** | Clean dark-themed interface, no installation required |
| ⚙️ **Configurable** | Adjustable thread count and socket timeout via UI sliders |

---

## 🛠️ Tech Stack

- **Backend:** Python 3.11, Flask 3.0
- **Frontend:** HTML5, CSS3, Vanilla JavaScript
- **Scanning:** Python `socket` module (stdlib only, no nmap required)
- **Deployment:** Render (gunicorn WSGI)

---

## 📂 Project Structure

```
port-scanner/
├── app.py              # Flask backend — scanning engine
├── templates/
│   └── index.html      # Full frontend (single file)
├── requirements.txt    # Python dependencies
├── render.yaml         # Render deployment config
├── Procfile            # WSGI process definition
└── README.md           # This file
```

---

## ⚙️ Local Setup

```bash
# 1. Clone the repo
git clone https://github.com/YOUR_USERNAME/port-scanner.git
cd port-scanner

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py

# 4. Open in browser
# http://localhost:5000
```

---

## ☁️ Deployment on Render

### Step-by-step:

1. **Push this repo to GitHub**
2. Go to [render.com](https://render.com) → New → **Web Service**
3. Connect your GitHub repo
4. Set these values:
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --workers 4 --bind 0.0.0.0:$PORT --timeout 120`
   - **Python Version:** `3.11`
5. Click **Deploy** — live in ~2 minutes!

> Render's `render.yaml` in this repo auto-configures everything.

---

## 🖥️ Screenshots

> *(Add screenshots of your deployed app here)*

| View | Screenshot |
|---|---|
| Scanner UI | *(screenshot)* |
| Scan Results | *(screenshot)* |
| Risk Analysis | *(screenshot)* |
| JSON Export | *(screenshot)* |

---

## 🔐 Ethical Use Disclaimer

> ⚠️ **This tool is for authorized security testing only.**
>
> Scanning systems without explicit permission violates the Computer Fraud and Abuse Act (CFAA) and similar laws. Only scan:
> - Systems you own
> - Systems with written authorization
> - Intentionally-open test targets (e.g., `scanme.nmap.org`)

---

## 📊 Vulnerability Coverage

The scanner provides security notes for these risk levels:

| Level | Description | Example Ports |
|---|---|---|
| 🔴 Critical | Immediate exploitation risk | Redis (6379), MongoDB (27017), RDP (3389), SMB (445) |
| 🟠 High | Serious misconfiguration | VNC (5900), Jupyter (8888), Telnet (23) |
| 🟡 Medium | Common weak points | SMTP (25), MySQL (3306), SNMP (161) |
| 🔵 Info | Best practice reminders | SSH (22), HTTPS (443), DNS (53) |

---

## 👨‍💻 Author

**Nukathoti Akash**  
Intern ID: CITS2003  
B.Tech CSE | Bapatla Engineering College  
Codtech IT Solutions — Cyber Security & Ethical Hacking Internship  
Duration: 6 Weeks | 26 May 2026 – 07 July 2026
