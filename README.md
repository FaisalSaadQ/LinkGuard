🔐 LinkGuard

LinkGuard is a smart and lightweight URL safety scanner built during the Absher Tuwaiq Hackathon.
It is designed to help users quickly judge whether a link is safe or potentially dangerous before interacting with it.

In a world full of phishing and fake websites, LinkGuard acts as a first line of defense.

🚀 What LinkGuard Does

LinkGuard analyzes any URL and classifies it into one of three clear results:
	•	🟢 SAFE – Low risk
	•	🟡 SUSPICIOUS – Be careful
	•	🔴 PHISHING – High risk

Each result comes with a risk score and clear reasons so the user understands why the link was flagged.

🧠 How It Works

LinkGuard uses offline heuristic analysis to detect common phishing patterns, including:
	•	Government and service impersonation (such as Absher look-alike links)
	•	Suspicious keywords like login, verify, and reset
	•	URL shorteners that hide the real destination
	•	IP-based URLs and redirect parameters
	•	Unusual domain structures

No internet calls are made, and no data is sent anywhere.

🖥️ How to Run

Web Interface

pip install flask
python3 LinkGuard.py –web

Open in your browser:
http://127.0.0.1:5000

Command Line

python3 LinkGuard.py

🎯 Why This Project

This project was created for educational and demonstration purposes as part of the
Absher Tuwaiq Hackathon.
It showcases how simple security checks can significantly improve user awareness and reduce phishing risks.

LinkGuard is not intended to replace enterprise security tools, but to demonstrate practical cybersecurity concepts in an accessible way.

👤 Author

Faisal Saad

yousef sharif
