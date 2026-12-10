
import re

print("=" * 45)
print("       PHISHING URL DETECTION TOOL")
print("=" * 45)

url = input("\nEnter a URL to check: ")

suspicious_keywords = [
    "login",
    "verify",
    "update",
    "secure",
    "account",
    "banking"
]

risk_score = 0
detected_indicators = []

print("\nAnalyzing URL...")

# Keyword Analysis
for keyword in suspicious_keywords:
    if keyword in url.lower():
        risk_score += 1
        detected_indicators.append(
            f"Suspicious keyword found: {keyword}"
        )

# HTTPS Analysis
if url.lower().startswith("http://"):
    risk_score += 1
    detected_indicators.append("URL does not use HTTPS")

# @ Symbol Analysis
if "@" in url:
    risk_score += 1
    detected_indicators.append("URL contains @ symbol")

# URL Length Analysis
if len(url) > 75:
    risk_score += 1
    detected_indicators.append("URL is unusually long")

# IP Address Analysis
if re.search(r"https?://\d{1,3}(\.\d{1,3}){3}", url):
    risk_score += 1
    detected_indicators.append("URL uses an IP address")

# Display Results
print("\n===== Analysis Result =====")
print("URL:", url)
print("Risk Score:", risk_score)

print("\nDetected Indicators:")

if detected_indicators:
    for indicator in detected_indicators:
        print("- " + indicator)
else:
    print("- No suspicious indicators found.")

# Risk Classification
if risk_score >= 4:
    print("\nRisk Level: HIGH RISK")
    print("Warning: Multiple suspicious indicators found.")

elif risk_score >= 2:
    print("\nRisk Level: MEDIUM RISK")
    print("Caution: Some suspicious indicators found.")

else:
    print("\nRisk Level: LOW RISK")
    print("No major suspicious indicators detected.")

print("===========================")
