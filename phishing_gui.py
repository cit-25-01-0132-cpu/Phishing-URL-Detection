
import tkinter as tk
import re

from datetime import datetime
from tkinter import filedialog, messagebox

def analyze_url(url):
    suspicious_keywords = [
        "login", "verify", "update",
        "secure", "account", "banking"
    ]

    risk_score = 0
    detected_indicators = []

    for keyword in suspicious_keywords:
        if keyword in url.lower():
            risk_score += 1
            detected_indicators.append(
                f"Suspicious keyword: {keyword}"
            )

    if url.lower().startswith("http://"):
        risk_score += 1
        detected_indicators.append("URL does not use HTTPS")

    if "@" in url:
        risk_score += 1
        detected_indicators.append("URL contains @ symbol")

    if len(url) > 75:
        risk_score += 1
        detected_indicators.append("URL is unusually long")

    if re.search(r"https?://\d{1,3}(\.\d{1,3}){3}", url):
        risk_score += 1
        detected_indicators.append("URL uses an IP address")

    if risk_score >= 4:
        risk_level = "HIGH RISK"
    elif risk_score >= 2:
        risk_level = "MEDIUM RISK"
    else:
        risk_level = "LOW RISK"

    return risk_score, risk_level, detected_indicators


# Main Window
root = tk.Tk()
root.title("PhishGuard | Security Scanner")
root.geometry("780x860")
root.resizable(False, False)
root.configure(bg="#080F1F")

# Colors
BG = "#080F1F"
CARD = "#111D32"
BLUE = "#2589FF"
WHITE = "#F1F5F9"
GRAY = "#94A3B8"
GREEN = "#22C55E"
ORANGE = "#F59E0B"
RED = "#EF4444"


# Header
header = tk.Frame(root, bg=BG)
header.pack(fill="x", padx=35, pady=(10, 5))

tk.Label(
    header,
    text="🛡  PHISHGUARD",
    font=("Arial", 24, "bold"),
    bg=BG,
    fg=BLUE
).pack(anchor="w")

tk.Label(
    header,
    text="CYBERSECURITY  /  URL THREAT DETECTION",
    font=("Arial", 9, "bold"),
    bg=BG,
    fg=GRAY
).pack(anchor="w", pady=5)

tk.Label(
    header,
    text="Stay Safe Online.",
    font=("Arial", 21, "bold"),
    bg=BG,
    fg=WHITE
).pack(anchor="w", pady=(12, 0))

tk.Label(
    header,
    text="Analyze suspicious URLs before you click.",
    font=("Arial", 10),
    bg=BG,
    fg=GRAY
).pack(anchor="w", pady=4)

# Main Content with Scrollbar
container = tk.Frame(root, bg=BG)
container.pack(fill="both", expand=True)

canvas = tk.Canvas(container, bg=BG, highlightthickness=0)
scrollbar = tk.Scrollbar(container, orient="vertical", command=canvas.yview)

main = tk.Frame(canvas, bg=BG)

main.bind(
    "<Configure>",
    lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
)

main_window = canvas.create_window(
    (0, 0),
    window=main,
    anchor="nw"
)

canvas.bind(
    "<Configure>",
    lambda e: canvas.itemconfig(main_window, width=e.width)
)
canvas.configure(yscrollcommand=scrollbar.set)

canvas.pack(side="left", fill="both", expand=True)
scrollbar.pack(side="right", fill="y")

main.pack(fill="both", expand=True, padx=35)

# URL Input Card
input_card = tk.Frame(main, bg=CARD, padx=22, pady=10)
input_card.pack(fill="x", pady=12)

tk.Label(
    input_card,
    text="URL ANALYSIS",
    font=("Arial", 12, "bold"),
    bg=CARD,
    fg=WHITE
).pack(anchor="w")

tk.Label(
    input_card,
    text="Enter a website URL to scan for phishing indicators.",
    font=("Arial", 9),
    bg=CARD,
    fg=GRAY
).pack(anchor="w", pady=8)

url_entry = tk.Entry(
    input_card,
    font=("Arial", 12),
    bg="#080F1F",
    fg=WHITE,
    insertbackground=WHITE,
    relief="flat",
    bd=0
)
url_entry.pack(fill="x", ipady=12, pady=8)


# Risk Card
risk_card = tk.Frame(main, bg=CARD, padx=22, pady=10)
risk_card.pack(fill="x", pady=12)

tk.Label(
    risk_card,
    text="SCAN RESULTS",
    font=("Arial", 12, "bold"),
    bg=CARD,
    fg=WHITE
).pack(anchor="w")

result_row = tk.Frame(risk_card, bg=CARD)
result_row.pack(fill="x", pady=15)

score_label = tk.Label(
    result_row,
    text="RISK SCORE\n--",
    font=("Arial", 15, "bold"),
    bg=CARD,
    fg=BLUE,
    justify="left"
)
score_label.pack(side="left")

level_label = tk.Label(
    result_row,
    text="WAITING",
    font=("Arial", 12, "bold"),
    bg="#263449",
    fg=GRAY,
    padx=15,
    pady=10
)
level_label.pack(side="right")

# Indicators
tk.Label(
    risk_card,
    text="DETECTED INDICATORS",
    font=("Arial", 10, "bold"),
    bg=CARD,
    fg=GRAY
).pack(anchor="w", pady=(8, 5))

result_text = tk.Text(
    risk_card,
    height=5,
    font=("Arial", 10),
    bg="#080F1F",
    fg=WHITE,
    insertbackground=WHITE,
    relief="flat",
    wrap="word",
    padx=12,
    pady=10,
    state="disabled"
)
result_text.pack(fill="x")


# Show Error Function
def show_error(message):
    score_label.config(text="RISK SCORE\n--")

    level_label.config(
        text="INVALID URL",
        bg="#451C28",
        fg=RED
    )

    result_text.config(state="normal")
    result_text.delete("1.0", tk.END)
    result_text.insert(tk.END, message)
    result_text.config(state="disabled")


# Update Results
def check_url():
    url = url_entry.get().strip()

    # Check empty input
    if not url:
        show_error("Please enter a URL.")
        return

    # Check URL format
    if not re.match(
        r"^https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(:\d+)?(/.*)?$",
        url
    ):
        show_error("Invalid URL! Please enter a valid URL.")
        return

    score, level, indicators = analyze_url(url)

    score_label.config(
        text=f"RISK SCORE\n{score}"
    )

    if level == "HIGH RISK":
        color = RED
        bg_color = "#451C28"
    elif level == "MEDIUM RISK":
        color = ORANGE
        bg_color = "#49351C"
    else:
        color = GREEN
        bg_color = "#153B2A"

    level_label.config(
        text=level,
        bg=bg_color,
        fg=color
    )
    # Add URL to Scan History
    add_to_history(url, score, level)

    result_text.config(state="normal")
    result_text.delete("1.0", tk.END)

    result_text.insert(tk.END, f"URL: {url}\n\n")

    if indicators:
        for item in indicators:
            result_text.insert(tk.END, "• " + item + "\n")
    else:
        result_text.insert(
            tk.END,
            "✓ No suspicious indicators found."
        )

    result_text.config(state="disabled")

# Scan History
history_card = tk.Frame(
    main,
    bg=CARD,
    padx=22,
    pady=10
)
history_card.pack(fill="x", pady=6)


# Add Scan to History
def add_to_history(url, score, level):
    history_list.insert(
        tk.END,
        f"{level}  |  Score: {score}  |  {url}"
    )
    history_list.yview_moveto(1.0)


tk.Label(
    history_card,
    text="SCAN HISTORY",
    font=("Arial", 11, "bold"),
    bg=CARD,
    fg=WHITE
).pack(anchor="w")

history_frame = tk.Frame(history_card, bg="#080F1F")
history_frame.pack(fill="x", pady=(6, 2))

history_scroll = tk.Scrollbar(history_frame, orient="vertical")
history_scroll.pack(side="right", fill="y")

history_list = tk.Listbox(
    history_frame,
    height=3,
    font=("Arial", 10),
    bg="#080F1F",
    fg=WHITE,
    selectbackground=BLUE,
    relief="flat",
    bd=0,
    yscrollcommand=history_scroll.set
)
history_list.pack(side="left", fill="both", expand=True)
history_scroll.config(command=history_list.yview)


# Export Scan Report
def export_report():
    url = url_entry.get().strip()
    scan_details = result_text.get("1.0", tk.END).strip()

    if not url or not scan_details or scan_details == "Your scan results will appear here.":
        messagebox.showwarning(
            "No Scan Data",
            "Please scan a URL first before exporting a report."
        )
        return

    score_text = score_label.cget("text").replace("\n", ": ")
    level_text = level_label.cget("text").strip()

    if level_text == "INVALID URL":
        messagebox.showwarning(
            "Invalid Scan",
            "Cannot export a report for an invalid URL."
    )
    return

    report = filedialog.asksaveasfilename(
        defaultextension=".txt",
        initialfile="phishguard_report.txt",
        filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
        title="Save Scan Report"
    )

    if report:
        with open(report, "w", encoding="utf-8") as file:
            file.write("PHISHGUARD SCAN REPORT\n")
            file.write("======================\n\n")
            file.write(f"Generated  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            file.write(f"{score_text}\n")
            file.write(f"Risk Level : {level_text}\n\n")
            file.write("SCAN DETAILS\n")
            file.write("------------\n")
            file.write(scan_details + "\n")

        messagebox.showinfo(
            "Export Successful",
            "Scan report saved successfully!"
        )


# Clear Function
def clear_fields():
    url_entry.delete(0, tk.END)

    score_label.config(text="RISK SCORE\n--")
    level_label.config(
        text="WAITING",
        bg="#263449",
        fg=GRAY
    )

    result_text.config(state="normal")
    result_text.delete("1.0", tk.END)
    result_text.insert(
        tk.END,
        "Your scan results will appear here."
    )
    result_text.config(state="disabled")


# Buttons
button_frame = tk.Frame(input_card, bg=CARD)
button_frame.pack(fill="x", pady=(12, 0))

tk.Button(
    button_frame,
    text="  ANALYZE URL  ",
    font=("Arial", 10, "bold"),
    bg=BLUE,
    fg=WHITE,
    activebackground="#1268CC",
    activeforeground=WHITE,
    relief="flat",
    cursor="hand2",
    padx=15,
    pady=10,
    command=check_url
).pack(side="left")

tk.Button(
    button_frame,
    text="CLEAR",
    font=("Arial", 10, "bold"),
    bg="#263449",
    fg=WHITE,
    activebackground="#334155",
    relief="flat",
    cursor="hand2",
    padx=20,
    pady=10,
    command=clear_fields
).pack(side="left", padx=10)

tk.Button(
    button_frame,
    text="EXPORT REPORT",
    font=("Arial", 10, "bold"),
    bg="#153B2A",
    fg=WHITE,
    activebackground=GREEN,
    relief="flat",
    cursor="hand2",
    padx=15,
    pady=10,
    command=export_report
).pack(side="left", padx=10)


# Footer
tk.Label(
    root,
    text="PHISHGUARD  |  CYBERSECURITY PROJECT",
    font=("Arial", 8, "bold"),
    bg=BG,
    fg=GRAY
).pack(pady=18)


root.mainloop()
