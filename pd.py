import tkinter as tk
from tkinter import messagebox, filedialog, ttk
import csv
import re
import tldextract

trusted_domains = ["youtube.com", "google.com", "paypal.com"]

def is_valid_url(url):
    # Basic check: must have at least domain.suffix
    pattern = re.compile(r"^(https?:\/\/)?([\w-]+\.)+[\w-]{2,}$")
    return re.match(pattern, url) is not None

def phishing_url_detector(url):
    url = url.strip().lower()

    if not url:
        return "⚠️ Please enter a URL.", "orange"

    if not is_valid_url(url):
        return "❌ Invalid URL format.", "red"

    # Extract domain
    extracted = tldextract.extract(url)
    domain = f"{extracted.domain}.{extracted.suffix}"

    # Check for typo/fake domains
    if domain in trusted_domains and extracted.subdomain not in ["", "www"]:
        return f"⚠️ Suspicious variation of {domain} (subdomain: {extracted.subdomain})", "orange"

    if domain not in trusted_domains and any(td in domain for td in trusted_domains):
        return f"⚠️ Looks like a fake version of {domain}", "orange"

    # Keyword-based phishing detection
    phishing_keywords = ["login", "secure", "verify", "account", "update", 
                         "free", "bank", "confirm", "signin", "ebay", "paypal"]
    for keyword in phishing_keywords:
        if keyword in url:
            return f"❌ Phishing suspected (keyword: '{keyword}')", "red"

    return "✅ URL looks safe", "green"

# --- Button Actions ---
def check_url():
    url = url_entry.get().strip()
    if not url:
        messagebox.showwarning("Input Error", "Please enter a URL.")
        return
    result, color = phishing_url_detector(url)
    result_label.config(text=result, fg=color)

def export_result():
    url = url_entry.get().strip()
    if not url:
        messagebox.showwarning("No Data", "No URL to export.")
        return
    result, _ = phishing_url_detector(url)
    file = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Files", "*.csv")])
    if file:
        with open(file, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["URL", "Result"])
            writer.writerow([url, result])
        messagebox.showinfo("Export", f"Result saved to {file}")

def clear_input():
    url_entry.delete(0, tk.END)
    result_label.config(text="")

# --- Main Window ---
root = tk.Tk()
root.title("🔎 Phishing URL Detector")
root.geometry("500x300")
root.resizable(False, False)

style = ttk.Style()
style.configure("TButton", font=("Arial", 12), padding=6)
style.configure("TLabel", font=("Arial", 12))

# Title
tk.Label(root, text="Phishing URL Detector", font=("Arial", 16, "bold")).pack(pady=10)

# Entry
frame = tk.Frame(root)
frame.pack(pady=10)
tk.Label(frame, text="Enter URL: ").pack(side=tk.LEFT)
url_entry = tk.Entry(frame, font=("Arial", 12), width=40)
url_entry.pack(side=tk.LEFT)

# Buttons
button_frame = tk.Frame(root)
button_frame.pack(pady=10)

ttk.Button(button_frame, text="Check", command=check_url).grid(row=0, column=0, padx=5)
ttk.Button(button_frame, text="Clear", command=clear_input).grid(row=0, column=1, padx=5)
ttk.Button(button_frame, text="Export", command=export_result).grid(row=0, column=2, padx=5)

# Result
result_label = tk.Label(root, text="", font=("Arial", 14, "bold"))
result_label.pack(pady=20)

root.mainloop()
