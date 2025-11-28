# sysmon_project_all.py (fixed)
import os
import re
import sys
import pandas as pd
import ipaddress
import matplotlib.pyplot as plt

# ML / NLP
from sklearn.feature_extraction.text import TfidfVectorizer, ENGLISH_STOP_WORDS
from sklearn.cluster import KMeans

# ---- CONFIG ----
CSV_PATH = r"C:\Users\Lenovo\Downloads\Sysmon\sysmon_all_scripts.csv"   # <-- YOUR INPUT FILE
OUT_DIR = r"C:\Users\Lenovo\Downloads\Sysmon"                          # output folder
KMEANS_CLUSTERS = 5
TFIDF_MAX_FEATURES = 1000

# Use sklearn's english stopwords (no nltk needed)
stop_words = set(ENGLISH_STOP_WORDS)

def safe_read_csv(path):
    if not os.path.isfile(path):
        raise FileNotFoundError(f"CSV not found: {path}")
    return pd.read_csv(path)

def is_private_ip(ip):
    try:
        if pd.isna(ip) or str(ip).strip() == "":
            return True
        return ipaddress.ip_address(str(ip)).is_private
    except:
        return True

def clean_text_basic(t):
    if pd.isna(t):
        return ""
    t = str(t).lower()
    t = re.sub(r"[^a-z0-9 ]", " ", t)
    tokens = [w for w in t.split() if w not in stop_words and len(w) > 1]
    return " ".join(tokens)

def main():
    print("Loading CSV:", CSV_PATH)

    try:
        df = safe_read_csv(CSV_PATH)
    except Exception as e:
        print("ERROR:", e)
        sys.exit(1)

    print(f"Loaded rows: {df.shape[0]}, cols: {df.shape[1]}")
    print("Columns:", df.columns.tolist())

    # Standardize types
    df["UtcTime"] = pd.to_datetime(df.get("TimeCreated"), errors="coerce")
    df["EventID"] = pd.to_numeric(df.get("Id"), errors="coerce")

    # MITRE MAP
    mitre_map = {
        1: "T1059 - Command Execution",
        2: "T1070.006 - File Timestamp Tampering",
        3: "T1041/T1105 - Network Exfil/C2",
        6: "T1547 - Persistence (Driver)",
        7: "T1055 - Process Injection",
        11: "T1105 - File Create/Drop",
        12: "T1112 - Registry Modification",
        13: "T1112 - Registry Modification",
        14: "T1112 - Registry Modification",
        22: "T1071.004 - DNS C2"
    }

    df["MITRE"] = df["EventID"].map(mitre_map).fillna("Other/Unmapped")

    # Execution details from Message using regex (basic extraction)
    df["Image"] = df["Message"].str.extract(r"Image:\s*(.*?)\s", expand=False)
    df["CommandLine"] = df["Message"].str.extract(r"CommandLine:\s*(.*?)\s", expand=False)
    df["ParentImage"] = df["Message"].str.extract(r"ParentImage:\s*(.*?)\s", expand=False)

    # Cleanup
    df["Image"] = df["Image"].fillna("")
    df["ParentImage"] = df["ParentImage"].fillna("")
    df["CommandLine"] = df["CommandLine"].fillna("")

    df["Exec"] = df["Image"].apply(lambda x: x.split("\\")[-1].lower() if x else "")
    df["ParentExec"] = df["ParentImage"].apply(lambda x: x.split("\\")[-1].lower() if x else "")

    # Suspicious detections
    df_proc = df[df["EventID"] == 1]
    df_powershell = df_proc[df_proc["CommandLine"].str.contains("powershell", na=False, case=False)]

    # NLP text field
    df["clean_text"] = df["Message"].fillna("").apply(clean_text_basic)

    # TF-IDF + KMeans
    tfidf = TfidfVectorizer(max_features=TFIDF_MAX_FEATURES)
    X = tfidf.fit_transform(df["clean_text"])
    print("TF-IDF shape:", X.shape)

    kmeans = KMeans(n_clusters=KMEANS_CLUSTERS, n_init=10, random_state=42)
    df["cluster"] = kmeans.fit_predict(X)

    # Save outputs
    os.makedirs(OUT_DIR, exist_ok=True)

    # --- Save as NORMAL CSV (no GZIP) ---
    df.to_csv(os.path.join(OUT_DIR, "sysmon_all_enriched1.csv"), index=False, encoding="utf-8")

    print("\nSaved enriched Sysmon data to:", OUT_DIR)

    # Summary CSVs
    df["EventID"].value_counts().to_csv(os.path.join(OUT_DIR, "sysmon_event_counts.csv"), encoding='utf-8')
    df["MITRE"].value_counts().to_csv(os.path.join(OUT_DIR, "sysmon_mitre_counts.csv"), encoding='utf-8')

    df_powershell.to_csv(os.path.join(OUT_DIR, "sysmon_powershell_hits.csv"), index=False, encoding='utf-8')

    print("\nDone. Outputs saved successfully!")

if __name__ == "__main__":
    main()
