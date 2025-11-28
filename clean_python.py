import pandas as pd

df = pd.read_csv(r"C:\Users\Lenovo\Downloads\Sysmon\sysmon_clean.csv")

print("Rows:", df.shape[0])
print("Columns:", df.shape[1])
print(df.head(5)) 


# Convert timestamp
df['UtcTime'] = pd.to_datetime(df['UtcTime'], errors='coerce')

# Make EventID numeric
df['EventID'] = pd.to_numeric(df['EventID'], errors='coerce')

# DestinationPort numeric
df['DestinationPort'] = pd.to_numeric(df['DestinationPort'], errors='coerce')

# MITRE mapping by Sysmon EventID
mitre_map = {
    1: "T1059 - Command Execution",
    2: "T1070.006 - File Timestamp Tampering",
    3: "T1041/T1105 - Network Exfil/C2",
    6: "T1547 - Persistence (Driver)",
    7: "T1055 - Process Injection",
    11: "T1105 - File Create/Drop",
    12: "T1112 - Registry Write",
    13: "T1112 - Registry Write",
    14: "T1112 - Registry Delete",
    22: "T1071.004 - DNS C2"
}
df['MITRE'] = df['EventID'].map(mitre_map).fillna("Other/Unmapped")
print(df['MITRE'].value_counts().head(10))

# A. All process creation events (EventID 1)
df_proc = df[df['EventID'] == 1].copy()

# B. Suspicious PowerShell (common high-value)
df_powershell = df_proc[df_proc['CommandLine'].str.contains("powershell", case=False, na=False)]
print("PowerShell hits:", len(df_powershell))

# C. Network connections (EventID 3) — C2 candidates
df_net = df[df['EventID'] == 3].copy()
# Filter non-private destination IPs (simple public IP heuristic)
def is_private(ip):
    try:
        import ipaddress
        return ipaddress.ip_address(ip).is_private
    except:
        return False
df_net['dst_public'] = df_net['DestinationIp'].apply(lambda x: (not is_private(x)) if pd.notna(x) else False)
df_net_c2 = df_net[df_net['dst_public'] == True]
print("Public dst IP network events:", len(df_net_c2))

# D. Registry events (12,13,14)
df_reg = df[df['EventID'].isin([12,13,14])]
print("Registry events:", len(df_reg))

# E. File creations (EventID 11)
df_file = df[df['EventID'] == 11]
print("File create events:", len(df_file))

# F. Suspicious parent-child relationships
# Example: cmd.exe or powershell launched by unusual parent (e.g., Word, Excel)
suspicious_parents = ['winword.exe','excel.exe','outlook.exe','acrobat.exe']
df_sus_parents = df_proc[df_proc['ParentImage'].str.lower().str.contains('|'.join(suspicious_parents), na=False)]
print("Processes started by Office / PDFs:", len(df_sus_parents))
# Short executable name from Image path
df['Exec'] = df['Image'].fillna('').apply(lambda x: x.split('\\')[-1].lower() if x else '')
# Short parent exec
df['ParentExec'] = df['ParentImage'].fillna('').apply(lambda x: x.split('\\')[-1].lower() if x else '')
# Short CommandLine preview
df['CmdShort'] = df['CommandLine'].fillna('').str.slice(0,200)
# EventID counts
event_counts = df['EventID'].value_counts().rename_axis('EventID').reset_index(name='Count')

# Top processes
top_processes = df['Exec'].value_counts().head(20).rename_axis('Exec').reset_index(name='Count')

# Top destination external IPs
top_dst = df_net_c2['DestinationIp'].value_counts().head(20).rename_axis('DestinationIp').reset_index(name='Count')

# MITRE counts
mitre_counts = df['MITRE'].value_counts().rename_axis('MITRE').reset_index(name='Count')

# Print small previews
print(event_counts.head())
print(top_processes.head())
print(mitre_counts.head())
import matplotlib.pyplot as plt

plt.figure(figsize=(8,4))
event_counts.set_index('EventID')['Count'].plot(kind='bar')
plt.title('EventID Frequency')
plt.tight_layout()
plt.show()

plt.figure(figsize=(8,4))
top_processes.set_index('Exec')['Count'].head(10).plot(kind='bar')
plt.title('Top Processes')
plt.tight_layout()
plt.show()
out_folder = r"C:\Users\Lenovo\Downloads"   # change if you want another location

event_counts.to_csv(out_folder + r"\sysmon_event_counts.csv", index=False)
top_processes.to_csv(out_folder + r"\sysmon_top_processes.csv", index=False)
mitre_counts.to_csv(out_folder + r"\sysmon_mitre_counts.csv", index=False)

# Save suspicious results
df_powershell.to_csv(out_folder + r"\sysmon_powershell_hits.csv", index=False)
df_net_c2.to_csv(out_folder + r"\sysmon_network_public.csv", index=False)
df_reg.to_csv(out_folder + r"\sysmon_registry_events.csv", index=False)
df_file.to_csv(out_folder + r"\sysmon_file_create.csv", index=False)

print("Saved summary and suspicious CSVs to", out_folder)