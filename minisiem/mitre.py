"""MITRE ATT&CK techniques used by the detection rules."""

# technique id -> (technique name, tactic)
TECHNIQUES = {
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1110.003": ("Brute Force: Password Spraying", "Credential Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1595.001": ("Active Scanning: Scanning IP Blocks", "Reconnaissance"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "Reconnaissance"),
    "T1595.003": ("Active Scanning: Wordlist Scanning", "Reconnaissance"),
    "T1499": ("Endpoint Denial of Service", "Impact"),
}
