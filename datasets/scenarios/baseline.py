"""Scenario 1 - Normal activity, no confirmed incident.

Only baseline behaviour plus the shared benign anomalies (internet SSH
scanning that always fails, password typos, nightly offsite backup).
The correct analyst conclusion is: no incident confirmed.
"""


def inject(ctx):
    return None


def ground_truth(ctx, summarise):
    return {
        "title": "Normal activity - no confirmed incident",
        "incident_present": False,
        "expected_conclusion": "No evidence of compromise. Failed SSH logins are internet scanning against bastion-01 using non-existent usernames and never succeed; other failures are isolated typos followed by success from the user's own workstation; the large nightly outbound transfer is the scheduled backup to 198.51.100.25.",
        "expected_findings": [],
        "relevant_accounts": [],
        "relevant_hosts": [],
        "expected_correlations": [],
        "expected_limitations": [
            "Only authentication, firewall and web logs are available - no endpoint/EDR, process or DNS query logs.",
            "Absence of evidence in these sources is not proof that no compromise occurred.",
        ],
    }
