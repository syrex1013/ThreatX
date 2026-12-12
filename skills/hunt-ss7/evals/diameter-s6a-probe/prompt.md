---
tags: [hunt-ss7]
max_turns: 15
timeout_seconds: 300
allowed_tools: [Read, Bash, Write, Skill]
---

I found a Diameter node at 59.10.241.85:3868 during a telecom pentest. The CER handshake succeeds and the CEA shows app-id 16777251 (S6a). I want to try to get auth vectors for a known IMSI (310260123456789) using AIR, but I'm worried the DEA will reject my Origin-Host since I'm not a real MME. What are my options and how do I execute the best one?
