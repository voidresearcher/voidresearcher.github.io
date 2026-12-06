---
title: "Rename-Files"
subtitle: "Safe PowerShell Bulk File Renaming Utility"
description: "PowerShell automation utility for batch file renaming featuring idempotent prefixes, -WhatIf/-Confirm dry-run support, backup staging, retry loops for locked files, and CSV transaction logging."
pubDate: 2025-11-11
status: "completed"
categories:
  - "Security Tools"
  - "Windows Security"
technologies:
  - "PowerShell"
  - "CSV Logging"
  - "Windows Administration"
tags:
  - "powershell"
  - "automation"
  - "windows"
  - "utility"
github: "https://github.com/Nimesh-Nakum/Rename-Files"
ownership: "Original Repository"
featured: false
order: 4
verificationNote: "Audited against Nimesh-Nakum/Rename-Files: contains Rename-Files.ps1, sample RenameTool.csv, and README documentation."
---

## Overview

**Rename-Files** is a PowerShell automation script built to perform repeatable, auditable batch file renaming on Windows systems without risking silent overwrites or locked-file crashes.

---

## Implemented Capabilities

Verified in `Rename-Files/Rename-Files.ps1` and `Rename-Files/README.md`:

- **Idempotent Prefixing**: Adds configured filename prefixes without duplicating prefixes on re-runs.
- **Safe Dry-Run Support**: Integrates standard PowerShell `SupportsShouldProcess` (`-WhatIf` and `-Confirm`) flags before touching disk state.
- **Optional Pre-Rename Backups**: Preserves copies prior to modification.
- **Locked-File Retry Mechanism**: Retries file operations gracefully when handles are temporarily held open.
- **CSV Audit Logging**: Writes timestamped operation statuses and messages to `RenameTool.csv`.

---

## Example Usage

```powershell
# Preview batch rename safely without modifying files
Rename-Files -SourcePath "E:\Projects\Files" -Filter "*.txt" -Prefix "finance_" -WhatIf
```

---

## Development Status

- **Status**: **Completed** (`v1.0`) — standalone PowerShell utility with documented parameters and sample CSV log.
