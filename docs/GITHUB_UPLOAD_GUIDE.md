# GitHub Upload Guide

Recommended repository name:

```text
mssp-threat-modeling-lab
```

Recommended GitHub description:

```text
Threat-modeling and detection-engineering lab for a simulated MSSP, with attack paths, controls, SOC triage, and response playbooks.
```

Recommended topics:

```text
cybersecurity
threat-modeling
detection-engineering
soc
siem
soar
mitre-attack
incident-response
risk-management
security-operations
```

## Repository creation settings

Create an empty public repository first.

Use:

```text
Visibility: Public
Add README: No
Add .gitignore: No
Choose license: No
```

This ZIP already includes `README.md`, `.gitignore`, and `LICENSE`.

## Correct top-level structure

After upload, GitHub should show:

```text
.github/
data/
detections/
diagrams/
docs/
playbooks/
reports/
src/
tests/
.gitignore
CHANGELOG.md
LICENSE
Makefile
README.md
requirements.txt
```

Do not upload files in a flattened layout. Files such as `report.py`, `test_report.py`, and `tests.yml` should not appear directly at the repository root.

## If hidden folders do not upload

GitHub's web uploader may skip hidden files and folders. If `.github/` is missing, create this file manually:

```text
.github/workflows/tests.yml
```

Then paste the workflow content from the ZIP.

## Final checks

Before adding the repo to your resume:

```text
1. Open the repo in incognito/private browsing.
2. Confirm it is public.
3. Confirm README renders correctly.
4. Confirm GitHub Actions has a green check.
5. Pin the repo on your GitHub profile.
```
