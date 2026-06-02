# MITRE ATT&CK Mapping

This project uses MITRE ATT&CK-style mapping to make the threat model easier to reason about from a detection-engineering perspective.

The goal is not to claim a complete enterprise ATT&CK assessment. The mapping connects each modeled MSSP vulnerability to a plausible adversary technique and detection opportunity.

## Examples

- Weak access controls map to valid-account abuse because overly broad access and weak authentication can allow attackers to operate through legitimate credentials.
- Poor segmentation maps to lateral movement techniques because attackers can use remote services and tool transfer to move from one internal zone to another.
- SOAR single point of failure maps to defense-impairment behavior because attackers may disable or disrupt response automation.

## Detection value

The ATT&CK mapping helps convert a static risk register into operational security questions:

- What logs are needed?
- Which alerts should exist?
- Which systems must be monitored for control failure?
- Which playbooks should be tested?
