# Free Signing and Distribution Guide

StorageHelper is open source (MIT). This guide uses only free options. Nothing here needs a paid certificate.

## 1. Free code signing with SignPath Foundation

[SignPath Foundation](https://signpath.org/) signs open-source Windows projects for free.

Check the rules on the SignPath site. In general, the project must:

- use an OSI-approved license (StorageHelper uses MIT);
- have no commercial paid edition or dual license;
- be active, documented, and already released;
- use multi-factor authentication for the team and publish a signing policy.

Steps:

1. Apply at <https://signpath.org/>.
2. After approval, connect the GitHub repository.
3. Add the SignPath GitHub Action to a release workflow.
4. Upload `dist/StorageHelper.exe`, wait for signing, then download the signed file.

Signing happens on SignPath's hardware security module. No private key goes into GitHub secrets.

Important: a new signed app can still show a SmartScreen warning at first. Reputation builds over time. Do not buy an EV certificate expecting to skip this — Microsoft removed that shortcut.

## 2. If SignPath is not available

Stay unsigned and be clear about it. Publish the SHA-256 hash of every release so users can check the file. Never buy a certificate just to hide a warning.

The paid option (Azure Artifact Signing) is listed in `README.md` only as an alternative. It is not required.

## 3. Release checksums

Run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\write_checksums.ps1
```

This writes `dist\SHA256SUMS.txt`. Attach it to the GitHub release.

## 4. winget

After the first public GitHub release:

1. Install wingetcreate: `winget install Microsoft.WingetCreate`.
2. Run `wingetcreate new <release-asset-url>`.
3. Choose `InstallerType: portable` for the single-file exe. This avoids UAC prompts during validation.
4. Run `winget validate --manifest <folder>`.
5. Submit the pull request.

More: <https://learn.microsoft.com/en-us/windows/package-manager/package/manifest>
