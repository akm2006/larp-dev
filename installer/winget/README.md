# WinGet Publishing Guide

Once a tagged GitHub Release (`v1.2.0` or newer) publishes `LARP-Setup-x64.exe` and `SHA256SUMS.txt`:

1. Ensure [SignPath Foundation](https://signpath.org/) OSS code signing is active or verify publisher trust requirements on `microsoft/winget-pkgs`.
2. Install WinGet Manifest Creator (`winget install Microsoft.WingetCreate`).
3. Generate and submit the manifest PR directly from the release installer URL:

```powershell
wingetcreate new https://github.com/<owner>/larp/releases/download/v1.2.0/LARP-Setup-x64.exe
```

For subsequent versions, run:

```powershell
wingetcreate update <Publisher.LARP> --version 1.2.0 --urls https://github.com/<owner>/larp/releases/download/v1.2.0/LARP-Setup-x64.exe
```
