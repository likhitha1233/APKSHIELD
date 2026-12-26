# Security and responsible use

APKSHIELD is a prototype for analysing Android malware. Use it responsibly.

## Responsible use

- Analyse samples only inside an isolated virtual machine (VM) with no access to your personal network or accounts.
- Never analyse malware on a personal or work machine.
- This is not production software. It has no network isolation by default: the compose network is a normal bridge network with outbound access. The orchestrator and android-sandbox containers run as root.
- Do not run the android sandbox against a device that holds personal data. Use a dedicated emulator or test device that you can reset.
- The sandbox code uses ADB and Frida to install and run an APK on a device. Only do this on a device you own and can reset.

## No malware samples

Do not upload malware samples, APK files or threat-intel feeds to this repository. The repository contains source code only. The tests use fixtures and mocks, not real malware.

## Secrets

Do not commit API keys or `.env` files. Copy the `*.example` files and keep real keys local.

## Reporting issues

If you find a security problem, open a private security advisory in the GitHub Security tab of this repository, or open an issue that describes the problem without sensitive details. Do not publish exploit details or malware samples in a public issue.
