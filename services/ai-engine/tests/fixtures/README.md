# Test Fixtures — Provenance

No APK binaries are checked into this repo (see .gitignore). This file
records exactly what was used to validate the pipeline during the build in
this session, so results are reproducible without shipping a binary.

## Benign false-positive canary

- **App**: Fossify Calculator (open source, GPL-3.0)
- **Source**: https://github.com/FossifyOrg/Calculator
- **Release used**: v1.4.0, asset `calculator-10-foss-release.apk`
- **Direct URL**: https://github.com/FossifyOrg/Calculator/releases/download/1.4.0/calculator-10-foss-release.apk
- **SHA256**: `7c5443c22d6d62c67dfe80df33ea9161ff0fa440f92590bcb45d7008b57613ed`
- **Why this app**: small, fully open-source, no INTERNET permission, auditable
  end to end — a clean "should score low, should have zero spurious CRITICAL
  findings" canary.
- **Real Stage 1-2 results observed**: package `org.fossify.math`, 5,991 total
  classes (inflated by bundled AndroidX/Compose libraries), 13 real app
  classes correctly prioritized for permission/API relevance (down from a
  buggy first pass of 19 that included framework stubs), 10/13 with real JADX
  source recovered, 3 genuine JADX decompilation gaps on obfuscated
  single-letter packages (`J0.b`, `J0.j0`, `J0.k0`, `J0.l0` — note `J0.b` did
  decompile; the other three didn't).
- **Stage 3 (AI) result**: not yet run — no `ANTHROPIC_API_KEY` was available
  in the build sandbox. Run this sample first once you have a key; it should
  produce a low `ai_score_raw` and no unwarranted CRITICAL findings despite
  the app's legitimate use of `BroadcastReceiver` (locale-change handling)
  and `WindowManager`.

## Malware validation corpus (30-APK MalwareBazaar set)

Not run. This build sandbox's network egress allowlist does not include
`abuse.ch`/`bazaar.abuse.ch`, so no malware samples were ever reachable from
here — by design, nothing malicious touched this environment. Run the actual
validation corpus from your own machine, inside the same non-root/read-only
Docker isolation this service already builds (see Document 1, Section 3.4's
safety note), and record each sample's SHA256 + resulting score here in the
same format as above, rather than committing the binaries.
