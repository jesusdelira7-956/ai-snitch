# ai-snitch-os-windows

Windows 11 backend for **AI-Snitch** (MIT License).

## Tier 1 (Zero-Driver — Default)
- **WFP User-Mode Enforcement (`wfp.rs`):** `FwpmEngineOpen0` / `FwpmFilterAdd0` per-process Allow/Deny filters and Air-Gap egress blocks without requiring an EV kernel-signing certificate.
- **ETW Real-Time Correlation (`etw.rs`):** Consumes `Kernel-Process`, `Kernel-File`, `Kernel-Network`, and `DNS-Client` providers to build `Parent via Child` chains (`node.exe via powershell.exe`) and Windows Credential Manager / `.ssh` taint tags.
- **AppContainer + Job Object (`sandbox.rs`):** Isolates AI harnesses with `--clearenv`-equivalent environment scrubbing and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.

## Optional Phase 3b (Tier 2 Callout Driver)
For synchronous packet-hold-and-prompt at `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`, a signed WFP callout driver (`ai-snitch-wfp.sys`) can be paired with this crate (requires EV code-signing + WHQL attestation for Secure Boot production).
