# YY-Thunks (Windows 7 x64)

- Upstream: https://github.com/Chuyu-Team/YY-Thunks
- Version: `v1.2.3`
- License: MIT (see `LICENSE`)
- File: `x64/YY_Thunks_for_Win7.obj`
- SHA-256: `964684F398E84777E0430A0EC6806FFBEDE7760024380311F483AF527406CEAE`

Used by `pzproc-py` and `pzproc-cli` on `x86_64-pc-windows-msvc` to thunk Win8/Win10+ APIs introduced by modern Rust `std` (`ProcessPrng`, `WaitOnAddress`, `WakeByAddressSingle`, `WakeByAddressAll`, `GetSystemTimePreciseAsFileTime`, etc.) down to Windows 7 SP1 x64 without requiring Nightly `-Z build-std` or network access during builds.
