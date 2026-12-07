`synthetic.mencrypt` is a synthetic 4156-byte application package generated
with `km003c-lib/src/firmware/tests.rs::package(4156, &[])`. It has the same
deterministic 0x5a body, test vectors, version 1.9.7 and date 2025.9.1 used by
the library's package tests. It contains no manufacturer firmware and must
never be installed on a device. GUI tests only parse and display it.

`negotiation.km003c` is a synthetic 30-second capture written with
`CaptureWriter`: 1000 SPS samples stepping from 5 V to 9 V after a
Source_Capabilities, Request, Accept and PS_RDY at 9.8–10.05 s, then a
Request, Reject and Soft_Reset at 20.0–20.3 s (times from the first sample).
No meter recorded it. The capture view tests open it.
