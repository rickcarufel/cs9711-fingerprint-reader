# Gatekeeper Driver for CS9711 Fingerprint

## Overview

This project provides a working USB capture driver for low-cost fingerprint dongles based on the CS9711 chipset.
It implements a deterministic USB interaction path using libusb, enabling reliable fingerprint capture without vendor SDKs or proprietary drivers.

The driver is capture-only. It intentionally stops at validated data acquisition and does not perform identification,
matching, or authentication.

## Purpose

- Enable reliable fingerprint capture from CS9711 USB dongles
- Provide a reference implementation for unsupported or poorly supported hardware
- Eliminate dependency on closed or abandoned vendor software
- Serve as a clean hardware front-end for higher-level systems

## Scope

This driver implements:

- USB device discovery by VID/PID
- Interface and endpoint negotiation
- Device initialization and scan control
- Deterministic fingerprint capture
- Capture validation and rejection of invalid frames
- Optional in-memory-only operation

## Explicit Non-Goals

This driver does not implement:

- Fingerprint matching or comparison
- Biometric templates
- Identity storage
- Authentication or authorization logic
- Networking
- User interfaces or GUIs

## Supported Hardware

- USB fingerprint readers using the CS9711 chipset

Typical identifiers:
- VID: 0x2541
- PID: 0x0236

## Platform Support

- Windows (tested)
- Python 3.x
- Requires libusb-1.0.dll

## Package Contents

- CS9711_Capture_v1_1_FINAL.py
- README.md
- LICENSE

## Usage

In-memory capture mode (recommended):

python CS9711_Capture_v1_1_FINAL.py --in-memory

No biometric data is written to disk.

## License

MIT License.

Copyright (c) 2026 Rick Carufel. All rights reserved.

## Disclaimer

This software is provided as-is, without warranty of any kind.
Users are responsible for compliance with applicable biometric and privacy laws.

## Relationship to Gatekeeper

This driver is used as the fingerprint capture front-end for the Gatekeeper authentication system.
It is released independently as a standalone component.
