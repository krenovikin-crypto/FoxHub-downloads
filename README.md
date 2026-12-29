# Fox Hub public download mirror

This repository contains only the automatic mirror helper and published public releases. The original source code and personal widgets remain private.

The mirror downloads the public catalog from the official Fox Hub site, verifies its RSA-signed public policy (using pinned public keys), and publishes only currently visible packages whose exact size and SHA-256 match that signed policy. No signing key, user credential, private catalog, or administrative endpoint is used.

GitHub Actions runs on a schedule (and manually via Actions). Each verified catalog is published as an immutable versioned GitHub Release. The latest release is switched only after every file is verified and uploaded. The latest release is a fallback for supported Hub versions; it may lag the main site until the next successful sync.
