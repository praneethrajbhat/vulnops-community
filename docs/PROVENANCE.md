# Source provenance and redistribution

The baseline came from an authorised demo source snapshot. The release workspace contains the Community Edition conversion and has independent Git history. The readable demo dependency versions informed the initial Python locks.

The inherited source retains password hashing, versioned sessions, encrypted authenticator secrets, account lockout, RBAC, tenant and estate scoping, upload validation, HTML sanitisation and bounded provider calls. The Community Edition adds standalone defaults, explicit operating modes, local-only audit handling and synthetic seeding. The migration chain retains historical schema objects to preserve its revision graph and support legacy record cleanup. No historical records or database snapshots are distributed.

The release includes a [third-party notices inventory](THIRD-PARTY-NOTICES.md) based on the locked dependencies and viewable assets. The source distribution uses the package registries to install dependencies and excludes installed dependency trees and build products.

Praneethraj confirmed the right to redistribute the source, branding and assets included in this release and approved the [MIT License](../LICENSE). This records the author's confirmation. Third-party components retain their upstream licence terms.
