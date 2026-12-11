# Wallet backend (Wallet Unit Service) — Repo Guide for Claude

> **Per-repo CLAUDE.md.** Loaded only when working inside this repo. The
> SDD Constitution lives in `../eudistack-platform-dev/CLAUDE.md`.

## Identity

Java 25 + Spring Boot 3.5 + WebFlux backend of the EUDIStack **Wallet**
module. In ARF terms it is the **Wallet Unit Service** of a person's
wallet with a web interface: the parts of the Wallet Unit that run on the
Wallet Provider backend (ARF Annex 1; ARF ch. 4). Frontend is
`eudistack-core-wallet-pwa` (Angular + Ionic).

**Not a European Business Wallet.** The repo name says `ebw` for
historical reasons. The code has no legal-person holder, no
multi-user accounts, no mandates and no QTSP or CSC API client. The
glossary forbids "EBW" as a name for this module
(`../eudistack-platform-dev/docs/05_modules/glosario.md`).

Holder model: one `WalletUser` account per email and tenant, with one
Wallet Unit per account. What the backend does:

- Account registration and login with passkeys (WebAuthn), email OTP,
  sessions and refresh tokens.
- Restricted onboarding with onboarding tickets (pre-registration).
- Wallet instances and device binding.
- Holder key custody and signing: proofs for OID4VCI, KB-JWT and the
  VP envelope for OID4VP.
- Credential offer handling, storage and status of the holder's
  attestations.
- Wallet activity log and audit events.

Repo group: `com.eudistack` · current version: see `build.gradle`.

## Tech stack

- **Java 25** (Gradle toolchain)
- **Spring Boot 3.5.11** + **WebFlux** (reactive)
- **R2DBC** + PostgreSQL (schema-per-tenant)
- **Flyway** for migrations
- **Nimbus JOSE+JWT** + BouncyCastle for crypto
- **webauthn4j** for passkeys
- **Testcontainers** for integration tests
- **Checkstyle**, **JaCoCo**
- Optional private audit starter in `src/audit` (`-PenableAudit`), see `build.gradle`

## Architecture (hexagonal)

Same layer rules as Issuer. Reactive stack (Reactor Context for
tenant + security propagation, keys in `ReactorContextKeys`).

Strict rules: `../eudistack-platform-dev/.claude/rules/hexagonal-discipline.md`.

## Multi-tenancy

- Reactive: tenant in the Reactor Context via `Mono.deferContextual(ctx -> ...)` + `contextWrite`. Never `ThreadLocal`.
- One PostgreSQL schema per tenant.
- See `../eudistack-platform-dev/.claude/rules/tenant-isolation.md`.

## Key custody

Two custody modes per tenant (`CustodyMode`):

- `SERVER`: the holder key is stored in the tenant database and the
  backend signs with it. No KMS on this path (`SignHolderKeyUseCase`).
- `PASSKEY`: the key is bound to a passkey with the WebAuthn PRF
  extension; the backend keeps the PRF salts.

Spec: `../eudistack-platform-dev/docs/02_discovery/features/EUD-11-custodia-claves-titular/`.

## Common commands

> **Dev stack runs in Docker** via `make up` from `eudistack-platform-dev`.

| Task | Command |
|------|---------|
| Compile | `./gradlew compileJava` |
| Unit tests | `./gradlew test` |
| Integration tests | `./gradlew integrationTest` |
| Full check | `./gradlew check` |
| Rebuild Docker images | `cd ../eudistack-platform-dev && make rebuild` |
| Tail logs | `cd ../eudistack-platform-dev && make logs` |

## Testing conventions

- `*Test.java` — unit (JUnit 5 + Mockito).
- `*IT.java` — integration (Spring + Testcontainers Postgres).
- WebFlux endpoints: `WebTestClient`.

## Protocols

- **OID4VCI 1.0** — the wallet receives attestations from issuers.
- **OID4VP 1.0** — the wallet presents attestations to relying parties.
- **SD-JWT VC** (RFC 9901).
- **DPoP** (RFC 9449) — holder tokens are DPoP-bound.

Normative invariants:
`../eudistack-platform-dev/.claude/rules/protocol-compliance.md`.

## Code style

- Lombok where it removes ceremony.
- Package-by-feature inside hexagonal layers.
- Reactive: every blocking call wrapped in `Mono.fromCallable(...).subscribeOn(Schedulers.boundedElastic())`.

## Where to find specs

Functionality definitions (`prd.md`, `design.md`):
`../eudistack-platform-dev/docs/02_discovery/features/EUD-NNN-*/`.
Wallet functionalities: EUD-8 (registration and access), EUD-9
(obtaining attestations), EUD-11 (key custody), EUD-12 (presentation),
EUD-15 (devices), EUD-327 (wallet instance attestation), EUD-328
(attestation management).

Work orders: `../eudistack-platform-dev/docs/03_delivery/`.

## Git workflow

- **Squash merge to `main`.**
- Conventional Commits + Story footer.

## References

- Constitution: [`../eudistack-platform-dev/CLAUDE.md`](../eudistack-platform-dev/CLAUDE.md)
- SAD: [`../eudistack-platform-dev/docs/07_architecture_principles/sad.md`](../eudistack-platform-dev/docs/07_architecture_principles/sad.md)
- Functional map: `../eudistack-platform-dev/docs/05_modules/mapa-funcional/mapa-funcional.md`
- Skills: `hexagonal-architecture`, `java-conventions`, `spring-conventions`, `code-review-checklist`, `commit-conventions`
- Rules: `hexagonal-discipline`, `tenant-isolation`, `protocol-compliance`
