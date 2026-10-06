# Basic Flow

This cross-module overview belongs with [the documentation index](index.adoc).
The [architecture guide](architecture.adoc#cycle) explains the decisions, validation and publication rules behind this diagram; the [rendered diagram](flow.svg) is its compact visual view.

The application is a read-only reconciler: every provider interaction is an HTTP GET, and proposed creates/updates are reported as unapplied. It runs one finite reconciliation cycle at startup and then repeats that same cycle while polling (`--loop`, default `true`), doing a full provider reconciliation on its own periodic cadence so manual provider drift stays detectable.

```mermaid
---
config:
  look: neo
  theme: redux-color
---
sequenceDiagram
    participant main
    participant config as configuration
    participant store as storage (SurrealDB)
    participant router as RouterOS client (GET only)
    participant provider as Cloudflare client (GET only)
    participant ddns as reconciliation cycle

    %% config
    rect rgb(191, 223, 255)
    note right of main: Config (CLI + environment, credentials kept as secrets, only fingerprints stored)
    main->>config: configuration::parse(cli)
    config->>main: config + current CLI/environment declarations
    end

    %% storage
    rect rgb(115, 199, 136)
    note right of main: Storage (in-memory by default, or external SurrealDB)
    main->>store: db::from_config()
    alt fresh database
        store->>store: initialize schema
        store->>main: opened
    else compatible database
        store->>main: reopened unmodified
    else incompatible or unrecognized
        store->>main: rejected before any schema or data modification
    end
    end

    %% read-only clients
    rect rgb(171, 102, 209)
    main->>router: ROSClient::new(auth)
    main->>provider: provider_from_config()
    end
    main->>store: check_credentials(fingerprints, --force-credentials)
    note over store: provider mismatch is refused even when forced
    store->>main: stored state reusable

    %% reconciliation cycle
    rect rgb(255, 218, 112)
    note over main, provider: One finite reconciliation cycle, repeated by polling
    main->>ddns: new(store, router, provider, current declarations)
    main->>ddns: poll(refresh_provider)
    ddns->>router: GET interfaces, addresses, annotations
    ddns->>provider: GET zones, records
    ddns->>ddns: compare desired state and observations, build candidate report
    ddns->>store: atomically save declarations, desired state, observations
    store->>ddns: saved, publish accepted state and report
    ddns->>main: report: create / update / unchanged / blocked / left unmanaged (proposed changes unapplied)
    end

    loop while --loop, default true (poll cadence plus periodic full provider check)
        main->>ddns: poll()
        ddns->>main: debug prints a full report every poll, otherwise only changes
    end
```
