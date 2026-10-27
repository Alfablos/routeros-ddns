# Basic Flow

This cross-module overview belongs with [the documentation index](index.adoc).
The [architecture guide](architecture.adoc#cycle) explains the decisions, validation and publication rules behind this diagram; the [rendered diagram](flow.svg) is its compact visual view.

The normal run reads the provider with HTTP GET and applies its creates and updates in one batch request per zone; `preview` only reads, and reports the same changes as unapplied. It runs one finite reconciliation cycle at startup and then repeats that same cycle while polling (`--loop`, default `true`), doing a full provider reconciliation on its own periodic cadence so manual provider drift stays detectable.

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
    participant provider as Cloudflare client
    participant ddns as reconciliation cycle

    %% config
    rect rgb(191, 223, 255)
    note right of main: Config (file + environment + CLI, secrets never from the CLI and never stored)
    main->>config: configuration::parse(cli)
    config->>main: config + current CLI/environment declarations
    end

    %% storage
    rect rgb(115, 199, 136)
    note right of main: Storage (in-memory by default, or external SurrealDB)
    main->>store: db::open(DatabaseOptions)
    alt fresh database
        store->>store: initialize schema
        store->>main: opened
    else older schema, with --migrate-db consent
        store->>store: migrate in one transaction
        store->>main: opened at the current version
    else compatible database
        store->>main: reopened unmodified
    else incompatible, newer, or older without consent
        store->>main: rejected before any schema or data modification
    end
    end

    %% clients
    rect rgb(171, 102, 209)
    main->>router: ROSClient::new(auth)
    main->>provider: configuration::provider_from_config()
    end
    main->>store: check_provider(provider name)
    note over store: a different provider is refused
    store->>main: stored state reusable

    %% reconciliation cycle
    rect rgb(255, 218, 112)
    note over main, provider: One finite reconciliation cycle, repeated by polling
    main->>ddns: new(store, router, provider, current declarations)
    main->>ddns: poll(refresh_provider)
    ddns->>router: GET interfaces, addresses, annotations
    ddns->>provider: GET zones, records
    ddns->>ddns: compare desired state and observations, build candidate report
    opt normal run, creates and updates (never in preview)
        ddns->>provider: POST batch per zone (one apply call)
        provider->>ddns: records as stored, or errors
        note over ddns: applied writes store the returned record and ownership, failed ones mark the record stale until a new read
    end
    ddns->>store: atomically save declarations, desired state, observations, ownership
    store->>ddns: saved, publish accepted state and report
    ddns->>main: report: created / updated / failed / unchanged / blocked / left unmanaged (preview: proposed, unapplied)
    end

    loop while --loop, default true (poll cadence plus periodic full provider check)
        main->>ddns: poll()
        ddns->>main: debug prints a full report every poll, otherwise only changes
    end
```
