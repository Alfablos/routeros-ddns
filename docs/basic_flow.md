# Basic Flow
```mermaid
---
config:
  look: neo
  theme: redux-color
---
sequenceDiagram
    create participant main

    %% config
    rect rgb(191, 223, 255)
    note right of main: Config
    create participant config
    main->>config: config::from_()
    destroy config
    config->>main: config(cli, env) + mappings(cli, env)
    end

    %% dns
    rect rgb(255, 218, 112)
    create participant dns
    main->>dns: provider_with_config(&config)
    
    %% providers
    rect rgb(255, 179, 87)
    create participant providers
    dns->>providers: [match config.dns.provider] => $Provider::new_provider(auth)
    
    create participant Cloudflare
    providers->>Cloudflare: new_provider()
    Cloudflare->>Cloudflare: parse_auth()
    destroy Cloudflare
    Cloudflare->>providers: CloudFlareProvider

    destroy providers
    providers->>dns: CloudFlareProvider<CloudflareClient<WithZones>>
    end

    destroy dns
    dns->>main: <impl Provider>
    end

    %% store (DB abstraction)
    rect rgb(115, 199, 136)
    create participant store
    main->>store: from_config(&config)
    destroy store
    store->>main: <impl Store>
    end

    %% RouterOS
    rect rgb(171, 102, 209)
    create participant routeros
    main->>routeros: ROSAuth from_config(&config)
    routeros->>main: ROSAuth
    main->>routeros: ROSClient new(&config)
    destroy routeros
    routeros->>main: ROSClient
    end

    %% ddns
    create participant ddns
    main->>ddns: loop { self.sync(ROSAuth, Provider, Store) }
    destroy ddns
    ddns->>main: Ok(())
    
```


