
# A brief overview of how MSRecon works.

```mermaid
flowchart LR
    A(["Start"]) --> B["User had installed a Package Manager<br/>(Embedded components may remain<br/>after removal)"]
    B --> C["Start System Inspection"]

    C --> D1
    C --> E1

    subgraph S1["Part 1: Download History and Package Analysis"]
        direction LR
        D1["Collect User's Download<br/>and Installation History"] --> D2["Scan Remaining<br/>Files and Packages"]
        D2 --> D3["Match Remaining Items<br/>with User History"]
        D3 --> D4["Check Package Names<br/>and Versions against OSV"]
    end

    subgraph S2["Part 2: System Behavior Analysis"]
        direction LR
        E1["Collect System<br/>Activity Data"] --> E2["Analyze CPU, Memory, Disk,<br/>Network and Processes"]
        E2 --> E3["Identify Abnormal<br/>Behavior"]
    end

    D4 --> F{"Any Suspicious<br/>Findings?"}
    E3 --> F

    F -- "Yes" --> G["Report Detected Findings"]
    F -- "No" --> H["Report No Findings<br/>(Does not guarantee<br/>the system is safe)"]
    G --> I(["End"])
    H --> I
```

# Collaboration Workflow

```mermaid
flowchart TD
    A[MSRecon CLI] --> B[Scraping API]
    B --> C[Backlock]
    B --> D[Det-Cache]
    D --> E[Nodecheck]
    B --> F[Hunting]
    F --> G[Hidden]
    C --> H[Package Correlation]
    E --> H
    F --> H
    H --> I[OSV]
    A --> J[Rust Monitor]
    I --> K[Report]
    H --> K
    J --> K
```