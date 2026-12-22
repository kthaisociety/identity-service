# IT-146 system map overlay

The proposed Onboarding call would reach the private listener. The public sign-in flow and internal token operations would both need to enforce account status.

```mermaid
flowchart LR
  Onboarding[Onboarding] -->|Change account status| Internal[Internal API]
  classDef proposed fill:#fff1cf,stroke:#dfab4c,color:#734309
  class Onboarding proposed
  classDef affected stroke:#dfab4c,stroke-width:3px
  class Public,Internal,DB,Cache affected
```
