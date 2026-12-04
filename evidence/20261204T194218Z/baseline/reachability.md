# Reachability: baseline

Run `20261204T194218Z`, commit `7f90288`. Summary: {'open': 147}

| from \ to | admin ping | attacker ping | dmz-web ping | dmz-web tcp/22 | dmz-web tcp/80 | dmz-web tcp/8081 | extsrv ping | extsrv tcp/25 | extsrv tcp/53 | extsrv tcp/80 | extsrv tcp/443 | extsrv tcp/4444 | extsrv tcp/6667 | extsrv tcp/8080 | extsrv udp/53 | fw ping | isp ping | lan-db ping | lan-db tcp/5432 | lan-db tcp/8443 | lan-ws ping |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **admin** | — | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open |
| **attacker** | open | — | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open |
| **dmz-web** | open | open | — | — | — | — | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open |
| **extsrv** | open | open | open | open | open | open | — | — | — | — | — | — | — | — | — | open | open | open | open | open | open |
| **fw** | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | — | open | open | open | open | open |
| **isp** | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | — | open | open | open | open |
| **lan-db** | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | — | — | — | open |
| **lan-ws** | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | open | — |
