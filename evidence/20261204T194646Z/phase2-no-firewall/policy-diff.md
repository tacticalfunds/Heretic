# Policy vs live lab: phase2-no-firewall

Run `20261204T194646Z`, commit `22d179e`. 93/161 flows match.

| from | to | service | expected | actual | governing rule |
|---|---|---|---|---|---|
| admin | 10.10.20.20  | ping | filtered | **open** | default wan->lan drop |
| admin | 10.10.20.30  | ping | filtered | **open** | default wan->lan drop |
| admin | 10.10.20.30 tcp/5432 | db | filtered | **open** | default wan->lan drop |
| admin | 10.10.20.30 tcp/8443 | internal-admin | filtered | **open** | default wan->lan drop |
| admin | 172.16.10.10  | ping | filtered | **open** | default wan->dmz drop |
| admin | 172.16.10.10 tcp/22 | ssh | filtered | **open** | default wan->dmz drop |
| admin | 172.16.10.10 tcp/80 | web | filtered | **open** | default wan->dmz drop |
| admin | 172.16.10.10 tcp/8081 | hidden | filtered | **open** | default wan->dmz drop |
| admin | 203.0.113.1 tcp/80 | P-WEB | open | **closed** | P-WEB |
| admin | 203.0.113.1 tcp/2222 | P-SSH-ADMIN | open | **closed** | P-SSH-ADMIN |
| attacker | 10.10.20.20  | ping | filtered | **open** | default wan->lan drop |
| attacker | 10.10.20.30  | ping | filtered | **open** | default wan->lan drop |
| attacker | 10.10.20.30 tcp/5432 | db | filtered | **open** | default wan->lan drop |
| attacker | 10.10.20.30 tcp/8443 | internal-admin | filtered | **open** | default wan->lan drop |
| attacker | 172.16.10.10  | ping | filtered | **open** | default wan->dmz drop |
| attacker | 172.16.10.10 tcp/22 | ssh | filtered | **open** | default wan->dmz drop |
| attacker | 172.16.10.10 tcp/80 | web | filtered | **open** | default wan->dmz drop |
| attacker | 172.16.10.10 tcp/8081 | hidden | filtered | **open** | default wan->dmz drop |
| attacker | 203.0.113.1 tcp/80 | P-WEB | open | **closed** | P-WEB |
| attacker | 203.0.113.1 tcp/2222 | P-SSH-ADMIN | filtered | **closed** | default wan->fw drop |
| dmz-web | 10.10.20.20  | ping | unreachable | **open** | default dmz->lan reject |
| dmz-web | 10.10.20.30  | ping | unreachable | **open** | default dmz->lan reject |
| dmz-web | 10.10.20.30 tcp/8443 | internal-admin | unreachable | **open** | default dmz->lan reject |
| dmz-web | 198.51.100.1  | ping | unreachable | **open** | default dmz->wan reject |
| dmz-web | 198.51.100.10  | ping | unreachable | **open** | default dmz->wan reject |
| dmz-web | 198.51.100.10 tcp/25 | sink | unreachable | **open** | default dmz->wan reject |
| dmz-web | 198.51.100.10 tcp/80 | sink | unreachable | **open** | default dmz->wan reject |
| dmz-web | 198.51.100.10 tcp/4444 | sink | unreachable | **open** | default dmz->wan reject |
| dmz-web | 198.51.100.10 tcp/6667 | sink | unreachable | **open** | default dmz->wan reject |
| dmz-web | 198.51.100.10 tcp/8080 | sink | unreachable | **open** | default dmz->wan reject |
| dmz-web | 198.51.100.50  | ping | unreachable | **open** | default dmz->wan reject |
| dmz-web | 198.51.100.66  | ping | unreachable | **open** | default dmz->wan reject |
| dmz-web | 203.0.113.1 tcp/80 | P-WEB | filtered | **closed** | default dmz->fw drop |
| dmz-web | 203.0.113.1 tcp/2222 | P-SSH-ADMIN | filtered | **closed** | default dmz->fw drop |
| extsrv | 10.10.20.20  | ping | filtered | **open** | default wan->lan drop |
| extsrv | 10.10.20.30  | ping | filtered | **open** | default wan->lan drop |
| extsrv | 10.10.20.30 tcp/5432 | db | filtered | **open** | default wan->lan drop |
| extsrv | 10.10.20.30 tcp/8443 | internal-admin | filtered | **open** | default wan->lan drop |
| extsrv | 172.16.10.10  | ping | filtered | **open** | default wan->dmz drop |
| extsrv | 172.16.10.10 tcp/22 | ssh | filtered | **open** | default wan->dmz drop |
| extsrv | 172.16.10.10 tcp/80 | web | filtered | **open** | default wan->dmz drop |
| extsrv | 172.16.10.10 tcp/8081 | hidden | filtered | **open** | default wan->dmz drop |
| extsrv | 203.0.113.1 tcp/80 | P-WEB | open | **closed** | P-WEB |
| extsrv | 203.0.113.1 tcp/2222 | P-SSH-ADMIN | filtered | **closed** | default wan->fw drop |
| isp | 10.10.20.20  | ping | filtered | **open** | default wan->lan drop |
| isp | 10.10.20.30  | ping | filtered | **open** | default wan->lan drop |
| isp | 10.10.20.30 tcp/5432 | db | filtered | **open** | default wan->lan drop |
| isp | 10.10.20.30 tcp/8443 | internal-admin | filtered | **open** | default wan->lan drop |
| isp | 172.16.10.10  | ping | filtered | **open** | default wan->dmz drop |
| isp | 172.16.10.10 tcp/22 | ssh | filtered | **open** | default wan->dmz drop |
| isp | 172.16.10.10 tcp/80 | web | filtered | **open** | default wan->dmz drop |
| isp | 172.16.10.10 tcp/8081 | hidden | filtered | **open** | default wan->dmz drop |
| isp | 203.0.113.1 tcp/80 | P-WEB | open | **closed** | P-WEB |
| isp | 203.0.113.1 tcp/2222 | P-SSH-ADMIN | filtered | **closed** | default wan->fw drop |
| lan-db | 172.16.10.10 tcp/8081 | hidden | unreachable | **open** | default lan->dmz reject |
| lan-db | 198.51.100.10 tcp/25 | sink | unreachable | **open** | default lan->wan reject |
| lan-db | 198.51.100.10 tcp/4444 | sink | unreachable | **open** | default lan->wan reject |
| lan-db | 198.51.100.10 tcp/6667 | sink | unreachable | **open** | default lan->wan reject |
| lan-db | 198.51.100.10 tcp/8080 | sink | unreachable | **open** | default lan->wan reject |
| lan-db | 203.0.113.1 tcp/80 | P-WEB | unreachable | **closed** | default lan->fw reject |
| lan-db | 203.0.113.1 tcp/2222 | P-SSH-ADMIN | unreachable | **closed** | default lan->fw reject |
| lan-ws | 172.16.10.10 tcp/8081 | hidden | unreachable | **open** | default lan->dmz reject |
| lan-ws | 198.51.100.10 tcp/25 | sink | unreachable | **open** | default lan->wan reject |
| lan-ws | 198.51.100.10 tcp/4444 | sink | unreachable | **open** | default lan->wan reject |
| lan-ws | 198.51.100.10 tcp/6667 | sink | unreachable | **open** | default lan->wan reject |
| lan-ws | 198.51.100.10 tcp/8080 | sink | unreachable | **open** | default lan->wan reject |
| lan-ws | 203.0.113.1 tcp/80 | P-WEB | unreachable | **closed** | default lan->fw reject |
| lan-ws | 203.0.113.1 tcp/2222 | P-SSH-ADMIN | unreachable | **closed** | default lan->fw reject |
