# CVEs to check by hand

| CVE | Score | Score source | Vector | KEV | Gains | Port and reason |
|---|---|---|---|---|---|---|
| [CVE-2017-0144](https://nvd.nist.gov/vuln/detail/CVE-2017-0144) | 2.84 | CISA ADP | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` | yes | admin | 445: SMBv1 server flaw; SMB listens on TCP 445 |
| [CVE-2019-0708](https://nvd.nist.gov/vuln/detail/CVE-2019-0708) | 3.89 | CISA ADP | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | yes | admin | 3389: Remote Desktop Services flaw; RDP uses TCP 3389 |
| [CVE-2021-34527](https://nvd.nist.gov/vuln/detail/CVE-2021-34527) | 2.84 | CNA (vendor) | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C` | yes | admin | 445: Print Spooler reached over SMB named pipes (simplification: RPC also used) |
| [CVE-2017-11882](https://nvd.nist.gov/vuln/detail/CVE-2017-11882) | 1.83 | CISA ADP | `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | yes | user | none: Malicious Office file opened by a user; no listening port |
| [CVE-2023-38831](https://nvd.nist.gov/vuln/detail/CVE-2023-38831) | 1.83 | CISA ADP | `CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H` | yes | user | none: Malicious archive opened by a user; no listening port |
| [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) | 3.89 | CISA ADP | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | yes | user | 8080: ASSUMPTION: the synthetic web app using Log4j listens on 8080 |
| [CVE-2018-13379](https://nvd.nist.gov/vuln/detail/CVE-2018-13379) | 3.89 | CNA (vendor) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H` | yes | credential_read | 443: FortiOS SSL VPN web portal; we place it on 443 |
| [CVE-2021-22681](https://nvd.nist.gov/vuln/detail/CVE-2021-22681) | 3.89 | CISA ADP | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | yes | device_control | 44818: Logix controllers speak EtherNet/IP on TCP 44818 |
| [CVE-2023-3595](https://nvd.nist.gov/vuln/detail/CVE-2023-3595) | 3.89 | CNA (vendor) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | no | device_control | 44818: CIP messages to the 1756 communication module |
| [CVE-2022-1161](https://nvd.nist.gov/vuln/detail/CVE-2022-1161) | 3.89 | CNA (vendor) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` | no | device_control | 44818: Program download over EtherNet/IP |
| [CVE-2018-8840](https://nvd.nist.gov/vuln/detail/CVE-2018-8840) | 3.89 | CISA advisory | `CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | no | admin | 1234: VERIFY: InduSoft TCP/IP server port; check the advisory and vendor bulletin |
