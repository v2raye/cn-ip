# cn-ip

每日自动构建的中国大陆 **IPv4 & IPv6 交集**规则库（同时输出纯 CIDR `.txt` 与 Surge `.list` 格式）。

## 数据源与生成逻辑

本项目每天北京时间 `05:30` 通过 GitHub Actions 自动拉取以下两个每日更新的上游数据源，并计算精确网段交集（`IPLocate CN ∩ china-operator-ip`）：

1. **[IPLocate.io](https://www.iplocate.io)** — [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)（`ip-to-country.csv.zip`，筛选 `country_code == CN`）
2. **[china-operator-ip](https://github.com/gaoyifan/china-operator-ip)** — `ip-lists` 分支的 `china.txt`（IPv4）与 `china6.txt`（IPv6）

生成流程：
- 仅保留**两个数据源同时确认属于中国大陆（CN）**的 IPv4 / IPv6 地址区间；
- 剔除全部私网、CGNAT、Link-Local、Multicast 等保留网段；
- 使用 `ipaddress.collapse_addresses` 将相邻与重叠网段聚合压缩为最简 CIDR；
- 通过网段/IP 数量下限检查以及常见海外/私网 IP 防误伤校验后才自动提交发布。

## 订阅链接

### Surge（`.list`）

- **IPv4 + IPv6 合并（推荐）**：
  ```ini
  RULE-SET,https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/surge-cn-ip.list,DIRECT,no-resolve
  ```
- **仅 IPv4**：
  ```text
  https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/surge-cn-ipv4.list
  ```
- **仅 IPv6**：
  ```text
  https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/surge-cn-ipv6.list
  ```

### 纯 CIDR（`.txt`，可用于路由器 / nftables / Mihomo `links.txt` 等）

- **IPv4 + IPv6 合并**：
  ```text
  https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/cn-ip.txt
  ```
- **仅 IPv4**：
  ```text
  https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/cn-ipv4.txt
  ```
- **仅 IPv6**：
  ```text
  https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/cn-ipv6.txt
  ```

## 本地运行

```sh
python3 -m unittest discover -s scripts
python3 scripts/build.py
```

## Attribution & License

- IP address data powered by [IPLocate.io](https://www.iplocate.io) ([iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)), licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
- Operator BGP IP lists from [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) (MIT License).
- Derived IP lists in `dist/` are distributed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); build scripts in `scripts/` are under the MIT License.
