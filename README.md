# cn-ip

每日自动构建的中国大陆 **IPv4 & IPv6 交集**规则库（同时输出纯 CIDR `.txt` 与 Surge `.list` 格式）。

## 数据源与生成逻辑

本项目每天北京时间 `05:30` 通过 GitHub Actions 自动拉取以下两个每日更新的上游数据源，并计算精确网段交集（`IPLocate CN ∩ china-operator-ip`）：

1. **[IPLocate.io](https://www.iplocate.io)** — [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)（`ip-to-country.csv.zip`，流式解析并筛选 `country_code == CN`）
2. **[china-operator-ip](https://github.com/gaoyifan/china-operator-ip)** — `ip-lists` 分支的 `china.txt`（IPv4）与 `china6.txt`（IPv6）

生成与安全校验流程：
- 仅保留**两个数据源同时确认属于中国大陆（CN）**的 IPv4 / IPv6 地址区间；
- **地址空间过滤**：
  - IPv4 剔除 RFC 6890 / IANA 全部私网、CGNAT、保留与组播网段；
  - IPv6 采用白名单 + 黑名单双重过滤：先限定 IANA 全球单播地址空间 `2000::/3`（天然排除 `64:ff9b::/96`、`64:ff9b:1::/48`、`5f00::/16`、`fc00::/7`、`fe80::/10` 等非全球空间），再剔除 `2001::/23`、`2001:db8::/32`、`2002::/16`、`3fff::/20` 等特殊用途段；
- 使用 `ipaddress.collapse_addresses` 聚合压缩为最简 CIDR；
- **下载与解压保护**：限制下载与解压体积上限、校验 ZIP 目标文件名与 Git LFS 指针，流式解析 CSV；
- **动态异常熔断**：对比当前仓库 `dist/` 基线，任一方向超过阈值自动中止发布（IPv4 地址数 `±5%`、IPv4/IPv6 网段数 `±15%`、IPv6 地址覆盖 `±15%`）；如确认上游正常大变更，可在 GitHub Actions 手动触发并勾选 `allow_large_change` 放行。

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

## 本地运行与校验

```sh
python3 -m unittest discover -s scripts -v
python3 scripts/build.py --verify-dist
python3 scripts/build.py
```

## Attribution & License

- IP address data powered by [IPLocate.io](https://www.iplocate.io) ([iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)), licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
- Operator BGP IP lists from [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) (MIT License).
- Derived IP lists in `dist/` are distributed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); build scripts in `scripts/` are under the MIT License.
