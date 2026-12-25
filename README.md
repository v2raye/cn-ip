# cn-ip

每日自动构建的中国大陆 **IPv4 & IPv6 交集**规则库（同时输出纯 CIDR `.txt` 与 Surge `.list` 格式）。

## 数据源与生成逻辑

本项目每天北京时间 `05:30` 通过 GitHub Actions 自动拉取以下两个每日更新的上游数据源，并计算精确网段交集（`IPLocate CN ∩ china-operator-ip`）：

1. **[IPLocate.io](https://www.iplocate.io)** — [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)（`ip-to-country.csv.zip`，流式解析并筛选 `country_code == CN`）
2. **[china-operator-ip](https://github.com/gaoyifan/china-operator-ip)** — `ip-lists` 分支的 `china.txt`（IPv4）与 `china6.txt`（IPv6）

生成与安全校验流程：
- **基于内容与构建脚本指纹按需重建**：计算并比对解压后的 `ip-to-country.csv`、`china.txt`、`china6.txt` 以及 `scripts/build.py` 的 SHA-256（记录于 `state/upstream-sha256.json`）；全部相同且目标输出完整时直接跳过，任意一个变化或目标输出缺失/损坏即自动重建；下载或安全校验失败时保留原规则与原指纹；自定义 `--out` 默认隔离仓库指纹状态；
- 仅保留**两个数据源同时确认属于中国大陆（CN）**的 IPv4 / IPv6 地址区间；
- **地址空间过滤**：
  - IPv4 剔除 RFC 6890 / IANA 全部私网、CGNAT、保留与组播网段；
  - IPv6 采用白名单 + 黑名单双重过滤：先限定 IANA 全球单播地址空间 `2000::/3`（天然排除 `64:ff9b::/96`、`64:ff9b:1::/48`、`5f00::/16`、`fc00::/7`、`fe80::/10` 等非全球空间），再剔除 `2001::/23`、`2001:db8::/32`、`2002::/16`、`3fff::/20` 等特殊用途段；
- 使用 `ipaddress.collapse_addresses` 聚合压缩为最简 CIDR；
- **下载与解压保护**：限制下载与解压体积上限、校验 ZIP 目标文件名与 Git LFS 指针，流式解析 CSV 并同步计算解压内容 SHA-256；
- **动态异常与集合置换熔断**：对比当前仓库 `dist/cn-ip.txt` 基线（自动发布强制要求基线存在），检测总量增减与真实地址集合对称差变更率 `(新增 + 移除) / 上一版总量`（IPv4 净变化与变更率 `≤ 5%`、IPv4/IPv6 网段数 `±15%`、IPv6 覆盖与变更率 `≤ 15%`）；如确认上游正常大变更，可在 GitHub Actions 手动触发并勾选 `allow_large_change` 放行；
- **PR 防篡改**：PR 校验禁止直接手改 `dist/` 和 `state/`，确保规则与指纹始终由主分支自动构建生成。

## 订阅链接

### Surge（`.list`，均包含 IPv4 + IPv6）

- **带 `no-resolve`（每行自带 `no-resolve`，不触发 DNS 解析）**：
  ```ini
  RULE-SET,https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/surge-cn-ip-no-resolve.list,DIRECT
  ```
- **不带 `no-resolve`（由引用侧决定是否附加 `no-resolve`）**：
  ```ini
  RULE-SET,https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/surge-cn-ip.list,DIRECT,no-resolve
  ```

### 纯 CIDR（`.txt`，IPv4 + IPv6 合并，可用于路由器 / nftables / Mihomo `links.txt` 等）

```text
https://raw.githubusercontent.com/v2raye/cn-ip/main/dist/cn-ip.txt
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
