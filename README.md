# cn-ip

每日自动构建的中国大陆 **IPv4 & IPv6 交集**规则库（同时输出纯 CIDR `.txt` 与 Surge `.list` 格式）。

## 数据源与生成逻辑

每天北京时间 `05:30` 通过 GitHub Actions 自动拉取以下两个每日更新的上游数据源，并计算精确网段交集（`IPLocate CN ∩ china-operator-ip`）：

| 输入 | 文件 | 许可 |
| --- | --- | --- |
| [IPLocate.io](https://www.iplocate.io)（[iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)） | `ip-to-country.csv.zip`（流式解压，筛选 `country_code == CN`） | CC BY-SA 4.0 |
| [china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | `ip-lists` 分支的 `china.txt`、`china6.txt` | MIT |

生成与安全校验流程：
- **精确双源交集**：仅保留两个数据源同时确认属于中国大陆（CN）的 IPv4 / IPv6 地址区间，兼顾低误伤与国内云厂商/运营商覆盖，再无损合并为最简 CIDR；
- **地址空间严格过滤**：
  - IPv4 剔除 RFC 6890 / IANA 全部私网、CGNAT、保留与组播网段；
  - IPv6 先限定 IANA 全球单播空间 `2000::/3`，再剔除 `2001::/23`、`2001:db8::/32`、`2002::/16`、`3fff::/20` 等特殊用途段；
  - 所有 CIDR 均启用 `strict=True` 严格解析；
- **内容指纹与产物校验**：`state/upstream-sha256.json` 记录解压后的 `ip-to-country.csv`、`china.txt`、`china6.txt`、`scripts/build.py` 以及三个输出文件（`outputs`）的 SHA-256。全部未变且产物字节校验通过时跳过重建；任一变化或产物校验不符时重新计算；下载或安全检查失败时保留原规则与原指纹；
- **基准损坏保护例外**：自动发布（`--require-baseline`）会先读取并严格解析 `dist/cn-ip.txt` 作为动态校验基线，因此当 `dist/cn-ip.txt` 缺失或包含不可解析的 CIDR 时，自动发布会提前中止而不会跳过基线覆盖发布（仅在基线有效且某份 Surge 产物缺失/被篡改时才会自动重建恢复）；
- **动态异常与集合置换熔断**：对比 `dist/cn-ip.txt` 基线（自动发布强制要求基线存在），检测净变化与对称差变更率 `(新增 + 移除) / 上一版总量`（IPv4 净变化与变更率 `≤ 5%`、IPv4 与 IPv6 网段数变化仅作统计、IPv6 覆盖与变更率 `≤ 15%`），正常大幅变更可在 Actions 手动勾选 `allow_large_change` 放行；
- **防篡改与隔离**：PR 校验禁止直接手改 `dist/` 与 `state/`；输出目录存在多余文件时明确报错中止；自定义 `--out` 未显式指定 `--state` 时自动隔离仓库状态。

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
