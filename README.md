# cn-ip

每日自动构建的中国大陆 **IPv4 & IPv6 交集**规则库（同时输出纯 CIDR `.txt` 与 Surge `.list` 格式）。

## 数据源与生成逻辑

本项目每天北京时间 `05:30` 通过 GitHub Actions 自动拉取以下两个每日更新的上游数据源，并计算精确网段交集（`IPLocate CN ∩ china-operator-ip`）：

1. **[IPLocate.io](https://www.iplocate.io)** — [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)（`ip-to-country.csv.zip`，流式解析并筛选 `country_code == CN`）
2. **[china-operator-ip](https://github.com/gaoyifan/china-operator-ip)** — `ip-lists` 分支的 `china.txt`（IPv4）与 `china6.txt`（IPv6）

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
