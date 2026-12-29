# cn-ip

中国大陆 IPv4 和 IPv6 规则库，提供纯 CIDR 和 Surge 两种格式。仅收录 IPLocate 标记为中国大陆（CN）且同时出现在 china-operator-ip 中的地址。

[订阅链接](#订阅链接) · [查看更新记录](https://github.com/v2raye/cn-ip/commits/main/dist/) · [查看构建状态](https://github.com/v2raye/cn-ip/actions/workflows/update.yml)

## 自动更新

[GitHub Actions](.github/workflows/update.yml) 计划每天北京时间 **05:30** 检查上游数据。**IPv4 或 IPv6 规则有变化就自动发布，无需人工确认。** 网段数量、地址覆盖量和地址增删比例只用于统计，变化幅度不影响发布。

| 检查结果 | 自动处理 |
| --- | --- |
| 上游数据和构建脚本均未变化，现有文件校验通过 | 跳过重建，不产生提交 |
| 上游数据或构建脚本变化 | 重新计算交集。规则有变化时更新 `dist/` 和指纹，规则相同时只更新指纹 |
| 基准文件有效，但 Surge 列表缺失或校验不通过 | 重新生成并校验列表 |
| 下载失败、基准文件缺失或解析失败、任一协议族结果为空，或输出校验失败 | 停止本次发布，保留仓库中的上一版 |

如需提前检查，可在 [Actions](https://github.com/v2raye/cn-ip/actions/workflows/update.yml) 中选择 **Run workflow**。勾选 `force` 可在输入未变化时强制重建。文件内容没有变化时不会重复提交。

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

## 数据源与生成逻辑

| 输入 | 文件 | 许可 |
| --- | --- | --- |
| [IPLocate.io](https://www.iplocate.io)（[iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)） | `ip-to-country.csv.zip`（流式解压，筛选 `country_code == CN`） | CC BY-SA 4.0 |
| [china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | `ip-lists` 分支的 `china.txt`、`china6.txt` | MIT |

[构建脚本](scripts/build.py) 分别计算 IPv4 和 IPv6 的地址交集，过滤特殊用途地址，再将结果无损合并为 CIDR。相邻网段合并后，条目数可能减少，实际覆盖范围仍可能增加。

- IPv4 排除私网、CGNAT、保留地址和组播地址等特殊用途网段。
- IPv6 仅保留 `2000::/3` 内的地址，并排除 `2001::/23`、`2001:db8::/32`、`2002::/16`、`3fff::/20` 等特殊用途网段。
- [指纹文件](state/upstream-sha256.json) 记录解压后的 `ip-to-country.csv`、`china.txt`、`china6.txt`、构建脚本和三个输出文件的 SHA-256。
- 自动发布使用 [cn-ip.txt](dist/cn-ip.txt) 作为统计基准。提交 PR 时请修改生成逻辑，避免直接修改 `dist/` 或 `state/`，否则校验会失败。

## 本地运行与校验

使用与工作流一致的 Python 3.12，在仓库根目录运行以下命令。

```sh
# 运行单元测试并校验现有文件，无需下载上游数据
python3 -m unittest discover -s scripts -v
python3 scripts/build.py --verify-dist

# 下载上游数据，在独立目录试构建，不修改仓库中的规则和指纹
python3 scripts/build.py --out build-preview --baseline dist --require-baseline --force
python3 scripts/build.py --out build-preview --verify-dist
```

如需在本地更新 `dist/` 和 `state/`，运行 `python3 scripts/build.py --require-baseline`。

## Attribution & License

- IP address data powered by [IPLocate.io](https://www.iplocate.io) ([iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases)), licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
- Operator BGP IP lists from [gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip) (MIT License).
- Derived IP lists in `dist/` are distributed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); build scripts in `scripts/` are under the MIT License.
