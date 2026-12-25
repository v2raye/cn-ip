# cn-ip

每日自动构建的中国大陆 **IPv4 & IPv6 交集**规则库（同时输出纯 CIDR `.txt` 与 Surge `.list` 格式）。

## 数据源与生成逻辑

每天北京时间 05:30 检查上游。先取 IPLocate CN 和 china-operator-ip 的交集，再按地址区间与以下四库逐一求交集。仅保留四库均标记为中国大陆的部分，排除港澳台、未知及缺失范围，再无损合并 CIDR。数据库一致不保证设备实际物理位置。

| 输入 | 文件 |
| --- | --- |
| [IPLocate](https://github.com/iplocate/ip-address-databases) | IP-to-Country CSV |
| [china-operator-ip](https://github.com/gaoyifan/china-operator-ip) | china.txt、china6.txt |
| [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) | 最新发布的双栈 CSV |
| [MaxMind GeoLite2 Country](https://www.maxmind.com/) | 经 sapics 转换的 IPv4、IPv6 CSV |
| [sapics server-country](https://github.com/sapics/ip-location-db) | IPv4、IPv6 CSV |
| [ip2region](https://github.com/lionsoul2014/ip2region) | ipv4_source.txt、ipv6_source.txt，额外排除港澳台省级标记 |

每次下载并核对 10 个数据文件及 `scripts/build.py` 的 SHA-256。压缩文件按解压后的内容计算。任一变化即重新计算，若交集未变则仅更新指纹。全部不变且产物校验通过时跳过重建。手动 `force` 可强制重建。下载、解析或安全检查失败时不发布，不降级为少数库过滤。

每个地址必须同时通过原始双源和四个定位库。任一库判为非大陆、国家代码未知或没有覆盖的区间均剔除。仅剔除有分歧的部分，保留同一网段内其余一致的地址。`force` 和 `allow_large_change` 均不能绕过地理过滤。

`state/upstream-sha256.json` 的 `outputs` 字段保存三个发布文件的 SHA-256。跳过重建前和 `--verify-dist` 时均核对文件原始字节。指纹不符时离线校验报错，正常构建重新计算。基准文件缺失或不可解析时，自动发布仍会中止。自定义输出目录需显式指定目录外的 `--state` 才启用指纹校验。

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
- IP Geolocation by [DB-IP](https://db-ip.com/) ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)).
- This product includes GeoLite Data created by [MaxMind](https://www.maxmind.com/), available under the [GeoLite EULA](https://www.maxmind.com/en/geolite/eula). CSV conversion and server-country (PDDL) by [sapics](https://github.com/sapics/ip-location-db).
- Additional region filtering uses [ip2region](https://github.com/lionsoul2014/ip2region/blob/master/LICENSE.md).
- Derived IP lists in `dist/` are distributed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); build scripts in `scripts/` are under the MIT License.
