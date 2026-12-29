# 来源与许可

`rules/default-rules.yaml` 及由它发布的规则包是改编作品，按
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) 发布（全文见 `LICENSE`）。

- 规则主体改编自 [ACL4SSR/ACL4SSR](https://github.com/ACL4SSR/ACL4SSR)（CC BY-SA 4.0）的
  `Clash/*.list` 与 `Clash/Ruleset/*.list`，分组划分沿用其 `ACL4SSR_Online_Full.ini`。
  改动包括：删去永远匹配不到的规则、调整部分规则的顺序与去向、用 GEOSITE / GEOIP 取代
  `ChinaDomain` 等列表、加入本项目自己的分组与规则。
- `official:` 托管块里的网段取自各服务方公开发布的地址列表，来源见 `sources.json`。

`tools/`、`tests/` 与 `.github/` 下的脚本按 MIT 许可发布（见 `LICENSE-CODE`）。
