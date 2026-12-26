# xray-relay

VLESS + REALITY 或 SOCKS5 入站 → SOCKS5 或 VLESS 出站。一个入口可混合绑定多个出站，手动选择当前出口。客户端需使用对应代理协议接入，暂不提供 Realm 式任意 TCP/UDP 端口透传。

## 使用

支持使用 systemd 的 Linux VPS，以及使用 OpenRC 的 Alpine。以 root 执行，首次安装或更新只需一条命令，缺少 Bash 时会自动安装：

```sh
wget -qO- https://raw.githubusercontent.com/Chunlion/xray-relay/main/install.sh | sh
```

以后输入以下命令打开菜单：

```sh
xrelay
```

已有 curl 的系统也可用 `curl -fsSL https://raw.githubusercontent.com/Chunlion/xray-relay/main/install.sh | sh` 安装。

选择主菜单 `2) 添加节点`，再选 `1) VLESS + REALITY` 或 `2) SOCKS5`。逐行粘贴 SOCKS5 或 VLESS 出站链接，全部输入后按空回车完成，第一条作为当前出口。输入 `0` 或遇到输入中断会取消整批录入。输入隐藏，支持：

```text
socks5://user:password@host:1080
socks5://host:1080
socks5://user:password@[2001:db8::1]:1080
host:1080:user:password
vless://UUID@host:443?encryption=none&security=tls&type=tcp&sni=example.com
```

用户名或密码中的特殊字符须进行 URL 编码，例如 `@` 写成 `%40`、`:` 写成 `%3A`。UDP 转发需要 SOCKS5 服务支持 UDP ASSOCIATE，且它返回的 UDP 中继地址必须可达：`0.0.0.0` 会被 Xray 替换为服务器地址，但返回 `127.0.0.1` 或内网地址时 Xray 会把 UDP 直接发往该地址，链路会断开（3x-ui 的 SOCKS5 入站默认填 `127.0.0.1`，需改成 `0.0.0.0` 或公网地址）。交互输入 SOCKS5 出站时脚本会自动探测 UDP 关联并做一次 DNS 查询，异常时给出提示。

Wi-Fi Calling 走 IPsec，依赖 UDP 500（IKE）和 UDP 4500（NAT-T）完整透传。SOCKS5 只能承载 UDP 数据报，设备发出的原生 ESP（协议 50）无法通过，必须由设备自身启用 NAT-T。

生成的 VLESS + REALITY 分享链接默认包含 `support-x25519mlkem768=true`；SOCKS5 链接不加。它对应 [Mihomo 的 REALITY 选项](https://wiki.metacubex.one/config/proxies/tls/#reality-opts)，不是 Xray 启动参数。Mihomo 上游不承诺与 Xray v26.7.11 及后续版本兼容。

VLESS 出站支持 TCP/RAW、WS、gRPC、HTTPUpgrade 和基础 XHTTP，安全类型支持 none、TLS、REALITY，可导入本脚本生成的 VLESS 链接。目前仅支持 `encryption=none`，不支持 TCP HTTP 伪装及 XHTTP `extra` 等扩展参数；无法解析的参数会提示错误。传输方式也需要已有 Xray 核心支持。

脚本自动生成 VLESS 的 UUID / REALITY 密钥，或 SOCKS5 的登录账号和密码。新建节点默认从 `10000–65535` 随机选择空闲端口：VLESS 只避开已监听的 TCP 端口，SOCKS5 还避开已监听的 UDP 端口。已有节点端口保持不变。

REALITY 回落域名从 `www.bosch.com`、`www.miele.com`、`www.nespresso.com`、`www.schaeffler.com`、`www.siemens.com`、`www.kuka.com` 中随机选取，均为主流 CDN（Akamai / CloudFront / Cloudflare）承载的跨国企业站，覆盖六大洲、长期稳定运营。指定 `REALITY_SERVER_NAME` 可固定回落域名，脚本会校验域名格式并拒绝过于大众化的站点（如 `cloudflare.com`、`google.com`、`apple.com` 及其子域）。节点链接保存至 `/root/xray_nodes_info.txt`。活动的 UFW / firewalld 会自动放行；云安全组及自定义 nftables / iptables 需自行放行入站 TCP 端口，SOCKS5 入站还需放行同端口 UDP。

SOCKS5 入站启用账号密码认证，生成 `socks5://账号:密码@地址:端口` 链接。SOCKS5 传输不加密。

指定 `START_PORT` 时改为从该端口顺序寻找空闲端口，上限 `65535`；也可修改 REALITY 目标：

```bash
START_PORT=30000 REALITY_SERVER_NAME=www.bosch.com xrelay
```

主菜单 `1) 查看节点` 与 `6) 查看节点链接` 默认只列出节点名称、协议、端口和出站数量，输入编号才进入详情页，逐项显示协议、监听地址与端口、传输方式、安全类型、UUID、流控、加密方式、SNI、回落目标、ShortId、全部出站与当前出口，以及可直接复制导入的入站链接。字段直接读自配置文件，缺失项显示 `-`。

## 与已有 Xray 共存

打开菜单和添加节点时沿用现有核心，包括旧版共享核心，不联网检查版本。只有运行安装脚本或手动执行 `xrelay --update-core` 才会升级。尚未安装核心时，首次添加节点会自动安装。

默认从 [XTLS/Xray-core 最新正式发行版](https://github.com/XTLS/Xray-core/releases/latest) 选择 Linux x86_64 / ARM64 核心，保存到 `/usr/local/lib/xray-relay/<版本>/xray`。不覆盖或重启系统、233boy 或其他服务的 Xray。

手动检查并切换到最新正式版用 `xrelay --update-core`。要固定到指定版本，执行 `XRAY_VERSION=v26.12.22 xrelay --update-core`。再次显式更新而不指定版本时恢复选择最新版。当前版本已下载时不重复下载。

旧版共享核心在更新时迁移：先用新核心校验现有配置。如果新版拒绝旧出站格式，脚本只把单服务器、单用户的 SOCKS5 / VLESS 出站改为新版扁平格式，保留原凭据、节点及路由；遇到不能无损转换的配置则停止。随后切换 xray-relay 的核心路径。运行中的中转服务会重启一次，已停止的不启动；校验失败保留旧服务，启动失败尝试恢复旧核心及原配置。独立配置位于 `/usr/local/etc/xray-relay/config.json`；systemd 服务文件为 `/etc/systemd/system/xray-relay.service`，Alpine OpenRC 为 `/etc/init.d/xray-relay`。

首次运行和再次执行 `xrelay` 使用同一个主菜单。选择 `3) 管理节点` 后选一次节点，即可连续添加、切换、编辑它的出站，或编辑入站本身：名称、端口、监听地址（`0.0.0.0`、`::` 或指定 IP）和协议（VLESS 与 SOCKS5 互转）。切换入站协议会重新生成 UUID / REALITY 密钥或 SOCKS5 账号，旧链接立即失效，需要重新导入。编辑出站时同样可在 SOCKS5 与 VLESS 之间更换协议。

在节点或出站列表中，编号无效时可直接重选，输入 `0` 或按回车返回。编辑入站时，在协议选择处输入 `0` 会取消本次所有字段的修改，按回车则保留原协议并提交其他修改。

主菜单 `4` 删除节点及其专用出站和节点链接，删除最后一条节点会停止中转服务。主菜单 `5` 仅删除一个出站。两项操作都会显示待删除的目标，输入 `y` 或 `yes` 确认（不区分大小写），其他输入或直接回车均取消。

主菜单 `7` 对每个成功建立 UDP 关联的 SOCKS5 出站向 `1.1.1.1:53` 探测 5 次，显示成功次数、失败原因和往返延迟。Wi-Fi Calling 和 QUIC 需用实际业务验证。输入 `0` 返回上一层，主菜单输入 `0` 退出。

新增出站保留原入口的账号、UUID、密钥、端口及当前出口。备用出站需从菜单手动切换；删除当前出口会选择第一个剩余出站。唯一出站需随整条节点一起删除。修改端口后需重新导入节点链接。

上一版的一对一配置仍可管理，编辑时只转换选中的 VLESS。每次修改先校验并备份原配置，启动失败尝试恢复本次备份。首次启动失败会停止并禁用中转服务、撤销本次配置，返回添加节点菜单。校验失败会显示核心路径、退出码和隐藏凭据后的具体错误。

```bash
systemctl status xray-relay
systemctl restart xray-relay
journalctl -u xray-relay -n 30
```

Alpine 使用以下命令，日志保留本次启动后的内容：

```sh
rc-service xray-relay status
rc-service xray-relay restart
tail -n 30 /var/log/xray-relay.log
```

## 检查

```bash
bash run_all_tests.sh
```

指定 `XRAY_TEST_BIN=/完整路径/xray` 可额外使用真实核心校验配置，并在回环地址测试 SOCKS5 入站到 SOCKS5 / VLESS 出站的 TCP/UDP 两跳转发与认证。

流程参考 [233boy/Xray](https://github.com/233boy/Xray)，配置参考 [Xray SOCKS 出站](https://xtls.github.io/en/config/outbounds/socks.html)和 [VLESS 出站](https://xtls.github.io/en/config/outbounds/vless.html)。
