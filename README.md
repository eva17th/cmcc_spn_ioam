# cmcc_spn_ioam
用于在wireshark解析中国移动SPN网络中MPLS/SR封装报文格式的iOAM字段
# SPN In-Band OAM（IOAM）Wireshark 插件

依据《中国移动切片分组网（SPN）总体技术要求》**5.4.2.2 报文封装格式**实现的 Wireshark Lua 解析插件，
用于解析 SR-TP / SR-BE 隧道中 MPLS 标签栈后的 IOAM 字段。

- 插件文件：`spn_ioam.lua`
- 已验证环境：Wireshark / TShark **4.6.7**（Lua 5.4.6），Windows 11
  最新5.0.0也验证过可以用
- 验证样本：4个不同测试环境上抓出来的报文，遍历端到端以及逐跳2种iOAM


## 1. 封装结构

```
以太网头 | VLAN | MPLS 标签栈 | 引导标签 FII(32bit, 默认 12 / 0xC) | FIH(32bit) | 业务报文(IPv4/IPv6)
```

| 部分 | 长度 | 说明 |
|------|------|------|
| 引导标签 FII | 32 bit | MPLS 保留标签，取值 0~15，默认 0xC；TC/S/TTL 遵循 RFC 3032 |
| Flow Instruction Header (FIH) | 32 bit | 必选，承载 Flow ID、染色标记、类型 |
| 扩展数据 | 0 或 4N bit | 可选，功能待研究（文档注明"进一步研究"） |

### FIH 位域

| 位 | 字段 | 说明 |
|----|------|------|
| bit31~bit12 | Flow ID（20 bit） | 检测域内唯一标识一条业务流 |
| bit11 | L Flag | 丢包测量染色标记，置 1 表示该报文参与丢包统计 |
| bit10 | D Flag | 时延测量染色标记，置 1 表示该报文参与时延测量 |
| bit9 | R | 保留位 |
| bit8 | S/R | 引导标签为栈底时该位为保留 R，默认 1；非栈底时为 S 标识 |
| bit7~bit0 | Type（8 bit） | 0x00 保留；0x01 基本检测信息、不携带扩展头；0x02 可选逐跳检测信息、不携带扩展头；0x03~0xFF 预留给扩展使用 |

## 2. 安装

### 方式一：个人插件目录（推荐，无需管理员权限）

把 `spn_ioam.lua` 复制到：

```
%APPDATA%\Wireshark\plugins\<Wireshark 主版本号>\
```

例如 4.6.x 版本放"C:\Users\<用户名>\AppData\Roaming\Wireshark\plugins\4.6\spn_ioam.lua"。

或者复制到安装文件夹例如"C:\Program Files\Wireshark\plugins\4.6\spn_ioam.lua"

直接启动 Wireshark 即可生效（或按 `Ctrl+Shift+L` 重新加载 Lua 插件）。

### 方式二：命令行临时加载（调试用）

```powershell
& "D:\Program Files\Wireshark\tshark.exe" -X lua_script:"D:\ftpdir\ioam\wireshark-plugin\spn_ioam.lua" -r "D:\ftpdir\ioam\SR-TP_IOAM.pcapng" -V
```


## 3. 解析效果

默认模式（内置 MPLS 解析 + `mpls.label` 表注册）；
**MPLS 标签 / IOAM(FIH) / 承载报文 三者平铺在同一层级**：

```
MultiProtocol Label Switching Header, Label: 16, Exp: 5, S: 0, TTL: 253
    .... MPLS Label: 16 / MPLS Experimental Bits: 5 / MPLS Bottom Of Label Stack: 0 / MPLS TTL: 253
MultiProtocol Label Switching Header, Label: 107694, Exp: 5, S: 0, TTL: 253
MultiProtocol Label Switching Header, Label: 12 (Reserved - Unknown), Exp: 0, S: 1, TTL: 1
SPN In-Band OAM (IOAM): Flow ID=721153, L=0, D=0, Type=0x01
    Flow Instruction Header (FIH): 0xB0101101, Flow ID=721153, L=0, D=0, Type=0x01
        1011 0000 0001 0000 0001 .... .... .... = Flow ID: 721153
        .... .... .... .... .... 0... .... .... = L Flag (Loss): 0
        .... .... .... .... .... .0.. .... .... = D Flag (Delay): 0
        .... .... .... .... .... ..0. .... .... = R (Reserved): 0
        .... .... .... .... .... ...1 .... .... = S/R (Bottom/Reserved): 1
        Type (Extension Data Type): 0x01  Basic detection info, no extension header
Internet Protocol Version 4, Src: 192.85.2.1, Dst: 192.85.1.1
    ...
```

- MPLS 标签节点由内置解析器生成（含 `mpls.*` 字段，可直接过滤）。
- FIH 之后的 IPv4/IPv6 交由内置 `ip` / `ipv6` 解析器，节点与 MPLS 标签、IOAM **同层级**，不再嵌在 IOAM 子树内。
- 协议列显示 `SPN-IOAM`，信息列附 `[IOAM FlowID=721153 L=0 D=0]`。
- 样本中 IP 的 Protocol 字段为 253（未分配值），因此内置解析器会把载荷再以 `Data` 呈现，属 Wireshark 正常行为。

可选模式（`ethertype_override = true`）：插件自行解析标签栈，引导标签行可显示为
`IOAM Guidance Label FII: Label=12  (TC=0, S=1, TTL=1)`，同时填充 `spn_ioam.fii.*` / `spn_ioam.mpls.*` 字段；
代价是不再使用内置 `mpls.*` 字段。该首选项在插件加载时读取，修改后需重载 Lua 插件或重启 Wireshark。


## 4. 显示过滤字段

| 字段 | 类型 | 说明 |
|------|------|------|
| `spn_ioam` | protocol | 命中即含 IOAM |
| `spn_ioam.fih.flowid` | uint32 | Flow ID |
| `spn_ioam.fih.l_flag` | uint32 | 丢包染色标记 |
| `spn_ioam.fih.d_flag` | uint32 | 时延染色标记 |
| `spn_ioam.fih.r` | uint32 | 保留位 |
| `spn_ioam.fih.sr` | uint32 | S/R 位 |
| `spn_ioam.fih.type` | uint8 | Type 字段 |
| `spn_ioam.fih` | uint32 | FIH 原始 32 bit |
| `spn_ioam.ext` | bytes | 扩展数据（Type 预留时） |
| `spn_ioam.fii.*` | — | FII 的 Label/TC/S/TTL（仅在 ethertype 接管模式下填充） |
| `spn_ioam.mpls.*` | — | 自行解析标签栈时的 MPLS 字段（同上） |

常用过滤：

```
spn_ioam                                        # 所有 IOAM 报文
spn_ioam.fih.l_flag == 1                        # 丢包测量染色报文
spn_ioam.fih.d_flag == 1                        # 时延测量染色报文
spn_ioam.fih.flowid == 721153                   # 指定业务流
spn_ioam.fih.type == 0x01                       # 基本检测信息
```


## 5. 首选项

`编辑 > 首选项 > Protocols > SPN In-Band OAM (IOAM)`：

| 首选项 | 默认 | 说明 |
|--------|------|------|
| `guidance_label` | 12 (0xC) | IOAM 引导标签值；修改后需重新加载 Lua 插件（`Ctrl+Shift+L`），或在启动时用 `-o spn_ioam.guidance_label:<值>` |
| `ethertype_override` | 关闭 | 默认关闭：内置 MPLS 解析 + `mpls.label` 表注册（保留原生 `mpls.*` 字段）；开启：插件自解标签栈，引导标签可显示为 `IOAM Guidance Label FII` |


## 7. 已知限制

1. 扩展数据（Type 0x03~0xFF）的格式在原文档中标注为"进一步研究"，插件按原始字节展示，不细分解。
2. 默认模式下 MPLS 标签由内置解析器呈现，标签 12 的文本固定为 `Reserved - Unknown`（Lua 无法改写内置节点文本）；`spn_ioam.fii.*` / `spn_ioam.mpls.*` 字段仅在 `ethertype_override = true` 时填充。尝试用AI强行改过，显示效果不统一，遂放弃回退，反正懂得都懂。
3. 非 12 标签的报文未经过解析验证，可能存在不识别情况，目前手头没环境实验，待验证。
4. 插件是AI写的，readme也是，少部分我自己瞎编。

