# 极域课堂管理系统 V6.0 (2016 豪华版) — 通信协议规范

本文档依据对下列二进制的静态逆向（IDA Pro / Hex-Rays）写成。每条结论都标注证据地址；所有地址均为该模块的镜像基址（`0x10000000`，`StudentMain.exe` 为 `0x400000`）下的 RVA。

| 模块 | 作用 | 证据 |
|---|---|---|
| `LibComLayer.dll` | UDP 传输、事务/包处理器注册表、收发线程 | `CCommunicationLayer` vtable @ `0x100092bc` |
| `LibBaseTrans.dll` | 39 个 `C*Transaction` / 6 个 `C*PacketHandler`，全部报文编解码 | 780 个导出，含完整 MSVC 修饰名 |
| `StudentMain.exe` | 学生端会话引导、配置读取、事务实例化 | `sub_4434A0` |
| `LibNET30.dll` | Winsock 封装 + 可靠组播 | 366 导出，与会话协议无关 |

实现代码见 `mythware_proto/`，测试见 `mythware_proto/tests/`。

---

## 1. 传输层

### 1.1 单 socket、纯 UDP

`CCommunicationLayer` 只创建**两个** `CUDPSocket`（`sub_100022C0` 构造函数把两者内联在对象里）：

| 字段偏移 | 用途 | 初始化 |
|---|---|---|
| `+112` (0x70) | **发送** socket | 绑定 `(localIp, 0)`，`SO_SNDBUF=0x10000`，`TTL=64`，`SetLoopback(0)` |
| `+180` (0xB4) | **接收** socket | 绑定 `(localIp, port)`，`SO_RCVBUF=0x10000`，组播地址时 `JoinMulticastGroup` |

证据：`sub_100024C0`（`CCommunicationLayer::Start`）。没有 TCP 承载会话协议数据；LibNET30 的 TCP 类只服务于文件传输、屏幕广播等其它子系统。

### 1.2 端口与地址

- 默认端口 **4705**，从 `Feature.dat` 键 `ComlayerPort` 读取（`StudentMain.exe!sub_42D020`）。
- 默认地址键 `ComlayerAddress`（同处读取，实测 `224.50.50.42`）；`sub_438E70` 再读注册表
  `Software\<app>\BroadcastMode`：`1` → 全局广播 `255.255.255.255`，否则 → `ComlayerAddress`。
- 组播与广播均支持：`IsMulticastAddress` → `JoinMulticastGroup`；`IsBroadcastAddress` → `SO_BROADCAST`。

实测解密后的 `Feature.dat`：`ComlayerPort = 4705`，`ComlayerAddress = 0x2A3232E0`。

**这个值不是占位符**：`StudentMain!sub_5160F0` 里硬编码了同一常量作为兜底——

```c
dword_571538 = inet_addr("224.50.50.42");   // 0x2A3232E0, 网络字节序
```

即默认组播组 **224.50.50.42:4705**。`sub_438E70` 读注册表 `Software\<app>\BroadcastMode`：等于 1 时用 `in.S_un`（全局广播 `255.255.255.255`），否则用 `dword_571538`（组播组）。因此默认部署走**组播**，只有显式设 `BroadcastMode=1` 才退回广播。

启动顺序（`StudentMain!sub_4434A0` @ `0x4434A0`）：

```
CreateEventManager(0x100000)
CreateCommunicationLayer(eventMgr)
layer->Start(localIp, targetAddr, port)     // vtable +0x20
  targetAddr = BroadcastMode==1 ? INADDR_BROADCAST : 224.50.50.42
  port       = Feature.dat!ComlayerPort (4705)
```

`CCommunicationLayer::Start`（`LibComLayer!sub_100024C0`）随后：发送 socket 绑 `(localIp, 0)`、收包 socket 绑 `(localIp, port)`，若目标是组播地址则 `JoinMulticastGroup`，若是广播地址则 `EnableBroadcast`。

### 1.3 收包线程与长度上限

`sub_10002980`：

- `WSAWaitForMultipleEvents(2, {stopEvent, recvEvent}, FALSE, 20)` — 20 ms 轮询
- 收包缓冲 **0x5A0 = 1440 字节**
- 丢弃 `srcIp == localIp` 以及 `srcIp == 0` 的报文（防回环）
- 收包 → `sub_10002180` 分发；随后处理 `CTimeoutHeap` 到期项

**1440 字节**是 `recvfrom` 缓冲的长度：超长数据报被**截断**而非丢弃，随后仍按声明的 `length` 校验。所以一个声明载荷很小、却被填充到 2000 字节的帧，截断后依然会分发。实现里对应 `MAGIC_FILTER`。

### 1.4 地址表示 `CIpAddress`

`sockaddr_in` 的封装；`GetIpAddress()` 返回**网络字节序的 `u32`**（`sin_addr.S_un.S_addr` 原值）。协议中所有 IP 字段都是这个值，直接 `memcpy`，不做主机序转换。

---

## 2. 帧格式

所有报文共用 28 字节头 + 载荷：

```
偏移  长度  字段            说明
0x00   4    magic           小端 u32，四字符魔数
0x04   4    version         恒为 0x00010000
0x08   4    length          载荷长度（不含 28 字节头）
0x0C  16    transactionId   GUID，报文所属事务（Windows 布局）
0x1C   ...  payload
```

总长 = `0x1C + length`。

### 2.1 校验（`LibComLayer!sub_10002180` @ `0x10002180`）

```c
if (len < 0x1C)              return 0;
if (hdr.version != 0x10000)  return 0;
if (len < hdr.length + 28)   return 0;
```

没有校验和、序列号、加密或传输层分片重组。注意第三项是 `>=`：**多出来的尾部字节被忽略而不是拒绝**，实现必须保持这一宽容度（`test_dispatch_ignores_trailing_bytes_like_the_native_receiver`）。

### 2.2 分发顺序

```mermaid
flowchart TD
    RX["recvfrom 最多 1440 字节"] --> LEN{"len 至少 28"}
    LEN -->|否| DROP["丢弃"]
    LEN -->|是| VER{"version 等于 0x10000"}
    VER -->|否| DROP
    VER -->|是| LENGTH{"len 至少 length 加 28"}
    LENGTH -->|否| DROP
    LENGTH -->|是| SELF{"源地址等于本机或为 0"}
    SELF -->|是| DROP
    SELF -->|否| TX{"事务表命中 GUID"}
    TX -->|是| ONRECV["OnReceiveComplete"]
    TX -->|否| HND{"包处理器表命中 magic"}
    HND -->|是| PROC["ProcessPacket"]
    HND -->|否| DROP
```



1. 按 `transactionId` 查事务表（`sub_10006B80`，key 为 GUID）→ 命中则调 `OnReceiveComplete(hdr, len)`
2. 否则按 `magic` 查包处理器表（`sub_10004BC0`，key 为 u32）→ 命中则调 `ProcessPacket(hdr, len)`
3. 都未命中：静默丢弃

包处理器自带严格校验，例如 `CBlockPacketHandler::ProcessPacket` @ `0x10001560`：

```c
if (len >= 0x1C && *(u32*)pkt == 0x424C434B /*KCLB*/
    && len >= 0x3D && len >= *(u32*)(pkt+56) + 61
    && *(u32*)(pkt+36) == layer->GetLocalIpAddress())
```

即 `+36`（载荷 `+8`）必须等于**本机 IP**：这类广播报文里带着目标地址。

---

## 3. 报文类型

`magic` 是四字符码的小端 u32。下表的"载荷"列为**载荷长度**：定长写数字，`+N` 表示"构造器声明长度比实际写入多 N 字节"（见 §3.1）。

### 3.1 长度语义

反编译出的构造器里，`v[2] = <声明长度>` 写入头部；很多构造器**声明长度大于实际写入字节数**，多出 1 字节（字符串类）或 4 字节（位图/ID 列表类）。最可能的原因是这些缓冲区被零初始化后整段发送。实现按声明长度补齐零字节，这样发出的帧与原生逐字节一致。

| 现象 | 例子 |
|---|---|
| `+1` | `DMOC`（声明 `len+13`，写 `len+12`）、`KCLB`（`len+33` / `len+32`）、`LANT`（`len+21` / `len+20`） |
| `+4` | `LDIP`/`LDIW`（`4n+12` / `4n+8`）、`TRKB`/`TRBQ`（`4n+20` / `4n+16`）、`TRDQ`（`4n+22` / `4n+18`） |
| `+6` | `FNXT`（`6n+14` / `6n+8`） |
| `+2` | `AAPR`（`2c+18`，其中 `2c` 是字符串字节数，另加 NUL） |

### 3.2 报文总表

| magic | 值 | 字段数 | 载荷长度 | 自定义编解码 |
|---|---|---|---|---|
| `PANC` | `0x434e4150` | 2 | 8 | |
| `NANC` | `0x434e414e` | 3 | 变长 | `announce_channel` |
| `OONC` | `0x434e4f4f` | 4 | 16 | |
| `CANC` | `0x434e4143` | 4 | 84 | `announce_auto_connect` |
| `KACA` | `0x4143414b` | 1 | 4 | |
| `WACA` | `0x41434157` | 2 | 8 | |
| `TFNC` | `0x434e4654` | 1 | 4 | |
| `TQNC` | `0x434e5154` | 1 | 4 | |
| `NCTC` | `0x4354434e` | 2 | 10 | |
| `JRTC` | `0x4354524a` | 3 | 12 | |
| `GCMN` | `0x4e4d4347` | 2 | 68 | |
| `TRNR` | `0x524e5254` | 3 | 72 | |
| `QRNR` | `0x524e5251` | 3 | 74 | |
| `TRMN` | `0x4e4d5254` | 2 | 10 | |
| `FNXT` | `0x54584e46` | 3 | +6 | |
| `TRXT` | `0x54585254` | 2 | 10 | |
| `DMOC` | `0x434f4d44` | 4 | +1 | |
| `TRMC` | `0x434d5254` | 1 | 4 | |
| `DMCQ` | `0x51434d44` | 7 | +1 | |
| `TRMQ` | `0x514d5254` | 1 | 4 | |
| `DMCL` | `0x4c434d44` | 2 | +1 | |
| `NMCF` | `0x46434d4e` | 6 | 1056 | |
| `PSCF` | `0x46435350` | 0 | 0 | |
| `MTCF` | `0x4643544d` | 0 | 0 | |
| `VECF` | `0x46434556` | 4 | +1 | |
| `TSCF` | `0x46435354` | 7 | 28 | |
| `SRNT` | `0x544e5253` | 4 | +2 | `thumbnail_ack` |
| `LPNT` | `0x544e504c` | 5 | 20 | |
| `LANT` | `0x544e414c` | 6 | +1 | |
| `TRNT` | `0x544e5254` | 2 | 8 | |
| `DENT` | `0x544e4544` | 3 | 12 | |
| `QRMS` | `0x534d5251` | 10 | 616 | |
| `RRMS` | `0x534d5252` | 6 | 24 | |
| `CCMS` | `0x534d4343` | 5 | 20 | |
| `RCMS` | `0x534d4352` | 1 | 4 | |
| `KOMS` | `0x534d4f4b` | 7 | 88 | |
| `ROMS` | `0x534d4f52` | 1 | 4 | |
| `PGIJ` | `0x4a494750` | 6 | 92 | |
| `PGVL` | `0x4c564750` | 3 | 74 | |
| `PGNA` | `0x414e4750` | 7 | 92 | |
| `PGKA` | `0x414b4750` | 1 | 4 | |
| `PGSA` | `0x41534750` | 1 | 150 | |
| `DMCP` | `0x50434d44` | 5 | 20 | |
| `ATSP` | `0x50535441` | 5 | 20 | |
| `QRIP` | `0x50495251` | 1 | 4 | |
| `LDIP` | `0x5049444c` | 3 | +4 | |
| `TRIP` | `0x50495254` | 4 | +1 | |
| `QRIW` | `0x57495251` | 1 | 4 | |
| `LDIW` | `0x5749444c` | 3 | +4 | |
| `TRIW` | `0x57495254` | 4 | +1 | |
| `NASA` | `0x4153414e` | 3 | 12 | |
| `RFSA` | `0x41534652` | 10 | +1 | |
| `TRSA` | `0x41535254` | 3 | 12 | |
| `MSSA` | `0x4153534d` | 0 | 0 | |
| `RAPR` | `0x52504152` | 3 | 12 | |
| `AAPR` | `0x52504141` | 5 | +2 | |
| `RABW` | `0x57424152` | 2 | 8 | |
| `DSBW` | `0x57425344` | 2 | 8 | |
| `SABW` | `0x57424153` | 2 | 8 | |
| `DABW` | `0x57424144` | 1 | 4 | |
| `NABW` | `0x5742414e` | 1 | 88 | |
| `NAPR` | `0x5250414e` | 10 | 104 | |
| `NACC` | `0x4343414e` | 7 | 88 | |
| `DRCC` | `0x43435244` | 2 | 8 | |
| `TECC` | `0x43434554` | 1 | 4 | |
| `KCLB` | `0x424c434b` | 9 | +1 | |
| `TRKB` | `0x424b5254` | 5 | 变长 | `block_ret` |
| `SCKB` | `0x424b4353` | 1 | 4 | |
| `KLBQ` | `0x51424c4b` | 9 | +1 | |
| `TRBQ` | `0x51425254` | 5 | 变长 | `block_ret` |
| `SCBQ` | `0x51424353` | 1 | 4 | |
| `TNCQ` | `0x51434e54` | 3 | 10 | |
| `TRCQ` | `0x51435254` | 1 | 4 | |
| `NIPQ` | `0x5150494e` | 5 | +1 | |
| `TRPQ` | `0x51505254` | 3 | +1 | |
| `TADQ` | `0x51444154` | 3 | +1 | |
| `FCDQ` | `0x51444346` | 1 | 4 | |
| `TRDQ` | `0x51445254` | 4 | 变长 | `quiz_data_ret` |

### 3.3 关键载荷布局

偏移均相对载荷起点（`wire_offset - 28`）。字符串为 UTF-16LE、NUL 结尾。

**FindTeacher**

```
PANC   +0 channel  +4 teacherIp（this+10）                    8B
NANC   +0 flags(派生) +4 teacherIp     +8 teacherName(wstr)
       flags 的字节 0 = channel，字节 1 = memberCount，
       bit16 = locked，bit17 起 = nameChars
       members 紧跟名字的 NUL 之后，每个 6B
       声明 11+2c+6n，实际写 10+2c+6n
CANC   +0 flags(派生) +4 teacherIp     +8 interval     +12 autoConnect(=1)
       +16 teacherName（NUL 结尾）       载荷 84B（header.length=0x54）
       整报 112B = 28B 头 + 84B 载荷（0x10005d5c push 0x70）
       flags 的字节 0 = channel，bit16 恒为 0，bit17 起 = nameChars
OONC   +0 teacherIp  +4 channel  +8 interval  +12 sequence     16B
KACA   +0 studentIp                                            4B
TFNC   +0 teacherIp                                            4B
TQNC   +0 channel                                              4B
WACA   +0 teacherIp  +4 channel                                8B
NCTC   +0 clientId(6)  +6 studentIp（学生自己的地址）          10B
JRTC   +0 teacherIp  +4 reason  +8 value                      12B
```

**Name / TeacherExit**

```
GCMN   +0 channel  +4 name(32 wchar)                          68B
TRNR   +0 result  +4 nameLength  +8 name(32 wchar)            72B
QRNR   +0 clientId(6)  +6 sequence  +10 name(32 wchar)        74B
TRMN   +0 clientId(6)  +6 result                              10B
FNXT   +0 teacherIp  +4 count  +8 count×clientId(6)           声明 6n+14
TRXT   +0 senderIp  +4 clientId(6)                            10B
```

**Command**

```
DMOC   +0 timeout(=20000)  +4 sequence  +8 dataLength  +12 data   声明 len+13
DMCQ   +0 timeout(=80000)  +4 sequence  +8 arg  +12 quizFlags
       +16 option(u16)  +18 dataLength  +22 data                   声明 len+23
DMCL   +0 dataLength  +4 data                                      声明 len+5
TRMC   +0 senderIp                                                 4B
TRMQ   +0 senderIp                                                 4B
```

`TRMC`/`TRMQ` 的 4 字节是**发送方自己的地址**（`layer->GetIpAddress()`），不是对端地址——原生命名容易读反。

`CLiteCommandPacketHandler` 用 `a3 >= *(u32*)(pkt+28) + 33` 校验，因此 `DMCL` 至少要 5 字节尾部（4 字节长度 + 1 字节补位）。

**FileCollect**

```
NMCF   +0 channel  +4 mode  +8 memberId  +12 count
       +16 missionPath(260 wchar)  +536 collectPath(260 wchar)   1056B
PSCF   （空载荷，只发 28 字节头；v6[2]=0）
MTCF   （空载荷，只发 28 字节头）
VECF   +0 senderIp  +4 eventCode  +8 length  +12 data            声明 len+13
TSCF   +0 senderIp  +4 state  +8 clientState  +12 fileCount
       +16 transferred  +20 total  +24 elapsed                     28B
```

**Thumbnail**

```
SRNT   +0 sequence  +4 status  +8 blockCount  +12 u16[blockCount]
       三种形态：+4=0 且 +8=n>0  → 缺块表，声明 14+2n（写 12+2n）
                 +4=1 且 +8=0    → 全部收齐，声明 14
                 +4=0 且 +8=-1   → DENT 序号不匹配，声明 14
LPNT   +0 context1  +4 context3  +8 context5  +12 context6  +16 context4
       （tagTNAIL_CONTEXT 的 +1/+3/+5/+6/+4 字段）                20B
LANT   +0 sequence  +4 frameNumber  +8 totalSize  +12 offset(=idx<<10)
       +16 fragmentLength(1024，末片除外)  +20 data                声明 len+21
TRNT   +0 sequence  +4 policy                                     8B
DENT   +0 sequence  +4 frameNumber  +8 totalSize                  12B
```

`LANT` 总大小上限 0x4B000 (307200)：`0x10003f30` 在 `v29 + record+36 > 0x4B000` 时打印 `Thumbnail buffer overflow!` 并丢弃该片。

**SubmitFile**

```
QRMS   +0..+12 提交 GUID 的 4 个 dword（submitGuidLow / submitGuidMid / submitGuidHigh / submitGuidRest）  +16 flags  +20 quotaHigh  +24 quotaLow
       +28 autoAccept  +32 fileName(32 wchar)  +96 targetName(260 wchar)  616B
RRMS   +0 result  +4 busy  +8 full  +12 quotaHigh  +16 quotaLow  +20 fileCount  24B
CCMS   +0..+12 GUID 四个 dword（guidLow / guidMid / guidHigh / guidRest）  +16 extra                          20B
RCMS   +0 result  （v6[7] = a3）                                    4B
KOMS   +0..+12 GUID（guidLow / guidMid / guidHigh / guidRest）  +16 extra  +20 result  +24 fileName(32 wchar)   88B
ROMS   +0 result  （v5[7] = a2）                                    4B
```

**Group**

```
PGIJ   +0 groupId  +4 clientId(6)  +10 memberId  +14 flags
       +18 groupName(33 wchar)  +84 command(u64)                    92B
PGVL   +0 memberId  +4 groupId  +8 groupName(33 wchar)              74B
PGNA   +0 groupId  +4 clientId(6)  +10 memberId  +14 flags
       +18 groupName(33 wchar)  +84 state1  +88 state2              92B
PGKA   +0 memberId                                                  4B
PGSA   150 字节 tagANSWERGROUPID 原样透传                           150B
```

`PGNA` 的 `flags` 由分组状态合成：`bit0 | bit2 | bit1 | bit4`。

**Policy / Application / WebSite**

```
DMCP   +0 peerIp  +4 appPolicy  +8 webPolicy  +12 usbPolicy  +16 printPolicy  20B
ATSP   +0 senderIp  +4 appPolicy  +8 webPolicy  +12 usbPolicy  +16 printPolicy 20B
QRIP   +0 procId                                                                4B
LDIP   +0 peerIp  +4 count  +8 count×u32                              声明 4n+12
TRIP   +0 senderIp  +4 peerIp  +8 length  +12 data                     声明 len+13
QRIW   +0 webId                                                                 4B
LDIW   +0 peerIp  +4 count  +8 count×u32                              声明 4n+12
TRIW   +0 senderIp  +4 peerIp  +8 length  +12 data                     声明 len+13
```

**AnswerSheet / Response / Whiteboard**

```
NASA   +0 senderIp  +4 state  +8 sequence                          12B
RFSA   +0 channel  +4 answerIndex  +8 answerId  +12 totalSize
       +16 fragmentLength  +20 blockIndex  +24 blockStart  +28 flags(u16)
       +30 totalBlocks  +34 data                                    声明 len+35
TRSA   +0 channel  +4 blockIndex  +8 result                        12B
MSSA   （空）
RAPR   +0 answerIndex  +4 answerId  +8 result                      12B
AAPR   +0 channel  +4 answerIndex  +8 answerId  +12 textLength(=2c)  +16 text(UTF-16LE)
       名字后追加 NUL 终止符，写入 16+2c+2 = 2c+18，与声明长度一致
RABW / DSBW  +0 peerId  +4 result/action                             8B
SABW         +0 peerId  +4 result                                    8B
DABW   +0 peerId                                                     4B
NABW   88 字节白板上下文原样透传                                     88B
NAPR   +0 state  +4 answerIndex  +8 answerId
       +12/+16 sizeA/sizeB（state==2）  +20/+24 progressA/progressB（state 3/4）
       +28 flags（bit1 翻转）  +32 count  +36 name(34 wchar)（state 4/5）  104B
```

**ConferenceCall**

```
NACC   +0 state  +4 peerIp  +8 senderIp  +12 code  +16 flags  +20 count
       +24 name（wcsncpy 32 wchar）                                  88B
DRCC   +0 peerIp  +4 action                                          8B
TECC   +0 peerIp                                                      4B
```

**Block / QuizBlock**

`KCLB` 与 `KLBQ` 同构，首字段区分操作：

```
+0  operation   1=data, 2=sync, 4=stop
+4  param4      StartSendBlock 的 a2，原样存入 this+4，语义由调用方决定
+8  targetIp    必须等于接收方本机 IP（包处理器校验）
+12 param12     StartSendBlock 的 a4，原样存入 this+6
+16 totalSize   ProcessBlock 由此推出 blockCount = (totalSize+1023)>>10
+20 blockIndex  （仅 data）
+24 sequence    this+11，每轮发送递增；data 与 sync 都写（sync 靠它回传 echo），stop 不写且接收端不读
+28 dataLength  （仅 data）
+32 data        （仅 data）      声明 len+33
```

接收端有两条路径：

1. **GUID 命中已有事务** -> `CBlockRecverTransaction::OnReceiveComplete`（`0x1000de90`），在已分配的缓冲区里按 `blockIndex` 落盘
2. **GUID 未命中** -> `CBlockPacketHandler::ProcessPacket`（`0x10001560`）按包新建一个事务，再调 `ProcessBlock`（`0x1000dcf0`）——它每包都会 `malloc` 一次完整缓冲区和位图，是原生的浪费行为

包处理器入口的校验（`pkt` 指向帧头，payload 从 `pkt+28` 起）：

```c
if (len >= 0x1C && *(u32*)pkt == 'KCLB'
    && len >= 0x3D && len >= *(u32*)(pkt+56) + 61
    && *(u32*)(pkt+36) == layer->GetLocalIpAddress())
```

`pkt+36` 是 payload`+8`（目标 IP），`pkt+56` 是 payload`+28`（数据长度），`+61` 即 `28+33` 再加 1 字节的声明冗余。

`SCKB` / `SCBQ` 的 `+0` 也是**目标地址**（`this+5`），与 `KCLB` 的 `+8` 相同，不是块号。

`TRKB` / `TRBQ`：`+0 echo`（回填请求的 `sequence`）、`+4 targetIp`、`+8 receivedBytes`、`+12 count`、`+16 count×u32` 缺失块索引。声明 `4n+20`，写 `4n+16`。

`count` 不是调用方给的：`Src[256]` 是栈上定长数组，填充循环在 `v2 >= 256` 时 `break`，随后 `v10[10] = v2`，所以 count 恒等于**截断后**的条目数（最多 256）。`this+9 == 0`（尚未接收任何块）时 `v10[10] = -1`。接收端若按更大的 count 遍历会越界读栈。

发送端 `CBlockSenderTransaction::OnReceiveComplete`（`0x1000d710`）用 `payload+0 >= this+11`（本轮 `sequence`）过滤过期回执：

- `count = -1`：把发送位图全置 1，重发**全部**块，再按 `rand()%200+400` ms 重排同步定时器
- `count > 0`：只把列出的块号重新置 1，再发，同样重排
- `count = 0`：发 `KCLB{op=4}` 停止包，上报完成，排 `1` 号（同步重发）与 `2` 号（60 s 后释放）定时器
- 收到 `SCKB`：释放事务，`1`、`2` 两个定时器一并取消

`OnTimeout`（`0x1000d600`）三档：`0` = 重发 sync 包并重排自身；`1` = 重发 stop 包并重排自身；`2` = 释放事务。

**TestNet / QuizFile**

```
TNCQ   +0 localIp  +4 peerIp  +8 port(u16)                          10B
TRCQ   +0 result                                                     4B
NIPQ   +0 localIp  +4 peerIp  +8 port(u16)  +10 pingLength  +14 data  声明 len+15
TRPQ   +0 sequence  +4 length  +8 data                            声明 len+9
TADQ   +0 sequence  +4 length  +8 data                            声明 len+9
FCDQ   +0 sequence                                                   4B
TRDQ   +0 a  +10 blockStart  +14 count  +18 count×u32             声明 4n+22
```

---

## 4. 事务 GUID

`StudentMain.exe` 在 `.data` 段存放 6 个事务 GUID，由 `sub_4434A0` 实例化时传给对应构造函数：

| 事务 | GUID | 证据 |
|---|---|---|
| `CPassiveApplicationTransaction` | `{8B9A0E84-D5C6-455C-8219-A2124E933DE8}` | `0x56CE58`，xref `0x443590` |
| `CPassiveWebSiteTransaction` | `{6C887804-DA45-4B8A-BBE8-3E1DFF3803EE}` | `0x56CE68`，xref `0x4435DF` |
| `CPassiveFindTeacherTransaction` | `{F96A6D19-5B29-46B9-AB95-8A143ECDDC26}` | `0x56CDF8`，xref `0x44362B` |
| `CPassiveNameTransaction` | `{92E4B166-9A3F-4A36-943A-3DA3BD976041}` | `0x56CE08`，xref `0x4436CB` |
| `CPassiveThumbnailTransaction` | `{BE8D3AAA-902B-4566-908E-A29526218540}` | `0x56CDE8`，xref `0x443717` |
| 附加 | `{7304FE70-97FA-4187-A98E-7BEEBE6475E0}` | `0x56CE78`，xref `0x43A9B9` |

插件 DLL 以 `push imm32` 传 GUID 给构造函数（扫描 `.text` 立即数得到）：

| DLL | GUID |
|---|---|
| `LibGroup.dll` | `{443311AF-44A2-427C-B21D-8E0A0FFA0C07}`、`{D97DFAF5-6538-4B83-8018-EF017C60F6A2}` |
| `LibGroupTeach.dll` | `{BEFEEAD9-3B2D-4427-8C09-90B630AEDBCC}`、`{7C16B80E-3987-4F48-84D5-247C4FE81F25}` |
| `LibTestNet.dll` | `{6B05D769-4E30-4B48-B061-CE587B652359}`、`{B2BC0E38-89C3-440F-A729-326B97C5D788}` |
| `LibWhiteboard.dll` | `{E197454A-1C0A-4878-92B8-19802A8E97D3}` |
| `LibResponse.dll` | `{05AE28CB-264D-4E52-B6D9-429A649DD40E}` |
| `libELCFpsv.dll` | `{8F32063E-09B8-41B9-8E72-B820155FDA09}` |
| `LibDeskMonitor.dll` | `{EEF25B75-969D-4598-93D6-E0FA96DB772C}`、`{3045615E-F29F-45A3-A58F-088320608429}`、`{2B1A5805-E0A8-4241-A21B-6A99F3008C0E}`、`{C38B5625-C015-4932-98A9-47DF64EB266F}` |
| `LibVRServer.dll` | `{80B2384B-51DA-427B-B7D6-C72D1E1A83DF}`、`{C512668C-71E0-4D2F-AF88-AAA501AF989F}`、`{1B682B42-1F79-43FB-A71F-95C83F62B578}`、`{69561E71-CC7B-4DA9-A5D8-B527A8690C37}`、`{55D7A3D5-E943-42ED-9D7F-56306C79627E}`、`{AC85B0C6-3895-4394-8A19-428D42EE781F}`、`{7F7FC8BA-B825-4682-A079-90842D41067B}` |

GUID 按 **Windows `GUID`（小端 Data1/2/3）** 存放；`CTransactionHandler` 构造（`LibBaseTrans` 的导入 thunk `0x10026098`，42 个事务构造函数都调它）把 GUID 指针注册进 `CTransactionManager`。

---

## 5. 会话生命周期

### 5.1 启动（`StudentMain!sub_4434A0`）

```
CreateEventManager(0x100000)
CreateCommunicationLayer(eventMgr)
layer->Start(localIp, targetIp, port)          // vtable slot 8 @ +0x20
  ├─ CPassiveApplicationTransaction(appGuid)
  ├─ CPassiveWebSiteTransaction(webGuid)
  ├─ CPassiveFindTeacherTransaction(findTeacherGuid)
  ├─ CPassiveNameTransaction(nameGuid)
  ├─ CPassiveThumbnailTransaction(thumbGuid)
  ├─ CTeacherExitPacketHandler
  ├─ CCommandPacketHandler
  ├─ CLiteCommandPacketHandler
  └─ CBlockPacketHandler
```

### 5.2 教师发现（`CFindTeacherTransaction::Startup` @ `0x10004F80`）

参数：`a4`=教师名、`a5`=客户端 ID 的 u32 部分、`Src`=ClientId 数组、`a7`=成员数（`%1024`）、`a9`=autoConnect、`a10`=通告间隔。

**广播抢频道（autoConnect = 0）**

```
channel = GetTickCount() % 100
SendApplyChannel()               PANC{channel=this+11, teacherIp=this+10}
RegisterTimeout(50, 0)           每 50ms 重发
WaitForSingleObject(...)         直到 OnTimeout(0) 在 >2000ms 后 SetEvent
SendAnnounceChannel()            NANC{flags, teacherIp, name, members}
RegisterTimeout(1000)
```

**自动连接（autoConnect ≠ 0）**

```
SendAnnounceOnlyOne()            OONC{teacherIp, channel, interval, seq++}
RegisterTimeout(1000, 2)
SendAnnounceAutoConnect()        CANC{flags, teacherIp, interval, 1, name}
```

### 5.2.1 握手时序

```mermaid
sequenceDiagram
    participant T as 教师端
    participant S as 学生端
    T->>S: PANC 广播 频道号加教师地址
    T->>S: NANC 广播 频道号 教师名 成员表
    S->>T: KACA 单播 学生地址
    T->>S: WACA 单播 教师地址加频道号
    Note over T,S: 频道冲突时教师先发 TFNC 抢频道再重发 PANC
```

**方向容易搞反**：`CFindTeacherTransaction` 是**教师侧**（发 PANC/NANC/CANC/WACA/TFNC），`CPassiveFindTeacherTransaction` 是**学生侧**（只发 KACA）。学生端从不发 PANC。

### 5.3 学生侧通告处理（`CPassiveFindTeacherTransaction::OnReceiveComplete` @ `0x10006520`）

```
switch magic:
  NANC: if !autoConnect:
          HasChannel(flags & 0xFF) ? UpdateChannelLastAnnounce()
                                   : InsertChannel(); SendAskAccessible()
  CANC: if autoConnect: 同上（channel 同样取 flags 的字节 0）
  WACA: 仅当映射表非空且首个记录的 +12 == 0 时置 1 并 ReportChannelArriveEvent(record.name, record.teacherIp, payload+4)
  TQNC: DeleteChannel(payload+0)
  JRTC: ReportChannelRejectEvent(payload+0, payload+4, payload+8)——只上报，不删频道
  JRTC: ReportChannelRejectEvent(payload+0, payload+4, payload+8)
```

注意两处容易读错的地方：`NANC`/`CANC` 的**频道号是 `+0` 那个 dword 的最低字节**，`+4` 是教师地址；`WACA` 的 `+4` 是教师的频道号。

**实现与原生的一处有意偏离**：`0x10006520` 处理 `WACA` 时并不按 `payload+4` 去频道表里查找，而是直接取 `sub_1001B560() + 4`——映射表**首个**元素——的 `+12` 标志与 `+0` 频道号，`payload+4` 只作为事件参数透传。单频道时两者等价；多频道并发发现时，原生会把到达事件记到错误的频道上。移植版按 `payload+4` 匹配频道（`endpoints.py`），这是修正而非等价。

重复通告一个**尚未被批准**的频道（`record+12 == 0`）会再次 `SendAskAccessible`（`0x10006bb0`），这是 KACA 丢失后的重试路径。

`InsertChannel`（`0x10006e00`）为每个新频道 `malloc(0x58)`：`+0` 存通告里的教师 IP、`+4` 存 `payload+2 & 1`（locked）、`+8` 存 `GetTickCount()`、`+16` 起拷贝教师名。频道号只作 map 的 key，不进结构体。

`CheckChannelLastAnnounceTime`（`0x10006980`）由 `Startup` 注册的 1000 ms 定时器驱动，`OnTimeout(0)` 处理完再自行重排。判据是**硬编码的 10 秒**：

```c
if (GetTickCount() - *(u32*)(record + 8) > 0x2710)   // 10000 ms
```

注意不是 `this+15`——那是通告间隔位掩码（`Startup` 的 `a10`）。过期频道被 `free` 并上报一个 76 字节的失效事件（`0x80000008`）。

### 5.4 教师侧应答（`CFindTeacherTransaction::OnReceiveComplete` @ `0x100056f0`）

```
PANC: payload+0（频道）!= 本机频道(this+11) 或 payload+4 == 本机 IP → 忽略
      否则 SendFightChannel(payload+4 = 对端教师 IP) TFNC；若已定频道(this+12) 则停
           否则清 50ms 定时器、重选频道、重发 PANC
KACA: 已定频道（this+12 != 0）→ SendAnswerAccessible(payload+0 = 学生 IP)  WACA
      未定频道 → 忽略
OONC: autoConnect==0 / payload+0 == 本机IP / (payload+8 & this+15)==0
      / payload+12 < 本机序号 → 忽略；否则 ReportOnlyOneFailedEvent()
NCTC: ReportConnectCanceledEvent(payload+0 = clientId(6), payload+6 = 学生地址)
```

TFNC: 已定频道(this+12) 或 payload+0 == 本机 IP → 忽略
      否则清 50ms 定时器、重选频道、重发 PANC

教师侧**不处理 `WACA`**——它只发不收。`TFNC` 的载荷只有抢频道方的 IP（`payload+0`），频道号不随 `TFNC` 传递。两条分支是**对称**的：PANC 是"别人占了我的频道"，TFNC 是"别人让我让出频道"，都会重选并重发 PANC；区别在 PANC 分支先发一次 TFNC。

### 5.5 心跳与超时

- `CTimeoutHeap` 是唯一定时器：`ScheduleTimeout(taskId, ms, id)` → `OnTimeout(id)`
- 收发线程每 20 ms 醒来，处理 `WSAWaitForMultipleEvents` 与到期定时器
- `CCommandTransaction` 20000 ms、`CQuizCommandTransaction` 80000 ms、`CFindTeacher` 50/1000 ms
- `CTestClientTransaction` 用 `NIPQ`/`TRPQ` 测 RTT

### 5.6 会话结束

`CTeacherExitTransacation::SendExitPacket` 把成员列表按 **100 个一批**打包成 `FNXT{teacherIp, count, clientIds}`。接收方 `CTeacherExitPacketHandler::ProcessPacket`（`0x10001040`）在 `count` 个 ClientId 里 `memcmp` 自己的 6 字节 ID，命中则回 `TRXT{senderIp, clientId}`（`+0` 是**应答方自己的地址**，`+4` 是命中的那个 clientId）并上报退出事件。

### 5.7 数据块传输（`KCLB` / `TRKB`）

发送方把文件按 1024 字节切块，先发一个 sync 包声明总大小，再逐块发数据，最后发 stop 包；接收方用位图回传缺失块。

```mermaid
sequenceDiagram
    participant S as 发送方
    participant R as 接收方
    S->>R: KCLB op=2 sync 总大小
    loop 每个 1024 字节块
        S->>R: KCLB op=1 块序号 块长度 数据
    end
    S->>R: KCLB op=4 stop
    R->>S: TRKB 缺失块位图
    Note over S,R: 位图 count 为 -1 表示一块都还没收到
    R->>S: SCKB 关闭块会话
```

接收端 `ProcessBlock`（`0x1000dcf0`）的行为：

- `op=1`：把 `+32` 起的 `dataLength` 字节拷到 `buffer + (blockIndex<<10)`，置位位图，累计已收字节
- `op=2`：立刻回 `TRKB`，并把载荷 `+24` 作为 `TRKB` 的 `+0`
- `op=4`：不做事（只释放临界区）

`blockIndex` 超出 `blockCount` 时整包被丢弃并返回 0。sync 包（`op=2`）里 `+20` 在原生代码中**从未被写入**（`v4[12]` 无赋值），属未初始化栈残留；实现按 0 编码，接收端不得依赖该字段。`TRKB` 的位图上限 256 项（`Src[256]` 栈缓冲），`v2 >= 256` 即 `break`，超出部分截断（`0x1000dfd0` 已复核）。

---

## 5.8 参考实现

`mythware_proto/endpoints.py` 是两侧事务的可运行移植：

| 类 | 对应原生 | 行为 |
|---|---|---|
| `TeacherEndpoint` | `CFindTeacherTransaction` | 选频道、广播 PANC（50 ms × 2 s）→ NANC（1 s）；应答 KACA；PANC 冲突时发 TFNC 并换频道；autoConnect 时改发 OONC + CANC |
| `StudentEndpoint` | `CPassiveFindTeacherTransaction` | 频道表按 `flags & 0xFF` 索引；未知频道发 KACA；WACA 上报到达；TQNC 删除 |

真实 socket 上的验证（`python -m mythware_proto.demo both 3`）：

```
[teacher] channel=41
[student] channels=[41] arrived=[(16777343, 41)]
```

`16777343` = `127.0.0.1` 的小端 u32，与 `KACA`/`WACA` 里 `teacherIp` 字段的编码一致。

`CommunicationLayer.attach_sink()` 负责把 `send()` 接到传输层；`peer_ports` 只用于同一台机器上跑两个进程（原生栈永远用同一个端口）。

---

## 5.9 学生端客户端 demo

`python -m mythware_proto.client` 是一个能连真实教师的学生端。它按原生顺序工作：

```
学生                                       教师
  |  (组播 224.50.50.42:4705)               |
  |<------------ NANC 频道号/教师名/成员表 ---|
  |------------- KACA 学生地址 ------------->|
  |<------------ WACA 频道号 ----------------|
  |<------------ LPNT tagTNAIL_CONTEXT ------|   请求截图
  |------------- TRNT{sequence, policy} ---->|
  |------------- LANT 分片 x n ------------->|   每片 1024B，末片取余
  |------------- DENT ----------------------->|
  |<------------ SRNT 缺失块表 --------------|   只补发缺的
  |------------- LANT 补发 + DENT ----------->|
  |<------------ DMOC 动作 -------------------|   关机/重启/锁屏/改名…
```

**能做到**：

| 能力 | 依据 |
|---|---|
| 教师发现 | `StudentEndpoint`，`0x10006180`/`0x10006520` |
| 持续上传固定画面 | `ThumbnailUploader`，`0x100049a0` 收 LPNT/SRNT、`0x100046c0` 发 LANT |
| 解码所有下发命令 | `actions.py`，`sub_44A490` 的 26 个 case |
| 日志/弹窗/文件/策略 | `DMOC`/`NMCF`/`DMCP`/`QRNR`/`FNXT` 逐字段解码 |
| 详细帧日志 | `--verbose` 打印每个帧的 magic、事务 GUID、载荷长度 |

**做不到**：教师的**屏幕广播**。它不是会话层报文，而是 `LibProjector.dll` 里
`IScreenBroadcastPassive::CreateInstance`（`StudentMain!sub_43E330` 调用）建立的
独立 H264-over-UDP 流，载荷是 H264 码流。`client.py` 只把会话层里宣告广播的帧
（`NACC`/`NAPR`）记为一行警告，不解码、不显示。

`DMOC` 的动作码是**不透明块**：载荷 `+0 timeout`、`+4 sequence`、`+8 dataLength`、
`+12 data`，`data+0` 才是动作码。文本位置因动作而异（`0x05` 在 `+4`，
`0x02`/`0x13`/`0x14` 在 `+16`），`actions.Action.text_offset` 记录了这个差异。

`DMOC`/`DMCL`/`DMCQ`/`KCLB`/`KLBQ`/`FNXT` 由 **包处理器**按 magic 分发
（`CPacketHandlerManager`，`sub_10004BC0`），不经过事务表；只注册事务的客户端
收不到它们。

## 6. 配置存储（`Feature.dat`）

- **算法**：单 DES / ECB / 无填充（`Celc_des`，`StudentMain.exe!sub_4EE240`；密钥由 `sub_4134D0` 计算）
- **块对齐**：`sub_413770` 读文件时要求长度是 8 的倍数（`(Length & 7) != 0` 且非写入模式即失败）；写入路径把它补齐到 `Length - (Length & 7) + 8`。由于容器是 `12 + 260n` 字节，**只有 n 为奇数时天然对齐**，偶数项必须补零才能加密——实现按此补齐。
- **密钥推导**（`sub_413480` 的四个常量 → `sub_4134D0` 两次异或）：

```
k0 = 0x4E4149F5   k1 = 0x494E4E51   k2 = 1982 (0x7BE)   k3 = 2402 (0x962)

sub_4134D0 先算 v8 = k1 ^ k3、v9 = k0 ^ k2，再把 v8 放到密钥低 4 字节、v9 放到高 4 字节：
key = LE32(k1 ^ k3) || LE32(k0 ^ k2) = "3GNI" || "KNAN" = "3GNIKNAN"
```

即密钥字节为 `33 47 4E 49 4B 4E 41 4E`。以该密钥 DES-ECB 解密 `Feature.dat` 首块得到 `50 43 4C 45 04 00 02 00`（`PCLE` + 版本）。

- **文件布局**（解密后）：

```
0x00  u32 magic   = 0x454C4350 ("PCLE")
0x04  u32 version = 0x00020004
0x08  u32 count
0x0C  count × { char name[256]; u32 value; }      每个条目 260 字节
```

实测 `Feature.dat`：9112 字节，35 项，整文件被恰好消费完。密钥、magic、条目数均已由实现验证（`test_feature_dat_decrypts_to_known_entries`）。

`wkssettings2.dat` 使用同一密钥但**不是** `PCLE` 容器，属于另一套 `CElcProfile` 序列化，本规范不覆盖。

### 6.0 配置键

`Feature.dat` 的 35 个键里，30 个 `Enable_*` 加 `ComlayerAddress` / `ComlayerPort` / `UninstIdCount` 能在 `StudentMain.exe` 找到对应字符串常量。三个例外：

- `UninstId0` 由格式化模板 `UninstId%d`（ASCII）在运行时拼出，不是独立常量
- `TrailDays` 在 exe 里既无 ASCII 也无 UTF-16 出现，可能只被安装程序写入
- 注册表键 `BroadcastMode` / `RefreshThumbnailTime` / `OfflineDuration` 以 **UTF-16** 存放，ASCII 扫描找不到

分组：

| 类别 | 键 |
|---|---|
| 传输 | `ComlayerAddress`、`ComlayerPort` |
| 功能开关（`Enable_*`，共 30 个） | `AnswerSheet`、`AppPolicy`、`BatteryPower`、`CDPolicy`、`Camera`、`Chat`、`ClassCloud`、`Control`、`FileCollection`、`FileDistribution`、`FileSubmission`、`GroupTeaching`、`Monitor`、`NetMovie`、`NetRepeat`、`PrinterPolicy`、`Quiz`、`RemoteCommand`、`RemoteSetting`、`Response`、`ScreenBroadcast`、`ShareBoard`、`StudentDemo`、`Survey`、`UsbPolicy`、`VoiceChat`、`VoiceTeaching`、`WebPolicy`、`Whiteboard`、`Wireless` |
| 授权 | `TrailDays`（实测 30） |
| 卸载追踪 | `UninstIdCount`、`UninstId0`… |

`flags` 是**派生量**：编码器由 `channel`/`memberCount`/`locked`/`nameChars` 重建它，解码器会返回它。传入一个与派生值不符的 `flags` 会被拒绝，而不是静默丢弃。

开关值为 `1` 表示启用、`0` 表示禁用；实测该版本禁用 `BatteryPower`、`ClassCloud`、`NetRepeat`、`ShareBoard`、`Wireless` 五项。注册表另有三个**不在** `Feature.dat` 里的键：`BroadcastMode`（见 §1.2）、`RefreshThumbnailTime` 与 `OfflineDuration`（`StudentMain!sub_4434A0` 读取后分别传给 `CPassiveThumbnailTransaction::SetThumbnailRefreshTime` 与 `sub_415900`）。

`sub_415900`（`0x415900`）只接受 `[5000, 120000]` 毫秒：`if ((a2 - 5000) <= 0x1C138)`，超出范围时**静默忽略**并保留原值。

### 6.1 覆盖边界

本规范覆盖 `LibBaseTrans.dll` 里的全部会话报文（78 个 magic、39 个事务类），以及 `LibComLayer.dll` 的传输与分发。**不在范围内**的部分：

| 子系统 | 原因 |
|---|---|
| `LibNET30.dll` 的 TCP / 可靠组播 | 文件传输、屏幕广播等子系统自建连接，不走会话协议 |
| `LibFEC20` / `LibRTP20` / `LibIMG20` | 音视频与图像编码，载荷对会话层不透明 |
| `LibDeskMonitor` / `LibVRServer` / `LibWhiteboard` 的插件事务 | 只核对了它们的 GUID（见 §4），报文布局未逆向 |
| `wkssettings2.dat` | 另一套 `CElcProfile` 序列化 |

---

## 7. 实现

| 模块 | 内容 |
|---|---|
| `constants.py` | 78 个 magic、事务 GUID、头部尺寸、`MAGIC_FILTER=1440` |
| `framing.py` | 28 字节头编解码、单帧/流式解析 |
| `codec.py` | 小端读写器、UTF-16LE、`ClientId`、GUID |
| `messages.py` | 78 种报文的字段表 + `encode`/`decode`，含 5 个自定义编解码（覆盖 6 种报文） |
| `session.py` | 事务表、包处理器表、`CTimeoutHeap` 等价物、通信层、UDP 传输 |
| `endpoints.py` | `TeacherEndpoint` / `StudentEndpoint`，发现流程的可运行移植 |
| `demo.py` | 真实 socket 上的教师 + 学生演示 |
| `actions.py` | `DMOC` 动作码表（`sub_44A490` 的 26 个 case）+ `CommandBlock` 解码 |
| `client.py` | 学生端 CLI：发现教师、上传固定画面、记录并解码所有下发内容 |
| `config.py` | 纯 Python DES、`Feature.dat` 读写 |

验证：

```
$ .venv/bin/python -m pytest mythware_proto/tests -q
112 passed
$ .venv/bin/python -m mythware_proto.demo both 3
[teacher] channel=41
[student] channels=[41] arrived=[(16777343, 41)]
$ .venv/bin/python -m mythware_proto.client --peer-ip 127.0.0.1 --peer-port 4742
[   event] teacher accepted us on channel 41 (127.0.0.1:4742)
[  action] Shutdown: power the machine off (timeout=20000ms seq=1
           args=0x0000001E, 0x00000000, 0x00000000 text='下课前关机')
[    warn] Shutdown suppressed (pass --allow-actions to run destructive actions)
```

覆盖点：默认发现目标是组播组 `224.50.50.42:4705`（且与 `sub_5160F0` 的兜底常量、`Feature.dat` 的 `ComlayerAddress` 三方一致）、DES 对照 FIPS 向量、`Feature.dat` 真实解密与再加密、帧头逐字节布局、全部 78 种报文的定长/往返、原生"声明长度 > 写入长度"的补齐行为、分发优先级（事务 → 包处理器）、自发包丢弃与超长包截断、尾部冗余字节容忍、`CTimeoutHeap` 到期顺序、教师/学生发现握手、`FNXT` 退出、TFNC 抢频道、autoConnect 模式的 OONC/CANC 分支、频道超时清理，以及逐条对照构造器核对的字段语义（`TRMC`/`TRMQ` 的发送方地址、`PSCF`/`MTCF` 的空载荷、`TRNR` 的 result/nameLength 顺序、`QRNR` 的 sequence、`NCTC` 的学生地址、`QRIP`/`QRIW` 的 id、`SCKB` 的目标地址、`LPNT` 的上下文顺序、`ATSP`/`TRIP`/`TRIW`/`VECF`/`TSCF` 的 senderIp 打头）。
