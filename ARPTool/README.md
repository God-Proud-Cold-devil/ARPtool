# ARPTool

ARP协议安全测试工具 - 用于授权的网络安全评估

## 功能特性

- **网络扫描**: 基于ARP发现局域网内设备
- **ARP欺骗**: MITM中间人攻击模拟 (需授权环境)
- **数据包嗅探**: 捕获HTTP流量和敏感信息
- **ARP缓存查看**: 查看当前系统ARP表
- **ARP表恢复**: 恢复被篡改的ARP表

## 编译

### Windows (MinGW)

```bash
cd ARPTool
build.bat
```

或使用Makefile:

```bash
make
```

### Linux

```bash
cd ARPTool
make
```

## 使用说明

**警告**: 使用本工具前请确保：
1. 您拥有网络管理权限
2. 已在授权环境下进行测试
3. 遵守当地法律法规

### 运行

```bash
./build/arptool.exe
```

### 菜单选项

1. **Network Scanner** - 扫描局域网内存活设备
2. **ARP Spoofing** - 对指定目标执行ARP欺骗
3. **Packet Sniffer** - 嗅探HTTP数据包
4. **View ARP Cache** - 查看系统ARP缓存
5. **Restore ARP Tables** - 恢复ARP表

## 项目结构

```
ARPTool/
├── include/          # 头文件
│   ├── arp.h         # ARP协议定义
│   ├── scanner.h     # 网络扫描模块
│   ├── spoof.h       # ARP欺骗模块
│   └── sniffer.h     # 数据包嗅探模块
├── src/              # 源代码
│   ├── arp.cpp
│   ├── scanner.cpp
│   ├── spoof.cpp
│   ├── sniffer.cpp
│   └── main.cpp
├── CMakeLists.txt    # CMake配置
├── Makefile          # Linux Makefile
└── build.bat         # Windows构建脚本
```

## 技术说明

### ARP协议

地址解析协议(ARP)用于将IP地址映射到MAC地址。ARP攻击通过发送伪造的ARP应答包来实现中间人劫持。

### 安全建议

- 使用静态ARP绑定防止ARP欺骗
- 启用ARP检测功能
- 定期监控ARP表变化
- 使用HTTPS加密通信