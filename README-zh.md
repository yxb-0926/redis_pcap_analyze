# Redis PCAP 分析工具

一个用于分析 Redis 命令-响应延迟的网络抓包(PCAP文件)分析工具.

## 功能特性

- 解析 TCP 流识别 Redis 命令-响应序列
- 测量 Redis 服务器请求与响应之间的处理时间
- 计算最小、最大和平均响应时间
- 可配置阈值过滤，专注于慢响应分析
- 支持多并发 TCP 流分析

## 安装

```bash
pip install redis-pcap-analyze
```

或从源码编译安装:
```bash
git clone https://github.com/yxb-0926/redis-pcap-analyze.git
cd redis-pcap-analyze
pip install .
```

## 运行环境要求

- Python 3.10 或更高版本
- pyshark (Wireshark CLI工具Python封装)
- 系统需安装 Wireshark/tshark

## 使用方法

```
python main.py --pcap-file <文件名> [--threshold <毫秒>] [--redis-ip <IP>] [--redis-port <端口>]
```

### 参数说明

- `--pcap-file`: PCAP文件路径 (默认: 63999.pcap)
- `--threshold`: 只显示大于等于此阈值(毫秒)的响应 (默认: 0)
- `--redis-ip`: 抓包中的Redis服务器IP (默认: 127.0.0.1)
- `--redis-port`: Redis服务器端口 (默认: 63999)

### 使用示例

```bash
python main.py --pcap-file redis_benchmark.pcap --threshold 50 --redis-ip 10.0.0.5 --redis-port 6379
```

## 输出说明

工具提供以下分析指标:
- 已解析的总数据包数
- 成功解析的数据包数
- 匹配到的命令-响应单元数
- 平均、最大和最小响应时间
- 单独列出慢命令(超过阈值)

## 技术原理

通过分析TCP数据包的以下特征:
- PSH+ACK标志(表示应用层数据)
- 序列号匹配请求-响应关系
- TCP流跟踪处理多连接场景
- 精确测量数据包间时间差

## 开源协议

MIT

## 参与贡献

欢迎提交 Pull Request:
- 包含变更描述
- 如有必要请更新测试用例
- 如有必要请更新文档
