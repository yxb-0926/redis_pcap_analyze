import pyshark
from collections import defaultdict
import datetime
import re


def parse_redis_command_response(pcap_file, redis_server_ip, redis_port):
    """
    解析Redis长连接的命令-响应单元（Lazy模式，最稳定，无JSON解析问题）
    """
    pending_commands = defaultdict(list)
    command_response_units = []
    total_packets = 0
    parsed_packets = 0

    # ========== 核心修改：使用标准pcap模式 ==========
    cap = pyshark.FileCapture(
        pcap_file,
        display_filter=f"tcp.port == {redis_port}",
        use_json=False,  # 禁用JSON模式以避免时间戳问题
        use_ek=False,
        include_raw=False,  # 禁用raw模式
        # 添加其他必要参数
        keep_packets=False,
        disable_protocol="http",  # 禁用不需要的协议解析以提高性能
    )

    print(f"\n=== Redis 性能分析 (响应阈值: {args.threshold}ms) ===")
    print("只显示:")
    print("- 响应时间≥阈值的命令包")
    print("- 最终统计结果")
    for packet in cap:
        total_packets += 1
        try:
            # ========== 1. 逐层校验数据包结构，避免KeyError ==========
            if "IP" not in packet:
                raise Exception("无IP层，跳过")
            if "TCP" not in packet:
                raise Exception("无TCP层，跳过")

            # ========== 2. 简化时间戳处理 ==========
            if hasattr(packet, "frame") and hasattr(packet.frame, "time_epoch"):
                try:
                    sniff_time = float(packet.frame.time_epoch)
                except Exception as e:
                    print(
                        f"\n【包{packet.number}】警告: 无法解析frame.time_epoch: {str(e)}"
                    )
                    sniff_time = 0
            elif hasattr(packet, "sniff_time"):
                try:
                    sniff_time = (
                        packet.sniff_time.timestamp()
                        if hasattr(packet.sniff_time, "timestamp")
                        else float(packet.sniff_time)
                    )
                except Exception as e:
                    print(
                        f"\n【包{packet.number}】警告: 无法解析packet.sniff_time: {str(e)}"
                    )
                    sniff_time = 0
            else:
                sniff_time = 0

            # ========== 3. 提取基础字段 ==========
            tcp_stream = packet.tcp.stream if hasattr(packet.tcp, "stream") else "未知"
            src_ip = packet.ip.src
            dst_ip = packet.ip.dst
            tcp_flags = (
                packet.tcp.flags.showname
                if hasattr(packet.tcp.flags, "showname")
                else str(packet.tcp.flags)
            )
            seq = int(packet.tcp.seq) if hasattr(packet.tcp, "seq") else 0
            ack = int(packet.tcp.ack) if hasattr(packet.tcp, "ack") else 0

            # TCP数据长度计算
            len_data = 0
            if hasattr(packet.tcp, "len") and packet.tcp.len:
                len_data = int(packet.tcp.len)
            elif (
                hasattr(packet.ip, "len")
                and hasattr(packet.ip, "hdr_len")
                and hasattr(packet.tcp, "hdr_len")
            ):
                len_data = (
                    int(packet.ip.len)
                    - int(packet.ip.hdr_len)
                    - int(packet.tcp.hdr_len)
                )

            packet_num = packet.number if hasattr(packet, "number") else "未知"
            parsed_packets += 1

            # ========== 4. PSH/ACK标记识别 ==========
            has_psh = "PSH" in tcp_flags or "Push" in tcp_flags
            has_ack = "ACK" in tcp_flags or "Acknowledgment" in tcp_flags

            # ========== 5. 识别客户端→服务端的命令包 ==========
            is_command_packet = (
                dst_ip == redis_server_ip
                and int(packet.tcp.dstport) == redis_port
                and has_psh
                and has_ack
                and len_data > 0
            )
            if is_command_packet:
                cmd_info = {
                    "time": sniff_time,
                    "seq": seq,
                    "len": len_data,
                    "packet_num": packet_num,
                }
                pending_commands[tcp_stream].append(cmd_info)
                continue

            # ========== 6. 识别服务端→客户端的响应包 ==========
            is_response_packet = (
                src_ip == redis_server_ip
                and int(packet.tcp.srcport) == redis_port
                and has_psh
                and has_ack
                and len_data > 0
                and tcp_stream in pending_commands
                and pending_commands[tcp_stream]
            )
            if is_response_packet:
                matched_cmd = None
                for idx, cmd in enumerate(pending_commands[tcp_stream]):
                    if ack == cmd["seq"] + cmd["len"]:
                        matched_cmd = cmd
                        process_time_ms = round((sniff_time - cmd["time"]) * 1000, 6)
                        command_response_units.append(
                            {
                                "命令包号": cmd["packet_num"],
                                "响应包号": packet_num,
                                "Redis处理耗时(ms)": process_time_ms,
                                "命令包Len": cmd["len"],
                                "响应包Len": len_data,
                                "TCP流ID": tcp_stream,
                            }
                        )
                        del pending_commands[tcp_stream][idx]
                        if process_time_ms >= args.threshold:
                            print(
                                f"→ 匹配到【响应包】，命令包{cmd['packet_num']} → 响应包{packet_num}，处理耗时：{process_time_ms} ms"
                            )
                        break

        except Exception as e:
            packet_num = packet.number if hasattr(packet, "number") else "未知"
            if "critical" in str(e).lower():
                print(f"\n【包{packet_num}】解析失败：{str(e)}")
            continue

    # 打印解析统计
    print("\n=== 调试日志：解析完成 ===")
    print(f"总数据包数：{total_packets}")
    print(f"解析成功的数据包数：{parsed_packets}")
    print(f"未匹配的命令包数：{sum(len(v) for v in pending_commands.values())}")
    print(f"匹配到的命令-响应单元数：{len(command_response_units)}")

    cap.close()
    return command_response_units


# ===================== 执行入口 =====================
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="分析Redis命令响应耗时")
    parser.add_argument(
        "--threshold",
        type=float,
        default=0,
        help="只显示大于等于该阈值(毫秒)的Redis处理耗时",
    )
    parser.add_argument(
        "--pcap-file", type=str, default="63999.pcap", help="抓包文件路径"
    )
    parser.add_argument(
        "--redis-ip", type=str, default="127.0.0.1", help="Redis服务端IP"
    )
    parser.add_argument("--redis-port", type=int, default=63999, help="Redis端口")
    args = parser.parse_args()

    print(f"\n阈值设置为: {args.threshold} 毫秒, 只显示大于等于此值的Redis处理耗时\n")
    print(
        f"开始分析抓包文件：{args.pcap_file}，Redis服务端IP：{args.redis_ip}，端口：{args.redis_port}"
    )

    units = parse_redis_command_response(args.pcap_file, args.redis_ip, args.redis_port)

    # 输出最终报告
    # print("\n=== Redis命令-响应单元分析报告 ===")
    # print(
    #     "----------------------------------------------------------------------------------------------------"
    # )
    # print(
    #     f"{'命令包号':<10} {'响应包号':<10} {'Redis处理耗时(ms)':<18} {'命令包Len':<10} {'响应包Len':<10} {'TCP流ID':<8}"
    # )
    # print(
    #     "----------------------------------------------------------------------------------------------------"
    # )
    if units:
        # for unit in units:
        #     # print(
        #     #     f"{unit['命令包号']:<10} {unit['响应包号']:<10} {unit['Redis处理耗时(ms)']:<18} {unit['命令包Len']:<10} {unit['响应包Len']:<10} {unit['TCP流ID']:<8}"
        #     # )

        avg_time = sum(u["Redis处理耗时(ms)"] for u in units) / len(units)
        # print(
        #     "----------------------------------------------------------------------------------------------------"
        # )
        print(f"平均处理耗时：{avg_time:.6f} ms")
        print(f"最大处理耗时：{max(u['Redis处理耗时(ms)'] for u in units):.6f} ms")
        print(f"最小处理耗时：{min(u['Redis处理耗时(ms)'] for u in units):.6f} ms")
    else:
        print("⚠️  未匹配到任何Redis命令-响应单元！请检查：")
        print("  1. Redis服务端IP是否配置正确（必须和抓包中的一致）")
        print("  2. 抓包文件是否包含Redis端口的TCP流量")
        print("  3. 数据包是否包含带PSH+ACK标记的命令/响应包")
