# Redis PCAP Analyzer

A tool for analyzing Redis command-response latency from network packet captures (PCAP files).

## Features

- Parses TCP streams to identify Redis command-response sequences
- Measures Redis server processing time between requests and responses
- Calculates min, max, and average response times
- Configurable threshold filtering to focus on slow responses
- Handles multiple concurrent TCP streams

## Installation

```bash
pip install redis-pcap-analyze
```

Or install directly from source:
```bash
git clone https://github.com/yxb-0926/redis-pcap-analyze.git
cd redis-pcap-analyze
pip install .
```

## Prerequisites

- Python 3.10 or higher
- pyshark (Python wrapper for Wireshark CLI tools)
- Wireshark/tshark installed on system

## Usage

```
python main.py --pcap-file <filename> [--threshold <ms>] [--redis-ip <ip>] [--redis-port <port>]
```

### Arguments

- `--pcap-file`: Path to PCAP file (default: 63999.pcap)
- `--threshold`: Only show responses >= this threshold in milliseconds (default: 0)
- `--redis-ip`: Redis server IP in capture (default: 127.0.0.1) 
- `--redis-port`: Redis server port (default: 63999)

### Example

```bash
python main.py --pcap-file redis_benchmark.pcap --threshold 50 --redis-ip 10.0.0.5 --redis-port 6379
```

## Output Explanation

The tool provides:
- Total packets parsed
- Successful parsing count
- Command-response matches found
- Average, max, and min response times
- Individual slow commands (if above threshold)

## Technical Details

Analyzes TCP packets with:
- PSH+ACK flags (indicates application data)
- Sequence numbers to match requests-responses
- TCP stream tracking to handle multiple connections
- Precise timing measurements between packets

## License

MIT

## Contributing

Pull requests welcome! Please include:
- Description of changes
- Updated tests if applicable
- Updated documentation if needed
