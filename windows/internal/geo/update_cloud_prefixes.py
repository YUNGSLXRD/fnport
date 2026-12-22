#!/usr/bin/env python3
"""Build cloud_ipv4.txt from downloaded copies of the providers' public IPv4 feeds.

python3 update_cloud_prefixes.py aws-ip-ranges.json google-cloud.json > cloud_ipv4.txt
"""
import argparse
import ipaddress
import json
from collections import defaultdict
from pathlib import Path

AWS = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GOOGLE = "https://www.gstatic.com/ipranges/cloud.json"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aws", type=Path, help=AWS)
    parser.add_argument("google", type=Path, help=GOOGLE)
    args = parser.parse_args()
    for path, url, date_key, provider, cidr, scope in (
        (args.aws, AWS, "createDate", "aws", "ip_prefix", "region"),
        (args.google, GOOGLE, "creationTime", "gcp", "ipv4Prefix", "scope"),
    ):
        data = json.loads(path.read_text(encoding="utf-8"))
        regions = defaultdict(set)
        for record in data["prefixes"]:
            if cidr in record:
                regions[record[scope]].add(ipaddress.IPv4Network(record[cidr]))
        if not regions:
            raise ValueError(f"{path}: no IPv4 ranges")
        print(f"# {url} ({data[date_key]})")
        for region, networks in sorted(regions.items()):
            ordered = sorted(networks)
            # Include every prefix to preserve more-specific region and global assignments.
            for i in range(0, len(ordered), 6):
                print(provider, region, *ordered[i:i + 6])


if __name__ == "__main__":
    main()
