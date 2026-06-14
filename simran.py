import dns.resolver
import requests
import socket
import ssl
import json
import pandas as pd
import logging
import time

# ==========================
# Logging
# ==========================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

logger = logging.getLogger("AssetInventory")


# ==========================
# Retry Decorator
# ==========================

def retry(times=3, delay=2):

    def decorator(func):

        def wrapper(*args, **kwargs):

            for attempt in range(times):

                try:
                    return func(*args, **kwargs)

                except Exception as e:

                    logger.warning(
                        f"Attempt {attempt + 1} failed: {e}"
                    )

                    if attempt == times - 1:
                        raise

                    time.sleep(delay)

        return wrapper

    return decorator


# ==========================
# DNS Collection
# ==========================

class DNSCollector:

    RECORD_TYPES = [
        "A",
        "AAAA",
        "MX",
        "TXT",
        "NS",
        "CNAME"
    ]

    @retry()
    def collect(self, hostname):

        results = {}

        for record_type in self.RECORD_TYPES:

            try:

                answers = dns.resolver.resolve(
                    hostname,
                    record_type
                )

                results[record_type] = [
                    str(answer)
                    for answer in answers
                ]

            except Exception:

                results[record_type] = []

        return results


# ==========================
# Reachability Check
# ==========================

class HostChecker:

    def check(self, hostname):

        for scheme in ["https", "http"]:

            try:

                response = requests.get(
                    f"{scheme}://{hostname}",
                    timeout=5
                )

                return True

            except Exception:
                pass

        return False


# ==========================
# HTTP Metadata
# ==========================

class HTTPCollector:

    def collect(self, hostname):

        result = {
            "server": "",
            "technologies": []
        }

        try:

            response = requests.get(
                f"https://{hostname}",
                timeout=5,
                headers={
                    "User-Agent":
                    "AssetInventoryTool"
                }
            )

            headers = response.headers

            result["server"] = headers.get(
                "Server",
                ""
            )

            powered = headers.get(
                "X-Powered-By",
                ""
            )

            if powered:
                result["technologies"].append(
                    powered
                )

        except Exception:
            pass

        return result


# ==========================
# TLS Certificate Info
# ==========================

class TLSCollector:

    def collect(self, hostname):

        try:

            context = ssl.create_default_context()

            with socket.create_connection(
                (hostname, 443),
                timeout=5
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=hostname
                ) as tls:

                    cert = tls.getpeercert()

                    return {
                        "subject":
                        str(cert.get("subject")),

                        "issuer":
                        str(cert.get("issuer")),

                        "expires":
                        cert.get("notAfter")
                    }

        except Exception:

            return {}


# ==========================
# Report Generator
# ==========================

class ReportGenerator:

    def save_json(self, data):

        with open(
            "report.json",
            "w",
            encoding="utf-8"
        ) as f:

            json.dump(
                data,
                f,
                indent=4
            )

    def save_csv(self, data):

        rows = []

        for record in data:

            rows.append({
                "Hostname":
                record["hostname"],

                "Reachable":
                record["reachable"],

                "IPs":
                ",".join(
                    record["ip_addresses"]
                ),

                "Server":
                record["web_server"],

                "Technologies":
                ",".join(
                    record["technologies"]
                )
            })

        pd.DataFrame(rows).to_csv(
            "report.csv",
            index=False
        )


# ==========================
# Main Program
# ==========================

def main():

    print(
        "\nAuthorized Asset Inventory Tool"
    )

    domain = input(
        "\nEnter authorized domain: "
    ).strip()

    logger.info(
        f"Collecting information for {domain}"
    )

    dns_collector = DNSCollector()
    host_checker = HostChecker()
    http_collector = HTTPCollector()
    tls_collector = TLSCollector()

    dns_records = dns_collector.collect(
        domain
    )

    ips = dns_records.get("A", [])

    reachable = host_checker.check(
        domain
    )

    http_data = http_collector.collect(
        domain
    )

    tls_data = tls_collector.collect(
        domain
    )

    result = {
        "hostname": domain,

        "ip_addresses": ips,

        "dns_records": dns_records,

        "reachable": reachable,

        "web_server":
        http_data["server"],

        "technologies":
        http_data["technologies"],

        "tls_certificate":
        tls_data
    }

    reporter = ReportGenerator()

    reporter.save_json(
        [result]
    )

    reporter.save_csv(
        [result]
    )

    logger.info(
        "Reports generated successfully"
    )

    print(
        "\nGenerated:"
    )

    print("report.json")
    print("report.csv")


if __name__ == "__main__":
    main()