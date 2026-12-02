import argparse
import ipaddress
import socket
import time

from scapy.all import (
    IP,
    IPv6,
    ICMP,
    ICMPv6EchoRequest,
    ICMPv6EchoReply,
    ICMPv6DestUnreach,
    TCP,
    UDP,
    sr1,
    send
)


asn_cache = {}


def get_asn(ip, timeout):
    if ip in asn_cache:
        return asn_cache[ip]

    result = "-"

    try:
        with socket.create_connection(
            ("whois.cymru.com", 43),
            timeout=timeout
        ) as sock:

            sock.settimeout(timeout)

            query = f" -v {ip}\n"
            sock.sendall(query.encode("utf-8"))

            response = b""

            while True:
                try:
                    data = sock.recv(4096)

                    if not data:
                        break

                    response += data

                except socket.timeout:
                    break

        text = response.decode("utf-8", errors="ignore")

        for line in text.splitlines():
            if "|" not in line:
                continue

            parts = [part.strip() for part in line.split("|")]

            if len(parts) >= 2:
                if parts[1] == ip and parts[0].isdigit():
                    result = "AS" + parts[0]
                    break

    except OSError:
        pass

    asn_cache[ip] = result
    return result


def same_ip(first, second):
    try:
        first = first.split("%")[0]
        second = str(second).split("%")[0]

        return ipaddress.ip_address(first) == ipaddress.ip_address(second)

    except ValueError:
        return False


def make_packet(target, protocol, port, hop):
    if isinstance(target, ipaddress.IPv4Address):

        if protocol == "icmp":
            return IP(dst=str(target), ttl=hop) / ICMP()

        if protocol == "udp":
            return (
                IP(dst=str(target), ttl=hop)
                / UDP(dport=port)
                / b"traceroute"
            )

        if protocol == "tcp":
            return (
                IP(dst=str(target), ttl=hop)
                / TCP(dport=port, flags="S")
            )

    else:

        if protocol == "icmp":
            return (
                IPv6(dst=str(target), hlim=hop)
                / ICMPv6EchoRequest()
            )

        if protocol == "udp":
            return (
                IPv6(dst=str(target), hlim=hop)
                / UDP(dport=port)
                / b"traceroute"
            )

        if protocol == "tcp":
            return (
                IPv6(dst=str(target), hlim=hop)
                / TCP(dport=port, flags="S")
            )

    raise ValueError("Неподдерживаемый протокол")


def is_destination(response, target, protocol):
    if response is None:
        return False

    if not same_ip(response.src, target):
        return False

    if isinstance(target, ipaddress.IPv4Address):

        if protocol == "icmp":
            return (
                response.haslayer(ICMP)
                and response[ICMP].type == 0
            )

        if protocol == "udp":
            return (
                response.haslayer(UDP)
                or (
                    response.haslayer(ICMP)
                    and response[ICMP].type == 3
                    and response[ICMP].code == 3
                )
            )

        if protocol == "tcp" and response.haslayer(TCP):
            flags = int(response[TCP].flags)

            syn_ack = (flags & 0x12) == 0x12
            rst = (flags & 0x04) != 0

            return syn_ack or rst

    else:

        if protocol == "icmp":
            return response.haslayer(ICMPv6EchoReply)

        if protocol == "udp":
            return (
                response.haslayer(UDP)
                or (
                    response.haslayer(ICMPv6DestUnreach)
                    and response[ICMPv6DestUnreach].code == 4
                )
            )

        if protocol == "tcp" and response.haslayer(TCP):
            flags = int(response[TCP].flags)

            syn_ack = (flags & 0x12) == 0x12
            rst = (flags & 0x04) != 0

            return syn_ack or rst

    return False


def is_port_unreachable(response, target):
    if response is None or not same_ip(response.src, target):
        return False

    if isinstance(target, ipaddress.IPv4Address):
        return (
            response.haslayer(ICMP)
            and response[ICMP].type == 3
            and response[ICMP].code == 3
        )

    return (
        response.haslayer(ICMPv6DestUnreach)
        and response[ICMPv6DestUnreach].code == 4
    )


def reset_tcp_connection(packet, response, target):
    if not response.haslayer(TCP):
        return

    flags = int(response[TCP].flags)

    if (flags & 0x12) != 0x12:
        return

    reset = (
        TCP(
            sport=packet[TCP].sport,
            dport=packet[TCP].dport,
            seq=response[TCP].ack,
            ack=response[TCP].seq + 1,
            flags="RA"
        )
    )

    if isinstance(target, ipaddress.IPv4Address):
        reset_packet = IP(dst=str(target)) / reset
    else:
        reset_packet = IPv6(dst=str(target)) / reset

    send(reset_packet, verbose=0)


def traceroute(target, protocol, port, timeout, max_hops, verbose):

    for hop in range(1, max_hops + 1):

        packet = make_packet(target, protocol, port, hop)

        start = time.perf_counter()

        try:
            response = sr1(
                packet,
                timeout=timeout,
                verbose=0
            )

        except OSError:
            print(f"{hop} *")
            continue

        elapsed = (time.perf_counter() - start) * 1000

        if response is None:
            print(f"{hop} *")
            continue

        address = response.src

        output = f"{hop} {address} {elapsed:.2f}"

        if verbose:
            asn = get_asn(address, timeout)
            output += f" {asn}"

        print(output)

        if protocol == "tcp":
            reset_tcp_connection(packet, response, target)

        if is_destination(response, target, protocol):
            break

        if protocol == "udp" and is_port_unreachable(response, target):
            break


def main():
    parser = argparse.ArgumentParser(
        description="Traceroute на Python"
    )

    parser.add_argument(
        "-t",
        type=float,
        default=2.0,
        help="Таймаут ожидания ответа в секундах"
    )

    parser.add_argument(
        "-p",
        type=int,
        default=None,
        help="Порт назначения для TCP или UDP"
    )

    parser.add_argument(
        "-n",
        type=int,
        default=30,
        help="Максимальное количество переходов"
    )

    parser.add_argument(
        "-v",
        action="store_true",
        help="Показывать номер автономной системы"
    )

    parser.add_argument(
        "ip",
        help="IP-адрес назначения"
    )

    parser.add_argument(
        "protocol",
        choices=["tcp", "udp", "icmp"],
        help="Протокол пробных пакетов"
    )

    args = parser.parse_args()

    try:
        target = ipaddress.ip_address(args.ip)

    except ValueError:
        parser.error("Некорректный IP-адрес")

    if args.t <= 0:
        parser.error("Таймаут должен быть положительным")

    if args.n < 1:
        parser.error("Количество переходов должно быть больше нуля")

    if args.p is not None and not 1 <= args.p <= 65535:
        parser.error("Порт должен быть от 1 до 65535")

    if args.protocol == "icmp" and args.p is not None:
        parser.error("Опция -p используется только для TCP и UDP")

    if args.p is not None:
        port = args.p

    elif args.protocol == "tcp":
        port = 80

    else:
        port = 33434

    traceroute(
        target=target,
        protocol=args.protocol,
        port=port,
        timeout=args.t,
        max_hops=args.n,
        verbose=args.v
    )


if __name__ == "__main__":
    main()
