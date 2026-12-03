"""Live UDP streaming transport and loopback verification harness."""
from __future__ import annotations

import socket
import threading
import time
from typing import Sequence

from somyk.guard import GuardDecision, GuardMetrics, StreamGuard
from somyk.protocol import Sample

UDP_EOF_SENTINEL = b"SOMYK_EOF_V1"


class UDPChaosSender:
    """Streams fuzzed CSV lines or binary BLE frames over UDP datagrams."""

    def send_stream(
        self,
        wire_items: Sequence[str] | Sequence[bytes],
        target: tuple[str, int],
        transport: str = "ble",
        interval_ms: float = 0.0,
        send_eof: bool = True,
    ) -> int:
        if transport not in ("csv", "ble"):
            raise ValueError(f"Unsupported transport {transport!r}; expected 'csv' or 'ble'")

        sent = 0
        delay_s = interval_ms / 1000.0 if interval_ms > 0.0 else 0.0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for idx, item in enumerate(wire_items):
                payload = item.encode("utf-8") if isinstance(item, str) else bytes(item)
                sock.sendto(payload, target)
                sent += 1
                if delay_s > 0.0:
                    time.sleep(delay_s)
                elif (idx & 63) == 63:
                    time.sleep(0.0005)
            if send_eof:
                sock.sendto(UDP_EOF_SENTINEL, target)
        return sent


class UDPGatewayReceiver:
    """Receives live UDP telemetry datagrams into StreamGuard."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
        self._sock.bind((host, port))

    @property
    def bound_address(self) -> tuple[str, int]:
        addr = self._sock.getsockname()
        return str(addr[0]), int(addr[1])

    def close(self) -> None:
        self._sock.close()

    def __enter__(self) -> "UDPGatewayReceiver":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def receive_until_eof(
        self,
        guard: StreamGuard,
        transport: str = "ble",
        timeout_s: float = 3.0,
    ) -> tuple[list[GuardDecision], list[Sample], GuardMetrics]:
        if transport not in ("csv", "ble"):
            raise ValueError(f"Unsupported transport {transport!r}; expected 'csv' or 'ble'")

        decisions: list[GuardDecision] = []
        sanitized: list[Sample] = []
        self._sock.settimeout(timeout_s)

        while True:
            try:
                data, _ = self._sock.recvfrom(65535)
            except socket.timeout:
                break
            if data == UDP_EOF_SENTINEL:
                break
            if transport == "csv":
                dec = guard.process_csv_line(data.decode("utf-8", errors="replace"))
            else:
                dec = guard.process_ble_frame(data)
            decisions.append(dec)
            if dec.accepted:
                sanitized.extend(dec.samples)

        return decisions, sanitized, guard.get_metrics()


def run_udp_loopback(
    wire_items: Sequence[str] | Sequence[bytes],
    guard: StreamGuard,
    transport: str = "ble",
    host: str = "127.0.0.1",
    port: int = 0,
    interval_ms: float = 0.0,
    timeout_s: float = 3.0,
) -> tuple[list[GuardDecision], list[Sample], GuardMetrics]:
    """Stream wire_items over real localhost UDP into StreamGuard and collect results."""
    result_box: list[tuple[list[GuardDecision], list[Sample], GuardMetrics]] = []
    err_box: list[BaseException] = []

    with UDPGatewayReceiver(host=host, port=port) as receiver:
        target = receiver.bound_address

        def _recv_worker() -> None:
            try:
                res = receiver.receive_until_eof(
                    guard=guard,
                    transport=transport,
                    timeout_s=timeout_s,
                )
                result_box.append(res)
            except BaseException as exc:  # pragma: no cover - propagated below
                err_box.append(exc)

        thread = threading.Thread(target=_recv_worker, daemon=True)
        thread.start()

        sender = UDPChaosSender()
        sender.send_stream(
            wire_items=wire_items,
            target=target,
            transport=transport,
            interval_ms=interval_ms,
            send_eof=True,
        )
        thread.join(timeout=timeout_s + 1.0)

    if err_box:
        raise err_box[0]
    if not result_box:
        raise RuntimeError("UDP loopback receiver exited without returning results.")
    return result_box[0]
